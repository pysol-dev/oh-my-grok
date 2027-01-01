"""Restic backup schedule, store failures, doctor, and restore decisions."""
import errno
import json
import os
import socket
import stat
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from oh_my_grok import db, restic_backup, watchdog
from oh_my_grok.config import load_policy
from oh_my_grok.engine import Engine
from oh_my_grok.errors import ValidationError
from oh_my_grok.paths import Paths, get_paths
from oh_my_grok.restic_backup import (
    DOCTOR_FILE_LIMIT,
    STORE_FILE_CAP,
    BackupFailed,
    CommandResult,
    backup_due,
    classify_locks,
    doctor_report,
    parse_restic_time,
    relate_streams,
)
from oh_my_grok.transport import post_json

PASSWORD = "omg-test-restic-password"
HOOKS = b"HOOKSECRET_ZZ_DO_NOT_PRINT_0123456789"
NOW = 1_800_000_000.0


class FakeStore:
    """A directory that behaves like the measured agent store: 16 MiB hard cap, chmod refused."""

    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.chmod_calls = 0

    def write(self, rel: str, data: bytes) -> None:
        if len(data) > STORE_FILE_CAP:
            raise OSError(errno.EFBIG, "File too large")
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def chmod(self, rel: str, mode: int) -> None:
        self.chmod_calls += 1
        raise OSError(errno.EPERM, "Operation not permitted")


def _policy(repo, **extra):
    path = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(path.read_text())
    features = extra.pop("features", {})
    data["features"] = features
    if repo is not None:
        data["backup_repo"] = str(repo)
    data.update(extra)
    path.write_text(json.dumps(data))


def _events(conn):
    return [dict(row) for row in conn.execute(
        "SELECT kind, data_json FROM events WHERE kind IN ('backup_failed', 'backup_ok') ORDER BY id")]


def _add_event(conn, kind="note", data="x"):
    conn.execute(
        "INSERT INTO events(ts,job_id,task_id,kind,actor,correlation_id,data_json) VALUES (?,?,?,?,?,?,?)",
        (db.utcnow(), None, None, kind, "test", None, json.dumps({"v": data})))


def test_fake_store_refuses_one_byte_over_16_mib_and_refuses_chmod(tmp_path):
    store = FakeStore(tmp_path / "store")
    store.write("ok", b"abc")
    with pytest.raises(OSError) as exc:
        store.write("big", b"\0" * (STORE_FILE_CAP + 1))
    assert exc.value.errno == errno.EFBIG
    with pytest.raises(OSError) as denied:
        store.chmod("ok", 0o755)
    assert denied.value.errno == errno.EPERM
    assert store.chmod_calls == 1


def test_schedule_backs_up_on_generation_change_after_10_min_or_every_6_hours():
    min_s, max_s = 600, 21600
    assert backup_due(last_at=None, last_gen=None, gen=0, now=NOW, min_interval=min_s, max_interval=max_s)
    assert not backup_due(last_at=NOW - 9 * 60, last_gen=3, gen=3, now=NOW, min_interval=min_s, max_interval=max_s)
    assert not backup_due(last_at=NOW - (max_s - 1), last_gen=3, gen=3, now=NOW,
                          min_interval=min_s, max_interval=max_s)
    assert backup_due(last_at=NOW - max_s, last_gen=3, gen=3, now=NOW, min_interval=min_s, max_interval=max_s)
    assert not backup_due(last_at=NOW - (min_s - 1), last_gen=3, gen=4, now=NOW,
                          min_interval=min_s, max_interval=max_s)
    assert backup_due(last_at=NOW - min_s, last_gen=3, gen=4, now=NOW, min_interval=min_s, max_interval=max_s)


def test_backup_repo_must_be_an_absolute_local_path_outside_the_checkout(omg_home, tmp_path):
    _policy(tmp_path / "repo")
    assert load_policy(Path(os.environ["OMG_CONFIG_DIR"]))["backup_repo"] == str(tmp_path / "repo")
    for bad in ("relative/repo", "s3:bucket/key", "https://example.invalid/repo", str(Path(__file__).resolve().parents[2] / "state")):
        with pytest.raises(ValidationError):
            _policy(bad)
            load_policy(Path(os.environ["OMG_CONFIG_DIR"]))


def test_streams_relate_as_prefix_newer_or_diverged():
    one = [{"id": 1, "ts": "t", "job_id": None, "task_id": None, "kind": "a", "actor": None,
            "correlation_id": None, "data_json": None}]
    two = one + [{**one[0], "id": 2, "kind": "b"}]
    other = [{**one[0], "kind": "other"}]
    assert relate_streams(one, one) == "equal"
    assert relate_streams(one, two) == "local_prefix"
    assert relate_streams(two, one) == "local_newer"
    assert relate_streams(one, other) == "diverged"


def _runner_factory(script):
    calls = []

    def runner(argv, env, timeout):
        calls.append((argv, env, timeout))
        return script(len(calls), argv, env)

    return calls, runner


def test_run_passes_pack_size_host_and_tags_and_hides_hooks(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    _policy(repo, features={"backup": "on"}, backup_timeout_seconds=30)
    engine = Engine()
    _add_event(engine.conn, data="bus")
    secret_path = engine.paths.hooks_path
    secret_path.write_bytes(HOOKS)
    os.chmod(secret_path, 0o600)
    seen = {}

    def script(n, argv, env):
        assert PASSWORD not in " ".join(argv)
        assert "--password-command" not in argv
        assert "--password-file" not in argv
        assert env["RESTIC_PASSWORD_COMMAND"] == "printenv OMG_RESTIC_PASSWORD"
        assert "RESTIC_PASSWORD" not in env
        assert env["RESTIC_PACK_SIZE"] == "4"
        assert argv[argv.index("--pack-size") + 1] == "4"
        tree = Path(argv[-1])
        assert (tree / "state" / "secrets" / "hooks.json").read_bytes() == HOOKS
        assert list(tree.rglob("*-wal")) == []
        assert list(tree.rglob("*-shm")) == []
        seen["tags"] = [argv[i + 1] for i, token in enumerate(argv) if token == "--tag"]
        seen["host"] = argv[argv.index("--host") + 1]
        return CommandResult(0, stdout="snapshot saved\n")

    calls, runner = _runner_factory(script)
    result = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    assert len(calls) == 1
    assert result["host"] == "omg-box"
    assert seen["host"] == "omg-box"
    assert "omg" in seen["tags"] and "schema:7" in seen["tags"]
    assert any(tag.startswith("gen:") for tag in seen["tags"])
    blob = json.dumps(result)
    assert HOOKS.decode() not in blob and PASSWORD not in blob
    stored = " ".join((row["data_json"] or "") for row in _events(engine.conn))
    assert HOOKS.decode() not in stored and PASSWORD not in stored
    assert any(row["kind"] == "backup_ok" for row in _events(engine.conn))
    engine.close()


def test_efbig_is_recorded_once_and_not_retried(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(tmp_path / "repo", features={"backup": "on"})
    engine = Engine()

    def script(n, argv, env):
        return CommandResult(1, stderr="Save(<data/pack>) rename: file too large\n")

    calls, runner = _runner_factory(script)
    with pytest.raises(BackupFailed) as exc:
        restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    assert exc.value.reason == "efbig"
    assert len(calls) == 1
    failed = [row for row in _events(engine.conn) if row["kind"] == "backup_failed"]
    assert len(failed) == 1
    assert json.loads(failed[0]["data_json"])["reason"] == "efbig"
    assert HOOKS.decode() not in failed[0]["data_json"]
    again = restic_backup.run_backup(engine.conn, engine.paths, force=False, now=NOW + 30, runner=runner)
    assert again["reason"] == "efbig"
    assert len(calls) == 1
    engine.close()


def test_efbig_kills_a_hung_restic(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    monkeypatch.setenv("FAKE_RESTIC_STATE", str(tmp_path / "fake"))
    monkeypatch.setenv("OMG_RESTIC_BIN", str(Path(__file__).resolve().parents[1] / "fake_restic.py"))
    os.chmod(os.environ["OMG_RESTIC_BIN"], 0o755)
    (tmp_path / "fake").mkdir()
    (tmp_path / "fake" / "mode").write_text("efbig\n")
    _policy(tmp_path / "repo", features={"backup": "on"}, backup_timeout_seconds=5)
    engine = Engine()
    started = time.monotonic()
    with pytest.raises(BackupFailed) as exc:
        restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW)
    assert exc.value.reason == "efbig"
    assert time.monotonic() - started < 4
    log = (tmp_path / "fake" / "log").read_text()
    assert log.count("\n") == 1
    assert PASSWORD not in log
    engine.close()


def test_eagain_and_lock_enoent_retry_once(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(tmp_path / "repo", features={"backup": "on"})
    engine = Engine()

    def eagain(n, argv, env):
        if n == 1:
            return CommandResult(1, stderr="rename: resource temporarily unavailable\n")
        return CommandResult(0, stdout="saved\n")

    calls, runner = _runner_factory(eagain)
    result = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    assert result["ok"] is True and len(calls) == 2

    def always(n, argv, env):
        return CommandResult(1, stderr="rename: resource temporarily unavailable\n")

    calls, runner = _runner_factory(always)
    with pytest.raises(BackupFailed):
        restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    assert len(calls) == 2

    def enoent(n, argv, env):
        if n == 1:
            return CommandResult(1, stderr="List(locks) failed: open locks/abc: no such file or directory\n")
        return CommandResult(0, stdout="saved\n")

    calls, runner = _runner_factory(enoent)
    assert restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)["ok"] is True
    assert len(calls) == 2

    def other_enoent(n, argv, env):
        return CommandResult(1, stderr="open data/pack: no such file or directory\n")

    calls, runner = _runner_factory(other_enoent)
    with pytest.raises(BackupFailed) as exc:
        restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    assert exc.value.reason == "restic"
    assert len(calls) == 1
    engine.close()


def test_locked_repository_is_skipped_without_a_failure_event(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(tmp_path / "repo", features={"backup": "on"})
    engine = Engine()

    def script(n, argv, env):
        return CommandResult(11, stderr="repository is already locked\n")

    calls, runner = _runner_factory(script)
    result = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    assert result["reason"] == "locked"
    kinds = [row["kind"] for row in engine.conn.execute("SELECT kind FROM events ORDER BY id")]
    assert "backup_locked" in kinds
    assert "backup_failed" not in kinds
    assert not any("unlock" in argv for argv, _env, _timeout in calls)
    engine.close()


def test_backup_does_not_chmod_the_repository(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    _policy(repo, features={"backup": "on"})
    real = os.chmod

    def guard(path, mode):
        resolved = Path(path).resolve()
        if resolved == repo.resolve() or repo.resolve() in resolved.parents:
            raise AssertionError(f"chmod on the store: {path}")
        return real(path, mode)

    monkeypatch.setattr(os, "chmod", guard)
    engine = Engine()

    def script(n, argv, env):
        return CommandResult(0, stdout="saved\n")

    _calls, runner = _runner_factory(script)
    restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    engine.close()


def test_watchdog_runs_backup_only_when_the_flag_is_on(omg_home, tmp_path, monkeypatch):
    engine = Engine()
    try:
        off = watchdog.tick(engine, now=NOW)
        assert off["steps"]["backup"]["skipped"] is True
        assert off["steps"]["backup"]["reason"] == "backup off"
    finally:
        engine.close()
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    monkeypatch.setenv("FAKE_RESTIC_STATE", str(tmp_path / "fake"))
    monkeypatch.setenv("OMG_RESTIC_BIN", str(Path(__file__).resolve().parents[1] / "fake_restic.py"))
    os.chmod(os.environ["OMG_RESTIC_BIN"], 0o755)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"}, backup_min_interval_seconds=600, backup_max_interval_seconds=21600)
    engine = Engine()
    try:
        first = watchdog.tick(engine, now=NOW)
        assert first["steps"]["backup"]["ok"] is True
        assert first["steps"]["backup"]["backup"]["skipped"] is False
        second = watchdog.tick(engine, now=NOW + 30)
        assert second["steps"]["backup"]["backup"]["reason"] == "schedule"
    finally:
        engine.close()


def test_doctor_flags_large_files_efbig_and_pack_size_without_the_password(omg_home, tmp_path, monkeypatch):
    monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
    off = doctor_report(get_paths())
    assert all(item["ok"] for item in off)
    password = next(item for item in off if item["check"] == "backup_password")
    assert password["detail"] == "unset"
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "SENTINEL-DO-NOT-LEAK-99")
    leaked = json.dumps(doctor_report(get_paths()))
    assert "SENTINEL-DO-NOT-LEAK-99" not in leaked
    assert '"detail": "set"' in leaked or '"detail":"set"' in leaked.replace(" ", "")

    repo = tmp_path / "repo"
    (repo / "data").mkdir(parents=True)
    small = repo / "data" / "small"
    small.write_bytes(b"")
    os.truncate(small, DOCTOR_FILE_LIMIT - 1)
    monkeypatch.setenv("OMG_RESTIC_BIN", str(Path(__file__).resolve().parents[1] / "fake_restic.py"))
    os.chmod(os.environ["OMG_RESTIC_BIN"], 0o755)
    _policy(repo, features={"backup": "on"})
    (get_paths().state_dir / "backup").mkdir(parents=True, exist_ok=True)
    (get_paths().state_dir / "backup" / "status.json").write_text(json.dumps({"pack_size": 4}))
    ok = {item["check"]: item for item in doctor_report(get_paths())}
    assert ok["backup_files"]["ok"] is True
    assert ok["backup_pack_size"]["status"] == "PASS"
    assert "SENTINEL-DO-NOT-LEAK-99" not in json.dumps(ok)

    huge = repo / "data" / "huge"
    huge.write_bytes(b"")
    os.truncate(huge, DOCTOR_FILE_LIMIT)
    (get_paths().state_dir / "backup" / "status.json").write_text(json.dumps({"pack_size": 16}))
    engine = Engine()
    try:
        for _ in range(3):
            engine.conn.execute(
                "INSERT INTO events(ts,job_id,task_id,kind,actor,correlation_id,data_json) "
                "VALUES (?,?,?,?,?,?,?)",
                (db.utcnow(), None, None, "backup_failed", "backup", None, '{"reason":"restic"}'))
        engine.conn.execute(
            "INSERT INTO events(ts,job_id,task_id,kind,actor,correlation_id,data_json) VALUES (?,?,?,?,?,?,?)",
            (db.utcnow(), None, None, "backup_failed", "backup", None, '{"reason":"efbig"}'))
    finally:
        engine.close()
    bad = {item["check"]: item for item in doctor_report(get_paths())}
    assert bad["backup_files"]["ok"] is False and bad["backup_files"]["status"] == "FAIL"
    assert bad["backup_failures"]["ok"] is False
    assert bad["backup_pack_size"]["status"] == "WARN" and bad["backup_pack_size"]["ok"] is True
    assert bad["backup_store_size"]["detail"].startswith("bytes=")
    assert "SENTINEL-DO-NOT-LEAK-99" not in json.dumps(bad)


def test_doctor_passes_again_after_a_successful_backup(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    _policy(repo, features={"backup": "on"})
    (get_paths().state_dir / "backup").mkdir(parents=True, exist_ok=True)
    (get_paths().state_dir / "backup" / "status.json").write_text(json.dumps({"pack_size": 4}))
    engine = Engine()
    try:
        engine.conn.execute(
            "INSERT INTO events(ts,job_id,task_id,kind,actor,correlation_id,data_json) VALUES (?,?,?,?,?,?,?)",
            (db.utcnow(), None, None, "backup_failed", "backup", None, '{"reason":"efbig"}'))
        engine.conn.execute(
            "INSERT INTO events(ts,job_id,task_id,kind,actor,correlation_id,data_json) VALUES (?,?,?,?,?,?,?)",
            (db.utcnow(), None, None, "backup_ok", "backup", None, '{"generation":1}'))
        view = {item["check"]: item for item in doctor_report(get_paths(), runner=_quiet_runner())}
    finally:
        engine.close()
    assert view["backup_failures"]["ok"] is True


def _quiet_runner():
    def runner(argv, env, timeout):
        if "list" in argv:
            return CommandResult(0, stdout="")
        return CommandResult(0, stdout="[]\n")
    return runner


def _stamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def test_lock_time_parses_nanoseconds_from_restic():
    parsed = parse_restic_time("2026-11-19T12:40:56.180528794Z")
    assert parsed.year == 2026 and parsed.microsecond == 180528


def test_young_foreign_lock_retries_then_exits_16_without_remove_all(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if "list" in argv:
            return CommandResult(0, stdout="abc\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW), "hostname": "otherhost", "pid": 4242, "exclusive": True}
            return CommandResult(0, stdout=json.dumps(body))
        if "--retry-lock" in argv:
            return CommandResult(11, stderr="repository is already locked\n")
        return CommandResult(0, stdout="ok\n")

    code = restic_backup_recover().handle_locks(
        get_paths(), repo, password=PASSWORD, timeout=5, check=False, now=NOW, hostname="thisbox",
        pid_alive_fn=lambda pid: False, runner=runner)
    assert code == 16
    assert not any("--remove-all" in argv for argv in calls)
    assert not any("unlock" in argv for argv in calls)
    assert any("--retry-lock" in argv and "2m" in argv for argv in calls)


def test_stale_lock_is_removed_with_plain_unlock_then_checked(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if "list" in argv:
            return CommandResult(0, stdout="abc\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW - 7200), "hostname": "otherhost", "pid": 9, "exclusive": False}
            return CommandResult(0, stdout=json.dumps(body))
        return CommandResult(0, stdout="ok\n")

    code = restic_backup_recover().handle_locks(
        get_paths(), repo, password=PASSWORD, timeout=5, check=False, now=NOW, hostname="thisbox",
        pid_alive_fn=lambda pid: False, runner=runner)
    assert code is None
    unlocks = [argv for argv in calls if "unlock" in argv]
    assert len(unlocks) == 1 and "--remove-all" not in unlocks[0]
    assert any(argv[argv.index("check")] == "check" for argv in calls if "check" in argv)


def test_classify_live_local_lock_waits_and_dead_local_lock_is_stale():
    young = {"time": _stamp(NOW), "hostname": "box", "pid": 7}
    assert classify_locks([young], now=NOW, hostname="box", pid_alive_fn=lambda pid: True) == "wait"
    assert classify_locks([young], now=NOW, hostname="box", pid_alive_fn=lambda pid: False) == "stale"


def restic_backup_recover():
    from oh_my_grok import recover
    return recover


def _checkpoint(path: Path) -> None:
    conn = db.connect(path)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("PRAGMA journal_mode=DELETE")
    finally:
        conn.close()
    for suffix in ("-wal", "-shm"):
        extra = Path(str(path) + suffix)
        if extra.exists():
            extra.unlink()


def _snapshot_tree(root: Path, database: Path) -> Path:
    _checkpoint(database)
    tree = root / "tree"
    state = tree / "state"
    state.mkdir(parents=True)
    (tree / "jobs").mkdir()
    (tree / "jobs" / "note.txt").write_text("from-snapshot\n")
    target = state / "omg.sqlite3"
    target.write_bytes(database.read_bytes())
    return tree


def test_prefix_restore_migrates_and_keeps_a_newer_local_stream(omg_home, tmp_path):
    from oh_my_grok.recover import recover_from_tree
    engine = Engine()
    try:
        _add_event(engine.conn, data="one")
        snap = tmp_path / "snap.sqlite3"
        db.backup(engine.conn, snap)
        side = db.connect(snap)
        try:
            _add_event(side, data="two")
        finally:
            side.close()
        tree = _snapshot_tree(tmp_path, snap)
        paths = engine.paths
    finally:
        engine.close()
    assert recover_from_tree(paths, tree, check=False) == 0
    fresh = Engine()
    try:
        rows = fresh.conn.execute("SELECT data_json FROM events ORDER BY id").fetchall()
        assert [json.loads(row["data_json"])["v"] for row in rows] == ["one", "two"]
        assert (fresh.paths.jobs_dir / "note.txt").read_text() == "from-snapshot\n"
        assert db.current_version(fresh.conn) == 7
    finally:
        fresh.close()


def test_newer_local_data_is_kept_and_divergence_changes_nothing(omg_home, tmp_path):
    from oh_my_grok.recover import EXIT_DIVERGED, recover_from_tree
    engine = Engine()
    try:
        _add_event(engine.conn, data="one")
        snap = tmp_path / "snap.sqlite3"
        db.backup(engine.conn, snap)
        _add_event(engine.conn, data="local-only")
        tree = _snapshot_tree(tmp_path / "keep", snap)
        assert recover_from_tree(engine.paths, tree, check=False) == 0
        kept = [json.loads(row["data_json"])["v"]
                for row in engine.conn.execute("SELECT data_json FROM events ORDER BY id")]
        assert kept == ["one", "local-only"]
        assert not (engine.paths.jobs_dir / "note.txt").exists()

        other = tmp_path / "other.sqlite3"
        db.backup(engine.conn, other)
        side = db.connect(other)
        try:
            side.execute("DELETE FROM events")
            _add_event(side, data="unrelated")
        finally:
            side.close()
        before = engine.paths.db_path.read_bytes()
        diverged = _snapshot_tree(tmp_path / "diverged", other)
        assert recover_from_tree(engine.paths, diverged, check=False) == EXIT_DIVERGED
        assert engine.paths.db_path.read_bytes() == before
    finally:
        engine.close()


def test_newer_schema_is_refused_and_older_schema_migrates_forward(omg_home, tmp_path):
    from oh_my_grok.recover import EXIT_VERIFY, recover_from_tree
    engine = Engine()
    try:
        future = tmp_path / "future.sqlite3"
        db.backup(engine.conn, future)
        side = db.connect(future)
        try:
            side.execute(
                "INSERT INTO schema_migrations(version,name,checksum,applied_at) VALUES (99,'future','x',?)",
                (db.utcnow(),))
        finally:
            side.close()
        before = engine.paths.db_path.read_bytes()
        assert recover_from_tree(engine.paths, _snapshot_tree(tmp_path / "new", future), check=False) == EXIT_VERIFY
        assert engine.paths.db_path.read_bytes() == before
    finally:
        engine.close()

    old = tmp_path / "v6.sqlite3"
    conn = db.connect(old)
    try:
        db.migrate(conn, target=6)
        assert db.current_version(conn) == 6
    finally:
        conn.close()
    home = get_paths()
    home.db_path.unlink()
    for suffix in ("-wal", "-shm"):
        extra = Path(str(home.db_path) + suffix)
        if extra.exists():
            extra.unlink()
    assert recover_from_tree(home, _snapshot_tree(tmp_path / "old", old), check=False) == 0
    check = db.connect(home.db_path)
    try:
        assert db.current_version(check) == 7
        assert check.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        check.close()


def test_transport_disable_does_not_open_a_connection(monkeypatch):
    monkeypatch.setenv("OMG_DISABLE_TRANSPORT", "1")

    def boom(*args, **kwargs):
        raise AssertionError("transport was opened")

    monkeypatch.setattr("oh_my_grok.transport.http.client.HTTPSConnection", boom)
    monkeypatch.setattr("oh_my_grok.transport.http.client.HTTPConnection", boom)
    result = post_json("https://hooks.example.invalid/secret-path", "super-secret-key", {"a": 1}, 1, 1)
    assert result.error == "transport disabled"
    assert result.status is None


def test_forget_keep_one_leaves_one_snapshot(omg_home, tmp_path, monkeypatch):
    restic = Path(__file__).resolve().parents[2] / "tools" / "restic"
    if not restic.is_file():
        pytest.skip("restic 0.19.1 is not installed")
    monkeypatch.setenv("OMG_RESTIC_BIN", str(restic))
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    _policy(repo, features={"backup": "on"}, backup_keep_hourly=1, backup_keep_daily=1, backup_keep_weekly=1,
            backup_timeout_seconds=60)
    engine = Engine()
    try:
        restic_backup.init_repo(engine.paths)
        first = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW)
        _add_event(engine.conn, data="later")
        second = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW + 1)
        assert first["tags"] != second["tags"]
        restic_backup.prune_repo(engine.conn, engine.paths, now=NOW + 2)
    finally:
        engine.close()
    env = os.environ.copy()
    env.update({"OMG_RESTIC_PASSWORD": PASSWORD, "RESTIC_PASSWORD_COMMAND": "printenv OMG_RESTIC_PASSWORD",
                "RESTIC_PACK_SIZE": "4"})
    listed = subprocess.run([str(restic), "--repo", str(repo), "--json", "snapshots"], capture_output=True,
                            text=True, env=env, timeout=30, check=False)
    assert listed.returncode == 0, listed.stderr
    snaps = json.loads(listed.stdout)
    assert len(snaps) == 1
    assert snaps[0]["paths"]


def test_exclusive_stale_local_lock_is_unlocked_then_checked(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if ("list" in argv or "cat" in argv) and "--no-lock" not in argv:
            return CommandResult(11, stderr="repository is already locked\n")
        if "list" in argv:
            return CommandResult(0, stdout="abc\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW - 7200), "hostname": "thisbox", "pid": 9, "exclusive": True}
            return CommandResult(0, stdout=json.dumps(body))
        return CommandResult(0, stdout="ok\n")

    code = restic_backup_recover().handle_locks(
        get_paths(), repo, password=PASSWORD, timeout=5, check=False, now=NOW, hostname="thisbox",
        pid_alive_fn=lambda pid: False, runner=runner)
    assert code is None
    assert any("--no-lock" in argv for argv in calls)
    unlocks = [argv for argv in calls if "unlock" in argv]
    assert len(unlocks) == 1 and "--remove-all" not in unlocks[0]
    assert any("check" in argv for argv in calls)


def test_young_nonexclusive_foreign_lock_is_not_restored(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if "list" in argv:
            return CommandResult(0, stdout="abc\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW), "hostname": "otherhost", "pid": 3, "exclusive": False}
            return CommandResult(0, stdout=json.dumps(body))
        if "--retry-lock" in argv:
            return CommandResult(0, stdout="[]\n")
        return CommandResult(0, stdout="ok\n")

    code = restic_backup_recover().handle_locks(
        get_paths(), repo, password=PASSWORD, timeout=5, check=False, now=NOW, hostname="thisbox",
        pid_alive_fn=lambda pid: False, runner=runner)
    assert code == 16
    assert not any("unlock" in argv for argv in calls)
    assert not any("restore" in argv for argv in calls)
    assert not any("--retry-lock" in argv for argv in calls)


def test_own_stale_lock_is_cleared_and_a_foreign_lock_is_recorded(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    _policy(repo, features={"backup": "on"})
    engine = Engine()
    state = {"phase": "backup"}
    host = socket.gethostname()

    def runner(argv, env, timeout):
        if "backup" in argv and state["phase"] == "backup":
            state["phase"] = "listed"
            return CommandResult(11, stderr="repository is already locked\n")
        if "list" in argv:
            return CommandResult(0, stdout="abc\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW - 10), "hostname": host, "pid": 99999999, "exclusive": True}
            return CommandResult(0, stdout=json.dumps(body))
        if "unlock" in argv:
            assert "--remove-all" not in argv
            state["phase"] = "unlocked"
            return CommandResult(0, stdout="removed\n")
        if "backup" in argv and state["phase"] == "unlocked":
            return CommandResult(0, stdout="saved\n")
        return CommandResult(0, stdout="ok\n")

    result = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    assert result["ok"] is True and result.get("reason") != "locked"
    assert [row["kind"] for row in _events(engine.conn)] == ["backup_ok"]

    def foreign(argv, env, timeout):
        if "list" in argv:
            return CommandResult(0, stdout="abc\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW), "hostname": "otherhost", "pid": 7, "exclusive": True}
            return CommandResult(0, stdout=json.dumps(body))
        if "unlock" in argv:
            raise AssertionError("foreign lock was unlocked")
        return CommandResult(11, stderr="repository is already locked\n")

    skipped = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW + 1, runner=foreign)
    assert skipped["reason"] == "locked"
    kinds = [row["kind"] for row in engine.conn.execute("SELECT kind FROM events ORDER BY id")]
    assert "backup_locked" in kinds
    engine.close()


def test_doctor_fails_a_lock_older_than_30_minutes(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    (get_paths().state_dir / "backup").mkdir(parents=True, exist_ok=True)
    (get_paths().state_dir / "backup" / "status.json").write_text(json.dumps({"pack_size": 4}))

    def runner(argv, env, timeout):
        if "list" in argv:
            return CommandResult(0, stdout="abc\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW - 1800), "hostname": "otherhost", "pid": 1, "exclusive": True}
            return CommandResult(0, stdout=json.dumps(body))
        if argv[-1:] == ["version"] or "version" in argv:
            return CommandResult(0, stdout="restic 0.19.1\n")
        return CommandResult(0, stdout="ok\n")

    monkeypatch.setenv("OMG_RESTIC_BIN", str(Path(__file__).resolve().parents[1] / "fake_restic.py"))
    report = {item["check"]: item for item in doctor_report(get_paths(), now=NOW, runner=runner)}
    assert report["backup_locks"]["ok"] is False
    assert report["backup_locks"]["status"] == "FAIL"
    assert "oldest_age_seconds=1800" in report["backup_locks"]["detail"]


def test_forget_filters_host_and_omg_tag(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(tmp_path / "repo", features={"backup": "on"})
    engine = Engine()
    seen = []

    def runner(argv, env, timeout):
        seen.append(argv)
        return CommandResult(0, stdout="ok\n")

    try:
        restic_backup.prune_repo(engine.conn, engine.paths, now=NOW, runner=runner)
    finally:
        engine.close()
    argv = next(item for item in seen if "forget" in item)
    assert argv[argv.index("--host") + 1] == "omg-box"
    assert argv[argv.index("--tag") + 1] == "omg"


def test_prune_efbig_waits_out_the_minimum_interval(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"}, backup_min_interval_seconds=600, backup_max_interval_seconds=21600,
            backup_prune_interval_seconds=86400)
    engine = Engine()
    restic_backup.update_status(engine.paths, last_backup_unix=NOW, last_generation=0)
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if "forget" in argv:
            return CommandResult(1, stderr="rename: file too large\n")
        return CommandResult(0, stdout="[]\n")

    with pytest.raises(BackupFailed) as exc:
        restic_backup.scheduled(engine.conn, engine.paths, now=NOW + 10, runner=runner)
    assert exc.value.reason == "efbig"
    assert len([argv for argv in calls if "forget" in argv]) == 1
    restic_backup.scheduled(engine.conn, engine.paths, now=NOW + 40, runner=runner)
    assert len([argv for argv in calls if "forget" in argv]) == 1
    with pytest.raises(BackupFailed):
        restic_backup.scheduled(engine.conn, engine.paths, now=NOW + 10 + 600, runner=runner)
    assert len([argv for argv in calls if "forget" in argv]) == 2
    engine.close()


def test_corrupt_local_database_is_moved_aside_then_restored(omg_home, tmp_path):
    from oh_my_grok.recover import recover_from_tree
    engine = Engine()
    try:
        _add_event(engine.conn, data="kept")
        snap = tmp_path / "snap.sqlite3"
        db.backup(engine.conn, snap)
        paths = engine.paths
    finally:
        engine.close()
    paths.db_path.write_bytes(b"this is not sqlite")
    wal = Path(str(paths.db_path) + "-wal")
    shm = Path(str(paths.db_path) + "-shm")
    wal.write_bytes(b"wal-bytes")
    shm.write_bytes(b"shm-bytes")
    assert recover_from_tree(paths, _snapshot_tree(tmp_path / "tree", snap), check=False) == 0
    aside = list(paths.backups_dir.glob("pre-recover-corrupt-*"))
    assert any(path.read_bytes() == b"this is not sqlite" for path in aside)
    assert any(path.name.endswith("-wal") and path.read_bytes() == b"wal-bytes" for path in aside)
    assert any(path.name.endswith("-shm") and path.read_bytes() == b"shm-bytes" for path in aside)
    fresh = Engine()
    try:
        values = [json.loads(row["data_json"])["v"]
                  for row in fresh.conn.execute("SELECT data_json FROM events ORDER BY id")]
        assert "kept" in values
        assert fresh.conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        fresh.close()


def test_stream_keeps_a_large_snapshot_list(tmp_path):
    import sys
    payload = [{"id": f"{i:064x}", "hostname": "omg-box", "tags": ["omg", f"gen:{i}"],
                "paths": ["/tmp/omg-backup-staging-same/snapshot"], "pad": "x" * 180} for i in range(250)]
    text = json.dumps(payload)
    assert len(text) > 65536
    script = tmp_path / "emit.py"
    script.write_text("import sys\nsys.stdout.write(sys.stdin.read())\n")
    proc_script = tmp_path / "print_json.py"
    proc_script.write_text(f"import sys\nsys.stdout.write({text!r})\n")
    result = restic_backup._stream([sys.executable, str(proc_script)], os.environ.copy(), 15)
    assert result.returncode == 0
    assert len(json.loads(result.stdout)) == 250


def test_recover_sh_does_not_leak_disable_transport_to_the_watchdog(tmp_path, monkeypatch):
    import subprocess
    out = tmp_path / "out"
    py = tmp_path / "python3"
    py.write_text("#!/bin/sh\nprintf 'py:%s\\n' \"${OMG_DISABLE_TRANSPORT-}\" >> \"$OUT\"\nexit 0\n")
    omg = tmp_path / "omg"
    omg.write_text("#!/bin/sh\nprintf 'wd:%s\\n' \"${OMG_DISABLE_TRANSPORT-<unset>}\" >> \"$OUT\"\nexit 0\n")
    os.chmod(py, 0o755)
    os.chmod(omg, 0o755)
    env = os.environ.copy()
    env["OMG_RESTIC_PASSWORD"] = PASSWORD
    env["OMG_RECOVER_PYTHON"] = str(py)
    env["OMG_BIN"] = str(omg)
    env["OMG_RECOVER_SKIP_BOOTSTRAP"] = "1"
    env["OUT"] = str(out)
    env.pop("OMG_DISABLE_TRANSPORT", None)
    script = Path(__file__).resolve().parents[2] / "scripts" / "recover.sh"
    proc = subprocess.run([str(script)], capture_output=True, text=True, env=env, timeout=20, check=False)
    assert proc.returncode == 0, proc.stderr
    lines = out.read_text().splitlines()
    assert lines[0] == "py:1"
    assert lines[1] == "wd:<unset>"
    assert lines[2] == "wd:<unset>"


def test_child_processes_do_not_inherit_the_restic_password(omg_home, monkeypatch):
    import subprocess
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    monkeypatch.setenv("RESTIC_PASSWORD", PASSWORD)
    from oh_my_grok.paths import scrubbed_environ
    clean = scrubbed_environ()
    assert "OMG_RESTIC_PASSWORD" not in clean and "RESTIC_PASSWORD" not in clean

    seen = []
    real_run = subprocess.run

    def spy(argv, **kwargs):
        seen.append(kwargs.get("env"))
        kwargs["env"] = kwargs.get("env")
        return real_run(argv, **kwargs)

    monkeypatch.setattr("oh_my_grok.sandbox.subprocess.run", spy)
    from oh_my_grok import sandbox
    sandbox.probe.cache_clear()
    sandbox.probe()
    assert seen and all(env is not None and PASSWORD not in env.values() and "OMG_RESTIC_PASSWORD" not in env
                        for env in seen)

    from oh_my_grok.cli import _pytest
    called = {}

    def fake_call(cmd, **kwargs):
        called["env"] = kwargs.get("env")
        return 0

    monkeypatch.setattr("oh_my_grok.cli.subprocess.call", fake_call)
    assert _pytest("unit", ["-k", "none"]) == 0
    assert "OMG_RESTIC_PASSWORD" not in called["env"]

    from oh_my_grok.restic_backup import _restic_version
    version_env = {}

    def fake_version(argv, **kwargs):
        version_env.update(kwargs.get("env") or {})
        class Done:
            stdout = "restic 0.19.1\n"
            stderr = ""
            returncode = 0
        return Done()

    monkeypatch.setattr("oh_my_grok.restic_backup.subprocess.run", fake_version)
    assert "0.19.1" in _restic_version(Path("/usr/bin/true"))
    assert "OMG_RESTIC_PASSWORD" not in version_env


def test_short_password_is_redacted(omg_home, tmp_path, monkeypatch):
    from oh_my_grok.redact import redact, register_secret
    register_secret("q", min_length=4)
    assert redact("q") == "q"
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "short-pw")
    with pytest.raises(BackupFailed) as exc:
        restic_backup.require_password()
    assert exc.value.reason == "password_short"
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    _heartbeat(get_paths(), "set")
    report = {item["check"]: item for item in doctor_report(get_paths(), runner=_quiet_runner())}
    assert report["backup_password"]["ok"] is False
    assert report["backup_password"]["detail"] == "shorter than 12"
    assert "short-pw" not in json.dumps(report)
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "long-enough-pw")
    assert restic_backup.require_password() == "long-enough-pw"
    assert redact("see long-enough-pw") == "see [REDACTED]"


def test_init_einval_is_not_retried(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(tmp_path / "repo", features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        return CommandResult(1, stderr="create repository: invalid argument\n")

    with pytest.raises(BackupFailed) as exc:
        restic_backup.init_repo(get_paths(), runner=runner)
    assert exc.value.reason == "einval"
    assert len(calls) == 1


def test_restore_selects_host_and_omg_tag(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if "snapshots" in argv:
            return CommandResult(0, stdout='[{"id":"abc","short_id":"abc"}]\n')
        if "restore" in argv:
            assert argv[argv.index("--host") + 1] == "omg-box"
            assert argv[argv.index("--tag") + 1] == "omg"
            return CommandResult(1, stderr="stop before writing\n")
        return CommandResult(0, stdout="")

    code = restic_backup_recover().run_recover(check=True, runner=runner, hostname="thisbox",
                                              pid_alive_fn=lambda pid: False)
    assert code != 0
    assert any("restore" in argv for argv in calls)


def test_recover_script_refuses_a_missing_password(monkeypatch):
    monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
    import subprocess
    script = Path(__file__).resolve().parents[2] / "scripts" / "recover.sh"
    proc = subprocess.run([str(script)], capture_output=True, text=True, timeout=20, check=False, env=os.environ.copy())
    assert proc.returncode == 2
    assert "OMG_RESTIC_PASSWORD is not set" in proc.stderr
    assert PASSWORD not in proc.stderr


def _heartbeat(paths, visible: str):
    directory = paths.state_dir / "watchdog"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "heartbeat.json").write_text(json.dumps({
        "unix": NOW, "mode": "on", "interval_seconds": 60, "steps": {}, "restic_password": visible}))


def test_watchdog_keeps_the_password_and_doctor_reads_the_heartbeat(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "off"})
    engine = Engine()
    try:
        beat = watchdog.tick(engine, now=NOW)
    finally:
        engine.close()
    assert beat["restic_password"] == "set"
    text = (get_paths().state_dir / "watchdog" / "heartbeat.json").read_text()
    assert PASSWORD not in text
    seen = {}
    real_popen = subprocess.Popen

    def popen(args, **kwargs):
        seen["env"] = kwargs.get("env")

        class Proc:
            pid = 424242
            def poll(self):
                return None
        return Proc()

    calls = {"n": 0}

    def fake_status(*_a, **_k):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"alive": False, "pid": None, "heartbeat": None}
        return {"alive": True, "pid": 424242, "heartbeat": {"unix": NOW}}

    monkeypatch.setattr(watchdog, "status", fake_status)
    monkeypatch.setattr(subprocess, "Popen", popen)
    watchdog.start()
    assert seen["env"]["OMG_RESTIC_PASSWORD"] == PASSWORD
    monkeypatch.setattr(subprocess, "Popen", real_popen)

    _policy(repo, features={"backup": "on"})
    _heartbeat(get_paths(), "unset")
    (get_paths().state_dir / "backup").mkdir(parents=True, exist_ok=True)
    (get_paths().state_dir / "backup" / "status.json").write_text(json.dumps({"pack_size": 4}))
    report = {item["check"]: item for item in doctor_report(get_paths(), runner=_quiet_runner())}
    assert report["backup_password"]["ok"] is False
    assert report["backup_password"]["detail"] == "watchdog password unset"
    assert PASSWORD not in json.dumps(report)
    fresh = Engine()
    try:
        fresh.conn.execute(
            "INSERT INTO events(ts,job_id,task_id,kind,actor,correlation_id,data_json) VALUES (?,?,?,?,?,?,?)",
            (db.utcnow(), None, None, "backup_failed", "backup", None, '{"reason":"restic"}'))
    finally:
        fresh.close()
    _heartbeat(get_paths(), "set")
    report = {item["check"]: item for item in doctor_report(get_paths(), runner=_quiet_runner())}
    assert report["backup_failures"]["ok"] is False
    assert report["backup_password"]["ok"] is True


def test_second_backup_skips_when_the_operation_lock_is_held(omg_home, tmp_path, monkeypatch):
    import fcntl
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(tmp_path / "repo", features={"backup": "on"})
    engine = Engine()
    directory = engine.paths.state_dir / "backup"
    directory.mkdir(parents=True)
    fd = os.open(directory / "operation.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        calls = []

        def runner(argv, env, timeout):
            calls.append(argv)
            return CommandResult(0, stdout="saved\n")

        result = restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
        kinds = [row["kind"] for row in engine.conn.execute("SELECT kind FROM events")]
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        engine.close()
    assert result["reason"] == "locked" and calls == []
    assert "backup_locked" in kinds


def test_restic_is_not_called_without_a_staged_database(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(tmp_path / "repo", features={"backup": "on"})
    engine = Engine()
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        return CommandResult(0)

    def empty_stage(conn, paths, root):
        tree = root / "snapshot"
        (tree / "state").mkdir(parents=True)
        return {"tree": tree, "generation": 0, "tail_sha256": "ab", "schema": 7, "db_name": "omg.sqlite3"}

    monkeypatch.setattr(restic_backup, "stage_snapshot", empty_stage)
    try:
        with pytest.raises(restic_backup.IntegrityError_):
            restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=runner)
    finally:
        engine.close()
    assert calls == []


def test_prune_efbig_waits_even_when_the_daily_prune_is_due(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"}, backup_min_interval_seconds=600,
            backup_prune_interval_seconds=86400)
    engine = Engine()
    restic_backup.update_status(
        engine.paths, last_backup_unix=NOW, last_generation=0,
        last_prune_unix=NOW - 86401, last_prune_attempt_unix=NOW - 60,
        last_prune_failure_reason="efbig")
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        return CommandResult(0, stdout="[]\n")

    try:
        restic_backup.scheduled(engine.conn, engine.paths, now=NOW, runner=runner)
    finally:
        engine.close()
    assert not any("forget" in argv for argv in calls)


def test_einval_kills_restic_without_waiting_for_the_timeout(tmp_path):
    import sys
    script = tmp_path / "hang.py"
    script.write_text("import sys, time\nsys.stderr.write('rename: invalid argument\\n')\n"
                      "sys.stderr.flush()\ntime.sleep(30)\n")
    started = time.monotonic()
    result = restic_backup._stream([sys.executable, str(script)], os.environ.copy(), 20)
    assert time.monotonic() - started < 4
    assert result.einval is True


def test_staging_refuses_a_symlink_and_is_private(omg_home, tmp_path, monkeypatch):
    paths = get_paths()
    root = restic_backup.staging_root(paths)
    if root.exists() or root.is_symlink():
        if root.is_symlink() or root.is_file():
            root.unlink()
        else:
            import shutil
            shutil.rmtree(root)
    other = tmp_path / "elsewhere"
    other.mkdir()
    root.symlink_to(other)
    with pytest.raises(restic_backup.IntegrityError_):
        restic_backup.prepare_staging(paths)
    root.unlink()
    made = restic_backup.prepare_staging(paths)
    assert stat.S_IMODE(made.stat().st_mode) == 0o700
    monkeypatch.setattr(os, "getuid", lambda: made.stat().st_uid + 1)
    with pytest.raises(restic_backup.IntegrityError_):
        restic_backup.prepare_staging(paths)
    import shutil
    shutil.rmtree(made)


def test_recover_accepts_a_password_shorter_than_12_characters(omg_home, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "short-pw")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if "snapshots" in argv:
            return CommandResult(0, stdout="[]\n")
        return CommandResult(0, stdout="")

    code = restic_backup_recover().run_recover(runner=runner, hostname="thisbox", pid_alive_fn=lambda pid: False)
    err = capsys.readouterr().err
    assert code == 10
    assert "internal error" not in err
    assert "password_short" not in err
    assert any("snapshots" in argv for argv in calls)
    with pytest.raises(BackupFailed) as exc:
        restic_backup.init_repo(get_paths(), runner=runner)
    assert exc.value.reason == "password_short"


def test_doctor_fails_a_stale_heartbeat_and_an_old_backup(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"}, backup_max_age_seconds=1000,
            watchdog_interval_seconds=60, watchdog_stale_intervals=3)
    paths = get_paths()
    directory = paths.state_dir / "watchdog"
    directory.mkdir(parents=True)
    (directory / "heartbeat.json").write_text(json.dumps({
        "unix": NOW - 181, "mode": "on", "interval_seconds": 60, "restic_password": "set"}))
    restic_backup.update_status(paths, last_backup_unix=NOW - 1001, pack_size=4)
    stale = {item["check"]: item for item in doctor_report(paths, now=NOW, runner=_quiet_runner())}
    assert stale["backup_password"]["ok"] is False
    assert "stale" in stale["backup_password"]["detail"]
    assert stale["backup_age"]["ok"] is False
    assert PASSWORD not in json.dumps(stale)
    (directory / "heartbeat.json").write_text(json.dumps({
        "unix": NOW, "mode": "on", "interval_seconds": 60, "restic_password": "set"}))
    restic_backup.update_status(paths, last_backup_unix=NOW - 10, pack_size=4)
    fresh = {item["check"]: item for item in doctor_report(paths, now=NOW, runner=_quiet_runner())}
    assert fresh["backup_password"]["ok"] is True
    assert fresh["backup_age"]["ok"] is True


def test_watchdog_records_integrity_and_password_failures(omg_home, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
    engine = Engine()
    try:
        beat = watchdog.tick(engine, now=NOW)
        failed = _events(engine.conn)
    finally:
        engine.close()
    assert beat["steps"]["backup"]["ok"] is False
    assert failed[-1]["kind"] == "backup_failed"
    assert json.loads(failed[-1]["data_json"])["reason"] == "password_unset"
    _heartbeat(get_paths(), "set")
    (get_paths().state_dir / "backup").mkdir(parents=True, exist_ok=True)
    (get_paths().state_dir / "backup" / "status.json").write_text(json.dumps({"pack_size": 4, "last_backup_unix": NOW}))
    report = {item["check"]: item for item in doctor_report(get_paths(), now=NOW, runner=_quiet_runner())}
    assert report["backup_failures"]["ok"] is False

    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "short-pw")
    engine = Engine()
    try:
        watchdog.tick(engine, now=NOW)
        short = _events(engine.conn)
    finally:
        engine.close()
    assert json.loads(short[-1]["data_json"])["reason"] == "password_short"

    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)

    def empty_stage(conn, paths, root):
        tree = root / "snapshot"
        (tree / "state").mkdir(parents=True)
        return {"tree": tree, "generation": 0, "tail_sha256": "ab", "schema": 7, "db_name": "omg.sqlite3"}

    monkeypatch.setattr(restic_backup, "stage_snapshot", empty_stage)
    engine = Engine()
    try:
        with pytest.raises(restic_backup.IntegrityError_):
            restic_backup.run_backup(engine.conn, engine.paths, force=True, now=NOW, runner=_quiet_runner())
        broken = _events(engine.conn)
    finally:
        engine.close()
    assert json.loads(broken[-1]["data_json"])["reason"] == "integrity"


def test_recover_exits_16_when_the_operation_lock_is_held(omg_home, tmp_path, monkeypatch):
    import fcntl
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    engine = Engine()
    directory = engine.paths.state_dir / "backup"
    directory.mkdir(parents=True)
    fd = os.open(directory / "operation.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        return CommandResult(0, stdout="[]\n")

    try:
        before = engine.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        code = restic_backup_recover().run_recover(runner=runner, hostname="thisbox",
                                                   pid_alive_fn=lambda pid: False)
        after = engine.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        kinds = [row["kind"] for row in engine.conn.execute("SELECT kind FROM events")]
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        engine.close()
    assert code == 16
    assert calls == []
    assert after == before
    assert "backup_locked" not in kinds


def test_recover_opens_a_database_sqlite_cannot_read(omg_home, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    engine = Engine()
    path = engine.paths.db_path
    engine.close()
    path.write_bytes(b"SQLite format 3\x00" + b"\x00" * 128)
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        if "snapshots" in argv:
            return CommandResult(0, stdout="[]\n")
        return CommandResult(0, stdout="")

    code = restic_backup_recover().run_recover(runner=runner, hostname="thisbox", pid_alive_fn=lambda pid: False)
    err = capsys.readouterr().err
    assert code == 10
    assert "internal error" not in err
    assert any("snapshots" in argv for argv in calls)


def test_contended_check_does_not_make_a_later_restore_diverge(omg_home, tmp_path, monkeypatch):
    import fcntl
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    engine = Engine()
    _add_event(engine.conn, data="local")
    older = tmp_path / "older.sqlite3"
    db.backup(engine.conn, older)
    _add_event(engine.conn, data="remote")
    newer = tmp_path / "newer.sqlite3"
    db.backup(engine.conn, newer)
    paths = engine.paths
    engine.close()
    _checkpoint(older)
    paths.db_path.write_bytes(older.read_bytes())
    for extra in ("-wal", "-shm"):
        sidecar = Path(str(paths.db_path) + extra)
        if sidecar.exists():
            sidecar.unlink()
    directory = paths.state_dir / "backup"
    directory.mkdir(parents=True, exist_ok=True)
    fd = os.open(directory / "operation.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        held = restic_backup_recover().run_recover(check=True, runner=_quiet_runner(), hostname="thisbox",
                                                   pid_alive_fn=lambda pid: False)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    assert held == 16
    opened = db.connect(paths.db_path)
    try:
        kinds = [row["kind"] for row in opened.execute("SELECT kind FROM events")]
    finally:
        opened.close()
    assert "backup_locked" not in kinds

    def runner(argv, env, timeout):
        if "restore" in argv:
            target = Path(argv[argv.index("--target") + 1])
            tree = _snapshot_tree(tmp_path / "snap", newer)
            for item in tree.rglob("*"):
                dest = target / item.relative_to(tree)
                if item.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(item.read_bytes())
            return CommandResult(0)
        if "snapshots" in argv:
            return CommandResult(0, stdout='[{"id":"abc","short_id":"abc"}]\n')
        return CommandResult(0, stdout="")

    code = restic_backup_recover().run_recover(check=True, runner=runner, hostname="thisbox",
                                              pid_alive_fn=lambda pid: False)
    assert code == 14


def test_one_character_password_is_not_treated_as_an_argument(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "a")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(list(argv))
        if "snapshots" in argv:
            return CommandResult(0, stdout="[]\n")
        return CommandResult(0, stdout="")

    code = restic_backup_recover().run_recover(runner=runner, hostname="thisbox", pid_alive_fn=lambda pid: False)
    assert code == 10
    assert calls
    with pytest.raises(BackupFailed) as exc:
        restic_backup._execute(["restic", "--repo", str(repo), "--pack-size", "4", "leak-this-password"],
                               {}, 1, None, "leak-this-password")
    assert exc.value.reason == "password_in_argv"


def test_cache_password_is_not_an_argument_and_a_built_value_exits_17(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "cache")
    repo = tmp_path / "cache-repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    calls = []

    def runner(argv, env, timeout):
        calls.append(list(argv))
        if "snapshots" in argv:
            return CommandResult(0, stdout="[]\n")
        return CommandResult(0, stdout="")

    code = restic_backup_recover().run_recover(runner=runner, hostname="thisbox", pid_alive_fn=lambda pid: False)
    assert code == 10
    assert any("snapshots" in argv for argv in calls)
    home = str(get_paths().root)
    cache = str(get_paths().state_dir / "restic-cache")
    with pytest.raises(BackupFailed) as exc:
        restic_backup._execute(
            ["restic", "--repo", str(repo), "--cache-dir", cache, "--tag", "made-from-cache"],
            {}, 1, None, "cache", allowed={str(repo), cache, home})
    assert exc.value.reason == "password_in_argv"
    assert exc.value.exit_code == restic_backup.EXIT_ARGV
    assert exc.value.exit_code != 12


def test_backup_run_without_a_repo_does_not_create_the_operation_lock(omg_home, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(None, features={"backup": "on"})
    engine = Engine()
    try:
        with pytest.raises(BackupFailed) as exc:
            restic_backup.run_backup(engine.conn, engine.paths, force=True)
        assert exc.value.reason == "repo_unset"
    finally:
        engine.close()
    assert not (get_paths().state_dir / "backup" / "operation.lock").exists()


def test_backup_off_does_not_create_the_operation_lock(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    _policy(None, features={"backup": "off"})
    engine = Engine()
    try:
        watchdog.tick(engine, now=NOW)
        doctor_report(get_paths(), now=NOW, runner=_quiet_runner())
    finally:
        engine.close()
    assert not (get_paths().state_dir / "backup" / "operation.lock").exists()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "off"})
    code = restic_backup_recover().run_recover(check=True, runner=_quiet_runner(), hostname="thisbox",
                                              pid_alive_fn=lambda pid: False)
    assert code != 0
    home = get_paths().state_dir
    assert not (home / "backup" / "operation.lock").exists()
    assert not (home / "restic-cache").exists()


def test_password_unset_is_recorded_once_per_hour(omg_home, tmp_path, monkeypatch):
    monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    engine = Engine()
    try:
        watchdog.tick(engine, now=NOW)
        watchdog.tick(engine, now=NOW + 60)
        once = [row for row in _events(engine.conn) if json.loads(row["data_json"]).get("reason") == "password_unset"]
        _heartbeat(get_paths(), "unset")
        (get_paths().state_dir / "backup").mkdir(parents=True, exist_ok=True)
        report = {item["check"]: item for item in doctor_report(get_paths(), now=NOW + 60, runner=_quiet_runner())}
        watchdog.tick(engine, now=NOW + 3600)
        later = [row for row in _events(engine.conn) if json.loads(row["data_json"]).get("reason") == "password_unset"]
    finally:
        engine.close()
    assert len(once) == 1
    assert report["backup_failures"]["ok"] is False
    assert len(later) == 2


def test_restored_database_is_mode_0600(omg_home, tmp_path):
    from oh_my_grok.recover import recover_from_tree
    engine = Engine()
    try:
        _add_event(engine.conn, data="kept")
        snap = tmp_path / "snap.sqlite3"
        db.backup(engine.conn, snap)
        paths = engine.paths
    finally:
        engine.close()
    paths.db_path.write_bytes(b"not a database")
    previous = os.umask(0o022)
    try:
        assert recover_from_tree(paths, _snapshot_tree(tmp_path / "tree", snap), check=False) == 0
        assert stat.S_IMODE(paths.db_path.stat().st_mode) == 0o600
    finally:
        os.umask(previous)


def test_staging_cleanup_failure_does_not_abort_the_tick(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})

    def boom(_paths):
        raise RuntimeError("reap broke")

    monkeypatch.setattr(restic_backup, "reap_stale_staging", boom)
    engine = Engine()
    try:
        beat = watchdog.tick(engine, now=NOW)
    finally:
        engine.close()
    assert beat["steps"]["staging"]["ok"] is False
    assert "backup" in beat["steps"]
    assert beat["restic_password"] == "set"


def test_lock_id_containing_the_password_exits_17(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "qqqq")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})

    def runner(argv, env, timeout):
        if "list" in argv and "locks" in argv:
            return CommandResult(0, stdout="aaqqqqzz\n")
        return CommandResult(0, stdout="{}")

    code = restic_backup_recover().run_recover(runner=runner, hostname="thisbox", pid_alive_fn=lambda pid: False)
    assert code == restic_backup.EXIT_ARGV


def test_wait_for_lock_password_in_argv_exits_17(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "qqqq")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    lists = {"n": 0}

    def runner(argv, env, timeout):
        if "list" in argv and "locks" in argv:
            lists["n"] += 1
            if lists["n"] == 1:
                return CommandResult(0, stdout="lockplain\n")
            return CommandResult(0, stdout="zzqqqqzz\n")
        if "cat" in argv:
            body = {"time": _stamp(NOW), "hostname": "otherhost", "pid": 1, "exclusive": True}
            return CommandResult(0, stdout=json.dumps(body))
        if "snapshots" in argv:
            return CommandResult(0, stdout="[]\n")
        return CommandResult(0, stdout="")

    code = restic_backup_recover().run_recover(runner=runner, now=NOW, hostname="thisbox",
                                              pid_alive_fn=lambda pid: True)
    assert code == restic_backup.EXIT_ARGV
    assert lists["n"] == 2


def test_wrong_restic_password_exits_13(omg_home, tmp_path, monkeypatch):
    restic = Path(__file__).resolve().parents[2] / "tools" / "restic"
    if not restic.is_file():
        pytest.skip("restic 0.19.1 is not installed")
    monkeypatch.setenv("OMG_RESTIC_BIN", str(restic))
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    _policy(repo, features={"backup": "on"}, backup_timeout_seconds=60)
    engine = Engine()
    try:
        restic_backup.init_repo(engine.paths)
    finally:
        engine.close()
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "wrong-password-value")
    code = restic_backup_recover().run_recover(hostname="thisbox", pid_alive_fn=lambda pid: False)
    assert code == restic_backup.EXIT_PASSWORD


def _home_files(root: Path) -> dict[str, bytes]:
    found = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            found[rel] = b"symlink:" + os.readlink(path).encode()
        elif path.is_file():
            found[rel] = path.read_bytes()
        else:
            found[rel] = b"dir"
    return found


def test_concurrent_check_keeps_a_live_restore_staging_dir(omg_home):
    """A real restore's staging directory must survive a concurrent --check sweep."""
    from oh_my_grok import recover

    staging = recover._make_check_temp("omg-restore-")
    old = time.time() - 7200
    os.utime(staging, (old, old))
    try:
        recover.sweep_stale_check_temps()
        assert staging.is_dir()
    finally:
        import shutil
        shutil.rmtree(staging, ignore_errors=True)
        if staging in recover._CHECK_TEMPS:
            recover._CHECK_TEMPS.remove(staging)


def test_check_sweeps_tmp_copies_left_by_a_dead_owner(omg_home, tmp_path, monkeypatch):
    """A SIGKILL cannot run cleanup, so the next --check removes that owner's temp dirs."""
    from oh_my_grok import recover

    dead = tmp_path / "dead-owner"
    # PID 2**22 is above pid_max on this host only if pid_max is smaller; use a guaranteed-dead pid.
    stale = Path("/tmp") / "omg-check-db-999999991-1-stale"
    if stale.exists():
        import shutil
        shutil.rmtree(stale)
    stale.mkdir()
    (stale / "marker").write_text("left by kill\n")
    reused = Path("/tmp") / f"omg-check-db-{os.getpid()}-1-reused"
    if reused.exists():
        import shutil
        shutil.rmtree(reused)
    reused.mkdir()
    huge = Path("/tmp") / ("omg-check-db-" + ("9" * 40) + "-1-huge")
    if huge.exists():
        import shutil
        shutil.rmtree(huge)
    huge.mkdir()
    os.utime(huge, (time.time() - 7200, time.time() - 7200))
    active_restore = Path("/tmp") / "omg-restore-active-legacy"
    if active_restore.exists():
        import shutil
        shutil.rmtree(active_restore)
    active_restore.mkdir()
    os.utime(active_restore, (time.time() - 7200, time.time() - 7200))
    legacy = Path("/tmp") / "omg-check-db-legacy"
    if legacy.exists():
        import shutil
        shutil.rmtree(legacy)
    legacy.mkdir()
    os.utime(legacy, (time.time() - 7200, time.time() - 7200))
    recover.sweep_stale_check_temps()
    assert not stale.exists()
    assert not reused.exists()
    assert not huge.exists()
    assert not legacy.exists()
    assert active_restore.is_dir()
    import shutil
    shutil.rmtree(active_restore, ignore_errors=True)
    start = recover._pid_starttime(os.getpid())
    live = Path("/tmp") / f"omg-check-db-{os.getpid()}-{start}-live"
    live.mkdir()
    try:
        recover.sweep_stale_check_temps()
        assert live.is_dir()
    finally:
        import shutil
        shutil.rmtree(live, ignore_errors=True)
    del dead


def test_check_sigterm_removes_tmp_copies(omg_home, tmp_path, monkeypatch):
    """SIGTERM during recover --check must not leave omg temp directories in /tmp."""
    import signal
    import subprocess
    import sys

    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "off"})
    engine = Engine()
    engine.close()
    hang = tmp_path / "hang-restic"
    hang.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n")
    hang.chmod(0o755)
    env = os.environ.copy()
    env["OMG_RESTIC_BIN"] = str(hang)
    env["OMG_RESTIC_PASSWORD"] = PASSWORD
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2])
    before = set(Path("/tmp").glob("omg-check-db-*")) | set(Path("/tmp").glob("omg-restore-*")) | set(
        Path("/tmp").glob("omg-restic-cache-*"))
    proc = subprocess.Popen(
        [sys.executable, "-m", "oh_my_grok.recover", "--check"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 10
    created = set()
    while time.time() < deadline:
        created = (set(Path("/tmp").glob("omg-check-db-*")) | set(Path("/tmp").glob("omg-restore-*"))
                   | set(Path("/tmp").glob("omg-restic-cache-*"))) - before
        if created:
            break
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    assert created, "recover --check did not create a /tmp copy before SIGTERM"
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=10)
    leftover = (set(Path("/tmp").glob("omg-check-db-*")) | set(Path("/tmp").glob("omg-restore-*"))
                | set(Path("/tmp").glob("omg-restic-cache-*"))) - before
    assert leftover == set(), leftover


def test_check_does_not_create_sqlite_sidecars(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "off"})
    engine = Engine()
    _add_event(engine.conn, data="kept")
    snap = tmp_path / "snap.sqlite3"
    db.backup(engine.conn, snap)
    paths = engine.paths
    engine.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    engine.close()
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(paths.db_path) + suffix)
        if sidecar.exists():
            sidecar.unlink()

    def runner(argv, env, timeout):
        if "restore" in argv:
            target = Path(argv[argv.index("--target") + 1])
            tree = _snapshot_tree(tmp_path / "built", snap)
            for item in tree.rglob("*"):
                dest = target / item.relative_to(tree)
                if item.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                elif not item.is_symlink():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(item.read_bytes())
            return CommandResult(0)
        if "snapshots" in argv:
            return CommandResult(0, stdout='[{"id":"abc","short_id":"abc"}]\n')
        return CommandResult(0, stdout="")

    before = _home_files(paths.root)
    code = restic_backup_recover().run_recover(check=True, runner=runner, hostname="thisbox",
                                              pid_alive_fn=lambda pid: False)
    after = _home_files(paths.root)
    assert code == 0
    assert after == before


def test_password_state_change_is_recorded_within_the_hour(omg_home, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    engine = Engine()

    def reasons():
        return [json.loads(row["data_json"])["reason"] for row in _events(engine.conn)]

    try:
        monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
        watchdog.tick(engine, now=NOW)
        monkeypatch.setenv("OMG_RESTIC_PASSWORD", "short-pw")
        watchdog.tick(engine, now=NOW + 60)
        monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
        watchdog.tick(engine, now=NOW + 120)
        changed = reasons()
        watchdog.tick(engine, now=NOW + 180)
        held = reasons()
    finally:
        engine.close()
    assert changed == ["password_unset", "password_short", "password_unset"]
    assert held == changed


def test_staging_reap_failure_is_its_own_doctor_row(omg_home, tmp_path, monkeypatch):
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", PASSWORD)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config").write_text("{}\n")
    _policy(repo, features={"backup": "on"})
    _heartbeat(get_paths(), "set")
    restic_backup.update_status(get_paths(), last_backup_unix=NOW, pack_size=4)

    def boom(_paths):
        raise RuntimeError("reap broke")

    monkeypatch.setattr(restic_backup, "reap_stale_staging", boom)
    report = doctor_report(get_paths(), now=NOW, runner=_quiet_runner())
    rows = {item["check"]: item for item in report}
    assert rows["backup_staging"]["ok"] is False
    assert "reap broke" in rows["backup_staging"]["detail"]
    assert rows["backup_repo"]["ok"] is True
    assert rows["backup_age"]["ok"] is True


def _secret_staging(paths: Paths) -> Path:
    root = restic_backup.staging_root(paths)
    if root.is_symlink():
        root.unlink()
    elif root.exists():
        import shutil
        shutil.rmtree(root)
    nested = root / "snapshot" / "state" / "secrets"
    nested.mkdir(parents=True, mode=0o700)
    (nested / "hooks.json").write_bytes(HOOKS)
    os.chmod(root, 0o700)
    return root


def test_staging_cleanup_holds_the_operation_lock(omg_home, tmp_path, monkeypatch):
    """Cleanup must not delete staging unless it holds the operation lock."""
    import fcntl
    monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
    _policy(None, features={"backup": "on"})
    paths = get_paths()
    root = _secret_staging(paths)
    lock_path = paths.state_dir / "backup" / "operation.lock"
    assert not lock_path.exists()
    assert restic_backup.reap_stale_staging(paths) is True
    assert not root.exists()
    assert lock_path.exists()
    root = _secret_staging(paths)
    fd = os.open(lock_path, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert restic_backup.reap_stale_staging(paths) is False
        assert root.is_dir()
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        import shutil
        shutil.rmtree(root, ignore_errors=True)


def test_stale_private_staging_is_removed_and_a_locked_one_is_kept(omg_home, tmp_path, monkeypatch):
    import fcntl
    monkeypatch.delenv("OMG_RESTIC_PASSWORD", raising=False)
    _policy(None, features={"backup": "on"})
    paths = get_paths()
    root = _secret_staging(paths)
    engine = Engine()
    try:
        watchdog.tick(engine, now=NOW)
    finally:
        engine.close()
    assert not root.exists()
    assert HOOKS not in b"".join(path.read_bytes() for path in Path("/tmp").glob("omg-backup-staging-*/*")
                                 if path.is_file())

    root = _secret_staging(paths)
    os.chmod(root, 0o755)
    engine = Engine()
    try:
        watchdog.tick(engine, now=NOW)
    finally:
        engine.close()
    assert root.is_dir()
    assert (root / "snapshot" / "state" / "secrets" / "hooks.json").read_bytes() == HOOKS
    import shutil
    shutil.rmtree(root)

    root = _secret_staging(paths)
    directory = paths.state_dir / "backup"
    directory.mkdir(parents=True, exist_ok=True)
    fd = os.open(directory / "operation.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        doctor_report(paths, now=NOW, runner=_quiet_runner())
        assert root.is_dir()
        assert (root / "snapshot" / "state" / "secrets" / "hooks.json").is_file()
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        import shutil
        shutil.rmtree(root, ignore_errors=True)
