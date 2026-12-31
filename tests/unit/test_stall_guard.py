"""Stall-guard criteria, dedupe, shadow, and reconcile cadence inside the watchdog tick."""
import json
import os
import uuid
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from oh_my_grok import db, stall_guard, watchdog
from oh_my_grok.engine import Engine
from oh_my_grok.hooks import load_hooks, set_hook
from oh_my_grok.paths import get_paths
from oh_my_grok.transport import HttpResult

NOW = 1_800_000_000.0
HOOK_URL = "https://guard-secret.invalid/hephaestus/ZZguardPATH"
HOOK_KEY = "hk_GUARD_SUPERSECRET_0123456789"


def _policy(feats, **extra):
    path = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(path.read_text())
    data["features"] = feats
    data.update(extra)
    path.write_text(json.dumps(data))


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _job(conn, phase="running"):
    jid = str(uuid.uuid4())
    now = db.utcnow()
    conn.execute(
        "INSERT INTO jobs(id,idempotency_key,goal,mode,requirements_json,requirements_hash,phase,"
        "version,policies_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,1,'{}',?,?)",
        (jid, "k-" + jid, "goal", "fixture", '{"goal":"g"}', "h" * 64, phase, now, now))
    return jid


def _task(conn, job_id, *, role="hephaestus", kind="integrate", status="awaiting_resume"):
    tid = str(uuid.uuid4())
    now = _iso(NOW)
    conn.execute(
        "INSERT INTO tasks(id,job_id,kind,role,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
        (tid, job_id, kind, role, status, now, now))
    return tid


def _touch(conn, task_id, ts, **fields):
    cols, args = ["updated_at=?"], [_iso(ts)]
    for key, value in fields.items():
        cols.append(f"{key}=?")
        args.append(value)
    args.append(task_id)
    conn.execute(f"UPDATE tasks SET {', '.join(cols)} WHERE id=?", args)


def _dispatch(conn, job_id, task_id, role, *, status="accepted", when=NOW):
    did = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO dispatch_outbox(id,job_id,task_id,attempt,role,channel,idempotency_key,status,"
        "next_attempt_at,created_at,updated_at) VALUES (?,?,?,?,?,'local',?,?,?,?,?)",
        (did, job_id, task_id, 1, role, "idem-" + did, status, when, _iso(when), _iso(when)))
    conn.execute("UPDATE tasks SET current_dispatch_id=? WHERE id=?", (did, task_id))
    return did


class Transport:
    def __init__(self, result=None):
        self.n = 0
        self.bodies = []
        self.result = result if result is not None else HttpResult(200, None, None)

    def __call__(self, url, key, body, ct, rt):
        self.n += 1
        self.bodies.append(dict(body))
        return self.result


def _rows(conn, kind="stall_guard"):
    return [json.loads(row["data_json"]) for row in conn.execute(
        "SELECT data_json FROM events WHERE kind=? ORDER BY id", (kind,))]


def _blob(engine) -> str:
    paths = get_paths()
    parts = [watchdog.heartbeat_path(paths).read_text()]
    log_path = paths.logs_dir / "watchdog.log"
    if log_path.exists():
        parts.append(log_path.read_text())
    parts.extend((row["data_json"] or "") for row in engine._all("SELECT data_json FROM events"))
    return "\n".join(parts)


def test_each_criterion_alerts_once_until_the_state_changes(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        fresh = _task(engine.conn, _job(engine.conn))
        _dispatch(engine.conn, engine._one("SELECT job_id FROM tasks WHERE id=?", (fresh,))["job_id"], fresh,
                  "hephaestus", when=NOW)
        _touch(engine.conn, fresh, NOW)
        watchdog.tick(engine, now=NOW)
        watchdog.tick(engine, now=NOW + 1)
        assert transport.n == 1
        assert transport.bodies[0]["alert"] == "awaiting_resume"
        assert transport.bodies[0]["task_id"] == fresh
        _touch(engine.conn, fresh, NOW + 2, status="working")
        watchdog.tick(engine, now=NOW + 2)
        assert transport.n == 1
        _touch(engine.conn, fresh, NOW + 3, status="awaiting_resume")
        watchdog.tick(engine, now=NOW + 3)
        assert transport.n == 2

        stale = _task(engine.conn, _job(engine.conn), role="executor", kind="implement", status="queued")
        _touch(engine.conn, stale, NOW + 3 - 899)
        before = transport.n
        watchdog.tick(engine, now=NOW + 3)
        assert transport.n == before
        _touch(engine.conn, stale, NOW + 4 - 900)
        watchdog.tick(engine, now=NOW + 4)
        assert transport.n == before + 1
        assert transport.bodies[-1]["alert"] == "stale_task"
        watchdog.tick(engine, now=NOW + 5)
        assert transport.n == before + 1

        done = _job(engine.conn, phase="done")
        hidden = _task(engine.conn, done, role="executor", kind="implement", status="queued")
        _touch(engine.conn, hidden, NOW - 5000)
        watchdog.tick(engine, now=NOW + 6)
        assert transport.n == before + 1

        parked = _task(engine.conn, _job(engine.conn), role="executor", kind="implement", status="queued")
        _touch(engine.conn, parked, NOW + 7)
        job_id = engine._one("SELECT job_id FROM tasks WHERE id=?", (parked,))["job_id"]
        did = _dispatch(engine.conn, job_id, parked, "executor", status="pending", when=NOW + 7 - 100)
        engine.conn.execute("UPDATE dispatch_outbox SET updated_at=? WHERE id=?", (_iso(NOW + 7 - 100), did))
        watchdog.tick(engine, now=NOW + 7)
        assert transport.n == before + 1
        engine.conn.execute("UPDATE dispatch_outbox SET updated_at=? WHERE id=?", (_iso(NOW + 8 - 900), did))
        watchdog.tick(engine, now=NOW + 8)
        assert transport.n == before + 2
        assert transport.bodies[-1]["alert"] == "stale_dispatch"
        assert transport.bodies[-1]["dispatch_id"] == did

        logs = get_paths().logs_dir
        logs.mkdir(parents=True, exist_ok=True)
        harness = logs / "live-fixture.log"
        harness.write_text('live fixture {"result": "TIMEOUT"}\n')
        os.utime(harness, (NOW + 9, NOW + 9))
        watchdog.tick(engine, now=NOW + 9)
        assert transport.n == before + 3
        assert transport.bodies[-1]["alert"] == "live_fixture_timeout"
        assert transport.bodies[-1]["log"] == "live-fixture.log"
        watchdog.tick(engine, now=NOW + 10)
        assert transport.n == before + 3

        passed = logs / "live-fixture-ok.log"
        passed.write_text("live fixture TIMEOUT then\nPASSED\n")
        os.utime(passed, (NOW + 11, NOW + 11))
        unrelated = logs / "notes.txt"
        unrelated.write_text("TIMEOUT\n")
        os.utime(unrelated, (NOW + 11, NOW + 11))
        old = logs / "live-old.log"
        old.write_text("live fixture TIMEOUT\n")
        os.utime(old, (NOW + 11 - 86401, NOW + 11 - 86401))
        watchdog.tick(engine, now=NOW + 11)
        assert transport.n == before + 3

        for needle in (HOOK_URL, HOOK_KEY, "guard-secret.invalid", "ZZguardPATH", "Authorization", "Bearer"):
            assert needle not in _blob(engine)
    finally:
        engine.close()


def test_shadow_records_and_does_not_post(omg_home, monkeypatch):
    _policy({"watchdog": "shadow"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    reads = {"n": 0}
    real = load_hooks

    def counting(paths):
        reads["n"] += 1
        return real(paths)

    monkeypatch.setattr("oh_my_grok.hooks.load_hooks", counting)
    try:
        _task(engine.conn, _job(engine.conn))
        # scan itself must not open the hook file
        reads["n"] = 0
        stall_guard.scan(engine, now=NOW)
        assert reads["n"] == 0
        out = watchdog.tick(engine, now=NOW)
        assert transport.n == 0
        assert out["steps"]["stall_guard"]["shadow"] >= 1
        assert out["steps"]["stall_guard"]["sent"] == 0
        rows = _rows(engine.conn)
        assert rows and rows[0]["shadow"] is True and rows[0]["sent"] is False
        assert HOOK_URL not in _blob(engine)
    finally:
        engine.close()


def test_reconcile_anomaly_is_deduped_and_shadow_does_not_send(omg_home):
    _policy({"watchdog": "on"}, reconcile_interval_seconds=1)
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    report = {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0, "dispatch": {"failed": 0}}

    def reconcile(job_id=None, flush=True):
        del job_id, flush
        return dict(report)

    engine.reconcile = reconcile
    try:
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
        report["expired_leases"] = 1
        watchdog.tick(engine, now=NOW + 1)
        watchdog.tick(engine, now=NOW + 2)
        assert transport.n == 1
        assert transport.bodies[0]["alert"] == "reconcile"
        assert transport.bodies[0]["anomaly"]["expired_leases"] == 1
        report["expired_leases"] = 2
        report["uncertain_sends"] = 1
        watchdog.tick(engine, now=NOW + 3)
        assert transport.n == 2
        _policy({"watchdog": "shadow"}, reconcile_interval_seconds=1)
        report["rewakes"] = 4
        watchdog.tick(engine, now=NOW + 4)
        assert transport.n == 2
        assert any(row["criterion"] == "reconcile" and row["shadow"] is True for row in _rows(engine.conn))
    finally:
        engine.close()


def test_reconcile_runs_on_its_fifteen_minute_cadence(omg_home):
    _policy({"watchdog": "on"})
    engine = Engine()
    calls = {"n": 0}

    def reconcile(job_id=None, flush=True):
        del job_id, flush
        calls["n"] += 1
        return {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}

    engine.reconcile = reconcile
    try:
        first = watchdog.tick(engine, now=NOW)
        watchdog.tick(engine, now=NOW + 60)
        assert calls["n"] == 1
        assert first["steps"]["reconcile"]["ok"] is True
        second = watchdog.tick(engine, now=NOW + 60)
        assert second["steps"]["reconcile"]["skipped"] is True
        assert second["steps"]["reconcile"]["reason"] == "cadence"
        assert second["steps"]["stall_guard"]["ok"] is True
        watchdog.tick(engine, now=NOW + 900)
        assert calls["n"] == 2
        detail_source = watchdog.status()
        assert detail_source["maintenance"]["reconcile_unix"] == NOW + 900
        assert detail_source["maintenance"]["stall_check_unix"] == NOW + 900
    finally:
        engine.close()


def test_queued_dependency_wait_is_not_an_alert(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        job_id = _job(engine.conn)
        parent = _task(engine.conn, job_id, role="executor", kind="implement", status="working")
        _touch(engine.conn, parent, NOW - 5000)
        engine.conn.execute("UPDATE tasks SET lease_expires_at=? WHERE id=?", (NOW + 100, parent))
        child = _task(engine.conn, job_id, role="metis", kind="analyze", status="queued")
        _touch(engine.conn, child, NOW - 5000)
        engine.conn.execute("INSERT INTO task_deps(task_id, depends_on) VALUES (?,?)", (child, parent))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
        engine.conn.execute("DELETE FROM task_deps WHERE task_id=?", (child,))
        watchdog.tick(engine, now=NOW + 1)
        assert transport.n == 1
        assert transport.bodies[-1]["alert"] == "stale_task"
        assert transport.bodies[-1]["task_id"] == child
    finally:
        engine.close()


@pytest.mark.parametrize("parent_status", ["failed", "rejected", "cancelled"])
def test_terminal_unsuccessful_parent_is_reported(omg_home, parent_status):
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        job_id = _job(engine.conn)
        parent = _task(engine.conn, job_id, role="executor", kind="implement", status=parent_status)
        child = _task(engine.conn, job_id, role="metis", kind="analyze", status="queued")
        _touch(engine.conn, child, NOW - 5000)
        engine.conn.execute("INSERT INTO task_deps(task_id, depends_on) VALUES (?,?)", (child, parent))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["alert"] == "stale_task"
        assert transport.bodies[0]["task_id"] == child
    finally:
        engine.close()


def test_passed_dependency_does_not_hide_an_idle_child(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        job_id = _job(engine.conn)
        parent = _task(engine.conn, job_id, role="executor", kind="implement", status="passed")
        child = _task(engine.conn, job_id, role="metis", kind="analyze", status="queued")
        _touch(engine.conn, child, NOW - 900)
        engine.conn.execute("INSERT INTO task_deps(task_id, depends_on) VALUES (?,?)", (child, parent))
        did = _dispatch(engine.conn, job_id, child, "metis", status="pending", when=NOW - 100)
        engine.conn.execute("UPDATE dispatch_outbox SET updated_at=? WHERE id=?", (_iso(NOW - 900), did))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["task_id"] == child
    finally:
        engine.close()


def test_open_dep_still_hides_a_child_that_also_has_no_failed_parent(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        job_id = _job(engine.conn)
        failed = _task(engine.conn, job_id, role="executor", kind="implement", status="failed")
        running = _task(engine.conn, job_id, role="explorer", kind="explore", status="working")
        _touch(engine.conn, running, NOW - 5000)
        engine.conn.execute("UPDATE tasks SET lease_expires_at=? WHERE id=?", (NOW + 100, running))
        child = _task(engine.conn, job_id, role="metis", kind="analyze", status="queued")
        _touch(engine.conn, child, NOW - 5000)
        engine.conn.execute("INSERT INTO task_deps(task_id, depends_on) VALUES (?,?)", (child, failed))
        engine.conn.execute("INSERT INTO task_deps(task_id, depends_on) VALUES (?,?)", (child, running))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["task_id"] == child
    finally:
        engine.close()


def test_fixture_named_log_that_only_says_timeout_is_an_alert(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        logs = get_paths().logs_dir
        logs.mkdir(parents=True, exist_ok=True)
        harness = logs / "fixture-harness.log"
        harness.write_text("TIMEOUT\n")
        os.utime(harness, (NOW, NOW))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["alert"] == "live_fixture_timeout"
        assert transport.bodies[0]["log"] == "fixture-harness.log"
    finally:
        engine.close()


def test_undelivered_findings_are_sent_later(omg_home):
    transport = Transport()
    engine = Engine(transport=transport)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        _policy({"watchdog": "shadow"})
        _task(engine.conn, _job(engine.conn))
        set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
        assert _rows(engine.conn)[-1]["shadow"] is True and _rows(engine.conn)[-1]["delivered"] is False
        _policy({"watchdog": "on"})
        watchdog.tick(engine, now=NOW + 1)
        assert transport.n == 1
        watchdog.tick(engine, now=NOW + 2)
        assert transport.n == 1

        other = _task(engine.conn, _job(engine.conn), role="executor", kind="implement", status="queued")
        _touch(engine.conn, other, NOW - 5000)
        get_paths().hooks_path.unlink()
        watchdog.tick(engine, now=NOW + 3)
        assert transport.n == 1
        assert any(row["reason"] == "no_hook" and row.get("identity", "").endswith(other) for row in _rows(engine.conn))
        set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
        watchdog.tick(engine, now=NOW + 4)
        assert transport.n == 2
        assert transport.bodies[-1]["task_id"] == other
    finally:
        engine.close()


def test_rejected_post_retries_only_after_backoff(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport(HttpResult(503, None, "unavailable"))
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    try:
        _task(engine.conn, _job(engine.conn))
        watchdog.tick(engine, now=NOW)
        watchdog.tick(engine, now=NOW + 1)
        assert transport.n == 1
        assert _rows(engine.conn)[-1]["delivered"] is False
        assert _rows(engine.conn)[-1]["reason"] == "failed"
        watchdog.tick(engine, now=NOW + 10)
        assert transport.n == 2
        assert HOOK_URL not in _blob(engine)
    finally:
        engine.close()


def test_working_lease_and_hook_file_are_not_stalls(omg_home, monkeypatch):
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    try:
        tid = _task(engine.conn, _job(engine.conn), role="executor", kind="implement", status="working")
        _touch(engine.conn, tid, NOW - 5000)
        engine.conn.execute("UPDATE tasks SET lease_expires_at=? WHERE id=?", (NOW + 100, tid))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
        secret = "hooks-json-MUST-NOT-APPEAR"
        hooks = get_paths().hooks_path
        link = get_paths().logs_dir / "live-fixture.log"
        link.symlink_to(hooks)
        hooks.write_text(json.dumps({"hephaestus": {"url": HOOK_URL, "key": secret}}))
        reads = {"n": 0}

        def tail(_path):
            reads["n"] += 1
            return "live fixture TIMEOUT"

        monkeypatch.setattr(stall_guard, "_tail", tail)
        watchdog.tick(engine, now=NOW + 1)
        assert reads["n"] == 0
        assert secret not in _blob(engine)
        assert transport.n == 0
    finally:
        engine.close()


def _open_guard():
    _policy({"watchdog": "on"})
    transport = Transport()
    engine = Engine(transport=transport)
    set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
    engine.reconcile = lambda *a, **k: {"expired_leases": 0, "uncertain_sends": 0, "rewakes": 0, "blocked": 0}
    return transport, engine


def _harness_body(*, created_at=None, result="TIMEOUT"):
    """Shape of ``omg test live --fixture-only --json``. Gate rows carry ``created_at``."""
    body = {
        "result": result,
        "job_id": "00000000-0000-4000-8000-000000000001",
        "phase": "running",
        "gates": [],
        "log": [],
        "summary": "live fixture job phase=running",
    }
    if created_at is not None:
        body["gates"] = [{
            "id": "g1", "revision": "abc", "passed": 0, "assurance": "cooperative",
            "checks": {}, "created_at": created_at, "reduced_assurance": False,
        }]
    return json.dumps(body, sort_keys=True)


def _plant(name: str, text: str, mtime: float) -> Path:
    logs = get_paths().logs_dir
    logs.mkdir(parents=True, exist_ok=True)
    path = logs / name
    path.write_text(text)
    os.utime(path, (mtime, mtime))
    return path


def test_restored_old_filename_log_with_fresh_mtime_does_not_alert(omg_home):
    """live-fixture-20261113-1405.json stays old after a backup restores a fresh mtime."""
    transport, engine = _open_guard()
    try:
        _plant(
            "live-fixture-20261113-1405.json",
            _harness_body(created_at="not-a-timestamp"),
            NOW)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
    finally:
        engine.close()


def test_old_content_time_beats_a_fresh_filename_and_mtime(omg_home):
    """An in-content timestamp is the recorded time, including a numeric offset."""
    transport, engine = _open_guard()
    try:
        # 30h before NOW is outside the one-day window. Written at UTC+14, the wall
        # clock is only 16h old if the offset is dropped, which would look recent.
        true = datetime.fromtimestamp(NOW - 30 * 3600, UTC)
        created_at = true.astimezone(timezone(timedelta(hours=14))).isoformat()
        recent_name = datetime.fromtimestamp(NOW - 60, UTC).strftime("live-fixture-%Y%m%d-%H%M.json")
        _plant(recent_name, _harness_body(created_at=created_at), NOW)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
    finally:
        engine.close()


def test_recent_content_time_alerts_when_filename_and_mtime_are_old(omg_home):
    transport, engine = _open_guard()
    try:
        created_at = datetime.fromtimestamp(NOW - 60, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        name = "live-fixture-20261113-1405.json"
        _plant(name, _harness_body(created_at=created_at), NOW - 86401)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["alert"] == "live_fixture_timeout"
        assert transport.bodies[0]["log"] == name
        watchdog.tick(engine, now=NOW + 1)
        assert transport.n == 1
        rows = [row for row in _rows(engine.conn) if row.get("criterion") == "live_fixture_timeout"]
        assert rows[-1]["identity"] == f"live_fixture_timeout:{name}"
        assert rows[-1]["state"].startswith(f"{name}:recorded:")
    finally:
        engine.close()


def test_recent_filename_time_alerts_when_the_body_has_no_timestamp(omg_home):
    transport, engine = _open_guard()
    try:
        name = datetime.fromtimestamp(NOW - 120, UTC).strftime("live-fixture-%Y%m%d-%H%M.json")
        _plant(name, _harness_body(), NOW - 86401)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["log"] == name
    finally:
        engine.close()


def test_unparseable_log_time_falls_back_to_mtime(omg_home):
    """No content field and no YYYYMMDD-HHMM in the name: recency is the file mtime.

    The dedupe state stays ``{name}:{mtime_ns}`` so an alert already sent for that
    mtime is not sent again.
    """
    transport, engine = _open_guard()
    try:
        path = _plant("fixture-plain.log", "TIMEOUT\n", NOW)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["log"] == "fixture-plain.log"
        state = [row for row in _rows(engine.conn) if row.get("log") == "fixture-plain.log"][-1]["state"]
        assert state == f"fixture-plain.log:{path.stat().st_mtime_ns}"
        os.utime(path, (NOW - 86401, NOW - 86401))
        watchdog.tick(engine, now=NOW + 1)
        assert transport.n == 1
        fresh = _plant("live-also.log", "TIMEOUT\n", NOW + 1)
        watchdog.tick(engine, now=NOW + 1)
        assert transport.n == 2
        os.utime(fresh, (NOW + 1 - 86401, NOW + 1 - 86401))
        watchdog.tick(engine, now=NOW + 2)
        assert transport.n == 2
    finally:
        engine.close()


def test_delivered_mtime_stamp_is_not_resent_for_the_same_recorded_time(omg_home):
    """A delivered alert whose state is still the old mtime token is not sent again."""
    transport, engine = _open_guard()
    try:
        name = "live-fixture-kept.json"
        created = datetime.fromtimestamp(NOW - 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        path = _plant(name, _harness_body(created_at=created), NOW)
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW), "stall_guard", "watchdog", json.dumps({
                "identity": f"live_fixture_timeout:{name}",
                "state": f"{name}:111",
                "criterion": "live_fixture_timeout",
                "reason": "sent",
                "sent": True,
                "delivered": True,
                "shadow": False,
                "attempts": 1,
                "at": NOW,
                "log": name,
            })))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
        newer = datetime.fromtimestamp(NOW + 30, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        path.write_text(_harness_body(created_at=newer))
        os.utime(path, (NOW + 30, NOW + 30))
        watchdog.tick(engine, now=NOW + 30)
        assert transport.n == 1
        assert transport.bodies[0]["log"] == name
    finally:
        engine.close()


def test_plain_text_log_line_timestamp_beats_fresh_mtime(omg_home):
    transport, engine = _open_guard()
    try:
        old = datetime.fromtimestamp(NOW - 30 * 3600, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        _plant("live-plain.log", f"{old} TIMEOUT\n", NOW)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
    finally:
        engine.close()


def test_restore_marker_blocks_mtime_only_alert_after_restore(omg_home):
    transport, engine = _open_guard()
    try:
        path = _plant("fixture-plain.log", "TIMEOUT\n", NOW)
        marker = get_paths().state_dir / "restore.marker"
        marker.write_text(f"{NOW:.6f}\n")
        os.utime(path, (NOW, NOW))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 0
    finally:
        engine.close()


def test_newer_nested_created_at_beats_an_old_top_level_record_key(omg_home):
    transport, engine = _open_guard()
    try:
        old = datetime.fromtimestamp(NOW - 30 * 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        recent = datetime.fromtimestamp(NOW - 60, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        body = json.loads(_harness_body(created_at=recent))
        body["recorded_at"] = old
        name = "live-fixture-nested.json"
        _plant(name, json.dumps(body), NOW)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["log"] == name
    finally:
        engine.close()


def test_future_timestamp_is_clamped_and_does_not_stay_in_window(omg_home):
    transport, engine = _open_guard()
    try:
        future = datetime.fromtimestamp(NOW + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        name = "live-fixture-future.json"
        body = _harness_body(created_at=future)
        _plant(name, body, NOW)
        recorded = stall_guard._recorded_clock(name, body)
        assert recorded is not None and abs(recorded.timestamp() - (NOW + 3600)) < 1
        clamped = stall_guard._clamp_clock(recorded, NOW)
        assert abs(clamped.timestamp() - NOW) < 1
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
    finally:
        engine.close()


def test_delivered_clamped_future_token_does_not_realert_after_upgrade(omg_home):
    """An old clamped future-timestamp token is the same delivered alert."""
    transport, engine = _open_guard()
    try:
        future = datetime.fromtimestamp(NOW + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        name = "live-fixture-future-upgrade.json"
        _plant(name, _harness_body(created_at=future), NOW)
        clamped = datetime.fromtimestamp(NOW, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW), "stall_guard", "watchdog", json.dumps({
                "identity": f"live_fixture_timeout:{name}",
                "state": f"{name}:recorded:{clamped}",
                "criterion": "live_fixture_timeout",
                "reason": "sent",
                "sent": True,
                "delivered": True,
                "shadow": False,
                "attempts": 1,
                "at": NOW,
                "log": name,
            })))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
    finally:
        engine.close()


def test_legacy_clamped_row_alerts_when_a_rewrite_keeps_the_mtime(omg_home):
    """A legacy row has no content identity, so a same-mtime rewrite still alerts."""
    transport, engine = _open_guard()
    try:
        future = datetime.fromtimestamp(NOW + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        later = datetime.fromtimestamp(NOW + 7200, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        name = "live-fixture-legacy-rewrite.json"
        path = _plant(name, _harness_body(created_at=future), NOW)
        clamped = datetime.fromtimestamp(NOW, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW), "stall_guard", "watchdog", json.dumps({
                "identity": f"live_fixture_timeout:{name}",
                "state": f"{name}:recorded:{clamped}",
                "criterion": "live_fixture_timeout",
                "reason": "sent",
                "sent": True,
                "delivered": True,
                "shadow": False,
                "attempts": 1,
                "at": NOW,
                "log": name,
            })))
        path.write_text(_harness_body(created_at=later))
        os.utime(path, (NOW, NOW))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
    finally:
        engine.close()


def test_clamped_migration_does_not_hide_a_rewritten_future_timeout(omg_home):
    transport, engine = _open_guard()
    try:
        past = datetime.fromtimestamp(NOW - 60, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        future = datetime.fromtimestamp(NOW + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        name = "live-fixture-future-rewrite.json"
        path = _plant(name, _harness_body(created_at=past), NOW - 60)
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW - 60), "stall_guard", "watchdog", json.dumps({
                "identity": f"live_fixture_timeout:{name}",
                "state": f"{name}:recorded:{past}",
                "criterion": "live_fixture_timeout",
                "reason": "sent",
                "sent": True,
                "delivered": True,
                "shadow": False,
                "attempts": 1,
                "at": NOW - 60,
                "log": name,
            })))
        path.write_text(_harness_body(created_at=future))
        os.utime(path, (NOW, NOW))
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
    finally:
        engine.close()


def test_future_timestamp_alerts_once_across_ticks(omg_home):
    """A future TIMEOUT timestamp must keep one dedupe key, so later ticks do not re-alert."""
    transport, engine = _open_guard()
    try:
        future = datetime.fromtimestamp(NOW + 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        name = "live-fixture-future-dedupe.json"
        _plant(name, _harness_body(created_at=future), NOW)
        watchdog.tick(engine, now=NOW)
        watchdog.tick(engine, now=NOW + 30)
        watchdog.tick(engine, now=NOW + 90)
        assert transport.n == 1
        rows = [row for row in _rows(engine.conn) if row.get("log") == name]
        assert rows and rows[-1]["state"].startswith(f"{name}:recorded:")
        assert stall_guard._clock_token(
            datetime.fromtimestamp(NOW + 3600, UTC)) in rows[-1]["state"]
    finally:
        engine.close()


def test_previous_skips_a_malformed_stall_event(omg_home):
    _policy({"watchdog": "on"})
    engine = Engine()
    try:
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW), "stall_guard", "watchdog", "not-json"))
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW), "stall_guard", "watchdog", json.dumps({
                "identity": "awaiting_resume:ok",
                "state": "kept",
                "delivered": True,
            })))
        found = stall_guard._previous(engine, "awaiting_resume:ok")
        assert found is not None and found["state"] == "kept"
        assert stall_guard._previous(engine, "missing") is None
    finally:
        engine.close()


def test_previous_reads_only_the_latest_row_for_that_identity(omg_home):
    """_previous must not load every stall_guard event to find one identity."""
    _policy({"watchdog": "on"})
    engine = Engine()
    try:
        for index in range(40):
            engine.conn.execute(
                "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
                (_iso(NOW), "stall_guard", "watchdog", json.dumps({
                    "identity": f"other:{index}",
                    "state": "old",
                    "delivered": True,
                })))
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW), "stall_guard", "watchdog", json.dumps({
                "identity": "awaiting_resume:target",
                "state": "first",
                "delivered": False,
            })))
        engine.conn.execute(
            "INSERT INTO events(ts,kind,actor,data_json) VALUES (?,?,?,?)",
            (_iso(NOW), "stall_guard", "watchdog", json.dumps({
                "identity": "awaiting_resume:target",
                "state": "latest",
                "delivered": True,
            })))
        seen = []
        real_one = engine._one

        def _spy(sql, args=()):
            seen.append(sql)
            return real_one(sql, args)

        engine._one = _spy
        found = stall_guard._previous(engine, "awaiting_resume:target")
        assert found is not None and found["state"] == "latest" and found["delivered"] is True
        assert seen and "LIMIT 1" in seen[0]
        assert "json_extract" in seen[0]
        assert stall_guard._previous(engine, "missing") is None
    finally:
        engine.close()


def test_large_json_tail_created_at_is_read(omg_home):
    transport, engine = _open_guard()
    try:
        recent = datetime.fromtimestamp(NOW - 60, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        padding = "x" * (1_048_576 + 100)
        body = {
            "blob": padding,
            "gates": [{"created_at": recent}],
            "result": "TIMEOUT",
        }
        name = "live-fixture-large.json"
        _plant(name, json.dumps(body), NOW - 86401)
        watchdog.tick(engine, now=NOW)
        assert transport.n == 1
        assert transport.bodies[0]["log"] == name
    finally:
        engine.close()
