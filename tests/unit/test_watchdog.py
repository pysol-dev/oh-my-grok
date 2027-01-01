"""Host watchdog: loop isolation, single instance, stall wakes, redaction, doctor."""
import json
import os
import signal
import subprocess
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from helpers import SECRET_KEY  # pyright: ignore[reportImplicitRelativeImport]

from oh_my_grok import db, watchdog
from oh_my_grok.engine import Engine
from oh_my_grok.hooks import set_hook
from oh_my_grok.paths import get_paths
from oh_my_grok.transport import HttpResult

ROOT = Path(__file__).resolve().parents[2]
OMG = str(ROOT / "omg")
NOW = 1_800_000_000.0
HEPHAESTUS = "f497e4a7-5d7d-46e4-829f-b0da987cbac4"
HOOK_URL = "https://wd-secret.invalid/hephaestus/ZZwatchdogPATH"
HOOK_KEY = "hk_WD_SUPERSECRET_0123456789"


def _run(args, extra_env=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run([OMG, *args], capture_output=True, text=True, env=env, timeout=90, check=False)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _policy(feats, **extra):
    path = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(path.read_text())
    data["features"] = feats
    data.update(extra)
    path.write_text(json.dumps(data))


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
    now = db.utcnow()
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


def _dispatch(conn, job_id, task_id, role, *, now=NOW):
    did = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO dispatch_outbox(id,job_id,task_id,attempt,role,channel,idempotency_key,status,"
        "next_attempt_at,last_error,created_at,updated_at) VALUES (?,?,?,?,?,'local',?,?,?,?,?,?)",
        (did, job_id, task_id, 1, role, "idem-" + did, "accepted", now,
         "local: no verified resume routine; awaiting explicit Hephaestus resumption", _iso(now), _iso(now)))
    conn.execute("UPDATE tasks SET current_dispatch_id=? WHERE id=?", (did, task_id))
    return did


def _park(conn, age, now=NOW):
    jid = _job(conn)
    tid = _task(conn, jid)
    did = _dispatch(conn, jid, tid, "hephaestus", now=now)
    _touch(conn, tid, now - age)
    return jid, tid, did


class Transport:
    """Counts posts. Does not retain the URL or key, so a failed assertion cannot print them."""

    def __init__(self, result=None):
        self.n = 0
        self.bodies = []
        self.result = result if result is not None else HttpResult(200, None, None)

    def __call__(self, url, key, body, ct, rt):
        self.n += 1
        self.bodies.append({"dispatch_id": body.get("dispatch_id"), "task_id": body.get("task_id")})
        return self.result


def _kinds(conn, kind):
    return conn.execute("SELECT data_json FROM events WHERE kind=? ORDER BY id", (kind,)).fetchall()


def _assert_clean(blob: str):
    for needle in (HOOK_URL, HOOK_KEY, "wd-secret.invalid", "ZZwatchdogPATH", "Authorization", "Bearer"):
        if needle in blob:
            raise AssertionError("secret material leaked into watchdog output")


def test_off_skips_the_bus_and_shadow_records_without_waking(omg_home):
    transport = Transport()
    e = Engine(transport=transport)
    try:
        _park(e.conn, 600)
        out = watchdog.tick(e, now=NOW)
        assert out["mode"] == "off"
        assert out["steps"]["reconcile"]["skipped"] is True
        assert transport.n == 0
        assert _kinds(e.conn, "stall_detected") == []
        _policy({"watchdog": "shadow"})
        set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
        out = watchdog.tick(e, now=NOW)
        assert out["mode"] == "shadow"
        assert out["steps"]["stalls"]["shadow"] == 1
        assert out["steps"]["stalls"]["woken"] == 0
        assert transport.n == 0
        assert len(_kinds(e.conn, "stall_detected")) == 1
        assert _kinds(e.conn, "stall_wake") == []
    finally:
        e.close()


def test_shadow_ticks_log_written_then_unchanged_heal_snapshot(omg_home):
    _policy({"watchdog": "shadow", "healing": "shadow"})
    e = Engine()
    try:
        jid = _job(e.conn, phase="done")
        e.conn.execute("UPDATE jobs SET repair_cycles=1 WHERE id=?", (jid,))
        first = watchdog.tick(e, now=NOW)
        second = watchdog.tick(e, now=NOW)
        assert first["steps"]["heal_collect"]["status"] == "written"
        assert first["steps"]["heal_collect"]["written"] is True
        assert second["steps"]["heal_collect"]["status"] == "unchanged"
        assert second["steps"]["heal_collect"]["written"] is False
        assert e.conn.execute("SELECT COUNT(*) FROM failure_snapshots").fetchone()[0] == 1
        assert e.conn.execute("SELECT seen_count FROM failure_snapshots").fetchone()[0] == 2
        log = (get_paths().logs_dir / "watchdog.log").read_text()
        assert "heal_collect=written" in log
        assert "heal_collect=unchanged" in log
    finally:
        e.close()


def test_step_failure_does_not_skip_later_steps(omg_home):
    _policy({"watchdog": "on"})
    e = Engine()
    calls = []

    def broken(job_id: str | None = None, flush: bool = True) -> dict[str, int]:
        del job_id, flush
        calls.append("reconcile")
        raise RuntimeError("reconcile-broke")

    def heal():
        calls.append("heal")
        return {"snapshot_id": "s", "item_count": 0, "mode": "shadow"}

    e.reconcile = broken
    e.heal_collect = heal
    try:
        out = watchdog.tick(e, now=NOW)
    finally:
        e.close()
    assert calls == ["reconcile", "heal"]
    assert out["steps"]["reconcile"]["ok"] is False
    assert "reconcile-broke" in out["steps"]["reconcile"]["error"]
    assert out["steps"]["heal_collect"]["ok"] is True
    assert out["steps"]["stalls"]["ok"] is True
    stored = json.loads(watchdog.heartbeat_path(get_paths()).read_text())
    assert stored["steps"]["reconcile"]["ok"] is False
    assert stored["steps"]["stalls"]["ok"] is True


def test_loop_continues_after_a_tick_exception(omg_home):
    calls = {"n": 0}

    def boom(_engine):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("tick-broke")
        return {"mode": "off", "steps": {}}

    res = watchdog.serve(max_ticks=2, interval=0.01, sleep=lambda _s: None, tick_fn=boom)
    assert res["ok"] is True and res["ticks"] == 2 and calls["n"] == 2


def test_lock_is_single_instance_and_replaces_a_dead_pidfile(omg_home):
    paths = get_paths()
    paths.ensure()
    first = watchdog.InstanceLock(paths)
    second = watchdog.InstanceLock(paths)
    assert first.acquire() is True
    try:
        assert second.acquire() is False
        assert json.loads(watchdog._pid_path(paths).read_text())["pid"] == os.getpid()
        assert watchdog.status(paths)["alive"] is True
    finally:
        first.release()
    assert watchdog.status(paths)["alive"] is False
    watchdog._pid_path(paths).write_text(json.dumps({"pid": 2_100_000_000}))
    assert first.acquire() is True
    try:
        assert json.loads(watchdog._pid_path(paths).read_text())["pid"] == os.getpid()
    finally:
        first.release()


def test_no_hook_records_one_event_and_leaves_awaiting_resume(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    e = Engine(transport=transport)
    try:
        _jid, tid, did = _park(e.conn, 600)
        watchdog.tick(e, now=NOW)
        watchdog.tick(e, now=NOW + 10_000)
        assert transport.n == 0
        rows = _kinds(e.conn, "stall_no_hook")
        assert len(rows) == 1
        body = json.loads(rows[0]["data_json"])
        assert body["role"] == "hephaestus" and body["status"] == "awaiting_resume"
        assert body["dispatch_id"] == did
        task = e._one("SELECT status, current_dispatch_id FROM tasks WHERE id=?", (tid,))
        assert task["status"] == "awaiting_resume" and task["current_dispatch_id"] == did
        channel = e._one("SELECT channel FROM dispatch_outbox WHERE id=?", (did,))["channel"]
        assert channel == "local"
    finally:
        e.close()


def test_wake_backoff_cap_and_same_timestamp_are_idempotent(omg_home):
    _policy({"watchdog": "on"}, watchdog_wake_cap=3)
    transport = Transport()
    e = Engine(transport=transport)
    try:
        _jid, tid, did = _park(e.conn, 600)
        set_hook(get_paths(), "hephaestus", "https://hooks.invalid/hephaestus", SECRET_KEY)
        watchdog.tick(e, now=NOW)
        watchdog.tick(e, now=NOW)
        watchdog.tick(e, now=NOW + 9)
        assert transport.n == 1
        assert transport.bodies[0]["dispatch_id"] == did
        watchdog.tick(e, now=NOW + 10)
        watchdog.tick(e, now=NOW + 30)
        assert transport.n == 3
        watchdog.tick(e, now=NOW + 70)
        watchdog.tick(e, now=NOW + 100_000)
        assert transport.n == 3
        assert len(_kinds(e.conn, "stall_wake")) == 3
        assert len(_kinds(e.conn, "stall_wake_capped")) == 1
        task = e._one("SELECT status FROM tasks WHERE id=?", (tid,))
        assert task["status"] == "awaiting_resume"
    finally:
        e.close()


def test_wake_errors_do_not_leak_hook_material(omg_home):
    _policy({"watchdog": "on"})
    echoed = f"POST {HOOK_URL} failed key={HOOK_KEY} Authorization: Bearer {HOOK_KEY}"
    transport = Transport(HttpResult(None, None, echoed))
    e = Engine(transport=transport)
    try:
        _park(e.conn, 3600)
        set_hook(get_paths(), "hephaestus", HOOK_URL, HOOK_KEY)
        watchdog.tick(e, now=NOW)
        assert transport.n == 1
        blob = (watchdog.heartbeat_path(get_paths()).read_text()
                + (get_paths().logs_dir / "watchdog.log").read_text()
                + " ".join((row["data_json"] or "") for row in e._all("SELECT data_json FROM events")))
        _assert_clean(blob)
        assert len(_kinds(e.conn, "stall_wake")) == 1
    finally:
        e.close()


def test_queued_stall_is_not_dispatched_before_its_dependencies_pass(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    e = Engine(transport=transport)
    try:
        jid = _job(e.conn)
        upstream = _task(e.conn, jid, role="explorer", kind="explore", status="dispatched")
        waiting = _task(e.conn, jid, role="metis", kind="analyze", status="queued")
        e.conn.execute("INSERT INTO task_deps(task_id, depends_on) VALUES (?,?)", (waiting, upstream))
        _touch(e.conn, waiting, NOW - 1800)
        e.bind_role("metis", "41b28a72-3ece-45b9-9008-000f3fce4da7", "Metis", routine_id="routine-metis",
                    routine_name="omg-bus-metis", verified=True, provenance="test")
        set_hook(get_paths(), "metis", "https://hooks.invalid/metis", SECRET_KEY)
        watchdog.tick(e, now=NOW)
        row = e._one("SELECT status, current_dispatch_id FROM tasks WHERE id=?", (waiting,))
        assert row["status"] == "queued" and row["current_dispatch_id"] is None
        assert transport.n == 0
        assert _kinds(e.conn, "stall_wake") == []
    finally:
        e.close()


def test_ready_queued_stall_is_scheduled_when_reconcile_did_not(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    e = Engine(transport=transport)
    e.reconcile = lambda *a, **k: {}
    try:
        jid = _job(e.conn)
        waiting = _task(e.conn, jid, role="executor", kind="implement", status="queued")
        _touch(e.conn, waiting, NOW - 1800)
        e.bind_role("executor", "e3dfae0e-9d90-4358-8e90-2e4c6734b092", "Executor",
                    routine_id="routine-executor", routine_name="omg-bus-executor", verified=True, provenance="test")
        set_hook(get_paths(), "executor", "https://hooks.invalid/executor", SECRET_KEY)
        watchdog.tick(e, now=NOW)
        row = e._one("SELECT status, current_dispatch_id FROM tasks WHERE id=?", (waiting,))
        assert row["status"] == "dispatched" and row["current_dispatch_id"]
        assert transport.n == 1
        assert transport.bodies[0]["task_id"] == waiting
    finally:
        e.close()


def test_queued_stall_during_approval_is_not_dispatched(omg_home):
    _policy({"watchdog": "on"})
    transport = Transport()
    e = Engine(transport=transport)
    try:
        jid = _job(e.conn, phase="awaiting_approval")
        waiting = _task(e.conn, jid, role="executor", kind="implement", status="queued")
        _touch(e.conn, waiting, NOW - 1800)
        e.bind_role("executor", "e3dfae0e-9d90-4358-8e90-2e4c6734b092", "Executor",
                    routine_id="routine-executor", routine_name="omg-bus-executor", verified=True, provenance="test")
        set_hook(get_paths(), "executor", "https://hooks.invalid/executor", SECRET_KEY)
        watchdog.tick(e, now=NOW)
        row = e._one("SELECT status, current_dispatch_id FROM tasks WHERE id=?", (waiting,))
        assert row["status"] == "queued" and row["current_dispatch_id"] is None
        assert transport.n == 0
    finally:
        e.close()


@pytest.mark.parametrize("mode", ["off", "shadow", "on"])
@pytest.mark.parametrize("binding", ["absent", "unverified", "disabled"])
def test_hephaestus_hook_without_a_full_binding_stays_local(omg_home, mode, binding):
    _policy({"watchdog": mode})
    e = Engine()
    try:
        set_hook(get_paths(), "hephaestus", "https://hooks.invalid/hephaestus", SECRET_KEY)
        if binding == "unverified":
            e.bind_role("hephaestus", HEPHAESTUS, "Hephaestus", routine_id="routine-hephaestus",
                        routine_name="omg-bus-hephaestus", verified=False, provenance="test")
        elif binding == "disabled":
            e.bind_role("hephaestus", HEPHAESTUS, "Hephaestus", routine_id="routine-hephaestus",
                        routine_name="omg-bus-hephaestus", enabled=False, verified=True, provenance="test")
        jid = _job(e.conn)
        tid = _task(e.conn, jid, status="queued")
        with db.tx(e.conn):
            assert e._dispatch_task(e._one("SELECT * FROM tasks WHERE id=?", (tid,))) == 1
        row = e._one("SELECT status, current_dispatch_id FROM tasks WHERE id=?", (tid,))
        assert row["status"] == "awaiting_resume" and row["current_dispatch_id"]
        channel = e._one("SELECT channel FROM dispatch_outbox WHERE id=?", (row["current_dispatch_id"],))
        assert channel["channel"] == "local"
    finally:
        e.close()


def test_hephaestus_hook_follows_the_normal_dispatch_path(omg_home):
    e = Engine()
    try:
        jid = _job(e.conn)
        bare = _task(e.conn, jid, status="queued")
        with db.tx(e.conn):
            assert e._dispatch_task(e._one("SELECT * FROM tasks WHERE id=?", (bare,))) == 1
        parked = e._one("SELECT status, current_dispatch_id FROM tasks WHERE id=?", (bare,))
        assert parked["status"] == "awaiting_resume"
        assert e._one("SELECT channel FROM dispatch_outbox WHERE id=?",
                      (parked["current_dispatch_id"],))["channel"] == "local"

        set_hook(get_paths(), "hephaestus", "https://hooks.invalid/hephaestus", SECRET_KEY)
        e.bind_role("hephaestus", HEPHAESTUS, "Hephaestus", routine_id="routine-hephaestus",
                    routine_name="omg-bus-hephaestus", verified=True, provenance="test")
        wired = _task(e.conn, jid, kind="integrate", status="queued")
        # the previous integrate task is still awaiting_resume; dispatch the new queued row
        with db.tx(e.conn):
            assert e._dispatch_task(e._one("SELECT * FROM tasks WHERE id=?", (wired,))) == 1
        sent = e._one("SELECT status, current_dispatch_id FROM tasks WHERE id=?", (wired,))
        assert sent["status"] == "dispatched"
        assert e._one("SELECT channel FROM dispatch_outbox WHERE id=?",
                      (sent["current_dispatch_id"],))["channel"] == "webhook"
    finally:
        e.close()


def test_log_rotates_and_redacts(omg_home):
    from oh_my_grok.config import load_policy
    from oh_my_grok.redact import register_secret
    paths = get_paths()
    paths.ensure()
    policy = load_policy(paths.config_dir)
    policy["watchdog_log_max_bytes"] = 180
    policy["watchdog_log_backups"] = 1
    previous_umask = os.umask(0o022)
    try:
        logger = watchdog.configure_logging(paths, policy, force=True)
        register_secret(HOOK_KEY)
        for i in range(30):
            logger.info("tick %s %s", i, "x" * 30)
        logger.info("transport said %s", HOOK_KEY)
        for handler in logger.handlers:
            handler.flush()
    finally:
        os.umask(previous_umask)
    log_path = paths.logs_dir / "watchdog.log"
    rotated = paths.logs_dir / "watchdog.log.1"
    text = log_path.read_text()
    if rotated.exists():
        text += rotated.read_text()
    else:
        raise AssertionError("watchdog log did not rotate")
    assert log_path.stat().st_mode & 0o777 == 0o600
    assert rotated.stat().st_mode & 0o777 == 0o600
    if HOOK_KEY in text:
        raise AssertionError("secret material leaked into watchdog output")


def test_status_reports_alive_until_the_heartbeat_is_stale(omg_home):
    _policy({"watchdog": "on"})
    paths = get_paths()
    paths.ensure()
    lock = watchdog.InstanceLock(paths)
    assert lock.acquire()
    try:
        watchdog._write_heartbeat(paths, {"unix": 1_000.0, "mode": "on", "interval_seconds": 60, "steps": {}})
        fresh = watchdog.status(paths, now=1_060)
        assert fresh["alive"] is True and fresh["detail"] == "alive" and fresh["ok"] is True
        stale = watchdog.status(paths, now=1_000 + 60 * 3 + 1)
        assert stale["alive"] is True and stale["detail"] == "stale" and stale["stale"] is True
    finally:
        lock.release()


def test_refusal_is_cleared_when_the_timed_out_worker_exits_before_refuse(monkeypatch):
    """A worker that exits before refusal is recorded must not poison the next check."""
    from oh_my_grok import cli, proctrack

    real_refuse = proctrack.refuse_thread

    def refuse_after_exit(thread_id):
        deadline = time.time() + 2
        while time.time() < deadline:
            alive = any(t.ident == thread_id and t.is_alive() for t in threading.enumerate())
            if not alive:
                break
            time.sleep(0.01)
        real_refuse(thread_id)

    monkeypatch.setattr(proctrack, "refuse_thread", refuse_after_exit)
    proctrack.begin()
    try:
        try:
            cli._doctor_run(time.monotonic() + 5, lambda: time.sleep(0.35), seconds=0.2)
        except cli._DoctorCheckTimeout:
            pass
        else:
            raise AssertionError("first check should have timed out")
        done = cli._doctor_run(
            time.monotonic() + 5,
            lambda: proctrack.run(["/bin/true"], timeout=2),
            seconds=2)
        assert done.returncode == 0
    finally:
        proctrack.end()


def test_abandoned_worker_post_spawn_kill_does_not_refuse_later_checks(monkeypatch):
    """A timed-out worker that spawns late must not refuse the rest of doctor."""
    from oh_my_grok import cli, proctrack, restic_backup

    hold = threading.Event()
    entered = threading.Event()
    real_popen = restic_backup.subprocess.Popen
    delayed = {"done": False}

    def gated_popen(*args, **kwargs):
        if not delayed["done"]:
            delayed["done"] = True
            entered.set()
            hold.wait(3)
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(restic_backup.subprocess, "Popen", gated_popen)
    proctrack.begin()
    try:
        def late_spawn():
            restic_backup._stream(["/bin/sleep", "30"], os.environ.copy(), 5)

        try:
            cli._doctor_run(time.monotonic() + 5, late_spawn, seconds=0.2)
        except cli._DoctorCheckTimeout:
            pass
        else:
            raise AssertionError("first check should have timed out")
        assert entered.wait(2)
        spawned = cli._doctor_run(
            time.monotonic() + 5,
            lambda: proctrack.run(["/bin/true"], timeout=2),
            seconds=2)
        assert spawned.returncode == 0
        hold.set()
        time.sleep(0.3)
        later = cli._doctor_run(
            time.monotonic() + 5,
            lambda: proctrack.run(["/bin/true"], timeout=2),
            seconds=2)
        assert later.returncode == 0
        assert proctrack._refuse is False
    finally:
        hold.set()
        proctrack.end()


def test_later_doctor_check_spawns_after_an_earlier_timeout():
    """A timed-out check must not refuse spawns from the next check."""
    from oh_my_grok import cli, proctrack

    release = threading.Event()
    refused = []

    def first():
        release.wait(3)
        try:
            proctrack.run(["/bin/true"], timeout=1)
            refused.append("spawned")
        except subprocess.TimeoutExpired:
            refused.append("refused")

    proctrack.begin()
    try:
        try:
            cli._doctor_run(time.monotonic() + 5, first, seconds=0.2)
        except cli._DoctorCheckTimeout:
            pass
        else:
            raise AssertionError("first check should have timed out")
        done = proctrack.run(["/bin/true"], timeout=2)
        assert done.returncode == 0
        release.set()
        deadline = time.time() + 2
        while time.time() < deadline and not refused:
            time.sleep(0.05)
        assert refused == ["refused"]
    finally:
        release.set()
        proctrack.end()


def test_empty_process_group_is_dropped_and_not_signaled_again(monkeypatch):
    """ESRCH means the group is empty. A dropped record is not signaled again."""
    from oh_my_grok import proctrack

    proc = subprocess.Popen(["/bin/true"], start_new_session=True)
    proc.wait(timeout=5)
    calls = []
    real_killpg = os.killpg

    def counting(pgid, sig):
        calls.append((pgid, sig))
        return real_killpg(pgid, sig)

    monkeypatch.setattr(proctrack.os, "killpg", counting)
    proctrack.begin()
    try:
        proctrack.register(proc)
        proctrack.kill_all()
        assert proctrack._children == []
        first = len(calls)
        assert first >= 1
        proctrack.kill_all()
        assert len(calls) == first
    finally:
        proctrack.end()


def test_finished_doctor_child_is_unrecorded_before_cleanup():
    """A normally finished child must not stay recorded for a later killpg."""
    from oh_my_grok import proctrack

    proctrack.begin()
    try:
        done = proctrack.run(["/bin/true"], timeout=2)
        assert done.returncode == 0
        assert proctrack._children == []
        proctrack.kill_all()
    finally:
        proctrack.end()


def test_signal_kill_sees_groups_until_timeout_cleanup_finishes(monkeypatch):
    """A signal during kill_all must still see the groups being killed."""
    from oh_my_grok import proctrack

    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    proctrack.begin()
    proctrack.register(proc)
    entered = threading.Event()
    release = threading.Event()
    real_kill = proctrack._kill_group

    def slow_kill(child, pgid=None):
        entered.set()
        release.wait(2)
        real_kill(child, pgid)

    monkeypatch.setattr(proctrack, "_kill_group", slow_kill)
    worker = threading.Thread(target=proctrack.kill_all)
    worker.start()
    try:
        assert entered.wait(2)
        proctrack.kill_recorded()
        deadline = time.time() + 2
        while time.time() < deadline and proc.poll() is None:
            time.sleep(0.05)
        assert proc.poll() is not None
    finally:
        release.set()
        worker.join(timeout=3)
        proctrack.end()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)


def test_abandoned_doctor_worker_keeps_the_deadline_expired():
    """The next check starts clean. The abandoned worker itself stays refused."""
    from oh_my_grok import cli, proctrack

    proctrack.begin()
    try:
        try:
            cli._doctor_run(time.monotonic() + 5, lambda: time.sleep(2), seconds=0.2)
        except cli._DoctorCheckTimeout:
            pass
        else:
            raise AssertionError("check should have timed out")
        assert proctrack.expired() is False
    finally:
        proctrack.end()


def test_signal_kill_does_not_need_the_tracking_lock():
    """The signal path must finish even when the tracking lock is already held."""
    from oh_my_grok import proctrack

    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    proctrack.begin()
    proctrack.register(proc)
    proctrack._lock.acquire()
    try:
        proctrack.kill_recorded()
    finally:
        proctrack._lock.release()
        proctrack.end()
    assert proc.poll() is not None


def test_doctor_resets_proctrack_when_a_later_check_raises(omg_home, monkeypatch):
    from oh_my_grok import cli, proctrack

    def boom():
        raise RuntimeError("boot hook failed")

    monkeypatch.setattr(cli, "boot_hook_status", boom)
    try:
        cli.cmd_doctor(type("Args", (), {"json": True})())
    except RuntimeError:
        pass
    else:
        raise AssertionError("doctor should have raised")
    assert proctrack.active() is False


def test_proctrack_kills_group_after_direct_child_exits(tmp_path):
    """A grandchild must die even when the registered child has already exited."""
    from oh_my_grok import proctrack

    pidfile = tmp_path / "grandchild.pid"
    proc = subprocess.Popen(
        ["bash", "-c", f"sleep 30 & echo $! > {str(pidfile)!r}; exit 0"],
        start_new_session=True)
    proc.wait(timeout=5)
    deadline = time.time() + 2
    while time.time() < deadline and not pidfile.exists():
        time.sleep(0.05)
    grandchild = int(pidfile.read_text())
    proctrack.begin()
    try:
        proctrack.register(proc)
        proctrack.kill_all()
    finally:
        proctrack.end()
    alive = True
    deadline = time.time() + 2
    while time.time() < deadline:
        try:
            os.kill(grandchild, 0)
        except OSError:
            alive = False
            break
        time.sleep(0.05)
    assert alive is False


def test_doctor_does_not_list_locks_after_version_check_deadline(omg_home, tmp_path, monkeypatch):
    """Once the backup check deadline passes, doctor must not start another restic call."""
    from oh_my_grok import cli

    migrated = _run(["migrate"])
    assert migrated.returncode == 0, migrated.stderr
    calls = tmp_path / "restic.calls"
    fake = tmp_path / "slow-restic"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, time\n"
        f"open({str(calls)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "if 'version' in sys.argv:\n"
        "    time.sleep(1.5)\n"
        "    print('restic 0.19.1')\n"
    )
    fake.chmod(0o755)
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(policy.read_text())
    data["features"] = {"backup": "on"}
    data["backup_repo"] = str(repo)
    policy.write_text(json.dumps(data))
    monkeypatch.setenv("OMG_RESTIC_BIN", str(fake))
    monkeypatch.setenv("OMG_RESTIC_PASSWORD", "doctor-deadline-password")
    real_run = cli._doctor_run

    def _short(deadline, fn, *, seconds=cli._DOCTOR_CHECK_SECONDS):
        return real_run(deadline, fn, seconds=min(float(seconds), 0.3))

    monkeypatch.setattr(cli, "_doctor_run", _short)
    cli.cmd_doctor(type("Args", (), {"json": True})())
    time.sleep(2.0)
    text = calls.read_text() if calls.exists() else ""
    assert "version" in text
    assert "locks" not in text


def test_doctor_sigterm_leaves_no_restic_survivor(omg_home, tmp_path):
    """SIGTERM during restic version must not let the worker spawn a locks call."""
    migrated = _run(["migrate"])
    assert migrated.returncode == 0, migrated.stderr
    pidfile = tmp_path / "restic.pids"
    hang = tmp_path / "hang-restic"
    hang.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys, time\n"
        "open(" + repr(str(pidfile)) + ", 'a').write(str(os.getpid()) + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n"
        "time.sleep(30)\n"
    )
    hang.chmod(0o755)
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(policy.read_text())
    data["features"] = {"backup": "on"}
    data["backup_repo"] = str(repo)
    policy.write_text(json.dumps(data))
    env = os.environ.copy()
    env["OMG_RESTIC_BIN"] = str(hang)
    env["OMG_RESTIC_PASSWORD"] = "doctor-signal-password"
    env["OMG_WATCHDOG_AUTOSTART"] = "0"
    proc = subprocess.Popen([OMG, "doctor", "--json"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.time() + 20
        while time.time() < deadline and not pidfile.exists():
            time.sleep(0.05)
        assert pidfile.exists(), "hanging restic did not start"
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)

        def survivors():
            found = []
            for line in pidfile.read_text().splitlines():
                pid = int(line.split()[0])
                try:
                    os.kill(pid, 0)
                except OSError:
                    continue
                found.append(pid)
            return found

        assert survivors() == []
        time.sleep(5)
        assert survivors() == []
        assert "locks" not in pidfile.read_text()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_doctor_sigterm_kills_restic_child_and_grandchild(omg_home, tmp_path):
    """SIGTERM to omg doctor must not leave the restic child or its grandchild running."""
    migrated = _run(["migrate"])
    assert migrated.returncode == 0, migrated.stderr
    pidfile = tmp_path / "hang.pid"
    hang = tmp_path / "hang-restic"
    hang.write_text(
        "#!/usr/bin/env python3\n"
        "import os, subprocess, time\n"
        "child = subprocess.Popen(['sleep', '30'])\n"
        "open(" + repr(str(pidfile)) + ", 'w').write(str(os.getpid()) + ' ' + str(child.pid))\n"
        "time.sleep(30)\n"
    )
    hang.chmod(0o755)
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(policy.read_text())
    data["features"] = {"backup": "on"}
    data["backup_repo"] = str(repo)
    policy.write_text(json.dumps(data))
    env = os.environ.copy()
    env["OMG_RESTIC_BIN"] = str(hang)
    env["OMG_WATCHDOG_AUTOSTART"] = "0"
    proc = subprocess.Popen([OMG, "doctor", "--json"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.time() + 20
        while time.time() < deadline and not pidfile.exists():
            time.sleep(0.05)
        assert pidfile.exists(), "hanging restic did not start"
        child, grandchild = (int(part) for part in pidfile.read_text().split())
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)
        for pid in (child, grandchild):
            alive = True
            deadline = time.time() + 3
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except OSError:
                    alive = False
                    break
                time.sleep(0.05)
            assert alive is False, pid
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_doctor_timeout_kills_a_hanging_child(omg_home, tmp_path, monkeypatch):
    """A timed-out doctor check must not leave its subprocess running."""
    from oh_my_grok import cli

    migrated = _run(["migrate"])
    assert migrated.returncode == 0, migrated.stderr
    pidfile = tmp_path / "hang.pid"
    hang = tmp_path / "hang-restic"
    hang.write_text(
        "#!/usr/bin/env python3\n"
        "import os, time\n"
        f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        "time.sleep(30)\n"
    )
    hang.chmod(0o755)
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(policy.read_text())
    data["features"] = {"backup": "on"}
    data["backup_repo"] = str(repo)
    policy.write_text(json.dumps(data))
    monkeypatch.setenv("OMG_RESTIC_BIN", str(hang))
    real_run = cli._doctor_run

    def _short(deadline, fn, *, seconds=cli._DOCTOR_CHECK_SECONDS):
        return real_run(deadline, fn, seconds=min(float(seconds), 0.4))

    monkeypatch.setattr(cli, "_doctor_run", _short)
    args = type("Args", (), {"json": True})()
    cli.cmd_doctor(args)
    deadline = time.time() + 3
    child = None
    while time.time() < deadline and not pidfile.exists():
        time.sleep(0.05)
    assert pidfile.exists(), "hanging restic did not start"
    child = int(pidfile.read_text())
    alive = True
    deadline = time.time() + 3
    while time.time() < deadline:
        try:
            os.kill(child, 0)
        except OSError:
            alive = False
            break
        time.sleep(0.05)
    assert alive is False


def test_doctor_times_out_a_slow_check_as_warn(omg_home, monkeypatch, capsys):
    """A hung check must not consume the 90s doctor subprocess budget."""
    from oh_my_grok import cli, sandbox

    migrated = _run(["migrate"])
    assert migrated.returncode == 0, migrated.stderr

    def _hang():
        time.sleep(30)
        return sandbox.Probe(True, "bwrap", "late")

    monkeypatch.setattr(cli.sandbox, "probe", _hang)
    real_run = cli._doctor_run

    def _short(deadline, fn, *, seconds=cli._DOCTOR_CHECK_SECONDS):
        return real_run(deadline, fn, seconds=min(float(seconds), 0.3))

    monkeypatch.setattr(cli, "_doctor_run", _short)
    started = time.time()
    args = type("Args", (), {"json": True})()
    rc = cli.cmd_doctor(args)
    elapsed = time.time() - started
    assert elapsed < 20, elapsed
    assert rc in (0, 8)
    body = json.loads(capsys.readouterr().out)
    check = next(c for c in body["checks"] if c["check"] == "candidate_sandbox")
    assert check["status"] == "WARN" and check["ok"] is True
    assert "timed out" in check["detail"]


def test_doctor_reports_off_stale_and_alive(omg_home):
    migrated = _run(["migrate"])
    assert migrated.returncode == 0, migrated.stderr
    off = json.loads(_run(["doctor", "--json"]).stdout)
    check = next(c for c in off["checks"] if c["check"] == "watchdog")
    assert off["ok"] is True and check["ok"] is True and check["detail"] == "off"
    maintained = next(c for c in off["checks"] if c["check"] == "watchdog_maintenance")
    assert maintained["ok"] is True
    assert maintained["detail"] == "stall_check=never reconcile=never"

    _policy({"watchdog": "on"})
    # doctor itself must not bring the daemon up while this case asserts it is down
    down = json.loads(_run(["doctor", "--json"], {"OMG_WATCHDOG_AUTOSTART": "0"}).stdout)
    check = next(c for c in down["checks"] if c["check"] == "watchdog")
    assert check["ok"] is False and check["detail"] == "stale"
    stale = _run(["doctor", "--json"], {"OMG_WATCHDOG_AUTOSTART": "0"})
    assert stale.returncode == 8
    assert watchdog.status(get_paths())["alive"] is False

    paths = get_paths()
    lock = watchdog.InstanceLock(paths)
    assert lock.acquire()
    try:
        watchdog._write_heartbeat(paths, {"unix": time.time(), "mode": "on", "interval_seconds": 60, "steps": {}})
        up = _run(["doctor", "--json"], {"OMG_WATCHDOG_AUTOSTART": "0"})
        body = json.loads(up.stdout)
        check = next(c for c in body["checks"] if c["check"] == "watchdog")
        assert up.returncode == 0, [c for c in body["checks"] if not c["ok"]]
        assert check["detail"] == "alive" and body["info"]["watchdog"]["alive"] is True
    finally:
        lock.release()
        _run(["watchdog", "stop"], {"OMG_WATCHDOG_AUTOSTART": "0"})
    assert watchdog.status(paths)["alive"] is False


def test_session_watchdog_cleanup_ignores_processes_outside_this_session(omg_home, tmp_path):
    """A watchdog under another home is not this session's leak."""
    import sys

    conftest = sys.modules["conftest"]

    started = watchdog.start()
    try:
        assert started.get("ok") and started.get("pid")
        other_base = tmp_path / "other-session"
        other_base.mkdir()
        assert started["pid"] not in conftest._session_watchdog_leaks(set(), other_base)
        assert started["pid"] in conftest._watchdog_pids(under=omg_home)
    finally:
        watchdog.stop()


def test_serve_lock_ignores_a_live_pidfile_when_the_lock_is_free(omg_home):
    """A live pidfile is not enough. The instance lock must actually be held."""
    import sys

    paths = get_paths()
    paths.ensure()
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)", "watchdog", "oh_my_grok", "run"],
        env={**os.environ, "OMG_HOME": str(paths.root)})
    try:
        (paths.state_dir / "watchdog").mkdir(parents=True, exist_ok=True)
        watchdog._write_pid(paths, child.pid)
        assert watchdog._lock_busy(paths) is False
        held, early = watchdog._serve_lock(paths)
        assert early is None and held is not None
        held.release()
    finally:
        child.kill()
        child.wait(timeout=5)


def test_losing_daemon_exits_promptly_when_another_holder_owns_the_lock(omg_home):
    paths = get_paths()
    paths.ensure()
    lock = watchdog.InstanceLock(paths)
    assert lock.acquire()
    try:
        started = time.time()
        held, early = watchdog._serve_lock(paths)
        elapsed = time.time() - started
        assert held is None and early is not None and early["already_running"] is True
        assert elapsed < 1.0, elapsed
    finally:
        lock.release()


def test_lock_probe_does_not_block_a_starting_daemon(omg_home):
    """Polling _lock_busy must not steal the instance lock from a daemon acquire."""
    paths = get_paths()
    paths.ensure()
    stop = threading.Event()
    errors: list[str] = []

    def poll():
        while not stop.is_set():
            watchdog._lock_busy(paths)

    pollers = [threading.Thread(target=poll) for _ in range(4)]
    for thread in pollers:
        thread.start()
    try:
        for _ in range(20):
            lock = watchdog.InstanceLock(paths)
            if not lock.acquire(retry_seconds=1.0):
                errors.append("acquire failed while probes ran")
                break
            if not watchdog._lock_busy(paths):
                errors.append("held lock reported free")
            lock.release()
    finally:
        stop.set()
        for thread in pollers:
            thread.join(2)
    assert errors == []


def test_daemon_start_is_idempotent_and_ensure_recovers_a_stale_pidfile(omg_home):
    once = _run(["watchdog", "run", "--once", "--json"])
    assert once.returncode == 0, once.stderr
    beat = json.loads(watchdog.heartbeat_path(get_paths()).read_text())
    assert beat["mode"] == "off" and beat["steps"]["reconcile"]["skipped"] is True

    started = _run(["watchdog", "start", "--interval", "3600", "--json"])
    try:
        assert started.returncode == 0, started.stderr + started.stdout
        first = json.loads(started.stdout)
        assert first["started"] is True and first["pid"]
        again = json.loads(_run(["watchdog", "start", "--json"]).stdout)
        assert again["already_running"] is True and again["pid"] == first["pid"]
        ensured = json.loads(_run(["watchdog", "ensure", "--json"]).stdout)
        assert ensured["already_running"] is True and ensured["pid"] == first["pid"]
        status = _run(["watchdog", "status", "--json"])
        assert status.returncode == 0
        assert json.loads(status.stdout)["alive"] is True
    finally:
        _run(["watchdog", "stop"])

    stopped = _run(["watchdog", "status", "--json"])
    assert stopped.returncode == 3 and json.loads(stopped.stdout)["alive"] is False
    assert json.loads(_run(["watchdog", "stop", "--json"]).stdout)["already_stopped"] is True

    watchdog._pid_path(get_paths()).write_text(json.dumps({"pid": 2_100_000_000}))
    try:
        recovered = json.loads(_run(["watchdog", "ensure", "--interval", "3600", "--json"]).stdout)
        assert recovered["ok"] is True and recovered["pid"] != 2_100_000_000
        assert recovered["pid"]
        assert json.loads(watchdog._pid_path(get_paths()).read_text())["pid"] == recovered["pid"]
    finally:
        _run(["watchdog", "stop"])


def test_negative_interval_is_rejected(omg_home):
    assert _run(["watchdog", "run", "--interval", "0"]).returncode == 2
