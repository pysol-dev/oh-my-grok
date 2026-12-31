"""Watchdog ensure-on-invoke: policy, stop marker, opt-out, single flight, temp homes."""
import argparse
import json
import os
import subprocess
import threading
import time
from pathlib import Path

from oh_my_grok import watchdog
from oh_my_grok.cli import _prepare_watchdog, cmd_restore, cmd_watchdog_run
from oh_my_grok.paths import Paths, get_paths

ROOT = Path(__file__).resolve().parents[2]
OMG = str(ROOT / "omg")


def _policy(feats, **extra):
    path = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(path.read_text())
    data["features"] = feats
    data.update(extra)
    path.write_text(json.dumps(data))


def _run(args, extra_env=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run([OMG, *args], capture_output=True, text=True, env=env, timeout=90, check=False)


class _Proc:
    def __init__(self):
        self.pid = 424242


def test_missing_omg_home_does_not_create_or_start(tmp_path, monkeypatch):
    missing = tmp_path / "deleted-home"
    monkeypatch.setenv("OMG_HOME", str(missing))
    monkeypatch.setenv("OMG_CONFIG_DIR", str(tmp_path / "config"))
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "policy.json").write_text(json.dumps({"features": {"watchdog": "on"}}))
    spawned = []
    monkeypatch.setattr(watchdog.subprocess, "Popen", lambda *a, **k: spawned.append(1) or _Proc())
    monkeypatch.setattr(watchdog, "_pytest_blocks_autostart", lambda paths: False)
    result = watchdog.ensure_on_invoke()
    assert result["started"] is False and result["reason"] == "missing_home"
    assert spawned == []
    assert not missing.exists()


def test_off_opt_out_and_stop_marker_do_not_spawn(omg_home, monkeypatch):
    spawned = []
    monkeypatch.setattr(watchdog.subprocess, "Popen", lambda *a, **k: spawned.append(1) or _Proc())
    assert watchdog.ensure_on_invoke()["reason"] == "off"
    assert spawned == []

    _policy({"watchdog": "on"})
    monkeypatch.setenv("OMG_WATCHDOG_AUTOSTART", "0")
    assert watchdog.ensure_on_invoke()["reason"] == "opt_out"
    monkeypatch.delenv("OMG_WATCHDOG_AUTOSTART")
    monkeypatch.setenv("OMO_WATCHDOG_AUTOSTART", "off")
    assert watchdog.ensure_on_invoke()["reason"] == "opt_out"
    monkeypatch.delenv("OMO_WATCHDOG_AUTOSTART")

    watchdog.stop()
    assert watchdog.stop_intended()
    assert watchdog.ensure_on_invoke()["reason"] == "stopped"
    assert spawned == []
    watchdog.clear_stop_intent()
    started = watchdog.ensure_on_invoke()
    assert started["started"] is True and started["reason"] == "started"
    assert len(spawned) == 1


def test_held_lock_does_not_spawn_again(omg_home, monkeypatch):
    _policy({"watchdog": "on"})
    paths = get_paths()
    paths.ensure()
    lock = watchdog.InstanceLock(paths)
    assert lock.acquire()
    spawned = []
    monkeypatch.setattr(watchdog.subprocess, "Popen", lambda *a, **k: spawned.append(1) or _Proc())
    try:
        res = watchdog.ensure_on_invoke()
        assert res["reason"] == "alive" and res["already_running"] is True
        assert spawned == []
    finally:
        lock.release()


def test_concurrent_ensure_spawns_once(omg_home, monkeypatch):
    _policy({"watchdog": "on"})
    entered = threading.Event()
    release = threading.Event()
    calls = []

    def popen(*_args, **_kwargs):
        calls.append(1)
        entered.set()
        assert release.wait(2)
        return _Proc()

    monkeypatch.setattr(watchdog.subprocess, "Popen", popen)
    errors = []

    def run():
        try:
            watchdog.ensure_on_invoke()
        except Exception as exc:  # noqa: BLE001 - the test records it
            errors.append(exc)

    first = threading.Thread(target=run)
    second = threading.Thread(target=run)
    first.start()
    assert entered.wait(2)
    second.start()
    second.join(2)
    release.set()
    first.join(2)
    assert errors == []
    assert calls == [1]
    assert not second.is_alive()


def test_pytest_does_not_start_a_watchdog_in_the_checkout(omg_home, monkeypatch):
    _policy({"watchdog": "on"})
    checkout = ROOT
    paths = Paths(root=checkout, config_dir=Path(os.environ["OMG_CONFIG_DIR"]))
    spawned = []
    monkeypatch.setattr(watchdog.subprocess, "Popen", lambda *a, **k: spawned.append(1) or _Proc())
    res = watchdog.ensure_on_invoke(paths)
    assert res["reason"] == "test_suite"
    assert spawned == []
    assert not (checkout / "state" / "watchdog" / "spawn.lock").exists()


def test_pytest_blocks_a_checkout_that_lives_under_tmp(monkeypatch):
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "tests/unit/test_watchdog_ensure.py::x")
    checkout = Path("/tmp/oh-my-grok-checkout")
    assert watchdog._pytest_blocks_autostart(Paths(root=checkout, config_dir=checkout / "config")) is True
    fixture = Path("/tmp/pytest-of-user/pytest-1/test_x0/home")
    assert watchdog._pytest_blocks_autostart(Paths(root=fixture, config_dir=fixture / "config")) is False


def test_reused_pid_from_another_home_is_not_this_watchdog(omg_home, monkeypatch, tmp_path):
    paths = get_paths()
    paths.ensure()
    other = tmp_path / "other-home"
    other.mkdir()
    watchdog._write_pid(paths, os.getpid())
    monkeypatch.setattr(watchdog, "_cmdline", lambda _pid: "python -m oh_my_grok.cli watchdog run")
    monkeypatch.setattr(watchdog, "_process_home", lambda _pid: other.resolve())

    def fake_kill(pid, sig):
        if sig != 0:
            raise AssertionError(f"stop signalled a watchdog from another home: {pid} {sig}")

    monkeypatch.setattr(os, "kill", fake_kill)
    assert watchdog._is_watchdog_process(os.getpid(), paths) is False
    assert watchdog.status(paths)["alive"] is False
    stopped = watchdog.stop(paths)
    assert stopped["already_stopped"] is True
    monkeypatch.setattr(watchdog, "_process_home", lambda _pid: paths.root.resolve())
    assert watchdog._is_watchdog_process(os.getpid(), paths) is True


def test_spawned_run_obeys_a_stop_marker_and_foreground_run_clears_it(omg_home, monkeypatch):
    _policy({"watchdog": "on"})
    watchdog.mark_stop_intent()
    monkeypatch.setenv("OMG_WATCHDOG_FROM_ENSURE", "1")
    args = argparse.Namespace(fn=cmd_watchdog_run)
    _prepare_watchdog(args)
    assert args.watchdog_suppressed is True
    assert watchdog.stop_intended()

    monkeypatch.delenv("OMG_WATCHDOG_FROM_ENSURE")
    foreground = argparse.Namespace(fn=cmd_watchdog_run)
    _prepare_watchdog(foreground)
    assert not getattr(foreground, "watchdog_suppressed", False)
    assert not watchdog.stop_intended()


def test_spawned_child_does_not_serve_after_stop_wins_the_lock(omg_home, monkeypatch):
    monkeypatch.setenv("OMG_WATCHDOG_FROM_ENSURE", "1")
    watchdog.mark_stop_intent()
    lock, early = watchdog._serve_lock(get_paths())
    assert lock is None and early is not None and early["stopped"] is True
    assert watchdog.status()["alive"] is False


def test_stop_observes_a_spawned_child_that_is_taking_the_instance_lock(omg_home, monkeypatch):
    monkeypatch.setenv("OMG_WATCHDOG_FROM_ENSURE", "1")
    paths = get_paths()
    paths.ensure()
    entered = threading.Event()
    release = threading.Event()
    real_acquire = watchdog.InstanceLock.acquire

    def slow_acquire(self, *, retry_seconds=0.0):
        entered.set()
        assert release.wait(2)
        return real_acquire(self, retry_seconds=retry_seconds)

    killed = []
    monkeypatch.setattr(watchdog.InstanceLock, "acquire", slow_acquire)
    monkeypatch.setattr(watchdog, "_is_watchdog_process", lambda pid, paths=None: pid == os.getpid())
    monkeypatch.setattr(os, "kill", lambda pid, sig: killed.append((pid, sig)))
    holder: dict = {}

    def child():
        holder["pair"] = watchdog._serve_lock(paths)

    runner = threading.Thread(target=child)
    runner.start()
    assert entered.wait(2)
    stopper = threading.Thread(target=lambda: holder.__setitem__("stop", watchdog.stop(paths, timeout=1.0)))
    stopper.start()
    time.sleep(0.15)
    assert stopper.is_alive()
    release.set()
    runner.join(2)
    stopper.join(3)
    lock, early = holder["pair"]
    try:
        assert early is None and lock is not None
        assert any(pid == os.getpid() for pid, _sig in killed)
        assert holder["stop"]["already_stopped"] is False
    finally:
        if lock is not None:
            lock.release()


def test_restore_does_not_autostart_and_refuses_a_live_watchdog(omg_home, monkeypatch):
    from oh_my_grok.cli import EXIT_ABORTED
    _policy({"watchdog": "on"})
    spawned = []
    monkeypatch.setattr(watchdog.subprocess, "Popen", lambda *a, **k: spawned.append(1) or _Proc())
    _prepare_watchdog(argparse.Namespace(fn=cmd_restore))
    assert spawned == []
    paths = get_paths()
    paths.ensure()
    lock = watchdog.InstanceLock(paths)
    assert lock.acquire()
    try:
        monkeypatch.setattr("oh_my_grok.cli._confirm", lambda *_a, **_k: True)
        assert cmd_restore(argparse.Namespace(src=str(paths.db_path), json=False)) == EXIT_ABORTED
    finally:
        lock.release()


def test_status_starts_the_daemon_and_stop_does_not_restart_it(omg_home):
    _policy({"watchdog": "on"})
    paths = get_paths()
    try:
        status = _run(["status", "--json"])
        assert status.returncode == 0, status.stderr
        assert "started" not in status.stderr
        deadline = time.time() + 15
        alive = None
        while time.time() < deadline:
            alive = watchdog.status(paths)
            if alive["alive"] and alive["heartbeat"] is not None:
                break
            time.sleep(0.05)
        assert alive is not None and alive["alive"] is True and alive["pid"]
        stopped = _run(["watchdog", "stop", "--json"])
        assert stopped.returncode == 0, stopped.stderr
        assert json.loads(stopped.stdout)["stopped"] is True
        assert watchdog.stop_intended(paths)
        again = _run(["status", "--json"])
        assert again.returncode == 0, again.stderr
        deadline = time.time() + 1.5
        while time.time() < deadline:
            assert watchdog.status(paths)["alive"] is False
            time.sleep(0.1)
    finally:
        subprocess.run([OMG, "watchdog", "stop"], capture_output=True, text=True, env=os.environ.copy(),
                       timeout=30, check=False)
