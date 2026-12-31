import json
import os
import shutil
import signal
import sys
import time
from pathlib import Path

import pytest

CODE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(CODE_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))


def _watchdog_pids(*, under: Path | None = None) -> list[int]:
    """PIDs of oh-my-grok watchdog daemons, optionally limited to one runtime root."""
    found = []
    proc = Path("/proc")
    if not proc.is_dir():
        return found
    root = under.resolve() if under is not None else None
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        command = raw.replace(b"\x00", b" ").decode("utf-8", "replace")
        if "watchdog" not in command or ("oh_my_grok" not in command and "omg" not in command):
            continue
        if " run" not in command and not command.rstrip().endswith("run"):
            continue
        if root is not None:
            home = _process_home(pid)
            if home is None or not (home == root or root in home.parents):
                continue
        found.append(pid)
    return found


def _process_home(pid: int) -> Path | None:
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return None
    home = ""
    legacy = ""
    for item in raw.split(b"\x00"):
        if b"=" not in item:
            continue
        key, _, value = item.partition(b"=")
        name = key.decode("utf-8", "replace")
        if name == "OMG_HOME" and not home:
            home = value.decode("utf-8", "replace")
        elif name == "OMO_HOME" and not legacy:
            legacy = value.decode("utf-8", "replace")
    chosen = home or legacy
    if chosen:
        return Path(chosen).resolve()
    return None


def _stop_pids(pids: list[int]) -> None:
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            continue
    deadline = time.time() + 2
    while time.time() < deadline and any(_pid_alive(pid) for pid in pids):
        time.sleep(0.05)
    for pid in pids:
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                continue


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


@pytest.fixture(autouse=True)
def _no_stray_watchdog(tmp_path):
    """Fail and clean up if a test leaves a watchdog daemon running under its temp root."""
    yield
    leaked = _watchdog_pids(under=tmp_path)
    if leaked:
        _stop_pids(leaked)
        pytest.fail(f"watchdog processes left behind: {leaked}")


def _pid_starttime(pid: int) -> str:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return ""
    close = stat.rfind(")")
    fields = stat[close + 2:].split()
    return fields[19] if len(fields) > 19 else ""


def _session_watchdog_leaks(before: set[tuple[int, str]], base: Path) -> list[int]:
    """Watchdogs started under this session's temp root after the session began."""
    leaked = []
    for pid in _watchdog_pids(under=base):
        if (pid, _pid_starttime(pid)) not in before:
            leaked.append(pid)
    return leaked


@pytest.fixture(scope="session", autouse=True)
def _session_watchdog_guard(tmp_path_factory):
    """Fail and clean up only watchdogs this session started under its own temp root."""
    base = tmp_path_factory.getbasetemp().resolve()
    before = {(pid, _pid_starttime(pid)) for pid in _watchdog_pids(under=base)}
    yield
    leaked = _session_watchdog_leaks(before, base)
    if leaked:
        _stop_pids(leaked)
        pytest.fail(f"watchdog processes survived the suite: {leaked}")


@pytest.fixture
def omg_home(tmp_path, monkeypatch):
    """Isolated runtime root + config dir per test (never touches the real state/)."""
    home = tmp_path / "home"
    cfg = tmp_path / "config"
    home.mkdir()
    cfg.mkdir()
    for f in ("verifiers.json", "bots.json"):
        shutil.copy(CODE_ROOT / "config" / f, cfg / f)
    (cfg / "policy.json").write_text(json.dumps({"backoff_base_seconds": 10, "backoff_cap_seconds": 120}))
    monkeypatch.setenv("OMG_HOME", str(home))
    monkeypatch.setenv("OMG_CONFIG_DIR", str(cfg))
    monkeypatch.delenv("OMG_ALLOW_INSECURE_HOOKS", raising=False)
    monkeypatch.delenv("OMO_ALLOW_INSECURE_HOOKS", raising=False)
    return home


@pytest.fixture
def harness(omg_home):
    from helpers import Harness
    h = Harness()
    yield h
    h.close()
