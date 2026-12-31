"""Track subprocesses started by ``omg doctor`` so a timed-out check can kill them.

Doctor runs slow checks on a worker thread. If that thread is abandoned, a child
started with ``start_new_session`` would otherwise outlive the doctor process.
"""
from __future__ import annotations

import errno
import os
import signal
import subprocess
import threading
import time
from typing import Any

_lock = threading.Lock()
_active = False
_deadline: float | None = None
_refuse = False
_refused_threads: set[int] = set()
_children: list[tuple[subprocess.Popen[Any], int]] = []


def begin() -> None:
    global _active, _deadline, _refuse
    with _lock:
        _active = True
        _deadline = None
        _refuse = False
        _refused_threads.clear()
        _children.clear()


def set_deadline(deadline: float | None) -> None:
    global _deadline
    with _lock:
        _deadline = deadline


def expired() -> bool:
    if _refuse or threading.get_ident() in _refused_threads:
        return True
    with _lock:
        deadline = _deadline
        active = _active
    return active and deadline is not None and time.monotonic() >= deadline


def refuse_spawns() -> None:
    """Refuse new children for the whole doctor process. Safe in a signal handler."""
    global _refuse, _deadline
    _refuse = True
    _deadline = 0.0


def refuse_thread(thread_id: int) -> None:
    """Refuse new children from one timed-out check worker."""
    _refused_threads.add(thread_id)


def release_thread(thread_id: int) -> None:
    _refused_threads.discard(thread_id)


def end() -> None:
    global _active
    kill_all()
    with _lock:
        _active = False


def active() -> bool:
    return _active


def register(proc: subprocess.Popen[Any]) -> None:
    if not _active:
        return
    with _lock:
        # start_new_session makes the child pid the process-group id. Record it
        # now: getpgid fails after the direct child has already exited.
        _children.append((proc, proc.pid))


def unrecord(proc: subprocess.Popen[Any]) -> None:
    """Drop a child that finished and was reaped, so its pid cannot be killed later."""
    with _lock:
        _children[:] = [item for item in _children if item[0] is not proc]


def kill_all() -> None:
    with _lock:
        children = list(_children)
    for proc, pgid in children:
        _kill_group(proc, pgid)
    with _lock:
        for item in children:
            if item in _children:
                _children.remove(item)


def kill_one(proc: subprocess.Popen[Any]) -> None:
    """Kill one child's process group without refusing later doctor checks."""
    _kill_group(proc, proc.pid)


def kill_recorded() -> None:
    """Signal-handler path: refuse further spawns, then kill tracked groups.

    This does not take the tracking lock. ``refuse_spawns`` is only for process
    exit. A timed-out check kills its own child with ``kill_one``.
    """
    refuse_spawns()
    children = list(_children)
    for _proc, pgid in children:
        # A reaped leader is still a safe killpg target while the group lives.
        # ESRCH means the group is already empty.
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            continue


def _kill_group(proc: subprocess.Popen[Any], pgid: int | None = None) -> None:
    group = proc.pid if pgid is None else pgid
    # Linux does not reuse a pid while it is still a live process-group id.
    # A reaped leader is safe to killpg while any member of that group is alive.
    # ESRCH means the group is empty, and only then is the record dropped.
    try:
        os.killpg(group, signal.SIGKILL)
    except ProcessLookupError:
        unrecord(proc)
        return
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            unrecord(proc)
            return
        if proc.returncode is None:
            try:
                proc.kill()
            except (ProcessLookupError, OSError):
                return
    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        return
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        unrecord(proc)
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            unrecord(proc)


def run(argv: list[str], *, timeout: float, env: dict[str, str] | None = None,
        text: bool = True) -> subprocess.CompletedProcess[str]:
    """``subprocess.run`` that starts a new session and dies with a doctor timeout."""
    if expired():
        raise subprocess.TimeoutExpired(argv, 0)
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        start_new_session=True, text=text)
    register(proc)
    if expired():
        _kill_group(proc, proc.pid)
        raise subprocess.TimeoutExpired(argv, 0)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        stdout, stderr = proc.communicate(timeout=1)
        raise
    unrecord(proc)
    return subprocess.CompletedProcess(argv, proc.returncode or 0, stdout, stderr)


def remaining(default: float, deadline: float | None) -> float:
    if deadline is None:
        return default
    return max(0.1, min(default, deadline - time.monotonic()))
