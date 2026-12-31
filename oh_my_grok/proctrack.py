"""Track subprocesses started by ``omg doctor`` so a timed-out check can kill them.

Doctor runs slow checks on a worker thread. If that thread is abandoned, a child
started with ``start_new_session`` would otherwise outlive the doctor process.
"""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from typing import Any

_lock = threading.Lock()
_active = False
_deadline: float | None = None
_children: list[subprocess.Popen[Any]] = []


def begin() -> None:
    global _active, _deadline
    with _lock:
        _active = True
        _deadline = None
        _children.clear()


def set_deadline(deadline: float | None) -> None:
    global _deadline
    with _lock:
        _deadline = deadline


def expired() -> bool:
    with _lock:
        deadline = _deadline
        active = _active
    return active and deadline is not None and time.monotonic() >= deadline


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
        _children.append(proc)


def kill_all() -> None:
    with _lock:
        children = list(_children)
        _children.clear()
    for proc in children:
        _kill_group(proc)


def _kill_group(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            return
    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        return


def run(argv: list[str], *, timeout: float, env: dict[str, str] | None = None,
        text: bool = True) -> subprocess.CompletedProcess[str]:
    """``subprocess.run`` that starts a new session and dies with a doctor timeout."""
    if expired():
        raise subprocess.TimeoutExpired(argv, 0)
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        start_new_session=True, text=text)
    register(proc)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        stdout, stderr = proc.communicate(timeout=1)
        raise
    return subprocess.CompletedProcess(argv, proc.returncode or 0, stdout, stderr)


def remaining(default: float, deadline: float | None) -> float:
    if deadline is None:
        return default
    return max(0.1, min(default, deadline - time.monotonic()))
