"""Deterministic stall-guard and reconcile alerts for the watchdog tick.

This replaces the ``omg-stall-guard`` and ``omg-reconcile`` Grok Bot routines. The scan is ordinary
code. On a job that is not ``done``, ``failed``, or ``cancelled`` it reports:

- a Hephaestus task in ``awaiting_resume``
- any other non-terminal task, or a ``pending`` / ``sending`` / ``retry_wait`` dispatch, idle for
  ``stall_guard_stale_seconds`` (default 15 minutes)
- a live-fixture harness log under ``state/logs`` whose name contains ``live`` or ``fixture``, whose
  last result token is ``TIMEOUT``, and whose recorded time is inside ``stall_guard_log_window_seconds``
  (default one day). The recorded time is the latest timestamp carried in the log (JSON fields and
  ISO timestamps on plain-text lines), then a ``YYYYMMDD-HHMM`` timestamp in the filename, read as UTC.
  ``omg test live --json`` stores the time as ``created_at`` on each gate. Future timestamps are clamped
  to now so clock skew cannot keep a log in-window. If no timestamp can be parsed, the file mtime is
  the fallback only when it is trustworthy: a restore writes ``state/restore.marker``, and a log whose
  mtime is not newer than that marker is not alerted on mtime alone. A parsed time outside the window
  is not an alert. The body does not also have to contain those words. The dedupe
  identity stays ``live_fixture_timeout:<name>``. A delivered alert still stamped with the file mtime is
  not sent again when the log's recorded time is at or before that alert.

A ``working`` task with an unexpired lease is not stale. A ``queued`` task is not stale while every
unfinished dependency is still non-terminal (queued, dispatched, awaiting resume, working, submitted,
or blocked). A dependency that is ``failed``, ``rejected``, or ``cancelled`` is not a wait: the child
is reported once it has been idle for the threshold. A dependency that has ``passed`` is not a wait.

Delivery is an accepted POST (HTTP 2xx) through ``Engine.post_role_hook("hephaestus")``, and only when
``features.watchdog`` is ``on``. ``shadow`` records the finding and does not POST. A shadow note, a
missing hook, or a POST that was not accepted stays eligible and retries with the watchdog backoff
until ``watchdog_wake_cap``. There is no separate feature flag. ``off`` does not call this module.

Nothing here opens ``state/secrets/hooks.json`` except the existing hook helpers on the send path, and
those helpers' errors are not copied into the event, the heartbeat, or the log.
"""
from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

from . import db
from .config import canonical_json, load_policy
from .engine import PAYLOAD_SCHEMA_VERSION, Engine
from .hooks import hook_status
from .states import JOB_TERMINAL, TASK_TERMINAL

_UNSUCCESSFUL = frozenset({"failed", "rejected", "cancelled"})

_RESULT = re.compile(r"\b(TIMEOUT|PASSED|FAILED|NOT RUN)\b")
# live-fixture-20261113-1405.json and the same stamp with seconds.
_FILENAME_STAMP = re.compile(r"(?<![0-9])(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})?(?![0-9])")
# A top-level record time is the log's own clock. The live harness has none; it puts
# db.utcnow on each gate as created_at. Activity keys are used only when no record key parses.
_RECORD_KEYS = (
    "recorded_at", "finished_at", "ended_at", "completed_at", "generated_at", "written_at",
    "timestamp", "time", "ts",
)
_ACTIVITY_KEYS = ("created_at", "updated_at", "started_at")
_CLOCK_KEYS = frozenset(_RECORD_KEYS + _ACTIVITY_KEYS)
_ANOMALY_COUNTS = ("expired_leases", "uncertain_sends", "rewakes", "blocked")
_OPEN_DISPATCH = ("pending", "sending", "retry_wait")
_SKIP_LOG_PREFIXES = ("watchdog.log", "hook_serve")
_STAMP_BYTES = 1_048_576
_WALK_DEPTH = 8
_LINE_CLOCK = re.compile(
    r"(?<![0-9])(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_JSON_CLOCK = re.compile(
    r'"(?:' + "|".join(_CLOCK_KEYS) + r')"\s*:\s*"([^"]+)"'
)
_JSON_CLOCK_NUM = re.compile(
    r'"(?:' + "|".join(_CLOCK_KEYS) + r')"\s*:\s*([0-9]{10}(?:\.[0-9]+)?)'
)


def _age_seconds(iso: str | None, now: float) -> float | None:
    """Wall-clock age of a ``db.utcnow`` timestamp. ``None`` when the text is missing or unparseable."""
    if not iso or not isinstance(iso, str):
        return None
    text = iso[:-1] + "+00:00" if iso.endswith("Z") else iso
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return now - parsed.timestamp()


def interval_elapsed(last_unix: object, now: float, interval: float) -> bool:
    """True when ``last_unix`` is missing or at least ``interval`` seconds before ``now``."""
    if isinstance(last_unix, bool) or not isinstance(last_unix, (int, float)):
        return True
    return now - float(last_unix) >= float(interval)


def scan(engine: Engine, *, now: float) -> list[dict]:
    """Read-only findings. Does not read the secrets directory."""
    policy = load_policy(engine.paths.config_dir)
    stale = float(policy["stall_guard_stale_seconds"])
    window = float(policy["stall_guard_log_window_seconds"])
    findings = _task_findings(engine, now=now, stale_seconds=stale)
    seen = {item["task_id"] for item in findings if item.get("task_id")}
    findings.extend(_dispatch_findings(engine, now=now, stale_seconds=stale, skip_tasks=seen))
    findings.extend(_timeout_logs(engine.paths.logs_dir, now=now, window=window))
    return findings


def reconcile_finding(engine: Engine, report: dict | None) -> dict | None:
    """One alert token for a non-zero reconcile recovery. ``None`` when the pass was quiet."""
    counts = _anomaly_counts(report)
    if not counts:
        return None
    row = engine._one(
        "SELECT MAX(id) AS m FROM events WHERE kind IN "
        "('lease_expired','dispatch_uncertain','rewake','reconcile_error')")
    marker = None if row is None or row["m"] is None else int(row["m"])
    return {
        "identity": "reconcile",
        "state": canonical_json({"counts": counts, "marker": marker}),
        "criterion": "reconcile",
        "anomaly": counts,
    }


def act(engine: Engine, findings: list[dict], *, now: float, wake: bool) -> dict:
    """Record each new finding. POST only when ``wake`` is true and Hephaestus has a hook.

    A record counts as delivered only after an accepted (2xx) POST, or when a stall wake already
    POSTed that same Hephaestus dispatch. Shadow notes, a missing hook, and a rejected or failed
    POST stay eligible. Failures back off and stop after ``watchdog_wake_cap`` attempts. The same
    state is not written again while it is still waiting.
    """
    policy = load_policy(engine.paths.config_dir)
    counts = {"found": len(findings), "sent": 0, "shadow": 0, "deduped": 0, "no_hook": 0, "covered": 0,
              "backoff": 0, "capped": 0}
    hook = _hephaestus_configured(engine) if wake else False
    for finding in findings:
        previous = _previous(engine, finding["identity"])
        if previous and previous.get("state") == finding["state"] and previous.get("delivered"):
            counts["deduped"] += 1
            continue
        if _legacy_log_covers(previous, finding) or _clamped_future_covers(
                previous, finding, now=now, logs_dir=engine.paths.logs_dir):
            attempts = previous.get("attempts") if previous else 0
            if isinstance(attempts, bool) or not isinstance(attempts, int):
                attempts = 0
            _record(engine, finding, now=now, reason="migrated", sent=False, delivered=True, shadow=False,
                    attempts=attempts)
            counts["deduped"] += 1
            continue
        same = previous if previous and previous.get("state") == finding["state"] else None
        if not wake:
            if same and same.get("shadow"):
                counts["deduped"] += 1
                continue
            _record(engine, finding, now=now, reason="shadow", sent=False, delivered=False, shadow=True)
            counts["shadow"] += 1
            continue
        if _covered_by_stall_wake(engine, finding):
            _record(engine, finding, now=now, reason="covered", sent=False, delivered=True, shadow=False)
            counts["covered"] += 1
            continue
        if not hook:
            if same and same.get("reason") == "no_hook":
                counts["deduped"] += 1
                continue
            _record(engine, finding, now=now, reason="no_hook", sent=False, delivered=False, shadow=False)
            counts["no_hook"] += 1
            continue
        attempts = int(same.get("attempts") or 0) if same else 0
        if same and same.get("reason") == "capped":
            counts["deduped"] += 1
            continue
        if attempts >= int(policy["watchdog_wake_cap"]):
            _record(engine, finding, now=now, reason="capped", sent=False, delivered=False, shadow=False,
                    attempts=attempts)
            counts["capped"] += 1
            continue
        if same and same.get("reason") == "failed":
            wait = _backoff_seconds(policy, attempts)
            last = same.get("at")
            if isinstance(last, (int, float)) and not isinstance(last, bool) and now < float(last) + wait:
                counts["backoff"] += 1
                continue
        posted = _post(engine, finding)
        delivered = bool(posted.get("accepted"))
        attempts += 1
        reason = "sent" if delivered else "failed"
        _record(engine, finding, now=now, reason=reason, sent=delivered, delivered=delivered, shadow=False,
                http_status=posted.get("http_status"), attempts=attempts)
        if delivered:
            counts["sent"] += 1
    return counts


def _anomaly_counts(report: dict | None) -> dict[str, int]:
    if not isinstance(report, dict):
        return {}
    counts: dict[str, int] = {}
    for name in _ANOMALY_COUNTS:
        value = _whole(report.get(name))
        if value:
            counts[name] = value
    dispatch = report.get("dispatch")
    if isinstance(dispatch, dict):
        failed = _whole(dispatch.get("failed"))
        if failed:
            counts["dispatch_failed"] = failed
    return counts


def _backoff_seconds(policy: dict, attempts: int) -> float:
    """Wait before retrying a failed POST. ``attempts`` is how many tries already failed."""
    if attempts <= 0:
        return 0.0
    base = float(policy["backoff_base_seconds"])
    cap = float(policy["backoff_cap_seconds"])
    return min(base * (2 ** (attempts - 1)), cap)


def _whole(value: object) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and value > 0:
        return int(value)
    return 0


def _task_findings(engine: Engine, *, now: float, stale_seconds: float) -> list[dict]:
    jobs = tuple(JOB_TERMINAL)
    tasks = tuple(TASK_TERMINAL)
    rows = engine._all(
        "SELECT t.id, t.job_id, t.role, t.status, t.updated_at, t.lease_expires_at, t.current_dispatch_id "
        "FROM tasks t JOIN jobs j ON j.id=t.job_id "
        f"WHERE j.phase NOT IN ({','.join('?' * len(jobs))}) "
        f"AND t.status NOT IN ({','.join('?' * len(tasks))}) ORDER BY t.id",
        (*jobs, *tasks))
    found = []
    for row in rows:
        if row["role"] == "hephaestus" and row["status"] == "awaiting_resume":
            found.append(_task_item(row, "awaiting_resume"))
            continue
        if _leased(row, now):
            continue
        # A queued task is waiting on purpose only while a dependency is still open. A failed,
        # rejected, or cancelled dependency will never pass, so the child is a stall.
        if row["status"] == "queued" and _waiting_on_deps(engine, row["id"]):
            continue
        age = _age_seconds(row["updated_at"], now)
        if age is not None and age >= stale_seconds:
            found.append(_task_item(row, "stale_task"))
    return found


def _dispatch_findings(engine: Engine, *, now: float, stale_seconds: float, skip_tasks: set[str]) -> list[dict]:
    jobs = tuple(JOB_TERMINAL)
    tasks = tuple(TASK_TERMINAL)
    open_states = _OPEN_DISPATCH
    rows = engine._all(
        "SELECT d.id, d.job_id, d.task_id, d.role, d.status, d.updated_at, d.superseded "
        "FROM dispatch_outbox d JOIN tasks t ON t.id=d.task_id JOIN jobs j ON j.id=d.job_id "
        f"WHERE d.superseded=0 AND d.status IN ({','.join('?' * len(open_states))}) "
        f"AND j.phase NOT IN ({','.join('?' * len(jobs))}) "
        f"AND t.status NOT IN ({','.join('?' * len(tasks))}) ORDER BY d.id",
        (*open_states, *jobs, *tasks))
    found = []
    for row in rows:
        if row["task_id"] in skip_tasks:
            continue
        if _task_status(engine, row["task_id"]) == "queued" and _waiting_on_deps(engine, row["task_id"]):
            continue
        age = _age_seconds(row["updated_at"], now)
        if age is None or age < stale_seconds:
            continue
        found.append({
            "identity": f"stale_dispatch:{row['id']}",
            "state": f"{row['status']}:{row['updated_at']}",
            "criterion": "stale_dispatch",
            "job_id": row["job_id"],
            "task_id": row["task_id"],
            "dispatch_id": row["id"],
            "role": row["role"],
            "status": row["status"],
        })
    return found


def _task_item(row, criterion: str) -> dict:
    dispatch_id = row["current_dispatch_id"] or ""
    return {
        "identity": f"{criterion}:{row['id']}",
        "state": f"{row['status']}:{dispatch_id}:{row['updated_at']}",
        "criterion": criterion,
        "job_id": row["job_id"],
        "task_id": row["id"],
        "dispatch_id": row["current_dispatch_id"],
        "role": row["role"],
        "status": row["status"],
    }


def _waiting_on_deps(engine: Engine, task_id: str) -> bool:
    """True when the task is still blocked by a non-terminal dependency.

    ``failed``, ``rejected``, and ``cancelled`` are not waits: the scheduler will never dispatch
    the child, so the child is reported once it is idle. ``passed`` is not a wait either.
    """
    rows = engine._all(
        "SELECT d.status FROM task_deps x JOIN tasks d ON d.id=x.depends_on WHERE x.task_id=?",
        (task_id,))
    statuses = [row["status"] for row in rows]
    if any(status in _UNSUCCESSFUL for status in statuses):
        return False
    return any(status not in TASK_TERMINAL for status in statuses)


def _task_status(engine: Engine, task_id: str) -> str | None:
    row = engine._one("SELECT status FROM tasks WHERE id=?", (task_id,))
    if row is None:
        return None
    status = row["status"]
    return status if isinstance(status, str) else None


def _leased(row, now: float) -> bool:
    if row["status"] != "working" or row["lease_expires_at"] is None:
        return False
    try:
        return float(row["lease_expires_at"]) > now
    except (TypeError, ValueError):
        return False


def _timeout_logs(logs_dir: Path, *, now: float, window: float) -> list[dict]:
    if not logs_dir.is_dir():
        return []
    try:
        root = logs_dir.resolve()
        entries = sorted(logs_dir.iterdir(), key=lambda item: item.name)
    except OSError:
        return []
    found = []
    for path in entries:
        item = _one_log(path, root=root, now=now, window=window)
        if item:
            found.append(item)
    return found


def _one_log(path: Path, *, root: Path, now: float, window: float) -> dict | None:
    name = path.name
    if name == "hooks.json" or name.startswith(_SKIP_LOG_PREFIXES):
        return None
    lowered = name.lower()
    if "live" not in lowered and "fixture" not in lowered:
        return None
    try:
        resolved = path.resolve()
        if not resolved.is_relative_to(root):
            return None
        if resolved.name == "hooks.json" or "secrets" in resolved.parts:
            return None
        if not resolved.is_file():
            return None
        st = resolved.stat()
    except OSError:
        return None
    # Content, then the filename. None means neither parsed, so the mtime is the clock
    # only when that mtime is trustworthy after a restore.
    clock_text = _read_clock_text(resolved)
    recorded = _recorded_clock(name, clock_text)
    if recorded is None:
        if _mtime_untrusted(st, root):
            return None
        if now - st.st_mtime > window:
            return None
        state = f"{name}:{st.st_mtime_ns}"
    else:
        # Clamp only for the window check. The dedupe token stays the raw parsed
        # time so a future timestamp does not change identity on every tick.
        effective = _clamp_clock(recorded, now)
        if now - effective.timestamp() > window:
            return None
        state = f"{name}:recorded:{_clock_token(recorded)}"
    text = _tail(resolved)
    if text is None:
        return None
    matches = list(_RESULT.finditer(text))
    if not matches or matches[-1].group(1) != "TIMEOUT":
        return None
    named = "live" in lowered or "fixture" in lowered
    described = "live" in text.lower() or "fixture" in text.lower()
    if not named and not described:
        return None
    import hashlib
    return {
        "identity": f"live_fixture_timeout:{name}",
        "state": state,
        "criterion": "live_fixture_timeout",
        "content_hash": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
        "log": name,
    }


def _recorded_clock(name: str, text: str | None) -> datetime | None:
    """Latest in-content timestamp, else the filename stamp. ``None`` when neither parses.

    A parsed value is timezone-aware UTC. Naive text is read as UTC, matching ``db.utcnow``
    consumers. The raw value is returned unchanged so the dedupe token stays stable. The
    caller clamps only when deciding whether that time is inside the window.
    """
    found: list[datetime] = []
    if text:
        content = _content_clock(text)
        if content is not None:
            found.append(content)
        found.extend(_line_clocks(text))
    if found:
        return max(found)
    return _filename_clock(name)


def _content_clock(text: str) -> datetime | None:
    found: list[datetime] = []
    try:
        payload = json.loads(text)
    except ValueError:
        payload = None
    if payload is not None:
        _walk_clocks(payload, found, 0)
    else:
        found.extend(_scan_clock_tokens(text))
    if not found:
        return None
    return max(found)


def _scan_clock_tokens(text: str) -> list[datetime]:
    found: list[datetime] = []
    for match in _JSON_CLOCK.finditer(text):
        parsed = _parse_clock(match.group(1))
        if parsed is not None:
            found.append(parsed)
    for match in _JSON_CLOCK_NUM.finditer(text):
        parsed = _parse_clock(float(match.group(1)))
        if parsed is not None:
            found.append(parsed)
    return found


def _line_clocks(text: str) -> list[datetime]:
    found: list[datetime] = []
    for match in _LINE_CLOCK.finditer(text):
        parsed = _parse_clock(match.group(1).replace(" ", "T", 1))
        if parsed is not None:
            found.append(parsed)
    return found


def _clamp_clock(parsed: datetime, now: float) -> datetime:
    if parsed.timestamp() > now:
        return datetime.fromtimestamp(now, UTC)
    return parsed


def _mtime_untrusted(st: os.stat_result, logs_root: Path) -> bool:
    """True when mtime alone must not raise an alert.

    After a restore, copied logs receive a fresh mtime. ``state/restore.marker`` records that
    restore. A log whose mtime is not newer than the marker is treated as restored content.
    """
    marker = logs_root.parent / "restore.marker"
    try:
        if not marker.is_file():
            return False
        raw = marker.read_text(encoding="utf-8").strip()
        restored = float(raw) if raw else marker.stat().st_mtime
    except (OSError, ValueError):
        return False
    return st.st_mtime <= restored + 1.0


def _walk_clocks(node: object, found: list[datetime], depth: int) -> None:
    if depth > _WALK_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and key in _CLOCK_KEYS:
                parsed = _parse_clock(value)
                if parsed is not None:
                    found.append(parsed)
            _walk_clocks(value, found, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _walk_clocks(item, found, depth + 1)


def _filename_clock(name: str) -> datetime | None:
    found = None
    for match in _FILENAME_STAMP.finditer(name):
        year, month, day, hour, minute, second = match.groups()
        try:
            found = datetime(
                int(year), int(month), int(day), int(hour), int(minute), int(second or 0), tzinfo=UTC)
        except ValueError:
            continue
    return found


def _parse_clock(value: object) -> datetime | None:
    """Parse one timestamp as timezone-aware UTC. ``None`` when it is not a time."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        # NaN fails the range check. Values outside unix seconds are not timestamps.
        if not 1_000_000_000 <= number <= 10_000_000_000:
            return None
        return datetime.fromtimestamp(number, UTC)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _clock_token(parsed: datetime) -> str:
    return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _read_clock_text(path: Path, limit: int = _STAMP_BYTES) -> str | None:
    """Read enough of the file to recover timestamps, including a JSON tail past 1 MiB."""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size <= limit * 2:
                blob = handle.read()
            else:
                head = handle.read(limit)
                handle.seek(max(0, size - limit))
                tail = handle.read()
                blob = head + b"\n" + tail
    except OSError:
        return None
    return blob.decode("utf-8", "replace")


def _legacy_mtime_state(state: object, name: str) -> bool:
    if not isinstance(state, str):
        return False
    prefix = f"{name}:"
    if not state.startswith(prefix):
        return False
    return state[len(prefix):].isdigit()


def _state_recorded_unix(state: str, name: str) -> float | None:
    prefix = f"{name}:recorded:"
    if not state.startswith(prefix):
        return None
    parsed = _parse_clock(state[len(prefix):])
    if parsed is None:
        return None
    return parsed.timestamp()


def _clamped_future_covers(previous: dict[str, object] | None, finding: dict[str, object], *,
                          now: float, logs_dir: Path | None = None) -> bool:
    """A delivered clamped token covers the same log after the raw-time upgrade.

    Older builds stored the tick time, which matches the delivery ``at``. An
    ordinary recorded timestamp, or a log rewritten after that delivery, is a
    new run and is not covered.
    """
    if not previous or not previous.get("delivered"):
        return False
    if finding.get("criterion") != "live_fixture_timeout":
        return False
    name = finding.get("log")
    state = finding.get("state")
    previous_state = previous.get("state")
    if not isinstance(name, str) or not isinstance(state, str) or not isinstance(previous_state, str):
        return False
    recorded = _state_recorded_unix(state, name)
    previous_recorded = _state_recorded_unix(previous_state, name)
    sent_at = previous.get("at")
    if recorded is None or previous_recorded is None:
        return False
    if isinstance(sent_at, bool) or not isinstance(sent_at, (int, float)):
        return False
    if recorded <= now or previous_recorded > now:
        return False
    if abs(previous_recorded - float(sent_at)) > 2.0:
        return False
    current_hash = finding.get("content_hash")
    previous_hash = previous.get("content_hash")
    if isinstance(previous_hash, str):
        return previous_hash == current_hash
    # bbd6258-era rows have no content hash. Cover them only when the clamped
    # token conditions above hold and the log was not rewritten after delivery.
    if logs_dir is None:
        return True
    try:
        mtime = (logs_dir / name).stat().st_mtime
    except OSError:
        return False
    return mtime <= float(sent_at) + 1.0


def _legacy_log_covers(previous: dict | None, finding: dict) -> bool:
    """A delivered mtime stamp covers this log when the recorded time is not a newer run.

    The identity ``live_fixture_timeout:<name>`` is unchanged. Alerts already sent with
    ``<name>:<mtime_ns>`` are not sent again for a recorded time at or before ``at``.
    """
    if not previous or not previous.get("delivered"):
        return False
    if finding.get("criterion") != "live_fixture_timeout":
        return False
    name = finding.get("log")
    state = finding.get("state")
    if not isinstance(name, str) or not isinstance(state, str):
        return False
    if not _legacy_mtime_state(previous.get("state"), name):
        return False
    recorded = _state_recorded_unix(state, name)
    if recorded is None:
        return False
    sent_at = previous.get("at")
    if isinstance(sent_at, bool) or not isinstance(sent_at, (int, float)):
        return True
    return recorded <= float(sent_at)


def _tail(path: Path) -> str | None:
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 8192))
            blob = handle.read()
    except OSError:
        return None
    return blob.decode("utf-8", "replace")


def _previous(engine: Engine, identity: str) -> dict | None:
    """Latest stall-guard record for ``identity``. One indexed-by-id lookup, not a full scan.

    Malformed ``data_json`` rows are skipped. ``json_extract`` raises on invalid JSON in
    some SQLite builds, so a failed lookup falls back to a bounded scan that ignores them.
    """
    import sqlite3
    try:
        row = engine._one(
            "SELECT data_json FROM events WHERE kind='stall_guard' AND json_valid(data_json) "
            "AND json_extract(data_json, '$.identity')=? ORDER BY id DESC LIMIT 1",
            (identity,))
    except sqlite3.Error:
        row = None
        for candidate in engine._all(
                "SELECT data_json FROM events WHERE kind='stall_guard' ORDER BY id DESC LIMIT 200"):
            if not candidate["data_json"]:
                continue
            try:
                data = json.loads(candidate["data_json"])
            except ValueError:
                continue
            if isinstance(data, dict) and data.get("identity") == identity:
                return data
        return None
    if row is None or not row["data_json"]:
        return None
    try:
        data = json.loads(row["data_json"])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _covered_by_stall_wake(engine: Engine, finding: dict) -> bool:
    """A Hephaestus stall wake already POSTed this dispatch. Do not POST it again."""
    if finding.get("role") != "hephaestus" or not finding.get("task_id"):
        return False
    rows = engine._all(
        "SELECT data_json FROM events WHERE task_id=? AND kind='stall_wake' ORDER BY id DESC LIMIT 5",
        (finding["task_id"],))
    for row in rows:
        try:
            data = json.loads(row["data_json"] or "{}")
        except ValueError:
            continue
        if data.get("dispatch_id") == finding.get("dispatch_id"):
            return True
    return False


def _hephaestus_configured(engine: Engine) -> bool:
    try:
        return bool(hook_status(engine.paths).get("hephaestus"))
    except Exception:  # noqa: BLE001 - hook text must not reach the log or the heartbeat
        return False


def _post(engine: Engine, finding: dict) -> dict:
    body: dict = {"schema_version": PAYLOAD_SCHEMA_VERSION, "alert": finding["criterion"]}
    for field in ("job_id", "task_id", "dispatch_id"):
        if finding.get(field):
            body[field] = finding[field]
    if finding.get("log"):
        body["log"] = finding["log"]
    if finding.get("anomaly"):
        body["anomaly"] = finding["anomaly"]
    try:
        posted = engine.post_role_hook("hephaestus", body)
    except Exception:  # noqa: BLE001 - same rule: never copy hook material into the record
        return {"posted": False, "accepted": False}
    if not isinstance(posted, dict):
        return {"posted": False, "accepted": False}
    return {"posted": bool(posted.get("posted")), "accepted": bool(posted.get("accepted")),
            "http_status": posted.get("http_status")}


def _record(engine: Engine, finding: dict, *, now: float, reason: str, sent: bool, delivered: bool,
            shadow: bool, http_status: object = None, attempts: int = 0) -> None:
    fields: dict = {
        "identity": finding["identity"],
        "state": finding["state"],
        "criterion": finding["criterion"],
        "reason": reason,
        "sent": sent,
        "delivered": delivered,
        "shadow": shadow,
        "attempts": attempts,
        "at": now,
    }
    for field in ("status", "dispatch_id", "role", "log", "anomaly", "content_hash"):
        if finding.get(field) is not None:
            fields[field] = finding[field]
    if http_status is not None:
        fields["http_status"] = http_status
    with db.tx(engine.conn):
        engine._ev("stall_guard", finding.get("job_id"), finding.get("task_id"), "watchdog", **fields)
