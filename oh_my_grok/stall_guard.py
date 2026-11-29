"""Deterministic stall-guard and reconcile alerts for the watchdog tick.

This replaces the ``omg-stall-guard`` and ``omg-reconcile`` Grok Bot routines. The scan is ordinary
code: Hephaestus tasks in ``awaiting_resume``, tasks or dispatches idle for ``stall_guard_stale_seconds``
(default 15 minutes) on non-terminal jobs, and live-fixture harness logs under ``state/logs`` whose
last result is ``TIMEOUT`` and whose mtime is inside ``stall_guard_log_window_seconds`` (default one
day). A working task with an unexpired lease is not stale.

A new finding is recorded once. It is POSTed to the Hephaestus hook, through ``Engine.post_role_hook``,
only when ``features.watchdog`` is ``on`` and the finding's state token has not already been recorded.
``shadow`` writes the same record and does not POST. There is no separate feature flag. ``off`` does
not call this module.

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

_RESULT = re.compile(r"\b(TIMEOUT|PASSED|FAILED|NOT RUN)\b")
_ANOMALY_COUNTS = ("expired_leases", "uncertain_sends", "rewakes", "blocked")
_OPEN_DISPATCH = ("pending", "sending", "retry_wait")
_SKIP_LOG_PREFIXES = ("watchdog.log", "hook_serve")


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
        same = previous if previous and previous.get("state") == finding["state"] else None
        if same and same.get("delivered"):
            counts["deduped"] += 1
            continue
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
        # A queued task whose dependencies have not passed is waiting on purpose. The scheduler
        # will not dispatch it, and waking Hephaestus does not unblock it.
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
    row = engine._one(
        "SELECT 1 AS hit FROM task_deps x JOIN tasks d ON d.id=x.depends_on "
        "WHERE x.task_id=? AND d.status!='passed' LIMIT 1", (task_id,))
    return row is not None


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
        modified = resolved.stat().st_mtime
    except OSError:
        return None
    if now - modified > window:
        return None
    text = _tail(resolved)
    if text is None:
        return None
    matches = list(_RESULT.finditer(text))
    if not matches or matches[-1].group(1) != "TIMEOUT":
        return None
    if "live" not in text.lower() and "fixture" not in text.lower() and "live" not in lowered:
        return None
    stamp = resolved.stat().st_mtime_ns
    return {
        "identity": f"live_fixture_timeout:{name}",
        "state": f"{name}:{stamp}",
        "criterion": "live_fixture_timeout",
        "log": name,
    }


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
    rows = engine._all("SELECT data_json FROM events WHERE kind='stall_guard' ORDER BY id DESC")
    for row in rows:
        if not row["data_json"]:
            continue
        try:
            data = json.loads(row["data_json"])
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("identity") == identity:
            return data
    return None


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
    for field in ("status", "dispatch_id", "role", "log", "anomaly"):
        if finding.get(field) is not None:
            fields[field] = finding[field]
    if http_status is not None:
        fields["http_status"] = http_status
    with db.tx(engine.conn):
        engine._ev("stall_guard", finding.get("job_id"), finding.get("task_id"), "watchdog", **fields)
