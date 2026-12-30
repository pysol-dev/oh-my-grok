#!/usr/bin/env python3
"""Report whether a venv satisfies requirements.lock. Extra packages do not fail the check."""
from __future__ import annotations

import subprocess
import sys
from importlib import metadata
from pathlib import Path


def lock_names(lock_path: Path) -> list[str]:
    names: list[str] = []
    for raw in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "--")) or raw[:1].isspace():
            continue
        if "==" not in line:
            continue
        names.append(line.split("==", 1)[0].strip())
    return names


def distribution_files_present(name: str) -> bool:
    try:
        dist = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return False
    files = list(dist.files or [])
    if not files:
        return True
    return any(Path(str(dist.locate_file(item))).exists() for item in files)


def pip_check_conflicts() -> list[str]:
    proc = subprocess.run(
        [sys.executable, "-P", "-m", "pip", "check"],
        capture_output=True, text=True, check=False)
    if proc.returncode == 0:
        return []
    text = (proc.stdout or "") + (proc.stderr or "")
    return [line.strip() for line in text.splitlines() if line.strip()]


def conflict_involves_lock(line: str, names: set[str]) -> bool:
    owner = line.split(" ", 1)[0].strip().lower().replace("_", "-")
    locked = {name.lower().replace("_", "-") for name in names}
    return owner in locked


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: runtime_venv_health.py REQUIREMENTS_LOCK", file=sys.stderr)
        return 2
    lock_path = Path(argv[1])
    names = lock_names(lock_path)
    locked = set(names)
    for name in names:
        if not distribution_files_present(name):
            print(name)
            return 1
    try:
        import mcp  # noqa: F401
    except ImportError:
        print("mcp")
        return 1
    extras = []
    for line in pip_check_conflicts():
        if conflict_involves_lock(line, locked):
            print(line)
            return 1
        extras.append(line)
    for line in extras:
        print(f"warning: pip check conflict outside requirements.lock: {line}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
