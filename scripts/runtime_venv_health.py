#!/usr/bin/env python3
"""Report whether a venv satisfies requirements.lock. Extra packages do not fail the check."""
from __future__ import annotations

import importlib
import os
import subprocess
import sys
from importlib import metadata
from pathlib import Path


def lock_pins(lock_path: Path) -> list[tuple[str, str]]:
    pins: list[tuple[str, str]] = []
    for raw in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "--")) or raw[:1].isspace():
            continue
        if "==" not in line:
            continue
        name, version = line.split("==", 1)
        pins.append((name.strip(), version.split()[0].strip()))
    return pins


def top_level_modules(dist: metadata.Distribution) -> list[str]:
    text = dist.read_text("top_level.txt")
    if text:
        return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("_")]
    names: set[str] = set()
    for item in dist.files or []:
        parts = Path(str(item)).parts
        if not parts:
            continue
        head = parts[0]
        if head.endswith((".dist-info", ".data")) or head in {".", ".."}:
            continue
        names.add(head.removesuffix(".py"))
    return sorted(name for name in names if name and not name.startswith("_"))


def module_present(dist: metadata.Distribution, name: str) -> bool:
    root = Path(str(dist.locate_file("")))
    return (root / name).exists() or (root / f"{name}.py").exists()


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
    lock_path = Path(argv[1]).resolve()
    os.chdir(lock_path.parent)
    pins = lock_pins(lock_path)
    names = [name for name, _version in pins]
    locked = set(names)
    for name, version in pins:
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            print(name)
            return 1
        if dist.version != version:
            print(name)
            return 1
        modules = top_level_modules(dist)
        if not modules or any(not module_present(dist, module) for module in modules):
            print(name)
            return 1
        for module in modules:
            try:
                importlib.import_module(module)
            except Exception:  # noqa: BLE001
                print(name)
                return 1
    pip = Path(sys.prefix) / "bin" / "pip"
    probe = subprocess.run([str(pip), "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        print("pip")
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
