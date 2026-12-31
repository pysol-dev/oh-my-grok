"""Boot hook: detach, flock, missing venv, stop marker, opt-out, silent terminal."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from oh_my_grok.cli import boot_hook_status
from oh_my_grok.paths import get_paths

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "boot-ensure.sh"
OMG = str(ROOT / "omg")
_DOCUMENTED_CHECKOUT = "/workspace" + "/omg"
HOOK_LINE = (
    f"[ -x {_DOCUMENTED_CHECKOUT}/scripts/boot-ensure.sh ] && "
    f"{_DOCUMENTED_CHECKOUT}/scripts/boot-ensure.sh >/dev/null 2>&1"
)


def _policy(feats, **extra):
    path = Path(os.environ["OMG_CONFIG_DIR"]) / "policy.json"
    data = json.loads(path.read_text())
    data["features"] = feats
    data.update(extra)
    path.write_text(json.dumps(data))


def _run_hook(args_env=None, *, foreground=True, timeout=30, script=None):
    env = os.environ.copy()
    env["OMG_BOOT_ENSURE_FOREGROUND"] = "1" if foreground else "0"
    if not foreground:
        env.pop("OMG_BOOT_ENSURE_FOREGROUND", None)
    env.pop("OMG_BOOT_ENSURE_WORKER", None)
    if args_env:
        env.update(args_env)
    return subprocess.run(
        [str(script or SCRIPT)], capture_output=True, text=True, env=env, timeout=timeout, check=False)


def _wait_log(home: Path, needle: str, timeout: float = 20.0) -> str:
    log = home / "state" / "logs" / "boot-ensure.log"
    deadline = time.time() + timeout
    text = ""
    while time.time() < deadline:
        if log.is_file():
            text = log.read_text()
            if needle in text:
                return text
        time.sleep(0.05)
    raise AssertionError(f"log did not contain {needle!r}: {text!r}")


def _fake_checkout(tmp_path: Path, *, bootstrap_sleep: float = 0.0, venv: str = "missing") -> Path:
    checkout = tmp_path / "checkout"
    scripts = checkout / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy(SCRIPT, scripts / "boot-ensure.sh")
    os.chmod(scripts / "boot-ensure.sh", 0o755)
    pkg = checkout / "oh_my_grok"
    pkg.mkdir()
    shutil.copy(ROOT / "oh_my_grok" / "__init__.py", pkg / "__init__.py")
    shutil.copy(ROOT / "oh_my_grok" / "redact.py", pkg / "redact.py")
    sleep_line = f"sleep {bootstrap_sleep}\n" if bootstrap_sleep else ""
    (scripts / "bootstrap.sh").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"ROOT=\"$(cd \"$(dirname \"$0\")/..\" && pwd)\"\n"
        f"echo run >> \"$ROOT/bootstrap.runs\"\n"
        f"{sleep_line}"
        "mkdir -p \"$ROOT/.venv/bin\"\n"
        "cat > \"$ROOT/.venv/bin/python\" << 'PY'\n"
        "#!/usr/bin/env bash\n"
        "exit 0\n"
        "PY\n"
        "chmod +x \"$ROOT/.venv/bin/python\"\n"
    )
    os.chmod(scripts / "bootstrap.sh", 0o755)
    if venv == "broken":
        bindir = checkout / ".venv" / "bin"
        bindir.mkdir(parents=True)
        py = bindir / "python"
        py.write_text("#!/usr/bin/env bash\nexit 1\n")
        py.chmod(py.stat().st_mode | stat.S_IEXEC)
    elif venv == "ok":
        bindir = checkout / ".venv" / "bin"
        bindir.mkdir(parents=True)
        py = bindir / "python"
        py.write_text("#!/usr/bin/env bash\nexit 0\n")
        py.chmod(py.stat().st_mode | stat.S_IEXEC)
    return checkout


def test_detach_ignores_env_and_setsid_from_the_caller_path(omg_home, tmp_path):
    """Inherited PATH must not supply env or setsid; those come from the safe PATH."""
    checkout = _fake_checkout(tmp_path, venv="ok")
    stub = tmp_path / "hostile-bin"
    stub.mkdir()
    marker = tmp_path / "hostile-invoked"
    for name in ("env", "setsid"):
        fake = stub / name
        fake.write_text(
            "#!/usr/bin/env bash\n"
            f"printf '%s\\n' {name!r} >> {str(marker)!r}\n"
            "exit 1\n"
        )
        fake.chmod(0o755)
    env = os.environ.copy()
    env["OMG_HOME"] = str(omg_home)
    env["PATH"] = str(stub) + os.pathsep + env.get("PATH", "")
    env.pop("OMG_BOOT_ENSURE_FOREGROUND", None)
    env.pop("OMG_BOOT_ENSURE_WORKER", None)
    result = subprocess.run(
        [str(checkout / "scripts" / "boot-ensure.sh")],
        capture_output=True, text=True, env=env, timeout=10, check=False)
    assert result.returncode == 0
    assert result.stdout == "" and result.stderr == ""
    _wait_log(omg_home, "boot-ensure done", timeout=10)
    assert not marker.exists()
    text = (checkout / "scripts" / "boot-ensure.sh").read_text()
    assert "/usr/bin/setsid" in text or "_boot_ensure_setsid" in text
    assert "command -v setsid" not in text


def test_parent_returns_immediately_and_prints_nothing(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, bootstrap_sleep=2.0, venv="missing")
    started = time.time()
    result = _run_hook({"OMG_HOME": str(omg_home)}, foreground=False, timeout=5,
                       script=checkout / "scripts" / "boot-ensure.sh")
    elapsed = time.time() - started
    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""
    assert elapsed < 1.0
    _wait_log(omg_home, "boot-ensure done", timeout=10)
    assert (checkout / "bootstrap.runs").read_text().count("run") == 1


def test_foreground_prints_nothing(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, venv="ok")
    result = _run_hook({"OMG_HOME": str(omg_home)}, script=checkout / "scripts" / "boot-ensure.sh")
    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""
    log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
    assert "venv ok" in log
    assert "T" in log.splitlines()[0]
    assert log.endswith("\n")
    assert all(line for line in log.splitlines())
    assert "boot-ensure start" in log.splitlines()[0]
    assert log.splitlines()[-1].endswith("boot-ensure done")


def test_missing_venv_runs_bootstrap(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, venv="missing")
    result = _run_hook({"OMG_HOME": str(omg_home)}, script=checkout / "scripts" / "boot-ensure.sh")
    assert result.returncode == 0
    assert (checkout / "bootstrap.runs").read_text().count("run") == 1
    assert (checkout / ".venv" / "bin" / "python").is_file()
    log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
    assert "venv missing or broken" in log


def test_broken_venv_runs_bootstrap(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, venv="broken")
    result = _run_hook({"OMG_HOME": str(omg_home)}, script=checkout / "scripts" / "boot-ensure.sh")
    assert result.returncode == 0
    assert (checkout / "bootstrap.runs").read_text().count("run") == 1


def test_bootstrap_recreates_an_executable_venv_that_cannot_run(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    bindir = repo / ".venv" / "bin"
    bindir.mkdir(parents=True)
    broken = bindir / "python"
    broken.write_text("#!/usr/bin/env bash\nexit 1\n")
    broken.chmod(broken.stat().st_mode | stat.S_IEXEC)
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert result.returncode == 0, result.stderr
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import mcp, sys; print(sys.executable)"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr
    assert "repo/.venv" in probe.stdout.replace("\\", "/")


def test_bootstrap_repairs_metadata_only_mcp_install(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    first = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert first.returncode == 0, first.stderr
    site = next((repo / ".venv" / "lib").glob("python3*/site-packages"))
    mcp_dir = site / "mcp"
    assert mcp_dir.is_dir()
    dist = next(site.glob("mcp-*.dist-info"))
    shutil.rmtree(mcp_dir)
    assert dist.is_dir()
    broken = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import mcp"],
        capture_output=True, text=True, timeout=30, check=False)
    assert broken.returncode != 0
    repaired = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert repaired.returncode == 0, repaired.stderr
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import mcp"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr


def _temp_runtime_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "scripts" / "boot-ensure.sh", repo / "scripts" / "boot-ensure.sh")
    os.chmod(repo / "scripts" / "boot-ensure.sh", 0o755)
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    built = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert built.returncode == 0, built.stderr
    return repo


def test_checkout_import_error_does_not_repair_or_wipe_venv(omg_home, tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("healthy\n")
    (repo / "oh_my_grok" / "__init__.py").write_text("this is not valid python\n")
    env = os.environ.copy()
    env["OMG_HOME"] = str(omg_home)
    env["OMG_BOOT_ENSURE_FOREGROUND"] = "1"
    result = subprocess.run(
        [str(repo / "scripts" / "boot-ensure.sh")],
        capture_output=True, text=True, env=env, timeout=30, check=False)
    assert result.returncode == 0
    assert result.stdout == "" and result.stderr == ""
    assert marker.read_text() == "healthy\n"
    assert not (repo / ".venv.bootstrap-aside").exists()
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import mcp"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr
    log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
    assert "warning: oh_my_grok failed to import" in log
    assert "venv missing or broken" not in log


def test_offline_repair_failure_restores_the_previous_venv(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("previous\n")
    site = next((repo / ".venv" / "lib").glob("python3*/site-packages"))
    shutil.rmtree(site / "mcp")
    (repo / "requirements.lock").write_text("mcp==0.0.0 --hash=sha256:" + ("0" * 64) + "\n")
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert result.returncode == 8
    assert "mcp" in result.stderr
    assert marker.read_text() == "previous\n"
    assert (repo / ".venv" / "bin" / "python").exists()
    assert not (repo / ".venv.bootstrap-aside").exists()
    still_missing = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import mcp"],
        capture_output=True, text=True, timeout=30, check=False)
    assert still_missing.returncode != 0
    pytest_still = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import pytest"],
        capture_output=True, text=True, timeout=30, check=False)
    assert pytest_still.returncode == 0, pytest_still.stderr


def _break_venv_python(repo: Path) -> None:
    py = repo / ".venv" / "bin" / "python"
    py.unlink()
    py.write_text("#!/usr/bin/env bash\nexit 1\n")
    py.chmod(0o755)


def test_release_venv_keeps_its_birth_paths(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    _break_venv_python(repo)
    rebuilt = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert rebuilt.returncode == 0, rebuilt.stderr
    assert (repo / ".venv").is_symlink()
    release = (repo / ".venv").resolve()
    assert release.parent == (repo / ".venvs").resolve()
    pip = (repo / ".venv" / "bin" / "pip").read_text().splitlines()[0]
    assert str(release / "bin") in pip
    assert str(repo / ".venv" / "bin") not in pip
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "pip"), "--version"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr


def test_healthy_real_venv_is_left_in_place(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    subprocess.run([sys.executable, "-P", "-m", "venv", str(repo / ".venv")], check=True, timeout=60)
    subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-m", "pip", "install", "-q",
         "--require-hashes", "-r", str(repo / "requirements.lock")],
        check=True, timeout=180)
    assert (repo / ".venv").is_dir() and not (repo / ".venv").is_symlink()
    marker = repo / ".venv" / "keep-me"
    marker.write_text("healthy\n")
    again = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert again.returncode == 0, again.stderr
    assert not (repo / ".venv").is_symlink()
    assert marker.read_text() == "healthy\n"


def test_real_dir_migration_restores_the_original_dir_when_post_swap_health_fails(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    subprocess.run([sys.executable, "-P", "-m", "venv", str(repo / ".venv")], check=True, timeout=60)
    subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-m", "pip", "install", "-q",
         "--require-hashes", "-r", str(repo / "requirements.lock")],
        check=True, timeout=180)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("original\n")
    _break_venv_python(repo)
    env = os.environ.copy()
    env["OMG_BOOTSTRAP_PAUSE_AT"] = "after-swap"
    proc = subprocess.Popen(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    pause = repo / ".bootstrap-pause"
    deadline = time.time() + 120
    while time.time() < deadline and not pause.exists():
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    if not pause.exists():
        proc.kill()
        _stdout, stderr = proc.communicate(timeout=10)
        raise AssertionError(stderr or "bootstrap exited before pause")
    release = (repo / ".venv").resolve()
    (release / "bin" / "python").unlink()
    pause.unlink()
    _stdout, stderr = proc.communicate(timeout=60)
    assert not (repo / ".venv").is_symlink()
    assert (repo / ".venv").is_dir()
    assert (repo / ".venv" / "keep-me").read_text() == "original\n"
    assert stderr is not None


def test_non_bash_invocation_stays_silent(tmp_path):
    result = subprocess.run(
        ["sh", str(SCRIPT)], capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0
    assert result.stdout == "" and result.stderr == ""
    sourced = subprocess.run(
        ["sh", "-c", f". {SCRIPT}"], capture_output=True, text=True, timeout=15, check=False)
    assert sourced.returncode == 0
    assert sourced.stdout == "" and sourced.stderr == ""


@pytest.mark.parametrize("offline", [False, True])
@pytest.mark.parametrize("step", ["mid-build", "after-health", "before-swap", "after-swap", "mid-gc"])
def test_killed_rebuild_recovers_without_looping(tmp_path, step, offline):
    repo = _temp_runtime_repo(tmp_path)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("original\n")
    _break_venv_python(repo)
    env = os.environ.copy()
    env["OMG_BOOTSTRAP_PAUSE_AT"] = step
    if offline:
        env["PIP_NO_INDEX"] = "1"
        env["PIP_FIND_LINKS"] = str(tmp_path / "no-wheels")
    proc = subprocess.Popen(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    pause = repo / ".bootstrap-pause"
    deadline = time.time() + 120
    while time.time() < deadline and not pause.exists():
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    if not pause.exists():
        proc.kill()
        _stdout, stderr = proc.communicate(timeout=10)
        if offline:
            assert marker.read_text() == "original\n"
            return
        raise AssertionError(stderr or "bootstrap exited before pause")
    proc.kill()
    proc.wait(timeout=10)
    pause.unlink()
    if step in {"mid-build", "after-health", "before-swap"}:
        assert marker.read_text() == "original\n"
    recovered = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert recovered.returncode == 0, recovered.stderr
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import mcp"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr
    again = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert again.returncode == 0, again.stderr


def test_missing_lock_package_code_triggers_repair(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    site = next((repo / ".venv" / "lib").glob("python3*/site-packages"))
    target = site / "pyflakes"
    assert target.is_dir()
    shutil.rmtree(target)
    repaired = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert repaired.returncode == 0, repaired.stderr
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import pyflakes"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr


def test_health_uses_venv_pip_when_python_links_elsewhere(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    interpreter = tmp_path / "interpreter"
    interpreter.mkdir()
    real = Path(sys.executable).resolve()
    (interpreter / "python3").symlink_to(real)
    py = repo / ".venv" / "bin" / "python"
    py.unlink()
    py.symlink_to(interpreter / "python3")
    env = os.environ.copy()
    hidden = tmp_path / "bin"
    hidden.mkdir()
    env["PATH"] = str(hidden)
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", str(repo / "scripts" / "runtime_venv_health.py"),
         str(repo / "requirements.lock")],
        capture_output=True, text=True, timeout=30, check=False, env=env)
    assert probe.returncode == 0, probe.stderr + probe.stdout


def test_dangling_venv_symlink_restores_the_aside_directory(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("aside\n")
    os.rename(repo / ".venv", repo / ".venv.bootstrap-aside")
    (repo / ".venv").symlink_to(repo / "missing-release")
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert result.returncode == 0, result.stderr
    assert (repo / ".venv" / "keep-me").read_text() == "aside\n"


def test_gc_does_not_keep_a_failed_release_as_previous(tmp_path):
    """After rollback and a successful retry, GC keeps the last healthy copy."""
    repo = _temp_runtime_repo(tmp_path)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("healthy\n")
    _break_venv_python(repo)
    rebuilt = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert rebuilt.returncode == 0, rebuilt.stderr
    active = (repo / ".venv").resolve()
    healthy_previous = repo / ".venvs" / "last-healthy"
    shutil.copytree(active, healthy_previous, symlinks=True)
    (healthy_previous / "keep-me").write_text("healthy\n")
    failed = repo / ".venvs" / "failed-release"
    failed.mkdir()
    (failed / "bin").mkdir()
    broken = failed / "bin" / "python"
    broken.write_text("#!/usr/bin/env bash\nexit 1\n")
    broken.chmod(0o755)
    os.utime(failed, None)
    again = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert again.returncode == 0, again.stderr
    assert not failed.exists()
    assert healthy_previous.is_dir()
    assert (healthy_previous / "keep-me").read_text() == "healthy\n"
    kept = [path for path in (repo / ".venvs").iterdir() if path.is_dir()]
    assert (repo / ".venv").resolve() in kept
    assert healthy_previous in kept
    assert len(kept) == 2


def test_gc_keeps_previous_release_when_the_checkout_path_has_spaces(tmp_path):
    parent = tmp_path / "my repo"
    parent.mkdir()
    repo = _temp_runtime_repo(parent)
    _break_venv_python(repo)
    first = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert first.returncode == 0, first.stderr
    active = (repo / ".venv").resolve()
    previous = repo / ".venvs" / "previous-release"
    shutil.copytree(active, previous, symlinks=True)
    (previous / "keep").write_text("previous\n")
    _break_venv_python(repo)
    second = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert second.returncode == 0, second.stderr
    assert (repo / ".venv").resolve() != active
    kept = [path for path in (repo / ".venvs").iterdir() if path.is_dir()]
    assert (repo / ".venv").resolve() in kept
    assert len(kept) == 2


def test_stale_switch_is_removed_and_not_activated(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("live\n")
    (repo / ".venv.switch").symlink_to(repo / "missing-release")
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert result.returncode == 0, result.stderr
    assert not (repo / ".venv.switch").exists()
    assert (repo / ".venv" / "keep-me").read_text() == "live\n"
    assert (repo / ".venv").exists()


def test_lock_version_mismatch_triggers_rebuild(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    site = next((repo / ".venv" / "lib").glob("python3*/site-packages"))
    metadata = next(site.glob("pyflakes-*.dist-info")) / "METADATA"
    text = metadata.read_text()
    metadata.write_text(text.replace("Version: ", "Version: 0.0.", 1))
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert result.returncode == 0, result.stderr
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c",
         "from importlib.metadata import version; print(version('pyflakes'))"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr
    assert not probe.stdout.strip().startswith("0.0.")


def test_bootstrap_works_when_the_checkout_path_has_spaces(tmp_path):
    parent = tmp_path / "my repo"
    parent.mkdir()
    repo = _temp_runtime_repo(parent)
    probe = subprocess.run(
        [str(repo / ".venv" / "bin" / "python"), "-P", "-c", "import mcp"],
        capture_output=True, text=True, timeout=30, check=False)
    assert probe.returncode == 0, probe.stderr


def test_extra_package_pip_conflict_does_not_rebuild(tmp_path):
    repo = _temp_runtime_repo(tmp_path)
    marker = repo / ".venv" / "keep-me"
    marker.write_text("healthy\n")
    site = next((repo / ".venv" / "lib").glob("python3*/site-packages"))
    dist = site / "extra_conflict-1.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: extra-conflict\nVersion: 1.0\nRequires-Dist: mcp==0.0.1\n")
    (dist / "INSTALLER").write_text("pip\n")
    (dist / "RECORD").write_text(
        "extra_conflict-1.0.dist-info/METADATA,,\nextra_conflict-1.0.dist-info/INSTALLER,,\n")
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--no-tools"],
        capture_output=True, text=True, timeout=180, check=False)
    assert result.returncode == 0, result.stderr
    assert "warning: pip check conflict outside requirements.lock" in result.stderr
    assert marker.read_text() == "healthy\n"


def test_healthy_venv_skips_bootstrap(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, venv="ok")
    result = _run_hook({"OMG_HOME": str(omg_home)}, script=checkout / "scripts" / "boot-ensure.sh")
    assert result.returncode == 0
    assert not (checkout / "bootstrap.runs").exists()


def test_second_call_is_idempotent_when_venv_is_ok(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, venv="missing")
    script = checkout / "scripts" / "boot-ensure.sh"
    first = _run_hook({"OMG_HOME": str(omg_home)}, script=script)
    second = _run_hook({"OMG_HOME": str(omg_home)}, script=script)
    assert first.returncode == 0 and second.returncode == 0
    assert first.stdout == second.stdout == ""
    assert (checkout / "bootstrap.runs").read_text().count("run") == 1


def test_lock_lets_only_one_worker_run(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, bootstrap_sleep=1.5, venv="missing")
    script = checkout / "scripts" / "boot-ensure.sh"
    env = os.environ.copy()
    env["OMG_HOME"] = str(omg_home)
    env["OMG_BOOT_ENSURE_FOREGROUND"] = "1"
    first = subprocess.Popen([str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    deadline = time.time() + 5
    runs = checkout / "bootstrap.runs"
    while time.time() < deadline and not runs.exists():
        time.sleep(0.02)
    assert runs.exists()
    second = _run_hook({"OMG_HOME": str(omg_home)}, script=script, timeout=5)
    out, err = first.communicate(timeout=10)
    assert first.returncode == 0
    assert second.returncode == 0
    assert out == "" and err == ""
    assert second.stdout == "" and second.stderr == ""
    assert (checkout / "bootstrap.runs").read_text().count("run") == 1


def test_omo_home_is_honored_when_omg_home_is_unset(tmp_path, monkeypatch):
    checkout = _fake_checkout(tmp_path, venv="ok")
    home = tmp_path / "legacy-home"
    home.mkdir()
    env = os.environ.copy()
    env.pop("OMG_HOME", None)
    env["OMO_HOME"] = str(home)
    env["OMG_BOOT_ENSURE_FOREGROUND"] = "1"
    result = subprocess.run(
        [str(checkout / "scripts" / "boot-ensure.sh")],
        capture_output=True, text=True, env=env, timeout=15, check=False)
    assert result.returncode == 0
    assert result.stdout == "" and result.stderr == ""
    assert (home / "state" / "logs" / "boot-ensure.log").is_file()


def _stop_watchdog():
    subprocess.run([OMG, "watchdog", "stop"], capture_output=True, text=True, env=os.environ.copy(),
                   timeout=30, check=False)


def test_stop_marker_is_honored(omg_home):
    from oh_my_grok import watchdog
    _policy({"watchdog": "on"})
    paths = get_paths()
    paths.ensure()
    watchdog.mark_stop_intent(paths)
    try:
        result = _run_hook()
        assert result.returncode == 0
        assert result.stdout == "" and result.stderr == ""
        log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
        assert "reason=stopped" in log
        assert watchdog.status(paths)["alive"] is False
        assert watchdog.stop_intended(paths)
    finally:
        _stop_watchdog()


def test_autostart_opt_out_is_honored(omg_home):
    from oh_my_grok import watchdog
    _policy({"watchdog": "on"})
    paths = get_paths()
    try:
        result = _run_hook({"OMG_WATCHDOG_AUTOSTART": "0"})
        assert result.returncode == 0
        log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
        assert "reason=opt_out" in log
        assert watchdog.status(paths)["alive"] is False
    finally:
        _stop_watchdog()


def test_ensure_on_invoke_starts_once(omg_home):
    from oh_my_grok import watchdog
    _policy({"watchdog": "on"})
    paths = get_paths()
    try:
        first = _run_hook()
        assert first.returncode == 0
        deadline = time.time() + 15
        alive = None
        while time.time() < deadline:
            alive = watchdog.status(paths)
            if alive["alive"]:
                break
            time.sleep(0.05)
        assert alive is not None and alive["alive"] is True
        pid = alive["pid"]
        second = _run_hook()
        assert second.returncode == 0
        again = watchdog.status(paths)
        assert again["alive"] is True
        assert again["pid"] == pid
        log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
        assert "reason=started" in log or "reason=alive" in log
    finally:
        _stop_watchdog()


def test_log_redacts_secret_values(omg_home, tmp_path, monkeypatch):
    checkout = _fake_checkout(tmp_path, venv="missing")
    secrets = {
        "RESTIC_PASSWORD": "restic-password-super-secret-value",
        "OMG_HOOK_KEY": "hook-key-super-secret-value",
        "WEBHOOK_SECRET": "webhook-secret-super-secret-value",
        "ACCESS_TOKEN": "access-token-super-secret-value",
    }
    hook_url = "https://hooks.example.invalid/hephaestus/super-secret-path"
    printed = "\n".join(f"echo {key}={value}" for key, value in secrets.items())
    (checkout / "scripts" / "bootstrap.sh").write_text(
        "#!/usr/bin/env bash\n"
        f"{printed}\n"
        f"echo webhook={hook_url}\n"
        "ROOT=\"$(cd \"$(dirname \"$0\")/..\" && pwd)\"\n"
        "mkdir -p \"$ROOT/.venv/bin\"\n"
        "printf '#!/usr/bin/env bash\\nexit 0\\n' > \"$ROOT/.venv/bin/python\"\n"
        "chmod +x \"$ROOT/.venv/bin/python\"\n"
    )
    os.chmod(checkout / "scripts" / "bootstrap.sh", 0o755)
    result = _run_hook({"OMG_HOME": str(omg_home)}, script=checkout / "scripts" / "boot-ensure.sh")
    assert result.returncode == 0
    log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
    for value in secrets.values():
        assert value not in log
    assert "super-secret-path" not in log
    assert "[REDACTED]" in log


def test_sourcing_the_hook_does_not_change_the_caller(tmp_path):
    script = (
        "umask 022; set +u; cd /tmp; export PYTHONPATH=/tmp/keep PYTHONHOME=/tmp/home; "
        f"source {SCRIPT}; "
        "printf 'umask=%s cwd=%s path=%s home=%s nounset=%s\\n' "
        "\"$(umask)\" \"$PWD\" \"$PYTHONPATH\" \"$PYTHONHOME\" \"$-\""
    )
    result = subprocess.run(["bash", "-lc", script], capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr
    assert "umask=0022" in result.stdout
    assert "cwd=/tmp" in result.stdout
    assert "path=/tmp/keep" in result.stdout
    assert "home=/tmp/home" in result.stdout
    assert "nounset=" in result.stdout
    flags = result.stdout.strip().split("nounset=", 1)[1]
    assert "u" not in flags


def test_checkout_cd_failure_logs_and_exits_zero():
    text = SCRIPT.read_text()
    assert 'cd "$_boot_ensure_root" 2>/dev/null' in text
    assert "checkout cd failed" in text
    assert "umask 077" in text
    assert 'umask "$old_umask"' in text
    assert "chmod 600" in text
    assert "exit 0" in text


def test_foreground_hook_ignores_pythonhome(omg_home, tmp_path):
    hostile = tmp_path / "pythonhome"
    hostile.mkdir()
    env = os.environ.copy()
    env["OMG_HOME"] = str(omg_home)
    env["OMG_BOOT_ENSURE_FOREGROUND"] = "1"
    env["PYTHONHOME"] = str(hostile)
    result = subprocess.run(
        [str(SCRIPT)], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert result.returncode == 0
    assert result.stdout == "" and result.stderr == ""
    log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
    assert "venv ok" in log


def test_hook_does_not_import_modules_from_the_startup_cwd(omg_home, tmp_path):
    cwd = tmp_path / "untrusted"
    hostile = tmp_path / "hostile-pythonpath"
    cwd.mkdir()
    hostile.mkdir()
    marker = tmp_path / "cwd-import.marker"
    payload = f"open({str(marker)!r}, 'w').write('imported')\nraise RuntimeError('hostile import')\n"
    for root in (cwd, hostile):
        (root / "mcp.py").write_text(payload)
        (root / "oh_my_grok").mkdir()
        (root / "oh_my_grok" / "__init__.py").write_text(payload)
    env = os.environ.copy()
    env["OMG_HOME"] = str(omg_home)
    env["OMG_BOOT_ENSURE_FOREGROUND"] = "1"
    env["PYTHONPATH"] = str(hostile)
    result = subprocess.run(
        [str(SCRIPT)], capture_output=True, text=True, env=env, timeout=30, check=False, cwd=str(cwd))
    assert result.returncode == 0
    assert result.stdout == "" and result.stderr == ""
    assert not marker.exists()
    log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
    assert "venv ok" in log
    assert "reason=" in log


def test_boot_hook_status_reads_dotfiles_and_does_not_write(tmp_path):
    bashrc = tmp_path / ".bashrc"
    profile = tmp_path / ".profile"
    bashrc.write_text("# empty\n")
    profile.write_text("# empty\n")
    before = (bashrc.read_text(), profile.read_text(), bashrc.stat().st_mtime, profile.stat().st_mtime)
    missing = boot_hook_status(tmp_path)
    assert missing["ok"] is True and missing["status"] == "WARN"
    assert "absent" in missing["detail"]
    bashrc.write_text("# " + HOOK_LINE + "\n")
    commented = boot_hook_status(tmp_path)
    assert commented["status"] == "WARN"
    bashrc.write_text("echo boot-ensure.sh installed\n")
    echoed = boot_hook_status(tmp_path)
    assert echoed["status"] == "WARN"
    bashrc.write_text('echo "/opt/omg/scripts/boot-ensure.sh"\n')
    echoed_path = boot_hook_status(tmp_path)
    assert echoed_path["status"] == "WARN"
    bashrc.write_text('echo "else" /opt/omg/scripts/boot-ensure.sh\n')
    echoed_else = boot_hook_status(tmp_path)
    assert echoed_else["status"] == "WARN"
    for line in (
        "bash /opt/omg/scripts/boot-ensure.sh",
        "sh /opt/omg/scripts/boot-ensure.sh",
        ". /opt/omg/scripts/boot-ensure.sh",
        "source /opt/omg/scripts/boot-ensure.sh",
        "OMG_HOME=/tmp/home /opt/omg/scripts/boot-ensure.sh",
        "( /opt/omg/scripts/boot-ensure.sh )",
        "nice /opt/omg/scripts/boot-ensure.sh",
        '"/tmp/my omg/scripts/boot-ensure.sh"',
        "/bin/bash /opt/omg/scripts/boot-ensure.sh",
        "/usr/bin/env bash /opt/omg/scripts/boot-ensure.sh",
        "if [ -x /opt/omg/scripts/boot-ensure.sh ]; then /opt/omg/scripts/boot-ensure.sh; fi",
    ):

        bashrc.write_text(line + "\n")
        assert boot_hook_status(tmp_path)["status"] == "PASS", line
    bashrc.write_text(HOOK_LINE + "\n")
    present = boot_hook_status(tmp_path)
    assert present["status"] == "PASS" and ".bashrc" in present["detail"]
    bashrc.write_text("# empty\n")
    profile.write_text(". /opt/omg/scripts/boot-ensure.sh\n")
    sourced_profile = boot_hook_status(tmp_path)
    assert sourced_profile["status"] == "WARN"
    assert "sh/dash" in sourced_profile["detail"]
    profile.write_text("source /opt/omg/scripts/boot-ensure.sh\n")
    assert boot_hook_status(tmp_path)["status"] == "WARN"
    profile.write_text(HOOK_LINE + "\n")
    assert boot_hook_status(tmp_path)["status"] == "PASS"
    bashrc.write_text(HOOK_LINE + "\n")
    profile.write_text(before[1])
    after = (bashrc.read_text(), profile.read_text())
    assert after[1] == before[1]
    assert bashrc.read_text() == HOOK_LINE + "\n"


def test_doctor_reports_boot_hook_without_failing(omg_home, tmp_path, monkeypatch):
    env = dict(os.environ)
    home = tmp_path / "dotfiles"
    home.mkdir()
    (home / ".bashrc").write_text("# no hook\n")
    (home / ".profile").write_text("# no hook\n")
    env["HOME"] = str(home)
    subprocess.run([OMG, "migrate"], capture_output=True, text=True, env=env, timeout=60, check=False)
    warned = subprocess.run([OMG, "doctor", "--json"], capture_output=True, text=True, env=env,
                            timeout=90, check=False)
    body = json.loads(warned.stdout)
    check = next(c for c in body["checks"] if c["check"] == "boot_hook")
    assert check["ok"] is True and check["status"] == "WARN"
    (home / ".profile").write_text(HOOK_LINE + "\n")
    passed = subprocess.run([OMG, "doctor", "--json"], capture_output=True, text=True, env=env,
                            timeout=90, check=False)
    body = json.loads(passed.stdout)
    check = next(c for c in body["checks"] if c["check"] == "boot_hook")
    assert check["ok"] is True and check["status"] == "PASS"
    assert ".profile" in check["detail"]
    assert (home / ".bashrc").read_text() == "# no hook\n"


def test_missing_flock_logs_one_line_and_stays_silent(omg_home, tmp_path):
    checkout = _fake_checkout(tmp_path, venv="ok")
    stub = tmp_path / "bin"
    stub.mkdir()
    for name in ("bash", "readlink", "dirname", "pwd", "mkdir", "chmod", "date", "wc", "tail",
                 "tr", "mktemp", "rm", "cat", "env", "setsid", "python3"):
        src = shutil.which(name)
        if src:
            os.symlink(src, stub / name)
    env = os.environ.copy()
    env["OMG_HOME"] = str(omg_home)
    env["OMG_BOOT_ENSURE_FOREGROUND"] = "1"
    env["PATH"] = str(stub)
    result = subprocess.run(
        [str(checkout / "scripts" / "boot-ensure.sh")],
        capture_output=True, text=True, env=env, timeout=15, check=False)
    assert result.returncode == 0
    assert result.stdout == "" and result.stderr == ""
    log = (omg_home / "state" / "logs" / "boot-ensure.log").read_text()
    assert log.count("flock unavailable") == 1


def _wrapper_python(directory: Path, marker: Path, name: str = "python3") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    wrapper = directory / name
    real = Path(sys.executable).resolve()
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        f"printf 'used\\n' >> {str(marker)!r}\n"
        f"exec {str(real)!r} \"$@\"\n"
    )
    wrapper.chmod(0o755)
    return wrapper


def test_bootstrap_uses_an_explicit_interpreter_from_the_original_path(tmp_path):
    """A name that exists only on the caller PATH must still run after PATH is locked down."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    marker = tmp_path / "explicit.used"
    bindir = tmp_path / "custom-bin"
    _wrapper_python(bindir, marker, "omg-custom-python")
    env = os.environ.copy()
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    env["OMG_BOOTSTRAP_PYTHON"] = "omg-custom-python"
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--check", "--no-tools"],
        capture_output=True, text=True, timeout=60, check=False, env=env)
    assert result.returncode in (0, 8), result.stderr
    assert marker.is_file() and "used" in marker.read_text()


def test_bootstrap_rejects_a_bad_explicit_interpreter(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    env = os.environ.copy()
    env["OMG_BOOTSTRAP_PYTHON"] = str(tmp_path / "missing-python")
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--check", "--no-tools"],
        capture_output=True, text=True, timeout=30, check=False, env=env)
    assert result.returncode == 8
    assert "OMG_BOOTSTRAP_PYTHON" in result.stderr
    assert "missing-python" in result.stderr


def test_bootstrap_resolves_a_relative_interpreter_without_dirname(tmp_path):
    """Relative interpreter lookup must not run dirname or basename from PATH."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    stub = tmp_path / "stub-bin"
    stub.mkdir()
    marker = tmp_path / "dirname.called"
    for name in ("dirname", "basename"):
        tool = stub / name
        tool.write_text(f"#!/bin/sh\necho {name} >> {str(marker)!r}\nexit 1\n")
        tool.chmod(0o755)
    bindir = tmp_path / "rel-bin"
    used = tmp_path / "relative-safe.used"
    _wrapper_python(bindir, used, "python3")
    env = os.environ.copy()
    env["PATH"] = str(stub) + os.pathsep + env.get("PATH", "")
    env["OMG_BOOTSTRAP_PYTHON"] = "rel-bin/python3"
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--check", "--no-tools"],
        capture_output=True, text=True, timeout=30, check=False, env=env, cwd=str(tmp_path))
    assert result.returncode == 8 or result.returncode == 0, result.stderr
    assert not marker.exists()
    assert used.is_file()


def test_bootstrap_resolves_a_relative_explicit_interpreter(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "bootstrap.sh", repo / "scripts" / "bootstrap.sh")
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    marker = tmp_path / "relative.used"
    bindir = tmp_path / "rel-bin"
    _wrapper_python(bindir, marker, "python3")
    env = os.environ.copy()
    env["OMG_BOOTSTRAP_PYTHON"] = "rel-bin/python3"
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--check", "--no-tools"],
        capture_output=True, text=True, timeout=60, check=False, env=env, cwd=str(tmp_path))
    assert result.returncode in (0, 8), result.stderr
    assert marker.is_file() and "used" in marker.read_text()


def test_bootstrap_falls_back_to_python3_from_the_original_path(tmp_path):
    """When the fixed PATH has no python3, use the absolute python3 from the caller PATH."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    source = (ROOT / "scripts" / "bootstrap.sh").read_text()
    locked = 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"'
    assert locked in source
    safe = tmp_path / "safe-bin"
    safe.mkdir()
    for name in ("bash", "flock", "readlink", "dirname", "sha256sum", "awk", "head", "sort",
                 "cut", "find", "date", "mkdir", "chmod", "cp", "mv", "rm", "ln", "cat",
                 "sleep", "tr", "wc", "touch"):
        src = shutil.which(name)
        if src:
            os.symlink(src, safe / name)
    (repo / "scripts" / "bootstrap.sh").write_text(source.replace(locked, f'PATH="{safe}"'))
    os.chmod(repo / "scripts" / "bootstrap.sh", 0o755)
    shutil.copy(ROOT / "scripts" / "runtime_venv_health.py", repo / "scripts" / "runtime_venv_health.py")
    shutil.copy(ROOT / "requirements.lock", repo / "requirements.lock")
    shutil.copytree(ROOT / "oh_my_grok", repo / "oh_my_grok", ignore=shutil.ignore_patterns("__pycache__"))
    marker = tmp_path / "fallback.used"
    bindir = tmp_path / "orig-bin"
    _wrapper_python(bindir, marker, "python3")
    env = os.environ.copy()
    env["PATH"] = str(bindir)
    env.pop("OMG_BOOTSTRAP_PYTHON", None)
    env.pop("OMO_BOOTSTRAP_PYTHON", None)
    result = subprocess.run(
        [str(repo / "scripts" / "bootstrap.sh"), "--check", "--no-tools"],
        capture_output=True, text=True, timeout=60, check=False, env=env)
    assert "need Python" not in result.stderr
    assert marker.is_file() and "used" in marker.read_text()


def test_bootstrap_lock_serializes_concurrent_check(tmp_path):
    lock = ROOT / ".bootstrap.lock"
    holder = subprocess.Popen(["flock", str(lock), "sleep", "1.2"])
    time.sleep(0.1)
    started = time.time()
    checked = subprocess.run([str(ROOT / "scripts" / "bootstrap.sh"), "--check"],
                             capture_output=True, text=True, timeout=30, check=False)
    elapsed = time.time() - started
    holder.wait(timeout=5)
    assert elapsed >= 0.8
    # --check may exit 8 when tools are absent in this environment; the lock wait is the assertion.
    assert checked.returncode in (0, 8)
