#!/usr/bin/env bash
# Reproducible install for a fresh clone. Idempotent. Never uses sudo and never installs system packages.
#
#   scripts/bootstrap.sh            runtime venv (.venv) + language-server tools (tools/)
#   scripts/bootstrap.sh --no-tools runtime venv only
#   scripts/bootstrap.sh --check    verify only, install nothing (exit 8 when something is missing)
#
# Everything is installed from hash-pinned lock files:
#   requirements.lock                  -> .venv          (oh-my-grok runtime: mcp SDK, pytest, pyflakes)
#   tooling/requirements-tools.lock    -> tools/venv     (ruff, basedpyright, nodejs-wheel-binaries)
#   tooling/node/package-lock.json     -> tools/node     (typescript, typescript-language-server)
#   tooling/restic.lock                -> tools/restic   (restic 0.19.1, sha256-pinned)
#
# Concurrent runs serialize on .bootstrap.lock so two installs cannot share a half-built venv.
set -euo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
# Do not import modules from the caller's working directory, PYTHONPATH, or PYTHONHOME.
unset PYTHONPATH PYTHONHOME
cd "$ROOT"
if [ -n "${OMG_TOOLS_DIR:-}" ]; then
  TOOLS="$OMG_TOOLS_DIR"
elif [ -n "${OMG_TOOLS:-}" ]; then
  TOOLS="$OMG_TOOLS"
elif [ -n "${OMO_TOOLS_DIR:-}" ]; then
  TOOLS="$OMO_TOOLS_DIR"
elif [ -n "${OMO_TOOLS:-}" ]; then
  TOOLS="$OMO_TOOLS"
else
  TOOLS="$ROOT/tools"
fi
WANT_TOOLS=1
CHECK=0
for a in "$@"; do
  case "$a" in
    --no-tools) WANT_TOOLS=0 ;;
    --check) CHECK=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown argument: $a" >&2; exit 2 ;;
  esac
done

if ! command -v flock >/dev/null 2>&1; then
  echo "need flock (util-linux) so concurrent bootstrap runs stay safe" >&2
  exit 8
fi
BOOTSTRAP_LOCK="$ROOT/.bootstrap.lock"
exec 8>"$BOOTSTRAP_LOCK"
if ! flock 8; then
  echo "bootstrap: could not lock $BOOTSTRAP_LOCK" >&2
  exit 8
fi

problems=0
say() { printf '%s\n' "$*"; }
bad() { printf 'MISSING: %s\n' "$*" >&2; problems=$((problems + 1)); }

pick_python() {
  for c in "${OMG_BOOTSTRAP_PYTHON:-${OMO_BOOTSTRAP_PYTHON:-}}" python3.13 python3.12 python3; do
    [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 || continue
    if "$c" -P -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
      command -v "$c"; return 0
    fi
  done
  return 1
}

SYS_PY="$(pick_python)" || { echo "need Python >= 3.12 (set OMG_BOOTSTRAP_PYTHON or OMO_BOOTSTRAP_PYTHON)" >&2; exit 8; }

venv_python_runs() {
  local py="$1"
  [ -x "$py" ] && "$py" -P -c 'import sys' >/dev/null 2>&1
}

runtime_tree_ok() {
  local py="$1/bin/python"
  venv_python_runs "$py" || return 1
  "$py" -P "$ROOT/scripts/runtime_venv_health.py" "$ROOT/requirements.lock" >/dev/null
}

runtime_deps_ok() {
  runtime_tree_ok "$ROOT/.venv"
}

runtime_dep_failure() {
  local py="$ROOT/.venv/bin/python" detail
  if ! venv_python_runs "$py"; then
    printf '%s\n' "python"
    return 0
  fi
  detail="$("$py" -P "$ROOT/scripts/runtime_venv_health.py" "$ROOT/requirements.lock" 2>/dev/null || true)"
  if [ -n "$detail" ]; then
    printf '%s\n' "$detail" | head -n 1
    return 0
  fi
  printf '%s\n' "runtime dependencies"
}

bootstrap_pause() {
  local step="$1"
  [ "${OMG_BOOTSTRAP_PAUSE_AT:-}" = "$step" ] || return 0
  printf '%s\n' "$step" > "$ROOT/.bootstrap-pause"
  while [ -f "$ROOT/.bootstrap-pause" ]; do
    sleep 0.05
  done
}

checkout_import_ok() {
  local py="$ROOT/.venv/bin/python"
  [ -x "$py" ] && PYTHONPATH="$ROOT" "$py" -P -c 'import oh_my_grok' >/dev/null 2>&1
}

install_runtime_lock() {
  local py="$1"
  "$py" -P -m pip install -q --disable-pip-version-check --require-hashes \
    -r "$ROOT/requirements.lock"
}

# Restore a venv saved by an interrupted swap. Drop a leftover staging tree.
# The aside copy is removed only when the live venv already passes the health check.
recover_runtime_venv() {
  local live="$ROOT/.venv" aside="$ROOT/.venv.bootstrap-aside" staging="$ROOT/.venv.bootstrap-new"
  rm -rf "$staging"
  [ -e "$aside" ] || return 0
  if runtime_tree_ok "$live"; then
    rm -rf "$aside"
    return 0
  fi
  if [ -e "$live" ]; then
    rm -rf "$live"
  fi
  mv "$aside" "$live"
}

# Build the replacement away from the live venv. Swap only after the staging tree is healthy.
# venv shebangs and pyvenv.cfg record the staging path, so rewrite them after the rename.
rebuild_venv() {
  local live="$ROOT/.venv" aside="$ROOT/.venv.bootstrap-aside" staging="$ROOT/.venv.bootstrap-new"
  rm -rf "$staging"
  bootstrap_pause after-staging-dir
  if ! "$SYS_PY" -P -m venv "$staging"; then
    rm -rf "$staging"
    return 1
  fi
  bootstrap_pause after-staging
  bootstrap_pause mid-install
  if ! install_runtime_lock "$staging/bin/python" || ! runtime_tree_ok "$staging"; then
    rm -rf "$staging"
    return 1
  fi
  if [ -e "$live" ]; then
    if [ -e "$aside" ] && runtime_tree_ok "$live"; then
      rm -rf "$aside"
    elif [ -e "$aside" ]; then
      rm -rf "$staging"
      return 1
    fi
    mv "$live" "$aside"
    bootstrap_pause after-move-aside
  fi
  mv "$staging" "$live"
  bootstrap_pause after-swap
  # venv --upgrade rewrites pyvenv.cfg but leaves staging paths in shebangs and activate.
  "$SYS_PY" -P -m venv --upgrade "$live" || true
  "$SYS_PY" -P - "$staging" "$live" <<'PY'
import sys
from pathlib import Path
old, new = sys.argv[1].encode(), sys.argv[2].encode()
root = Path(sys.argv[2])
paths = [root / "pyvenv.cfg"]
bindir = root / "bin"
if bindir.is_dir():
    paths.extend(bindir.iterdir())
for path in paths:
    if not path.is_file() or path.is_symlink():
        continue
    data = path.read_bytes()
    if old in data:
        path.write_bytes(data.replace(old, new))
PY
  if ! runtime_tree_ok "$live"; then
    rm -rf "$live"
    if [ -e "$aside" ]; then
      mv "$aside" "$live"
    fi
    return 1
  fi
  if [ -e "$aside" ] && runtime_tree_ok "$live"; then
    rm -rf "$aside"
  fi
  return 0
}

# --- runtime venv ---------------------------------------------------------------------------------------------
if [ "$CHECK" = 0 ]; then
  recover_runtime_venv
  if runtime_deps_ok; then
    install_runtime_lock "$ROOT/.venv/bin/python" || true
  else
    # Repair in place when the interpreter still runs. A stub or a failed repair uses staging.
    if venv_python_runs "$ROOT/.venv/bin/python"; then
      install_runtime_lock "$ROOT/.venv/bin/python" || true
      if ! runtime_deps_ok; then
        "$ROOT/.venv/bin/python" -P -m pip install -q --disable-pip-version-check --require-hashes \
          --force-reinstall --no-deps -r "$ROOT/requirements.lock" || true
      fi
    fi
    if ! runtime_deps_ok; then
      rebuild_venv || true
    fi
  fi
fi
[ -x "$ROOT/.venv/bin/python" ] || bad ".venv (run scripts/bootstrap.sh)"
if [ -x "$ROOT/.venv/bin/python" ]; then
  if ! runtime_deps_ok; then
    bad "python package '$(runtime_dep_failure)' in .venv"
  else
    "$ROOT/.venv/bin/python" -P "$ROOT/scripts/runtime_venv_health.py" "$ROOT/requirements.lock" \
      >/dev/null || true
  fi
  if runtime_deps_ok && ! checkout_import_ok; then
    say "warning: oh_my_grok failed to import from $ROOT; leaving the runtime venv unchanged" >&2
  fi
fi

# --- sandbox prerequisite (host package, not installed here) --------------------------------------------------------
if ! command -v bwrap >/dev/null 2>&1 && [ ! -x /usr/bin/bwrap ]; then
  bad "bubblewrap (bwrap): install the OS package 'bubblewrap'; candidate code and language servers never run without it"
fi

# --- language-server tools ------------------------------------------------------------------------------------
if [ "$WANT_TOOLS" = 1 ]; then
  if [ "$CHECK" = 0 ]; then
    tools_aside="${TOOLS}/venv.bootstrap-aside"
    if [ -e "$TOOLS/venv/bin/python" ] && ! venv_python_runs "$TOOLS/venv/bin/python"; then
      rm -rf "$tools_aside"
      mv "$TOOLS/venv" "$tools_aside"
    fi
    if [ ! -x "$TOOLS/venv/bin/python" ]; then
      if ! "$SYS_PY" -P -m venv "$TOOLS/venv"; then
        rm -rf "$TOOLS/venv"
        [ -e "$tools_aside" ] && mv "$tools_aside" "$TOOLS/venv"
      fi
    fi
    if [ -x "$TOOLS/venv/bin/python" ]; then
      if ! "$TOOLS/venv/bin/python" -P -m pip install -q --disable-pip-version-check --require-hashes \
          -r "$ROOT/tooling/requirements-tools.lock"; then
        if [ -e "$tools_aside" ]; then
          rm -rf "$TOOLS/venv"
          mv "$tools_aside" "$TOOLS/venv"
        fi
      elif [ -e "$tools_aside" ]; then
        rm -rf "$tools_aside"
      fi
    fi
    NODE_BIN="$(dirname "$(find "$TOOLS/venv" -path '*nodejs_wheel/bin/node' | head -n1)")"
    NPM_CLI="$NODE_BIN/../lib/node_modules/npm/bin/npm-cli.js"
    mkdir -p "$TOOLS/node"
    cp "$ROOT/tooling/node/package.json" "$ROOT/tooling/node/package-lock.json" "$TOOLS/node/"
    # the wheel's own node + npm: no system node is required, and --ignore-scripts runs no package install scripts
    (cd "$TOOLS/node" && PATH="$NODE_BIN:$PATH" node "$NPM_CLI" ci --ignore-scripts --no-audit --no-fund >/dev/null)
  fi
  [ -x "$TOOLS/venv/bin/ruff" ] || bad "ruff in $TOOLS/venv"
  [ -x "$TOOLS/venv/bin/basedpyright-langserver" ] || bad "basedpyright-langserver in $TOOLS/venv"
  [ -n "$(find "$TOOLS/venv" -path '*nodejs_wheel/bin/node' 2>/dev/null | head -n1)" ] || bad "node (nodejs-wheel-binaries) in $TOOLS/venv"
  [ -f "$TOOLS/node/node_modules/typescript-language-server/lib/cli.mjs" ] || bad "typescript-language-server in $TOOLS/node"
  [ -f "$TOOLS/node/node_modules/typescript/lib/tsserver.js" ] || bad "typescript in $TOOLS/node"
  if [ "$CHECK" = 1 ]; then
    "$ROOT/scripts/install-restic.sh" --check || bad "restic 0.19.1 in $TOOLS"
  else
    "$ROOT/scripts/install-restic.sh"
  fi
fi

if [ "$problems" -ne 0 ]; then
  say "bootstrap: $problems problem(s); see MISSING lines above" >&2
  exit 8
fi
say "bootstrap ok: runtime=$ROOT/.venv tools=$([ "$WANT_TOOLS" = 1 ] && echo "$TOOLS" || echo skipped)"
say "next: $ROOT/omg doctor    and    $ROOT/omg mcp-command   (register that command as the 'omg' MCP app; omoctl is a shim)"
