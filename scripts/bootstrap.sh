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

runtime_deps_ok() {
  local py="$ROOT/.venv/bin/python"
  venv_python_runs "$py" || return 1
  "$py" -P -c 'import mcp' >/dev/null 2>&1 || return 1
  "$py" -P -m pip check >/dev/null 2>&1 || return 1
  return 0
}

runtime_dep_failure() {
  local py="$ROOT/.venv/bin/python" detail
  if ! venv_python_runs "$py"; then
    printf '%s\n' "python"
    return 0
  fi
  if ! "$py" -P -c 'import mcp' >/dev/null 2>&1; then
    printf '%s\n' "mcp"
    return 0
  fi
  detail="$("$py" -P -m pip check 2>&1 || true)"
  if [ -n "$detail" ]; then
    printf '%s\n' "$detail" | head -n 1
    return 0
  fi
  printf '%s\n' "runtime dependencies"
}

checkout_import_ok() {
  local py="$ROOT/.venv/bin/python"
  [ -x "$py" ] && PYTHONPATH="$ROOT" "$py" -P -c 'import oh_my_grok' >/dev/null 2>&1
}

install_runtime_lock() {
  "$ROOT/.venv/bin/python" -P -m pip install -q --disable-pip-version-check --require-hashes \
    -r "$ROOT/requirements.lock"
}

# Move a venv aside, build a replacement, and restore the old tree if the rebuild fails.
# The aside copy is deleted only after the new venv passes the dependency health check.
rebuild_venv() {
  local dest="$1" aside
  aside="${dest}.bootstrap-aside"
  if [ -e "$aside" ] && [ ! -e "$dest" ]; then
    mv "$aside" "$dest"
  fi
  if [ -e "$dest" ]; then
    rm -rf "$aside"
    mv "$dest" "$aside"
  fi
  if "$SYS_PY" -P -m venv "$dest" && "$dest/bin/python" -P -m pip install -q --disable-pip-version-check \
      --require-hashes -r "$ROOT/requirements.lock" && [ -x "$dest/bin/python" ] \
      && "$dest/bin/python" -P -c 'import mcp' >/dev/null 2>&1 \
      && "$dest/bin/python" -P -m pip check >/dev/null 2>&1; then
    rm -rf "$aside"
    return 0
  fi
  rm -rf "$dest"
  if [ -e "$aside" ]; then
    mv "$aside" "$dest"
  fi
  return 1
}

# --- runtime venv ---------------------------------------------------------------------------------------------
if [ "$CHECK" = 0 ]; then
  if [ -e "$ROOT/.venv/bin/python" ] && ! venv_python_runs "$ROOT/.venv/bin/python"; then
    rebuild_venv "$ROOT/.venv" || true
  elif [ ! -x "$ROOT/.venv/bin/python" ]; then
    "$SYS_PY" -P -m venv "$ROOT/.venv"
  fi
  if [ -x "$ROOT/.venv/bin/python" ]; then
    install_runtime_lock || true
  fi
  # pip treats leftover dist-info as installed even when the package directory is gone.
  # Repair third-party deps only. A checkout import error must not rebuild the venv.
  if [ -x "$ROOT/.venv/bin/python" ] && ! runtime_deps_ok; then
    "$ROOT/.venv/bin/python" -P -m pip install -q --disable-pip-version-check --require-hashes \
      --force-reinstall --no-deps -r "$ROOT/requirements.lock" || true
  fi
  if ! runtime_deps_ok; then
    rebuild_venv "$ROOT/.venv" || true
  fi
fi
[ -x "$ROOT/.venv/bin/python" ] || bad ".venv (run scripts/bootstrap.sh)"
if [ -x "$ROOT/.venv/bin/python" ]; then
  if ! runtime_deps_ok; then
    bad "python package '$(runtime_dep_failure)' in .venv"
  elif ! checkout_import_ok; then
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
