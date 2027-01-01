#!/bin/bash
# Keep a caller-provided interpreter usable after PATH is locked down. Resolve it
# to an absolute path first: OMG_BOOTSTRAP_PYTHON / OMO_BOOTSTRAP_PYTHON, else
# python3 from the original PATH. The fixed PATH below still hides the rest of
# the caller environment from later commands.
_OMG_ORIG_PATH="${PATH-}"

_omg_abs_exe() {
  local candidate="$1" resolved=""
  [ -n "$candidate" ] || return 1
  case "$candidate" in
    /*) ;;
    */*)
      # Resolve a relative path against the caller cwd. A bare command name has
      # no slash and is looked up on PATH instead of passed through dirname.
      # Parameter expansion only. dirname/basename are not used before PATH is locked.
      resolved="$(cd "${candidate%/*}" 2>/dev/null && pwd)/${candidate##*/}"
      candidate="$resolved"
      ;;
    *) return 1 ;;
  esac
  if [ -x /usr/bin/readlink ]; then
    resolved="$(/usr/bin/readlink -f "$candidate" 2>/dev/null || true)"
    [ -n "$resolved" ] && candidate="$resolved"
  fi
  [ -x "$candidate" ] && [ ! -d "$candidate" ] || return 1
  printf '%s\n' "$candidate"
}

_omg_which_on_path() {
  local name="$1" path="$2" dir cand
  [ -n "$name" ] || return 1
  case "$name" in
    /*|*/*) _omg_abs_exe "$name"; return $? ;;
  esac
  local IFS=:
  for dir in $path; do
    [ -n "$dir" ] || dir="."
    cand="$dir/$name"
    if [ -x "$cand" ] && [ ! -d "$cand" ]; then
      _omg_abs_exe "$cand"
      return $?
    fi
  done
  return 1
}

_OMG_EXPLICIT_PY=""
_omg_explicit="${OMG_BOOTSTRAP_PYTHON:-${OMO_BOOTSTRAP_PYTHON:-}}"
if [ -n "$_omg_explicit" ]; then
  _OMG_EXPLICIT_PY="$(_omg_which_on_path "$_omg_explicit" "$_OMG_ORIG_PATH" || true)"
  if [ -z "$_OMG_EXPLICIT_PY" ]; then
    echo "OMG_BOOTSTRAP_PYTHON is set but is not an executable interpreter: $_omg_explicit" >&2
    exit 8
  fi
fi
_OMG_ORIG_PYTHON3="$(_omg_which_on_path python3 "$_OMG_ORIG_PATH" || true)"

PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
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

ROOT="$(cd "$(dirname "$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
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
  local c resolved
  # An explicit interpreter is required to work. Do not fall back from a bad one.
  if [ -n "$_OMG_EXPLICIT_PY" ]; then
    if "$_OMG_EXPLICIT_PY" -P -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
      printf '%s\n' "$_OMG_EXPLICIT_PY"
      return 0
    fi
    echo "OMG_BOOTSTRAP_PYTHON is not Python >= 3.12: $_OMG_EXPLICIT_PY" >&2
    return 1
  fi
  for c in python3.13 python3.12 python3 "$_OMG_ORIG_PYTHON3"; do
    [ -n "$c" ] || continue
    if [ -x "$c" ] && [ ! -d "$c" ]; then
      resolved="$c"
    else
      resolved="$(command -v "$c" 2>/dev/null || true)"
    fi
    [ -n "$resolved" ] || continue
    if "$resolved" -P -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
      printf '%s\n' "$resolved"
      return 0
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

release_name() {
  local digest
  digest="$(printf '%s\n' "$("$SYS_PY" -P -c 'import sys; print("%d.%d" % sys.version_info[:2])')" \
    | cat - "$ROOT/requirements.lock" | sha256sum | awk '{print substr($1,1,12)}')"
  printf '%s-%s\n' "$digest" "$(date +%s)-$RANDOM"
}

active_release() {
  if [ -L "$ROOT/.venv" ] || [ -d "$ROOT/.venv" ]; then
    /usr/bin/readlink -f "$ROOT/.venv" 2>/dev/null || true
  fi
}

# Drop releases that nothing points at. Never delete the target of .venv.
# The rollback copy is the newest remaining release that still passes the
# runtime health check. A release that failed health is never kept as previous.
gc_releases() {
  local active previous="" dir cand
  rm -f "$ROOT/.venv.switch"
  active="$(active_release)"
  [ -n "$active" ] || return 0
  while IFS= read -r cand; do
    [ -n "$cand" ] || continue
    [ "$cand" = "$active" ] && continue
    if runtime_tree_ok "$cand"; then
      previous="$cand"
      break
    fi
  done < <(
    {
      if [ -d "$ROOT/.venvs" ]; then
        find "$ROOT/.venvs" -mindepth 1 -maxdepth 1 -type d ! -path "$active" -printf '%T@ %p\n' 2>/dev/null
      fi
      if [ -d "$ROOT/.venv.bootstrap-aside" ]; then
        find "$ROOT/.venv.bootstrap-aside" -maxdepth 0 -printf '%T@ %p\n' 2>/dev/null
      fi
    } | sort -nr | cut -d' ' -f2-
  )
  if [ -d "$ROOT/.venvs" ]; then
    for dir in "$ROOT/.venvs"/*; do
      [ -d "$dir" ] || continue
      [ "$dir" = "$active" ] && continue
      [ -n "$previous" ] && [ "$dir" = "$previous" ] && continue
      rm -rf "$dir"
    done
  fi
  if [ -d "$ROOT/.venv.bootstrap-aside" ] \
      && [ "$(/usr/bin/readlink -f "$ROOT/.venv.bootstrap-aside")" != "$active" ] \
      && [ "$ROOT/.venv.bootstrap-aside" != "$previous" ]; then
    rm -rf "$ROOT/.venv.bootstrap-aside"
  fi
}

# Build a release at its final path, then point .venv at it with rename(2).
rebuild_venv() {
  local dest previous=""
  mkdir -p "$ROOT/.venvs"
  dest="$ROOT/.venvs/$(release_name)"
  bootstrap_pause mid-build
  if ! "$SYS_PY" -P -m venv "$dest" || ! install_runtime_lock "$dest/bin/python" || ! runtime_tree_ok "$dest"; then
    rm -rf "$dest"
    return 1
  fi
  bootstrap_pause after-health
  previous="$(active_release)"
  ln -s "$dest" "$ROOT/.venv.switch"
  bootstrap_pause before-swap
  if [ ! -L "$ROOT/.venv.switch" ] || ! runtime_tree_ok "$(/usr/bin/readlink -f "$ROOT/.venv.switch")"; then
    rm -f "$ROOT/.venv.switch"
    rm -rf "$dest"
    return 1
  fi
  if [ -L "$ROOT/.venv" ] && [ ! -e "$ROOT/.venv" ]; then
    rm -f "$ROOT/.venv"
  elif [ -e "$ROOT/.venv" ] && [ ! -L "$ROOT/.venv" ]; then
    mv "$ROOT/.venv" "$ROOT/.venv.bootstrap-aside"
  fi
  mv -T "$ROOT/.venv.switch" "$ROOT/.venv"
  bootstrap_pause after-swap
  if ! runtime_deps_ok; then
    # A real-dir migration resolves previous to .venv itself. Restoring that path
    # would make .venv a symlink to itself, so use the aside copy instead.
    if [ -n "$previous" ] && [ -d "$previous" ] \
        && [ "$previous" != "$ROOT/.venv" ] \
        && [ "$previous" != "$(/usr/bin/readlink -f "$ROOT/.venv" 2>/dev/null || true)" ]; then
      ln -s "$previous" "$ROOT/.venv.switch"
      mv -T "$ROOT/.venv.switch" "$ROOT/.venv"
    elif [ -d "$ROOT/.venv.bootstrap-aside" ]; then
      rm -f "$ROOT/.venv"
      mv "$ROOT/.venv.bootstrap-aside" "$ROOT/.venv"
    fi
    return 1
  fi
  bootstrap_pause mid-gc
  gc_releases
  return 0
}

recover_runtime_venv() {
  rm -f "$ROOT/.venv.switch"
  if [ -L "$ROOT/.venv" ] && [ ! -e "$ROOT/.venv" ]; then
    rm -f "$ROOT/.venv"
  fi
  if [ ! -e "$ROOT/.venv" ] && [ ! -L "$ROOT/.venv" ] && [ -d "$ROOT/.venv.bootstrap-aside" ]; then
    mv "$ROOT/.venv.bootstrap-aside" "$ROOT/.venv"
  fi
  gc_releases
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
      if ! rebuild_venv; then
        say "bootstrap: runtime rebuild failed" >&2
      fi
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
