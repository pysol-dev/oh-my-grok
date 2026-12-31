#!/bin/bash
# Bash only. Execute this script, as the documented hook line does.
# Do not source it from sh or dash.
if [ -z "${BASH_VERSION:-}" ]; then
  case $0 in
    -*|sh|dash|*/sh|*/dash) return 0 2>/dev/null || exit 0 ;;
  esac
  if [ -x /bin/bash ]; then
    exec /bin/bash "$0" "$@"
  fi
  exit 0
fi
# Sourcing must not change the caller's shell. Re-exec as a child and return.
if [ "${BASH_SOURCE[0]:-}" != "$0" ]; then
  /bin/bash "$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")" >/dev/null 2>&1 &
  return 0
fi
# Restore the runtime venv after a host reset and start the watchdog if policy allows.
# Safe to call from .bashrc and .profile: returns immediately, prints nothing, exits 0.
# A non-blocking flock lets only one worker run. Later calls exit 0 without waiting.
#
#   [ -x <checkout>/scripts/boot-ensure.sh ] && <checkout>/scripts/boot-ensure.sh >/dev/null 2>&1
#
# Honors OMG_HOME / OMO_HOME, OMG_CONFIG_DIR / OMO_CONFIG_DIR, OMG_WATCHDOG_AUTOSTART=0,
# and state/watchdog/stop. Does not clear the stop marker. Does not edit dotfiles.
set -u

_boot_ensure_self="$(/usr/bin/readlink -f "${BASH_SOURCE[0]}")"
_boot_ensure_root="$(cd "${_boot_ensure_self%/*}/.." 2>/dev/null && pwd)" || _boot_ensure_root=""
# Look up env and setsid on a fixed safe PATH so a caller PATH cannot substitute them.
_boot_ensure_safe_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_boot_ensure_on_safe_path() {
  local name="$1" dir
  local IFS=:
  for dir in $_boot_ensure_safe_path; do
    if [ -x "$dir/$name" ] && [ ! -d "$dir/$name" ]; then
      printf '%s\n' "$dir/$name"
      return 0
    fi
  done
  return 1
}
_boot_ensure_env="$(_boot_ensure_on_safe_path env || true)"
_boot_ensure_setsid="$(_boot_ensure_on_safe_path setsid || true)"
# Shell startup may leave cwd in an untrusted checkout. Keep imports on the trusted tree.
# Do not forward the caller's PYTHONPATH or PYTHONHOME into later Python or bootstrap processes.
unset PYTHONPATH PYTHONHOME

_boot_ensure_runtime() {
  if [ -n "${OMG_HOME:-}" ]; then
    printf '%s\n' "$OMG_HOME"
  elif [ -n "${OMO_HOME:-}" ]; then
    printf '%s\n' "$OMO_HOME"
  else
    printf '%s\n' "$_boot_ensure_root"
  fi
}

if [ -z "$_boot_ensure_root" ] || ! cd "$_boot_ensure_root" 2>/dev/null; then
  _boot_ensure_cd_home="$(_boot_ensure_runtime)"
  (
    umask 077
    mkdir -p "$_boot_ensure_cd_home/state/logs" 2>/dev/null || true
    _boot_ensure_cd_log="$_boot_ensure_cd_home/state/logs/boot-ensure.log"
    printf '%s checkout cd failed\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
      >> "$_boot_ensure_cd_log" 2>/dev/null || true
    chmod 600 "$_boot_ensure_cd_log" 2>/dev/null || true
  )
  if [ "${BASH_SOURCE[0]}" != "$0" ]; then
    return 0
  fi
  exit 0
fi

_boot_ensure_log_max=1048576
_boot_ensure_log_keep=524288

_boot_ensure_stamp() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

_boot_ensure_redact() {
  if command -v python3 >/dev/null 2>&1 && [ -f "$_boot_ensure_root/oh_my_grok/redact.py" ]; then
    python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
from oh_my_grok.redact import redact_boot_log
sys.stdout.write(redact_boot_log(sys.stdin.read()))
' "$_boot_ensure_root" 2>/dev/null || cat
  else
    cat
  fi
}

_boot_ensure_bound_log() {
  local log="$1"
  local size
  [ -f "$log" ] || return 0
  size="$(wc -c < "$log" 2>/dev/null || echo 0)"
  if [ "${size:-0}" -gt "$_boot_ensure_log_max" ]; then
    tail -c "$_boot_ensure_log_keep" "$log" > "${log}.tmp" 2>/dev/null && mv "${log}.tmp" "$log"
    chmod 600 "$log" 2>/dev/null || true
  fi
}

_boot_ensure_log() {
  local log="$1"
  shift
  local line
  line="$(printf '%s %s' "$(_boot_ensure_stamp)" "$*" | _boot_ensure_redact)"
  _boot_ensure_bound_log "$log"
  printf '%s\n' "$line" >> "$log" 2>/dev/null || true
  chmod 600 "$log" 2>/dev/null || true
}

_boot_ensure_venv_ok() {
  local py="$_boot_ensure_root/.venv/bin/python"
  [ -x "$py" ] || return 1
  "$py" -P -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1 || return 1
  "$py" -I "$_boot_ensure_root/scripts/runtime_venv_health.py" \
    "$_boot_ensure_root/requirements.lock" >/dev/null 2>&1 || return 1
  return 0
}

_boot_ensure_checkout_ok() {
  local py="$_boot_ensure_root/.venv/bin/python"
  [ -x "$py" ] || return 1
  "$py" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import oh_my_grok' \
    "$_boot_ensure_root" >/dev/null 2>&1
}

_boot_ensure_worker() {
  local runtime state logs lock log py reason old_umask
  umask 077
  runtime="$(_boot_ensure_runtime)"
  state="$runtime/state"
  logs="$state/logs"
  mkdir -p "$logs" 2>/dev/null || return 0
  chmod 700 "$state" "$logs" 2>/dev/null || true
  lock="$state/boot-ensure.lock"
  log="$logs/boot-ensure.log"
  if ! command -v flock >/dev/null 2>&1; then
    _boot_ensure_log "$log" "flock unavailable"
    return 0
  fi
  # fd 9 is the instance lock. A concurrent worker exits 0 without logging.
  exec 9>"$lock" || return 0
  chmod 600 "$lock" 2>/dev/null || true
  if ! flock -n 9; then
    return 0
  fi

  _boot_ensure_log "$log" "boot-ensure start root=${_boot_ensure_root}"

  if _boot_ensure_venv_ok; then
    _boot_ensure_log "$log" "venv ok"
    if ! _boot_ensure_checkout_ok; then
      _boot_ensure_log "$log" "warning: oh_my_grok failed to import from checkout; leaving venv unchanged"
    fi
  else
    _boot_ensure_log "$log" "venv missing or broken; running scripts/bootstrap.sh"
    if [ -x "$_boot_ensure_root/scripts/bootstrap.sh" ]; then
      local boot_out boot_rc
      boot_out="$(mktemp "${TMPDIR:-/tmp}/omg-boot-ensure.XXXXXX")" || boot_out=""
      if [ -n "$boot_out" ]; then
        "$_boot_ensure_env" -u PYTHONPATH -u PYTHONHOME \
          -u OMG_RESTIC_PASSWORD -u RESTIC_PASSWORD -u RESTIC_PASSWORD_FILE -u RESTIC_PASSWORD_COMMAND \
          "$_boot_ensure_root/scripts/bootstrap.sh" >"$boot_out" 2>&1
        boot_rc=$?
        _boot_ensure_redact <"$boot_out" >> "$log" 2>/dev/null || true
        rm -f "$boot_out"
      else
        "$_boot_ensure_env" -u PYTHONPATH -u PYTHONHOME \
          -u OMG_RESTIC_PASSWORD -u RESTIC_PASSWORD -u RESTIC_PASSWORD_FILE -u RESTIC_PASSWORD_COMMAND \
          "$_boot_ensure_root/scripts/bootstrap.sh" >/dev/null 2>&1
        boot_rc=$?
      fi
      _boot_ensure_bound_log "$log"
      if [ "$boot_rc" -eq 0 ]; then
        _boot_ensure_log "$log" "bootstrap finished"
      else
        _boot_ensure_log "$log" "bootstrap failed rc=${boot_rc}"
      fi
    else
      _boot_ensure_log "$log" "bootstrap script missing"
    fi
  fi

  py="$_boot_ensure_root/.venv/bin/python"
  if [ -x "$py" ]; then
    reason="$(
      "$py" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from oh_my_grok.watchdog import ensure_on_invoke; r = ensure_on_invoke(); print(r.get("reason", "unknown"))' \
        "$_boot_ensure_root" 2>/dev/null || echo error
    )"
    reason="$(printf '%s' "$reason" | tr -d '\r' | tail -n 1)"
    _boot_ensure_log "$log" "watchdog ensure_on_invoke reason=${reason:-unknown}"
  else
    _boot_ensure_log "$log" "watchdog skipped; venv python unavailable"
  fi
  _boot_ensure_log "$log" "boot-ensure done"
}

_boot_ensure_main() {
  if [ "${OMG_BOOT_ENSURE_WORKER:-}" = "1" ] || [ "${OMG_BOOT_ENSURE_FOREGROUND:-}" = "1" ]; then
    local old_umask
    old_umask="$(umask)"
    _boot_ensure_worker
    umask "$old_umask"
    return 0
  fi
  # Detach before any venv, bootstrap, or watchdog work so shell startup stays fast.
  if [ -z "$_boot_ensure_env" ]; then
    return 0
  fi
  if [ -n "$_boot_ensure_setsid" ]; then
    "$_boot_ensure_env" -u PYTHONPATH -u PYTHONHOME OMG_BOOT_ENSURE_WORKER=1 \
      "$_boot_ensure_setsid" "$_boot_ensure_self" </dev/null >/dev/null 2>&1 &
  else
    "$_boot_ensure_env" -u PYTHONPATH -u PYTHONHOME OMG_BOOT_ENSURE_WORKER=1 \
      "$_boot_ensure_self" </dev/null >/dev/null 2>&1 &
  fi
  return 0
}

_boot_ensure_main
exit 0
