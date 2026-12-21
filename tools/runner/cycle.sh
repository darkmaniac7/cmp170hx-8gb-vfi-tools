#!/bin/bash
# cycle.sh: power-cycle the bench host (clean poweroff, wait, Wake-on-LAN or IPMI power on) and print its uptime when
# it answers again. Settings from bench.conf (or BENCH_CONF=<file>). OFFWAIT enforces a 45 s floor and 600 s ceiling.
# Exit codes: 0 back up, 1 never came back, 2 config, 7 did not go down.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
CONF=${BENCH_CONF:-$HERE/bench.conf}
[ -f "$CONF" ] || { echo "no $CONF: copy bench.conf.example to bench.conf and fill it in"; exit 2; }
_ENV_OFFWAIT=${OFFWAIT:-}
unset OFFWAIT
# shellcheck source=/dev/null
. "$CONF"
if [ -n "$_ENV_OFFWAIT" ]; then
  case "$_ENV_OFFWAIT" in
    *[!0-9]*)
      echo "cycle.sh: warning: ignoring non-numeric env OFFWAIT=$_ENV_OFFWAIT; falling back to $CONF" >&2
      ;;
    *)
      OFFWAIT=$_ENV_OFFWAIT
      ;;
  esac
fi
OFFWAIT=${OFFWAIT:-45}
case "$OFFWAIT" in
  ''|*[!0-9]*) OFFWAIT=45 ;;
esac
_ow_trim=${OFFWAIT#"${OFFWAIT%%[!0]*}"}
_ow_trim=${_ow_trim:-0}
if [ "${#_ow_trim}" -gt 4 ] || [ "$_ow_trim" -gt 600 ]; then
  echo "cycle.sh: OFFWAIT=$OFFWAIT exceeds 600s ceiling" >&2
  exit 2
fi
OFFWAIT=$((10#$_ow_trim))
[ "$OFFWAIT" -ge 45 ] || OFFWAIT=45
. "$HERE/power.sh"
: "${BENCH_SSH:?set BENCH_SSH in $CONF}"
echo "offwait=$OFFWAIT"
if declare -F ssh_batch >/dev/null 2>&1; then
_10g_hrc=0
IFS= read -r -d '' _10g_hprobe <<'CIMP_10G_HOLD_EOF' || true
if [ ! -e /var/lib/cimp ] && [ ! -L /var/lib/cimp ]; then exit 0; fi
if [ "$(id -u)" -eq 0 ]; then
  if [ -d /var/lib/cimp/holds ]; then [ -r /var/lib/cimp/holds ] || exit 44; set -- /var/lib/cimp/holds/*.json; { [ -e "$1" ] || [ -L "$1" ]; } && exit 42; fi
  if [ -d /var/lib/cimp/in_progress ]; then [ -r /var/lib/cimp/in_progress ] || exit 44; set -- /var/lib/cimp/in_progress/*.json; { [ -e "$1" ] || [ -L "$1" ]; } && exit 43; fi
  exit 0
else
  sudo -n true || exit 45
  sudo -n sh -c 'if [ -d /var/lib/cimp/holds ]; then [ -r /var/lib/cimp/holds ] || exit 44; set -- /var/lib/cimp/holds/*.json; { [ -e "$1" ] || [ -L "$1" ]; } && exit 42; fi; if [ -d /var/lib/cimp/in_progress ]; then [ -r /var/lib/cimp/in_progress ] || exit 44; set -- /var/lib/cimp/in_progress/*.json; { [ -e "$1" ] || [ -L "$1" ]; } && exit 43; fi; exit 0'
fi
CIMP_10G_HOLD_EOF
# shellcheck disable=SC2046
timeout "${CIMP_HOLD_PROBE_TIMEOUT:-15}" ssh -o ConnectTimeout=5 $(ssh_batch) "$BENCH_SSH" "$_10g_hprobe" >/dev/null 2>&1 || _10g_hrc=$?
case "$_10g_hrc" in
  42|43|44|45)
    echo "REFUSED: DO NOT COLD-BOOT! Active or unreadable 10 GB hold/in_progress state on bench (rc=$_10g_hrc): stop" >&2
    exit 3
    ;;
  124|255)
    # Timed out (124) or bench unreachable (255): proceed to power_cycle so a hung bench can still be recovered.
    ;;
esac
fi
power_cycle cycle_command
