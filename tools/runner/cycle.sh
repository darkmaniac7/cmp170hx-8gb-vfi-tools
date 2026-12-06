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
power_cycle cycle_command
