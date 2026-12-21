# shellcheck shell=bash
# power.sh: power-cycle helpers for bootrun.sh and cycle.sh (sourced, after bench.conf).
# POWER=wol : OS poweroff over ssh, wait until the host stops answering ping, wait, Wake-on-LAN.
# POWER=ipmi: OS poweroff over ssh, the BMC confirms the host is off (hard power-off if a clean shutdown stalls),
#             wait, power on through the BMC.
# POWER=manual: OS poweroff over ssh, wait until the host stops answering ping, then wait up to MANUAL_WAIT seconds
#             (default 600) for someone to press the bench's power button.

bench_addr() { echo "${BENCH_ADDR:-${BENCH_SSH#*@}}"; }

# BatchMode keeps an unattended ssh from waiting at a prompt. It also turns password authentication off, so not when a
# password comes from SSHPASS (cimp's ssh_auth = password: its ssh shim runs sshpass).
ssh_batch() { [ -n "${SSHPASS:-}" ] || echo "-o BatchMode=yes"; }

# shellcheck disable=SC2046
bench_uptime() {
  local seconds
  seconds=$(ssh -o ConnectTimeout=3 $(ssh_batch) "$BENCH_SSH" "cut -d. -f1 /proc/uptime" 2>/dev/null) || return 1
  [[ $seconds =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$seconds"
}

ipmi() {
  [ -n "${IPMI_HOST:-}" ] && [ -n "${IPMI_USER:-}" ] && [ -n "${IPMI_PASSFILE:-}" ] || { echo "POWER=ipmi needs IPMI_HOST, IPMI_USER and IPMI_PASSFILE"; return 2; }
  # shellcheck disable=SC2086
  timeout 30 ipmitool ${IPMI_OPTS:--I lanplus} -H "$IPMI_HOST" -U "$IPMI_USER" -f "$IPMI_PASSFILE" "$@"
}

wol() {
  [ -n "${WOL_MAC:-}" ] || { echo "POWER=wol needs WOL_MAC"; return 2; }
  python3 - "$WOL_MAC" ${WOL_BROADCAST:-255.255.255.255} <<'PY'
import socket, sys
mac = sys.argv[1].replace(":", "").replace("-", "")
p = b"\xff" * 6 + bytes.fromhex(mac) * 16
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
for a in sys.argv[2:]:
    for port in (9, 7): s.sendto(p, (a, port))
PY
}

# Controller uptime is a shared monotonic clock for all three observations.
cycle_clock() {
  local tick idle
  if ! { read -r tick idle < /proc/uptime; } 2>/dev/null; then tick='?'; fi
  printf 'cycle clock: %s %s%s\n' "$1" "${tick%%.*}" "${2:+ cause=$2}"
}

# power_cycle: returns 0 when the bench answers ssh again, 7 when it did not go down, 1 when it never came back.
power_cycle() {
  local power=${POWER:-wol} offwait=${OFFWAIT:-15} on_delay=${IPMI_ON_RETRY_DELAY:-2} on_delay_norm off i u on_ok on_try on_err
  case "$on_delay" in
    ''|*[!0-9]*) echo "power_cycle: invalid IPMI_ON_RETRY_DELAY=${on_delay}; defaulting to 2s" >&2; on_delay=2 ;;
  esac
  on_delay_norm="${on_delay#"${on_delay%%[!0]*}"}"
  [ -z "$on_delay_norm" ] && on_delay_norm=0
  if [ "${#on_delay_norm}" -gt 2 ] || [ "$on_delay_norm" -gt 60 ]; then
    echo "power_cycle: IPMI_ON_RETRY_DELAY=${on_delay} exceeds 60s max; defaulting to 2s" >&2
    on_delay=2
  else
    on_delay="$on_delay_norm"
  fi
  echo "cycle ($power): clean shutdown $(date +%H:%M:%S)"
  cycle_clock request "${1:-launcher_default}"
  ssh -o ConnectTimeout=5 "$BENCH_SSH" 'sync; systemctl poweroff' >/dev/null 2>&1
  if [ "$power" = ipmi ]; then
    off=0; for i in $(seq 1 30); do ipmi chassis power status 2>/dev/null | grep -q "is off" && { off=1; break; }; sleep 4; done
    if [ $off != 1 ]; then echo "no clean off after 120 s: hard power off"; ipmi chassis power off >/dev/null; sleep 8
      ipmi chassis power status 2>/dev/null | grep -q "is off" || { echo "POWER STILL ON: stop"; return 7; }; fi
    echo "power off confirmed by BMC; waiting ${offwait}s"; sleep "$offwait"
    on_ok=0
    for on_try in 1 2 3; do
      on_err=$(ipmi chassis power on 2>&1 >/dev/null) || true
      sleep "$on_delay"
      if ipmi chassis power status 2>/dev/null | grep -q "is on"; then
        on_ok=1
        break
      fi
      if [ "$on_try" -lt 3 ]; then
        echo "ipmi chassis power on attempt ${on_try}/3 not confirmed${on_err:+ ($on_err)}; retrying"
      else
        echo "ipmi chassis power on attempt ${on_try}/3 not confirmed${on_err:+ ($on_err)}"
      fi
    done
    if [ "$on_ok" = 1 ]; then
      echo "power on $(date +%H:%M:%S)"
      cycle_clock power_on
    else
      echo "ipmi chassis power on not confirmed after 3 attempts; continuing to SSH wait"
    fi
  else
    off=0; for i in $(seq 1 40); do ping -c1 -W1 "$(bench_addr)" >/dev/null 2>&1 || { off=1; break; }; sleep 3; done
    [ $off = 1 ] || { echo "bench did not go down after a clean shutdown (no BMC here, needs a hand on the power button): stop"; return 7; }
    echo "bench off the network; waiting $((offwait + 15))s for soft-off"; sleep $((offwait + 15))
    if [ "$power" = manual ]; then
      echo "MANUAL POWER: press the bench power button now (waiting up to ${MANUAL_WAIT:-600}s) $(date +%H:%M:%S)"
      for i in $(seq 1 $(( ${MANUAL_WAIT:-600} / 5 ))); do u=$(bench_uptime); [ -n "$u" ] && break; sleep 5; done
      [ -n "$u" ] || { echo "bench never came up: stop"; return 1; }
      echo "bench up ${u}s"
      cycle_clock ssh_ready
      return 0
    fi
    if wol; then
      echo "power on (Wake-on-LAN) $(date +%H:%M:%S)"
      cycle_clock power_on
    fi
  fi
  u=""; for i in $(seq 1 60); do u=$(bench_uptime); [ -n "$u" ] && break
    [ "$power" != ipmi ] && [ "$i" = 30 ] && { wol; echo "no wake after 150 s: resent Wake-on-LAN"; }; sleep 5; done
  [ -n "$u" ] || { echo "bench never came up: stop"; return 1; }
  echo "bench up ${u}s"
  cycle_clock ssh_ready
}
