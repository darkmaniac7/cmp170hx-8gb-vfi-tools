#!/bin/bash
# bootrun.sh <card> '<SEQ json>': one run of bisect_shots.py on a freshly booted bench host, one data point per boot.
# Runs on a controller machine that reaches the bench host over ssh (key auth). Settings: bench.conf next to this
# file (copy bench.conf.example), or BENCH_CONF=<file>. <card> selects the function card_<card> in that file.
#
# power cycle (Wake-on-LAN or IPMI) -> fresh-boot guard -> plan checksum (when the card names plan files) -> copy the
# runner to the bench -> host guard -> I2C preflight -> card identity -> temperature gate -> bisect_shots.py (stops at
# the first shot that is not "under") -> on a ">>> GOLDILOCKS HELD" line with runner status 0: run ON_HOLD if set
# (and NO_ON_HOLD is not 1), else stop and report the held state. Nothing here burns fuses.
#
# env: NOCYCLE=1 (use the current boot) or NOCYCLE=auto (reuse current boot if GPU passes read-only healthy check, else power-cycle), FLOOR (mV), TMIN (raw READ_TEMP1), TSTART (raw, optional upper bound: the gate
#      opens only inside [TMIN, TSTART]), TCAP (s), OFFWAIT (s), POWER (wol|ipmi|manual),
#      RUNTO (s, run time limit), RUNNER (runner file to copy; default bisect_shots.py here), BOOTRUN_LOG (the run
#      log; default $LOG_DIR/bootrun-<card>.last), NO_ON_HOLD=1 (never run ON_HOLD, whatever bench.conf says; the
#      hunter sets it), and for the runner: TRACE, PARK_EACH, REPEAT, SHOTCAP, LOSTRUN, RESTORE_WAIT, CELLLOST,
#      CLASSIFY_WRITE, SENTINEL, BAD0_FOLLOWUP, GFW_WAIT, LOST_NOPARK, PARTIAL_CONTINUE, SHOOT_THROUGH_STALLS, STALLRUN,
#      SENT0_CONTINUE, POISON_RESET, STALL_RESET_MAX
#      CIMP_DISCARD_HOLD=1 (with NOCYCLE=auto: power-cycle away an unburned hold; an armed card is still refused)
#      (SENTINEL_EXPECT comes from the card function)
# Exit codes: 1 bench never came up, 2 usage or config (or a run log it cannot write), 3 host guard or preflight
# failed, 4 plan checksum failed or mismatched (or the CORE_PIN_TAG import failed), 5 identity or die ID mismatch, 6 not a fresh boot (up longer than
# FRESH_MAX, or the same boot id after the power cycle), 7 bench did not power off, 8 runner transfer failed,
# 16 temperature gate (TMIN not reached within TCAP: no shot); otherwise the runner's own exit code (0 sequence done
# or goldilocks held, 7 park failed, 9 controller off, 10 tipped, 13 partial held, 14 mistimed, 15 DSOV 0 held during a GFW stall,
# ...; see bisect_shots.py), 124 when
# RUNTO cut the run, or ON_HOLD's exit code after a hold. The last line is "RESULT: ..." or the hold report.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); TOOLS=$(dirname "$HERE")
CONF=${BENCH_CONF:-$HERE/bench.conf}
[ -f "$CONF" ] || { echo "no $CONF: copy bench.conf.example to bench.conf and fill it in"; exit 2; }
# shellcheck source=/dev/null
. "$CONF"
. "$HERE/power.sh"
: "${BENCH_SSH:?set BENCH_SSH in $CONF}" "${BENCH_DIR:?set BENCH_DIR in $CONF}" "${BENCH_PY:?set BENCH_PY in $CONF}"
[ $# -eq 2 ] || { echo "usage: $0 <card> '<SEQ json>'"; exit 2; }
CARD=$1; SEQ=$2
TAG=""; GPC=""; SMC=""; CARD_BDF=""; PLAN_LOCAL=""; PLAN_REMOTE=""; PLAN_FILES=""; SENTINEL_EXPECT=""; DIE_DUMP=""
declare -F "card_$CARD" >/dev/null || { echo "unknown card '$CARD': define card_$CARD in $CONF"; exit 2; }
"card_$CARD"
[ -n "$TAG" ] && [ -n "$GPC" ] && [ -n "$SMC" ] || { echo "card_$CARD must set TAG, GPC and SMC"; exit 2; }
RUNNER=${RUNNER:-$HERE/bisect_shots.py}
TRACE=${TRACE:-0}; PARK_EACH=${PARK_EACH:-0}; FLOOR=${FLOOR:-338}; TMIN=${TMIN:-375}; TCAP=${TCAP:-300}
PORT=${PICO_PORT:-/dev/ttyACM0}; H=$BENCH_SSH

bid0=""
_reused_healthy=0

_check_10g_holds_before_cycle() {
  local _10g_hrc=0 _10g_hprobe=""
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
}
_reused_bid=""
if [ "${NOCYCLE:-0}" = "auto" ]; then
  # Passive read-only health check matching cold-state BAR0 invariants and bootrun host guard:
  # skip power cycle ONLY when ownership is verified, GPU is cold-clean (FUSECTRL=0xe0040000,
  # EN_SW=0, DSOV=1, GFW low byte=0xff, CRC=0x55, PLM=0xffffffff, valid sentinel), and the
  # independent bench safety budget ledger is clean and under SHOTCAP.
  # Never power-cycle on HOLD:*, STOP:*, AMBIGUOUS:*, unexpected output, or SSH failure.
  # shellcheck disable=SC2046
  _hchk=$(ssh -o ConnectTimeout=3 $(ssh_batch) "$H" "python3 -I - $(printf '%q ' "${CARD_BDF:-}" "${SENTINEL:-0x820410}" "${SENTINEL_EXPECT:-}" "${GLITCH_CMDLINE:-}" "${SHOTCAP:-450}" "${CIMP_BOOT_BUDGET_PATH:-/run/cimp-boot-budget.json}" "${CIMP_TEMP_DRIVER_TAINT_FILE:-/run/cimp-temp-driver-tainted.boot_id}" "${BENCH_PY:-}" "${PORT:-}" "${BENCH_DIR:-}")" <<'HPY' 2>/dev/null
import glob, json, mmap, os, re, struct, subprocess, sys

ALLOWED_DIDS = {"0x20c2", "0x20b5"}

want_bdf = (sys.argv[1] if len(sys.argv) > 1 else "").strip().lower()
if len(want_bdf.split(":")) == 2:
    want_bdf = "0000:" + want_bdf
sent_off = int(sys.argv[2], 0) if len(sys.argv) > 2 and sys.argv[2] else 0x820410
sent_exp = int(sys.argv[3], 16) if len(sys.argv) > 3 and sys.argv[3] else None
cmdw = (sys.argv[4] if len(sys.argv) > 4 else "").strip()
try:
    shotcap = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5] else 450
except ValueError:
    print("STOP:invalid_shotcap"); sys.exit(0)
if shotcap < 0:
    print("STOP:invalid_shotcap"); sys.exit(0)
budget_path = (sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] else "/run/cimp-boot-budget.json").strip()
taint_path = (sys.argv[7] if len(sys.argv) > 7 and sys.argv[7] else "/run/cimp-temp-driver-tainted.boot_id").strip()
pyv_path = (sys.argv[8] if len(sys.argv) > 8 else "").strip()
pico_port = (sys.argv[9] if len(sys.argv) > 9 else "").strip()
bench_dir = (sys.argv[10] if len(sys.argv) > 10 else "").strip()

if cmdw:
    try:
        cmdline_raw = open("/proc/cmdline", encoding="utf-8").read()
    except OSError:
        print("STOP:cmdline_unreadable"); sys.exit(0)
    if not re.search(r"(?<![A-Za-z0-9_])" + re.escape(cmdw) + r"(?![A-Za-z0-9_])", cmdline_raw):
        print("STOP:cmdline"); sys.exit(0)

try:
    mods = {ln.split(" ", 1)[0] for ln in open("/proc/modules", encoding="utf-8")}
except OSError:
    print("STOP:proc_modules"); sys.exit(0)
if "nvidia" in mods or "nouveau" in mods:
    print("STOP:driver_loaded"); sys.exit(0)

if os.path.exists("/sys/kernel/security/lockdown"):
    try:
        ld = open("/sys/kernel/security/lockdown", encoding="utf-8").read()
    except OSError:
        print("STOP:lockdown_unreadable"); sys.exit(0)
    if "[none]" not in ld:
        print("STOP:lockdown"); sys.exit(0)

try:
    bid = open("/proc/sys/kernel/random/boot_id", encoding="utf-8").read().strip()
except OSError:
    print("STOP:boot_id_unreadable"); sys.exit(0)
if not bid or not re.fullmatch(r"[A-Za-z0-9._-]+", bid):
    print("STOP:boot_id_invalid"); sys.exit(0)

if want_bdf:
    dp = os.path.join("/sys/bus/pci/devices", want_bdf)
    if not os.path.isdir(dp):
        print("STOP:no_device=%s" % want_bdf); sys.exit(0)
    try:
        ven = open(os.path.join(dp, "vendor"), encoding="utf-8").read().strip().lower()
        did = open(os.path.join(dp, "device"), encoding="utf-8").read().strip().lower()
    except OSError:
        print("STOP:sysfs_id_unreadable"); sys.exit(0)
    if ven != "0x10de" or did not in ALLOWED_DIDS:
        print("STOP:disallowed_did=%s:%s" % (ven, did)); sys.exit(0)
    dlink = os.path.join(dp, "driver")
    drv = os.path.basename(os.readlink(dlink)) if os.path.islink(dlink) else ""
    if drv not in ("", "pci-stub"):
        print("STOP:bound=%s" % drv); sys.exit(0)
    b = want_bdf
else:
    cands = []
    for dp_i in sorted(glob.glob("/sys/bus/pci/devices/*")):
        b_i = os.path.basename(dp_i).lower()
        try:
            ven = open(os.path.join(dp_i, "vendor"), encoding="utf-8").read().strip().lower()
            did = open(os.path.join(dp_i, "device"), encoding="utf-8").read().strip().lower()
        except OSError:
            continue
        if ven != "0x10de" or did not in ALLOWED_DIDS:
            continue
        dlink = os.path.join(dp_i, "driver")
        drv = os.path.basename(os.readlink(dlink)) if os.path.islink(dlink) else ""
        cands.append((b_i, dp_i, drv))
    if len(cands) != 1:
        print("STOP:gpu_count=%d" % len(cands)); sys.exit(0)
    b, dp, drv = cands[0]
    if drv not in ("", "pci-stub"):
        print("STOP:bound=%s" % drv); sys.exit(0)

try:
    cfg = open(os.path.join(dp, "config"), "rb").read(8)
except OSError:
    print("STOP:config_unreadable"); sys.exit(0)
if len(cfg) < 8:
    print("STOP:config_short"); sys.exit(0)
if cfg[:4] == b"\xff\xff\xff\xff":
    print("CYCLE:linkdown"); sys.exit(0)
if not (cfg[4] & 2):
    # Cold-booted pci-stub/unbound benches leave PCI Memory Space Enable (COMMAND bit 1) off.
    # Wake runtime PM and enable decode on this verified GA100 device so we can inspect EN_SW/DSOV/FUSECTRL
    # instead of forcing a redundant power cycle or missing a held DSOV=0 window.
    try:
        pc_p = os.path.join(dp, "power/control")
        if os.path.exists(pc_p):
            with open(pc_p, "w", encoding="utf-8") as _wf:
                _wf.write("on\n")
    except OSError:
        pass
    try:
        en_p = os.path.join(dp, "enable")
        if os.path.exists(en_p) and open(en_p, encoding="utf-8").read().strip() == "0":
            with open(en_p, "w", encoding="utf-8") as _wf:
                _wf.write("1\n")
    except OSError:
        pass
    try:
        subprocess.run(
            ["setpci", "-s", b, "COMMAND=0x0002:0x0002"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
        )
        cfg = open(os.path.join(dp, "config"), "rb").read(8)
    except Exception:
        pass
    if len(cfg) < 8 or cfg[:4] == b"\xff\xff\xff\xff":
        print("CYCLE:linkdown"); sys.exit(0)
    if not (cfg[4] & 2):
        print("CYCLE:nodecode"); sys.exit(0)

bad = lambda v: (v >> 20) == 0xBAD

def _rd(mm_obj, name, off, allow_allones=False):
    try:
        val = struct.unpack_from("<I", mm_obj, off)[0]
    except (OSError, ValueError):
        print("CYCLE:read_err_%s" % name); sys.exit(0)
    if bad(val):
        print("CYCLE:poison_%s=0x%08x" % (name, val)); sys.exit(0)
    if val == 0xFFFFFFFF and not allow_allones:
        print("CYCLE:allones_%s" % name); sys.exit(0)
    return val

try:
    fd = os.open(os.path.join(dp, "resource0"), os.O_RDONLY | os.O_SYNC)
    try:
        mm = mmap.mmap(fd, 0x1000000, mmap.MAP_SHARED, mmap.PROT_READ)
        try:
            # 1. FUSECTRL first (short-circuit on poison / all-ones / non-idle)
            fc = _rd(mm, "FUSECTRL", 0x820000)
            if fc != 0xE0040000:
                print("CYCLE:FUSECTRL=0x%08x" % fc); sys.exit(0)
            # 2. EN_SW before any cycle decision (armed card must HOLD, never power-cycle)
            ensw = _rd(mm, "EN_SW", 0x820040)
            if ensw != 0:
                print("HOLD:EN_SW=0x%08x" % ensw); sys.exit(0)
            # 3. DSOV BEFORE rejecting non-ready GFW (DSOV=0 must HOLD, never power-cycle)
            dsov = _rd(mm, "DSOV", 0x820084)
            if dsov == 0:
                print("HOLD:DSOV=0"); sys.exit(0)
            if dsov != 1:
                print("STOP:DSOV=0x%08x" % dsov); sys.exit(0)
            # 4. Only after EN_SW==0 and DSOV==1, check GFW, CRC, PLM, and sentinel
            gfw = _rd(mm, "GFW", 0x118234)
            if (gfw & 0xFF) != 0xFF:
                print("CYCLE:GFW=0x%08x" % gfw); sys.exit(0)
            crc = _rd(mm, "CRC", 0x820070)
            if crc != 0x55:
                print("CYCLE:CRC=0x%08x" % crc); sys.exit(0)
            plm = _rd(mm, "PLM", 0x8200FC, allow_allones=True)
            if plm != 0xFFFFFFFF:
                print("CYCLE:PLM=0x%08x" % plm); sys.exit(0)
            if sent_off:
                sv = _rd(mm, "SENTINEL", sent_off)
                if sv == 0:
                    print("CYCLE:SENTINEL=0x%08x" % sv); sys.exit(0)
                if sent_exp is not None and sv != sent_exp:
                    print("CYCLE:SENTINEL=0x%08x" % sv); sys.exit(0)
            # 4b. Check GA100 RECONFIG_OVERRIDE[0..7] (0x820A40..0x820A5C): cold boot is all 0x0;
            # loading nvidia.ko (--temp-driver memtest/media) writes 0xff and shifts TPC_STATUS/SM count.
            for _gi in range(8):
                _ro = _rd(mm, "RECONFIG_OVR%d" % _gi, 0x820A40 + 4 * _gi)
                if _ro != 0:
                    print("CYCLE:RECONFIG_OVERRIDE_DIRTY=0x%08x" % _ro); sys.exit(0)
        finally:
            mm.close()
    finally:
        os.close(fd)
except (OSError, ValueError):
    print("CYCLE:bar0_err"); sys.exit(0)

# 4c. Never reuse a boot after --temp-driver (memtest/media) loaded nvidia.ko on this boot_id
if taint_path and os.path.lexists(taint_path):
    if os.path.islink(taint_path):
        print("CYCLE:TEMP_DRIVER_TAINTED"); sys.exit(0)
    try:
        tbid = open(taint_path, encoding="utf-8").read().strip()
    except OSError:
        print("CYCLE:TEMP_DRIVER_TAINTED"); sys.exit(0)
    if tbid == bid:
        print("CYCLE:TEMP_DRIVER_TAINTED"); sys.exit(0)

# 5. Inspect independent bench safety budget ledger (never power-cycle on corrupt/unreadable ledger)
if budget_path and os.path.lexists(budget_path):
    if os.path.islink(budget_path):
        print("STOP:BUDGET_CORRUPT"); sys.exit(0)
    try:
        with open(budget_path, encoding="utf-8") as bfh:
            brec = json.load(bfh)
    except (OSError, ValueError):
        print("STOP:BUDGET_CORRUPT"); sys.exit(0)
    if not isinstance(brec, dict) or brec.get("schema") != "cimp-boot-budget-v1":
        print("STOP:BUDGET_CORRUPT"); sys.exit(0)
    rbid = brec.get("boot_id")
    rbdf = brec.get("bdf")
    rshots = brec.get("shots_reserved")
    if (
        not isinstance(rbid, str) or not rbid or not re.fullmatch(r"[A-Za-z0-9._-]+", rbid)
        or not isinstance(rbdf, str) or not rbdf
        or not isinstance(rshots, int) or isinstance(rshots, bool) or rshots < 0
    ):
        print("STOP:BUDGET_CORRUPT"); sys.exit(0)
    rbdf_n = rbdf.strip().lower()
    if len(rbdf_n.split(":")) == 2:
        rbdf_n = "0000:" + rbdf_n
    if rbid == bid:
        if rbdf_n != b:
            print("STOP:BUDGET_CORRUPT"); sys.exit(0)
        if rshots >= shotcap:
            print("CYCLE:BUDGET_EXHAUSTED"); sys.exit(0)

# 6. Only after BAR0 proved cold-clean (EN_SW=0, DSOV=1, GFW=0xff, CRC=0x55), check VRM e1 via Pico z:
# if a prior interrupted/failed shot left the VRM in PMBus control (e1 != 0xc2ea), cycle cleanly instead of dead-ending in preflight.
if pyv_path and pico_port and os.path.exists(pico_port) and os.path.exists(pyv_path):
    try:
        _vrm_code = (
            "import fcntl, os, sys, time\n"
            "from ga100vfi.glitch import Card\n"
            "lp = os.environ.get('VFI_PICO_LOCK', '/run/lock/vfi-pico.lock')\n"
            "fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)\n"
            "try:\n"
            "    dl = time.monotonic() + 2.0\n"
            "    while True:\n"
            "        try:\n"
            "            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); break\n"
            "        except BlockingIOError:\n"
            "            if time.monotonic() >= dl: raise\n"
            "            time.sleep(0.05)\n"
            "    with Card(sys.argv[1]) as c:\n"
            "        _p, e1 = c.lock_status()\n"
            "    print('E1=0x%04x' % e1)\n"
            "finally:\n"
            "    os.close(fd)\n"
        )
        _vr = subprocess.run([pyv_path, "-I", "-c", _vrm_code, pico_port, bench_dir], capture_output=True, text=True, timeout=6)
        _m_e1 = re.search(r"E1=(0x[0-9a-fA-F]+)", _vr.stdout or "")
        if _m_e1 and int(_m_e1.group(1), 16) != 0xC2EA:
            print("CYCLE:VRM_E1=%s" % _m_e1.group(1).lower()); sys.exit(0)
    except Exception:
        pass

print("OK:%s:%s" % (b, bid))
HPY
)
  ssh_rc=$?
  if [ "$ssh_rc" -ne 0 ]; then
    echo "boot reuse: probe SSH failed (rc=$ssh_rc); refusing ambiguous power cycle: stop"
    exit 3
  fi
  # Pure-bash line count: macOS /bin/bash is 3.2 (no mapfile) and BSD left-pads the external
  # counters' output, so nothing here may depend on controller coreutils formatting. Command
  # substitution already stripped trailing newlines, so newlines + 1 is the line count.
  _hchk_nolf=${_hchk//$'\n'/}
  _hchk_lines=$(( ${#_hchk} - ${#_hchk_nolf} + 1 ))
  _want_bdf=""
  if [ -n "${CARD_BDF:-}" ]; then
    _want_bdf=$(printf '%s' "$CARD_BDF" | tr '[:upper:]' '[:lower:]')
    case "$_want_bdf" in *:*:*) ;; *:*) _want_bdf="0000:$_want_bdf" ;; esac
  fi
  if [ "$_hchk_lines" -eq 1 ] && [[ "$_hchk" =~ ^OK:([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]):([A-Za-z0-9._-]+)$ ]]; then
    _probe_bdf="${BASH_REMATCH[1]}"
    _probe_bid="${BASH_REMATCH[2]}"
    if [ -n "$_want_bdf" ] && [ "$_probe_bdf" != "$_want_bdf" ]; then
      echo "boot reuse: probe BDF $_probe_bdf != configured $_want_bdf; refusing reuse or power cycle: stop"
      exit 3
    fi
    _reused_healthy=1
    _reused_bid="$_probe_bid"
    echo "boot reuse: bench GPU $_probe_bdf is already healthy (boot_id $_probe_bid); skipping power cycle"
  elif [ "$_hchk_lines" -eq 1 ] && [[ "$_hchk" =~ ^CYCLE:[A-Za-z0-9_.:=!-]+$ ]]; then
    echo "boot reuse: bench GPU not clean (${_hchk#CYCLE:}); running power cycle"
    # shellcheck disable=SC2046
    bid0=$(timeout "${CIMP_HOLD_PROBE_TIMEOUT:-15}" ssh -o ConnectTimeout=3 $(ssh_batch) "$H" cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    _check_10g_holds_before_cycle
    power_cycle preflight || exit $?
  elif [ "${CIMP_DISCARD_HOLD:-0}" = 1 ] && [ "$_hchk" = "HOLD:DSOV=0" ]; then
    # The person typed DISCARD HOLD. The probe reads EN_SW before DSOV, so this exact answer also means "not armed".
    echo "boot reuse: bench GPU not clean (unburned-hold-discarded); running power cycle"
    # shellcheck disable=SC2046
    bid0=$(timeout "${CIMP_HOLD_PROBE_TIMEOUT:-15}" ssh -o ConnectTimeout=3 $(ssh_batch) "$H" cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    _check_10g_holds_before_cycle
    power_cycle preflight || exit $?
  elif [ "$_hchk_lines" -eq 1 ] && [[ "$_hchk" =~ ^HOLD:[A-Za-z0-9_.:=!-]+$ ]]; then
    echo "boot reuse: held or armed card state (${_hchk}); refusing reuse and power cycle: stop"
    exit 3
  else
    echo "boot reuse: unsafe or ambiguous bench state (${_hchk:-empty}); refusing power cycle: stop"
    exit 3
  fi
elif [ "${NOCYCLE:-0}" != 1 ]; then
  # boot id before the cycle (empty when the bench is off): power.sh's wol/manual paths take the first missed ping as
  # "off", so a host that never went down (ping filtered, ssh through a jump host) is caught here instead
  # shellcheck disable=SC2046
  bid0=$(timeout "${CIMP_HOLD_PROBE_TIMEOUT:-15}" ssh -o ConnectTimeout=3 $(ssh_batch) "$H" cat /proc/sys/kernel/random/boot_id 2>/dev/null)
  case ${CIMP_CYCLE_CAUSE:-} in
    force_option|caller_setting|plan_setting|followup_policy) cycle_cause=$CIMP_CYCLE_CAUSE ;;
    *) cycle_cause=launcher_default ;;
  esac
  _check_10g_holds_before_cycle
  power_cycle "$cycle_cause" || exit $?
fi
# The boot id goes into the log, so two runs can be told apart as two boots.
# shellcheck disable=SC2046
u=$(bench_uptime); bid=$(timeout "${CIMP_HOLD_PROBE_TIMEOUT:-15}" ssh -o ConnectTimeout=3 $(ssh_batch) "$H" cat /proc/sys/kernel/random/boot_id 2>/dev/null); bid_rc=$?
echo "bench up ${u:-?}s boot_id ${bid:-?}"
if [ "$_reused_healthy" = 1 ]; then
  if [ "$bid_rc" -ne 0 ] || [ -z "$bid" ] || [ "$bid" != "$_reused_bid" ]; then
    echo "NOT A FRESH BOOT: reuse follow-up boot_id (${bid:-unreadable}, rc=$bid_rc) did not match probed boot_id ($_reused_bid): stop"
    exit 6
  fi
else
  [ "${u:-99999}" -lt "${FRESH_MAX:-900}" ] || { echo "NOT A FRESH BOOT: stop"; exit 6; }
fi
[ -z "$bid0" ] || { [ -n "$bid" ] && [ "$bid" != "$bid0" ]; } \
  || { echo "NOT A FRESH BOOT: boot_id ${bid:-unreadable} after the power cycle, $bid0 before: stop"; exit 6; }
DIE=""
if [ -n "$DIE_DUMP" ]; then   # die ID: fuse rows 8-15 of the card must match this checksummed plan dump
  case " $PLAN_FILES " in *" $DIE_DUMP "*) DIE="$PLAN_REMOTE/$DIE_DUMP" ;;
    *) echo "card_$CARD: DIE_DUMP ($DIE_DUMP) must be one of PLAN_FILES, so it is checksummed: stop"; exit 2 ;; esac
elif [ -n "$PLAN_FILES" ]; then
  echo "WARNING: card_$CARD names plan files but no DIE_DUMP: the die ID is not checked (two cards with the same GPC/SM/ceiling look identical)"
fi
# Die digest of the checksummed dump; the remote preflight stops (exit 5) unless the card matches it, so the runner
# can trust it for this boot only. Empty without DIE_DUMP: adaptive state and warm-start are then not reused.
VERIFIED_DIE_SHA256=""
if [ -n "$DIE" ]; then
  VERIFIED_DIE_SHA256=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import cimp_plan as cp; print(cp.verified_die_id_sha256(sys.argv[2]))' \
    "$TOOLS/cimp" "$PLAN_LOCAL/$DIE_DUMP" 2>/dev/null || true)
  case "$VERIFIED_DIE_SHA256" in *[!0-9a-f]*|"") VERIFIED_DIE_SHA256="" ;; esac
fi
if [ -n "$PLAN_FILES" ]; then
  # One hashlib implementation on both sides; the bench copies come by scp, the transfer this
  # script already uses for runner staging, so the gate adds no tool anyone needs. It must not
  # depend on controller coreutils output (BSD left-pads word counts; a stock macOS ships no
  # GNU hash tool); the module prints the documented stop strings, exit 4.
  python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import cimp_plansha as ps; sys.exit(ps.main(sys.argv[2:]))' "$TOOLS/cimp" "$PLAN_LOCAL" "$PLAN_FILES" "$H" "$PLAN_REMOTE" "$CARD" "$(command -v scp || echo scp)" || exit 4
fi
STAGE_DIR=${BENCH_STAGE_DIR:-}
if [ -z "$STAGE_DIR" ] && [ -f "$TOOLS/cimp/cimp_burn.py" ]; then
  _PIN8=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import cimp_burn as cb; print(cb.CORE_PIN_TAG)' "$TOOLS/cimp" 2>/dev/null || true)
  [ -n "$_PIN8" ] || { echo "CORE_PIN_TAG import from $TOOLS/cimp/cimp_burn.py failed, so the per-pin staging dir is unknown and the shared $BENCH_DIR would be used (another checkout stages there): fix python3 / the checkout, or set BENCH_STAGE_DIR explicitly: stop"; exit 4; }
  STAGE_DIR="$BENCH_DIR/burn-$_PIN8"
fi
: "${STAGE_DIR:=$BENCH_DIR}"
ssh "$H" "mkdir -p $(printf %q "$STAGE_DIR")" && scp -q "$RUNNER" "$H:$STAGE_DIR/bisect_shots.py" \
  && scp -q "$HERE/park.py" "$HERE/preflight.py" "$TOOLS/vfi_snap.py" "$TOOLS/vfi_common.py" "$TOOLS/cardlock.py" "$H:$STAGE_DIR/" \
  || { echo "RUNNER TRANSFER FAILED: stop"; exit 8; }
ADAPT_EXTRA=""
case "$RUNNER" in
  *adaptive_shots.py)
    scp -q "$TOOLS/hunter/adaptive_sampler.py" "$TOOLS/hunter/trough_hunter.py" "$HERE/fast_shot.py" "$H:$STAGE_DIR/" \
      || { echo "RUNNER TRANSFER FAILED: stop"; exit 8; }
    if [ -n "${ADAPT_STATE_IN:-}" ] && [ -f "$ADAPT_STATE_IN" ]; then
      scp -q "$ADAPT_STATE_IN" "$H:$STAGE_DIR/adaptive-state.json" \
        || { echo "RUNNER TRANSFER FAILED: stop"; exit 8; }
    else
      ssh "$H" "rm -f $(printf %q "$STAGE_DIR/adaptive-state.json")" 2>/dev/null || true
    fi
    ssh "$H" "rm -f $(printf %q "$STAGE_DIR/adaptive-win.json") $(printf %q "$STAGE_DIR/adaptive.jsonl")" 2>/dev/null || true
    [ -n "${ADAPT_WIN_OUT:-}" ] && rm -f "$ADAPT_WIN_OUT" 2>/dev/null || true
    ADAPT_EXTRA=" ADAPT_STATE=$STAGE_DIR/adaptive-state.json ADAPT_WIN=$STAGE_DIR/adaptive-win.json ADAPT_JSONL=$STAGE_DIR/adaptive.jsonl POISON_STREAK=${POISON_STREAK:-4}"
    [ -n "$VERIFIED_DIE_SHA256" ] && ADAPT_EXTRA="$ADAPT_EXTRA VERIFIED_DIE_SHA256=$VERIFIED_DIE_SHA256"
    ;;
esac
L=${BOOTRUN_LOG:-${LOG_DIR:-.}/bootrun-$CARD.last}; mkdir -p "$(dirname "$L")"
# the hold check below greps this file: empty it first, so a log tee cannot write never shows an old run's hold
: 2>/dev/null > "$L" || { echo "RUN LOG $L is not writable: stop"; exit 2; }
XENV="REPEAT=${REPEAT:-1} SHOTCAP=${SHOTCAP:-450} LOSTRUN=${LOSTRUN:-8} RESTORE_WAIT=${RESTORE_WAIT:-8.0} CELLLOST=${CELLLOST:-0} CLASSIFY_WRITE=${CLASSIFY_WRITE:-0} SENTINEL=${SENTINEL:-0x820410} BAD0_FOLLOWUP=${BAD0_FOLLOWUP:-0} GFW_WAIT=${GFW_WAIT:-5} LOST_NOPARK=${LOST_NOPARK:-0} PARTIAL_CONTINUE=${PARTIAL_CONTINUE:-0} SHOOT_THROUGH_STALLS=${SHOOT_THROUGH_STALLS:-0} STALLRUN=${STALLRUN:-8} STALL_RESET_MAX=${STALL_RESET_MAX:-0} SENT0_CONTINUE=${SENT0_CONTINUE:-0} POISON_RESET=${POISON_RESET:-0} FAST_SHOT=${FAST_SHOT:-0} EARLY_CLASSIFY=${EARLY_CLASSIFY:-} RESTORE_POLL_MS=${RESTORE_POLL_MS:-20} RUN_SHOTS=${RUN_SHOTS:-0} SENTINEL_EXPECT=$SENTINEL_EXPECT${ADAPT_EXTRA}"
ssh "$H" "bash -s -- $(printf '%q ' "$TAG" "$SEQ" "$GPC" "$SMC" "$FLOOR" "$TMIN" "$TCAP" "$TRACE" "$PARK_EACH" "$XENV" "${RUNTO:-900}" "$STAGE_DIR" "$BENCH_PY" "${BENCH_TASKSET:-}" "$PORT" "$CARD_BDF" "${GLITCH_CMDLINE:-}" "${MASK_PCIEHP:-0}" "${TSTART:-99999}" "$DIE" "${CIMP_BOOT_BUDGET_PATH:-}")" <<'R' | tee "$L"
TAG=$1; SEQ=$2; GPC=$3; SMC=$4; FLOOR=$5; TMIN=$6; TCAP=$7; TRACE=$8; PARK_EACH=$9; XENV=${10}; RUNTO=${11}
D=${12}; PY=${13}; TS=${14}; PORT=${15}; BDF=${16}; CMDW=${17}; MASK=${18}; TSTART=${19:-99999}; DIE=${20:-}; BUDGET_PATH=${21:-}
if [ -n "$BUDGET_PATH" ]; then export CIMP_BOOT_BUDGET_PATH="$BUDGET_PATH"; fi
PYV="$TS $PY"
stop(){ echo "$1: stop"; exit "$2"; }
cd /tmp || exit 3
# host guard: the glitch boot, no NVIDIA driver, no lockdown, one card on pci-stub (or none), the Pico, decode on, GFW done
[ -z "$CMDW" ] || grep -qw -- "$CMDW" /proc/cmdline || stop "HOST GUARD: '$CMDW' is not on the kernel command line (not the glitch boot)" 3
lsmod | grep -q '^nvidia ' && stop "HOST GUARD: the nvidia module is loaded" 3
lsmod | grep -q '^nouveau ' && stop "HOST GUARD: the nouveau module is loaded" 3
[ ! -e /sys/kernel/security/lockdown ] || grep -q '\[none\]' /sys/kernel/security/lockdown || stop "HOST GUARD: kernel lockdown is on (Secure Boot?)" 3
if [ -z "$BDF" ]; then
  mapfile -t B < <({ lspci -Dn -d 10de:20c2; lspci -Dn -d 10de:20b5; } | awk '{print $1}' | sort -u)
  [ ${#B[@]} -eq 1 ] || stop "HOST GUARD: expected exactly one 10de:20c2 card (or 10de:20b5), found ${#B[@]}" 3
  BDF=${B[0]}
fi
[ -e "/sys/bus/pci/devices/$BDF" ] || stop "HOST GUARD: no PCI device $BDF" 3
# vendor and device from sysfs (cached by the kernel, no config access) before any config or BAR0 access: a stale bdf
# must not reach another device
ID="$(cat "/sys/bus/pci/devices/$BDF/vendor" 2>/dev/null):$(cat "/sys/bus/pci/devices/$BDF/device" 2>/dev/null)"
[ "$ID" = 0x10de:0x20c2 ] || [ "$ID" = 0x10de:0x20b5 ] || stop "HOST GUARD: $BDF is $ID, not a 10de:20c2 card (or 10de:20b5)" 3
DRV=$(basename "$(readlink "/sys/bus/pci/devices/$BDF/driver" 2>/dev/null)" 2>/dev/null)
[ -z "$DRV" ] || [ "$DRV" = pci-stub ] || stop "HOST GUARD: driver $DRV is bound to $BDF (only pci-stub is allowed)" 3
[ -e "$PORT" ] || stop "HOST GUARD: no Pico serial port at $PORT" 3
[ $(( 0x$(setpci -s "$BDF" COMMAND) & 2 )) -eq 0 ] && { setpci -s "$BDF" COMMAND=0x0002:0x0002; echo "memory decode was off on $BDF: turned on"; }
GFW=$(python3 -I - "$BDF" <<'P'
import mmap, os, sys
p = f"/sys/bus/pci/devices/{sys.argv[1]}"
cfg = open(p + "/config", "rb").read(8)
if cfg[:4] == b"\xff\xff\xff\xff": print("LINKDOWN"); sys.exit()
if not (cfg[4] & 2): print("NODECODE"); sys.exit()
fd = os.open(p + "/resource0", os.O_RDONLY | os.O_SYNC); m = mmap.mmap(fd, 0x200000, mmap.MAP_SHARED, mmap.PROT_READ); os.close(fd)
print(hex(memoryview(m).cast("I")[0x118234 // 4] & 0xff))
P
)
case "$GFW" in 0x1) stop "HOST GUARD: GFW boot progress reads 0x01 (still booting)" 3;; LINKDOWN|NODECODE|"") stop "HOST GUARD: config space says $GFW" 3;; esac
echo "card $BDF gfw=$GFW pico=$PORT"
CRP=$(basename "$(dirname "$(readlink -f "/sys/bus/pci/devices/$BDF")")")
if [ "$MASK" = 1 ] && lspci -s "$CRP" -vv 2>/dev/null | grep -q "HotPlug+"; then setpci -s "$CRP" CAP_EXP+18.w=0000:1028; echo "pciehp interrupts masked on $CRP (SltCtl=$(setpci -s "$CRP" CAP_EXP+18.w))"; fi
temp(){ $PYV -I -c "import os, sys
sys.path.insert(0, sys.argv[2])
import cardlock
from ga100vfi.glitch import Card
lk = cardlock.take_wait(os.environ.get('VFI_PICO_LOCK', cardlock.PICO_LOCK_PATH), wait_s=2.0)
try:
    c = Card(sys.argv[1])
    try:
        d = c.read(0x25, 0x8D, 2); print(d[0] | d[1] << 8)
    finally:
        c.close()
finally:
    os.close(lk)" "$PORT" "$D" 2>/dev/null; }
timeout 60 $PYV -I "$D/preflight.py" "$PORT" > /tmp/vfi-pf.out 2>&1; grep -E "PREFLIGHT|pico v" /tmp/vfi-pf.out
grep -q "PREFLIGHT OK" /tmp/vfi-pf.out || { echo "PREFLIGHT FAILED: stop"; tail -4 /tmp/vfi-pf.out; exit 3; }
timeout 60 $PYV -E -s "$D/vfi_snap.py" --bdf "$BDF" --port "$PORT" --label preflight --outdir "$D/snaps" ${DIE:+--die-id "$DIE"} > /tmp/vfi-snap.out 2>&1
grep -E "verdict|GPC dis" /tmp/vfi-snap.out
grep -q "GPC dis/def/st=$GPC/" /tmp/vfi-snap.out && grep -q "$SMC" /tmp/vfi-snap.out && echo "IDENTITY OK: $TAG" || { echo "IDENTITY MISMATCH: stop"; exit 5; }
if [ -n "$DIE" ]; then
  grep -q "die ID (fuse rows 8-15): match" /tmp/vfi-snap.out && echo "DIE ID OK: $TAG" \
    || { grep -E "die ID|DIE ID" /tmp/vfi-snap.out; echo "DIE ID MISMATCH or unreadable: stop"; exit 5; }
fi
# one line per poll, so a watcher (tools/cimp/cimp.py watch) can show the card warming or cooling into the band
t0=$(date +%s); while [ $(( $(date +%s) - t0 )) -lt "$TCAP" ]; do v=$(temp)
  echo "   gate temp_raw=${v:-unreadable} want [$TMIN, $TSTART] $(date +%H:%M:%S)"
  [ -n "$v" ] && [ "$v" -ge "$TMIN" ] && [ "$v" -le "$TSTART" ] && break; sleep 5; done
# the check uses the reading that passed (a second read could bounce one ADC step out of the band)
if ! { [ "$v" -ge "$TMIN" ] && [ "$v" -le "$TSTART" ]; } 2>/dev/null; then
  echo "TEMP GATE FAILED: temp_raw ${v:-unreadable} did not reach TMIN $TMIN (and stay at or below TSTART $TSTART) within TCAP ${TCAP}s: no shot"; exit 16; fi
echo "START temp_raw=$v $(date +%H:%M:%S)"
echo "run env: $XENV timeout ${RUNTO}s"
# shellcheck disable=SC2086
rm -f "$D/vfi-run.out"
env $XENV VFI_BDF="$BDF" VFI_PORT="$PORT" VFI_TRACE_DIR="$D" FLOOR="$FLOOR" TRACE="$TRACE" PARK_EACH="$PARK_EACH" timeout "$RUNTO" $PYV -I "$D/bisect_shots.py" "$TAG" "$SEQ" | tee "$D/vfi-run.out"
rc=${PIPESTATUS[0]}
if [ "$rc" -eq 0 ] && ! grep -qE '^>>> (GOLDILOCKS|PARTIAL|STALL DSOV0) HELD|^POSSIBLE_DSOV0_HOLD' "$D/vfi-run.out"; then
  echo "end temp_raw=$(temp) runner_rc=$rc"
else
  echo "end temp_raw=skipped_after_hold_or_fail runner_rc=$rc"
fi
rm -f "$D/vfi-run.out"
exit $rc
R
rc=${PIPESTATUS[0]}
if [ -n "${ADAPT_STATE_OUT:-}" ]; then
  scp -q "$H:$STAGE_DIR/adaptive-state.json" "$ADAPT_STATE_OUT" 2>/dev/null || true
fi
if [ -n "${ADAPT_JSONL_OUT:-}" ]; then
  _tmp_jl=$(mktemp "${ADAPT_JSONL_OUT}.part.XXXXXX" 2>/dev/null || true)
  if [ -n "$_tmp_jl" ] && scp -q "$H:$STAGE_DIR/adaptive.jsonl" "$_tmp_jl" 2>/dev/null; then
    cat "$_tmp_jl" >> "$ADAPT_JSONL_OUT" 2>/dev/null || true
  fi
  [ -n "$_tmp_jl" ] && rm -f "$_tmp_jl" 2>/dev/null || true
fi
if [ -n "${ADAPT_WIN_OUT:-}" ] && grep -q "^>>> GOLDILOCKS HELD" "$L"; then
  if ! scp -q "$H:$STAGE_DIR/adaptive-win.json" "$ADAPT_WIN_OUT" 2>/dev/null; then
    rm -f "$ADAPT_WIN_OUT"
    echo "WARNING: adaptive-win.json transfer failed; warm-start receipt not saved"
  fi
fi
if grep -q "^>>> GOLDILOCKS HELD" "$L"; then
  [ "$rc" = 0 ] || { echo "HOLD LINE BUT RUNNER RC $rc: no ON_HOLD, stop for review"; exit "$rc"; }
  echo "HOLD SEEN $(date +%H:%M:%S): $TAG is held in the goldilocks state (rail under PMBus control, not parked)"
  if [ -n "${ON_HOLD:-}" ] && [ "${NO_ON_HOLD:-0}" != 1 ]; then
    CARD=$CARD TAG=$TAG BENCH_SSH=$BENCH_SSH BENCH_DIR=$BENCH_DIR RUN_LOG=$L bash -c "$ON_HOLD"; hrc=$?
    echo "ON_HOLD rc=$hrc"; exit "$hrc"
  fi
  if [ -n "${ON_HOLD:-}" ]; then echo -n "NO_ON_HOLD=1, the ON_HOLD hook was not run: stopping here."
  else echo -n "No ON_HOLD hook set: stopping here."; fi
  echo " Read the held state on the bench (vfi_snap.py in $STAGE_DIR), then park (park.py) or power-cycle."
  exit 0
fi
r=$(grep -E "TIPPED|MISTIMED at|PARTIAL HELD|STALL DSOV0 HELD|POSSIBLE_DSOV0_HOLD|STOPPED|sequence exhausted|CONTROLLER OFF|NO DIP|STOP|FAILED|MISMATCH|HOST GUARD" "$L" | head -1)
echo "RESULT: ${r:-see log} (runner rc $rc)"
exit "$rc"
