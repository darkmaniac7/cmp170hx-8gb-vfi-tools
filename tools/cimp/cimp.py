#!/usr/bin/env python3
"""CiMP: one command for the CMP 170HX 8 GB glitch bench. Standard library only.

  cimp start             all-in-one single-screen terminal UI (card read -> checkboxes -> hunt -> AI verify -> burn)
  cimp config            set up (or change) this machine's bench profile, interactively; --yes for agents
  cimp config --test     read-only checks: config, log dir, ping, ssh, Pico port present, bench venv
  cimp doctor            read-only 'What\'s wrong?' check (OK/PROBLEM/NOT CHECKED + one next step)
  cimp watch             live, read-only status panel of the run (phase, temperature, fan cue, last shots)
  cimp hunt <args>       the goldilocks hunter (tools/hunter/goldilocks_hunt.py) with this profile's bench settings
  cimp plan <args>       inspect a cold snapshot, select unlock groups, compute and cross-check a fuse plan
  cimp burn <args>       safe burner CLI wrapping tools/burn/vfi_burn.py (interactive TTY confirmation required)
  cimp burnstate <args>  inspect or manage persisted bench burnstate (status, clear-verify, ack-suspect, ack-media)
  cimp cycle [--yes]     cold power-cycle the bench (cycle.sh), verify boot_id changed, record cold-cycle receipt
  cimp mem <args>        HBM bad-block triage, pinned memtest_vulkan runner (mem run), and stack topology (mem topo)
  cimp a100 <args>       A100 80GB/40GB rebrand preflight, bridge check, backup, VBIOS flash, InfoROM, OC payload
  cimp diag <args>       post-unlock GA100 diagnostics (SM/BF16 health, idle leakage, AER, VRAM/PRAMIN, Blackbox)
  cimp 10g <args>        10 GB CMP 170HX (0x2082) software RIR unlock, 48 GiB probe, burn, and A100-40GB AIO
  cimp media <args>      in-app GA100 NVDEC/NVJPG/OFA media decode and HBM2e ECC verification tests
  cimp observe <args>    read-only web console watching bench evidence and local model reports
  cimp pico <args>       fresh-Pico firmware verify, flash, build, and host setup
  cimp support-bundle    export a private (0600) redacted .tar.gz support bundle
  cimp telemetry <args>  opt-in anonymous glitch telemetry (status, on, off, preview, export, send)
  cimp version / update  show build badge or check/pull newer verified CiMP commits
  cimp ladder            the outcome ladder: what each frame means
  cimp classify          name the outcome of frames read from runner logs (stdin or files)

`watch` (without --live-temp) and `config --test` never open the Pico's serial port: they read log files and ask the
bench host over ssh whether files exist. `cimp hunt` never burns (NO_ON_HOLD=1). Burning happens only through explicit
`cimp burn` commands with interactive TTY confirmation.

Settings come from, highest first: command-line flags, CIMP_<KEY> environment variables (CIMP_LOG_DIR, CIMP_BENCH_HOST,
...), the profile in ~/.config/cimp/config.json (or $CIMP_CONFIG), then the defaults. --profile NAME or CIMP_PROFILE
picks the profile. Passwords are never written to disk: use an ssh key or agent; for password logins CiMP reads
CIMP_SSH_PASSWORD or an optional keyring entry at run time and hands it to sshpass.
"""
import argparse
import concurrent.futures
import atexit
import fcntl
import getpass
import glob
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import termios
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
REPO = os.path.dirname(TOOLS)
VERSION = 1

# ------------------------------------------------------------------ settings
# (key, default, kind, help). kind: str, int, float, choice:a|b, path, mac, host, user, jumphost, list. Taken from what
# tools/runner/bootrun.sh, power.sh, bench.conf and the hunter need, plus what `watch` needs.
SETTINGS = [
    ("bench_host", "", "host", "bench host name or IP (the machine with the card, the Pico and the glitch boot)"),
    ("bench_id", "", "benchid", "explicit bench identifier matching <bench_dir>/bench_id"),
    ("bench_id_anchored", 0, "int", "1: bench_id was anchored to <bench_dir>/bench_id (missing remote anchor fails closed)"),
    ("bench_user", "root", "user", "ssh user on the bench host (bootrun needs root there)"),
    ("bench_port", 22, "int", "ssh port of the bench host"),
    ("ssh_auth", "key", "choice:key|agent|password", "ssh login: key (a key file), agent (ssh-agent), password"),
    ("ssh_key", "~/.ssh/id_ed25519", "path", "ssh private key file (ssh_auth = key)"),
    ("jump_host", "", "jumphost", "optional jump host for ssh, user@host[:port] (ProxyJump)"),
    ("ssh_host_keys", "strict", "choice:strict|accept-new", "host key check: strict (known_hosts must have the "
     "bench) or accept-new (trust on first use)"),
    ("bench_addr", "", "str", "address to ping the bench at (default: bench_host)"),
    ("bench_mac", "", "mac", "bench onboard NIC MAC (required unless bench_id is anchored; verified before every "
     "bench command; also used by --find-bench)"),
    ("bench_host_key_alias", "", "host", "optional SSH HostKeyAlias to pin strict host-key checks across DHCP IP moves (use [host]:port for non-22 ports)"),
    ("power", "wol", "choice:wol|ipmi|manual", "power control: wol, ipmi or manual (someone presses the button)"),
    ("wol_mac", "", "mac", "bench NIC MAC address (power = wol)"),
    ("wol_broadcast", "255.255.255.255", "str", "Wake-on-LAN broadcast address(es), space separated"),
    ("ipmi_host", "", "str", "BMC address (power = ipmi)"),
    ("ipmi_user", "", "str", "BMC user (power = ipmi)"),
    ("ipmi_passfile", "", "path", "a 0600 file ipmitool -f reads the BMC password from (power = ipmi)"),
    ("ipmi_opts", "-I lanplus", "str", "extra ipmitool options"),
    ("offwait", 15, "int", "seconds the bench stays off before power on"),
    ("manual_wait", 600, "int", "power = manual: seconds to wait for the power button"),
    ("bench_dir", "/opt/vfi", "str", "directory on the bench host bootrun copies the runner into"),
    ("bench_py", "/opt/vfi/venv/bin/python", "str", "python on the bench host with the ga100vfi host package"),
    ("bench_taskset", "", "str", "optional CPU pinning prefix on the bench, e.g. taskset -c 2-7"),
    ("pico_port", "/dev/ttyACM0", "str", "Pico serial device on the bench host (a /dev/serial/by-id link is better)"),
    ("glitch_cmdline", "", "str", "optional word that must be on the bench's /proc/cmdline (the glitch boot entry)"),
    ("mask_pciehp", 0, "int", "1: mask pciehp interrupts on a hotplug root port before the run"),
    ("fresh_max", 900, "int", "refuse a run when the bench has been up longer than this, seconds"),
    ("runner_host", "local", "str", "where the hunter runs and its logs live: local, or an ssh destination"),
    ("repo_dir", "", "str", "path of this repository on the runner host (default: this checkout when local)"),
    ("log_dir", "hunt-logs", "str", "runner log directory (relative paths are relative to repo_dir)"),
    ("run_screens", "", "list", "screen/tmux session names that mean a run is active (empty: judge by log activity)"),
    ("on_hold", "", "str", "command run on the controller when a goldilocks is held (empty: stop and report)"),
    ("card", "", "str", "default card label (the bench.conf function card_<label>)"),
    ("tmin_c", 39.5, "float", "temperature gate, lowest start temperature, C (READ_TEMP1 / 10)"),
    ("tstart_c", 40.6, "float", "temperature gate, highest start temperature, C (0 = no upper bound)"),
    ("tmax_c", 41.8, "float", "watch: above this the fan cue says fan up now, C"),
    ("tcap_s", 900, "int", "seconds the gate waits for the band before giving up"),
    ("refresh_s", 1.0, "float", "watch refresh period, seconds"),
    ("diag_min_pcie_gen", 3, "int", "Stage 7 [D] minimum required PCIe link gen 1..4 (1 for Gen1 risers, 2 for Gen2 benches)"),
    ("diag_min_pcie_width", 4, "int", "Stage 7 [D] minimum required PCIe link width (1, 4, 8, or 16)"),
    ("diag_idle_settle_s", 600, "int", "Stage 7 [D] max seconds to wait for warm GPUs to cool below 50 C before idle power check (0..3600)"),
]
CARD_KEYS = (("tag", "label in the runner's log, e.g. card E"),
             ("gpc", "GPC_DISABLE as vfi_snap.py prints it on a cold boot, e.g. 0x00000023"),
             ("smc", "the SM line vfi_snap.py prints, e.g. SM now=70 ceiling=110"),
             ("bdf", "optional PCI address on the bench (empty: the only 10de:20c2 card)"),
             ("sentinel_expect", "optional healthy value of the 0x820410 fuse alias on a fresh boot, e.g. 0x1"),
             ("plan_local", "optional dir of reviewed burn-plan files on the controller"),
             ("plan_remote", "optional bench dir whose copies must match them by sha256"),
             ("plan_files", "optional plan file names, space separated"),
             ("die_dump", "the 512-row dump among plan_files the plan was made from: its fuse rows 8-15 (die ID) must "
              "match the card before any shot"),
             ("plan_sha256", "optional SHA-256 of the checked burn plan JSON (from cimp plan / vfi_burn check)"),
             ("snapshot_sha256", "optional SHA-256 of the cold snapshot JSON the plan was made from"),
             ("media_sweep", "optional path to ga100-media-sweep-v1 JSON sweep artifact (for nvdec / nvjpg_ofa plans)"),
             ("diag_min_pcie_gen", "optional per-card Stage 7 [D] minimum PCIe link gen 1..4"),
             ("diag_min_pcie_width", "optional per-card Stage 7 [D] minimum PCIe link width (1, 4, 8, or 16)"),
             ("diag_idle_settle_s", "optional per-card Stage 7 [D] max idle cooldown settle seconds (0..3600)"))
DEFAULTS = {k: d for k, d, _, _ in SETTINGS}
KIND = {k: t for k, _, t, _ in SETTINGS}
HELP = {k: h for k, _, _, h in SETTINGS}
SECRET_RE = re.compile(r"pass(word)?$|token|secret", re.I)
NEVER_STORE = re.compile(r"(^|_)(password|passwd|pass|token|secret)$", re.I)
_USER_RE = re.compile(r"[A-Za-z0-9._-]+")
_JUMPHOP_RE = re.compile(
    r"(?:ssh://)?(?:(?P<user>[A-Za-z0-9._-]+)@)?(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::(?P<port>[0-9]{1,5}))?",
    re.ASCII,
)
_BOOT_ID_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
    re.ASCII,
)


def _parse_jump_hops(val):
    """Validate ProxyJump value and return [(user, host, port_or_None), ...]; rejects SSH tokens/metacharacters."""
    s = "" if val is None else str(val)
    if not s:
        return []
    hops = []
    for hop in s.split(","):
        if not hop:
            raise ValueError("jump_host contains an empty hop")
        hop_norm = hop[:-1] if (hop.lower().startswith("ssh://") and hop.endswith("/")) else hop
        m = _JUMPHOP_RE.fullmatch(hop_norm)
        if not m:
            raise ValueError("jump_host hop %r must match [ssh://][user@]host[:port] with safe characters only" % hop)
        user = m.group("user") or ""
        host = m.group("host") or ""
        port_s = m.group("port")
        if user.startswith("-"):
            raise ValueError("jump_host user %r cannot start with '-'" % user)
        host_clean = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
        if not host_clean or host_clean.startswith("-") or ".." in host_clean:
            raise ValueError("jump_host host %r is not a valid hostname or address" % host_clean)
        port = None
        if port_s is not None:
            port = int(port_s)
            if not 1 <= port <= 65535:
                raise ValueError("jump_host port must be 1..65535")
        hops.append((user, host_clean, port))
    return hops


def config_path():
    if os.environ.get("CIMP_CONFIG"):
        return os.path.expanduser(os.environ["CIMP_CONFIG"])
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "cimp", "config.json")


def validate_profile_name(profile):
    s = "" if profile is None else str(profile)
    if not s or s == "." or s.startswith("-") or ".." in s or not re.fullmatch(r"[A-Za-z0-9._-]+", s):
        raise SystemExit("cimp: invalid profile name %r (letters, digits, '.', '_' and '-' only; cannot start with '-')" % (profile,))
    return s


def _is_null_or_special_config(path=None):
    p = config_path() if path is None else str(path)
    if not p:
        return False
    try:
        if os.path.realpath(p) == os.path.realpath(os.devnull):
            return True
        if os.path.exists(p) and not os.path.isfile(p):
            return True
    except OSError:
        return False
    return False


_SPECIAL_GEN_ROOTS = {}
_SPECIAL_GEN_ATEXIT_REGISTERED = False


def _persistent_config_root():
    env_dir = os.environ.get("CIMP_CONFIG_DIR")
    if env_dir:
        return os.path.abspath(os.path.expanduser(env_dir))
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "cimp")


def _safe_gen_parent():
    uid = os.getuid()
    xr = os.environ.get("XDG_RUNTIME_DIR", "")
    if xr and os.path.isabs(xr):
        try:
            st_x = os.lstat(xr)
            if (
                stat.S_ISDIR(st_x.st_mode)
                and st_x.st_uid == uid
                and (stat.S_IMODE(st_x.st_mode) & 0o077) == 0
                and os.access(xr, os.W_OK | os.X_OK)
            ):
                return xr
        except OSError:
            pass
    return tempfile.gettempdir()


def _cleanup_special_gen_roots():
    pid = os.getpid()
    for key in list(_SPECIAL_GEN_ROOTS):
        if key[0] != pid:
            continue
        d = _SPECIAL_GEN_ROOTS.pop(key, None)
        if d:
            shutil.rmtree(d, ignore_errors=True)


def _special_generated_root():
    global _SPECIAL_GEN_ATEXIT_REGISTERED
    uid = os.getuid()
    pid = os.getpid()
    parent = _safe_gen_parent()
    key = (pid, parent)
    cached = _SPECIAL_GEN_ROOTS.get(key)
    if cached:
        try:
            st_c = os.lstat(cached)
            if stat.S_ISDIR(st_c.st_mode) and st_c.st_uid == uid and stat.S_IMODE(st_c.st_mode) == 0o700:
                return cached
        except OSError:
            pass
        _SPECIAL_GEN_ROOTS.pop(key, None)
    old = os.umask(0o077)
    try:
        d = tempfile.mkdtemp(prefix="cimp-gen-%d-" % uid, dir=parent)
        os.chmod(d, 0o700)
        st_d = os.lstat(d)
        if not stat.S_ISDIR(st_d.st_mode) or st_d.st_uid != uid or stat.S_IMODE(st_d.st_mode) != 0o700:
            shutil.rmtree(d, ignore_errors=True)
            raise PermissionError("cimp: unsafe temporary directory %s" % d)
    finally:
        os.umask(old)
    _SPECIAL_GEN_ROOTS[key] = d
    if not _SPECIAL_GEN_ATEXIT_REGISTERED:
        atexit.register(_cleanup_special_gen_roots)
        _SPECIAL_GEN_ATEXIT_REGISTERED = True
    return d


def _config_root():
    p = config_path()
    if _is_null_or_special_config(p):
        return _persistent_config_root()
    return os.path.dirname(p)


def profile_dir(profile):
    return os.path.join(_config_root(), "profiles", validate_profile_name(profile))


def _generated_profile_dir(profile):
    prof = validate_profile_name(profile)
    if _is_null_or_special_config():
        return os.path.join(_special_generated_root(), "profiles", prof)
    return os.path.join(_config_root(), "profiles", prof)


def load_file():
    p = config_path()
    if _is_null_or_special_config(p) or not os.path.exists(p) or os.path.getsize(p) == 0:
        return None
    try:
        with open(p) as f:
            data = json.load(f)
    except ValueError as e:
        raise SystemExit("cimp: %s is not valid JSON (%s); fix it or move it away and run cimp config" % (p, e))
    if not isinstance(data, dict) or "profiles" not in data:
        raise SystemExit("cimp: %s is not a CiMP config (no 'profiles')" % p)
    return data


def regular_target(p):
    """A path cimp may replace: missing or a regular file. CIMP_CONFIG=/dev/null (read as an empty config) must never
    be replaced by a file when run as root, nor a FIFO or a device."""
    if os.path.lexists(p) and not os.path.isfile(p):
        raise SystemExit("cimp: %s is not a regular file; not writing it (set CIMP_CONFIG to a file path)" % p)
    return p


def save_file(data):
    p = regular_target(config_path())
    parent = os.path.dirname(os.path.abspath(p))
    old = os.umask(0o077)
    tmp = ""
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(p) + ".", suffix=".tmp", dir=parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=1, sort_keys=True)
                f.write("\n")
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.replace(tmp, p)
        os.chmod(p, 0o600)
    finally:
        os.umask(old)
    return p


def convert(key, val):
    """Validate and convert one setting (raises ValueError with a readable reason)."""
    kind = KIND.get(key, "str")
    if val is None:
        return DEFAULTS.get(key, "")
    s = str(val).strip()
    if kind == "int":
        v = int(s)
        if key == "bench_port" and not 1 <= v <= 65535:
            raise ValueError("port must be 1..65535")
        if key == "offwait" and not 0 <= v <= 600:
            raise ValueError("offwait must be between 0 and 600 seconds")
        if key == "diag_min_pcie_gen" and not 1 <= v <= 4:
            raise ValueError("diag_min_pcie_gen must be between 1 and 4")
        if key == "diag_min_pcie_width" and v not in (1, 4, 8, 16):
            raise ValueError("diag_min_pcie_width must be one of 1, 4, 8, 16")
        if key == "diag_idle_settle_s" and not 0 <= v <= 3600:
            raise ValueError("diag_idle_settle_s must be between 0 and 3600 seconds")
        if v < 0:
            raise ValueError("must be >= 0")
        return v
    if kind == "float":
        v = float(s)
        if v < 0:
            raise ValueError("must be >= 0")
        return v
    if kind.startswith("choice:"):
        opts = kind.split(":", 1)[1].split("|")
        if s not in opts:
            raise ValueError("one of %s" % ", ".join(opts))
        return s
    if kind == "mac":
        if not s:
            return ""
        if not re.fullmatch(r"([0-9A-Fa-f]{2}[:-]?){5}[0-9A-Fa-f]{2}", s):
            raise ValueError("a MAC address like 00:00:5e:dd:ee:ff")
        h = re.sub(r"[^0-9a-f]", "", s.lower())
        first = int(h[:2], 16)
        if first & 0x03:
            raise ValueError(
                "%s is a %s MAC (first octet 0x%02x), which can never identify one bench: use the globally "
                "administered MAC of an onboard or PCIe NIC (`ip -br link` on the bench; skip BMC USB, virtual and "
                "randomized interfaces)" % (s, "multicast" if first & 0x01 else "locally administered", first)
            )
        return ":".join(h[i:i + 2] for i in range(0, 12, 2))
    if kind == "benchid":
        if not s:
            return ""
        if not re.fullmatch(r"[A-Za-z0-9._:@-]{1,128}", s):
            raise ValueError("bench_id must match [A-Za-z0-9._:@-]{1,128}")
        return s
    if kind == "host":
        if s:
            if s.lower().startswith("ssh://"):
                s = s[6:].strip()
                if s.endswith("/"):
                    s = s[:-1].strip()
                if not s:
                    raise ValueError("a host name or IP address")
            if s.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", s):
                raise ValueError("a host name or IP address")
        return s
    if kind == "user":
        if not s or s.startswith("-") or not _USER_RE.fullmatch(s):
            raise ValueError("an SSH username (letters, digits, '.', '_' and '-' only; cannot start with '-')")
        return s
    if kind == "jumphost":
        if s:
            _parse_jump_hops(s)
        return s
    if kind == "list":
        return ",".join(x.strip() for x in s.split(",") if x.strip())
    return s


def env_overrides():
    out = {}
    for k in DEFAULTS:
        e = os.environ.get("CIMP_" + k.upper())
        if e is not None:
            out[k] = convert(k, e)
    return out


def resolve(profile, cli=None):
    """Effective settings: defaults < profile file < CIMP_* env < cli. Returns (settings, sources, cards)."""
    profile = validate_profile_name(profile)
    data = load_file() or {"profiles": {}}
    prof = dict(data["profiles"].get(profile, {}))
    cards = prof.pop("cards", {}) or {}
    eff, src = {}, {}
    for k in DEFAULTS:
        eff[k], src[k] = DEFAULTS[k], "default"
        if k in prof:
            try:
                eff[k], src[k] = convert(k, prof[k]), "profile"
            except ValueError as e:
                raise SystemExit(
                    "cimp: profile %r setting %s is invalid (%s); fix it with `./cimp --profile %s config --set %s=...` "
                    "or remove it with `--unset %s`" % (profile, k, e, profile, k, k)
                )
    try:
        env_ov = env_overrides()
    except ValueError as e:
        raise SystemExit("cimp: invalid CIMP_* environment override (%s); fix or unset it" % e)
    for k, v in env_ov.items():
        eff[k], src[k] = v, "env CIMP_" + k.upper()
    for k, v in (cli or {}).items():
        if v is not None:
            eff[k], src[k] = convert(k, v), "flag"
    return eff, src, cards


def mask(key, val):
    if SECRET_RE.search(key) and val:
        return "********"
    return val


def ssh_password_file(profile):
    p = validate_profile_name(profile)
    return os.path.join(profile_dir(p), "ssh.pass")


def _read_private_passfile(path):
    """Read a single-line secret from a regular, non-symlink 0600 file owned by this user."""
    try:
        st = os.lstat(path)
    except OSError:
        return None, ""
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None, "refused (not a regular file)"
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        return None, "refused (not owned by current user)"
    if (st.st_mode & 0o077) != 0:
        return None, "refused (permissions %04o; must be 0600)" % stat.S_IMODE(st.st_mode)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            line = fh.readline().rstrip("\r\n")
    except OSError:
        return None, "unreadable"
    return (line if line else None), ""


def write_ssh_password_file(profile, password):
    """Atomically write profile SSH password into a 0600 file; never echoes the secret."""
    if not password:
        raise ValueError("password must be non-empty")
    path = ssh_password_file(profile)
    write_private(path, str(password).rstrip("\r\n") + "\n", mode=0o600)
    return path


def read_ssh_password_file(profile):
    val, _err = _read_private_passfile(ssh_password_file(profile))
    return val


def clear_ssh_password_file(profile):
    """Remove any stored 0600 ssh.pass file for this profile. Returns (removed_bool, path)."""
    path = ssh_password_file(profile)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False, path
    except OSError:
        return False, path
    try:
        os.unlink(path)
        return True, path
    except OSError:
        return False, path


def password_status(profile):
    p = validate_profile_name(profile)
    if p in _SESSION_SSH_PASSWORDS:
        return "in session memory (masked)"
    if os.environ.get("CIMP_SSH_PASSWORD"):
        return "from CIMP_SSH_PASSWORD (masked)"
    val, err = _read_private_passfile(ssh_password_file(p))
    if val:
        return "in 0600 file (masked)"
    if err:
        return "0600 file %s" % err
    kr = _keyring()
    if kr is not None:
        try:
            if kr.get_password("cimp", p):
                return "in the system keyring (masked)"
        except Exception:
            pass
    return "not stored (ssh asks at login)"


def _keyring():
    try:
        import keyring  # optional, never required
        return keyring
    except Exception:
        return None


_SESSION_SSH_PASSWORDS = {}


def set_session_ssh_password(profile, password):
    p = validate_profile_name(profile)
    if password:
        _SESSION_SSH_PASSWORDS[p] = str(password)
    else:
        _SESSION_SSH_PASSWORDS.pop(p, None)


def ssh_password(profile):
    p = validate_profile_name(profile)
    if p in _SESSION_SSH_PASSWORDS:
        return _SESSION_SSH_PASSWORDS[p]
    if os.environ.get("CIMP_SSH_PASSWORD"):
        return os.environ["CIMP_SSH_PASSWORD"]
    file_pw = read_ssh_password_file(p)
    if file_pw:
        return file_pw
    kr = _keyring()
    if kr is not None:
        try:
            return kr.get_password("cimp", p)
        except Exception:
            return None
    return None


def ensure_session_ssh_password(profile, eff):
    """Prompt once via getpass on an interactive CLI TTY when ssh_auth=password has no credential yet."""
    if eff.get("ssh_auth") != "password":
        return
    if ssh_password(profile):
        return
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return
    if os.environ.get("CIMP_IN_CURSES"):
        return
    try:
        pw = getpass.getpass(
            "ssh password for %s@%s (held in memory for this session only): "
            % (eff.get("bench_user") or "root", eff.get("bench_host") or "bench")
        )
    except (EOFError, KeyboardInterrupt):
        return
    if pw:
        set_session_ssh_password(profile, pw)


# ------------------------------------------------------------------ generated files: ssh config, shims, bench.conf
def write_private(path, text, mode=0o600):
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.islink(path):
        raise PermissionError("cimp: refusing to write private file through symlink: %s" % path)
    old = os.umask(0o077)
    tmp = ""
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        if os.path.islink(path):
            raise PermissionError("cimp: refusing to write private file through symlink: %s" % path)
        fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", suffix=".tmp", dir=parent)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "w") as f:
                f.write(text)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.replace(tmp, path)
        os.chmod(path, mode)
    finally:
        os.umask(old)


def real_tool(name, skip_dir):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if os.path.abspath(d) == os.path.abspath(skip_dir):
            continue
        c = os.path.join(d, name)
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return "/usr/bin/" + name


def shell_q(s):
    return "'" + str(s).replace("'", "'\"'\"'") + "'"


def _check_ssh_token(key, val, kind=None):
    v = "" if val is None else str(val)
    if v and (re.search(r"[\s#\x00-\x1f\x7f]", v) or v.startswith("-")):
        raise SystemExit("cimp: %s contains invalid whitespace, control character, '#' or leading '-'" % key)
    k = kind if kind is not None else KIND.get(key)
    if k == "user":
        if not v or v.startswith("-") or not _USER_RE.fullmatch(v):
            raise SystemExit("cimp: %s contains invalid SSH user %r" % (key, v))
    elif k == "jumphost":
        try:
            _parse_jump_hops(v)
        except ValueError as e:
            raise SystemExit("cimp: %s: %s" % (key, e))
    elif k == "host":
        if v and (v.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", v)):
            raise SystemExit("cimp: %s contains invalid host %r" % (key, v))
    return v


def _jump_host_blocks(eff, force_strict=False):
    """Build SSH config Host blocks for each unique ProxyJump hop (strips optional ssh:// before host extraction)."""
    jh_raw = (eff.get("jump_host") or "").strip()
    if not jh_raw:
        return []
    hops = _parse_jump_hops(jh_raw)
    strict_val = "yes" if (force_strict or eff.get("ssh_host_keys") == "strict") else "accept-new"
    seen = []
    for _u, host, _p in hops:
        if host and host not in seen:
            seen.append(host)
    key_path = os.path.expanduser(eff["ssh_key"]) if (eff.get("ssh_auth") == "key" and eff.get("ssh_key")) else ""
    if key_path:
        _check_ssh_token("ssh_key", key_path)
    lines = []
    for jh in seen:
        lines += [
            "",
            "Host %s" % jh,
            "  StrictHostKeyChecking %s" % strict_val,
            "  BatchMode yes",
            "  PasswordAuthentication no",
            "  KbdInteractiveAuthentication no",
        ]
        if key_path:
            lines += [
                "  IdentityFile %s" % key_path,
                "  IdentitiesOnly yes",
            ]
    return lines


def acquire_controller_lock(profile):
    """Acquire non-blocking bench-keyed controller lock (0600) so profiles sharing a bench never overlap."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    all_paths = cp.controller_lock_paths(sys.modules[__name__], profile)
    bench_lp, _prof_lp = cp.controller_lock_path(sys.modules[__name__], profile)
    bench_abs = os.path.abspath(bench_lp)
    # Probe all other config-derived lock paths (MAC locks + profile lock) without leaking extra fds.
    for other_lp in all_paths:
        if os.path.abspath(other_lp) == bench_abs or not os.path.isfile(other_lp):
            continue
        try:
            pfd = os.open(other_lp, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError:
            pfd = -1
        if pfd >= 0:
            try:
                fcntl.flock(pfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e:
                os.close(pfd)
                raise SystemExit(
                    "REFUSED: controller bench lock busy (%s; another cimp hunt or burn is active): %s" % (other_lp, e)
                )
            os.close(pfd)
    parent = os.path.abspath(os.path.dirname(bench_abs) or ".")
    old = os.umask(0o077)
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        fd = os.open(bench_abs, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    finally:
        os.umask(old)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        os.close(fd)
        raise SystemExit("REFUSED: controller bench lock busy (%s; another cimp hunt or burn is active): %s" % (bench_abs, e))
    cp.register_external_lock_fd(bench_abs, fd)
    return fd


def controller_lock_busy(profile):
    """Return True if another process holds the controller bench lock. Propagates BenchIdentityConflictError."""
    validate_profile_name(profile)
    try:
        fd = acquire_controller_lock(profile)
    except SystemExit:
        return True
    os.close(fd)
    return False


def _bench_stage_dir(bench_dir: str) -> str:
    """Return per-pin staging subdir <bench_dir>/burn-<CORE_PIN_TAG> so hunt/snap/burn staging never touches shared root."""
    bdir = (bench_dir or "/opt/vfi").strip() or "/opt/vfi"
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_burn as cb  # noqa: E402
        return cb._stage_root(bdir)
    except Exception:
        return bdir


# ssh binds the ControlMaster socket at <ControlPath>.<16 random chars>, and a unix socket path must fit in 104 bytes
# (macOS; Linux allows 108). The socket name below is cm-<8 hex>-<40 hex %C>, so the directory may be at most 33 chars.
_CONTROL_DIR_MAX = 33


def control_dir():
    """Short private (0700, owned by this user, not a symlink) directory for ssh ControlMaster sockets, or ''."""
    uid = os.getuid()
    bases = []
    xr = os.environ.get("XDG_RUNTIME_DIR", "")
    if xr and os.path.isabs(xr):
        bases.append(xr)
    bases.append("/tmp")
    for base in bases:
        d = os.path.join(base, "cimp-%d" % uid)
        if len(d) > _CONTROL_DIR_MAX:
            continue
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        except OSError:
            continue
        try:
            st_d = os.lstat(d)
            if not stat.S_ISDIR(st_d.st_mode) or st_d.st_uid != uid:
                continue
            if stat.S_IMODE(st_d.st_mode) != 0o700:
                os.chmod(d, 0o700)
        except OSError:
            continue
        return d
    return ""


def _control_lines(pd):
    """ControlMaster lines for ssh_config: a short per-profile socket name, or no multiplexing when no safe dir exists."""
    d = control_dir()
    if not d:
        return ["  ControlMaster no"]
    tag = hashlib.sha256(os.path.abspath(pd).encode("utf-8")).hexdigest()[:8]
    return ["  ControlMaster auto",
            "  ControlPath %s" % os.path.join(d, "cm-%s-%%C" % tag),
            "  ControlPersist 20m"]


def generate(profile, eff, cards):
    """Write <profile dir>/ssh_config, bin/ssh, bin/scp and bench.conf. Returns their paths."""
    for _k in ("bench_host", "bench_user", "jump_host", "bench_host_key_alias"):
        _check_ssh_token(_k, eff.get(_k, ""))
    if eff.get("ssh_auth") == "key" and eff.get("ssh_key"):
        _check_ssh_token("ssh_key", os.path.expanduser(eff["ssh_key"]))
    pd = _generated_profile_dir(profile)
    bindir = os.path.join(pd, "bin")
    cfg = os.path.join(pd, "ssh_config")
    lines = ["# written by cimp for profile %s; edit with `cimp config`, not by hand" % profile,
             "Host cimp-bench",
             "  HostName %s" % (eff["bench_host"] or "bench.invalid"),
             "  User %s" % eff["bench_user"],
             "  Port %d" % eff["bench_port"],
             "  ConnectTimeout 10",
             "  ServerAliveInterval 15"] + _control_lines(pd) + [
             "  StrictHostKeyChecking %s" % ("yes" if eff["ssh_host_keys"] == "strict" else "accept-new")]
    if eff.get("bench_host_key_alias"):
        lines.append("  HostKeyAlias %s" % eff["bench_host_key_alias"])
    if eff["ssh_auth"] == "key":
        lines += ["  IdentityFile %s" % os.path.expanduser(eff["ssh_key"]), "  IdentitiesOnly yes",
                  "  PasswordAuthentication no"]
    elif eff["ssh_auth"] == "agent":
        lines += ["  IdentitiesOnly no", "  PasswordAuthentication no"]
    else:
        lines += ["  PreferredAuthentications password,keyboard-interactive", "  PubkeyAuthentication no"]
    if eff["jump_host"]:
        lines.append("  ProxyJump %s" % eff["jump_host"])
        lines += _jump_host_blocks(eff, force_strict=False)
    write_private(cfg, "\n".join(lines) + "\n")
    for tool in ("ssh", "scp"):
        real = real_tool(tool, bindir)
        shim = ("#!/bin/sh\n# written by cimp: %s with this profile's ssh_config; a password, if any, comes from "
                "SSHPASS at run time\n"
                "if [ -n \"${SSHPASS:-}\" ] && command -v sshpass >/dev/null 2>&1; then exec sshpass -e %s -F %s \"$@\"; fi\n"
                "exec %s -F %s \"$@\"\n") % (tool, shell_q(real), shell_q(cfg), shell_q(real), shell_q(cfg))
        write_private(os.path.join(bindir, tool), shim, 0o700)
    bc = os.path.join(pd, "bench.conf")
    q = shell_q
    t = ["# shellcheck shell=bash disable=SC2034",
         "# written by cimp for profile %s (tools/runner/bench.conf.example explains every setting)" % profile,
         "BENCH_SSH=cimp-bench",
         "BENCH_ADDR=%s" % q(eff["bench_addr"] or eff["bench_host"]),
         "POWER=${POWER:-%s}" % eff["power"],
         "WOL_MAC=%s" % q(eff["wol_mac"]),
         "WOL_BROADCAST=%s" % q(eff["wol_broadcast"]),
         "IPMI_HOST=%s" % q(eff["ipmi_host"]),
         "IPMI_USER=%s" % q(eff["ipmi_user"]),
         "IPMI_PASSFILE=%s" % q(os.path.expanduser(eff["ipmi_passfile"]) if eff["ipmi_passfile"] else ""),
         "IPMI_OPTS=%s" % q(eff["ipmi_opts"]),
         "OFFWAIT=${OFFWAIT:-%d}" % eff["offwait"],
         "MANUAL_WAIT=${MANUAL_WAIT:-%d}" % eff["manual_wait"],
         "BENCH_DIR=%s" % q(eff["bench_dir"]),
         "BENCH_STAGE_DIR=%s" % q(_bench_stage_dir(eff["bench_dir"])),
         "BENCH_PY=%s" % q(eff["bench_py"]),
         "BENCH_TASKSET=%s" % q(eff["bench_taskset"]),
         "PICO_PORT=%s" % q(eff["pico_port"]),
         "GLITCH_CMDLINE=%s" % q(eff["glitch_cmdline"]),
         "MASK_PCIEHP=%d" % eff["mask_pciehp"],
         "FRESH_MAX=%d" % eff["fresh_max"],
         "LOG_DIR=%s" % q(abs_log_dir(eff)),
         "ON_HOLD=%s" % q(eff["on_hold"]), ""]
    for label, c in sorted(cards.items()):
        if not re.fullmatch(r"[A-Za-z0-9_]+", label):
            raise SystemExit("card label %r: letters, digits and _ only" % label)
        t.append("card_%s() {" % label)
        for k, _h in CARD_KEYS:
            t.append("  %s=%s" % (k.upper() if k not in ("bdf",) else "CARD_BDF", q(c.get(k, ""))))
        t.append("}")
    write_private(bc, "\n".join(t) + "\n")
    return {"ssh_config": cfg, "bin": bindir, "bench_conf": bc}


def bench_env(profile, eff, cards):
    """Generated ssh shims, environment and BatchMode flags for ssh/scp to cimp-bench."""
    if not eff.get("bench_host"):
        raise SystemExit("cimp: bench_host is empty; configure it with `cimp config`")
    gen = generate(profile, eff, cards)
    env = dict(os.environ, PATH=gen["bin"] + os.pathsep + os.environ.get("PATH", ""))
    if eff.get("ssh_auth") == "password":
        pw = ssh_password(profile)
        if pw:
            env["SSHPASS"] = pw
            batch = []
        else:
            env.pop("SSHPASS", None)
            batch = ["-o", "BatchMode=yes"]
    else:
        env.pop("SSHPASS", None)
        batch = ["-o", "BatchMode=yes"]
    return gen, env, batch


def normalize_mac(mac):
    s = (mac or "").strip().lower()
    if not s:
        return ""
    h = re.sub(r"[^0-9a-f]", "", s)
    if len(h) != 12:
        return s
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def _parse_ip_neigh_for_mac(neigh_text, mac):
    """Return candidate IPv4 addresses matching mac from `ip -4 neigh show` output (ignoring FAILED/INCOMPLETE)."""
    want = normalize_mac(mac)
    if not want:
        return []
    found = []
    for ln in neigh_text.splitlines():
        parts = ln.split()
        if len(parts) < 5:
            continue
        state = parts[-1].upper()
        if state in ("FAILED", "INCOMPLETE"):
            continue
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            if idx + 1 < len(parts) and normalize_mac(parts[idx + 1]) == want:
                ip = parts[0]
                if ip not in found:
                    found.append(ip)
    return found


_LOCAL_PRIVATE_SKIP_PREFIXES = ("lo", "loopback", "docker", "br-", "veth", "wg", "tun", "tap", "tailscale")


def local_private_ipv4_ifaces(*, ip_addr_stdout=None):
    """Return local private IPv4Interface objects (excluding 127.x, 169.254.x, loopback, Docker, and VPNs)."""
    out = ip_addr_stdout
    if out is None:
        if _lan_sweep_disabled():
            return []
        if not shutil.which("ip"):
            return []
        try:
            p = subprocess.run(
                ["ip", "-4", "-o", "addr", "show", "scope", "global"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=3,
            )
            if p.returncode != 0:
                return []
            out = p.stdout or ""
        except (OSError, subprocess.TimeoutExpired):
            return []
    ifaces = []
    for raw in str(out or "").splitlines():
        toks = raw.split()
        if len(toks) < 4:
            continue
        dev = toks[1].lower()
        if dev == "lo" or any(dev.startswith(pfx) for pfx in _LOCAL_PRIVATE_SKIP_PREFIXES):
            continue
        cidr = ""
        for idx, t in enumerate(toks):
            if t == "inet" and idx + 1 < len(toks):
                cidr = toks[idx + 1]
                break
        if "/" not in cidr:
            continue
        try:
            iface = ipaddress.IPv4Interface(cidr)
        except ValueError:
            continue
        ip_obj = iface.ip
        if not ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            continue
        ifaces.append(iface)
    return ifaces


def local_private_ipv4_broadcasts(*, ip_addr_stdout=None):
    """Return deduplicated broadcast IPv4 strings for current local private subnets (same filter as LAN sweep)."""
    out = []
    for ifc in local_private_ipv4_ifaces(ip_addr_stdout=ip_addr_stdout):
        if ifc.network.prefixlen >= 31:
            continue
        bcast = str(ifc.network.broadcast_address)
        if bcast not in out:
            out.append(bcast)
    return out


def resolve_wol_broadcast_targets(saved_broadcast="", *, ip_addr_stdout=None):
    """Return deduplicated WoL broadcast targets: saved addresses + current local private subnet broadcasts + 255.255.255.255."""
    targets = []

    def _add(addr):
        s = str(addr or "").strip()
        if s and s not in targets:
            targets.append(s)

    for tok in re.split(r"[\s,]+", str(saved_broadcast or "").strip()):
        _add(tok)
    for bcast in local_private_ipv4_broadcasts(ip_addr_stdout=ip_addr_stdout):
        _add(bcast)
    _add("255.255.255.255")
    return targets


def _derive_subnet_broadcast_for_ip(ip_s, *, ip_addr_stdout=None):
    """Derive broadcast address for ip_s using matching local interface mask if available, else /24."""
    try:
        ip_obj = ipaddress.IPv4Address(str(ip_s or "").strip())
    except ValueError:
        return ""
    for ifc in local_private_ipv4_ifaces(ip_addr_stdout=ip_addr_stdout):
        if ifc.network.prefixlen < 31 and ip_obj in ifc.network:
            return str(ifc.network.broadcast_address)
    return str(ipaddress.IPv4Network("%s/24" % ip_obj, strict=False).broadcast_address)


def _update_stale_wol_broadcast(saved_broadcast, old_ip, new_ip, *, ip_addr_stdout=None):
    """When a bench moves to another subnet, replace any saved broadcast pointing at the old subnet.

    Returns (updated_broadcast_str, changed_bool). Leaves 255.255.255.255 and non-old-subnet entries intact.
    """
    raw = str(saved_broadcast or "").strip()
    if not raw:
        return raw, False
    try:
        old_obj = ipaddress.IPv4Address(str(old_ip or "").strip())
        new_obj = ipaddress.IPv4Address(str(new_ip or "").strip())
    except ValueError:
        return raw, False
    new_bcast = _derive_subnet_broadcast_for_ip(str(new_obj), ip_addr_stdout=ip_addr_stdout)
    if not new_bcast:
        return raw, False
    toks = [t for t in re.split(r"[\s,]+", raw) if t]
    if not toks:
        return raw, False
    out = []
    changed = False
    for tok in toks:
        rep = tok
        if tok != "255.255.255.255" and tok != new_bcast:
            try:
                ipaddress.IPv4Address(tok)
                for pfx in (24, 23, 22, 21, 20, 16, 25, 26, 27, 28):
                    old_net = ipaddress.IPv4Network("%s/%d" % (old_obj, pfx), strict=False)
                    if str(old_net.broadcast_address) == tok and (new_obj not in old_net):
                        rep = new_bcast
                        changed = True
                        break
            except ValueError:
                pass
        if rep not in out:
            out.append(rep)
    return " ".join(out), changed


def _local_private_ipv4_targets(max_ifaces=2):
    """Return local /24 private IPv4 host IPs (excluding self, 127.x, 169.254.x, loopback, Docker, and VPNs)."""
    targets = []
    seen_nets = set()
    for iface in local_private_ipv4_ifaces():
        ip_obj = iface.ip
        net24 = ipaddress.IPv4Network("%s/24" % ip_obj, strict=False)
        net_k = str(net24)
        if net_k in seen_nets:
            continue
        seen_nets.add(net_k)
        for host_ip in net24.hosts():
            if host_ip != ip_obj:
                targets.append(str(host_ip))
        if len(seen_nets) >= max_ifaces:
            break
    return targets


_LAST_LAN_SWEEP_T = 0.0
_LAST_LAN_SWEEP_IPS = set()
_WSL_NAT_NET = ipaddress.IPv4Network("172.16.0.0/12")


def _lan_sweep_disabled():
    """Return True when LAN sweeps must be skipped (explicit opt-out or active test harness)."""
    if os.environ.get("CIMP_DISABLE_LAN_SWEEP") == "1":
        return True
    if os.environ.get("CIMP_ALLOW_LAN_SWEEP_IN_TESTS") == "1":
        return False
    return any(m in sys.modules for m in ("_hw_guard", "_cimp_hw_guard", "pytest"))


def _running_under_wsl():
    """Return True when executing inside Windows Subsystem for Linux (read-only)."""
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    for pth in ("/proc/sys/kernel/osrelease", "/proc/version"):
        try:
            if "microsoft" in open(pth, encoding="utf-8", errors="ignore").read().lower():
                return True
        except OSError:
            pass
    return False


def _wsl_networking_mode():
    """What `wslinfo --networking-mode` says ("mirrored", "nat", "none"), or "" when it cannot tell (read-only)."""
    try:
        p = subprocess.run(["wslinfo", "--networking-mode"], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (p.stdout or "").strip().lower() if p.returncode == 0 else ""


def detect_wsl_nat_mode(bench_host="", *, is_wsl_override=None, ip_addr_stdout=None):
    """Detect WSL2 networking that cannot reach the bench: default NAT mode, where LAN MAC addresses are invisible, or
    mirrored mode that failed to start and left Linux with no network at all (read-only; never edits .wslconfig).

    Returns (is_wsl_network_problem_bool, advice_text).
    """
    if is_wsl_override is None and ip_addr_stdout is None and _lan_sweep_disabled():
        return False, ""
    is_wsl = _running_under_wsl() if is_wsl_override is None else bool(is_wsl_override)
    if not is_wsl:
        return False, ""
    out = ip_addr_stdout
    if out is None:
        if not shutil.which("ip"):
            return False, ""
        try:
            p = subprocess.run(
                ["ip", "-4", "-o", "addr", "show", "scope", "global"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if p.returncode != 0:
                return False, ""
            out = p.stdout or ""
        except (OSError, subprocess.TimeoutExpired):
            return False, ""
    skip_prefixes = ("lo", "loopback", "docker", "br-", "veth", "wg", "tun", "tap", "tailscale", "cni", "flannel", "podman", "virbr")
    ifaces = []
    for raw in str(out or "").splitlines():
        toks = raw.split()
        if len(toks) < 4:
            continue
        dev = toks[1].lower()
        if dev == "lo" or any(dev.startswith(pfx) for pfx in skip_prefixes):
            continue
        cidr = ""
        for idx, t in enumerate(toks):
            if t == "inet" and idx + 1 < len(toks):
                cidr = toks[idx + 1]
                break
        if "/" not in cidr:
            continue
        try:
            iface = ipaddress.IPv4Interface(cidr)
        except ValueError:
            continue
        if iface.ip.is_loopback or iface.ip.is_link_local:
            continue
        ifaces.append((toks[1], iface))
    if not ifaces:
        if _wsl_networking_mode() == "none":
            return True, (
                "Windows started Linux without a network: run `wsl --shutdown` in PowerShell, then open Ubuntu again "
                "(first close programs you do not need, browsers above all). If it keeps happening, restart Windows and "
                "see Step 2 of docs/WINDOWS.md."
            )
        return False, ""
    if not all(ifc.ip in _WSL_NAT_NET for _dev, ifc in ifaces):
        return False, ""
    bhost = str(bench_host or "").strip()
    if bhost:
        try:
            bip = ipaddress.IPv4Address(bhost)
            if any(bip in ifc.network for _dev, ifc in ifaces):
                return False, ""
        except ValueError:
            pass
    iface_desc = ", ".join("%s %s" % (d, str(ifc)) for d, ifc in ifaces[:2])
    msg = (
        "WSL appears to be in default NAT mode (%s), which cannot see LAN MAC addresses. "
        "Set networkingMode=mirrored in %%USERPROFILE%%\\.wslconfig, then run `wsl --shutdown` in PowerShell."
        % iface_desc
    )
    return True, msg


def sweep_local_lan_ssh_port22(connect_timeout=0.25, max_workers=64, max_ifaces=2, *, min_interval_s=15.0, force=False):
    """Bounded parallel TCP port-22 sweep on local private /24s to populate ARP and locate live SSH hosts.

    Works as a normal non-root user in Linux and WSL2 without raw sockets.
    Rate-limited to about once every 15s during cycle wait loops (override with force=True or min_interval_s=0).
    Returns (open_ssh_ips_set, swept_bool).
    """
    global _LAST_LAN_SWEEP_T, _LAST_LAN_SWEEP_IPS
    if _lan_sweep_disabled():
        return set(), False
    now_m = time.monotonic()
    if (not force) and min_interval_s > 0 and _LAST_LAN_SWEEP_T > 0.0 and (now_m - _LAST_LAN_SWEEP_T) < float(min_interval_s):
        return set(_LAST_LAN_SWEEP_IPS), False
    ips = _local_private_ipv4_targets(max_ifaces=max_ifaces)
    if not ips:
        return set(), False

    def _probe_one(ip_s):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(connect_timeout)
        try:
            if sock.connect_ex((ip_s, 22)) == 0:
                return ip_s
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass
        return ""

    open_ips = set()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(ips)))) as ex:
            for hit in ex.map(_probe_one, ips):
                if hit:
                    open_ips.add(hit)
        _LAST_LAN_SWEEP_T = time.monotonic()
        _LAST_LAN_SWEEP_IPS = set(open_ips)
        return open_ips, True
    except Exception:
        return set(), False


def discover_bench_ip_by_mac(mac, *, sweep=True):
    """Look up live IPv4 neighbor entries matching mac via bounded local /24 sweep + `ip -4 neigh show`."""
    want = normalize_mac(mac)
    if not want or not shutil.which("ip"):
        return []
    open_ips = set()
    if sweep:
        open_ips, _swept = sweep_local_lan_ssh_port22()
    try:
        p = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True, timeout=5)
        if p.returncode != 0:
            return []
    except (OSError, subprocess.TimeoutExpired):
        return []
    cands = _parse_ip_neigh_for_mac(p.stdout, want)
    if open_ips and len(cands) > 1:
        cands.sort(key=lambda ip: (0 if ip in open_ips else 1))
    return cands


def verify_bench_host_key_strict(candidate_ip, expected_host_alias, eff, profile, *, verify_identity=False):
    """Verify SSH to candidate_ip with StrictHostKeyChecking=yes pinned to expected_host_alias.
    Never uses StrictHostKeyChecking=no or accept-new.
    When verify_identity=True, also verifies the bench's permanent hardware NIC identity (and optional bench_id anchor)
    over the same strict SSH session and caches observed wire MACs."""
    if not candidate_ip or not expected_host_alias:
        return False, "candidate IP and host key alias are required"
    _check_ssh_token("bench_user", eff["bench_user"], kind="user")
    _check_ssh_token("bench_host_key_alias", expected_host_alias, kind="host")
    _check_ssh_token("candidate_ip", candidate_ip, kind="host")
    if eff.get("jump_host"):
        _check_ssh_token("jump_host", eff["jump_host"], kind="jumphost")
    pd = profile_dir(profile)
    real_ssh = real_tool("ssh", pd)
    env = dict(os.environ)
    if eff["ssh_auth"] == "password":
        pw = ssh_password(profile)
        if not pw:
            return False, "ssh_auth=password requires CIMP_SSH_PASSWORD or keyring entry for strict verification"
        env["SSHPASS"] = pw
    else:
        env.pop("SSHPASS", None)

    id_nonce = ""
    remote_cmd = "echo cimp_mac_ok"
    cp_mod = None
    if verify_identity:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_plan as _cp_v  # noqa: E402
        cp_mod = _cp_v
        import uuid as _uuid_v  # noqa: E402
        id_nonce = _uuid_v.uuid4().hex
        probe_cmd, probe_err = cp_mod._build_remote_identity_probe_cmd(eff, id_nonce)
        if probe_err:
            return False, probe_err
        remote_cmd = "echo cimp_mac_ok; " + probe_cmd

    tmp_cfg = None
    try:
        if eff.get("jump_host"):
            kh_path = os.path.join(os.path.expanduser("~"), ".ssh", "known_hosts")
            kh_val = ('"%s"' % kh_path) if " " in kh_path else kh_path
            cfg_lines = [
                "# temporary strict probe ssh_config written by cimp",
                "Host cimp-bench-probe",
                "  HostName %s" % candidate_ip,
                "  User %s" % eff["bench_user"],
                "  Port %d" % eff["bench_port"],
                "  ConnectTimeout 6",
                "  StrictHostKeyChecking yes",
                "  HostKeyAlias %s" % expected_host_alias,
                "  UserKnownHostsFile %s" % kh_val,
                "  ProxyJump %s" % eff["jump_host"],
            ]
            if eff["ssh_auth"] == "password":
                cfg_lines += [
                    "  PreferredAuthentications password,keyboard-interactive",
                    "  PubkeyAuthentication no",
                ]
            else:
                cfg_lines += [
                    "  BatchMode yes",
                    "  PasswordAuthentication no",
                ]
                if eff["ssh_auth"] == "key":
                    key_p = _check_ssh_token("ssh_key", os.path.expanduser(eff["ssh_key"]))
                    cfg_lines += ["  IdentityFile %s" % key_p, "  IdentitiesOnly yes"]
                elif eff["ssh_auth"] == "agent":
                    cfg_lines += ["  IdentitiesOnly no"]
            cfg_lines += _jump_host_blocks(eff, force_strict=True)
            old_umask = os.umask(0o077)
            try:
                fd, tmp_cfg = tempfile.mkstemp(prefix="cimp-ssh-probe-")
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(cfg_lines) + "\n")
            finally:
                os.umask(old_umask)
            if eff["ssh_auth"] == "password":
                cmd = [real_tool("sshpass", pd), "-e", real_ssh, "-F", tmp_cfg, "--", "cimp-bench-probe", remote_cmd]
            else:
                cmd = [real_ssh, "-F", tmp_cfg, "--", "cimp-bench-probe", remote_cmd]
        else:
            if eff["ssh_auth"] == "password":
                cmd = [
                    real_tool("sshpass", pd), "-e", real_ssh,
                    "-F", "/dev/null",
                    "-p", str(eff["bench_port"]),
                    "-l", eff["bench_user"],
                    "-o", "ConnectTimeout=6",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "HostKeyAlias=%s" % expected_host_alias,
                    "-o", "PreferredAuthentications=password,keyboard-interactive",
                    "-o", "PubkeyAuthentication=no",
                ]
            else:
                cmd = [
                    real_ssh,
                    "-F", "/dev/null",
                    "-p", str(eff["bench_port"]),
                    "-l", eff["bench_user"],
                    "-o", "ConnectTimeout=6",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "HostKeyAlias=%s" % expected_host_alias,
                    "-o", "BatchMode=yes",
                ]
                if eff["ssh_auth"] == "key":
                    key_p = _check_ssh_token("ssh_key", os.path.expanduser(eff["ssh_key"]))
                    cmd += ["-i", key_p, "-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no"]
                elif eff["ssh_auth"] == "agent":
                    cmd += ["-o", "IdentitiesOnly=no", "-o", "PasswordAuthentication=no"]
            cmd += ["--", candidate_ip, remote_cmd]
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    finally:
        if tmp_cfg:
            try:
                os.unlink(tmp_cfg)
            except OSError:
                pass
    if p.returncode == 0 and "cimp_mac_ok" in (p.stdout or ""):
        if verify_identity and cp_mod is not None and id_nonce:
            parsed = cp_mod._parse_remote_identity_stdout(p.stdout or "", id_nonce)
            if parsed.get("err"):
                return False, "permanent bench identity check failed (%s)" % parsed["err"]
            live = set(parsed.get("live_macs") or ()) | set(parsed.get("usb_macs") or ())
            if not live:
                return False, "permanent bench identity check failed (no permanent physical NICs reported)"
            want_bm = cp_mod._canon_id_mac(eff.get("bench_mac") or "")
            want_wol = cp_mod._canon_id_mac(eff.get("wol_mac") or "")
            want_id = cp_mod._canon_bench_id(eff.get("bench_id") or "")
            if want_bm and want_bm not in live:
                return False, "permanent bench_mac %s does not match live permanent NIC(s) %s" % (
                    want_bm, ",".join(sorted(live))
                )
            if (not want_bm) and want_wol and want_wol not in live:
                return False, "permanent wol_mac %s does not match live permanent NIC(s) %s" % (
                    want_wol, ",".join(sorted(live))
                )
            if want_id or eff.get("bench_id_anchored"):
                rem_id = parsed.get("bench_id") or ""
                if not rem_id:
                    return False, "bench_id anchor missing on candidate %s" % candidate_ip
                if want_id and rem_id != want_id:
                    return False, "anchor bench_id %r != profile bench_id %r" % (rem_id, want_id)
                am_ok, am_why = cp_mod._anchor_macs_match_live(
                    set(parsed.get("anchor_macs") or ()), set(parsed.get("live_macs") or ())
                )
                if not am_ok:
                    return False, "anchor %r: %s" % (rem_id, am_why)
            if parsed.get("wire_macs"):
                try:
                    cp_mod.cache_profile_wire_macs(sys.modules[__name__], profile, parsed["wire_macs"])
                except Exception:
                    pass
            return True, "strict host key + permanent NIC identity matched %s" % expected_host_alias
        return True, "strict host key matched %s" % expected_host_alias
    err = ((p.stderr or p.stdout or "").strip().splitlines() or ["ssh rc=%d" % p.returncode])[-1][:100]
    return False, err


def _classify_ssh_probe_error(msg):
    """Classify an SSH probe failure as 'host_key_mismatch', 'unreachable', or 'other'.

    Only real SSH host-key or permanent NIC/bench_id mismatches return 'host_key_mismatch'.
    Transport timeouts, connection refused, no route, and stale ARP entries return 'unreachable'.
    """
    low = str(msg or "").lower()
    if not low:
        return "other"
    mismatch_markers = (
        "host key verification failed",
        "remote host identification has changed",
        "offending",
        "someone could be doing something nasty",
        "host key mismatch",
        "permanent bench_mac",
        "permanent wol_mac",
        "anchor bench_id",
        "bench_id anchor missing",
        "permanent bench identity check failed",
    )
    if any(m in low for m in mismatch_markers):
        return "host_key_mismatch"
    unreachable_markers = (
        "ssh: connect to host",
        "connection timed out",
        "timed out",
        "connection refused",
        "no route to host",
        "network is unreachable",
        "host is down",
        "connection reset",
        "connection closed by",
        "operation timed out",
        "could not resolve",
        "temporary failure in name resolution",
    )
    if any(m in low for m in unreachable_markers):
        return "unreachable"
    return "other"


def default_host_key_alias(host, port):
    host = (host or "").strip()
    if not host:
        return ""
    if int(port or 22) != 22 and not (host.startswith("[") and "]:" in host):
        return "[%s]:%d" % (host, int(port))
    return host


def find_bench_by_mac(profile, eff, cards, update_config=False):
    """Locate bench IP via bench_mac, wol_mac, and cached wire MACs, verify strict SSH host key + permanent NIC identity, optionally save."""
    if eff.get("jump_host"):
        return {"ok": False, "detail": "MAC lookup cannot locate a bench behind jump_host=%s" % eff["jump_host"]}
    search_macs = []
    for raw_m in (eff.get("bench_mac") or "", eff.get("wol_mac") or ""):
        nm = normalize_mac(raw_m)
        if nm and nm not in search_macs:
            search_macs.append(nm)
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_plan as _cp_fb  # noqa: E402
        for wm in _cp_fb.cached_wire_macs_for_profile(sys.modules[__name__], profile):
            nm = normalize_mac(wm)
            if nm and nm not in search_macs:
                search_macs.append(nm)
    except Exception:
        pass
    if not search_macs:
        return {"ok": False, "detail": "bench_mac is not set (run `./cimp --profile %s config --set bench_mac=<mac>`)" % profile}
    primary_mac = search_macs[0]
    cand_pairs = []
    seen_ips = set()
    for m_q in search_macs:
        for ip in discover_bench_ip_by_mac(m_q):
            if ip not in seen_ips:
                seen_ips.add(ip)
                cand_pairs.append((ip, m_q))
    cands = [ip for ip, _m in cand_pairs]
    if not cands:
        det_nf = "no live ARP/neighbor entry for MAC %s" % (", ".join(search_macs))
        wsl_nat, wsl_nat_msg = detect_wsl_nat_mode((eff.get("bench_host") or "").strip())
        if wsl_nat and wsl_nat_msg:
            det_nf = "%s (%s)" % (wsl_nat_msg, det_nf)
        return {
            "ok": False, "mac": primary_mac, "searched_macs": search_macs, "candidates": [],
            "detail": det_nf, "wsl_nat": bool(wsl_nat),
        }
    cur_host = (eff.get("bench_host") or "").strip()
    alias = (eff.get("bench_host_key_alias") or default_host_key_alias(cur_host, eff.get("bench_port", 22))).strip()
    if not alias:
        return {"ok": False, "mac": primary_mac, "searched_macs": search_macs, "candidates": cands,
                "detail": "bench_host or bench_host_key_alias must be set for strict host-key verification"}
    _eff_check, src_map, _cards_check = resolve(profile)
    errs = []
    mismatch_cands = []
    unreachable_cands = []
    for ip, matched_mac in cand_pairs:
        ok, why = verify_bench_host_key_strict(ip, alias, eff, profile, verify_identity=True)
        if ok:
            updated = False
            if update_config and ip != cur_host:
                if src_map.get("bench_host", "").startswith("env") or src_map.get("bench_addr", "").startswith("env"):
                    return {
                        "ok": False, "mac": matched_mac, "searched_macs": search_macs, "ip": ip, "previous": cur_host, "alias": alias,
                        "changed": True, "updated": False,
                        "detail": "cannot persist bench_host=%s because CIMP_BENCH_HOST/CIMP_BENCH_ADDR is set in env" % ip,
                    }
                data = load_file() or {"version": VERSION, "default_profile": profile, "profiles": {}}
                prof = dict(data["profiles"].get(profile, {}))
                old_addr = (prof.get("bench_addr") or "").strip()
                prof["bench_host"] = ip
                if old_addr and old_addr == cur_host:
                    prof["bench_addr"] = ip
                if not prof.get("bench_host_key_alias"):
                    prof["bench_host_key_alias"] = alias
                old_wb = (prof.get("wol_broadcast") or "").strip()
                new_wb, wb_changed = _update_stale_wol_broadcast(old_wb, cur_host, ip)
                if wb_changed:
                    prof["wol_broadcast"] = new_wb
                data["profiles"][profile] = prof
                data.setdefault("default_profile", profile)
                data["version"] = VERSION
                save_file(data)
                eff2, _src2, cards2 = resolve(profile)
                generate(profile, eff2, cards2)
                updated = True
            else:
                old_wb = ""
                new_wb = ""
                wb_changed = False
            return {
                "ok": True, "mac": matched_mac, "searched_macs": search_macs, "ip": ip, "previous": cur_host, "alias": alias,
                "changed": (ip != cur_host), "updated": updated, "detail": why,
                "wol_broadcast_updated": wb_changed,
                "wol_broadcast_previous": old_wb,
                "wol_broadcast": new_wb,
            }
        kind = _classify_ssh_probe_error(why)
        if kind == "host_key_mismatch":
            mismatch_cands.append(ip)
        elif kind == "unreachable":
            unreachable_cands.append(ip)
        errs.append("%s (%s)" % (ip, why))
    if mismatch_cands:
        failure_kind = "host_key_mismatch"
    elif unreachable_cands and len(unreachable_cands) == len(errs):
        failure_kind = "unreachable"
    else:
        failure_kind = "other"
    return {
        "ok": False,
        "mac": primary_mac,
        "searched_macs": search_macs,
        "candidates": cands,
        "mismatch_candidates": mismatch_cands,
        "failure_kind": failure_kind,
        "detail": "strict host-key/identity check failed for %s" % "; ".join(errs),
    }


def abs_log_dir(eff):
    d = os.path.expanduser(eff["log_dir"])
    if os.path.isabs(d) or eff["runner_host"] != "local":
        return d
    return os.path.join(eff["repo_dir"] or os.getcwd(), d)


# ------------------------------------------------------------------ cimp config
def show(profile, eff, src, cards, as_json):
    out = {"config_file": config_path(), "profile": profile, "settings": {}, "cards": cards,
           "ssh_password": password_status(profile) if eff["ssh_auth"] == "password" else "not used"}
    for k in DEFAULTS:
        out["settings"][k] = {"value": mask(k, eff[k]), "source": src[k]}
    if as_json:
        print(json.dumps(out, indent=1, sort_keys=True))
        return 0
    print("CiMP profile %s  (%s)" % (profile, config_path()))
    for k in DEFAULTS:
        print("  %-15s %-34s %s" % (k, str(mask(k, eff[k]))[:34], src[k]))
    print("  ssh password:   %s" % out["ssh_password"])
    for label, c in sorted(cards.items()):
        print("  card %s: %s" % (label, ", ".join("%s=%s" % (k, c.get(k)) for k, _ in CARD_KEYS if c.get(k))))
    return 0


def ask(key, cur):
    kind = KIND[key]
    opts = kind.split(":", 1)[1].replace("|", "/") if kind.startswith("choice:") else ""
    while True:
        try:
            ans = input("%s%s [%s]: " % (HELP[key], (" (%s)" % opts) if opts else "", cur))
        except EOFError:
            ans = ""
        ans = ans.strip()
        if ans == "":
            return convert(key, cur)
        if ans == "-":
            return convert(key, DEFAULTS[key]) if DEFAULTS[key] != "" else ""
        try:
            return convert(key, ans)
        except ValueError as e:
            print("  not valid: %s" % e)


def interactive(profile, prof):
    print("CiMP configuration, profile %s. Enter keeps the value in brackets, '-' clears it." % profile)
    print("Passwords are never asked for or stored here.")
    print("bench_id is not asked here: `./cimp config --init-bench-id` sets and anchors it.")
    out = dict(prof)
    skip = set(INTERACTIVE_SKIP)
    for k in DEFAULTS:
        if k in skip:
            continue
        cur = out.get(k, DEFAULTS[k])
        out[k] = ask(k, cur)
        if k == "ssh_auth" and out[k] != "key":
            skip.add("ssh_key")
        if k == "power":
            skip |= {"wol_mac", "wol_broadcast"} if out[k] != "wol" else set()
            skip |= {"ipmi_host", "ipmi_user", "ipmi_passfile", "ipmi_opts"} if out[k] != "ipmi" else set()
            skip |= {"manual_wait"} if out[k] != "manual" else set()
    cards = dict(out.pop("cards", {}) or {})
    while True:
        try:
            label = input("add or change a card (its bench.conf label, e.g. e; Enter to finish): ").strip()
        except EOFError:
            label = ""
        if not label:
            break
        if not re.fullmatch(r"[A-Za-z0-9_]+", label):
            print("  letters, digits and _ only")
            continue
        c = dict(cards.get(label, {}))
        for k, h in CARD_KEYS:
            if k in FIRST_READ_KEYS:
                h = "%s; %s" % (h, FIRST_READ_PROMPT)
            try:
                v = input("  %s [%s]: " % (h, c.get(k, ""))).strip()
            except EOFError:
                v = ""
            if v == "-":
                c.pop(k, None)
            elif v:
                c[k] = v
        cards[label] = c
    out["cards"] = cards
    return out


# Internal identity flags only --init-bench-id / --reanchor-bench-id set; never asked in the questionnaire.
INTERACTIVE_SKIP = frozenset(("bench_id", "bench_id_anchored"))
# Card values a first-time user cannot know before the card was ever read; the first Stage 1 cold read fills them.
FIRST_READ_KEYS = ("gpc", "smc")
FIRST_READ_PROMPT = "optional on a first card: Enter leaves it empty, the first Stage 1 cold read fills it"
# The stored smc must be the SM line vfi_snap.py prints: the bare prefix, or the full line with the
# aliases_zero suffix. A typo like "celing" would otherwise pass every offline check and fail the
# bench identity gate with a confusing IDENTITY MISMATCH at the first boot.
R_SMC_LINE = re.compile(r"^SM now=[0-9]+ ceiling=[0-9]+( aliases_zero=[0-9]+/17)?$")


def cards_awaiting_first_read(cards):
    """Card labels that have no gpc/smc yet (a card that was never read)."""
    return sorted(label for label, c in (cards or {}).items() if any(not c.get(k) for k in FIRST_READ_KEYS))


def first_read_note(labels):
    return ("card %s has no gpc/smc yet: expected on a first card. CiMP fills both from the Stage 1 cold read when "
            "the Stage 2 plan is locked (or `./cimp plan --card %s --snap --register`); hunting needs them"
            % (", ".join(labels), labels[0] if len(labels) == 1 else "<card>"))


def check_required(eff, cards, need_card_read=True):
    """Missing settings. need_card_read=False leaves gpc/smc to the first card read (config and --test)."""
    probs = []
    if not eff["bench_host"]:
        probs.append("bench_host is empty")
    if eff["power"] == "wol" and not eff["wol_mac"]:
        probs.append("power = wol needs wol_mac")
    if eff["power"] == "ipmi" and not (eff["ipmi_host"] and eff["ipmi_user"] and eff["ipmi_passfile"]):
        probs.append("power = ipmi needs ipmi_host, ipmi_user and ipmi_passfile")
    if eff["ssh_auth"] == "key" and not eff["ssh_key"]:
        probs.append("ssh_auth = key needs ssh_key")
    if eff["tstart_c"] and eff["tstart_c"] < eff["tmin_c"]:
        probs.append("tstart_c (%.1f) is below tmin_c (%.1f)" % (eff["tstart_c"], eff["tmin_c"]))
    for label, c in cards.items():
        for k in ("tag",) + (FIRST_READ_KEYS if need_card_read else ()):
            if not c.get(k):
                probs.append("card %s needs %s" % (label, k))
        smc_raw = str(c.get("smc") or "")
        smc = smc_raw.strip()
        if smc and smc != smc_raw:
            # The check matches the stripped value but the bench greps the stored string
            # as-is and the identity diff compares it as-is, so padding can fail the gate.
            probs.append("card %s smc is stored with surrounding whitespace; it is grep'd at "
                         "the bench verbatim, so strip it" % label)
        if smc and not R_SMC_LINE.match(smc):
            probs.append("card %s smc %r is not the SM line vfi_snap.py prints (expected "
                         "'SM now=<n> ceiling=<n>', optionally with the ' aliases_zero=<n>/17' "
                         "suffix); a mistyped value fails the bench identity gate with IDENTITY "
                         "MISMATCH" % (label, smc))
    return probs


def run_checks(profile, eff, cards):
    """Read-only environment checks. Returns the number of failures."""
    fails = 0

    def res(name, ok, detail=""):
        nonlocal fails
        tag = {True: "PASS", False: "FAIL", None: "SKIP"}[ok]
        fails += ok is False
        print("%s  %-34s %s" % (tag, name, detail))
    probs = check_required(eff, cards, need_card_read=False)
    res("settings complete", not probs, "; ".join(probs))
    awaiting = cards_awaiting_first_read(cards)
    if awaiting:
        res("card values from first read", None, first_read_note(awaiting))
    bhost = (eff.get("bench_host") or "").strip()
    if bhost and not (eff.get("bench_id") or "").strip() and not (eff.get("bench_mac") or eff.get("wol_mac") or "").strip():
        res(
            "bench identity pinned",
            None,
            "WARN: profile %r has no bench_id or bench_mac/wol_mac configured "
            "(run `./cimp --profile %s config --set bench_mac=<mac>` or `--init-bench-id` before running hunt, burn, or cycle)"
            % (profile, profile),
        )
    cfg_p = config_path()
    if _is_null_or_special_config(cfg_p):
        gen = None
        res("generated ssh_config, shims, bench.conf", None, "skipped (special CIMP_CONFIG=%s)" % cfg_p)
    else:
        gen = generate(profile, eff, cards)
        res("generated ssh_config, shims, bench.conf", True, os.path.dirname(gen["bench_conf"]))
    if _is_null_or_special_config(cfg_p) or not os.path.exists(cfg_p):
        res("config file private (0600)", None, "no file yet (run ./cimp config)")
    else:
        perms = oct(os.stat(cfg_p).st_mode & 0o777)
        res("config file private (0600)", perms == "0o600", perms)
    res("hunter and runner present", os.path.exists(os.path.join(TOOLS, "hunter", "goldilocks_hunt.py"))
        and os.path.exists(os.path.join(TOOLS, "runner", "bootrun.sh")), TOOLS)
    missing_tools = [t for t in ("bash", "python3", "ssh", "scp") if not shutil.which(t)]
    res("controller tools on PATH", not missing_tools,
        "bash, python3, ssh and scp present" if not missing_tools
        else "missing: %s (bootrun.sh runs on this machine and needs them)" % ", ".join(missing_tools))
    if eff["runner_host"] == "local":
        d = abs_log_dir(eff)
        res("log dir readable", os.access(d, os.R_OK) if os.path.isdir(d) else None,
            d if os.path.isdir(d) else d + " (missing: created on the first run)")
    else:
        rc = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", eff["runner_host"],
                             "test -r %s" % shell_q(eff["log_dir"])], stdin=subprocess.DEVNULL, capture_output=True).returncode
        res("runner host log dir readable", rc == 0, "%s:%s" % (eff["runner_host"], eff["log_dir"]))
    addr = eff["bench_addr"] or eff["bench_host"]
    if addr and shutil.which("ping"):
        rc = subprocess.run(["ping", "-c1", "-W2", addr], capture_output=True).returncode
        mac_hint = ""
        if rc != 0:
            mac = (eff.get("bench_mac") or eff.get("wol_mac") or "").strip().lower()
            if mac:
                cands = [ip for ip in discover_bench_ip_by_mac(mac) if ip != addr]
                if cands:
                    mac_hint = "; MAC %s seen at %s (run `./cimp --profile %s config --find-bench` to verify host key & update)" % (
                        mac, ", ".join(cands), profile)
        res("bench answers ping", True if rc == 0 else None,   # off, or ping filtered: ssh below is the real check
            addr + ("" if rc == 0 else " (no answer: the bench is off or ping does not reach it; bootrun checks the "
                                        "boot id across every power cycle" + mac_hint + ")"))
    else:
        res("bench answers ping", None, "no address or no ping")
    if not eff["bench_host"]:
        res("ssh to the bench", None, "no bench_host")
        return fails
    if gen is None:
        res("ssh to the bench", None, "skipped (special CIMP_CONFIG=%s)" % cfg_p)
        return fails
    env = dict(os.environ, PATH=gen["bin"] + os.pathsep + os.environ.get("PATH", ""))
    if eff.get("ssh_auth") == "password":
        pw = ssh_password(profile)
        if pw:
            env["SSHPASS"] = pw
        else:
            env.pop("SSHPASS", None)
    else:
        env.pop("SSHPASS", None)
    batch = [] if env.get("SSHPASS") else ["-o", "BatchMode=yes"]
    bdf_cfg = ""
    if eff["card"] and eff["card"] in cards:
        bdf_cfg = cards[eff["card"]].get("bdf", "")
    elif len(cards) == 1:
        bdf_cfg = next(iter(cards.values())).get("bdf", "")
    hp_probe = (
        "BDF=%s; [ -n \"$BDF\" ] || BDF=$({ lspci -Dn -d 10de:20c2 2>/dev/null; lspci -Dn -d 10de:20b5 2>/dev/null; } | awk 'NR==1{print $1}'); "
        "if [ -n \"$BDF\" ] && [ -e \"/sys/bus/pci/devices/$BDF\" ]; then "
        "CRP=$(basename \"$(dirname \"$(readlink -f \"/sys/bus/pci/devices/$BDF\")\")\"); "
        "if command -v lspci >/dev/null 2>&1; then "
        "lspci -s \"$CRP\" -vv 2>/dev/null | grep -q 'HotPlug+' && echo \"hotplug:$CRP\" || echo \"nohotplug:$CRP\"; "
        "else echo \"hotplug_unknown:$CRP\"; fi; "
        "else echo 'hotplug_nocard:-'; fi" % shell_q(bdf_cfg)
    )
    node_probe = (
        "NV=$(command -v node >/dev/null 2>&1 && node -v 2>/dev/null | head -n1 | tr -d '[:space:]' || true); "
        "if [ -n \"$NV\" ]; then echo \"node:$NV\"; else echo nonode; fi"
    )
    gpu_probe = (
        "GU=0; for GP in /sys/bus/pci/devices/*; do "
        "[ -e \"$GP\" ] || continue; "
        "if [ ! -r \"$GP/vendor\" ] || [ ! -r \"$GP/device\" ]; then GU=$((GU+1)); continue; fi; "
        "GV=$(cat \"$GP/vendor\" 2>/dev/null) || { GU=$((GU+1)); continue; }; "
        "GD=$(cat \"$GP/device\" 2>/dev/null) || { GU=$((GU+1)); continue; }; "
        "case \"$GV:$GD\" in "
        "0x10de:0x2082|0x10de:0x20c2|0x10de:0x20f1|0x10de:0x20b5|0x10de:0x20f5) echo \"gpu:$(basename \"$GP\"):$GD\" ;; "
        "esac; done; [ \"$GU\" -gt 0 ] && echo \"gpu_unreadable:$GU\" || true"
    )
    probe = ("echo up; test -e %s && echo pico || echo nopico; test -x %s && echo py || echo nopy; "
             "test -d %s && echo dir || echo nodir; %s; %s; %s; %s"
             % (shell_q(eff["pico_port"]), shell_q(eff["bench_py"]), shell_q(eff["bench_dir"]), driver_probe(),
                node_probe, hp_probe, gpu_probe))
    try:
        p = subprocess.run(["ssh"] + batch + ["cimp-bench", probe], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=40)
        out = p.stdout.split()
    except subprocess.TimeoutExpired:
        out, p = [], None
    err = ((p.stderr.strip().splitlines() or [""])[-1][:80] if p else "timeout") if "up" not in out else ""
    if "Host key verification failed" in err:
        err += " (verify host fingerprint on bench console with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, then run `ssh -F %s -o StrictHostKeyChecking=ask cimp-bench true`)" % gen["ssh_config"]
    res("ssh to the bench", "up" in out, "%s@%s:%d (%s)" % (eff["bench_user"], eff["bench_host"], eff["bench_port"],
                                                          eff["ssh_auth"]) + ("  " + err if err else ""))
    if "up" in out:
        from cimp_10g_ui import classify_detected_cards, parse_probe_gpu_tokens
        det_gpus = parse_probe_gpu_tokens(out)
        det_cls = classify_detected_cards(det_gpus) if det_gpus else None
        if det_cls is not None:
            res("GA100 GPU detected on bench", True, det_cls["summary"])
        gpu_unreadable = any(t.startswith("gpu_unreadable:") and t != "gpu_unreadable:0" for t in out)
        if gpu_unreadable:
            res("PCI sysfs scan completeness", None, "some /sys/bus/pci/devices entries were unreadable; keeping Pico check active (fail-safe)")
        if det_cls is not None and det_cls["mode"] == "10g" and not gpu_unreadable and "pico" not in out:
            res("Pico port present on the bench", None, "not required for 10 GB CMP 170HX (0x2082/0x20F1 software RIR)")
        else:
            res("Pico port present on the bench", "pico" in out, eff["pico_port"] + " (existence only; the port is not opened)")
        if "py" in out:
            res("bench python present", True, eff["bench_py"])
        elif det_cls is not None and det_cls["mode"] == "10g":
            res(
                "bench python present",
                False,
                "%s not found on 10 GB bench (fix: `cimp config --set bench_py=/usr/bin/python3` or run `cimp pico setup-host`)"
                % eff["bench_py"],
            )
        else:
            res("bench python present", False, "%s not found on the bench (fix: `cimp pico setup-host` makes it)" % eff["bench_py"])
        node_tok = next((x for x in out if x == "nonode" or x.startswith("node:")), None)
        if node_tok is None:
            res("bench node present", None, "not reported")
        elif node_tok == "nonode":
            res("bench node present", False, "node not found on bench (needed for arm-check and burn planner cross-check)")
        else:
            res("bench node present", True, node_tok.split(":", 1)[1])
        res("bench dir present", ("dir" in out) or None, eff["bench_dir"] + ("" if "dir" in out else " (created on the first run)"))
        drv_ok, drv_detail = driver_probe_verdict(out)
        res("no nvidia/nouveau driver on bench", drv_ok, drv_detail)
        id_read = _read_bench_identity(eff, env, batch)     # one read-only probe for every identity line
        if (eff.get("bench_mac") or eff.get("wol_mac") or "").strip():
            ok_bm, bm_detail = _check_configured_mac_live(profile, eff, env, batch, r=id_read)
            res("bench_mac is a live NIC of the bench", ok_bm, bm_detail)
        hp_tok = next((x for x in out if x.startswith(("hotplug:", "nohotplug:", "hotplug_unknown:", "hotplug_nocard:"))), None)
        if hp_tok is None:
            res("PCIe root port hotplug", None, "not reported")
        elif hp_tok.startswith("hotplug:"):
            rp = hp_tok.split(":", 1)[1]
            if eff["mask_pciehp"]:
                res("PCIe root port hotplug", True, "%s has HotPlug+ (mask_pciehp=1 enabled)" % rp)
            else:
                res("PCIe root port hotplug", False,
                    "%s has HotPlug+ and mask_pciehp=0: pciehp can tear down the card on link loss; "
                    "run `./cimp --profile %s config --set mask_pciehp=1`" % (rp, profile))
        elif hp_tok.startswith("nohotplug:"):
            res("PCIe root port hotplug", True, "%s (no HotPlug+)" % hp_tok.split(":", 1)[1])
        elif hp_tok.startswith("hotplug_unknown:"):
            res("PCIe root port hotplug", None, "%s (lspci not available)" % hp_tok.split(":", 1)[1])
        else:
            res("PCIe root port hotplug", None, "no 10de:20c2 card found on bus")
        usb_warn = _usb_only_identity_note(eff, env, batch, r=id_read)
        if usb_warn:
            res("bench identity NICs", None, usb_warn)   # informational: never fails the check
        perm_nics = list((id_read or {}).get("permaddr_nics") or ())
        if perm_nics:
            res("bench NICs read via permaddr", True,
                "%s (permanent hardware MAC used for OS-set/cloned NIC)" % ", ".join(perm_nics))
        id_ok, id_detail = _identity_preflight(eff, env, batch, r=id_read)
        if id_ok is True and (id_read or {}).get("wire_macs"):
            try:
                if HERE not in sys.path:
                    sys.path.insert(0, HERE)
                import cimp_plan as _cp_w  # noqa: E402
                _cp_w.cache_profile_wire_macs(sys.modules[__name__], profile, id_read["wire_macs"])
            except Exception:
                pass
        res("bench identity matches profile", id_ok, id_detail)
    return fails


def driver_probe(modules_path="/proc/modules"):
    """Bench shell snippet: the same test as the burn gate (read /proc/modules, refuse nvidia AND nouveau).
    Prints nonvidia only when the module list was read and neither driver is in it; modunknown when it cannot read."""
    return ("if MODS=$(cat %s 2>/dev/null) && [ -n \"$MODS\" ]; then DRV=; "
            "echo \"$MODS\" | grep -q '^nvidia ' && DRV=nvidia; "
            "echo \"$MODS\" | grep -q '^nouveau ' && DRV=\"$DRV nouveau\"; "
            "echo ${DRV:-nonvidia}; else echo modunknown; fi" % shell_q(modules_path))


def driver_probe_verdict(tokens):
    """(ok, detail) for the driver preflight. Fails closed: PASS only on an explicit nonvidia and no driver token."""
    bad = [t for t in ("nvidia", "nouveau") if t in tokens]
    if bad:
        return False, "%s loaded (/proc/modules); a glitched card must never meet the driver" % " + ".join(bad)
    if "modunknown" in tokens:
        return False, "unknown: could not read /proc/modules on the bench; treat as NOT safe"
    if "nonvidia" in tokens:
        return True, "/proc/modules lists neither nvidia nor nouveau"
    return False, "unknown: driver check not reported; treat as NOT safe"


def _identity_preflight(eff, env, batch, r=None):
    """Read-only config --test identity line: (True/False/None, detail). Live NIC MACs vs bench_mac/wol_mac,
    and the <bench_dir>/bench_id anchor vs bench_id. None (SKIP) when the bench could not be read."""
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_plan as cp  # noqa: E402
        if r is None:
            r = cp.read_remote_bench_identity(env, batch, eff, timeout=12)
        ident = cp._identity_from_dict(eff)
    except (SystemExit, Exception) as e:
        return None, "not read (%s)" % (str(e)[:60] or type(e).__name__)
    if not r.get("ok_ssh"):
        return None, "not read (%s)" % (str(r.get("err") or "unreachable")[:60])
    want = set(ident.get("mac_set") or ())
    local_id = ident.get("bench_id") or ""
    live = set(r.get("live_macs") or ()) | set(r.get("usb_macs") or ())
    live_s = ",".join(sorted(live)) or "none"
    if r.get("err") and not live:
        return None, "not read (%s); bench commands verify it and refuse on a mismatch" % str(r["err"])[:60]
    if r.get("err"):
        return False, "invalid anchor %s/bench_id (%s)" % (eff.get("bench_dir"), str(r["err"])[:60])
    if not want and not local_id:
        return None, ("nothing to compare: no bench_mac/wol_mac or bench_id set (bench commands refuse); "
                      "live NIC MAC(s): %s" % live_s)
    parts, ok = [], True
    if want:
        if want & live:
            parts.append("configured MAC(s) %s match live NIC MAC(s) %s" % (",".join(sorted(want)), live_s))
        else:
            ok = False
            parts.append("configured MAC(s) %s do NOT match live NIC MAC(s) %s: fix bench_mac/wol_mac"
                         % (",".join(sorted(want)), live_s))
    remote_id = r.get("bench_id") or ""
    if local_id or remote_id or eff.get("bench_id_anchored"):
        if not remote_id:
            ok = False
            parts.append("anchor %s/bench_id missing (profile expects %r)" % (eff.get("bench_dir"), local_id or "anchored"))
        elif local_id != remote_id:
            ok = False
            parts.append("anchor bench_id %r != profile bench_id %r" % (remote_id, local_id or ""))
        else:
            am_ok, why = cp._anchor_macs_match_live(set(r.get("anchor_macs") or ()), set(r.get("live_macs") or ()))
            if am_ok:
                parts.append("anchor %r present and bound to live NICs" % remote_id)
            else:
                ok = False
                parts.append("anchor %r: %s" % (remote_id, why))
    return ok, "; ".join(parts)


def _read_bench_identity(eff, env, batch):
    """Read-only remote identity probe; a failed probe comes back as {'ok_ssh': False, 'err': ...}."""
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_plan as cp  # noqa: E402
        return cp.read_remote_bench_identity(env, batch, eff, timeout=12)
    except (SystemExit, Exception) as e:
        return {"ok_ssh": False, "err": str(e)[:60] or type(e).__name__}


def _usb_only_identity_note(eff, env, batch, r=None):
    """Read-only identity probe for preflight: the USB-only identity warning, or '' (also on any probe failure)."""
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_plan as cp  # noqa: E402
        if r is None:
            r = cp.read_remote_bench_identity(env, batch, eff, timeout=12)
        live = set(r.get("live_macs") or ())
        if r.get("ok_ssh") and live and live <= set(r.get("usb_macs") or ()):
            return cp.usb_only_identity_warning(sorted(live))
    except (SystemExit, Exception):
        pass
    return ""


_IDENTITY_CONFIG_KEYS = frozenset(("bench_id", "bench_mac", "wol_mac", "bench_id_anchored"))


def _check_configured_mac_live(profile, eff, env, batch, r=None):
    """Read-only: is the configured bench_mac/wol_mac among the bench's live NICs? (ok: True/False/None, detail)."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    want = set(cp._identity_from_dict(eff).get("mac_set") or ())
    if not want:
        return None, "no bench_mac/wol_mac set"
    id_res = r
    if id_res is None:
        try:
            id_res = cp.read_remote_bench_identity(env, list(batch or []), eff, timeout=15)
        except (OSError, subprocess.SubprocessError) as e:
            return None, "could not read the bench NICs (%s)" % type(e).__name__
    phys = set(id_res.get("live_macs") or ())
    usb = set(id_res.get("usb_macs") or ())
    if not id_res.get("ok_ssh") or not (phys | usb):
        return None, "could not read the bench NICs (%s)" % (id_res.get("err") or "no NIC list")
    if want & (phys | usb):
        return True, ",".join(sorted(want & (phys | usb)))
    nonusb = sorted(m for m in phys - usb if not (int(m.split(":")[0], 16) & 0x02))
    pick = nonusb or sorted(phys | usb)
    return False, (
        "%s is not a NIC of this bench; live physical NIC(s): %s%s; fix it with `./cimp --profile %s config "
        "--set bench_mac=<one of the physical NICs above>`"
        % (",".join(sorted(want)), ",".join(pick), ("; USB: %s" % ",".join(sorted(usb))) if usb else "", profile)
    )


def _flush_tty_stdin():
    try:
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except (termios.error, OSError, ValueError, io.UnsupportedOperation):
        pass


def _resolve_profile_dict(prof_dict, profile="default", skip_invalid_macs=False):
    """Build effective (eff, cards) in memory from an unsaved profile dict + env overrides.

    An invalid stored setting fails closed with the config fix text (never a traceback). skip_invalid_macs treats an
    invalid stored MAC setting as unset: only for the identity-edit lock probe of `config --set/--unset`, so the owner
    can repair a stored locally administered or multicast MAC (which never identifies a bench anyway)."""
    prof_copy = dict(prof_dict or {})
    cards = prof_copy.pop("cards", {}) or {}
    eff = {}
    for k in DEFAULTS:
        eff[k] = DEFAULTS[k]
        if k in prof_copy:
            try:
                eff[k] = convert(k, prof_copy[k])
            except ValueError as e:
                if skip_invalid_macs and KIND.get(k) == "mac":
                    continue
                raise SystemExit(
                    "cimp: profile %r setting %s is invalid (%s); fix it with `./cimp --profile %s config --set %s=...` "
                    "or remove it with `--unset %s`" % (profile, k, e, profile, k, k)
                )
    for k, v in env_overrides().items():
        eff[k] = v
    return eff, cards


def _write_remote_bench_id_file(benv, batch, bench_dir, anchor_text):
    remote_p = os.path.join(bench_dir, "bench_id")
    remote_tmp = remote_p + ".tmp.$$"
    cmd = (
        "set -e; D=%s; P=%s; T=%s; LINE=%s; "
        "umask 022; mkdir -p \"$D\"; "
        "if [ -d \"$P\" ]; then echo \"$P is a directory; remove it on the bench by hand and rerun\" >&2; exit 3; fi; "
        "printf '%%s\\n' \"$LINE\" > \"$T\"; chmod 644 \"$T\"; mv -fT \"$T\" \"$P\""
        % (shell_q(bench_dir), shell_q(remote_p), shell_q(remote_tmp), shell_q(anchor_text))
    )
    try:
        p = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=8"] + list(batch or []) + ["cimp-bench", cmd],
            env=benv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
        )
    except subprocess.TimeoutExpired:
        return False, "SSH timed out while writing %s" % remote_p
    except OSError as e:
        return False, "SSH error: %s" % (e.strerror or type(e).__name__)
    if p.returncode != 0:
        lines = (p.stderr or p.stdout or "").strip().splitlines()
        short = lines[-1][:160] if lines else ("rc=%d" % p.returncode)
        return False, "ssh write failed (rc=%d): %s" % (p.returncode, short)
    return True, remote_p


def _read_back_bench_id_anchor(cp, benv, batch, eff, bid, write_macs, opt):
    """Re-read <bench_dir>/bench_id after a write; raise SystemExit (nothing journaled or saved) unless it matches."""
    rb = cp.read_remote_bench_identity(benv, batch, eff, timeout=15)
    remote_p = os.path.join((eff.get("bench_dir") or "/opt/vfi").strip(), "bench_id")
    if not rb["ok_ssh"]:
        why = "ssh failed (%s)" % (rb["err"] or "unreachable")
    elif rb["err"]:
        why = rb["err"]
    elif rb["bench_id"] != bid or sorted(rb["anchor_macs"]) != sorted(write_macs):
        why = "read back %r [%s]" % (rb["bench_id"], ",".join(rb["anchor_macs"]))
    else:
        return
    raise SystemExit(
        "REFUSED: %s did not read back as written (expected %r [%s]; %s); nothing was journaled or saved. "
        "Make %s a regular file on the bench (remove a directory or stray link there by hand), then rerun "
        "`./cimp %s`" % (remote_p, bid, ",".join(write_macs), why, remote_p, opt)
    )


def cmd_init_bench_id(prof_name, eff, cards, *, pending_data=None, pending_prof=None, save_pending=False):
    """Initialize or bind machine-bound <bench_dir>/bench_id (mode 0644) over SSH and anchor bench_id in the profile."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit(
            "REFUSED: cimp config --init-bench-id requires an interactive terminal (TTY)"
        )
    if not (eff.get("bench_host") or "").strip():
        raise SystemExit("cimp config --init-bench-id: set bench_host first")
    bench_dir = (eff.get("bench_dir") or "/opt/vfi").strip()
    if not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", bench_dir):
        raise SystemExit("cimp config --init-bench-id: unsafe bench_dir %r" % bench_dir)
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    self_mod = sys.modules[__name__]

    def _refuse_if_owed(bs_obj, label_ctx):
        armed = (bs_obj.get("armed_boot_id") or "").strip()
        if armed == "__corrupt__":
            raise SystemExit(cp._format_corrupt_refusal(bs_obj.get("_corrupt_paths")))
        if armed == "__unsupported_format__":
            raise SystemExit(cp._format_unsupported_format_refusal(
                bs_obj.get("unsupported_format"), bs_obj.get("_unsupported_paths"),
            ))
        if armed == "__conflict__":
            raise SystemExit(cp._format_conflict_refusal(bs_obj.get("conflict") or "conflicting bench profiles", prof_name))
        if armed:
            raise SystemExit(
                "REFUSED: %s is armed (boot %s); cold-cycle before running --init-bench-id "
                "(or use `./cimp --profile %s config --reanchor-bench-id` to recover a missing/garbled anchor without clearing state)"
                % (label_ctx, armed[:12], prof_name)
            )
        if cp._extract_vr_list(bs_obj) or cp._extract_susp_list(bs_obj) or cp._extract_replan_list(bs_obj):
            raise SystemExit(
                "REFUSED: %s has unresolved verify_required/suspect/replan_required state; "
                "resolve it before running --init-bench-id "
                "(or use `./cimp --profile %s config --reanchor-bench-id` to recover a missing/garbled anchor)"
                % (label_ctx, prof_name)
            )

    try:
        lock_ctx = cp.bench_locked(self_mod, prof_name, cfg=eff, non_blocking=True)
        lock_ctx.__enter__()
    except cp.BenchIdentityConflictError as e:
        raise SystemExit(str(e))
    try:
        ok_unid, unid_msg = cp.check_unidentified_owed_records(self_mod, profile=prof_name)
        if not ok_unid:
            raise SystemExit(unid_msg)
        ok_ext, ext_msg = cp.check_no_extended_state(self_mod, prof_name, cfg=eff)
        if not ok_ext:
            raise SystemExit(ext_msg)
        _refuse_if_owed(cp.load_burnstate(self_mod, prof_name, cfg=eff), "profile %r" % prof_name)

        _gen, benv, batch = bench_env(prof_name, eff, cards)
        id_res = cp.read_remote_bench_identity(benv, batch, eff, timeout=15)
        if not id_res["ok_ssh"]:
            raise SystemExit("cimp config --init-bench-id: ssh failed: %s" % (id_res["err"] or "unreachable"))
        if id_res["err"]:
            raise SystemExit(
                "cimp config --init-bench-id: invalid remote bench_id (%s); "
                "use `./cimp --profile %s config --reanchor-bench-id` to rewrite a garbled anchor"
                % (id_res["err"], prof_name)
            )

        live_macs = list(id_res["live_macs"])
        live_set = set(live_macs)
        if not live_set:
            raise SystemExit(
                "REFUSED: bench reported no physical NIC MACs; cannot initialize an ID-only bench_id anchor"
            )
        present_set = live_set | set(id_res.get("usb_macs") or ())
        remote_id = id_res["bench_id"]
        anchor_macs = list(id_res["anchor_macs"])

        local_ident = cp._identity_from_dict(eff)
        local_id = local_ident.get("bench_id") or ""
        local_macs = set(local_ident.get("mac_set") or ())

        if (id_res["anchor_present"] or remote_id) and not anchor_macs:
            raise SystemExit(
                "REFUSED: remote %s/bench_id (%r) is ID-only (no bound physical NIC MACs); "
                "run `./cimp --profile %s config --reanchor-bench-id` to bind it to this bench's physical NICs"
                % (bench_dir, remote_id or "invalid", prof_name)
            )
        usb_live = set(id_res.get("usb_macs") or ())
        if anchor_macs:
            fitted_a = cp.fitted_anchor_macs(live_set, usb_live, anchor_macs)
            ok_am, why_am = cp._anchor_macs_match_live(set(anchor_macs), fitted_a)
            if not ok_am:
                raise SystemExit(
                    "REFUSED: remote %s/bench_id (%r) failed physical NIC check: %s; %s"
                    % (bench_dir, remote_id, why_am,
                       cp.anchor_identity_hint(prof_name, anchor_macs, fitted_a, bench_dir, remote_id))
                )
            if (set(anchor_macs) - live_set) & usb_live:
                raise SystemExit(
                    "REFUSED: remote %s/bench_id (%r) is bound to USB NIC(s) %s, still plugged in, while non-USB NIC(s) "
                    "%s are now fitted; moving the anchor off a NIC is a NIC replacement: run `./cimp --profile %s "
                    "config --reanchor-bench-id` (typed REPLACE NICS %s) with the USB adapter still plugged in"
                    % (bench_dir, remote_id, ",".join(sorted(set(anchor_macs) & usb_live)), ",".join(live_macs),
                       prof_name, prof_name)
                )
        if local_macs and not (present_set & local_macs):
            raise SystemExit(
                "REFUSED: live bench physical NIC MAC(s) (%s) conflict with profile %r MAC(s) (%s)"
                % (",".join(sorted(present_set)), prof_name, ",".join(sorted(local_macs)))
            )
        one_detail, one_profs = cp.one_profile_per_bench_conflict(
            self_mod, prof_name, eff, present_set, remote_id=remote_id,
        )
        if one_detail:
            raise SystemExit(str(cp.BenchIdentityConflictError(one_detail, profiles=one_profs, profile=prof_name)))
        if id_res.get("usb_macs") and live_set <= set(id_res.get("usb_macs") or ()):
            print(cp.usb_only_identity_warning(sorted(live_set)))
        if anchor_macs and local_macs and not (set(anchor_macs) & local_macs):
            raise SystemExit(
                "REFUSED: remote %s/bench_id (%r) MAC(s) (%s) conflict with profile %r MAC(s) (%s)"
                % (bench_dir, remote_id, ",".join(anchor_macs), prof_name, ",".join(sorted(local_macs)))
            )

        if remote_id:
            if local_id and local_id != remote_id:
                raise SystemExit(
                    "REFUSED: profile %r already has bench_id %r, which differs from remote anchor %r (%s/bench_id)"
                    % (prof_name, local_id, remote_id, bench_dir)
                )
            bid = remote_id
        else:
            bid = local_id or ("bench-" + uuid.uuid4().hex[:16])

        try:
            bid = convert("bench_id", bid)
        except ValueError as e:
            raise SystemExit("cimp config --init-bench-id: invalid bench_id: %s" % e)
        if not bid:
            raise SystemExit("cimp config --init-bench-id: empty bench_id")

        cache = cp.load_anchor_cache(self_mod, prof_name)
        if cache.get("_corrupt"):
            raise SystemExit("REFUSED: anchor-cache.json is corrupt (%s); inspect before continuing" % cache["_corrupt"])
        ok_cl, why_cl = cp._check_anchor_cache_clone(cache, bid, live_set, usb_live)
        if not ok_cl:
            raise SystemExit("%s; %s" % (why_cl, cp._nic_replacement_hint(prof_name)))

        for other_name, other_cfg in sorted(cp._load_config_profiles(self_mod).items()):
            if other_name == prof_name or not isinstance(other_cfg, dict):
                continue
            oi = cp._identity_from_dict(other_cfg)
            o_macs = set(oi.get("mac_set") or ())
            o_rec = (cache.get("profiles") or {}).get(other_name)
            o_cached = (
                set(cp._canon_mac_list(o_rec.get("live_macs") or o_rec.get("nic_macs")))
                if isinstance(o_rec, dict) else set()
            )
            if oi.get("bench_id") == bid:
                if o_macs and not (o_macs & live_set):
                    raise SystemExit(
                        "REFUSED: bench_id %r is already bound to profile %r with disjoint MAC(s) %s"
                        % (bid, other_name, ",".join(sorted(o_macs)))
                    )
                if not o_macs and (not o_cached or not (o_cached & live_set)):
                    raise SystemExit(
                        "REFUSED: bench_id %r is already assigned to profile %r with no matching physical NIC MACs; "
                        "set bench_mac on profile %r or choose a distinct bench_id"
                        % (bid, other_name, other_name)
                    )
            o_any_macs = o_macs | o_cached
            if o_any_macs and (o_any_macs & live_set) and local_macs and o_macs and not (local_macs & o_macs):
                raise SystemExit(
                    "REFUSED: profile %r (MACs %s) and profile %r (MACs %s) target different NICs of the same physical bench (%s); %s"
                    % (prof_name, ",".join(sorted(local_macs)), other_name, ",".join(sorted(o_macs)), ",".join(live_macs),
                       cp.split_nic_exit(prof_name, other_name, local_macs))
                )

        cand_eff = dict(eff, bench_id=bid, live_macs=live_macs)
        ok_ext2, ext_msg2 = cp.check_no_extended_state(self_mod, prof_name, cfg=cand_eff, live_macs=live_macs)
        if not ok_ext2:
            raise SystemExit(ext_msg2)
        _refuse_if_owed(
            cp.load_burnstate(self_mod, prof_name, cfg=cand_eff, live_macs=live_macs),
            "bench_id %r" % bid,
        )

        remote_p = os.path.join(bench_dir, "bench_id")
        write_macs = sorted(live_set)
        anchor_text = "%s %s" % (bid, ",".join(write_macs))
        need_write = (not remote_id) or (set(anchor_macs) != live_set)

        print("Initializing bench_id anchor for profile %r on %s:" % (prof_name, eff["bench_host"]))
        print("  bench_id:      %s" % bid)
        print("  physical NICs: %s" % ",".join(write_macs))
        print("  remote path:   %s" % remote_p)
        _flush_tty_stdin()
        try:
            ans = input("Type INIT BENCH %s to confirm: " % bid)
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans != ("INIT BENCH %s" % bid):
            raise SystemExit("REFUSED: bench_id initialization cancelled (must type exact 'INIT BENCH %s')" % bid)

        if need_write:
            ok_w, w_detail = _write_remote_bench_id_file(benv, batch, bench_dir, anchor_text)
            if not ok_w:
                raise SystemExit("cimp config --init-bench-id: %s" % w_detail)
            _read_back_bench_id_anchor(cp, benv, batch, eff, bid, write_macs, "--profile %s config --init-bench-id" % prof_name)

        cp.append_burnstate_journal(
            self_mod, prof_name,
            {
                "event": "init_bench_id",
                "bench_id": bid,
                "live_macs": write_macs,
                "anchor_path": remote_p,
                "wrote_remote": bool(need_write),
                "source": "cli",
            },
        )

        if config_path() != os.devnull:
            data = (
                dict(pending_data)
                if (save_pending and isinstance(pending_data, dict))
                else (load_file() or {"version": VERSION, "default_profile": prof_name, "profiles": {}})
            )
            prof = (
                dict(pending_prof)
                if (save_pending and isinstance(pending_prof, dict))
                else dict(data["profiles"].get(prof_name, {}))
            )
            prof["bench_id"] = bid
            prof["bench_id_anchored"] = 1
            data["profiles"][prof_name] = prof
            data.setdefault("default_profile", prof_name)
            data["version"] = VERSION
            saved_p = save_file(data)
            if save_pending:
                print("saved profile %s to %s (mode 0600)" % (prof_name, saved_p))
        cp.record_anchor_cache(
            self_mod, prof_name, bid,
            live_macs=write_macs, anchor_macs=write_macs, mac_set=sorted(local_macs),
        )
        print("bench_id: %s [%s] (%s on %s)" % (bid, ",".join(write_macs), remote_p, eff["bench_host"]))
        return 0
    finally:
        lock_ctx.__exit__(None, None, None)


def cmd_reanchor_bench_id(prof_name, eff, cards, *, pending_data=None, pending_prof=None, save_pending=False):
    """Owner-typed recovery: rewrite a missing, garbled, or ID-only <bench_dir>/bench_id without clearing burnstate."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit(
            "REFUSED: cimp config --reanchor-bench-id requires an interactive terminal (TTY)"
        )
    if not (eff.get("bench_host") or "").strip():
        raise SystemExit("cimp config --reanchor-bench-id: set bench_host first")
    bench_dir = (eff.get("bench_dir") or "/opt/vfi").strip()
    if not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", bench_dir):
        raise SystemExit("cimp config --reanchor-bench-id: unsafe bench_dir %r" % bench_dir)
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    self_mod = sys.modules[__name__]

    try:
        lock_ctx = cp.bench_locked(self_mod, prof_name, cfg=eff, non_blocking=True)
        lock_ctx.__enter__()
    except cp.BenchIdentityConflictError as e:
        raise SystemExit(str(e))
    try:
        cache = cp.load_anchor_cache(self_mod, prof_name)
        if cache.get("_corrupt"):
            raise SystemExit("REFUSED: anchor-cache.json is corrupt (%s); inspect before continuing" % cache["_corrupt"])

        local_ident = cp._identity_from_dict(eff)
        local_id = local_ident.get("bench_id") or ""
        local_macs = set(local_ident.get("mac_set") or ())
        cached_live = set(cp._cached_live_macs_for_profile(self_mod, prof_name, local_ident))
        if not local_macs and not cached_live:
            raise SystemExit(
                "REFUSED: profile %r has no configured bench_mac/wol_mac and no cached physical NICs; "
                "set `./cimp --profile %s config --set bench_mac=<mac>` first so re-anchor can verify physical identity"
                % (prof_name, prof_name)
            )

        _gen, benv, batch = bench_env(prof_name, eff, cards)
        id_res = cp.read_remote_bench_identity(benv, batch, eff, timeout=15)
        if not id_res["ok_ssh"]:
            raise SystemExit("cimp config --reanchor-bench-id: ssh failed: %s" % (id_res["err"] or "unreachable"))

        live_macs = list(id_res["live_macs"])
        live_set = set(live_macs)
        if not live_set:
            raise SystemExit(
                "REFUSED: bench reported no physical NIC MACs; cannot re-anchor without physical NIC verification"
            )
        anc_live = set(id_res.get("anchor_macs") or ()) & live_set
        if (local_macs and not (local_macs & (live_set | set(id_res.get("usb_macs") or ()))) and anc_live
                and not id_res["err"] and (not local_id or id_res["bench_id"] == local_id)):
            # Name an ORIGINAL NIC the anchor is bound to: a new NIC alone shares nothing with the anchor and is refused
            # as a disjoint bench, so the owner first re-anchors through the original, then moves to the new NIC.
            raise SystemExit(
                "REFUSED: profile %r configured MAC(s) (%s) are no longer fitted, but the bench anchor %r still matches "
                "live NIC(s) %s: if you replaced the configured NIC, point the profile at an original NIC that is still "
                "fitted (one the anchor is bound to) with `./cimp --profile %s config --set bench_mac=%s` and rerun "
                "--reanchor-bench-id (type REPLACE NICS); only after that set bench_mac to a new NIC, if you want it "
                "to be the one the profile names (a new NIC alone is refused as a different bench)"
                % (prof_name, ",".join(sorted(local_macs)), id_res["bench_id"], ",".join(sorted(anc_live)), prof_name,
                   sorted(anc_live)[0])
            )
        if local_macs and not (local_macs & (live_set | set(id_res.get("usb_macs") or ()))):
            raise SystemExit(
                "REFUSED: live bench physical NIC MAC(s) (%s) do not match profile %r MAC(s) (%s); "
                "refusing to re-anchor a different physical bench (if every NIC of this same bench was replaced, refit one "
                "original NIC beside the new ones, rerun --reanchor-bench-id, set bench_mac to a new NIC, "
                "then remove the original NIC)"
                % (",".join(live_macs), prof_name, ",".join(sorted(local_macs)))
            )
        usb_live = set(id_res.get("usb_macs") or ())
        if cached_live and not (cached_live & cp.fitted_anchor_macs(live_set, usb_live, cached_live)):
            raise SystemExit(
                "REFUSED: live bench physical NIC MAC(s) (%s) do not match cached physical NICs (%s) for profile %r; "
                "refusing to re-anchor a different physical bench (if every NIC of this same bench was replaced, refit one "
                "original NIC beside the new ones, rerun --reanchor-bench-id, set bench_mac to a new NIC, "
                "then remove the original NIC)"
                % (",".join(live_macs), ",".join(sorted(cached_live)), prof_name)
            )

        remote_id = id_res["bench_id"]
        anchor_macs = list(id_res["anchor_macs"])
        # NIC replacement: a recorded NIC set that still shares a NIC with the live set but diverges from it.
        replaced_from: set[str] = set()
        if remote_id and anchor_macs and not id_res["err"]:
            # A recorded USB NIC still plugged in counts as fitted; moving the anchor off it is a NIC replacement.
            fitted_a = cp.fitted_anchor_macs(live_set, usb_live, anchor_macs)
            ok_am, why_am = cp._anchor_macs_match_live(set(anchor_macs), fitted_a)
            if not ok_am and not (set(anchor_macs) & fitted_a):
                raise SystemExit(
                    "REFUSED: remote %s/bench_id (%r) is bound to another bench's NICs (%s); "
                    "refusing to overwrite a cloned anchor (%s); %s"
                    % (bench_dir, remote_id, ",".join(anchor_macs), why_am,
                       cp._clone_anchor_hint(prof_name, bench_dir, remote_id))
                )
            if not ok_am or ((set(anchor_macs) - live_set) & usb_live):
                replaced_from |= set(anchor_macs)
            if local_id and remote_id != local_id:
                raise SystemExit(
                    "REFUSED: remote %s/bench_id already holds valid anchor %r (profile %r expects %r)"
                    % (bench_dir, remote_id, prof_name, local_id)
                )

        prior_ids = cp._anchor_cache_prior_ids(cache, prof_name, live_set, local_macs)
        if local_id:
            bid = local_id
        elif len(prior_ids) == 1:
            bid = prior_ids[0]
        elif remote_id and not id_res["err"]:
            bid = remote_id
        else:
            bid = "bench-" + uuid.uuid4().hex[:16]
        try:
            bid = convert("bench_id", bid)
        except ValueError as e:
            raise SystemExit("cimp config --reanchor-bench-id: invalid bench_id: %s" % e)
        if not bid:
            raise SystemExit("cimp config --reanchor-bench-id: empty bench_id")

        ok_cl, why_cl = cp._check_anchor_cache_clone(cache, bid, live_set, usb_live)
        seen = cp._anchor_cache_seen_sets(cache, bid)
        if not ok_cl:
            if not all(prev & cp.fitted_anchor_macs(live_set, usb_live, prev) for prev in seen):
                raise SystemExit(
                    "%s. A bench whose every NIC was replaced cannot be told from a clone: refit one original NIC "
                    "beside the new one, rerun --reanchor-bench-id, set bench_mac to a new NIC, then remove the "
                    "original NIC; %s"
                    % (why_cl, cp._clone_anchor_hint(prof_name, bench_dir, bid))
                )
            for prev in seen:
                fp = cp.fitted_anchor_macs(live_set, usb_live, prev)
                if (prev - fp) and (fp - prev):
                    replaced_from |= prev
        for prev in seen:
            if (prev - live_set) & usb_live:
                replaced_from |= prev

        nic_replace = bool(replaced_from)
        present_set = live_set | usb_live
        fitted_usb = sorted(replaced_from & usb_live)
        added_macs = sorted(live_set - replaced_from)
        removed_macs = sorted(replaced_from - live_set)
        if nic_replace:
            if not (local_macs & (live_set | set(fitted_usb))):
                raise SystemExit(
                    "REFUSED: NIC replacement needs the configured bench_mac/wol_mac of profile %r (%s) to be a NIC still "
                    "fitted to this bench (live physical NICs %s); set it with `./cimp --profile %s config "
                    "--set bench_mac=<mac>` (the MAC of a live NIC) and rerun --reanchor-bench-id"
                    % (prof_name, ",".join(sorted(local_macs)) or "none", ",".join(live_macs), prof_name)
                )
            for m in added_macs:
                other_ids = set(cp._canon_bench_id(x) for x in ((cache.get("by_mac") or {}).get(m) or [])
                                if isinstance(x, str))
                m_rec = (cache.get("macs") or {}).get(m)
                if isinstance(m_rec, dict):
                    other_ids.add(cp._canon_bench_id(m_rec.get("bench_id") or ""))
                other_ids.discard("")
                other_ids.discard(bid)
                if other_ids:
                    raise SystemExit(
                        "REFUSED: new NIC %s was previously recorded on bench_id %s in anchor-cache.json; "
                        "refusing to move another bench's NIC into bench %r"
                        % (m, ",".join(sorted(other_ids)), bid)
                    )

        one_detail, one_profs = cp.one_profile_per_bench_conflict(
            self_mod, prof_name, eff, present_set, remote_id=bid,
        )
        if one_detail:
            raise SystemExit(str(cp.BenchIdentityConflictError(one_detail, profiles=one_profs, profile=prof_name)))

        for other_name, other_cfg in sorted(cp._load_config_profiles(self_mod).items()):
            if other_name == prof_name or not isinstance(other_cfg, dict):
                continue
            oi = cp._identity_from_dict(other_cfg)
            o_macs = set(oi.get("mac_set") or ())
            o_rec = (cache.get("profiles") or {}).get(other_name)
            o_cached = (
                set(cp._canon_mac_list(o_rec.get("live_macs") or o_rec.get("nic_macs")))
                if isinstance(o_rec, dict) else set()
            )
            if oi.get("bench_id") == bid:
                if o_macs and not (o_macs & live_set):
                    raise SystemExit(
                        "REFUSED: bench_id %r is already bound to profile %r with disjoint MAC(s) %s; refusing to merge benches"
                        % (bid, other_name, ",".join(sorted(o_macs)))
                    )
                if not o_macs and (not o_cached or not (o_cached & live_set)):
                    raise SystemExit(
                        "REFUSED: bench_id %r is already assigned to profile %r with no matching physical NIC MACs; refusing to merge benches"
                        % (bid, other_name)
                    )
            o_any_macs = o_macs | o_cached
            if o_any_macs and (o_any_macs & live_set) and local_macs and o_macs and not (local_macs & o_macs):
                raise SystemExit(
                    "REFUSED: profile %r (MACs %s) and profile %r (MACs %s) target different NICs of the same physical bench (%s); %s"
                    % (prof_name, ",".join(sorted(local_macs)), other_name, ",".join(sorted(o_macs)), ",".join(live_macs),
                       cp.split_nic_exit(prof_name, other_name, local_macs))
                )

        cand_eff = dict(eff, bench_id=bid, live_macs=live_macs)
        cand_ident = cp._identity_from_dict(cand_eff)
        eq = cp._resolve_bench_equivalence(self_mod, prof_name, cand_ident, live_macs=live_macs)
        if eq["conflicts"]:
            raise SystemExit(cp._format_conflict_refusal("; ".join(eq["conflicts"]), prof_name))

        remote_p = os.path.join(bench_dir, "bench_id")
        write_macs = sorted(live_set)
        anchor_text = "%s %s" % (bid, ",".join(write_macs))

        print("Re-anchoring bench_id for profile %r on %s (existing armed/owed burnstate will be preserved):" % (prof_name, eff["bench_host"]))
        print("  bench_id:      %s" % bid)
        print("  physical NICs: %s" % ",".join(write_macs))
        print("  remote path:   %s" % remote_p)
        if nic_replace:
            print("  NIC REPLACEMENT: recorded NICs %s -> live NICs %s" % (",".join(sorted(replaced_from)), ",".join(write_macs)))
            print("    removed: %s   added: %s" % (",".join(removed_macs) or "none", ",".join(added_macs) or "none"))
            print("    Confirm only if you replaced these NICs in THIS bench yourself.")
        if id_res["err"]:
            print("  prior state:   %s" % id_res["err"])
        elif not remote_id:
            print("  prior state:   missing")
        elif not anchor_macs:
            print("  prior state:   ID-only (%s)" % remote_id)
        try:
            cp.restamp_replaced_nics(self_mod, prof_name, cand_eff, write_macs, dry_run=True,
                                     fitted_usb_macs=fitted_usb)
        except cp.BenchIdentityConflictError as e:
            raise SystemExit(str(e))
        want = ("REPLACE NICS %s" if nic_replace else "REANCHOR %s") % prof_name
        _flush_tty_stdin()
        try:
            ans = input("Type %s to rewrite %s: " % (want, remote_p))
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans != want:
            raise SystemExit("REFUSED: bench_id re-anchor cancelled (must type exact '%s')" % want)

        ok_w, w_detail = _write_remote_bench_id_file(benv, batch, bench_dir, anchor_text)
        if not ok_w:
            raise SystemExit("cimp config --reanchor-bench-id: %s" % w_detail)
        _read_back_bench_id_anchor(cp, benv, batch, eff, bid, write_macs, "--profile %s config --reanchor-bench-id" % prof_name)
        restamped = cp.restamp_replaced_nics(self_mod, prof_name, cand_eff, write_macs,
                                             fitted_usb_macs=fitted_usb)

        cp.append_burnstate_journal(
            self_mod, prof_name,
            {
                "event": "reanchor_bench_id",
                "bench_id": bid,
                "live_macs": write_macs,
                "anchor_path": remote_p,
                "prior_err": id_res["err"] or "",
                "nic_replacement": nic_replace,
                "old_macs": sorted(replaced_from),
                "removed_macs": removed_macs,
                "added_macs": added_macs if nic_replace else [],
                "typed": want,
                "restamped_paths": restamped,
                "source": "cli",
            },
        )

        if config_path() != os.devnull:
            data = (
                dict(pending_data)
                if (save_pending and isinstance(pending_data, dict))
                else (load_file() or {"version": VERSION, "default_profile": prof_name, "profiles": {}})
            )
            prof = (
                dict(pending_prof)
                if (save_pending and isinstance(pending_prof, dict))
                else dict(data["profiles"].get(prof_name, {}))
            )
            prof["bench_id"] = bid
            prof["bench_id_anchored"] = 1
            data["profiles"][prof_name] = prof
            data.setdefault("default_profile", prof_name)
            data["version"] = VERSION
            saved_p = save_file(data)
            if save_pending:
                print("saved profile %s to %s (mode 0600)" % (prof_name, saved_p))
        cp.record_anchor_cache(
            self_mod, prof_name, bid,
            live_macs=write_macs, anchor_macs=write_macs, mac_set=sorted(local_macs), supersede=True,
        )
        print("re-anchored bench_id: %s [%s] (%s on %s; burnstate preserved)" % (bid, ",".join(write_macs), remote_p, eff["bench_host"]))
        if restamped:
            print("added the new NICs to the NIC stamp of %d owed burnstate record(s); cold-cycle as usual" % len(restamped))
        return 0
    finally:
        lock_ctx.__exit__(None, None, None)


def cmd_config(a):
    prof_name = validate_profile_name(a.profile)
    data = load_file()
    if a.list:
        if not data:
            print("no config file at %s" % config_path())
            return 0
        for name in sorted(data["profiles"]):
            print("%s%s" % (name, "  (default)" if name == data.get("default_profile") else ""))
        return 0
    if getattr(a, "init_bench_id", False) and getattr(a, "reanchor_bench_id", False):
        raise SystemExit("REFUSED: pass either --init-bench-id or --reanchor-bench-id, not both")
    data = data or {"version": VERSION, "default_profile": prof_name, "profiles": {}}
    orig_prof = dict(data["profiles"].get(prof_name, {}))
    prof = dict(orig_prof)
    changed = False
    identity_touched = False
    ipmi_host_touched = False
    for kv in a.set or []:
        if "=" not in kv:
            raise SystemExit("--set wants key=value, got %r" % kv)
        k, v = kv.split("=", 1)
        k = k.strip()
        if NEVER_STORE.search(k):
            raise SystemExit("cimp never stores passwords or tokens: use an ssh key or agent, CIMP_SSH_PASSWORD, or "
                             "`cimp config --store-password` (system keyring)")
        if k.startswith("card."):
            _, label, ck = (k.split(".", 2) + [""])[:3]
            if ck not in dict(CARD_KEYS) or not re.fullmatch(r"[A-Za-z0-9_]+", label or ""):
                raise SystemExit("card settings are card.<label>.<%s>" % "|".join(k for k, _ in CARD_KEYS))
            if ck in ("diag_min_pcie_gen", "diag_min_pcie_width", "diag_idle_settle_s"):
                try:
                    prof.setdefault("cards", {}).setdefault(label, {})[ck] = convert(ck, v)
                except ValueError as e:
                    raise SystemExit("card.%s.%s: %s" % (label, ck, e))
            else:
                prof.setdefault("cards", {}).setdefault(label, {})[ck] = v.strip()
        else:
            if k not in DEFAULTS:
                raise SystemExit("unknown setting %r (cimp config --show lists them)" % k)
            try:
                prof[k] = convert(k, v)
            except ValueError as e:
                raise SystemExit("%s: %s" % (k, e))
            if k in _IDENTITY_CONFIG_KEYS:
                identity_touched = True
            if k == "ipmi_host":
                ipmi_host_touched = True
        changed = True
    for k in a.unset or []:
        if k.startswith("card."):
            parts = k.split(".", 2)
            if len(parts) == 2:
                prof.get("cards", {}).pop(parts[1], None)
            else:
                prof.get("cards", {}).get(parts[1], {}).pop(parts[2], None)
        else:
            prof.pop(k, None)
            if k in _IDENTITY_CONFIG_KEYS:
                identity_touched = True
            if k == "ipmi_host":
                ipmi_host_touched = True
        changed = True
    want_init = bool(getattr(a, "init_bench_id", False))
    want_reanchor = bool(getattr(a, "reanchor_bench_id", False))
    interactive_run = not (a.yes or a.show or a.json or a.test or a.set or a.unset or a.write_bench_conf
                           or a.store_password or getattr(a, "find_bench", False)
                           or want_init or want_reanchor)
    if interactive_run:
        if not sys.stdin.isatty():
            raise SystemExit("cimp config: no terminal; use --yes with --set key=value (or CIMP_* variables)")
        prof = interactive(prof_name, prof)
        changed = True
        for ik in _IDENTITY_CONFIG_KEYS:
            if prof.get(ik) != orig_prof.get(ik):
                identity_touched = True
        if prof.get("ipmi_host") != orig_prof.get("ipmi_host"):
            ipmi_host_touched = True

    if identity_touched:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_plan as cp  # noqa: E402
        cur_eff, _cur_cards = _resolve_profile_dict(orig_prof, prof_name, skip_invalid_macs=True)
        ok_free, free_msg = cp.check_identity_edit_lock_free(sys.modules[__name__], prof_name, cfg=cur_eff)
        if not ok_free:
            raise SystemExit(free_msg)

    defer_save = want_init or want_reanchor
    need_save = bool(changed or (a.yes and prof_name not in data["profiles"]))
    if defer_save:
        eff_cand, cards_cand = _resolve_profile_dict(prof, prof_name)
        ensure_session_ssh_password(prof_name, eff_cand)
        if want_init:
            return cmd_init_bench_id(
                prof_name, eff_cand, cards_cand,
                pending_data=data, pending_prof=prof, save_pending=need_save,
            )
        return cmd_reanchor_bench_id(
            prof_name, eff_cand, cards_cand,
            pending_data=data, pending_prof=prof, save_pending=need_save,
        )

    if need_save:
        data["profiles"][prof_name] = prof
        data.setdefault("default_profile", prof_name)
        data["version"] = VERSION
        print("saved profile %s to %s (mode 0600)" % (prof_name, save_file(data)))
        if ipmi_host_touched:
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_plan as cp  # noqa: E402
            try:
                if cp.forget_bmc_identity(sys.modules[__name__], prof_name):
                    print("ipmi_host was set: forgot the recorded BMC LAN MAC of profile %s; the next verified "
                          "reachable cold cycle records the BMC at the new ipmi_host" % prof_name)
            except OSError as e:
                print("WARNING: could not forget the recorded BMC LAN MAC in anchor-cache.json (%s)" % e)
    eff, src, cards = resolve(prof_name)
    if need_save and eff.get("ssh_auth") != "password":
        rm_pw, old_pf = clear_ssh_password_file(prof_name)
        if rm_pw:
            print("removed stale 0600 SSH password file %s (ssh_auth=%s)" % (old_pf, eff.get("ssh_auth")))
    if need_save and (eff.get("bench_host") or "").strip():
        try:
            gen_s = generate(prof_name, eff, cards)
            print("wrote %s (use it for the one-time bench host-key enrollment)" % gen_s["ssh_config"])
        except (SystemExit, OSError, ValueError) as e:
            print("note: could not write the ssh helper files yet (%s); `./cimp config --test` writes them" % e)
    if a.store_password:
        kr = _keyring()
        if kr is None:
            raise SystemExit("no keyring module here: use CIMP_SSH_PASSWORD at run time, or ssh's own prompt")
        import getpass
        kr.set_password("cimp", prof_name, getpass.getpass("ssh password for %s@%s (kept in the system keyring): "
                                                           % (eff["bench_user"], eff["bench_host"])))
        print("stored in the system keyring (service cimp, profile %s)" % prof_name)
        rm_pw, old_pf = clear_ssh_password_file(prof_name)
        if rm_pw:
            print("removed old 0600 SSH password file %s (system keyring entry now takes precedence)" % old_pf)
    if a.write_bench_conf:
        gen = generate(prof_name, eff, cards)
        if a.write_bench_conf != "-":
            shutil.copyfile(gen["bench_conf"], regular_target(a.write_bench_conf))
            os.chmod(a.write_bench_conf, 0o600)
            print("wrote %s (BENCH_SSH=cimp-bench needs the ssh shims in %s first on PATH, or `cimp hunt run`)"
                  % (a.write_bench_conf, gen["bin"]))
        else:
            print("generated %s" % ", ".join("%s=%s" % kv for kv in gen.items()))
    if a.show or a.json:
        return show(prof_name, eff, src, cards, a.json)
    if getattr(a, "find_bench", False):
        ensure_session_ssh_password(prof_name, eff)
        r = find_bench_by_mac(prof_name, eff, cards, update_config=True)
        if not r["ok"]:
            print("FAIL  bench MAC lookup: %s" % r["detail"])
            return 1
        if r["changed"]:
            print("PASS  bench moved via MAC %s: %s -> %s (%s; config updated)"
                  % (r["mac"], r["previous"], r["ip"], r["detail"]))
            if r.get("wol_broadcast_updated"):
                print("PASS  updated wol_broadcast: %s -> %s (bench moved to a new subnet)"
                      % (r.get("wol_broadcast_previous") or "", r.get("wol_broadcast") or ""))
        else:
            print("PASS  bench confirmed via MAC %s at %s (%s)" % (r["mac"], r["ip"], r["detail"]))
        eff, src, cards = resolve(prof_name)
    if a.test:
        ensure_session_ssh_password(prof_name, eff)
        f = run_checks(prof_name, eff, cards)
        print("%d check(s) failed" % f if f else "all checks passed")
        return 1 if f else 0
    probs = check_required(eff, cards, need_card_read=False)
    for p in probs:
        print("note: %s" % p)
    awaiting = cards_awaiting_first_read(cards)
    if awaiting:
        print("note: %s" % first_read_note(awaiting))
    return 0


# ------------------------------------------------------------------ watch (read-only panel)
R_GLITCH = re.compile(r"^\s+glitch vd=(\d+) .*?vr=(\d+) .*?pw=(\d+) gap=(\d+) delay=(\d+) .*?dither=(\d)")
R_TEMP = re.compile(r"^\s+temp_raw=(\d+)")
R_GATE = re.compile(r"gate temp_raw=(\d+|unreadable) want \[(\d+), (\d+)\]")
R_FRAME = re.compile(r"DSOV=(0x[0-9a-fA-F]+|-) CRC=(0x[0-9a-fA-F]+|-) PLM=(0x[0-9a-fA-F]+|-)")
R_STEP = re.compile(r"^step (\d+)(?: shot \d+)? v=\d+ .*?f=\d+: (.*)$")
R_PRESET = re.compile(r"^\s+poison reset \(100 ms PEX_RST\): (.*)$")
R_CELL = re.compile(r"^cell (\d+)(?: \([^)]*\))? v=(\d+) td=-?\d+ np=(\d+) pw=(\d+) vr=(\d+): \{(.*)\}")
R_SHOT = re.compile(r"^SHOT (.*?) \| (.*)$")
R_ADAPT = re.compile(r"^ADAPT\s+(.*)$")
R_TMAX = re.compile(r"\bTMAX=(\d+)")
R_QHDR = re.compile(r"^######## (\S+) boot (\d+) \[(.*)\] cont \d+ n=(\d+) (\d\d:\d\d:\d\d)")
R_QDONE = re.compile(r"^######## (\S+) done (\d\d:\d\d:\d\d)")
R_HRUN = re.compile(r"^######## RUN (\S+): (.*?)(?:, (\d+) steps)?, card (\S+)")
R_HBOOT = re.compile(r"^######## (?:adaptive )?boot (\d+)(?:/\d+)?(?:[: ]\s*.*?)\s+(\d\d:\d\d:\d\d)")
R_HEND = re.compile(r"^######## RUN (done|stopped: .*) after (\d+) boots")

LADDER = [
    ("GOLDILOCKS", "DSOV 0, CRC 0x55, PLM 0xffffffff: the write window. The only frame anyone should burn on, after "
                   "an active sense shows it again."),
    ("light", "DSOV 1, CRC 0x55, PLM clean: the dip disturbed the boot (often a GFW stall, sentinel 0) but not DSOV."),
    ("light-PLM", "DSOV 1, CRC 0x55, PLM disturbed: a little heavier."),
    ("CRC fault", "DSOV 1 with CRC 0x57 / 0x75 / 0x77: the dip hit fuse block 0 and/or 2 during the read."),
    ("CRC44", "DSOV 0 but CRC 0x44 (blocks 0 and 2 never checked). Looks close; an active sense keeps CRC at 0x44 and "
              "the write-window check fails. Not burnable."),
    ("over", "DSOV 0, CRC 0x00, PLM 0xfffffcee-like: blocks wiped. Too much."),
    ("poison", "FUSECTRL 0xBADF/0xBAD0 or the sentinel alias wrong: the fuse controller is wedged; power cycle "
               "(with POISON_RESET=1 the runner clears a FUSECTRL poison with a 100 ms reset once GFW is ready)."),
    ("lost", "the GPU fell off the bus; the runner recovers or the boot ends."),
    ("under", "nothing happened; a clean boot."),
]


def _trim_balanced(text, limit):
    s = (text or "").strip()
    if len(s) <= limit:
        return s
    cut = s[:limit].rstrip()
    if cut.count("(") > cut.count(")"):
        idx = cut.rfind("(")
        if idx > 0:
            cut = cut[:idx].rstrip(" ;,-")
    return cut


def _safe_int(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def classify(shot):
    st = shot.get("step", "") or ""
    kind = shot.get("kind")
    if kind == "mistimed" or st.startswith("MISTIMED"):   # never scored, whatever frame it showed (the runner stops)
        return "mistimed", "MISTIMED (not scored)"
    hold_txt = shot.get("hold") or ""
    if hold_txt and "STALL" in hold_txt.upper():
        return "HOLD", "HOLD: " + hold_txt
    if "GOLDILOCKS" in hold_txt or st.startswith("GOLDILOCKS") or kind == "goldilocks":
        return "GOLDILOCKS", "GOLDILOCKS (held for the active sense)"
    fr = shot.get("frame")
    if hold_txt:
        if fr and fr[0] != "-" and fr[1] != "-":
            try:
                if int(fr[0], 16) == 0 and int(fr[1], 16) == 0x44:
                    return "CRC44", "CRC44 (DSOV 0, blocks 0/2 skipped; held)"
            except ValueError:
                pass
        return "HOLD", "HOLD: " + hold_txt
    if "hidden-poison" in st or "poisoned" in st or shot.get("poison") or kind == "poison":
        r_ = shot.get("reset")
        if r_ == "healthy_locked":
            return "poison", "POISON, cleared by a 100 ms reset"
        if r_:
            return "poison", "POISON, the reset did not clear it (%s)" % r_[:40]
        return "poison", "POISON (controller wedged)"
    # the cell counts ride on the cell's last shot: use them only for a shot that carries nothing of its own
    d = {} if (kind or fr or st) else shot.get("cell", {})
    if d.get("lost") or st.strip().startswith("lost") or kind == "lost":
        return "lost", "lost link"
    if kind == "under" and not shot.get("sent0") and not shot.get("stall"):
        return "under", "under (no effect)"
    tag = " [stall]" if shot.get("stall") else ""
    if fr and fr[0] != "-" and fr[1] != "-" and fr[2] != "-":
        dsov, crc, plm = int(fr[0], 16), int(fr[1], 16), int(fr[2], 16)
        if dsov == 0 and crc == 0x55 and plm == 0xFFFFFFFF:
            return "GOLDILOCKS", "GOLDILOCKS  DSOV 0 / CRC 55 / PLM ff"
        if dsov == 0 and crc == 0x44:
            return "CRC44", "CRC44 (DSOV 0, blocks 0/2 skipped)" + tag
        if dsov == 0 and crc == 0x00:
            return "over", "over (DSOV 0, blocks wiped, PLM %08x)" % plm + tag
        if dsov == 0:
            return "dsov0", "DSOV 0 with CRC %02x" % crc + tag
        if crc == 0x55 and plm == 0xFFFFFFFF:
            return "light", "light (clean blocks, DSOV 1)" + tag
        if crc == 0x55:
            return "lightPLM", "light, PLM disturbed %08x" % plm + tag
        return "crcfault", "CRC fault %02x (DSOV 1)" % crc + tag
    if kind == "poison":
        return "poison", "POISON (controller wedged)"
    if d.get("booting") or "booting" in st or kind == "stall":
        return "booting", "GPU still booting (no read)"
    if d.get("under") or kind == "under":
        return "under", "under (no effect)"
    if d.get("partial") or kind == "partial":
        return "partial", "partial"
    return "other", (st[:40] or kind or "other")


_cache = {}


def lines_of(path):
    try:
        st = os.stat(path)
    except OSError:
        return []
    key = (st.st_mtime_ns, st.st_size)
    hit = _cache.get(path)
    if hit and hit[0] == key:
        return hit[1]
    try:
        with open(path, errors="replace") as fh:
            ls = fh.read().splitlines()
    except OSError:
        return []
    _cache[path] = (key, ls)
    return ls


def mtime(path):
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def parse_boot(lines):
    b = {"phase": None, "gate": None, "temps": [], "shots": [], "tmax": None, "trip": None, "result": None,
         "end": False, "hold": None}
    cur = None
    for i, ln in enumerate(lines):
        m = R_GATE.search(ln)
        if m:
            if m.group(1) != "unreadable":
                b["temps"].append((i, int(m.group(1))))
            hi = int(m.group(3))
            b["gate"] = (int(m.group(2)), hi if hi < 99999 else None)
            b["phase"] = "gate"
            continue
        if ln.startswith("run env:"):
            m = R_TMAX.search(ln)
            if m:
                b["tmax"] = int(m.group(1))
        if ln.startswith(("pico v:", "PLAN SHA", "PREFLIGHT OK", "bench up")):
            b["phase"] = b["phase"] or "preflight"
        if ln.startswith("IDENTITY OK"):
            b["phase"] = "identity"
        if ln.startswith(("IDENTITY MISMATCH", "PREFLIGHT FAILED", "HOST GUARD", "NOT A FRESH BOOT")):
            b["phase"] = "stopped"
            b["result"] = ln.strip()[:90]
        if ln.startswith("START temp_raw"):
            b["phase"] = "shooting"
            m = re.search(r"temp_raw=(\d+)", ln)
            if m:
                b["temps"].append((i, int(m.group(1))))
        m = R_GLITCH.match(ln)
        if m:
            cur = {"v": int(m.group(1)), "vr": int(m.group(2)), "pw": int(m.group(3)), "delay": int(m.group(5)),
                   "dither": m.group(6) == "1", "line": i, "temp": None}
            b["shots"].append(cur)
            b["phase"] = "shooting"
            continue
        m = R_TEMP.match(ln)
        if m:
            t = int(m.group(1))
            b["temps"].append((i, t))
            if cur is not None:
                cur["temp"] = t
            continue
        if cur is not None and ("observed" in ln or "stall read" in ln or "SENT0 frame" in ln):
            m = R_FRAME.search(ln)
            if m and "-" not in m.groups():      # a later 'DSOV=- CRC=-' line never hides a real frame
                cur["frame"] = m.groups()
            if "stall read" in ln:
                cur["stall"] = True
            if "SENT0 frame" in ln:
                cur["sent0"] = True
            if "hidden_poison" in ln:
                cur["poison"] = True
        if ln.startswith(">>> ") or "HOLD SEEN" in ln:
            s_ln = ln.strip()
            b["hold"] = _trim_balanced(s_ln, 90)
            if cur is not None:
                raw_h = s_ln[4:] if s_ln.startswith(">>> ") else s_ln
                cur["hold"] = _trim_balanced(raw_h, 66)
        m = R_SHOT.match(ln)
        if m:
            f = dict(x.split("=", 1) for x in m.group(1).split() if "=" in x)
            if cur is None or cur.get("kind") is not None:
                cur = {
                    "v": _safe_int(f.get("v") or f.get("vd"), 0),
                    "vr": _safe_int(f.get("vr"), 0),
                    "pw": _safe_int(f.get("pw"), 0),
                    "delay": _safe_int(f.get("delay"), 0),
                    "dither": f.get("dither") == "1",
                    "line": i,
                    "temp": None,
                }
                b["shots"].append(cur)
                b["phase"] = "shooting"
            cur["kind"] = f.get("kind")
            if f.get("stall") == "1" or "stall read" in m.group(2):
                cur["stall"] = True
            fm = R_FRAME.search(ln)
            if fm and "-" not in fm.groups():
                cur["frame"] = fm.groups()
            if f.get("SENTINEL", "").lower() in ("0x0", "0x00000000"):
                cur["sent0"] = True
        m = R_ADAPT.match(ln)
        if m:
            af = dict(x.split("=", 1) for x in m.group(1).split() if "=" in x)
            b["adapt"] = af
            if cur is not None and af.get("regime"):
                cur["regime"] = af["regime"]
            continue
        m = R_STEP.match(ln)
        if m and cur is not None:
            cur["step"] = m.group(2)
        m = R_PRESET.match(ln)
        if m:
            res = m.group(1).strip()
            b["resets"] = b.get("resets", 0) + (1 if res == "healthy_locked" else 0)
            tgt = cur if cur is not None else (b["shots"][-1] if b["shots"] else None)
            if tgt is not None:
                tgt["reset"] = res
                if "key" in tgt:
                    tgt["key"], tgt["words"] = classify(tgt)
            continue
        m = R_CELL.match(ln)
        if m:
            d = {k: int(v) for k, v in re.findall(r"'(\w+)': (\d+)", m.group(6))}
            if cur is not None:
                cur["cell"] = d
                cur["key"], cur["words"] = classify(cur)
            cur = None
        if ln.startswith("TIPPED"):
            b["trip"] = ln
            b["phase"] = "tripped"
        if "TEMP CAP" in ln:
            b["phase"] = "toohot"
            b["result"] = ln.strip()[:90]
        if "TEMP GATE FAILED" in ln:
            b["phase"] = "gatefail"
            b["result"] = ln.strip()[:90]
        if ln.startswith("end temp_raw"):
            b["end"] = True
            m = re.search(r"temp_raw=(\d+)", ln)
            if m:
                b["temps"].append((i, int(m.group(1))))
        if ln.startswith("RESULT:"):
            b["result"] = ln[7:].strip()
            b["end"] = True
    # no cell line: single mode (SHOT line only) or the shot the runner stopped on (a hold, a trip)
    for s in b["shots"]:
        if "key" not in s and (s.get("kind") or s.get("hold") or s.get("step") or s.get("frame")):
            s["key"], s["words"] = classify(s)
    return b


def trip_words(t):
    if not t:
        return ""
    if "hidden-poison" in t:
        why = "fuse controller wedged (hidden poison)"
    elif "poison" in t:
        why = "fuse controller poisoned"
    elif "park failed" in t:
        why = "link lost and the park failed"
    elif "lost" in t:
        why = "too many lost shots"
    else:
        why = t[:60]
    m = re.search(r"\(v=(\d+) .*?vr=(\d+)", t)
    return why + (" at %s/vr%s" % m.groups() if m else "")


LIVE_TEMP_PY = (
    "import errno, fcntl, os, stat, sys\n"
    "lp = sys.argv[2]\n"
    "os.makedirs(os.path.dirname(lp), exist_ok=True)\n"
    "fd = os.open(lp, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)\n"
    "try:\n"
    "    st = os.fstat(fd)\n"
    "    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():\n"
    "        print(\"ERR bad lock owner\"); sys.exit(0)\n"
    "    os.fchmod(fd, 0o600)\n"
    "    try:\n"
    "        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
    "    except OSError as e:\n"
    "        if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):\n"
    "            print(\"BUSY\"); sys.exit(0)\n"
    "        raise\n"
    "    from ga100vfi.glitch import Card\n"
    "    with Card(sys.argv[1]) as c:\n"
    "        d = c.read(0x25, 0x8D, 2)\n"
    "        print(\"TEMP\", d[0] | (d[1] << 8))\n"
    "except Exception as e:\n"
    "    print(\"ERR\", str(e).splitlines()[0][:60])\n"
    "finally:\n"
    "    os.close(fd)\n"
)


class Watch:
    IDLE_POLL_PHASES = ("IDLE", "FINISHED", "STOPPED")
    STALE_PHASES = ("IDLE", "FINISHED", "STOPPED", "POWER CYCLE", "BENCH BOOTING", "HOLD")

    def __init__(self, opts, live_temp_phases=None):
        self.o = opts
        raw_phases = live_temp_phases if live_temp_phases is not None else opts.get("live_temp_phases")
        base_phases = self.IDLE_POLL_PHASES if raw_phases is None else raw_phases
        self.live_temp_phases = tuple(p for p in base_phases if p != "HOLD")
        self.seen_temp, self.temp_hist, self.shot_seen = {}, [], {}
        self._seen_runs = set()
        self.phase_key, self.phase_t = None, time.time()
        self.started = time.time()
        self._screens, self._ping = (0.0, ""), (0.0, None)
        self._live_poll_t = 0.0
        self._live_val = None
        self._live_ts = None
        self._live_note = None

    def _allowed_live_temp_phases(self):
        raw = self.o.get("live_temp_phases")
        phases = self.live_temp_phases if raw is None else raw
        return tuple(p for p in phases if p != "HOLD")

    def poll_live_temp(self):
        """Opt-in non-blocking READ_TEMP1 over SSH when idle (never during HOLD); skips immediately if /run/lock/vfi-pico.lock is busy."""
        if not self.o.get("live_temp") or not self.o.get("bench_host"):
            return
        now = time.time()
        interval = max(2.0, float(self.o.get("live_temp_interval", 5.0)))
        if self._live_poll_t and now - self._live_poll_t < interval:
            return
        self._live_poll_t = now
        gate = self.o.get("live_gate")
        if gate is not None:
            why = gate()
            if why:
                # bench armed / owed / identity changed since the start: stop polling for good (fail closed)
                self.o["live_temp"] = False
                self._live_val, self._live_ts = None, None
                self._live_note = why
                sys.stderr.write("cimp watch: live temp OFF: %s\n" % why)
                return
        ssh_bin = self.o.get("ssh_bin")
        env = dict(os.environ)
        if ssh_bin:
            env["PATH"] = ssh_bin + os.pathsep + env.get("PATH", "")
        if self.o.get("ssh_auth") == "password":
            if self.o.get("ssh_cred"):
                env["SSHPASS"] = self.o["ssh_cred"]
        else:
            env.pop("SSHPASS", None)
        batch = [] if (self.o.get("ssh_auth") == "password" and env.get("SSHPASS")) else ["-o", "BatchMode=yes"]
        lock_path = self.o.get("pico_lock") or "/run/lock/vfi-pico.lock"
        remote_cmd = "%s -I -c %s %s %s" % (
            shell_q(self.o.get("bench_py") or "/opt/vfi/venv/bin/python"),
            shell_q(LIVE_TEMP_PY),
            shell_q(self.o.get("pico_port") or "/dev/ttyACM0"),
            shell_q(lock_path),
        )
        host = "cimp-bench" if ssh_bin else self.o["bench_host"]
        try:
            p = subprocess.run(["ssh", "-o", "ConnectTimeout=4"] + batch + [host, remote_cmd],
                               env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8)
            out = (p.stdout or "").strip()
        except Exception as e:
            self._live_note = "unavailable (%s)" % (str(e).splitlines()[0][:40] or "ssh error")
            return
        for ln in out.splitlines():
            ln = ln.strip()
            if ln.startswith("TEMP "):
                try:
                    val = int(ln.split(None, 1)[1])
                    self._live_val = val
                    self._live_ts = time.time()
                    self._live_note = None
                    self.temp_hist.append((self._live_ts, val))
                    del self.temp_hist[:-300]
                    return
                except ValueError:
                    pass
            if ln == "BUSY":
                self._live_note = "Pico lock busy (active tool holds port)"
                return
            if ln.startswith("ERR "):
                self._live_note = "unavailable (%s)" % ln[4:].strip()[:50]
                return
        err = ((p.stderr or "").strip().splitlines() or ["no reply"])[-1][:50]
        self._live_note = "unavailable (%s)" % err

    def _apply_temp_state(self, S, now):
        ph = S["phase"][0]
        S["live_temp_on"] = bool(self.o.get("live_temp"))
        S["temp_source"] = "log"
        S["live_temp_note"] = None
        if self.o.get("live_temp") and ph == "HOLD":
            S["live_temp_note"] = "not polled during HOLD"
        elif self.o.get("live_temp") and ph in self._allowed_live_temp_phases():
            if not self.o.get("bench_host"):
                S["live_temp_note"] = "no bench_host configured"
            else:
                self.poll_live_temp()
                max_age = max(20.0, float(self.o.get("live_temp_interval", 5.0)) * 3.0)
                if self._live_val is not None and self._live_ts is not None and (now - self._live_ts) <= max_age:
                    S["temp"] = self._live_val
                    S["temp_age"] = now - self._live_ts
                    S["temp_source"] = "live"
                    S["temp_stale"] = False
                    S["live_temp_note"] = self._live_note
                    pts = [(t0, v) for t0, v in self.temp_hist if now - t0 <= 120]
                    S["trend"] = ((pts[-1][1] - pts[0][1]) / 10.0) / ((pts[-1][0] - pts[0][0]) / 60.0)                         if len(pts) >= 2 and pts[-1][0] - pts[0][0] >= 15 else S.get("trend")
                    return
                S["live_temp_note"] = self._live_note
        t = S.get("temp")
        age = S.get("temp_age")
        if t is None:
            S["temp_stale"] = False
        elif ph in self.STALE_PHASES:
            S["temp_stale"] = True
        elif age is not None and age >= 60:
            S["temp_stale"] = True
        else:
            S["temp_stale"] = False

    # -- environment probes (read-only)
    def screens_active(self):
        names = [n for n in self.o["run_screens"].split(",") if n]
        if not names:
            return None
        if time.time() - self._screens[0] > 2:
            out = ""
            for cmd in (["screen", "-ls"], ["tmux", "ls"]):
                if shutil.which(cmd[0]):
                    try:
                        out += subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
                    except Exception:
                        pass
            self._screens = (time.time(), out)
        out = self._screens[1]
        return any(re.search(r"(\.|^)%s(\s|:)" % re.escape(n), out, re.M) for n in names)

    def bench_up(self):
        addr = self.o["bench_addr"]
        if not addr or not shutil.which("ping"):
            return None
        if time.time() - self._ping[0] > 3:
            try:
                ok = subprocess.run(["ping", "-c1", "-W1", addr], capture_output=True, timeout=3).returncode == 0
            except Exception:
                ok = None
            self._ping = (time.time(), ok)
        return self._ping[1]

    # -- run discovery
    def find_run(self):
        pinned = (self.o.get("pinned_run_dir") or "").strip()
        if pinned:
            return ("hunter", pinned.rstrip("/") + "/")
        d = self.o["log_dir"]
        cands = []
        for p in glob.glob(os.path.join(d, "*.log")) + glob.glob(os.path.join(d, "*-b[0-9][0-9].raw")):
            bn = os.path.basename(p)
            if bn == "run.log" or re.fullmatch(r"boot-\d+\.log", bn) or bn.startswith("cimp-ui-launcher"):
                continue
            cands.append(("queue", p))
        for p in glob.glob(os.path.join(d, "*", "run.log")) + [x for x in glob.glob(os.path.join(d, "*", "boot-*.log")) if re.fullmatch(r"boot-\d+\.log", os.path.basename(x))]:
            cands.append(("hunter", os.path.dirname(p) + "/"))
        for p in glob.glob(os.path.join(d, "run.log")) + [x for x in glob.glob(os.path.join(d, "boot-*.log")) if re.fullmatch(r"boot-\d+\.log", os.path.basename(x))]:
            cands.append(("hunter", d.rstrip("/") + "/"))
        best, bt = None, -1
        for kind, p in cands:
            if kind == "hunter":
                files = glob.glob(os.path.join(p, "run.log")) + [x for x in glob.glob(os.path.join(p, "boot-*.log")) if re.fullmatch(r"boot-\d+\.log", os.path.basename(x))]
                t = max([mtime(f) or 0 for f in files] or [0])
            else:
                t = mtime(p) or 0
            if t > bt:
                best, bt = (kind, p), t
        return best

    def snapshot(self):
        now = time.time()
        S = {"now": now}
        found = self.find_run()
        if not found:
            S["phase"] = ("IDLE", "no runner logs in %s" % self.o["log_dir"])
            S.update(run=None, shots=[], tally={}, boots=[], trips=[], temp=None, temp_age=None, trend=None)
            S["gate"] = (int(round(self.o["tmin_c"] * 10)),
                         int(round(self.o["tstart_c"] * 10)) if self.o["tstart_c"] else None)
            S["tmax"] = int(round(self.o["tmax_c"] * 10))
            self._apply_temp_state(S, now)
            return S
        kind, p = found
        if kind == "queue":
            run = os.path.basename(p)
            run = run[:-4] if run.endswith(".log") else re.sub(r"-b\d\d\.raw$", "", run)
            logp = os.path.join(self.o["log_dir"], run + ".log")
            log = lines_of(logp)
            hdrs = [h for h in (R_QHDR.match(x) for x in log) if h]
            done = any(R_QDONE.match(x) for x in log)
            raws = sorted(glob.glob(os.path.join(self.o["log_dir"], run + "-b[0-9][0-9].raw")))
            boot_no = int(hdrs[-1].group(2)) if hdrs else (int(raws[-1][-6:-4]) if raws else 1)
            S["label"] = hdrs[0].group(3) if hdrs else ""
            S["total"] = int(hdrs[0].group(4)) if hdrs else None
            cur_path = os.path.join(self.o["log_dir"], "%s-b%02d.raw" % (run, boot_no))
            stopfile = any("STOP file" in x for x in log[-3:])
            files = [logp] + raws
        else:
            run = os.path.basename(p.rstrip("/"))
            logp = os.path.join(p, "run.log")
            log = lines_of(logp)
            hr = next((R_HRUN.match(x) for x in log if R_HRUN.match(x)), None)
            hb = [h for h in (R_HBOOT.match(x) for x in log) if h]
            done = any(R_HEND.match(x) for x in log)
            raws = sorted(
                (os.path.join(p, fn) for fn in os.listdir(p) if re.fullmatch(r"boot-\d+\.log", fn))
                if os.path.isdir(p) else (),
                key=lambda fn: int(re.search(r"boot-(\d+)\.log$", fn).group(1)),
            )
            boot_no = int(hb[-1].group(1)) if hb else (
                int(re.search(r"boot-(\d+)\.log$", raws[-1]).group(1)) if raws else 1
            )
            S["label"] = ("%s: %s (card %s)" % (hr.group(1), hr.group(2), hr.group(4))) if hr else ""
            S["total"] = int(hr.group(3)) if (hr and hr.group(3)) else None
            cur_path = os.path.join(p, "boot-%02d.log" % boot_no)
            stopfile = os.path.exists(os.path.join(p, "STOP"))
            files = [logp] + raws
        S["run"], S["boot"] = run, boot_no
        boots = []
        for f in raws:
            b = parse_boot(lines_of(f))
            m_bn = re.search(r"(?:boot-|-b)(\d+)\.(?:log|raw)$", f)
            b["n"], b["path"] = (int(m_bn.group(1)) if m_bn else int(f[-6:-4])), f
            boots.append(b)
        S["boots"] = boots
        cur = next((b for b in boots if b["path"] == cur_path), None)
        gate = next((b["gate"] for b in reversed(boots) if b["gate"]), None)
        if gate is None:
            gate = (int(round(self.o["tmin_c"] * 10)), int(round(self.o["tstart_c"] * 10)) if self.o["tstart_c"] else None)
        tmax = next((b["tmax"] for b in reversed(boots) if b["tmax"]), None) or int(round(self.o["tmax_c"] * 10))
        S["gate"], S["tmax"] = gate, tmax
        for b in boots:
            for idx, t in b["temps"]:
                k = (run, b["n"], idx)
                if k not in self.seen_temp:
                    first = now if now - self.started > 1.5 else None
                    self.seen_temp[k] = first
                    if first:
                        self.temp_hist.append((now, t))
        del self.temp_hist[:-300]
        last = None
        for b in boots:
            if b["temps"]:
                last = (b, b["temps"][-1])
        S["temp"] = last[1][1] if last else None
        if last:
            k = (run, last[0]["n"], last[1][0])
            S["temp_age"] = (now - self.seen_temp[k]) if self.seen_temp.get(k) else (now - (mtime(last[0]["path"]) or now))
        else:
            S["temp_age"] = None
        pts = [(t0, v) for t0, v in self.temp_hist if now - t0 <= 120]
        S["trend"] = ((pts[-1][1] - pts[0][1]) / 10.0) / ((pts[-1][0] - pts[0][0]) / 60.0) \
            if len(pts) >= 2 and pts[-1][0] - pts[0][0] >= 15 else None
        shots = []
        run_first_seen = run not in self._seen_runs
        unseen = []
        for b in boots:
            for s in b["shots"]:
                if "key" in s:
                    k = (run, b["n"], s["line"])
                    if k not in self.shot_seen:
                        unseen.append((k, b))
        for idx, (k, b) in enumerate(unseen):
            bm = mtime(b["path"])
            fresh = (bm is not None) and ((now - bm) <= 5.0)
            if now - self.started <= 1.5:
                self.shot_seen[k] = None
            elif len(unseen) == 1:
                if not run_first_seen and not done:
                    self.shot_seen[k] = now
                else:
                    self.shot_seen[k] = now if (not done and fresh) else None
            elif run_first_seen:
                self.shot_seen[k] = None
            elif idx == len(unseen) - 1 and not done and fresh:
                self.shot_seen[k] = now
            else:
                self.shot_seen[k] = None
        self._seen_runs.add(run)
        for b in boots:
            for s in b["shots"]:
                if "key" in s:
                    k = (run, b["n"], s["line"])
                    s["seen"], s["boot"] = self.shot_seen[k], b["n"]
                    shots.append(s)
        S["shots"] = shots
        tally = {}
        for s in shots:
            tally[s["key"]] = tally.get(s["key"], 0) + 1
        S["tally"] = tally
        S["trips"] = [b["trip"] for b in boots if b["trip"]]
        S["resets"] = sum(b.get("resets", 0) for b in boots)
        S["adapt"] = next((b["adapt"] for b in reversed(boots) if b.get("adapt")), None)
        hold = next((b["hold"] for b in boots if b["hold"]), None)
        lm = max([mtime(f) or 0 for f in files] or [0])
        S["log_age"] = now - lm if lm else None
        act = self.screens_active()
        if act is None:
            act = not done and (S["log_age"] or 1e9) < 150
        S["active"] = act
        if hold:
            last_shot_key = shots[-1].get("key") if shots else ""
            if "STALL DSOV0 HELD" in hold:
                ph = ("HOLD", "STALL DSOV0 HOLD (NOT a burn window; GFW stalled). Review before touching the bench.")
            elif "GOLDILOCKS HELD" in hold and last_shot_key != "CRC44":
                ph = ("HOLD", "GOLDILOCKS / HOLD. Do not touch the bench or the fan; read the held state before anything.")
            else:
                ph = ("HOLD", "NON-GOLDILOCKS HOLD (%s; NOT a burn window). Review held state before anything." % (
                    last_shot_key or "review"))
        elif done and not act:
            ph = ("FINISHED", "run finished. %s" % ((boots[-1]["result"] or "") if boots else ""))
        elif stopfile and not act:
            ph = ("STOPPED", "run stopped by a STOP file")
        elif not act:
            ph = ("IDLE", "no run active (last log activity %s ago)" % ago(S["log_age"]))
        elif cur is None:
            up = self.bench_up()
            if up is False:
                ph = ("POWER CYCLE", "bench is OFF on purpose: clean power cycle before boot %d (normally 60-90 s)" % boot_no)
            elif up:
                ph = ("BENCH BOOTING", "bench is on the network; the runner is connecting for boot %d" % boot_no)
            else:
                ph = ("POWER CYCLE", "between boots: power cycle or bench booting (boot %d)" % boot_no)
        else:
            p_ = cur["phase"]
            if cur["end"] or p_ in ("tripped", "toohot", "gatefail", "stopped"):
                if p_ == "tripped":
                    ph = ("TRIPPED", "safety trip: %s. Power cycle next." % trip_words(cur["trip"]))
                elif p_ == "toohot":
                    ph = ("TOO HOT", "the runner stopped at the temperature cap. Fan UP.")
                elif p_ == "gatefail":
                    ph = ("GATE TIMEOUT", "the card never reached the gate band in time")
                elif p_ == "stopped":
                    ph = ("STOPPED", cur["result"] or "stopped")
                else:
                    ph = ("BOOT ENDED", "boot %d finished: %s" % (boot_no, (cur["result"] or "")[:70]))
            elif p_ == "shooting":
                ph = ("SHOOTING", "firing shot %d of this boot" % (len([s for s in cur["shots"] if "key" in s]) + 1))
            elif p_ == "gate":
                ph = ("TEMP GATE", "waiting for the card to reach the band before shooting")
            elif p_ in ("preflight", "identity"):
                ph = ("PREFLIGHT", "checking the Pico, the plan and the card identity")
            else:
                ph = ("BENCH BOOTING", "runner starting")
        S["phase"] = ph
        if self.phase_key != ph[0]:
            self.phase_key, self.phase_t = ph[0], now
        S["phase_age"] = now - self.phase_t if now - self.started > 1.5 else None
        self._apply_temp_state(S, now)
        return S


def ago(sec):
    if sec is None:
        return "?"
    sec = int(max(0, sec))
    return "%ds" % sec if sec < 90 else "%dm%02ds" % (sec // 60, sec % 60)


def degc(raw):
    return "--" if raw is None else "%.1f C" % (raw / 10.0)


def fan_cue(S):
    t, g, tmax, ph = S.get("temp"), S.get("gate"), S.get("tmax"), S["phase"][0]
    live = S.get("temp_source") == "live"
    stale = bool(S.get("temp_stale"))
    if t is None or not g:
        return ("2", "no reading yet")
    lo, hi = g
    hi = hi if hi else 10**6
    tr = S.get("trend")
    if ph in ("POWER CYCLE", "BENCH BOOTING"):
        return ("2", "no live reading while the bench is off or booting (STALE: last %s, %s ago)"
                % (degc(t), ago(S.get("temp_age"))))
    if ph in ("IDLE", "FINISHED", "STOPPED"):
        if live:
            if tmax and t >= tmax - 10:
                return ("31", "idle, live: near or over the cap (%s): fan UP now" % degc(tmax))
            if t < lo:
                return ("33", "idle, live: below band (need %s+): fan DOWN a notch to warm up" % degc(lo))
            if t > hi:
                return ("33", "idle, live: above band (need <= %s): fan UP a notch to cool" % degc(hi))
            return ("32", "idle, live: in band (%s)" % degc(t))
        return ("2", "no live reading while %s (STALE: last %s, %s ago)" % (ph.lower(), degc(t), ago(S.get("temp_age"))))
    if ph == "HOLD":
        if live:
            return ("35;1", "leave the fan exactly as it is (live %s)" % degc(t))
        return ("35;1", "leave the fan exactly as it is (last log %s, STALE %s old)" % (degc(t), ago(S.get("temp_age"))))
    stale_tag = (" [STALE %s old]" % ago(S.get("temp_age"))) if stale else ""
    if ph == "TOO HOT" or (tmax and t >= tmax - 10):
        return ("31", "near or over the cap (%s): fan UP now%s" % (degc(tmax), stale_tag))
    if ph in ("TEMP GATE", "PREFLIGHT"):
        if t < lo:
            if tr is not None and tr > 0.3:
                return ("33", "warming toward the band (need %s+), leave it%s" % (degc(lo), stale_tag))
            return ("33", "too COOL to start (need %s+): fan DOWN a notch%s" % (degc(lo), stale_tag))
        if t > hi:
            if tr is not None and tr < -0.3:
                return ("33", "cooling toward the band (need <= %s), leave it%s" % (degc(hi), stale_tag))
            return ("33", "too WARM to start (need <= %s): fan UP a notch%s" % (degc(hi), stale_tag))
        return ("32", "in the band, shooting should start%s" % stale_tag)
    if t > hi + 8:
        return ("33", "running warm (band tops at %s): fan UP a notch%s" % (degc(hi), stale_tag))
    if t < lo - 8:
        return ("33", "running cool (band starts at %s): fan DOWN a notch%s" % (degc(lo), stale_tag))
    return ("32", "OK, in band%s" % stale_tag)


PH_COLOR = {"SHOOTING": "32", "TEMP GATE": "33", "PREFLIGHT": "36", "BENCH BOOTING": "36", "POWER CYCLE": "36",
            "TRIPPED": "31", "TOO HOT": "31", "GATE TIMEOUT": "31", "BOOT ENDED": "33", "HOLD": "35;1",
            "FINISHED": "1", "IDLE": "2", "STOPPED": "2"}
KEY_COLOR = {"GOLDILOCKS": "35;1", "HOLD": "35;1", "light": "32", "lightPLM": "33", "CRC44": "36", "over": "33",
             "dsov0": "36", "crcfault": "33", "lost": "31", "poison": "31", "under": "2", "booting": "2",
             "mistimed": "33"}
ORDER = ["light", "lightPLM", "CRC44", "dsov0", "over", "crcfault", "under", "lost", "poison", "booting",
         "partial", "mistimed", "other"]
NAMES = {"lightPLM": "light-PLM", "dsov0": "DSOV0-other", "crcfault": "CRC-fault"}


def panel(S, tick, color):
    def c(code, s):
        return "\033[%sm%s\033[0m" % (code, s) if color else s
    W = max(60, min(110, shutil.get_terminal_size((100, 30)).columns))
    L = [c("1", "CiMP watch  %s   boot %s   %s %s" % (S.get("run") or "-", S.get("boot", "-"),
                                                  time.strftime("%H:%M:%S"), "|/-\\"[tick % 4]))]
    if S.get("label"):
        L.append(c("2", "  " + S["label"][:W - 4]))
    L.append(c("2", "-" * min(W, 78)))
    name, words = S["phase"]
    pa = (" (%s)" % ago(S["phase_age"])) if S.get("phase_age") is not None else ""
    L.append("PHASE  " + c(PH_COLOR.get(name, "1"), name) + pa)
    L.append("       " + words[:W - 8])
    t, tr = S.get("temp"), S.get("trend")
    trs = "" if tr is None else ("  rising %+.1f C/min" % tr if tr > 0.05 else "  falling %+.1f C/min" % tr if tr < -0.05 else "  steady")
    g = S.get("gate")
    band = ("   band %s - %s" % (degc(g[0]), degc(g[1]) if g[1] else "open")) if g else ""
    cap = ("   cap %s" % degc(S["tmax"])) if S.get("tmax") else ""
    if S.get("temp_source") == "live" and t is not None:
        t_str = c("32;1", degc(t)) + "  " + c("32", "LIVE") + c("2", " (%s old)" % ago(S.get("temp_age")))
        if S.get("live_temp_note"):
            t_str += c("2", " [%s]" % S["live_temp_note"])
    elif S.get("temp_stale") and t is not None:
        if S.get("live_temp_note"):
            hint = "; %s" % S["live_temp_note"]
        elif name == "HOLD":
            hint = "; not polled during HOLD"
        elif not S.get("live_temp_on") and name == "IDLE":
            hint = "; --live-temp to poll"
        else:
            hint = ""
        t_str = c("2", degc(t)) + "  " + c("33", "STALE") + c("2", " (%s old; not live%s)" % (ago(S.get("temp_age")), hint))
    elif t is None and S.get("live_temp_note"):
        t_str = c("2", "--  (live-temp: %s)" % S["live_temp_note"])
    else:
        t_str = c("1", degc(t)) + (c("2", "  (%s old)" % ago(S.get("temp_age"))) if t is not None else "")
    L.append("TEMP   " + t_str + trs + band + cap)
    col, cue = fan_cue(S)
    L.append("FAN    " + c(col, cue))
    shots, tot = S.get("shots", []), S.get("total")
    L.append("RUN    %d shots fired%s   boots %d   trips %d%s" % (len(shots), (" of %d" % tot) if tot else "",
                                                                 len(S.get("boots", [])), len(S.get("trips", [])),
                                                                 ("   poison resets %d" % S["resets"]) if S.get("resets") else ""))
    ad = S.get("adapt")
    if ad:
        extra_ad = []
        if ad.get("trough"):
            extra_ad.append("trough=%s" % ad["trough"])
        if ad.get("d_card"):
            extra_ad.append("d_card=%s" % ad["d_card"])
        if ad.get("reason"):
            extra_ad.append("reason=%s" % ad["reason"])
        tail_ad = (" " + " ".join(extra_ad)) if extra_ad else ""
        L.append("ADAPT  regime=%s phase=%s arm=%s v_hint=%s arms=%s tier=%s%s" % (
            ad.get("regime", "-"), ad.get("phase", "-"), ad.get("arm", "-"),
            ad.get("v_hint", "-"), ad.get("arms", "-"), ad.get("tier", "-"), tail_ad))
    L.append(c("2", "-" * min(W, 78)))
    L.append(c("2", "last shots (newest last)            v / restore / delay   temp   outcome"))
    for s in shots[-8:]:
        when = time.strftime("%H:%M:%S", time.localtime(s["seen"])) if s.get("seen") else "  (earlier)"
        knob = "%d/vr%d/d%d%s" % (s["v"], s["vr"], s["delay"], " dither" if s.get("dither") else "")
        L.append("  %-10s b%-2d %-24s %6s  %s" % (when, s.get("boot", 0), knob,
                 ("%.1f" % (s["temp"] / 10.0)) if s.get("temp") else "--", c(KEY_COLOR.get(s["key"], "0"), s["words"])))
    if not shots:
        L.append(c("2", "  (no shots yet this run)"))
    ta = S.get("tally", {})
    parts = ["%s %d" % (NAMES.get(k, k), ta[k]) for k in ORDER if ta.get(k)]
    L.append(c("2", "-" * min(W, 78)))
    gl = ta.get("GOLDILOCKS", 0)
    L.append("TALLY  " + ("  ".join(parts) if parts else "-") + "   " + c("35;1" if gl else "2", "goldilocks %d" % gl))
    if S.get("trips"):
        L.append(c("2", "trips: ") + "; ".join(trip_words(x) for x in S["trips"][-3:])[:W - 8])
    foot_mode = ("--live-temp: non-blocking /run/lock/vfi-pico.lock, polled only when idle (never during HOLD)"
                 if S.get("live_temp_on") else "read-only: log files + ping; never opens the Pico")
    L.append(c("2", "log activity %s ago   |   %s" % (ago(S.get("log_age")), foot_mode)))
    return "\n".join(x[:W + 30] for x in L)


def log_line(S):
    name, words = S["phase"]
    _, cue = fan_cue(S)
    last = S["shots"][-1] if S.get("shots") else None
    ls = (" | last %d/vr%d: %s" % (last["v"], last["vr"], last["words"])) if last else ""
    t = S.get("temp")
    ts = degc(t)
    if t is not None:
        if S.get("temp_source") == "live":
            ts = "%s LIVE" % ts
        elif S.get("temp_stale"):
            ts = "%s STALE(%s)" % (ts, ago(S.get("temp_age")))
    note = S.get("live_temp_note")
    ltn = (" | live-temp: %s" % note) if (S.get("live_temp_on") and note == "not polled during HOLD") else ""
    return "%s  %-13s %-18s %s | fan: %s%s%s" % (time.strftime("%H:%M:%S"), name, ts, words[:60], cue, ltn, ls)


def watch_loop(opts, mode, color):
    w = Watch(opts)
    tick, last = 0, {"txt": None, "t": 0.0}
    belled = False
    if mode == "panel":
        sys.stdout.write("\033[?25l")
    try:
        while True:
            try:
                S = w.snapshot()
                out = panel(S, tick, color) if mode != "log" else None
            except Exception as e:      # keep watching whatever a log line looks like
                S, out = None, "cimp watch: parse error (%s); still watching" % e
            if S and (S["phase"][0] == "HOLD" or S.get("tally", {}).get("GOLDILOCKS")) and not belled:
                belled = True
                sys.stdout.write("\a")
            if mode == "once":
                print(out if out else log_line(S))
                return 0
            if mode == "log":
                if S:
                    ln = log_line(S)
                    key = ln.split(None, 1)[1]
                    if key != last["txt"] or time.time() - last["t"] > 20:
                        print(ln, flush=True)
                        last.update(txt=key, t=time.time())
                else:
                    print(out, flush=True)
            else:
                sys.stdout.write("\033[H" + "\n".join(x + "\033[K" for x in out.split("\n")) + "\033[J")
                sys.stdout.flush()
            tick += 1
            time.sleep(opts["refresh_s"])
    except KeyboardInterrupt:
        return 0
    finally:
        if mode == "panel":
            sys.stdout.write("\033[?25h\n")


def _watch_live_temp_gate(a, eff, cards):
    """Fail-closed gate before `watch --live-temp` opens the Pico. Returns (refusal, live_macs, gen, env)."""
    if eff["runner_host"] != "local" and not a.here:
        return ("REFUSED: --live-temp opens the Pico and rechecks this machine's bench state before every poll, so it "
                "cannot run through runner_host=%s. NEXT: drop --live-temp (log temps still show), or press [O] in "
                "./cimp start on this machine" % eff["runner_host"]), [], None, None
    if _is_null_or_special_config():
        return ("REFUSED: --live-temp needs the cimp config that holds this bench's identity and burnstate "
                "(CIMP_CONFIG=/dev/null has none). NEXT: run ./cimp watch --live-temp where ./cimp config set up "
                "the bench, or drop --live-temp"), [], None, None
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    self_mod = sys.modules[__name__]
    ok_id, id_msg = cp.require_bench_identity(self_mod, a.profile, cfg=eff)
    if not ok_id:
        return id_msg, [], None, None
    try:
        ok_unid, unid_msg = cp.check_unidentified_owed_records(self_mod, profile=a.profile)
        if not ok_unid:
            return unid_msg, [], None, None
        gen, benv, batch = bench_env(a.profile, eff, cards)
        gate = cp.enforce_bench_gate(
            self_mod, a.profile, eff,
            allow_cached=False, require_reach=True, action="live-temp",
            card_label=eff.get("card", ""), env=benv, batch=batch, cards=cards,
            check_owed=True, check_armed=True, check_verify=True, check_suspect=False,
            check_replan=False, check_extended=True,
        )
    except cp.BenchIdentityConflictError as e:
        return str(e), [], None, None
    if not gate["ok"]:
        return gate["error"], [], None, None
    return "", list(gate.get("live_macs") or []), gen, benv


def cmd_watch(a):
    eff, src, cards = resolve(a.profile, {"log_dir": a.log_dir})
    mode = "once" if a.once else ("log" if (a.log or not sys.stdout.isatty()) else "panel")
    color = sys.stdout.isatty() and not a.no_color
    live = bool(getattr(a, "live_temp", False))
    live_macs, gen, benv = [], None, None
    if live:
        why, live_macs, gen, benv = _watch_live_temp_gate(a, eff, cards)
        if why:
            print(why)
            return 1
    if eff["runner_host"] != "local" and not a.here:
        # run this file on the runner host, where the logs are; it needs python3 there and nothing else
        args = ["watch", "--here", "--log-dir", eff["log_dir"]]
        args += ["--once"] if a.once else (["--log"] if mode == "log" else [])
        args += ["--no-color"] if not color else []
        env = " ".join("CIMP_%s=%s" % (k.upper(), shell_q(eff[k])) for k in
                       ("bench_host", "bench_addr", "bench_py", "pico_port", "run_screens",
                        "tmin_c", "tstart_c", "tmax_c", "refresh_s") if eff[k] != "")
        if not eff["bench_addr"] and eff["bench_host"]:
            env += " CIMP_BENCH_ADDR=%s" % shell_q(eff["bench_host"])
        remote = "%s CIMP_CONFIG=/dev/null python3 - %s" % (env, " ".join(shell_q(x) for x in args))
        with open(os.path.abspath(__file__), "rb") as f:
            return subprocess.run(["ssh"] + (["-tt"] if mode == "panel" else []) + [eff["runner_host"], remote],
                                  stdin=f).returncode
    opts = {"log_dir": abs_log_dir(eff), "run_screens": eff["run_screens"],
            "bench_host": eff["bench_host"], "bench_addr": eff["bench_addr"] or eff["bench_host"],
            "bench_py": eff["bench_py"], "pico_port": eff["pico_port"], "ssh_auth": eff["ssh_auth"],
            "tmin_c": eff["tmin_c"], "tstart_c": eff["tstart_c"], "tmax_c": eff["tmax_c"],
            "refresh_s": max(0.2, eff["refresh_s"]),
            "live_temp": live,
            "live_temp_interval": max(2.0, float(getattr(a, "live_temp_interval", 5.0))),
            "pico_lock": os.environ.get("VFI_PICO_LOCK", "/run/lock/vfi-pico.lock")}
    if live:
        import cimp_plan as cp  # noqa: E402  (on sys.path after the gate)
        self_mod = sys.modules[__name__]
        opts["ssh_bin"] = gen["bin"]
        if benv.get("SSHPASS"):
            opts["ssh_cred"] = benv["SSHPASS"]
        opts["live_gate"] = lambda: cp.live_temp_local_refusal(
            self_mod, a.profile, eff.get("card", ""), cfg=eff, live_macs=live_macs)
    return watch_loop(opts, mode, color)


# ------------------------------------------------------------------ hunt (the hunter, wired to this profile)
def _hunt_args_before_dd(args):
    out = []
    for tok in args:
        if tok == "--":
            break
        out.append(tok)
    return out


def _check_hunt_execute_flags(args):
    for tok in _hunt_args_before_dd(args):
        if not tok.startswith("--") or tok == "--":
            continue
        opt = tok.split("=", 1)[0]
        if (opt == "--execute" and "=" in tok) or (len(opt) >= 3 and "--execute".startswith(opt) and opt != "--execute"):
            raise SystemExit("REFUSED: spell --execute in full (abbreviated flags are not allowed)")


def _card_plan_hashes(cards, card_label):
    """Extract (plan_sha256, snapshot_sha256, snapshot_path) from a card profile dict when available."""
    cc = (cards or {}).get(card_label, {}) if card_label else {}
    psha = str(cc.get("plan_sha256") or "").strip().lower()
    ssha = str(cc.get("snapshot_sha256") or "").strip().lower()
    plan_local = (cc.get("plan_local") or "").strip()
    die_dump = (cc.get("die_dump") or "").strip()
    snap_p = os.path.join(plan_local, die_dump) if (plan_local and die_dump) else ""
    if not psha and plan_local and cc.get("plan_files"):
        others = [f for f in str(cc.get("plan_files") or "").split() if f != die_dump]
        if len(others) == 1:
            cand_p = os.path.join(plan_local, others[0])
            if os.path.isfile(cand_p):
                if os.path.join(TOOLS, "burn") not in sys.path:
                    sys.path.insert(0, os.path.join(TOOLS, "burn"))
                import ffcheck as fc  # noqa: E402
                try:
                    psha = fc.sha256_file(cand_p).strip().lower()
                except OSError:
                    pass
    if not ssha and snap_p and os.path.isfile(snap_p):
        if os.path.join(TOOLS, "burn") not in sys.path:
            sys.path.insert(0, os.path.join(TOOLS, "burn"))
        import ffcheck as fc  # noqa: E402
        try:
            ssha = fc.sha256_file(snap_p).strip().lower()
        except OSError:
            pass
    return psha, ssha, snap_p


def _hunt_selected_card(args, default_card=""):
    toks = _hunt_args_before_dd(args)
    chosen = default_card or ""
    i = 0
    while i < len(toks):
        t = toks[i]
        if t == "--card" and i + 1 < len(toks):
            chosen = toks[i + 1]
            i += 2
            continue
        if t.startswith("--card="):
            chosen = t.split("=", 1)[1]
        i += 1
    return chosen


def _check_hunt_burnstate_gate(profile, card_label="", cfg=None, cards=None, live_macs=None):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    self_mod = sys.modules[__name__]
    ok_unid, unid_msg = cp.check_unidentified_owed_records(self_mod, profile=profile)
    if not ok_unid:
        raise SystemExit(unid_msg)
    try:
        ok_ext, ext_msg = cp.check_no_extended_state(self_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    except cp.BenchIdentityConflictError as e:
        raise SystemExit(str(e))
    if not ok_ext:
        raise SystemExit(ext_msg)
    bs = cp.load_burnstate(self_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    armed_bid = (bs.get("armed_boot_id") or "").strip()
    if armed_bid == "__corrupt__":
        raise SystemExit(cp._format_corrupt_refusal(bs.get("_corrupt_paths")))
    if armed_bid == "__unsupported_format__":
        raise SystemExit(cp._format_unsupported_format_refusal(
            bs.get("unsupported_format"), bs.get("_unsupported_paths"),
        ))
    if armed_bid == "__conflict__":
        raise SystemExit(cp._format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", profile))
    pp_list = cp._extract_partial_pending_list(bs)
    if pp_list:
        raise SystemExit("REFUSED: " + cp.format_partial_pending_warning(pp_list[0]))
    if armed_bid:
        src_note = cp._format_source_suffix(bs.get("_matched_sources"))
        raise SystemExit(
            "REFUSED: bench was armed/burned on boot %s (%s); cold-cycle via Stage 7 [C] or ./cimp cycle "
            "before starting a new hunt (never delete bench-burnstate.json by hand)%s"
            % (armed_bid[:12], bs.get("reason") or "session", src_note))
    ok_verify, verify_msg = cp.check_verify_not_owed(self_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    if not ok_verify:
        raise SystemExit(verify_msg)
    ok_susp, susp_msg = cp.check_not_suspect(self_mod, profile, card_label, cfg=cfg, live_macs=live_macs)
    if not ok_susp:
        raise SystemExit(susp_msg)
    psha, ssha, snap_p = _card_plan_hashes(cards, card_label)
    ok_mf, mf_msg = cp.check_media_functional_not_owed(
        self_mod, profile, card_label, cfg=cfg, snapshot_path=snap_p, live_macs=live_macs,
    )
    if not ok_mf:
        raise SystemExit(mf_msg)
    ok_rp, rp_msg = cp.check_plan_not_abandoned(
        self_mod, profile, plan_sha256=psha, snapshot_sha256=ssha,
        snapshot_path=snap_p, card_label=card_label, cfg=cfg, live_macs=live_macs,
    )
    if not ok_rp:
        raise SystemExit(rp_msg)


def _hunt_log_dir_from_args(args):
    before_dd = _hunt_args_before_dd(args)
    out = ""
    i = 0
    while i < len(before_dd):
        tok = before_dd[i]
        if tok == "--log-dir" and i + 1 < len(before_dd):
            out = before_dd[i + 1]
            i += 2
            continue
        if tok.startswith("--log-dir="):
            out = tok.split("=", 1)[1]
        i += 1
    return out


def cmd_hunt(a, rest):
    args = list(rest)
    _check_hunt_execute_flags(args)
    sys.path.insert(0, os.path.join(TOOLS, "hunter"))
    import goldilocks_hunt as gh  # noqa: E402
    before_dd = _hunt_args_before_dd(args)
    is_bench_offline = bool(args and args[0] == "bench-speed" and "--parse-logs" in before_dd)
    is_profiled_subcmd = bool(args and args[0] in ("run", "bench-speed") and not is_bench_offline)
    is_execute = bool(is_profiled_subcmd and "--execute" in before_dd)
    eff = {}
    cards = {}
    hunt_card = ""
    if is_profiled_subcmd and not any(x in ("-h", "--help") for x in before_dd):
        eff, src, cards = resolve(a.profile)
        hunt_card = _hunt_selected_card(args, eff.get("card", ""))
        if is_execute:
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_plan as cp  # noqa: E402
            ok_id, id_msg = cp.require_bench_identity(sys.modules[__name__], a.profile, cfg=eff)
            if not ok_id:
                raise SystemExit(id_msg)
            _check_hunt_burnstate_gate(a.profile, hunt_card, cfg=eff, cards=cards)
        probs = check_required(eff, cards)
        if probs and is_execute:
            raise SystemExit("cimp hunt run --execute: fix the profile first (%s); cimp config" % "; ".join(probs))
        gen = generate(a.profile, eff, cards)
        os.environ["BENCH_CONF"] = gen["bench_conf"]
        os.environ["NO_ON_HOLD"] = "1"   # cimp hunt never burns or runs an ON_HOLD hook
        os.environ["PATH"] = gen["bin"] + os.pathsep + os.environ.get("PATH", "")
        prof_tmin = str(int(round(eff["tmin_c"] * 10)))
        prof_tstart = str(int(round(eff["tstart_c"] * 10))) if eff["tstart_c"] else ""
        env_temp_overrides = []
        if "TMIN" in os.environ and os.environ["TMIN"] != prof_tmin:
            env_temp_overrides.append("TMIN=%s (profile tmin_c=%.1f -> %s)" % (os.environ["TMIN"], eff["tmin_c"], prof_tmin))
        if "TSTART" in os.environ and os.environ["TSTART"] != prof_tstart:
            env_temp_overrides.append("TSTART=%s (profile tstart_c=%.1f -> %s)" % (
                os.environ["TSTART"], eff["tstart_c"], prof_tstart or "open"))
        os.environ.setdefault("TMIN", prof_tmin)
        if prof_tstart:
            os.environ.setdefault("TSTART", prof_tstart)
        os.environ.setdefault("TCAP", str(eff["tcap_s"]))
        if eff.get("ssh_auth") == "password":
            ensure_session_ssh_password(a.profile, eff)
            pw = ssh_password(a.profile)
            if pw:
                os.environ["SSHPASS"] = pw
            else:
                os.environ.pop("SSHPASS", None)
        else:
            os.environ.pop("SSHPASS", None)
        if eff["card"]:
            # argparse uses the last occurrence, so an explicit card takes precedence.
            args[1:1] = ["--card", eff["card"]]
        if not any(x == "--log-dir" or x.startswith("--log-dir=") for x in args) and eff["runner_host"] == "local":
            stamp = time.strftime("%Y%m%dT%H%M%S")
            args += ["--log-dir", os.path.join(abs_log_dir(eff), "run-%s" % stamp)]
        if not (args and args[0] == "bench-speed" and "--json" in before_dd):
            print("cimp: bench.conf %s, ssh via %s, gate %s..%s raw" % (gen["bench_conf"], gen["bin"], os.environ["TMIN"],
                                                                         os.environ.get("TSTART", "open")))
            if env_temp_overrides:
                print("cimp: WARNING: shell env overrides profile temp gate: %s (unset TMIN TSTART to use profile)" % (
                    "; ".join(env_temp_overrides)))
    is_hunt_run = bool(is_execute and args and args[0] == "run")
    hunt_log_dir = _hunt_log_dir_from_args(args) if is_hunt_run else ""
    if is_hunt_run:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_telemetry as ct  # noqa: E402
        ct.maybe_prompt_telemetry_cli(sys.modules[__name__])
    lock_fd = None
    if is_execute:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_plan as cp  # noqa: E402
        try:
            lock_fd = acquire_controller_lock(a.profile)
        except cp.BenchIdentityConflictError as e:
            raise SystemExit(str(e))
    try:
        if is_execute:
            with cp.bench_locked(sys.modules[__name__], a.profile, cfg=eff, non_blocking=True):
                _g, benv, batch = bench_env(a.profile, eff, cards)
                psha, ssha, snap_p = _card_plan_hashes(cards, hunt_card)
                try:
                    gate = cp.enforce_bench_gate(
                        sys.modules[__name__], a.profile, eff,
                        allow_cached=False, require_reach=True, action="hunt",
                        card_label=hunt_card, env=benv, batch=batch, cards=cards,
                        check_owed=True, check_extended=True,
                        plan_sha256=psha, snapshot_sha256=ssha, snapshot_path=snap_p,
                    )
                except cp.BenchIdentityConflictError as e:
                    raise SystemExit(str(e))
                if not gate["ok"]:
                    raise SystemExit(gate["error"])
                _check_hunt_burnstate_gate(
                    a.profile, hunt_card, cfg=gate["eff_live"], cards=cards, live_macs=gate["live_macs"],
                )
                rc = gh.main(args)
            if is_hunt_run and hunt_log_dir:
                try:
                    if HERE not in sys.path:
                        sys.path.insert(0, HERE)
                    import cimp_telemetry as ct  # noqa: E402
                    ct.submit_hunt_telemetry(hunt_log_dir, sys.modules[__name__], quiet_skip=True)
                except Exception:
                    pass
            return rc
        return gh.main(args)
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


def cmd_plan(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan  # noqa: E402
    # --snap touches the bench even with --inspect-only, so it always takes the owed-state pre-gate.
    readonly = "--snap" not in rest and any(x in ("--inspect-only", "-h", "--help") for x in rest)
    if not readonly:
        eff, _src, _cards = resolve(a.profile)
        self_mod = sys.modules[__name__]
        try:
            ok_unid, unid_msg = cimp_plan.check_unidentified_owed_records(self_mod, profile=a.profile)
            if not ok_unid:
                print(unid_msg)
                return 1
            ok_ext, ext_msg = cimp_plan.check_no_extended_state(self_mod, a.profile, eff.get("card", ""), cfg=eff)
            if not ok_ext:
                print(ext_msg)
                return 1
            ok_v, msg_v = cimp_plan.check_verify_not_owed(self_mod, a.profile, eff.get("card", ""), cfg=eff)
            if not ok_v:
                print(msg_v)
                return 1
        except cimp_plan.BenchIdentityConflictError as e:
            print(str(e))
            return 1
    return cimp_plan.main(sys.modules[__name__], a.profile, rest)


def cmd_burn(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_burn  # noqa: E402
    return cimp_burn.main(sys.modules[__name__], a.profile, rest)


def burnstate_parser():
    """Parser for `cimp burnstate ...` (rebind takes its own --profile)."""
    ap = argparse.ArgumentParser(
        prog="cimp burnstate",
        description="Inspect or manage persisted bench burnstate.",
        allow_abbrev=False,
    )
    sub = ap.add_subparsers(dest="bs_cmd", required=True)

    sp_show = sub.add_parser("show", help="print current persisted bench-burnstate.json (read-only)", allow_abbrev=False)
    sp_show.add_argument("--json", action="store_true", help="print raw JSON only")
    sp_show.add_argument("--check-anchor", action="store_true", help="also verify remote <bench_dir>/bench_id over SSH")

    sp_cv = sub.add_parser(
        "clear-verify",
        help="owner-only: replace owed verify_required with a suspect record after verified cold cycle",
        allow_abbrev=False,
    )
    sp_cv.add_argument("--card", required=True, help="card label (must type exact ABANDON <card>)")

    sp_as = sub.add_parser(
        "ack-suspect",
        help="owner-only: acknowledge prior burn fault suspect record and unblock bench",
        allow_abbrev=False,
    )
    sp_as.add_argument("--card", required=True, help="card label (must type exact SUSPECT)")

    sp_am = sub.add_parser(
        "ack-media",
        help="owner-only: acknowledge functional media tests passed after rc=7/8 verify and unblock card",
        allow_abbrev=False,
    )
    sp_am.add_argument("--card", required=True, help="card label (must type exact MEDIA OK <card>)")

    sp_br = sub.add_parser(
        "bind-replan",
        help="owner-only: bind a die-less legacy replan_required to the die of its fresh post-abandon capture",
        allow_abbrev=False,
    )
    sp_br.add_argument("--card", required=True, help="abandoned card label (must type exact REPLAN <card>)")

    sp_rb = sub.add_parser(
        "rebind",
        help="owner-only: rebind conflicting bench-state files to a profile while preserving all owed state",
        allow_abbrev=False,
    )
    sp_rb.add_argument("--profile", dest="rebind_profile", default=None,
                       help="profile name to rebind to (default: active --profile)")

    return ap


def cmd_burnstate(a, rest):
    """Inspect or manage persisted bench burnstate (show, owner-only clear-verify, ack-suspect, ack-media, bind-replan, and rebind)."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402

    ap = burnstate_parser()
    ba = ap.parse_args(rest)
    self_mod = sys.modules[__name__]
    try:
        eff, _src, cards = resolve(a.profile)
    except SystemExit:
        eff, cards = {}, {}

    if ba.bs_cmd == "show":
        path = cp.burnstate_path(self_mod, a.profile)
        ident = cp._bench_identity(self_mod, a.profile, cfg=eff)
        acache = cp.load_anchor_cache(self_mod, a.profile)
        bs = cp.load_burnstate(self_mod, a.profile, cfg=eff)
        clean_bs = cp._strip_runtime_keys(bs)
        unid_owed = cp.find_unidentified_owed_records(self_mod, profile=a.profile)
        anchor_rc = 0
        if ba.json:
            print(json.dumps(clean_bs, indent=2, sort_keys=True))
            return 0

        armed_s = (bs.get("armed_boot_id") or "").strip()
        vr_list = cp._extract_vr_list(bs) if armed_s not in cp._SENTINEL_ARMED else []
        susp_list = cp._extract_susp_list(bs) if armed_s not in cp._SENTINEL_ARMED else []
        rp_list = cp._extract_replan_list(bs) if armed_s not in cp._SENTINEL_ARMED else []
        ret_plans = cp._extract_retired_plan_shas(bs) if armed_s not in cp._SENTINEL_ARMED else []
        ret_raws = cp._extract_retired_snap_raw_shas(bs) if armed_s not in cp._SENTINEL_ARMED else []
        ret_canons = cp._extract_retired_snap_canon_shas(bs) if armed_s not in cp._SENTINEL_ARMED else []
        sc_paths = list(bs.get("_retired_sidecar_paths") or [])
        ext_keys = cp._record_has_extended_state(bs)
        ext_sc = list(bs.get("_extended_sidecar_paths") or [])

        macs_str = ",".join(ident.get("mac_set") or []) or "none"
        print(
            "profile: %s | bench_id: %s | mac_set: %s | anchored: %s"
            % (
                a.profile,
                ident.get("bench_id") or "none",
                macs_str,
                "yes" if eff.get("bench_id_anchored") else "no",
            )
        )
        mf_list = cp._extract_media_owed_list(bs) if armed_s not in cp._SENTINEL_ARMED else []
        if acache.get("_corrupt"):
            print("anchor cache: CORRUPT (%s)" % acache["_corrupt"])
        else:
            cached = (acache.get("profiles") or {}).get(str(a.profile or "default"))
            if not isinstance(cached, dict):
                cached = None
                for m in ident.get("mac_set") or []:
                    cand = (acache.get("macs") or {}).get(m)
                    if isinstance(cand, dict) and (cand.get("live_macs") or cand.get("nic_macs") or cand.get("bench_id")):
                        cached = cand
                        break
            if isinstance(cached, dict) and (cached.get("bench_id") or cached.get("live_macs") or cached.get("nic_macs")):
                lm = cached.get("live_macs") or cached.get("nic_macs") or []
                print(
                    "anchor cache: bench_id=%s live_macs=%s"
                    % (cached.get("bench_id") or "none", ",".join(lm) or "none")
                )
            else:
                print("anchor cache: none")
        if getattr(ba, "check_anchor", False):
            if eff.get("bench_host"):
                _g, benv, batch = bench_env(a.profile, eff, cards)
                ok_a, msg_a = cp.check_remote_bench_id_gate(
                    self_mod, a.profile, eff.get("card", ""), benv, batch, eff,
                    require_reach=True, check_owed=False,
                )
                if ok_a:
                    print("remote anchor: OK (%s)" % (msg_a or "unanchored"))
                else:
                    print("remote anchor: %s" % msg_a)
                    anchor_rc = 1
            else:
                print("remote anchor: SKIP (no bench_host configured)")
        armed_disp = armed_s if armed_s in cp._SENTINEL_ARMED else (armed_s[:12] or "none")
        pp_list = cp._extract_partial_pending_list(bs)
        print(
            "state: armed=%s | verify_required=%d | suspect=%d | replan_required=%d | media_functional_owed=%d | "
            "partial_pending=%d | retired=%d plans/%d raw/%d canon (sidecar=%d)"
            % (
                armed_disp, len(vr_list), len(susp_list), len(rp_list), len(mf_list),
                len(pp_list), len(ret_plans), len(ret_raws), len(ret_canons), len(sc_paths),
            )
        )
        if ext_keys or ext_sc:
            print(
                "extended state: keys=%s | sidecars=%s"
                % (",".join(ext_keys) or "none", ",".join(os.path.basename(x) for x in ext_sc) or "none")
            )
        print("burnstate: %s" % path)
        if bs.get("_matched_sources"):
            print("matched sources (%d):" % len(bs["_matched_sources"]))
            for src_item in bs["_matched_sources"]:
                print("  - %s" % src_item)
        if bs.get("_corrupt_paths"):
            print("corrupt file(s): %s" % ", ".join(bs["_corrupt_paths"]))
        sc_warn = cp.sidecar_sync_warning(bs)
        if sc_warn:
            print("WARNING: %s" % sc_warn)
        try:
            _bsd = cp._bench_state_dir(self_mod, a.profile)
            ep_mirrors = sorted(
                fn for fn in os.listdir(_bsd) if fn.startswith(("ep-", "host-", "ipmi-")) and fn.endswith(".json")
            ) if (_bsd and os.path.isdir(_bsd)) else []
        except OSError:
            ep_mirrors = []
        if ep_mirrors:
            print(
                "WARNING: legacy ep-*/host-*/ipmi-* mirror file(s) present (%s): an older build has written this bench "
                "state; running older builds on state this build wrote is unsupported" % ", ".join(ep_mirrors)
            )
        if armed_s == "__corrupt__":
            print(cp._format_corrupt_refusal(bs.get("_corrupt_paths")))
        elif armed_s == "__unsupported_format__":
            print(cp._format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths")))
        elif armed_s == "__conflict__":
            print(cp._format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", a.profile))
            cinfo = cp.inspect_bench_conflicts(self_mod, a.profile, cfg=eff)
            owed_items = list(bs.get("_conflict_owed_summaries") or [])
            seen_p = {it.get("path") for it in owed_items if isinstance(it, dict)}
            for it in cinfo.get("file_summaries") or []:
                if it.get("path") not in seen_p:
                    owed_items.append(it)
                    seen_p.add(it.get("path"))
            if owed_items:
                print("owed state across conflicting/related files (%d):" % len(owed_items))
                for fs in owed_items:
                    ext_s = (", extended=%s" % ",".join(fs["extended"])) if fs.get("extended") else ""
                    cor_s = ", CORRUPT" if fs.get("corrupt") else ""
                    print(
                        "  - %s (armed=%s, verify_required=%d, suspect=%d, replan_required=%d%s%s)"
                        % (
                            fs.get("path") or "unknown",
                            (fs.get("armed_boot_id") or "")[:12] or "none",
                            fs.get("verify_required", 0),
                            fs.get("suspect", 0),
                            fs.get("replan_required", 0),
                            ext_s,
                            cor_s,
                        )
                    )
        else:
            for pp in pp_list:
                print(cp.format_partial_pending_warning(pp))
            for mf in mf_list:
                c_lbl = (mf.get("card") or "<card>").strip() or "<card>"
                die_s = (" die=%s" % mf["die_id_sha256"][:12]) if mf.get("die_id_sha256") else " die=legacy"
                print(
                    "media_functional_owed: card=%s%s verify_rc=%s after_boot_id=%s "
                    "(ack via ./cimp burnstate ack-media --card %s or Stage 7 [K], typing 'MEDIA OK %s')"
                    % (c_lbl, die_s, mf.get("verify_rc", 7), (mf.get("after_boot_id") or "")[:12] or "unknown", c_lbl, c_lbl)
                )
        if unid_owed:
            print("unidentified owed burnstate record(s) (%d):" % len(unid_owed))
            for urec in unid_owed:
                us = urec.get("summary") or {}
                ext_s = (", extended=%s" % ",".join(us["extended"])) if us.get("extended") else ""
                cor_s = ", CORRUPT" if us.get("corrupt") else ""
                print(
                    "  - %s (%s): armed=%s, verify_required=%d, suspect=%d, replan_required=%d%s%s"
                    % (
                        urec.get("source") or "unknown",
                        urec.get("path") or "",
                        (us.get("armed_boot_id") or "")[:12] or "none",
                        us.get("verify_required", 0),
                        us.get("suspect", 0),
                        us.get("replan_required", 0),
                        ext_s,
                        cor_s,
                    )
                )
        print(json.dumps(clean_bs, indent=2, sort_keys=True))
        return anchor_rc

    if ba.bs_cmd == "rebind":
        target_prof = validate_profile_name(ba.rebind_profile or a.profile)
        try:
            target_eff, _tsrc, _tcards = resolve(target_prof)
        except SystemExit:
            target_eff, _tcards = {}, {}
        ok_id, id_msg = cp.require_bench_identity(self_mod, target_prof, cfg=target_eff)
        if not ok_id:
            print(id_msg)
            return 1
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("REFUSED: cimp burnstate rebind requires an interactive terminal (TTY); never run non-interactively")
            return 1
        # Best-effort read-only NIC probe so REBIND stamps the bench's present NICs (non-USB and USB); falls back to
        # the cached NICs when the bench is unreachable, so an owner on a powered-off bench is never stranded.
        # The probe is used only when it proves it reached THIS profile's bench: a bench_id profile needs the probed
        # anchor to carry the same bench_id, and any configured MAC must be one of the probed NICs.
        rb_live: list = []
        rb_note = ""
        try:
            _rb_gen, rb_env, rb_batch = bench_env(target_prof, target_eff, _tcards)
            rb_id = cp.read_remote_bench_identity(rb_env, rb_batch, target_eff, timeout=12)
            if rb_id.get("ok_ssh") and not rb_id.get("err") and rb_id.get("live_macs"):
                rb_present = sorted(set(rb_id["live_macs"]) | set(rb_id.get("usb_macs") or ()))
                rb_cfg_ident = cp._identity_from_dict(target_eff)
                rb_cfg_id = rb_cfg_ident.get("bench_id") or ""
                rb_cfg_macs = set(rb_cfg_ident.get("mac_set") or ())
                rb_anchor = rb_id.get("bench_id") or ""
                if rb_cfg_id and rb_anchor != rb_cfg_id:
                    rb_note = (
                        "probed bench anchor bench_id %r does not match profile bench_id %r"
                        % (rb_anchor or "missing", rb_cfg_id)
                    )
                elif rb_cfg_macs and not (rb_cfg_macs & set(rb_present)):
                    rb_note = (
                        "probed bench NICs (%s) do not include configured MAC(s) %s"
                        % (",".join(rb_present), ",".join(sorted(rb_cfg_macs)))
                    )
                elif not rb_cfg_id and not rb_cfg_macs:
                    rb_note = "profile has no configured identity to verify the probed bench against"
                elif rb_anchor and not (set(rb_id.get("anchor_macs") or ()) & set(rb_id["live_macs"])):
                    # Same check as the live gate: an ID-only anchor or one bound to other NICs (cloned image or
                    # moved drive) is not proof that the probe reached this profile's bench.
                    rb_note = (
                        "probed bench anchor bench_id %r is %s" % (
                            rb_anchor,
                            "bound to other NICs (%s; cloned image or moved drive)" % ",".join(sorted(rb_id["anchor_macs"]))
                            if rb_id.get("anchor_macs") else "ID-only (no bound NICs)",
                        )
                    )
                else:
                    rb_live = rb_present
                    rb_note = "probed bench anchor bench_id %r" % (rb_anchor or "none")
            elif rb_id.get("ok_ssh"):
                rb_note = "bench identity probe failed (%s)" % (rb_id.get("err") or "no physical NICs reported")
        except (SystemExit, Exception):
            rb_live = []
        cinfo = cp.inspect_bench_conflicts(self_mod, target_prof, cfg=target_eff, live_macs=rb_live or None)
        print("Rebinding bench identity to profile %r:" % target_prof)
        if rb_live:
            print("Live bench NICs to stamp: %s (%s)" % (",".join(rb_live), rb_note))
        elif rb_note:
            print("Live bench NIC probe NOT used (%s); stamping the cached NICs only" % rb_note)
        if cinfo["conflicts"]:
            print("Detected conflict(s):")
            for cmsg in cinfo["conflicts"]:
                print("  - %s" % cmsg)
        if cinfo.get("unidentified_records"):
            print("Unidentified owed record(s) eligible for absorption:")
            for urec in cinfo["unidentified_records"]:
                us = urec.get("summary") or {}
                ext_s = (", extended=%s" % ",".join(us["extended"])) if us.get("extended") else ""
                cor_s = ", CORRUPT" if us.get("corrupt") else ""
                print(
                    "  - %s (%s): armed=%s, verify_required=%d, suspect=%d, replan_required=%d%s%s"
                    % (
                        urec.get("source") or "unknown",
                        urec.get("path") or "",
                        (us.get("armed_boot_id") or "")[:12] or "none",
                        us.get("verify_required", 0),
                        us.get("suspect", 0),
                        us.get("replan_required", 0),
                        ext_s,
                        cor_s,
                    )
                )
        if cinfo["file_summaries"]:
            print("Conflicting/related file(s) and owed state to be unioned & preserved:")
            for fs in cinfo["file_summaries"]:
                ext_s = (", extended=%s" % ",".join(fs["extended"])) if fs.get("extended") else ""
                print(
                    "  - %s (armed=%s, verify_required=%d, suspect=%d, replan_required=%d, media_functional_owed=%d%s)"
                    % (
                        fs["path"],
                        (fs.get("armed_boot_id") or "")[:12] or "none",
                        fs.get("verify_required", 0),
                        fs.get("suspect", 0),
                        fs.get("replan_required", 0),
                        fs.get("media_functional_owed", 0),
                        ext_s,
                    )
                )
        elif not cinfo.get("unidentified_records"):
            print("No conflicting bench-state files found on disk (rebind will still normalize & union active state).")
        _flush_tty_stdin()
        try:
            ans = input("Type REBIND %s to rebind bench-state files while preserving all owed state: " % target_prof)
        except (EOFError, KeyboardInterrupt):
            ans = ""
        try:
            ok, msg = cp.rebind_bench_identity(
                self_mod, target_prof, ans, source="cli", cfg=target_eff, live_macs=rb_live or None,
            )
        except (cp.BenchIdentityConflictError, SystemExit) as e:
            print(str(e))
            return 1
        print(msg)
        return 0 if ok else 1

    ok_id, id_msg = cp.require_bench_identity(self_mod, a.profile, cfg=eff)
    if not ok_id:
        print(id_msg)
        return 1
    ok_unid, unid_msg = cp.check_unidentified_owed_records(self_mod, profile=a.profile)
    if not ok_unid:
        print(unid_msg)
        return 1

    label = (ba.card or "").strip()
    if not label or not re.fullmatch(r"[A-Za-z0-9_]+", label):
        print("REFUSED: invalid card label %r (letters, digits and _ only)" % ba.card)
        return 1

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("REFUSED: cimp burnstate %s requires an interactive terminal (TTY); never run non-interactively" % ba.bs_cmd)
        return 1

    try:
        lock_fd = acquire_controller_lock(a.profile)
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return 1
    try:
        with cp.bench_locked(self_mod, a.profile, cfg=eff, non_blocking=True):
            ok_ext, ext_msg = cp.check_no_extended_state(self_mod, a.profile, label, cfg=eff)
            if not ok_ext:
                print(ext_msg)
                return 1
            bs = cp.load_burnstate(self_mod, a.profile, label, cfg=eff)
            armed_bid = (bs.get("armed_boot_id") or "").strip()
            if armed_bid == "__corrupt__":
                print(cp._format_corrupt_refusal(bs.get("_corrupt_paths")))
                return 1
            if armed_bid == "__unsupported_format__":
                print(cp._format_unsupported_format_refusal(bs.get("unsupported_format"), bs.get("_unsupported_paths")))
                return 1
            if armed_bid == "__conflict__":
                print(cp._format_conflict_refusal(bs.get("conflict") or "conflicting bench profiles", a.profile))
                return 1
            if armed_bid:
                pp_cur = cp._extract_partial_pending_list(bs)
                if pp_cur:
                    print("REFUSED: " + cp.format_partial_pending_warning(pp_cur[0]))
                else:
                    print("REFUSED: bench is still armed; run ./cimp cycle or Stage 7 [C] first")
                return 1

            if ba.bs_cmd == "clear-verify":
                vr_list = cp._extract_vr_list(bs)
                if not vr_list:
                    print("No verify_required active.")
                    return 1
                vr = None
                for cand in vr_list:
                    if (cand.get("card") or "").strip() == label:
                        vr = cand
                        break
                if vr is None:
                    for cand in vr_list:
                        if not (cand.get("card") or "").strip():
                            vr = cand
                            break
                if vr is None:
                    want_cards = sorted({(c.get("card") or "").strip() for c in vr_list if (c.get("card") or "").strip()})
                    print(
                        "REFUSED: --card %r does not match verify_required card %s; pass --card %s"
                        % (label, ", ".join(repr(x) for x in want_cards), want_cards[0])
                    )
                    return 1
                ok_can, why_can = cp.can_abandon_verify_entry(bs, vr, card_label=label)
                if not ok_can:
                    print(why_can)
                    return 1
                print("Stored verify_required:")
                print(json.dumps(vr, indent=2, sort_keys=True))
                lv_rc, lv_bid, lv_dsov = cp._resolve_vr_verify_meta(bs, vr)
                if lv_rc is not None or lv_dsov is not None or lv_bid:
                    if "last_verify_ts" in vr or "last_verify_detail" in vr:
                        lv_ts = vr.get("last_verify_ts") or "none"
                        lv_det = vr.get("last_verify_detail") or ""
                    else:
                        lv_ts = (bs.get("last_verify_ts") or "none") if len(vr_list) == 1 else "none"
                        lv_det = (bs.get("last_verify_detail") or "") if len(vr_list) == 1 else ""
                    print(
                        "Last verify attempt (this entry): rc=%s dsov=%s boot=%s at=%s detail=%s"
                        % (
                            lv_rc,
                            lv_dsov,
                            (str(lv_bid or ""))[:12] or "none",
                            lv_ts,
                            lv_det,
                        )
                    )
                else:
                    print("Last verify (this entry): none")
                _flush_tty_stdin()
                try:
                    ans = input("Type ABANDON %s to replace verify_required with a suspect record: " % label)
                except (EOFError, KeyboardInterrupt):
                    ans = ""
                ok, msg = cp.abandon_verify_required(
                    self_mod, a.profile, label, ans,
                    source="cli", cfg=eff,
                )
                print(msg)
                return 0 if ok else 1

            if ba.bs_cmd == "ack-media":
                _psha_m, _ssha_m, snap_p_m = _card_plan_hashes(cards, label)
                card_die = cp.snapshot_die_id_sha256(snap_p_m) if snap_p_m else ""
                mf_all = cp._extract_media_owed_list(bs)
                if not mf_all:
                    print("No media_functional_owed record active.")
                    return 1
                mf = None
                if card_die:
                    for m in mf_all:
                        if (m.get("die_id_sha256") or "").strip().lower() == card_die:
                            mf = dict(m)
                            break
                if mf is None:
                    for m in mf_all:
                        if (m.get("card") or "").strip() == label:
                            mf = dict(m)
                            break
                if mf is None:
                    for m in mf_all:
                        if not (m.get("card") or "").strip():
                            mf = dict(m)
                            break
                if mf is None:
                    want_cards = sorted({(m.get("card") or "").strip() for m in mf_all if (m.get("card") or "").strip()})
                    print(
                        "REFUSED: --card %r does not match active media_functional_owed card (%s)"
                        % (label, ", ".join(want_cards))
                    )
                    return 1
                mf_die = (mf.get("die_id_sha256") or card_die or "").strip().lower()
                mf_card = (mf.get("card") or "").strip()
                vr_list = cp._extract_vr_list(bs)
                for vr in vr_list:
                    vr_c = (vr.get("card") or "").strip()
                    vr_d = (vr.get("die_id_sha256") or "").strip().lower()
                    if (
                        not vr_c
                        or vr_c == label
                        or (mf_card and vr_c == mf_card)
                        or (mf_die and vr_d and vr_d == mf_die)
                    ):
                        print(
                            "REFUSED: verify_required is still active for card %s; run cold verify or "
                            "./cimp burn resolve --card %s first" % (label, label)
                        )
                        return 1
                print("Stored media_functional_owed record:")
                print(json.dumps(mf, indent=2, sort_keys=True))
                _flush_tty_stdin()
                try:
                    ans = input("Type MEDIA OK %s to confirm bench functional media tests passed and unblock card: " % label)
                except (EOFError, KeyboardInterrupt):
                    ans = ""
                ok, msg = cp.ack_media_functional(
                    self_mod, a.profile, label, ans, source="cli", cfg=eff, die_id_sha256=mf_die,
                )
                print(msg)
                return 0 if ok else 1

            if ba.bs_cmd == "bind-replan":
                rp, cap, err = cp.find_legacy_replan_bind(bs, label)
                if err:
                    print(err)
                    return 1
                print("Stored legacy replan_required (no recorded die_id):")
                print(json.dumps(rp, indent=2, sort_keys=True))
                print("Fresh cold capture of card %s to bind (boot %s, at %s, die %s):" % (
                    label, (cap.get("boot_id") or "")[:12], cap.get("ts") or "", (cap.get("die_id_sha256") or "")[:16]))
                print(json.dumps(cap, indent=2, sort_keys=True))
                if not str(rp.get("card") or "").strip():
                    n_un = sum(1 for e in cp._extract_replan_list(bs)
                               if not cp._replan_entry_die(e) and not str(e.get("card") or "").strip())
                    if n_un > 1:
                        print("This entry recorded no card label: it is the oldest (abandoned %s) of %d die-less entries "
                              "with no card label, which bind one at a time; it binds under %s." % (
                                  rp.get("abandon_ts") or rp.get("ts") or "?", n_un, label))
                    else:
                        print("This entry recorded no card label: it binds under %s because it is the only die-less entry." % label)
                print("Only confirm if that capture is the abandoned card itself; the entry then blocks only its die.")
                _flush_tty_stdin()
                try:
                    ans = input("Type REPLAN %s to bind this abandoned card to the captured die: " % label)
                except (EOFError, KeyboardInterrupt):
                    ans = ""
                ok, msg = cp.bind_legacy_replan(self_mod, a.profile, label, ans, source="cli", cfg=eff)
                print(msg)
                return 0 if ok else 1

            vr_list = cp._extract_vr_list(bs)
            if vr_list:
                print("REFUSED: verify_required is still active; run cold verify or ./cimp burn resolve / ./cimp burnstate clear-verify first")
                return 1
            susp_list = cp._extract_susp_list(bs)
            if not susp_list:
                print("No suspect record active.")
                return 1
            susp = susp_list[0]
            for cand in susp_list:
                if (cand.get("card") or "").strip() == label:
                    susp = cand
                    break
            print("Stored suspect record:")
            print(json.dumps(susp, indent=2, sort_keys=True))
            _flush_tty_stdin()
            try:
                ans = input("Type SUSPECT to acknowledge prior burn fault and unblock bench: ")
            except (EOFError, KeyboardInterrupt):
                ans = ""
            ok, msg = cp.ack_suspect(self_mod, a.profile, label, ans, source="cli", cfg=eff)
            print(msg)
            return 0 if ok else 1
    finally:
        os.close(lock_fd)


def cmd_mem(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_mem  # noqa: E402
    return cimp_mem.main(sys.modules[__name__], a.profile, rest)


def _build_cycle_hold_probe_cmd(
    *,
    holds_dir: str = "/var/lib/cimp/holds",
    in_progress_dir: str = "/var/lib/cimp/in_progress",
    burn_lock: str = "/run/lock/vfi-burn.lock",
    pico_lock: str = "/run/lock/vfi-pico.lock",
    burn_rc: int | None = None,
    pico_rc: int | None = None,
) -> str:
    """Build single-expansion shell probe for bench locks and 10 GB holds/in-progress JSON markers.

    Exit codes (identical for root and non-root via direct `sudo -n flock ...` execve):
      0  = locks free and no hold/in-progress JSON markers
      1  (or burn_rc / pico_rc when specified, e.g. 10 / 11) = burn or pico lock busy
      42 = active partial-burn hold (*.json in holds_dir)
      43 = active burn-in-progress marker (*.json in in_progress_dir)
      44 = holds_dir or in_progress_dir exists but is unreadable
      45 = non-root SSH user lacks passwordless sudo -n (sudo stderr preserved)
    """
    qh = shell_q(holds_dir)
    qi = shell_q(in_progress_dir)
    h_parent = os.path.dirname(holds_dir.rstrip("/")) or "/"
    i_parent = os.path.dirname(in_progress_dir.rstrip("/")) or "/"
    if h_parent == i_parent:
        root_missing = f"[ ! -e {shell_q(h_parent)} ] && [ ! -L {shell_q(h_parent)} ]"
    else:
        root_missing = (
            f"[ ! -e {shell_q(h_parent)} ] && [ ! -L {shell_q(h_parent)} ] "
            f"&& [ ! -e {shell_q(i_parent)} ] && [ ! -L {shell_q(i_parent)} ]"
        )
    inner_sh = (
        f"if {root_missing}; then exit 0; fi; "
        f"if [ -d {qh} ]; then [ -r {qh} ] || exit 44; "
        f'set -- {qh}/*.json; {{ [ -e "$1" ] || [ -L "$1" ]; }} && exit 42; fi; '
        f"if [ -d {qi} ]; then [ -r {qi} ] || exit 44; "
        f'set -- {qi}/*.json; {{ [ -e "$1" ] || [ -L "$1" ]; }} && exit 43; fi; '
        "exit 0"
    )
    b_flag = f"-E {int(burn_rc)} " if burn_rc is not None else ""
    p_flag = f"-E {int(pico_rc)} " if pico_rc is not None else ""
    flock_prefix = f"flock -n {b_flag}{shell_q(burn_lock)} flock -n {p_flag}{shell_q(pico_lock)}"
    body = f"{flock_prefix} sh -c {shell_q(inner_sh)}"
    return (
        f'if [ "$(id -u)" -eq 0 ]; then {body}; '
        f"elif {root_missing}; then {flock_prefix} true; "
        f"else sudo -n true || exit 45; sudo -n {body}; fi"
    )


def _cycle_manual_wait_for_boot(profile, eff, cards, env, batch, cp_mod, *,
                                dhcp_watch_ok=False, max_wait_s=180, poll_s=5.0):
    """Poll SSH boot_id (and optional DHCP IP shift) while the operator manually presses the power button."""
    deadline = time.monotonic() + max(1.0, float(max_wait_s))
    cur_h = (eff.get("bench_host") or "").strip()
    attempt = 0
    while True:
        attempt += 1
        bid = cp_mod.read_bench_boot_id(env, batch)
        if bid:
            return {"status": "up", "boot_id": bid}
        if dhcp_watch_ok and attempt >= 2 and (attempt % 3) == 0:
            r_fb = find_bench_by_mac(profile, eff, cards, update_config=False)
            if r_fb.get("ok") and r_fb.get("changed") and r_fb.get("ip") and r_fb.get("ip") != cur_h:
                return {
                    "status": "moved",
                    "dhcp_info": {
                        "status": "moved",
                        "ip": r_fb["ip"],
                        "previous": r_fb.get("previous") or cur_h,
                        "mac": r_fb.get("mac") or "",
                        "alias": r_fb.get("alias") or "",
                        "detail": r_fb.get("detail") or "",
                    },
                }
            fkind = r_fb.get("failure_kind") or _classify_ssh_probe_error(r_fb.get("detail") or "")
            if (not r_fb.get("ok")) and fkind == "host_key_mismatch":
                mc = list(r_fb.get("mismatch_candidates") or r_fb.get("candidates") or ())
                others = [ip for ip in mc if ip != cur_h] or mc
                if others:
                    return {
                        "status": "host_key_mismatch",
                        "dhcp_info": {
                            "status": "host_key_mismatch",
                            "candidates": others,
                            "mac": r_fb.get("mac") or "",
                            "detail": r_fb.get("detail") or "strict host-key verification failed",
                        },
                    }
        if time.monotonic() >= deadline:
            return {"status": "timeout"}
        time.sleep(max(0.05, min(float(poll_s), max(0.05, deadline - time.monotonic()))))


def cmd_cycle(a):
    """Cold power-cycle the bench via tools/runner/cycle.sh, verify boot_id changed, and record cold-cycle receipt."""
    eff, _src, cards = resolve(a.profile)
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_plan as cp  # noqa: E402
    self_mod = sys.modules[__name__]
    ok_id, id_msg = cp.require_bench_identity(self_mod, a.profile, cfg=eff)
    if not ok_id:
        print(id_msg)
        return 1
    ok_unid, unid_msg = cp.check_unidentified_owed_records(self_mod, profile=a.profile)
    if not ok_unid:
        print(unid_msg)
        return 1
    try:
        ok_ext_pre, ext_msg_pre = cp.check_no_extended_state(
            self_mod, a.profile, eff.get("card", ""), cfg=eff, for_cycle=True,
        )
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return 1
    if not ok_ext_pre:
        print(ext_msg_pre)
        return 1
    pp_pre_list = cp.get_partial_pending(self_mod, a.profile, eff.get("card", ""), cfg=eff)
    pp_active = [
        x for x in pp_pre_list
        if isinstance(x, dict) and not x.get("corrupt") and not x.get("conflict")
    ]
    force_partial_used = False
    force_partial_entry = None
    force_partial_card = ""
    force_partial_typed = ""

    ensure_session_ssh_password(a.profile, eff)
    try:
        lock_busy_pre = controller_lock_busy(a.profile)
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return 1
    if lock_busy_pre:
        print("REFUSED: controller bench lock busy: another burn or hunt is live in another session; do not cycle, "
              "let it finish (answer GO or STOP in that terminal)")
        return 1
    # The recorded BMC LAN MAC is checked before any typed confirmation: a BMC that answers ipmi_host with another
    # MAC may power another machine, so it refuses here (online and offline) with the exit.
    try:
        bmc_pre_ok, bmc_pre_msg = cp.bmc_recorded_mac_check(self_mod, a.profile, eff)
    except KeyboardInterrupt:
        print("Cold power cycle cancelled (Ctrl-C) before the confirmation; bench untouched.")
        return 130
    if bmc_pre_msg:
        print(bmc_pre_msg)
    if not bmc_pre_ok:
        return 1
    if pp_active:
        force_partial_entry = dict(pp_active[0])
        force_partial_card = str(force_partial_entry.get("card") or eff.get("card") or "default").strip() or "default"
        want_force = "FORCE CYCLE PARTIAL %s" % force_partial_card
        print(cp.format_partial_pending_warning(force_partial_entry, include_force_hint=False))
        if getattr(a, "yes", False):
            print(
                "REFUSED: --yes is forbidden while partial_pending is active; run interactively on a TTY "
                "and type exact %r only after an explicit owner decision" % want_force
            )
            return 1
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print(
                "REFUSED: cimp cycle while partial_pending is active requires an interactive terminal (TTY) "
                "and exact %r" % want_force
            )
            return 1
        _flush_tty_stdin()
        try:
            ans = input("Type exact %r to force cold power cycle (anything else cancels): " % want_force)
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans != want_force:
            print("REFUSED: confirmation did not match exact %r; cold power cycle cancelled (bench untouched)." % want_force)
            return 1
        force_partial_used = True
        force_partial_typed = ans
    elif not getattr(a, "yes", False):
        fault_note = cp.burn_fault_uncycled(self_mod, a.profile, cp.load_burnstate(self_mod, a.profile, cfg=eff))
        if fault_note:
            print("WARNING: " + fault_note)
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("REFUSED: cimp cycle requires an interactive terminal (TTY); run it yourself on a TTY and type "
                  "CYCLE (--yes is owner-only and must never be used by agents or scripts)")
            return 1
        try:
            ans = input("Type CYCLE to confirm cold power cycle of %s via cycle.sh (anything else cancels): "
                        % (eff.get("bench_host") or "bench"))
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans != "CYCLE":
            print("Cold power cycle cancelled.")
            return 1

    def _pending_stop_hint(vrs):
        for v in vrs:
            if v.get("rc") == "pending":
                parts = []
                if v.get("wrapper_pid"):
                    parts.append("pid=%s" % v["wrapper_pid"])
                if v.get("tty"):
                    parts.append("tty=%s" % v["tty"])
                if v.get("tmux_pane"):
                    parts.append("tmux_pane=%s" % v["tmux_pane"])
                meta = (" (%s)" % ", ".join(parts)) if parts else ""
                return (
                    "An earlier burn session%s may still be waiting at a GO prompt: "
                    "answer STOP in that terminal (do not kill the burner blindly)" % meta
                )
        return ""

    try:
        lock_fd = acquire_controller_lock(a.profile)
    except cp.BenchIdentityConflictError as e:
        print(str(e))
        return 1
    try:
        with cp.bench_locked(self_mod, a.profile, cfg=eff, non_blocking=True):
            gen, env, batch = bench_env(a.profile, eff, cards)
            bs_pre = cp.load_burnstate(self_mod, a.profile, cfg=eff)
            armed_pre = (bs_pre.get("armed_boot_id") or "").strip()
            if armed_pre == "__conflict__":
                print(cp._format_conflict_refusal(bs_pre.get("conflict") or "conflicting bench profiles", a.profile))
                return 1
            unsup_pre = [str(x) for x in (bs_pre.get("_unsupported_paths") or ()) if x]
            if armed_pre == "__unsupported_format__" and not (
                unsup_pre and all(cp._is_sidecar_name(x) for x in unsup_pre)
            ):
                print(cp._format_unsupported_format_refusal(bs_pre.get("unsupported_format"), bs_pre.get("_unsupported_paths")))
                return 1
            armed_pre_valid = bool(armed_pre and armed_pre not in cp._SENTINEL_ARMED)
            prior_reason = (bs_pre.get("reason") or "").strip()
            armed_unreachable = False
            probe_cmd = _build_cycle_hold_probe_cmd()
            try:
                lp = subprocess.run(
                    ["ssh", "-o", "ConnectTimeout=6"] + batch + ["cimp-bench", probe_cmd],
                    env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12,
                )
                lp_rc = lp.returncode
            except (subprocess.TimeoutExpired, OSError) as e:
                if armed_pre_valid:
                    print("NOTE: bench unreachable (%s) while armed; trying an offline IPMI cold cycle (needs this "
                          "bench's cached NICs and recorded BMC)." % e)
                    armed_unreachable = True
                    lp_rc = 0
                elif armed_pre == "__corrupt__":
                    print("REFUSED: burnstate file is unreadable/corrupt and bench is unreachable (%s); power on the bench first, then cold-cycle via Stage 7 [C] or ./cimp cycle (preserves/sets verify_required until Stage 7 [V] or clear-verify); never delete bench-burnstate.json by hand" % e)
                    return 1
                else:
                    print("REFUSED: bench lock probe failed (%s)" % e)
                    return 1
            if lp_rc == 255 and armed_pre_valid:
                print("NOTE: bench ssh unreachable (rc=255) while armed; trying an offline IPMI cold cycle (needs this "
                      "bench's cached NICs and recorded BMC).")
                armed_unreachable = True
            elif lp_rc == 255 and armed_pre == "__corrupt__":
                print("REFUSED: burnstate file is unreadable/corrupt and bench ssh is unreachable (rc=255); power on the bench first, then cold-cycle via Stage 7 [C] or ./cimp cycle (preserves/sets verify_required until Stage 7 [V] or clear-verify); never delete bench-burnstate.json by hand")
                return 1
            elif lp_rc in (42, 43):
                kind = "partial-burn hold (/var/lib/cimp/holds)" if lp_rc == 42 else "burn-in-progress marker (/var/lib/cimp/in_progress)"
                print("REFUSED: DO NOT COLD-BOOT! Active 10 GB %s on the bench (rc=%d). "
                      "Inspect the hardware journal and resolve with `cimp 10g clear-hold` before any power cycle."
                      % (kind, lp_rc))
                return 1
            elif lp_rc == 44:
                print("REFUSED: bench /var/lib/cimp hold/in_progress directory is unreadable (rc=44); "
                      "fix permissions or run as root before cold-cycling.")
                return 1
            elif lp_rc == 45:
                sudo_err = ((lp.stderr or "").strip().splitlines() or ["sudo -n failed"])[-1][:160]
                print("REFUSED: non-root bench SSH user lacks passwordless sudo -n to check /var/lib/cimp holds (rc=45): %s"
                      % sudo_err)
                return 1
            elif lp_rc != 0:
                print("REFUSED: bench lock busy (/run/lock/vfi-burn.lock or /run/lock/vfi-pico.lock) or ssh unreachable (rc=%d)"
                      % lp_rc)
                if lp_rc != 255:
                    hint = _pending_stop_hint(cp._extract_vr_list(bs_pre))
                    if hint:
                        print(hint)
                return 1

            try:
                pre_gate = cp.enforce_bench_gate(
                    self_mod, a.profile, eff,
                    allow_cached=armed_unreachable,
                    require_reach=(not armed_unreachable),
                    action="cycle",
                    card_label=eff.get("card", ""),
                    env=env, batch=batch, cards=cards,
                    check_owed=False, check_extended=True,
                )
            except cp.BenchIdentityConflictError as e:
                print(str(e))
                return 1
            if not pre_gate["ok"]:
                print(pre_gate["error"])
                return 1

            before_bid = cp.read_bench_boot_id(env, batch)
            bs = cp.load_burnstate(
                self_mod, a.profile, cfg=pre_gate["eff_live"], live_macs=pre_gate["live_macs"],
            )
            pp_locked = cp._extract_partial_pending_list(bs)
            if pp_locked and not force_partial_used:
                print("REFUSED: " + cp.format_partial_pending_warning(pp_locked[0]))
                return 1
            raw_armed = (bs.get("armed_boot_id") or "").strip()
            ref_armed = "" if raw_armed in cp._SENTINEL_ARMED else raw_armed
            if not before_bid and not (armed_unreachable and ref_armed):
                print("REFUSED: could not read bench /proc/sys/kernel/random/boot_id before cycle (burnstate unchanged)")
                return 1
            try:
                bmc_ok, bmc_msg, bmc_mac = cp.bmc_cycle_precheck(self_mod, a.profile, eff, offline=armed_unreachable)
            except KeyboardInterrupt:
                print("COLD CYCLE NOT CONFIRMED: interrupted (Ctrl-C) before the power cycle; burnstate unchanged")
                return 130
            if bmc_msg:
                print(bmc_msg)
            if not bmc_ok:
                return 1
            if force_partial_used:
                cp.append_burnstate_journal(self_mod, a.profile, {
                    "event": "force_cycle_partial",
                    "card": force_partial_card,
                    "source": "cli",
                    "typed": force_partial_typed,
                    "partial_pending": force_partial_entry or (pp_locked[0] if pp_locked else {}),
                    "before_boot_id": before_bid,
                    "ts": cp._utc_now_iso(),
                })

            run_env = dict(env)
            run_env["BENCH_CONF"] = gen["bench_conf"]
            dhcp_res_path = ""
            dhcp_watch_ok = bool(
                not eff.get("jump_host")
                and (eff.get("bench_mac") or eff.get("wol_mac"))
                and not _is_null_or_special_config()
            )
            if dhcp_watch_ok:
                _old_um = os.umask(0o077)
                try:
                    _dfd, dhcp_res_path = tempfile.mkstemp(prefix="cimp-cycle-dhcp-", suffix=".json")
                    os.close(_dfd)
                finally:
                    os.umask(_old_um)
                run_env["CIMP_DHCP_CHECK_PY"] = sys.executable
                run_env["CIMP_DHCP_CHECK_SCRIPT"] = os.path.join(HERE, "cimp_setup.py")
                run_env["CIMP_DHCP_CHECK_PROFILE"] = a.profile
                run_env["CIMP_DHCP_RESULT_FILE"] = dhcp_res_path
            cycle_sh = os.path.join(TOOLS, "runner", "cycle.sh")
            dhcp_info = None
            try:
                try:
                    p = subprocess.run(["bash", cycle_sh], env=run_env, start_new_session=True)
                    rc = p.returncode
                except KeyboardInterrupt:
                    print("COLD CYCLE NOT CONFIRMED: interrupted (Ctrl-C); burnstate unchanged")
                    return 130
                except (OSError, subprocess.TimeoutExpired) as e:
                    print("COLD CYCLE NOT CONFIRMED: cycle.sh failed (%s); burnstate unchanged" % e)
                    return 1
                if dhcp_res_path and os.path.exists(dhcp_res_path) and os.path.getsize(dhcp_res_path) > 0:
                    try:
                        with open(dhcp_res_path, "r", encoding="utf-8") as _dfh:
                            dhcp_info = json.load(_dfh)
                    except (OSError, ValueError):
                        dhcp_info = None
            finally:
                if dhcp_res_path:
                    try:
                        os.unlink(dhcp_res_path)
                    except OSError:
                        pass

            # Fallback MAC + strict host-key lookup if cycle.sh timed out (rc=1) without a mid-wait result.
            def _extract_real_mismatch(r_obj, cur_host):
                if r_obj.get("ok"):
                    return None
                fkind = r_obj.get("failure_kind") or _classify_ssh_probe_error(r_obj.get("detail") or "")
                if fkind != "host_key_mismatch":
                    return None
                mc = list(r_obj.get("mismatch_candidates") or r_obj.get("candidates") or ())
                others = [ip for ip in mc if ip != cur_host] or mc
                if not others:
                    return None
                return {
                    "status": "host_key_mismatch",
                    "candidates": others,
                    "mac": r_obj.get("mac") or "",
                    "detail": r_obj.get("detail") or "strict host-key verification failed",
                }

            if rc == 1 and dhcp_info is None and dhcp_watch_ok:
                r_fb = find_bench_by_mac(a.profile, eff, cards, update_config=False)
                cur_h = (eff.get("bench_host") or "").strip()
                if r_fb.get("ok") and r_fb.get("changed") and r_fb.get("ip") and r_fb.get("ip") != cur_h:
                    dhcp_info = {
                        "status": "moved",
                        "ip": r_fb["ip"],
                        "previous": r_fb.get("previous") or cur_h,
                        "mac": r_fb.get("mac") or "",
                        "alias": r_fb.get("alias") or "",
                        "detail": r_fb.get("detail") or "",
                    }
                    rc = 8
                else:
                    mm = _extract_real_mismatch(r_fb, cur_h)
                    if mm:
                        dhcp_info = mm

            # C1 & C2: if the bench never answered (not a real host-key mismatch), show wake checks
            # and offer to keep waiting while someone presses the bench power button so the receipt is not lost.
            if rc == 1 and not (isinstance(dhcp_info, dict) and dhcp_info.get("status") in ("host_key_mismatch", "moved")):
                cur_h_msg = (eff.get("bench_host") or "bench").strip()
                print("The bench was not found after power cycle (no SSH answer from %s or local LAN sweep)." % cur_h_msg)
                print("Wake checks:")
                mac_hint_w = (eff.get("bench_mac") or eff.get("wol_mac") or "").strip()
                res_tip = (" (set a router DHCP reservation for MAC %s so power cycles keep one IP)" % mac_hint_w) if mac_hint_w else " (set a router DHCP reservation so power cycles keep one IP)"
                print("  - The bench may have received a new DHCP address%s." % res_tip)
                print("  - Is the bench still powered off? Check the power LED and Ethernet link light.")
                if (eff.get("power") or "").strip().lower() == "wol":
                    print("  - For Wake-on-LAN: check BIOS ErP / Deep Sleep is OFF and Wake by PCI-E / PME is ON.")
                wsl_nat, wsl_nat_msg = detect_wsl_nat_mode(cur_h_msg)
                if wsl_nat and wsl_nat_msg:
                    print("  - %s" % wsl_nat_msg)
                print("  - Or press the bench power button manually.")
                if sys.stdin.isatty() and sys.stdout.isatty():
                    while rc == 1:
                        try:
                            ans_w = input(
                                "Keep waiting for %s to boot (e.g. after pressing the power button)? [Y/n]: "
                                % cur_h_msg
                            ).strip().lower()
                        except (EOFError, KeyboardInterrupt):
                            print("\nCOLD CYCLE NOT CONFIRMED: interrupted; burnstate unchanged")
                            return 130
                        if ans_w not in ("", "y", "yes"):
                            break
                        print("Waiting up to 180s for %s to answer SSH (Ctrl-C to stop)..." % cur_h_msg, flush=True)
                        try:
                            wres = _cycle_manual_wait_for_boot(
                                a.profile, eff, cards, env, batch, cp,
                                dhcp_watch_ok=dhcp_watch_ok, max_wait_s=180, poll_s=5.0,
                            )
                        except KeyboardInterrupt:
                            print("\nCOLD CYCLE NOT CONFIRMED: interrupted (Ctrl-C); burnstate unchanged")
                            return 130
                        wst = wres.get("status")
                        if wst == "up":
                            rc = 0
                            break
                        if wst == "moved":
                            dhcp_info = wres.get("dhcp_info")
                            rc = 8
                            break
                        if wst == "host_key_mismatch":
                            dhcp_info = wres.get("dhcp_info")
                            break
                        print("Still no SSH answer from %s after 180s." % cur_h_msg)

            if isinstance(dhcp_info, dict) and dhcp_info.get("status") == "host_key_mismatch":
                print(
                    "REFUSED: bench MAC %s appeared at %s during cycle, but strict SSH host-key/identity "
                    "verification FAILED (%s). Refusing to accept a different host key silently."
                    % (
                        dhcp_info.get("mac") or "unknown",
                        ",".join(dhcp_info.get("candidates") or ()),
                        dhcp_info.get("detail") or "mismatch",
                    )
                )
                return 1

            if rc == 8 and isinstance(dhcp_info, dict) and dhcp_info.get("status") == "moved":
                new_ip = str(dhcp_info.get("ip") or "").strip()
                old_ip = str(dhcp_info.get("previous") or eff.get("bench_host") or "").strip()
                mac_s = str(dhcp_info.get("mac") or eff.get("bench_mac") or "").strip()
                alias_s = str(dhcp_info.get("alias") or "").strip()
                print(
                    "BENCH MOVED VIA DHCP: %s -> %s (verified known MAC %s + pinned SSH host key %s)"
                    % (old_ip or "unset", new_ip, mac_s, alias_s or old_ip)
                )
                print("Tip: Set a DHCP reservation for MAC %s on your router so power cycles keep one IP." % mac_s)
                want_save = bool(getattr(a, "save_moved_ip", False))
                if not want_save and sys.stdin.isatty() and sys.stdout.isatty():
                    try:
                        ans = input("Save bench_host=%s to profile '%s'? [Y/n]: " % (new_ip, a.profile)).strip().lower()
                        want_save = (ans in ("", "y", "yes"))
                    except (EOFError, KeyboardInterrupt):
                        want_save = False
                if want_save:
                    r_save = find_bench_by_mac(a.profile, eff, cards, update_config=True)
                    if r_save.get("ok") and r_save.get("updated"):
                        print("Saved bench_host=%s to profile '%s' and regenerated ssh_config." % (new_ip, a.profile))
                        if r_save.get("wol_broadcast_updated"):
                            print("Updated wol_broadcast: %s -> %s (bench moved to a new subnet)."
                                  % (r_save.get("wol_broadcast_previous") or "", r_save.get("wol_broadcast") or ""))
                        eff, _src, cards = resolve(a.profile)
                        gen, env, batch = bench_env(a.profile, eff, cards)
                        rc = 0
                    elif r_save.get("ok") and r_save.get("ip") == new_ip and not r_save.get("changed"):
                        eff, _src, cards = resolve(a.profile)
                        gen, env, batch = bench_env(a.profile, eff, cards)
                        rc = 0
                    else:
                        print("Could not save bench_host=%s (%s)." % (new_ip, r_save.get("detail") or "error"))
                        return 1
                else:
                    print(
                        "Profile '%s' left at %s; run `./cimp --profile %s config --find-bench` to save %s."
                        % (a.profile, old_ip, a.profile, new_ip)
                    )
                    return 1

            after_bid = ""
            if rc == 0:
                try:
                    after_bid = cp.read_bench_boot_id(env, batch)
                except KeyboardInterrupt:
                    print("COLD CYCLE NOT CONFIRMED: boot_id verification interrupted; burnstate unchanged")
                    return 130

            if before_bid:
                bid_changed = (
                    bool(after_bid)
                    and bool(re.fullmatch(r"[A-Za-z0-9._-]+", after_bid))
                    and after_bid != before_bid
                    and (not ref_armed or after_bid != ref_armed)
                )
            else:
                bid_changed = (
                    armed_unreachable
                    and bool(ref_armed)
                    and bool(_BOOT_ID_UUID_RE.fullmatch(after_bid))
                    and after_bid != ref_armed
                )
            if rc == 0 and bid_changed:
                try:
                    post_gate = cp.enforce_bench_gate(
                        self_mod, a.profile, eff,
                        allow_cached=False, require_reach=True, action="cycle-post",
                        card_label=eff.get("card", ""),
                        env=env, batch=batch, cards=cards,
                        check_owed=False, check_extended=True,
                    )
                except cp.BenchIdentityConflictError as e:
                    print(str(e))
                    return 1
                if not post_gate["ok"]:
                    print(post_gate["error"])
                    return 1
                try:
                    cp.record_cold_cycle(
                        self_mod, a.profile, after_bid,
                        card_label=eff.get("card", ""),
                        cfg=post_gate["eff_live"],
                        cycled_live_macs=post_gate["live_macs"],
                        clear_partial_pending_entries=bool(force_partial_used),
                    )
                except (cp.BenchIdentityConflictError, SystemExit) as e:
                    print(str(e))
                    return 1
                try:
                    cp.record_bmc_identity(self_mod, a.profile, eff, bmc_mac)
                except OSError as e:
                    print("WARNING: could not record the BMC LAN MAC in anchor-cache.json (%s)" % e)
                print("COLD CYCLE VERIFIED: boot_id changed (%s -> %s)" % (
                    (before_bid or ref_armed)[:12] or "none", after_bid[:12]))
                bs_post = cp.load_burnstate(
                    self_mod, a.profile, cfg=post_gate["eff_live"], live_macs=post_gate["live_macs"],
                )
                if armed_pre_valid and prior_reason == "arm-check" and not cp._extract_vr_list(bs_post):
                    print("Cold boot verified; arm-check cleared (no fuse verify owed)")
                return 0
            print("COLD CYCLE NOT CONFIRMED: rc=%d, boot_id before=%s after=%s (burnstate unchanged)" % (
                rc, before_bid[:12] or "none", after_bid[:12] or "none"))
            if rc == 10:
                bs_after = cp.load_burnstate(self_mod, a.profile, cfg=eff)
                hint = _pending_stop_hint(cp._extract_vr_list(bs_after) + cp._extract_vr_list(bs_pre))
                if hint:
                    print(hint)
            return 1
    finally:
        os.close(lock_fd)


def cmd_start(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_ui  # noqa: E402
    return cimp_ui.main(sys.modules[__name__], a.profile, rest)


def cmd_a100(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_a100  # noqa: E402
    return cimp_a100.main(sys.modules[__name__], a.profile, rest)


def cmd_media(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_media  # noqa: E402
    return cimp_media.main(sys.modules[__name__], a.profile, rest)


def cmd_pico(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_pico  # noqa: E402
    return cimp_pico.main(sys.modules[__name__], a.profile, rest)


def cmd_support_bundle(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_support  # noqa: E402
    return cimp_support.main(sys.modules[__name__], a.profile, rest)


def cmd_telemetry(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_telemetry  # noqa: E402
    return cimp_telemetry.main(sys.modules[__name__], rest)


def cmd_diag(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_diag  # noqa: E402
    return cimp_diag.main(rest)


def cmd_10g(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_10g  # noqa: E402
    return cimp_10g.main(rest)


def cmd_demo(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_demo  # noqa: E402
    return cimp_demo.main(rest)


def cmd_setup(a, rest):
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cimp_setup  # noqa: E402
    return cimp_setup.main(sys.modules[__name__], a.profile, rest)


# ------------------------------------------------------------------ ladder / classify
def cmd_ladder(a):
    print("The outcome ladder, light to heavy (docs/OVERLAP_EDGE.md, docs/SWEET_SPOT.md):")
    for k, v in LADDER:
        print("  %-11s %s" % (k, v))
    print("Hold rule: the runner holds a goldilocks (DSOV 0 + CRC 0x55 + PLM 0xffffffff) and, by default, every other\n"
          "readable DSOV 0 frame (a partial, exit 13; CRC 0x44 included) and a DSOV 0 read in a GFW stall (exit 15). Leave\n"
          "any hold as it is and report it; do not power-cycle it. Only a goldilocks is a write window: CRC 0x44 is not.")
    return 0


def cmd_classify(a):
    lines = []
    srcs = a.files or ["-"]
    for f in srcs:
        lines += (sys.stdin.read() if f == "-" else open(f, errors="replace").read()).splitlines()
    b = parse_boot(lines)
    shots = [s for s in b["shots"] if "key" in s]
    for s in shots:
        print("%d mV restore %d pw %d delay %d -> %s" % (s["v"], s["vr"], s["pw"], s["delay"], s["words"]))
    if not shots:
        for ln in lines:
            m = R_FRAME.search(ln)
            if m:
                print("%s -> %s" % (m.group(0), classify({"frame": m.groups()})[1]))
    return 0


# ------------------------------------------------------------------ CLI
def build_parser():
    """Top-level cimp parser (--profile is a top-level option: ./cimp --profile <p> config ...)."""
    p = argparse.ArgumentParser(prog="cimp", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 1)[1])
    p.add_argument("--profile", default=None, help="profile name (default: CIMP_PROFILE, the config's default, 'default')")
    p.add_argument("-V", "--version", action="store_true", help="print CiMP version and build number and exit")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup", help="guided bench profile setup (host key check, WoL/IPMI/manual, MAC/Pico/BMC probe, config --test)", add_help=False)
    sub.add_parser("demo", help="offline isolated SIMULATED EXAMPLE through the real TUI and Observer (no hardware or network)", add_help=False)
    sub.add_parser("doctor", help="read-only What's wrong? bench diagnostic with one clear next step", add_help=False)
    sp = sub.add_parser("config", help="set up or show this machine's bench profile")
    # --profile is also accepted after `config`; SUPPRESS keeps the global --profile when this one is absent.
    sp.add_argument("--profile", dest="profile", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    sp.add_argument("--show", action="store_true", help="print the effective settings (secrets masked)")
    sp.add_argument("--json", action="store_true", help="the same as JSON (secrets masked)")
    sp.add_argument("--test", action="store_true", help="read-only environment checks")
    sp.add_argument("--find-bench", action="store_true", help="find bench IP by bench_mac with strict host-key verification and update profile")
    sp.add_argument("--init-bench-id", action="store_true", help="read or initialize <bench_dir>/bench_id (0644) over SSH and pin bench_id in this profile")
    sp.add_argument("--reanchor-bench-id", action="store_true", help="owner-typed recovery: rewrite a missing, garbled, or ID-only <bench_dir>/bench_id without clearing burnstate")
    sp.add_argument("--set", action="append", metavar="KEY=VALUE", help="set a value (card.<label>.<key>=... for cards)")
    sp.add_argument("--unset", action="append", metavar="KEY", help="remove a value (back to the default)")
    sp.add_argument("--yes", action="store_true", help="no questions: save what --set gave, defaults for the rest")
    sp.add_argument("--list", action="store_true", help="list profiles")
    sp.add_argument("--write-bench-conf", nargs="?", const="-", metavar="PATH",
                    help="generate bench.conf, ssh_config and ssh/scp shims (optionally copy bench.conf to PATH)")
    sp.add_argument("--store-password", action="store_true", help="ask for the ssh password and keep it in the "
                    "system keyring (needs the optional keyring module; never written to the config)")
    sp = sub.add_parser("watch", help="live read-only status panel")
    sp.add_argument("--once", action="store_true", help="print the panel once and exit")
    sp.add_argument("--log", action="store_true", help="one line per change instead of a panel")
    sp.add_argument("--log-dir", help="runner log directory (overrides the profile)")
    sp.add_argument("--no-color", action="store_true")
    sp.add_argument("--live-temp", action="store_true",
                    help="opt-in: poll live READ_TEMP1 over ssh when idle, never during HOLD (non-blocking /run/lock/vfi-pico.lock)")
    sp.add_argument("--live-temp-interval", type=float, default=5.0,
                    help="seconds between live-temp polls (default 5, minimum 2)")
    sp.add_argument("--here", action="store_true", help=argparse.SUPPRESS)
    sub.add_parser("hunt", help="the goldilocks hunter with this profile (cimp hunt --help)", add_help=False)
    sub.add_parser("plan", help="inspect a cold snapshot, select features and compute a checked fuse plan (cimp plan --help)", add_help=False)
    sub.add_parser("burn", help="safe burner CLI wrapping vfi_burn.py (cimp burn --help)", add_help=False)
    sub.add_parser("burnstate", help="inspect or manage persisted bench burnstate (cimp burnstate --help)", add_help=False)
    sp = sub.add_parser("cycle", help="cold power-cycle the bench (cycle.sh), verify boot_id changed, record cold-cycle receipt")
    sp.add_argument("--yes", action="store_true", help="skip interactive confirmation prompt")
    sp.add_argument("--save-moved-ip", action="store_true", help="automatically save a verified DHCP-moved bench IP (matching MAC + pinned host key)")
    sub.add_parser("mem", help="HBM bad-block triage, memtest_vulkan runner (`mem run`), and stack topology (`mem topo`)", add_help=False)
    sub.add_parser("a100", help="A100 80GB/40GB rebrand preflight, bridge check, backup, VBIOS flash, InfoROM and OC payload (cimp a100 --help)", add_help=False)
    sub.add_parser("diag", help="post-unlock GA100 diagnostics: SM/BF16 health, idle leakage, AER, VRAM/PRAMIN, Blackbox (cimp diag --help)", add_help=False)
    sub.add_parser("10g", help="10 GB CMP 170HX (0x2082) software RIR unlock, 48 GiB probe, burn, and A100-40GB AIO (cimp 10g --help)", add_help=False)
    sub.add_parser("observe", help="watch boot evidence and local model report edits", add_help=False)
    sub.add_parser("media", help="in-app GA100 NVDEC/NVJPG/OFA media decode and HBM2e ECC tests (cimp media --help)", add_help=False)
    sub.add_parser("pico", help="fresh-Pico firmware verify, flash, build, and host setup (cimp pico --help)", add_help=False)
    sub.add_parser("support-bundle", help="export a private (0600) redacted .tar.gz support bundle (cimp support-bundle --help)", add_help=False)
    sub.add_parser("telemetry", help="opt-in anonymous glitch telemetry (status, on, off, preview, export, send)", add_help=False)
    sub.add_parser("version", help="show CiMP version, build number, and optional repo check (cimp version --help)", add_help=False)
    sub.add_parser("update", help="check repo for newer CiMP builds and optionally pull via git pull --ff-only (cimp update --help)", add_help=False)
    sub.add_parser("start", help="unified single-screen AIO terminal UI (cimp start --help)", add_help=False)
    sub.add_parser("ui", help="alias for `cimp start`", add_help=False)
    sub.add_parser("ladder", help="the outcome ladder")
    sp = sub.add_parser("classify", help="name the outcomes in runner log text (files or stdin)")
    sp.add_argument("files", nargs="*")
    sub.add_parser("test", help="the same as config --test")
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    p = build_parser()
    i = 0   # the subcommand is the first word after the global --profile option, not any 'hunt' in the arguments
    while i < len(argv) and (argv[i] == "--profile" or argv[i].startswith("--profile=")):
        i += 2 if argv[i] == "--profile" else 1
    if i < len(argv) and argv[i] in ("-V", "--version"):
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import cimp_update  # noqa: E402
        return cimp_update.main_version(argv[i + 1:])
    if i < len(argv) and argv[i] in ("setup", "demo", "doctor", "hunt", "plan", "burn", "burnstate", "mem", "a100", "diag", "10g", "media", "pico", "support-bundle", "telemetry", "version", "update", "observe", "start", "ui"):
        subcmd = argv[i]
        if subcmd == "demo":
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_demo  # noqa: E402
            return cimp_demo.main(argv[i + 1:])
        if subcmd == "doctor":
            a_doc = p.parse_args(argv[:i + 1])
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_doctor  # noqa: E402
            return cimp_doctor.main(sys.modules[__name__], a_doc.profile, argv[i + 1:])
        if subcmd == "setup":
            a_setup = p.parse_args(argv[:i + 1])
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_setup  # noqa: E402
            return cimp_setup.main(sys.modules[__name__], a_setup.profile, argv[i + 1:])
        if subcmd == "observe":
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_observer
            obs_prof = p.parse_args(argv[:i + 1]).profile if i > 0 else None
            return cimp_observer.main(argv[i + 1:], default_profile=obs_prof)
        if subcmd == "version":
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_update  # noqa: E402
            return cimp_update.main_version(argv[i + 1:])
        if subcmd == "update":
            if HERE not in sys.path:
                sys.path.insert(0, HERE)
            import cimp_update  # noqa: E402
            return cimp_update.main_update(argv[i + 1:])
        a = p.parse_args(argv[:i + 1])
        a.profile = pick_profile(a.profile)
        if subcmd == "hunt":
            first_use(a)
            return cmd_hunt(a, argv[i + 1:])
        if subcmd == "plan":
            return cmd_plan(a, argv[i + 1:])
        if subcmd == "burn":
            return cmd_burn(a, argv[i + 1:])
        if subcmd == "burnstate":
            return cmd_burnstate(a, argv[i + 1:])
        if subcmd in ("start", "ui"):
            return cmd_start(a, argv[i + 1:])
        if subcmd == "a100":
            return cmd_a100(a, argv[i + 1:])
        if subcmd == "media":
            return cmd_media(a, argv[i + 1:])
        if subcmd == "pico":
            return cmd_pico(a, argv[i + 1:])
        if subcmd == "support-bundle":
            return cmd_support_bundle(a, argv[i + 1:])
        if subcmd == "telemetry":
            return cmd_telemetry(a, argv[i + 1:])
        if subcmd == "diag":
            return cmd_diag(a, argv[i + 1:])
        if subcmd == "10g":
            return cmd_10g(a, argv[i + 1:])
        return cmd_mem(a, argv[i + 1:])
    a = p.parse_args(argv)
    a.profile = pick_profile(a.profile)
    if a.cmd == "config":
        return cmd_config(a)
    if a.cmd == "test":
        eff, src, cards = resolve(a.profile)
        ensure_session_ssh_password(a.profile, eff)
        f = run_checks(a.profile, eff, cards)
        print("%d check(s) failed" % f if f else "all checks passed")
        return 1 if f else 0
    if a.cmd == "cycle":
        return cmd_cycle(a)
    if a.cmd == "watch":
        if not a.here:
            first_use(a)
        return cmd_watch(a)
    if a.cmd == "ladder":
        return cmd_ladder(a)
    return cmd_classify(a)


def pick_profile(name):
    if name:
        return name
    if os.environ.get("CIMP_PROFILE"):
        return os.environ["CIMP_PROFILE"]
    try:
        data = load_file()
    except SystemExit:
        data = None
    if isinstance(data, dict):
        profs = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
        dp = (data.get("default_profile") or "").strip()
        if dp and (not profs or dp in profs):
            return dp
        if len(profs) == 1:
            return next(iter(profs.keys()))
        if dp:
            return dp
    return "default"


def first_use(a):
    """No config file and no CIMP_* settings: on a terminal, offer the configurator once."""
    if os.path.exists(config_path()) or any(k.startswith("CIMP_") and k not in ("CIMP_PROFILE", "CIMP_CONFIG")
                                            for k in os.environ) or config_path() == os.devnull:
        return
    if sys.stdin.isatty() and sys.stdout.isatty():
        print("No CiMP config yet (%s). Let's set one up; Ctrl-C to skip." % config_path())
        try:
            ns = argparse.Namespace(profile=a.profile, list=False, set=None, unset=None, yes=False, show=False,
                                    json=False, test=False, write_bench_conf=None, store_password=False,
                                    find_bench=False, init_bench_id=False, reanchor_bench_id=False)
            cmd_config(ns)
        except KeyboardInterrupt:
            print("\nskipped; defaults and CIMP_* variables apply")


if __name__ == "__main__":
    sys.exit(main())
