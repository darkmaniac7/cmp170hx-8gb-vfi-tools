#!/usr/bin/env python3
"""Closed-loop per-boot adaptive bench runner using adaptive_sampler.TurboPlanner.

Drops into tools/runner/bootrun.sh via RUNNER=tools/runner/adaptive_shots.py with the
same CLI contract:
    VFI_BDF=0000:05:00.0 python3 -I adaptive_shots.py '<tag>' '<CFG json>'

Preserves every bench safety invariant from bisect_shots.py:
  - Pico file lock (cardlock.py)
  - Firmware verification (lab-psr1-push1/2/3; overlap shots allowed ONLY on push3)
  - Passive read-only BAR0 classification (FUSECTRL first, stop on 0xBADF/0xBAD0)
  - Hidden-poison sentinel baseline check (0x820410)
  - Hard FLOOR .. 825 mV voltage clamp on every shot
  - NO fuse arming or writing; stops and holds cleanly on >>> GOLDILOCKS HELD
  - Atomic cross-boot state persistence (ADAPT_STATE) and winning-shot receipt (ADAPT_WIN)
"""
from __future__ import annotations

import atexit
import json
import math
import os
import random
import re
import shlex
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
# Also allow importing from repo layout when tested directly without bootrun staging
_HUNTER_DIR = os.path.normpath(os.path.join(HERE, "..", "hunter"))
if os.path.isdir(_HUNTER_DIR) and _HUNTER_DIR not in sys.path:
    sys.path.insert(0, _HUNTER_DIR)
_TOOLS_DIR = os.path.normpath(os.path.join(HERE, ".."))
if os.path.isdir(_TOOLS_DIR) and _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

import cardlock  # noqa: E402
import adaptive_sampler as AS  # noqa: E402
try:
    import fast_shot as FS  # noqa: E402
except ImportError:
    FS = None
from ga100vfi.bar0 import Bar0, restore  # noqa: E402
from ga100vfi.glitch import Attempt, Card  # noqa: E402
try:
    from vfi_common import BOUNDS as _VFI_BOUNDS  # noqa: E402
    AS.BENCH_BOUNDS = dict(_VFI_BOUNDS)
    AS.ABS_DIP_MIN_MV = int(_VFI_BOUNDS["v_dip"][0])
except (ImportError, SystemExit):
    pass

if len(sys.argv) < 3:
    print("usage: adaptive_shots.py <tag> '<CFG json>'")
    sys.exit(2)

TAG = sys.argv[1]
try:
    CFG = json.loads(sys.argv[2])
except Exception as e:
    print("STOP: invalid adaptive config JSON: %s" % e)
    sys.exit(2)
if not isinstance(CFG, dict):
    print("STOP: adaptive runner expects a JSON object config")
    sys.exit(2)

BDF = os.environ.get("VFI_BDF", "")
if not BDF:
    print("STOP: set VFI_BDF (for example VFI_BDF=0000:05:00.0)")
    sys.exit(2)

PORT = os.environ.get("VFI_PORT", "/dev/ttyACM0")
PARK_CMD = os.environ.get("VFI_PARK", "")
FLOOR = int(os.environ.get("FLOOR", "338"))
_RAW_ENV_SHOTCAP = os.environ.get("SHOTCAP")
_RAW_CFG_BUDGET = CFG.get("budget")
_SHOTCAP_ERR = ""
if _RAW_ENV_SHOTCAP is not None and _RAW_CFG_BUDGET is not None:
    try:
        _ec = int(_RAW_ENV_SHOTCAP)
        _cb = int(_RAW_CFG_BUDGET) if not isinstance(_RAW_CFG_BUDGET, bool) else -1
        if _ec != _cb:
            _SHOTCAP_ERR = "conflicting per-boot shot cap (SHOTCAP=%s vs budget=%r)" % (_RAW_ENV_SHOTCAP, _RAW_CFG_BUDGET)
    except (TypeError, ValueError):
        _SHOTCAP_ERR = "invalid per-boot shot cap (SHOTCAP=%r vs budget=%r)" % (_RAW_ENV_SHOTCAP, _RAW_CFG_BUDGET)
try:
    SHOTCAP = int(_RAW_ENV_SHOTCAP if _RAW_ENV_SHOTCAP is not None else (_RAW_CFG_BUDGET if _RAW_CFG_BUDGET is not None else 350))
    if SHOTCAP < 1 or SHOTCAP > 2000:
        _SHOTCAP_ERR = _SHOTCAP_ERR or ("SHOTCAP %d out of [1..2000]" % SHOTCAP)
except (TypeError, ValueError):
    SHOTCAP = 0
    _SHOTCAP_ERR = _SHOTCAP_ERR or ("invalid SHOTCAP %r" % (_RAW_ENV_SHOTCAP,))

_RAW_ENV_RUN_SHOTS = os.environ.get("RUN_SHOTS")
_RAW_CFG_RUN_SHOTS = CFG.get("run_shots")
RUN_SHOTS = 0
if _RAW_ENV_RUN_SHOTS not in (None, "", "0") or _RAW_CFG_RUN_SHOTS not in (None, "", 0):
    try:
        _er = int(_RAW_ENV_RUN_SHOTS) if _RAW_ENV_RUN_SHOTS not in (None, "", "0") else None
        _cr = int(_RAW_CFG_RUN_SHOTS) if _RAW_CFG_RUN_SHOTS not in (None, "", 0) else None
        if _er is not None and _cr is not None and _er != _cr:
            _SHOTCAP_ERR = _SHOTCAP_ERR or ("conflicting per-invocation shot cap (RUN_SHOTS=%s vs run_shots=%r)" % (_RAW_ENV_RUN_SHOTS, _RAW_CFG_RUN_SHOTS))
        RUN_SHOTS = _er if _er is not None else (_cr if _cr is not None else 0)
        if RUN_SHOTS < 1 or (SHOTCAP > 0 and RUN_SHOTS > SHOTCAP):
            _SHOTCAP_ERR = _SHOTCAP_ERR or ("RUN_SHOTS %d out of [1..%d]" % (RUN_SHOTS, SHOTCAP))
    except (TypeError, ValueError):
        RUN_SHOTS = 0
        _SHOTCAP_ERR = _SHOTCAP_ERR or ("invalid per-invocation shot cap (RUN_SHOTS=%r vs run_shots=%r)" % (_RAW_ENV_RUN_SHOTS, _RAW_CFG_RUN_SHOTS))
LOSTRUN = int(os.environ.get("LOSTRUN", "8"))
RESTORE_WAIT = float(os.environ.get("RESTORE_WAIT", "3.5"))
GFW_WAIT = float(os.environ.get("GFW_WAIT", "4.0"))
SENT = int(os.environ.get("SENTINEL", "0x820410"), 0)
POISON_RESET = os.environ.get("POISON_RESET", "1") == "1"
POISON_STREAK_MAX = int(os.environ.get("POISON_STREAK", "4"))
STALL_THROUGH = os.environ.get("SHOOT_THROUGH_STALLS", "0") == "1"
STALLRUN = int(os.environ.get("STALLRUN", "8"))
SENT0_CONTINUE = os.environ.get("SENT0_CONTINUE", "1") == "1"
PARTIAL_CONTINUE = os.environ.get("PARTIAL_CONTINUE", "1") == "1"
STATE_PATH = os.environ.get("ADAPT_STATE", os.path.join(HERE, "adaptive-state.json"))
WIN_PATH = os.environ.get("ADAPT_WIN", os.path.join(HERE, "adaptive-win.json"))
ADAPT_JSONL = os.environ.get("ADAPT_JSONL", "").strip()
_RAW_FAST_SHOT = os.environ.get("FAST_SHOT")
FAST_SHOT = (
    (_RAW_FAST_SHOT.strip() == "1")
    if _RAW_FAST_SHOT is not None and _RAW_FAST_SHOT.strip() != ""
    else bool(CFG.get("fast_shot", False))
)
_RAW_EARLY_CLASSIFY = os.environ.get("EARLY_CLASSIFY")
if _RAW_EARLY_CLASSIFY is not None and _RAW_EARLY_CLASSIFY.strip() != "":
    EARLY_CLASSIFY = _RAW_EARLY_CLASSIFY.strip() == "1"
elif "early_classify" in CFG:
    EARLY_CLASSIFY = bool(CFG.get("early_classify"))
else:
    EARLY_CLASSIFY = FAST_SHOT
try:
    RESTORE_POLL_MS = max(5, min(100, int(os.environ.get("RESTORE_POLL_MS", "20"))))
except (TypeError, ValueError):
    RESTORE_POLL_MS = 20
BOOT_BUDGET_SCHEMA = "cimp-boot-budget-v1"
BOOT_BUDGET_PATH = os.environ.get("CIMP_BOOT_BUDGET_PATH") or "/run/cimp-boot-budget.json"
TRACE_ENV = os.environ.get("TRACE", "").strip().lower()
STOP_FLAG = [False]


def tr_summary(mv: list[float], ns: float = 240.0) -> dict:
    """Summarize an NVVDD ADC waveform trace (matches bisect_shots.tr_summary)."""
    import statistics as stx
    n = len(mv)
    if n < 50:
        return {"n": n}
    sm = [
        sorted(mv[k - 4:k + 5])[4] if (4 <= k < n - 4) else stx.median(mv[max(0, k - 4):k + 5])
        for k in range(n)
    ]
    base = stx.median(sm[:40])
    lo = min(sm)
    return {
        "n": n,
        "base_mv": round(base),
        "trough_mv": round(lo),
        "us_below_base_minus_100": round(sum(1 for x in sm if x < base - 100) * ns / 1000.0, 1),
        "us_below_450": round(sum(1 for x in sm if x < 450) * ns / 1000.0, 1),
        "us_below_420": round(sum(1 for x in sm if x < 420) * ns / 1000.0, 1),
    }


class BootBudgetExhausted(RuntimeError):
    """Raised when the independent per-boot shot safety budget has reached SHOTCAP."""


def _norm_bdf(bdf: str) -> str:
    s = (bdf or "").strip().lower()
    if len(s.split(":")) == 2:
        s = "0000:" + s
    return s

OBS_REGS = (
    ("FUSECTRL", 0x820000),
    ("GFW", 0x118234),
    ("DSOV", 0x820084),
    ("CRC", 0x820070),
    ("PLM", 0x8200FC),
)
SHOT_REGS = ("FUSECTRL", "GFW", "DSOV", "CRC", "PLM", "SENTINEL")
SENT_BASE = [None]


def _on_signal(_signum, _frame):
    STOP_FLAG[0] = True


signal.signal(signal.SIGTERM, _on_signal)
signal.signal(signal.SIGINT, _on_signal)


def _sync_dir(path: str) -> None:
    d = os.path.dirname(os.path.abspath(path)) or "."
    dfd = os.open(d, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _has_nonfinite_json(obj) -> bool:
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_nonfinite_json(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_has_nonfinite_json(v) for v in obj)
    return False


def _reject_json_constant(tok: str):
    raise ValueError("non-finite JSON constant %r" % (tok,))


def _atomic_json_strict(path: str, payload: dict) -> None:
    if not path:
        raise ValueError("empty path for atomic JSON write")
    encoded = json.dumps(payload, sort_keys=True, allow_nan=False) + "\n"
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), int(time.time() * 1e6))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fh = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        _sync_dir(path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _atomic_json(path: str, payload: dict, *, strict: bool = False) -> None:
    if not path:
        return
    try:
        _atomic_json_strict(path, payload)
    except (OSError, ValueError, TypeError) as e:
        if strict:
            raise
        print("warning: failed to persist %s: %s" % (path, e), flush=True)


def _read_boot_id() -> str:
    cimp_path = str(os.environ.get("CIMP_BOOT_ID_PATH") or "").strip()
    if cimp_path:
        try:
            bid = open(cimp_path, encoding="utf-8").read().strip()
        except OSError:
            return ""
        return bid if re.fullmatch(r"[A-Za-z0-9._-]+", bid) else ""
    vfi_path = str(os.environ.get("VFI_BOOT_ID_PATH") or "").strip()
    if vfi_path:
        try:
            bid = open(vfi_path, encoding="utf-8").read().strip()
        except OSError:
            return ""
        return bid if re.fullmatch(r"[A-Za-z0-9._-]+", bid) else ""
    env_bid = str(os.environ.get("VFI_BOOT_ID") or "").strip()
    if env_bid:
        return env_bid if re.fullmatch(r"[A-Za-z0-9._-]+", env_bid) else ""
    try:
        bid = open("/proc/sys/kernel/random/boot_id", encoding="utf-8").read().strip()
    except OSError:
        return ""
    return bid if re.fullmatch(r"[A-Za-z0-9._-]+", bid) else ""


def load_boot_budget(budget_path: str, boot_id: str, bdf: str) -> dict:
    """Load and strictly validate the independent bench-side per-boot safety budget ledger."""
    bid = (boot_id or "").strip()
    nbdf = _norm_bdf(bdf)
    if not bid or not re.fullmatch(r"[A-Za-z0-9._-]+", bid):
        raise ValueError("invalid or missing boot_id %r" % (boot_id,))
    if not nbdf:
        raise ValueError("invalid or missing BDF %r" % (bdf,))
    if not budget_path:
        raise ValueError("empty boot budget ledger path")
    if not os.path.lexists(budget_path):
        return {"schema": BOOT_BUDGET_SCHEMA, "boot_id": bid, "bdf": nbdf, "shots_reserved": 0}
    if os.path.islink(budget_path):
        raise ValueError("boot budget ledger %s is a symlink" % budget_path)
    fd = os.open(budget_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
    except ValueError as e:
        raise ValueError("malformed boot budget ledger %s: %s" % (budget_path, e)) from e
    if not isinstance(obj, dict) or obj.get("schema") != BOOT_BUDGET_SCHEMA:
        raise ValueError("invalid boot budget ledger schema in %s" % budget_path)
    rec_bid = obj.get("boot_id")
    rec_bdf = obj.get("bdf")
    rec_shots = obj.get("shots_reserved")
    if (
        not isinstance(rec_bid, str) or not rec_bid or not re.fullmatch(r"[A-Za-z0-9._-]+", rec_bid)
        or not isinstance(rec_bdf, str) or not rec_bdf.strip()
        or not isinstance(rec_shots, int) or isinstance(rec_shots, bool) or rec_shots < 0
    ):
        raise ValueError("invalid boot budget ledger fields in %s" % budget_path)
    if rec_bid != bid:
        return {"schema": BOOT_BUDGET_SCHEMA, "boot_id": bid, "bdf": nbdf, "shots_reserved": 0}
    if _norm_bdf(rec_bdf) != nbdf:
        raise ValueError("boot budget ledger BDF mismatch (%s != %s on boot_id %s)" % (rec_bdf, nbdf, bid))
    return {"schema": BOOT_BUDGET_SCHEMA, "boot_id": bid, "bdf": nbdf, "shots_reserved": rec_shots}


def reserve_boot_action(budget_path: str, boot_id: str, bdf: str, shotcap: int) -> int:
    """Atomically reserve one shot in the per-boot safety ledger BEFORE dispatch; fail closed on limit or OSError."""
    if not isinstance(shotcap, int) or isinstance(shotcap, bool) or shotcap < 0:
        raise ValueError("invalid shotcap %r" % (shotcap,))
    rec = load_boot_budget(budget_path, boot_id, bdf)
    if rec["shots_reserved"] >= shotcap:
        raise BootBudgetExhausted(
            "per-boot safety budget exhausted (%d/%d on boot_id %s)"
            % (rec["shots_reserved"], shotcap, rec["boot_id"])
        )
    rec["shots_reserved"] += 1
    _atomic_json_strict(budget_path, rec)
    return int(rec["shots_reserved"])


def bad(x) -> bool:
    return isinstance(x, int) and (x >> 20) == 0xBAD


def st(c: Card) -> tuple[int, int]:
    sw = int.from_bytes(c.read(0x25, 0x79, 2), "little")
    vo = int.from_bytes(c.read(0x25, 0x8B, 2), "little")
    return sw, vo


def observe(read32) -> dict:
    regs = {name: None for name, _ in OBS_REGS}
    res = {"registers": regs, "state": "unknown", "reason": "unclassified"}
    for name, addr in OBS_REGS:
        try:
            val = read32(addr)
        except OSError as e:
            res.update(state="unknown", reason="%s: %s" % (name, e))
            return res
        regs[name] = val
        if bad(val):
            res.update(state="poisoned", reason="%s: 0x%08x" % (name, val))
            return res
        if name == "FUSECTRL":
            if val == 0xFFFFFFFF:
                res.update(state="unknown", reason="FUSECTRL: 0xffffffff (link down)")
                return res
            if val != 0xE0040000:
                res.update(state="unknown", reason="FUSECTRL: 0x%08x (not idle)" % val)
                return res
        elif name == "GFW":
            if val == 0xFFFFFFFF:
                res.update(state="unknown", reason="GFW: 0xffffffff")
                return res
            if (val & 0xFF) != 0xFF:
                res.update(state="booting", reason="GFW low byte is 0x%02x, not 0xff" % (val & 0xFF))
                return res
        elif name == "DSOV":
            if val not in (0, 1):
                res.update(state="unknown", reason="DSOV: 0x%08x" % val)
                return res
        elif name == "CRC" and val == 0xFFFFFFFF:
            res.update(state="unknown", reason="CRC: 0xffffffff")
            return res

    if regs["DSOV"] == 1 and regs["CRC"] == 0x55 and regs["PLM"] == 0xFFFFFFFF:
        res.update(state="healthy_locked", reason="healthy locked baseline")
    elif regs["DSOV"] == 0 and regs["CRC"] == 0x55 and regs["PLM"] == 0xFFFFFFFF:
        res.update(state="candidate", reason="DSOV 0, CRC 0x55, PLM 0xffffffff")
    else:
        res.update(state="disturbed", reason="DSOV=%d CRC=0x%02x PLM=0x%08x" % (
            regs["DSOV"], regs["CRC"], regs["PLM"]))
    return res


def look(bar, sent0: bool = False) -> dict:
    o = observe(bar.rd32)
    r = o["registers"]
    if o["state"] in ("healthy_locked", "candidate", "disturbed") and SENT:
        try:
            sv = bar.rd32(SENT)
        except OSError as e:
            o.update(state="unknown", reason="SENTINEL: %s" % e)
            return o
        r["SENTINEL"] = sv
        dsov0 = (r.get("DSOV") == 0)
        if bad(sv) or sv == 0xFFFFFFFF:
            o.update(state="hidden_poison", reason="SENTINEL 0x%x=0x%08x" % (SENT, sv))
        elif not dsov0 and sv == 0:
            if sent0:
                o["sent0"] = True
            else:
                o.update(state="hidden_poison", reason="SENTINEL 0x%x=0x00000000" % SENT)
        elif not dsov0 and SENT_BASE[0] is not None and sv != SENT_BASE[0]:
            o.update(state="hidden_poison", reason="SENTINEL 0x%x=0x%08x != baseline 0x%08x" % (
                SENT, sv, SENT_BASE[0]))
    if o["state"] == "candidate":
        sv_c = r.get("SENTINEL")
        if not SENT or not isinstance(sv_c, int) or bad(sv_c) or sv_c == 0xFFFFFFFF:
            o.update(state="unknown", reason="SENTINEL: unverified candidate (SENT=0x%x val=%r)" % (SENT, sv_c))
    return o


def stall_read(bar) -> tuple[str, dict, str]:
    regs: dict = {}
    txt: list[str] = []
    dsov_seen_zero = False
    names = list(OBS_REGS) + ([("SENTINEL", SENT)] if SENT else [])
    for name, addr in names:
        try:
            v_ = bar.rd32(addr)
        except OSError as e:
            txt.append("%s: %s" % (name, e))
            return ("dsov0_unconfirmed" if dsov_seen_zero else "incomplete"), regs, " ".join(txt)
        regs[name] = v_
        txt.append("%s=0x%08x" % (name, v_))
        if bad(v_):
            return ("dsov0_unconfirmed" if dsov_seen_zero else "poison"), regs, " ".join(txt)
        if v_ == 0xFFFFFFFF and name != "PLM":
            return ("dsov0_unconfirmed" if dsov_seen_zero else "incomplete"), regs, " ".join(txt)
        if name == "FUSECTRL" and v_ != 0xE0040000:
            return "incomplete", regs, " ".join(txt)
        if name == "GFW" and (v_ & 0xFF) == 0xFF:
            return "ready", regs, " ".join(txt)
        if name == "DSOV":
            if v_ == 0:
                dsov_seen_zero = True
            elif v_ != 1:
                return "incomplete", regs, " ".join(txt)
    if dsov_seen_zero:
        return "dsov0", regs, " ".join(txt)
    gfw = regs.get("GFW")
    if (
        len(regs) == len(names)
        and regs.get("FUSECTRL") == 0xE0040000
        and regs.get("DSOV") == 1
        and isinstance(gfw, int)
        and not bad(gfw)
        and (gfw & 0xFF) != 0xFF
    ):
        return "stalled", regs, " ".join(txt)
    return "incomplete", regs, " ".join(txt)


def verdict(o: dict) -> str:
    r = o["registers"]
    s_ = o["state"]
    if s_ == "poisoned":
        name = o["reason"].split(":")[0]
        return "poisoned %s=0x%08x (no further BAR0 reads)" % (name, r[name])
    if s_ == "hidden_poison":
        return "hidden-poison alias 0x%x=0x%08x" % (SENT, r.get("SENTINEL", 0))
    if r.get("FUSECTRL") == 0xFFFFFFFF:
        return "lost"
    if s_ == "booting":
        return "booting GFW=0x%08x (no further BAR0 reads)" % r["GFW"]
    if s_ == "unknown":
        return "unread (%s)" % o["reason"]
    if r.get("PLM") == 0 and r.get("CRC") == 0:
        return "poisoned/over0"
    if s_ == "healthy_locked":
        return "under"
    if s_ == "candidate":
        return "GOLDILOCKS"
    return "dsov%d crc=0x%02x priv=0x%08x" % (r["DSOV"], r["CRC"], r["PLM"])


def kind_of(out: str) -> str:
    if out == "under":
        return "under"
    if out == "lost":
        return "lost"
    if out == "GOLDILOCKS":
        return "goldilocks"
    if out.startswith(("poisoned", "hidden-poison")):
        return "poison"
    if out.startswith("MISTIMED"):
        return "mistimed"
    if out.startswith("dsov0"):
        return "partial"
    if out.startswith("dsov1 crc=0x") and out.endswith(" priv=0xffffffff"):
        return "compass"
    if out.startswith("booting"):
        return "stall"
    return "other"


def shot_line(n: int, step_idx: int, rshot: AS.RegimeShot, kind: str,
              regs: dict, out: str, stall: bool = False, after_park: bool = False) -> None:
    rv = " ".join(
        "%s=%s" % (k, "-" if regs.get(k) is None else "0x%08x" % regs[k])
        for k in SHOT_REGS
    )
    print(
        "SHOT n=%d step=%d v=%d td=%d np=%d pw=%d vr=%d fast=%d delay=%d gap=%d s1=%d "
        "first=%d after_park=%d stall=%d tv=%d kind=%s %s | %s"
        % (
            n, step_idx, rshot.v_dip_mv, rshot.td_us, rshot.pulses, max(rshot.pw_us, 36),
            rshot.v_restore_mv, rshot.fast, rshot.delay_us, max(rshot.gap_us, 36),
            rshot.td_us - rshot.delay_us, int(n == 0), int(after_park), int(stall),
            rshot.tv_us, kind, rv, out,
        ),
        flush=True,
    )


def adapt_line(
    n: int,
    rshot: AS.RegimeShot,
    planner,
    outcome: str,
    *,
    trough_mv: int | None = None,
    base_mv: int | None = None,
    temp_raw: int | None = None,
) -> None:
    pl = getattr(planner, "planners", {}).get(rshot.regime)
    arms = len(pl.arms) if pl else 0
    tier = max((c.best_tier for c in pl.clusters), default=0) if pl else 0
    vh = "-" if rshot.v_hint is None else ("%.0f" % rshot.v_hint)
    extra = []
    if trough_mv is not None:
        extra.append("trough=%d" % int(trough_mv))
    d_card = getattr(planner, "d_card_mv", None)
    if d_card is not None:
        extra.append("d_card=%.1f" % float(d_card))
    if base_mv is not None:
        extra.append("base=%d" % int(base_mv))
    if temp_raw is not None:
        extra.append("boot_temp=%d" % int(temp_raw))
    reason = getattr(planner, "last_reason", "") or getattr(rshot, "reason", "")
    if reason:
        extra.append("reason=%s" % str(reason).replace(" ", "_"))
    tail = (" " + " ".join(extra)) if extra else ""
    print(
        "ADAPT n=%d regime=%s phase=%s arm=%d/%d v=%d v_hint=%s outcome=%s arms=%d tier=%d shots=%d crc44=%d%s"
        % (
            n, rshot.regime, rshot.phase or "-", rshot.arm_key[0], rshot.arm_key[1],
            rshot.v_dip_mv, vh, outcome, arms, tier, planner.t, planner.crc44_seen, tail,
        ),
        flush=True,
    )


def park(c: Card | None) -> tuple[int, str]:
    if c is not None:
        try:
            c.close()
        except Exception:
            pass
    cmd = shlex.split(PARK_CMD) if PARK_CMD else [sys.executable, "-I", os.path.join(HERE, "park.py")]
    env = dict(os.environ)
    env["VFI_PORT"] = PORT
    env["VFI_BDF"] = BDF
    env["VFI_PICO_LOCK_HELD"] = "1"
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
        lines = [ln.strip() for ln in (p.stdout + "\n" + p.stderr).splitlines() if ln.strip()]
        pl = lines[-1] if lines else "(no output)"
        if p.returncode != 0:
            try:
                rp = os.path.basename(os.path.dirname(os.path.realpath("/sys/bus/pci/devices/" + BDF)))
                lv = subprocess.run(["lspci", "-vv", "-s", rp], capture_output=True, text=True, timeout=10).stdout
                keep = [
                    x.strip() for x in lv.splitlines()
                    if re.search(r"LnkSta|LnkCtl|DevSta|UESta|CESta|AERCap|RootSta|ErrorSrc|SltSta", x)
                ]
                print(
                    "   root port %s after the failed park (lspci -vv, read-only): %s"
                    % (rp, " | ".join(keep) or "(no lines)"),
                    flush=True,
                )
            except Exception as e:
                print("   root port read failed: %s" % e, flush=True)
        return p.returncode, pl
    except Exception as e:
        return 1, str(e)


def _park_or_fail(c: Card | None, default_rc: int, context: str) -> int:
    rc_p, pl_p = park(c)
    print("   park: rc %d %s" % (rc_p, pl_p), flush=True)
    if rc_p != 0:
        print("PARK FAILED (%s): %s" % (context, pl_p), flush=True)
        return 7
    return default_rc


def release_check(raw: str, allow_overlap: bool = False) -> str | None:
    """Require exactly one release_at line (rejecting missing, malformed, or duplicate lines),
    scheduled=0, via=alarm, 0..4 us, and legal overlap."""
    txt = raw or ""
    all_rel = [ln.strip() for ln in re.findall(r"(?m)^release_at\b.*$", txt)]
    if len(all_rel) != 1:
        return "%d release_at lines" % len(all_rel)
    m = re.match(r"^release_at=(-?\d+) scheduled=0 via=(\w+)$", all_rel[0])
    if not m:
        return "malformed release_at line: %r" % all_rel[0]
    ra, via = int(m.group(1)), m.group(2)
    if via != "alarm":
        return "release via %s" % via
    if not (0 <= ra <= 4):
        return "release_at=%d us" % ra
    if (not allow_overlap) and ("overlaps the PEX_RST release" in txt or "glitch NOTE" in txt):
        return "a PMBus write overlaps the release"
    return None


def recovery_reset(card: Card) -> str:
    """Issue one 100 ms PEX_RST pulse ('r') and verify healthy_locked readback."""
    try:
        rr = card.cmd("r", wait=0.5, total=3.0, until="released" if FAST_SHOT else None)
    except Exception as e:
        return "reset failed: %s" % e
    if "released" not in (rr or ""):
        return "no 'released' reply to r"
    ok_rest = (
        FS.fast_restore_bar0(
            BDF,
            wait_s=min(RESTORE_WAIT, 3.5),
            poll_s=RESTORE_POLL_MS / 1000.0,
            restore_fn=restore,
            bar0_cls=Bar0,
            fast_shot=FAST_SHOT,
        )
        if FS is not None
        else bool(restore(BDF, wait_s=min(RESTORE_WAIT, 3.5)))
    )
    if not ok_rest:
        return "link not restored"
    with Bar0(BDF) as bar:
        o2 = look(bar)
        deadline = time.monotonic() + GFW_WAIT
        gfw_poll_s = 0.02 if FAST_SHOT else 0.15
        while o2["state"] == "booting" and time.monotonic() < deadline:
            time.sleep(gfw_poll_s)
            o2 = look(bar)
    return o2["state"]


def poison_reset(card: Card) -> str | None:
    """Poll GFW readiness passively (read-only), then issue one 100 ms PEX_RST."""
    deadline = time.monotonic() + GFW_WAIT
    gfw_ok = False
    gfw_poll_s = 0.02 if FAST_SHOT else 0.15
    while True:
        try:
            with Bar0(BDF) as bar:
                gfw = bar.rd32(0x118234)
        except OSError:
            return None
        if gfw == 0xFFFFFFFF:
            return None
        if not bad(gfw) and (gfw & 0xFF) == 0xFF:
            gfw_ok = True
            break
        if time.monotonic() >= deadline:
            return "GFW not ready (0x%08x)" % gfw
        time.sleep(gfw_poll_s)
    if not gfw_ok:
        return "GFW not ready"
    return recovery_reset(card)


def unlock_checked(c: Card) -> None:
    ur = c.cmd("u")
    print("unlock: %s" % " | ".join(ur.splitlines()), flush=True)
    m_ = re.search(r"(?m)^unlock MATCH wp=(\S+) cfg=(\S+)(?:\s|$)", ur)
    if not m_ or m_.groups() != ("00", "1229") or "write=ERR" in ur:
        print("STOP: unlock/config readback failed", flush=True)
        sys.exit(2)


def main() -> int:
    if _SHOTCAP_ERR:
        print("STOP: %s; refusing before device access" % _SHOTCAP_ERR, flush=True)
        return 2
    if (FAST_SHOT or EARLY_CLASSIFY) and FS is None:
        print("STOP: fast_shot.py missing in staged runner; refusing --fast-shot before device access", flush=True)
        return 2
    if not (AS.ABS_DIP_MIN_MV <= FLOOR <= AS.ABS_DIP_MAX_MV):
        print(
            "STOP: FLOOR %d mV outside absolute bench bounds [%d..%d]; refusing before device access"
            % (FLOOR, AS.ABS_DIP_MIN_MV, AS.ABS_DIP_MAX_MV),
            flush=True,
        )
        return 2
    req_mode = str(CFG.get("mode", "turbo"))
    if req_mode not in AS.VALID_ADAPTIVE_MODES:
        print("STOP: unknown adaptive mode %r (expected one of %s)" % (req_mode, ", ".join(AS.VALID_ADAPTIVE_MODES)), flush=True)
        return 2
    if req_mode == "trough":
        try:
            import trough_hunter as _TH  # noqa: F401
        except ImportError as e:
            print("STOP: trough mode unavailable in staged runner (missing trough_hunter.py: %s)" % e, flush=True)
            return 2

    # Validate any saved state metadata (must be JSON object, finite values, operator mode match) BEFORE Pico lock or card access.
    st_data = None
    if STATE_PATH and os.path.isfile(STATE_PATH):
        raw_st = None
        parsed_ok = False
        try:
            with open(STATE_PATH, encoding="utf-8") as fh:
                raw_st = json.loads(fh.read(), parse_constant=_reject_json_constant)
            parsed_ok = True
        except ValueError as e:
            if "non-finite JSON constant" in str(e):
                print("STOP: saved state contains %s; refusing before device access" % e, flush=True)
                return 2
            print("note: could not load %s (%s); starting fresh planner" % (STATE_PATH, e), flush=True)
        except Exception as e:
            print("note: could not load %s (%s); starting fresh planner" % (STATE_PATH, e), flush=True)
        if parsed_ok:
            if not isinstance(raw_st, dict):
                print(
                    "STOP: saved state must be a JSON object (got %s); refusing before device access"
                    % type(raw_st).__name__,
                    flush=True,
                )
                return 2
            if _has_nonfinite_json(raw_st):
                print("STOP: saved state contains non-finite numeric value; refusing before device access", flush=True)
                return 2
            st_data = raw_st
    if isinstance(st_data, dict):
        saved_mode_pre = str(st_data.get("mode") or "")
        saved_cls_pre = str(st_data.get("planner_class") or "")
        if saved_mode_pre and saved_mode_pre not in AS.VALID_ADAPTIVE_MODES:
            print("STOP: saved state has invalid mode %r; refusing before device access" % (saved_mode_pre,), flush=True)
            return 2
        if saved_cls_pre and saved_cls_pre not in ("TurboPlanner", "TroughPlanner"):
            print("STOP: saved state has unknown planner_class %r; refusing before device access" % (saved_cls_pre,), flush=True)
            return 2
        if saved_cls_pre == "TroughPlanner" and saved_mode_pre != "trough":
            print(
                "STOP: saved state metadata conflict (mode=%r, planner_class=%r); refusing before device access"
                % (saved_mode_pre, saved_cls_pre),
                flush=True,
            )
            return 2
        if saved_cls_pre == "TurboPlanner" and saved_mode_pre == "trough":
            print(
                "STOP: saved state metadata conflict (mode=%r, planner_class=%r); refusing before device access"
                % (saved_mode_pre, saved_cls_pre),
                flush=True,
            )
            return 2
        if saved_mode_pre and saved_mode_pre != req_mode:
            print(
                "STOP: saved state mode %r does not match operator-selected mode %r; refusing before device access"
                % (saved_mode_pre, req_mode),
                flush=True,
            )
            return 2

    lock_path = os.environ.get("VFI_PICO_LOCK", cardlock.PICO_LOCK_PATH)
    try:
        pico_lock = cardlock.take_wait(lock_path, wait_s=float(os.environ.get("VFI_PICO_LOCK_WAIT", "2.0")))
    except OSError as e:
        print("STOP: Pico lock %s: %s (another tool holds the Pico port)" % (lock_path, e), flush=True)
        return 2
    atexit.register(os.close, pico_lock)

    card = Card(PORT)
    pico = card.status()
    print("pico: %s" % " | ".join(pico.splitlines()), flush=True)
    if not re.search(r"fw=lab-psr1-push[123]\b", pico):
        print("STOP: adaptive runner requires lab-psr1-push1, -push2 or -push3 firmware", flush=True)
        return 2
    fw_push3 = bool(re.search(r"fw=lab-psr1-push3\b", pico))
    fw_debug = bool(re.search(r"fw=lab-psr1-push[123]-debug\b", pico))

    unlock_checked(card)
    bl = []
    boot_temp_raw: int | None = None
    for reg, n in ((0x13, 1), (0x46, 2), (0x7E, 1), (0x79, 2), (0x88, 2), (0x8B, 2), (0x8D, 2)):
        try:
            raw_b = bytes(card.read(0x25, reg, n))
            bl.append("%02x=%s" % (reg, raw_b[::-1].hex()))
            if reg == 0x8D and len(raw_b) == 2:
                boot_temp_raw = raw_b[0] | (raw_b[1] << 8)
        except IOError:
            bl.append("%02x=ERR" % reg)
    print("boot pmbus (@r 25 <reg> <n>; words shown high byte first): " + " ".join(bl), flush=True)

    try:
        sw0, vo0 = st(card)
    except IOError as e:
        print("STOP: unreadable controller before first shot: %s" % e, flush=True)
        return 9
    if (sw0 & 0x40) or not (500 <= vo0 <= 850):
        print("STOP: controller not in healthy voltage band before first shot: 0x%04x, %d mV" % (sw0, vo0), flush=True)
        return 9

    if not SENT:
        print("STOP: SENTINEL=0 is not allowed in adaptive runner (sentinel verification required for holds)", flush=True)
        return 9
    with Bar0(BDF) as bar:
        baseline = look(bar)
    if baseline["state"] != "healthy_locked":
        print("STOP: unsafe pre-shot fuse baseline: %s" % baseline["reason"], flush=True)
        return 9
    SENT_BASE[0] = baseline["registers"].get("SENTINEL")
    if not isinstance(SENT_BASE[0], int) or bad(SENT_BASE[0]) or SENT_BASE[0] in (0, 0xFFFFFFFF):
        print("STOP: invalid pre-shot sentinel baseline 0x%x=%r" % (SENT, SENT_BASE[0]), flush=True)
        return 9
    want = os.environ.get("SENTINEL_EXPECT", "")
    print("sentinel baseline 0x%x=0x%08x%s" % (
        SENT, SENT_BASE[0], (" (expected %s)" % want) if want else ""), flush=True)
    if want and SENT_BASE[0] != int(want, 16):
        print("STOP: sentinel mismatch (got 0x%08x, expected %s)" % (SENT_BASE[0], want), flush=True)
        return 9

    # Initialize or resume TurboPlanner
    min_v = max(FLOOR, int(CFG.get("min_v", FLOOR)))
    max_v = min(825, max(min_v, int(CFG.get("max_v", 406))))
    want_overlap = bool(CFG.get("allow_overlap", True)) and fw_push3
    if CFG.get("mode") == "overlap" and not fw_push3:
        print("STOP: overlap adaptive mode requires fw=lab-psr1-push3 (found %s)" % pico.splitlines()[0], flush=True)
        return 2

    rng = random.Random(int(CFG.get("seed", int(time.time() * 1000) & 0xFFFFFFFF)))
    cfg_die = str(CFG.get("die_id_sha256") or "").strip().lower()
    # bootrun exports VERIFIED_DIE_SHA256 only when this boot's preflight matched the card's fuse rows 8-15
    # against the checksummed die dump; saved state and warm-start are reused only for that verified die.
    verified_die = str(os.environ.get("VERIFIED_DIE_SHA256") or "").strip().lower()
    die_ok = bool(cfg_die) and bool(verified_die) and cfg_die == verified_die
    if not die_ok:
        print(
            "note: die ID not verified for this boot (plan %r, verified %r); saved state and warm-start are not reused"
            % (cfg_die or "-", verified_die or "-"),
            flush=True,
        )

    cur_boot_id = _read_boot_id()
    if not cur_boot_id:
        print("STOP: boot_id unreadable or invalid; cannot enforce per-boot safety budget", flush=True)
        return 9
    try:
        budget_rec = load_boot_budget(BOOT_BUDGET_PATH, cur_boot_id, BDF)
    except (OSError, ValueError) as e:
        print("STOP: boot safety budget ledger error (%s); refusing to run shots" % e, flush=True)
        return 9
    prev_boot_shots = int(budget_rec["shots_reserved"])
    if isinstance(st_data, dict):
        saved_bid = str(st_data.get("boot_id") or "").strip()
        if saved_bid and saved_bid == cur_boot_id:
            try:
                prev_boot_shots = max(prev_boot_shots, max(0, int(st_data.get("boot_shots", 0))))
            except (TypeError, ValueError):
                pass
    if prev_boot_shots >= SHOTCAP:
        print(
            "STOP: per-boot safety budget already exhausted (%d/%d on boot_id %s); power cycle required"
            % (prev_boot_shots, SHOTCAP, cur_boot_id),
            flush=True,
        )
        return 9

    if TRACE_ENV in ("1", "true", "yes"):
        trace_enabled = True
        trace_all = True
    elif TRACE_ENV in ("0", "false", "no"):
        trace_enabled = False
        trace_all = False
    else:
        trace_enabled = bool(req_mode in ("trough", "turbo") and fw_debug)
        trace_all = False
    trace_smart = bool(trace_enabled and not trace_all)
    traced_cells: set[tuple[str, int, int]] = set()
    v_closed_cfg = (
        CFG.get("v_closed_mv")
        if die_ok and isinstance(CFG.get("v_closed_mv"), (int, float)) and not isinstance(CFG.get("v_closed_mv"), bool)
        else None
    )

    planner = None
    resumed = False
    if die_ok and isinstance(st_data, dict):
        try:
            saved_mode = str(st_data.get("mode") or "")
            if saved_mode != req_mode:
                print(
                    "note: saved state mode %r does not match selected mode %r; starting fresh planner"
                    % (saved_mode, req_mode),
                    flush=True,
                )
            else:
                saved_die = str(st_data.get("die_id_sha256") or "").strip().lower()
                if not saved_die or saved_die != cfg_die:
                    print(
                        "note: saved state die_id_sha256 %r does not match current card %r; discarding saved state"
                        % (saved_die, cfg_die),
                        flush=True,
                    )
                else:
                    saved_lo = int(st_data.get("min_v", min_v))
                    saved_hi = int(st_data.get("max_v", max_v))
                    inter_lo = max(min_v, saved_lo)
                    inter_hi = min(max_v, saved_hi)
                    if saved_lo > saved_hi or inter_lo > inter_hi:
                        print(
                            "note: saved state voltage [%d..%d] does not intersect current plan [%d..%d]; starting fresh planner"
                            % (saved_lo, saved_hi, min_v, max_v),
                            flush=True,
                        )
                    else:
                        st_copy = dict(st_data)
                        st_copy["allow_overlap"] = want_overlap
                        st_copy["min_v"] = inter_lo
                        st_copy["max_v"] = inter_hi
                        planner = AS.planner_from_dict(
                            st_copy,
                            rng=rng,
                            min_v=inter_lo,
                            max_v=inter_hi,
                            expected_die_id_sha256=cfg_die,
                            expected_mode=req_mode,
                            has_trace=trace_enabled,
                            v_closed_mv=int(v_closed_cfg) if v_closed_cfg is not None else None,
                        )
                        resumed = True
        except Exception as e:
            print("note: could not resume %s (%s); starting fresh planner" % (STATE_PATH, e), flush=True)

    if planner is None:
        planner = AS.make_planner(
            mode=req_mode,
            min_v=min_v,
            max_v=max_v,
            allow_overlap=want_overlap,
            seed_delay=int(CFG.get("seed_delay", 117)),
            seed_pw=int(CFG.get("seed_pw", 198)),
            warm_start=CFG.get("warm_start") if die_ok else None,
            die_id_sha256=cfg_die if die_ok else "",
            rng=rng,
            has_trace=trace_enabled,
            v_closed_mv=int(v_closed_cfg) if v_closed_cfg is not None else None,
        )

    fired = 0
    shots_used = prev_boot_shots
    lost_run = 0
    poison_streak = 0
    stall_run = 0
    req_stall_reset_max = int(os.environ.get("STALL_RESET_MAX", "0"))
    if req_stall_reset_max > 0:
        print(
            "note: STALL_RESET_MAX=%d ignored (in-boot stall PEX_RST disabled; unresolved stalls stop cleanly)"
            % req_stall_reset_max,
            flush=True,
        )
    stall_resets = 0
    stall_reset_max = 0
    last_stalled = False

    def _save_state() -> None:
        try:
            payload = planner.to_dict()
            payload["boot_id"] = cur_boot_id
            payload["boot_shots"] = int(shots_used)
            payload["boot_stall_resets"] = 0
            _atomic_json(STATE_PATH, payload)
        except Exception as e:
            print("warning: failed to persist adaptive state %s: %s" % (STATE_PATH, e), flush=True)

    eff_min_v = max(FLOOR, min_v, int(getattr(planner, "min_v", min_v)))
    eff_max_v = min(825, max_v, int(getattr(planner, "max_v", max_v)))
    if eff_min_v > eff_max_v:
        print(
            "STOP: effective voltage bounds [%d..%d] empty (plan [%d..%d], FLOOR=%d)"
            % (eff_min_v, eff_max_v, min_v, max_v, FLOOR),
            flush=True,
        )
        return 2

    timing_tracker = (
        FS.TimingTracker(fast_shot=FAST_SHOT, early_classify=EARLY_CLASSIFY, jsonl_path=ADAPT_JSONL)
        if FS is not None else None
    )
    _summary_emitted = [False]
    _summary_rc = [None]

    def _emit_timing_summary(rc_val: int | None = None) -> None:
        if _summary_emitted[0] or timing_tracker is None or not timing_tracker.records:
            return
        _summary_emitted[0] = True
        eff_rc = rc_val if rc_val is not None else _summary_rc[0]
        timing_tracker.record_terminal(rc=eff_rc, boot_id=cur_boot_id)
        print(timing_tracker.format_summary_line(), flush=True)

    atexit.register(_emit_timing_summary)
    globals()["_CIMP_LAST_EMIT_SUMMARY"] = _emit_timing_summary

    print(
        "ADAPTIVE START tag=%s mode=%s floor=%d min_v=%d max_v=%d push3=%d debug=%d trace=%d resumed=%d prior_shots=%d "
        "boot_shots=%d/%d boot_stall_resets=0/0 fast_shot=%d early_classify=%d warm=%s"
        % (
            TAG, planner.mode, FLOOR, eff_min_v, eff_max_v, int(fw_push3), int(fw_debug), int(trace_enabled), int(resumed), planner.t,
            shots_used, SHOTCAP, int(FAST_SHOT), int(EARLY_CLASSIFY),
            (planner.warm_start.get("regime") + "@%dmV" % planner.warm_start.get("v_dip_mv", 0))
            if (isinstance(planner.warm_start, dict) and planner.warm_start.get("regime")) else "none",
        ),
        flush=True,
    )

    # Shot 0: gentle shallow conditioning shot (first=1, excluded from planner posterior; bounded by effective interval)
    cond_v = min(eff_max_v, max(eff_min_v, min(425, eff_max_v)))
    cond_shot = AS.RegimeShot(
        regime="cond", v_dip_mv=cond_v, td_us=-60, pulses=1, pw_us=198,
        v_restore_mv=650, fast=1, delay_us=117, gap_us=150, tv_us=0,
        allow_overlap=False, arm_key=(117, 198), phase="cond", v_hint=None,
    )

    def _fire_and_classify(n_idx: int, step_idx: int, rshot: AS.RegimeShot) -> tuple[str, dict, str, bool, bool, dict | None]:
        """Fire one shot, read optional ADC trace, check VRM/timing/BAR0, return (kind, regs, out_text, stalled, sent0, trace_summary)."""
        bound_errs = AS.validate_regime_shot(
            rshot, floor_mv=FLOOR, min_v=eff_min_v, max_v=eff_max_v, t_restore_us=-20
        )
        if bound_errs:
            print(
                "STOP: shot parameters violate bench BOUNDS (v=%r, eff=[%d..%d], FLOOR=%d): %s"
                % (rshot.v_dip_mv, eff_min_v, eff_max_v, FLOOR, "; ".join(bound_errs)),
                flush=True,
            )
            sys.exit(2)
        nonlocal shots_used
        if rshot.allow_overlap and not fw_push3:
            print("STOP: overlap shot refused on non-push3 firmware", flush=True)
            sys.exit(2)

        try:
            reserved_total = reserve_boot_action(BOOT_BUDGET_PATH, cur_boot_id, BDF, SHOTCAP)
        except BootBudgetExhausted as e:
            _save_state()
            print("STOP: %s; aborting before shot dispatch" % e, flush=True)
            sys.exit(9)
        except (OSError, ValueError) as e:
            _save_state()
            print("STOP: failed to persist per-boot safety budget (%s); aborting before shot dispatch" % e, flush=True)
            sys.exit(9)
        shots_used = max(shots_used + 1, reserved_total)

        def _record_timing(kind_s: str, regs_d: dict, *, t0: float, t_after_attempt: float,
                           t_after_vrm: float, t_after_restore: float, t_end: float,
                           early_closed_flag: bool = False) -> None:
            t_glitch_ms = max(0.0, (t_after_attempt - t0) * 1000.0)
            t_vrm_ms = max(0.0, (t_after_vrm - t_after_attempt) * 1000.0)
            t_restore_ms = max(0.0, (t_after_restore - t_after_vrm) * 1000.0)
            t_classify_ms = max(0.0, (t_end - t_after_restore) * 1000.0)
            t_total_ms = max(0.0, (t_end - t0) * 1000.0)
            sps = (1000.0 / t_total_ms) if t_total_ms > 0 else 0.0
            if FS is None or timing_tracker is None:
                return
            st_obj = FS.ShotTiming(
                n=n_idx,
                step=step_idx,
                kind=kind_s,
                fast_shot=FAST_SHOT,
                early_closed=early_closed_flag,
                t_glitch_ms=t_glitch_ms,
                t_vrm_ms=t_vrm_ms,
                t_restore_ms=t_restore_ms,
                t_classify_ms=t_classify_ms,
                t_total_ms=t_total_ms,
                shots_per_sec=sps,
                regime=rshot.regime,
                v_dip_mv=rshot.v_dip_mv,
            )
            timing_tracker.record(st_obj, regs_d)
            print(st_obj.format_line(), flush=True)

        a = Attempt(
            v_dip_mv=rshot.v_dip_mv, t_dip_us=rshot.td_us, v_restore_mv=rshot.v_restore_mv,
            t_restore_us=-20, t_revert_us=rshot.tv_us, fast=rshot.fast, hold_ms=0,
            pulses=rshot.pulses, pw=rshot.pw_us, gap=rshot.gap_us, delay=rshot.delay_us, revert=0,
        )
        t_shot_start = time.monotonic()
        try:
            rep = card.attempt(a)
        except IOError as e:
            ab = [x.strip() for x in str(e).splitlines() if x.startswith("glitch ABORT")]
            if ab:
                print("STOP: firmware refused shot, no shot fired: %s" % ab[0], flush=True)
                sys.exit(2)
            shot_line(n_idx, step_idx, rshot, "unknown", {}, "nack")
            _save_state()
            print("STOP: shot execution is unknown (nack); power cycle before another shot", flush=True)
            sys.exit(11)
        t_after_attempt = time.monotonic()

        raw = getattr(rep, "raw", "") or ""
        for ln in raw.splitlines():
            if ln.startswith(("glitch ", "timing ", "prime_at=", "release_at=", "rail_code=")):
                print("   " + ln.strip(), flush=True)
        # Strict firmware verification before scoring (matches bisect_shots.py)
        if not getattr(rep, "pwd", False) or getattr(rep, "e1", None) != 0xC2FA:
            shot_line(n_idx, step_idx, rshot, "nodip", {}, "NO DIP pwd=%s e1=0x%04x" % (
                getattr(rep, "pwd", "?"), getattr(rep, "e1", 0) or 0))
            _save_state()
            print("NO DIP: pwd=%s E1=0x%04x (expected True / 0xc2fa). Power cycle" % (
                getattr(rep, "pwd", "?"), getattr(rep, "e1", 0) or 0), flush=True)
            sys.exit(12)
        if getattr(rep, "writes_failed", None) != 0:
            shot_line(n_idx, step_idx, rshot, "unknown", {}, "writes failed (%s)" % (
                getattr(rep, "writes_failed", None),))
            _save_state()
            print("STOP: PMBus/setup writes failed or unreported (%s). Power cycle" % (
                getattr(rep, "writes_failed", None),), flush=True)
            sys.exit(11)
        mistimed_why = release_check(raw, allow_overlap=rshot.allow_overlap)

        def _maybe_pull_trace(
            ck_s: str,
            regs_d: dict,
            *,
            stalled_b: bool = False,
            sent0_b: bool = False,
            force: bool = False,
        ) -> dict | None:
            if not trace_enabled:
                return None
            if trace_smart and not force:
                if planner.mode == "trough" and not getattr(planner, "has_trace", True):
                    return None
                crc_v = regs_d.get("CRC")
                plm_v = regs_d.get("PLM")
                boring_under = (
                    ck_s == "under"
                    and not stalled_b
                    and not sent0_b
                    and (crc_v is None or crc_v == 0x55)
                    and (plm_v is None or plm_v == 0xFFFFFFFF)
                )
                if n_idx == 0 and boring_under:
                    return None
                cell_k = (rshot.regime, int(rshot.v_dip_mv), int(rshot.fast))
                need_cal = (
                    getattr(planner, "d_card_mv", None) is None
                    or len(getattr(planner, "d_samples", ())) < 3
                    or getattr(planner, "phase", "") == "calibrate"
                )
                if boring_under and (not need_cal) and (cell_k in traced_cells) and ((n_idx % 12) != 0):
                    return None
            try:
                raw_tr = FS.fast_trace(card, fast_shot=FAST_SHOT) if FS is not None else card.trace()
                mv = [round(x * 3300.0 / 4096.0, 1) for x in raw_tr]
                ts_out = tr_summary(mv)
                print(
                    "trace step %d v=%d td=%d pw=%d vr=%d f=%d: %s"
                    % (step_idx, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, ts_out),
                    flush=True,
                )
                if n_idx > 0 and isinstance(ts_out, dict):
                    try:
                        import trough_hunter as TH
                        ok_v, _tr, _bs, _why = TH.validate_trace_summary(ts_out, rshot.v_dip_mv)
                        if ok_v:
                            traced_cells.add((rshot.regime, int(rshot.v_dip_mv), int(rshot.fast)))
                    except ImportError:
                        traced_cells.add((rshot.regime, int(rshot.v_dip_mv), int(rshot.fast)))
                return ts_out
            except Exception as e:
                print("trace step %d failed: %s" % (step_idx, e), flush=True)
                return None

        # Check controller health immediately after shot (legacy 50 ms + Card.read, or fast newline I2C in --fast-shot)
        try:
            if FS is not None:
                sw, vo = FS.fast_vrm_status(card, fast_shot=FAST_SHOT)
            else:
                time.sleep(0.05)
                sw, vo = st(card)
        except IOError as e:
            shot_line(n_idx, step_idx, rshot, "latch", {}, "controller unreadable (%s)" % e)
            _save_state()
            print("CONTROLLER OFF: unreadable after shot (%s). Power cycle" % e, flush=True)
            sys.exit(9)
        t_after_vrm = time.monotonic()
        if (sw & 0x40) or vo < 500:
            t_sum = _maybe_pull_trace("latch", {}, force=True)
            shot_line(n_idx, step_idx, rshot, "latch", {}, "CONTROLLER OFF sw=0x%04x vo=%d" % (sw, vo))
            if n_idx > 0:
                planner.record(rshot, "lost", trace_summary=t_sum, is_first=False, latched=True)
            _save_state()
            print("CONTROLLER OFF: STATUS_WORD=0x%04x vo=%d mV. Power cycle" % (sw, vo), flush=True)
            sys.exit(9)

        # Wait for PCIe link + passive BAR0 read
        stalled = False
        early_closed_hit = False
        restored = (
            FS.fast_restore_bar0(
                BDF,
                wait_s=RESTORE_WAIT,
                poll_s=RESTORE_POLL_MS / 1000.0,
                restore_fn=restore,
                bar0_cls=Bar0,
                fast_shot=FAST_SHOT,
            )
            if FS is not None
            else bool(restore(BDF, wait_s=RESTORE_WAIT))
        )
        t_after_restore = time.monotonic()
        if not restored:
            if mistimed_why:
                out = "MISTIMED (%s; lost)" % mistimed_why
                t_sum = _maybe_pull_trace("mistimed", {}, force=True)
                shot_line(n_idx, step_idx, rshot, "mistimed", {}, out)
                _record_timing("mistimed", {}, t0=t_shot_start, t_after_attempt=t_after_attempt,
                               t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                return "mistimed", {}, out, False, False, t_sum
            t_sum = _maybe_pull_trace("lost", {}, force=True)
            shot_line(n_idx, step_idx, rshot, "lost", {}, "lost")
            _record_timing("lost", {}, t0=t_shot_start, t_after_attempt=t_after_attempt,
                           t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
            return "lost", {}, "lost", False, False, t_sum

        with Bar0(BDF) as bar:
            o = None
            if EARLY_CLASSIFY and FS is not None:
                o_early, handled = FS.early_passive_classify(
                    bar, sent_off=SENT, sent_base=SENT_BASE[0], bad_fn=bad,
                )
                if handled and o_early is not None:
                    o = o_early
                    early_closed_hit = bool(o.get("early_closed"))
            if o is None:
                o = look(bar, sent0=SENT0_CONTINUE)
                deadline = time.monotonic() + GFW_WAIT
                gfw_poll_s = 0.02 if FAST_SHOT else 0.15
                while o["state"] == "booting" and time.monotonic() < deadline:
                    time.sleep(gfw_poll_s)
                    o = look(bar, sent0=SENT0_CONTINUE)
            if o["state"] == "booting":
                stalled = True
                sk, sregs, stxt = stall_read(bar)
                if sk == "ready":
                    stalled = False
                    o = look(bar, sent0=SENT0_CONTINUE)
                elif sk == "dsov0_unconfirmed":
                    out = "dsov0_unconfirmed stall (%s%s)" % (stxt, ("; MISTIMED: " + mistimed_why) if mistimed_why else "")
                    t_sum = _maybe_pull_trace("dsov0_unconfirmed", sregs, stalled_b=True, force=True)
                    shot_line(n_idx, step_idx, rshot, "dsov0_unconfirmed", sregs, out, stall=True)
                    _record_timing("dsov0_unconfirmed", sregs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                                   t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                    return "dsov0_unconfirmed", sregs, out, True, False, t_sum
                elif sk == "dsov0":
                    if mistimed_why:
                        out = "dsov0 stall (%s; MISTIMED: %s)" % (stxt, mistimed_why)
                        t_sum = _maybe_pull_trace("dsov0_mistimed", sregs, stalled_b=True, force=True)
                        shot_line(n_idx, step_idx, rshot, "dsov0_mistimed", sregs, out, stall=True)
                        _record_timing("dsov0_mistimed", sregs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                                       t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                        return "dsov0_mistimed", sregs, out, True, False, t_sum
                    out = "dsov0 stall (%s)" % stxt
                    t_sum = _maybe_pull_trace("partial", sregs, stalled_b=True, force=True)
                    shot_line(n_idx, step_idx, rshot, "partial", sregs, out, stall=True)
                    _record_timing("partial", sregs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                                   t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                    return "partial", sregs, out, True, False, t_sum
                elif mistimed_why:
                    out = "MISTIMED (%s; stall %s)" % (mistimed_why, stxt)
                    t_sum = _maybe_pull_trace("mistimed", sregs, stalled_b=True, force=True)
                    shot_line(n_idx, step_idx, rshot, "mistimed", sregs, out, stall=True)
                    _record_timing("mistimed", sregs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                                   t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                    return "mistimed", sregs, out, True, False, t_sum
                elif sk == "poison":
                    out = "poisoned stall (%s)" % stxt
                    t_sum = _maybe_pull_trace("poison", sregs, stalled_b=True, force=True)
                    shot_line(n_idx, step_idx, rshot, "poison", sregs, out, stall=True)
                    _record_timing("poison", sregs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                                   t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                    return "poison", sregs, out, True, False, t_sum
                elif sk == "stalled":
                    out = "booting GFW=0x%08x (%s)" % (sregs.get("GFW", 0), stxt)
                    t_sum = _maybe_pull_trace("stall", sregs, stalled_b=True, force=True)
                    shot_line(n_idx, step_idx, rshot, "stall", sregs, out, stall=True)
                    _record_timing("stall", sregs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                                   t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                    return "stall", sregs, out, True, False, t_sum
                else:
                    out = "incomplete stall (%s)" % stxt
                    t_sum = _maybe_pull_trace("incomplete", sregs, stalled_b=True, force=True)
                    shot_line(n_idx, step_idx, rshot, "incomplete", sregs, out, stall=True)
                    _record_timing("incomplete", sregs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                                   t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic())
                    return "incomplete", sregs, out, True, False, t_sum

        regs = o["registers"]
        sent0_hit = bool(o.get("sent0", False))
        out = verdict(o)
        if mistimed_why:
            out = "MISTIMED (%s; %s)" % (mistimed_why, out)
            ck = "mistimed"
        else:
            ck = kind_of(out)
        t_sum = _maybe_pull_trace(ck, regs, stalled_b=stalled, sent0_b=sent0_hit)
        shot_line(n_idx, step_idx, rshot, ck, regs, out, stall=stalled)
        _record_timing(ck, regs, t0=t_shot_start, t_after_attempt=t_after_attempt,
                       t_after_vrm=t_after_vrm, t_after_restore=t_after_restore, t_end=time.monotonic(),
                       early_closed_flag=early_closed_hit)
        return ck, regs, out, stalled, sent0_hit, t_sum

    # Execute up to SHOTCAP total shots on this physical boot_id and RUN_SHOTS in this invocation
    stopped_by_signal = False
    while shots_used < SHOTCAP and (RUN_SHOTS <= 0 or fired < RUN_SHOTS):
        if STOP_FLAG[0]:
            stopped_by_signal = True
            print("STOPPED: signal received after %d shots (%d/%d this boot); saving state and parking" % (
                fired, shots_used, SHOTCAP), flush=True)
            break

        step_idx = shots_used
        is_cond = (shots_used == 0)
        if is_cond:
            rshot = cond_shot
        else:
            rshot = planner.next_shot()

        ck, regs, out, stalled, sent0_hit, t_sum = _fire_and_classify(shots_used, step_idx, rshot)
        fired += 1
        last_stalled = stalled
        t_tr = None
        t_bs = None
        if isinstance(t_sum, dict):
            try:
                import trough_hunter as TH
                ok_tr, tr_v, bs_v, _ = TH.validate_trace_summary(t_sum, rshot.v_dip_mv)
                if ok_tr:
                    t_tr, t_bs = tr_v, bs_v
            except ImportError:
                pass

        # 0. Preserve possible DSOV=0 holds with incomplete follow-up for operator review (never PEX_RST or power cycle!)
        if ck == "dsov0_unconfirmed":
            print(
                "POSSIBLE_DSOV0_HOLD: DSOV=0 observed with incomplete follow-up; operator review required "
                "(step=%d shot=%d %s)" % (step_idx, fired, out),
                flush=True,
            )
            _save_state()
            return 19

        # 0a. Confirmed DSOV=0 stall combined with timing fault: preserve protected hold and record timing fault (exit 15; unqualified)
        if ck == "dsov0_mistimed":
            print(
                ">>> STALL DSOV0 HELD (MISTIMED; unqualified hold, operator review required) at step %d shot %d (%s)"
                % (step_idx, fired, out),
                flush=True,
            )
            print("MISTIMED at shot %d: %s" % (fired, out), flush=True)
            _save_state()
            return 15

        # 0b. Stop cleanly on incomplete/unreadable stall read without issuing PEX_RST
        if ck == "incomplete":
            _save_state()
            print(
                "STOP: incomplete stall read at step %d shot %d (%s); refusing PEX_RST, power cycle"
                % (step_idx, fired, out),
                flush=True,
            )
            return 11

        # 1. Goldilocks hold! Require positive sentinel verification before receipt or HELD; never park on valid hold.
        if ck == "goldilocks" and not stalled:
            sv_hold = regs.get("SENTINEL")
            sent_verified = (
                bool(SENT)
                and isinstance(SENT_BASE[0], int)
                and isinstance(sv_hold, int)
                and not bad(sv_hold)
                and sv_hold != 0xFFFFFFFF
            )
            if not sent_verified:
                _save_state()
                print("TIPPED at step %d shot %d (v=%d td=%d pw=%d vr=%d f=%d): unverified sentinel on candidate (%r). Power cycle" % (
                    step_idx, fired, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, sv_hold), flush=True)
                return _park_or_fail(card, 10, "unverified-sentinel")
            _save_state()
            win_rec = {
                "tag": TAG,
                "shots_this_boot": fired,
                "total_shots": planner.t + 1,
                "shot": rshot.to_dict(),
                "regs": {k: ("0x%08x" % v if isinstance(v, int) else None) for k, v in regs.items()},
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            if not is_cond:
                planner.record(
                    rshot, "goldilocks", crc_byte=regs.get("CRC"),
                    trace_summary=t_sum, is_first=False, sent0=False, gfw=regs.get("GFW"),
                )
            d_card_now = getattr(planner, "d_card_mv", None)
            if d_card_now is not None:
                win_rec["d_card_mv"] = d_card_now
            if isinstance(t_tr, (int, float)):
                win_rec["trough_mv"] = int(round(t_tr))
            if isinstance(t_bs, (int, float)):
                win_rec["base_mv"] = int(round(t_bs))
            if boot_temp_raw is not None:
                win_rec["boot_temp_raw"] = int(boot_temp_raw)
            win_rec["boot_id"] = cur_boot_id
            win_rec["die_verified"] = bool(die_ok)
            if die_ok:
                win_rec["die_id_sha256"] = cfg_die
            _atomic_json(WIN_PATH, win_rec)
            adapt_line(fired, rshot, planner, "goldilocks", trough_mv=t_tr, base_mv=t_bs, temp_raw=boot_temp_raw)
            print(
                ">>> GOLDILOCKS HELD on %s at adaptive shot %d (regime=%s v=%d td=%d np=%d pw=%d vr=%d fast=%d delay=%d tv=%d)"
                % (
                    TAG, fired, rshot.regime, rshot.v_dip_mv, rshot.td_us, rshot.pulses,
                    rshot.pw_us, rshot.v_restore_mv, rshot.fast, rshot.delay_us, rshot.tv_us,
                ),
                flush=True,
            )
            return 0

        # 2. Mistimed: stop cleanly (matches bisect_shots rc=14; propagate park failures as rc=7)
        if ck == "mistimed":
            _save_state()
            print("MISTIMED at shot %d: %s" % (fired, out), flush=True)
            if not stalled:
                return _park_or_fail(card, 14, "mistimed")
            return 14

        # 3. Poison handling (transient flap check -> POISON_RESET -> streak guard)
        if ck == "poison":
            if not is_cond and not out.startswith("hidden-poison"):
                p_out = "poison" if planner.mode == "trough" else "over"
                planner.record(rshot, p_out, trace_summary=t_sum, is_first=False, gfw=(regs.get("GFW") if stalled else None))
                adapt_line(fired, rshot, planner, p_out, trough_mv=t_tr, base_mv=t_bs, temp_raw=boot_temp_raw)
            if out.startswith("hidden-poison"):
                _save_state()
                print("TIPPED at step %d shot %d (v=%d td=%d pw=%d vr=%d f=%d): %s. Power cycle" % (
                    step_idx, fired, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, out), flush=True)
                if not stalled:
                    return _park_or_fail(card, 10, "hidden-poison")
                return 10
            # Transient flap check: wait 150ms and re-read FUSECTRL passively
            time.sleep(0.15)
            flap_cleared = False
            try:
                with Bar0(BDF) as bar:
                    o_chk = look(bar)
                if o_chk["state"] == "healthy_locked":
                    flap_cleared = True
            except OSError:
                flap_cleared = False

            if flap_cleared:
                poison_streak += 1
                print("   transient poison flap cleared passively (%d/%d)" % (poison_streak, POISON_STREAK_MAX), flush=True)
                if poison_streak < POISON_STREAK_MAX:
                    continue
            elif POISON_RESET and not stalled:
                hr = poison_reset(card)
                print("   poison reset (100 ms PEX_RST): %s" % hr, flush=True)
                if hr == "healthy_locked":
                    poison_streak += 1
                    if poison_streak < POISON_STREAK_MAX:
                        continue
            _save_state()
            print("TIPPED at step %d shot %d (v=%d td=%d pw=%d vr=%d f=%d): %s (poison_streak=%d). Power cycle" % (
                step_idx, fired, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, out, poison_streak), flush=True)
            if not stalled:
                return _park_or_fail(card, 10, "poison")
            return 10

        poison_streak = 0

        # 4. Link-down recovery on lost shot
        if ck == "lost":
            lost_run += 1
            hr = recovery_reset(card)
            print("   recovery reset after lost shot: %s (lost_run=%d/%d)" % (hr, lost_run, LOSTRUN), flush=True)
            if not is_cond:
                planner.record(rshot, "lost", trace_summary=t_sum, is_first=False)
                adapt_line(fired, rshot, planner, "lost", trough_mv=t_tr, base_mv=t_bs, temp_raw=boot_temp_raw)
            if hr != "healthy_locked" or lost_run >= LOSTRUN:
                _save_state()
                print("TIPPED at step %d shot %d (v=%d td=%d pw=%d vr=%d f=%d): lost (%s, lost_run=%d). Power cycle" % (
                    step_idx, fired, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, hr, lost_run), flush=True)
                return 10
            if (fired % 5) == 0:
                _save_state()
            continue

        lost_run = 0

        # 5. Stall accounting (always hard-hold DSOV=0; never shoot through GFW=0x01; refuse un-interlocked PEX_RST)
        if stalled:
            stall_run += 1
            dsov = regs.get("DSOV")
            gfw_v = regs.get("GFW")
            if dsov == 0:
                crc = regs.get("CRC")
                plm = regs.get("PLM")
                stall_gold = (crc == 0x55 and plm == 0xFFFFFFFF)
                if not is_cond:
                    outcome = AS.classify_regs(dsov, crc, plm)
                    planner.record(rshot, outcome, crc_byte=crc, trace_summary=t_sum, is_first=False, gfw=gfw_v)
                    adapt_line(fired, rshot, planner, outcome, trough_mv=t_tr, base_mv=t_bs, temp_raw=boot_temp_raw)
                stall_cls = "crc55_full_mask" if stall_gold else "partial"
                print(">>> STALL DSOV0 HELD [%s] at step %d shot %d (%s)" % (stall_cls, step_idx, fired, out), flush=True)
                _save_state()
                return 15
            if not STALL_THROUGH:
                if not is_cond:
                    crc = regs.get("CRC")
                    outcome = "lost" if (isinstance(gfw_v, int) and (gfw_v & 0xFF) == 0x01) else AS.classify_regs(dsov, crc, regs.get("PLM"))
                    planner.record(rshot, outcome, crc_byte=crc, trace_summary=t_sum, is_first=False, gfw=gfw_v)
                    adapt_line(fired, rshot, planner, outcome, trough_mv=t_tr, base_mv=t_bs, temp_raw=boot_temp_raw)
                _save_state()
                # Never issue an un-interlocked in-boot PEX_RST on unresolved GFW stalls; stop cleanly for cold cycle.
                print(
                    "STOP: unresolved GFW stall at step %d shot %d (v=%d td=%d pw=%d vr=%d f=%d): %s; refusing in-boot PEX_RST, power cycle"
                    % (step_idx, fired, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, out),
                    flush=True,
                )
                return 11
            gfw_safe_continue = (
                dsov == 1
                and isinstance(gfw_v, int)
                and not bad(gfw_v)
                and (gfw_v & 0xFF) != 0x01
            )
            if not gfw_safe_continue:
                if not is_cond:
                    crc = regs.get("CRC")
                    outcome = "lost" if (isinstance(gfw_v, int) and (gfw_v & 0xFF) == 0x01) else AS.classify_regs(dsov, crc, regs.get("PLM"))
                    planner.record(rshot, outcome, crc_byte=crc, trace_summary=t_sum, is_first=False, gfw=gfw_v)
                    adapt_line(fired, rshot, planner, outcome, trough_mv=t_tr, base_mv=t_bs, temp_raw=boot_temp_raw)
                _save_state()
                print("TIPPED at step %d shot %d (v=%d td=%d pw=%d vr=%d f=%d): GFW stall (%s). Power cycle" % (
                    step_idx, fired, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, out), flush=True)
                return 10
            if stall_run >= STALLRUN:
                _save_state()
                print("TIPPED at step %d shot %d (v=%d td=%d pw=%d vr=%d f=%d): %d GFW stalls in a row. Power cycle" % (
                    step_idx, fired, rshot.v_dip_mv, rshot.td_us, rshot.pw_us, rshot.v_restore_mv, rshot.fast, stall_run), flush=True)
                return 10
        else:
            stall_run = 0

        # 6. Feed clean BAR0 outcome into closed-loop planner
        if not is_cond:
            dsov = regs.get("DSOV")
            crc = regs.get("CRC")
            plm = regs.get("PLM")
            if planner.mode == "trough":
                if sent0_hit:
                    outcome = "sent0"
                elif ck == "partial" or dsov == 0:
                    outcome = "partial"
                elif (isinstance(plm, int) and plm != 0xFFFFFFFF) or (isinstance(crc, int) and crc != 0x55):
                    outcome = "warm"
                else:
                    outcome = AS.classify_regs(dsov, crc, plm, passed=False, poisoned=False)
                rec_outcome = outcome
            else:
                outcome = "sent0" if sent0_hit else AS.classify_regs(dsov, crc, plm, passed=False, poisoned=False)
                rec_outcome = "under" if sent0_hit else outcome
            planner.record(
                rshot,
                rec_outcome,
                crc_byte=crc,
                trace_summary=t_sum,
                is_first=False,
                sent0=sent0_hit,
                gfw=(regs.get("GFW") if stalled else None),
            )
            adapt_line(fired, rshot, planner, outcome, trough_mv=t_tr, base_mv=t_bs, temp_raw=boot_temp_raw)
            if (fired % 5) == 0:
                _save_state()

        # Partial DSOV0 non-goldilocks stop if PARTIAL_CONTINUE=0
        if ck == "partial" and not PARTIAL_CONTINUE:
            _save_state()
            print(">>> PARTIAL HELD at step %d shot %d: %s" % (step_idx, fired, out), flush=True)
            return 13

    if STOP_FLAG[0]:
        stopped_by_signal = True
    _save_state()
    park_ok = False
    if last_stalled:
        print("   no park: GFW still booting after last shot (power cycle)", flush=True)
    else:
        rc_, pl_ = park(card)
        print("   park: rc %d %s" % (rc_, pl_), flush=True)
        if rc_ != 0:
            print("PARK FAILED after adaptive run: %s" % pl_, flush=True)
            return 7
        park_ok = True
    if STOP_FLAG[0]:
        stopped_by_signal = True
    if stopped_by_signal:
        print("STOPPED: signal received (%d shots this invocation, %d/%d this boot, park_ok=%d)" % (
            fired, shots_used, SHOTCAP, int(park_ok)), flush=True)
        return 17
    if not park_ok:
        print("STOP: park skipped or unconfirmed after adaptive run (%d shots, %d/%d this boot); power cycle" % (
            fired, shots_used, SHOTCAP), flush=True)
        return 18
    if STOP_FLAG[0]:
        print("STOPPED: signal received (%d shots this invocation, %d/%d this boot, park_ok=%d)" % (
            fired, shots_used, SHOTCAP, int(park_ok)), flush=True)
        return 17
    print("sequence exhausted, no hold (%d shots; %d/%d this boot; SHOT CAP %d reached)" % (
        fired, shots_used, SHOTCAP, SHOTCAP), flush=True)
    return 0


if __name__ == "__main__":
    _rc = 1
    try:
        _rc = main()
    except SystemExit as _se:
        _rc = _se.code if isinstance(_se.code, int) else 1
        _em = globals().get("_CIMP_LAST_EMIT_SUMMARY")
        if callable(_em):
            _em(_rc)
        raise
    _em = globals().get("_CIMP_LAST_EMIT_SUMMARY")
    if callable(_em):
        _em(_rc)
    raise SystemExit(_rc)
