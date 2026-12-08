#!/usr/bin/env python3
"""Opt-in fast-shot serial, PCIe/BAR0 polling, early passive classify, and phase timing telemetry.

Pure standard library helper staged alongside tools/runner/adaptive_shots.py.
Preserves every CiMP bench safety invariant:
  - Never skips VRM latch health check (STATUS_WORD 0x79 + READ_VOUT 0x8B).
  - Never writes BAR0 during classification (100% passive read-only).
  - Always reads FUSECTRL (0x820000) first and halts immediately on 0xBADF/0xBAD0 poison.
  - Early passive classify short-circuits ONLY on clean CLOSED frames
    (FUSECTRL == 0xE0040000, DSOV == 1, CRC == 0x55, PLM == 0xFFFFFFFF, clean SENTINEL);
    DSOV == 0 (potential HOLD), busy/anomalous FUSECTRL, compass/disturbed CRC/PLM,
    sentinel anomalies, or unstable 0xFFFFFFFF BAR0 ALWAYS fall back to full GFW_WAIT
    and full verification.
"""
from __future__ import annotations

import json
import os
import statistics
import time
from dataclasses import dataclass, field


FUSECTRL_OFF = 0x820000
GFW_OFF = 0x118234
DSOV_OFF = 0x820084
CRC_OFF = 0x820070
PLM_OFF = 0x8200FC
PMC_BOOT_0_OFF = 0x000000
FUSECTRL_IDLE = 0xE0040000


def _is_bad(val) -> bool:
    return isinstance(val, int) and (val >> 20) == 0xBAD


def fast_serial_cmd(
    card,
    line: str,
    *,
    timeout_s: float = 0.25,
    total_s: float = 3.0,
) -> str:
    """Send a single-line Pico command and return as soon as the newline-terminated reply arrives.

    Avoids the fixed 300 ms silence tail in upstream ga100vfi.glitch.Card.cmd(..., wait=0.3, until=None)
    while keeping a bounded timeout fallback if the serial stream stalls or fragments.
    """
    ser = getattr(card, "s", None)
    if ser is not None and hasattr(ser, "read_until"):
        orig_to = getattr(ser, "timeout", None)
        deadline = time.monotonic() + max(0.05, float(total_s))
        chunk_to = max(0.01, min(float(timeout_s), float(total_s)))
        try:
            if hasattr(ser, "timeout"):
                ser.timeout = chunk_to
            if hasattr(ser, "reset_input_buffer"):
                ser.reset_input_buffer()
            ser.write((line + "\n").encode("ascii"))
            if hasattr(ser, "flush"):
                ser.flush()
            buf = bytearray()
            while time.monotonic() < deadline:
                part = ser.read_until(b"\n")
                if part:
                    buf.extend(part)
                    if b"\n" in buf:
                        text = buf.decode("utf-8", errors="replace")
                        for ln in text.splitlines():
                            s_ln = ln.strip()
                            if s_ln:
                                return s_ln
                        buf.clear()
                elif buf:
                    continue
            return buf.decode("utf-8", errors="replace").strip()
        finally:
            if orig_to is not None and hasattr(ser, "timeout"):
                try:
                    ser.timeout = orig_to
                except Exception:
                    pass

    cmd_fn = getattr(card, "cmd", None)
    if callable(cmd_fn):
        try:
            return str(cmd_fn(line, wait=min(0.05, float(timeout_s)), total=float(total_s), until="\n")).strip()
        except TypeError:
            return str(cmd_fn(line)).strip()
    raise IOError("card object supports neither serial.read_until nor cmd()")


def fast_pmbus_read(card, addr: int, reg: int, n: int, *, timeout_s: float = 0.25) -> bytes:
    """Newline-terminated PMBus read (@r <addr> <reg> <n>), avoiding the 300 ms silence wait per read."""
    ser = getattr(card, "s", None)
    if ser is not None and hasattr(ser, "read_until"):
        reply = fast_serial_cmd(
            card,
            "@r %02x %02x %02x" % (addr & 0xFF, reg & 0xFF, n & 0xFF),
            timeout_s=timeout_s,
            total_s=max(0.5, float(timeout_s) * 4.0),
        )
        if not reply.startswith("I2C OK"):
            raise IOError(reply or "empty I2C reply")
        parts = reply.split()[2:]
        try:
            data = bytes(int(tok, 16) for tok in parts)
        except ValueError as e:
            raise IOError("malformed I2C reply %r: %s" % (reply, e)) from e
        if len(data) != n:
            raise IOError("short I2C read: expected %d bytes, got %d (%r)" % (n, len(data), reply))
        return data
    return bytes(card.read(addr, reg, n))


def fast_trace(
    card,
    *,
    fast_shot: bool = False,
    timeout_s: float = 0.08,
    total_s: float = 4.0,
) -> list[int]:
    """Read NVVDD ADC trace (`y`) returning as soon as the header sample count arrives.

    Avoids the fixed 300 ms silence tail in upstream ga100vfi.glitch.Card.trace().
    Falls back to card.trace() when fast_shot is False or serial.read_until is unavailable.
    """
    ser = getattr(card, "s", None)
    if not fast_shot or ser is None or not hasattr(ser, "read_until"):
        return list(card.trace())

    orig_to = getattr(ser, "timeout", None)
    deadline = time.monotonic() + max(0.2, float(total_s))
    chunk_to = max(0.01, min(float(timeout_s), float(total_s)))
    try:
        if hasattr(ser, "timeout"):
            ser.timeout = chunk_to
        if hasattr(ser, "reset_input_buffer"):
            ser.reset_input_buffer()
        ser.write(b"y\n")
        if hasattr(ser, "flush"):
            ser.flush()

        expected_n: int | None = None
        vals: list[int] = []
        idle_reads = 0
        while time.monotonic() < deadline:
            raw_line = ser.read_until(b"\n")
            if not raw_line:
                idle_reads += 1
                if expected_n is not None and len(vals) >= expected_n:
                    break
                if expected_n is None and idle_reads >= 3:
                    break
                if expected_n is not None and idle_reads >= 2 and vals:
                    break
                continue
            idle_reads = 0
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                if expected_n is not None and len(vals) >= expected_n:
                    break
                continue
            if line.startswith("trace"):
                if "built without DEBUG" in line:
                    return []
                for tok in line.split():
                    if tok.startswith("n="):
                        try:
                            expected_n = max(0, int(tok[2:]))
                        except ValueError:
                            expected_n = None
                        break
                if expected_n == 0:
                    return []
                continue
            for tok in line.split():
                try:
                    vals.append(int(tok, 16))
                except ValueError:
                    pass
            if expected_n is not None and len(vals) >= expected_n:
                break
        return vals[:expected_n] if (expected_n is not None and expected_n > 0) else vals
    finally:
        if orig_to is not None and hasattr(ser, "timeout"):
            try:
                ser.timeout = orig_to
            except Exception:
                pass


def fast_vrm_status(card, *, fast_shot: bool = False, timeout_s: float = 0.25) -> tuple[int, int]:
    """Read MP2888B STATUS_WORD (0x79) and READ_VOUT (0x8B).

    Default mode preserves legacy 50 ms settle + Card.read().
    Fast-shot mode uses newline-terminated reads without the redundant 50 ms sleep
    (firmware already sleeps 30 ms and polls 0x7E/0xE1 before printing glitch done).
    """
    if fast_shot:
        sw = int.from_bytes(fast_pmbus_read(card, 0x25, 0x79, 2, timeout_s=timeout_s), "little")
        vo = int.from_bytes(fast_pmbus_read(card, 0x25, 0x8B, 2, timeout_s=timeout_s), "little")
        return sw, vo
    time.sleep(0.05)
    sw = int.from_bytes(card.read(0x25, 0x79, 2), "little")
    vo = int.from_bytes(card.read(0x25, 0x8B, 2), "little")
    return sw, vo


def fast_restore_bar0(
    bdf: str,
    *,
    wait_s: float = 3.5,
    poll_s: float = 0.02,
    restore_fn=None,
    bar0_cls=None,
    fast_shot: bool = False,
    sleep_fn=time.sleep,
    monotonic_fn=time.monotonic,
) -> bool:
    """Restore PCIe link and verify BAR0 readiness.

    Default mode delegates directly to restore_fn(bdf, wait_s=wait_s).
    Fast-shot mode runs a tight event-driven poll loop (default 20 ms interval, settle_s=0.0)
    up to wait_s, confirming link up + BAR0 decode + valid non-0xFFFFFFFF PMC_BOOT_0 (0x000000).
    """
    if restore_fn is None:
        raise ValueError("restore_fn is required")
    if not fast_shot:
        return bool(restore_fn(bdf, wait_s=wait_s))

    step = max(0.005, min(0.05, float(poll_s)))
    deadline = monotonic_fn() + max(0.0, float(wait_s))
    while True:
        rem = max(0.0, deadline - monotonic_fn())
        try:
            link_ok = bool(restore_fn(bdf, wait_s=min(step, rem), settle_s=0.0))
        except TypeError:
            link_ok = bool(restore_fn(bdf, wait_s=min(step, rem)))

        if link_ok:
            if bar0_cls is None:
                return True
            try:
                with bar0_cls(bdf) as bar:
                    try:
                        pmc = bar.rd32(PMC_BOOT_0_OFF)
                    except KeyError:
                        return True
                if isinstance(pmc, int) and pmc not in (0xFFFFFFFF, 0x00000000):
                    return True
            except OSError:
                pass

        now = monotonic_fn()
        if now >= deadline:
            return False
        sleep_fn(min(step, max(0.0, deadline - now)))


def early_passive_classify(
    bar,
    *,
    sent_off: int = 0x820410,
    sent_base: int | None = None,
    bad_fn=_is_bad,
) -> tuple[dict | None, bool]:
    """Optional fast-shot early passive FUSECTRL/DSOV classification (read-only, zero BAR0 writes).

    Returns (obs_dict, True) ONLY when:
      1. Any inspected register reports 0xBADF/0xBAD0 poison -> stop immediately as poisoned/hidden_poison.
      2. FUSECTRL == 0xE0040000 (idle), GFW is not yet 0xFF, DSOV == 1 (closed, NOT a hold),
         CRC == 0x55, PLM == 0xFFFFFFFF, and SENTINEL matches baseline (clean non-zero/non-all-ones) ->
         classify immediately as healthy_locked (early_closed=True) without waiting GFW_WAIT.

    Returns (None, False) in EVERY other case so the caller ALWAYS falls back to the full GFW_WAIT
    and full passive look()/stall_read() path:
      - GFW already ready (low byte == 0xFF) -> run standard look() immediately with zero delay
      - DSOV == 0 (potential HOLD!) or DSOV not in (0, 1)
      - FUSECTRL busy (!= 0xE0040000) or 0xFFFFFFFF
      - CRC != 0x55 (compass/disturbed) or PLM != 0xFFFFFFFF
      - SENTINEL == 0 or differs from baseline or unreadable/0xFFFFFFFF
      - Any OSError / unstable BAR0 read
    """
    regs: dict[str, int | None] = {
        "FUSECTRL": None,
        "GFW": None,
        "DSOV": None,
        "CRC": None,
        "PLM": None,
    }
    try:
        fc = bar.rd32(FUSECTRL_OFF)
    except OSError:
        return None, False
    regs["FUSECTRL"] = fc
    if bad_fn(fc):
        return {
            "registers": regs,
            "state": "poisoned",
            "reason": "FUSECTRL: 0x%08x" % fc,
            "early_closed": False,
        }, True
    if fc != FUSECTRL_IDLE:
        return None, False

    try:
        gfw = bar.rd32(GFW_OFF)
    except OSError:
        return None, False
    regs["GFW"] = gfw
    if bad_fn(gfw):
        return {
            "registers": regs,
            "state": "poisoned",
            "reason": "GFW: 0x%08x" % gfw,
            "early_closed": False,
        }, True
    if gfw == 0xFFFFFFFF:
        return None, False
    if (gfw & 0xFF) == 0xFF:
        return None, False

    try:
        dsov = bar.rd32(DSOV_OFF)
    except OSError:
        return None, False
    regs["DSOV"] = dsov
    if bad_fn(dsov):
        return {
            "registers": regs,
            "state": "poisoned",
            "reason": "DSOV: 0x%08x" % dsov,
            "early_closed": False,
        }, True
    if dsov != 1:
        return None, False

    try:
        crc = bar.rd32(CRC_OFF)
    except OSError:
        return None, False
    regs["CRC"] = crc
    if bad_fn(crc):
        return {
            "registers": regs,
            "state": "poisoned",
            "reason": "CRC: 0x%08x" % crc,
            "early_closed": False,
        }, True
    if crc != 0x55:
        return None, False

    try:
        plm = bar.rd32(PLM_OFF)
    except OSError:
        return None, False
    regs["PLM"] = plm
    if bad_fn(plm):
        return {
            "registers": regs,
            "state": "poisoned",
            "reason": "PLM: 0x%08x" % plm,
            "early_closed": False,
        }, True
    if plm != 0xFFFFFFFF:
        return None, False

    if sent_off:
        try:
            sv = bar.rd32(sent_off)
        except OSError:
            return None, False
        regs["SENTINEL"] = sv
        if bad_fn(sv):
            return {
                "registers": regs,
                "state": "hidden_poison",
                "reason": "SENTINEL 0x%x=0x%08x" % (sent_off, sv),
                "early_closed": False,
            }, True
        if sv in (0, 0xFFFFFFFF):
            return None, False
        if sent_base is not None and sv != sent_base:
            return None, False

    return {
        "registers": regs,
        "state": "healthy_locked",
        "reason": "early passive closed (DSOV=1, FUSECTRL idle, CRC=0x55, PLM=0xffffffff, GFW=0x%02x)" % (gfw & 0xFF),
        "early_closed": True,
    }, True


@dataclass
class ShotTiming:
    n: int
    step: int
    kind: str
    fast_shot: bool
    early_closed: bool
    t_glitch_ms: float
    t_vrm_ms: float
    t_restore_ms: float
    t_classify_ms: float
    t_total_ms: float
    shots_per_sec: float
    regime: str = ""
    v_dip_mv: int = 0

    def format_line(self) -> str:
        return (
            "TIMING n=%d step=%d kind=%s fast_shot=%d early_closed=%d "
            "t_glitch_ms=%.2f t_vrm_ms=%.2f t_restore_ms=%.2f t_classify_ms=%.2f "
            "t_total_ms=%.2f shots_per_sec=%.2f"
            % (
                self.n, self.step, self.kind, int(self.fast_shot), int(self.early_closed),
                self.t_glitch_ms, self.t_vrm_ms, self.t_restore_ms, self.t_classify_ms,
                self.t_total_ms, self.shots_per_sec,
            )
        )

    def to_jsonl_dict(self, regs: dict | None = None) -> dict:
        out = {
            "n": self.n,
            "step": self.step,
            "regime": self.regime,
            "v_dip_mv": self.v_dip_mv,
            "kind": self.kind,
            "fast_shot": bool(self.fast_shot),
            "early_closed": bool(self.early_closed),
            "t_glitch_ms": round(self.t_glitch_ms, 2),
            "t_vrm_ms": round(self.t_vrm_ms, 2),
            "t_restore_ms": round(self.t_restore_ms, 2),
            "t_classify_ms": round(self.t_classify_ms, 2),
            "t_total_ms": round(self.t_total_ms, 2),
            "shots_per_sec": round(self.shots_per_sec, 3),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        if regs:
            out["regs"] = {k: ("0x%08x" % v if isinstance(v, int) else None) for k, v in regs.items()}
        return out


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    if len(xs) == 1:
        return xs[0]
    rank = (pct / 100.0) * (len(xs) - 1)
    lo = int(rank)
    hi = min(len(xs) - 1, lo + 1)
    frac = rank - lo
    return xs[lo] + (xs[hi] - xs[lo]) * frac


@dataclass
class TimingTracker:
    fast_shot: bool = False
    early_classify: bool = False
    jsonl_path: str = ""
    records: list[ShotTiming] = field(default_factory=list)
    t_start: float = field(default_factory=time.monotonic)

    def record(self, st: ShotTiming, regs: dict | None = None) -> None:
        self.records.append(st)
        if self.jsonl_path:
            try:
                parent = os.path.dirname(os.path.abspath(self.jsonl_path))
                if parent:
                    os.makedirs(parent, mode=0o700, exist_ok=True)
                with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(st.to_jsonl_dict(regs), sort_keys=True, allow_nan=False) + "\n")
            except OSError:
                pass

    def summary(self) -> dict:
        n = len(self.records)
        if n == 0:
            return {
                "shots": 0,
                "fast_shot": bool(self.fast_shot),
                "early_classify": bool(self.early_classify),
                "early_closed": 0,
                "median_ms": 0.0,
                "p95_ms": 0.0,
                "shots_per_sec": 0.0,
                "med_glitch_ms": 0.0,
                "med_vrm_ms": 0.0,
                "med_restore_ms": 0.0,
                "med_classify_ms": 0.0,
                "holds": 0,
                "poisons": 0,
                "lost": 0,
            }
        totals = [r.t_total_ms for r in self.records]
        glitches = [r.t_glitch_ms for r in self.records]
        vrms = [r.t_vrm_ms for r in self.records]
        restores = [r.t_restore_ms for r in self.records]
        classifies = [r.t_classify_ms for r in self.records]
        total_s = sum(totals) / 1000.0
        return {
            "shots": n,
            "fast_shot": bool(self.fast_shot),
            "early_classify": bool(self.early_classify),
            "early_closed": sum(1 for r in self.records if r.early_closed),
            "median_ms": round(statistics.median(totals), 2),
            "p95_ms": round(_percentile(totals, 95.0), 2),
            "shots_per_sec": round((n / total_s) if total_s > 0 else 0.0, 2),
            "med_glitch_ms": round(statistics.median(glitches), 2),
            "med_vrm_ms": round(statistics.median(vrms), 2),
            "med_restore_ms": round(statistics.median(restores), 2),
            "med_classify_ms": round(statistics.median(classifies), 2),
            "holds": sum(1 for r in self.records if r.kind in ("goldilocks", "partial", "dsov0_unconfirmed", "dsov0_mistimed")),
            "poisons": sum(1 for r in self.records if r.kind == "poison"),
            "lost": sum(1 for r in self.records if r.kind == "lost"),
        }

    def format_summary_line(self) -> str:
        s = self.summary()
        return (
            "TIMING SUMMARY shots=%d fast_shot=%d early_classify=%d early_closed=%d "
            "median_ms=%.2f p95_ms=%.2f shots_per_sec=%.2f "
            "med_glitch_ms=%.2f med_vrm_ms=%.2f med_restore_ms=%.2f med_classify_ms=%.2f "
            "holds=%d poisons=%d lost=%d"
            % (
                s["shots"], int(s["fast_shot"]), int(s["early_classify"]), s["early_closed"],
                s["median_ms"], s["p95_ms"], s["shots_per_sec"],
                s["med_glitch_ms"], s["med_vrm_ms"], s["med_restore_ms"], s["med_classify_ms"],
                s["holds"], s["poisons"], s["lost"],
            )
        )

    def record_terminal(self, *, rc: int | None = None, boot_id: str | None = None) -> dict:
        s = self.summary()
        rec = {
            "record_type": "summary",
            "shots": s["shots"],
            "holds": s["holds"],
            "poisons": s["poisons"],
            "lost": s["lost"],
            "fast_shot": bool(s["fast_shot"]),
            "early_classify": bool(s["early_classify"]),
            "rc": rc,
            "complete": bool(rc == 0 and s["holds"] == 0),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        if boot_id:
            rec["boot_id"] = str(boot_id)
        if self.jsonl_path:
            try:
                parent = os.path.dirname(os.path.abspath(self.jsonl_path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, sort_keys=True) + "\n")
            except OSError:
                pass
        return rec
