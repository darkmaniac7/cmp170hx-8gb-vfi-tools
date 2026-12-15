#!/usr/bin/env python3
"""Adaptive Bayesian Thompson-sampling parameter optimizer for GA100 VFI hunting.

Standard library only. Portions of the 3D CRC-compass taxonomy and particle-filter
voltage modeling are adapted from pico-ga100vfi (Copyright (c) 2026 DaLZy, MIT License).

Key extensions over the baseline 3D sampler:
  1. Explicit 1D bracket bisection and dead-code neighbor probing inside _VModel so
     narrow/needle/lost-island voltage windows converge in log2 steps.
  2. Faster seed-phase exit once a clean 1-code bracket shows zero compass signal,
     plus 2D inverse-distance voltage transfer across (delay, pw) and 2-shot coarse
     screening.
  3. Interleaved multi-scale 2D space-filling (delay, pw) exploration with directional
     momentum around crc_fail/warm gradients and faster decay on non-winning hit traps.
  4. Multi-regime TurboPlanner supporting fast single-pulse, 3-pulse community train,
     slow-slew (fast=0) edge, and push3 release-edge overlap (auto-gated on push3
     firmware and boosted immediately on CRC 0x44 frames).
  5. Full JSON state serialization (to_dict / from_dict) for cross-boot persistence
     across bench power cycles, plus same-card warm-start seeding for multi-shot runs.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass

LSB_MV = 6.25
PARTICLES = 250
DRIFT_DECAY = 0.995
SEED_MIN_SHOTS = 7
SEED_MAX_SHOTS = 16
MAX_CLUSTER_ARMS = 56

COMPASS_OUTCOMES = (
    "under", "crc_fail", "warm", "hit", "over", "lost", "poisoned", "goldilocks",
)
_TIER = {"under": 0, "over": 0, "lost": 0, "crc_fail": 1, "warm": 2, "hit": 3}

import os
import sys

# Shared bench BOUNDS matching frozen tools/vfi_common.BOUNDS.
# On the bench (where ga100vfi is installed) we import vfi_common.BOUNDS directly;
# on controller hosts without ga100vfi, vfi_common exits at import time so we use
# the identical frozen bounds dictionary.
_FROZEN_VFI_BOUNDS = {
    "v_dip": (280, 400),
    "v_restore": (550, 800),
    "t_dip": (-1000, 1000),
    "t_restore": (-1000, 1000),
    "pulses": (1, 5),
    "pw": (36, 400),
    "gap": (36, 400),
    "delay": (0, 400),
}
_AS_HERE = os.path.dirname(os.path.abspath(__file__))
_AS_TOOLS = os.path.normpath(os.path.join(_AS_HERE, ".."))
for _p in (_AS_HERE, _AS_TOOLS):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from vfi_common import BOUNDS as BENCH_BOUNDS  # noqa: E402
except (ImportError, SystemExit):
    BENCH_BOUNDS = dict(_FROZEN_VFI_BOUNDS)

ABS_DIP_MIN_MV = int(BENCH_BOUNDS["v_dip"][0])  # 280 mV absolute bench floor
ABS_DIP_MAX_MV = 825  # shallow bands (up to 450 mV) + conditioning; below stock rail
T_REVERT_BOUNDS = (0, 1000)
FAST_ALLOWED = (0, 1)
VALID_WARM_REGIMES = ("slow_edge", "push3_overlap", "fast_single", "train")


def _strict_int_val(val) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    return val


def validate_attempt_bounds(
    v_dip_mv,
    td_us,
    v_restore_mv,
    t_restore_us,
    pulses,
    pw_us,
    gap_us,
    delay_us,
    tv_us=0,
    fast=1,
    *,
    floor_mv: int | None = None,
    min_v: int | None = None,
    max_v: int | None = None,
) -> list[str]:
    """Validate every Attempt field against shared vfi_common.BOUNDS + dip/restore invariants."""
    errs: list[str] = []
    vd = _strict_int_val(v_dip_mv)
    td = _strict_int_val(td_us)
    vr = _strict_int_val(v_restore_mv)
    tr = _strict_int_val(t_restore_us)
    np_ = _strict_int_val(pulses)
    pw = _strict_int_val(pw_us)
    gp = _strict_int_val(gap_us)
    dl = _strict_int_val(delay_us)
    tv = _strict_int_val(tv_us)
    fs = _strict_int_val(fast)

    if vd is None:
        errs.append("v_dip_mv %r is not an int" % (v_dip_mv,))
    else:
        if not (ABS_DIP_MIN_MV <= vd <= ABS_DIP_MAX_MV):
            errs.append("v_dip_mv %d outside absolute bounds %d..%d" % (vd, ABS_DIP_MIN_MV, ABS_DIP_MAX_MV))
        if floor_mv is not None and vd < floor_mv:
            errs.append("v_dip_mv %d below FLOOR %d" % (vd, floor_mv))
        if min_v is not None and vd < min_v:
            errs.append("v_dip_mv %d below min_v %d" % (vd, min_v))
        if max_v is not None and vd > max_v:
            errs.append("v_dip_mv %d above max_v %d" % (vd, max_v))

    for name, val, bkey in (
        ("v_restore_mv", vr, "v_restore"),
        ("td_us", td, "t_dip"),
        ("t_restore_us", tr, "t_restore"),
        ("pulses", np_, "pulses"),
        ("pw_us", pw, "pw"),
        ("gap_us", gp, "gap"),
        ("delay_us", dl, "delay"),
    ):
        lo, hi = BENCH_BOUNDS[bkey]
        if val is None:
            errs.append("%s %r is not an int" % (name, val))
        elif not (lo <= val <= hi):
            errs.append("%s %d outside BOUNDS %d..%d" % (name, val, lo, hi))

    if vd is not None and vr is not None and vr <= vd:
        errs.append("v_restore_mv %d must be above v_dip_mv %d" % (vr, vd))

    tv_lo, tv_hi = T_REVERT_BOUNDS
    if tv is None:
        errs.append("tv_us %r is not an int" % (tv_us,))
    elif not (tv_lo <= tv <= tv_hi):
        errs.append("tv_us %d outside %d..%d" % (tv, tv_lo, tv_hi))

    if fs is None or fs not in FAST_ALLOWED:
        errs.append("fast %r outside %r" % (fast, FAST_ALLOWED))

    return errs


def validate_regime_shot(
    rshot: "RegimeShot",
    *,
    floor_mv: int | None = None,
    min_v: int | None = None,
    max_v: int | None = None,
    t_restore_us: int = -20,
) -> list[str]:
    """Validate a RegimeShot against shared bench BOUNDS before constructing Attempt."""
    return validate_attempt_bounds(
        v_dip_mv=rshot.v_dip_mv,
        td_us=rshot.td_us,
        v_restore_mv=rshot.v_restore_mv,
        t_restore_us=t_restore_us,
        pulses=rshot.pulses,
        pw_us=rshot.pw_us,
        gap_us=rshot.gap_us,
        delay_us=rshot.delay_us,
        tv_us=rshot.tv_us,
        fast=rshot.fast,
        floor_mv=floor_mv,
        min_v=min_v,
        max_v=max_v,
    )


def validate_warm_shot_dict(shot: dict) -> tuple[dict | None, list[str]]:
    """Strictly validate a saved warm-start shot dict against bench BOUNDS.

    Missing optional keys fall back to safe regime defaults, while any explicitly present
    invalid or out-of-bounds field is rejected fail-closed.
    """
    if not isinstance(shot, dict):
        return None, ["warm-start shot must be a JSON object"]
    regime = str(shot.get("regime") or "").strip()
    if regime not in VALID_WARM_REGIMES:
        return None, ["unknown warm-start regime %r" % (regime,)]

    raw_v = shot.get("v_dip_mv")
    if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)) or not math.isfinite(raw_v):
        return None, ["invalid warm-start v_dip_mv %r" % (raw_v,)]
    v_dip = int(round(raw_v))

    defaults = {
        "td_us": 62 if regime == "slow_edge" else -60,
        "pulses": 3 if regime == "train" else 1,
        "pw_us": 137 if regime == "push3_overlap" else 198,
        "v_restore_mv": 625 if regime == "push3_overlap" else (650 if regime == "fast_single" else 750),
        "fast": 0 if regime == "slow_edge" else 1,
        "delay_us": 117,
        "gap_us": 150,
        "tv_us": 0,
    }
    parsed: dict[str, int] = {}
    errs: list[str] = []
    for k, dflt in defaults.items():
        if k not in shot or shot[k] is None:
            parsed[k] = dflt
        else:
            iv = _strict_int_val(shot[k])
            if iv is None:
                errs.append("warm-start %s=%r is not a strict int" % (k, shot[k]))
                parsed[k] = dflt
            else:
                parsed[k] = iv

    errs.extend(
        validate_attempt_bounds(
            v_dip_mv=v_dip,
            td_us=parsed["td_us"],
            v_restore_mv=parsed["v_restore_mv"],
            t_restore_us=-20,
            pulses=parsed["pulses"],
            pw_us=parsed["pw_us"],
            gap_us=parsed["gap_us"],
            delay_us=parsed["delay_us"],
            tv_us=parsed["tv_us"],
            fast=parsed["fast"],
        )
    )
    explicit_overlap = False
    if "allow_overlap" in shot and shot["allow_overlap"] is not None:
        if not isinstance(shot["allow_overlap"], bool):
            errs.append("warm-start allow_overlap=%r is not a bool" % (shot["allow_overlap"],))
        else:
            explicit_overlap = bool(shot["allow_overlap"])
    if errs:
        return None, errs
    inferred_overlap = (regime == "push3_overlap") or shot_overlaps_release(
        td_us=parsed["td_us"],
        delay_us=parsed["delay_us"],
        pulses=parsed["pulses"],
        pw_us=parsed["pw_us"],
        gap_us=parsed["gap_us"],
    )
    clean = {
        "regime": regime,
        "v_dip_mv": v_dip,
        "td_us": parsed["td_us"],
        "pulses": parsed["pulses"],
        "pw_us": parsed["pw_us"],
        "v_restore_mv": parsed["v_restore_mv"],
        "fast": parsed["fast"],
        "delay_us": parsed["delay_us"],
        "gap_us": parsed["gap_us"],
        "tv_us": parsed["tv_us"],
        "allow_overlap": bool(explicit_overlap or inferred_overlap),
    }
    return clean, []


# Canonical PMBus timing constants (match tools/planner/planner_auto/schedule.py)
PMBUS_WRITE_US = 47


def shot_overlaps_release(
    td_us: int,
    delay_us: int,
    pulses: int,
    pw_us: int,
    gap_us: int,
) -> bool:
    """Return True if any dip or restore PMBus write is in flight across PEX_RST release (t=0)."""
    s1 = int(td_us) - int(delay_us)
    stride = int(pw_us) + int(gap_us)
    for k in range(max(1, int(pulses))):
        d_start = s1 + k * stride
        r_start = d_start + int(pw_us)
        if (-PMBUS_WRITE_US < d_start <= 0) or (-PMBUS_WRITE_US < r_start <= 0):
            return True
    return False


@dataclass(frozen=True)
class Shot:
    v_dip_mv: int
    delay_us: int
    pw_us: int


@dataclass(frozen=True)
class RegimeShot:
    """Full hardware shot specification emitted by TurboPlanner."""
    regime: str
    v_dip_mv: int
    td_us: int
    pulses: int
    pw_us: int
    v_restore_mv: int
    fast: int
    delay_us: int
    gap_us: int
    tv_us: int = 0
    allow_overlap: bool = False
    arm_key: tuple[int, int] = (0, 0)
    phase: str = ""
    v_hint: float | None = None
    reason: str = ""

    def to_runner_step(self) -> list[int]:
        """Convert to CiMP 12- or 13-element runner step tuple."""
        step = [
            int(self.v_dip_mv),
            int(self.td_us),
            int(self.pulses),
            int(self.pw_us),
            int(self.v_restore_mv),
            int(self.fast),
            1,       # reps = 1 (closed-loop adaptive picks every shot individually)
            0,       # hold_ms
            -20,     # t_restore_us
            0,       # revert
            int(self.delay_us),
            int(self.gap_us),
        ]
        if self.tv_us:
            step.append(int(self.tv_us))
        return step

    def to_dict(self) -> dict:
        return {
            "regime": self.regime,
            "v_dip_mv": self.v_dip_mv,
            "td_us": self.td_us,
            "pulses": self.pulses,
            "pw_us": self.pw_us,
            "v_restore_mv": self.v_restore_mv,
            "fast": self.fast,
            "delay_us": self.delay_us,
            "gap_us": self.gap_us,
            "tv_us": self.tv_us,
            "allow_overlap": self.allow_overlap,
            "arm_key": list(self.arm_key),
            "phase": self.phase,
            "v_hint": self.v_hint,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "RegimeShot":
        ak = d.get("arm_key") or [0, 0]
        return cls(
            regime=str(d["regime"]),
            v_dip_mv=int(d["v_dip_mv"]),
            td_us=int(d["td_us"]),
            pulses=int(d["pulses"]),
            pw_us=int(d["pw_us"]),
            v_restore_mv=int(d["v_restore_mv"]),
            fast=int(d["fast"]),
            delay_us=int(d["delay_us"]),
            gap_us=int(d["gap_us"]),
            tv_us=int(d.get("tv_us", 0)),
            allow_overlap=bool(d.get("allow_overlap", False)),
            arm_key=(int(ak[0]), int(ak[1])),
            phase=str(d.get("phase", "")),
            v_hint=d.get("v_hint"),
            reason=str(d.get("reason", "")),
        )


def mv_to_code(mv: int) -> int:
    return int(mv / LSB_MV + 0.5)


def code_to_mv(code: int) -> int:
    return round(code * LSB_MV)


def classify_regs(dsov: int | None, crc_status: int | None, plm: int | None,
                  passed: bool = False, poisoned: bool = False) -> str:
    """Classify BAR0 fuse registers into a compass outcome."""
    if passed:
        return "goldilocks"
    if poisoned:
        return "poisoned"
    if dsov is None or crc_status is None:
        return "lost"
    crc = crc_status & 0xFF
    if dsov == 1 and crc == 0x55:
        return "under"
    if dsov == 0 and crc == 0x55:
        return "hit"
    if crc not in (0x00, 0x55, 0xFF):
        if (bin(crc ^ 0x55).count("1") == 1
                or (crc & 0x0F) == 0x5 or (crc & 0xF0) == 0x50):
            return "warm"
        return "crc_fail"
    if dsov == 1:
        return "crc_fail"
    return "over"


def classify_outcome(v) -> str:
    """Compatibility helper accepting an object with .passed/.poisoned/.dsov/.crc_status."""
    return classify_regs(
        getattr(v, "dsov", None),
        getattr(v, "crc_status", None),
        getattr(v, "priv_mask", None),
        passed=bool(getattr(v, "passed", False)),
        poisoned=bool(getattr(v, "poisoned", False)),
    )


def _sig(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, x))))


def _space_fill(lo: int, hi: int, step: int) -> list[int]:
    """Grid points in [lo, hi] ordered by recursive midpoint bisection."""
    if lo >= hi:
        return [lo]
    pts = list(range(lo, hi + 1, step))
    if pts[-1] < hi:
        pts.append(hi)
    order: list[int] = []
    queue = [(0, len(pts) - 1)]
    seen: set[int] = set()
    while queue:
        a, b = queue.pop(0)
        if a > b:
            continue
        mid = (a + b) // 2
        if mid not in seen:
            seen.add(mid)
            order.append(pts[mid])
        if a <= mid - 1:
            queue.append((a, mid - 1))
        if mid + 1 <= b:
            queue.append((mid + 1, b))
    return order


def _pw_slices(lo: int, hi: int, seed_pw: int, step: int) -> list[int]:
    """PW grid anchored at seed_pw and ordered outward."""
    if lo >= hi:
        return [seed_pw]
    pts = [seed_pw]
    k = 1
    while True:
        added = False
        hi_p = seed_pw + k * step
        lo_p = seed_pw - k * step
        if hi_p <= hi:
            pts.append(hi_p)
            added = True
        if lo_p >= lo:
            pts.append(lo_p)
            added = True
        if not added:
            break
        k += 1
    if max(pts) + step // 2 < hi:
        pts.append(hi)
    if min(pts) - step // 2 > lo:
        pts.append(lo)
    return pts


class _VModel:
    """1D particle-filter + exact bracket-bisection voltage planner over PMBus codes."""

    def __init__(self, codes: list[int], min_mv: int, max_mv: int,
                 rng: random.Random, v_hint: float | None = None,
                 hint_sd: float = 8.0):
        self.codes = list(codes)
        self.code_set = set(codes)
        self.min_mv = int(min_mv)
        self.max_mv = int(max_mv)
        self.rng = rng
        self.v_hint = v_hint
        self.hint_sd = float(hint_sd)
        self.shots = 0
        self.particles: list[tuple[float, float, float, float]] = []
        for i in range(PARTICLES):
            if v_hint is not None and i < (PARTICLES * 4) // 5:
                mid = max(float(min_mv), min(float(max_mv + 8),
                                             v_hint + rng.gauss(0.0, hint_sd)))
                w = rng.uniform(3.0, 18.0)
                c1 = mid + 0.5 * w
                c2 = mid - 0.5 * w
            else:
                c1 = rng.uniform(min_mv, max_mv + 15)
                c2 = c1 - rng.uniform(0.0, 25.0)
            self.particles.append((
                c1, rng.uniform(1.2, 6.5), c2, rng.uniform(1.0, 5.5),
            ))
        self.weights = [1.0 / PARTICLES] * PARTICLES
        self.failed_hits = dict.fromkeys(codes, 0.0)
        self.warm_hits = dict.fromkeys(codes, 0.0)
        self.crc_fails = dict.fromkeys(codes, 0.0)
        self.over_lost = dict.fromkeys(codes, 0.0)
        self.lost_cnt = dict.fromkeys(codes, 0.0)
        self.unders = dict.fromkeys(codes, 0.0)
        self.tried: set[int] = set()
        self.min_under_mv: float | None = None
        self.max_deep_mv: float | None = None
        self.max_lost_code: int | None = None
        self.seen_active = False
        self.seen_hit_or_warm = False
        self.non_monotonic = False
        self.last_code: int | None = None
        self.last_outcome: str = ""

    def bracket_gap(self) -> float:
        if self.min_under_mv is None or self.max_deep_mv is None:
            return float("inf")
        return self.min_under_mv - self.max_deep_mv

    def _untried_between_bracket(self) -> list[int]:
        """Untried codes strictly between highest deep (over/lost) and lowest under."""
        if self.min_under_mv is None or self.max_deep_mv is None:
            return []
        lo_c = mv_to_code(round(self.max_deep_mv))
        hi_c = mv_to_code(round(self.min_under_mv))
        if hi_c - lo_c <= 1:
            return []
        return [c for c in self.codes if lo_c < c < hi_c and c not in self.tried]

    def shallow_edge_code(self) -> int | None:
        """Code directly above the highest observed lost/over code, if lightly tested."""
        deeps = [c for c in self.codes if self.over_lost[c] >= 0.75]
        if not deeps:
            return None
        edge = max(deeps) + 1
        if (edge in self.code_set and self.over_lost[edge] < 0.75
                and self.unders[edge] < 1.8 and self.crc_fails[edge] < 0.75):
            return edge
        return None

    def v_estimate(self) -> float | None:
        """Posterior mean window midpoint if this model has any calibration."""
        if not (self.seen_active
                or (self.min_under_mv is not None and self.max_deep_mv is not None)):
            return None
        return sum(w * 0.5 * (p[0] + p[2])
                   for w, p in zip(self.weights, self.particles))

    def next_mv(self) -> int:
        if self.shots == 0:
            if self.v_hint is not None:
                c = max(self.codes[0], min(self.codes[-1], mv_to_code(round(self.v_hint))))
                return code_to_mv(c)
            # Shallow-first start avoids blind deep-dip stalls/poisons on high-threshold dies.
            start_mv = min(self.max_mv, max(self.min_mv, 381))
            c = min(self.codes, key=lambda x: abs(x * LSB_MV - start_mv))
            return code_to_mv(c)

        # If a coarse arm with transferred v_hint got 2 consecutive 'under' shots
        # (signature of a large delay-dependent voltage shift), step 5 codes deeper.
        if (self.v_hint is not None and not self.seen_active
                and self.shots == 2 and self.max_deep_mv is None
                and self.last_outcome == "under" and self.last_code is not None):
            target = max(self.codes[0], self.last_code - 5)
            if target not in self.tried:
                return code_to_mv(target)

        r = self.rng

        edge = None if self.seen_hit_or_warm else self.shallow_edge_code()
        if edge is not None:
            gap = self.bracket_gap()
            if self.unders[edge] < 1.2 and (gap <= 26.0 or r.random() < 0.65):
                return code_to_mv(edge)

        # Midpoint bisection across untried bracket gap > 1 code when monotonic.
        if not self.seen_hit_or_warm and not self.non_monotonic:
            mid_untried = self._untried_between_bracket()
            if mid_untried:
                return code_to_mv(mid_untried[len(mid_untried) // 2])

        if not self.seen_hit_or_warm and self.shots >= 4:
            if self.min_under_mv is not None:
                hi_untried = [c for c in self.codes
                              if c not in self.tried and c * LSB_MV > self.min_under_mv + 6.0]
                if hi_untried and (self.shots == 4 or r.random() < 0.25):
                    return code_to_mv(r.choice(hi_untried))
            if self.shots >= 6 and r.random() < 0.20:
                untried = [c for c in self.codes if c not in self.tried]
                if untried:
                    return code_to_mv(r.choice(untried))

        c1, s1, c2, s2 = r.choices(self.particles, weights=self.weights)[0]
        best, best_score = self.codes[0], -1.0
        for c in self.codes:
            v = c * LSB_MV
            p_hit = _sig((c1 - v) / s1) * (1.0 - _sig((c2 - v) / s2))
            if edge is not None and c == edge:
                p_hit = max(p_hit, 0.78)
            g = r.betavariate(
                1.0,
                1.0 + self.failed_hits[c] + 0.35 * self.warm_hits[c] + 0.70 * self.crc_fails[c],
            )
            sc = p_hit * g
            if sc > best_score:
                best_score = sc
                best = c
        return code_to_mv(best)

    def record(self, mv: int, outcome: str) -> None:
        self.shots += 1
        for k in self.failed_hits:
            self.failed_hits[k] *= 0.994
            self.warm_hits[k] *= 0.985
            self.crc_fails[k] *= 0.985
            self.over_lost[k] *= 0.985
            self.lost_cnt[k] *= 0.985
            self.unders[k] *= 0.985
        code = mv_to_code(mv)
        if code not in self.code_set:
            code = min(self.codes, key=lambda x: abs(x - code))
        v = code * LSB_MV
        self.tried.add(code)
        self.last_code = code
        self.last_outcome = outcome

        if outcome == "under":
            self.unders[code] += 1.0
            if self.max_deep_mv is not None and v < self.max_deep_mv - 3.0:
                self.non_monotonic = True
            self.min_under_mv = v if self.min_under_mv is None else min(self.min_under_mv, v)
        elif outcome in ("over", "lost"):
            self.over_lost[code] += 1.0
            if outcome == "lost":
                self.lost_cnt[code] += 1.0
                if self.max_lost_code is None or code > self.max_lost_code:
                    self.max_lost_code = code
            if self.min_under_mv is not None and v > self.min_under_mv + 3.0:
                self.non_monotonic = True
            self.max_deep_mv = v if self.max_deep_mv is None else max(self.max_deep_mv, v)
        elif outcome == "crc_fail":
            self.crc_fails[code] += 1.0
            self.seen_active = True
        elif outcome == "warm":
            self.warm_hits[code] += 1.0
            self.seen_active = True
            self.seen_hit_or_warm = True
        elif outcome == "hit":
            self.failed_hits[code] += 1.0
            self.seen_active = True
            self.seen_hit_or_warm = True

        new_w: list[float] = []
        total = 0.0
        for (c1, s1, c2, s2), w in zip(self.particles, self.weights):
            pg = _sig((c1 - v) / s1)
            po = _sig((c2 - v) / s2)
            if outcome == "under":
                lk = 1.0 - pg
            elif outcome in ("hit", "warm", "crc_fail"):
                lk = pg * (1.0 - po)
            else:
                lk = pg * po
            nw = w * max(lk, 1e-12)
            new_w.append(nw)
            total += nw
        if total <= 0.0:
            self.weights = [1.0 / PARTICLES] * PARTICLES
        else:
            inv = 1.0 / total
            self.weights = [w * inv for w in new_w]

        if 1.0 / sum(w * w for w in self.weights) < PARTICLES / 3.0:
            self._resample()

    def _resample(self) -> None:
        r = self.rng
        n = len(self.particles)
        n_wide = max(4, n // 16)
        n_keep = n - n_wide
        step = 1.0 / n_keep
        u = r.random() * step
        cdf = 0.0
        idx = 0
        out: list[tuple[float, float, float, float]] = []
        for k in range(n_keep):
            target = u + k * step
            while idx < n - 1 and cdf + self.weights[idx] < target:
                cdf += self.weights[idx]
                idx += 1
            c1, s1, c2, s2 = self.particles[idx]
            c1 = c1 + r.gauss(0.0, 0.8)
            s1 = max(1.0, s1 + r.gauss(0.0, 0.2))
            c2 = c2 + r.gauss(0.0, 0.8)
            s2 = max(0.8, s2 + r.gauss(0.0, 0.2))
            out.append((c1, s1, c2, s2))
        for _ in range(n_wide):
            c1 = r.uniform(self.min_mv, self.max_mv + 15)
            c2 = c1 - r.uniform(0.0, 25.0)
            out.append((c1, r.uniform(1.5, 7.0), c2, r.uniform(1.0, 6.0)))
        self.particles = out
        self.weights = [1.0 / n] * n

    def to_dict(self) -> dict:
        return {
            "codes": self.codes,
            "min_mv": self.min_mv,
            "max_mv": self.max_mv,
            "v_hint": self.v_hint,
            "hint_sd": self.hint_sd,
            "shots": self.shots,
            "particles": [list(p) for p in self.particles],
            "weights": list(self.weights),
            "failed_hits": {str(k): v for k, v in self.failed_hits.items() if v > 1e-6},
            "warm_hits": {str(k): v for k, v in self.warm_hits.items() if v > 1e-6},
            "crc_fails": {str(k): v for k, v in self.crc_fails.items() if v > 1e-6},
            "over_lost": {str(k): v for k, v in self.over_lost.items() if v > 1e-6},
            "lost_cnt": {str(k): v for k, v in self.lost_cnt.items() if v > 1e-6},
            "unders": {str(k): v for k, v in self.unders.items() if v > 1e-6},
            "tried": sorted(self.tried),
            "min_under_mv": self.min_under_mv,
            "max_deep_mv": self.max_deep_mv,
            "max_lost_code": self.max_lost_code,
            "seen_active": self.seen_active,
            "seen_hit_or_warm": self.seen_hit_or_warm,
            "non_monotonic": self.non_monotonic,
            "last_code": self.last_code,
            "last_outcome": self.last_outcome,
        }

    @classmethod
    def from_dict(cls, d: dict, rng: random.Random) -> "_VModel":
        vm = cls(d["codes"], d["min_mv"], d["max_mv"], rng,
                 v_hint=d.get("v_hint"), hint_sd=d.get("hint_sd", 8.0))
        vm.shots = int(d.get("shots", 0))
        vm.particles = [tuple(float(x) for x in p) for p in d["particles"]]
        vm.weights = [float(w) for w in d["weights"]]
        for name in ("failed_hits", "warm_hits", "crc_fails", "over_lost", "lost_cnt", "unders"):
            tgt = getattr(vm, name)
            for k, v in d.get(name, {}).items():
                ik = int(k)
                if ik in tgt:
                    tgt[ik] = float(v)
        vm.tried = set(int(c) for c in d.get("tried", []))
        vm.min_under_mv = d.get("min_under_mv")
        vm.max_deep_mv = d.get("max_deep_mv")
        vm.max_lost_code = d.get("max_lost_code")
        vm.seen_active = bool(d.get("seen_active", False))
        vm.seen_hit_or_warm = bool(d.get("seen_hit_or_warm", False))
        vm.non_monotonic = bool(d.get("non_monotonic", False))
        vm.last_code = d.get("last_code")
        vm.last_outcome = str(d.get("last_outcome", ""))
        return vm


class _Cluster:
    """Localized region in (delay, pw) space with dual-Beta conversion decay."""

    def __init__(self, center_d: int, center_p: int, is_seed: bool = False,
                 prior_alpha: float = 0.8, prior_beta: float = 1.8):
        self.center_d = int(center_d)
        self.center_p = int(center_p)
        self.is_seed = bool(is_seed)
        self.prior_alpha = float(prior_alpha)
        self.prior_beta = float(prior_beta)
        self.arms: list["_Arm"] = []
        self.alpha = 0.0
        self.beta = 0.0
        self.fails = 0.0
        self.shots = 0
        self.best_tier = 0
        self.non_win_hits = 0
        self.warm_d_sum = 0.0
        self.warm_p_sum = 0.0
        self.warm_w_sum = 0.0
        self.warm_n = 0
        self.last_t = 0

    def _decay(self, t: int) -> None:
        if t > self.last_t:
            f = DRIFT_DECAY ** (t - self.last_t)
            self.alpha *= f
            self.beta *= f
            self.fails *= f
            self.last_t = t

    def record(self, outcome: str, t: int) -> None:
        self._decay(t)
        self.shots += 1
        tier = _TIER.get(outcome, 0)
        if tier > self.best_tier:
            self.best_tier = tier
            self.fails *= 0.15 if tier == 3 else 0.35
        if outcome in ("under", "over", "lost"):
            self.beta += 0.55
            self.fails += 0.07
        elif outcome == "crc_fail":
            self.alpha += 0.85
            self.beta += 0.25
            self.fails += 0.15
        elif outcome == "warm":
            self.alpha += 1.40
            self.beta += 0.15
            self.fails += 0.35 if self.warm_n < 6 else 0.55
        elif outcome == "hit":
            self.non_win_hits += 1
            self.alpha += 2.2
            self.beta += 0.10
            self.fails += 0.30 if self.non_win_hits <= 4 else 0.70

    def warm_centroid(self) -> tuple[float, float] | None:
        if self.warm_w_sum <= 0.0:
            return None
        return (self.warm_d_sum / self.warm_w_sum, self.warm_p_sum / self.warm_w_sum)

    def score(self, rng: random.Random, t: int) -> float:
        self._decay(t)
        p_win = rng.betavariate(self.prior_alpha + self.alpha,
                                self.prior_beta + self.beta)
        p_conv = rng.betavariate(1.0, 1.0 + self.fails)
        return p_win * p_conv

    def to_dict(self) -> dict:
        return {
            "center_d": self.center_d,
            "center_p": self.center_p,
            "is_seed": self.is_seed,
            "prior_alpha": self.prior_alpha,
            "prior_beta": self.prior_beta,
            "alpha": self.alpha,
            "beta": self.beta,
            "fails": self.fails,
            "shots": self.shots,
            "best_tier": self.best_tier,
            "non_win_hits": self.non_win_hits,
            "warm_d_sum": self.warm_d_sum,
            "warm_p_sum": self.warm_p_sum,
            "warm_w_sum": self.warm_w_sum,
            "warm_n": self.warm_n,
            "last_t": self.last_t,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "_Cluster":
        cl = cls(
            d["center_d"], d["center_p"],
            is_seed=d.get("is_seed", False),
            prior_alpha=d.get("prior_alpha", 0.85),
            prior_beta=d.get("prior_beta", 1.6),
        )
        cl.alpha = float(d.get("alpha", 0.0))
        cl.beta = float(d.get("beta", 0.0))
        cl.fails = float(d.get("fails", 0.0))
        cl.shots = int(d.get("shots", 0))
        cl.best_tier = int(d.get("best_tier", 0))
        cl.non_win_hits = int(d.get("non_win_hits", 0))
        cl.warm_d_sum = float(d.get("warm_d_sum", 0.0))
        cl.warm_p_sum = float(d.get("warm_p_sum", 0.0))
        cl.warm_w_sum = float(d.get("warm_w_sum", 0.0))
        cl.warm_n = int(d.get("warm_n", 0))
        cl.last_t = int(d.get("last_t", 0))
        return cl


class _Arm:
    """One (delay_us, pw_us) point owning a 1D voltage particle filter."""

    def __init__(self, delay_us: int, pw_us: int, vmodel: _VModel,
                 cluster: _Cluster, prior_alpha: float = 0.8,
                 prior_beta: float = 1.8, scale: int = 0):
        self.delay_us = int(delay_us)
        self.pw_us = int(pw_us)
        self.vmodel = vmodel
        self.cluster = cluster
        self.prior_alpha = float(prior_alpha)
        self.prior_beta = float(prior_beta)
        self.alpha = 0.0
        self.beta = 0.0
        self.fails = 0.0
        self.scale = int(scale)
        self.shots = 0
        self.seen_under = False
        self.seen_deep = False
        self.seen_crc = 0
        self.seen_warm = 0
        self.seen_hit = 0
        self.last_t = 0

    def _decay(self, t: int) -> None:
        if t > self.last_t:
            f = DRIFT_DECAY ** (t - self.last_t)
            self.alpha *= f
            self.beta *= f
            self.fails *= f
            self.last_t = t

    def record(self, mv: int, outcome: str, t: int) -> None:
        self._decay(t)
        self.shots += 1
        self.vmodel.record(mv, outcome)
        if outcome == "under":
            self.seen_under = True
            self.beta += 0.75
            self.fails += 0.05
        elif outcome in ("over", "lost"):
            self.seen_deep = True
            self.beta += 0.75
            self.fails += 0.05
        elif outcome == "crc_fail":
            self.seen_crc += 1
            self.alpha += 0.85
            self.beta += 0.25
            self.fails += 0.20
        elif outcome == "warm":
            self.seen_warm += 1
            self.alpha += 1.45
            self.beta += 0.15
            self.fails += 0.40
        elif outcome == "hit":
            self.seen_hit += 1
            self.alpha += 2.2
            self.beta += 0.10
            self.fails += 0.45

    def score(self, rng: random.Random, t: int) -> float:
        self._decay(t)
        p_win = rng.betavariate(self.prior_alpha + self.alpha,
                                self.prior_beta + self.beta)
        p_conv = rng.betavariate(1.0, 1.0 + self.fails)
        return p_win * p_conv

    def to_dict(self, cluster_idx: int) -> dict:
        return {
            "delay_us": self.delay_us,
            "pw_us": self.pw_us,
            "cluster_idx": cluster_idx,
            "prior_alpha": self.prior_alpha,
            "prior_beta": self.prior_beta,
            "alpha": self.alpha,
            "beta": self.beta,
            "fails": self.fails,
            "scale": self.scale,
            "shots": self.shots,
            "seen_under": self.seen_under,
            "seen_deep": self.seen_deep,
            "seen_crc": self.seen_crc,
            "seen_warm": self.seen_warm,
            "seen_hit": self.seen_hit,
            "last_t": self.last_t,
            "vmodel": self.vmodel.to_dict(),
        }

    @classmethod
    def from_dict(cls, d: dict, cluster: _Cluster, rng: random.Random) -> "_Arm":
        vm = _VModel.from_dict(d["vmodel"], rng)
        arm = cls(
            d["delay_us"], d["pw_us"], vm, cluster,
            prior_alpha=d.get("prior_alpha", 0.8), prior_beta=d.get("prior_beta", 1.8),
            scale=d.get("scale", 0),
        )
        arm.alpha = float(d.get("alpha", 0.0))
        arm.beta = float(d.get("beta", 0.0))
        arm.fails = float(d.get("fails", 0.0))
        arm.shots = int(d.get("shots", 0))
        arm.seen_under = bool(d.get("seen_under", False))
        arm.seen_deep = bool(d.get("seen_deep", False))
        arm.seen_crc = int(d.get("seen_crc", 0))
        arm.seen_warm = int(d.get("seen_warm", 0))
        arm.seen_hit = int(d.get("seen_hit", 0))
        arm.last_t = int(d.get("last_t", 0))
        return arm


class Planner:
    """3D CRC-compass Thompson sampler over (v_dip, delay, pw).

    API compatible with pico-ga100vfi Planner(min_v, max_v, min_d, max_d,
    min_pw, max_pw, seed_delay, seed_pw, rng=...) plus v_hint and JSON serialization.
    """

    def __init__(self, min_v: int = 280, max_v: int = 380,
                 min_delay: int = 60, max_delay: int = 480,
                 min_pw: int = 150, max_pw: int = 260,
                 seed_delay: int = 117, seed_pw: int = 198,
                 rng: random.Random | None = None,
                 v_hint: float | None = None,
                 hint_sd: float = 8.0,
                 coarse_delay_step: int = 30,
                 coarse_pw_step: int = 22):
        self.min_v = int(min_v)
        self.max_v = int(max_v)
        self.min_delay = int(min_delay)
        self.max_delay = int(max_delay)
        self.min_pw = int(min_pw)
        self.max_pw = int(max_pw)
        self.seed_delay = max(self.min_delay, min(self.max_delay, int(seed_delay)))
        self.seed_pw = max(self.min_pw, min(self.max_pw, int(seed_pw)))
        self.rng = rng if rng is not None else random.Random()
        self.coarse_delay_step = max(4, int(coarse_delay_step))
        self.coarse_pw_step = max(4, int(coarse_pw_step))
        self.codes = list(range(
            math.ceil(self.min_v / LSB_MV),
            math.floor(self.max_v / LSB_MV) + 1,
        ))
        if not self.codes:
            self.codes = [mv_to_code(self.min_v)]
        self.is_1d = (self.min_delay >= self.max_delay and self.min_pw >= self.max_pw)

        self.t = 0
        self.clusters: list[_Cluster] = []
        self.arms: dict[tuple[int, int], _Arm] = {}
        self.coarse_queue: list[tuple[int, int]] = []
        self._coarse_round = 0
        self._bracketing: _Arm | None = None
        self.last_decision: dict | None = None

        seed_cl = _Cluster(self.seed_delay, self.seed_pw, is_seed=True,
                           prior_alpha=1.0, prior_beta=1.5)
        self.clusters.append(seed_cl)
        seed_vm = _VModel(self.codes, self.min_v, self.max_v, self.rng,
                          v_hint=v_hint, hint_sd=hint_sd)
        self.seed_arm = _Arm(self.seed_delay, self.seed_pw, seed_vm, seed_cl,
                             prior_alpha=1.0, prior_beta=1.5, scale=0)
        seed_cl.arms.append(self.seed_arm)
        self.arms[(self.seed_delay, self.seed_pw)] = self.seed_arm

        if not self.is_1d:
            self._fill_coarse_queue()

    def _fill_coarse_queue(self) -> None:
        r = self._coarse_round
        self._coarse_round += 1
        d_step = self.coarse_delay_step if r == 0 else max(10, self.coarse_delay_step // 2)
        p_step = self.coarse_pw_step if r == 0 else max(8, self.coarse_pw_step // 2)
        delays_wide = _space_fill(self.min_delay, self.max_delay, d_step * 2)
        delays = _space_fill(self.min_delay, self.max_delay, d_step)
        pws = _pw_slices(self.min_pw, self.max_pw, self.seed_pw, p_step)

        def _push(d: int, p: int) -> None:
            if r == 0 and p == self.seed_pw and abs(d - self.seed_delay) <= 12:
                return
            if (d, p) not in self.arms and (d, p) not in self.coarse_queue:
                self.coarse_queue.append((d, p))

        if r == 0:
            # Wave 1: full step=30 sweep on seed_pw (zero starvation on seed_pw 3D cards).
            for d in delays:
                _push(d, pws[0])
            # Wave 2: wide-step (60 us) sweep across +/-22 us pw slices BEFORE dense fill
            # so narrow off-seed 3D windows (full_3d / narrow_3d_drift) hit much sooner.
            for pw in pws[1:3]:
                for d in delays_wide:
                    _push(d, pw)
            # Wave 3: remaining step=30 points across all off-seed pw slices.
            for pw in pws[1:]:
                for d in delays:
                    _push(d, pw)
        else:
            for pw in pws:
                for d in delays:
                    _push(d, pw)

    def _v_hint(self, delay_us: int, pw_us: int | None = None) -> float | None:
        num = den = 0.0
        for arm in self.arms.values():
            est = arm.vmodel.v_estimate()
            if est is None:
                continue
            dd = abs(arm.delay_us - delay_us) / 35.0
            dp = (abs(arm.pw_us - pw_us) / 28.0) if pw_us is not None else 0.0
            w = 1.0 / (1.0 + dd * dd + dp * dp)
            if arm.seen_hit or arm.seen_warm:
                w *= 2.8
            elif arm.seen_crc:
                w *= 1.6
            num += w * est
            den += w
        return (num / den) if den > 0.0 else None

    def _find_nearby_cluster(self, delay_us: int, pw_us: int) -> _Cluster | None:
        for cl in self.clusters:
            for arm in cl.arms:
                if abs(arm.delay_us - delay_us) <= 14 and abs(arm.pw_us - pw_us) <= 12:
                    return cl
        return None

    def _has_close_arm(self, d: int, p: int) -> bool:
        if (d, p) in self.arms:
            return True
        for ad, ap in self.arms:
            if abs(ad - d) <= 1 and abs(ap - p) <= 2:
                return True
        return False

    def _create_arm(self, delay_us: int, pw_us: int, cluster: _Cluster,
                    prior_alpha: float, prior_beta: float,
                    scale: int = 0,
                    v_hint: float | None = None,
                    hint_sd: float = 8.0) -> _Arm | None:
        d = max(self.min_delay, min(self.max_delay, int(delay_us)))
        p = max(self.min_pw, min(self.max_pw, int(pw_us)))
        if self._has_close_arm(d, p):
            return None
        if len(cluster.arms) >= MAX_CLUSTER_ARMS:
            return None
        if v_hint is None:
            v_hint = self._v_hint(d, p)
        vm = _VModel(self.codes, self.min_v, self.max_v, self.rng,
                     v_hint=v_hint, hint_sd=hint_sd)
        arm = _Arm(d, p, vm, cluster, prior_alpha=prior_alpha,
                   prior_beta=prior_beta, scale=scale)
        cluster.arms.append(arm)
        self.arms[(d, p)] = arm
        return arm

    def _in_seed_phase(self) -> bool:
        if self.is_1d:
            return True
        s = self.seed_arm
        if s.shots < SEED_MIN_SHOTS:
            return True
        if s.shots >= SEED_MAX_SHOTS:
            return False
        if s.vmodel.shallow_edge_code() is not None or s.vmodel.non_monotonic:
            return True
        if (s.seen_under and s.seen_deep and s.vmodel.bracket_gap() <= 7.0
                and s.seen_crc == 0 and s.seen_warm == 0 and s.seen_hit == 0):
            return False
        if s.seen_hit >= 6:
            return False
        return True

    def _pop_coarse_arm(self) -> _Arm | None:
        while True:
            while self.coarse_queue and self._has_close_arm(*self.coarse_queue[0]):
                self.coarse_queue.pop(0)
            if not self.coarse_queue and self._coarse_round < 2:
                self._fill_coarse_queue()
                continue
            if not self.coarse_queue:
                return None
            d, p = self.coarse_queue.pop(0)
            cl = self._find_nearby_cluster(d, p)
            if cl is None:
                cl = _Cluster(d, p)
                self.clusters.append(cl)
            arm = self._create_arm(d, p, cl, prior_alpha=0.85, prior_beta=1.75)
            if arm is not None:
                return arm

    def next_shot(self) -> Shot:
        if self._in_seed_phase():
            return self._issue("seed_1d", self.seed_arm)

        if self._bracketing is not None:
            b = self._bracketing
            bracketed = b.seen_under and b.seen_deep
            done = (b.seen_hit > 0 or b.seen_warm > 0 or b.seen_crc > 0
                    or (bracketed and b.vmodel.bracket_gap() <= 7.0)
                    or (bracketed and b.shots >= 3)
                    or b.shots >= 4)
            if not done:
                return self._issue("bracketing", b)
            self._bracketing = None

        while self.coarse_queue and self._has_close_arm(*self.coarse_queue[0]):
            self.coarse_queue.pop(0)
        if not self.coarse_queue and self._coarse_round < 2:
            self._fill_coarse_queue()
            while self.coarse_queue and self._has_close_arm(*self.coarse_queue[0]):
                self.coarse_queue.pop(0)
        has_coarse = bool(self.coarse_queue)

        r = self.rng
        best_cl: _Cluster | None = None
        best_score = -1.0
        for cl in self.clusters:
            if has_coarse and not cl.is_seed and cl.best_tier == 0:
                continue
            sc = cl.score(r, self.t)
            if sc > best_score:
                best_score = sc
                best_cl = cl

        if has_coarse:
            explore_score = r.betavariate(1.0, 3.0) * r.betavariate(1.0, 1.0)
            if best_cl is None or explore_score > best_score:
                arm = self._pop_coarse_arm()
                if arm is not None:
                    self._bracketing = arm
                    return self._issue("coarse", arm)

        if best_cl is None:
            return self._issue("seed_1d", self.seed_arm)

        if best_cl.best_tier == 3:
            hit_arms = [a for a in best_cl.arms if a.seen_hit > 0 and a.fails < 4.0]
            if hit_arms:
                best_arm = max(hit_arms, key=lambda a: a.score(r, self.t))
                return self._issue("hit_arm", best_arm)
        else:
            untried = [a for a in best_cl.arms if a.shots == 0]
            if untried:
                cen = best_cl.warm_centroid()
                if cen is not None:
                    cd, cp = cen
                    best_arm = min(
                        untried,
                        key=lambda a: ((a.delay_us - cd) / 10.0) ** 2 + ((a.pw_us - cp) / 10.0) ** 2,
                    )
                else:
                    best_arm = max(untried, key=lambda a: a.score(r, self.t))
                return self._issue("untried", best_arm)

        best_arm = max(best_cl.arms, key=lambda a: a.score(r, self.t))
        return self._issue("cluster_best", best_arm)

    def _issue(self, phase: str, arm: _Arm) -> Shot:
        self.last_decision = {
            "n": self.t + 1,
            "phase": phase,
            "arm": [arm.delay_us, arm.pw_us],
            "v_hint": arm.vmodel.v_estimate(),
        }
        return Shot(arm.vmodel.next_mv(), arm.delay_us, arm.pw_us)

    def stats(self) -> dict:
        return {
            "shots": self.t,
            "arms": len(self.arms),
            "clusters": len(self.clusters),
            "best_tier": max((cl.best_tier for cl in self.clusters), default=0),
            "decision": self.last_decision,
        }

    def next_mv(self) -> int:
        return self.next_shot().v_dip_mv

    def _spawn_neighbors(self, arm: _Arm, outcome: str, mv: int) -> None:
        if self.is_1d:
            return
        d, p = arm.delay_us, arm.pw_us
        cl = arm.cluster
        vh = float(mv)
        if outcome == "crc_fail":
            if arm.seen_crc == 1 and arm.scale == 0:
                for dp in (-22, 22):
                    self._create_arm(d, p + dp, cl, 0.85, 1.5, scale=1, v_hint=vh, hint_sd=6.0)
                for dd in (-15, 15):
                    self._create_arm(d + dd, p, cl, 0.85, 1.5, scale=1, v_hint=vh, hint_sd=6.0)
            elif arm.seen_crc == 1 and arm.scale == 1 and cl.best_tier == 1:
                for dp in (-22, 22):
                    self._create_arm(d, p + dp, cl, 0.85, 1.5, scale=1, v_hint=vh, hint_sd=6.0)
        elif outcome == "warm":
            cen = cl.warm_centroid()
            if cen is not None and cl.warm_n >= 2:
                self._create_arm(round(cen[0]), round(cen[1]), cl, 1.3, 1.2,
                                 scale=2, v_hint=vh, hint_sd=5.0)
            if arm.seen_warm == 1 and arm.scale <= 1:
                for dd in (-10, 10):
                    self._create_arm(d + dd, p, cl, 1.0, 1.4, scale=1, v_hint=vh, hint_sd=5.0)
                for dp in (-10, 10):
                    self._create_arm(d, p + dp, cl, 1.0, 1.4, scale=1, v_hint=vh, hint_sd=5.0)
                for dd in (-4, 4):
                    self._create_arm(d + dd, p, cl, 1.1, 1.3, scale=2, v_hint=vh, hint_sd=5.0)
            elif arm.seen_warm == 1 and arm.scale == 2:
                for dd in (-4, 4):
                    self._create_arm(d + dd, p, cl, 1.1, 1.3, scale=2, v_hint=vh, hint_sd=5.0)
                for dp in (-6, 6):
                    self._create_arm(d, p + dp, cl, 0.95, 1.4, scale=2, v_hint=vh, hint_sd=5.0)

    def record(self, shot: Shot | int, outcome: str) -> None:
        if outcome in ("poisoned", "nack", "nack_writes"):
            return
        self.t += 1
        if isinstance(shot, int):
            shot = Shot(shot, self.seed_delay, self.seed_pw)
        key = (shot.delay_us, shot.pw_us)
        arm = self.arms.get(key)
        if arm is None:
            cl = self._find_nearby_cluster(shot.delay_us, shot.pw_us)
            if cl is None:
                cl = _Cluster(shot.delay_us, shot.pw_us)
                self.clusters.append(cl)
            arm = self._create_arm(shot.delay_us, shot.pw_us, cl, 0.8, 1.8)
            if arm is None:
                arm = min(
                    self.arms.values(),
                    key=lambda a: (a.delay_us - shot.delay_us) ** 2 + (a.pw_us - shot.pw_us) ** 2,
                )
        arm.record(shot.v_dip_mv, outcome, self.t)
        arm.cluster.record(outcome, self.t)
        if outcome == "warm":
            arm.cluster.warm_d_sum += float(shot.delay_us)
            arm.cluster.warm_p_sum += float(shot.pw_us)
            arm.cluster.warm_w_sum += 1.0
            arm.cluster.warm_n += 1
        if outcome in ("crc_fail", "warm"):
            self._spawn_neighbors(arm, outcome, shot.v_dip_mv)

    def to_dict(self) -> dict:
        cl_ids = {id(cl): i for i, cl in enumerate(self.clusters)}
        return {
            "min_v": self.min_v,
            "max_v": self.max_v,
            "min_delay": self.min_delay,
            "max_delay": self.max_delay,
            "min_pw": self.min_pw,
            "max_pw": self.max_pw,
            "seed_delay": self.seed_delay,
            "seed_pw": self.seed_pw,
            "coarse_delay_step": self.coarse_delay_step,
            "coarse_pw_step": self.coarse_pw_step,
            "t": self.t,
            "coarse_round": self._coarse_round,
            "coarse_queue": [list(pt) for pt in self.coarse_queue],
            "bracketing": [self._bracketing.delay_us, self._bracketing.pw_us] if self._bracketing else None,
            "last_decision": self.last_decision,
            "clusters": [cl.to_dict() for cl in self.clusters],
            "arms": [arm.to_dict(cl_ids[id(arm.cluster)]) for arm in self.arms.values()],
        }

    @classmethod
    def from_dict(cls, d: dict, rng: random.Random | None = None) -> "Planner":
        pl = cls(
            min_v=d["min_v"], max_v=d["max_v"],
            min_delay=d["min_delay"], max_delay=d["max_delay"],
            min_pw=d["min_pw"], max_pw=d["max_pw"],
            seed_delay=d["seed_delay"], seed_pw=d["seed_pw"],
            rng=rng,
            coarse_delay_step=d.get("coarse_delay_step", 36),
            coarse_pw_step=d.get("coarse_pw_step", 26),
        )
        pl.t = int(d.get("t", 0))
        pl._coarse_round = int(d.get("coarse_round", 0))
        pl.coarse_queue = [(int(x[0]), int(x[1])) for x in d.get("coarse_queue", [])]
        pl.last_decision = d.get("last_decision")
        pl.clusters = [_Cluster.from_dict(cd) for cd in d["clusters"]]
        pl.arms = {}
        for ad in d["arms"]:
            cl = pl.clusters[int(ad["cluster_idx"])]
            arm = _Arm.from_dict(ad, cl, pl.rng)
            cl.arms.append(arm)
            pl.arms[(arm.delay_us, arm.pw_us)] = arm
        pl.seed_arm = pl.arms.get((pl.seed_delay, pl.seed_pw)) or next(iter(pl.arms.values()))
        brk = d.get("bracketing")
        pl._bracketing = pl.arms.get((int(brk[0]), int(brk[1]))) if brk else None
        return pl


# ------------------------------------------------------------------ Multi-regime TurboPlanner

def _legal_push2_td_delay(td_us: int, delay_us: int, pw_us: int) -> tuple[int, int, int]:
    """Ensure s1 = td - delay and s1 + pw never overlap t = 0 on push1/push2 firmware."""
    s1 = td_us - delay_us
    if -PMBUS_WRITE_US < s1 <= 0:
        s1 = -PMBUS_WRITE_US
        delay_us = td_us - s1
    r_start = s1 + pw_us
    if -PMBUS_WRITE_US < r_start <= 0:
        pw_us = 1 - s1
    return td_us, delay_us, pw_us


class TurboPlanner:
    """Multi-regime Level-0 Thompson orchestrator over proven GA100 VFI shapes."""

    def __init__(self, mode: str = "turbo", min_v: int = 338, max_v: int = 406,
                 allow_overlap: bool = False,
                 seed_delay: int = 117, seed_pw: int = 198,
                 warm_start: dict | None = None,
                 die_id_sha256: str = "",
                 rng: random.Random | None = None):
        self.mode = mode if mode in ("turbo", "fast3d", "slow", "overlap") else "turbo"
        self.min_v = int(min_v)
        self.max_v = int(max_v)
        self.allow_overlap = bool(allow_overlap)
        self.seed_delay = int(seed_delay)
        self.seed_pw = int(seed_pw)
        self.die_id_sha256 = str(die_id_sha256 or "").strip().lower()
        self.rng = rng if rng is not None else random.Random()
        self.t = 0
        self.crc44_seen = 0
        self.warm_start = dict(warm_start) if warm_start else None
        self.d_samples: list[float] = []
        self.d_card_mv: float | None = None
        if self.warm_start and isinstance(self.warm_start.get("d_card_mv"), (int, float)):
            _d0 = float(self.warm_start["d_card_mv"])
            if -95.0 <= _d0 <= -5.0:
                self.d_card_mv = round(_d0, 1)
                self.d_samples.append(self.d_card_mv)
        self._fast_cliff_escaped: bool = False

        ws_regime = (self.warm_start or {}).get("regime")
        ws_v = (self.warm_start or {}).get("v_dip_mv")
        ws_delay = (self.warm_start or {}).get("delay_us")
        ws_pw = (self.warm_start or {}).get("pw_us")

        self.planners: dict[str, Planner] = {}
        self.regime_alpha: dict[str, float] = {}
        self.regime_beta: dict[str, float] = {}
        self.regime_shots: dict[str, int] = {}

        def _add(name: str, pl: Planner, a: float, b: float) -> None:
            self.planners[name] = pl
            self.regime_alpha[name] = a
            self.regime_beta[name] = b
            self.regime_shots[name] = 0

        if self.mode in ("turbo", "fast3d"):
            fs_d = int(ws_delay) if (ws_regime == "fast_single" and ws_delay) else self.seed_delay
            fs_p = int(ws_pw) if (ws_regime == "fast_single" and ws_pw) else self.seed_pw
            fs_v = float(ws_v) if (ws_regime == "fast_single" and ws_v) else None
            _add(
                "fast_single",
                Planner(
                    min_v=self.min_v, max_v=self.max_v,
                    min_delay=60, max_delay=420,
                    min_pw=140, max_pw=260,
                    seed_delay=fs_d, seed_pw=fs_p,
                    rng=self.rng, v_hint=fs_v, hint_sd=6.25 if fs_v else 8.0,
                ),
                a=4.0 if ws_regime == "fast_single" else 2.2,
                b=1.2,
            )

        if self.mode == "turbo":
            tr_v = float(ws_v) if (ws_regime == "train" and ws_v) else None
            _add(
                "train",
                Planner(
                    min_v=self.min_v, max_v=self.max_v,
                    min_delay=117, max_delay=117,
                    min_pw=198, max_pw=198,
                    seed_delay=117, seed_pw=198,
                    rng=self.rng, v_hint=tr_v, hint_sd=6.25 if tr_v else 8.0,
                ),
                a=4.0 if ws_regime == "train" else 1.4,
                b=1.8,
            )

        if self.mode in ("turbo", "slow"):
            sl_abs_s1 = 55
            if ws_regime == "slow_edge" and self.warm_start:
                s1_ws = int(self.warm_start.get("td_us", 62)) - int(self.warm_start.get("delay_us", 117))
                sl_abs_s1 = max(47, min(105, abs(s1_ws)))
            sl_v = float(ws_v) if (ws_regime == "slow_edge" and ws_v) else None
            _add(
                "slow_edge",
                Planner(
                    min_v=self.min_v, max_v=self.max_v,
                    min_delay=47, max_delay=105,
                    min_pw=198, max_pw=198,
                    seed_delay=sl_abs_s1, seed_pw=198,
                    rng=self.rng, v_hint=sl_v, hint_sd=6.25 if sl_v else 8.0,
                    coarse_delay_step=12, coarse_pw_step=10,
                ),
                a=4.0 if ws_regime == "slow_edge" else (2.0 if self.mode == "slow" else 1.5),
                b=1.6,
            )

        if self.mode == "overlap" and not self.allow_overlap:
            raise ValueError("overlap mode requires allow_overlap=True")
        if self.mode == "overlap" or (self.mode == "turbo" and self.allow_overlap):
            ov_rise = 7
            ov_abs_s1 = 177
            if ws_regime == "push3_overlap" and self.warm_start:
                s1_ws = int(self.warm_start.get("td_us", -60)) - int(self.warm_start.get("delay_us", 117))
                ov_abs_s1 = 130 if abs(s1_ws + 130) < abs(s1_ws + 177) else 177
                pw_ws = int(self.warm_start.get("pw_us", 137))
                ov_rise = max(0, min(24, pw_ws + PMBUS_WRITE_US - ov_abs_s1))
            ov_v = float(ws_v) if (ws_regime == "push3_overlap" and ws_v) else None
            ov_min_v = max(self.min_v, min(350, self.max_v))
            ov_max_v = self.max_v
            _add(
                "push3_overlap",
                Planner(
                    min_v=ov_min_v, max_v=ov_max_v,
                    min_delay=0, max_delay=24,
                    min_pw=130, max_pw=177,
                    seed_delay=ov_rise, seed_pw=ov_abs_s1,
                    rng=self.rng, v_hint=ov_v, hint_sd=6.25 if ov_v else 8.0,
                    coarse_delay_step=6, coarse_pw_step=47,
                ),
                a=4.5 if ws_regime == "push3_overlap" else (2.2 if self.mode == "overlap" else 1.5),
                b=1.6,
            )
        if self.warm_start and self.warm_start.get("regime") not in self.planners:
            self.warm_start = None

    def _choose_regime(self) -> str:
        names = list(self.planners.keys())
        if len(names) == 1:
            return names[0]
        ws_reg = (self.warm_start or {}).get("regime")
        if ws_reg in self.planners and self.regime_shots[ws_reg] < 10:
            return ws_reg
        if (self.mode == "turbo" and not ws_reg and "fast_single" in self.planners
                and self.regime_shots["fast_single"] < 12 and self.crc44_seen == 0
                and not self._fast_cliff_escaped):
            return "fast_single"
        best_name = names[0]
        best_val = -1.0
        for name in names:
            val = self.rng.betavariate(
                max(0.25, self.regime_alpha[name]),
                max(0.5, self.regime_beta[name]),
            )
            if val > best_val:
                best_val = val
                best_name = name
        return best_name

    def _encode_regime_shot(self, regime: str, shot: Shot, phase: str, v_hint: float | None) -> RegimeShot:
        v_mv = max(self.min_v, min(self.max_v, int(shot.v_dip_mv)))
        if regime == "fast_single":
            td, dly, pw = _legal_push2_td_delay(-60, shot.delay_us, shot.pw_us)
            return RegimeShot(
                regime="fast_single",
                v_dip_mv=v_mv,
                td_us=td, pulses=1, pw_us=pw, v_restore_mv=650, fast=1,
                delay_us=dly, gap_us=150, tv_us=0, allow_overlap=False,
                arm_key=(shot.delay_us, shot.pw_us), phase=phase, v_hint=v_hint,
            )
        if regime == "train":
            return RegimeShot(
                regime="train",
                v_dip_mv=v_mv,
                td_us=-60, pulses=3, pw_us=198, v_restore_mv=750, fast=1,
                delay_us=117, gap_us=150, tv_us=0, allow_overlap=False,
                arm_key=(117, 198), phase=phase, v_hint=v_hint,
            )
        if regime == "slow_edge":
            abs_s1 = max(PMBUS_WRITE_US, min(105, shot.delay_us))
            s1 = -abs_s1
            td = s1 + 117
            pw = max(198, 1 - s1)
            return RegimeShot(
                regime="slow_edge",
                v_dip_mv=v_mv,
                td_us=td, pulses=1, pw_us=pw, v_restore_mv=750, fast=0,
                delay_us=117, gap_us=150, tv_us=0, allow_overlap=False,
                arm_key=(shot.delay_us, shot.pw_us), phase=phase, v_hint=v_hint,
            )
        if regime == "push3_overlap":
            if not self.allow_overlap:
                raise ValueError("push3_overlap regime disallowed when allow_overlap=False")
            rise_us = max(0, min(24, shot.delay_us))
            abs_s1 = 130 if abs(shot.pw_us - 130) < abs(shot.pw_us - 177) else 177
            s1 = -abs_s1
            td = s1 + 117
            pw = abs_s1 + rise_us - PMBUS_WRITE_US
            return RegimeShot(
                regime="push3_overlap",
                v_dip_mv=v_mv,
                td_us=td, pulses=1, pw_us=pw, v_restore_mv=625, fast=1,
                delay_us=117, gap_us=150, tv_us=171, allow_overlap=True,
                arm_key=(shot.delay_us, shot.pw_us), phase=phase, v_hint=v_hint,
            )
        raise ValueError(f"unknown regime: {regime}")

    def next_shot(self) -> RegimeShot:
        reg = self._choose_regime()
        pl = self.planners[reg]
        shot = pl.next_shot()
        dec = pl.last_decision or {}
        return self._encode_regime_shot(reg, shot, str(dec.get("phase", "")), dec.get("v_hint"))

    def record(self, rshot: RegimeShot, outcome: str, crc_byte: int | None = None, **_extra) -> None:
        if outcome in ("poisoned", "nack", "nack_writes"):
            return
        self.t += 1
        reg = rshot.regime
        if reg not in self.planners:
            return
        self.regime_shots[reg] += 1
        self.planners[reg].record(Shot(rshot.v_dip_mv, rshot.arm_key[0], rshot.arm_key[1]), outcome)

        # Online nvvdd ADC trough calibration (strictly on valid first=0 traces)
        _tsum = _extra.get("trace_summary")
        _is_first = bool(_extra.get("is_first", False))
        if not _is_first and isinstance(_tsum, dict) and int(_tsum.get("n") or 0) >= 50:
            _bm = _tsum.get("base_mv")
            _tm = _tsum.get("trough_mv")
            if (isinstance(_bm, (int, float)) and isinstance(_tm, (int, float))
                    and 600 <= _bm <= 860 and 200 <= _tm < rshot.v_dip_mv):
                _delta = float(round(_tm) - int(rshot.v_dip_mv))
                if -95.0 <= _delta <= -5.0:
                    self.d_samples.append(_delta)
                    if len(self.d_samples) > 32:
                        self.d_samples = self.d_samples[-32:]
                    _s_sorted = sorted(self.d_samples)
                    _mid = len(_s_sorted) // 2
                    _med = _s_sorted[_mid] if (len(_s_sorted) % 2 == 1) else 0.5 * (_s_sorted[_mid - 1] + _s_sorted[_mid])
                    self.d_card_mv = round(float(_med), 1)
                    _cal_v = max(float(self.min_v), min(float(self.max_v), 334.0 - self.d_card_mv))
                    for _pl in self.planners.values():
                        _vm = _pl.seed_arm.vmodel
                        if _vm.shots == 0 and _vm.v_hint is None:
                            _vm.v_hint = _cal_v

        # Escape fast_single early when a 1-VID-step cliff or repeated poisons hit with zero hits/warms
        if reg == "fast_single" and not self._fast_cliff_escaped:
            _fvm = self.planners["fast_single"].seed_arm.vmodel
            _over_sum = sum(_fvm.over_lost.values())
            if (not _fvm.seen_hit_or_warm) and (_fvm.bracket_gap() <= 7.0 or _over_sum >= 1.5):
                self._fast_cliff_escaped = True
                self.regime_beta["fast_single"] += 1.5
                if "slow_edge" in self.planners:
                    self.regime_alpha["slow_edge"] += 1.8
                if "push3_overlap" in self.planners:
                    self.regime_alpha["push3_overlap"] += 2.2

        self.regime_alpha[reg] = 1.0 + (self.regime_alpha[reg] - 1.0) * 0.98
        self.regime_beta[reg] = 1.4 + (self.regime_beta[reg] - 1.4) * 0.98
        if outcome == "hit":
            self.regime_alpha[reg] += 2.2
            self.regime_beta[reg] += 0.6
        elif outcome == "warm":
            self.regime_alpha[reg] += 1.4
            self.regime_beta[reg] += 0.6
        elif outcome == "crc_fail":
            if crc_byte is not None and (crc_byte & 0xFF) == 0x44:
                self.crc44_seen += 1
                self.regime_beta[reg] += 0.9
                if "push3_overlap" in self.planners and reg != "push3_overlap":
                    self.regime_alpha["push3_overlap"] += 2.5
            else:
                self.regime_alpha[reg] += 0.55
                self.regime_beta[reg] += 0.8
        else:
            self.regime_beta[reg] += 0.95

    def summary(self) -> dict:
        return {
            "mode": self.mode,
            "shots": self.t,
            "allow_overlap": self.allow_overlap,
            "crc44_seen": self.crc44_seen,
            "regimes": {
                name: {
                    "shots": self.regime_shots[name],
                    "alpha": round(self.regime_alpha[name], 2),
                    "beta": round(self.regime_beta[name], 2),
                    "arms": len(pl.arms),
                    "best_tier": max((c.best_tier for c in pl.clusters), default=0),
                }
                for name, pl in self.planners.items()
            },
        }

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "mode": self.mode,
            "min_v": self.min_v,
            "max_v": self.max_v,
            "allow_overlap": self.allow_overlap,
            "seed_delay": self.seed_delay,
            "seed_pw": self.seed_pw,
            "die_id_sha256": self.die_id_sha256,
            "t": self.t,
            "crc44_seen": self.crc44_seen,
            "d_samples": list(self.d_samples),
            "d_card_mv": self.d_card_mv,
            "fast_cliff_escaped": self._fast_cliff_escaped,
            "warm_start": self.warm_start,
            "regime_alpha": dict(self.regime_alpha),
            "regime_beta": dict(self.regime_beta),
            "regime_shots": dict(self.regime_shots),
            "planners": {k: v.to_dict() for k, v in self.planners.items()},
        }

    @classmethod
    def from_dict(
        cls,
        d: dict,
        rng: random.Random | None = None,
        min_v: int | None = None,
        max_v: int | None = None,
        expected_die_id_sha256: str | None = None,
    ) -> "TurboPlanner":
        saved_die = str(d.get("die_id_sha256") or "").strip().lower()
        if expected_die_id_sha256 is not None:
            want_die = str(expected_die_id_sha256).strip().lower()
            if not want_die or not saved_die or saved_die != want_die:
                raise ValueError(
                    "saved state die_id_sha256 %r does not match expected %r"
                    % (saved_die, want_die)
                )
        saved_lo = int(d["min_v"])
        saved_hi = int(d["max_v"])
        if saved_lo > saved_hi:
            raise ValueError("saved voltage range invalid: min_v=%d > max_v=%d" % (saved_lo, saved_hi))
        eff_lo = saved_lo if min_v is None else max(int(min_v), saved_lo)
        eff_hi = saved_hi if max_v is None else min(int(max_v), saved_hi)
        if eff_lo > eff_hi:
            raise ValueError(
                "saved voltage range [%d..%d] does not intersect plan bounds [%s..%s]"
                % (saved_lo, saved_hi, min_v, max_v)
            )
        restored_ws = d.get("warm_start") if saved_die else None
        tp = cls(
            mode=d.get("mode", "turbo"),
            min_v=eff_lo, max_v=eff_hi,
            allow_overlap=bool(d.get("allow_overlap", False)),
            seed_delay=d.get("seed_delay", 117),
            seed_pw=d.get("seed_pw", 198),
            warm_start=restored_ws,
            die_id_sha256=saved_die,
            rng=rng,
        )
        tp.t = max(0, int(d.get("t", 0)))
        tp.crc44_seen = max(0, int(d.get("crc44_seen", 0)))
        if isinstance(d.get("d_samples"), list):
            tp.d_samples = [float(x) for x in d["d_samples"] if isinstance(x, (int, float))][-32:]
        if isinstance(d.get("d_card_mv"), (int, float)):
            tp.d_card_mv = round(float(d["d_card_mv"]), 1)
        tp._fast_cliff_escaped = bool(d.get("fast_cliff_escaped", False))
        allowed = set(tp.planners.keys())
        saved_planners = d.get("planners") if isinstance(d.get("planners"), dict) else {}
        for k in list(allowed):
            raw_pl = saved_planners.get(k)
            if not isinstance(raw_pl, dict):
                continue
            ref = tp.planners[k]
            raw_lo = int(raw_pl.get("min_v", ref.min_v))
            raw_hi = int(raw_pl.get("max_v", ref.max_v))
            c_min_v = max(ref.min_v, raw_lo)
            c_max_v = min(ref.max_v, raw_hi)
            if raw_lo > raw_hi or c_min_v > c_max_v:
                continue
            raw_dl = int(raw_pl.get("min_delay", ref.min_delay))
            raw_dh = int(raw_pl.get("max_delay", ref.max_delay))
            c_min_d = max(ref.min_delay, raw_dl)
            c_max_d = min(ref.max_delay, raw_dh)
            if raw_dl > raw_dh or c_min_d > c_max_d:
                continue
            raw_pl_p = int(raw_pl.get("min_pw", ref.min_pw))
            raw_ph_p = int(raw_pl.get("max_pw", ref.max_pw))
            c_min_p = max(ref.min_pw, raw_pl_p)
            c_max_p = min(ref.max_pw, raw_ph_p)
            if raw_pl_p > raw_ph_p or c_min_p > c_max_p:
                continue
            valid_codes = list(range(
                math.ceil(c_min_v / LSB_MV),
                math.floor(c_max_v / LSB_MV) + 1,
            )) or [mv_to_code(c_min_v)]
            valid_code_set = set(valid_codes)
            clean_pl = dict(raw_pl)
            clean_pl["min_v"] = c_min_v
            clean_pl["max_v"] = c_max_v
            clean_pl["min_delay"] = c_min_d
            clean_pl["max_delay"] = c_max_d
            clean_pl["min_pw"] = c_min_p
            clean_pl["max_pw"] = c_max_p
            clean_pl["seed_delay"] = max(c_min_d, min(c_max_d, int(raw_pl.get("seed_delay", ref.seed_delay))))
            clean_pl["seed_pw"] = max(c_min_p, min(c_max_p, int(raw_pl.get("seed_pw", ref.seed_pw))))
            clean_pl["coarse_queue"] = [
                [int(pt[0]), int(pt[1])]
                for pt in (raw_pl.get("coarse_queue") or [])
                if isinstance(pt, (list, tuple)) and len(pt) == 2
                and c_min_d <= int(pt[0]) <= c_max_d and c_min_p <= int(pt[1]) <= c_max_p
            ]
            clean_arms = []
            clusters = raw_pl.get("clusters") if isinstance(raw_pl.get("clusters"), list) else []
            for ad in (raw_pl.get("arms") or []):
                if not isinstance(ad, dict):
                    continue
                d_u, p_u = int(ad.get("delay_us", -1)), int(ad.get("pw_us", -1))
                c_idx = int(ad.get("cluster_idx", -1))
                if not (c_min_d <= d_u <= c_max_d and c_min_p <= p_u <= c_max_p):
                    continue
                if not (0 <= c_idx < len(clusters)):
                    continue
                vm_raw = ad.get("vmodel")
                if not isinstance(vm_raw, dict):
                    continue
                vm_clean = dict(vm_raw)
                vm_clean["codes"] = list(valid_codes)
                vm_clean["min_mv"] = c_min_v
                vm_clean["max_mv"] = c_max_v
                if vm_clean.get("v_hint") is not None:
                    vh = float(vm_clean["v_hint"])
                    vm_clean["v_hint"] = max(float(c_min_v), min(float(c_max_v), vh))
                vm_clean["tried"] = [int(c) for c in (vm_raw.get("tried") or []) if int(c) in valid_code_set]
                if vm_clean.get("last_code") is not None and int(vm_clean["last_code"]) not in valid_code_set:
                    vm_clean["last_code"] = None
                ad_clean = dict(ad)
                ad_clean["vmodel"] = vm_clean
                clean_arms.append(ad_clean)
            if not clean_arms:
                continue
            clean_pl["arms"] = clean_arms
            restored_pl = Planner.from_dict(clean_pl, rng=tp.rng)
            tp.planners[k] = restored_pl
        raw_alpha = d.get("regime_alpha") if isinstance(d.get("regime_alpha"), dict) else {}
        raw_beta = d.get("regime_beta") if isinstance(d.get("regime_beta"), dict) else {}
        raw_shots = d.get("regime_shots") if isinstance(d.get("regime_shots"), dict) else {}
        for k in allowed:
            if k in raw_alpha:
                av = float(raw_alpha[k])
                if math.isfinite(av) and av > 0:
                    tp.regime_alpha[k] = max(0.25, av)
            if k in raw_beta:
                bv = float(raw_beta[k])
                if math.isfinite(bv) and bv > 0:
                    tp.regime_beta[k] = max(0.5, bv)
            if k in raw_shots:
                tp.regime_shots[k] = max(0, int(raw_shots[k]))
        return tp


VALID_ADAPTIVE_MODES = ("turbo", "trough", "fast3d", "slow", "overlap")


def make_planner(
    mode: str = "turbo",
    min_v: int = 338,
    max_v: int = 406,
    allow_overlap: bool = False,
    seed_delay: int = 117,
    seed_pw: int = 198,
    warm_start: dict | None = None,
    die_id_sha256: str = "",
    rng: random.Random | None = None,
    has_trace: bool = False,
    v_closed_mv: int | None = None,
):
    """Build either TroughPlanner (mode=trough) or TurboPlanner."""
    if mode == "trough":
        import trough_hunter as TH
        return TH.TroughPlanner(
            min_v=min_v,
            max_v=max_v,
            allow_overlap=allow_overlap,
            has_trace=has_trace,
            seed_delay=seed_delay,
            seed_pw=seed_pw,
            warm_start=warm_start,
            die_id_sha256=die_id_sha256,
            v_closed_mv=v_closed_mv,
            rng=rng,
        )
    return TurboPlanner(
        mode=mode,
        min_v=min_v,
        max_v=max_v,
        allow_overlap=allow_overlap,
        seed_delay=seed_delay,
        seed_pw=seed_pw,
        warm_start=warm_start,
        die_id_sha256=die_id_sha256,
        rng=rng,
    )


def planner_from_dict(
    d: dict,
    *,
    rng: random.Random | None = None,
    min_v: int | None = None,
    max_v: int | None = None,
    expected_die_id_sha256: str = "",
    expected_mode: str = "",
    has_trace: bool | None = None,
    v_closed_mv: int | None = None,
):
    """Restore TroughPlanner or TurboPlanner strictly matching operator-selected mode."""
    if not isinstance(d, dict):
        raise ValueError("saved planner state must be a dict")
    saved_mode = str(d.get("mode") or "")
    saved_cls = str(d.get("planner_class") or "")
    if saved_mode not in VALID_ADAPTIVE_MODES:
        raise ValueError("saved state has unknown adaptive mode %r" % (saved_mode,))
    if expected_mode and saved_mode != expected_mode:
        raise ValueError("saved state mode %r does not match selected mode %r" % (saved_mode, expected_mode))
    if saved_mode == "trough":
        if saved_cls not in ("", "TroughPlanner"):
            raise ValueError("conflicting saved metadata: mode=%r planner_class=%r" % (saved_mode, saved_cls))
        import trough_hunter as TH
        return TH.TroughPlanner.from_dict(
            d,
            rng=rng,
            min_v=min_v,
            max_v=max_v,
            expected_die_id_sha256=expected_die_id_sha256,
            has_trace=has_trace,
            v_closed_mv=v_closed_mv,
        )
    if saved_cls not in ("", "TurboPlanner"):
        raise ValueError("conflicting saved metadata: mode=%r planner_class=%r" % (saved_mode, saved_cls))
    return TurboPlanner.from_dict(
        d,
        rng=rng,
        min_v=min_v,
        max_v=max_v,
        expected_die_id_sha256=expected_die_id_sha256,
    )
