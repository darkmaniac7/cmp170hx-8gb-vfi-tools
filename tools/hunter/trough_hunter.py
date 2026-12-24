#!/usr/bin/env python3
"""Analytical rail-trough calibration and closed-loop search planner.

Uses live ADC waveform trough measurements (when debug firmware is present)
to measure each board's VRM undershoot offset d_card = trough_mv - v_cmd on
first=0 shots, then walks shallow-to-deep across target silicon troughs with
directional outcome transitions and automatic overlap escalation.
"""
from __future__ import annotations

import math
import adaptive_sampler as AS
import random
import statistics

LSB_MV = 6.25

SLOW_TROUGH_TARGETS = (334, 327, 321, 315, 309)
# 344 mV is deepest at default --min-v 338 (6.25 mV rounding); 338 mV is reachable with --min-v <= 337.
# 2026-12-23 export: 394 mV held 0/221 (0/124 trough, 0/97 manual) with 60/221 stalls;
# 388/381/375 mV held 10/285, 13/225, and 34/457.
SLOW_UNTRACED_VIDS = (388, 381, 375, 369, 362, 356, 350, 344, 338)
# 2026-12-23 export (matched 368..388 mV vr=750): td=58/60 held 38/237, td=62 held 1/230 (132/295 stalls),
# td=64/66 held 0/63; odd td=59/61/57 held 10/28 vs 22/81 on 58/60 in paired tests. 7 entries preserves sent0 dwell cap.
SLOW_EDGE_TDS = (60, 58, 56, 59, 61, 57, 53)
OVERLAP_TROUGH_TARGET = 334
OVERLAP_PW_FAST1 = (137, 139, 135, 141, 133, 143, 130, 147, 157)
OVERLAP_PW_FAST0 = (137, 130, 133, 141, 147, 157)
OVERLAP_SHORT_PWS = (90, 83, 58)  # td=-13 (s1=-130, pw=90/83) and td=27 (s1=-90, pw=58)
OVERLAP_SLOW_SHORT_PW = 70        # td=44 (s1=-73, pw=70, fast=0, vr=750, tv=171)
OVERLAP_BOOST_PW_MIN = 124
OVERLAP_BOOST_PW_MAX = 164
OVERLAP_MAX_BOOSTS_PER_VF = 2
OVERLAP_MAX_HOT_PER_VF = 12
OVERLAP_PASS_SHOT_CAP = 24        # Cold/lost-only per-pass overlap cap before yielding to fast_fallback
OVERLAP_PASS_HOT_CAP = 36         # Extended per-pass overlap cap when active hot signals are present
# Non-overlapping fast=0 short/mid-pw fallback bands (legal push1/2/3; 2026-12-23 export:
# pw=82..88 vr=780 delay=0 held 14/90 at 338..362 mV, pw=120..126 vr=710 delay=110 had 3 holds at 350..356 mV, 35 shots in total;
# short/mid pulses also held 2/20 at 388 mV and 1/5 at 400 mV in manual runs; paired cliffs sit 19..32 mV deeper than pw=198).
SLOW_SHORT_PW_US = 82
SLOW_SHORT_TD_US = -58
SLOW_SHORT_VR_MV = 780
SLOW_SHORT_DELAY_US = 0
SLOW_MID_PW_US = 120
SLOW_MID_TD_US = -60
SLOW_MID_VR_MV = 710
SLOW_MID_DELAY_US = 110
SLOW_BAND_SHIFT_MV = 19           # 3 VID steps deeper than pw=198 cliff (capped <= 356 mV, clamped to [effective_min_v, cliff])
SLOW_STALL01_ESCALATE = 3


def _overlap_td_for_pw(pw_us: int) -> int:
    """Map overlap pulse width to dip-start td so restore write spans PEX_RST release."""
    pw = int(pw_us)
    if pw < 67:
        return 27   # s1 = -90 us (short dip: pw 50..66 puts restore across t=0)
    if pw < 75:
        return 44   # s1 = -73 us (slow short dip: pw 67..73 puts restore across t=0)
    if pw < 115:
        return -13  # s1 = -130 us (mid dip: pw 83..105 puts restore across t=0)
    return -60      # s1 = -177 us (Card E/C overlap: pw 124..164)


def _overlap_boost_bounds(pw_us: int) -> tuple[int, int]:
    pw = int(pw_us)
    if pw < 67:
        return (50, 66)
    if pw < 75:
        return (67, 73)
    if pw < 115:
        return (83, 105)
    return (OVERLAP_BOOST_PW_MIN, OVERLAP_BOOST_PW_MAX)


def _overlap_vr_for(pw_us: int, fast: int) -> int:
    """Select restore voltage for overlap cells (750 mV for slow short-dip band, 625 mV otherwise)."""
    if 67 <= int(pw_us) < 75 and int(fast) == 0:
        return 750
    return 625


def _mv_to_code(mv: float) -> int:
    return max(0, int(round(float(mv) / LSB_MV)))


def _code_to_mv(code: int) -> int:
    return int(round(int(code) * LSB_MV))


def quantize_mv(mv: float, lo: int, hi: int) -> int:
    """Quantize a voltage in mV onto the 6.25 mV PMBus VID grid inside [lo, hi]."""
    lo_i = int(lo)
    hi_i = int(hi)
    c_lo = math.ceil(float(lo_i) / LSB_MV)
    c_hi = math.floor(float(hi_i) / LSB_MV)
    while _code_to_mv(c_hi + 1) <= hi_i:
        c_hi += 1
    if c_lo > c_hi:
        return lo_i
    c = max(c_lo, min(c_hi, _mv_to_code(mv)))
    return _code_to_mv(c)


def _dedup_ints(vals: list[int]) -> list[int]:
    out: list[int] = []
    for v in vals:
        if v not in out:
            out.append(v)
    return out


def validate_trace_summary(summary: dict | None, v_cmd_mv: int) -> tuple[bool, int | None, int | None, str]:
    """Validate an ADC waveform summary and reject disconnected-probe readings.

    Returns (valid, trough_mv, base_mv, reason).
    """
    if not isinstance(summary, dict):
        return False, None, None, "no_trace"
    n = int(summary.get("n") or 0)
    if n < 50:
        return False, None, None, "short_trace"
    base_mv = summary.get("base_mv")
    trough_mv = summary.get("trough_mv")
    if (
        not isinstance(base_mv, (int, float))
        or not isinstance(trough_mv, (int, float))
        or not math.isfinite(base_mv)
        or not math.isfinite(trough_mv)
    ):
        return False, None, None, "missing_fields"
    b = int(round(base_mv))
    tr = int(round(trough_mv))
    if not (600 <= b <= 860):
        return False, tr, b, "base_out_of_range"
    if not (200 <= tr < int(v_cmd_mv)):
        return False, tr, b, "trough_out_of_range"
    delta = tr - int(v_cmd_mv)
    if not (-95 <= delta <= -5):
        return False, tr, b, "delta_out_of_range"
    return True, tr, b, "ok"


MAX_CALIBRATION_SHOTS = 3


class TroughPlanner:
    """Analytical trough-calibrated state machine compatible with TurboPlanner."""

    def __init__(
        self,
        min_v: int = 338,
        max_v: int = 450,
        allow_overlap: bool = False,
        has_trace: bool = False,
        seed_delay: int = 117,
        seed_pw: int = 198,
        warm_start: dict | None = None,
        die_id_sha256: str = "",
        v_closed_mv: int | None = None,
        rng: random.Random | None = None,
    ):
        self.mode = "trough"
        self.min_v = int(min_v)
        self.max_v = max(self.min_v, int(max_v))
        self.allow_overlap = bool(allow_overlap)
        self.has_trace = bool(has_trace)
        self.seed_delay = int(seed_delay)
        self.seed_pw = int(seed_pw)
        self.die_id_sha256 = str(die_id_sha256 or "").strip().lower()
        self.rng = rng if rng is not None else random.Random()

        self.warm_start = dict(warm_start) if isinstance(warm_start, dict) else None
        ws_vclosed = None
        if self.warm_start and isinstance(self.warm_start.get("v_closed_mv"), (int, float)):
            ws_vclosed = int(self.warm_start["v_closed_mv"])
        if v_closed_mv is not None:
            self.v_closed_mv: int | None = max(int(v_closed_mv), ws_vclosed) if ws_vclosed is not None else int(v_closed_mv)
        else:
            self.v_closed_mv = ws_vclosed

        self.effective_min_v = self._compute_effective_min_v()

        self.t = 0
        self.crc44_seen = 0
        self.planners: dict = {}
        self.regime_shots: dict[str, int] = {
            "slow_edge": 0,
            "push3_overlap": 0,
            "fast_single": 0,
            "train": 0,
        }

        # Online VRM calibration state (strictly from valid first=0 traces)
        self.d_samples: list[float] = []
        self.d_card_mv: float | None = None
        if self.warm_start and isinstance(self.warm_start.get("d_card_mv"), (int, float)):
            d0 = float(self.warm_start["d_card_mv"])
            if -95.0 <= d0 <= -5.0:
                self.d_samples = [d0]
                self.d_card_mv = d0
        self.probe_rejected = 0
        self.calibrate_attempts = 0
        self.last_trough_mv: int | None = None
        self.last_base_mv: int | None = None
        self.last_reason = "init"
        self.latched_train = False

        # Analytical search state
        self.warm_remaining = 0
        self.warm_shot_cfg: dict | None = None
        self._init_warm_candidate()

        self.slow_queue: list[tuple[int, int]] = []  # [(v_mv, reps_left), ...]
        self.slow_tried: set[int] = set()
        self.slow_outcomes: dict[int, list[str]] = {}
        self.slow_tds_tried: dict[int, list[int]] = {}
        self.slow_shots = 0
        self.slow_shallow_total = 0
        self.slow_shallow_lost = 0
        self.cliff_seen = False
        self.cliff_v: int | None = None
        self.cliff_kind: str = ""  # "", "stall", "sent0", "partial", "poison", "over", "warm", or "legacy"
        self.sent0_v: int | None = None
        self.sent0_boosted: set[int] = set()
        self.rebound_under_streak = 0
        self.slow_stall01_streak = 0

        self.overlap_queue: list[tuple[int, int, int, int, int]] = []  # [(v, pw, fast, tv, reps), ...]
        self.overlap_seen_cells: set[tuple[int, int, int, int]] = set()
        self.overlap_boosted: set[tuple[int, int, int, int]] = set()
        self.overlap_cliff_v: int | None = None
        self.overlap_under_rebound = 0
        self.overlap_v_stats: dict[int, dict[str, int]] = {}
        self.overlap_vf_poisons: dict[tuple[int, int], int] = {}
        self.overlap_vf_stalls: dict[tuple[int, int], int] = {}
        self.overlap_vf_hot: dict[tuple[int, int], int] = {}
        self.overlap_vf_boosts: dict[tuple[int, int], int] = {}
        self.overlap_vf_pruned: set[tuple[int, int]] = set()
        self.overlap_pass_shots = 0
        self.overlap_pass_hot = 0

        self.fallback_queue: list[tuple[str, int, int]] = []  # [(regime, v_mv, reps), ...]
        self.fallback_hot_extended: set[int] = set()
        self.cycle_round = 0

        # Pick initial phase
        if self.warm_remaining > 0:
            self.phase = "warm"
            self.last_reason = "warm_start_die_match"
        elif self.has_trace and self.d_card_mv is None:
            self.phase = "calibrate"
            self.last_reason = "vrm_trough_calibrate"
        else:
            self.phase = "slow_cliff"
            self._build_slow_queue()
            self.last_reason = "slow_calibrated" if self.d_card_mv is not None else "slow_untraced"

    def _compute_effective_min_v(self) -> int:
        if self.v_closed_mv is None:
            return self.min_v
        c_next = _mv_to_code(self.v_closed_mv) + 1
        while _code_to_mv(c_next) <= self.v_closed_mv:
            c_next += 1
        stepped = _code_to_mv(c_next)
        return min(self.max_v, max(self.min_v, stepped))

    def _q(self, mv: float) -> int:
        return quantize_mv(mv, self.effective_min_v, self.max_v)

    def _step_vid(self, v_mv: int, delta_codes: int) -> int:
        c = _mv_to_code(v_mv) + int(delta_codes)
        return self._q(_code_to_mv(c))

    def _init_warm_candidate(self) -> None:
        ws = self.warm_start
        if not isinstance(ws, dict):
            return
        shot = ws.get("shot") if isinstance(ws.get("shot"), dict) else ws
        clean, _errs = AS.validate_warm_shot_dict(shot)
        if clean is None:
            return
        if (clean["regime"] == "push3_overlap" or clean.get("allow_overlap")) and not self.allow_overlap:
            return
        v_ws = clean["v_dip_mv"]
        if self.v_closed_mv is not None and v_ws <= self.v_closed_mv:
            # Previous hold closed PLM window; step shallower instead of repeating v_closed.
            v_ws = self._step_vid(self.v_closed_mv, +2)
            self.last_reason = "warm_stepped_above_rc4"
        if not (self.effective_min_v <= v_ws <= self.max_v):
            v_ws = self._q(v_ws)
        clean["v_dip_mv"] = v_ws
        # Re-check final bounds after any rc=4 step-up or voltage clamping (e.g. restore > dip).
        post_errs = AS.validate_attempt_bounds(
            v_dip_mv=clean["v_dip_mv"],
            td_us=clean["td_us"],
            v_restore_mv=clean["v_restore_mv"],
            t_restore_us=-20,
            pulses=clean["pulses"],
            pw_us=clean["pw_us"],
            gap_us=clean["gap_us"],
            delay_us=clean["delay_us"],
            tv_us=clean["tv_us"],
            fast=clean["fast"],
            min_v=self.effective_min_v,
            max_v=self.max_v,
        )
        if post_errs:
            return
        self.warm_shot_cfg = clean
        self.warm_remaining = 4

    def _slow_td_for(self, v_mv: int) -> int:
        n_prior = len(self.slow_outcomes.get(v_mv, ()))
        return SLOW_EDGE_TDS[(n_prior + self.cycle_round) % len(SLOW_EDGE_TDS)]

    def _build_slow_queue(self) -> None:
        if self.d_card_mv is not None:
            raw_vs = [self._q(t_mv - self.d_card_mv) for t_mv in SLOW_TROUGH_TARGETS]
        else:
            raw_vs = [self._q(v) for v in SLOW_UNTRACED_VIDS]
        vids = _dedup_ints(sorted(raw_vs, reverse=True))
        self.slow_queue = [(v, 3) for v in vids if v not in self.slow_tried]
        if not self.slow_queue:
            self.slow_queue = [(v, 3) for v in vids]

    def _is_375_probed(self) -> bool:
        # Probed once 375 mV has been tried with >= 2 distinct td values (60 and 58)
        # or exited via a terminal/drop signal at 375 mV itself.
        if len(set(self.slow_tds_tried.get(375, ()))) >= 2:
            return True
        outs = self.slow_outcomes.get(375, ())
        return any(x in ("stall_01", "lost", "partial", "poison", "over", "sent0") for x in outs)

    def _must_probe_375_before_escalate(self) -> bool:
        if self.d_card_mv is not None or self.sent0_v is not None:
            return False
        if self.cliff_kind != "stall":
            return False
        if not (self.effective_min_v <= 375 <= self.max_v) or self._q(375) != 375:
            return False
        return not self._is_375_probed()

    def _prepend_overlap_pivots(self, v: int, fast: int, v_up: int, alt_fast: int) -> None:
        pivots: list[tuple[int, int, int, int, int]] = []
        seen_p: set[tuple[int, int, int, int]] = set()
        for pv in ((v_up, 137, fast, 171, 2), (v, 137, alt_fast, 171, 2)):
            if (
                (pv[0] != v or pv[2] != fast)
                and (pv[0], pv[2]) not in self.overlap_vf_pruned
                and pv[:4] not in self.overlap_seen_cells
                and pv[:4] not in seen_p
            ):
                pivots.append(pv)
                seen_p.add(pv[:4])
        if pivots:
            rest = [x for x in self.overlap_queue if x[:4] not in seen_p]
            self.overlap_queue = pivots + rest

    def _build_overlap_queue(self) -> None:
        if not self.allow_overlap:
            self._enter_fallback("overlap_unavailable")
            return
        if self.d_card_mv is not None:
            v0 = self._q(OVERLAP_TROUGH_TARGET - self.d_card_mv)
            v_list = _dedup_ints([v0, self._step_vid(v0, +1), self._step_vid(v0, +2), self._step_vid(v0, -1)])
        elif self.sent0_v is not None or self.cliff_v is not None:
            anchor = self.sent0_v if self.sent0_v is not None else self.cliff_v
            assert anchor is not None
            v0 = self._step_vid(anchor, +1)
            raw_vs = [v0, anchor, self._step_vid(v0, +1), self._step_vid(anchor, -1)]
            if self.cliff_v is not None and self.cliff_v not in raw_vs:
                raw_vs.append(self.cliff_v)
                raw_vs.append(self._step_vid(self.cliff_v, -2))
            v_list = _dedup_ints(raw_vs)
        else:
            v_list = _dedup_ints([self._q(v) for v in (388, 381, 394, 375)])

        q: list[tuple[int, int, int, int, int]] = []
        queued: set[tuple[int, int, int, int]] = set()

        def _push(cell: tuple[int, int, int, int, int]) -> None:
            key = cell[:4]
            if (cell[0], cell[2]) in self.overlap_vf_pruned:
                return
            if key not in self.overlap_seen_cells and key not in queued:
                q.append(cell)
                queued.add(key)

        # Interleave primary pw=137 across pinned tv=171 (fast=1 and fast=0) before unpinned tv=0
        # so safe pinned rise-edge waveforms run first and unpinned tv=0 is tried only afterward.
        v_primary = v_list[0]
        for cell in (
            (v_primary, 137, 1, 171, 3),
            (v_primary, 137, 0, 171, 3),
            (v_primary, 130, 0, 171, 2),
            (v_primary, 137, 1, 0, 2),
        ):
            _push(cell)
        for v in v_list:
            # Probe both fast=1 and fast=0 at primary pw=137 first at every voltage,
            # then compact short-dip overlap probes (s1=-130 pw=90/83 and s1=-90 pw=58),
            # before the wider s1=-177 pw sweeps.
            _push((v, 137, 1, 171, 3))
            _push((v, 137, 0, 171, 3))
            for spw in OVERLAP_SHORT_PWS:
                _push((v, spw, 1, 171, 2))
            _push((v, OVERLAP_SLOW_SHORT_PW, 0, 171, 2))
            for pw in OVERLAP_PW_FAST1:
                reps = 3 if pw in (137, 139, 135) else 2
                _push((v, pw, 1, 171, reps))
            for pw in OVERLAP_PW_FAST0:
                reps = 2
                _push((v, pw, 0, 171, reps))
        self.overlap_queue = q
        self.overlap_pass_shots = 0
        self.overlap_pass_hot = 0
        self.phase = "overlap_sweep"

    def _enter_fallback(self, reason: str) -> None:
        self.phase = "fast_fallback"
        self.last_reason = reason
        if self.d_card_mv is not None:
            v0 = self._q(327 - self.d_card_mv)
        elif self.sent0_v is not None:
            v0 = self.sent0_v
        elif self.cliff_v is not None:
            v0 = self.cliff_v
        else:
            v0 = self._q(375)
        vs = _dedup_ints([
            self._step_vid(v0, +1), v0, self._step_vid(v0, -1),
            self._step_vid(v0, -2), self._step_vid(v0, -3),
        ])
        q: list[tuple[str, int, int]] = [("fast_single", v, 3) for v in vs]
        if not self.latched_train:
            for v in vs[:3]:
                q.append(("train", v, 2))
            if self.allow_overlap:
                deep_vs = _dedup_ints([
                    self._q(v0),
                    self._step_vid(v0, -1),
                    self._step_vid(v0, -2),
                    self._step_vid(v0, -3),
                ])
                for v in deep_vs:
                    q.append(("deep_train", v, 2))
        # Compact non-overlapping fast=0 short/mid-pw probes: single shift (-19 mV) from known
        # cliff/trace, capped <= 356 mV, clamped to [effective_min_v, cliff], never empty or duplicated.
        has_ref = (self.d_card_mv is not None) or (self.sent0_v is not None) or (self.cliff_v is not None)
        if has_ref:
            v_cap = min(v0, self.max_v)
            base = min(self._q(v0 - SLOW_BAND_SHIFT_MV), self._q(356), v_cap)
            slow_band_vs = [
                v for v in _dedup_ints([base, self._step_vid(base, -1), self._step_vid(base, -2)])
                if self.effective_min_v <= v <= v_cap
            ]
            if not slow_band_vs:
                slow_band_vs = [self._q(v_cap)]
        else:
            base = self._q(356)
            slow_band_vs = _dedup_ints([base, self._step_vid(base, -1), self._step_vid(base, -2)])
        for v in slow_band_vs:
            q.append(("slow_short", v, 2))
        for v in slow_band_vs:
            q.append(("slow_mid", v, 2))
        self.fallback_queue = q

    def _make_shot(
        self,
        *,
        regime: str,
        v_dip_mv: int,
        td_us: int,
        pulses: int,
        pw_us: int,
        v_restore_mv: int,
        fast: int,
        delay_us: int,
        gap_us: int,
        tv_us: int,
        allow_overlap: bool,
        phase: str,
        reason: str,
    ):
        import adaptive_sampler as AS

        v_safe = self._q(v_dip_mv)
        if allow_overlap and not self.allow_overlap:
            allow_overlap = False
        if not allow_overlap:
            td_us, delay_us, pw_us = AS._legal_push2_td_delay(td_us, delay_us, pw_us)
        arm_key = (int(delay_us), int(pw_us))
        v_hint = round(OVERLAP_TROUGH_TARGET - self.d_card_mv, 1) if (self.d_card_mv is not None and regime == "push3_overlap") else (
            round(327.0 - self.d_card_mv, 1) if self.d_card_mv is not None else None
        )
        return AS.RegimeShot(
            regime=regime,
            v_dip_mv=v_safe,
            td_us=int(td_us),
            pulses=int(pulses),
            pw_us=int(pw_us),
            v_restore_mv=int(v_restore_mv),
            fast=int(fast),
            delay_us=int(delay_us),
            gap_us=int(gap_us),
            tv_us=int(tv_us),
            allow_overlap=bool(allow_overlap),
            arm_key=arm_key,
            phase=phase,
            v_hint=v_hint,
            reason=reason,
        )

    def next_shot(self):
        # 1. Verified per-die warm start
        if self.phase == "warm":
            if self.warm_remaining > 0 and self.warm_shot_cfg:
                c = self.warm_shot_cfg
                return self._make_shot(
                    regime=c["regime"], v_dip_mv=c["v_dip_mv"], td_us=c["td_us"],
                    pulses=c["pulses"], pw_us=c["pw_us"], v_restore_mv=c["v_restore_mv"],
                    fast=c["fast"], delay_us=c["delay_us"], gap_us=c["gap_us"],
                    tv_us=c["tv_us"], allow_overlap=c["allow_overlap"],
                    phase="warm", reason=self.last_reason or "warm_start",
                )
            if self.has_trace and self.d_card_mv is None:
                self.phase = "calibrate"
                self.last_reason = "warm_miss_calibrate"
            else:
                self.phase = "slow_cliff"
                self._build_slow_queue()
                self.last_reason = "warm_miss_slow_cliff"

        # 2. VRM trough calibration (single shallow first=0 shot at ~412 mV)
        if self.phase == "calibrate":
            if not self.has_trace or self.d_card_mv is not None:
                self.phase = "slow_cliff"
                self._build_slow_queue()
            else:
                v_cal = self._q(min(412, self.max_v))
                return self._make_shot(
                    regime="slow_edge", v_dip_mv=v_cal, td_us=62, pulses=1,
                    pw_us=198, v_restore_mv=750, fast=0, delay_us=117, gap_us=150,
                    tv_us=0, allow_overlap=False, phase="calibrate",
                    reason="calibrate_vrm_offset",
                )

        # 3. Shallow-to-deep analytical slow_edge cliff search
        if self.phase == "slow_cliff":
            if not self.slow_queue:
                if self.allow_overlap and self.cliff_seen:
                    self.last_reason = "slow_exhausted_escalate_overlap"
                    self._build_overlap_queue()
                else:
                    self._enter_fallback(
                        "slow_no_cliff_fast_fallback"
                        if (self.allow_overlap and not self.cliff_seen)
                        else "slow_exhausted_fallback"
                    )
            else:
                v_cur, _reps = self.slow_queue[0]
                return self._make_shot(
                    regime="slow_edge", v_dip_mv=v_cur, td_us=self._slow_td_for(v_cur), pulses=1,
                    pw_us=198, v_restore_mv=750, fast=0, delay_us=117, gap_us=150,
                    tv_us=0, allow_overlap=False, phase="slow_cliff",
                    reason=self.last_reason,
                )

        # 4. Automatic push3 overlap sweep (Card 6 & Card 61 class dies)
        if self.phase == "overlap_sweep":
            if not self.overlap_queue:
                self._enter_fallback("overlap_exhausted_fallback")
            else:
                v_cur, pw_cur, fast_cur, tv_cur, _reps = self.overlap_queue[0]
                return self._make_shot(
                    regime="push3_overlap", v_dip_mv=v_cur, td_us=_overlap_td_for_pw(pw_cur), pulses=1,
                    pw_us=pw_cur, v_restore_mv=_overlap_vr_for(pw_cur, fast_cur), fast=fast_cur, delay_us=117,
                    gap_us=150, tv_us=tv_cur, allow_overlap=True, phase="overlap_sweep",
                    reason=self.last_reason,
                )

        # 5. Legal push1/push2 fallback & multi-round wrap
        if not self.fallback_queue:
            self.cycle_round += 1
            self.slow_tried.clear()
            self.slow_outcomes.clear()
            self.slow_tds_tried.clear()
            self.sent0_boosted.clear()
            self.overlap_seen_cells.clear()
            self.overlap_boosted.clear()
            self.overlap_v_stats.clear()
            self.overlap_vf_poisons.clear()
            self.overlap_vf_stalls.clear()
            self.overlap_vf_hot.clear()
            self.overlap_vf_boosts.clear()
            self.overlap_vf_pruned.clear()
            self.fallback_hot_extended.clear()
            self.cliff_seen = False
            self.cliff_v = None
            self.cliff_kind = ""
            self.sent0_v = None
            self.rebound_under_streak = 0
            self.slow_stall01_streak = 0
            if self.allow_overlap and (self.cycle_round % 2 == 1):
                self.last_reason = "round_%d_overlap" % self.cycle_round
                self._build_overlap_queue()
                v_cur, pw_cur, fast_cur, tv_cur, _ = self.overlap_queue[0]
                return self._make_shot(
                    regime="push3_overlap", v_dip_mv=v_cur, td_us=_overlap_td_for_pw(pw_cur), pulses=1,
                    pw_us=pw_cur, v_restore_mv=_overlap_vr_for(pw_cur, fast_cur), fast=fast_cur, delay_us=117,
                    gap_us=150, tv_us=tv_cur, allow_overlap=True, phase="overlap_sweep",
                    reason=self.last_reason,
                )
            self.phase = "slow_cliff"
            self._build_slow_queue()
            self.last_reason = "round_%d_slow_cliff" % self.cycle_round
            v_cur, _ = self.slow_queue[0]
            return self._make_shot(
                regime="slow_edge", v_dip_mv=v_cur, td_us=self._slow_td_for(v_cur), pulses=1,
                pw_us=198, v_restore_mv=750, fast=0, delay_us=117, gap_us=150,
                tv_us=0, allow_overlap=False, phase="slow_cliff",
                reason=self.last_reason,
            )

        reg, v_fb, _reps = self.fallback_queue[0]
        if reg == "deep_train":
            return self._make_shot(
                regime="train", v_dip_mv=v_fb, td_us=-60, pulses=3, pw_us=198,
                v_restore_mv=750, fast=1, delay_us=330, gap_us=150, tv_us=0,
                allow_overlap=True, phase="fast_fallback", reason=self.last_reason,
            )
        if reg == "train":
            return self._make_shot(
                regime="train", v_dip_mv=v_fb, td_us=-60, pulses=3, pw_us=198,
                v_restore_mv=750, fast=1, delay_us=117, gap_us=150, tv_us=0,
                allow_overlap=False, phase="fast_fallback", reason=self.last_reason,
            )
        if reg == "slow_short":
            return self._make_shot(
                regime="slow_edge", v_dip_mv=v_fb, td_us=SLOW_SHORT_TD_US, pulses=1, pw_us=SLOW_SHORT_PW_US,
                v_restore_mv=SLOW_SHORT_VR_MV, fast=0, delay_us=SLOW_SHORT_DELAY_US, gap_us=150, tv_us=0,
                allow_overlap=False, phase="fast_fallback", reason=self.last_reason,
            )
        if reg == "slow_mid":
            return self._make_shot(
                regime="slow_edge", v_dip_mv=v_fb, td_us=SLOW_MID_TD_US, pulses=1, pw_us=SLOW_MID_PW_US,
                v_restore_mv=SLOW_MID_VR_MV, fast=0, delay_us=SLOW_MID_DELAY_US, gap_us=150, tv_us=0,
                allow_overlap=False, phase="fast_fallback", reason=self.last_reason,
            )
        return self._make_shot(
            regime="fast_single", v_dip_mv=v_fb, td_us=-60, pulses=1, pw_us=198,
            v_restore_mv=650, fast=1, delay_us=117, gap_us=150, tv_us=0,
            allow_overlap=False, phase="fast_fallback", reason=self.last_reason,
        )

    def _update_calibration(self, rshot, trace_summary: dict | None, is_first: bool) -> None:
        if is_first or trace_summary is None:
            return
        ok, trough_mv, base_mv, _why = validate_trace_summary(trace_summary, rshot.v_dip_mv)
        if not ok:
            self.probe_rejected += 1
            if self.probe_rejected >= 2 and self.d_card_mv is None:
                self.has_trace = False
                if self.phase == "calibrate":
                    self.phase = "slow_cliff"
                    self._build_slow_queue()
                    self.last_reason = "probe_off_fallback_untraced"
            return
        self.last_trough_mv = trough_mv
        self.last_base_mv = base_mv
        delta = float(trough_mv - rshot.v_dip_mv)
        self.d_samples.append(delta)
        if len(self.d_samples) > 32:
            self.d_samples = self.d_samples[-32:]
        self.d_card_mv = round(float(statistics.median(self.d_samples)), 1)

    def record(
        self,
        rshot,
        outcome: str,
        crc_byte: int | None = None,
        *,
        trace_summary: dict | None = None,
        is_first: bool = False,
        sent0: bool = False,
        gfw: int | None = None,
        latched: bool = False,
    ) -> None:
        self.t += 1
        if rshot.regime in self.regime_shots:
            self.regime_shots[rshot.regime] += 1
        if crc_byte is not None and (crc_byte & 0xFF) == 0x44:
            self.crc44_seen += 1
        if latched and rshot.regime == "train":
            self.latched_train = True

        shot_phase = self.phase
        self._update_calibration(rshot, trace_summary, is_first)

        # Normalize rich signal class
        sig = str(outcome or "under")
        if sent0:
            sig = "sent0"
        elif isinstance(gfw, int) and (gfw & 0xFF) != 0xFF:
            if (gfw & 0xFF) == 0x01:
                sig = "stall_01"
            else:
                sig = "stall_warm"

        if sig == "goldilocks":
            self.last_reason = "goldilocks_held"
            return

        # Handle phase transitions using the phase the shot was dispatched under
        if shot_phase == "warm":
            self.warm_remaining = max(0, self.warm_remaining - 1)
            if sig == "lost":
                self.warm_remaining = 0
                self.last_reason = "warm_lost_advance"
            elif self.warm_remaining == 0:
                self.last_reason = "warm_done_advance"
            if self.warm_remaining == 0:
                if self.has_trace and self.d_card_mv is None:
                    self.phase = "calibrate"
                else:
                    self.phase = "slow_cliff"
                    self._build_slow_queue()
            return

        if shot_phase == "calibrate":
            self.calibrate_attempts += 1
            if self.d_card_mv is not None:
                self.phase = "slow_cliff"
                self._build_slow_queue()
                self.last_reason = "calibrated_d=%.1f" % self.d_card_mv
            elif not self.has_trace:
                self.phase = "slow_cliff"
                self._build_slow_queue()
                self.last_reason = "probe_off_fallback_untraced"
            else:
                if trace_summary is None:
                    self.probe_rejected += 1
                if self.probe_rejected >= 2:
                    self.has_trace = False
                    self.phase = "slow_cliff"
                    self._build_slow_queue()
                    self.last_reason = "probe_off_fallback_untraced"
                elif self.calibrate_attempts >= MAX_CALIBRATION_SHOTS:
                    self.has_trace = False
                    self.phase = "slow_cliff"
                    self._build_slow_queue()
                    self.last_reason = "calibrate_cap_fallback_untraced"
                else:
                    self.last_reason = "calibrate_retry_trace"
            return

        if shot_phase == "slow_cliff":
            self._record_slow_cliff(rshot, sig, crc_byte)
            return

        if shot_phase == "overlap_sweep":
            self._record_overlap(rshot, sig)
            return

        self._record_fallback(rshot, sig)

    def _record_slow_cliff(self, rshot, sig: str, crc_byte: int | None) -> None:
        v = rshot.v_dip_mv
        self.slow_shots += 1
        self.slow_tried.add(v)
        self.slow_outcomes.setdefault(v, []).append(sig)
        td_val = int(rshot.td_us)
        tds_v = self.slow_tds_tried.setdefault(v, [])
        if td_val not in tds_v:
            tds_v.append(td_val)

        # Track shallow PCIe link-retrain drops (NOT deep over-dip!)
        is_shallow = (
            (self.last_trough_mv is not None and self.last_trough_mv > 355)
            or (self.d_card_mv is not None and (v + self.d_card_mv) > 355)
            or (self.d_card_mv is None and v >= 400)
        )
        if is_shallow:
            self.slow_shallow_total += 1
            if sig == "lost":
                self.slow_shallow_lost += 1

        # Pop or decrement current head
        if self.slow_queue and self.slow_queue[0][0] == v:
            cur_v, reps_left = self.slow_queue[0]
            if reps_left <= 1:
                self.slow_queue.pop(0)
            else:
                self.slow_queue[0] = (cur_v, reps_left - 1)

        if sig == "stall_01":
            self.slow_stall01_streak += 1
        else:
            self.slow_stall01_streak = 0

        # 1. Persistent shallow PCIe link drops -> pivot to td=-60 overlap/fast
        if self.slow_shallow_lost >= 4 and self.slow_shallow_total > 0 and (self.slow_shallow_lost / self.slow_shallow_total) >= 0.5:
            self.last_reason = "shallow_link_drops_pivot_overlap"
            if self.allow_overlap:
                self._build_overlap_queue()
            else:
                self._enter_fallback("shallow_link_drops_fast")
            return

        # 2. SENT0 hot cliff beacon -> focused dwell [v, v - 6.25, v - 12.5] (once per voltage)
        if sig == "sent0":
            self.cliff_seen = True
            self.cliff_v = max(self.cliff_v, v) if self.cliff_v is not None else v
            self.cliff_kind = "sent0"
            self.sent0_v = v
            self.rebound_under_streak = 0
            v_d1 = self._step_vid(v, -1)
            v_d2 = self._step_vid(v, -2)
            if v not in self.sent0_boosted:
                self.sent0_boosted.add(v)
                burst: list[tuple[int, int]] = [(v, 2)]
                if v_d1 != v:
                    burst.append((v_d1, 5))
                if v_d2 not in (v, v_d1):
                    burst.append((v_d2, 3))
                rest = [item for item in self.slow_queue if item[0] not in {b[0] for b in burst}]
                self.slow_queue = burst + rest
                self.last_reason = "sent0@%d_step_deeper_%d" % (v, v_d1)
            elif (
                len(self.slow_outcomes.get(v, ())) < len(SLOW_EDGE_TDS)
                and not (self.slow_queue and self.slow_queue[0][0] == v)
            ):
                self.slow_queue.insert(0, (v, 1))
                self.last_reason = "sent0@%d_td_sweep" % v
            else:
                self.last_reason = "sent0@%d_continue_burst" % v
            return

        # 3. GFW=0x309 / GFW=0x01 / CRC 0x57/0x77 compass -> 1-2 steps shallow of cliff -> step deeper
        if sig in ("stall_warm", "stall_01", "compass") or (sig == "warm" and crc_byte in (0x57, 0x77, 0x75)):
            shallow_crc55_stall = (
                sig == "stall_warm"
                and (crc_byte is None or crc_byte == 0x55)
                and (
                    (self.d_card_mv is not None and (v + self.d_card_mv) > 345)
                    or (self.d_card_mv is None and v >= 394)
                )
            )
            if not shallow_crc55_stall:
                self.cliff_seen = True
                self.cliff_v = max(self.cliff_v, v) if self.cliff_v is not None else v
                if not self.cliff_kind:
                    self.cliff_kind = "stall"
            self.rebound_under_streak = 0
            if sig == "stall_01" and (
                self.slow_stall01_streak >= SLOW_STALL01_ESCALATE
                or (
                    self.slow_stall01_streak >= 2
                    and crc_byte == 0x77
                    and not self._must_probe_375_before_escalate()
                )
            ):
                self.slow_stall01_streak = 0
                self.slow_queue = [item for item in self.slow_queue if item[0] != v]
                if self.allow_overlap:
                    self.last_reason = "slow_stall01_streak@%d_escalate_overlap" % v
                    self._build_overlap_queue()
                else:
                    self._enter_fallback("slow_stall01_streak_fallback")
                return
            v_next = self._step_vid(v, -1)
            # Never dwell forever on GFW=0x01 or shallow CRC=0x55 stalls; step deeper immediately
            cnt_here = len(self.slow_outcomes.get(v, []))
            if sig == "stall_01" or shallow_crc55_stall or cnt_here >= 2:
                self.slow_queue = [item for item in self.slow_queue if item[0] != v]
                if v_next != v and v_next not in self.slow_tried:
                    self.slow_queue.insert(0, (v_next, 4))
                self.last_reason = "%s@%d_step_deeper_%d" % (sig, v, v_next)
            else:
                self.last_reason = "%s@%d_probe_once_more" % (sig, v)
            return

        # 4. Non-monotonic rebound guard: clean under at v < cliff_v AFTER seeing cliff!
        if sig == "under" and self.cliff_seen and self.cliff_v is not None and v < self.cliff_v:
            self.rebound_under_streak += 1
            if self.rebound_under_streak >= 2:
                if self._must_probe_375_before_escalate():
                    if v > 375:
                        self.slow_queue = [item for item in self.slow_queue if item[0] != v]
                        if not self.slow_queue or self.slow_queue[0][0] != 375:
                            rest = [item for item in self.slow_queue if item[0] != 375]
                            self.slow_queue = [(375, 2)] + rest
                        self.last_reason = "rebound_under@%d_probe_375" % v
                    else:
                        if not self.slow_queue or self.slow_queue[0][0] != 375:
                            rest = [item for item in self.slow_queue if item[0] != 375]
                            self.slow_queue = [(375, 1)] + rest
                        self.last_reason = "rebound_under@375_confirm_td"
                    return
                self.last_reason = "rebound_under@%d_after_cliff@%d_escalate" % (v, self.cliff_v)
                if self.allow_overlap:
                    self._build_overlap_queue()
                else:
                    self._enter_fallback("rebound_under_fallback")
                return
            self.last_reason = "rebound_under_check@%d" % v
            return

        # 5. DSOV=0 partial or repeated poison -> too deep on slow_edge
        if sig in ("partial", "over", "poison") or (sig == "warm" and crc_byte not in (0x57, 0x77, 0x75)):
            self.cliff_seen = True
            self.cliff_v = max(self.cliff_v, v) if self.cliff_v is not None else v
            if self.cliff_kind != "sent0":
                self.cliff_kind = sig
            self.rebound_under_streak = 0
            poisons_here = sum(1 for x in self.slow_outcomes.get(v, []) if x in ("partial", "over", "poison", "warm"))
            if poisons_here >= 2 or sig == "partial":
                self.slow_queue = [item for item in self.slow_queue if item[0] != v]
                v_up = self._step_vid(v, +1)
                if v_up != v and v_up not in self.slow_tried:
                    self.slow_queue.insert(0, (v_up, 3))
                    self.last_reason = "%s@%d_step_shallower_%d" % (sig, v, v_up)
                elif self.allow_overlap:
                    self.last_reason = "%s@%d_escalate_overlap" % (sig, v)
                    self._build_overlap_queue()
                else:
                    self._enter_fallback("%s@%d_fallback" % (sig, v))
            else:
                self.last_reason = "%s@%d_retry" % (sig, v)
            return

        # 6. Recovered lost -> switch cell (Nov 80% post-lost clustering law)
        if sig == "lost":
            self.slow_queue = [item for item in self.slow_queue if item[0] != v]
            if (
                self.cliff_seen
                and self.cliff_v is not None
                and v < self.cliff_v
                and not self._must_probe_375_before_escalate()
            ):
                self.last_reason = "lost_below_cliff@%d_escalate" % v
                if self.allow_overlap:
                    self._build_overlap_queue()
                else:
                    self._enter_fallback("lost_below_cliff_fallback")
                return
            if self.cliff_seen and v > 375 and self._must_probe_375_before_escalate():
                if not self.slow_queue or self.slow_queue[0][0] != 375:
                    rest = [item for item in self.slow_queue if item[0] != 375]
                    self.slow_queue = [(375, 2)] + rest
            self.last_reason = "lost@%d_switch_cell" % v
            return

        # 7. Plain under before cliff -> after 2 clean unders, advance deeper
        self.rebound_under_streak = 0
        unders_here = sum(1 for x in self.slow_outcomes.get(v, []) if x == "under")
        if unders_here >= 2:
            self.slow_queue = [item for item in self.slow_queue if item[0] != v]
            self.last_reason = "under@%d_step_deeper" % v
        else:
            self.last_reason = "under@%d_confirm" % v

        # Budget guard: escalate to overlap after 28 slow_edge shots without hold
        if self.slow_shots >= 28 and self.allow_overlap:
            self.last_reason = "slow_budget_escalate_overlap"
            self._build_overlap_queue()

    def _maybe_cap_overlap_pass(self) -> bool:
        cap = OVERLAP_PASS_HOT_CAP if self.overlap_pass_hot > 0 else OVERLAP_PASS_SHOT_CAP
        if self.overlap_pass_shots >= cap:
            self.overlap_queue = []
            self._enter_fallback("overlap_budget_fallback")
            return True
        return False

    def _record_overlap(self, rshot, sig: str) -> None:
        v = rshot.v_dip_mv
        fast = rshot.fast
        key = (v, rshot.pw_us, fast, rshot.tv_us)
        self.overlap_seen_cells.add(key)
        self.overlap_pass_shots += 1

        if self.overlap_queue and self.overlap_queue[0][:4] == key:
            qv, qpw, qfast, qtv, reps = self.overlap_queue[0]
            if reps <= 1:
                self.overlap_queue.pop(0)
            else:
                self.overlap_queue[0] = (qv, qpw, qfast, qtv, reps - 1)

        vst = self.overlap_v_stats.setdefault(v, {"under": 0, "hot": 0, "poison": 0, "lost": 0})
        vst.setdefault("lost", 0)
        v_up = self._step_vid(v, +1)
        alt_fast = 0 if fast == 1 else 1

        # Hot signal in overlap (DSOV=0 partial, PLM/CRC warm, or SENT0):
        # bounded dwell around [pw, unseen in-band pw-2, pw+2] with per-(v, fast) boost and hot-wall caps.
        if sig in ("partial", "warm", "sent0"):
            vst["hot"] += 1
            self.overlap_pass_hot += 1
            self.overlap_cliff_v = max(self.overlap_cliff_v, v) if self.overlap_cliff_v is not None else v
            self.overlap_under_rebound = 0
            vf = (v, fast)
            hot_cnt = self.overlap_vf_hot.get(vf, 0) + 1
            self.overlap_vf_hot[vf] = hot_cnt
            if hot_cnt >= OVERLAP_MAX_HOT_PER_VF:
                self.overlap_vf_pruned.add(vf)
                self.overlap_queue = [x for x in self.overlap_queue if not (x[0] == v and x[2] == fast)]
                self._prepend_overlap_pivots(v, fast, v_up, alt_fast)
                self.last_reason = "overlap_hot_wall_prune@%d_f%d_pivot" % (v, fast)
                self._maybe_cap_overlap_pass()
                return
            boost_cnt = self.overlap_vf_boosts.get(vf, 0)
            if (
                key not in self.overlap_boosted
                and vf not in self.overlap_vf_pruned
                and boost_cnt < OVERLAP_MAX_BOOSTS_PER_VF
            ):
                self.overlap_boosted.add(key)
                self.overlap_vf_boosts[vf] = boost_cnt + 1
                bonus: list[tuple[int, int, int, int, int]] = []
                seen_b: set[tuple[int, int, int, int]] = set()
                c_self = (v, rshot.pw_us, fast, rshot.tv_us, 2)
                bonus.append(c_self)
                seen_b.add(c_self[:4])
                b_lo, b_hi = _overlap_boost_bounds(rshot.pw_us)
                for delta in (-2, 2):
                    p_adj = rshot.pw_us + delta
                    if not (b_lo <= p_adj <= b_hi):
                        continue
                    c = (v, p_adj, fast, rshot.tv_us, 2)
                    if (
                        c[:4] not in seen_b
                        and c[:4] not in self.overlap_seen_cells
                        and c[:4] not in self.overlap_boosted
                    ):
                        bonus.append(c)
                        seen_b.add(c[:4])
                if boost_cnt == 0:
                    for esc in ((v, rshot.pw_us, alt_fast, 171, 2), (v_up, rshot.pw_us, fast, rshot.tv_us, 2)):
                        if (
                            (esc[0] != v or esc[2] != fast)
                            and esc[:4] not in seen_b
                            and esc[:4] not in self.overlap_seen_cells
                            and (esc[0], esc[2]) not in self.overlap_vf_pruned
                        ):
                            bonus.append(esc)
                            seen_b.add(esc[:4])
                rest = [x for x in self.overlap_queue if x[:4] not in seen_b]
                self.overlap_queue = bonus + rest
                self.last_reason = "overlap_%s@%d_pw%d_dwell" % (sig, v, rshot.pw_us)
            else:
                self.last_reason = "overlap_%s@%d_pw%d_continue" % (sig, v, rshot.pw_us)
            self._maybe_cap_overlap_pass()
            return

        # Unresolved GFW stall in overlap forces a cold cycle when STALL_THROUGH=0:
        # never leave remaining reps of a stalling cell queued; prune (v, fast) on stall_01 or 2 stalls.
        if sig in ("stall_warm", "stall_01"):
            vst["hot"] += 1
            self.overlap_queue = [x for x in self.overlap_queue if x[:4] != key]
            vf = (v, fast)
            st_cnt = self.overlap_vf_stalls.get(vf, 0) + 1
            self.overlap_vf_stalls[vf] = st_cnt
            if sig == "stall_01" or st_cnt >= 2:
                self.overlap_vf_pruned.add(vf)
                self.overlap_queue = [x for x in self.overlap_queue if not (x[0] == v and x[2] == fast)]
                self._prepend_overlap_pivots(v, fast, v_up, alt_fast)
                self.last_reason = "overlap_stall_prune@%d_f%d_pivot" % (v, fast)
                self._maybe_cap_overlap_pass()
                return
            self.last_reason = "overlap_%s@%d_pw%d_drop" % (sig, v, rshot.pw_us)
            self._maybe_cap_overlap_pass()
            return

        # Recovered lost in overlap -> advance immediately to next cell (do NOT treat plain lost as hot!)
        if sig == "lost":
            vst["lost"] += 1
            self.overlap_queue = [x for x in self.overlap_queue if x[:4] != key]
            if vst["hot"] == 0 and vst["lost"] >= 3 and (vst["under"] + vst["lost"]) >= 6:
                self.overlap_vf_pruned.add((v, 0))
                self.overlap_vf_pruned.add((v, 1))
                self.overlap_queue = [x for x in self.overlap_queue if x[0] != v]
                self.last_reason = "overlap_cold_lost_skip@%d" % v
            else:
                self.last_reason = "overlap_lost@%d_pw%d_advance" % (v, rshot.pw_us)
            self._maybe_cap_overlap_pass()
            return

        # Poison or over in overlap -> drop remaining reps of this exact poisoned cell immediately
        # so it cannot repeat back-to-back and trip poison_streak; after >= 2 hits at (v, fast),
        # prune that too-hot (v, fast) and pivot to 1 VID shallower + alt_fast.
        if sig in ("poison", "over"):
            vst["hot"] += 1
            vst["poison"] += 1
            self.overlap_queue = [x for x in self.overlap_queue if x[:4] != key]
            self.overlap_cliff_v = max(self.overlap_cliff_v, v) if self.overlap_cliff_v is not None else v
            vf = (v, fast)
            cnt = self.overlap_vf_poisons.get(vf, 0) + 1
            self.overlap_vf_poisons[vf] = cnt
            if cnt >= 2:
                self.overlap_vf_pruned.add(vf)
                self.overlap_queue = [x for x in self.overlap_queue if not (x[0] == v and x[2] == fast)]
                self._prepend_overlap_pivots(v, fast, v_up, alt_fast)
                self.last_reason = "overlap_poison_prune@%d_f%d_pivot" % (v, fast)
                self._maybe_cap_overlap_pass()
                return
            self.last_reason = "overlap_%s@%d_pw%d_drop" % (sig, v, rshot.pw_us)
            self._maybe_cap_overlap_pass()
            return

        # Clean under: non-monotonic rebound guard + cold-voltage skip
        if sig == "under":
            vst["under"] += 1
            if self.overlap_cliff_v is not None and v < self.overlap_cliff_v:
                self.overlap_under_rebound += 1
                if self.overlap_under_rebound >= 2:
                    for x in self.overlap_queue:
                        if x[0] < self.overlap_cliff_v:
                            self.overlap_vf_pruned.add((x[0], x[2]))
                    self.overlap_queue = [x for x in self.overlap_queue if x[0] >= self.overlap_cliff_v]
                    self.last_reason = "overlap_rebound@%d_prune_deeper" % v
                    self._maybe_cap_overlap_pass()
                    return
            if vst["hot"] == 0 and (vst["under"] >= 8 or (vst["lost"] >= 3 and (vst["under"] + vst["lost"]) >= 6)):
                self.overlap_vf_pruned.add((v, 0))
                self.overlap_vf_pruned.add((v, 1))
                self.overlap_queue = [x for x in self.overlap_queue if x[0] != v]
                self.last_reason = "overlap_cold_skip@%d" % v
                self._maybe_cap_overlap_pass()
                return

        self.last_reason = "overlap_%s@%d_pw%d" % (sig, v, rshot.pw_us)
        self._maybe_cap_overlap_pass()

    def _record_fallback(self, rshot, sig: str) -> None:
        if rshot.regime == "train" and int(getattr(rshot, "delay_us", 117)) >= 300:
            shot_tag = "deep_train"
        elif rshot.regime == "slow_edge" and int(getattr(rshot, "delay_us", 117)) == 0:
            shot_tag = "slow_short"
        elif rshot.regime == "slow_edge" and int(getattr(rshot, "pw_us", 198)) < 160:
            shot_tag = "slow_mid"
        else:
            shot_tag = rshot.regime
        if self.fallback_queue and self.fallback_queue[0][0] == shot_tag and self.fallback_queue[0][1] == rshot.v_dip_mv:
            reg, v, reps = self.fallback_queue[0]
            if reps <= 1 or sig in ("lost", "stall_01", "stall_warm", "poison", "over"):
                self.fallback_queue.pop(0)
            else:
                self.fallback_queue[0] = (reg, v, reps - 1)
        if (
            rshot.regime == "fast_single"
            and sig in ("sent0", "warm", "partial")
            and rshot.v_dip_mv not in self.fallback_hot_extended
        ):
            self.fallback_hot_extended.add(rshot.v_dip_mv)
            v_deeper = self._step_vid(rshot.v_dip_mv, -1)
            queued_fast = {x[1] for x in self.fallback_queue if x[0] == "fast_single"}
            if v_deeper != rshot.v_dip_mv and v_deeper not in queued_fast and v_deeper not in self.fallback_hot_extended:
                insert_at = 0
                while insert_at < len(self.fallback_queue) and self.fallback_queue[insert_at][0] == "fast_single":
                    insert_at += 1
                self.fallback_queue.insert(insert_at, ("fast_single", v_deeper, 3))
        if self.latched_train:
            self.fallback_queue = [x for x in self.fallback_queue if x[0] not in ("train", "deep_train")]
        self.last_reason = "fallback_%s@%d" % (sig, rshot.v_dip_mv)

    def summary(self) -> dict:
        return {
            "mode": self.mode,
            "phase": self.phase,
            "t": self.t,
            "crc44_seen": self.crc44_seen,
            "d_card_mv": self.d_card_mv,
            "last_trough_mv": self.last_trough_mv,
            "last_base_mv": self.last_base_mv,
            "v_closed_mv": self.v_closed_mv,
            "effective_min_v": self.effective_min_v,
            "has_trace": self.has_trace,
            "cliff_seen": self.cliff_seen,
            "cliff_v": self.cliff_v,
            "last_reason": self.last_reason,
            "regimes": {k: {"shots": v} for k, v in self.regime_shots.items()},
        }

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "planner_class": "TroughPlanner",
            "mode": "trough",
            "min_v": self.min_v,
            "max_v": self.max_v,
            "allow_overlap": self.allow_overlap,
            "has_trace": self.has_trace,
            "seed_delay": self.seed_delay,
            "seed_pw": self.seed_pw,
            "die_id_sha256": self.die_id_sha256,
            "warm_start": self.warm_start,
            "v_closed_mv": self.v_closed_mv,
            "t": self.t,
            "crc44_seen": self.crc44_seen,
            "regime_shots": dict(self.regime_shots),
            "d_samples": list(self.d_samples),
            "d_card_mv": self.d_card_mv,
            "probe_rejected": self.probe_rejected,
            "calibrate_attempts": self.calibrate_attempts,
            "last_trough_mv": self.last_trough_mv,
            "last_base_mv": self.last_base_mv,
            "last_reason": self.last_reason,
            "latched_train": self.latched_train,
            "phase": self.phase,
            "warm_remaining": self.warm_remaining,
            "warm_shot_cfg": self.warm_shot_cfg,
            "slow_queue": [list(x) for x in self.slow_queue],
            "slow_tried": sorted(self.slow_tried),
            "slow_outcomes": {str(k): list(v) for k, v in self.slow_outcomes.items()},
            "slow_tds_tried": {str(k): list(v) for k, v in self.slow_tds_tried.items()},
            "slow_shots": self.slow_shots,
            "slow_shallow_total": self.slow_shallow_total,
            "slow_shallow_lost": self.slow_shallow_lost,
            "cliff_seen": self.cliff_seen,
            "cliff_v": self.cliff_v,
            "cliff_kind": self.cliff_kind,
            "sent0_v": self.sent0_v,
            "sent0_boosted": sorted(self.sent0_boosted),
            "rebound_under_streak": self.rebound_under_streak,
            "slow_stall01_streak": self.slow_stall01_streak,
            "overlap_queue": [list(x) for x in self.overlap_queue],
            "overlap_seen_cells": [list(x) for x in sorted(self.overlap_seen_cells)],
            "overlap_boosted": [list(x) for x in sorted(self.overlap_boosted)],
            "overlap_cliff_v": self.overlap_cliff_v,
            "overlap_under_rebound": self.overlap_under_rebound,
            "overlap_v_stats": {str(k): dict(val) for k, val in self.overlap_v_stats.items()},
            "overlap_vf_poisons": {"%d:%d" % (k[0], k[1]): int(val) for k, val in self.overlap_vf_poisons.items()},
            "overlap_vf_stalls": {"%d:%d" % (k[0], k[1]): int(val) for k, val in self.overlap_vf_stalls.items()},
            "overlap_vf_hot": {"%d:%d" % (k[0], k[1]): int(val) for k, val in self.overlap_vf_hot.items()},
            "overlap_vf_boosts": {"%d:%d" % (k[0], k[1]): int(val) for k, val in self.overlap_vf_boosts.items()},
            "overlap_vf_pruned": [list(x) for x in sorted(self.overlap_vf_pruned)],
            "overlap_pass_shots": self.overlap_pass_shots,
            "overlap_pass_hot": self.overlap_pass_hot,
            "fallback_queue": [list(x) for x in self.fallback_queue],
            "fallback_hot_extended": sorted(self.fallback_hot_extended),
            "cycle_round": self.cycle_round,
        }

    @classmethod
    def from_dict(
        cls,
        d: dict,
        *,
        rng: random.Random | None = None,
        min_v: int | None = None,
        max_v: int | None = None,
        expected_die_id_sha256: str = "",
        has_trace: bool | None = None,
        v_closed_mv: int | None = None,
    ) -> "TroughPlanner":
        saved_mode = str(d.get("mode") or "")
        saved_cls = str(d.get("planner_class") or "")
        if saved_mode != "trough":
            raise ValueError("TroughPlanner.from_dict refused non-trough mode %r" % (saved_mode,))
        if saved_cls not in ("", "TroughPlanner"):
            raise ValueError("TroughPlanner.from_dict refused conflicting planner_class %r" % (saved_cls,))

        want_die = str(expected_die_id_sha256 or "").strip().lower()
        saved_die = str(d.get("die_id_sha256") or "").strip().lower()
        if want_die and saved_die != want_die:
            raise ValueError("saved state die_id_sha256 %r does not match expected %r" % (saved_die, want_die))

        saved_lo = int(d.get("min_v", 338))
        saved_hi = int(d.get("max_v", 450))
        if saved_lo > saved_hi:
            raise ValueError("saved voltage range invalid: min_v=%d > max_v=%d" % (saved_lo, saved_hi))
        eff_lo = saved_lo if min_v is None else max(int(min_v), saved_lo)
        eff_hi = saved_hi if max_v is None else min(int(max_v), saved_hi)
        if eff_lo > eff_hi:
            raise ValueError(
                "saved voltage range [%d..%d] does not intersect plan bounds [%s..%s]"
                % (saved_lo, saved_hi, min_v, max_v)
            )

        eff_has_trace = bool(d.get("has_trace", False)) if has_trace is None else bool(has_trace)
        saved_vc = d.get("v_closed_mv")
        merged_vc = v_closed_mv
        if isinstance(saved_vc, (int, float)) and not isinstance(saved_vc, bool) and math.isfinite(saved_vc):
            merged_vc = max(int(saved_vc), int(merged_vc)) if merged_vc is not None else int(saved_vc)

        tp = cls(
            min_v=eff_lo,
            max_v=eff_hi,
            allow_overlap=bool(d.get("allow_overlap", False)),
            has_trace=eff_has_trace,
            seed_delay=int(d.get("seed_delay", 117)),
            seed_pw=int(d.get("seed_pw", 198)),
            warm_start=d.get("warm_start") if isinstance(d.get("warm_start"), dict) else None,
            die_id_sha256=saved_die,
            v_closed_mv=merged_vc,
            rng=rng,
        )
        tp.t = max(0, int(d.get("t", 0)))
        tp.crc44_seen = max(0, int(d.get("crc44_seen", 0)))
        raw_rs = d.get("regime_shots") if isinstance(d.get("regime_shots"), dict) else {}
        for k in tp.regime_shots:
            if k in raw_rs:
                tp.regime_shots[k] = max(0, int(raw_rs[k]))

        ds = [float(x) for x in (d.get("d_samples") or []) if isinstance(x, (int, float)) and -95.0 <= float(x) <= -5.0]
        if ds:
            tp.d_samples = ds[-32:]
            tp.d_card_mv = round(float(statistics.median(tp.d_samples)), 1)
        tp.probe_rejected = max(0, int(d.get("probe_rejected", 0)))
        tp.calibrate_attempts = max(0, int(d.get("calibrate_attempts", 0)))
        if isinstance(d.get("last_trough_mv"), (int, float)):
            tp.last_trough_mv = int(d["last_trough_mv"])
        if isinstance(d.get("last_base_mv"), (int, float)):
            tp.last_base_mv = int(d["last_base_mv"])
        tp.last_reason = str(d.get("last_reason") or tp.last_reason)
        tp.latched_train = bool(d.get("latched_train", False))
        tp.slow_shots = max(0, int(d.get("slow_shots", 0)))
        tp.slow_shallow_total = max(0, int(d.get("slow_shallow_total", 0)))
        tp.slow_shallow_lost = max(0, int(d.get("slow_shallow_lost", 0)))
        tp.cliff_seen = bool(d.get("cliff_seen", False))
        if isinstance(d.get("cliff_v"), (int, float)) and tp.effective_min_v <= int(d["cliff_v"]) <= tp.max_v:
            tp.cliff_v = int(d["cliff_v"])
        if isinstance(d.get("sent0_v"), (int, float)) and tp.effective_min_v <= int(d["sent0_v"]) <= tp.max_v:
            tp.sent0_v = int(d["sent0_v"])
        if "cliff_kind" in d:
            ck_saved = str(d.get("cliff_kind") or "")
            if ck_saved in ("", "stall", "sent0", "partial", "poison", "over", "warm", "legacy"):
                tp.cliff_kind = ck_saved
            elif tp.cliff_seen:
                tp.cliff_kind = "legacy"
        elif tp.cliff_seen:
            # Older saved state without cliff_kind behaves as before (no stall-only 375 exemption)
            tp.cliff_kind = "sent0" if tp.sent0_v is not None else "legacy"
        tp.sent0_boosted = {
            int(v) for v in (d.get("sent0_boosted") or [])
            if isinstance(v, (int, float)) and tp.effective_min_v <= int(v) <= tp.max_v
        }
        tp.rebound_under_streak = max(0, int(d.get("rebound_under_streak", 0)))
        tp.slow_stall01_streak = max(0, int(d.get("slow_stall01_streak", 0)))
        tp.cycle_round = max(0, int(d.get("cycle_round", 0)))

        # Restore and strictly clamp queues against current [effective_min_v, max_v] and allow_overlap
        tp.slow_tried = {
            int(v) for v in (d.get("slow_tried") or [])
            if isinstance(v, (int, float)) and tp.effective_min_v <= int(v) <= tp.max_v
        }
        raw_so = d.get("slow_outcomes") if isinstance(d.get("slow_outcomes"), dict) else {}
        tp.slow_outcomes = {}
        for k, vals in raw_so.items():
            try:
                vk = int(k)
            except (TypeError, ValueError):
                continue
            if tp.effective_min_v <= vk <= tp.max_v and isinstance(vals, list):
                tp.slow_outcomes[vk] = [str(x) for x in vals]

        raw_std = d.get("slow_tds_tried") if isinstance(d.get("slow_tds_tried"), dict) else {}
        tp.slow_tds_tried = {}
        for k, vals in raw_std.items():
            try:
                vk = int(k)
            except (TypeError, ValueError):
                continue
            if tp.effective_min_v <= vk <= tp.max_v and isinstance(vals, list):
                cleaned_tds: list[int] = []
                for x in vals:
                    try:
                        xi = int(x)
                    except (TypeError, ValueError):
                        continue
                    if xi not in cleaned_tds:
                        cleaned_tds.append(xi)
                if cleaned_tds:
                    tp.slow_tds_tried[vk] = cleaned_tds

        tp.slow_queue = [
            (int(it[0]), max(1, int(it[1])))
            for it in (d.get("slow_queue") or [])
            if isinstance(it, (list, tuple)) and len(it) == 2
            and tp.effective_min_v <= int(it[0]) <= tp.max_v
        ]

        if tp.allow_overlap:
            tp.overlap_queue = [
                (int(it[0]), int(it[1]), int(it[2]), int(it[3]), max(1, int(it[4])))
                for it in (d.get("overlap_queue") or [])
                if isinstance(it, (list, tuple)) and len(it) == 5
                and tp.effective_min_v <= int(it[0]) <= tp.max_v
                and 47 <= int(it[1]) <= 300
                and int(it[2]) in AS.FAST_ALLOWED
                and AS.T_REVERT_BOUNDS[0] <= int(it[3]) <= AS.T_REVERT_BOUNDS[1]
            ]
            tp.overlap_seen_cells = {
                (int(it[0]), int(it[1]), int(it[2]), int(it[3]))
                for it in (d.get("overlap_seen_cells") or [])
                if isinstance(it, (list, tuple)) and len(it) == 4
            }
            tp.overlap_boosted = {
                (int(it[0]), int(it[1]), int(it[2]), int(it[3]))
                for it in (d.get("overlap_boosted") or [])
                if isinstance(it, (list, tuple)) and len(it) == 4
            }
            if isinstance(d.get("overlap_cliff_v"), (int, float)) and tp.effective_min_v <= int(d["overlap_cliff_v"]) <= tp.max_v:
                tp.overlap_cliff_v = int(d["overlap_cliff_v"])
            tp.overlap_under_rebound = max(0, int(d.get("overlap_under_rebound", 0)))
            raw_ovs = d.get("overlap_v_stats") if isinstance(d.get("overlap_v_stats"), dict) else {}
            tp.overlap_v_stats = {}
            for k, vals in raw_ovs.items():
                try:
                    vk = int(k)
                except (TypeError, ValueError):
                    continue
                if tp.effective_min_v <= vk <= tp.max_v and isinstance(vals, dict):
                    tp.overlap_v_stats[vk] = {
                        "under": max(0, int(vals.get("under", 0))),
                        "hot": max(0, int(vals.get("hot", 0))),
                        "poison": max(0, int(vals.get("poison", 0))),
                        "lost": max(0, int(vals.get("lost", 0))),
                    }
            def _parse_vf_map(raw_map) -> dict[tuple[int, int], int]:
                out_m: dict[tuple[int, int], int] = {}
                if not isinstance(raw_map, dict):
                    return out_m
                for k, val in raw_map.items():
                    try:
                        ps = str(k).split(":")
                        if len(ps) != 2:
                            continue
                        vk, fk = int(ps[0]), int(ps[1])
                    except (TypeError, ValueError):
                        continue
                    if tp.effective_min_v <= vk <= tp.max_v and fk in AS.FAST_ALLOWED:
                        out_m[(vk, fk)] = max(0, int(val))
                return out_m

            tp.overlap_vf_poisons = _parse_vf_map(d.get("overlap_vf_poisons"))
            tp.overlap_vf_stalls = _parse_vf_map(d.get("overlap_vf_stalls"))
            tp.overlap_vf_hot = _parse_vf_map(d.get("overlap_vf_hot"))
            tp.overlap_vf_boosts = _parse_vf_map(d.get("overlap_vf_boosts"))
            tp.overlap_vf_pruned = {
                (int(it[0]), int(it[1]))
                for it in (d.get("overlap_vf_pruned") or [])
                if isinstance(it, (list, tuple)) and len(it) == 2
                and tp.effective_min_v <= int(it[0]) <= tp.max_v
                and int(it[1]) in AS.FAST_ALLOWED
            }
            tp.overlap_pass_shots = max(0, int(d.get("overlap_pass_shots", 0)))
            tp.overlap_pass_hot = max(0, int(d.get("overlap_pass_hot", 0)))
        else:
            tp.overlap_queue = []
            tp.overlap_seen_cells = set()

        allowed_fb = (
            ("fast_single", "train", "deep_train", "slow_short", "slow_mid")
            if tp.allow_overlap
            else ("fast_single", "train", "slow_short", "slow_mid")
        )
        tp.fallback_queue = [
            (str(it[0]), tp._q(int(it[1])), max(1, int(it[2])))
            for it in (d.get("fallback_queue") or [])
            if isinstance(it, (list, tuple)) and len(it) == 3
            and str(it[0]) in allowed_fb
            and tp.effective_min_v <= int(it[1]) <= tp.max_v
        ]
        tp.fallback_hot_extended = {
            int(v) for v in (d.get("fallback_hot_extended") or [])
            if isinstance(v, (int, float)) and tp.effective_min_v <= int(v) <= tp.max_v
        }

        saved_phase = str(d.get("phase") or "slow_cliff")
        if saved_phase == "overlap_sweep" and not tp.allow_overlap:
            saved_phase = "fast_fallback"
        if saved_phase not in ("warm", "calibrate", "slow_cliff", "overlap_sweep", "fast_fallback"):
            saved_phase = "slow_cliff"
        tp.phase = saved_phase
        tp.warm_remaining = max(0, int(d.get("warm_remaining", 0)))
        if tp.warm_shot_cfg is None:
            tp.warm_remaining = 0
        if tp.phase == "warm" and (tp.warm_remaining == 0 or tp.warm_shot_cfg is None):
            if tp.has_trace and tp.d_card_mv is None and tp.calibrate_attempts < MAX_CALIBRATION_SHOTS:
                tp.phase = "calibrate"
            else:
                tp.phase = "slow_cliff"
                if not tp.slow_queue:
                    tp._build_slow_queue()
        if tp.phase == "calibrate" and (
            not tp.has_trace or tp.d_card_mv is not None or tp.calibrate_attempts >= MAX_CALIBRATION_SHOTS
        ):
            if tp.d_card_mv is None and tp.calibrate_attempts >= MAX_CALIBRATION_SHOTS:
                tp.has_trace = False
            tp.phase = "slow_cliff"
            if not tp.slow_queue:
                tp._build_slow_queue()
        if tp.phase == "slow_cliff" and not tp.slow_queue:
            if tp.slow_tried:
                raw_vs = [tp._q(t_mv - tp.d_card_mv) for t_mv in SLOW_TROUGH_TARGETS] if tp.d_card_mv is not None else [tp._q(v) for v in SLOW_UNTRACED_VIDS]
                if all(v in tp.slow_tried for v in _dedup_ints(raw_vs)):
                    if tp.allow_overlap and tp.cliff_seen:
                        tp.last_reason = "slow_exhausted_escalate_overlap"
                        tp._build_overlap_queue()
                    else:
                        tp._enter_fallback(
                            "slow_no_cliff_fast_fallback"
                            if (tp.allow_overlap and not tp.cliff_seen)
                            else "slow_exhausted_fallback"
                        )
                else:
                    tp._build_slow_queue()
            else:
                tp._build_slow_queue()
        if tp.phase == "overlap_sweep" and not tp.overlap_queue:
            if tp.overlap_seen_cells or tp.overlap_vf_pruned:
                tp._enter_fallback("overlap_exhausted_fallback")
            else:
                tp._build_overlap_queue()
        return tp
