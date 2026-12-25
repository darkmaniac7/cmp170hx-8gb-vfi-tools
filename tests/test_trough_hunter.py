#!/usr/bin/env python3
"""Unit, safety, clean-staging, subprocess, and offline simulator tests for TroughPlanner.

Note on evidentiary scope:
- Card-profile convergence tests below run against deterministic offline simulator
  models parameterized from archived measurements; they verify state-machine logic
  and invariants only and do NOT claim live hardware qualification or reboot savings.
- Archive-dataset checks verify recorded field bounds against validate_trace_summary.
"""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import csv
import contextlib
import io
import json
import os
import random
import re
from unittest import mock
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (
    os.path.join(ROOT, "tools", "hunter"),
    os.path.join(ROOT, "tools", "cimp"),
    os.path.join(ROOT, "tools", "burn"),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import adaptive_sampler as AS  # noqa: E402
import cimp  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_ui as ui  # noqa: E402
import goldilocks_hunt as gh  # noqa: E402
import trough_hunter as TH  # noqa: E402


# Offline simulator card profiles parameterized from archived Nov + Dec hardware observations.
CARD_PROFILES = {
    "a1_cardD": {
        "d_card_mv": -41.0,
        "slow_win_trough": (331, 336),
        "slow_stall_trough": (337, 344),
        "slow_rebound": False,
        "overlap_win": None,
    },
    "a2_card6": {
        "d_card_mv": -58.0,
        "slow_win_trough": None,
        "slow_poison_trough": (325, 336),
        "slow_rebound_trough": (312, 324),
        "slow_rebound": True,
        "overlap_win": {"trough": (330, 340), "fast": 0, "pws": (130, 137, 157)},
    },
    "a3_card4": {
        "d_card_mv": -57.0,
        "slow_win_trough": (315, 322),
        "slow_sent0_trough": (323, 332),
        "slow_rebound": False,
        "overlap_win": None,
    },
    "a4_cardC2": {
        "d_card_mv": -59.0,
        "slow_win_trough": (306, 314),
        "slow_sent0_trough": (315, 326),
        "slow_rebound": False,
        "overlap_win": None,
    },
    "a5_card41": {
        "d_card_mv": -59.0,
        "slow_win_trough": (319, 326),
        "slow_stall_trough": (327, 336),
        "slow_rebound": False,
        "overlap_win": None,
    },
    "a6_card2F": {
        "d_card_mv": -48.0,
        "slow_win_trough": (321, 329),
        "slow_sent0_trough": (330, 335),
        "slow_stall_trough": (336, 349),
        "slow_shallow_lost_rate": 0.25,
        "slow_rebound": False,
        "overlap_win": None,
    },
    "a7_card61": {
        "d_card_mv": -45.0,
        "slow_win_trough": None,
        "slow_sent0_trough": (327, 333),
        "slow_rebound_trough": (318, 326),
        "slow_rebound": True,
        "overlap_win": {"trough": (331, 341), "fast": 1, "pws": (137,), "partial_pws": (135, 137, 139, 141)},
    },
    "a8_card01": {
        "d_card_mv": -43.0,
        "slow_win_trough": (323, 329),
        "slow_stall_trough": (330, 336),
        "slow_rebound": False,
        "overlap_win": None,
    },
}


def simulate_shot(card_cfg: dict, rshot: AS.RegimeShot, shot_idx: int, rng: random.Random):
    """Deterministic offline simulator for one first=0 shot on a parameterized card profile."""
    d_mv = card_cfg["d_card_mv"]
    trough = int(round(rshot.v_dip_mv + d_mv))
    trace_sum = {
        "n": 7100,
        "base_mv": 756,
        "trough_mv": trough,
        "us_below_base_minus_100": 1160.0,
        "us_below_450": 190.0,
        "us_below_420": 184.0,
    }
    if rshot.regime == "slow_edge":
        if trough > 355 and card_cfg.get("slow_shallow_lost_rate", 0.0) > 0:
            if rng.random() < card_cfg["slow_shallow_lost_rate"]:
                return "lost", None, False, None, trace_sum
        win = card_cfg.get("slow_win_trough")
        if win and win[0] <= trough <= win[1]:
            return "goldilocks", 0x55, False, 0x3FF, trace_sum
        s0 = card_cfg.get("slow_sent0_trough")
        if s0 and s0[0] <= trough <= s0[1]:
            return "under", 0x55, True, 0x3FF, trace_sum
        st = card_cfg.get("slow_stall_trough")
        if st and st[0] <= trough <= st[1]:
            return "warm", 0x55, False, 0x309, trace_sum
        ps = card_cfg.get("slow_poison_trough")
        if ps and ps[0] <= trough <= ps[1]:
            return "over", None, False, None, trace_sum
        rb = card_cfg.get("slow_rebound_trough")
        if rb and rb[0] <= trough <= rb[1]:
            return "under", 0x55, False, 0x3FF, trace_sum
        if trough < 305:
            return "lost", None, False, None, trace_sum
        return "under", 0x55, False, 0x3FF, trace_sum

    if rshot.regime == "push3_overlap":
        ov = card_cfg.get("overlap_win")
        if ov and ov["trough"][0] <= trough <= ov["trough"][1]:
            if rshot.fast == ov["fast"] and rshot.pw_us in ov["pws"]:
                if rshot.pw_us in ov.get("partial_pws", ()) and (shot_idx % 2 == 0):
                    return "partial", 0x00, False, 0x3FF, trace_sum
                return "goldilocks", 0x55, False, 0x3FF, trace_sum
            if rshot.pw_us in ov.get("partial_pws", ()):
                return "partial", 0x00, False, 0x3FF, trace_sum
            if rshot.fast == ov["fast"]:
                return "over", None, False, None, trace_sum
        return "under", 0x55, False, 0x3FF, trace_sum

    return "under", 0x55, False, 0x3FF, trace_sum


class TestTroughHunterCore(unittest.TestCase):
    def test_validate_trace_summary_rejects_probe_off_and_bad_values(self):
        ok, tr, bs, why = TH.validate_trace_summary({"n": 7120, "base_mv": 756, "trough_mv": 327}, 375)
        self.assertTrue(ok)
        self.assertEqual((tr, bs, why), (327, 756, "ok"))

        ok_p, _, _, why_p = TH.validate_trace_summary({"n": 7100, "base_mv": 1200, "trough_mv": 950}, 375)
        self.assertFalse(ok_p)
        self.assertEqual(why_p, "base_out_of_range")

        ok_t, _, _, why_t = TH.validate_trace_summary({"n": 7100, "base_mv": 750, "trough_mv": 380}, 375)
        self.assertFalse(ok_t)
        self.assertEqual(why_t, "trough_out_of_range")

        self.assertFalse(TH.validate_trace_summary({"n": 10, "base_mv": 750, "trough_mv": 330}, 375)[0])
        self.assertFalse(TH.validate_trace_summary({"n": 100, "base_mv": float("nan"), "trough_mv": 330}, 375)[0])

    def test_first_shot_never_corrupts_d_card_and_probe_off_falls_back(self):
        pl = TH.TroughPlanner(min_v=338, max_v=450, allow_overlap=True, has_trace=True, rng=random.Random(1))
        self.assertEqual(pl.phase, "calibrate")
        s1 = pl.next_shot()
        pl.record(s1, "under", trace_summary={"n": 7100, "base_mv": 700, "trough_mv": s1.v_dip_mv - 12}, is_first=True)
        self.assertIsNone(pl.d_card_mv)

        pl.record(s1, "under", trace_summary={"n": 7100, "base_mv": 1250, "trough_mv": 1100}, is_first=False)
        self.assertIsNone(pl.d_card_mv)
        pl.record(s1, "under", trace_summary={"n": 7100, "base_mv": 1250, "trough_mv": 1100}, is_first=False)
        self.assertFalse(pl.has_trace)
        self.assertEqual(pl.phase, "slow_cliff")
        self.assertIsNone(pl.d_card_mv)

    def test_simulated_8_card_profiles_converge_traced_and_untraced(self):
        """Offline simulator state-machine check (not live hardware qualification)."""
        for has_trace in (True, False):
            for name, cfg in CARD_PROFILES.items():
                with self.subTest(card=name, has_trace=has_trace):
                    pl = TH.TroughPlanner(
                        min_v=338, max_v=450, allow_overlap=True,
                        has_trace=has_trace, rng=random.Random(42),
                    )
                    sim_rng = random.Random(101)
                    hit_shot = None
                    hit_idx = None
                    for i in range(1, 140):
                        rshot = pl.next_shot()
                        self.assertGreaterEqual(rshot.v_dip_mv, 338)
                        self.assertLessEqual(rshot.v_dip_mv, 450)
                        out, crc, sent0, gfw, t_sum = simulate_shot(cfg, rshot, i, sim_rng)
                        pl.record(
                            rshot, out, crc_byte=crc,
                            trace_summary=t_sum if has_trace else None,
                            is_first=False, sent0=sent0, gfw=gfw,
                        )
                        if out == "goldilocks":
                            hit_shot = rshot
                            hit_idx = i
                            break
                    self.assertIsNotNone(hit_shot, "simulated profile %s (has_trace=%s) failed" % (name, has_trace))
                    if has_trace:
                        self.assertIsNotNone(pl.d_card_mv)
                        self.assertAlmostEqual(pl.d_card_mv, cfg["d_card_mv"], delta=2.0)
                        self.assertLessEqual(hit_idx, 55)
                    if cfg["overlap_win"] is not None:
                        self.assertEqual(hit_shot.regime, "push3_overlap")
                    else:
                        self.assertEqual(hit_shot.regime, "slow_edge")

    def test_non_monotonic_rebound_stops_downward_descent_and_escalates(self):
        pl = TH.TroughPlanner(min_v=338, max_v=450, allow_overlap=True, has_trace=False, rng=random.Random(7))
        pl.slow_queue = [(381, 1), (375, 4), (369, 4), (362, 4)]
        s0 = pl.next_shot()
        self.assertEqual(s0.v_dip_mv, 381)
        pl.record(s0, "under", sent0=True)
        for _ in range(2):
            sx = pl.next_shot()
            pl.record(sx, "under")
        s_rebound1 = pl.next_shot()
        self.assertEqual(s_rebound1.v_dip_mv, 375)
        pl.record(s_rebound1, "under")
        s_rebound2 = pl.next_shot()
        self.assertEqual(s_rebound2.v_dip_mv, 375)
        pl.record(s_rebound2, "under")
        self.assertEqual(pl.phase, "overlap_sweep")
        self.assertIn("rebound_under", pl.last_reason)
        s_ov = pl.next_shot()
        self.assertEqual(s_ov.regime, "push3_overlap")
        self.assertTrue(s_ov.allow_overlap)

    def test_shallow_pcie_link_drops_pivot_to_overlap_instead_of_backing_off(self):
        pl = TH.TroughPlanner(min_v=338, max_v=450, allow_overlap=True, has_trace=False, rng=random.Random(9))
        pl.slow_queue = [(450, 2), (431, 2), (419, 2), (412, 2), (406, 2)]
        for _ in range(4):
            sh = pl.next_shot()
            pl.record(sh, "lost", trace_summary={"n": 7100, "base_mv": 755, "trough_mv": sh.v_dip_mv - 48})
        self.assertEqual(pl.phase, "overlap_sweep")
        self.assertIn("shallow_link_drops", pl.last_reason)

    def test_p1_4_and_p2_1_conflicting_metadata_rejected_and_narrow_interval_preserved(self):
        die_a = "a" * 64
        # P1 #4: conflicting mode='turbo' + planner_class='TroughPlanner' MUST raise ValueError
        pl_t = TH.TroughPlanner(min_v=362, max_v=394, allow_overlap=True, die_id_sha256=die_a, rng=random.Random(3))
        bad_meta = pl_t.to_dict()
        bad_meta["mode"] = "turbo"
        bad_meta["planner_class"] = "TroughPlanner"
        with self.assertRaises(ValueError):
            AS.planner_from_dict(bad_meta, expected_mode="turbo", expected_die_id_sha256=die_a)
        with self.assertRaises(ValueError):
            AS.planner_from_dict(bad_meta, expected_mode="trough", expected_die_id_sha256=die_a)

        # Operator-selected mode mismatch MUST raise ValueError
        valid_t = pl_t.to_dict()
        with self.assertRaises(ValueError):
            AS.planner_from_dict(valid_t, expected_mode="turbo", expected_die_id_sha256=die_a)

        # P2 #1: narrower saved interval [362..394] under wider plan [338..450] MUST stay [362..394]
        restored = AS.planner_from_dict(
            valid_t, min_v=338, max_v=450, expected_mode="trough", expected_die_id_sha256=die_a,
        )
        self.assertIsInstance(restored, TH.TroughPlanner)
        self.assertEqual((restored.min_v, restored.max_v), (362, 394))
        for _ in range(15):
            sh = restored.next_shot()
            self.assertGreaterEqual(sh.v_dip_mv, 362)
            self.assertLessEqual(sh.v_dip_mv, 394)
            restored.record(sh, "under")

        # Die mismatch must refuse restore
        with self.assertRaises(ValueError):
            AS.planner_from_dict(valid_t, expected_mode="trough", expected_die_id_sha256="b" * 64)

    def test_rc4_v_closed_floor_prevents_repeating_closed_voltage_and_persists(self):
        pl = TH.TroughPlanner(
            min_v=338, max_v=450, allow_overlap=True, has_trace=False,
            warm_start={"regime": "slow_edge", "v_dip_mv": 350, "d_card_mv": -58.0},
            v_closed_mv=350, rng=random.Random(5),
        )
        self.assertGreater(pl.effective_min_v, 350)
        for _ in range(25):
            sh = pl.next_shot()
            self.assertGreater(sh.v_dip_mv, 350)
            pl.record(sh, "under")

        die_a = "a" * 64
        pl.die_id_sha256 = die_a
        d = pl.to_dict()
        d["allow_overlap"] = False
        restored = AS.planner_from_dict(d, min_v=350, max_v=412, expected_mode="trough", expected_die_id_sha256=die_a)
        self.assertFalse(restored.allow_overlap)
        self.assertEqual(restored.v_closed_mv, 350)
        self.assertEqual(restored.overlap_queue, [])
        for _ in range(15):
            sh = restored.next_shot()
            self.assertFalse(sh.allow_overlap)
            self.assertGreater(sh.v_dip_mv, 350)
            self.assertLessEqual(sh.v_dip_mv, 412)
            restored.record(sh, "under")

    def test_archived_empirical_datasets_match_trough_bounds(self):
        dec_path = os.environ.get("CIMP_EMPIRICAL_DEC_JSONL", "")
        nov_path = os.environ.get("CIMP_EMPIRICAL_NOV_CSV", "")
        if not (os.path.isfile(dec_path) and os.path.isfile(nov_path)):
            self.skipTest("archived lab datasets not present on this host")

        dec_recs = [json.loads(ln) for ln in open(dec_path, encoding="utf-8") if ln.strip()]
        dec_golds = [r for r in dec_recs if r.get("kind") == "goldilocks"]
        self.assertGreaterEqual(len(dec_golds), 19)
        for g in dec_golds:
            if g.get("temp_start") is not None:
                self.assertGreaterEqual(g["temp_start"], 350)
                self.assertLessEqual(g["temp_start"], 395)
            if g.get("trough_mv") is not None and g.get("first") == 0:
                ok, tr, _bs, why = TH.validate_trace_summary(
                    {"n": 7000, "base_mv": g["base_mv"], "trough_mv": g["trough_mv"]}, g["v"],
                )
                self.assertTrue(ok, (g, why))
                self.assertGreaterEqual(tr, 305)
                self.assertLessEqual(tr, 345)

        nov_rows = list(csv.DictReader(open(nov_path, encoding="utf-8")))
        self.assertGreaterEqual(len(nov_rows), 7000)
        nov_traced_golds = [
            r for r in nov_rows
            if r.get("sig_goldilocks") == "1" and r.get("trough_mv") and r.get("base_mv")
        ]
        self.assertGreaterEqual(len(nov_traced_golds), 8)
        for r in nov_traced_golds:
            tr = int(float(r["trough_mv"]))
            bs = int(float(r["base_mv"]))
            ok, _, _, why = TH.validate_trace_summary({"n": 7000, "base_mv": bs, "trough_mv": tr}, int(float(r["v"])))
            self.assertTrue(ok, (r["run"], why))
            self.assertGreaterEqual(tr, 305)
            self.assertLessEqual(tr, 345)


class TestTroughRunnerCLIAndUI(unittest.TestCase):
    def _stage_clean_runner(self, stage_dir: str, *, include_trough: bool = True) -> str:
        """Copy ONLY the exact staged inventory transferred by bootrun.sh into an isolated dir."""
        mapping = [
            (os.path.join(ROOT, "tools", "runner", "adaptive_shots.py"), "bisect_shots.py"),
            (os.path.join(ROOT, "tools", "runner", "park.py"), "park.py"),
            (os.path.join(ROOT, "tools", "runner", "preflight.py"), "preflight.py"),
            (os.path.join(ROOT, "tools", "vfi_snap.py"), "vfi_snap.py"),
            (os.path.join(ROOT, "tools", "vfi_common.py"), "vfi_common.py"),
            (os.path.join(ROOT, "tools", "cardlock.py"), "cardlock.py"),
            (os.path.join(ROOT, "tools", "hunter", "adaptive_sampler.py"), "adaptive_sampler.py"),
            (os.path.join(ROOT, "tools", "runner", "fast_shot.py"), "fast_shot.py"),
        ]
        if include_trough:
            mapping.append((os.path.join(ROOT, "tools", "hunter", "trough_hunter.py"), "trough_hunter.py"))
        for src, dst_name in mapping:
            shutil.copy2(src, os.path.join(stage_dir, dst_name))
        return os.path.join(stage_dir, "bisect_shots.py")

    def test_p1_5_bootrun_stages_trough_hunter_and_isolated_staging_preflight(self):
        # Verify bootrun.sh explicitly stages trough_hunter.py alongside adaptive_sampler.py
        br_txt = open(os.path.join(ROOT, "tools", "runner", "bootrun.sh"), encoding="utf-8").read()
        self.assertIn("trough_hunter.py", br_txt)

        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        die_sha = "d" * 64

        # 1. Clean staged inventory WITH trough_hunter.py runs from an isolated directory outside the repo
        with tempfile.TemporaryDirectory() as td:
            staged_dir = os.path.join(td, "staged")
            os.makedirs(staged_dir)
            staged_runner = self._stage_clean_runner(staged_dir, include_trough=True)
            ev_log = os.path.join(td, "events")
            win_p = os.path.join(td, "win.json")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": ev_log,
                "FAKE_SHOTS": "u,u,g",
                "FAKE_V": "clk=400 MHz  nvvdd=0.7180 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3-debug",
                "FAKE_TRACE_DELTA": "-48",
                "FLOOR": "338",
                "SHOTCAP": "10",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td, "pico.lock"),
                "ADAPT_STATE": os.path.join(td, "state.json"),
                "ADAPT_WIN": win_p,
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "boot-budget.json"),
                "VERIFIED_DIE_SHA256": die_sha,
            }
            cfg = {"mode": "trough", "min_v": 338, "max_v": 450, "allow_overlap": True, "die_id_sha256": die_sha}
            p = subprocess.run(
                [sys.executable, "-I", drive, staged_runner, "card a6", json.dumps(cfg)],
                env=env, cwd=td, capture_output=True, text=True, timeout=30,
            )
            out = p.stdout + p.stderr
            self.assertEqual(p.returncode, 0, out)
            self.assertIn(">>> GOLDILOCKS HELD", out)

        # 2. Missing trough_hunter.py MUST fail device-free (rc=2) with ZERO Pico or BAR0 events!
        with tempfile.TemporaryDirectory() as td_miss:
            staged_dir = os.path.join(td_miss, "staged")
            os.makedirs(staged_dir)
            staged_runner = self._stage_clean_runner(staged_dir, include_trough=False)
            ev_log = os.path.join(td_miss, "events")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": ev_log,
                "FAKE_SHOTS": "u,g",
                "FLOOR": "338",
                "SHOTCAP": "10",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td_miss, "pico.lock"),
                "ADAPT_STATE": os.path.join(td_miss, "state.json"),
                "ADAPT_WIN": os.path.join(td_miss, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td_miss, "boot-budget.json"),
            }
            cfg = {"mode": "trough", "min_v": 338, "max_v": 450, "allow_overlap": True}
            p_m = subprocess.run(
                [sys.executable, "-I", drive, staged_runner, "card a6", json.dumps(cfg)],
                env=env, cwd=td_miss, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p_m.returncode, 2, p_m.stdout + p_m.stderr)
            self.assertIn("missing trough_hunter.py", p_m.stdout + p_m.stderr)
            self.assertFalse(os.path.exists(ev_log), "staged import mismatch touched hardware!")

        # 3. P1 #4 pre-device conflict check: conflicting saved state metadata MUST fail rc=2 with ZERO hardware access
        with tempfile.TemporaryDirectory() as td_conf:
            staged_dir = os.path.join(td_conf, "staged")
            os.makedirs(staged_dir)
            staged_runner = self._stage_clean_runner(staged_dir, include_trough=True)
            ev_log = os.path.join(td_conf, "events")
            bad_state = os.path.join(td_conf, "state.json")
            with open(bad_state, "w", encoding="utf-8") as fh:
                json.dump({"mode": "turbo", "planner_class": "TroughPlanner", "min_v": 338, "max_v": 450}, fh)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": ev_log,
                "FAKE_SHOTS": "u,g",
                "FLOOR": "338",
                "SHOTCAP": "10",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td_conf, "pico.lock"),
                "ADAPT_STATE": bad_state,
                "ADAPT_WIN": os.path.join(td_conf, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td_conf, "boot-budget.json"),
            }
            cfg = {"mode": "turbo", "min_v": 338, "max_v": 450, "allow_overlap": True}
            p_c = subprocess.run(
                [sys.executable, "-I", drive, staged_runner, "card a6", json.dumps(cfg)],
                env=env, cwd=td_conf, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p_c.returncode, 2, p_c.stdout + p_c.stderr)
            self.assertIn("metadata conflict", p_c.stdout + p_c.stderr)
            self.assertFalse(os.path.exists(ev_log), "conflicting saved state touched hardware!")

        # 4. P1 #5 launcher preflight: goldilocks_hunt.py run --execute refuses trough when bootrun lacks trough_hunter.py
        with tempfile.TemporaryDirectory() as td_br:
            bad_br = os.path.join(td_br, "bad_bootrun.sh")
            marker = os.path.join(td_br, "bootrun_ran")
            with open(bad_br, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/bash\n# stages adaptive_sampler.py only\ntouch " + marker + "\nexit 0\n")
            os.chmod(bad_br, 0o755)
            plan_p = os.path.join(td_br, "trough.json")
            p_gen = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"),
                 "adaptive", "--mode", "trough", "--out", plan_p],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_gen.returncode, 0, p_gen.stdout + p_gen.stderr)
            p_br = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"),
                 "run", plan_p, "--card", "a6", "--execute", "--bootrun", bad_br,
                 "--log-dir", os.path.join(td_br, "logs")],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_br.returncode, 2, p_br.stdout + p_br.stderr)
            self.assertIn("staged inventory preflight failed", p_br.stdout + p_br.stderr)
            self.assertFalse(os.path.exists(marker), "bootrun executed despite missing trough_hunter.py!")

    def test_adaptive_runner_trough_trace_dsov0_mistimed_boot_temp_and_stalls(self):
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")

        def run_trough(shots_csv, extra_cfg=None, **extra_env):
            with tempfile.TemporaryDirectory() as td:
                die_sha = "d" * 64
                win_p = os.path.join(td, "win.json")
                env = {
                    k: v for k, v in os.environ.items()
                    if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_", "POISON_", "TRACE"))
                }
                env.update({
                    "FAKE_LOG": os.path.join(td, "events"),
                    "FAKE_SHOTS": shots_csv,
                    "FAKE_V": "clk=400 MHz  nvvdd=0.7180 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3-debug",
                    "FLOOR": "338",
                    "SHOTCAP": "12",
                    "VFI_BDF": "0000:05:00.0",
                    "VFI_PORT": "/dev/null",
                    "VFI_PICO_LOCK": os.path.join(td, "pico.lock"),
                    "ADAPT_STATE": os.path.join(td, "state.json"),
                    "ADAPT_WIN": win_p,
                    "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "boot-budget.json"),
                    "VERIFIED_DIE_SHA256": die_sha,
                    "SHOOT_THROUGH_STALLS": "1",
                })
                env.update({k: str(v) for k, v in extra_env.items()})
                cfg = {
                    "mode": "trough",
                    "min_v": 338,
                    "max_v": 450,
                    "allow_overlap": True,
                    "die_id_sha256": die_sha,
                    "seed": 11,
                }
                if extra_cfg:
                    cfg.update(extra_cfg)
                p = subprocess.run(
                    [sys.executable, "-I", drive, runner, "card a6", json.dumps(cfg)],
                    env=env, cwd=td, capture_output=True, text=True, timeout=30,
                )
                win_obj = json.load(open(win_p, encoding="utf-8")) if os.path.isfile(win_p) else None
                return p.returncode, p.stdout + p.stderr, win_obj

        # 1. Traced calibration + P2 #3 boot_temp_raw naming + boot_id provenance
        rc, out, win = run_trough("u,u,g", FAKE_TRACE_DELTA="-48")
        self.assertEqual(rc, 0, out)
        self.assertIn("trace=1", out)
        self.assertIn("d_card=-48.0", out)
        self.assertIn("boot_temp=368", out)
        self.assertNotIn(" temp=368", out)
        self.assertIn(">>> GOLDILOCKS HELD", out)
        self.assertIsNotNone(win)
        self.assertEqual(win.get("d_card_mv"), -48.0)
        self.assertEqual(win.get("boot_temp_raw"), 368)
        self.assertNotIn("temp_raw", win)
        self.assertTrue(bool(win.get("boot_id")))
        self.assertEqual(win["shot"]["v_dip_mv"], 381)

        parsed = cimp.parse_boot(out.splitlines())
        self.assertEqual(parsed["adapt"].get("d_card"), "-48.0")
        self.assertIn("trough", parsed["adapt"])
        self.assertIn("reason", parsed["adapt"])

        # 2. Disconnected probe rejects garbage ADC values and falls back cleanly without polluting win.json
        rc_po, out_po, win_po = run_trough("u,u,u,u,g", FAKE_TRACE_PROBE_OFF="1")
        self.assertEqual(rc_po, 0, out_po)
        self.assertIn("probe_off_fallback_untraced", out_po)
        self.assertNotIn("trough=1200", out_po)
        self.assertIsNotNone(win_po)
        self.assertNotIn("trough_mv", win_po)
        self.assertNotIn("d_card_mv", win_po)

        # 3. rc=4 v_closed_mv floor prevents any shot <= 381 mV (strict VID quantization 381 -> 388)
        rc_vc, out_vc, win_vc = run_trough("u,u,g", extra_cfg={"v_closed_mv": 381}, FAKE_TRACE_DELTA="-48")
        self.assertEqual(rc_vc, 0, out_vc)
        self.assertGreater(win_vc["shot"]["v_dip_mv"], 381)

        # 4. SENT0 beacon (code z) steps deeper without tipping the boot
        rc_z, out_z, win_z = run_trough("u,u,z,u,u,g", FAKE_TRACE_DELTA="-48", GFW_WAIT="0.2")
        self.assertEqual(rc_z, 0, out_z)
        self.assertIn("outcome=sent0", out_z)
        self.assertIn("sent0@381_step_deeper_375", out_z)
        self.assertEqual(win_z["shot"]["v_dip_mv"], 375)

        # 5. GFW=0x01 stall (code b) NEVER shot through even with SHOOT_THROUGH_STALLS=1
        rc_b, out_b, _ = run_trough("u,u,b,g", FAKE_TRACE_DELTA="-48", GFW_WAIT="0.2")
        self.assertEqual(rc_b, 10, out_b)
        self.assertIn("outcome=lost", out_b)
        self.assertNotIn(">>> GOLDILOCKS HELD", out_b)

        # 6. Complete DSOV=1 non-0x01 stall (s) shoots through; DSOV=0 stall (S) hard-holds rc=15
        rc_s, out_s, _ = run_trough("u,u,s,g", FAKE_TRACE_DELTA="-48", GFW_WAIT="0.2")
        self.assertEqual(rc_s, 0, out_s)
        rc_sd, out_sd, _ = run_trough("u,u,S,g", FAKE_TRACE_DELTA="-48", GFW_WAIT="0.2")
        self.assertEqual(rc_sd, 15, out_sd)
        self.assertIn("STALL DSOV0 HELD", out_sd)

        # 7. P1 #2: Confirmed DSOV=0 stall + simultaneous timing error (code M) MUST exit 15, preserve hold, record MISTIMED, and classify as partial (unqualified)
        rc_m, out_m, win_m = run_trough("u,u,M,g", FAKE_TRACE_DELTA="-48", GFW_WAIT="0.2")
        self.assertEqual(rc_m, 15, out_m)
        self.assertIn(">>> STALL DSOV0 HELD (MISTIMED", out_m)
        self.assertIn("MISTIMED", out_m)
        self.assertNotIn(">>> GOLDILOCKS HELD", out_m)
        self.assertIsNone(win_m)
        what_m, _, _ = gh.classify_boot(out_m, rc_m)
        self.assertEqual(what_m, "partial")

    def test_p1_1_goldilocks_hunt_honors_explicit_ceilings_and_requires_owner_approval(self):
        with tempfile.TemporaryDirectory() as td:
            plan_p = os.path.join(td, "trough-strict.json")
            p = subprocess.run(
                [
                    sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"),
                    "adaptive", "--mode", "trough", "--min-v", "338", "--max-v", "450",
                    "--poison-streak", "2", "--lostrun", "2", "--restore-wait", "3.0",
                    "--out", plan_p,
                ],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            plan = json.load(open(plan_p, encoding="utf-8"))
            self.assertEqual(plan["adaptive"]["mode"], "trough")
            self.assertEqual(plan["env"]["POISON_STREAK"], 2)
            self.assertEqual(plan["env"]["LOSTRUN"], 2)
            self.assertEqual(plan["env"]["RESTORE_WAIT"], 3.0)
            self.assertNotIn("SHOOT_THROUGH_STALLS", plan["env"])
            self.assertEqual(plan["env"]["TRACE"], "auto")
            self.assertEqual(gh.check_plan(plan), [])

            # When --shoot-through IS requested, cmd_run MUST refuse without --owner-ok-shoot-through
            plan_st = os.path.join(td, "trough-st.json")
            p_st = subprocess.run(
                [
                    sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"),
                    "adaptive", "--mode", "trough", "--shoot-through", "--stallrun", "3", "--out", plan_st,
                ],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_st.returncode, 0, p_st.stdout + p_st.stderr)
            pl_st = json.load(open(plan_st, encoding="utf-8"))
            self.assertEqual(pl_st["env"]["SHOOT_THROUGH_STALLS"], 1)
            self.assertEqual(pl_st["env"]["STALLRUN"], 3)

            p_ref = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"), "run", plan_st, "--card", "a6"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_ref.returncode, 2, p_ref.stdout + p_ref.stderr)
            self.assertIn("--owner-ok-shoot-through", p_ref.stdout + p_ref.stderr)

            p_ok = subprocess.run(
                [
                    sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"),
                    "run", plan_st, "--card", "a6", "--owner-ok-shoot-through",
                ],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)

    def test_p1_3_and_p2_2_stage6_rc4_provenance_corrupt_json_and_0600_creation(self):
        self.assertIn("trough", ui.ADAPTIVE_SUBMODES)
        self.assertTrue(cb.verify_core_pin())

        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as td:
                die_a = "a" * 64
                die_b = "b" * 64
                boot_cur = "boot-cur-123"
                boot_old = "boot-old-999"
                hunt_dir = os.path.join(td, "hunt-cur")
                os.makedirs(hunt_dir)

                st = object.__new__(ui.UIState)
                st.profile = "p"
                st.snap_path = os.path.join(td, "snap.json")
                st.hunt_log_dir = hunt_dir
                st.detached_hunt_run_dir = ""
                st._adopted_hunt_run_dir = ""
                st.activity = []
                st.status_msg = ""
                st.cimp = type("_C", (), {"profile_dir": staticmethod(lambda _p: td)})()
                st._warm_start_die_id_sha256 = lambda: die_a

                # 1. Real vfi_burn.py post-sense PLM refusal journal fixture + negative journal variants
                plan_sha = "1" * 64
                snap_sha = "2" * 64
                j_plm = os.path.join(td, "burn-plm.jsonl")
                with open(j_plm, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps({"event": "start", "mode": "burn", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha}) + "\n")
                    fh.write(json.dumps({"event": "status-before", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x0", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x0", "DSOV_STATUS": "0x0", "PLM_FC": "0xffffffff", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"}) + "\n")
                    fh.write(json.dumps({"event": "status-after-sense", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x1", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x1", "DSOV_STATUS": "0x0", "PLM_FC": "0xf8", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"}) + "\n")
                    fh.write(json.dumps({"event": "refused", "why": ["PLM 0x8200fc=0x000000f8 (want 0xffffffff)"]}) + "\n")
                    fh.write(json.dumps({"event": "end", "rc": 4, "writes": 2}) + "\n")
                j_presense = os.path.join(td, "burn-presense.jsonl")
                with open(j_presense, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps({"event": "start", "mode": "burn", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha}) + "\n")
                    fh.write(json.dumps({"event": "status-before", "DSOV_STATUS": "0x1", "PLM_FC": "0x000000f8"}) + "\n")
                    fh.write(json.dumps({"event": "refused", "why": ["DSOV=0x1 (want 0)", "PLM 0x8200fc=0x000000f8 (want 0xffffffff)"]}) + "\n")
                j_crc = os.path.join(td, "burn-crc.jsonl")
                with open(j_crc, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps({"event": "start", "mode": "burn", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha}) + "\n")
                    fh.write(json.dumps({"event": "status-after-sense", "DSOV_STATUS": "0x0", "PLM_FC": "0xffffffff"}) + "\n")
                    fh.write(json.dumps({"event": "refused", "why": ["CRC_STATUS=0x44 (want 0x55)"]}) + "\n")

                # Cross-die unverified receipt (die B, die_verified=False) MUST be rejected for die A
                win_f = os.path.join(hunt_dir, "adaptive-win.json")
                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_b, "die_verified": False, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
                ok_b, _ = st.record_rc4_closed_window(burn_boot_id=boot_cur, journal_path=j_plm, plan_sha=plan_sha, snap_sha=snap_sha)
                self.assertFalse(ok_b)
                self.assertFalse(os.path.exists(st.warm_start_path()))

                # 2. Ambiguous rc=4 (missing journal, pre-sense refusal, non-PLM CRC refusal, wrong plan SHA) MUST NOT update
                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
                for bad_kw in (
                    {"burn_boot_id": boot_cur},
                    {"burn_boot_id": boot_cur, "journal_path": j_presense, "plan_sha": plan_sha, "snap_sha": snap_sha},
                    {"burn_boot_id": boot_cur, "journal_path": j_crc, "plan_sha": plan_sha, "snap_sha": snap_sha},
                    {"burn_boot_id": boot_cur, "journal_path": j_plm, "plan_sha": "9" * 64, "snap_sha": snap_sha},
                ):
                    ok_bad, _ = st.record_rc4_closed_window(**bad_kw)
                    self.assertFalse(ok_bad, f"should reject {bad_kw}")
                self.assertFalse(os.path.exists(st.warm_start_path()))

                # 3. Stale boot_id in adaptive-win.json MUST be rejected
                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_old, "shot": {"v_dip_mv": 350}}, fh)
                ok_old, _ = st.record_rc4_closed_window(burn_boot_id=boot_cur, journal_path=j_plm, plan_sha=plan_sha, snap_sha=snap_sha)
                self.assertFalse(ok_old)
                self.assertFalse(os.path.exists(st.warm_start_path()))

                # 4. Corrupt 1e400 value in cached profile MUST NOT raise OverflowError and still allows clean update
                ws_p = st.warm_start_path()
                with open(ws_p, "w", encoding="utf-8") as fh:
                    fh.write('{"die_id_sha256":"' + die_a + '","die_verified":true,"v_closed_mv":1e400,"shot":{"regime":"slow_edge","v_dip_mv":1e400}}')
                self.assertEqual(st.warm_start_summary(), "")

                # 5. Matching verified die A + current boot_id + verified post-sense PLM refusal journal -> atomic 0600 write!
                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
                ok_good, msg_good = st.record_rc4_closed_window(
                    burn_boot_id=boot_cur, journal_path=j_plm, plan_sha=plan_sha, snap_sha=snap_sha,
                )
                self.assertTrue(ok_good, msg_good)
                self.assertEqual(os.stat(ws_p).st_mode & 0o777, 0o600)
                saved = json.load(open(ws_p, encoding="utf-8"))
                self.assertEqual(saved["v_closed_mv"], 350)
                self.assertEqual(saved["v_closed_boot_id"], boot_cur)
                self.assertEqual(saved["die_id_sha256"], die_a)
                self.assertIn("rc4>350mV", st.warm_start_summary())
        finally:
            os.umask(old_umask)


    def test_p1_1_explicit_on_poison_stop_decisive_over_plan_continue(self):
        # P1 #1 (b9adff5): explicit --on-poison stop AND default stop MUST invoke boot executor exactly once
        real_br = os.path.join(ROOT, "tools", "runner", "bootrun.sh")
        poison_out = (
            "SHOT n=1 step=1 v=381 td=-60 np=1 pw=198 vr=650 fast=1 delay=117 gap=150 s1=-177 "
            "first=0 after_park=0 stall=0 tv=0 kind=poison FUSECTRL=0xbadf010e | poisoned FUSECTRL=0xbadf010e\n"
            "TIPPED at step 1 shot 2 (v=381 td=-60 pw=198 vr=650 f=1): poisoned FUSECTRL=0xbadf010e (poison_streak=2). Power cycle\n"
            "RESULT: TIPPED (runner rc 10)\n"
        )
        hold_out = (
            "SHOT n=1 step=1 v=381 td=-60 np=1 pw=137 vr=625 fast=1 delay=117 gap=150 s1=-177 "
            "first=0 after_park=0 stall=0 tv=171 kind=goldilocks FUSECTRL=0xe0040000 GFW=0x000000ff DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff\n"
            ">>> GOLDILOCKS HELD on a6 at adaptive shot 1 (regime=push3_overlap v=381)\n"
            "HOLD SEEN 12:00:00: a6 is held in the goldilocks state\n"
        )
        for mode in ("trough", "turbo"):
            with tempfile.TemporaryDirectory() as td:
                plan_p = os.path.join(td, f"{mode}.json")
                self.assertEqual(
                    gh.main(["adaptive", "--mode", mode, "--poison-streak", "2", "--out", plan_p]),
                    0,
                )
                for tag_name, extra_cli in (("explicit", ["--on-poison", "stop"]), ("default", [])):
                    calls = []

                    def _spy_poison(cmd, env, out_path):
                        calls.append((cmd, dict(env)))
                        with open(out_path, "w", encoding="utf-8") as fh:
                            fh.write(poison_out)
                        return 10, poison_out

                    logdir = os.path.join(td, f"logs-{mode}-{tag_name}")
                    with mock.patch.object(gh, "_capture_boot", side_effect=_spy_poison):
                        rc = gh.main(
                            ["run", plan_p, "--card", "a6", "--bootrun", real_br,
                             "--log-dir", logdir, "--execute", "--max-boots", "4"] + extra_cli
                        )
                    self.assertEqual(rc, 3)
                    self.assertEqual(len(calls), 1, f"{mode} {extra_cli} scheduled a second boot!")

                calls_cont = []

                def _spy_cont(cmd, env, out_path):
                    calls_cont.append((cmd, dict(env)))
                    out = poison_out if len(calls_cont) == 1 else hold_out
                    rc_b = 10 if len(calls_cont) == 1 else 0
                    with open(out_path, "w", encoding="utf-8") as fh:
                        fh.write(out)
                    return rc_b, out

                with mock.patch.object(gh, "_capture_boot", side_effect=_spy_cont):
                    rc_c = gh.main(
                        ["run", plan_p, "--card", "a6", "--bootrun", real_br,
                         "--log-dir", os.path.join(td, f"logs-{mode}-cont"),
                         "--execute", "--max-boots", "4", "--on-poison", "continue"]
                    )
                self.assertEqual(rc_c, 4)
                self.assertEqual(len(calls_cont), 2)

    def test_p1_2_cap_consistency_and_stallrun_boundary(self):
        # P1 #2 (b9adff5): conflicting display/budget/SHOTCAP rejected everywhere; STALLRUN=2 stops ON stall 2
        with tempfile.TemporaryDirectory() as td:
            bad_plan = {
                "tool": "goldilocks_hunt",
                "version": 1,
                "phase": "adaptive",
                "label": "adaptive trough (338..450 mV, 2/boot)",
                "max_shots_per_boot": 2,
                "on_poison": "continue",
                "allow_overlap": True,
                "adaptive": {"adaptive": True, "mode": "trough", "min_v": 338, "max_v": 450, "budget": 2},
                "env": {"FLOOR": 338, "SHOTCAP": 3, "POISON_STREAK": 2, "LOSTRUN": 2},
                "columns": [],
            }
            self.assertTrue(gh.check_plan(bad_plan), "conflicting SHOTCAP=3 vs budget=2 must fail check_plan")
            lim = gh.effective_limits(bad_plan)
            self.assertTrue(lim["error"], f"conflicting caps must fail effective_limits: {lim}")
            plan_p = os.path.join(td, "bad-cap.json")
            with open(plan_p, "w", encoding="utf-8") as fh:
                json.dump(bad_plan, fh)
            self.assertEqual(gh.main(["run", plan_p, "--card", "a6"]), 2)

            st = object.__new__(ui.UIState)
            st.hunt_plan_custom = plan_p
            st.hunt_plan_error = ""
            st.hunt_plan_shot_cap = 120
            st.card_label = "a6"
            ok_ui, err_ui = st.validate_hunt_plan()
            self.assertFalse(ok_ui)
            self.assertIn("disagrees", err_ui)

            bad_plan2 = dict(bad_plan, max_shots_per_boot=3, env={"FLOOR": 338, "SHOTCAP": 2})
            self.assertTrue(gh.check_plan(bad_plan2))

            drive = os.path.join(ROOT, "tests", "fake", "drive.py")
            runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")
            ev_log = os.path.join(td, "ev-cap")
            lock_p = os.path.join(td, "pico.lock")
            env_cap = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": ev_log,
                "FAKE_SHOTS": "u,g",
                "FLOOR": "338",
                "SHOTCAP": "3",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": lock_p,
                "ADAPT_STATE": os.path.join(td, "st.json"),
                "ADAPT_WIN": os.path.join(td, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "budget.json"),
            }
            p_cap = subprocess.run(
                [sys.executable, "-I", drive, runner, "card a6",
                 json.dumps({"mode": "trough", "min_v": 338, "max_v": 450, "budget": 2})],
                env=env_cap, cwd=td, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p_cap.returncode, 2, p_cap.stdout + p_cap.stderr)
            self.assertIn("conflicting per-boot shot cap", p_cap.stdout + p_cap.stderr)
            self.assertFalse(os.path.exists(ev_log))
            self.assertFalse(os.path.exists(lock_p))

            env_st = dict(env_cap)
            env_st.update({
                "FAKE_LOG": os.path.join(td, "ev-stall"),
                "FAKE_SHOTS": "u,s,s,g",
                "FAKE_V": "clk=400 MHz  nvvdd=0.7180 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3-debug",
                "SHOTCAP": "10",
                "SHOOT_THROUGH_STALLS": "1",
                "STALLRUN": "2",
                "GFW_WAIT": "0.2",
                "VFI_PICO_LOCK": os.path.join(td, "pico-st.lock"),
                "ADAPT_STATE": os.path.join(td, "st-st.json"),
                "ADAPT_WIN": os.path.join(td, "win-st.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "budget-st.json"),
            })
            p_st = subprocess.run(
                [sys.executable, "-I", drive, runner, "card a6",
                 json.dumps({"mode": "trough", "min_v": 338, "max_v": 450, "budget": 10})],
                env=env_st, cwd=td, capture_output=True, text=True, timeout=30,
            )
            out_st = p_st.stdout + p_st.stderr
            self.assertEqual(p_st.returncode, 10, out_st)
            self.assertIn("2 GFW stalls in a row", out_st)
            self.assertNotIn(">>> GOLDILOCKS HELD", out_st)

    def test_p2_1_p2_2_p2_3_mode_mismatch_noop_launcher_and_effective_shot0_bounds(self):
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")

        # P2 #1: internally consistent saved mode ("trough") disagreeing with selected mode ("turbo") MUST fail BEFORE Pico lock
        with tempfile.TemporaryDirectory() as td:
            ev_log = os.path.join(td, "events")
            lock_p = os.path.join(td, "pico.lock")
            st_p = os.path.join(td, "state.json")
            with open(st_p, "w", encoding="utf-8") as fh:
                json.dump({"mode": "trough", "planner_class": "TroughPlanner", "min_v": 338, "max_v": 450}, fh)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": ev_log,
                "FAKE_SHOTS": "u,g",
                "FLOOR": "338",
                "SHOTCAP": "10",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": lock_p,
                "ADAPT_STATE": st_p,
                "ADAPT_WIN": os.path.join(td, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "budget.json"),
            }
            p = subprocess.run(
                [sys.executable, "-I", drive, runner, "card a6",
                 json.dumps({"mode": "turbo", "min_v": 338, "max_v": 450, "budget": 10})],
                env=env, cwd=td, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("does not match operator-selected mode", p.stdout + p.stderr)
            self.assertFalse(os.path.exists(ev_log), "mode mismatch touched hardware!")
            self.assertFalse(os.path.exists(lock_p), "mode mismatch reached Pico lock!")

        # P2 #2: no-op launcher (stages nothing) MUST be refused by _verify_trough_staged_inventory and goldilocks_hunt run
        ok_real, why_real = gh._verify_trough_staged_inventory(os.path.join(ROOT, "tools", "runner", "bootrun.sh"))
        self.assertTrue(ok_real, why_real)
        with tempfile.TemporaryDirectory() as td_no:
            noop_br = os.path.join(td_no, "noop.sh")
            marker_no = os.path.join(td_no, "ran")
            with open(noop_br, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/bash\ntouch " + marker_no + "\nexit 0\n")
            os.chmod(noop_br, 0o755)
            ok_no, _ = gh._verify_trough_staged_inventory(noop_br)
            self.assertFalse(ok_no, "no-op launcher must NOT pass staging inventory preflight")
            plan_p = os.path.join(td_no, "trough.json")
            self.assertEqual(gh.main(["adaptive", "--mode", "trough", "--out", plan_p]), 0)
            rc_no = gh.main([
                "run", plan_p, "--card", "a6", "--execute", "--bootrun", noop_br,
                "--log-dir", os.path.join(td_no, "logs"),
            ])
            self.assertEqual(rc_no, 2)
            self.assertFalse(os.path.exists(marker_no))

        # P2 #3: narrowed saved interval [350..388] inside wider outer plan [338..450] MUST clamp Shot 0 (cond_shot) AND final guard
        with tempfile.TemporaryDirectory() as td_b:
            die_sha = "e" * 64
            st_p = os.path.join(td_b, "narrow-state.json")
            saved_pl = TH.TroughPlanner(min_v=350, max_v=388, die_id_sha256=die_sha, rng=random.Random(7))
            with open(st_p, "w", encoding="utf-8") as fh:
                json.dump(saved_pl.to_dict(), fh)
            env_b = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": os.path.join(td_b, "events"),
                "FAKE_SHOTS": "u,u,g",
                "FAKE_V": "clk=400 MHz  nvvdd=0.7180 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3-debug",
                "FAKE_TRACE_DELTA": "-48",
                "FLOOR": "338",
                "SHOTCAP": "10",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td_b, "pico.lock"),
                "ADAPT_STATE": st_p,
                "ADAPT_WIN": os.path.join(td_b, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td_b, "budget.json"),
                "VERIFIED_DIE_SHA256": die_sha,
            }
            p_b = subprocess.run(
                [sys.executable, "-I", drive, runner, "card a6",
                 json.dumps({"mode": "trough", "min_v": 338, "max_v": 450, "budget": 10, "die_id_sha256": die_sha, "seed": 7})],
                env=env_b, cwd=td_b, capture_output=True, text=True, timeout=30,
            )
            out_b = p_b.stdout + p_b.stderr
            self.assertEqual(p_b.returncode, 0, out_b)
            self.assertIn("min_v=350 max_v=388", out_b)
            shot_vs = [int(m.group(1)) for m in re.finditer(r"^SHOT n=\d+ step=\d+ v=(\d+)\b", out_b, re.M)]
            self.assertGreaterEqual(len(shot_vs), 2, out_b)
            self.assertTrue(all(350 <= v <= 388 for v in shot_vs), f"shot exceeded effective [350..388]: {shot_vs}")

    def test_p1_3_and_p2_4_stage6_caller_provenance_no_overrides_and_strict_json(self):
        # P1 #3 + P2 #4 (b9adff5): verify no evidence-free overrides, test THROUGH Stage 6 run_interactive_burn_screen,
        # verify strict JSON (no Infinity) on corrupt 1e400 cache, and preserve prior file on write failure
        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as td:
                die_a = "a" * 64
                die_b = "b" * 64
                plan_sha = "1" * 64
                snap_sha = "2" * 64
                boot_cur = "boot-s6-cur"
                boot_old = "boot-s6-old"
                hunt_dir = os.path.join(td, "hunt-run")
                os.makedirs(hunt_dir)
                plan_f = os.path.join(td, "plan.json")
                snap_f = os.path.join(td, "snap.json")
                with open(plan_f, "w", encoding="utf-8") as fh:
                    json.dump({"groups": ["sm"], "records": []}, fh)
                with open(snap_f, "w", encoding="utf-8") as fh:
                    json.dump({"rows": {}}, fh)

                def _make_stage6_state():
                    st = object.__new__(ui.UIState)
                    st.profile = "default"
                    st.card_label = "a6"
                    st.eff = {"bench_dir": "/tmp/bench"}
                    st.cards = {"a6": {}}
                    st.session_sshpass = ""
                    st.plan_path = plan_f
                    st.snap_path = snap_f
                    st.plan_sha = plan_sha
                    st.snap_sha = snap_sha
                    st.plan_synced = True
                    st.hunt_log_dir = hunt_dir
                    st.detached_hunt_run_dir = ""
                    st._adopted_hunt_run_dir = ""
                    st.preburn_brief = {"records": [], "column_writes": []}
                    st.prehunt_brief = None
                    st.activity = []
                    st.status_msg = ""
                    st.burn_note = ""
                    st.burn_rc = None
                    st.burn_boot_id = ""
                    st.require_cold_cycle = False
                    st.window_consumed = False
                    st.verify_persist_failed = False
                    st.done_stages = set()
                    st.cimp = type("_C", (), {
                        "profile_dir": staticmethod(lambda _p: td),
                        "effective_config": staticmethod(lambda _p: {"bench_dir": "/tmp/bench"}),
                    })()
                    st._warm_start_die_id_sha256 = lambda: die_a
                    st.preburn_ready_for_stage6 = lambda: (True, "")
                    st._check_verify_not_owed = lambda: (True, "")
                    st._check_partial_pending_not_owed = lambda: (True, "")
                    st._check_not_suspect = lambda: (True, "")
                    st._check_media_functional_not_owed = lambda: (True, "")
                    st._check_plan_not_abandoned = lambda: (True, "")
                    st._enforce_bench_gate = lambda **_kw: (True, "", {"live_macs": []})
                    st._disable_live_temp = lambda: None
                    st._note_boot_id = lambda _b: None
                    st._get_verify_required = lambda: None
                    st._get_partial_pending = lambda: None
                    st._verify_owed = lambda: False
                    st.repo_head = "test-head"
                    st.preburn_paths = {}
                    st.persisted_boot_blocked = lambda **_kw: (False, "")
                    st._clear_last_burn_record = lambda: None
                    st.clear_verify_receipt = lambda: None
                    st.allowed_optin_groups = lambda **_kw: []
                    st.selected_media_keep_off = lambda **_kw: {}
                    st.selected_media_sweep_path = lambda **_kw: ""
                    st._invalidate_bench_gate = lambda: None
                    return st

                st0 = _make_stage6_state()
                with self.assertRaises(TypeError):
                    st0.record_rc4_closed_window(burn_boot_id=boot_cur, refusal_confirmed=True)
                with self.assertRaises(TypeError):
                    st0.record_rc4_closed_window(burn_boot_id=boot_cur, v_closed_mv=350)

                j_plm = os.path.join(td, "burn-plm.jsonl")
                with open(j_plm, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps({"event": "start", "mode": "burn", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha}) + "\n")
                    fh.write(json.dumps({"event": "status-before", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x0", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x0", "DSOV_STATUS": "0x0", "PLM_FC": "0xffffffff", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"}) + "\n")
                    fh.write(json.dumps({"event": "status-after-sense", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x1", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x1", "DSOV_STATUS": "0x0", "PLM_FC": "0xf8", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"}) + "\n")
                    fh.write(json.dumps({"event": "refused", "why": ["PLM 0x8200fc=0x000000f8 (want 0xffffffff)"]}) + "\n")
                    fh.write(json.dumps({"event": "end", "rc": 4, "writes": 2}) + "\n")
                j_presense = os.path.join(td, "burn-presense.jsonl")
                with open(j_presense, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps({"event": "start", "mode": "burn", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha}) + "\n")
                    fh.write(json.dumps({"event": "status-before", "DSOV_STATUS": "0x1", "PLM_FC": "0x000000f8"}) + "\n")
                    fh.write(json.dumps({"event": "refused", "why": ["PLM 0x8200fc=0x000000f8 (want 0xffffffff)"]}) + "\n")

                def _run_stage6(st_obj, fake_cmd_run):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf), \
                         mock.patch.object(cb, "cmd_run", side_effect=fake_cmd_run), \
                         mock.patch.object(ui, "read_bench_boot_id", return_value=boot_cur), \
                         mock.patch.object(ui, "_load_burnstate_safe", return_value={"armed_boot_id": boot_cur}), \
                         mock.patch.object(ui.cp, "record_burn_outcome"), \
                         mock.patch.object(sys.stdin, "isatty", return_value=True), \
                         mock.patch.object(buf, "isatty", return_value=True), \
                         mock.patch("builtins.input", return_value=""):
                        return ui.run_interactive_burn_screen(st_obj), buf.getvalue()

                win_f = os.path.join(hunt_dir, "adaptive-win.json")
                ws_p = st0.warm_start_path()

                # 1. Stage 6 rc=4 WITHOUT journal supplied -> profile stays untouched, refusal stays visible
                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
                st1 = _make_stage6_state()
                rc1, out1 = _run_stage6(st1, lambda _cm, _args: ui.vb.RC_WINDOW)
                self.assertEqual(rc1, ui.vb.RC_WINDOW, out1)
                self.assertIn("WINDOW CLOSED / NOT READY (rc=4", out1)
                self.assertFalse(os.path.exists(ws_p))

                def _supply_journal(j_src):
                    def _fn(_cm, args):
                        args.rc4_journal_path = j_src
                        return ui.vb.RC_WINDOW
                    return _fn

                # 2. Stage 6 rc=4 with pre-sense journal, cross-die unverified receipt, or stale boot_id -> untouched
                st2 = _make_stage6_state()
                rc2, _ = _run_stage6(st2, _supply_journal(j_presense))
                self.assertEqual(rc2, ui.vb.RC_WINDOW)
                self.assertFalse(os.path.exists(ws_p))

                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_b, "die_verified": False, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
                st3 = _make_stage6_state()
                rc3, _ = _run_stage6(st3, _supply_journal(j_plm))
                self.assertEqual(rc3, ui.vb.RC_WINDOW)
                self.assertFalse(os.path.exists(ws_p))

                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_old, "shot": {"v_dip_mv": 350}}, fh)
                st4 = _make_stage6_state()
                rc4, _ = _run_stage6(st4, _supply_journal(j_plm))
                self.assertEqual(rc4, ui.vb.RC_WINDOW)
                self.assertFalse(os.path.exists(ws_p))

                # 3. Stage 6 rc=4 with corrupt 1e400 nested cache + genuine journal + verified die/boot -> strict valid 0600 JSON (NO Infinity!)
                with open(ws_p, "w", encoding="utf-8") as fh:
                    fh.write('{"die_id_sha256":"' + die_a + '","die_verified":true,"v_closed_mv":1e400,"shot":{"regime":"slow_edge","v_dip_mv":1e400}}')
                with open(win_f, "w", encoding="utf-8") as fh:
                    json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
                st5 = _make_stage6_state()
                rc5, out5 = _run_stage6(st5, _supply_journal(j_plm))
                self.assertEqual(rc5, ui.vb.RC_WINDOW)
                self.assertIn("Recorded verified rc=4 closed-window floor v_closed=350 mV", out5)
                self.assertEqual(os.stat(ws_p).st_mode & 0o777, 0o600)
                raw_txt = open(ws_p, encoding="utf-8").read()
                self.assertNotIn("Infinity", raw_txt)
                self.assertNotIn("NaN", raw_txt)
                strict_obj = json.loads(raw_txt, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
                self.assertEqual(strict_obj["v_closed_mv"], 350)
                self.assertNotIn("shot", strict_obj)
                self.assertIn("rc4>350mV", st5.warm_start_summary())

                # 4. Write failure preserves previous valid profile untouched with no leaked temp files
                before_bytes = open(ws_p, "rb").read()
                st6 = _make_stage6_state()
                _real_rep = ui.os.replace
                def _fail_ws_replace(src, dst):
                    if os.path.abspath(str(dst)) == os.path.abspath(str(ws_p)):
                        raise OSError("disk full")
                    return _real_rep(src, dst)
                with mock.patch.object(ui.os, "replace", side_effect=_fail_ws_replace):
                    rc6, _ = _run_stage6(st6, _supply_journal(j_plm))
                self.assertEqual(rc6, ui.vb.RC_WINDOW)
                self.assertEqual(open(ws_p, "rb").read(), before_bytes)
                self.assertEqual([f for f in os.listdir(td) if ".tmp." in f], [])

                # 5. cimp_burn.fetch_new_rc4_journal accepts ONLY a single newly created burn journal and writes 0600
                fake_cm = type("_CM", (), {"shell_q": staticmethod(cimp.shell_q)})()
                j_bytes = open(j_plm, "rb").read()
                dest_j = os.path.join(td, "fetched.jsonl")
                with mock.patch.object(cb, "list_remote_burn_journals", return_value={"20261204T120000Z-burn-100.jsonl", "20261204T120100Z-burn-101.jsonl"}), \
                     mock.patch.object(cb.subprocess, "run", return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=j_bytes, stderr=b"")):
                    got = cb.fetch_new_rc4_journal(fake_cm, {}, [], "/tmp/burns", {"20261204T120000Z-burn-100.jsonl"}, dest_j)
                self.assertEqual(got, dest_j)
                self.assertEqual(os.stat(dest_j).st_mode & 0o777, 0o600)
                self.assertEqual(open(dest_j, "rb").read(), j_bytes)
                with mock.patch.object(cb, "list_remote_burn_journals", return_value={"20261204T120000Z-burn-100.jsonl", "20261204T120100Z-burn-101.jsonl"}):
                    self.assertEqual(cb.fetch_new_rc4_journal(fake_cm, {}, [], "/tmp/burns", set(), dest_j + ".2"), "")
        finally:
            os.umask(old_umask)

    def test_5898446_journal_terminal_end_failed_ls_nonfinite_hold_early_exit_launcher_null_env_and_signed_dcard(self):
        # 1. P1 #1a: failed baseline directory listing returns None (NOT empty set) and refuses to adopt old journals
        fake_cm = type("_CM", (), {"shell_q": staticmethod(cimp.shell_q)})()
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(
                cb.subprocess, "run",
                return_value=subprocess.CompletedProcess(["ssh"], 2, stdout="", stderr="Permission denied"),
            ):
                pre = cb.list_remote_burn_journals(fake_cm, {}, [], "/tmp/burns")
            self.assertIsNone(pre)
            with mock.patch.object(
                cb, "list_remote_burn_journals",
                return_value={"20261204T120000Z-burn-100.jsonl"},
            ):
                self.assertEqual(cb.fetch_new_rc4_journal(fake_cm, {}, [], "/tmp/burns", pre, os.path.join(td, "j.jsonl")), "")

            # Also execute the real shell command generated by list_remote_burn_journals against an unreadable dir
            unreadable = os.path.join(td, "noaccess")
            os.makedirs(unreadable, mode=0o700)
            with open(os.path.join(unreadable, "20261204T120000Z-burn-100.jsonl"), "w", encoding="utf-8") as fh:
                fh.write("{}\n")
            seen_cmds = []

            _orig_run = subprocess.run

            def _run_local_sh(cmd, **_kw):
                seen_cmds.append(cmd[-1])
                return _orig_run(["bash", "-c", cmd[-1]], capture_output=True, text=True, timeout=10)

            with mock.patch.object(cb.subprocess, "run", side_effect=_run_local_sh):
                # Existing dir returns the existing journal
                got_ok = cb.list_remote_burn_journals(fake_cm, {}, [], unreadable)
                self.assertEqual(got_ok, {"20261204T120000Z-burn-100.jsonl"})
                # Non-existent dir returns empty set
                got_missing = cb.list_remote_burn_journals(fake_cm, {}, [], os.path.join(td, "does-not-exist"))
                self.assertEqual(got_missing, set())
                # File path (not a dir) returns None (exit 2)
                reg_file = os.path.join(td, "not-a-dir")
                with open(reg_file, "w", encoding="utf-8") as fh:
                    fh.write("x")
                self.assertIsNone(cb.list_remote_burn_journals(fake_cm, {}, [], reg_file))

            # 2. P1 #1b: truncated journal (no end) and fault terminal journal (rc=3 or writes=1) MUST be rejected
            plan_sha = "1" * 64
            snap_sha = "2" * 64
            base_ev = [
                {"event": "start", "mode": "burn", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha},
                {"event": "status-before", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x0", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x0", "DSOV_STATUS": "0x0", "PLM_FC": "0xffffffff", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"},
                {"event": "status-after-sense", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x1", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x1", "DSOV_STATUS": "0x0", "PLM_FC": "0xf8", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"},
                {"event": "refused", "why": ["PLM 0x8200fc=0x000000f8 (want 0xffffffff)"]},
            ]
            j_trunc = os.path.join(td, "trunc.jsonl")
            with open(j_trunc, "w", encoding="utf-8") as fh:
                for ev in base_ev:
                    fh.write(json.dumps(ev) + "\n")
            j_fault = os.path.join(td, "fault.jsonl")
            with open(j_fault, "w", encoding="utf-8") as fh:
                for ev in base_ev + [{"event": "end", "rc": 3, "writes": 0}]:
                    fh.write(json.dumps(ev) + "\n")
            j_wrote = os.path.join(td, "wrote.jsonl")
            with open(j_wrote, "w", encoding="utf-8") as fh:
                for ev in base_ev + [{"event": "program-column", "row": 6, "bit": 28}, {"event": "end", "rc": 4, "writes": 3}]:
                    fh.write(json.dumps(ev) + "\n")
            j_ok = os.path.join(td, "ok.jsonl")
            with open(j_ok, "w", encoding="utf-8") as fh:
                for ev in base_ev + [{"event": "end", "rc": 4, "writes": 2}]:
                    fh.write(json.dumps(ev) + "\n")
            self.assertFalse(ui.UIState._journal_confirms_plm_window_closed(j_trunc, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha))
            self.assertFalse(ui.UIState._journal_confirms_plm_window_closed(j_fault, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha))
            self.assertFalse(ui.UIState._journal_confirms_plm_window_closed(j_wrote, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha))
            self.assertTrue(ui.UIState._journal_confirms_plm_window_closed(j_ok, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha))

            # 3. P2 #3: Stage 6 receipt rewrite preserves valid signed negative d_card_mv (-48.0)
            die_a = "a" * 64
            boot_cur = "boot-signed-1"
            hunt_dir = os.path.join(td, "hunt-signed")
            os.makedirs(hunt_dir)
            st = object.__new__(ui.UIState)
            st.profile = "default"
            st.hunt_log_dir = hunt_dir
            st.detached_hunt_run_dir = ""
            st._adopted_hunt_run_dir = ""
            st.activity = []
            st.status_msg = ""
            st.cimp = type("_C", (), {"profile_dir": staticmethod(lambda _p: td)})()
            st._warm_start_die_id_sha256 = lambda: die_a
            ws_p = st.warm_start_path()
            with open(ws_p, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "die_id_sha256": die_a,
                        "die_verified": True,
                        "d_card_mv": -48.0,
                        "shot": {"regime": "slow_edge", "v_dip_mv": 375},
                    },
                    fh,
                )
            with open(os.path.join(hunt_dir, "adaptive-win.json"), "w", encoding="utf-8") as fh:
                json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
            ok_s, msg_s = st.record_rc4_closed_window(
                burn_boot_id=boot_cur, journal_path=j_ok, plan_sha=plan_sha, snap_sha=snap_sha,
            )
            self.assertTrue(ok_s, msg_s)
            saved_s = json.load(open(ws_p, encoding="utf-8"))
            self.assertEqual(saved_s["d_card_mv"], -48.0)
            self.assertEqual(saved_s["v_closed_mv"], 350)
            self.assertIn("d=-48.0mV", st.warm_start_summary())
            self.assertIn("rc4>350mV", st.warm_start_summary())

        # 4. P1 #2: non-finite restored state rejected BEFORE Pico lock; _atomic_json serializes before open (zero leaked tmp/fd)
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")
        with tempfile.TemporaryDirectory() as td_nf:
            st_nf = os.path.join(td_nf, "state-nf.json")
            with open(st_nf, "w", encoding="utf-8") as fh:
                fh.write('{"mode":"trough","planner_class":"TroughPlanner","min_v":338,"max_v":450,"d_card_mv":1e400}')
            ev_log = os.path.join(td_nf, "ev")
            lock_p = os.path.join(td_nf, "pico.lock")
            env_nf = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "FAKE_LOG": ev_log,
                "FAKE_SHOTS": "u,M,g",
                "FLOOR": "338",
                "SHOTCAP": "10",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": lock_p,
                "ADAPT_STATE": st_nf,
                "ADAPT_WIN": os.path.join(td_nf, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td_nf, "budget.json"),
            }
            p_nf = subprocess.run(
                [sys.executable, "-I", drive, runner, "card a6",
                 json.dumps({"mode": "trough", "min_v": 338, "max_v": 450, "budget": 10})],
                env=env_nf, cwd=td_nf, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p_nf.returncode, 2, p_nf.stdout + p_nf.stderr)
            self.assertIn("non-finite", p_nf.stdout + p_nf.stderr)
            self.assertFalse(os.path.exists(lock_p))
            self.assertFalse(os.path.exists(ev_log))

            # Verify _atomic_json_strict fails BEFORE creating temp file or leaking fd, while non-strict catches ValueError
            target_f = os.path.join(td_nf, "existing.json")
            with open(target_f, "w", encoding="utf-8") as fh:
                fh.write('{"ok":true}\n')
            check_code = (
                "import json, os, sys\n"
                "sys.path.insert(0, os.path.join(sys.argv[1], 'tests', 'fake'))\n"
                "sys.path.insert(0, os.path.join(sys.argv[1], 'tools'))\n"
                "sys.path.insert(0, os.path.join(sys.argv[1], 'tools', 'hunter'))\n"
                "sys.path.insert(0, os.path.join(sys.argv[1], 'tools', 'runner'))\n"
                "os.environ.update({"
                "'VFI_BDF': '0000:05:00.0', 'VFI_PORT': '/dev/null', 'FLOOR': '338', 'SHOTCAP': '10', "
                "'FAKE_SHOTS': 'u,M,g', 'FAKE_LOG': os.path.join(os.path.dirname(sys.argv[2]), 'ev-hold'), "
                "'FAKE_V': 'clk=400 MHz  nvvdd=0.7180 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3-debug', "
                "'VFI_PICO_LOCK': os.path.join(os.path.dirname(sys.argv[2]), 'pico-hold.lock'), "
                "'ADAPT_STATE': sys.argv[2], "
                "'ADAPT_WIN': os.path.join(os.path.dirname(sys.argv[2]), 'win-hold.json'), "
                "'CIMP_BOOT_BUDGET_PATH': os.path.join(os.path.dirname(sys.argv[2]), 'budget-hold.json'), "
                "'GFW_WAIT': '0.2', 'SHOOT_THROUGH_STALLS': '1'"
                "})\n"
                "sys.argv = ['adaptive_shots.py', 'card a6', json.dumps({'mode': 'trough', 'min_v': 338, 'max_v': 450, 'budget': 10})]\n"
                "import adaptive_shots as A, trough_hunter as TH\n"
                "fds_before = len(os.listdir('/proc/self/fd'))\n"
                "try:\n"
                "    A._atomic_json_strict(sys.argv[2], {'bad': float('inf')})\n"
                "    raise AssertionError('strict must raise')\n"
                "except ValueError:\n"
                "    pass\n"
                "A._atomic_json(sys.argv[2], {'bad': float('inf')}, strict=False)\n"
                "fds_after = len(os.listdir('/proc/self/fd'))\n"
                "assert fds_before == fds_after, (fds_before, fds_after)\n"
                "# Even if planner.to_dict returns a non-finite value at hold time, hold notice + exit 15 MUST survive!\n"
                "orig_td = TH.TroughPlanner.to_dict\n"
                "TH.TroughPlanner.to_dict = lambda self: dict(orig_td(self), injected_bad=float('inf'))\n"
                "rc_h = A.main()\n"
                "assert rc_h == 15, f'expected rc=15 on dsov0_mistimed with broken state save, got {rc_h}'\n"
            )
            p_aj = subprocess.run(
                [sys.executable, "-I", "-c", check_code, ROOT, target_f],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_aj.returncode, 0, p_aj.stdout + p_aj.stderr)
            self.assertIn(">>> STALL DSOV0 HELD (MISTIMED", p_aj.stdout)
            self.assertIn("warning: failed to persist", p_aj.stdout)
            self.assertEqual([f for f in os.listdir(td_nf) if ".tmp." in f], [])
            self.assertEqual(open(target_f, encoding="utf-8").read(), '{"ok":true}\n')

        # 5. P2 #1: early-exit launcher containing unreachable scp lines MUST be refused
        with tempfile.TemporaryDirectory() as td_ee:
            early_br = os.path.join(td_ee, "early_exit_bootrun.sh")
            marker_ee = os.path.join(td_ee, "ran")
            with open(early_br, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/bin/bash\n"
                    "touch " + marker_ee + "\n"
                    "exit 0\n"
                    'scp -q "$RUNNER" "$H:$STAGE_DIR/bisect_shots.py"\n'
                    'scp -q "$HERE/park.py" "$HERE/preflight.py" "$TOOLS/vfi_snap.py" "$TOOLS/vfi_common.py" "$TOOLS/cardlock.py" "$H:$STAGE_DIR/"\n'
                    'scp -q "$TOOLS/hunter/adaptive_sampler.py" "$TOOLS/hunter/trough_hunter.py" "$H:$STAGE_DIR/"\n'
                )
            os.chmod(early_br, 0o755)
            ok_ee, _ = gh._verify_trough_staged_inventory(early_br)
            self.assertFalse(ok_ee, "early-exit launcher with unreachable scp lines must be refused")
            plan_ee = os.path.join(td_ee, "trough.json")
            self.assertEqual(gh.main(["adaptive", "--mode", "trough", "--out", plan_ee]), 0)
            self.assertEqual(
                gh.main(["run", plan_ee, "--card", "a6", "--execute", "--bootrun", early_br, "--log-dir", os.path.join(td_ee, "logs")]),
                2,
            )
            self.assertFalse(os.path.exists(marker_ee))

        # 6. P2 #2: custom plan with env=null or non-numeric FLOOR returns clean UI refusal without crashing
        with tempfile.TemporaryDirectory() as td_bad:
            for name, payload in (
                ("null-env.json", {"phase": "adaptive", "adaptive": {"mode": "trough", "min_v": 338, "max_v": 450, "budget": 10}, "env": None}),
                ("bad-floor.json", {"phase": "adaptive", "adaptive": {"mode": "trough", "min_v": 338, "max_v": 450, "budget": 10}, "env": {"FLOOR": "bad"}}),
            ):
                pf = os.path.join(td_bad, name)
                with open(pf, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh)
                errs = gh.check_plan(payload)
                self.assertTrue(errs, f"{name} must return validation errors")
                st_b = object.__new__(ui.UIState)
                st_b.hunt_plan_custom = pf
                st_b.hunt_plan_error = ""
                st_b.hunt_plan_shot_cap = 120
                st_b.card_label = "a6"
                ok_b, err_b = st_b.validate_hunt_plan()
                self.assertFalse(ok_b, f"{name} must be refused by UI validate_hunt_plan")
                self.assertTrue(err_b)

    def test_4128c02_frozen_producer_refusal_contradictory_journals_eacces_parent_symlink_launcher_and_array_state(self):
        # 1. P1 #1a: ACCEPTANCE TEST USING THE ACTUAL FROZEN vfi_burn.py PRODUCER FIXTURE (rc=4, writes=2)
        tests_dir = os.path.join(ROOT, "tests")
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import ffcheck as fc  # noqa: E402
        import ffmacro as fm  # noqa: E402
        import test_burn as tb  # noqa: E402
        import vfi_burn as vb  # noqa: E402

        with tempfile.TemporaryDirectory() as td:
            snap_obj, snap_sha, _ = fc.load_json_sha(tb.SNAP_PATH)
            plan_obj, plan_sha, _ = fc.load_json_sha(tb.PLAN_PATH)
            snap = fc.load_snapshot(snap_obj)
            plan = fc.load_plan(plan_obj)
            res = fc.check_plan(snap, plan)
            self.assertEqual(res["errors"], [])

            card = tb.FakeCard(snap["rows"])
            orig_setitem = card.__setitem__

            def _close_plm_after_sense(i, val):
                orig_setitem(i, val)
                if i * 4 == fm.FUSECTRL and val == fm.CMD_SENSE:
                    card.reg[fm.PLM_FC] = 0xFFFFFEFE

            card.__class__ = type("_CloseAfterSenseCard", (tb.FakeCard,), {"__setitem__": lambda _s, i, v: _close_plm_after_sense(i, v)})
            bar = fm.Bar0(card)
            frozen_jpath = os.path.join(td, "20261204T163000Z-burn-4242.jsonl")
            journal = vb.Journal(frozen_jpath)
            journal("start", mode="burn", bdf="0000:05:00.0", plan_sha256=plan_sha, snapshot_sha256=snap_sha)
            rc_frozen = vb.session(
                bar, plan, snap, res, "burn",
                log=lambda _m: None, journal=journal, sleep=tb.noop, clock=tb.Clock(),
            )
            journal("end", rc=rc_frozen, writes=len(bar.writes))
            self.assertEqual(rc_frozen, vb.RC_WINDOW)
            self.assertEqual(len(card.programs), 0)
            self.assertEqual(len(bar.writes), 2)

            # Frozen producer's genuine refusal journal (rc=4, writes=2) MUST pass verifier and Stage 6 receipt update!
            self.assertTrue(
                ui.UIState._journal_confirms_plm_window_closed(
                    frozen_jpath, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha,
                ),
                open(frozen_jpath, encoding="utf-8").read(),
            )

            die_a = "a" * 64
            boot_cur = "boot-frozen-1"
            hunt_dir = os.path.join(td, "hunt-frozen")
            os.makedirs(hunt_dir)
            st = object.__new__(ui.UIState)
            st.profile = "default"
            st.hunt_log_dir = hunt_dir
            st.detached_hunt_run_dir = ""
            st._adopted_hunt_run_dir = ""
            st.activity = []
            st.status_msg = ""
            st.cimp = type("_C", (), {"profile_dir": staticmethod(lambda _p: td)})()
            st._warm_start_die_id_sha256 = lambda: die_a
            ws_p = st.warm_start_path()
            with open(ws_p, "w", encoding="utf-8") as fh:
                json.dump({"die_id_sha256": die_a, "die_verified": True, "d_card_mv": -48.0, "shot": {"regime": "slow_edge", "v_dip_mv": 375}}, fh)
            with open(os.path.join(hunt_dir, "adaptive-win.json"), "w", encoding="utf-8") as fh:
                json.dump({"die_id_sha256": die_a, "die_verified": True, "boot_id": boot_cur, "shot": {"v_dip_mv": 350}}, fh)
            ok_f, msg_f = st.record_rc4_closed_window(
                burn_boot_id=boot_cur, journal_path=frozen_jpath, plan_sha=plan_sha, snap_sha=snap_sha,
            )
            self.assertTrue(ok_f, msg_f)
            saved_f = json.load(open(ws_p, encoding="utf-8"))
            self.assertEqual(saved_f["v_closed_mv"], 350)
            self.assertEqual(saved_f["d_card_mv"], -48.0)

            # P1 (a34f98d): single-field contradictions mutated from the real frozen control journal MUST ALL be rejected
            # and leave the prior verified warm-start receipt untouched!
            control_lines = [json.loads(ln) for ln in open(frozen_jpath, encoding="utf-8") if ln.strip()]
            prior_bytes = open(ws_p, "rb").read()
            mutated_cases = {}
            # 1a. Initial status-before already shows closed PLM_FC (frozen core would refuse pre-sense)
            m_before = [dict(x) for x in control_lines]
            m_before[1]["PLM_FC"] = "0xfffffefe"
            mutated_cases["before_plm_closed"] = m_before
            # 1b. Post-sense PLM_FC disagrees with refusal reason string
            m_plm = [dict(x) for x in control_lines]
            m_plm[2]["PLM_FC"] = "0xf8"
            mutated_cases["after_plm_disagrees_with_why"] = m_plm
            # 1c. Terminal write counts 0, 1, 3, 4 (pinned path is strictly 2)
            for bad_w in (0, 1, 3, 4):
                m_w = [dict(x) for x in control_lines]
                m_w[-1]["writes"] = bad_w
                mutated_cases[f"writes_{bad_w}"] = m_w

            for mname, m_evs in mutated_cases.items():
                mp = os.path.join(td, f"mut-{mname}.jsonl")
                with open(mp, "w", encoding="utf-8") as fh:
                    for ev in m_evs:
                        fh.write(json.dumps(ev) + "\n")
                self.assertFalse(
                    ui.UIState._journal_confirms_plm_window_closed(
                        mp, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha,
                    ),
                    f"mutated frozen journal {mname!r} MUST be rejected!",
                )
                ok_m, _ = st.record_rc4_closed_window(
                    burn_boot_id=boot_cur, journal_path=mp, plan_sha=plan_sha, snap_sha=snap_sha,
                )
                self.assertFalse(ok_m, f"record_rc4_closed_window MUST reject {mname!r}")
                self.assertEqual(open(ws_p, "rb").read(), prior_bytes, f"{mname!r} modified prior receipt!")

            # P2 (6227159): JSON float literals rc=4.0 and writes=2.0000000000000001 MUST be rejected & preserve prior receipt
            raw_ctrl = open(frozen_jpath, encoding="utf-8").read()
            for fname, mutated_txt in (
                ("rc_float_4_0", raw_ctrl.replace('"rc": 4', '"rc": 4.0').replace('"rc":4', '"rc":4.0')),
                ("writes_float_2_0000000000000001", raw_ctrl.replace('"writes": 2', '"writes": 2.0000000000000001').replace('"writes":2', '"writes":2.0000000000000001')),
            ):
                self.assertNotEqual(mutated_txt, raw_ctrl, f"mutation {fname} did not alter control journal")
                fp = os.path.join(td, f"mut-{fname}.jsonl")
                with open(fp, "w", encoding="utf-8") as fh:
                    fh.write(mutated_txt)
                self.assertFalse(
                    ui.UIState._journal_confirms_plm_window_closed(
                        fp, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha,
                    ),
                    f"float mutation {fname!r} MUST be rejected!",
                )
                ok_fl, _ = st.record_rc4_closed_window(
                    burn_boot_id=boot_cur, journal_path=fp, plan_sha=plan_sha, snap_sha=snap_sha,
                )
                self.assertFalse(ok_fl, f"record_rc4_closed_window MUST reject {fname!r}")
                self.assertEqual(open(ws_p, "rb").read(), prior_bytes, f"{fname!r} modified prior receipt!")

            # 2. P1 #1b: ALL contradictory / malformed journal variants MUST be rejected
            ev_start = {"event": "start", "mode": "burn", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha}
            ev_before = {"event": "status-before", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x0", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x0", "DSOV_STATUS": "0x0", "PLM_FC": "0xffffffff", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"}
            ev_after = {"event": "status-after-sense", "PMC_BOOT_0": "0x170000a1", "FUSECTRL": "0x40000", "FUSEADDR": "0x0", "EN_SW_OVERRIDE": "0x1", "DEBUGCTRL": "0x0", "CRC_STATUS": "0x55", "EFP_STATUS": "0x1", "DSOV_STATUS": "0x0", "PLM_FC": "0xfffffefe", "WDATA_WR_SECURE": "0x1", "SBFE_SHADOW": "0x1"}
            ev_ref = {"event": "refused", "why": ["PLM 0x8200fc=0xfffffefe (want 0xffffffff)"]}
            ev_end4 = {"event": "end", "rc": 4, "writes": 2}
            bad_journals = {
                "missing_mode": [
                    {"event": "start", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha},
                    ev_before, ev_after, ev_ref, ev_end4,
                ],
                "arm_check_mode": [
                    {"event": "start", "mode": "arm-check", "plan_sha256": plan_sha, "snapshot_sha256": snap_sha},
                    ev_before, ev_after, ev_ref, ev_end4,
                ],
                "start_after_refusal": [
                    ev_before, ev_after, ev_ref, ev_start, ev_end4,
                ],
                "column_program_event": [
                    ev_start, ev_before, ev_after, ev_ref,
                    {"event": "program-column", "row": 6, "bit": 28, "group": "col_ecc", "name": "OPT_ECC_EN"},
                    ev_end4,
                ],
                "fault_end_then_second_end": [
                    ev_start, ev_before, ev_after, ev_ref,
                    {"event": "end", "rc": 3, "writes": 2},
                    ev_end4,
                ],
                "fault_event_before_end": [
                    ev_start, ev_before, ev_after, ev_ref,
                    {"event": "fault", "why": "unexpected fault", "programmed": 0},
                    ev_end4,
                ],
                "trailing_event_after_end": [
                    ev_start, ev_before, ev_after, ev_ref, ev_end4, ev_end4,
                ],
            }
            for bname, evs in bad_journals.items():
                jp = os.path.join(td, f"bad-{bname}.jsonl")
                with open(jp, "w", encoding="utf-8") as fh:
                    for ev in evs:
                        fh.write(json.dumps(ev) + "\n")
                self.assertFalse(
                    ui.UIState._journal_confirms_plm_window_closed(
                        jp, expected_plan_sha=plan_sha, expected_snap_sha=snap_sha,
                    ),
                    f"contradictory journal variant {bname!r} MUST be rejected!",
                )

        # 3. P1 #2: unsearchable parent directory MUST return None (unknown), NEVER empty set -> NEVER adopt old file!
        with tempfile.TemporaryDirectory() as td_perm:
            os.chmod(td_perm, 0o755)
            parent_d = os.path.join(td_perm, "locked-parent")
            burns_d = os.path.join(parent_d, "vfi-burns")
            os.makedirs(burns_d, mode=0o755)
            old_j = os.path.join(burns_d, "20261204T100000Z-burn-111.jsonl")
            with open(old_j, "w", encoding="utf-8") as fh:
                fh.write('{"event":"start"}\n')
            os.chmod(old_j, 0o644)

            fake_cm = type("_CM", (), {"shell_q": staticmethod(cimp.shell_q)})()
            _orig_run = subprocess.run

            def _run_unpriv(cmd, **_kw):
                def _drop():
                    if os.geteuid() == 0:
                        os.setgid(65534)
                        os.setuid(65534)
                return _orig_run(["bash", "-c", cmd[-1]], capture_output=True, text=True, timeout=10, preexec_fn=_drop)

            try:
                os.chmod(parent_d, 0o000)
                with mock.patch.object(cb.subprocess, "run", side_effect=_run_unpriv):
                    pre_locked = cb.list_remote_burn_journals(fake_cm, {}, [], burns_d)
                self.assertIsNone(pre_locked, "inaccessible parent dir MUST return None, not empty set!")
                # Restore parent access: fetch_new_rc4_journal MUST STILL refuse because baseline was None!
                os.chmod(parent_d, 0o755)
                with mock.patch.object(cb.subprocess, "run", side_effect=_run_unpriv):
                    fetched = cb.fetch_new_rc4_journal(fake_cm, {}, [], burns_d, pre_locked, os.path.join(td_perm, "out.jsonl"))
                self.assertEqual(fetched, "", "must NOT adopt pre-existing journal after unknown baseline!")
                # Conversely, genuinely absent burns_d under accessible parent returns empty set
                with mock.patch.object(cb.subprocess, "run", side_effect=_run_unpriv):
                    pre_absent = cb.list_remote_burn_journals(fake_cm, {}, [], os.path.join(parent_d, "fresh-burns"))
                self.assertEqual(pre_absent, set())
            finally:
                try:
                    os.chmod(parent_d, 0o755)
                except OSError:
                    pass

        # 4. P2 #1: symlink alias pointing to canonical bootrun.sh MUST be refused by preflight and launcher
        with tempfile.TemporaryDirectory() as td_sym:
            sym_br = os.path.join(td_sym, "bootrun.sh")
            os.symlink(os.path.join(ROOT, "tools", "runner", "bootrun.sh"), sym_br)
            ok_sym, why_sym = gh._verify_trough_staged_inventory(sym_br)
            self.assertFalse(ok_sym, f"symlink launcher must be refused: {why_sym}")
            plan_sym = os.path.join(td_sym, "trough.json")
            self.assertEqual(gh.main(["adaptive", "--mode", "trough", "--out", plan_sym]), 0)
            with mock.patch.object(gh, "_capture_boot", side_effect=AssertionError("must not invoke symlink launcher")):
                rc_sym = gh.main([
                    "run", plan_sym, "--card", "a6", "--execute", "--bootrun", sym_br,
                    "--log-dir", os.path.join(td_sym, "logs"),
                ])
            self.assertEqual(rc_sym, 2)

        # 5. P2 #2: top-level JSON array containing 1e400 in ADAPT_STATE MUST be refused BEFORE Pico lock
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")
        with tempfile.TemporaryDirectory() as td_arr:
            for arr_txt in ("[1e400]", "[1, 2, 3]"):
                st_arr = os.path.join(td_arr, "state-arr.json")
                with open(st_arr, "w", encoding="utf-8") as fh:
                    fh.write(arr_txt)
                lock_p = os.path.join(td_arr, "pico.lock")
                ev_log = os.path.join(td_arr, "ev")
                env_arr = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "FAKE_LOG": ev_log,
                    "FAKE_SHOTS": "u,g",
                    "FLOOR": "338",
                    "SHOTCAP": "10",
                    "VFI_BDF": "0000:05:00.0",
                    "VFI_PORT": "/dev/null",
                    "VFI_PICO_LOCK": lock_p,
                    "ADAPT_STATE": st_arr,
                    "ADAPT_WIN": os.path.join(td_arr, "win.json"),
                    "CIMP_BOOT_BUDGET_PATH": os.path.join(td_arr, "budget.json"),
                }
                p_arr = subprocess.run(
                    [sys.executable, "-I", drive, runner, "card a6",
                     json.dumps({"mode": "trough", "min_v": 338, "max_v": 450, "budget": 10})],
                    env=env_arr, cwd=td_arr, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(p_arr.returncode, 2, p_arr.stdout + p_arr.stderr)
                self.assertIn("must be a JSON object", p_arr.stdout + p_arr.stderr)
                self.assertFalse(os.path.exists(lock_p), f"array state {arr_txt} reached Pico lock!")
                self.assertFalse(os.path.exists(ev_log), f"array state {arr_txt} touched hardware!")


class TestLiveDryRunHardening(unittest.TestCase):
    """Regression coverage for live-hardware dry-run and public-readiness fixes."""

    def test_classify_boot_rc11_unresolved_gfw_stall_continues_and_nack_stops(self):
        out_stall = (
            "SHOT n=1 step=1 v=394 td=62 np=1 pw=198 vr=750 fast=0 kind=stall GFW=0x00000001 DSOV=0x00000001\n"
            "STOP: unresolved GFW stall at step 1 shot 2 (v=394 td=62 pw=198 vr=750 f=0): "
            "booting GFW=0x00000001 (DSOV=1); refusing in-boot PEX_RST, power cycle\n"
        )
        self.assertEqual(
            gh.classify_boot(out_stall, 11),
            ("stall", 1, "booting GFW=0x00000001 (DSOV=1); refusing in-boot PEX_RST, power cycle"),
        )
        # Unknown nack on rc=11 MUST still halt as unknown
        out_nack = "STOP: shot execution is unknown (nack); power cycle before another shot\n"
        self.assertEqual(gh.classify_boot(out_nack, 11)[0], "unknown")
        # POSSIBLE_DSOV0_HOLD MUST take precedence even if rc=11 text appeared
        out_ds0 = "POSSIBLE_DSOV0_HOLD at step 1\n" + out_stall
        self.assertEqual(gh.classify_boot(out_ds0, 19)[0], "possible_dsov0_hold")

    def test_classify_boot_rc3_boot_reuse_reason_propagated(self):
        out = "boot reuse: held or armed card state (HOLD:DSOV=0); refusing reuse and power cycle: stop\n"
        what, idx, text = gh.classify_boot(out, 3)
        self.assertEqual(what, "unknown")
        self.assertIsNone(idx)
        self.assertIn("HOLD:DSOV=0", text)

    def test_cmd_check_adaptive_plan_summary_and_rejection(self):
        import io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as td:
            plan_p = os.path.join(td, "trough.json")
            self.assertEqual(gh.main(["adaptive", "--mode", "trough", "--min-v", "338", "--max-v", "450", "--out", plan_p]), 0)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gh.main(["check", plan_p])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertIn("adaptive plan LEGAL (mode=trough", buf.getvalue())

            # Tamper min_v below floor -> must fail with rc=1
            data = json.load(open(plan_p, encoding="utf-8"))
            data["adaptive"]["min_v"] = 300
            bad_p = os.path.join(td, "bad.json")
            json.dump(data, open(bad_p, "w", encoding="utf-8"))
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = gh.main(["check", bad_p])
            self.assertEqual(rc2, 1, buf2.getvalue())
            self.assertIn("ILLEGAL", buf2.getvalue())

    def test_preflight_counts_pmbus_read_exception_as_bad(self):
        pf_src = open(os.path.join(ROOT, "tools", "runner", "preflight.py"), encoding="utf-8").read()
        self.assertIn('read failed ({ex})"); bad += 1', pf_src)

    def test_bootrun_nocycle_nodecode_enable_and_no_post_hold_temp(self):
        br_src = open(os.path.join(ROOT, "tools", "runner", "bootrun.sh"), encoding="utf-8").read()
        self.assertIn("COMMAND=0x0002:0x0002", br_src)
        self.assertIn("end temp_raw=skipped_after_hold_or_fail", br_src)

    def test_watch_handles_boot_100_numerically(self):
        cimp_dir = os.path.join(ROOT, "tools", "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp as cimp_mod
        with tempfile.TemporaryDirectory() as td:
            rdir = os.path.join(td, "run1")
            os.makedirs(rdir)
            for n in (2, 10, 100):
                with open(os.path.join(rdir, f"boot-{n:02d}.log"), "w", encoding="utf-8") as fh:
                    fh.write(f"START temp_raw=360 12:00:00\n")
            w = cimp_mod.Watch(dict(cimp_mod.DEFAULTS, log_dir=td, bench_host="", live_temp=False))
            snap = w.snapshot()
            self.assertEqual(snap["boot"], 100)
            self.assertEqual([b["n"] for b in snap["boots"]], [2, 10, 100])



class TestOpusAuditBoundsCalibAndTUI(unittest.TestCase):
    """Regressions for bench BOUNDS enforcement, calibration retry cap, and Stage 4 [X] controls."""

    def test_adaptive_bounds_match_frozen_vfi_common_exact(self):
        import ast
        src = open(os.path.join(ROOT, "tools", "vfi_common.py"), encoding="utf-8").read()
        tree = ast.parse(src)
        frozen_bounds = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "BOUNDS":
                        frozen_bounds = ast.literal_eval(node.value)
        self.assertIsNotNone(frozen_bounds)
        self.assertEqual(AS.BENCH_BOUNDS, frozen_bounds)
        self.assertEqual(AS.ABS_DIP_MIN_MV, frozen_bounds["v_dip"][0])

    def test_validate_attempt_bounds_enforces_all_vfi_common_fields_and_restore_above_dip(self):
        # Valid shot at shallow 450 mV (above BOUNDS v_dip upper 400, allowed up to 825)
        self.assertEqual(
            AS.validate_attempt_bounds(450, 62, 750, -20, 1, 198, 150, 117, tv_us=0, fast=0, floor_mv=338, min_v=338, max_v=450),
            [],
        )
        # Every out-of-bounds parameter is caught
        bad_cases = [
            ("v_dip<280", dict(v_dip_mv=275, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=117)),
            ("v_restore>800", dict(v_dip_mv=388, td_us=62, v_restore_mv=850, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=117)),
            ("v_restore<550", dict(v_dip_mv=388, td_us=62, v_restore_mv=500, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=117)),
            ("v_restore<=v_dip", dict(v_dip_mv=600, td_us=62, v_restore_mv=600, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=117)),
            ("pulses=0", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=0, pw_us=198, gap_us=150, delay_us=117)),
            ("pulses=6", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=6, pw_us=198, gap_us=150, delay_us=117)),
            ("pw=20", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=20, gap_us=150, delay_us=117)),
            ("pw=500", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=500, gap_us=150, delay_us=117)),
            ("gap=20", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=198, gap_us=20, delay_us=117)),
            ("delay=-5", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=-5)),
            ("delay=401", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=401)),
            ("tv=-1", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=117, tv_us=-1)),
            ("fast=2", dict(v_dip_mv=388, td_us=62, v_restore_mv=750, t_restore_us=-20, pulses=1, pw_us=198, gap_us=150, delay_us=117, fast=2)),
        ]
        for label, kw in bad_cases:
            with self.subTest(case=label):
                errs = AS.validate_attempt_bounds(**kw)
                self.assertTrue(errs, f"{label} should have been rejected")

    def test_tampered_warm_start_rejected_by_planner_and_check_plan_and_runner_floor_below_280(self):
        # Tampered warm-start with bad v_restore_mv=999 must be discarded cleanly by TroughPlanner
        bad_ws = {
            "regime": "slow_edge", "v_dip_mv": 388, "v_restore_mv": 999,
            "pulses": 1, "pw_us": 198, "gap_us": 150, "delay_us": 117, "td_us": 62, "fast": 0,
        }
        pl = TH.TroughPlanner(min_v=338, max_v=450, has_trace=False, warm_start=bad_ws, rng=random.Random(1))
        self.assertIsNone(pl.warm_shot_cfg)
        self.assertEqual(pl.warm_remaining, 0)
        self.assertEqual(pl.phase, "slow_cliff")

        # check_plan rejects tampered warm_start and FLOOR < 280
        import goldilocks_hunt as GH
        bad_plan = {
            "tool": "goldilocks_hunt", "version": 1, "phase": "adaptive", "label": "t",
            "max_shots_per_boot": 10, "env": {"FLOOR": 250, "SHOTCAP": 10},
            "adaptive": {"adaptive": True, "mode": "trough", "min_v": 250, "max_v": 406, "budget": 10, "warm_start": bad_ws},
            "columns": [],
        }
        probs = GH.check_plan(bad_plan)
        self.assertTrue(probs)
        joined = "; ".join(probs[0][2])
        self.assertIn("280", joined)
        self.assertIn("v_restore_mv", joined)

        # Runner refuses FLOOR < 280 before touching Pico/device
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")
        with tempfile.TemporaryDirectory() as td:
            env = {k: v for k, v in os.environ.items() if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_"))}
            env.update({
                "FAKE_LOG": os.path.join(td, "ev"), "FAKE_SHOTS": "u", "FLOOR": "250", "SHOTCAP": "4",
                "VFI_BDF": "0000:05:00.0", "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td, "pico.lock"),
                "ADAPT_STATE": os.path.join(td, "st.json"), "ADAPT_WIN": os.path.join(td, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "boot-budget.json"),
            })
            p = subprocess.run(
                [sys.executable, "-I", drive, runner, "card X", json.dumps({"mode": "trough", "min_v": 338, "max_v": 450, "budget": 4})],
                env=env, cwd=td, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("outside absolute bench bounds [280..825]", p.stdout)

    def test_calibration_retry_cap_falls_back_to_untraced_after_3_first_of_boot_shots(self):
        pl = TH.TroughPlanner(min_v=338, max_v=450, has_trace=True, rng=random.Random(3))
        self.assertEqual(pl.phase, "calibrate")
        valid_trace = {"n": 200, "base_mv": 780, "trough_mv": 360}
        # Simulate 3 boots that each end after a valid first-of-boot trace (previously looped forever!)
        for idx in range(TH.MAX_CALIBRATION_SHOTS):
            sh = pl.next_shot()
            self.assertEqual(sh.phase, "calibrate")
            pl.record(sh, "under", trace_summary=valid_trace, is_first=True)
            # Round-trip across boot state persistence after every shot
            pl = TH.TroughPlanner.from_dict(pl.to_dict(), rng=random.Random(3 + idx))
            if idx < TH.MAX_CALIBRATION_SHOTS - 1:
                self.assertEqual(pl.phase, "calibrate")
                self.assertEqual(pl.calibrate_attempts, idx + 1)
        self.assertEqual(pl.phase, "slow_cliff")
        self.assertFalse(pl.has_trace)
        self.assertEqual(pl.last_reason, "calibrate_cap_fallback_untraced")
        self.assertEqual(pl.calibrate_attempts, TH.MAX_CALIBRATION_SHOTS)

    def test_stage4_vband_low_floor_confirmation_and_rc4_shot_validation_and_reset(self):
        import cimp_ui as ui
        with tempfile.TemporaryDirectory() as td:
            die_a = "b" * 64
            st = object.__new__(ui.UIState)
            st.profile = "default"
            st.card_label = "a9"
            st.adaptive_min_v = 338
            st.adaptive_max_v = 406
            st.adaptive_allow_overlap = True
            st.adaptive_poison_streak = 4
            st.include_devidb = True
            st.devid_target = None
            st.activity = []
            st.status_msg = ""
            st.cimp = type("_C", (), {"profile_dir": staticmethod(lambda _p: td)})()
            st._warm_start_die_id_sha256 = lambda: die_a

            # 1. Default cycling NEVER drops floor below 338 mV (skips 325..406 -> 338..450)
            seen = [(st.adaptive_min_v, st.adaptive_max_v)]
            for _ in range(4):
                st.cycle_adaptive_vband()
                seen.append((st.adaptive_min_v, st.adaptive_max_v))
            self.assertEqual(seen, [(338, 406), (350, 406), (338, 450), (388, 450), (338, 406)])

            # 2. Explicit confirm_low_floor=True enters 325..406 and drawer labels it as lowering floor
            st.cycle_adaptive_vband()  # -> 350..406
            self.assertEqual(st.next_adaptive_vband(), (325, 406))
            st.cycle_adaptive_vband(confirm_low_floor=True)
            self.assertEqual((st.adaptive_min_v, st.adaptive_max_v), (325, 406))
            items = {it["key"]: it for it in ui._advanced_drawer_items(st)}
            self.assertIn("LOWERS FLOOR <338", items["adaptive_vband"]["value"])

            # 3. clear_rc4_closed_window removes v_closed_mv while keeping valid d_card_mv & shot,
            #    and drops any tampered out-of-bounds shot
            ws_p = st.warm_start_path()
            os.makedirs(os.path.dirname(ws_p), exist_ok=True)
            with open(ws_p, "w", encoding="utf-8") as fh:
                json.dump({
                    "die_id_sha256": die_a,
                    "die_verified": True,
                    "v_closed_mv": 381,
                    "d_card_mv": -52.5,
                    "shot": {"regime": "slow_edge", "v_dip_mv": 388, "v_restore_mv": 999},  # tampered!
                }, fh)
            self.assertEqual(st.warm_start_v_closed_mv(), 381)
            items2 = {it["key"]: it for it in ui._advanced_drawer_items(st)}
            self.assertIn("rc4>381mV", items2["rc4_floor_reset"]["value"])
            ok_clr, msg_clr = st.clear_rc4_closed_window()
            self.assertTrue(ok_clr, msg_clr)
            self.assertIsNone(st.warm_start_v_closed_mv())
            saved_after = json.load(open(ws_p, encoding="utf-8"))
            self.assertNotIn("v_closed_mv", saved_after)
            self.assertEqual(saved_after["d_card_mv"], -52.5)
            self.assertNotIn("shot", saved_after)  # tampered shot was dropped!

            # 4. record_rc4_closed_window also drops a tampered carried-over shot while saving v_closed_mv
            boot_rc4 = "boot-rc4-tamper"
            hunt_dir = os.path.join(td, "hunt-rc4")
            os.makedirs(hunt_dir, exist_ok=True)
            with open(os.path.join(hunt_dir, "adaptive-win.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "die_id_sha256": die_a, "die_verified": True, "boot_id": boot_rc4,
                    "shot": {"regime": "slow_edge", "v_dip_mv": 375},
                }, fh)
            with open(ws_p, "w", encoding="utf-8") as fh:
                json.dump({
                    "die_id_sha256": die_a, "die_verified": True, "d_card_mv": -50.0,
                    "shot": {"regime": "slow_edge", "v_dip_mv": 388, "v_restore_mv": 950, "pulses": 9},
                }, fh)
            st.hunt_log_dir = hunt_dir
            st.detached_hunt_run_dir = ""
            st._adopted_hunt_run_dir = ""
            st._journal_confirms_plm_window_closed = lambda *a, **k: True
            ok_rc4, msg_rc4 = st.record_rc4_closed_window(
                burn_boot_id=boot_rc4, journal_path=os.path.join(td, "fake.jsonl"),
            )
            self.assertTrue(ok_rc4, msg_rc4)
            saved_rc4 = json.load(open(ws_p, encoding="utf-8"))
            self.assertEqual(saved_rc4["v_closed_mv"], 375)
            self.assertEqual(saved_rc4["d_card_mv"], -50.0)
            self.assertNotIn("shot", saved_rc4)



class TestB279QuantizeAndProblemCardSpeed(unittest.TestCase):
    def test_quantize_mv_keeps_406_and_calibrates_at_406_not_400(self):
        self.assertEqual(TH.quantize_mv(406, 338, 406), 406)
        self.assertEqual(TH.quantize_mv(412, 338, 406), 406)
        self.assertEqual(TH.quantize_mv(406, 338, 400), 400)
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=True, rng=random.Random(1))
        s0 = pl.next_shot()
        self.assertEqual(s0.phase, "calibrate")
        self.assertEqual(s0.v_dip_mv, 406)

    def test_a11_problem_card_overlap_prune_cold_skip_and_fast_single_win(self):
        """Simulate a11 archetype: slow_edge cold, overlap cold at 381/394 & partial+poison wall at 388, fast_single wins at 375."""
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=True, rng=random.Random(7))
        d_mv = -50.0
        vf_poisons: dict[tuple[int, int], int] = {}
        ov_vs_seen: set[int] = set()
        fast_375_hits = 0
        hit_shot = None
        hit_idx = None

        for i in range(1, 70):
            sh = pl.next_shot()
            tr = int(round(sh.v_dip_mv + d_mv))
            t_sum = {"n": 6600, "base_mv": 755, "trough_mv": tr}
            out = "under"
            crc = 0x55
            if sh.regime == "push3_overlap":
                ov_vs_seen.add(sh.v_dip_mv)
                if sh.v_dip_mv == 388:
                    if (i % 2) == 0:
                        out = "partial"
                        crc = 0x00
                    else:
                        out = "poison"
                        crc = None
                        vf_poisons[(sh.v_dip_mv, sh.fast)] = vf_poisons.get((sh.v_dip_mv, sh.fast), 0) + 1
            elif sh.regime == "fast_single" and sh.v_dip_mv == 375:
                fast_375_hits += 1
                if fast_375_hits >= 3:
                    out = "goldilocks"

            pl.record(sh, out, crc_byte=crc, trace_summary=t_sum, is_first=False, gfw=0x3FF)
            if out == "goldilocks":
                hit_shot = sh
                hit_idx = i
                break

        self.assertIsNotNone(hit_shot, "a11 archetype must converge to fast_single v=375")
        self.assertEqual(hit_shot.regime, "fast_single")
        self.assertEqual(hit_shot.v_dip_mv, 375)
        # Zero-cliff slow_edge now goes straight to fast_fallback, winning even faster than before!
        self.assertLessEqual(hit_idx, 25, "zero-cliff a11 archetype should converge in <=25 shots (got %d)" % hit_idx)
        self.assertEqual(ov_vs_seen, set(), "zero-cliff a11 should try fast_single before overlap_sweep")

        # Also verify the cliff-escalated overlap_sweep path still tests v0+2 (394 mV) and prunes too-hot 388 at <=2 poisons
        pl_ov = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=True, rng=random.Random(7))
        pl_ov.d_card_mv = d_mv
        pl_ov.d_samples = [d_mv]
        pl_ov.cliff_seen = True
        pl_ov.cliff_v = 381
        pl_ov._build_overlap_queue()
        ov_vs_seen2: set[int] = set()
        vf_poisons2: dict[tuple[int, int], int] = {}
        fast_hits2 = 0
        hit_shot2 = None
        for i2 in range(1, 70):
            sh2 = pl_ov.next_shot()
            tr2 = int(round(sh2.v_dip_mv + d_mv))
            t_sum2 = {"n": 6600, "base_mv": 755, "trough_mv": tr2}
            out2, crc2 = "under", 0x55
            if sh2.regime == "push3_overlap":
                ov_vs_seen2.add(sh2.v_dip_mv)
                if sh2.v_dip_mv == 388:
                    if (i2 % 2) == 0:
                        out2, crc2 = "partial", 0x00
                    else:
                        out2, crc2 = "poison", None
                        vf_poisons2[(sh2.v_dip_mv, sh2.fast)] = vf_poisons2.get((sh2.v_dip_mv, sh2.fast), 0) + 1
            elif sh2.regime == "fast_single" and sh2.v_dip_mv == 375:
                fast_hits2 += 1
                if fast_hits2 >= 3:
                    out2 = "goldilocks"
            pl_ov.record(sh2, out2, crc_byte=crc2, trace_summary=t_sum2, is_first=False, gfw=0x3FF)
            if out2 == "goldilocks":
                hit_shot2 = sh2
                break
        self.assertIsNotNone(hit_shot2, "cliff-escalated overlap path must still escape to fast_single v=375")
        self.assertEqual(hit_shot2.regime, "fast_single")
        self.assertIn(394, ov_vs_seen2, "overlap sweep should test v0+2 (394 mV)")
        for vf, cnt in vf_poisons2.items():
            self.assertLessEqual(cnt, 2, "too-hot overlap %s should prune at <=2 poisons (got %d)" % (vf, cnt))

        # Round-trip serialization of new overlap tracking fields
        pl2 = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(2))
        pl2._build_overlap_queue()
        sh_a = pl2.next_shot()
        pl2.record(sh_a, "poison")
        # Single poison drops remaining reps of that exact cell instead of repeating it back-to-back
        sh_next = pl2.next_shot()
        self.assertNotEqual(
            (sh_next.v_dip_mv, sh_next.pw_us, sh_next.fast, sh_next.tv_us),
            (sh_a.v_dip_mv, sh_a.pw_us, sh_a.fast, sh_a.tv_us),
        )
        # Second poison on the same (v, fast) at another cell prunes (v, fast) and pivots shallower
        pl2.overlap_queue = [(sh_a.v_dip_mv, 139, sh_a.fast, 171, 2)] + pl2.overlap_queue
        sh_b = pl2.next_shot()
        pl2.record(sh_b, "poison")
        self.assertIn((sh_a.v_dip_mv, sh_a.fast), pl2.overlap_vf_pruned)
        # Next shot after pruning too-hot (v, fast) must step 1 VID shallower (v_up) BEFORE alt_fast at same v
        sh_after_prune = pl2.next_shot()
        self.assertGreater(sh_after_prune.v_dip_mv, sh_a.v_dip_mv)
        snap = pl2.to_dict()
        restored = TH.TroughPlanner.from_dict(snap, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(restored.overlap_vf_pruned, pl2.overlap_vf_pruned)
        self.assertEqual(restored.overlap_vf_poisons, pl2.overlap_vf_poisons)
        self.assertEqual(restored.overlap_v_stats, pl2.overlap_v_stats)



class TestExternalTelemetryHunterFixes(unittest.TestCase):
    def test_untraced_slow_edge_td_sweep_converges_on_shifted_td60_window(self):
        """Replay untraced push3 card where v=394/388/381 stall and v=375 holds at td=60 (not td=62)."""
        for td62_mode in ("sent0", "under", "poison", "stall_warm"):
            with self.subTest(td62_mode=td62_mode):
                pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(11))
                boots = 1
                hit = None
                hit_idx = None
                for i in range(1, 25):
                    sh = pl.next_shot()
                    self.assertEqual(
                        AS.validate_attempt_bounds(
                            v_dip_mv=sh.v_dip_mv, td_us=sh.td_us, v_restore_mv=sh.v_restore_mv,
                            t_restore_us=-20, pulses=sh.pulses, pw_us=sh.pw_us, gap_us=sh.gap_us,
                            delay_us=sh.delay_us, tv_us=sh.tv_us, fast=sh.fast, min_v=338, max_v=406,
                        ),
                        [],
                    )
                    out, crc, s0, gfw = "under", 0x55, False, 0x3FF
                    stalled = False
                    if sh.regime == "slow_edge":
                        if sh.v_dip_mv == 394:
                            out, crc, gfw, stalled = "under", 0x55, 0x309, True
                        elif sh.v_dip_mv in (388, 381):
                            out, crc, gfw, stalled = "lost", 0x57, 0x301, True
                        elif sh.v_dip_mv == 375 and sh.td_us == 60:
                            out, crc, gfw = "goldilocks", 0x55, 0x3FF
                        elif sh.v_dip_mv == 375 and sh.td_us == 62:
                            if td62_mode == "sent0":
                                out, s0 = "sent0", True
                            elif td62_mode == "under":
                                out = "under"
                            elif td62_mode == "poison":
                                out, crc = "poison", None
                            elif td62_mode == "stall_warm":
                                out, crc, gfw, stalled = "under", 0x55, 0x309, True
                    pl.record(sh, out, crc_byte=crc, is_first=False, sent0=s0, gfw=gfw)
                    if out == "goldilocks":
                        hit = sh
                        hit_idx = i
                        break
                    if stalled:
                        boots += 1
                        pl = TH.TroughPlanner.from_dict(pl.to_dict(), min_v=338, max_v=406, has_trace=False)
                self.assertIsNotNone(hit, "td62_mode=%s must converge to v=375 td=60" % td62_mode)
                self.assertEqual(hit.regime, "slow_edge")
                self.assertEqual((hit.v_dip_mv, hit.td_us), (375, 60))
                self.assertLessEqual(hit_idx, 10)
                self.assertLessEqual(boots, 5)

        # Persistent sent0 across core tds must sweep through td=58 and td=53 (final slot) before giving up on v=375
        for target_td in (58, 53):
            with self.subTest(target_td=target_td):
                pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(13))
                pl.slow_queue = [(375, 3), (369, 3)]
                hit = None
                for _ in range(10):
                    sh = pl.next_shot()
                    if sh.v_dip_mv == 375 and sh.td_us == target_td:
                        pl.record(sh, "goldilocks", crc_byte=0x55, gfw=0x3FF)
                        hit = sh
                        break
                    pl.record(sh, "sent0", crc_byte=0x55, sent0=True, gfw=0x3FF)
                self.assertIsNotNone(hit)
                self.assertEqual((hit.v_dip_mv, hit.td_us), (375, target_td))

    def test_overlap_stall_prunes_vf_and_never_loops_across_cold_boots(self):
        """Replay overlap stall loop: unresolved GFW stalls must drop the cell and prune (v, fast) at <=2 stalls."""
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(17))
        pl.cliff_v = 388
        pl._build_overlap_queue()
        stalls_394_f1 = 0
        for _ in range(40):
            sh = pl.next_shot()
            if sh.regime != "push3_overlap":
                break
            if sh.v_dip_mv == 394 and sh.fast == 1:
                stalls_394_f1 += 1
                pl.record(sh, "under", crc_byte=0x55, gfw=0x309)
                # Simulate cold reboot reload after rc=11 stall_stop
                pl = TH.TroughPlanner.from_dict(pl.to_dict(), min_v=338, max_v=406, has_trace=False)
            else:
                pl.record(sh, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertLessEqual(stalls_394_f1, 2, "stalling (394, fast=1) must prune after <=2 stalls")
        self.assertIn((394, 1), pl.overlap_vf_pruned)

        # Hard GFW=0x01 stall in overlap prunes (v, fast) on the very first hit
        pl01 = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(19))
        pl01._build_overlap_queue()
        sh0 = pl01.next_shot()
        pl01.record(sh0, "lost", crc_byte=0x57, gfw=0x301)
        self.assertIn((sh0.v_dip_mv, sh0.fast), pl01.overlap_vf_pruned)
        sh1 = pl01.next_shot()
        self.assertNotEqual((sh1.v_dip_mv, sh1.fast), (sh0.v_dip_mv, sh0.fast))

    def test_overlap_sent0_and_partial_walls_bounded_pw_and_prune_to_fallback(self):
        """Replay combined Run #6/#10/#16 worst-case: shallow stall, partial wall, sent0 plateau, fallback hot trail."""
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(23))
        overlap_pws: list[int] = []
        vf_hot_counts: dict[tuple[int, int], int] = {}
        vf_stall_counts: dict[tuple[int, int], int] = {}
        fallback_stall_394 = 0
        hit = None
        hit_idx = None

        for i in range(1, 140):
            sh = pl.next_shot()
            out, crc, s0, gfw = "under", 0x55, False, 0x3FF
            stalled = False
            if sh.regime == "slow_edge":
                if sh.v_dip_mv == 394:
                    out, crc, gfw, stalled = "under", 0x55, 0x309, True
                elif sh.v_dip_mv in (388, 381):
                    out, crc, gfw, stalled = "lost", 0x57, 0x301, True
                elif sh.v_dip_mv == 375:
                    out, s0 = "sent0", True
                else:
                    out = "under"
            elif sh.regime == "push3_overlap":
                overlap_pws.append(sh.pw_us)
                if sh.v_dip_mv == 394 and sh.fast == 1:
                    out, crc, gfw, stalled = "under", 0x55, 0x309, True
                    vf_stall_counts[(394, 1)] = vf_stall_counts.get((394, 1), 0) + 1
                elif sh.v_dip_mv == 388:
                    out, s0 = "sent0", True
                    vf_hot_counts[(388, sh.fast)] = vf_hot_counts.get((388, sh.fast), 0) + 1
                elif sh.v_dip_mv == 381:
                    out, crc = "partial", 0x00
                    vf_hot_counts[(381, sh.fast)] = vf_hot_counts.get((381, sh.fast), 0) + 1
            elif sh.regime == "fast_single":
                if sh.v_dip_mv == 394:
                    out, crc, gfw, stalled = "under", 0x55, 0x309, True
                    fallback_stall_394 += 1
                elif sh.v_dip_mv in (381, 375):
                    out, s0 = "sent0", True
                elif sh.v_dip_mv == 369:
                    out = "goldilocks"

            pl.record(sh, out, crc_byte=crc, is_first=False, sent0=s0, gfw=gfw)
            if out == "goldilocks":
                hit = sh
                hit_idx = i
                break
            if stalled:
                pl = TH.TroughPlanner.from_dict(pl.to_dict(), min_v=338, max_v=406, has_trace=False)

        self.assertIsNotNone(hit, "must escape overlap walls/stalls and converge on fast_single v=369")
        self.assertEqual((hit.regime, hit.v_dip_mv), ("fast_single", 369))
        self.assertLessEqual(hit_idx, 120, "should converge cleanly without 545-shot runaway (got %d)" % hit_idx)
        self.assertTrue(overlap_pws, "overlap sweep should have been exercised")
        for pw_v in overlap_pws:
            b_lo, b_hi = TH._overlap_boost_bounds(pw_v)
            self.assertTrue(b_lo <= pw_v <= b_hi, f"pw={pw_v} outside band [{b_lo}..{b_hi}]")
        self.assertLessEqual(vf_stall_counts.get((394, 1), 0), 2)
        self.assertLessEqual(fallback_stall_394, 1)
        for vf, cnt in vf_hot_counts.items():
            self.assertLessEqual(cnt, TH.OVERLAP_MAX_HOT_PER_VF, "hot wall %s exceeded cap: %d" % (vf, cnt))

    def test_legacy_state_dict_loads_and_new_fields_roundtrip(self):
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(29))
        pl._build_overlap_queue()
        sh = pl.next_shot()
        pl.record(sh, "under", crc_byte=0x55, gfw=0x309)
        snap = pl.to_dict()
        # Verify new fields round-trip cleanly
        restored = TH.TroughPlanner.from_dict(snap, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(restored.overlap_vf_stalls, pl.overlap_vf_stalls)
        self.assertEqual(restored.overlap_vf_hot, pl.overlap_vf_hot)
        self.assertEqual(restored.overlap_vf_boosts, pl.overlap_vf_boosts)
        self.assertEqual(restored.fallback_hot_extended, pl.fallback_hot_extended)

        # Legacy state dict without new fields must still load cleanly
        legacy = dict(snap)
        for k in ("overlap_vf_stalls", "overlap_vf_hot", "overlap_vf_boosts", "fallback_hot_extended"):
            legacy.pop(k, None)
        restored_leg = TH.TroughPlanner.from_dict(legacy, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(restored_leg.overlap_vf_stalls, {})
        self.assertEqual(restored_leg.overlap_vf_hot, {})
        self.assertEqual(restored_leg.overlap_vf_boosts, {})
        self.assertEqual(restored_leg.fallback_hot_extended, set())

        # Empty overlap_queue after pruning must transition to fast_fallback on reload, not resurrect pruned cells
        empty_snap = pl.to_dict()
        empty_snap["phase"] = "overlap_sweep"
        empty_snap["overlap_queue"] = []
        restored_empty = TH.TroughPlanner.from_dict(empty_snap, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(restored_empty.phase, "fast_fallback")
        self.assertTrue(restored_empty.fallback_queue)



class TestFieldNotesFixes20261210(unittest.TestCase):
    """Regression tests for P1..P5, tv=171 ordering, and Stage 4 custom plan loading."""

    def test_p4_sent0_continue_default_on_manual_phases_and_opt_out(self):
        gh_py = os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py")
        for sub_args in (
            ["train", "--from", "381", "--to", "375", "--json"],
            ["slow", "--v", "375", "--json"],
            ["init", "--depths", "381", "--json"],
            ["overlap", "--v", "381", "--json"],
            ["dwell", "--v", "375", "--s1", "-55", "--json"],
        ):
            r = subprocess.run([sys.executable, gh_py] + sub_args, capture_output=True, text=True, check=True)
            plan = json.loads(r.stdout)
            self.assertEqual(plan["env"].get("SENT0_CONTINUE"), 1, f"missing SENT0_CONTINUE=1 for {sub_args}")

        # Legacy strict opt-out --stop-on-sent0 omits SENT0_CONTINUE; --continue-sent0 stays accepted
        r_off = subprocess.run([sys.executable, gh_py, "slow", "--v", "375", "--stop-on-sent0", "--json"],
                               capture_output=True, text=True, check=True)
        self.assertNotIn("SENT0_CONTINUE", json.loads(r_off.stdout)["env"])
        r_compat = subprocess.run([sys.executable, gh_py, "slow", "--v", "375", "--continue-sent0", "--json"],
                                  capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(r_compat.stdout)["env"].get("SENT0_CONTINUE"), 1)

    def test_p1_train_allow_overlap_and_deep_timing_s1_minus_390(self):
        gh_py = os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py")
        # Without --allow-overlap, delay=330 td=-60 3x198 puts pulse 1 dip across t=0 (-42..+5) and is rejected
        r_no = subprocess.run(
            [sys.executable, gh_py, "train", "--depths", "310", "--delay", "330", "--td", "-60",
             "--np", "3", "--pw", "198", "--gap", "150", "--floor", "300"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(r_no.returncode, 0)
        self.assertIn("across the PEX_RST release", r_no.stderr)

        # With --allow-overlap, the deep-timing 3-pulse plan builds cleanly and passes check_plan
        r_ok = subprocess.run(
            [sys.executable, gh_py, "train", "--depths", "331,325,310", "--delay", "330", "--td", "-60",
             "--np", "3", "--pw", "198", "--gap", "150", "--floor", "300", "--allow-overlap", "--json"],
            capture_output=True, text=True, check=True,
        )
        plan = json.loads(r_ok.stdout)
        self.assertTrue(plan.get("allow_overlap"))
        self.assertEqual(plan.get("firmware"), "push3")
        self.assertEqual(len(plan["columns"]), 3)
        self.assertEqual(gh.check_plan(plan), [])

    def test_overlap_schedules_pinned_tv171_before_tv0(self):
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(31))
        pl._build_overlap_queue()
        self.assertTrue(pl.overlap_queue)
        # First cell must use safe pinned tv=171, not unpinned tv=0
        self.assertEqual(pl.overlap_queue[0][3], 171)
        tv_seq = [cell[3] for cell in pl.overlap_queue[:4]]
        self.assertEqual(tv_seq[:3], [171, 171, 171])
        self.assertEqual(tv_seq[3], 0)

    def test_p1_trough_planner_deep_train_fallback_dispatch_roundtrip_and_latch_guard(self):
        pl = TH.TroughPlanner(min_v=300, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(33))
        pl.cliff_v = 319
        pl._enter_fallback("test_deep")
        deep_items = [x for x in pl.fallback_queue if x[0] == "deep_train"]
        self.assertTrue(deep_items, "expected deep_train entries in fallback_queue when allow_overlap=True")
        # Smooth quantized stepping down from anchor (no sudden jump straight to floor)
        self.assertEqual([x[1] for x in deep_items], [319, 312, 306, 300])

        # Advance to first deep_train item
        pl.fallback_queue = [x for x in pl.fallback_queue if x[0] == "deep_train"]
        first_v = pl.fallback_queue[0][1]
        sh = pl.next_shot()
        self.assertEqual(sh.regime, "train")
        self.assertEqual(sh.v_dip_mv, first_v)
        self.assertEqual(sh.delay_us, 330)
        self.assertEqual(sh.td_us, -60)
        self.assertEqual(sh.pulses, 3)
        self.assertEqual(sh.pw_us, 198)
        self.assertTrue(sh.allow_overlap)

        # Round-trip preserves deep_train when allow_overlap=True, strips when False
        snap = pl.to_dict()
        r_yes = TH.TroughPlanner.from_dict(snap, min_v=300, max_v=406, has_trace=False)
        self.assertTrue(any(x[0] == "deep_train" for x in r_yes.fallback_queue))
        snap_no = dict(snap, allow_overlap=False)
        r_no = TH.TroughPlanner.from_dict(snap_no, min_v=300, max_v=406, has_trace=False)
        self.assertFalse(any(x[0] == "deep_train" for x in r_no.fallback_queue))

        # Recording a clean under decrements reps on deep_train; a latch purges all train & deep_train entries
        pl.record(sh, "under")
        self.assertEqual(pl.fallback_queue[0], ("deep_train", first_v, 1))
        pl.record(sh, "lost", latched=True)
        self.assertTrue(pl.latched_train)
        self.assertFalse(any(x[0] in ("train", "deep_train") for x in pl.fallback_queue))

    def test_p1_fallback_drains_cleanly_at_default_floor_no_stuck_loop(self):
        # Regression: unquantized effective_min_v (338 vs _q(338)=344) must never stall fallback_queue pop.
        for min_v in (338, 325, 300):
            pl = TH.TroughPlanner(min_v=min_v, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(41))
            pl.cliff_v = pl._q(min_v + 6)
            pl._enter_fallback("drain_test")
            init_len = len(pl.fallback_queue)
            self.assertGreater(init_len, 0)
            for _reg, v_mv, _reps in pl.fallback_queue:
                self.assertEqual(v_mv, pl._q(v_mv), f"unquantized fallback v={v_mv} at min_v={min_v}")

            total_expected_reps = sum(reps for _reg, _v, reps in pl.fallback_queue)
            last_key = None
            same_run = 0
            for step in range(total_expected_reps):
                self.assertEqual(pl.phase, "fast_fallback")
                sh = pl.next_shot()
                key = (sh.regime, sh.v_dip_mv, sh.delay_us, sh.td_us)
                same_run = same_run + 1 if key == last_key else 1
                last_key = key
                self.assertLessEqual(same_run, 4, f"stuck repeating {key} at min_v={min_v}")
                pl.record(sh, "under")
            # Queue must be completely drained now; next shot advances cycle_round out of fast_fallback
            self.assertEqual(pl.fallback_queue, [])
            sh_next = pl.next_shot()
            self.assertNotEqual(pl.phase, "fast_fallback")
            self.assertGreaterEqual(pl.cycle_round, 1)
            self.assertIsNotNone(sh_next)

    def test_p2_p3_skipped_illegal_and_probe_off_banner_on_dry_run(self):
        gh_py = os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py")
        with tempfile.TemporaryDirectory() as td:
            plan_p = os.path.join(td, "slow-skip.json")
            subprocess.run(
                [sys.executable, gh_py, "slow", "--v", "350,331", "--floor", "338", "--out", plan_p],
                capture_output=True, text=True, check=True,
            )
            pl = json.load(open(plan_p, encoding="utf-8"))
            self.assertEqual(pl.get("skipped_illegal"), 11)
            self.assertTrue(any("below FLOOR 338 mV" in r for r in pl.get("skipped_illegal_reasons", [])))

            r_run = subprocess.run(
                [sys.executable, gh_py, "run", plan_p, "--card", "a1"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("WARNING: 11 step(s) were skipped as illegal", r_run.stdout)
            self.assertIn("below FLOOR 338 mV", r_run.stdout)

            # Untraced trough dry-run prints probe-off note
            ad_p = os.path.join(td, "trough.json")
            subprocess.run(
                [sys.executable, gh_py, "adaptive", "--mode", "trough", "--out", ad_p],
                capture_output=True, text=True, check=True,
            )
            r_ad = subprocess.run(
                [sys.executable, gh_py, "run", ad_p, "--card", "a1"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("probe-off mode uses cliff/poison/overlap search", r_ad.stdout)

    def test_p2_p5_ui_low_floor_300_custom_plan_loader_and_profile_temp_gate(self):
        with tempfile.TemporaryDirectory() as td:
            st = object.__new__(ui.UIState)
            st.profile = "default"
            st.card_label = "a1"
            st.eff = {"tmin_c": 39.5, "tstart_c": 41.0, "ssh_auth": "key", "runner_host": "local", "log_dir": td}
            st.hunt_mode_idx = 0
            st.adaptive_submode = "trough"
            st.adaptive_min_v = 338
            st.adaptive_max_v = 406
            st.adaptive_allow_overlap = True
            st.adaptive_poison_streak = 4
            st.adaptive_fast_shot = True
            st.adaptive_on_poison_continue = True
            st.trace_probe_on = False
            st.hunt_plan_custom = ""
            st.hunt_plan_error = ""
            st.hunt_plan_shot_cap = 350
            st.activity = []
            st.status_msg = ""

            # 1. V-band includes (300, 406) behind FLOOR300 confirmation; unconfirmed skips both <338 bands
            self.assertIn((300, 406), ui.UIState.ADAPTIVE_VBANDS)
            st.cycle_adaptive_vband()  # -> 350..406
            self.assertEqual(st.next_adaptive_vband(), (325, 406))
            st.cycle_adaptive_vband(confirm_low_floor=True)  # -> 325..406
            self.assertEqual((st.adaptive_min_v, st.adaptive_max_v), (325, 406))
            self.assertEqual(st.next_adaptive_vband(), (300, 406))
            ok_300, msg_300 = st.cycle_adaptive_vband(confirm_low_floor=True)
            self.assertTrue(ok_300)
            self.assertEqual((st.adaptive_min_v, st.adaptive_max_v), (300, 406))
            self.assertIn("LOW FLOOR <338mV confirmed", msg_300)

            # Declining from 325..406 skips 300..406 -> 338..450 with dynamic band label
            st.adaptive_min_v, st.adaptive_max_v = 325, 406
            _, msg_skip = st.cycle_adaptive_vband(confirm_low_floor=False)
            self.assertEqual((st.adaptive_min_v, st.adaptive_max_v), (338, 450))
            self.assertIn("Skipped low-floor 300..406", msg_skip)

            # 2. Interactive Stage 4 custom plan loader: loads valid JSON, rolls back on bad path, clears on empty
            good_plan = os.path.join(td, "custom-deep.json")
            with open(good_plan, "w", encoding="utf-8") as fh:
                json.dump({"tool": "goldilocks_hunt", "phase": "train", "columns": [{"steps": [[310, -60, 3, 198, 750, 1, 2, 0, -20, 0, 330, 150]]}], "max_shots_per_boot": 90}, fh)
            ok_ld, msg_ld = st.set_custom_hunt_plan(good_plan)
            self.assertTrue(ok_ld, msg_ld)
            self.assertEqual(st.hunt_plan_custom, os.path.abspath(good_plan))
            self.assertEqual(st.hunt_plan_shot_cap, 90)

            ok_bad, _ = st.set_custom_hunt_plan(os.path.join(td, "missing.json"))
            self.assertFalse(ok_bad)
            # Atomic rollback keeps the previously loaded good plan intact
            self.assertEqual(st.hunt_plan_custom, os.path.abspath(good_plan))
            self.assertEqual(st.hunt_plan_error, "")

            ok_clr, _ = st.set_custom_hunt_plan("")
            self.assertTrue(ok_clr)
            self.assertEqual(st.hunt_plan_custom, "")

            # 3. P5: cimp hunt prints loud WARNING when ambient TMIN/TSTART overrides profile
            cfg_p = os.path.join(td, "cimp.json")
            with open(cfg_p, "w", encoding="utf-8") as fh:
                json.dump({
                    "profiles": {
                        "default": {
                            "bench_host": "bench.local",
                            "bench_user": "root",
                            "bench_py": "/opt/vfi/venv/bin/python",
                            "power": "manual",
                            "card": "a1",
                            "tmin_c": 39.5,
                            "tstart_c": 41.0,
                            "log_dir": td,
                            "cards": {"a1": {"tag": "a1", "gpc": "0x0", "smc": "0x0"}},
                        }
                    }
                }, fh)
            env_ovr = dict(os.environ, CIMP_CONFIG=cfg_p, TMIN="300", TSTART="450")
            r_warn = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "cimp", "cimp.py"), "hunt", "run", good_plan],
                capture_output=True, text=True, env=env_ovr,
            )
            self.assertIn("gate 300..450 raw", r_warn.stdout)
            self.assertIn("WARNING: shell env overrides profile temp gate", r_warn.stdout)
            self.assertIn("TMIN=300", r_warn.stdout)
            self.assertIn("TSTART=450", r_warn.stdout)

            # Matching ambient env does NOT print override warning
            env_ok = dict(os.environ, CIMP_CONFIG=cfg_p, TMIN="395", TSTART="410")
            r_clean = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "cimp", "cimp.py"), "hunt", "run", good_plan],
                capture_output=True, text=True, env=env_ok,
            )
            self.assertIn("gate 395..410 raw", r_clean.stdout)
            self.assertNotIn("WARNING: shell env overrides profile temp gate", r_clean.stdout)

    def test_p5_stage4_start_hunt_enforces_profile_temp_gate_over_ambient_env(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "cimp.json")
            with open(cfg_p, "w", encoding="utf-8") as fh:
                json.dump({
                    "profiles": {
                        "default": {
                            "bench_host": "bench.local",
                            "bench_user": "root",
                            "bench_py": "/opt/vfi/venv/bin/python",
                            "power": "manual",
                            "bench_mac": "00:00:5e:00:53:55",
                            "card": "a1",
                            "tmin_c": 39.5,
                            "tstart_c": 41.0,
                            "log_dir": td,
                            "cards": {"a1": {"tag": "a1", "gpc": "0x0", "smc": "0x0"}},
                        }
                    }
                }, fh)
            captured_env = {}
            real_popen = ui.subprocess.Popen
            class _DummyProc:
                pid = 99999
                def poll(self): return None
            def _fake_popen(cmd, **kw):
                if isinstance(cmd, (list, tuple)) and "hunt" in cmd and "run" in cmd:
                    captured_env.update(kw.get("env") or {})
                    return _DummyProc()
                return real_popen(cmd, **kw)

            with mock.patch.dict(os.environ, {"CIMP_CONFIG": cfg_p, "XDG_CONFIG_HOME": td, "TMIN": "300", "TSTART": "450"}, clear=False):
                st = ui.UIState(cimp, "default", "a1")
                st._refresh_bench_conflict = lambda: False
                st._check_local_bench_preflight = lambda check_extended=True: (True, "")
                st._armed_or_cold_cycle_required = lambda: False
                st._check_verify_not_owed = lambda: (True, "")
                st._check_not_suspect = lambda: (True, "")
                st._check_partial_pending_not_owed = lambda: (True, "")
                st._check_plan_not_abandoned = lambda: (True, "")
                st._enforce_bench_gate = lambda *a, **k: (True, "", {})
                st._disable_live_temp = lambda: None
                with mock.patch.object(ui.subprocess, "Popen", side_effect=_fake_popen):
                    with mock.patch.object(ui, "_read_proc_starttime", return_value="123"):
                        with mock.patch.object(ui, "_read_local_boot_id", return_value="boot-1"):
                            ok = st.start_hunt(check_locks=False, check_remote_plan=False)
            self.assertTrue(ok, st.activity[-5:] if st.activity else "")
            self.assertEqual(captured_env.get("TMIN"), "395")
            self.assertEqual(captured_env.get("TSTART"), "410")


class TestTelemetryDrivenFixes20261211(unittest.TestCase):
    """Regression tests for 2-stall slow_cliff escalation, td=56/53 sweep, and short-dip overlap."""

    def test_slow_cliff_escalates_after_two_consecutive_stall01_boots(self):
        # Untraced slow_cliff starts at 388; 388+381 stall_01 holds back the 2-stall shortcut until 375 is probed,
        # while 2 consecutive stall_01 boots (CRC=0x77 on #2) once 375 is reached (381 -> 375) escalate immediately.
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(51))
        self.assertEqual(pl.phase, "slow_cliff")
        # 388 clean unders advance to 381 (no stall cliff at 388)
        for _ in range(2):
            s = pl.next_shot()
            self.assertEqual(s.v_dip_mv, 388)
            pl.record(s, "under", crc_byte=0x55, gfw=0x3FF)
        sh1 = pl.next_shot()
        self.assertEqual(sh1.v_dip_mv, 381)
        pl.record(sh1, "lost", crc_byte=0x75, gfw=0x301)  # stall_01 #1 at 381
        self.assertEqual(pl.phase, "slow_cliff")
        self.assertEqual(pl.slow_stall01_streak, 1)

        # Persist across cold power-cycle reload
        pl = TH.TroughPlanner.from_dict(pl.to_dict(), min_v=338, max_v=406, has_trace=False)
        self.assertEqual(pl.slow_stall01_streak, 1)
        sh2 = pl.next_shot()
        self.assertEqual(sh2.v_dip_mv, 375)
        pl.record(sh2, "lost", crc_byte=0x77, gfw=0x301)  # stall_01 #2 at 375 -> immediate overlap escalation
        self.assertEqual(pl.phase, "overlap_sweep")
        self.assertEqual(pl.slow_stall01_streak, 0)
        self.assertIn("slow_stall01_streak", pl.last_reason)
        self.assertTrue(pl.overlap_queue)

        # With allow_overlap=False, 2 consecutive stall_01 hits at 381 -> 375 escalate cleanly to fast_fallback
        pl_no = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=False, has_trace=False, rng=random.Random(52))
        for _ in range(2):
            pl_no.record(pl_no.next_shot(), "under", crc_byte=0x55, gfw=0x3FF)
        pl_no.record(pl_no.next_shot(), "lost", crc_byte=0x75, gfw=0x301)
        pl_no.record(pl_no.next_shot(), "lost", crc_byte=0x77, gfw=0x301)
        self.assertEqual(pl_no.phase, "fast_fallback")

        # With CRC=0x57 (single-block compass), 2 stalls stay in slow_cliff (allowing 375 probe), 3rd escalates
        pl57 = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(520))
        pl57.record(pl57.next_shot(), "lost", crc_byte=0x57, gfw=0x301)
        pl57.record(pl57.next_shot(), "lost", crc_byte=0x57, gfw=0x301)
        self.assertEqual(pl57.phase, "slow_cliff")
        self.assertEqual(pl57.slow_stall01_streak, 2)
        pl57.record(pl57.next_shot(), "lost", crc_byte=0x57, gfw=0x301)
        self.assertEqual(pl57.phase, "overlap_sweep")

        # Non-stall_01 shot resets slow_stall01_streak
        pl_rst = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(53))
        pl_rst.record(pl_rst.next_shot(), "lost", crc_byte=0x75, gfw=0x301)
        self.assertEqual(pl_rst.slow_stall01_streak, 1)
        pl_rst.record(pl_rst.next_shot(), "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(pl_rst.slow_stall01_streak, 0)
        self.assertEqual(pl_rst.phase, "slow_cliff")

        # Legacy state dict without slow_stall01_streak loads cleanly with default 0
        leg = pl_rst.to_dict()
        leg.pop("slow_stall01_streak", None)
        pl_leg = TH.TroughPlanner.from_dict(leg, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(pl_leg.slow_stall01_streak, 0)

    def test_slow_edge_td_sweep_includes_56_and_53_after_core_triplet(self):
        self.assertEqual(TH.SLOW_EDGE_TDS, (60, 58, 56, 59, 61, 57, 53))
        self.assertEqual(len(TH.SLOW_EDGE_TDS), 7)
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(54))
        pl.slow_outcomes[375] = []
        seen_tds = []
        for _ in range(7):
            seen_tds.append(pl._slow_td_for(375))
            pl.slow_outcomes[375].append("sent0")
        self.assertEqual(seen_tds, [60, 58, 56, 59, 61, 57, 53])

    def test_overlap_short_dip_probes_dispatch_correct_td_and_band_aware_boost(self):
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(55))
        pl._build_overlap_queue()
        v0 = pl.overlap_queue[0][0]
        pws_v0 = [c[1] for c in pl.overlap_queue if c[0] == v0 and c[2] == 1 and c[3] == 171]
        for spw in (90, 83, 58):
            self.assertIn(spw, pws_v0)

        # Dispatch pw=90, 83, 58 and verify exact td_us (-13, -13, 27) and legal bounds
        for spw, want_td in ((90, -13), (83, -13), (58, 27)):
            pl.overlap_queue = [(v0, spw, 1, 171, 2)]
            sh = pl.next_shot()
            self.assertEqual(sh.regime, "push3_overlap")
            self.assertEqual(sh.pw_us, spw)
            self.assertEqual(sh.td_us, want_td)
            self.assertEqual(sh.tv_us, 171)
            self.assertTrue(sh.allow_overlap)
            errs = AS.validate_attempt_bounds(
                sh.v_dip_mv, sh.td_us, sh.v_restore_mv, -20, sh.pulses, sh.pw_us,
                sh.gap_us, sh.delay_us, tv_us=sh.tv_us, fast=sh.fast, min_v=338, max_v=406,
            )
            self.assertEqual(errs, [], f"bounds error for pw={spw}: {errs}")

        # Hot signal on pw=58 boosts inside [50..66] (56, 60), never jumping to 124..164
        pl2 = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(56))
        pl2._build_overlap_queue()
        pl2.overlap_queue = [(v0, 58, 1, 171, 2)] + [c for c in pl2.overlap_queue if c[:4] != (v0, 58, 1, 171)]
        sh58 = pl2.next_shot()
        pl2.record(sh58, "sent0", sent0=True)
        head_pws = [c[1] for c in pl2.overlap_queue[:4] if c[0] == v0 and c[2] == 1]
        self.assertIn(56, head_pws)
        self.assertIn(60, head_pws)



class TestTelemetryFixes20261214(unittest.TestCase):
    def test_deep_train_warm_start_preserves_allow_overlap_and_gates_on_push3(self):
        # Overlap geometry detector matches PMBus write window across t=0
        self.assertTrue(AS.shot_overlaps_release(td_us=-60, delay_us=330, pulses=3, pw_us=198, gap_us=150))
        self.assertFalse(AS.shot_overlaps_release(td_us=-60, delay_us=117, pulses=3, pw_us=198, gap_us=150))
        self.assertFalse(AS.shot_overlaps_release(td_us=60, delay_us=117, pulses=1, pw_us=198, gap_us=150))
        self.assertTrue(AS.shot_overlaps_release(td_us=44, delay_us=117, pulses=1, pw_us=70, gap_us=150))

        # Both explicit allow_overlap=True and legacy saved warm-start dicts without the key infer allow_overlap=True
        base_deep = {
            "regime": "train", "v_dip_mv": 375, "td_us": -60, "pulses": 3,
            "pw_us": 198, "v_restore_mv": 750, "fast": 1, "delay_us": 330,
            "gap_us": 150, "tv_us": 0,
        }
        for label, raw in (
            ("explicit_true", dict(base_deep, allow_overlap=True)),
            ("omitted_legacy", dict(base_deep)),
        ):
            with self.subTest(case=label):
                clean, errs = AS.validate_warm_shot_dict(raw)
                self.assertEqual(errs, [])
                self.assertIsNotNone(clean)
                self.assertTrue(clean["allow_overlap"])

        # Non-bool allow_overlap is rejected fail-closed
        bad_clean, bad_errs = AS.validate_warm_shot_dict(dict(base_deep, allow_overlap="yes"))
        self.assertIsNone(bad_clean)
        self.assertTrue(bad_errs)

        # Push3 planner emits warm deep-train with allow_overlap=True and runner release_check accepts it
        pl_ok = TH.TroughPlanner(
            min_v=338, max_v=406, allow_overlap=True, has_trace=False,
            warm_start={"shot": dict(base_deep, allow_overlap=True)}, rng=random.Random(71),
        )
        sh = pl_ok.next_shot()
        self.assertEqual(sh.phase, "warm")
        self.assertEqual(sh.regime, "train")
        self.assertEqual(sh.delay_us, 330)
        self.assertEqual(sh.pulses, 3)
        self.assertTrue(sh.allow_overlap)
        self.assertEqual(AS.validate_regime_shot(sh, floor_mv=338, min_v=338, max_v=406), [])

        # End-to-end runner test: deep-train warm-start with overlap warning ('W') is NOT rejected as MISTIMED
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")
        with tempfile.TemporaryDirectory() as td:
            die_sha = "e" * 64
            win_p = os.path.join(td, "win.json")
            env = {
                k: v for k, v in os.environ.items()
                if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_", "POISON_", "TRACE"))
            }
            env.update({
                "FAKE_LOG": os.path.join(td, "events"),
                "FAKE_SHOTS": "u,W,g",
                "FAKE_V": "clk=400 MHz  nvvdd=0.7180 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3",
                "FLOOR": "338",
                "SHOTCAP": "6",
                "VFI_BDF": "0000:05:00.0",
                "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td, "pico.lock"),
                "ADAPT_STATE": os.path.join(td, "state.json"),
                "ADAPT_WIN": win_p,
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "boot-budget.json"),
                "VERIFIED_DIE_SHA256": die_sha,
            })
            cfg = {
                "mode": "trough",
                "min_v": 338,
                "max_v": 406,
                "allow_overlap": True,
                "die_id_sha256": die_sha,
                "seed": 71,
                "warm_start": {"shot": dict(base_deep)},  # omitted allow_overlap (legacy warm-start file)
            }
            pr = subprocess.run(
                [sys.executable, "-I", drive, runner, "card_deep_warm", json.dumps(cfg)],
                env=env, cwd=td, capture_output=True, text=True, timeout=30,
            )
            out_r = pr.stdout + pr.stderr
            self.assertEqual(pr.returncode, 0, out_r)
            self.assertNotIn("MISTIMED", out_r)
            self.assertIn(">>> GOLDILOCKS HELD", out_r)
            win_obj = json.load(open(win_p, encoding="utf-8"))
            self.assertTrue(win_obj["shot"]["allow_overlap"])
            self.assertEqual(win_obj["shot"]["delay_us"], 330)

        # Non-push3 planner (allow_overlap=False) refuses the overlapping deep-train warm-start fail-closed
        pl_no = TH.TroughPlanner(
            min_v=338, max_v=406, allow_overlap=False, has_trace=False,
            warm_start={"shot": dict(base_deep, allow_overlap=True)}, rng=random.Random(72),
        )
        self.assertIsNone(pl_no.warm_shot_cfg)
        self.assertEqual(pl_no.warm_remaining, 0)
        sh_no = pl_no.next_shot()
        self.assertFalse(sh_no.allow_overlap)

    def test_overlap_single_poison_drops_cell_reps_before_poison_streak(self):
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(73))
        pl.sent0_v = 388
        pl._build_overlap_queue()
        # Simulate v=394 already cold-skipped so v=388 runs next with pw=137 f=1, pw=137 f=0, pw=90 f=1
        pl.overlap_vf_pruned.update({(394, 0), (394, 1)})
        pl.overlap_queue = [c for c in pl.overlap_queue if c[0] != 394]

        sh1 = pl.next_shot()
        self.assertEqual((sh1.v_dip_mv, sh1.pw_us, sh1.fast), (388, 137, 1))
        pl.record(sh1, "poison")

        # Must immediately leave (388, 137, 1) rather than repeating the poisoned cell
        sh2 = pl.next_shot()
        self.assertEqual((sh2.v_dip_mv, sh2.pw_us, sh2.fast), (388, 137, 0))
        pl.record(sh2, "poison")

        # Must immediately leave (388, 137, 0) too and try a shorter dip (pw=90) instead of repeating pw=137
        sh3 = pl.next_shot()
        self.assertEqual((sh3.v_dip_mv, sh3.pw_us, sh3.fast), (388, 90, 1))
        pl.record(sh3, "poison")
        # Second poison on (388, 1) now prunes all remaining (388, 1) cells
        self.assertIn((388, 1), pl.overlap_vf_pruned)
        self.assertFalse(any(c[0] == 388 and c[2] == 1 for c in pl.overlap_queue))

    def test_overlap_slow_short_dip_pw70_probe_geometry_boost_and_legacy_state(self):
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(74))
        pl._build_overlap_queue()
        v0 = pl.overlap_queue[0][0]
        self.assertIn((v0, 70, 0, 171), [c[:4] for c in pl.overlap_queue])

        pl.overlap_queue = [(v0, 70, 0, 171, 2)] + [c for c in pl.overlap_queue if c[:4] != (v0, 70, 0, 171)]
        sh = pl.next_shot()
        self.assertEqual(sh.regime, "push3_overlap")
        self.assertEqual(sh.pw_us, 70)
        self.assertEqual(sh.td_us, 44)
        self.assertEqual(sh.v_restore_mv, 750)
        self.assertEqual(sh.fast, 0)
        self.assertEqual(sh.tv_us, 171)
        self.assertTrue(sh.allow_overlap)
        self.assertTrue(AS.shot_overlaps_release(sh.td_us, sh.delay_us, sh.pulses, sh.pw_us, sh.gap_us))
        self.assertEqual(AS.validate_regime_shot(sh, floor_mv=338, min_v=338, max_v=406), [])

        # Every pulse width in the boost band [67..73] overlaps t=0 and maps to vr=750 for fast=0
        lo, hi = TH._overlap_boost_bounds(70)
        self.assertEqual((lo, hi), (67, 73))
        for pw_b in range(lo, hi + 1):
            self.assertEqual(TH._overlap_td_for_pw(pw_b), 44)
            self.assertEqual(TH._overlap_vr_for(pw_b, 0), 750)
            self.assertTrue(AS.shot_overlaps_release(44, 117, 1, pw_b, 150))

        # Hot signal on pw=70 boosts 68 and 72 inside [67..73]
        pl.record(sh, "sent0", sent0=True)
        head_pws = [c[1] for c in pl.overlap_queue[:4] if c[0] == v0 and c[2] == 0]
        self.assertIn(68, head_pws)
        self.assertIn(72, head_pws)

        # Round-trip and legacy 5-tuple saved state compatibility
        snap = pl.to_dict()
        restored = TH.TroughPlanner.from_dict(snap, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(restored.overlap_queue[:4], pl.overlap_queue[:4])



class TestB124AdaptiveTelemetryTuning(unittest.TestCase):
    """b124 telemetry-driven adaptive tuning: deep slow_cliff down to 338, bounded overlap_sweep + lost cold_skip, slow_short/slow_mid probes."""

    def test_b124_untraced_slow_cliff_reaches_338_and_zero_cliff_tries_fast_fallback_first(self):
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(11))
        slow_vs: list[int] = []
        first_post_slow_phase = None
        for _ in range(30):
            sh = pl.next_shot()
            if sh.phase == "slow_cliff":
                slow_vs.append(sh.v_dip_mv)
            else:
                first_post_slow_phase = sh.phase
                break
            pl.record(sh, "under", crc_byte=0x55, is_first=False, gfw=0x3FF)
        # At min_v=338, untraced ladder starts at 388 (394 dropped: 0/221 holds) down to 344 mV
        self.assertNotIn(394, slow_vs, "untraced slow_cliff should not spend round-1 shots at 394 mV")
        for want_v in (388, 381, 375, 369, 362, 356, 350, 344):
            self.assertIn(want_v, slow_vs, f"untraced slow_cliff must probe {want_v} mV (got {sorted(set(slow_vs))})")
        # At min_v=337, VID 54*6.25 = 338 mV is also probed
        pl337 = TH.TroughPlanner(min_v=337, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(11))
        slow_vs_337: list[int] = []
        for _ in range(30):
            sh = pl337.next_shot()
            if sh.phase != "slow_cliff":
                break
            slow_vs_337.append(sh.v_dip_mv)
            pl337.record(sh, "under", crc_byte=0x55, is_first=False, gfw=0x3FF)
        self.assertIn(338, slow_vs_337, f"min_v=337 must probe 338 mV (got {sorted(set(slow_vs_337))})")
        self.assertEqual(first_post_slow_phase, "fast_fallback", "zero-cliff slow_cliff exhaustion must try fast_fallback before overlap_sweep")
        # Reloading an exhausted zero-cliff slow_cliff state must also choose fast_fallback
        snap = pl.to_dict()
        snap["phase"] = "slow_cliff"
        snap["slow_queue"] = []
        restored = TH.TroughPlanner.from_dict(snap, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(restored.phase, "fast_fallback")

    def test_b124_overlap_lost_does_not_block_cold_skip_and_pass_cap_escapes_to_fallback(self):
        """Reproduce 530743 trap: slow_edge stall -> overlap_sweep with under + lost must cap at <=24 shots and reach fast_single/train/slow_mid."""
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(12))
        # Seed a slow_cliff stall + rebound into overlap_sweep (same entry as inst=530743)
        pl.cliff_seen = True
        pl.cliff_v = 388
        pl._build_overlap_queue()
        self.assertEqual(pl.phase, "overlap_sweep")

        ov_shots = 0
        saw_fast_single = False
        saw_slow_short = False
        saw_slow_mid = False
        for i in range(1, 100):
            sh = pl.next_shot()
            if sh.phase == "overlap_sweep":
                ov_shots += 1
                # Alternate under and lost: plain lost must NOT count as hot or trap overlap_sweep!
                out = "lost" if (i % 4 == 0) else "under"
                pl.record(sh, out, crc_byte=(None if out == "lost" else 0x55), is_first=False, gfw=0x3FF)
            else:
                if sh.regime == "fast_single":
                    saw_fast_single = True
                elif sh.regime == "slow_edge" and sh.delay_us == 0 and sh.pw_us == TH.SLOW_SHORT_PW_US:
                    saw_slow_short = True
                elif sh.regime == "slow_edge" and sh.delay_us == TH.SLOW_MID_DELAY_US and sh.pw_us == TH.SLOW_MID_PW_US:
                    saw_slow_mid = True
                pl.record(sh, "under", crc_byte=0x55, is_first=False, gfw=0x3FF)
                if saw_fast_single and saw_slow_short and saw_slow_mid:
                    break

        self.assertLessEqual(ov_shots, TH.OVERLAP_PASS_SHOT_CAP, f"cold/lost overlap_sweep must cap at <= {TH.OVERLAP_PASS_SHOT_CAP} shots (got {ov_shots})")
        self.assertTrue(saw_fast_single, "must reach fast_single after overlap cap")
        self.assertTrue(saw_slow_short, "must probe slow_short (fast=0, delay=0, pw=84, td=-58)")
        self.assertTrue(saw_slow_mid, "must probe slow_mid (fast=0, delay=117, pw=124, td=-60)")

    def test_b124_slow_short_and_slow_mid_legal_push2_worker_allowlist_and_roundtrip(self):
        """slow_short and slow_mid must be push1/2/3 legal, within live Worker allowlist, survive roundtrip, and drain cleanly."""
        worker_regimes = {"cond", "slow_edge", "push3_overlap", "fast_single", "train", "unknown"}
        worker_phases = {"cond", "warm", "calibrate", "slow_cliff", "overlap_sweep", "fast_fallback", "explore", "exploit", "unknown"}

        for allow_ov in (False, True):
            pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=allow_ov, has_trace=False, rng=random.Random(13))
            pl._enter_fallback("test_slow_bands")
            # Round-trip before draining to prove slow_short/slow_mid survive from_dict
            snap = pl.to_dict()
            pl = TH.TroughPlanner.from_dict(snap, min_v=338, max_v=406, has_trace=False)
            tags_in_q = {item[0] for item in pl.fallback_queue}
            self.assertIn("slow_short", tags_in_q)
            self.assertIn("slow_mid", tags_in_q)

            seen_short = 0
            seen_mid = 0
            steps = 0
            while pl.phase == "fast_fallback" and steps < 200:
                sh = pl.next_shot()
                self.assertIn(sh.regime, worker_regimes)
                self.assertIn(sh.phase, worker_phases)
                errs = AS.validate_attempt_bounds(
                    v_dip_mv=sh.v_dip_mv, td_us=sh.td_us, v_restore_mv=sh.v_restore_mv,
                    t_restore_us=-20, pulses=sh.pulses, pw_us=sh.pw_us, gap_us=sh.gap_us,
                    delay_us=sh.delay_us, tv_us=sh.tv_us, fast=sh.fast,
                    min_v=338, max_v=406,
                )
                self.assertEqual(errs, [], f"invalid bounds on {sh}: {errs}")
                if sh.regime == "slow_edge" and sh.delay_us == TH.SLOW_SHORT_DELAY_US:
                    self.assertFalse(sh.allow_overlap)
                    self.assertEqual(sh.fast, 0)
                    self.assertEqual(sh.pw_us, TH.SLOW_SHORT_PW_US)
                    self.assertEqual(sh.td_us, TH.SLOW_SHORT_TD_US)
                    self.assertEqual(sh.v_restore_mv, TH.SLOW_SHORT_VR_MV)
                    seen_short += 1
                elif sh.regime == "slow_edge" and sh.pw_us == TH.SLOW_MID_PW_US:
                    self.assertFalse(sh.allow_overlap)
                    self.assertEqual(sh.fast, 0)
                    self.assertEqual(sh.delay_us, TH.SLOW_MID_DELAY_US)
                    self.assertEqual(sh.td_us, TH.SLOW_MID_TD_US)
                    self.assertEqual(sh.v_restore_mv, TH.SLOW_MID_VR_MV)
                    seen_mid += 1
                pl.record(sh, "under", crc_byte=0x55, is_first=False, gfw=0x3FF)
                steps += 1
                if not pl.fallback_queue:
                    break
            self.assertGreaterEqual(seen_short, 2)
            self.assertGreaterEqual(seen_mid, 2)
            self.assertEqual(pl.fallback_queue, [], "fallback_queue must drain completely without getting stuck")

    def test_b124_fuzz_500_seeds_bounds_worker_enums_and_overlap_cap(self):
        """500-seed fuzz across cold, lost-heavy, stall-heavy, and hot-overlap profiles."""
        worker_regimes = {"cond", "slow_edge", "push3_overlap", "fast_single", "train", "unknown"}
        worker_phases = {"cond", "warm", "calibrate", "slow_cliff", "overlap_sweep", "fast_fallback", "explore", "exploit", "unknown"}
        for seed in range(500):
            rng = random.Random(10000 + seed)
            allow_ov = bool(seed % 3 != 0)
            has_tr = bool(seed % 2 == 0)
            min_v = 338 if (seed % 4 != 0) else 331
            pl = TH.TroughPlanner(min_v=min_v, max_v=406, allow_overlap=allow_ov, has_trace=has_tr, rng=rng)
            mode_kind = seed % 5  # 0=all under, 1=lost-heavy, 2=stall-heavy, 3=hot-overlap, 4=mixed
            ov_run = 0
            ov_hot = 0
            for step in range(90):
                sh = pl.next_shot()
                self.assertIn(sh.regime, worker_regimes)
                self.assertIn(sh.phase, worker_phases)
                errs = AS.validate_attempt_bounds(
                    v_dip_mv=sh.v_dip_mv, td_us=sh.td_us, v_restore_mv=sh.v_restore_mv,
                    t_restore_us=-20, pulses=sh.pulses, pw_us=sh.pw_us, gap_us=sh.gap_us,
                    delay_us=sh.delay_us, tv_us=sh.tv_us, fast=sh.fast,
                    min_v=min_v, max_v=406,
                )
                self.assertEqual(errs, [], f"seed={seed} step={step}: {errs}")
                if sh.phase == "overlap_sweep":
                    ov_run += 1
                    cap_ok = TH.OVERLAP_PASS_HOT_CAP if ov_hot > 0 else TH.OVERLAP_PASS_SHOT_CAP
                    self.assertLessEqual(ov_run, cap_ok, f"seed={seed} exceeded overlap cap ({ov_run} > {cap_ok})")
                else:
                    ov_run = 0
                    ov_hot = 0
                if mode_kind == 0:
                    out, crc, gfw = "under", 0x55, 0x3FF
                elif mode_kind == 1:
                    out = rng.choice(["under", "under", "lost"])
                    crc, gfw = (None if out == "lost" else 0x55), 0x3FF
                elif mode_kind == 2:
                    out = rng.choice(["under", "stall_01", "stall_warm", "lost"])
                    crc = 0x77 if out == "stall_01" else 0x55
                    gfw = 0x01 if out == "stall_01" else (0x309 if out == "stall_warm" else 0x3FF)
                elif mode_kind == 3:
                    out = rng.choice(["under", "partial", "warm", "poison"])
                    crc = 0x57 if out == "warm" else 0x55
                    gfw = 0x3FF
                    if sh.phase == "overlap_sweep" and out in ("partial", "warm"):
                        ov_hot += 1
                else:
                    out = rng.choice(["under", "lost", "poison", "partial", "stall_01", "sent0"])
                    crc, gfw = 0x55, (0x01 if out == "stall_01" else 0x3FF)
                    if sh.phase == "overlap_sweep" and out in ("partial", "sent0"):
                        ov_hot += 1
                tr_s = {"n": 6000, "base_mv": 755, "trough_mv": sh.v_dip_mv - 45} if has_tr else None
                pl.record(sh, out, crc_byte=crc, trace_summary=tr_s, is_first=False, sent0=(out == "sent0"), gfw=gfw)
                if step == 35 and seed < 40:
                    snap = pl.to_dict()
                    pl = TH.TroughPlanner.from_dict(snap, min_v=min_v, max_v=406, has_trace=has_tr)


class TestB127TelemetryHunterRefinements(unittest.TestCase):
    """Telemetry-backed b127 slow_cliff, SLOW_EDGE_TDS, and slow_short/slow_mid regressions & replays."""

    def test_rebound_under_after_388_stall_probes_375_with_two_distinct_tds_before_escalating(self):
        # Exact sequence: 388 stall -> 381 under (td=60), 381 under (td=58) -> 375 under (td=60), 375 under (td=58) -> escalate
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(101))
        s0 = pl.next_shot()
        self.assertEqual((s0.v_dip_mv, s0.td_us), (388, 60))
        pl.record(s0, "lost", crc_byte=0x77, gfw=0x301)
        self.assertEqual(pl.cliff_kind, "stall")
        self.assertEqual(pl.phase, "slow_cliff")

        # Save/reload across cold boot preserves cliff_kind and slow_tds_tried
        pl = TH.TroughPlanner.from_dict(pl.to_dict(), min_v=338, max_v=406, has_trace=False)
        self.assertEqual(pl.cliff_kind, "stall")

        s1 = pl.next_shot()
        self.assertEqual((s1.v_dip_mv, s1.td_us), (381, 60))
        pl.record(s1, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(pl.phase, "slow_cliff")

        s2 = pl.next_shot()
        self.assertEqual((s2.v_dip_mv, s2.td_us), (381, 58))
        pl.record(s2, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(pl.phase, "slow_cliff", "must NOT escalate at 381 before 375 is probed")

        s3 = pl.next_shot()
        self.assertEqual((s3.v_dip_mv, s3.td_us), (375, 60))
        pl.record(s3, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(pl.phase, "slow_cliff", "first under at 375 must NOT escalate before second td (58)")

        # Round-trip between td=60 and td=58 at 375
        pl = TH.TroughPlanner.from_dict(pl.to_dict(), min_v=338, max_v=406, has_trace=False)
        self.assertEqual(pl.slow_tds_tried.get(375), [60])

        s4 = pl.next_shot()
        self.assertEqual((s4.v_dip_mv, s4.td_us), (375, 58))
        pl.record(s4, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(pl.phase, "overlap_sweep", "second distinct td under at 375 must escalate")
        self.assertIn("rebound_under", pl.last_reason)

    def test_unified_375_exemption_covers_lost_below_cliff_and_stall01_and_excludes_non_stall_and_legacy(self):
        # 1. lost_below_cliff at 381 after 388 stall keeps switch-cell and probes 375 next
        pl_l = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(102))
        s0 = pl_l.next_shot()
        self.assertEqual(s0.v_dip_mv, 388)
        pl_l.record(s0, "lost", crc_byte=0x77, gfw=0x301)
        s1 = pl_l.next_shot()
        self.assertEqual(s1.v_dip_mv, 381)
        pl_l.record(s1, "lost", crc_byte=None, gfw=0x3FF)
        self.assertEqual(pl_l.phase, "slow_cliff")
        self.assertIn("switch_cell", pl_l.last_reason)
        s2 = pl_l.next_shot()
        self.assertEqual((s2.v_dip_mv, s2.td_us), (375, 60))
        # A lost at 375 itself marks 375 probed and escalates cleanly
        pl_l.record(s2, "lost", crc_byte=None, gfw=0x3FF)
        self.assertEqual(pl_l.phase, "overlap_sweep")
        self.assertIn("lost_below_cliff", pl_l.last_reason)

        # 2. stall_01 CRC=0x77 at 381 after 388 stall_01 holds back once so 375 is probed, then escalates at 375
        pl_s = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(103))
        sh0 = pl_s.next_shot()
        self.assertEqual(sh0.v_dip_mv, 388)
        pl_s.record(sh0, "lost", crc_byte=0x75, gfw=0x301)
        sh1 = pl_s.next_shot()
        self.assertEqual(sh1.v_dip_mv, 381)
        pl_s.record(sh1, "lost", crc_byte=0x77, gfw=0x301)
        self.assertEqual(pl_s.phase, "slow_cliff", "388+381 stall_01 must hold back until 375 is probed")
        sh2 = pl_s.next_shot()
        self.assertEqual((sh2.v_dip_mv, sh2.td_us), (375, 60))
        pl_s.record(sh2, "lost", crc_byte=0x77, gfw=0x301)
        self.assertEqual(pl_s.phase, "overlap_sweep")

        # 3. Non-stall cliff (partial or poison at 388) does NOT get stall-only 375 exemption
        for non_stall in ("partial", "poison"):
            with self.subTest(non_stall=non_stall):
                pl_ns = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(104))
                pl_ns.slow_queue = [(388, 2), (381, 4), (375, 4)]
                s_a = pl_ns.next_shot()
                pl_ns.record(s_a, non_stall, crc_byte=0x55, gfw=0x3FF)
                self.assertEqual(pl_ns.cliff_kind, non_stall)
                # Force 381 under, under -> must escalate immediately without stall-only exemption
                pl_ns.slow_queue = [(381, 4), (375, 4)]
                pl_ns.record(pl_ns.next_shot(), "under", crc_byte=0x55, gfw=0x3FF)
                pl_ns.record(pl_ns.next_shot(), "under", crc_byte=0x55, gfw=0x3FF)
                self.assertEqual(pl_ns.phase, "overlap_sweep")

        # 4. Legacy saved state without cliff_kind behaves identically to pre-b127 (no exemption)
        pl_new = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(105))
        pl_new.record(pl_new.next_shot(), "lost", crc_byte=0x77, gfw=0x301)  # 388 stall
        legacy_d = pl_new.to_dict()
        legacy_d.pop("cliff_kind", None)
        legacy_d.pop("slow_tds_tried", None)
        pl_leg = TH.TroughPlanner.from_dict(legacy_d, min_v=338, max_v=406, has_trace=False)
        self.assertEqual(pl_leg.cliff_kind, "legacy")
        # Two unders at 381 escalate immediately on legacy state
        pl_leg.record(pl_leg.next_shot(), "under", crc_byte=0x55, gfw=0x3FF)
        pl_leg.record(pl_leg.next_shot(), "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(pl_leg.phase, "overlap_sweep")

    def test_crc55_stall_at_388_marks_stall_cliff_and_all_stall_cards_stay_bounded(self):
        # 1d: CRC=0x55 stall_warm at 388 marks cliff_kind="stall", probes 388 twice, then still probes 375 across 2 tds
        pl = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(106))
        s0 = pl.next_shot()
        self.assertEqual((s0.v_dip_mv, s0.td_us), (388, 60))
        pl.record(s0, "under", crc_byte=0x55, gfw=0x309)
        self.assertTrue(pl.cliff_seen)
        self.assertEqual(pl.cliff_v, 388)
        self.assertEqual(pl.cliff_kind, "stall")
        s1 = pl.next_shot()
        self.assertEqual((s1.v_dip_mv, s1.td_us), (388, 58))
        pl.record(s1, "under", crc_byte=0x55, gfw=0x309)
        # 381 unders -> still reaches 375 (60, 58) before escalating
        fired_after = []
        for _ in range(6):
            if pl.phase != "slow_cliff":
                break
            sh = pl.next_shot()
            fired_after.append((sh.v_dip_mv, sh.td_us))
            pl.record(sh, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(fired_after, [(381, 60), (381, 58), (375, 60), (375, 58)])
        self.assertEqual(pl.phase, "overlap_sweep")

        # Bounded escalation when EVERY voltage stalls (stall_01 0x77, stall_01 0x57, and stall_warm 0x55)
        for label, crc, gfw, max_shots in (
            ("stall01_77", 0x77, 0x301, 4),
            ("stall01_57", 0x57, 0x301, 4),
            ("stall_warm_55", 0x55, 0x309, 20),
        ):
            with self.subTest(label=label):
                pb = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(107))
                n = 0
                while pb.phase == "slow_cliff" and n < 28:
                    sh = pb.next_shot()
                    pb.record(sh, "under", crc_byte=crc, gfw=gfw)
                    n += 1
                self.assertNotEqual(pb.phase, "slow_cliff", f"{label} failed to escalate within slow budget")
                self.assertLessEqual(n, max_shots, f"{label} took {n} slow shots (limit {max_shots})")

    def test_slow_edge_tds_order_and_td62_calibration_preserved(self):
        self.assertEqual(TH.SLOW_EDGE_TDS, (60, 58, 56, 59, 61, 57, 53))
        self.assertEqual(len(TH.SLOW_EDGE_TDS), 7)
        # Traced calibration shot remains td=62
        pl_cal = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=True, rng=random.Random(108))
        sh_cal = pl_cal.next_shot()
        self.assertEqual(sh_cal.phase, "calibrate")
        self.assertEqual(sh_cal.td_us, 62)

    def test_slow_short_and_slow_mid_cliff_shift_bands_and_fired_waveforms(self):
        # Single shift (-19 mV, capped <= 356 mV, clamped to [effective_min_v, cliff]) for traced & untraced
        cases = [
            # (label, min_v, max_v, d_card, cliff_v, expected_vs)
            ("untraced_no_cliff", 338, 406, None, None, [356, 350, 344]),
            ("untraced_cliff_388", 338, 406, None, 388, [356, 350, 344]),
            ("untraced_cliff_375", 338, 406, None, 375, [356, 350, 344]),
            ("untraced_cliff_369", 338, 406, None, 369, [350, 344]),
            ("untraced_cliff_356", 338, 406, None, 356, [344]),
            ("untraced_cliff_344", 338, 406, None, 344, [344]),
            ("untraced_cliff_at_eff_min_331", 331, 406, None, 331, [331]),
            ("narrow_min_375_no_cliff", 375, 406, None, None, [375]),
            ("narrow_min_375_cliff_388", 375, 406, None, 388, [375]),
            ("narrow_min_375_cliff_375", 375, 406, None, 375, [375]),
            ("traced_d48_v0_375", 338, 406, -48.0, None, [356, 350, 344]),
            ("traced_d35_v0_362", 338, 406, -35.0, None, [344]),
            ("traced_d25_v0_350", 338, 406, -25.0, None, [344]),
        ]
        for label, lo, hi, dc, cv, want_vs in cases:
            with self.subTest(label=label):
                pl = TH.TroughPlanner(min_v=lo, max_v=hi, allow_overlap=True, has_trace=(dc is not None), rng=random.Random(109))
                if dc is not None:
                    pl.d_card_mv = dc
                if cv is not None:
                    pl.cliff_seen = True
                    pl.cliff_v = cv
                    pl.cliff_kind = "stall"
                pl._enter_fallback("test_" + label)
                short_vs = [v for reg, v, _ in pl.fallback_queue if reg == "slow_short"]
                mid_vs = [v for reg, v, _ in pl.fallback_queue if reg == "slow_mid"]
                self.assertEqual(short_vs, want_vs, f"{label}: got {short_vs}, want {want_vs}")
                self.assertEqual(mid_vs, want_vs, f"{label}: got {mid_vs}, want {want_vs}")
                self.assertTrue(short_vs, f"{label}: band must never be empty")
                self.assertEqual(len(short_vs), len(set(short_vs)), f"{label}: duplicate voltages in {short_vs}")
                for v in short_vs:
                    self.assertGreaterEqual(v, pl.effective_min_v)
                    if cv is not None:
                        self.assertLessEqual(v, cv)
                # Confirm 2 reps per voltage and position at end of fallback_queue
                for reg, _v, reps in pl.fallback_queue:
                    if reg in ("slow_short", "slow_mid"):
                        self.assertEqual(reps, 2)
                n_tail = len(short_vs) + len(mid_vs)
                tail_regs = [reg for reg, _, _ in pl.fallback_queue[-n_tail:]]
                self.assertEqual(tail_regs, ["slow_short"] * len(short_vs) + ["slow_mid"] * len(mid_vs))

                # Fire every shot through next_shot() and verify actual emitted parameters + validate_attempt_bounds
                fired_short = []
                fired_mid = []
                for _ in range(120):
                    if not pl.fallback_queue:
                        break
                    sh = pl.next_shot()
                    errs = AS.validate_attempt_bounds(
                        v_dip_mv=sh.v_dip_mv, td_us=sh.td_us, v_restore_mv=sh.v_restore_mv,
                        t_restore_us=-20, pulses=sh.pulses, pw_us=sh.pw_us, gap_us=sh.gap_us,
                        delay_us=sh.delay_us, tv_us=sh.tv_us, fast=sh.fast,
                        min_v=pl.effective_min_v, max_v=pl.max_v,
                    )
                    self.assertEqual(errs, [], f"{label}: invalid bounds on {sh}: {errs}")
                    self.assertGreaterEqual(sh.v_dip_mv, pl.effective_min_v)
                    if sh.regime == "slow_edge" and sh.pw_us == 82:
                        fired_short.append((sh.v_dip_mv, sh.td_us, sh.pw_us, sh.v_restore_mv, sh.delay_us, sh.fast, sh.allow_overlap))
                    elif sh.regime == "slow_edge" and sh.pw_us == 120:
                        fired_mid.append((sh.v_dip_mv, sh.td_us, sh.pw_us, sh.v_restore_mv, sh.delay_us, sh.fast, sh.allow_overlap))
                    pl.record(sh, "under", crc_byte=0x55, gfw=0x3FF)
                self.assertEqual(len(fired_short), 2 * len(want_vs))
                self.assertEqual(len(fired_mid), 2 * len(want_vs))
                for tup in fired_short:
                    self.assertEqual(tup[1:], (-58, 82, 780, 0, 0, False))
                for tup in fired_mid:
                    self.assertEqual(tup[1:], (-60, 120, 710, 110, 0, False))

    def test_replays_of_recorded_telemetry_runs_before_and_after(self):
        # Replay A (run 627 archetype: 388 stall_01 CRC=0x77, card holds at 381 td=60).
        # Previously 394 stall (0x75) + 388 stall (0x77) escalated to overlap before 381.
        pl_a = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(201))
        seq_a = []
        for _ in range(6):
            sh = pl_a.next_shot()
            seq_a.append((sh.phase, sh.regime, sh.v_dip_mv, sh.td_us, sh.pw_us))
            if sh.v_dip_mv == 388:
                pl_a.record(sh, "lost", crc_byte=0x77, gfw=0x301)
            elif sh.v_dip_mv == 381 and sh.td_us == 60:
                pl_a.record(sh, "goldilocks", crc_byte=0x55, gfw=0x3FF)
                break
            else:
                pl_a.record(sh, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(seq_a, [
            ("slow_cliff", "slow_edge", 388, 60, 198),
            ("slow_cliff", "slow_edge", 381, 60, 198),
        ])

        # Replay B (runs 545/560/563/574 archetype: 388 clean unders, card holds at 381 td=58).
        # Previously 394 stall + 2x 388 under tripped rebound_under and skipped 381.
        pl_b = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(202))
        seq_b = []
        for _ in range(8):
            sh = pl_b.next_shot()
            seq_b.append((sh.phase, sh.regime, sh.v_dip_mv, sh.td_us, sh.pw_us))
            if sh.v_dip_mv == 381 and sh.td_us == 58:
                pl_b.record(sh, "goldilocks", crc_byte=0x55, gfw=0x3FF)
                break
            pl_b.record(sh, "under", crc_byte=0x55, gfw=0x3FF)
        self.assertEqual(seq_b, [
            ("slow_cliff", "slow_edge", 388, 60, 198),
            ("slow_cliff", "slow_edge", 388, 58, 198),
            ("slow_cliff", "slow_edge", 381, 60, 198),
            ("slow_cliff", "slow_edge", 381, 58, 198),
        ])

        # Replay C (runs 482/621/637 archetype: odd td 59/61/57 hit under sent0 dwell without touching td=62/64/66)
        for odd_td in (59, 61, 57):
            with self.subTest(odd_td=odd_td):
                pl_c = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(203))
                pl_c.slow_queue = [(375, 3), (369, 3)]
                tds_seen = []
                for _ in range(8):
                    sh = pl_c.next_shot()
                    self.assertEqual(sh.v_dip_mv, 375)
                    tds_seen.append(sh.td_us)
                    if sh.td_us == odd_td:
                        pl_c.record(sh, "goldilocks", crc_byte=0x55, gfw=0x3FF)
                        break
                    pl_c.record(sh, "sent0", crc_byte=0x55, sent0=True, gfw=0x3FF)
                self.assertEqual(tds_seen[-1], odd_td)
                self.assertNotIn(62, tds_seen)
                self.assertNotIn(64, tds_seen)
                self.assertNotIn(66, tds_seen)

        # Replay D (runs 461/540/614 archetype: 388 stall cliff -> overlap cold -> fallback reaches slow_short(82,780,0)
        # and slow_mid(120,710,110) at 356/350/344, NOT stuck at 388/381/375)
        pl_d = TH.TroughPlanner(min_v=338, max_v=406, allow_overlap=True, has_trace=False, rng=random.Random(204))
        short_hits = []
        mid_hits = []
        for _ in range(140):
            sh = pl_d.next_shot()
            if sh.phase == "slow_cliff" and sh.v_dip_mv == 388:
                pl_d.record(sh, "lost", crc_byte=0x77, gfw=0x301)
                continue
            if sh.regime == "slow_edge" and sh.pw_us == 82:
                short_hits.append((sh.v_dip_mv, sh.v_restore_mv, sh.delay_us))
            elif sh.regime == "slow_edge" and sh.pw_us == 120:
                mid_hits.append((sh.v_dip_mv, sh.v_restore_mv, sh.delay_us))
            pl_d.record(sh, "under", crc_byte=0x55, gfw=0x3FF)
            if len(short_hits) >= 6 and len(mid_hits) >= 6:
                break
        self.assertEqual(short_hits[:6], [(356, 780, 0), (356, 780, 0), (350, 780, 0), (350, 780, 0), (344, 780, 0), (344, 780, 0)])
        self.assertEqual(mid_hits[:6], [(356, 710, 110), (356, 710, 110), (350, 710, 110), (350, 710, 110), (344, 710, 110), (344, 710, 110)])

    def test_b127_randomized_bounds_and_floor_sweep(self):
        # 150 randomized multi-outcome runs across diverse min_v/max_v, traced/untraced, overlap on/off
        for seed in range(150):
            rng = random.Random(7000 + seed)
            min_v = rng.choice((331, 338, 350, 362, 375, 381))
            max_v = rng.choice((388, 400, 406, 425))
            if max_v < min_v:
                max_v = min_v
            allow_ov = bool(seed % 3 != 0)
            has_tr = bool(seed % 4 == 0)
            pl = TH.TroughPlanner(min_v=min_v, max_v=max_v, allow_overlap=allow_ov, has_trace=has_tr, rng=rng)
            for step in range(90):
                sh = pl.next_shot()
                self.assertGreaterEqual(sh.v_dip_mv, pl.effective_min_v)
                self.assertLessEqual(sh.v_dip_mv, pl.max_v)
                errs = AS.validate_attempt_bounds(
                    v_dip_mv=sh.v_dip_mv, td_us=sh.td_us, v_restore_mv=sh.v_restore_mv,
                    t_restore_us=-20, pulses=sh.pulses, pw_us=sh.pw_us, gap_us=sh.gap_us,
                    delay_us=sh.delay_us, tv_us=sh.tv_us, fast=sh.fast,
                    min_v=pl.effective_min_v, max_v=pl.max_v,
                )
                self.assertEqual(errs, [], f"seed={seed} step={step} invalid shot {sh}: {errs}")
                out = rng.choice(["under", "under", "lost", "poison", "partial", "stall_01", "stall_warm", "sent0"])
                crc = rng.choice([0x55, 0x57, 0x75, 0x77]) if out in ("stall_01", "stall_warm") else 0x55
                gfw = 0x301 if out == "stall_01" else (0x309 if out == "stall_warm" else 0x3FF)
                tr_s = {"n": 6000, "base_mv": 755, "trough_mv": sh.v_dip_mv - 45} if has_tr else None
                pl.record(sh, out, crc_byte=crc, trace_summary=tr_s, is_first=False, sent0=(out == "sent0"), gfw=gfw)
                if step in (12, 40) and seed < 60:
                    pl = TH.TroughPlanner.from_dict(pl.to_dict(), min_v=min_v, max_v=max_v, has_trace=has_tr)

    def test_stall_dsov0_runner_labels_and_adaptive_loop_no_burn_tool(self):
        # 1. Execute real adaptive_shots.main() across all three stall DSOV=0 frames:
        #    full mask (CRC=0x55, PLM=0xffffffff), bad CRC (0x57, 0xffffffff), and partial mask (0x55, 0xfffffffe).
        from pathlib import Path
        sys.path.insert(0, os.path.join(ROOT, "tools", "cimp"))
        import cimp_telemetry as ct

        cases = [
            ("crc55_full", 0x55, 0xFFFFFFFF, "[crc55_full_mask]", "goldilocks_held"),
            ("crc57_full", 0x57, 0xFFFFFFFF, "[partial]", "partial_hold"),
            ("crc55_partial_mask", 0x55, 0xFFFFFFFE, "[partial]", "partial_hold"),
        ]
        captured_full_line = ""
        for label, crc_v, plm_v, want_tag, want_tel in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as td:
                    code = (
                        "import json, os, sys\n"
                        "root_d, td_d, crc_i, plm_i = sys.argv[1], sys.argv[2], int(sys.argv[3], 0), int(sys.argv[4], 0)\n"
                        "sys.path.insert(0, os.path.join(root_d, 'tests', 'fake'))\n"
                        "sys.path.insert(0, os.path.join(root_d, 'tools'))\n"
                        "sys.path.insert(0, os.path.join(root_d, 'tools', 'hunter'))\n"
                        "sys.path.insert(0, os.path.join(root_d, 'tools', 'runner'))\n"
                        "os.environ.update({"
                        "'VFI_BDF': '0000:05:00.0', 'VFI_PORT': '/dev/null', 'FLOOR': '338', 'SHOTCAP': '10', "
                        "'FAKE_SHOTS': 'u,S,g', 'FAKE_LOG': os.path.join(td_d, 'ev'), "
                        "'FAKE_V': 'clk=400 MHz  nvvdd=0.7180 V  sample_ns=240.0  last reset: power-on  fw=lab-psr1-push3', "
                        "'VFI_PICO_LOCK': os.path.join(td_d, 'pico.lock'), "
                        "'ADAPT_STATE': os.path.join(td_d, 'state.json'), "
                        "'ADAPT_WIN': os.path.join(td_d, 'win.json'), "
                        "'CIMP_BOOT_BUDGET_PATH': os.path.join(td_d, 'budget.json'), "
                        "'GFW_WAIT': '0.1', 'SHOOT_THROUGH_STALLS': '1'"
                        "})\n"
                        "sys.argv = ['adaptive_shots.py', 'card a6', json.dumps({'mode': 'trough', 'min_v': 338, 'max_v': 406, 'budget': 10})]\n"
                        "import adaptive_shots as A\n"
                        "def _fake_stall_read(_bar):\n"
                        "    sregs = {'FUSECTRL': 0xe0040000, 'GFW': 0x00000001, 'DSOV': 0, 'CRC': crc_i, 'PLM': plm_i}\n"
                        "    stxt = f'FUSECTRL=0xe0040000 GFW=0x00000001 DSOV=0x00000000 CRC=0x{crc_i:08x} PLM=0x{plm_i:08x}'\n"
                        "    return 'dsov0', sregs, stxt\n"
                        "A.stall_read = _fake_stall_read\n"
                        "sys.exit(A.main())\n"
                    )
                    p = subprocess.run(
                        [sys.executable, "-I", "-c", code, ROOT, td, hex(crc_v), hex(plm_v)],
                        capture_output=True, text=True, timeout=20,
                    )
                    self.assertEqual(p.returncode, 15, p.stdout + p.stderr)
                    self.assertIn(">>> STALL DSOV0 HELD " + want_tag, p.stdout)
                    self.assertNotIn("goldilocks signature", p.stdout.lower())
                    what, _, _ = gh.classify_boot(p.stdout, p.returncode)
                    self.assertEqual(what, "partial", f"{label}: classify_boot must stay partial, got {what}")
                    # Verify telemetry maps the actual runner output cleanly
                    ld = Path(td) / "logs"
                    ld.mkdir()
                    (ld / "boot-01.out").write_text("pico: ok fw=lab-psr1-push3\n" + p.stdout, encoding="utf-8")
                    payload = ct.build_hunt_telemetry_payload(ld, install_id="f" * 16)
                    self.assertEqual(payload["boots"][0]["terminal"], want_tel)
                    self.assertEqual(payload["outcome"]["result"], want_tel)
                    if label == "crc55_full":
                        held_lines = [ln for ln in p.stdout.splitlines() if ln.startswith(">>> STALL DSOV0 HELD")]
                        self.assertEqual(len(held_lines), 1)
                        captured_full_line = held_lines[0]

        # 2. Adaptive loop (goldilocks_hunt.py run in turbo mode) with exit 15 + [crc55_full_mask] line
        #    MUST stop with "a DSOV-0 frame is held", exit 4, and NEVER tell the user to run a burn tool.
        self.assertTrue(captured_full_line)
        with tempfile.TemporaryDirectory() as td_loop:
            plan_p = os.path.join(td_loop, "turbo.json")
            p_plan = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"),
                 "adaptive", "--mode", "turbo", "--min-v", "338", "--max-v", "406", "--out", plan_p],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_plan.returncode, 0, p_plan.stdout + p_plan.stderr)
            fake_br = os.path.join(td_loop, "fake_bootrun.sh")
            with open(fake_br, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/bin/sh\n"
                    "cat <<'OUT'\n"
                    "pico: ok fw=lab-psr1-push3\n"
                    "SHOT n=1 step=1 v=381 td=60 np=1 pw=198 vr=750 fast=0 kind=partial stall=1 DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff\n"
                    f"{captured_full_line}\n"
                    "OUT\n"
                    "exit 15\n"
                )
            os.chmod(fake_br, 0o755)
            p_run = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "hunter", "goldilocks_hunt.py"),
                 "run", plan_p, "--card", "a6", "--execute", "--bootrun", fake_br,
                 "--log-dir", os.path.join(td_loop, "logs")],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_run.returncode, 4, p_run.stdout + p_run.stderr)
            self.assertIn("a DSOV-0 frame is held", p_run.stdout)
            self.assertNotIn("burn tool", p_run.stdout.lower())
            self.assertNotIn("RUN: stopped: GOLDILOCKS HELD", p_run.stdout)

if __name__ == "__main__":
    unittest.main()
