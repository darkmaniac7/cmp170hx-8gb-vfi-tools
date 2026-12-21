#!/usr/bin/env python3
"""Offline test suite for CiMP v2 adaptive hunting, Stage 4 UX, and a100 verify-live."""
from __future__ import annotations

import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
for _p in (os.path.join(TOOLS, "hunter"), os.path.join(TOOLS, "planner"), os.path.join(TOOLS, "cimp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import adaptive_sampler as AS  # noqa: E402
import cimp as cimp_mod  # noqa: E402
import cimp_a100 as ca  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_plan as cp  # noqa: E402
import cimp_ui as ui  # noqa: E402
import ffcheck as fc  # noqa: E402
import goldilocks_hunt as GH  # noqa: E402
import vfi_burn as vb  # noqa: E402
from planner_auto import schedule  # noqa: E402


class _StubScreen:
    def __init__(self, h: int = 38, w: int = 128):
        self.h = h
        self.w = w
        self.drawn: list[tuple[int, int, str]] = []

    def getmaxyx(self):
        return self.h, self.w

    def addnstr(self, y, x, s, n, attr=0):
        self.drawn.append((y, x, str(s)[:n]))

    def addstr(self, y, x, s, attr=0):
        self.drawn.append((y, x, str(s)))


class TestAdaptiveSampler(unittest.TestCase):
    def test_classify_regs_compass(self):
        self.assertEqual(AS.classify_regs(0, 0x55, 0xFFFFFFFF, passed=True), "goldilocks")
        self.assertEqual(AS.classify_regs(0, 0x55, 0xFFFFFFFF, poisoned=True), "poisoned")
        self.assertEqual(AS.classify_regs(None, None, None), "lost")
        self.assertEqual(AS.classify_regs(1, 0x55, 0xFFFFFFFF), "under")
        self.assertEqual(AS.classify_regs(0, 0x55, 0xFFFFFEFE), "hit")
        self.assertEqual(AS.classify_regs(1, 0x57, 0xFFFFFFFF), "warm")
        self.assertEqual(AS.classify_regs(1, 0x75, 0xFFFFFFFF), "warm")
        self.assertEqual(AS.classify_regs(1, 0x77, 0xFFFFFFFF), "crc_fail")
        self.assertEqual(AS.classify_regs(0, 0x44, 0xFFFFFFFF), "crc_fail")
        self.assertEqual(AS.classify_regs(0, 0x00, 0xFFFFFCEE), "over")

    def test_planner_1d_and_json_roundtrip(self):
        pl = AS.Planner(280, 380, 117, 117, 198, 198, 117, 198, rng=random.Random(42))
        self.assertTrue(pl.is_1d)
        for _ in range(12):
            s = pl.next_shot()
            self.assertGreaterEqual(s.v_dip_mv, 280)
            self.assertLessEqual(s.v_dip_mv, 380)
            out = "under" if s.v_dip_mv > 350 else ("over" if s.v_dip_mv < 338 else "warm")
            pl.record(s, out)
        blob = json.dumps(pl.to_dict())
        pl2 = AS.Planner.from_dict(json.loads(blob), rng=random.Random(99))
        self.assertEqual(pl2.t, pl.t)
        self.assertEqual(len(pl2.arms), len(pl.arms))
        s2 = pl2.next_shot()
        self.assertGreaterEqual(s2.v_dip_mv, 280)
        self.assertLessEqual(s2.v_dip_mv, 380)


    def test_turbo_shallow_first_nvvdd_calibration_cliff_escape_and_rc3_rc11_parsing(self):
        """Regressions:
        1) TurboPlanner starts shallow (~381 mV) instead of random deep 350 mV on Shot 0.
        2) Online nvvdd trace_summary calibrates d_card_mv and seeds uncalibrated regimes.
        3) 1-VID-step fast_single cliff (369 under / 362 poison) escapes the 12-shot fast_single lock.
        4) goldilocks_hunt classify_boot reports real PREFLIGHT FAILED / STOP reasons instead of benign 'boot reuse:' or 'bootrun exit 11'.
        """
        tp = AS.TurboPlanner(mode="turbo", min_v=338, max_v=406, allow_overlap=True, rng=random.Random(123))
        s0 = tp.next_shot()
        self.assertEqual(s0.regime, "fast_single")
        self.assertGreaterEqual(s0.v_dip_mv, 375)

        # Feed valid first=0 nvvdd trace -> calibrates d_card_mv = -47.0 and seeds slow_edge/push3_overlap v_hint = 381
        tp.record(s0, "under", trace_summary={"n": 200, "base_mv": 754, "trough_mv": s0.v_dip_mv - 47}, is_first=False)
        self.assertEqual(tp.d_card_mv, -47.0)
        self.assertAlmostEqual(tp.planners["slow_edge"].seed_arm.vmodel.v_hint, 381.0, places=1)

        # Simulate tight 1-step cliff (369 under, 362 poison/over) -> escapes fast_single lock before 12 shots
        rs_u = AS.RegimeShot("fast_single", 369, -60, 1, 198, 650, 1, 117, 150, 0, False, (117, 198))
        rs_o = AS.RegimeShot("fast_single", 362, -60, 1, 198, 650, 1, 117, 150, 0, False, (117, 198))
        tp.record(rs_u, "under")
        tp.record(rs_o, "over")
        self.assertTrue(tp._fast_cliff_escaped)
        regimes_seen = {tp.next_shot().regime for _ in range(15)}
        self.assertTrue(bool(regimes_seen - {"fast_single"}), f"did not escape fast_single: {regimes_seen}")

        # rc=3 with benign boot reuse + PREFLIGHT FAILED must report PREFLIGHT FAILED + I2C cause, not 'boot reuse:'
        out_pf = (
            "boot reuse: bench GPU 0000:01:00.0 is already healthy (boot_id abc); skipping power cycle\n"
            "PREFLIGHT FAILED (1 problem(s)): do not glitch until reviewed\n"
            "  STATUS_WORD 0x79: read failed (I2C ERR -1)\n"
        )
        kind3, _st3, txt3 = GH.classify_boot(out_pf, 3)
        self.assertEqual(kind3, "unknown")
        self.assertIn("PREFLIGHT FAILED", txt3)
        self.assertIn("STATUS_WORD 0x79: read failed (I2C ERR -1)", txt3)
        self.assertNotIn("boot reuse:", txt3)

        # rc=11 with non-stall STOP line must report STOP reason, not 'bootrun exit 11'
        out_wf = "STOP: PMBus/setup writes failed or unreported (3). Power cycle\n"
        kind11, _st11, txt11 = GH.classify_boot(out_wf, 11)
        self.assertEqual(kind11, "unknown")
        self.assertIn("PMBus/setup writes failed", txt11)

    def test_turbo_planner_push2_legality_strict(self):
        """With allow_overlap=False, every emitted shot across 150 steps must be push2-legal."""
        tp = AS.TurboPlanner(mode="turbo", min_v=338, max_v=406, allow_overlap=False, rng=random.Random(7))
        self.assertNotIn("push3_overlap", tp.planners)
        for _ in range(150):
            rs = tp.next_shot()
            self.assertFalse(rs.allow_overlap)
            st = rs.to_runner_step()
            probs = GH.problems(st, floor=338, pw_min=GH.W, allow_overlap=False)
            self.assertEqual(probs, [], f"illegal push2 step {st} from {rs}: {probs}")
            tp.record(rs, "under" if rs.v_dip_mv > 375 else "over")

    def test_turbo_planner_push3_crc44_boost_and_legality(self):
        tp = AS.TurboPlanner(mode="turbo", min_v=338, max_v=406, allow_overlap=True, rng=random.Random(11))
        self.assertIn("push3_overlap", tp.planners)
        a0 = tp.regime_alpha["push3_overlap"]
        rs = tp.next_shot()
        tp.record(rs, "crc_fail", crc_byte=0x44)
        self.assertEqual(tp.crc44_seen, 1)
        self.assertGreater(tp.regime_alpha["push3_overlap"], a0 + 2.0)
        # Every overlap shot must pass push3 legality (allow_overlap=True)
        tp_ov = AS.TurboPlanner(mode="overlap", min_v=350, max_v=400, allow_overlap=True, rng=random.Random(13))
        for _ in range(40):
            rs2 = tp_ov.next_shot()
            st2 = rs2.to_runner_step()
            probs = GH.problems(st2, floor=338, pw_min=GH.W, allow_overlap=True)
            self.assertEqual(probs, [], f"illegal push3 step {st2}: {probs}")
            tp_ov.record(rs2, "under")

    def test_turbo_planner_warm_start_and_persistence(self):
        ws = {
            "regime": "push3_overlap",
            "v_dip_mv": 381,
            "td_us": -60,
            "delay_us": 117,
            "pw_us": 137,
        }
        tp = AS.TurboPlanner(mode="turbo", min_v=338, max_v=406, allow_overlap=True,
                             warm_start=ws, rng=random.Random(5))
        first = tp.next_shot()
        self.assertEqual(first.regime, "push3_overlap")
        self.assertEqual(first.v_dip_mv, 381)
        self.assertEqual(first.pw_us, 137)
        tp.record(first, "warm")
        blob = json.dumps(tp.to_dict())
        tp2 = AS.TurboPlanner.from_dict(json.loads(blob), rng=random.Random(5))
        self.assertEqual(tp2.t, 1)
        self.assertEqual(tp2.regime_shots["push3_overlap"], 1)


class TestAdaptiveHunterAndWatch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cimp-adapt-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_goldilocks_hunt_adaptive_plan_check_and_multiboot_run(self):
        plan_p = os.path.join(self.tmp, "adapt-plan.json")
        win_save = os.path.join(self.tmp, "saved-warm.json")
        logdir = os.path.join(self.tmp, "logs")
        die_sha = "a" * 64
        rc = GH.main([
            "adaptive", "--mode", "turbo", "--min-v", "350", "--max-v", "400",
            "--floor", "338", "--budget", "250", "--die-id-sha256", die_sha,
            "--save-win", win_save, "--out", plan_p,
        ])
        self.assertEqual(rc, 0)
        with open(plan_p) as fh:
            pl = json.load(fh)
        self.assertEqual(pl["phase"], "adaptive")
        self.assertEqual(GH.check_plan(pl), [])

        # P2 #4: --warm-start without --die-id-sha256 MUST be ignored (no unverified die attribution)
        ws_seed = os.path.join(self.tmp, "ws-seed.json")
        with open(ws_seed, "w") as fh:
            json.dump({"die_id_sha256": die_sha, "shot": {"regime": "push3_overlap", "v_dip_mv": 381}}, fh)
        plan_nodie = os.path.join(self.tmp, "adapt-nodie.json")
        self.assertEqual(GH.main(["adaptive", "--warm-start", ws_seed, "--out", plan_nodie]), 0)
        with open(plan_nodie) as fh:
            self.assertIsNone(json.load(fh)["adaptive"]["warm_start"])
        # Matching --die-id-sha256 loads cleanly; mismatched digest is rejected
        plan_okdie = os.path.join(self.tmp, "adapt-okdie.json")
        self.assertEqual(GH.main(["adaptive", "--warm-start", ws_seed, "--die-id-sha256", die_sha, "--out", plan_okdie]), 0)
        with open(plan_okdie) as fh:
            self.assertEqual(json.load(fh)["adaptive"]["warm_start"]["regime"], "push3_overlap")
        plan_baddie = os.path.join(self.tmp, "adapt-baddie.json")
        self.assertEqual(GH.main(["adaptive", "--warm-start", ws_seed, "--die-id-sha256", "b" * 64, "--out", plan_baddie]), 0)
        with open(plan_baddie) as fh:
            self.assertIsNone(json.load(fh)["adaptive"]["warm_start"])

        # Illegal floor violation caught
        bad_pl = json.loads(json.dumps(pl))
        bad_pl["adaptive"]["min_v"] = 300
        self.assertTrue(len(GH.check_plan(bad_pl)) > 0)

        # Seed a stale unstamped adaptive-win.json in logdir before run -> MUST be unlinked & NOT reused/saved
        os.makedirs(logdir, exist_ok=True)
        with open(os.path.join(logdir, "adaptive-win.json"), "w") as fh:
            json.dump({"shot": {"regime": "stale", "v_dip_mv": 399}}, fh)

        # Fake bootrun: boot 1 tips on poison + writes state; boot 2 reads state + holds goldilocks!
        counter = os.path.join(self.tmp, "boot_n")
        bootrun = os.path.join(self.tmp, "fake_bootrun.sh")
        with open(bootrun, "w") as fh:
            fh.write(f"""#!/bin/bash
set -e
N=0; [ -f "{counter}" ] && N=$(cat "{counter}")
N=$((N + 1)); echo "$N" > "{counter}"
[ "$NO_ON_HOLD" = "1" ] || {{ echo "NO_ON_HOLD missing"; exit 99; }}
[ ! -f "$ADAPT_WIN_OUT" ] || {{ echo "stale ADAPT_WIN_OUT was not cleared"; exit 96; }}
case "$RUNNER" in *adaptive_shots.py) ;; *) echo "wrong RUNNER=$RUNNER"; exit 98 ;; esac
if [ "$N" -eq 1 ]; then
  echo '{{"t": 5, "boot": 1}}' > "$ADAPT_STATE_OUT"
  cat <<'LOG' | tee "$BOOTRUN_LOG"
SHOT n=0 step=0 v=400 td=-60 np=1 pw=198 vr=650 fast=1 delay=117 gap=150 s1=-177 first=1 after_park=0 stall=0 tv=0 kind=under FUSECTRL=0xe0040000 GFW=0x000000ff DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff SENTINEL=0x00000001 | under
SHOT n=1 step=1 v=381 td=-60 np=1 pw=198 vr=650 fast=1 delay=117 gap=150 s1=-177 first=0 after_park=0 stall=0 tv=0 kind=poison FUSECTRL=0xbadf010e GFW=- DSOV=- CRC=- PLM=- SENTINEL=- | poisoned FUSECTRL=0xbadf010e
ADAPT n=1 regime=fast_single phase=seed_1d arm=117/198 v=381 v_hint=375 outcome=under arms=1 tier=0 shots=1 crc44=0
TIPPED at step 1 shot 2 (v=381 td=-60 pw=198 vr=650 f=1): poisoned FUSECTRL=0xbadf010e (poison_streak=4). Power cycle
RESULT: TIPPED (runner rc 10)
LOG
  exit 10
fi
[ -f "$ADAPT_STATE_IN" ] || {{ echo "missing ADAPT_STATE_IN on boot 2"; exit 97; }}
echo '{{"die_verified":true,"die_id_sha256":"{die_sha}","shot":{{"regime":"push3_overlap","v_dip_mv":381,"td_us":-60,"delay_us":117,"pw_us":137}}}}' > "$ADAPT_WIN_OUT"
cat <<'LOG' | tee "$BOOTRUN_LOG"
SHOT n=0 step=0 v=400 td=-60 np=1 pw=198 vr=650 fast=1 delay=117 gap=150 s1=-177 first=1 after_park=0 stall=0 tv=0 kind=under FUSECTRL=0xe0040000 GFW=0x000000ff DSOV=0x00000001 CRC=0x00000055 PLM=0xffffffff SENTINEL=0x00000001 | under
SHOT n=1 step=1 v=381 td=-60 np=1 pw=137 vr=625 fast=1 delay=117 gap=150 s1=-177 first=0 after_park=0 stall=0 tv=171 kind=goldilocks FUSECTRL=0xe0040000 GFW=0x000000ff DSOV=0x00000000 CRC=0x00000055 PLM=0xffffffff SENTINEL=0x00000000 | GOLDILOCKS
ADAPT n=2 regime=push3_overlap phase=hit_arm arm=7/177 v=381 v_hint=381 outcome=goldilocks arms=4 tier=3 shots=6 crc44=1
>>> GOLDILOCKS HELD on t at adaptive shot 2 (regime=push3_overlap v=381)
HOLD SEEN 12:00:00: t is held in the goldilocks state
LOG
exit 0
""")
        os.chmod(bootrun, 0o755)
        rc_run = GH.main([
            "run", plan_p, "--card", "t", "--bootrun", bootrun,
            "--log-dir", logdir, "--execute", "--max-boots", "4",
            "--on-poison", "continue",
        ])
        self.assertEqual(rc_run, 4)
        self.assertTrue(os.path.isfile(win_save))
        with open(win_save) as fh:
            saved = json.load(fh)
        self.assertEqual(saved["shot"]["regime"], "push3_overlap")
        self.assertEqual(saved["die_id_sha256"], die_sha)

        # P2 #4: unstamped receipt returned by bootrun MUST NOT be retroactively stamped or saved
        win_nosave = os.path.join(self.tmp, "must-not-save.json")
        plan_ns = os.path.join(self.tmp, "adapt-ns.json")
        GH.main(["adaptive", "--die-id-sha256", die_sha, "--save-win", win_nosave, "--out", plan_ns])
        br_unstamped = os.path.join(self.tmp, "fake_bootrun_unstamped.sh")
        with open(br_unstamped, "w") as fh:
            fh.write("""#!/bin/bash
set -e
echo '{"shot":{"regime":"fast_single","v_dip_mv":381}}' > "$ADAPT_WIN_OUT"
cat <<'LOG' | tee "$BOOTRUN_LOG"
>>> GOLDILOCKS HELD on t at adaptive shot 1 (regime=fast_single v=381)
HOLD SEEN 12:00:00: t is held in the goldilocks state
LOG
exit 0
""")
        os.chmod(br_unstamped, 0o755)
        rc_ns = GH.main([
            "run", plan_ns, "--card", "t", "--bootrun", br_unstamped,
            "--log-dir", os.path.join(self.tmp, "logs-ns"), "--execute", "--max-boots", "1",
        ])
        self.assertEqual(rc_ns, 4)
        self.assertFalse(os.path.exists(win_nosave))

        # Verify cimp watch parses multiple SHOT + ADAPT lines cleanly
        with open(os.path.join(logdir, "boot-02.log")) as fh:
            parsed = cimp_mod.parse_boot(fh.read().splitlines())
        self.assertEqual(len(parsed["shots"]), 2)
        self.assertEqual(parsed["shots"][0]["kind"], "under")
        self.assertEqual(parsed["shots"][1]["kind"], "goldilocks")
        self.assertEqual(parsed["adapt"]["regime"], "push3_overlap")
        self.assertEqual(parsed["adapt"]["tier"], "3")


class TestStage4UXAndVerifyLive(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="cimp-ui-adapt-")
        self.orig_home = os.environ.get("HOME")
        os.environ["HOME"] = self.home
        cimp_mod.save_file({
            "default": "default",
            "profiles": {
                "default": {
                    "bench_host": "192.0.2.99",
                    "bench_user": "root",
                    "bench_mac": "00:00:5e:dd:ee:ff",
                    "bench_id": "test-bench-id",
                    "bench_dir": "/opt/vfi",
                    "log_dir": os.path.join(self.home, "logs"),
                    "cards": {"t1": {"tag": "t1", "gpc": "0x0", "smc": "128"}},
                }
            },
        })
        self.snap_p = os.path.join(self.home, "cold.json")
        rows = [0] * 512
        for i in range(8, 16):
            rows[i] = 0x11110000 + i
        with open(self.snap_p, "w") as fh:
            json.dump({"rows": rows, "rows_match": True, "bdf": "0000:01:00.0"}, fh)

    def tearDown(self):
        if self.orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.orig_home
        shutil.rmtree(self.home, ignore_errors=True)

    def test_stage4_adaptive_default_and_warm_start_render(self):
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_p, start_stage=4)
        self.assertEqual(ui.HUNT_MODES[0]["key"], "adaptive")
        self.assertEqual(st.hunt_mode_idx, 0)
        self.assertEqual(st.adaptive_submode, "trough")
        die_sha = st._warm_start_die_id_sha256()
        self.assertTrue(die_sha)
        ws_p = st.warm_start_path()
        self.assertIn("warm-start-die-" + die_sha[:16], os.path.basename(ws_p))
        os.makedirs(os.path.dirname(ws_p), exist_ok=True)
        # Missing/wrong die_id_sha256 must NOT be reused
        with open(ws_p, "w") as fh:
            json.dump({"shot": {"regime": "push3_overlap", "v_dip_mv": 381}}, fh)
        self.assertEqual(st.warm_start_summary(), "")
        with open(ws_p, "w") as fh:
            json.dump({"die_id_sha256": die_sha, "shot": {"regime": "push3_overlap", "v_dip_mv": 381}}, fh)
        self.assertIn("push3_overlap @ 381mV", st.warm_start_summary())
        st.watch_snap = {
            "phase": ("SHOOTING", "adaptive"),
            "adapt": {"regime": "push3_overlap", "phase": "hit_arm", "arm": "7/177",
                      "v_hint": "381", "arms": "5", "tier": "3"},
            "shots": [{"v": 381, "vr": 625, "pw": 137, "delay": 117, "boot": 1,
                       "regime": "push3_overlap", "key": "crcfault", "words": "CRC fault", "frame": ("0x1", "0x57")}],
            "boots": [], "trips": [], "tally": {"crcfault": 1},
        }
        scr = _StubScreen(38, 128)
        col = {k: 0 for k in ("hdr", "bar", "title", "dim", "green", "yellow", "red", "cyan", "magenta", "sel")}
        ui._draw_stage4(scr, st, col, 3, 34)
        joined = "\n".join(t for _, _, t in scr.drawn)
        self.assertIn("ADAPT:", joined)
        self.assertIn("push3_overlap", joined)
        self.assertIn("WARM:", joined)
        self.assertIn("READY push3_overlap @ 381mV", joined)
        self.assertIn("[6] Watch Active Run", joined)

        # Two different dies sharing the same card_label MUST get distinct warm-start paths
        snap2 = os.path.join(self.home, "cold2.json")
        rows2 = [0] * 512
        for i in range(8, 16):
            rows2[i] = 0x22220000 + i
        with open(snap2, "w") as fh:
            json.dump({"rows": rows2, "rows_match": True, "bdf": "0000:01:00.0"}, fh)
        st2 = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=snap2, start_stage=4)
        self.assertNotEqual(st.warm_start_path(), st2.warm_start_path())
        self.assertEqual(st2.warm_start_summary(), "")

    def test_a100_verify_live_evaluation(self):
        good = {
            "ok": True, "errors": [], "sweep_requested": True,
            "checks": {
                "name": "NVIDIA A100 80GB PCIe", "bdf": "00000000:01:00.0",
                "pci_device_id": "0x20B510DE", "pci_sub_device_id": "0x153310DE",
                "vbios": "92.00.A0.00.03", "memory_mib": 81920, "bar1_mib": 131072,
                "pcie_gen_cur": "4", "pcie_gen_max": "4", "sm_count": 128,
                "ecc_current": "Enabled", "ecc_post_ok": True,
                "ecc_uncorr_dram_post": "0", "ecc_uncorr_sram_post": "0",
                "ecc_corr_dram_post": "0", "ecc_corr_sram_post": "0",
                "remapped_uncorr_post": "0", "remapped_corr_post": "0", "remapped_fail_post": "No",
                "dmesg_ok": True, "xid_count": 0,
            },
            "sweep": {"gib_per_pattern": 75, "patterns": 4, "total_gib": 300, "elapsed_s": 0.25, "bandwidth_gibs": 2400.0},
        }
        ok, errs = ca.evaluate_live_a100_report(good, expect_sm=128, require_gen4=True, require_sweep=True)
        self.assertTrue(ok, errs)

        bad = json.loads(json.dumps(good))
        bad["checks"]["ecc_uncorr_dram_post"] = "1"
        bad["checks"]["xid_count"] = 2
        ok2, errs2 = ca.evaluate_live_a100_report(bad, expect_sm=124, require_gen4=True, require_sweep=True)
        self.assertFalse(ok2)
        self.assertEqual(len(errs2), 3)

        # Fail-closed on missing evidence: missing BAR1, unreadable VBIOS, missing/NA ECC, failed dmesg,
        # missing/undersized sweep, missing SM
        for label, mut in (
            ("missing_bar1", lambda d: d["checks"].update({"bar1_mib": None})),
            ("na_vbios", lambda d: d["checks"].update({"vbios": "[N/A]"})),
            ("empty_vbios", lambda d: d["checks"].update({"vbios": ""})),
            ("missing_ecc_key", lambda d: d["checks"].pop("ecc_uncorr_dram_post")),
            ("na_ecc_val", lambda d: d["checks"].update({"ecc_corr_sram_post": "[N/A]"})),
            ("missing_remap_fail", lambda d: d["checks"].pop("remapped_fail_post")),
            ("dmesg_failed", lambda d: d["checks"].update({"dmesg_ok": False, "xid_count": None})),
            ("missing_xid", lambda d: d["checks"].pop("xid_count")),
            ("missing_sm", lambda d: d["checks"].update({"sm_count": None})),
            ("missing_sweep", lambda d: d.update({"sweep": None})),
            ("undersized_sweep", lambda d: d.update({
                "sweep": {"gib_per_pattern": 1, "patterns": 1, "total_gib": 1, "elapsed_s": 0.01, "bandwidth_gibs": 200.0}
            })),
        ):
            with self.subTest(case=label):
                case = json.loads(json.dumps(good))
                mut(case)
                ok_c, errs_c = ca.evaluate_live_a100_report(
                    case, require_sweep=True, expect_gib=75, expect_patterns=4
                )
                self.assertFalse(ok_c, "expected fail-closed for %s" % label)
                self.assertTrue(errs_c)

        # CLI mock-json MUST fail (rc=1) for undersized (1x1 GiB), oversized (5x75 GiB),
        # [N/A] VBIOS, truncated VBIOS (92.00.), and NaN/Inf sweep timing
        for bad_label, mut in (
            ("tiny_1x1", lambda d: d.update({
                "sweep": {"gib_per_pattern": 1, "patterns": 1, "total_gib": 1, "elapsed_s": 0.01, "bandwidth_gibs": 200.0}
            })),
            ("five_patterns", lambda d: d.update({
                "sweep": {"gib_per_pattern": 75, "patterns": 5, "total_gib": 375, "elapsed_s": 0.30, "bandwidth_gibs": 2500.0}
            })),
            ("na_vbios", lambda d: d["checks"].update({"vbios": "[N/A]"})),
            ("trunc_vbios", lambda d: d["checks"].update({"vbios": "92.00."})),
            ("nan_elapsed", lambda d: d["sweep"].update({"elapsed_s": float("nan")})),
            ("inf_bw", lambda d: d["sweep"].update({"bandwidth_gibs": float("inf")})),
        ):
            with self.subTest(cli_reject=bad_label):
                bad_j = json.loads(json.dumps(good))
                mut(bad_j)
                p_bad = os.path.join(self.home, "bad-%s.json" % bad_label)
                with open(p_bad, "w") as fh:
                    json.dump(bad_j, fh)
                self.assertEqual(ca.main(argv=["verify-live", "--mock-json", p_bad]), 1)

        # Verify CUDA script resolves by PCI bus ID, never raw nvidia-smi ordinal, and contains ZERO assert statements
        self.assertIn("cuDeviceGetByPCIBusId", ca.VERIFY_LIVE_PY)
        self.assertIn("cuDeviceGetPCIBusId", ca.VERIFY_LIVE_PY)
        self.assertNotIn("cuDeviceGet(", ca.VERIFY_LIVE_PY)
        self.assertNotRegex(ca.VERIFY_LIVE_PY, r"(?m)^\s*assert\b")

        # CLI mock-json path
        mp = os.path.join(self.home, "good.json")
        with open(mp, "w") as fh:
            json.dump(good, fh)
        self.assertEqual(ca.main(argv=["verify-live", "--mock-json", mp, "--expect-sm", "128", "--require-gen4"]), 0)

    def test_adaptive_runner_real_fixtures_voltage_verification_and_park(self):
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")

        def run_adapt(shots_csv, cfg=None, **extra_env):
            with tempfile.TemporaryDirectory() as td:
                ev_log = os.path.join(td, "events")
                env = {
                    k: v for k, v in os.environ.items()
                    if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_", "POISON_"))
                }
                env.update({
                    "FAKE_LOG": ev_log,
                    "FAKE_SHOTS": shots_csv,
                    "FLOOR": "338",
                    "SHOTCAP": "4",
                    "VFI_BDF": "0000:05:00.0",
                    "VFI_PORT": "/dev/null",
                    "VFI_PICO_LOCK": os.path.join(td, "pico.lock"),
                    "ADAPT_STATE": os.path.join(td, "state.json"),
                    "ADAPT_WIN": os.path.join(td, "win.json"),
                    "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "boot-budget.json"),
                })
                env.update({k: str(v) for k, v in extra_env.items()})
                c = cfg or {"mode": "fast3d", "min_v": 338, "max_v": 406, "allow_overlap": False, "seed": 7}
                p = subprocess.run(
                    [sys.executable, "-I", drive, runner, "card A", json.dumps(c)],
                    env=env, cwd=td, capture_output=True, text=True, timeout=30,
                )
                return p.returncode, p.stdout + p.stderr

        # P1 #1: 713 mV readback must NOT be multiplied by 6.25 -> valid Goldilocks hold
        rc, out = run_adapt("u,g")
        self.assertEqual(rc, 0, out)
        self.assertIn(">>> GOLDILOCKS HELD", out)

        # P1 #1: controller off / low voltage (vo=41 mV) -> exit 9 CONTROLLER OFF
        rc_c, out_c = run_adapt("c")
        self.assertEqual(rc_c, 9, out_c)
        self.assertIn("CONTROLLER OFF", out_c)

        # P1 #2: late release (G), missing release (N), fallback (F), unrequested overlap (W) must NEVER hold goldilocks
        for bad_code in ("G", "N", "F", "W"):
            with self.subTest(mistimed=bad_code):
                rc_m, out_m = run_adapt(bad_code)
                self.assertEqual(rc_m, 14, out_m)
                self.assertNotIn(">>> GOLDILOCKS HELD", out_m)
                self.assertIn("MISTIMED", out_m)

        # P1 #2: failed PMBus writes (E -> rc 11) and missing PWD (D -> rc 12) must NEVER hold goldilocks
        rc_e, out_e = run_adapt("E")
        self.assertEqual(rc_e, 11, out_e)
        self.assertNotIn(">>> GOLDILOCKS HELD", out_e)
        rc_d, out_d = run_adapt("D")
        self.assertEqual(rc_d, 12, out_d)
        self.assertNotIn(">>> GOLDILOCKS HELD", out_d)

        # P1 #3: park failure propagates as rc 7 (both on mistimed and sequence exhausted)
        rc_pm, out_pm = run_adapt("G", FAKE_PARK_RC="4")
        self.assertEqual(rc_pm, 7, out_pm)
        self.assertIn("PARK FAILED", out_pm)
        rc_pe, out_pe = run_adapt("u,u", SHOTCAP="1", FAKE_PARK_RC="4")
        self.assertEqual(rc_pe, 7, out_pe)
        self.assertIn("PARK FAILED", out_pe)

        # P1 #1 (re-check): SENTINEL=0 MUST be refused (never emit GOLDILOCKS HELD without verified sentinel)
        rc_s0, out_s0 = run_adapt("u,g", SENTINEL="0")
        self.assertEqual(rc_s0, 9, out_s0)
        self.assertNotIn(">>> GOLDILOCKS HELD", out_s0)

        # P1 #1 (re-check): release_check rejects valid + malformed duplicate release_at lines
        sys.path.insert(0, os.path.join(ROOT, "tools", "runner"))
        import importlib.util
        spec_as = importlib.util.spec_from_file_location("_as_chk", runner)
        # Check release_check directly on pure string logic without triggering runner main
        rel_fn_ns = {"re": __import__("re")}
        src_as = open(runner, encoding="utf-8").read()
        m_rc = __import__("re").search(r"(def release_check\([\s\S]*?\n    return None\n)", src_as)
        self.assertIsNotNone(m_rc)
        exec(m_rc.group(1), rel_fn_ns)
        rcheck = rel_fn_ns["release_check"]
        self.assertIsNone(rcheck("release_at=0 scheduled=0 via=alarm\n"))
        self.assertIsNotNone(rcheck("release_at=0 scheduled=0 via=alarm\nrelease_at=garbage\n"))
        self.assertIsNotNone(rcheck("release_at=0 scheduled=0 via=alarm\nrelease_at=1 scheduled=0 via=alarm\n"))
        self.assertIsNotNone(rcheck("release_at=0 scheduled=1 via=alarm\n"))

        # P1 #2 (re-check): saved state with 500..500 mV does NOT override 338..406 mV plan (discarded -> fresh planner)
        with tempfile.TemporaryDirectory() as td_res:
            ev_log = os.path.join(td_res, "events")
            st_file = os.path.join(td_res, "state.json")
            die_c = "c" * 64
            tp_hi = AS.TurboPlanner(
                mode="fast3d", min_v=500, max_v=500, allow_overlap=False,
                die_id_sha256=die_c, rng=random.Random(3),
            )
            with open(st_file, "w") as fh:
                json.dump(tp_hi.to_dict(), fh)
            env_r = {
                k: v for k, v in os.environ.items()
                if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_", "POISON_"))
            }
            env_r.update({
                "FAKE_LOG": ev_log, "FAKE_SHOTS": "u,u,g", "FLOOR": "338", "SHOTCAP": "4",
                "VFI_BDF": "0000:05:00.0", "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td_res, "pico.lock"),
                "ADAPT_STATE": st_file, "ADAPT_WIN": os.path.join(td_res, "win.json"),
                "CIMP_BOOT_BUDGET_PATH": os.path.join(td_res, "boot-budget.json"),
                "VERIFIED_DIE_SHA256": die_c,
            })
            pr_r = subprocess.run(
                [sys.executable, "-I", drive, runner, "card A",
                 json.dumps({
                     "mode": "fast3d", "min_v": 338, "max_v": 406,
                     "allow_overlap": False, "die_id_sha256": die_c, "seed": 7,
                 })],
                env=env_r, cwd=td_res, capture_output=True, text=True, timeout=30,
            )
            out_r = pr_r.stdout + pr_r.stderr
            self.assertEqual(pr_r.returncode, 0, out_r)
            self.assertIn("does not intersect current plan", out_r)
            self.assertIn("resumed=0", out_r)
            self.assertNotIn("v=500", out_r)

        # P2 #3: adaptive-state.json bound to die_id_sha256; wrong/missing digest discards state + embedded warm_start
        with tempfile.TemporaryDirectory() as td_die:
            die_d = "d" * 64
            die_e = "e" * 64
            st_other = os.path.join(td_die, "state-other.json")
            tp_other = AS.TurboPlanner(
                mode="fast3d", min_v=338, max_v=406, allow_overlap=False,
                warm_start={"regime": "fast_single", "v_dip_mv": 375, "delay_us": 117, "pw_us": 198},
                die_id_sha256=die_d, rng=random.Random(8),
            )
            with open(st_other, "w") as fh:
                json.dump(tp_other.to_dict(), fh)
            # Mismatched die_id_sha256 MUST discard state & warm_start
            env_d = {
                k: v for k, v in os.environ.items()
                if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_", "POISON_"))
            }
            env_d.update({
                "FAKE_LOG": os.path.join(td_die, "ev1"), "FAKE_SHOTS": "u,g", "FLOOR": "338", "SHOTCAP": "4",
                "VFI_BDF": "0000:05:00.0", "VFI_PORT": "/dev/null",
                "VFI_PICO_LOCK": os.path.join(td_die, "pico.lock"),
                "ADAPT_STATE": st_other, "ADAPT_WIN": os.path.join(td_die, "win.json"),
            })
            pr_mis = subprocess.run(
                [sys.executable, "-I", drive, runner, "card E",
                 json.dumps({
                     "mode": "fast3d", "min_v": 338, "max_v": 406,
                     "allow_overlap": False, "die_id_sha256": die_e, "seed": 7,
                 })],
                env=dict(env_d, VERIFIED_DIE_SHA256=die_e, CIMP_BOOT_BUDGET_PATH=os.path.join(td_die, "b1.json")), cwd=td_die, capture_output=True, text=True, timeout=30,
            )
            out_mis = pr_mis.stdout + pr_mis.stderr
            self.assertEqual(pr_mis.returncode, 0, out_mis)
            self.assertIn("resumed=0", out_mis)
            self.assertIn("warm=none", out_mis)
            cfg_d = json.dumps({
                "mode": "fast3d", "min_v": 338, "max_v": 406,
                "allow_overlap": False, "die_id_sha256": die_d, "seed": 7,
                "warm_start": {"regime": "fast_single", "v_dip_mv": 369, "delay_us": 117, "pw_us": 198},
            })
            # P2 (re-check): plan + state agree on die_d but this boot did not verify the card -> discard both
            with open(st_other, "w") as fh:
                json.dump(tp_other.to_dict(), fh)
            pr_unv = subprocess.run(
                [sys.executable, "-I", drive, runner, "card D", cfg_d],
                env=dict(env_d, CIMP_BOOT_BUDGET_PATH=os.path.join(td_die, "b2.json")), cwd=td_die, capture_output=True, text=True, timeout=30,
            )
            out_unv = pr_unv.stdout + pr_unv.stderr
            self.assertEqual(pr_unv.returncode, 0, out_unv)
            self.assertIn("die ID not verified", out_unv)
            self.assertIn("resumed=0", out_unv)
            self.assertIn("warm=none", out_unv)
            # Verified die_d for this boot -> matching state DOES resume
            with open(st_other, "w") as fh:
                json.dump(tp_other.to_dict(), fh)
            pr_ok = subprocess.run(
                [sys.executable, "-I", drive, runner, "card D", cfg_d],
                env=dict(env_d, VERIFIED_DIE_SHA256=die_d, CIMP_BOOT_BUDGET_PATH=os.path.join(td_die, "b3.json")), cwd=td_die, capture_output=True, text=True, timeout=30,
            )
            out_ok = pr_ok.stdout + pr_ok.stderr
            self.assertEqual(pr_ok.returncode, 0, out_ok)
            self.assertIn("resumed=1", out_ok)
            self.assertIn("warm=fast_single@375mV", out_ok)

        # P1 #3: real park.py fails rc=4 without VFI_PICO_LOCK_HELD=1 and succeeds rc=0 when VFI_PICO_LOCK_HELD=1
        with tempfile.TemporaryDirectory() as td:
            lock_p = os.path.join(td, "real-pico.lock")
            ev_log = os.path.join(td, "events")
            park_wrapper = os.path.join(td, "run_real_park.py")
            with open(park_wrapper, "w") as fh:
                fh.write(
                    "import builtins, io, os, runpy, sys, time\n"
                    "sys.path.insert(0, %r)\n"
                    "time.sleep = lambda _s: None\n"
                    "_real_open = builtins.open\n"
                    "def _fake_open(p, mode='r', *a, **kw):\n"
                    "    if str(p).endswith('/0000:05:00.0/config') and 'b' in mode:\n"
                    "        return io.BytesIO((0x20c210de).to_bytes(4, 'little'))\n"
                    "    return _real_open(p, mode, *a, **kw)\n"
                    "builtins.open = _fake_open\n"
                    "import ga100vfi.glitch as _g\n"
                    "_orig_cmd = _g.Card.cmd\n"
                    "def _cmd(self, line, *a, **kw):\n"
                    "    if line.startswith('@w ') or line == 'w': return 'ok'\n"
                    "    return _orig_cmd(self, line, *a, **kw)\n"
                    "_g.Card.cmd = _cmd\n"
                    "_g.Card.__enter__ = lambda self: self\n"
                    "_g.Card.__exit__ = lambda self, *a: self.close()\n"
                    "runpy.run_path(%r, run_name='__main__')\n"
                    % (os.path.join(ROOT, "tests", "fake"), os.path.join(ROOT, "tools", "runner", "park.py"))
                )
            sys.path.insert(0, os.path.join(ROOT, "tools"))
            import cardlock
            fd = cardlock.take_wait(lock_p, wait_s=1.0)
            try:
                env_p = dict(os.environ)
                env_p["VFI_PICO_LOCK"] = lock_p
                env_p.pop("VFI_PICO_LOCK_HELD", None)
                env_p["VFI_PORT"] = "/dev/null"
                env_p["VFI_BDF"] = "0000:05:00.0"
                env_p["FAKE_LOG"] = ev_log
                # Without VFI_PICO_LOCK_HELD=1, real park.py MUST fail with rc=4 (lock busy)
                pr_busy = subprocess.run(
                    [sys.executable, "-I", park_wrapper],
                    env=env_p, cwd=td, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(pr_busy.returncode, 4, pr_busy.stdout + pr_busy.stderr)
                # With VFI_PICO_LOCK_HELD=1 (what adaptive_shots.park passes), real park.py MUST exit 0 (parked!)
                env_p["VFI_PICO_LOCK_HELD"] = "1"
                pr_ok = subprocess.run(
                    [sys.executable, "-I", park_wrapper],
                    env=env_p, cwd=td, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(pr_ok.returncode, 0, pr_ok.stdout + pr_ok.stderr)
                self.assertIn("after handback config 0x20c210de", pr_ok.stdout)
            finally:
                os.close(fd)
            src_txt = open(runner, encoding="utf-8").read()
            self.assertIn('env["VFI_PICO_LOCK_HELD"] = "1"', src_txt)

    def test_receipt_identity_canonical_die_reader_env_and_reviewed_launch(self):
        drive = os.path.join(ROOT, "tests", "fake", "drive.py")
        runner = os.path.join(ROOT, "tools", "runner", "adaptive_shots.py")
        die_r = "f" * 16

        # P2: an unverified boot writes a receipt without a reusable die identity; a verified boot stamps it
        def hold_receipt(extra_env):
            with tempfile.TemporaryDirectory() as td:
                env = {k: v for k, v in os.environ.items()
                       if not k.startswith(("FAKE_", "VFI_", "FLOOR", "SHOTCAP", "ADAPT_", "POISON_", "VERIFIED_"))}
                env.update({"FAKE_LOG": os.path.join(td, "ev"), "FAKE_SHOTS": "u,g", "FLOOR": "338", "SHOTCAP": "4",
                            "VFI_BDF": "0000:05:00.0", "VFI_PORT": "/dev/null",
                            "VFI_PICO_LOCK": os.path.join(td, "pico.lock"),
                            "ADAPT_STATE": os.path.join(td, "st.json"), "ADAPT_WIN": os.path.join(td, "win.json"),
                            "CIMP_BOOT_BUDGET_PATH": os.path.join(td, "boot-budget.json")})
                env.update(extra_env)
                pr = subprocess.run([sys.executable, "-I", drive, runner, "card R", json.dumps({
                    "mode": "fast3d", "min_v": 338, "max_v": 406, "allow_overlap": False,
                    "die_id_sha256": die_r, "seed": 7})], env=env, cwd=td, capture_output=True, text=True, timeout=30)
                self.assertEqual(pr.returncode, 0, pr.stdout + pr.stderr)
                self.assertIn(">>> GOLDILOCKS HELD", pr.stdout)
                with open(os.path.join(td, "win.json")) as fh:
                    return json.load(fh)
        unv = hold_receipt({})
        self.assertIs(unv["die_verified"], False)
        self.assertNotIn("die_id_sha256", unv)
        ver = hold_receipt({"VERIFIED_DIE_SHA256": die_r})
        self.assertIs(ver["die_verified"], True)
        self.assertEqual(ver["die_id_sha256"], die_r)

        # P2: one canonical die reader; conflicting ff_rows vs rows representations are rejected
        rows = [0] * 512
        for i in range(8, 16):
            rows[i] = 0x33330000 + i
        good_p = os.path.join(self.home, "dump-good.json")
        with open(good_p, "w") as fh:
            json.dump({"rows": rows, "rows_match": True}, fh)
        dg = cp.verified_die_id_sha256(good_p)
        self.assertTrue(dg)
        self.assertEqual(dg, cp.snapshot_die_id_sha256(good_p))
        conflict_p = os.path.join(self.home, "dump-conflict.json")
        ff = {str(i): "%#010x" % v for i, v in enumerate(rows)}
        ff["9"] = "0xdeadbeef"
        with open(conflict_p, "w") as fh:
            json.dump({"rows": rows, "rows_match": True, "ff_rows": ff}, fh)
        self.assertEqual(cp.verified_die_id_sha256(conflict_p), "")
        unmatched_p = os.path.join(self.home, "dump-unmatched.json")
        with open(unmatched_p, "w") as fh:
            json.dump({"rows": rows, "rows_match": False}, fh)
        self.assertEqual(cp.verified_die_id_sha256(unmatched_p), "")
        ffonly_p = os.path.join(self.home, "dump-ffonly.json")
        with open(ffonly_p, "w") as fh:
            json.dump({"ff_rows": {str(i): "%#010x" % v for i, v in enumerate(rows)}}, fh)
        self.assertEqual(cp.verified_die_id_sha256(ffonly_p), dg)
        # Parity with the pinned bench reader (vfi_snap.load_die_id; stub host modules as tests/test_snap_offline.py)
        parity_src = (
            "import hashlib, sys, types\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "for n, attrs in (('ga100vfi', ()), ('ga100vfi.bar0', ('Bar0', 'restore')), ('ga100vfi.classify', ('classify',)),\n"
            "                 ('ga100vfi.glitch', ('Attempt', 'Card'))):\n"
            "    m = types.ModuleType(n)\n"
            "    for a in attrs:\n"
            "        setattr(m, a, type(a, (), {}) if a[0].isupper() else (lambda *x, **k: None))\n"
            "    sys.modules[n] = m\n"
            "import vfi_snap\n"
            "w = vfi_snap.load_die_id(sys.argv[2])\n"
            "print(hashlib.sha256(','.join('%08x' % (int(w[r]) & 0xFFFFFFFF) for r in range(8, 16)).encode()).hexdigest()[:16])\n"
        )
        for pth in (good_p, ffonly_p):
            pr_p = subprocess.run([sys.executable, "-I", "-c", parity_src, os.path.join(ROOT, "tools"), pth],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(pr_p.returncode, 0, pr_p.stderr)
            self.assertEqual(pr_p.stdout.strip(), cp.verified_die_id_sha256(pth))

        # P1: shell FLOOR / POISON_STREAK are never inherited by the launcher; plan or documented default applies
        seen = os.path.join(self.home, "seen-env")
        br = os.path.join(self.home, "env-bootrun.sh")
        with open(br, "w") as fh:
            fh.write('#!/bin/bash\necho "FL=${FLOOR:-unset} PS=${POISON_STREAK:-unset}" > "%s"\nexit 3\n' % seen)
        os.chmod(br, 0o755)
        plan_np = os.path.join(self.home, "adaptive-noenv.json")
        with open(plan_np, "w") as fh:
            json.dump({"tool": "goldilocks_hunt", "version": 1, "phase": "adaptive", "label": "t",
                       "max_shots_per_boot": 10, "env": {},
                       "adaptive": {"adaptive": True, "mode": "fast3d", "min_v": 350, "max_v": 400, "budget": 10},
                       "columns": []}, fh)
        lim = GH.effective_limits(json.load(open(plan_np)))
        self.assertEqual((lim["min_v"], lim["max_v"], lim["poison_streak"], lim["allow_overlap"]), (350, 400, 4, True))
        with mock.patch.dict(os.environ, {"FLOOR": "300", "POISON_STREAK": "99"}):
            GH.main(["run", plan_np, "--card", "t", "--bootrun", br, "--log-dir",
                     os.path.join(self.home, "env-logs"), "--execute", "--max-boots", "1"])
        with open(seen) as fh:
            self.assertEqual(fh.read().strip(), "FL=unset PS=unset")

        # P1: start_hunt launches the exact reviewed bytes, not a later re-read of the operator's file
        st = ui.UIState(cimp_mod, "default", card_label="t1", snap_path=self.snap_p, start_stage=4)
        src = os.path.join(self.home, "op-plan.json")
        with open(src, "wb") as fh:
            fh.write(open(plan_np, "rb").read())
        st.hunt_plan_custom = src
        rev = st.review_custom_hunt_plan()
        self.assertFalse(rev["error"])
        seen_cmd = []

        class _P:
            pid = 4242
            def poll(self):
                return None

        real_popen = subprocess.Popen

        def fake_popen(cmd, **kw):
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("/cimp"):
                seen_cmd.append(cmd)
                return _P()
            return real_popen(cmd, **kw)

        real_review = st.review_custom_hunt_plan

        def review_then_tamper():
            r = real_review()
            with open(src, "w") as fh:   # operator file changes after review, before launch
                json.dump({"phase": "train", "columns": [{"label": "x", "steps": [[300, -60, 3, 198, 750, 1, 1]]}]}, fh)
            return r

        fake_gate = (True, "", {"ok": True, "error": "", "live_macs": ["00:00:5e:dd:ee:ff"], "eff_live": st.eff})
        with mock.patch.object(ui.subprocess, "Popen", side_effect=fake_popen), \
             mock.patch.object(st, "_enforce_bench_gate", return_value=fake_gate), \
             mock.patch.object(st, "review_custom_hunt_plan", side_effect=review_then_tamper):
            ok = st.start_hunt(check_locks=False, check_remote_plan=False)
        self.assertTrue(ok, st.status_msg)
        launched = seen_cmd[0][5]
        self.assertTrue(launched.endswith("reviewed-plan.json"))
        self.assertEqual(fc.sha256_file(launched), rev["sha256"])

    def test_cimp_watcher_handles_adaptive_run_log_without_steps(self):
        # P1 #4: adaptive run.log omits ', N steps' -> Watch must not crash with int(None)
        run_dir = os.path.join(self.home, "adapt-run")
        os.makedirs(run_dir, exist_ok=True)
        with open(os.path.join(run_dir, "run.log"), "w") as fh:
            fh.write("######## RUN adaptive: adaptive turbo (338..406 mV, 350/boot), card a\n")
            fh.write("######## adaptive boot 1 (0/350 prior shots) 18:30:00\n")
        with open(os.path.join(run_dir, "boot-01.log"), "w") as fh:
            fh.write(
                "SHOT n=1 step=0 v=381 td=-60 np=1 pw=198 vr=650 f=1 delay=117 kind=crcfault "
                "DSOV=0x00000001 CRC=0x00000057 PLM=0xffffffff | CRC fault\n"
                "ADAPT n=1 regime=fast_single phase=coarse arm=117/198 v=381 v_hint=381 "
                "outcome=crc_fail arms=1 tier=2 shots=1 crc44=0\n"
            )
        w = cimp_mod.Watch({
            "log_dir": run_dir, "pinned_run_dir": run_dir, "run_screens": "",
            "bench_addr": "", "bench_host": "", "bench_py": "python3",
            "pico_port": "/dev/null", "ssh_bin": "", "ssh_auth": "key", "ssh_cred": None,
            "tmin_c": 39.5, "tstart_c": 40.6, "tmax_c": 41.8,
            "live_temp": False, "live_temp_interval": 6.0,
        })
        snap = w.snapshot()
        self.assertIsNone(snap["total"])
        self.assertIn("adaptive", snap["label"])
        self.assertEqual(snap.get("adapt", {}).get("regime"), "fast_single")
        out_panel = cimp_mod.panel(snap, 0, False)
        self.assertIn("ADAPT", out_panel)

    def test_turbo_from_dict_filters_disallowed_overlap_and_clamps_bounds(self):
        # P2 #6: restored state with allow_overlap=False must drop push3_overlap and clamp nested voltage bounds
        tp = AS.TurboPlanner(mode="turbo", min_v=312, max_v=406, allow_overlap=True, rng=random.Random(1))
        for _ in range(25):
            sh = tp.next_shot()
            tp.record(sh, "crc_fail", crc_byte=0x44)
        self.assertIn("push3_overlap", tp.planners)
        d = tp.to_dict()
        d["allow_overlap"] = False
        d["min_v"] = 350
        d["max_v"] = 381
        tp2 = AS.TurboPlanner.from_dict(d, rng=random.Random(2), min_v=350, max_v=381)
        self.assertNotIn("push3_overlap", tp2.planners)
        for _ in range(100):
            sh2 = tp2.next_shot()
            self.assertNotEqual(sh2.regime, "push3_overlap")
            self.assertFalse(sh2.allow_overlap)
            self.assertGreaterEqual(sh2.v_dip_mv, 350)
            self.assertLessEqual(sh2.v_dip_mv, 381)

        # Non-intersecting saved voltage range (500..500 vs 338..406) MUST raise ValueError
        tp_hi = AS.TurboPlanner(mode="turbo", min_v=500, max_v=500, allow_overlap=False, rng=random.Random(4))
        with self.assertRaises(ValueError):
            AS.TurboPlanner.from_dict(tp_hi.to_dict(), rng=random.Random(5), min_v=338, max_v=406)

    def test_stage2_ineligible_red_fuse_blocked_even_when_has_change_true(self):
        # P2 #8: speed_select with unexpected O78/O79 has has_change=True and live_regs_ok=False -> must refuse ON
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        sys.path.insert(0, os.path.join(ROOT, "tools", "burn"))
        import test_red_a100 as tr
        import ffcheck as fc
        snap_pg = tr._make_post_green_ext_synth_snap()
        blank_idx = next(i for i in range(300, 512) if int(snap_pg["rows"][i], 16) == 0)
        word = fc.encode(2, 78, 0x1234)
        snap_pg["rows"][blank_idx] = "%#010x" % word
        p_bad = os.path.join(self.home, "post-green-bad-ss.json")
        with open(p_bad, "w") as fh:
            json.dump(snap_pg, fh)
        st = ui.UIState(cimp_mod, "default", card_label="g3", snap_path=p_bad, start_stage=2)
        self.assertTrue(st.unlock_red()[0])
        keys = [it["key"] for it in st.ext_fuses]
        ss_idx = keys.index("speed_select")
        ss_item = st.ext_fuses[ss_idx]
        self.assertTrue(ss_item["has_change"])
        self.assertFalse(ss_item["live_regs_ok"])
        st.fuse_cursor = ss_idx
        ok_t, msg_t = st.toggle_fuse_at_cursor(override_done=True)
        self.assertFalse(ok_t)
        self.assertIn("INELIGIBLE", msg_t)
        self.assertFalse(st.groups.get("speed_select", False))

    def test_stage2_advanced_drawer_devidb_toggle_and_hunt_flags(self):
        import curses
        from unittest import mock
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_red_a100 as tr
        snap_pg = tr._make_post_green_ext_synth_snap()
        pg_path = os.path.join(self.home, "post-green-adv.json")
        with open(pg_path, "w") as fh:
            json.dump(snap_pg, fh)

        st = ui.UIState(cimp_mod, "default", card_label="adv1", snap_path=pg_path, start_stage=2)
        self.assertTrue(st.unlock_red()[0])
        self.assertTrue(st.enable_red_a100_preset()[0])
        # Default: DEVIDB ON -> 2 DevID records (c2/b37 + c2/b38)
        recs_both = [r for r in st.preview["plan"]["records"] if r["chain"] == 2 and r["block"] in (37, 38, 39)]
        self.assertEqual(len(recs_both), 2)
        self.assertEqual(st.advanced_options_summary(), "")

        # Open [X] Advanced Options drawer, hit Space on item 0 (DEVIDB), close with Esc, quit with Q
        class _DrawerScr:
            def __init__(self, seq):
                self._seq = list(seq)
                self.lines = []
            def getmaxyx(self): return (36, 120)
            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.lines = []
            def refresh(self): pass
            def addnstr(self, y, x, s, n, attr=0): self.lines.append(s[:n])
            def getch(self): return self._seq.pop(0) if self._seq else ord("q")

        scr = _DrawerScr([ord("x"), ord(" "), 27, ord("q")])
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"):
            ui._curses_loop(scr, st)

        # DEVIDB now OFF -> 1 DevID record (c2/b37 only) + CLI badge rendered + locks cleanly through Node cross-check
        self.assertFalse(st.include_devidb)
        self.assertIn("--no-devidb", st.advanced_options_summary())
        recs_a = [r for r in st.preview["plan"]["records"] if r["chain"] == 2 and r["block"] in (37, 38, 39)]
        self.assertEqual([(r["chain"], r["block"]) for r in recs_a], [(2, 37)])
        st.plan_path = os.path.join(self.home, "adv-nodevidb.json")
        self.assertTrue(st.lock_plan_and_brief(sync_bench=False), "\n".join(st.activity[-5:]))
        with open(st.plan_path, encoding="utf-8") as fh:
            saved = json.load(fh)
        self.assertIs(saved.get("include_devidb"), False)
        self.assertFalse(st.plan_relock_required)

        # P1 #1: Flipping DEVIDB AFTER lock invalidates plan lock; Stage 5 & Stage 6 MUST refuse stale locked plan
        fake_ctrl = {
            "ok": True, "rc": 0, "window_open": True, "bdf": "0000:01:00.0",
            "output": "window: open", "error": "",
            "tool_sha256": {"tools/burn/vfi_burn.py": "a" * 64}, "repo_head": "a" * 40,
        }
        fake_gate = (True, "", {"ok": True, "error": "", "live_macs": ["00:00:5e:dd:ee:ff"], "eff_live": st.eff})
        with mock.patch.object(st, "_enforce_bench_gate", return_value=fake_gate), \
             mock.patch.object(cb, "_check_clean_burn_tree", return_value=True), \
             mock.patch.object(cb, "probe_controller_status", return_value=fake_ctrl):
            self.assertTrue(st.run_preburn_verification(), "\n".join(st.activity[-5:]))
            self.assertTrue(st.confirm_ai_signoff()[0])
            self.assertTrue(st.preburn_ready_for_stage6()[0])
            # Now flip DEVIDB back ON without re-locking in Stage 3 (simulating Stage 4 [X] drawer edit)
            st.toggle_include_devidb()
            self.assertTrue(st.plan_relock_required)
            self.assertEqual(st.plan_sha, "")
            self.assertFalse(st.run_preburn_verification())
            self.assertFalse(st.preburn_local_ok)
            self.assertFalse(st.preburn_ready_for_stage6()[0])
            # Clearing the relock flag by hand still refuses: the invalidated (empty) SHA never falls back
            st.plan_relock_required = False
            self.assertFalse(st.run_preburn_verification())
            self.assertIn("no current locked plan", st.preburn_fail_detail)
            # A restored old SHA with a different current preview is refused by exact digest comparison
            st.plan_sha = fc.sha256_file(st.plan_path)
            self.assertFalse(st.run_preburn_verification())
            self.assertIn("differs from locked plan SHA", st.preburn_fail_detail)
            self.assertFalse(st.preburn_ready_for_stage6()[0])
            # P2: arm-check refuses the stale lock before touching the bench
            arm_calls = []
            with mock.patch.object(st, "_check_local_bench_preflight", return_value=(True, "")), \
                 mock.patch.object(st, "hunt_alive", return_value=False), \
                 mock.patch.object(st, "_controller_lock_busy", return_value=False), \
                 mock.patch.object(cb, "cmd_arm_check", side_effect=lambda *a, **k: arm_calls.append(a) or 0):
                self.assertEqual(ui.run_interactive_arm_check_screen(st), vb.RC_REFUSED)
            self.assertEqual(arm_calls, [])
            self.assertIn("before arm-check", st.activity[-1])
            # Re-locking in Stage 3 makes Stage 5 + Stage 6 pass again with the 2-row plan
            self.assertTrue(st.lock_plan_and_brief(sync_bench=False))
            self.assertTrue(st.run_preburn_verification(), "\n".join(st.activity[-5:]))
            self.assertTrue(st.confirm_ai_signoff()[0])
            self.assertTrue(st.preburn_ready_for_stage6()[0])
            # P1: a failed current preview blocks both gates with the preview error surfaced
            with mock.patch.object(st, "recompute_preview", return_value={"state": "error", "detail": "boom-preview"}):
                ok6, why6 = st.preburn_ready_for_stage6()
                self.assertFalse(ok6)
                self.assertIn("boom-preview", why6)
                self.assertFalse(st.run_preburn_verification())
                self.assertIn("boom-preview", st.preburn_fail_detail)

        # P1 #2: Custom hunt plan limits shown & conflicting [X] restrictions refuse launch
        custom_hp = os.path.join(self.home, "custom-adapt.json")
        self.assertEqual(GH.main([
            "adaptive", "--mode", "turbo", "--min-v", "338", "--max-v", "406",
            "--floor", "338", "--poison-streak", "4", "--out", custom_hp,
        ]), 0)
        st.hunt_plan_custom = custom_hp
        lim = st.custom_hunt_plan_limits()
        self.assertIsNotNone(lim)
        self.assertTrue(lim["allow_overlap"])
        self.assertEqual((lim["min_v"], lim["max_v"]), (338, 406))
        self.assertTrue(st.check_custom_hunt_plan_conflicts()[0])

        # Adaptive plan with overlap omitted takes the runner default (ON)
        with open(custom_hp) as fh:
            ad_pl = json.load(fh)
        ad_pl["adaptive"].pop("allow_overlap", None)
        ad_pl.pop("allow_overlap", None)
        ad_omit = os.path.join(self.home, "custom-adapt-omit.json")
        with open(ad_omit, "w") as fh:
            json.dump(ad_pl, fh)
        st.hunt_plan_custom = ad_omit
        self.assertTrue(st.custom_hunt_plan_limits()["allow_overlap"])
        st.toggle_adaptive_overlap()
        self.assertFalse(st.check_custom_hunt_plan_conflicts()[0])
        st.reset_advanced_options()
        st.hunt_plan_custom = custom_hp

        # Disabling overlap conflicts with custom allow_overlap=True
        st.toggle_adaptive_overlap()
        ok_ov, msg_ov = st.check_custom_hunt_plan_conflicts()
        self.assertFalse(ok_ov)
        self.assertIn("--no-overlap", msg_ov)
        st.reset_advanced_options()

        # Narrowing V-band to 350..406 conflicts with custom min_v=338
        st.cycle_adaptive_vband()
        ok_vb, msg_vb = st.check_custom_hunt_plan_conflicts()
        self.assertFalse(ok_vb)
        self.assertIn("338 mV", msg_vb)
        st.reset_advanced_options()

        # Tightening poison streak to 2 conflicts with custom poison_streak=4
        st.cycle_adaptive_poison_streak()
        ok_ps, msg_ps = st.check_custom_hunt_plan_conflicts()
        self.assertFalse(ok_ps)
        self.assertIn("poison_streak=4", msg_ps)
        st.reset_advanced_options()

        # Step plan (columns of step objects + warm-up): limits come from every step the hunter runs
        step_hp = os.path.join(self.home, "custom-steps.json")
        with open(step_hp, "w") as fh:
            json.dump({
                "tool": "goldilocks_hunt", "phase": "train", "env": {"FLOOR": 338},
                "warmup": [412, -60, 3, 198, 750, 1, 1],
                "columns": [{"label": "c0", "steps": [[381, -60, 3, 198, 750, 1, 1], [369, -60, 3, 198, 750, 1, 1]]}],
            }, fh)
        st.hunt_plan_custom = step_hp
        lim_s = st.custom_hunt_plan_limits()
        self.assertEqual((lim_s["min_v"], lim_s["max_v"]), (369, 412))
        self.assertFalse(lim_s["allow_overlap"])
        self.assertIsNone(lim_s["poison_streak"])
        st.cycle_adaptive_vband()  # 350..406: warm-up 412 mV exceeds the ceiling
        ok_s, msg_s = st.check_custom_hunt_plan_conflicts()
        self.assertFalse(ok_s)
        self.assertIn("412 mV", msg_s)
        st.reset_advanced_options()
        st.toggle_adaptive_overlap()  # step plan without allow_overlap passes --no-overlap
        self.assertTrue(st.check_custom_hunt_plan_conflicts()[0])
        st.reset_advanced_options()
        st.cycle_adaptive_poison_streak()  # step runner has no streak limit: cannot verify -> refuse
        ok_sp, msg_sp = st.check_custom_hunt_plan_conflicts()
        self.assertFalse(ok_sp)
        self.assertIn("cannot be verified", msg_sp)
        st.reset_advanced_options()

        # Unknown or mixed plan formats are refused outright (the launcher would not run them as reviewed)
        for odd_name, odd_obj in (
            ("unknown", {"steps": [[381, -60]]}),
            ("adaptive+steps", {"phase": "adaptive", "env": {"FLOOR": 338},
                                "adaptive": {"mode": "turbo", "min_v": 350, "max_v": 400, "budget": 50},
                                "columns": [{"label": "c", "steps": [[338, -60, 3, 198, 750, 1, 1]]}]}),
            ("block-wrong-phase", {"phase": "train", "env": {"FLOOR": 338},
                                   "adaptive": {"mode": "turbo", "min_v": 350, "max_v": 400, "budget": 50},
                                   "columns": [{"label": "c", "steps": [[338, -60, 3, 198, 750, 1, 1]]}]}),
            ("phase-no-block", {"phase": "adaptive", "env": {"FLOOR": 338}, "columns": []}),
        ):
            with self.subTest(mixed=odd_name):
                odd_hp = os.path.join(self.home, "custom-%s.json" % odd_name)
                with open(odd_hp, "w") as fh:
                    json.dump(odd_obj, fh)
                st.hunt_plan_custom = odd_hp
                ok_u, msg_u = st.check_custom_hunt_plan_conflicts()  # refused even with no [X] restriction
                self.assertFalse(ok_u)
                self.assertIn("REFUSED", msg_u)
                self.assertIsNone(GH.plan_kind(odd_obj)[0])
                self.assertEqual(GH.main(["run", odd_hp, "--card", "t", "--bootrun", "/bin/false",
                                          "--log-dir", os.path.join(self.home, "odd-logs")]), 2)
        st.hunt_plan_custom = ""
        self.assertEqual(st.advanced_options_summary(), "")
        self.assertTrue(st.include_devidb)
        self.assertTrue(st.adaptive_allow_overlap)

    def test_stage2_done_fuse_guard_and_red_double_tap_confirm(self):
        import curses
        from unittest import mock
        # Build a post-Green snapshot where Red unlock is ready and col_row_remap is already set on silicon
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import test_red_a100 as tr
        snap_pg = tr._make_post_green_ext_synth_snap()
        # Mark col_row_remap (r48/49 bit 5) already set on silicon so has_change=False
        for ridx in (48, 49):
            snap_pg["rows"][ridx] = "%#010x" % (int(snap_pg["rows"][ridx], 16) | 0x20)
        pg_path = os.path.join(self.home, "post-green-partial.json")
        with open(pg_path, "w") as fh:
            json.dump(snap_pg, fh)

        st = ui.UIState(cimp_mod, "default", card_label="g1", snap_path=pg_path, start_stage=2)
        ok_u, _ = st.unlock_red()
        self.assertTrue(ok_u)
        self.assertEqual(st.selected_red_groups(), [])

        keys = [it["key"] for it in st.ext_fuses]
        rr_idx = keys.index("col_row_remap")
        self.assertFalse(st.ext_fuses[rr_idx]["has_change"])

        # Already-at-target fuse is blocked without OVERRIDE
        st.fuse_cursor = rr_idx
        ok_no, msg_no = st.toggle_fuse_at_cursor()
        self.assertFalse(ok_no)
        self.assertIn("OVERRIDE", msg_no)
        self.assertFalse(st.groups.get("col_row_remap", False))

        # Explicit OVERRIDE allows selecting if operator insists
        ok_ov, _ = st.toggle_fuse_at_cursor(override_done=True)
        self.assertTrue(ok_ov)
        self.assertTrue(st.groups.get("col_row_remap", False))
        # Toggling back OFF always works without override
        ok_off, _ = st.toggle_fuse_at_cursor()
        self.assertTrue(ok_off)
        self.assertFalse(st.groups.get("col_row_remap", False))

        # enable_red_a100_preset skips already-at-target col_row_remap automatically
        ok_pr, msg_pr = st.enable_red_a100_preset()
        self.assertTrue(ok_pr, msg_pr)
        self.assertFalse(st.groups.get("col_row_remap", False))
        self.assertIn("col_row_remap", msg_pr)
        self.assertTrue(st.groups.get("a100_devid", False))

        # Interactive double-tap [R] without typing A100 does NOT flip Red fuses ON
        st2 = ui.UIState(cimp_mod, "default", card_label="g2", snap_path=pg_path, start_stage=2)

        class _StubKeyScr:
            def __init__(self, seq):
                self._seq = list(seq)
                self.lines = []
            def getmaxyx(self): return (36, 120)
            def keypad(self, _v): pass
            def timeout(self, _v): pass
            def erase(self): self.lines = []
            def refresh(self): pass
            def addnstr(self, y, x, s, n, attr=0): self.lines.append(s[:n])
            def getch(self): return self._seq.pop(0) if self._seq else ord("q")

        scr = _StubKeyScr([ord("r"), ord("r"), ord("q")])
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_call_prompt", return_value=""):
            ui._curses_loop(scr, st2)
        self.assertTrue(st2.red_unlocked)
        self.assertEqual(st2.selected_red_groups(), [])
        self.assertTrue(any("[=]" in ln for ln in scr.lines))

        # Interactive second [R] WITH typing A100 DOES apply pending Red preset (skipping col_row_remap)
        scr2 = _StubKeyScr([ord("r"), ord("q")])
        with mock.patch.object(curses, "noecho"), \
             mock.patch.object(curses, "cbreak"), \
             mock.patch.object(curses, "curs_set"), \
             mock.patch.object(curses, "has_colors", return_value=False), \
             mock.patch.object(ui, "_ui_tick"), \
             mock.patch.object(ui, "_call_prompt", return_value="A100"):
            ui._curses_loop(scr2, st2)
        self.assertIn("a100_devid", st2.selected_red_groups())
        self.assertNotIn("col_row_remap", st2.selected_red_groups())

    def test_burn_core_pin_intact(self):
        # verify_core_pin() must remain 100% green; adaptive hunting never touches tools/burn/*
        self.assertTrue(callable(cb.verify_core_pin))
        cb.verify_core_pin()


if __name__ == "__main__":
    unittest.main()
