"""Offline tests for tools/mem/badblk_plan.py and `./cimp mem`. No GPU, no driver, no network.

Run:  python3 -I tests/test_mem.py
"""
import os as _os_g, sys as _sys_g
_tdir_g = _os_g.path.dirname(_os_g.path.abspath(__file__))
if _tdir_g not in _sys_g.path:
    _sys_g.path.insert(0, _tdir_g)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import argparse
import copy
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CIMP = os.path.join(REPO, "tools", "cimp", "cimp.py")
PLANNER = os.path.join(REPO, "tools", "mem", "badblk_plan.py")
sys.path.insert(0, os.path.join(REPO, "tools", "mem"))
import badblk_plan as bp  # noqa: E402


GA100_REF_DIAG = (
    "[  412.883400] NVRM: HBM_DIAG break md=0xffff888123456000 logical=0xF0000 prev=0x129F0000 next=0x12C00000\n"
    "[  412.883421] NVRM: HBM_DIAG map md=0xffff888123456000 logical=0x0 count=0x100000 page=0x10000 "
    "first=0x12900000 last=0x1012B00000 breaks=0x1\n"
)
GA100_REF_LOG = (
    "memtest_vulkan: testing 64000 MB\n"
    "Iteration #31 Mode INITIAL_READ: Errors address range: 0xABA44677C..=0xABA44677F (1 bit toggled)\n"
    "Iteration #95 Mode INITIAL_READ: Errors address range: 0xABA44677C..=0xABA44677F (1 bit toggled)\n"
)


def run_mem(args, via_cimp=False, stdin_text=None):
    cmd = ([sys.executable, "-I", CIMP, "mem"] if via_cimp else [sys.executable, "-I", PLANNER]) + args
    env = {k: v for k, v in os.environ.items() if not k.startswith("CIMP_")}
    env["CIMP_CONFIG"] = os.devnull
    p = subprocess.run(cmd, input=stdin_text, env=env, capture_output=True, text=True, timeout=30)
    return p.returncode, p.stdout + p.stderr


class BadBlockPlanTests(unittest.TestCase):
    def test_clean_pass_log(self):
        log = "memtest_vulkan: testing 63000 MB\nStandard 5-minute test PASSed!\n"
        rc, out = run_mem(["--json"], stdin_text=log)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "CLEAN")
        self.assertEqual(d["event_count"], 0)
        self.assertTrue(any("80 GB FBP BURN REMINDER" in r for r in d["reminders"]))

    def test_fixed_single_bit_memtest_vulkan_log_and_cimp_mem(self):
        log = (
            "memtest_vulkan: testing 58000 MB\n"
            "Iteration #31 Mode INITIAL_READ: Errors address range: 0x3c2d4834c..=0x3c2d4834c (1 bit toggled)\n"
            "Iteration #130 Mode INITIAL_READ: Errors address range: 0x3c2d4834c..=0x3c2d4834c (1 bit toggled)\n"
            "Iteration #192 Mode INITIAL_READ: Errors address range: 0x3c2d4834c..=0x3c2d4834c (1 bit toggled)\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as tf:
            tf.write(log)
            lp = tf.name
        try:
            rc, out = run_mem(["plan", lp, "--json"], via_cimp=True)
            self.assertEqual(rc, 0, out)
            d = json.loads(out)
            self.assertEqual(d["verdict"], "FIXED_SINGLE_BIT")
            self.assertEqual(d["event_count"], 3)
            self.assertEqual(d["unique_addresses"], 1)
            self.assertEqual(d["bit_profile"]["single_bit_events"], 3)
            self.assertEqual(d["bit_profile"]["multi_bit_events"], 0)
            self.assertEqual(d["modes"]["INITIAL_READ"], 3)
            self.assertEqual(d["granularities"]["64k"]["unique_pages"], 1)
            self.assertEqual(d["granularities"]["64k"]["ranges"][0]["start"], "0x03c2d40000")
            self.assertEqual(d["granularities"]["256k"]["ranges"][0]["start"], "0x03c2d40000")
            self.assertEqual(d["granularities"]["2m"]["ranges"][0]["start"], "0x03c2c00000")
            self.assertEqual(d["granularities"]["2m"]["total_mib"], 2.0)
            self.assertTrue(any("BUFFER OFFSET WARNING" in r for r in d["reminders"]))
            self.assertTrue(any("80 GB FBP BURN REMINDER" in r for r in d["reminders"]))

            rc2, text = run_mem(["plan", lp], via_cimp=True)
            self.assertEqual(rc2, 0, text)
            self.assertIn("FIXED_SINGLE_BIT", text)
            self.assertIn("[64 KiB]", text)
            self.assertIn("[256 KiB]", text)
            self.assertIn("[2 MiB]", text)
            self.assertIn("80 GB FBP BURN REMINDER", text)
        finally:
            os.unlink(lp)

    def test_clustered_adjacent_frames_coalesce_and_warn_hugepage_overhead(self):
        # 8 isolated 64 KiB frames spread across 8 separate 2 MiB hugepages (16 MiB at 2 MiB vs 0.5 MiB at 64 KiB)
        args = ["plan", "--json"]
        for i in range(8):
            args += ["--addr", hex(0x10000000 + i * 0x200000 + 0x1234)]
        # Plus an adjacent 64 KiB page on the first hugepage so coalescing is exercised
        args += ["--addr", hex(0x10000000 + 0x10000 + 0x5678)]
        rc, out = run_mem(args, via_cimp=True)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "FIXED_CLUSTERED")
        self.assertEqual(d["granularities"]["64k"]["unique_pages"], 9)
        self.assertEqual(len(d["granularities"]["64k"]["ranges"]), 8)   # first two 64 KiB pages merged
        self.assertEqual(d["granularities"]["64k"]["ranges"][0]["pages"], 2)
        self.assertEqual(d["granularities"]["2m"]["unique_pages"], 8)
        self.assertEqual(d["granularities"]["2m"]["total_mib"], 16.0)
        self.assertTrue(any("small-page fallback" in w for w in d["warnings"]))

    def test_scattered_errors_flagged_not_suitable_for_static_fencing(self):
        # 80 distinct 2 MiB regions across VRAM
        lines = [
            "Iteration #%d Mode NEXT_RE_READ: offset %#x (2 bits toggled)" % (i + 1, 0x04000000 + i * 0x400000)
            for i in range(80)
        ]
        rc, out = run_mem(["--json"], stdin_text="\n".join(lines))
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "WIDESPREAD_OR_SCATTERED")
        self.assertEqual(d["bit_profile"]["multi_bit_events"], 80)
        self.assertTrue(any("NEXT_RE_READ dominates" in w for w in d["warnings"]))

    def test_cuda_memtest_xor_bit_extraction_and_reserved_tail_warning(self):
        # Single bit flip (bit 26: 0x04000000) near the top of 64 GiB VRAM (63.5 GiB)
        addr = (63 * 1024 + 512) * 1024 * 1024 + 0x100
        log = "ERROR: address %#x expected 0x00000000 actual 0x04000000\n" % addr
        rc, out = run_mem(["--vram-gib", "64", "--physical", "--json"], stdin_text=log)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(d["address_space"], "physical")
        self.assertEqual(d["bit_profile"]["single_bit_events"], 1)
        self.assertEqual(d["bit_profile"]["bit_indices"], [{"bit": 26, "hits": 1}])
        self.assertTrue(any("top 1536 MiB" in w for w in d["warnings"]))
        # --physical suppresses BUFFER OFFSET WARNING, while keeping 80 GB FBP burn reminder
        self.assertFalse(any("BUFFER OFFSET WARNING" in r for r in d["reminders"]))
        self.assertTrue(any("80 GB FBP BURN REMINDER" in r for r in d["reminders"]))

    def test_hbm_diag_published_ga100_reference_math(self):
        with tempfile.TemporaryDirectory() as td:
            lp = os.path.join(td, "memtest.log")
            dp = os.path.join(td, "diag.log")
            with open(lp, "w") as f:
                f.write(GA100_REF_LOG)
            with open(dp, "w") as f:
                f.write(GA100_REF_DIAG)

            rc, out = run_mem(["plan", lp, "--diag-log", dp, "--json"], via_cimp=True)
            self.assertEqual(rc, 0, out)
            d = json.loads(out)
            self.assertEqual(d["address_space"], "physical_mapped")
            self.assertEqual(d["verdict"], "FIXED_SINGLE_BIT")
            self.assertEqual(d["event_count"], 2)
            self.assertEqual(d["granularities"]["64k"]["unique_pages"], 1)
            self.assertEqual(d["granularities"]["64k"]["ranges"][0]["start"], "0x0accf50000")
            self.assertEqual(d["granularities"]["64k"]["ranges"][0]["end_exclusive"], "0x0accf60000")
            self.assertFalse(any("BUFFER OFFSET WARNING" in r for r in d["reminders"]))
            self.assertTrue(any("80 GB FBP BURN REMINDER" in r for r in d["reminders"]))

            pm = d["physical_mapping"]
            self.assertTrue(pm["ok"])
            self.assertEqual(pm["md"], "0xffff888123456000")
            self.assertEqual(pm["page_bytes"], 0x10000)
            self.assertEqual(pm["breaks_expected"], 1)
            self.assertEqual(pm["breaks_parsed"], 1)
            self.assertEqual(len(pm["unique_mappings"]), 1)
            um = pm["unique_mappings"][0]
            self.assertEqual(um["logical_start"], "0xaba44677c")
            self.assertEqual(um["logical_end"], "0xaba44677f")
            self.assertEqual(um["phys_start"], "0xaccf5677c")
            self.assertEqual(um["phys_end"], "0xaccf5677f")
            self.assertEqual(um["page_64k"], "0xaccf50000")
            self.assertEqual(um["offset_in_64k"], "0x677c")
            self.assertEqual(um["hits"], 2)

            rc2, text = run_mem(["plan", lp, "--diag-log", dp], via_cimp=True)
            self.assertEqual(rc2, 0, text)
            self.assertIn("physical_mapped", text)
            self.assertIn("0xaccf5677c..=0xaccf5677f", text)
            self.assertIn("64 KiB page 0xaccf50000, offset 0x677c", text)

    def test_hbm_diag_prefers_64k_over_4k_and_supports_md_selection(self):
        diag_lines = [
            # Same md has a 4 KiB duplicate AND a 64 KiB descriptor -> must prefer 64 KiB.
            "HBM_DIAG map md=0xaaaa logical=0x0 count=0x100000 page=0x1000 first=0x50000000 last=0x14ffff000 breaks=0x0",
            "HBM_DIAG map md=0xaaaa logical=0x0 count=0x10000 page=0x10000 first=0x20000000 last=0x11fff0000 breaks=0x0",
            # A larger 4 KiB-only descriptor (still must NOT beat 64 KiB descriptors).
            "HBM_DIAG map md=0x4444 logical=0x0 count=0x400000 page=0x1000 first=0x90000000 last=0x48ffff000 breaks=0x0",
            # A smaller 64 KiB descriptor (chosen only when --md 0xbbbb is passed).
            "HBM_DIAG map md=0xbbbb logical=0x0 count=0x1000 page=0x10000 first=0x70000000 last=0x7fff0000 breaks=0x0",
        ]
        parsed = bp.parse_hbm_diag_lines(diag_lines)
        self.assertEqual(parsed["default_md"], "0xaaaa")
        self.assertEqual(parsed["descriptors"]["0xaaaa"]["page_bytes"], 0x10000)

        ev = [{"line": 1, "start": 0x12345, "end": 0x12345, "mode": None,
               "iteration": None, "bit_count": 1, "bit_indices": []}]
        m_default = bp.map_logical_to_physical(ev, parsed)
        self.assertTrue(m_default["ok"])
        self.assertEqual(m_default["md"], "0xaaaa")
        self.assertEqual(m_default["unique_mappings"][0]["phys_start"], "0x20012345")

        # Explicit --md (without 0x prefix and uppercase) selects 0xbbbb.
        m_sel = bp.map_logical_to_physical(ev, parsed, md="BBBB")
        self.assertTrue(m_sel["ok"])
        self.assertEqual(m_sel["md"], "0xbbbb")
        self.assertEqual(m_sel["unique_mappings"][0]["phys_start"], "0x70012345")

        # Unknown --md fails cleanly.
        m_bad = bp.map_logical_to_physical(ev, parsed, md="0xdeadbeef")
        self.assertFalse(m_bad["ok"])
        self.assertTrue(any("not found" in e for e in m_bad["errors"]))

    def test_hbm_diag_multi_break_and_cross_break_and_repeatable_diag_log(self):
        # Split across two --diag-log files, with breaks in arbitrary order.
        diag1 = (
            "HBM_DIAG break md=0x1000 logical=0x50000 prev=0x20030000 next=0x40000000\n"
            "HBM_DIAG break md=0x1000 logical=0x20000 prev=0x10020000 next=0x20000000\n"
        )
        diag2 = (
            "HBM_DIAG break md=0x1000 logical=0x80000 prev=0x40030000 next=0x80000000\n"
            "HBM_DIAG map md=0x1000 logical=0x0 count=0x100 page=0x10000 first=0x10000000 last=0x80f70000 breaks=0x3\n"
        )
        with tempfile.TemporaryDirectory() as td:
            d1 = os.path.join(td, "d1.log")
            d2 = os.path.join(td, "d2.log")
            with open(d1, "w") as f:
                f.write(diag1)
            with open(d2, "w") as f:
                f.write(diag2)

            # One address in segment 0, one in segment 3, plus a range straddling the 0x20000 break.
            rc, out = run_mem([
                "plan",
                "--addr", "0x00010123",
                "--addr", "0x00090456",
                "--range", "0x18000..=0x27fff",
                "--diag-log", d1,
                "--diag-log", d2,
                "--json",
            ])
            self.assertEqual(rc, 0, out)
            d = json.loads(out)
            self.assertEqual(d["address_space"], "physical_mapped")
            pm = d["physical_mapping"]
            self.assertTrue(pm["ok"])
            self.assertEqual(pm["segment_count"], 4)
            # Check exact mapped physical addresses across breaks (no hole bridging!).
            pages = [r["start"] for r in d["granularities"]["64k"]["ranges"]]
            # 0x10123 -> 0x10010123 (page 0x10010000), straddle 0x18000..0x1ffff -> 0x10018000..0x1001ffff (page 0x10010000)
            # and 0x20000..0x27fff -> 0x20000000..0x20007fff (page 0x20000000),
            # 0x90456 -> 0x80000000 + (0x90456 - 0x80000) = 0x80010456 (page 0x80010000).
            self.assertEqual(pages, ["0x0010010000", "0x0020000000", "0x0080010000"])
            self.assertEqual(d["granularities"]["64k"]["unique_pages"], 3)

    def test_hbm_diag_out_of_range_and_truncated_breaks_refused(self):
        with tempfile.TemporaryDirectory() as td:
            dp = os.path.join(td, "diag.log")
            with open(dp, "w") as f:
                f.write(GA100_REF_DIAG)

            # Allocation covers [0x0, 0x1000000000). Offset 0x1000000000 is out of range!
            rc, out = run_mem(["plan", "--addr", "0x1000000000", "--diag-log", dp, "--json"])
            self.assertEqual(rc, 1, out)
            d = json.loads(out)
            self.assertEqual(d["address_space"], "mapping_failed")
            self.assertFalse(d["physical_mapping"]["ok"])
            self.assertEqual(d["physical_mapping"]["unmapped_count"], 1)

            # Truncated break log (map declares breaks=0x2, only 1 break line present).
            dp_trunc = os.path.join(td, "trunc.log")
            with open(dp_trunc, "w") as f:
                f.write(
                    "HBM_DIAG break md=0x5555 logical=0xF0000 prev=0x129F0000 next=0x12C00000\n"
                    "HBM_DIAG map md=0x5555 logical=0x0 count=0x100000 page=0x10000 first=0x12900000 breaks=0x2\n"
                )
            rc2, out2 = run_mem(["plan", "--addr", "0x100000", "--diag-log", dp_trunc, "--json"])
            self.assertEqual(rc2, 1, out2)
            d2 = json.loads(out2)
            self.assertFalse(d2["physical_mapping"]["ok"])
            self.assertTrue(any("incomplete" in e for e in d2["physical_mapping"]["errors"]))

            # Contradictory --physical + --diag-log refused.
            rc3, out3 = run_mem(["plan", "--addr", "0x100000", "--physical", "--diag-log", dp])
            self.assertEqual(rc3, 2, out3)
            self.assertIn("cannot combine --physical with --diag-log", out3)

    def test_diag_snippet_subcommand(self):
        rc, out = run_mem(["diag-snippet"], via_cimp=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("memdescFillPages", out)
        self.assertIn("mem_desc.c", out)
        self.assertIn("HBM_DIAG map", out)
        self.assertIn("HBM_DIAG break", out)
        self.assertIn("~/cmp170-rollback/nvidia.ko", out)
        self.assertIn("sha256sum", out)
        self.assertIn("modinfo", out)
        self.assertIn("strings", out)
        self.assertIn("update-initramfs", out)
        self.assertEqual(out.strip(), bp.render_diag_snippet().strip())

    def test_export_fail_closed_refusals(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Refuses unmapped Vulkan buffer offsets (writes NOTHING).
            exp1 = os.path.join(td, "exp-vulkan")
            rc, out = run_mem(["plan", "--addr", "0x3c2d4834c", "--export-dir", exp1, "--bdf", "0000:41:00.0"])
            self.assertEqual(rc, 2, out)
            self.assertIn("export refused", out)
            self.assertIn("Vulkan/CUDA buffer offsets", out)
            self.assertFalse(os.path.exists(exp1))

            # 2. Refuses out-of-range --diag-log offsets (writes NOTHING).
            dp = os.path.join(td, "diag.log")
            with open(dp, "w") as f:
                f.write(GA100_REF_DIAG)
            exp2 = os.path.join(td, "exp-oor")
            rc, out = run_mem([
                "plan", "--addr", "0x1200000000", "--diag-log", dp,
                "--export-dir", exp2, "--bdf", "0000:41:00.0",
            ])
            self.assertEqual(rc, 2, out)
            self.assertIn("export refused", out)
            self.assertFalse(os.path.exists(exp2))

            # 3. Refuses scattered fault even with --physical (writes NOTHING).
            scattered = "\n".join(
                "Iteration #%d Mode NEXT_RE_READ: offset %#x (2 bits toggled)" % (i + 1, 0x04000000 + i * 0x400000)
                for i in range(80)
            )
            exp3 = os.path.join(td, "exp-scattered")
            rc, out = run_mem(
                ["plan", "--physical", "--export-dir", exp3, "--bdf", "0000:41:00.0"],
                stdin_text=scattered,
            )
            self.assertEqual(rc, 2, out)
            self.assertIn("WIDESPREAD_OR_SCATTERED", out)
            self.assertFalse(os.path.exists(exp3))

            # 4. Refuses CLEAN and NO_ADDRESSES_PARSED logs (writes NOTHING).
            exp4 = os.path.join(td, "exp-clean")
            rc, out = run_mem(
                ["plan", "--physical", "--export-dir", exp4, "--bdf", "0000:41:00.0"],
                stdin_text="Standard 5-minute test PASSed!\n",
            )
            self.assertEqual(rc, 2, out)
            self.assertIn("CLEAN", out)
            self.assertFalse(os.path.exists(exp4))

            exp5 = os.path.join(td, "exp-noaddr")
            rc, out = run_mem(
                ["plan", "--physical", "--export-dir", exp5, "--bdf", "0000:41:00.0"],
                stdin_text="ERROR: test FAILED without hex offsets\n",
            )
            self.assertEqual(rc, 2, out)
            self.assertIn("NO_ADDRESSES_PARSED", out)
            self.assertFalse(os.path.exists(exp5))

            # 5. Refuses missing or invalid BDF (writes NOTHING).
            for bad_bdf in ("", "41:00", "0000:41:20.0", "0000:41:00.8", "0000:gg:00.0", "../etc"):
                exp_bdf = os.path.join(td, "exp-bdf-%d" % abs(hash(bad_bdf)))
                args = ["plan", "--addr", "0xaccf50000", "--physical", "--export-dir", exp_bdf]
                if bad_bdf:
                    args += ["--bdf", bad_bdf]
                rc, out = run_mem(args)
                self.assertEqual(rc, 2, (bad_bdf, out))
                self.assertFalse(os.path.exists(exp_bdf), bad_bdf)

            # 6a. Refuses > 256 retired 64 KiB pages unless --allow-large-blacklist is passed (up to 512 max).
            exp_med = os.path.join(td, "exp-med")
            med_range = "0x10000000..=0x112bffff"  # 300 * 64 KiB
            rc, out = run_mem([
                "plan", "--range", med_range, "--physical",
                "--export-dir", exp_med, "--bdf", "0000:41:00.0",
            ])
            self.assertEqual(rc, 2, out)
            self.assertIn("300", out)
            self.assertIn("--allow-large-blacklist", out)
            self.assertFalse(os.path.exists(exp_med))

            # Explicit override allows 257..512 localized pages.
            rc_ok, out_ok = run_mem([
                "plan", "--range", med_range, "--physical",
                "--export-dir", exp_med, "--bdf", "0000:41:00.0", "--allow-large-blacklist",
            ])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(os.path.isfile(os.path.join(exp_med, "retirement-manifest.json")))

            # 6b. Hard-refuses > 512 pages EVEN WITH --allow-large-blacklist (GA100 driver cap).
            exp_over = os.path.join(td, "exp-over512")
            over_range = "0x10000000..=0x1200ffff"  # 513 * 64 KiB
            rc_over, out_over = run_mem([
                "plan", "--range", over_range, "--physical",
                "--export-dir", exp_over, "--bdf", "0000:41:00.0", "--allow-large-blacklist",
            ])
            self.assertEqual(rc_over, 2, out_over)
            self.assertIn("513", out_over)
            self.assertIn("512", out_over)
            self.assertIn("NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES", out_over)
            self.assertFalse(os.path.exists(exp_over))

            # 7. Refuses invalid --gpu-uuid via CLI and accepts valid --gpu-uuid without --bdf.
            exp_bad_uuid = os.path.join(td, "exp-bad-uuid")
            rc_bu, out_bu = run_mem([
                "plan", "--addr", "0xaccf50000", "--physical",
                "--export-dir", exp_bad_uuid, "--gpu-uuid", "GPU-not-a-valid-uuid",
            ])
            self.assertEqual(rc_bu, 2, out_bu)
            self.assertFalse(os.path.exists(exp_bad_uuid))

            exp_good_uuid = os.path.join(td, "exp-good-uuid")
            rc_gu, out_gu = run_mem([
                "plan", "--addr", "0xaccf50000", "--physical",
                "--export-dir", exp_good_uuid, "--gpu-uuid", "GPU-12345678-1234-5678-9abc-def012345678",
            ])
            self.assertEqual(rc_gu, 0, out_gu)
            self.assertIn("GPU-12345678-1234-5678-9abc-def012345678", out_gu)
            self.assertTrue(os.path.isfile(os.path.join(exp_good_uuid, "blacklist-ga100-uuid-123456781234.c")))

    def test_export_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            real_dir = os.path.join(td, "real")
            os.mkdir(real_dir)
            link_dir = os.path.join(td, "link")
            os.symlink(real_dir, link_dir)

            # Symlink export dir (with and without trailing slash) refused.
            rep = bp.run_triage(addrs=["0xaccf5677c"], is_physical=True)
            with self.assertRaises(OSError):
                bp.export_retirement_kit(rep, link_dir, bdf="0000:41:00.0")
            with self.assertRaises(OSError):
                bp.export_retirement_kit(rep, link_dir + os.sep, bdf="0000:41:00.0")
            self.assertEqual(os.listdir(real_dir), [])

            # Pre-placed symlink inside a real directory refused before writing anything.
            victim = os.path.join(td, "victim.txt")
            with open(victim, "w") as f:
                f.write("untouched")
            os.symlink(victim, os.path.join(real_dir, "retirement-manifest.json"))
            with self.assertRaises(OSError):
                bp.export_retirement_kit(rep, real_dir, bdf="0000:41:00.0")
            with open(victim) as f:
                self.assertEqual(f.read(), "untouched")
            self.assertFalse(os.path.exists(os.path.join(real_dir, "blacklist-ga100-0000-41-00-0.c")))

    def test_export_success_end_to_end_modes_and_contents(self):
        with tempfile.TemporaryDirectory() as td:
            lp = os.path.join(td, "memtest.log")
            dp = os.path.join(td, "diag.log")
            exp_dir = os.path.join(td, "kit-slot3")
            with open(lp, "w") as f:
                f.write(GA100_REF_LOG)
            with open(dp, "w") as f:
                f.write(GA100_REF_DIAG)

            # Short BDF 41:00.0 normalizes to 0000:41:00.0.
            rc, out = run_mem([
                "plan", lp, "--diag-log", dp, "--vram-gib", "80",
                "--export-dir", exp_dir, "--bdf", "41:00.0", "--card-label", "slot3-80g", "--json",
            ], via_cimp=True)
            self.assertEqual(rc, 0, out)
            d = json.loads(out)
            self.assertEqual(d["address_space"], "physical_mapped")
            self.assertEqual(d["export"]["bdf"], "0000:41:00.0")

            # Verify 0700 directory mode and 0600 file modes.
            self.assertEqual(stat.S_IMODE(os.lstat(exp_dir).st_mode), 0o700)
            c_path = os.path.join(exp_dir, "blacklist-ga100-0000-41-00-0.c")
            m_path = os.path.join(exp_dir, "retirement-manifest.json")
            doc_path = os.path.join(exp_dir, "INSTALL_AND_ROLLBACK.md")
            for p in (c_path, m_path, doc_path):
                self.assertTrue(os.path.isfile(p), p)
                self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o600, p)

            # Check C snippet contents.
            with open(c_path) as f:
                c_src = f.read()
            self.assertIn("memmgrGetBlackListPages_GA100", c_src)
            self.assertIn("gpuGetDomain(pGpu) == 0x0000U", c_src)
            self.assertIn("gpuGetBus(pGpu)    == 0x41U", c_src)
            self.assertIn("gpuGetDevice(pGpu) == 0x00U", c_src)
            self.assertIn("NV_ERR_BUFFER_TOO_SMALL", c_src)
            self.assertIn("0xaccf50000ULL", c_src)
            self.assertIn("pBlAddrs[i].address", c_src)
            self.assertIn("NV2080_CTRL_FB_OFFLINED_PAGES_SOURCE_DPR_DBE", c_src)
            self.assertIn("*pCount = nBad;", c_src)
            self.assertIn("HBM_BLACKLIST", c_src)
            self.assertIn("slot3-80g", c_src)

            # Check manifest JSON contents.
            with open(m_path) as f:
                man = json.loads(f.read())
            self.assertTrue(man["private_per_card"])
            self.assertEqual(man["bdf"]["canonical"], "0000:41:00.0")
            self.assertEqual(man["card_label"], "slot3-80g")
            self.assertEqual(man["vram_gib"], 80.0)
            self.assertEqual(man["verdict"], "FIXED_SINGLE_BIT")
            self.assertEqual(man["retired_pages_64k"], ["0xaccf50000"])
            self.assertEqual(man["capacity_cost"]["with_small_page_fallback_bytes"], 65536)
            self.assertEqual(man["capacity_cost"]["without_small_page_fallback_2m_mib"], 2.0)
            self.assertIsNotNone(man["logical_to_physical_map"])
            self.assertTrue(any("do not copy" in w.lower() for w in man["warnings"]))
            self.assertTrue(any("80 gb fbp" in w.lower() for w in man["warnings"]))

            # Check checklist markdown contents.
            with open(doc_path) as f:
                doc = f.read()
            self.assertIn("sha256sum", doc)
            self.assertIn("mem_mgr_ga100.c", doc)
            self.assertIn("depmod", doc)
            self.assertIn("update-initramfs", doc)
            self.assertIn("dmesg | grep HBM_BLACKLIST", doc)
            self.assertIn("memtest_vulkan", doc)
            self.assertIn("cmp170-rollback", doc)

    def test_run_triage_and_format_report_lines_api(self):
        with tempfile.TemporaryDirectory() as td:
            lp = os.path.join(td, "memtest.log")
            dp = os.path.join(td, "diag.log")
            with open(lp, "w") as f:
                f.write(GA100_REF_LOG)
            with open(dp, "w") as f:
                f.write(GA100_REF_DIAG)

            rep = bp.run_triage(log_files=[lp], diag_files=[dp], vram_gib=80.0)
            self.assertEqual(rep["address_space"], "physical_mapped")
            self.assertEqual(rep["verdict"], "FIXED_SINGLE_BIT")
            lines = bp.format_report_lines(rep, gran_filter="64k")
            self.assertIsInstance(lines, list)
            text = "\n".join(lines)
            self.assertIn("Physical address mapping (HBM_DIAG):", text)
            self.assertIn("0xaccf50000", text)
            self.assertIn("[64 KiB]", text)
            self.assertNotIn("[2 MiB]", text)


    def test_hbm_diag_reused_md_uses_latest_run_and_nonzero_pci_domain_export(self):
        # Slab-reused md across two runs in one dmesg: latest mapping and breaks win.
        diag_lines = [
            "HBM_DIAG break md=0x9000 logical=0x50000 prev=0x10050000 next=0x20000000",
            "HBM_DIAG map md=0x9000 logical=0x0 count=0x1000 page=0x10000 first=0x10000000 breaks=0x1",
            "HBM_DIAG break md=0x9000 logical=0xF0000 prev=0x300F0000 next=0x40000000",
            "HBM_DIAG map md=0x9000 logical=0x0 count=0x1000 page=0x10000 first=0x30000000 breaks=0x1",
        ]
        rep = bp.run_triage(
            log_lines=["Iteration #1 Mode INITIAL_READ: Errors address range: 0x100123..=0x100126 (1 bit toggled)"],
            diag_lines=diag_lines,
        )
        self.assertEqual(rep["address_space"], "physical_mapped")
        # 0x40000000 + (0x100123 - 0xF0000) = 0x40010123 -> 64 KiB page 0x40010000.
        self.assertEqual(rep["physical_mapping"]["unique_mappings"][0]["phys_start"], "0x40010123")
        self.assertEqual(rep["physical_mapping"]["unique_mappings"][0]["page_64k"], "0x40010000")
        self.assertTrue(any("overlapping allocations" in w for w in rep["warnings"]))

        with tempfile.TemporaryDirectory() as td:
            exp_dir = os.path.join(td, "kit-dom1")
            ex = bp.export_retirement_kit(rep, exp_dir, bdf="0001:c1:02.0")
            self.assertEqual(ex["bdf"], "0001:c1:02.0")
            with open(ex["files"]["c_snippet"]) as f:
                c_src = f.read()
            self.assertIn("gpuGetDomain(pGpu) == 0x0001U", c_src)
            self.assertIn("gpuGetBus(pGpu)    == 0xc1U", c_src)
            self.assertIn("gpuGetDevice(pGpu) == 0x02U", c_src)
            self.assertIn("0x40010000ULL", c_src)

    def test_export_refuses_existing_dir_without_chmod_or_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            rep = bp.run_triage(addrs=["0xaccf5677c"], is_physical=True, vram_gib=80.0)

            # Existing directory with mode 0o755 and sentinel files must be refused without touching mode or contents.
            existing = os.path.join(td, "existing-dir")
            os.mkdir(existing, 0o755)
            os.chmod(existing, 0o755)
            sentinel = os.path.join(existing, "sentinel.txt")
            old_man = os.path.join(existing, "retirement-manifest.json")
            with open(sentinel, "w") as f:
                f.write("keep-me")
            with open(old_man, "w") as f:
                f.write("earlier-kit")

            with self.assertRaises(FileExistsError):
                bp.export_retirement_kit(rep, existing, bdf="0000:41:00.0")
            self.assertEqual(stat.S_IMODE(os.lstat(existing).st_mode), 0o755)
            with open(sentinel) as f:
                self.assertEqual(f.read(), "keep-me")
            with open(old_man) as f:
                self.assertEqual(f.read(), "earlier-kit")
            self.assertFalse(os.path.exists(os.path.join(existing, "blacklist-ga100-0000-41-00-0.c")))

            # CLI refusal on existing dir also exits non-zero (rc 2) without changing mode.
            rc, out = run_mem([
                "plan", "--physical", "--addr", "0xaccf5677c", "--vram-gib", "80",
                "--export-dir", existing, "--bdf", "0000:41:00.0",
            ])
            self.assertEqual(rc, 2, out)
            self.assertIn("export refused", out)
            self.assertEqual(stat.S_IMODE(os.lstat(existing).st_mode), 0o755)

            # Brand-new directory succeeds with mode 0700 and 0600 files; a second export into it is refused.
            fresh = os.path.join(td, "fresh-kit")
            ex = bp.export_retirement_kit(rep, fresh, bdf="0000:41:00.0")
            self.assertEqual(stat.S_IMODE(os.lstat(fresh).st_mode), 0o700)
            for p in ex["files"].values():
                self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o600, p)
            with open(ex["files"]["manifest"]) as f:
                first_manifest = f.read()

            with self.assertRaises(FileExistsError):
                bp.export_retirement_kit(rep, fresh, bdf="0000:41:00.0")
            with open(ex["files"]["manifest"]) as f:
                self.assertEqual(f.read(), first_manifest)

    def test_physical_out_of_vram_bounds_verdict_and_export_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            # 0x2000000000 (128 GiB) exceeds 64 GiB VRAM -> OUT_OF_VRAM_BOUNDS and no misleading top-1536 MiB warning.
            rc, out = run_mem(["plan", "--physical", "--addr", "0x2000000000", "--vram-gib", "64", "--json"])
            self.assertEqual(rc, 0, out)
            d = json.loads(out)
            self.assertEqual(d["verdict"], "OUT_OF_VRAM_BOUNDS")
            self.assertTrue(any("0x2000000000" in w and "64" in w for w in d["warnings"]), d["warnings"])
            self.assertFalse(any("top 1536 MiB" in w for w in d["warnings"]), d["warnings"])

            # Requesting --export-dir refuses OUT_OF_VRAM_BOUNDS with non-zero rc and creates nothing.
            exp_oob = os.path.join(td, "exp-oob")
            rc_exp, out_exp = run_mem([
                "plan", "--physical", "--addr", "0x2000000000", "--vram-gib", "64",
                "--export-dir", exp_oob, "--bdf", "0000:41:00.0",
            ])
            self.assertNotEqual(rc_exp, 0, out_exp)
            self.assertEqual(rc_exp, 2, out_exp)
            self.assertIn("OUT_OF_VRAM_BOUNDS", out_exp)
            self.assertIn("export refused", out_exp)
            self.assertFalse(os.path.exists(exp_oob))

            # Exact 64 GiB boundary (0x1000000000) is out of bounds for 64 GiB, but in bounds for 80 GiB.
            rep64 = bp.run_triage(addrs=["0x1000000000"], is_physical=True, vram_gib=64.0)
            self.assertEqual(rep64["verdict"], "OUT_OF_VRAM_BOUNDS")
            with self.assertRaises(ValueError):
                bp.export_retirement_kit(rep64, os.path.join(td, "exp-64-edge"), bdf="0000:41:00.0")
            rep80 = bp.run_triage(addrs=["0x1000000000"], is_physical=True, vram_gib=80.0)
            self.assertEqual(rep80["verdict"], "FIXED_SINGLE_BIT")

            # Mapped physical page via HBM_DIAG exceeding vram_gib also reports OUT_OF_VRAM_BOUNDS and refuses export.
            diag_oob = [
                "HBM_DIAG map md=0x8888 logical=0x0 count=0x100 page=0x10000 first=0x1000000000 breaks=0x0",
            ]
            rep_mapped = bp.run_triage(
                log_lines=["Iteration #1 Mode INITIAL_READ: Errors address range: 0x1234..=0x1237 (1 bit toggled)"],
                diag_lines=diag_oob,
                vram_gib=64.0,
            )
            self.assertEqual(rep_mapped["address_space"], "physical_mapped")
            self.assertEqual(rep_mapped["verdict"], "OUT_OF_VRAM_BOUNDS")
            self.assertFalse(any("top 1536 MiB" in w for w in rep_mapped["warnings"]))
            with self.assertRaises(ValueError):
                bp.export_retirement_kit(rep_mapped, os.path.join(td, "exp-mapped-oob"), bdf="0000:41:00.0")

    def test_parse_u64_and_parse_range_hex_only(self):
        # Bare memtest hex parses as base 16 (never base 10), optional 0x/0X accepted.
        self.assertEqual(bp.parse_u64("40010000"), 0x40010000)
        self.assertEqual(bp.parse_u64("0x40010000"), 0x40010000)
        self.assertEqual(bp.parse_u64("0X40010000"), 0x40010000)
        self.assertEqual(bp.parse_u64("  0xffffffffffffffff  "), 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(bp.parse_u64("0"), 0)

        for bad in (
            "0x1_0000_0000_0000_0000",
            "0x10000000000000000",
            "10000000000000000",
            "0x4001_0000",
            "xyz",
            "-1",
            "-0x1",
            "",
            "   ",
            "0x",
            "0o777",
            "+0x10",
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                bp.parse_u64(bad)

        # CLI --addr with bare hex parses as hex (0x40010000 == 1073807360, not decimal 40010000).
        rc, out = run_mem(["plan", "--physical", "--addr", "40010000", "--json"])
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["granularities"]["64k"]["ranges"][0]["start"], "0x0040010000")

        # parse_range_arg accepts optional 0x hex consistently and rejects >64-bit or invalid inputs.
        self.assertEqual(bp.parse_range_arg("40010000..=40020000"), (0x40010000, 0x40020000))
        self.assertEqual(bp.parse_range_arg("0x40010000..=0x40020000"), (0x40010000, 0x40020000))
        self.assertEqual(bp.parse_range_arg("0X10000..20000"), (0x10000, 0x20000))
        self.assertEqual(bp.parse_range_arg("10000-20000"), (0x10000, 0x20000))
        for bad_rng in (
            "0x20000..0x10000",
            "xyz..0x10000",
            "0x10000000000000000..0x10000000000000001",
            "-1..0x10",
            "0x10000",
        ):
            with self.assertRaises(argparse.ArgumentTypeError, msg=repr(bad_rng)):
                bp.parse_range_arg(bad_rng)

    def test_vram_gib_validation_cli_and_api(self):
        for bad_cli in ("inf", "-inf", "nan", "1e30", "0", "-8", "1025"):
            rc, out = run_mem(["plan", "--physical", "--addr", "0x100000", "--vram-gib", bad_cli])
            self.assertEqual(rc, 2, (bad_cli, out))

        parsed = bp.parse_log_lines([])
        for bad_val in (float("inf"), float("-inf"), float("nan"), 0, 0.0, -1, -8.0, 1e30, 1024.1, True, "nan"):
            with self.assertRaises(ValueError, msg=repr(bad_val)):
                bp.analyze(parsed, vram_gib=bad_val)
            with self.assertRaises(ValueError, msg=repr(bad_val)):
                bp.run_triage(addrs=["0x100000"], is_physical=True, vram_gib=bad_val)

        # Upper boundary 1024 GiB is accepted.
        rep_ok = bp.run_triage(addrs=["0x100000"], is_physical=True, vram_gib=1024.0)
        self.assertEqual(rep_ok["vram_gib"], 1024.0)
        self.assertEqual(rep_ok["verdict"], "FIXED_SINGLE_BIT")

    def test_export_gate5_fails_closed_on_missing_or_invalid_vram_gib(self):
        base = bp.run_triage(addrs=["0xaccf5677c"], is_physical=True, vram_gib=80.0)
        with tempfile.TemporaryDirectory() as td:
            cases = [
                ("deleted", lambda r: r.pop("vram_gib", None)),
                ("none", lambda r: r.__setitem__("vram_gib", None)),
                ("inf", lambda r: r.__setitem__("vram_gib", float("inf"))),
                ("ninf", lambda r: r.__setitem__("vram_gib", float("-inf"))),
                ("nan", lambda r: r.__setitem__("vram_gib", float("nan"))),
                ("zero", lambda r: r.__setitem__("vram_gib", 0)),
                ("neg", lambda r: r.__setitem__("vram_gib", -1.0)),
                ("str", lambda r: r.__setitem__("vram_gib", "80")),
                ("bool", lambda r: r.__setitem__("vram_gib", True)),
                ("huge", lambda r: r.__setitem__("vram_gib", 1e30)),
            ]
            for name, mutate in cases:
                rep = copy.deepcopy(base)
                mutate(rep)
                out_dir = os.path.join(td, "kit-%s" % name)
                with self.assertRaises(ValueError, msg=name):
                    bp.export_retirement_kit(rep, out_dir, bdf="0000:41:00.0")
                self.assertFalse(os.path.exists(out_dir), name)

    def test_write_private_file_o_excl_collision_and_large_blacklist_gate_direct(self):
        with tempfile.TemporaryDirectory() as td:
            # Direct O_EXCL collision check: pre-existing file raises FileExistsError without overwriting.
            target_name = "retirement-manifest.json"
            target_path = os.path.join(td, target_name)
            with open(target_path, "w") as f:
                f.write("existing-sentinel")
            dir_fd = os.open(td, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                with self.assertRaises(FileExistsError):
                    bp._write_private_file(dir_fd, target_name, "new-content")
            finally:
                os.close(dir_fd)
            with open(target_path) as f:
                self.assertEqual(f.read(), "existing-sentinel")

            # Soft cap (> 256 retired pages) requires allow_large_blacklist=True up to the 512-page GA100 driver cap.
            rep_med = bp.run_triage(
                ranges=[(0x10000000, 0x112BFFFF)],  # 300 x 64 KiB pages
                is_physical=True,
                vram_gib=64.0,
            )
            self.assertEqual(rep_med["verdict"], "FIXED_CLUSTERED")
            self.assertEqual(rep_med["granularities"]["64k"]["unique_pages"], 300)
            out_refused = os.path.join(td, "kit-med-refused")
            with self.assertRaises(ValueError):
                bp.export_retirement_kit(rep_med, out_refused, bdf="0000:41:00.0")
            self.assertFalse(os.path.exists(out_refused))

            out_allowed = os.path.join(td, "kit-med-allowed")
            ex = bp.export_retirement_kit(
                rep_med, out_allowed, bdf="0000:41:00.0", allow_large_blacklist=True
            )
            self.assertEqual(ex["retired_page_count_64k"], 300)
            self.assertTrue(os.path.isfile(ex["files"]["manifest"]))

            # Hard non-overridable GA100 driver cap (> 512 pages) MUST fail even with allow_large_blacklist=True.
            for n_pages, end_addr in ((513, 0x1200FFFF), (1025, 0x1400FFFF)):
                rep_over = bp.run_triage(
                    ranges=[(0x10000000, end_addr)],
                    is_physical=True,
                    vram_gib=64.0,
                )
                self.assertEqual(rep_over["granularities"]["64k"]["unique_pages"], n_pages)
                out_over = os.path.join(td, f"kit-over-{n_pages}")
                with self.assertRaises(ValueError) as ctx:
                    bp.export_retirement_kit(
                        rep_over, out_over, bdf="0000:41:00.0", allow_large_blacklist=True
                    )
                self.assertIn("512", str(ctx.exception))
                self.assertFalse(os.path.exists(out_over))

    def test_export_verifies_dir_identity_before_fchmod(self):
        rep = bp.run_triage(addrs=["0xaccf5677c"], is_physical=True, vram_gib=80.0)
        with tempfile.TemporaryDirectory() as td:
            exp_dir = os.path.join(td, "kit-swap")
            real_lstat = os.lstat

            def fake_lstat(path, *args, **kwargs):
                st = real_lstat(path, *args, **kwargs)
                if os.path.abspath(path) == os.path.abspath(exp_dir):
                    # Simulate directory inode swap between mkdir/open and fchmod.
                    return os.stat_result((
                        st.st_mode,
                        st.st_ino + 1,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    ))
                return st

            with mock.patch("os.lstat", side_effect=fake_lstat), mock.patch("os.fchmod") as m_fchmod:
                with self.assertRaises(OSError):
                    bp.export_retirement_kit(rep, exp_dir, bdf="0000:41:00.0")
                m_fchmod.assert_not_called()

            # Simulate directory owner UID mismatch on fstat before fchmod.
            exp_uid = os.path.join(td, "kit-uid")
            real_fstat = os.fstat

            def fake_fstat(fd):
                st = real_fstat(fd)
                return os.stat_result((
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid + 1,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                ))

            with mock.patch("os.fstat", side_effect=fake_fstat), mock.patch("os.fchmod") as m_fchmod:
                with self.assertRaises(OSError):
                    bp.export_retirement_kit(rep, exp_uid, bdf="0000:41:00.0")
                m_fchmod.assert_not_called()

    def test_export_cleans_up_partial_kit_and_dir_on_write_oserror(self):
        rep = bp.run_triage(addrs=["0xaccf5677c"], is_physical=True, vram_gib=80.0)
        with tempfile.TemporaryDirectory() as td:
            # Case 1: OSError raised when starting the second file (first file already written).
            exp1 = os.path.join(td, "kit-ioerr-file2")
            real_write_priv = bp._write_private_file
            calls = {"n": 0}

            def fail_on_second(dir_fd, filename, content):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise OSError("simulated ENOSPC on file 2")
                return real_write_priv(dir_fd, filename, content)

            with mock.patch.object(bp, "_write_private_file", side_effect=fail_on_second):
                with self.assertRaises(OSError):
                    bp.export_retirement_kit(rep, exp1, bdf="0000:41:00.0")
            self.assertFalse(os.path.exists(exp1), "partial export dir must be removed on OSError")

            # Case 2: OSError raised inside os.write while writing file 2 (file 2 already created via O_CREAT).
            exp2 = os.path.join(td, "kit-ioerr-midwrite")
            real_os_write = os.write
            wcalls = {"n": 0}

            def fail_mid_second_write(fd, data):
                wcalls["n"] += 1
                if wcalls["n"] == 2:
                    raise OSError("simulated ENOSPC mid-write")
                return real_os_write(fd, data)

            with mock.patch("os.write", side_effect=fail_mid_second_write):
                with self.assertRaises(OSError):
                    bp.export_retirement_kit(rep, exp2, bdf="0000:41:00.0")
            self.assertFalse(os.path.exists(exp2), "partial export dir and mid-write file must be removed")

    def test_export_cleans_up_partial_kit_and_dir_on_keyboard_interrupt(self):
        rep = bp.run_triage(addrs=["0xaccf5677c"], is_physical=True, vram_gib=80.0)
        with tempfile.TemporaryDirectory() as td:
            # Case 1: KeyboardInterrupt raised before starting file 2 (file 1 already written).
            exp1 = os.path.join(td, "kit-kbint-file2")
            real_write_priv = bp._write_private_file
            calls = {"n": 0, "saw_file1": False}

            def interrupt_on_second(dir_fd, filename, content):
                calls["n"] += 1
                if calls["n"] == 2:
                    calls["saw_file1"] = len(os.listdir(exp1)) == 1
                    raise KeyboardInterrupt("simulated Ctrl-C before file 2")
                return real_write_priv(dir_fd, filename, content)

            with mock.patch.object(bp, "_write_private_file", side_effect=interrupt_on_second):
                with self.assertRaises(KeyboardInterrupt):
                    bp.export_retirement_kit(rep, exp1, bdf="0000:41:00.0")
            self.assertTrue(calls["saw_file1"], "file 1 must exist before KeyboardInterrupt triggers cleanup")
            self.assertFalse(os.path.exists(exp1), "partial files and export dir must be removed on KeyboardInterrupt")

            # Case 2: KeyboardInterrupt raised inside os.write mid-write of file 2 (both files exist on disk).
            exp2 = os.path.join(td, "kit-kbint-midwrite")
            real_os_write = os.write
            wcalls = {"n": 0, "saw_two_files": False}

            def interrupt_mid_second_write(fd, data):
                wcalls["n"] += 1
                if wcalls["n"] == 2:
                    wcalls["saw_two_files"] = len(os.listdir(exp2)) == 2
                    raise KeyboardInterrupt("simulated Ctrl-C mid-write")
                return real_os_write(fd, data)

            with mock.patch("os.write", side_effect=interrupt_mid_second_write):
                with self.assertRaises(KeyboardInterrupt):
                    bp.export_retirement_kit(rep, exp2, bdf="0000:41:00.0")
            self.assertTrue(wcalls["saw_two_files"], "file 1 and O_CREAT file 2 must exist at mid-write interrupt")
            self.assertFalse(os.path.exists(exp2), "partial files and export dir must be removed on mid-write KeyboardInterrupt")



class TestRealMemtestVulkanFormat(unittest.TestCase):
    """Regression coverage for real memtest_vulkan v0.5.0 output with values range and bit-level stats tables."""

    SAMPLE_SINGLE_BIT = """\
Standard 5-minute test of 1: Bus=0x01:00 DevId=0x20C2   64GB NVIDIA CMP 170HX
Error found. Mode INITIAL_READ, total errors 0x1 out of 0x3A000000 (0.00000010%)
Errors address range: 0x3C1A8834C..=0x3C1A8834F  iteration:78
values range: 0x03529CBE..=0x03529CBE   FFFFFFFF-like count:0    bit-level stats table:
         0x0 0x1  0x2 0x3| 0x4 0x5  0x6 0x7| 0x8 0x9  0xA 0xB| 0xC 0xD  0xE 0xF
SinglIdx                 |                 |                 |
   0x1?                  |                 |                 |                1
TogglCnt       1         |                 |                 |
1sInValu                 |                 |                 |                1

Error found. Mode INITIAL_READ, total errors 0x1 out of 0x3A000000 (0.00000010%)
Errors address range: 0x3C1A8834C..=0x3C1A8834F  iteration:124
values range: 0x0F040AA8..=0x0F040AA8   FFFFFFFF-like count:0    bit-level stats table:
         0x0 0x1  0x2 0x3| 0x4 0x5  0x6 0x7| 0x8 0x9  0xA 0xB| 0xC 0xD  0xE 0xF
SinglIdx                 |                 |                 |
   0x1?                  |                 |                 |                1
TogglCnt       1         |                 |                 |
1sInValu                 |                 |            1    |
"""

    SAMPLE_HBM_DIAG = """\
[  301.081668] NVRM: GPU0 memdescFillPages: HBM_DIAG break md=0xffffcfc520001008 logical=0x1a0000 prev=0x13a00000 next=0x13c00000
[  301.081908] NVRM: GPU0 memdescFillPages: HBM_DIAG map md=0xffffcfc520001008 logical=0x0 count=0xfbf65 page=0x10000 first=0x13860000 last=0xfd30a0000 breaks=0x1
"""

    def test_values_range_not_misparsed_as_addresses_and_single_bit_detected(self):
        parsed = bp.parse_log_lines(self.SAMPLE_SINGLE_BIT.splitlines())
        self.assertEqual(len(parsed["events"]), 2, "values range lines must never become address events")
        self.assertEqual(parsed["iterations"], [78, 124])
        for ev in parsed["events"]:
            self.assertEqual(ev["start"], 0x3C1A8834C)
            self.assertEqual(ev["end"], 0x3C1A8834F)
            self.assertEqual(ev["bit_count"], 1)
            self.assertEqual(ev["bit_indices"], [31])

        diag = bp.parse_hbm_diag_lines(self.SAMPLE_HBM_DIAG.splitlines())
        mapped = bp.map_logical_to_physical(parsed["events"], diag)
        rep = bp.analyze(parsed, vram_gib=64.0, physical_mapping=mapped)
        self.assertEqual(rep["verdict"], "FIXED_SINGLE_BIT")
        self.assertEqual(rep["bit_profile"]["single_bit_events"], 2)
        self.assertEqual(rep["bit_profile"]["multi_bit_events"], 0)
        self.assertEqual(rep["granularities"]["64k"]["unique_pages"], 1)
        self.assertEqual(rep["granularities"]["64k"]["ranges"][0]["start"], "0x03d54e0000")

    def test_stats_table_multi_bit_toggle_detected(self):
        sample_multi = """\
Error found. Mode INITIAL_READ, total errors 0x1 out of 0x3A000000 (0.00000010%)
Errors address range: 0x3C1A8834C..=0x3C1A8834F  iteration:99
values range: 0xDEADBEEF..=0xDEADBEEF   FFFFFFFF-like count:0    bit-level stats table:
         0x0 0x1  0x2 0x3| 0x4 0x5  0x6 0x7| 0x8 0x9  0xA 0xB| 0xC 0xD  0xE 0xF
SinglIdx                 |                 |                 |
TogglCnt            1    |                 |                 |
1sInValu                 |                 |                 |                1
"""
        parsed = bp.parse_log_lines(sample_multi.splitlines())
        self.assertEqual(len(parsed["events"]), 1)
        self.assertEqual(parsed["events"][0]["bit_count"], 2)

    def test_gpu_uuid_export_matches_silicon_identity_and_512_boundary(self):
        rep = bp.run_triage(
            addrs=["0x3d54e834c"],
            is_physical=True,
            vram_gib=64.0,
        )
        with tempfile.TemporaryDirectory() as td:
            # Invalid UUIDs rejected
            for bad in ("", "not-a-uuid", "GPU-00000000-0000-0000-0000-000000000000", "GPU-zzzzzzzz-1111-2222-3333-444444444444"):
                with self.assertRaises(ValueError):
                    bp.parse_gpu_uuid(bad)

            # UUID-only export (no BDF required!) follows card across slots/hosts
            out_uuid = os.path.join(td, "kit-uuid")
            ex = bp.export_retirement_kit(
                rep, out_uuid, gpu_uuid="GPU-12345678-1234-5678-9abc-def012345678", card_label="test-card"
            )
            self.assertEqual(ex["match_mode"], "gpu_uuid")
            self.assertEqual(ex["gpu_uuid"], "GPU-12345678-1234-5678-9abc-def012345678")
            self.assertIsNone(ex["bdf"])
            c_src = open(ex["files"]["c_snippet"], encoding="utf-8").read()
            self.assertIn("s_hbmTargetUuid[16]", c_src)
            self.assertIn("0x12U, 0x34U, 0x56U, 0x78U, 0x12U, 0x34U, 0x56U, 0x78U", c_src)
            self.assertIn("gpuGetGidInfo", c_src)
            self.assertIn("portMemCmp(pGpu->gpuUuid.uuid, s_hbmTargetUuid", c_src)
            self.assertIn("NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES", c_src)
            self.assertNotIn("gpuGetBus(pGpu)    ==", c_src)

            # Exact 512-page boundary succeeds with allow_large_blacklist=True, 513 fails
            rep_512 = bp.run_triage(ranges=[(0x10000000, 0x11FFFFFF)], is_physical=True, vram_gib=64.0)
            self.assertEqual(rep_512["granularities"]["64k"]["unique_pages"], 512)
            ex_512 = bp.export_retirement_kit(
                rep_512, os.path.join(td, "kit-512"),
                gpu_uuid="GPU-12345678-1234-5678-9abc-def012345678",
                allow_large_blacklist=True,
            )
            self.assertEqual(ex_512["retired_page_count_64k"], 512)



class TestAstraMemReportingAndCardBoundCompare(unittest.TestCase):
    def test_clean_requires_pass_evidence_and_handles_zero_errors_and_max_iteration(self):
        # 1. Empty log -> INSUFFICIENT_EVIDENCE (never CLEAN)
        rc, out = run_mem(["--json"], stdin_text="")
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertFalse(d["pass_evidence"])
        self.assertFalse(d["saw_fail"])

        # 2. Startup-only log -> INSUFFICIENT_EVIDENCE
        rc, out = run_mem(["--json"], stdin_text="memtest_vulkan: testing 63000 MB\n")
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "INSUFFICIENT_EVIDENCE")

        # 3. Partial iterations without completed pass banner -> INSUFFICIENT_EVIDENCE with max_iteration parsed
        rc, out = run_mem(
            ["--json"],
            stdin_text="     8 iteration. Passed  1.0098 seconds\n    38 iteration. Passed  5.0402 seconds\n",
        )
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(d["max_iteration"], 38)
        self.assertEqual(d["iterations_seen"], 2)

        # 4. Standard 5-minute pass with post-banner endless iteration line -> CLEAN + max_iteration=2328
        log_pass5 = (
            "   1914 iteration. Passed 30.1257 seconds  written:12006.0GB\n"
            "Standard 5-minute test PASSed! Just press Ctrl+C unless you plan long test run.\n"
            "   2328 iteration. Passed 30.0085 seconds  written:12006.0GB\n"
        )
        rc, out = run_mem(["--json"], stdin_text=log_pass5)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "CLEAN")
        self.assertTrue(d["pass_evidence"])
        self.assertFalse(d["saw_fail"])
        self.assertEqual(d["max_iteration"], 2328)

        # 5. Alternate success phrase "passed with 0 errors" -> CLEAN (not NO_ADDRESSES_PARSED!)
        rc, out = run_mem(["--json"], stdin_text="cuda_memtest: passed with 0 errors\n")
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "CLEAN")
        self.assertTrue(d["pass_evidence"])
        self.assertFalse(d["saw_fail"])

        # 6. Genuine failures anywhere in the run still fail even if a pass phrase appears
        for bad_log in (
            "cuda_memtest: passed with 0 errors\nERROR: CUDA illegal memory access\n",
            "Test passed with 0 errors, FAILED checksum\n",
            "Standard 5-minute test PASSed!\nFound 10 errors in extended run\n",
        ):
            rc, out = run_mem(["--json"], stdin_text=bad_log)
            self.assertEqual(rc, 0, out)
            d = json.loads(out)
            self.assertEqual(d["verdict"], "NO_ADDRESSES_PARSED", bad_log)
            self.assertTrue(d["saw_fail"], bad_log)

        # 7. Export gate refuses INSUFFICIENT_EVIDENCE and writes nothing
        with tempfile.TemporaryDirectory() as td:
            exp = os.path.join(td, "exp-insuff")
            rc, out = run_mem(
                ["plan", "--physical", "--export-dir", exp, "--bdf", "0000:41:00.0"],
                stdin_text="memtest_vulkan: testing 63000 MB\n",
            )
            self.assertEqual(rc, 2, out)
            self.assertIn("INSUFFICIENT_EVIDENCE", out)
            self.assertFalse(os.path.exists(exp))

    def test_card_bound_before_after_compare_and_distinct_retire_vs_remapper(self):
        die_a = "cf84bd5b3c8fc2d8"
        die_b = "1122334455667788"
        base_log = (
            "memtest_vulkan: testing 63000 MB\n"
            "NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  615.71.09\n"
            "ecc.mode.current: [N/A]\n"
            "remapped_rows.correctable: 0\n"
            "remapped_rows.uncorrectable: 0\n"
            "remapped_rows.pending: No\n"
            "remapped_rows.failure: No\n"
            "78 iteration. Errors detected\n"
            "Errors address range: 0x3C1A8834C..=0x3C1A8834F\n"
            "644 iteration. Errors detected\n"
            "Errors address range: 0x3C1A8834C..=0x3C1A8834F\n"
        )
        after_log = (
            "NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  615.71.09\n"
            "NVRM: GPU0 memmgrGetBlackListPages_GA100: HBM_BLACKLIST 0000:01:00.0 retired 1 64 KiB page(s) (first=0x3d54e0000 last=0x3d54e0000)\n"
            "ecc.mode.current: [N/A]\n"
            "remapped_rows.correctable: 0\n"
            "remapped_rows.uncorrectable: 0\n"
            "remapped_rows.pending: No\n"
            "remapped_rows.failure: No\n"
            "Standard 5-minute test PASSed!\n"
            "   2328 iteration. Passed 30.0085 seconds\n"
        )
        with tempfile.TemporaryDirectory() as td:
            rb_a = os.path.join(td, "cardA_before.json")
            ra_a = os.path.join(td, "cardA_after.json")
            rb_b = os.path.join(td, "cardB_before.json")
            rb_noid = os.path.join(td, "noid_before.json")

            rc, out = run_mem(
                ["plan", "--die-id", die_a, "--driver-retired-pages", "0", "--save-receipt", rb_a, "--json"],
                stdin_text=base_log,
            )
            self.assertEqual(rc, 0, out)
            self.assertEqual(os.stat(rb_a).st_mode & 0o777, 0o600)

            rc, out = run_mem(
                ["plan", "--die-id", die_a, "--save-receipt", ra_a, "--json"],
                stdin_text=after_log,
            )
            self.assertEqual(rc, 0, out)
            a_obj = json.loads(out)
            self.assertEqual(a_obj["verdict"], "CLEAN")
            self.assertEqual(a_obj["max_iteration"], 2328)
            self.assertEqual(a_obj["runtime_context"]["driver_build"], "615.71.09")
            self.assertEqual(a_obj["runtime_context"]["ecc_mode"], "N/A")
            self.assertEqual(a_obj["runtime_context"]["driver_retired_pages_64k"], 1)
            self.assertEqual(a_obj["runtime_context"]["hw_remapped_rows"]["correctable"], 0)
            self.assertEqual(a_obj["runtime_context"]["hw_remapped_rows"]["uncorrectable"], 0)

            # Same-card comparison succeeds with distinct driver-retirement vs HW-remapper fields
            rc, out = run_mem(["compare", rb_a, ra_a, "--json"])
            self.assertEqual(rc, 0, out)
            cmp_d = json.loads(out)
            self.assertEqual(cmp_d["identity_status"], "MATCHED")
            self.assertEqual(cmp_d["matched_by"], ["die_id_sha256"])
            self.assertEqual(cmp_d["before"]["errors"], 2)
            self.assertEqual(cmp_d["after"]["errors"], 0)
            self.assertEqual(cmp_d["before"]["last_iteration"], 644)
            self.assertEqual(cmp_d["after"]["last_iteration"], 2328)
            self.assertEqual(cmp_d["before"]["driver_retired_pages_64k"], 0)
            self.assertEqual(cmp_d["after"]["driver_retired_pages_64k"], 1)
            self.assertEqual(cmp_d["after"]["hw_remapped_rows"]["correctable"], 0)
            self.assertEqual(cmp_d["delta"]["errors"], -2)
            self.assertEqual(cmp_d["delta"]["driver_retired_pages_64k"], 1)

            # Cross-card pairing MUST be refused
            rc, out = run_mem(["plan", "--die-id", die_b, "--save-receipt", rb_b, "--json"], stdin_text=base_log)
            self.assertEqual(rc, 0, out)
            rc, out = run_mem(["compare", rb_b, ra_a])
            self.assertEqual(rc, 2, out)
            self.assertIn("card identity mismatch", out)

            # Unidentified receipt paired against identified receipt MUST be refused
            rc, out = run_mem(["plan", "--save-receipt", rb_noid, "--json"], stdin_text=base_log)
            self.assertEqual(rc, 0, out)
            rc, out = run_mem(["compare", rb_noid, ra_a])
            self.assertEqual(rc, 2, out)
            self.assertIn("incomplete card identity", out)

            # Both unidentified refused unless --allow-unidentified
            rc, out = run_mem(["compare", rb_noid, rb_noid])
            self.assertEqual(rc, 2, out)
            rc, out = run_mem(["compare", rb_noid, rb_noid, "--allow-unidentified", "--json"])
            self.assertEqual(rc, 0, out)
            self.assertEqual(json.loads(out)["identity_status"], "UNBOUND")

    def test_tui_neutral_insufficient_evidence_and_card_bound_receipt_isolation(self):
        from pathlib import Path
        cimp_dir = str(Path(__file__).resolve().parents[1] / "tools" / "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        die_a = "aaaa1111bbbb2222"
        die_b = "cccc3333dddd4444"
        st = cimp_ui.UIState.__new__(cimp_ui.UIState)
        st.hbm_log_files = []
        st.hbm_diag_files = []
        st.hbm_addrs = []
        st.hbm_vram_gib = 64.0
        st._hbm_vram_manual = False
        st._hbm_vram_source = "test"
        st.hbm_is_physical = False
        st.hbm_report = None
        st.hbm_report_from_receipt = False
        st.hbm_report_lines = []
        st.hbm_baseline_report = None
        st.hbm_baseline_path = ""
        st.hbm_comparison = None
        st.hbm_comparison_error = ""
        st.hbm_error = ""
        st.hbm_export_info = None
        st.hbm_show_snippet = False
        st.hbm_scroll = 0
        st.card_cfg = {"bdf": "0000:01:00.0"}
        st.card_label = "cardB"
        st.status_msg = ""
        st.log = lambda msg: setattr(st, "status_msg", msg)
        # Currently selected snapshot in TUI is card B!
        st._warm_start_die_id_sha256 = lambda: die_b

        with tempfile.TemporaryDirectory() as td:
            # 1. Incomplete log gives neutral (cyan) INSUFFICIENT_EVIDENCE, never green
            inc_log = os.path.join(td, "startup.log")
            Path(inc_log).write_text("memtest_vulkan: testing 63000 MB\n", encoding="utf-8")
            self.assertTrue(st.hbm_load_log(inc_log))
            self.assertEqual(st.hbm_report["verdict"], "INSUFFICIENT_EVIDENCE")
            txt, color = cimp_ui._hbm_next_step_text(st)
            self.assertIn("INSUFFICIENT EVIDENCE", txt)
            self.assertEqual(color, "cyan")

            # 2. Opening Card A saved receipt while Card B is selected preserves Card A identity
            #    and refuses Card B baseline while allowing Card A baseline!
            ra_before = bp.run_triage(
                log_lines=["78 iteration. Errors detected", "Errors address range: 0x3C1A8834C..=0x3C1A8834F"],
                die_id_sha256=die_a, ecc_mode="OFF", driver_build="615.71.09", driver_retired_pages_64k=0,
            )
            ra_after = bp.run_triage(
                log_lines=["Standard 5-minute test PASSed!", "   2328 iteration. Passed 30.0s"],
                die_id_sha256=die_a, ecc_mode="OFF", driver_build="615.71.09", driver_retired_pages_64k=1,
            )
            rb_before = bp.run_triage(
                log_lines=["12 iteration. Errors detected", "Errors address range: 0x100000..=0x100003"],
                die_id_sha256=die_b, ecc_mode="OFF", driver_build="615.71.09", driver_retired_pages_64k=0,
            )
            p_a_before = bp.save_receipt(ra_before, os.path.join(td, "a_before.json"))
            p_a_after = bp.save_receipt(ra_after, os.path.join(td, "a_after.json"))
            p_b_before = bp.save_receipt(rb_before, os.path.join(td, "b_before.json"))

            self.assertTrue(st.hbm_open_receipt(p_a_after))
            self.assertEqual(st.hbm_report["card_identity"]["die_id_sha256"], die_a)
            # Refuses Card B baseline even though Card B is the selected TUI card!
            self.assertFalse(st.hbm_load_baseline(p_b_before))
            self.assertIsNone(st.hbm_comparison)
            self.assertIn("card identity mismatch", st.hbm_comparison_error)
            # Pairs Card A baseline cleanly against Card A opened capture!
            self.assertTrue(st.hbm_load_baseline(p_a_before))
            self.assertIsNotNone(st.hbm_comparison)
            self.assertEqual(st.hbm_comparison["card_identity"]["die_id_sha256"], die_a)
            self.assertTrue(any("HBM BEFORE / AFTER COMPARISON" in ln for ln in st.hbm_report_lines))



    def test_astra_0cc2b29_tui_export_preserves_uuid_and_refuses_conflicting_card_same_and_diff_slot(self):
        """P1: TUI open/compare/export preserves saved GPU UUID and refuses conflicting selected card (both different and same PCI slot)."""
        from pathlib import Path
        from unittest import mock
        cimp_dir = str(Path(__file__).resolve().parents[1] / "tools" / "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        die_a = "aaaa1111bbbb2222"
        die_b = "cccc3333dddd4444"
        uuid_a = "GPU-11111111-2222-3333-4444-555555555555"
        uuid_b = "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

        def _make_state(selected_die: str, selected_label: str, selected_bdf: str):
            st = cimp_ui.UIState.__new__(cimp_ui.UIState)
            st.hbm_log_files = []
            st.hbm_diag_files = []
            st.hbm_addrs = []
            st.hbm_vram_gib = 64.0
            st._hbm_vram_manual = False
            st._hbm_vram_source = "test"
            st.hbm_is_physical = False
            st.hbm_report = None
            st.hbm_report_from_receipt = False
            st.hbm_report_lines = []
            st.hbm_baseline_report = None
            st.hbm_baseline_path = ""
            st.hbm_comparison = None
            st.hbm_comparison_error = ""
            st.hbm_error = ""
            st.hbm_export_info = None
            st.hbm_show_snippet = False
            st.hbm_scroll = 0
            st.card_cfg = {"bdf": selected_bdf}
            st.card_label = selected_label
            st.plan_path = ""
            st.snap_path = ""
            st.status_msg = ""
            st.log = lambda msg: setattr(st, "status_msg", msg)
            st._warm_start_die_id_sha256 = lambda: selected_die
            return st

        with tempfile.TemporaryDirectory() as td:
            # Saved physical-page receipt for Card A (with die_a, uuid_a, slot 0000:01:00.0, label cardA)
            rep_a = bp.run_triage(
                addrs=["0x3d54e0000"],
                is_physical=True,
                die_id_sha256=die_a,
                gpu_uuid=uuid_a,
                bdf="0000:01:00.0",
                card_label="cardA",
            )
            p_a = bp.save_receipt(rep_a, os.path.join(td, "cardA.json"))

            # Case 1: Card B selected in a DIFFERENT slot (0000:02:00.0) opens Card A -> export MUST refuse & write nothing
            st_diff = _make_state(die_b, "cardB", "0000:02:00.0")
            self.assertTrue(st_diff.hbm_open_receipt(p_a))
            out_diff = os.path.join(td, "kit-diff-slot")
            ok, msg = st_diff.hbm_export_kit(out_diff, "0000:02:00.0")
            self.assertFalse(ok)
            self.assertIn("conflicts with selected card", msg)
            self.assertFalse(os.path.exists(out_diff))

            # Also verify pressing [E] in _run_hbm_overlay refuses immediately before prompting!
            class _FakeScr:
                def __init__(self, keys):
                    self._keys = list(keys)
                def getch(self):
                    return self._keys.pop(0) if self._keys else 27
                def getmaxyx(self):
                    return (32, 110)
                def erase(self): pass
                def refresh(self): pass
                def addnstr(self, *a, **k): pass
            with mock.patch.object(cimp_ui, "_draw_hbm_overlay", return_value=1), \
                 mock.patch.object(cimp_ui, "_call_prompt", side_effect=AssertionError("should not prompt on conflicting card")):
                cimp_ui._run_hbm_overlay(_FakeScr([ord("e"), 27]), st_diff, {"hdr": 0, "dim": 0, "cyan": 0, "red": 0, "green": 0, "yellow": 0, "bar": 0, "title": 0})
            self.assertIn("conflicts with selected card", st_diff.hbm_error)

            # Case 2: Card B selected in the EXACT SAME PCI slot (0000:01:00.0) opens Card A -> export MUST ALSO refuse!
            st_same = _make_state(die_b, "cardB", "0000:01:00.0")
            self.assertTrue(st_same.hbm_open_receipt(p_a))
            out_same = os.path.join(td, "kit-same-slot")
            ok, msg = st_same.hbm_export_kit(out_same, "0000:01:00.0")
            self.assertFalse(ok)
            self.assertIn("conflicts with selected card", msg)
            self.assertFalse(os.path.exists(out_same))

            # Case 3: Matching Card A selected -> export PRESERVES saved GPU UUID and Card A label (and refuses wrong BDF/UUID!)
            st_a = _make_state(die_a, "cardA", "0000:01:00.0")
            self.assertTrue(st_a.hbm_open_receipt(p_a))
            out_bad_bdf = os.path.join(td, "kit-bad-bdf")
            ok, msg = st_a.hbm_export_kit(out_bad_bdf, "0000:09:00.0")
            self.assertFalse(ok)
            self.assertIn("conflicts with saved capture PCI BDF", msg)
            self.assertFalse(os.path.exists(out_bad_bdf))

            out_bad_uuid = os.path.join(td, "kit-bad-uuid")
            ok, msg = st_a.hbm_export_kit(out_bad_uuid, "0000:01:00.0", gpu_uuid=uuid_b)
            self.assertFalse(ok)
            self.assertIn("conflicts with saved capture GPU UUID", msg)
            self.assertFalse(os.path.exists(out_bad_uuid))

            out_ok = os.path.join(td, "kit-ok-a")
            ok, msg = st_a.hbm_export_kit(out_ok, "0000:01:00.0")
            self.assertTrue(ok, msg)
            man = json.loads((Path(out_ok) / "retirement-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man["match_mode"], "gpu_uuid")
            self.assertEqual(man["gpu_uuid"], uuid_a)
            self.assertEqual(man["card_label"], "cardA")
            self.assertEqual(man["retired_page_count_64k"], 1)

    def test_astra_0cc2b29_legacy_empty_clean_normalized_and_malformed_receipt_keeps_prior_state(self):
        """P1: legacy empty-log CLEAN receipt normalizes to INSUFFICIENT_EVIDENCE (not green); malformed stub leaves prior capture intact."""
        from pathlib import Path
        cimp_dir = str(Path(__file__).resolve().parents[1] / "tools" / "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        st = cimp_ui.UIState.__new__(cimp_ui.UIState)
        st.hbm_log_files = []
        st.hbm_diag_files = []
        st.hbm_addrs = []
        st.hbm_vram_gib = 64.0
        st._hbm_vram_manual = False
        st._hbm_vram_source = "test"
        st.hbm_is_physical = False
        st.hbm_report = None
        st.hbm_report_from_receipt = False
        st.hbm_report_lines = []
        st.hbm_baseline_report = None
        st.hbm_baseline_path = ""
        st.hbm_comparison = None
        st.hbm_comparison_error = ""
        st.hbm_error = ""
        st.hbm_export_info = None
        st.hbm_show_snippet = False
        st.hbm_scroll = 0
        st.card_cfg = {"bdf": "0000:01:00.0"}
        st.card_label = "a9"
        st.status_msg = ""
        st.log = lambda msg: setattr(st, "status_msg", msg)
        st._warm_start_die_id_sha256 = lambda: "cf84bd5b3c8fc2d8"

        with tempfile.TemporaryDirectory() as td:
            # 1. Exact shape of a pre-0cc2b29 empty-log JSON report (verdict="CLEAN", NO pass_evidence key!)
            legacy_empty = bp.run_triage(log_lines=["Standard 5-minute test PASSed!"])
            legacy_empty.pop("pass_evidence", None)
            legacy_empty.pop("saw_fail", None)
            legacy_empty["verdict"] = "CLEAN"
            legacy_empty["recommendation"] = "No memory errors found in input."
            p_legacy = os.path.join(td, "legacy-empty-clean.json")
            Path(p_legacy).write_text(json.dumps(legacy_empty), encoding="utf-8")

            self.assertTrue(st.hbm_open_receipt(p_legacy))
            self.assertEqual(st.hbm_report["verdict"], "INSUFFICIENT_EVIDENCE")
            self.assertFalse(st.hbm_report["pass_evidence"])
            hint_txt, hint_col = cimp_ui._hbm_next_step_text(st)
            self.assertEqual(hint_col, "cyan")
            self.assertNotIn("completed memtest pass", hint_txt)
            prior_report = st.hbm_report
            prior_lines = list(st.hbm_report_lines)

            # 2. Malformed minimal receipt {"verdict": "CLEAN", "event_count": 0} MUST be refused without KeyError
            #    and MUST leave prior active capture intact and renderable!
            p_stub = os.path.join(td, "malformed-stub.json")
            Path(p_stub).write_text(json.dumps({"verdict": "CLEAN", "event_count": 0}), encoding="utf-8")
            self.assertFalse(st.hbm_open_receipt(p_stub))
            self.assertIn("address_space", st.hbm_error)
            self.assertIs(st.hbm_report, prior_report)
            self.assertEqual(st.hbm_report_lines, prior_lines)
            # Rendering prior report still works cleanly
            self.assertTrue(len(bp.format_report_lines(st.hbm_report)) > 0)

    def test_astra_0cc2b29_remap_counters_independent_and_same_line_errors_preserved(self):
        """P2: Correctable=2 / Uncorrectable=5 stay distinct without false fail; same-line real error with 0 remap is NOT suppressed."""
        # 1. Completed pass + human-readable historical remap counts 2 and 5 -> CLEAN, corr=2, uncorr=5
        log_ok = (
            "Standard 5-minute test PASSed!\n"
            "Correctable Error Remapped Rows : 2\n"
            "Uncorrectable Error Remapped Rows : 5\n"
            "Remapping Pending : No\n"
            "Remapping Failure Occurred : No\n"
        )
        rc, out = run_mem(["--json"], stdin_text=log_ok)
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "CLEAN")
        self.assertFalse(d["saw_fail"])
        hw = d["runtime_context"]["hw_remapped_rows"]
        self.assertEqual(hw["correctable"], 2)
        self.assertEqual(hw["uncorrectable"], 5)

        # 2. Zero remap counter on the SAME line as an explicit test error MUST NOT suppress the error!
        log_err = (
            "Standard 5-minute test PASSed!\n"
            "Correctable Error Remapped Rows: 0; ERROR: Vulkan memory verification failed\n"
        )
        rc, out = run_mem(["--json"], stdin_text=log_err)
        self.assertEqual(rc, 0, out)
        d2 = json.loads(out)
        self.assertEqual(d2["verdict"], "NO_ADDRESSES_PARSED")
        self.assertTrue(d2["saw_fail"])
        self.assertEqual(d2["runtime_context"]["hw_remapped_rows"]["correctable"], 0)

    def test_astra_0cc2b29_multi_gpu_hbm_blacklist_attributed_by_target_bdf_or_unknown(self):
        """P2: two-GPU HBM_BLACKLIST log picks target PCI address count (1 vs 4), and returns None when ambiguous/unmatched."""
        two_gpu_log = (
            "NVRM: GPU0 memmgrGetBlackListPages_GA100: HBM_BLACKLIST 0000:01:00.0 retired 1 64 KiB page(s) (first=0x3d54e0000 last=0x3d54e0000)\n"
            "NVRM: GPU1 memmgrGetBlackListPages_GA100: HBM_BLACKLIST 0000:02:00.0 retired 4 64 KiB page(s) (first=0x100000 last=0x130000)\n"
            "Standard 5-minute test PASSed!\n"
        )
        # Target GPU0 (0000:01:00.0) -> 1 (NOT 4!)
        rc, out = run_mem(["plan", "--bdf", "0000:01:00.0", "--json"], stdin_text=two_gpu_log)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["runtime_context"]["driver_retired_pages_64k"], 1)

        # Short BDF target (01:00.0) -> 1
        rc, out = run_mem(["plan", "--bdf", "01:00.0", "--json"], stdin_text=two_gpu_log)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["runtime_context"]["driver_retired_pages_64k"], 1)

        # Target GPU1 (0000:02:00.0) -> 4
        rc, out = run_mem(["plan", "--bdf", "0000:02:00.0", "--json"], stdin_text=two_gpu_log)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["runtime_context"]["driver_retired_pages_64k"], 4)

        # Unmatched target GPU2 (0000:03:00.0) -> None (unknown)
        rc, out = run_mem(["plan", "--bdf", "0000:03:00.0", "--json"], stdin_text=two_gpu_log)
        self.assertEqual(rc, 0, out)
        self.assertIsNone(json.loads(out)["runtime_context"]["driver_retired_pages_64k"])

        # No target supplied in multi-GPU log -> None (unknown, never silently pick last GPU!)
        rc, out = run_mem(["plan", "--json"], stdin_text=two_gpu_log)
        self.assertEqual(rc, 0, out)
        self.assertIsNone(json.loads(out)["runtime_context"]["driver_retired_pages_64k"])



    def test_astra_c4ad997_reused_slot_no_snapshot_refuses_slot_only_export_preserving_matched_die_and_uuid(self):
        """P1: with Card B in reused slot and NO snapshot loaded, opening Card A's no-UUID receipt refuses slot-only export; matched-die and saved-UUID still succeed."""
        from pathlib import Path
        cimp_dir = str(Path(__file__).resolve().parents[1] / "tools" / "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        die_a = "aaaa1111bbbb2222"
        uuid_a = "GPU-11111111-2222-3333-4444-555555555555"

        def _mk(sel_die: str, sel_lbl: str, sel_bdf: str):
            st = cimp_ui.UIState.__new__(cimp_ui.UIState)
            st.hbm_log_files = []
            st.hbm_diag_files = []
            st.hbm_addrs = []
            st.hbm_vram_gib = 64.0
            st._hbm_vram_manual = False
            st._hbm_vram_source = "test"
            st.hbm_is_physical = False
            st.hbm_report = None
            st.hbm_report_from_receipt = False
            st.hbm_report_lines = []
            st.hbm_baseline_report = None
            st.hbm_baseline_path = ""
            st.hbm_comparison = None
            st.hbm_comparison_error = ""
            st.hbm_error = ""
            st.hbm_export_info = None
            st.hbm_show_snippet = False
            st.hbm_scroll = 0
            st.card_cfg = {"bdf": sel_bdf}
            st.card_label = sel_lbl
            st.plan_path = ""
            st.snap_path = ""
            st.status_msg = ""
            st.log = lambda msg: setattr(st, "status_msg", msg)
            st._warm_start_die_id_sha256 = lambda: sel_die
            return st

        with tempfile.TemporaryDirectory() as td:
            # Card A receipt: die_a, label cardA, slot 0000:01:00.0, NO gpu_uuid
            rep_a_nouuid = bp.run_triage(
                addrs=["0x3d54e0000"], is_physical=True,
                die_id_sha256=die_a, bdf="0000:01:00.0", card_label="cardA",
            )
            p_a_nouuid = bp.save_receipt(rep_a_nouuid, os.path.join(td, "cardA_nouuid.json"))

            # Card A receipt with NO label and NO uuid (only die_a + slot 0000:01:00.0)
            rep_a_nolbl = bp.run_triage(
                addrs=["0x3d54e0000"], is_physical=True,
                die_id_sha256=die_a, bdf="0000:01:00.0",
            )
            p_a_nolbl = bp.save_receipt(rep_a_nolbl, os.path.join(td, "cardA_nolbl.json"))

            # Card A receipt WITH saved gpu_uuid
            rep_a_uuid = bp.run_triage(
                addrs=["0x3d54e0000"], is_physical=True,
                die_id_sha256=die_a, gpu_uuid=uuid_a, bdf="0000:01:00.0", card_label="cardA",
            )
            p_a_uuid = bp.save_receipt(rep_a_uuid, os.path.join(td, "cardA_uuid.json"))

            # 1. Regression repro: Card B selected in reused slot 0000:01:00.0 with NO snapshot loaded (sel_die="")
            st_b_nosnap = _mk("", "cardB", "0000:01:00.0")
            self.assertTrue(st_b_nosnap.hbm_open_receipt(p_a_nouuid))
            out_b = os.path.join(td, "kit-b-reused-slot")
            ok, msg = st_b_nosnap.hbm_export_kit(out_b, "0000:01:00.0")
            self.assertFalse(ok)
            self.assertIn("REFUSED", msg)
            self.assertFalse(os.path.exists(out_b))

            # Even without card_label on A's receipt, no loaded snapshot MUST refuse slot-only export!
            self.assertTrue(st_b_nosnap.hbm_open_receipt(p_a_nolbl))
            out_b2 = os.path.join(td, "kit-b-nolbl")
            ok, msg = st_b_nosnap.hbm_export_kit(out_b2, "0000:01:00.0")
            self.assertFalse(ok)
            self.assertIn("no matching snapshot", msg)
            self.assertFalse(os.path.exists(out_b2))

            # 2. Preserved working path: Card A selected WITH matching snapshot (sel_die == die_a) -> slot-only export succeeds
            st_a_matched = _mk(die_a, "cardA", "0000:01:00.0")
            self.assertTrue(st_a_matched.hbm_open_receipt(p_a_nouuid))
            out_a_slot = os.path.join(td, "kit-a-matched-die")
            ok, msg = st_a_matched.hbm_export_kit(out_a_slot, "0000:01:00.0")
            self.assertTrue(ok, msg)
            man_slot = json.loads((Path(out_a_slot) / "retirement-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man_slot["match_mode"], "pci_bdf")
            self.assertEqual(man_slot["card_label"], "cardA")

            # 3. Preserved working path: Card A selected (even without snapshot) with saved GPU UUID -> UUID export succeeds
            st_a_uuid = _mk("", "cardA", "0000:01:00.0")
            self.assertTrue(st_a_uuid.hbm_open_receipt(p_a_uuid))
            out_a_uuid = os.path.join(td, "kit-a-uuid")
            ok, msg = st_a_uuid.hbm_export_kit(out_a_uuid, "0000:01:00.0")
            self.assertTrue(ok, msg)
            man_u = json.loads((Path(out_a_uuid) / "retirement-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man_u["match_mode"], "gpu_uuid")
            self.assertEqual(man_u["gpu_uuid"], uuid_a)

    def test_astra_c4ad997_tampered_last_page_index_rejected_in_loader_tui_and_exporter(self):
        """P1: tampering last_page_index from 1 page to 2 pages is rejected by load_receipt, TUI open (keeping prior report), and export_retirement_kit."""
        from pathlib import Path
        cimp_dir = str(Path(__file__).resolve().parents[1] / "tools" / "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        rep = bp.run_triage(addrs=["0x200000"], is_physical=True, die_id_sha256="aaaa1111bbbb2222", bdf="0000:01:00.0")
        self.assertEqual(rep["granularities"]["64k"]["unique_pages"], 1)
        tampered = json.loads(json.dumps(rep))
        # Regression repro: change ONLY last_page_index to adjacent page (0x210000) while bounds/pages/unique_pages still say 1 page!
        tampered["granularities"]["64k"]["ranges"][0]["last_page_index"] += 1

        with tempfile.TemporaryDirectory() as td:
            p_good = bp.save_receipt(rep, os.path.join(td, "good.json"))
            p_bad = os.path.join(td, "tampered.json")
            Path(p_bad).write_text(json.dumps(tampered), encoding="utf-8")

            # 1. load_receipt refuses tampered range
            with self.assertRaises(ValueError) as ctx_l:
                bp.load_receipt(p_bad)
            self.assertIn("inconsistent", str(ctx_l.exception))

            # 2. Direct export_retirement_kit refuses tampered dict before writing anything
            exp_bad = os.path.join(td, "exp-bad")
            with self.assertRaises(ValueError):
                bp.export_retirement_kit(tampered, exp_bad, bdf="0000:01:00.0")
            self.assertFalse(os.path.exists(exp_bad))

            # 3. TUI hbm_open_receipt refuses tampered file and leaves prior good report intact!
            st = cimp_ui.UIState.__new__(cimp_ui.UIState)
            st.hbm_log_files = []
            st.hbm_diag_files = []
            st.hbm_addrs = []
            st.hbm_vram_gib = 64.0
            st._hbm_vram_manual = False
            st._hbm_vram_source = "test"
            st.hbm_is_physical = False
            st.hbm_report = None
            st.hbm_report_from_receipt = False
            st.hbm_report_lines = []
            st.hbm_baseline_report = None
            st.hbm_baseline_path = ""
            st.hbm_comparison = None
            st.hbm_comparison_error = ""
            st.hbm_error = ""
            st.hbm_export_info = None
            st.hbm_show_snippet = False
            st.hbm_scroll = 0
            st.card_cfg = {"bdf": "0000:01:00.0"}
            st.card_label = "a1"
            st.status_msg = ""
            st.log = lambda msg: setattr(st, "status_msg", msg)
            st._warm_start_die_id_sha256 = lambda: "aaaa1111bbbb2222"

            self.assertTrue(st.hbm_open_receipt(p_good))
            prior_rep = st.hbm_report
            self.assertFalse(st.hbm_open_receipt(p_bad))
            self.assertIs(st.hbm_report, prior_rep)
            self.assertIn("inconsistent", st.hbm_error)

    def test_astra_c4ad997_multi_gpu_conflicting_uuid_excluded_and_all_context_target_attributed(self):
        """P2: conflicting GPU UUID at same BDF is excluded; two-GPU PCI-labeled log keeps ECC mode and remap counts per target GPU."""
        uuid_a = "GPU-11111111-2222-3333-4444-555555555555"
        uuid_b = "GPU-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

        # 1. Explicit conflicting UUID at the SAME PCI address MUST NOT be attributed to target UUID!
        conflict_log = (
            "NVRM: GPU0 memmgrGetBlackListPages_GA100: HBM_BLACKLIST %s (0000:01:00.0) retired 4 64 KiB page(s) (first=0x100000 last=0x130000)\n"
            "Standard 5-minute test PASSed!\n"
        ) % uuid_b
        rc, out = run_mem(
            ["plan", "--gpu-uuid", uuid_a, "--bdf", "0000:01:00.0", "--json"],
            stdin_text=conflict_log,
        )
        self.assertEqual(rc, 0, out)
        self.assertIsNone(json.loads(out)["runtime_context"]["driver_retired_pages_64k"])

        # 2. Two-GPU log with every line labeled by PCI address: target picks ONLY its own retired count, ECC mode, and remap counts!
        two_gpu_ctx = (
            "NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  615.71.09\n"
            "0000:01:00.0 HBM_BLACKLIST 0000:01:00.0 retired 1 64 KiB page(s)\n"
            "0000:01:00.0 ecc.mode.current: OFF\n"
            "0000:01:00.0 Correctable Error Remapped Rows: 2\n"
            "0000:01:00.0 Uncorrectable Error Remapped Rows: 0\n"
            "0000:02:00.0 HBM_BLACKLIST 0000:02:00.0 retired 4 64 KiB page(s)\n"
            "0000:02:00.0 ecc.mode.current: ON\n"
            "0000:02:00.0 Correctable Error Remapped Rows: 5\n"
            "0000:02:00.0 Uncorrectable Error Remapped Rows: 3\n"
            "Standard 5-minute test PASSed!\n"
        )
        rc, out = run_mem(["plan", "--bdf", "0000:01:00.0", "--json"], stdin_text=two_gpu_ctx)
        self.assertEqual(rc, 0, out)
        ctx1 = json.loads(out)["runtime_context"]
        self.assertEqual(ctx1["driver_build"], "615.71.09")
        self.assertEqual(ctx1["driver_retired_pages_64k"], 1)
        self.assertEqual(ctx1["ecc_mode"], "OFF")
        self.assertEqual(ctx1["hw_remapped_rows"]["correctable"], 2)
        self.assertEqual(ctx1["hw_remapped_rows"]["uncorrectable"], 0)

        rc, out = run_mem(["plan", "--bdf", "0000:02:00.0", "--json"], stdin_text=two_gpu_ctx)
        self.assertEqual(rc, 0, out)
        ctx2 = json.loads(out)["runtime_context"]
        self.assertEqual(ctx2["driver_retired_pages_64k"], 4)
        self.assertEqual(ctx2["ecc_mode"], "ON")
        self.assertEqual(ctx2["hw_remapped_rows"]["correctable"], 5)
        self.assertEqual(ctx2["hw_remapped_rows"]["uncorrectable"], 3)

        # Without target on two-GPU log, all card-specific fields report unknown (None)
        rc, out = run_mem(["plan", "--json"], stdin_text=two_gpu_ctx)
        self.assertEqual(rc, 0, out)
        ctx_none = json.loads(out)["runtime_context"]
        self.assertEqual(ctx_none["driver_build"], "615.71.09")
        self.assertIsNone(ctx_none["driver_retired_pages_64k"])
        self.assertIsNone(ctx_none["ecc_mode"])
        self.assertIsNone(ctx_none["hw_remapped_rows"]["correctable"])

    def test_astra_c4ad997_conflicting_baseline_refusal_preserves_prior_baseline_and_comparison(self):
        """P2: after a valid Card A comparison is visible, loading Card B's baseline refuses and keeps Card A's baseline and comparison intact."""
        from pathlib import Path
        cimp_dir = str(Path(__file__).resolve().parents[1] / "tools" / "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        die_a = "aaaa1111bbbb2222"
        die_b = "cccc3333dddd4444"
        st = cimp_ui.UIState.__new__(cimp_ui.UIState)
        st.hbm_log_files = []
        st.hbm_diag_files = []
        st.hbm_addrs = []
        st.hbm_vram_gib = 64.0
        st._hbm_vram_manual = False
        st._hbm_vram_source = "test"
        st.hbm_is_physical = False
        st.hbm_report = None
        st.hbm_report_from_receipt = False
        st.hbm_report_lines = []
        st.hbm_baseline_report = None
        st.hbm_baseline_path = ""
        st.hbm_comparison = None
        st.hbm_comparison_error = ""
        st.hbm_error = ""
        st.hbm_export_info = None
        st.hbm_show_snippet = False
        st.hbm_scroll = 0
        st.card_cfg = {"bdf": "0000:01:00.0"}
        st.card_label = "cardA"
        st.status_msg = ""
        st.log = lambda msg: setattr(st, "status_msg", msg)
        st._warm_start_die_id_sha256 = lambda: die_a

        with tempfile.TemporaryDirectory() as td:
            ra_before = bp.run_triage(
                log_lines=["78 iteration. Errors detected", "Errors address range: 0x3C1A8834C..=0x3C1A8834F"],
                die_id_sha256=die_a, ecc_mode="OFF", driver_build="615.71.09", driver_retired_pages_64k=0,
            )
            ra_after = bp.run_triage(
                log_lines=["Standard 5-minute test PASSed!", "   2328 iteration. Passed 30.0s"],
                die_id_sha256=die_a, ecc_mode="OFF", driver_build="615.71.09", driver_retired_pages_64k=1,
            )
            rb_before = bp.run_triage(
                log_lines=["12 iteration. Errors detected", "Errors address range: 0x100000..=0x100003"],
                die_id_sha256=die_b, ecc_mode="OFF", driver_build="615.71.09", driver_retired_pages_64k=0,
            )
            p_ab = bp.save_receipt(ra_before, os.path.join(td, "a_before.json"))
            p_aa = bp.save_receipt(ra_after, os.path.join(td, "a_after.json"))
            p_bb = bp.save_receipt(rb_before, os.path.join(td, "b_before.json"))

            self.assertTrue(st.hbm_open_receipt(p_aa))
            self.assertTrue(st.hbm_load_baseline(p_ab))
            orig_base = st.hbm_baseline_report
            orig_path = st.hbm_baseline_path
            orig_cmp = st.hbm_comparison
            orig_lines = list(st.hbm_report_lines)
            self.assertIsNotNone(orig_cmp)

            # Now attempt to load Card B's baseline -> MUST return False AND keep Card A's baseline & comparison intact!
            self.assertFalse(st.hbm_load_baseline(p_bb))
            self.assertIn("card identity mismatch", st.hbm_error)
            self.assertIs(st.hbm_baseline_report, orig_base)
            self.assertEqual(st.hbm_baseline_path, orig_path)
            self.assertIs(st.hbm_comparison, orig_cmp)
            self.assertEqual(st.hbm_report_lines, orig_lines)



    def test_astra_2f922a9_moved_card_refuses_slot_only_export_and_preserves_uuid_across_move(self):
        """P1: Card A moved 01:00.0 -> 02:00.0 with matching die and no UUID MUST refuse slot-only export (old and new BDF); UUID-bound export succeeds across move."""
        from pathlib import Path
        from unittest import mock
        cimp_dir = str(Path(__file__).resolve().parents[1] / "tools" / "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        die_a = "aaaa1111bbbb2222"
        uuid_a = "GPU-11111111-2222-3333-4444-555555555555"

        def _mk(sel_die: str, sel_lbl: str, sel_bdf: str):
            st = cimp_ui.UIState.__new__(cimp_ui.UIState)
            st.hbm_log_files = []
            st.hbm_diag_files = []
            st.hbm_addrs = []
            st.hbm_vram_gib = 64.0
            st._hbm_vram_manual = False
            st._hbm_vram_source = "test"
            st.hbm_is_physical = False
            st.hbm_report = None
            st.hbm_report_from_receipt = False
            st.hbm_report_lines = []
            st.hbm_baseline_report = None
            st.hbm_baseline_path = ""
            st.hbm_comparison = None
            st.hbm_comparison_error = ""
            st.hbm_error = ""
            st.hbm_export_info = None
            st.hbm_show_snippet = False
            st.hbm_scroll = 0
            st.card_cfg = {"bdf": sel_bdf}
            st.card_label = sel_lbl
            st.plan_path = ""
            st.snap_path = ""
            st.status_msg = ""
            st.log = lambda msg: setattr(st, "status_msg", msg)
            st._warm_start_die_id_sha256 = lambda: sel_die
            return st

        with tempfile.TemporaryDirectory() as td:
            rep_no_uuid = bp.run_triage(
                addrs=["0x3d54e0000"], is_physical=True,
                die_id_sha256=die_a, bdf="0000:01:00.0", card_label="cardA",
            )
            p_no_uuid = bp.save_receipt(rep_no_uuid, os.path.join(td, "a_old_slot_nouuid.json"))

            rep_with_uuid = bp.run_triage(
                addrs=["0x3d54e0000"], is_physical=True,
                die_id_sha256=die_a, gpu_uuid=uuid_a, bdf="0000:01:00.0", card_label="cardA",
            )
            p_with_uuid = bp.save_receipt(rep_with_uuid, os.path.join(td, "a_old_slot_uuid.json"))

            st_moved = _mk(die_a, "cardA", "0000:02:00.0")
            self.assertTrue(st_moved.hbm_open_receipt(p_no_uuid))

            class _FakeScr:
                def __init__(self, keys): self._keys = list(keys)
                def getch(self): return self._keys.pop(0) if self._keys else 27
                def getmaxyx(self): return (32, 110)
            with mock.patch.object(cimp_ui, "_draw_hbm_overlay", return_value=1), \
                 mock.patch.object(cimp_ui, "_call_prompt", side_effect=AssertionError("should not prompt on moved slot-only export")):
                cimp_ui._run_hbm_overlay(_FakeScr([ord("e"), 27]), st_moved, {"hdr": 0, "dim": 0, "cyan": 0, "red": 0, "green": 0, "yellow": 0, "bar": 0, "title": 0})
            self.assertIn("disagrees with selected current PCI BDF", st_moved.hbm_error)

            for try_bdf, name in (("0000:01:00.0", "old-slot"), ("0000:02:00.0", "new-slot")):
                out_d = os.path.join(td, "kit-" + name)
                ok, msg = st_moved.hbm_export_kit(out_d, try_bdf)
                self.assertFalse(ok, (try_bdf, msg))
                self.assertFalse(os.path.exists(out_d))

            self.assertTrue(st_moved.hbm_open_receipt(p_with_uuid))
            out_uuid_move = os.path.join(td, "kit-uuid-moved")
            ok, msg = st_moved.hbm_export_kit(out_uuid_move, "0000:02:00.0")
            self.assertTrue(ok, msg)
            man = json.loads((Path(out_uuid_move) / "retirement-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man["match_mode"], "gpu_uuid")
            self.assertEqual(man["gpu_uuid"], uuid_a)

    def test_astra_2f922a9_missing_total_bytes_derived_cleanly_and_missing_2m_rejected(self):
        """P2: receipt missing granularities.64k.total_bytes / 2m.total_bytes derives verified totals cleanly (zero KeyError); missing 2m rejected cleanly."""
        from pathlib import Path
        rep = bp.run_triage(addrs=["0x200000"], is_physical=True, die_id_sha256="aaaa1111bbbb2222", bdf="0000:01:00.0")
        no_tb = json.loads(json.dumps(rep))
        no_tb["granularities"]["64k"].pop("total_bytes", None)
        no_tb["granularities"]["64k"].pop("total_mib", None)
        no_tb["granularities"]["2m"].pop("total_bytes", None)
        no_tb["granularities"]["2m"].pop("total_mib", None)

        with tempfile.TemporaryDirectory() as td:
            p_no_tb = os.path.join(td, "no_total_bytes.json")
            Path(p_no_tb).write_text(json.dumps(no_tb), encoding="utf-8")
            loaded = bp.load_receipt(p_no_tb)
            self.assertEqual(loaded["granularities"]["64k"]["total_bytes"], 65536)
            self.assertEqual(loaded["granularities"]["2m"]["total_bytes"], 2 * 1024 * 1024)

            exp_dir = os.path.join(td, "kit-derived-totals")
            ex = bp.export_retirement_kit(loaded, exp_dir, bdf="0000:01:00.0")
            man = json.loads(Path(ex["files"]["manifest"]).read_text(encoding="utf-8"))
            self.assertEqual(man["capacity_cost"]["with_small_page_fallback_bytes"], 65536)
            self.assertEqual(man["capacity_cost"]["without_small_page_fallback_2m_bytes"], 2 * 1024 * 1024)

            no_2m = json.loads(json.dumps(rep))
            no_2m["granularities"].pop("2m", None)
            p_no_2m = os.path.join(td, "no_2m.json")
            Path(p_no_2m).write_text(json.dumps(no_2m), encoding="utf-8")
            with self.assertRaises(ValueError):
                bp.load_receipt(p_no_2m)
            exp_bad = os.path.join(td, "kit-no-2m")
            with self.assertRaises(ValueError):
                bp.export_retirement_kit(no_2m, exp_bad, bdf="0000:01:00.0")
            self.assertFalse(os.path.exists(exp_bad))

    def test_astra_2f922a9_nvidia_smi_q_nested_ecc_mode_and_ecc_errors_heading(self):
        """P2: nvidia-smi -q nested ECC Mode -> Current: Enabled parsed under 0c:00.0; ECC Errors heading does not cause false fail while real errors still fail."""
        nsmi_block = (
            "Driver Version                                         : 615.71.09\n"
            "Attached GPUs                                          : 1\n"
            "GPU 00000000:0C:00.0\n"
            "    Product Name                                       : NVIDIA CMP 170HX\n"
            "    GPU UUID                                           : GPU-11111111-2222-3333-4444-555555555555\n"
            "    MIG Mode\n"
            "        Current                                        : Disabled\n"
            "        Pending                                        : Disabled\n"
            "    DRAM Encryption Mode\n"
            "        Current                                        : N/A\n"
            "    ECC Mode\n"
            "        Current                                        : Enabled\n"
            "        Pending                                        : Enabled\n"
            "    ECC Errors\n"
            "        Volatile\n"
            "            DRAM Correctable                           : 0\n"
            "            DRAM Uncorrectable                         : 0\n"
            "    Remapped Rows\n"
            "        Correctable Error                              : 2\n"
            "        Uncorrectable Error                            : 5\n"
            "        Pending                                        : No\n"
            "        Remapping Failure Occurred                     : No\n"
        )
        rc, out = run_mem(
            ["plan", "--bdf", "0c:00.0", "--json"],
            stdin_text=nsmi_block + "\nStandard 5-minute test PASSed!\n   100 iteration. Passed 5.0s\n",
        )
        self.assertEqual(rc, 0, out)
        d = json.loads(out)
        self.assertEqual(d["verdict"], "CLEAN")
        self.assertFalse(d["saw_fail"])
        self.assertEqual(d["runtime_context"]["ecc_mode"], "ON")
        self.assertEqual(d["runtime_context"]["driver_build"], "615.71.09")
        self.assertEqual(d["runtime_context"]["hw_remapped_rows"]["correctable"], 2)
        self.assertEqual(d["runtime_context"]["hw_remapped_rows"]["uncorrectable"], 5)

        rc, out = run_mem(
            ["plan", "--bdf", "0c:00.0", "--json"],
            stdin_text=nsmi_block + "\nStandard 5-minute test PASSed!\nERROR: Vulkan memory fault\n",
        )
        self.assertEqual(rc, 0, out)
        d_err = json.loads(out)
        self.assertEqual(d_err["verdict"], "NO_ADDRESSES_PARSED")
        self.assertTrue(d_err["saw_fail"])

    def test_astra_2f922a9_huge_over_cap_range_refused_without_enumerating_pages(self):
        """P2: an over-limit report claiming millions of 64 KiB pages is refused in O(1) BEFORE enumerating page addresses."""
        huge_pages = 500000
        huge_bytes = huge_pages * 65536
        huge_2m = (huge_pages + 31) // 32
        huge_rep = {
            "verdict": "FIXED_CLUSTERED",
            "recommendation": "test",
            "address_space": "physical",
            "vram_gib": 64.0,
            "event_count": 2,
            "unique_addresses": 2,
            "address_span": {"min": "0x0", "max": hex(huge_bytes - 1), "bytes": huge_bytes - 1},
            "modes": {},
            "bit_profile": {"single_bit_events": 0, "multi_bit_events": 0, "unknown_bit_events": 2, "bit_indices": []},
            "iterations_seen": 0,
            "max_iteration": None,
            "pass_evidence": False,
            "saw_fail": True,
            "granularities": {
                "64k": {
                    "page_bytes": 65536, "unique_pages": huge_pages,
                    "total_bytes": huge_bytes, "total_mib": round(huge_bytes / (1024 * 1024), 4),
                    "ranges": [{
                        "start": "0x0000000000", "end_exclusive": hex(huge_bytes),
                        "first_page_index": 0, "last_page_index": huge_pages - 1,
                        "pages": huge_pages, "bytes": huge_bytes,
                        "mib": round(huge_bytes / (1024 * 1024), 4),
                    }],
                },
                "2m": {
                    "page_bytes": 2 * 1024 * 1024, "unique_pages": huge_2m,
                    "total_bytes": huge_2m * 2 * 1024 * 1024, "total_mib": round(huge_2m * 2.0, 4),
                    "ranges": [{
                        "start": "0x0000000000", "end_exclusive": hex(huge_2m * 2 * 1024 * 1024),
                        "first_page_index": 0, "last_page_index": huge_2m - 1,
                        "pages": huge_2m, "bytes": huge_2m * 2 * 1024 * 1024,
                        "mib": round(huge_2m * 2.0, 4),
                    }],
                },
            },
            "warnings": [],
            "reminders": [],
        }
        g64, _g2m, pages = bp._validated_export_granularities(huge_rep)
        self.assertEqual(g64["unique_pages"], huge_pages)
        self.assertEqual(pages, [])
        with tempfile.TemporaryDirectory() as td:
            exp_huge = os.path.join(td, "kit-huge")
            with self.assertRaises(ValueError) as ctx:
                bp.export_retirement_kit(huge_rep, exp_huge, bdf="0000:01:00.0", allow_large_blacklist=True)
            self.assertIn("exceeds GA100 driver hard limit of 512 pages", str(ctx.exception))
            self.assertFalse(os.path.exists(exp_huge))


    def test_astra_e78a409_slot_only_requires_valid_current_bdf_and_normalizes_nvidia8(self):
        """Regression: 8-digit NVIDIA BDFs normalize cleanly; blank/invalid/moved current BDF refuses slot-only export."""
        cimp_dir = os.path.join(REPO, "tools", "cimp")
        if cimp_dir not in sys.path:
            sys.path.insert(0, cimp_dir)
        import cimp_ui

        self.assertEqual(bp.parse_bdf("00000000:02:00.0")["canonical"], "0000:02:00.0")
        self.assertEqual(bp.parse_bdf("00000001:0A:00.0")["canonical"], "0001:0a:00.0")
        with self.assertRaises(ValueError):
            bp.parse_bdf("00010000:02:00.0")

        die_a = "c" * 64
        uuid_a = "GPU-33333333-4444-5555-6666-777777777777"

        def _mk_ui(sel_bdf):
            st = cimp_ui.UIState.__new__(cimp_ui.UIState)
            st.hbm_log_path = ""
            st.hbm_diag_path = ""
            st.hbm_addrs = []
            st.hbm_physical = False
            st.hbm_vram_gib = 64.0
            st.hbm_report = None
            st.hbm_report_from_receipt = False
            st.hbm_report_lines = []
            st.hbm_baseline_report = None
            st.hbm_baseline_path = ""
            st.hbm_comparison = None
            st.hbm_comparison_error = ""
            st.hbm_error = ""
            st.hbm_export_info = None
            st.hbm_show_snippet = False
            st.hbm_scroll = 0
            st.card_cfg = {"bdf": sel_bdf}
            st.card_label = "card-a"
            st.plan_path = ""
            st.snap_path = ""
            st.status_msg = ""
            st.log = lambda msg: setattr(st, "status_msg", msg)
            st._warm_start_die_id_sha256 = lambda: die_a
            return st

        with tempfile.TemporaryDirectory() as td:
            rep_no_uuid = bp.run_triage(
                addrs=["0x3D54E834C"], is_physical=True, vram_gib=64.0,
                bdf="0000:01:00.0", card_label="card-a", die_id_sha256=die_a,
            )
            rep_with_uuid = bp.run_triage(
                addrs=["0x3D54E834C"], is_physical=True, vram_gib=64.0,
                bdf="0000:01:00.0", gpu_uuid=uuid_a, card_label="card-a", die_id_sha256=die_a,
            )
            p_no_uuid = bp.save_receipt(rep_no_uuid, os.path.join(td, "a-slot-only.json"))
            p_with_uuid = bp.save_receipt(rep_with_uuid, os.path.join(td, "a-uuid.json"))

            # 1. Moved card (8-digit NVIDIA format), blank current BDF, or invalid current BDF -> REFUSED pre-prompt and export; nothing written.
            for idx, bad_current in enumerate(("00000000:02:00.0", "", "not-a-bdf", "00010000:02:00.0")):
                st = _mk_ui(bad_current)
                self.assertTrue(st.hbm_open_receipt(p_no_uuid))
                conflict, _ = st._hbm_export_identity_conflict()
                self.assertIsNotNone(conflict, "expected pre-prompt refusal for current bdf=%r" % (bad_current,))
                self.assertIn("REFUSED", conflict)
                out_d = os.path.join(td, "refused-%d" % idx)
                ok, msg = st.hbm_export_kit(out_d, "0000:01:00.0")
                self.assertFalse(ok)
                self.assertIn("REFUSED", msg)
                self.assertFalse(os.path.exists(out_d))

            # 2. Same slot written in 8-digit NVIDIA format with matching die -> ALLOWED.
            st_same8 = _mk_ui("00000000:01:00.0")
            self.assertTrue(st_same8.hbm_open_receipt(p_no_uuid))
            self.assertIsNone(st_same8._hbm_export_identity_conflict()[0])
            out_same8 = os.path.join(td, "same-slot-nvidia8")
            ok, msg = st_same8.hbm_export_kit(out_same8, "00000000:01:00.0")
            self.assertTrue(ok, msg)
            man_same = json.loads(open(os.path.join(out_same8, "retirement-manifest.json"), encoding="utf-8").read())
            self.assertEqual(man_same["match_mode"], "pci_bdf")
            self.assertEqual(man_same["bdf"]["canonical"], "0000:01:00.0")

            # 3. Verified UUID-bound move with 8-digit NVIDIA current slot -> ALLOWED and normalized to 0000:02:00.0.
            st_uuid8 = _mk_ui("00000000:02:00.0")
            self.assertTrue(st_uuid8.hbm_open_receipt(p_with_uuid))
            self.assertIsNone(st_uuid8._hbm_export_identity_conflict()[0])
            out_uuid8 = os.path.join(td, "uuid-move-nvidia8")
            ok, msg = st_uuid8.hbm_export_kit(out_uuid8, "00000000:02:00.0")
            self.assertTrue(ok, msg)
            man_u = json.loads(open(os.path.join(out_uuid8, "retirement-manifest.json"), encoding="utf-8").read())
            self.assertEqual(man_u["match_mode"], "gpu_uuid")
            self.assertEqual(man_u["gpu_uuid"], uuid_a)
            self.assertEqual(man_u["bdf"]["canonical"], "0000:02:00.0")

    def test_astra_e78a409_uncorrectable_error_outside_remapped_rows_sets_saw_fail(self):
        """Regression: standalone Uncorrectable Error: 1 outside Remapped Rows never produces CLEAN."""
        # 1. PASS marker + standalone Uncorrectable Error: 1 outside any GPU section -> NO_ADDRESSES_PARSED, saw_fail=True
        rc1, out1 = run_mem(["plan", "--json"], stdin_text="Standard 5-minute test PASSed!\nUncorrectable Error: 1\n")
        self.assertEqual(rc1, 0, out1)
        rep_out = json.loads(out1)
        self.assertTrue(rep_out["saw_fail"])
        self.assertEqual(rep_out["verdict"], "NO_ADDRESSES_PARSED")

        # 2. Standalone Uncorrectable Error: 1 alone -> NO_ADDRESSES_PARSED, saw_fail=True (not INSUFFICIENT_EVIDENCE)
        rc2, out2 = run_mem(["plan", "--json"], stdin_text="Uncorrectable Error: 1\n")
        self.assertEqual(rc2, 0, out2)
        rep_alone = json.loads(out2)
        self.assertTrue(rep_alone["saw_fail"])
        self.assertEqual(rep_alone["verdict"], "NO_ADDRESSES_PARSED")

        # 3. Standalone ECC Errors heading outside any GPU section -> saw_fail=True
        rc3, out3 = run_mem(["plan", "--json"], stdin_text="Standard 5-minute test PASSed!\nECC Errors\n")
        self.assertEqual(rc3, 0, out3)
        rep_ecc_out = json.loads(out3)
        self.assertTrue(rep_ecc_out["saw_fail"])
        self.assertEqual(rep_ecc_out["verdict"], "NO_ADDRESSES_PARSED")

        # 4. Inside a genuine GPU ... / Remapped Rows section, historical counters stay independent of test verdict
        in_section = (
            "GPU 00000000:0C:00.0\n"
            "    ECC Mode\n"
            "        Current                           : Enabled\n"
            "    ECC Errors\n"
            "        Volatile\n"
            "            DRAM Correctable              : 0\n"
            "    Remapped Rows\n"
            "        Correctable Error                 : 2\n"
            "        Uncorrectable Error               : 1\n"
            "        Pending                           : No\n"
            "        Remapping Failure Occurred        : No\n"
            "\n"
            "Standard 5-minute test PASSed!\n"
        )
        rc4, out4 = run_mem(["plan", "--bdf", "0000:0c:00.0", "--json"], stdin_text=in_section)
        self.assertEqual(rc4, 0, out4)
        rep_in = json.loads(out4)
        self.assertFalse(rep_in["saw_fail"])
        self.assertEqual(rep_in["verdict"], "CLEAN")
        self.assertEqual(rep_in["runtime_context"]["ecc_mode"], "ON")
        self.assertEqual(rep_in["runtime_context"]["hw_remapped_rows"]["correctable"], 2)
        self.assertEqual(rep_in["runtime_context"]["hw_remapped_rows"]["uncorrectable"], 1)

        # 5. Same GPU section followed by blank line then outside-section Uncorrectable Error: 1 -> fails!
        rc5, out5 = run_mem(["plan", "--bdf", "0000:0c:00.0", "--json"], stdin_text=in_section + "Uncorrectable Error: 1\n")
        self.assertEqual(rc5, 0, out5)
        rep_after = json.loads(out5)
        self.assertTrue(rep_after["saw_fail"])
        self.assertEqual(rep_after["verdict"], "NO_ADDRESSES_PARSED")

if __name__ == "__main__":
    unittest.main(verbosity=1)
