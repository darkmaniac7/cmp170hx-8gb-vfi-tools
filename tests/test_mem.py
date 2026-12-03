"""Offline tests for tools/mem/badblk_plan.py and `./cimp mem`. No GPU, no driver, no network.

Run:  python3 -I tests/test_mem.py
"""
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

            # 6. Refuses > 1024 retired 64 KiB pages unless --allow-large-blacklist is passed.
            # 1025 contiguous 64 KiB pages = 64.0625 MiB (spans 33 x 2 MiB regions -> FIXED_CLUSTERED).
            exp_big = os.path.join(td, "exp-big")
            big_range = "0x10000000..=0x1400ffff"  # 0x4010000 bytes = 1025 * 64 KiB
            rc, out = run_mem([
                "plan", "--range", big_range, "--physical",
                "--export-dir", exp_big, "--bdf", "0000:41:00.0",
            ])
            self.assertEqual(rc, 2, out)
            self.assertIn("1025", out)
            self.assertIn("--allow-large-blacklist", out)
            self.assertFalse(os.path.exists(exp_big))

            # Explicit override allows the large localized blacklist.
            rc_ok, out_ok = run_mem([
                "plan", "--range", big_range, "--physical",
                "--export-dir", exp_big, "--bdf", "0000:41:00.0", "--allow-large-blacklist",
            ])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertTrue(os.path.isfile(os.path.join(exp_big, "retirement-manifest.json")))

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

            # Direct large-blacklist gate (> 1024 retired pages) refusal unless allow_large_blacklist=True.
            rep_big = bp.run_triage(
                ranges=[(0x10000000, 0x1400FFFF)],  # 1025 x 64 KiB pages
                is_physical=True,
                vram_gib=64.0,
            )
            self.assertEqual(rep_big["verdict"], "FIXED_CLUSTERED")
            self.assertEqual(rep_big["granularities"]["64k"]["unique_pages"], 1025)
            out_refused = os.path.join(td, "kit-big-refused")
            with self.assertRaises(ValueError):
                bp.export_retirement_kit(rep_big, out_refused, bdf="0000:41:00.0")
            self.assertFalse(os.path.exists(out_refused))

            out_allowed = os.path.join(td, "kit-big-allowed")
            ex = bp.export_retirement_kit(
                rep_big, out_allowed, bdf="0000:41:00.0", allow_large_blacklist=True
            )
            self.assertEqual(ex["retired_page_count_64k"], 1025)
            self.assertTrue(os.path.isfile(ex["files"]["manifest"]))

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


if __name__ == "__main__":
    unittest.main(verbosity=1)
