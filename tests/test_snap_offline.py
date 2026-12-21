"""tools/vfi_snap.py: every way a row read can fail ends all card access, and a capture counts as stable only when
every register a plan is built from still reads its saved value. No PCI device, Pico or ga100vfi package needed:
the few ga100vfi names vfi_common imports are stubbed here.

Run: python3 -I tests/test_snap_offline.py
"""
import contextlib
import io
import json
import os
import sys
_TESTS_DIR_G = os.path.dirname(os.path.abspath(__file__))
if _TESTS_DIR_G not in sys.path:
    sys.path.insert(0, _TESTS_DIR_G)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
if os.environ.get("GA100VFI_HOST"):
    sys.path.insert(0, os.environ["GA100VFI_HOST"])
if "ga100vfi" not in sys.modules:
    try:
        import ga100vfi  # noqa: F401
    except ImportError:
        for _name, _attrs in (("ga100vfi", ()), ("ga100vfi.bar0", ("Bar0", "restore")), ("ga100vfi.classify", ("classify",)),
                              ("ga100vfi.glitch", ("Attempt", "Card"))):
            _m = types.ModuleType(_name)
            for _a in _attrs:
                setattr(_m, _a, type(_a, (), {}) if _a[0].isupper() else (lambda *x, **k: None))
            sys.modules[_name] = _m

import cardlock  # noqa: E402
import vfi_common as vc  # noqa: E402
import vfi_snap  # noqa: E402

CTRL, ADDR, DATA = vfi_snap.CTRL, vfi_snap.ADDR, vfi_snap.DATA
IDLE, BUSY = 0xE0040000, 0xE00C0000
BDF = "0000:05:00.0"
IDENT = {"vendor": "0x10de", "device": "0x20c2", "driver": None}


class Bar:
    """BAR0 of a cold card for vfi_snap. CMD_READ completes at once. fault(bar, op, off, value) may change a read.
    Every access is logged as (op, off)."""

    def __init__(self, fault=None, regs=None):
        self.reg = {0x0: 0x170000A1, CTRL: IDLE, 0x820070: 0x55, 0x820084: 1, 0x118234: 0xFF, 0x8204D8: 0x20C2,
                    ADDR: 0x1FB, 0x820050: 0x01FB01E8, 0x8205CC: 0x840}
        self.reg.update(regs or {})
        self.fault = fault
        self.cmds = 0
        self.log = []
        self.tripped = None          # index in log of the read that showed the fault

    def __getitem__(self, i):
        off = i * 4
        v = self.reg.get(off, 0)
        if self.fault:
            v = self.fault(self, off, v)
        self.log.append(("r", off))
        return v

    def __setitem__(self, i, v):
        off = i * 4
        self.log.append(("w", off))
        if off == CTRL and v == 1:
            self.cmds += 1
            self.reg[DATA] = (self.reg[ADDR] * 0x01010101) & 0xFFFFFFDF
            return
        self.reg[off] = v

    def trip(self):
        if self.tripped is None:
            self.tripped = len(self.log)        # this read is log[tripped] once appended

    def after_trip(self):
        return self.log[self.tripped + 1:] if self.tripped is not None else []


def run(bar, rows=True, die_id=None, d=None, ext=False):
    class A:
        pass
    a = A()
    a.rows, a.die_id, a.bdf, a.label, a.outdir, a.ext = rows, die_id, BDF, "t", os.path.join(d, "s"), ext
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = vc.main_guard(lambda: vfi_snap.snapshot(a, IDENT, 6, bar))
    files = os.listdir(a.outdir) if os.path.isdir(a.outdir) else []
    out = None
    if files:
        with open(os.path.join(a.outdir, files[0])) as f:
            out = json.load(f)
    return rc, out


class SnapFaults(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="snap-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.d, True))
        self.dump = os.path.join(self.d, "dump.json")
        with open(self.dump, "w") as f:
            json.dump({"ff_rows": {str(r): "%#x" % ((r * 0x01010101) & 0xFFFFFFDF) for r in range(512)}}, f)

    def test_healthy_capture_is_stable_and_lists_its_watch(self):
        rc, out = run(Bar(), die_id=self.dump, d=self.d)
        self.assertEqual(rc, 0)
        self.assertTrue(out["rows_match"])
        self.assertTrue(out["state_unchanged_by_row_read"])
        self.assertTrue(out["die_id_match"])
        for name in ("FBP_DEFECTIVE", "TPC_DEFECTIVE_0", "TPC_STATUS_7", "PMC_BOOT_0", "IFF_RECORD"):
            self.assertIn(name, out["row_read_watch"])

    def test_default_capture_uses_exact_b9a113d_regs_and_omits_ext(self):
        want_core = {
            "PMC_BOOT_0": 0x000000, "GFW_BOOT_118234": 0x118234,
            "FUSECTRL": 0x820000, "FUSEADDR": 0x820004, "EN_SW_OVERRIDE": 0x820040, "IFF_RECORD": 0x820050,
            "DEBUGCTRL": 0x820060, "CRC_STATUS": 0x820070, "EFP": 0x820078, "R_82007c": 0x82007C, "DSOV": 0x820084,
            "R_820088": 0x820088, "PLM_e0": 0x8200E0, "PLM_f4": 0x8200F4, "PLM_f8": 0x8200F8, "PLM_fc": 0x8200FC,
            "WDATA_WR_SECURE": 0x82048C, "DEVIDA": 0x8204D8, "SBFE": 0x821108, "FPF_824314": 0x824314,
            "GPC_DISABLE": 0x820350, "GPC_DEFECTIVE": 0x8205C4, "GPC_STATUS": 0x820C1C,
            "PES_DISABLE": 0x820690, "PES_DEFECTIVE": 0x820698,
            "FBP_DISABLE": 0x820364, "FBP_R_820368": 0x820368, "FBP_DEFECTIVE": 0x8205CC, "FBPA_DEFECTIVE": 0x8205D0,
            "FBP_STATUS": 0x820D38, "FBIO_DISABLE": 0x82036C, "FBIO_DEFECTIVE": 0x8205D4,
            "ROP_L2_DISABLE": 0x8202C4, "ROP_L2_DEFECTIVE": 0x8205E8, "FB_CFG1_9a0204": 0x9A0204, "FB_LMR_100ce0": 0x100CE0,
            "OPT_DISABLE_GEN3_SPEED": 0x820250, "OPT_PCIE_MAGIC_BITS_D": 0x820520,
            "OPT_PCIE_BOOT_GEN23_DIS": 0x82057C, "OPT_PCIE_BOOT_GEN3_DIS": 0x820580,
        }
        self.assertEqual(vfi_snap.REGS, want_core)
        ext_offsets = {
            0x8203A4, 0x8203AC, 0x820E30,
            0x820378, 0x820C24,
            0x820370, 0x820C0C,
            0x8202D8, 0x820E34,
            0x820684, 0x82068C, 0x820DB8,
        }
        # Even if every extended offset would return a PRI poison error, default capture never reads them.
        poison_ext = {off: 0xBADF1020 for off in ext_offsets}
        bar = Bar(regs=poison_ext)
        rc, out = run(bar, die_id=self.dump, d=self.d, ext=False)
        self.assertEqual(rc, 0)
        self.assertNotIn("ext_regs_captured", out)
        self.assertEqual(set(out["regs"].keys()), set(want_core.keys()))
        read_offsets = {off for op, off in bar.log if op == "r"}
        self.assertTrue(read_offsets.isdisjoint(ext_offsets), read_offsets & ext_offsets)
        for name in vfi_snap.EXT_REGS:
            self.assertNotIn(name, out["regs"], name)
            self.assertNotIn(name, out["row_read_watch"], name)

    def test_extended_mig_media_regs_and_watch_with_ext_flag(self):
        want = {
            "OPT_SYS_PIPE_DISABLE": 0x8203A4,
            "OPT_SYS_PIPE_DEFECTIVE": 0x8203AC,
            "OPT_SYS_PIPE_STATUS": 0x820E30,
            "OPT_NVDEC_DISABLE": 0x820378,
            "OPT_NVDEC_STATUS": 0x820C24,
            "OPT_NVJPG_DISABLE": 0x820370,
            "OPT_NVJPG_STATUS": 0x820C0C,
            "OPT_OFA_DISABLE": 0x8202D8,
            "OPT_OFA_STATUS": 0x820E34,
            "OPT_NVLINK_DISABLE": 0x820684,
            "OPT_NVLINK_DEFECTIVE": 0x82068C,
            "OPT_NVLINK_STATUS": 0x820DB8,
        }
        self.assertEqual(vfi_snap.EXT_REGS, want)
        sample_vals = {
            0x8203A4: 0xFE, 0x8203AC: 0x00, 0x820E30: 0xFE,
            0x820378: 0x1F, 0x820C24: 0x1F,
            0x820370: 0x01, 0x820C0C: 0x01,
            0x8202D8: 0x01, 0x820E34: 0x01,
            0x820684: 0x07, 0x82068C: 0x00, 0x820DB8: 0x07,
        }
        rc, out = run(Bar(regs=sample_vals), die_id=self.dump, d=self.d, ext=True)
        self.assertEqual(rc, 0)
        self.assertTrue(out["state_unchanged_by_row_read"])
        self.assertIs(out.get("ext_regs_captured"), True)
        for name, addr in want.items():
            self.assertEqual(int(out["regs"][name], 16), sample_vals[addr], name)
            self.assertIn(name, out["row_read_watch"], name)
        # Drift in an extended or NVLink watched register across row reads must be caught
        for label, drift_off, before_v, after_v in (("nvdec", 0x820378, 0x1F, 0x0F), ("nvlink", 0x820684, 0x07, 0x00)):
            with self.subTest(drift=label), tempfile.TemporaryDirectory() as td:
                seen = []

                def make_drift(target_off, v1, v2):
                    def _f(bar, off, v):
                        if off == target_off:
                            seen.append(1)
                            return v1 if len(seen) == 1 else v2
                        return v
                    return _f
                rc2, out2 = run(Bar(make_drift(drift_off, before_v, after_v), regs=sample_vals), d=td, ext=True)
                self.assertEqual(rc2, 1)
                self.assertFalse(out2["state_unchanged_by_row_read"])
        # Poisoned or dead-BAR0 extended/NVLink register under --ext writes no file, stops all reads,
        # and retains the cold-boot instruction (snap-ext-nvlink-04).
        for label, bad_off, bad_val in (
            ("poisoned_nvlink", 0x820684, 0xBADF5040),
            ("unanswered_nvdec", 0x820378, 0xBAD00100),
            ("dead_all_ones_sys_pipe", 0x8203A4, 0xFFFFFFFF),
        ):
            with self.subTest(bad_ext=label), tempfile.TemporaryDirectory() as td:
                bad_vals = dict(sample_vals)
                bad_vals[bad_off] = bad_val

                def make_trip(target_off):
                    def _f(bar, off, v):
                        if off == target_off and bar.tripped is None:
                            bar.trip()
                        return v
                    return _f

                bar = Bar(make_trip(bad_off), regs=bad_vals)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc3, out3 = run(bar, d=td, ext=True)
                self.assertEqual(rc3, 3)
                self.assertIsNone(out3)
                self.assertEqual(bar.after_trip(), [], "no BAR0 access after poisoned extended read")
                msg = err.getvalue()
                self.assertIn("register not readable", msg)
                self.assertIn("nothing else read", msg)
                self.assertIn("cold-boot the card", msg)
                self.assertIn("without --ext", msg)

    def test_every_bad_read_ends_all_access(self):
        def bad_after(off_bad, value, at=40):
            def f(bar, off, v):
                if bar.cmds >= at and off == off_bad and bar.tripped is None:
                    bar.trip()
                    return value
                return v
            return f
        cases = [("poisoned FUSECTRL", bad_after(CTRL, 0xBADF1701)), ("dead FUSECTRL", bad_after(CTRL, 0xFFFFFFFF)),
                 ("poisoned FUSEADDR", bad_after(ADDR, 0xBADF1701)), ("dead FUSEADDR", bad_after(ADDR, 0xFFFFFFFF)),
                 ("unanswered FUSECTRL", bad_after(CTRL, 0xBAD00100))]
        for label, f in cases:
            with self.subTest(label):
                bar = Bar(f)
                rc, out = run(bar, die_id=self.dump, d=self.d)
                self.assertEqual(rc, 1)
                self.assertEqual(bar.after_trip(), [], "nothing after the read that showed the fault")
                self.assertTrue(out["card_access_stopped"])
                self.assertIsNone(out["state_unchanged_by_row_read"])
                self.assertIn("not read", out["die_id_error"])
                self.assertNotIn("row_read_watch", out)
                for x in os.listdir(os.path.join(self.d, "s")):
                    os.remove(os.path.join(self.d, "s", x))

    def test_address_that_does_not_latch_ends_all_access(self):
        def f(bar, off, v):
            if bar.cmds >= 40 and off == ADDR and bar.tripped is None:
                bar.trip()
                return (v + 1) & 0x1FF                 # an ordinary wrong row, not a bad word
            return v
        bar = Bar(f)
        rc, out = run(bar, die_id=self.dump, d=self.d)
        self.assertEqual(rc, 1)
        self.assertEqual(bar.after_trip(), [])
        self.assertIn("not read", out["die_id_error"])

    def test_timeout_ends_all_access(self):
        def f(bar, off, v):
            if bar.cmds >= 40 and off == CTRL:
                if bar.tripped is None:
                    bar.trip()
                return BUSY
            return v
        bar = Bar(f)
        rc, out = run(bar, die_id=self.dump, d=self.d)
        self.assertEqual(rc, 1)
        self.assertIn("timeout", out["rows_error"])
        self.assertTrue(all(x == ("r", CTRL) for x in bar.after_trip()), "after the first busy read: polls only")
        self.assertIn("not read", out["die_id_error"])

    def test_busy_after_the_passes_is_unusable(self):
        def f(bar, off, v):
            if bar.cmds >= 1024 and off == CTRL and bar.tripped is None and bar.log[-1] == ("r", DATA):
                bar.trip()
                return BUSY
            return v
        bar = Bar(f)
        rc, out = run(bar, die_id=self.dump, d=self.d)
        self.assertEqual(rc, 1)
        self.assertIn("busy after", out["rows_error"])
        self.assertIsNone(out["state_unchanged_by_row_read"])
        self.assertNotIn("row_read_watch", out)
        self.assertEqual(bar.after_trip(), [])

    def test_passes_that_differ_stop_before_the_die_id(self):
        def f(bar, off, v):
            if off == DATA and bar.cmds == 700:        # one row reads differently in the second pass
                return v ^ 0x100
            return v
        bar = Bar(f)
        rc, out = run(bar, die_id=self.dump, d=self.d)
        self.assertEqual(rc, 1)
        self.assertFalse(out["rows_match"])
        self.assertIn("not read", out["die_id_error"])
        self.assertEqual(bar.cmds, 1024, "no die ID CMD_READ after the passes differed")

    def test_compares_with_the_saved_value(self):
        """FBP_DEFECTIVE reads 0x840 once (the saved survey) and 0x40 on every later read: caught."""
        reads = []

        def f(bar, off, v):
            if off == 0x8205CC:
                reads.append(1)
                return 0x840 if len(reads) == 1 else 0x40
            return v
        rc, out = run(Bar(f), d=self.d)
        self.assertEqual(rc, 1)
        self.assertFalse(out["state_unchanged_by_row_read"])
        self.assertEqual(out["regs"]["FBP_DEFECTIVE"], "0x00000840")

    def test_bad_status_in_the_survey_writes_no_file(self):
        for off, v in ((0x820070, 0xFFFFFFFF), (0x820084, 0xFFFFFFFF), (0x8205CC, 0xBADF1020)):
            with self.subTest(off=hex(off)), tempfile.TemporaryDirectory() as d:
                rc, out = run(Bar(regs={off: v}), d=d)
                self.assertEqual(rc, 3)
                self.assertIsNone(out)

    def test_die_id_only_read_needs_an_idle_end(self):
        def f(bar, off, v):
            if bar.cmds >= 8 and off == CTRL and bar.log[-1] == ("r", DATA):   # the closing check after row 15
                return BUSY
            return v
        bar = Bar(f)
        rc, out = run(bar, rows=False, die_id=self.dump, d=self.d)
        self.assertEqual(rc, 1)
        self.assertIn("busy", out["die_id_error"])
        self.assertNotIn(("w", ADDR), bar.log[-3:], "no address restore after a busy end")


class GateTest(unittest.TestCase):
    def test_latched_gate_touches_nothing(self):
        for trip in ("bad read", "stop"):
            with self.subTest(trip):
                bar = Bar(regs={0x820070: 0xBAD00100})
                gate = vfi_snap.Gate(bar, allow_rows=True)
                if trip == "bad read":
                    with self.assertRaises(vfi_snap.Poisoned):
                        gate.rd(0x820070)
                else:
                    gate.stop("timeout")
                n = len(bar.log)
                for op in (lambda: gate.rd(0x0), lambda: gate.rd(DATA), lambda: gate.wr(ADDR, 1), lambda: gate.wr(CTRL, 1)):
                    with self.assertRaises(vfi_snap.Poisoned):
                        op()
                self.assertEqual(len(bar.log), n, "no access once latched")

    def test_row_data_and_masks_are_not_judged(self):
        bar = Bar(regs={DATA: 0xFFFFFFFF, 0x8200FC: 0xFFFFFFFF})
        gate = vfi_snap.Gate(bar, allow_rows=False)
        self.assertEqual(gate.rd(DATA), 0xFFFFFFFF)
        self.assertEqual(gate.rd(0x8200FC), 0xFFFFFFFF)
        self.assertIsNone(gate.reason)
        with self.assertRaises(RuntimeError):
            gate.wr(ADDR, 1)                          # no rows asked for: no writes at all


class SnapEntry(unittest.TestCase):
    def test_ext_cli_flag_defaults_false_and_sets_true(self):
        seen = []
        old_lock, old_main, old_argv = vfi_snap.take_card_lock, vfi_snap._main, sys.argv
        fd_r, fd_w = os.pipe()
        os.close(fd_w)
        try:
            def fake_lock():
                return os.dup(fd_r)
            def fake_main(a):
                seen.append(a.ext)
                return 0
            vfi_snap.take_card_lock, vfi_snap._main = fake_lock, fake_main
            sys.argv = ["vfi_snap.py", "--bdf", BDF]
            self.assertEqual(vfi_snap.main(), 0)
            sys.argv = ["vfi_snap.py", "--bdf", BDF, "--ext"]
            self.assertEqual(vfi_snap.main(), 0)
        finally:
            os.close(fd_r)
            vfi_snap.take_card_lock, vfi_snap._main, sys.argv = old_lock, old_main, old_argv
        self.assertEqual(seen, [False, True])

    def test_no_override_of_the_mapping_on_the_command_line(self):
        old = sys.argv
        sys.argv = ["vfi_snap.py", "--bdf", BDF, "--resource", "/tmp/x"]
        try:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                vfi_snap.main()
        finally:
            sys.argv = old

    def test_card_lock_refuses_a_second_holder(self):
        d = tempfile.mkdtemp(prefix="snaplock-")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, True))
        old = cardlock.LOCK_PATH
        cardlock.LOCK_PATH = os.path.join(d, "card.lock")
        self.addCleanup(setattr, cardlock, "LOCK_PATH", old)
        if os.geteuid() != 0:
            with self.assertRaises(vc.BenchStop):
                vfi_snap.take_card_lock()
            return
        fd = vfi_snap.take_card_lock()
        try:
            with self.assertRaises(vc.BenchStop):
                vfi_snap.take_card_lock()
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
