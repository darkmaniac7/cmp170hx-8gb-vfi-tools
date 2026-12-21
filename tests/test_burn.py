"""tools/burn: offline checks and every refusal and fault path of the burner, on a simulated fuse controller.

No PCI device is opened. Run: python3 -I tests/test_burn.py
The fixture card is synthetic (tools/fuseplan/tests/make_cases.py, case C03) and its plan is fuseplan's export.
"""
import argparse
import builtins
import contextlib
import copy
import datetime
import errno
import hashlib
import io
import json
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
_TESTS_DIR_G = os.path.dirname(os.path.abspath(__file__))
if _TESTS_DIR_G not in sys.path:
    sys.path.insert(0, _TESTS_DIR_G)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "burn"))
import ffcheck as fc  # noqa: E402
import ffmacro as fm  # noqa: E402
import vfi_burn as vb  # noqa: E402

FIX = os.path.join(HERE, "burn_fixtures")
SNAP_PATH = os.path.join(FIX, "synth-snap.json")
PLAN_PATH = os.path.join(FIX, "synth-plan.json")
IDLE = 0xE0040000
BUSY = 0xE00C0000


def load(path):
    with open(path) as f:
        return json.load(f)


class FakeCard:
    """A GA100 fuse controller held in the write window, with one-time-programmable rows (bits only go 0 -> 1).

    Indexable by 32-bit word like the memoryview the burner uses. Faults are injected through attributes."""

    def __init__(self, rows, **kw):
        self.otp = dict(rows)
        self.reg = {fm.PMC_BOOT_0: 0x170000A1, fm.FUSECTRL: IDLE, fm.FUSEADDR: 0x1FB, fm.FUSEDATA: 0,
                    fm.FUSEWDATA: 0, fm.EN_SW_OVERRIDE: 0, fm.DEBUGCTRL: 0, fm.CRC_STATUS: 0x55,
                    fm.EFP_STATUS: 0, fm.DSOV_STATUS: 0, fm.PLM_FC: 0xFFFFFFFF, fm.WDATA_WR_SECURE: 1,
                    fm.SBFE_SHADOW: 0}
        self.busy_reads = 2          # FUSECTRL reads busy this many times after a command
        self.busy = 0
        self.poison_program_row = None
        self.hang_program_row = None
        self.weak_program_row = None
        self.crc_after_row = None
        self.dsov_after_sense = 0
        self.efp_after_sense = 1
        self.hang_read_row = None
        self.after_program = None    # (row, register, [values]): reads of that register after the row is programmed
        self.on_arm = None           # called when SBFE_SHADOW is written
        self.ignore = set()          # registers whose writes are dropped
        self.programs, self.commands = [], []
        self.reads_after_poison = 0
        self.poisoned = False
        self.otp_done = set()
        self.on_command = None       # called as on_command(card, command, address) on every FUSECTRL command
        self.read_addrs = []
        for k, v in kw.items():
            setattr(self, k, v)

    def __getitem__(self, i):
        off = i * 4
        if self.poisoned:
            self.reads_after_poison += 1
            return self.reg.get(off, 0) if off == fm.FUSEDATA else 0xBADF1701
        if self.after_program and self.after_program[0] in self.otp_done and off == self.after_program[1] \
                and self.after_program[2]:
            return self.after_program[2].pop(0)
        if off == fm.FUSECTRL:
            if self.busy:
                self.busy -= 1 if self.busy > 0 else 0
                return BUSY
            return IDLE
        return self.reg.get(off, 0)

    def __setitem__(self, i, val):
        off = i * 4
        if self.poisoned:
            self.reads_after_poison += 1
            return
        if off in self.ignore:
            return
        if off in (fm.SBFE_SHADOW, fm.WDATA_WR_SECURE) and self.reg[fm.EN_SW_OVERRIDE] != 1:
            return                   # shadow gates take writes only with the software override on
        if off == fm.SBFE_SHADOW and self.on_arm:
            self.on_arm(self)
        if off != fm.FUSECTRL:
            self.reg[off] = val
            return
        self.commands.append(val)
        addr = self.reg[fm.FUSEADDR]
        self.busy = self.busy_reads
        if self.on_command:
            self.on_command(self, val, addr)
        if val == fm.CMD_READ:
            self.read_addrs.append(addr)
        if val == fm.CMD_READ:
            self.reg[fm.FUSEDATA] = self.otp.get(addr, 0)
            if addr == self.hang_read_row:
                self.busy = -1
        elif val == fm.CMD_SENSE:
            self.reg[fm.EFP_STATUS] = self.efp_after_sense
            self.reg[fm.SBFE_SHADOW] = 1
            self.reg[fm.DSOV_STATUS] = self.dsov_after_sense
        elif val == fm.CMD_PROGRAM:
            armed = (self.reg[fm.SBFE_SHADOW] == 0 and self.reg[fm.WDATA_WR_SECURE] == 0 and
                     self.reg[fm.DSOV_STATUS] == 0 and self.reg[fm.EN_SW_OVERRIDE] == 1)
            if not armed or addr == self.poison_program_row:
                self.poisoned = True
                return
            if addr == self.hang_program_row:
                self.busy = -1
                return
            w = self.reg[fm.FUSEWDATA]
            if addr == self.weak_program_row:
                w &= ~(1 << (w.bit_length() - 1))     # one bit did not take
            self.otp[addr] = self.otp.get(addr, 0) | w
            self.otp_done.add(addr)
            self.programs.append((addr, self.reg[fm.FUSEWDATA]))
            if addr == self.crc_after_row:
                self.reg[fm.CRC_STATUS] = 0x77


def noop(_s):
    pass


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        self.t += 0.001
        return self.t


class Base(unittest.TestCase):
    def setUp(self):
        self.snap_obj = load(SNAP_PATH)
        self.plan_obj = load(PLAN_PATH)
        self.snap = fc.load_snapshot(self.snap_obj)
        self.plan = fc.load_plan(self.plan_obj)
        self.res = fc.check_plan(self.snap, self.plan)
        self.assertEqual(self.res["errors"], [])

    def card(self, **kw):
        return FakeCard(self.snap["rows"], **kw)

    def run_session(self, card, mode="burn", plan=None, **kw):
        log = []
        bar = fm.Bar0(card)
        rc = vb.session(bar, plan or self.plan, self.snap, self.res, mode, log=log.append, sleep=noop,
                        clock=Clock(), **kw)
        return rc, log, bar


# ---------------------------------------------------------------- offline checks

class CheckTest(Base):
    def errors(self, snap_obj=None, plan_obj=None):
        try:
            snap = fc.load_snapshot(snap_obj or self.snap_obj)
            plan = fc.load_plan(plan_obj or self.plan_obj)
        except fc.PlanError as e:
            return ["LOAD: %s" % e]
        return fc.check_plan(snap, plan)["errors"]

    def test_fixture_plan_passes_and_reaches_targets(self):
        s = self.res["summary"]
        self.assertEqual((s["sm_ceiling_after"], s["fbp_after"], s["gib_after"]), (126, 0x840, 80))
        self.assertEqual(set(s["pcie_after"].values()), {0})
        self.assertEqual([r["word"] for r in self.plan["records"]][7:12],
                         [0x80070141, 0x06010181, 0x018001C1, 0x18000501, 0x420004C1])

    def plan_with(self, fn):
        p = copy.deepcopy(self.plan_obj)
        fn(p)
        return p

    def snap_with(self, fn):
        s = copy.deepcopy(self.snap_obj)
        fn(s)
        return s

    def assertRefused(self, errs, needle):
        self.assertTrue(errs, "expected a refusal containing %r" % needle)
        self.assertTrue(any(needle in e for e in errs), "%r not in %s" % (needle, errs))

    def test_plan_tampering_is_refused(self):
        def flip_data(p):
            r = p["burn"][3]
            w = int(r["record"], 16) ^ (1 << 20)
            r["record"] = "%#010x" % w
        self.assertRefused(self.errors(plan_obj=self.plan_with(flip_data)), "decodes to")

        def consistent_flip(p):           # word, new value and fields all agree, but it is not the target
            r = p["burn"][3]
            new = int(r["new"], 16) ^ 0x0001
            r["new"] = "%#06x" % new
            r["record"] = "%#010x" % fc.encode(r["chain"], r["block"], new)
        self.assertRefused(self.errors(plan_obj=self.plan_with(consistent_flip)), "target")

        def bit5(p):
            p["burn"][0]["record"] = "%#010x" % (int(p["burn"][0]["record"], 16) | 0x20)
        self.assertRefused(self.errors(plan_obj=self.plan_with(bit5)), "bit 5")

        def old_wrong(p):
            p["burn"][2]["old"] = "0x1234"
        self.assertRefused(self.errors(plan_obj=self.plan_with(old_wrong)), "not the replayed")

        def into_used(p):
            for r in p["burn"]:
                r["row"] -= 40
        self.assertRefused(self.errors(plan_obj=self.plan_with(into_used)), "not blank")

        def swap_rows(p):
            p["burn"][0]["row"], p["burn"][1]["row"] = p["burn"][1]["row"], p["burn"][0]["row"]
        self.assertRefused(self.errors(plan_obj=self.plan_with(swap_rows)), "no gaps")

        def dup_row(p):
            p["burn"][1]["row"] = p["burn"][0]["row"]
        self.assertTrue(self.errors(plan_obj=self.plan_with(dup_row)))

        def outside(p):
            p["burn"][-1]["row"] = 487
        self.assertRefused(self.errors(plan_obj=self.plan_with(outside)), "outside the FF rows")

        def block8_early(p):              # GPC block (8) must be the last compute record
            b = p["burn"]
            i8 = [i for i, r in enumerate(b) if (r["chain"], r["block"]) == (1, 8)][0]
            rows = [r["row"] for r in b]
            b.insert(0, b.pop(i8))
            for r, row in zip(b, rows):
                r["row"] = row
        self.assertRefused(self.errors(plan_obj=self.plan_with(block8_early)), "last compute")

        def block19_early(p):
            b = p["burn"]
            i19 = [i for i, r in enumerate(b) if (r["chain"], r["block"]) == (1, 19)][0]
            first_mem = [i for i, r in enumerate(b) if (r["chain"], r["block"]) == (1, 5)][0]
            rows = [r["row"] for r in b]
            b.insert(first_mem, b.pop(i19))
            for r, row in zip(b, rows):
                r["row"] = row
        self.assertRefused(self.errors(plan_obj=self.plan_with(block19_early)), "last memory")

        def pcie_first(p):
            b = p["burn"]
            rows = [r["row"] for r in b]
            b.insert(0, b.pop())
            for r, row in zip(b, rows):
                r["row"] = row
        self.assertRefused(self.errors(plan_obj=self.plan_with(pcie_first)), "lab's order")

        def unlisted_field(p):
            p["burn"][0]["fields"] = []
        self.assertRefused(self.errors(plan_obj=self.plan_with(unlisted_field)), "does not list")

        def nvlink(p):
            p["groups"].append("nvlink")
        self.assertRefused(self.errors(plan_obj=self.plan_with(nvlink)), "never burns")

        def sku(p):
            p["sku"] = "10gb"
        self.assertRefused(self.errors(plan_obj=self.plan_with(sku)), "8 GB plans only")

        def extra_key(p):
            p["force"] = True
        self.assertRefused(self.errors(plan_obj=self.plan_with(extra_key)), "does not know")

        def target(p):
            p["targets"]["fbp_disable"] = "0x800"
        self.assertRefused(self.errors(plan_obj=self.plan_with(target)), "target")

        def drop_group(p):
            p["groups"].remove("pcie")
        self.assertRefused(self.errors(plan_obj=self.plan_with(drop_group)), "targets name")

        def changes_nothing(p):
            r = p["burn"][0]
            r["new"] = r["old"]
            r["record"] = "%#010x" % fc.encode(r["chain"], r["block"], int(r["old"], 16))
        self.assertRefused(self.errors(plan_obj=self.plan_with(changes_nothing)), "changes nothing")

    def test_records_that_touch_kept_bits_are_refused(self):
        def devid(p):                     # rewrite DEVIDA through a plausible-looking record
            p["burn"].append({"row": p["burn"][-1]["row"] + 1, "chain": 2, "block": 37, "old": "0x4184",
                              "new": "0x416a", "record": "%#010x" % fc.encode(2, 37, 0x416A),
                              "fields": ["pcie_devida"]})
        self.assertRefused(self.errors(plan_obj=self.plan_with(devid)), "belongs to no field")

        def nvdec(p):                     # block 8 bits 11-15 are NVDEC: the planner never changes them
            r = [r for r in p["burn"] if (r["chain"], r["block"]) == (1, 8)][0]
            new = int(r["new"], 16) & ~(1 << 11)
            r["new"] = "%#06x" % new
            r["record"] = "%#010x" % fc.encode(1, 8, new)
        self.assertRefused(self.errors(plan_obj=self.plan_with(nvdec)), "belongs to no field")

        def gen3_bit1(p):                 # ffcalc's old Gen3 record also cleared block 39 bit 1
            r = [r for r in p["burn"] if (r["chain"], r["block"]) == (2, 39)][0]
            r["new"], r["record"] = "0x0580", "%#010x" % fc.encode(2, 39, 0x0580)
        self.assertRefused(self.errors(plan_obj=self.plan_with(gen3_bit1)), "belongs to no field")

    def test_bad_snapshots_are_refused(self):
        cases = [
            (lambda s: s.update(rows_match=False), "rows_match"),
            (lambda s: s.update(rows_error="CMD_READ timeout"), "rows_error"),
            (lambda s: s.update(state_unchanged_by_row_read=False), "changed during"),
            (lambda s: s.update(die_id_match=False), "die ID"),
            (lambda s: s["identity"].update(device="0x2082"), "0x20c2"),
            (lambda s: s["regs"].update(DSOV="0x00000000"), "not taken cold"),
            (lambda s: s["regs"].update(CRC_STATUS="0x00000044"), "CRC_STATUS"),
            (lambda s: s["regs"].update(DEBUGCTRL="0x00000001"), "DEBUGCTRL"),
            (lambda s: s["regs"].update(PMC_BOOT_0="0x00000000"), "GA100"),
            (lambda s: s["regs"].pop("OPT_PCIE_BOOT_GEN23_DIS"), "lacks registers"),
            (lambda s: s["rows"].pop(), "512 rows"),
            (lambda s: s["rows"].__setitem__(5, "123"), "hex"),
            (lambda s: s["regs"].update(GPC_DISABLE="0x00000003"), "replay to"),
            (lambda s: s["regs"].update(OPT_PCIE_BOOT_GEN3_DIS="0x00000000"), "replay to"),
            (lambda s: s["regs"].update(OPT_PCIE_MAGIC_BITS_D="0x00000000"), "block 47"),
            (lambda s: s["regs"].update(FBIO_DEFECTIVE="0x00000000"), "pair expansion"),
            (lambda s: s["rows"].__setitem__(230, "0xdeadbeef"), "bit 5"),
            (lambda s: s.pop("row_read_watch"), "held still"),
            (lambda s: s["row_read_watch"].remove("FBP_DEFECTIVE"), "held still"),
        ]
        for fn, needle in cases:
            with self.subTest(needle=needle):
                self.assertRefused(self.errors(snap_obj=self.snap_with(fn)), needle)

    def test_defective_unit_never_enabled(self):
        # mark an extra TPC defective in the card's read: the plan (made without it) no longer reaches the target
        def more_defects(s):
            s["per_gpc"]["tpc_defective"][2] = "0x3"
        self.assertRefused(self.errors(snap_obj=self.snap_with(more_defects)), "target")


    def node_plan(self, snap_obj, groups=None):
        """The planner's own plan for a changed snapshot (needs Node)."""
        if not shutil.which("node"):
            self.skipTest("Node not found")
        import subprocess
        g = {"compute": True, "memory": True, "pcie": True, "nvlink": False, "sys_pipe": False}
        g.update(groups or {})
        r = subprocess.run(["node", os.path.join(HERE, "..", "tools", "burn", "fuseplan_export.js"),
                            os.path.join(HERE, "..", "tools", "fuseplan", "fuseplan.html"), "-", json.dumps(g)],
                           input=json.dumps(snap_obj).encode(), capture_output=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        return json.loads(r.stdout)

    def test_layout_rules(self):
        self.assertRefused(self.errors(snap_obj=self.snap_with(lambda s: s["regs"].update(IFF_RECORD="0x01fb0100"))),
                           "IFF start")
        self.assertRefused(self.errors(snap_obj=self.snap_with(lambda s: s["regs"].pop("IFF_RECORD"))), "lacks")
        self.assertRefused(self.errors(snap_obj=self.snap_with(lambda s: s["rows"].__setitem__(487, "0x00000201"))),
                           "row 487")
        self.assertRefused(self.errors(snap_obj=self.snap_with(lambda s: s["regs"].update(FUSECTRL="0xe00c0000"))),
                           "idle")
        self.assertRefused(self.errors(snap_obj=self.snap_with(lambda s: s.update(die_id_error="timeout"))), "die ID")

        def gap(p):
            for r in p["burn"][1:]:
                r["row"] += 1
        self.assertRefused(self.errors(plan_obj=self.plan_with(gap)), "no gaps")

        def late_start(p):
            for r in p["burn"]:
                r["row"] += 1
        self.assertRefused(self.errors(plan_obj=self.plan_with(late_start)), "no gaps")

        def pcie_order(p):
            b = p["burn"]
            rows = [r["row"] for r in b[-3:]]
            b[-3:] = b[-3:][::-1]
            for r, row in zip(b[-3:], rows):
                r["row"] = row
        self.assertRefused(self.errors(plan_obj=self.plan_with(pcie_order)), "block order")

    def test_duplicate_json_keys(self):
        with self.assertRaises(fc.PlanError):
            fc.parse_json(b'{"sku": "8gb", "sku": "10gb"}')

    def test_shared_block_8_cannot_carry_an_unplanned_group(self):
        def compute_pcie_only(p):
            b = p["burn"]
            keep = [r for r in b if not (r["chain"] == 1 and r["block"] in (5, 6, 7, 19, 20))]
            start = b[0]["row"]
            for i, r in enumerate(keep):
                r["row"] = start + i
            p["burn"] = keep
            p["groups"] = ["compute", "pcie"]
            for k in ("fbio_disable", "fbpa_disable", "rop_l2_disable", "fbp_disable"):
                p["targets"].pop(k)
        self.assertEqual(self.errors(plan_obj=self.plan_with(compute_pcie_only)), [])

        def fbpa_rides_along(p):          # block 8 bits 0-2 are FBPA bits 21-23: memory, not compute
            compute_pcie_only(p)
            r = [r for r in p["burn"] if (r["chain"], r["block"]) == (1, 8)][0]
            new = int(r["new"], 16) ^ 0x1
            r["new"], r["record"] = "%#06x" % new, "%#010x" % fc.encode(1, 8, new)
            r["fields"].append("fbpa_disable")
        self.assertRefused(self.errors(plan_obj=self.plan_with(fbpa_rides_along)), "memory group")

    def test_dead_gpc_and_unproven_memory(self):
        def dead_gpc(s):
            s["per_gpc"]["tpc_defective"][2] = "0xff"
            s["sm_ceiling_nondefective"] -= 16
        snap = self.snap_with(dead_gpc)
        self.assertRefused(self.errors(snap_obj=snap, plan_obj=self.node_plan(snap)), "all 8 TPCs off")

        def dead_pes(s):
            s["regs"]["PES_DEFECTIVE"] = "0x000001c0"   # all three PES of GPC 2, which stays on
        snap = self.snap_with(dead_pes)
        self.assertRefused(self.errors(snap_obj=snap, plan_obj=self.node_plan(snap)), "all 3 PES off")

        def eleven_fbps(s):
            s["regs"]["FBP_DEFECTIVE"] = "0x00000800"
            for k in ("FBIO_DEFECTIVE", "FBPA_DEFECTIVE", "ROP_L2_DEFECTIVE"):
                s["regs"][k] = "%#010x" % fc.pair_expand(0x800)
        snap = self.snap_with(eleven_fbps)
        self.assertRefused(self.errors(snap_obj=snap, plan_obj=self.node_plan(snap)), "80 GB")
        # memory ticked but nothing to change: a card already at a layout the lab never burned (one FBIO slice of an
        # already disabled FBP left on). The memory rules must not apply: the plan has no memory record.
        def at_odd_layout(s):
            rows = [int(x, 16) for x in s["rows"]]
            r5 = [r for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1)
                  if rows[r] and not fc.has_bit5(rows[r]) and fc.decode(rows[r])[:2] == (1, 5)][-1]
            c, b, d = fc.decode(rows[r5])
            s["rows"][r5] = "%#010x" % fc.encode(c, b, d & ~(1 << 5))      # chain 1 bit 85 = FBIO bit 2
            fbio = int(s["regs"]["FBIO_DISABLE"], 16) & ~(1 << 2)
            s["regs"]["FBIO_DISABLE"] = s["regs"]["FBIO_DEFECTIVE"] = "%#010x" % fbio
            for k, v in (("FBP_DEFECTIVE", "FBP_DISABLE"), ("FBPA_DEFECTIVE", "FBP_R_820368"),
                         ("ROP_L2_DEFECTIVE", "ROP_L2_DISABLE")):
                s["regs"][k] = s["regs"][v]
        snap = self.snap_with(at_odd_layout)
        plan = self.node_plan(snap)
        self.assertIn("memory", plan["groups"])
        self.assertFalse(any(r["chain"] == 1 and r["block"] in (5, 6, 7, 19, 20) for r in plan["burn"]))
        self.assertEqual(self.errors(snap_obj=snap, plan_obj=plan), [])

    def test_fuseplan_crosscheck(self):
        log = []
        with open(SNAP_PATH, "rb") as f:
            raw = f.read()
        self.assertFalse(vb.fuseplan_crosscheck(raw, self.plan, log.append, html="/nonexistent/fuseplan.html"))
        self.assertTrue(any("cannot run" in x for x in log), "a skipped cross-check is a refusal")
        if not shutil.which("node"):
            self.skipTest("Node not found")
        self.assertTrue(vb.fuseplan_crosscheck(raw, self.plan, log.append), log)
        other = copy.deepcopy(self.plan)
        other["records"][0]["word"] ^= 1 << 31
        self.assertFalse(vb.fuseplan_crosscheck(raw, other, log.append))
        s = json.loads(raw)
        s["per_gpc"]["tpc_defective"][3] = "0x3"   # the planner reads these bytes, not the path
        self.assertFalse(vb.fuseplan_crosscheck(json.dumps(s).encode(), self.plan, log.append))


# ---------------------------------------------------------------- the session on a fake card

class SessionTest(Base):
    def merged(self, n=None):
        rows = dict(self.snap["rows"])
        for r in self.plan["records"][:n]:
            rows[r["row"]] = r["word"]
        return rows

    def test_arm_check_programs_nothing(self):
        card = self.card()
        rc, log, bar = self.run_session(card, "arm-check")
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)
        self.assertEqual(card.otp, self.snap["rows"])
        self.assertTrue(any("ARMED" in x for x in log))
        self.assertEqual({o for o, _ in bar.writes}, {fm.EN_SW_OVERRIDE, fm.FUSEADDR, fm.FUSECTRL, fm.SBFE_SHADOW,
                                                      fm.WDATA_WR_SECURE})

    def test_full_burn_in_plan_order(self):
        card = self.card()
        rc, log, bar = self.run_session(card)
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertEqual(card.programs, [(r["row"], r["word"]) for r in self.plan["records"]])
        self.assertEqual(card.otp, self.merged())
        self.assertIn("test row", "\n".join(x for x in log if x.startswith("row %3d" % self.plan["records"][0]["row"])))
        self.assertFalse({o for o, _ in bar.writes} - set(fm.WRITE_ALLOW))
        self.assertNotIn(fm.DEBUGCTRL, {o for o, _ in bar.writes})

    def test_test_row_only_then_resume(self):
        card = self.card()
        rc, log, _ = self.run_session(card, test_row_only=True)
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertEqual(len(card.programs), 1)
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertEqual(len(card.programs), len(self.plan["records"]))
        self.assertEqual(card.otp, self.merged())
        rc, log, _ = self.run_session(card)        # a third run finds everything done
        self.assertEqual(rc, vb.RC_OK)
        self.assertTrue(any("already on the card" in x for x in log))
        self.assertEqual(len(card.programs), len(self.plan["records"]))

    def test_prompts(self):
        card = self.card()
        rc, log, _ = self.run_session(card, confirm=lambda pending: False)
        self.assertEqual((rc, card.programs), (vb.RC_ABORTED, []))
        self.assertEqual(card.reg[fm.SBFE_SHADOW], 1, "declined before arming")
        seen = []

        def step(rec):
            seen.append(rec["row"])
            return len(seen) <= 3
        rc, log, _ = self.run_session(card, step_confirm=step)
        self.assertEqual(rc, vb.RC_ABORTED)
        self.assertEqual(len(card.programs), 3)
        self.assertEqual(card.otp, self.merged(3))

    def test_not_in_the_window_writes_nothing(self):
        for reg, val in ((fm.DSOV_STATUS, 1), (fm.DEBUGCTRL, 1), (fm.PLM_FC, 0xFFFFFEFE), (fm.CRC_STATUS, 0x44),
                         (fm.PMC_BOOT_0, 0x12345678)):
            with self.subTest(reg=hex(reg)):
                card = self.card()
                card.reg[reg] = val
                rc, log, bar = self.run_session(card)
                self.assertEqual(rc, vb.RC_WINDOW, log)
                self.assertEqual(bar.writes, [])

    def test_poisoned_at_start_reads_once(self):
        card = self.card()
        card.poisoned = True
        bar = fm.Bar0(card)
        rc = vb.session(bar, self.plan, self.snap, self.res, "burn", log=lambda *_: None, sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_FAULT)
        self.assertEqual(card.reads_after_poison, 1)
        self.assertEqual(bar.writes, [])

    def test_bad_status_value_is_poison(self):
        card = self.card()
        card.reg[fm.CRC_STATUS] = 0xBAD00100
        rc, log, bar = self.run_session(card)
        self.assertEqual(rc, vb.RC_FAULT)
        self.assertEqual(bar.writes, [])
        self.assertTrue(bar.latched)

    def test_sense_and_override_failures(self):
        card = self.card(dsov_after_sense=1)
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_WINDOW, log)
        self.assertEqual(card.programs, [])
        card = self.card(ignore={fm.EN_SW_OVERRIDE})
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertNotIn(fm.CMD_SENSE, card.commands)

    def test_window_closes_after_sense(self):
        card = self.card()
        orig = card.__setitem__

        def setitem(i, val):
            orig(i, val)
            if i * 4 == fm.FUSECTRL and val == fm.CMD_SENSE:
                card.reg[fm.PLM_FC] = 0xFFFFFEFE
        card.__class__ = type("C", (FakeCard,), {"__setitem__": lambda s, i, v: setitem(i, v)})
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_WINDOW, log)
        self.assertEqual(card.programs, [])

    def test_wrong_card(self):
        card = self.card()
        card.otp[9] ^= 0x100
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_WRONG_CARD, log)
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)
        self.assertFalse(any("%#x" % card.otp[9] in x for x in log), "die ID values must not be printed")

    def test_live_rows_must_match_the_snapshot(self):
        for row, val in ((100, 0x1), (230, 0x0), (self.plan["records"][0]["row"], 0x10000041),
                         (487, 0x201)):
            with self.subTest(row=row):
                card = self.card()
                card.otp[row] = val if val else 0
                if row == 230:
                    card.otp[row] = 0
                rc, log, _ = self.run_session(card)
                self.assertEqual(rc, vb.RC_REFUSED, log)
                self.assertNotIn(fm.CMD_PROGRAM, card.commands)

    def test_burned_rows_must_be_a_prefix(self):
        card = self.card()
        r = self.plan["records"][1]
        card.otp[r["row"]] = r["word"]
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_REFUSED, log)
        self.assertEqual(card.programs, [])

    def test_faults_during_the_burn_stop_it(self):
        recs = self.plan["records"]
        k = 4
        cases = {"poison_program_row": vb.RC_FAULT, "hang_program_row": vb.RC_FAULT,
                 "weak_program_row": vb.RC_FAULT, "crc_after_row": vb.RC_FAULT}
        for attr, want in cases.items():
            with self.subTest(fault=attr):
                card = self.card(**{attr: recs[k]["row"]})
                rc, log, bar = self.run_session(card)
                self.assertEqual(rc, want, log)
                done = [r for r, _ in card.programs]
                self.assertEqual(done, [r["row"] for r in recs[:k + (0 if attr in ("poison_program_row",
                                                                                   "hang_program_row") else 1)]])
                self.assertTrue(any(x.startswith("STOP") for x in log))
                if attr == "poison_program_row":
                    self.assertEqual(card.reads_after_poison, 1, "one read sees the poison, then nothing")

    def test_fault_after_the_last_row(self):
        card = self.card(crc_after_row=self.plan["records"][-1]["row"])
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertEqual(len(card.programs), len(self.plan["records"]))

    def test_hang_reports_the_timeout(self):
        card = self.card(hang_program_row=self.plan["records"][0]["row"])
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_FAULT)
        self.assertTrue(any("did not return to idle" in x for x in log), log)

    def armed_card(self, rows):
        card = FakeCard(rows, busy_reads=0)
        bar = fm.Bar0(card)
        fm.enable_sw_override(bar)
        fm.sense(bar, sleep=noop, clock=Clock())
        fm.arm(bar)
        return card, bar

    def test_program_row_alone(self):
        r = self.plan["records"][0]
        rows = dict(self.snap["rows"])
        rows[r["row"]] = 0x40                        # part of the record, but the compare saw a blank row
        card, bar = self.armed_card(rows)
        with self.assertRaises(fm.FuseError) as cm:
            fm.program_row(bar, r["row"], r["word"], sleep=noop, clock=Clock())
        self.assertIn("at the row compare", str(cm.exception))
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)
        self.assertEqual(fm.program_row(bar, r["row"], r["word"], sleep=noop, clock=Clock(), expect=0x40), "completed")
        self.assertEqual(card.otp[r["row"]], r["word"])
        for bad in (0x80000000, r["word"]):          # foreign bits, or the whole record: refused before any access
            card, bar = self.armed_card(dict(self.snap["rows"]))
            n = len(card.commands)
            with self.assertRaises(fm.FuseError):
                fm.program_row(bar, r["row"], r["word"], sleep=noop, clock=Clock(), expect=bad)
            self.assertEqual(len(card.commands), n)
        rows[r["row"]] = r["word"]                   # already the record, but the compare saw it blank: a fault
        card, bar = self.armed_card(rows)
        with self.assertRaises(fm.FuseError):
            fm.program_row(bar, r["row"], r["word"], sleep=noop, clock=Clock())
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)

    def test_exact_write_sequence(self):
        """The writes a burn makes are the lab's sequence and nothing else."""
        card = self.card()
        rc, log, bar = self.run_session(card)
        self.assertEqual(rc, vb.RC_OK, log)
        w = [(o, v) for o, v in bar.writes if not (o == fm.FUSECTRL and v == fm.CMD_READ) and o != fm.FUSEADDR]
        want = [(fm.EN_SW_OVERRIDE, 1), (fm.FUSECTRL, fm.CMD_SENSE), (fm.SBFE_SHADOW, 0), (fm.WDATA_WR_SECURE, 0)]
        for r in self.plan["records"]:
            want += [(fm.FUSEWDATA, r["word"]), (fm.FUSECTRL, fm.CMD_PROGRAM)]
        self.assertEqual(w, want)
        # every PROGRAM is preceded by FUSEADDR = its row
        for i, (o, v) in enumerate(bar.writes):
            if (o, v) == (fm.FUSECTRL, fm.CMD_PROGRAM):
                self.assertEqual(bar.writes[i - 2][0], fm.FUSEADDR)
                self.assertIn(bar.writes[i - 2][1], {r["row"] for r in self.plan["records"]})


    def test_arm_check_on_a_fully_burned_card_still_arms(self):
        card = FakeCard(self.merged())
        bar = fm.Bar0(card, no_program=True)
        log = []
        rc = vb.session(bar, self.plan, self.snap, self.res, "arm-check", log=log.append, sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertEqual(card.reg[fm.SBFE_SHADOW], 0, "armed")
        self.assertTrue(any("ARMED" in x and "0 record(s) pending" in x for x in log), log)
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)

    def test_arm_check_mapping_cannot_program(self):
        mem = memoryview(bytearray(0x1000000)).cast("I")
        bar = fm.Bar0(mem, no_program=True)
        for off, val in ((fm.FUSECTRL, fm.CMD_PROGRAM), (fm.FUSEWDATA, 0x1)):
            with self.assertRaises(fm.WriteRefused):
                bar.wr(off, val)
        bar.wr(fm.FUSECTRL, fm.CMD_READ)

    def test_unknown_mode_touches_nothing(self):
        card = self.card()
        with self.assertRaises(ValueError):
            vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "brun", log=lambda *_: None)
        self.assertEqual(card.commands, [])

    def test_partial_row(self):
        r = self.plan["records"][0]
        rows = dict(self.snap["rows"])
        rows[r["row"]] = r["word"] & 0xFFFF            # the low half took
        card = FakeCard(rows)
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_REFUSED, log)
        self.assertTrue(any("--complete-partial" in x for x in log))
        self.assertTrue(any("Do NOT cold-boot" in x for x in log), log)
        self.assertFalse(any("cold-boot, take a cold snapshot" in x for x in log), log)
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)
        rc, log, _ = self.run_session(card, complete_partial=True)
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertEqual(card.otp, self.merged(1), "that one row only")
        self.assertTrue(any("completed" in x for x in log))
        self.assertTrue(any("cold-boot and verify before burning the rest" in x for x in log), log)
        # the partial word changes between the compare and the PROGRAM: a fault, nothing programmed
        rows = dict(self.snap["rows"])
        rows[r["row"]] = r["word"] & 0xFFFF
        card = FakeCard(rows, on_arm=lambda c: c.otp.__setitem__(r["row"], r["word"] & 0x0400FFFF))
        rc, log, _ = self.run_session(card, complete_partial=True)
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertEqual(card.programs, [])
        rows = dict(self.snap["rows"])                  # half-programmed, but not the next row: refused
        far = self.plan["records"][3]
        self.assertNotEqual(far["word"] & 0xFFFF, far["word"])
        rows[far["row"]] = far["word"] & 0xFFFF
        card = FakeCard(rows)
        rc, log, _ = self.run_session(card, complete_partial=True)
        self.assertEqual(rc, vb.RC_REFUSED, log)
        self.assertTrue(any("not the next row" in x for x in log), log)
        self.assertTrue(any("Do NOT cold-boot" in x for x in log), log)
        self.assertFalse(any("cold-boot, take a cold snapshot" in x for x in log), log)
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)

    def test_row_that_changes_after_the_compare_is_a_fault(self):
        r = self.plan["records"][0]
        card = self.card(on_arm=lambda c: c.otp.__setitem__(r["row"], r["word"]))
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertEqual(card.programs, [])

    def test_final_status_is_checked(self):
        last = self.plan["records"][-1]["row"]
        card = self.card(after_program=(last, fm.PLM_FC, [0xFFFFFFFF, 0xFFFFFEFE]))
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertTrue(any("after the last row" in x for x in log), log)

    def test_interrupt_between_rows(self):
        n = []

        def step(rec):
            n.append(rec["row"])
            if len(n) == 3:
                raise KeyboardInterrupt("signal 2")
            return True
        card = self.card()
        rc, log, _ = self.run_session(card, step_confirm=step)
        self.assertEqual(rc, vb.RC_ABORTED, log)
        self.assertEqual(len(card.programs), 2)
        self.assertTrue(any("still armed" in x for x in log), log)

    def test_guard_holds_a_signal_until_the_row_is_done(self):
        g = vb.Guard()
        with self.assertRaises(KeyboardInterrupt):
            with g.critical():
                g._handler(2, None)
                self.assertEqual(g.pending, 2)       # still inside: nothing raised yet
        with self.assertRaises(KeyboardInterrupt):
            g._handler(15, None)                    # outside: raises at once

    def test_more_controller_faults(self):
        cases = [
            ("dead BAR", dict(), {fm.FUSECTRL: None}, vb.RC_FAULT),
            ("read hangs", dict(hang_read_row=9), {}, vb.RC_FAULT),
            ("address does not latch", dict(ignore={fm.FUSEADDR}), {}, vb.RC_FAULT),
            ("WDATA gate does not open", dict(ignore={fm.WDATA_WR_SECURE}), {}, vb.RC_FAULT),
            ("EFP stays 0 after the sense", dict(efp_after_sense=0), {}, vb.RC_WINDOW),
        ]
        for label, kw, regs, want in cases:
            with self.subTest(label):
                card = self.card(**kw)
                if fm.FUSECTRL in regs:
                    card.__class__ = type("Dead", (FakeCard,), {"__getitem__": lambda s, i: 0xFFFFFFFF})
                rc, log, bar = self.run_session(card)
                self.assertEqual(rc, want, log)
                self.assertNotIn(fm.CMD_PROGRAM, card.commands)

    def test_test_row_only_confirms_one_record(self):
        seen = []
        card = self.card()
        rc, log, _ = self.run_session(card, test_row_only=True, confirm=lambda tb: seen.append(len(tb)) or True)
        self.assertEqual((rc, seen, len(card.programs)), (vb.RC_OK, [1], 1))

    def test_journal_never_holds_die_id_values(self):
        d = tempfile.mkdtemp(prefix="burnj-")
        self.addCleanup(shutil.rmtree, d, True)
        for wrong in (False, True):
            card = self.card()
            if wrong:
                card.otp[9] ^= 0x100
            j = vb.Journal(os.path.join(d, "j-%d.jsonl" % wrong))
            rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn", log=lambda *_: None, journal=j,
                            sleep=noop, clock=Clock())
            j.close()
            with open(j.path) as f:
                text = f.read().lower()
            self.assertEqual(rc, vb.RC_WRONG_CARD if wrong else vb.RC_OK)
            for r in fc.DIE_ID_ROWS:
                for v in (self.snap["rows"][r], card.otp[r]):
                    if v > 0xFFFF:
                        self.assertNotIn("%x" % v, text)
            self.assertEqual(oct(os.stat(j.path).st_mode & 0o777), "0o600")

    def test_prompts_need_a_terminal(self):
        old = sys.stdin
        sys.stdin = io.StringIO("BURN 15\n")
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(vb.tty_input("go? "))
        finally:
            sys.stdin = old

    def test_window_closing_before_arm_writes_nothing_more(self):
        card = self.card()
        rc, log, bar = self.run_session(card, confirm=lambda tb: card.reg.__setitem__(fm.CRC_STATUS, 0x44) or True)
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertNotIn(fm.SBFE_SHADOW, {o for o, _ in bar.writes})
        self.assertEqual(card.programs, [])


    def test_in_window_reads_stop_at_row_487(self):
        for mode in ("arm-check", "burn"):
            card = self.card()
            rc, log, bar = self.run_session(card, mode)
            self.assertEqual(rc, vb.RC_OK, log)
            self.assertLess(max(card.read_addrs), 488)
            high = [v for o, v in bar.writes if o == fm.FUSEADDR and v >= 488]
            self.assertTrue(set(high) <= {0x1FB}, "only the saved address goes back")

    def test_signal_during_program_is_held_and_counted(self):
        g = vb.Guard()
        j = []
        card = self.card(on_command=lambda c, cmd, addr: g._handler(2, None) if cmd == fm.CMD_PROGRAM else None)
        rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn", log=j.append, guard=g,
                        journal=lambda ev, **kw: j.append((ev, kw)), sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_ABORTED)
        self.assertEqual(len(card.programs), 1)
        self.assertIn("programmed", [e[0] for e in j if isinstance(e, tuple)])
        self.assertTrue(any(isinstance(x, str) and "1 record(s) programmed" in x and "still armed" in x for x in j), j)

    def test_a_fault_wins_over_a_held_signal(self):
        g = vb.Guard()
        r = self.plan["records"][0]

        def hook(c, cmd, addr):
            if cmd == fm.CMD_READ and addr == r["row"] and c.reg[fm.SBFE_SHADOW] == 0:
                g._handler(2, None)
                c.otp[r["row"]] = r["word"]          # the row changed after the compare
        card = self.card(on_command=hook)
        log = []
        rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn", log=log.append, guard=g, sleep=noop,
                        clock=Clock())
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertEqual(card.programs, [])
        self.assertIsNone(g.pending)
        self.assertTrue(any("at the row compare" in x for x in log), "the fault itself is reported, not the signal")

    def test_signal_during_arming_is_held(self):
        g = vb.Guard()
        card = self.card(on_arm=lambda c: g._handler(15, None))
        j = []
        rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn", log=lambda *_: None, guard=g,
                        journal=lambda ev, **kw: j.append((ev, kw)), sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_ABORTED)
        self.assertEqual(card.programs, [])
        self.assertIn(("interrupted", True), [(e, kw.get("armed")) for e, kw in j])

    def test_journal_failures_never_hide_a_write(self):
        def flaky(bad):
            def j(ev, **kw):
                if ev in bad:
                    raise OSError(28, "No space left on device")
            return j
        for bad in ({"programmed"}, {"fault"}, {"programmed", "status-after", "start"}):
            with self.subTest(bad=sorted(bad)):
                card = self.card(poison_program_row=self.plan["records"][3]["row"] if "fault" in bad else None)
                rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn", log=lambda *_: None,
                                journal=flaky(bad), sleep=noop, clock=Clock())
                self.assertEqual(rc, vb.RC_FAULT)
        card = self.card(dsov_after_sense=1)          # nothing programmed, but EN_SW and the sense were written
        rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn", log=lambda *_: None,
                        journal=flaky({"refused"}), sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_FAULT)


    def test_arm_check_refuses_a_half_programmed_row(self):
        r = self.plan["records"][0]
        rows = dict(self.snap["rows"])
        rows[r["row"]] = r["word"] & 0xFFFF
        card = FakeCard(rows)
        rc, log, bar = self.run_session(card, "arm-check")
        self.assertEqual(rc, vb.RC_REFUSED, log)
        self.assertNotIn(fm.SBFE_SHADOW, {o for o, _ in bar.writes})
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)

    def test_complete_partial_needs_a_partial_row(self):
        for done in (0, 1):              # nothing burned yet / the next row already holds its whole record
            with self.subTest(done=done):
                card = FakeCard(self.merged(done))
                rc, log, _ = self.run_session(card, complete_partial=True)
                self.assertEqual(rc, vb.RC_REFUSED, log)
                self.assertEqual(card.programs, [])

    def test_signal_during_the_sense_is_held(self):
        g = vb.Guard()
        card = self.card(on_command=lambda c, cmd, addr: g._handler(2, None) if cmd == fm.CMD_SENSE else None)
        log = []
        bar = fm.Bar0(card)
        rc = vb.session(bar, self.plan, self.snap, self.res, "burn", log=log.append, guard=g, sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_ABORTED, log)
        self.assertEqual(card.programs, [])
        self.assertNotIn(fm.SBFE_SHADOW, [o for o, _ in bar.writes])
        self.assertIn((fm.FUSECTRL, fm.CMD_SENSE), bar.writes, "the sense finished before the signal was raised")

    def test_interrupt_while_a_fault_unwinds_stays_a_fault(self):
        class Unwind(vb.Guard):
            def critical(self):
                class C:
                    def __enter__(self_):
                        pass

                    def __exit__(self_, *exc):
                        if exc[0] is not None:
                            raise KeyboardInterrupt("signal 2 during the unwind")
                        return False
                return C()
        card = self.card(poison_program_row=self.plan["records"][2]["row"])
        log = []
        rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn", log=log.append, guard=Unwind(),
                        sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertTrue(any("2 record(s) verified" in x for x in log), log)

    def test_arm_failure_programs_nothing(self):
        card = self.card(ignore={fm.SBFE_SHADOW})
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_FAULT, log)
        self.assertEqual(card.programs, [])
        self.assertNotIn(fm.CMD_PROGRAM, card.commands)

    def test_slow_controller_is_waited_for(self):
        card = self.card(busy_reads=40)
        rc, log, _ = self.run_session(card)
        self.assertEqual(rc, vb.RC_OK, log)

    def test_step_confirm_typo_reprompt_and_aborts(self):
        rec317 = {"row": 317, "word": 0x12340201, "fields": ["gpc_disable"]}

        def run_step(answers, tty=True, jlog_override=None):
            queue = list(answers)
            events = []
            reason_box = {}

            def jlog(ev, **kw):
                events.append((ev, kw))

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            orig_tty = vb.tty_input
            orig_stdin = sys.stdin
            orig_input = builtins.input
            try:
                if tty:
                    def fake_tty(_prompt):
                        if not queue:
                            return None
                        nxt = queue.pop(0)
                        if isinstance(nxt, BaseException):
                            raise nxt
                        return nxt
                    vb.tty_input = fake_tty
                else:
                    sys.stdin = io.StringIO("\n".join(answers) + "\n")
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    ok = vb.step_confirm(rec317, jlog=jlog if jlog_override is None else jlog_override,
                                         reason_out=reason_box)
            finally:
                vb.tty_input = orig_tty
                sys.stdin = orig_stdin
                builtins.input = orig_input
            return ok, events, queue, reason_box, out_buf.getvalue(), err_buf.getvalue()

        # Typo "GO 31" then "GO 317" accepts and journals reprompt with length only (never raw text).
        ok, evs, rem, _, _, _ = run_step(["GO 31", "GO 317"])
        self.assertTrue(ok)
        self.assertEqual(rem, [])
        self.assertEqual(evs, [("reprompt", {"row": 317, "answer_len": 5})])
        self.assertNotIn("GO 31", json.dumps(evs))

        # Case-insensitive + extra spaces accepted immediately with zero reprompts.
        ok, evs, _, _, _, _ = run_step(["  go   317 "])
        self.assertTrue(ok)
        self.assertEqual(evs, [])

        # Strict rejection of every near-miss, typo, and numeric parse-trick input.
        bad_inputs = [
            "GO 318",
            "",
            "GO ALL",
            "XGO 317",
            "GO 3170",
            "GO 317x",
            "GO 0317",
            "GO +317",
            "GO317",
            "GO",
            "GO \uff13\uff11\uff17",
            "GO 317 extra",
        ]
        ok, evs, rem, _, _, _ = run_step(bad_inputs + ["GO 317"])
        self.assertTrue(ok)
        self.assertEqual(rem, [])
        self.assertEqual(evs, [("reprompt", {"row": 317, "answer_len": len(x)}) for x in bad_inputs])
        raw_evs = json.dumps(evs)
        for bad in bad_inputs:
            if bad:
                self.assertNotIn(bad, raw_evs)

        # Escape-safe %r echo: ANSI escape bytes are never echoed raw to stdout.
        esc_ans = "\x1b[31mGO 317\x1b[0m"
        ok, evs, _, _, out_txt, _ = run_step([esc_ans, "GO 317"])
        self.assertTrue(ok)
        self.assertEqual(evs, [("reprompt", {"row": 317, "answer_len": len(esc_ans)})])
        self.assertNotIn("\x1b", out_txt)
        self.assertIn("\\x1b", out_txt)

        # Failing jlog warns to stderr without crashing the prompt loop.
        def broken_jlog(_ev, **_kw):
            raise OSError(errno.ENOSPC, "No space left on device")

        ok, _, rem, _, _, err_txt = run_step(["GO 31", "GO 317"], jlog_override=broken_jlog)
        self.assertTrue(ok)
        self.assertEqual(rem, [])
        self.assertIn("WARN: journal reprompt failed", err_txt)

        # STOP and ABORT abort immediately with reason="stop", without consuming a following "GO 317".
        for stop_word in ("STOP", "stop", "ABORT", "  abort  "):
            with self.subTest(stop_word=stop_word):
                ok, evs, rem, rbox, _, _ = run_step([stop_word, "GO 317"])
                self.assertFalse(ok)
                self.assertEqual(evs, [])
                self.assertEqual(rem, ["GO 317"])
                self.assertEqual(rbox.get("reason"), "stop")

        # EOF, non-TTY -> reason="eof"; KeyboardInterrupt -> reason="interrupted" (not "stop").
        for label, answers, tty, want_reason in (
            ("eof", [None], True, "eof"),
            ("non_tty", ["GO 317"], False, "eof"),
            ("sigint", [KeyboardInterrupt("ctrl-c")], True, "interrupted"),
        ):
            with self.subTest(abort_case=label):
                ok, evs, _, rbox, _, _ = run_step(answers, tty=tty)
                self.assertFalse(ok)
                self.assertEqual(evs, [])
                self.assertEqual(rbox.get("reason"), want_reason)

        # TTY OSError is NOT caught by step_confirm (propagates so session turns it into RC_FAULT, b9a113d parity).
        with self.assertRaises(OSError):
            run_step([OSError(errno.EIO, "tty hangup")], tty=True)

        # Guard holds SIGHUP as well as SIGINT and SIGTERM.
        self.assertIn(signal.SIGHUP, vb.Guard.SIGNALS)

        # Real tty_input EOFError returns None and aborts step_confirm cleanly.
        class FakeTty:
            def isatty(self):
                return True
        orig_stdin, orig_input = sys.stdin, builtins.input
        try:
            sys.stdin = FakeTty()
            builtins.input = lambda _p: (_ for _ in ()).throw(EOFError())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(vb.tty_input("p: "))
                self.assertFalse(vb.step_confirm(rec317))
        finally:
            sys.stdin, builtins.input = orig_stdin, orig_input

        # End-to-end inside session (direct vb.step_confirm): strict bad inputs never burn, then row 0 burns, STOP before row 1.
        r0, r1 = self.plan["records"][0], self.plan["records"][1]
        r0_bad = [
            "GO %d" % (r0["row"] // 10), "GO %d" % (r0["row"] + 1), "", "GO ALL",
            "XGO %d" % r0["row"], "GO %d0" % r0["row"], "GO %dx" % r0["row"],
            "GO 0%d" % r0["row"], "GO +%d" % r0["row"], "GO%d" % r0["row"], "GO",
            "GO " + "".join(chr(0xFF10 + int(ch)) for ch in str(r0["row"])),
        ]
        answers = r0_bad + ["  go   %d " % r0["row"], "STOP", "GO %d" % r1["row"]]
        q = list(answers)
        j_events = []
        g = vb.Guard()
        inside_in_prompt = []
        inside_in_program = []

        def on_cmd(_card, cmd, _addr):
            if cmd == fm.CMD_PROGRAM:
                inside_in_program.append(g.inside)

        def _j(ev, **kw):
            j_events.append((ev, kw))

        orig_tty = vb.tty_input
        try:
            def fake_tty(_p):
                inside_in_prompt.append(g.inside)
                return q.pop(0) if q else None
            vb.tty_input = fake_tty
            card = self.card(on_command=on_cmd)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = vb.session(fm.Bar0(card), self.plan, self.snap, self.res, "burn",
                                log=lambda *_: None, step_confirm=vb.step_confirm,
                                journal=_j, guard=g, sleep=noop, clock=Clock())
        finally:
            vb.tty_input = orig_tty
        self.assertEqual(rc, vb.RC_ABORTED)
        self.assertEqual(card.programs, [(r0["row"], r0["word"])])
        self.assertEqual(q, ["GO %d" % r1["row"]])
        # Guard must be False inside step_confirm and True during CMD_PROGRAM.
        self.assertTrue(inside_in_prompt and all(not x for x in inside_in_prompt))
        self.assertEqual(inside_in_program, [True])
        reprompts = [kw for ev, kw in j_events if ev == "reprompt"]
        self.assertEqual(len(reprompts), len(r0_bad))
        self.assertTrue(all(kw["row"] == r0["row"] and set(kw) == {"row", "answer_len"} for kw in reprompts))
        raw_j = json.dumps(j_events)
        for secret in ("GO %d" % (r0["row"] // 10), "GO %d" % (r0["row"] + 1), "GO ALL", "XGO %d" % r0["row"]):
            self.assertNotIn(secret, raw_j)
        aborts = [kw for ev, kw in j_events if ev == "aborted"]
        self.assertEqual(len(aborts), 1)
        self.assertEqual(aborts[0]["before_row"], r1["row"])
        self.assertEqual(aborts[0]["programmed"], 1)
        self.assertEqual(aborts[0]["reason"], "stop")
        self.assertTrue(aborts[0]["armed"])

        # Session abort paths via ABORT, EOF, SIGINT, SIGHUP, and non-TTY -> RC_ABORTED with exact reason.
        for label, mode_val, want_reason in (
            ("abort", ["ABORT"], "stop"),
            ("eof", [None], "eof"),
            ("sigint", "guard_sigint", "interrupted"),
            ("sighup", "guard_sighup", "interrupted"),
            ("non_tty", "non_tty", "eof"),
        ):
            for via_direct in (True, False):
                with self.subTest(session_abort=label, direct=via_direct):
                    ev_list = []
                    g2 = vb.Guard()
                    orig_tty, orig_stdin = vb.tty_input, sys.stdin
                    try:
                        if mode_val == "non_tty":
                            sys.stdin = io.StringIO("GO %d\n" % r0["row"])
                        elif mode_val == "guard_sigint":
                            vb.tty_input = lambda _p: g2._handler(signal.SIGINT, None)
                        elif mode_val == "guard_sighup":
                            vb.tty_input = lambda _p: g2._handler(signal.SIGHUP, None)
                        else:
                            qq = list(mode_val)
                            vb.tty_input = lambda _p: qq.pop(0) if qq else None
                        card2 = self.card()
                        sc = (vb.step_confirm if via_direct
                              else (lambda rec: vb.step_confirm(rec, jlog=lambda e, **k: ev_list.append((e, k)))))
                        with contextlib.redirect_stdout(io.StringIO()):
                            rc2 = vb.session(fm.Bar0(card2), self.plan, self.snap, self.res, "burn",
                                             log=lambda *_: None,
                                             step_confirm=sc,
                                             journal=lambda e, **k: ev_list.append((e, k)),
                                             guard=g2, sleep=noop, clock=Clock())
                    finally:
                        vb.tty_input, sys.stdin = orig_tty, orig_stdin
                    self.assertEqual(rc2, vb.RC_ABORTED)
                    self.assertEqual(card2.programs, [])
                    ab2 = [kw for ev, kw in ev_list if ev == "aborted"]
                    self.assertEqual(len(ab2), 1)
                    self.assertEqual(ab2[0]["before_row"], r0["row"])
                    self.assertEqual(ab2[0]["reason"], want_reason)
                    if label == "sigint":
                        self.assertEqual(ab2[0].get("why"), repr(KeyboardInterrupt("signal %d" % signal.SIGINT)))
                    elif label == "sighup":
                        self.assertEqual(ab2[0].get("why"), repr(KeyboardInterrupt("signal %d" % signal.SIGHUP)))
                    else:
                        self.assertNotIn("why", ab2[0])

        # KeyboardInterrupt during GO re-prompt echo must NOT be swallowed by _quiet; aborts cleanly with %r why.
        orig_print = builtins.print
        orig_tty = vb.tty_input
        try:
            q_echo = ["GO 31", "GO 317"]
            vb.tty_input = lambda _p: q_echo.pop(0) if q_echo else None
            def _ki_print(*args, **kwargs):
                if args and "type exactly GO" in str(args[0]):
                    raise KeyboardInterrupt("signal %d" % signal.SIGINT)
                return orig_print(*args, **kwargs)
            builtins.print = _ki_print
            rbox_echo = {}
            ok_echo = vb.step_confirm(rec317, jlog=lambda *a, **k: None, reason_out=rbox_echo)
        finally:
            builtins.print = orig_print
            vb.tty_input = orig_tty
        self.assertFalse(ok_echo)
        self.assertEqual(q_echo, ["GO 317"])
        self.assertEqual(rbox_echo.get("reason"), "interrupted")
        self.assertEqual(rbox_echo.get("why"), repr(KeyboardInterrupt("signal %d" % signal.SIGINT)))

        # End-to-end inside session: KeyboardInterrupt during GO re-prompt echo aborts cleanly with RC_ABORTED and why=%r.
        ev_echo = []
        orig_print = builtins.print
        orig_tty = vb.tty_input
        try:
            q_sess_echo = ["GO 0", "GO %d" % r0["row"]]
            vb.tty_input = lambda _p: q_sess_echo.pop(0) if q_sess_echo else None
            def _ki_print_sess(*args, **kwargs):
                if args and "type exactly GO" in str(args[0]):
                    raise KeyboardInterrupt("signal %d" % signal.SIGHUP)
                return orig_print(*args, **kwargs)
            builtins.print = _ki_print_sess
            card_echo = self.card()
            rc_echo = vb.session(fm.Bar0(card_echo), self.plan, self.snap, self.res, "burn",
                                 log=lambda *_: None, step_confirm=vb.step_confirm,
                                 journal=lambda e, **k: ev_echo.append((e, k)),
                                 guard=vb.Guard(), sleep=noop, clock=Clock())
        finally:
            builtins.print = orig_print
            vb.tty_input = orig_tty
        self.assertEqual(rc_echo, vb.RC_ABORTED)
        self.assertEqual(card_echo.programs, [])
        self.assertEqual(q_sess_echo, ["GO %d" % r0["row"]])
        ab_echo = [kw for ev, kw in ev_echo if ev == "aborted"]
        self.assertEqual(len(ab_echo), 1, ev_echo)
        self.assertEqual(ab_echo[0]["reason"], "interrupted")
        self.assertEqual(ab_echo[0]["why"], repr(KeyboardInterrupt("signal %d" % signal.SIGHUP)))

        # KeyboardInterrupt inside jlog("reprompt", ...) also aborts cleanly with reason="interrupted" and why=%r.
        ok_jki, _, rem_jki, rbox_jki, _, _ = run_step(
            ["GO 31", "GO 317"],
            jlog_override=lambda _ev, **_kw: (_ for _ in ()).throw(KeyboardInterrupt("signal 15")),
        )
        self.assertFalse(ok_jki)
        self.assertEqual(rem_jki, ["GO 317"])
        self.assertEqual(rbox_jki.get("reason"), "interrupted")
        self.assertEqual(rbox_jki.get("why"), repr(KeyboardInterrupt("signal 15")))

        # Session OSError at step_confirm -> RC_FAULT (3) with "run verify" and fault journal event (b9a113d parity).
        for via_direct in (True, False):
            with self.subTest(session_oserror_direct=via_direct):
                ev_list = []
                log_f = []
                orig_tty = vb.tty_input
                try:
                    vb.tty_input = lambda _p: (_ for _ in ()).throw(OSError(errno.EIO, "tty hangup"))
                    card_eio = self.card()
                    sc = (vb.step_confirm if via_direct
                          else (lambda rec: vb.step_confirm(rec, jlog=lambda e, **k: ev_list.append((e, k)))))
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc_eio = vb.session(fm.Bar0(card_eio), self.plan, self.snap, self.res, "burn",
                                            log=log_f.append, step_confirm=sc,
                                            journal=lambda e, **k: ev_list.append((e, k)),
                                            guard=vb.Guard(), sleep=noop, clock=Clock())
                finally:
                    vb.tty_input = orig_tty
                self.assertEqual(rc_eio, vb.RC_FAULT, log_f)
                self.assertEqual(card_eio.programs, [])
                self.assertTrue(any("run verify" in x for x in log_f), log_f)
                self.assertTrue(any(ev == "fault" for ev, _ in ev_list), ev_list)
                self.assertFalse(any(ev == "aborted" for ev, _ in ev_list), ev_list)

    def test_green_block8_halftake_classified_as_partial_and_gated_by_journal(self):
        # Exact b9a113d behavior: a Green block (1, 8) half-take 0x00060201 vs 0xf8060201 (missing NVDEC keep bits
        # 0x1F) satisfies live & ~want == 0, MUST be classified as partial (not other), and completes cleanly ONLY
        # with --complete-partial --partial-journal <valid_journal>.
        idx8 = [i for i, r in enumerate(self.plan["records"]) if (r["chain"], r["block"]) == (1, 8)][0]
        r8 = self.plan["records"][idx8]
        self.assertEqual(r8["word"], 0xF8060201)
        halftake_word = 0x00060201
        self.assertEqual(halftake_word & ~r8["word"], 0)
        rows = self.merged(idx8)
        rows[r8["row"]] = halftake_word

        # Without complete_partial: refused as partial (not other), naming --complete-partial --partial-journal
        # and warning "Do NOT cold-boot".
        card_no = FakeCard(rows)
        ev_list = []
        rc_no, log_no, _ = self.run_session(card_no, complete_partial=False,
                                            journal=lambda ev, **kw: ev_list.append((ev, kw)))
        self.assertEqual(rc_no, vb.RC_REFUSED, log_no)
        self.assertEqual(card_no.programs, [])
        self.assertTrue(any("--complete-partial --partial-journal" in x for x in log_no), log_no)
        self.assertTrue(any("Do NOT cold-boot" in x for x in log_no), log_no)
        self.assertFalse(any("cold-boot, take a cold snapshot" in x for x in log_no), log_no)
        rcmp = [kw for ev, kw in ev_list if ev == "row-compare"][0]
        self.assertEqual(rcmp["other"], [])
        self.assertEqual(rcmp["partial"], {str(r8["row"]): "%#010x" % halftake_word})

        # With complete_partial and wrong partial_row: refused with "Do NOT cold-boot".
        card_mis = FakeCard(rows)
        rc_m, log_m, _ = self.run_session(card_mis, complete_partial=True, partial_row=r8["row"] + 1)
        self.assertEqual(rc_m, vb.RC_REFUSED, log_m)
        self.assertTrue(any("does not match --partial-journal row" in x for x in log_m), log_m)
        self.assertTrue(any("Do NOT cold-boot" in x for x in log_m), log_m)
        self.assertFalse(any("cold-boot, take a cold snapshot" in x for x in log_m), log_m)
        self.assertEqual(card_mis.programs, [])

        # With complete_partial and matching partial_row: completes row 257 cleanly.
        card_ok = FakeCard(rows)
        rc_ok, log_ok, _ = self.run_session(card_ok, complete_partial=True, partial_row=r8["row"])
        self.assertEqual(rc_ok, vb.RC_OK, log_ok)
        self.assertEqual(card_ok.programs, [(r8["row"], r8["word"])])

        # End-to-end cmd_card gate: refuses without --partial-journal or with wrong plan_sha256,
        # and completes cleanly with a valid fault journal or mid-PROGRAM crash journal.
        plan_sha = fc.sha256_file(PLAN_PATH)
        snap_sha = fc.sha256_file(SNAP_PATH)
        with tempfile.TemporaryDirectory(prefix="burn-b8-") as td:
            pj_wrong = os.path.join(td, "wrong-sha.jsonl")
            with open(pj_wrong, "w") as f:
                f.write(json.dumps({"event": "start", "plan_sha256": "0" * 64}) + "\n")
                f.write(json.dumps({"event": "program", "row": r8["row"]}) + "\n")
                f.write(json.dumps({"event": "fault", "why": "timeout"}) + "\n")
            pj_ok = os.path.join(td, "valid-fault.jsonl")
            with open(pj_ok, "w") as f:
                f.write(json.dumps({"event": "start", "plan_sha256": plan_sha}) + "\n")
                f.write(json.dumps({"event": "program", "row": r8["row"]}) + "\n")
                f.write(json.dumps({"event": "fault", "why": "timeout"}) + "\n")
            pj_crash = os.path.join(td, "valid-crash.jsonl")
            with open(pj_crash, "w") as f:
                f.write(json.dumps({"event": "start", "plan_sha256": plan_sha}) + "\n")
                f.write(json.dumps({"event": "program", "row": r8["row"]}) + "\n")

            orig = (vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.fuseplan_crosscheck, vb.session)
            try:
                vb.is_root = lambda: True
                vb.take_lock = lambda path=None: os.open(os.path.join(td, "lock"), os.O_RDWR | os.O_CREAT, 0o600)
                vb.host_checks = lambda bdf: None
                vb.fuseplan_crosscheck = lambda *a, **k: True
                vb.session = lambda *a, **k: orig[5](*a, **{**k, "sleep": noop, "clock": Clock()})

                def make_a(pj, out_sub):
                    return argparse.Namespace(
                        cmd="burn", bdf="0000:00:00.0", plan=PLAN_PATH, snapshot=SNAP_PATH,
                        plan_sha256=plan_sha, snapshot_sha256=snap_sha,
                        outdir=os.path.join(td, out_sub), yes=True, step=False, test_row_only=False,
                        complete_partial=True, partial_journal=pj, allow_group=[],
                        media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
                    )

                vb.open_card = lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not open card"))
                for label, pj in (("no_journal", None), ("wrong_sha", pj_wrong)):
                    with self.subTest(cmd_card_refuse=label):
                        log_r = []
                        self.assertEqual(vb.cmd_card(make_a(pj, "ref-" + label), log=log_r.append), vb.RC_REFUSED)
                        self.assertTrue(any("--partial-journal" in x for x in log_r), log_r)

                for label, pj in (("fault_journal", pj_ok), ("crash_journal", pj_crash)):
                    with self.subTest(cmd_card_ok=label):
                        card_e2e = FakeCard(rows, busy_reads=0)

                        class _MM:
                            def close(self):
                                pass

                        class _MV:
                            def __getitem__(self, i):
                                return card_e2e[i]

                            def __setitem__(self, i, v):
                                card_e2e[i] = v

                            def release(self):
                                pass

                        vb.open_card = lambda _bdf, read_only=False: (_MM(), _MV())
                        log_e2e = []
                        self.assertEqual(vb.cmd_card(make_a(pj, "ok-" + label), log=log_e2e.append), vb.RC_OK, log_e2e)
                        self.assertEqual(card_e2e.programs, [(r8["row"], r8["word"])])
            finally:
                for n, fn in zip(("is_root", "take_lock", "host_checks", "open_card", "fuseplan_crosscheck", "session"),
                                 orig):
                    setattr(vb, n, fn)

        # Low-16-bit half-take also classifies as partial and honors partial_row.
        rows_low = self.merged(idx8)
        rows_low[r8["row"]] = r8["word"] & 0xFFFF
        card_low_ok = FakeCard(rows_low)
        rc_lok, log_lok, _ = self.run_session(card_low_ok, complete_partial=True, partial_row=r8["row"])
        self.assertEqual(rc_lok, vb.RC_OK, log_lok)
        self.assertEqual(card_low_ok.programs, [(r8["row"], r8["word"])])


class WaitTest(unittest.TestCase):
    def test_timeout(self):
        mem = memoryview(bytearray(0x1000000)).cast("I")
        mem[fm.FUSECTRL // 4] = BUSY
        with self.assertRaises(fm.FuseError) as cm:
            fm.wait_idle(fm.Bar0(mem), 0.05, sleep=noop, clock=Clock())
        self.assertIn("did not return to idle", str(cm.exception))


class Bar0Test(unittest.TestCase):
    def test_allowlist_and_single_stores(self):
        mem = memoryview(bytearray(0x1000000)).cast("I")
        bar = fm.Bar0(mem)
        mem[fm.FUSECTRL // 4] = IDLE
        for off, val in ((fm.DEBUGCTRL, 0), (fm.DEBUGCTRL, 1), (fm.FUSECTRL, 0), (fm.FUSECTRL, 4), (fm.FUSEADDR, 512),
                         (fm.SBFE_SHADOW, 1), (fm.EN_SW_OVERRIDE, 0), (fm.DSOV_STATUS, 0), (0x820000 + 2, 1),
                         (fm.PLM_FC, 0xFFFFFFFF), (0x88000, 0)):
            with self.subTest(off=hex(off), val=val):
                with self.assertRaises(fm.WriteRefused):
                    bar.wr(off, val)
        bar.wr(fm.FUSEWDATA, 0xDEADBEEF)
        self.assertEqual(mem[fm.FUSEWDATA // 4], 0xDEADBEEF)
        ro = fm.Bar0(mem, read_only=True)
        with self.assertRaises(fm.WriteRefused):
            ro.wr(fm.FUSEADDR, 1)

    def test_latch_after_poison(self):
        mem = memoryview(bytearray(0x1000000)).cast("I")
        mem[fm.FUSECTRL // 4] = 0xBADF1701
        bar = fm.Bar0(mem)
        with self.assertRaises(fm.Poisoned):
            bar.rd(fm.FUSECTRL)
        mem[fm.FUSECTRL // 4] = IDLE
        with self.assertRaises(fm.Poisoned):
            bar.rd(fm.FUSECTRL)
        with self.assertRaises(fm.Poisoned):
            bar.wr(fm.FUSEADDR, 1)
        self.assertEqual(fm.Bar0(mem).rd(fm.PLM_FC), 0)
        mem[fm.PLM_FC // 4] = 0xFFFFFFFF
        self.assertEqual(fm.Bar0(mem).rd(fm.PLM_FC), 0xFFFFFFFF)
        mem[fm.FUSEDATA // 4] = 0xBADF0001
        self.assertEqual(fm.Bar0(mem).rd(fm.FUSEDATA), 0xBADF0001, "row data is never judged")


# ---------------------------------------------------------------- CLI and verify

class CliTest(Base):
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp(prefix="burn-")
        self.addCleanup(shutil.rmtree, self.d, True)
        # no test may reach PCI discovery, even with a planted bug: host checks always refuse here
        self.host_calls = []
        orig = vb.host_checks
        vb.host_checks = lambda bdf: self.host_calls.append(bdf) or "offline test: no PCI access"
        self.addCleanup(setattr, vb, "host_checks", orig)
        orig_lock = vb.take_lock
        vb.take_lock = lambda path=None: os.open(os.path.join(self.d, "lock"), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(setattr, vb, "take_lock", orig_lock)

    def args(self, **kw):
        class A:
            pass
        a = A()
        a.plan, a.snapshot = PLAN_PATH, SNAP_PATH
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def test_check_prints_the_sums(self):
        log = []
        rc = vb.cmd_check(self.args(), log=log.append)
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertIn("plan-sha256 " + fc.sha256_file(PLAN_PATH), log)

    def test_card_commands_need_the_checked_files(self):
        log = []
        a = self.args(cmd="burn", bdf="0000:00:00.0", plan_sha256="0" * 64,
                      snapshot_sha256=fc.sha256_file(SNAP_PATH), outdir=self.d, yes=False, step=False,
                      test_row_only=False)
        self.assertEqual(vb.cmd_card(a, log=log.append), vb.RC_REFUSED)
        self.assertTrue(any("not the ones checked" in x for x in log))
        self.assertEqual(self.host_calls, [], "refused before any host access")


    def card_args(self, cmd):
        return self.args(cmd=cmd, bdf="0000:00:00.0", plan_sha256=fc.sha256_file(PLAN_PATH),
                         snapshot_sha256=fc.sha256_file(SNAP_PATH), outdir=self.d, yes=True, step=False,
                         test_row_only=False, complete_partial=False)

    def test_cross_check_is_required_at_both_call_sites(self):
        orig = vb.fuseplan_crosscheck
        vb.fuseplan_crosscheck = lambda *a, **k: False
        self.addCleanup(setattr, vb, "fuseplan_crosscheck", orig)
        self.assertEqual(vb.cmd_check(self.args(), log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(vb.cmd_card(self.card_args("burn"), log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(self.host_calls, [])

    def test_card_commands_choose_the_mapping_and_check_root_first(self):
        seen = []
        orig = (vb.session, vb.host_checks, vb.open_card, vb.is_root, vb.fuseplan_crosscheck)

        class MM:
            def close(self):
                pass

        class MV:
            def release(self):
                pass
        vb.session = lambda bar, *a, **k: seen.append(bar.no_program) or vb.RC_OK
        vb.host_checks = lambda bdf: None
        vb.open_card = lambda bdf, read_only: (MM(), MV())
        vb.is_root = lambda: True
        vb.fuseplan_crosscheck = lambda *a, **k: True
        self.addCleanup(lambda: [setattr(vb, n, f) for n, f in zip(
            ("session", "host_checks", "open_card", "is_root", "fuseplan_crosscheck"), orig)])
        self.assertEqual(vb.cmd_card(self.card_args("arm-check"), log=lambda *_: None), vb.RC_OK)
        self.assertEqual(vb.cmd_card(self.card_args("burn"), log=lambda *_: None), vb.RC_OK)
        self.assertEqual(seen, [True, False])
        locks = []
        vb.is_root = lambda: False
        orig_lock = vb.take_lock
        vb.take_lock = lambda path=None: locks.append(1)
        self.addCleanup(setattr, vb, "take_lock", orig_lock)
        self.assertEqual(vb.cmd_card(self.card_args("burn"), log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(vb.cmd_status(self.args(bdf="0000:00:00.0"), log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(locks, [], "root is checked before the lock is created")

    def test_lock(self):
        import cardlock
        p = os.path.join(self.d, "card.lock")
        fd = cardlock.take(p)
        with self.assertRaises(OSError):
            cardlock.take(p)                       # held: a second taker refuses at once
        os.close(fd)
        os.chmod(p, 0o644)                           # an existing lock file with a looser mode is tightened
        os.close(cardlock.take(p))
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        target = os.path.join(self.d, "target")
        open(target, "w").close()
        link = os.path.join(self.d, "link.lock")
        os.symlink(target, link)
        with self.assertRaises(OSError):
            cardlock.take(link)


    def test_journal_syncs_every_new_directory(self):
        j = vb.Journal(os.path.join(self.d, "a", "b", "j.jsonl"))
        j.close()
        self.assertEqual(j.synced, [os.path.join(self.d, "a", "b"), os.path.join(self.d, "a"), self.d])

    def test_finishing_never_turns_a_write_into_exit_1(self):
        class Bar:
            writes = [(fm.SBFE_SHADOW, 0)]

        class Ok:
            def close(self):
                pass

            def release(self):
                pass

        class Broken:
            def close(self):
                raise OSError("close failed")

            def release(self):
                raise OSError("release failed")

        def journal(fail=None):
            def j(ev, **kw):
                if ev == fail:
                    raise OSError(28, "No space left on device")
            j.path = "j"
            return j

        def boom(*a):
            raise BrokenPipeError("stdout gone")
        g = vb.Guard()
        cases = [
            ("clean", lambda: vb.RC_OK, journal(), print, Ok(), vb.RC_OK),
            ("end line fails", lambda: vb.RC_OK, journal("end"), print, Ok(), vb.RC_FAULT),
            ("console fails after the end line", lambda: vb.RC_OK, journal(), boom, Ok(), vb.RC_OK),
            ("unmap fails", lambda: vb.RC_OK, journal(), print, Broken(), vb.RC_OK),
            ("session raises after writes", lambda: (_ for _ in ()).throw(BrokenPipeError()), journal(), print, Ok(),
             vb.RC_FAULT),
        ]
        for label, run, j, log, m, want in cases:
            with self.subTest(label), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(vb.finish_card(Bar(), m, m, g, j, log, run), want)

    def after(self, n=None, **regs):
        s = copy.deepcopy(self.snap_obj)
        rows = dict(self.snap["rows"])
        for r in self.plan["records"][:n]:
            rows[r["row"]] = r["word"]
        s["rows"] = ["%#010x" % rows[i] for i in range(512)]
        fin = fc.decode_fields(fc.replay(rows)[0])     # a card that reports what its rows say
        for key, reg in fc.SNAP_FUSED.items():
            s["regs"][reg] = "%#010x" % fin[key]
        s["per_gpc"]["tpc_disable"] = ["%#x" % fin["tpc_gpc%d_disable" % i] for i in range(8)]
        for key, (reg, bit) in fc.SNAP_PCIE.items():
            v = int(s["regs"][reg], 16) & ~(1 << bit) | (fin[key] << bit)
            s["regs"][reg] = "%#010x" % v
        s["regs"].update(regs)
        p = os.path.join(self.d, "after-%s.json" % len(os.listdir(self.d)))
        with open(p, "w") as f:
            json.dump(s, f)
        return p

    def verify(self, path):
        log = []
        return vb.cmd_verify(self.args(after=path), log=log.append), log

    def test_verify(self):
        rc, log = self.verify(self.after())
        self.assertEqual(rc, vb.RC_OK, log)
        self.assertTrue(any(x.startswith("COMPLETE") for x in log))
        rc, log = self.verify(self.after(n=5))
        self.assertEqual(rc, vb.RC_PARTIAL, log)
        rc, log = self.verify(self.after(n=5, FBP_DISABLE="0x00000840"))
        self.assertEqual(rc, vb.RC_FAULT, "a partial read whose registers contradict its rows")
        rc, log = self.verify(self.after(FBP_DEFECTIVE="0x00000040"))
        self.assertEqual(rc, vb.RC_FAULT, "a defect word moved")
        magic = int(self.snap_obj["regs"]["OPT_PCIE_MAGIC_BITS_D"], 16) & ~(1 << 25)
        rc, log = self.verify(self.after(OPT_PCIE_MAGIC_BITS_D="%#010x" % (magic ^ 0x80000)))
        self.assertEqual(rc, vb.RC_FAULT, "PCIE_MAGIC_BITS_D changed outside bit 25")
        rc, log = self.verify(self.after(OPT_PCIE_BOOT_GEN3_DIS="0x00000001"))
        self.assertEqual(rc, vb.RC_FAULT, "a PCIe register contradicts the rows")
        rc, log = self.verify(self.after(IFF_RECORD="0x01fb0100"))
        self.assertEqual(rc, vb.RC_FAULT, "the after-snapshot's layout is checked too")
        p = self.after()
        s = load(p)
        s.pop("row_read_watch")
        with open(p, "w") as f:
            json.dump(s, f)
        self.assertEqual(self.verify(p)[0], vb.RC_REFUSED, "an after-snapshot from an older vfi_snap")
        rc, log = self.verify(self.after(GPC_DISABLE="0x00000013"))
        self.assertEqual(rc, vb.RC_FAULT, log)
        p = self.after()
        s = load(p)
        s["rows"][100] = "0x00000001"
        with open(p, "w") as f:
            json.dump(s, f)
        self.assertEqual(self.verify(p)[0], vb.RC_FAULT)
        s["rows"][100] = self.snap_obj["rows"][100]
        s["rows"][10] = "0x00000001"
        with open(p, "w") as f:
            json.dump(s, f)
        self.assertEqual(self.verify(p)[0], vb.RC_WRONG_CARD)

    def test_complete_partial_requires_valid_partial_journal(self):
        plan_sha = fc.sha256_file(PLAN_PATH)
        r0 = self.plan["records"][0]
        locks = []
        orig = (vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.fuseplan_crosscheck, vb.session)
        self.addCleanup(lambda: (
            setattr(vb, "is_root", orig[0]),
            setattr(vb, "take_lock", orig[1]),
            setattr(vb, "host_checks", orig[2]),
            setattr(vb, "open_card", orig[3]),
            setattr(vb, "fuseplan_crosscheck", orig[4]),
            setattr(vb, "session", orig[5]),
        ))
        vb.is_root = lambda: True
        vb.take_lock = lambda path=None: locks.append(1) or os.open(os.path.join(self.d, "cp-lock"), os.O_RDWR | os.O_CREAT, 0o600)
        vb.host_checks = lambda bdf: None
        vb.fuseplan_crosscheck = lambda *a, **k: True
        vb.session = lambda *a, **k: orig[5](*a, **{**k, "sleep": noop, "clock": Clock()})

        def _burn_args(complete_partial=False, partial_journal=None):
            a = self.card_args("burn")
            a.complete_partial = complete_partial
            a.partial_journal = partial_journal
            return a

        # --complete-partial without --partial-journal refused before lock or open_card, with "Do NOT cold-boot".
        vb.open_card = lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("open_card must not be called"))
        log = []
        self.assertEqual(vb.cmd_card(_burn_args(complete_partial=True, partial_journal=None), log=log.append), vb.RC_REFUSED)
        self.assertTrue(any("--partial-journal" in x for x in log), log)
        self.assertTrue(any("Do NOT cold-boot" in x for x in log), log)
        self.assertFalse(any("cold-boot, take a cold snapshot" in x for x in log), log)
        self.assertEqual(locks, [])

        # --partial-journal without --complete-partial refused.
        pj_ok = os.path.join(self.d, "pj-ok.jsonl")
        with open(pj_ok, "w") as f:
            f.write(json.dumps({"event": "start", "plan_sha256": plan_sha}) + "\n")
            f.write(json.dumps({"event": "program", "row": r0["row"]}) + "\n")
            f.write(json.dumps({"event": "fault", "why": "timeout"}) + "\n")
        log = []
        self.assertEqual(vb.cmd_card(_burn_args(complete_partial=False, partial_journal=pj_ok), log=log.append), vb.RC_REFUSED)
        self.assertTrue(any("--complete-partial" in x for x in log), log)
        self.assertEqual(locks, [])

        # Invalid partial journals are refused.
        bad_journals = [
            ("missing_file", None),
            ("empty", ""),
            ("bad_json", "{not-json\n"),
            ("non_dict", "[1, 2]\n"),
            ("no_start", json.dumps({"event": "program", "row": r0["row"]}) + "\n"),
            ("wrong_sha", "\n".join([
                json.dumps({"event": "start", "plan_sha256": "0" * 64}),
                json.dumps({"event": "program", "row": r0["row"]}),
                json.dumps({"event": "fault"}),
            ]) + "\n"),
            ("no_program", json.dumps({"event": "start", "plan_sha256": plan_sha}) + "\n"),
            ("already_done", "\n".join([
                json.dumps({"event": "start", "plan_sha256": plan_sha}),
                json.dumps({"event": "program", "row": r0["row"]}),
                json.dumps({"event": "programmed", "row": r0["row"]}),
                json.dumps({"event": "fault"}),
            ]) + "\n"),
            ("no_terminal_fault", "\n".join([
                json.dumps({"event": "start", "plan_sha256": plan_sha}),
                json.dumps({"event": "program", "row": r0["row"]}),
                json.dumps({"event": "end", "rc": 0}),
            ]) + "\n"),
            ("end_rc0_with_fault", "\n".join([
                json.dumps({"event": "start", "plan_sha256": plan_sha}),
                json.dumps({"event": "program", "row": r0["row"]}),
                json.dumps({"event": "fault", "why": "timeout"}),
                json.dumps({"event": "end", "rc": 0}),
            ]) + "\n"),
            ("non_terminal_tail", "\n".join([
                json.dumps({"event": "start", "plan_sha256": plan_sha}),
                json.dumps({"event": "program", "row": r0["row"]}),
                json.dumps({"event": "end", "rc": 1}),
            ]) + "\n"),
            ("bool_row", "\n".join([
                json.dumps({"event": "start", "plan_sha256": plan_sha}),
                json.dumps({"event": "program", "row": True}),
            ]) + "\n"),
        ]
        for label, content in bad_journals:
            with self.subTest(bad_journal=label):
                p_bad = os.path.join(self.d, "bad-%s.jsonl" % label)
                if content is not None:
                    with open(p_bad, "w") as f:
                        f.write(content)
                log_b = []
                self.assertEqual(vb.cmd_card(_burn_args(complete_partial=True, partial_journal=p_bad), log=log_b.append),
                                 vb.RC_REFUSED)
                self.assertTrue(any("--partial-journal" in x for x in log_b), log_b)
                self.assertTrue(any("Do NOT cold-boot" in x for x in log_b), log_b)
                self.assertFalse(any("cold-boot, take a cold snapshot" in x for x in log_b), log_b)
                self.assertEqual(locks, [])

        # Multi-row mid-PROGRAM crash journal (earlier row completed, last event is bare "program" for r1) accepted.
        r1 = self.plan["records"][1]
        pj_multi_crash = os.path.join(self.d, "pj-multi-crash.jsonl")
        with open(pj_multi_crash, "w") as f:
            f.write(json.dumps({"event": "start", "plan_sha256": plan_sha}) + "\n")
            f.write(json.dumps({"event": "program", "row": r0["row"]}) + "\n")
            f.write(json.dumps({"event": "programmed", "row": r0["row"]}) + "\n")
            f.write(json.dumps({"event": "program", "row": r1["row"]}) + "\n")
        self.assertEqual(vb.verify_partial_journal(pj_multi_crash, plan_sha), (r1["row"], None))

        # Valid partial journals (fault, poisoned, interrupted, and mid-PROGRAM crash truncation) pass and complete.
        for term_ev in ("fault", "poisoned", "interrupted", "crash_tail"):
            with self.subTest(terminal_event=term_ev):
                pj = os.path.join(self.d, "pj-%s.jsonl" % term_ev)
                with open(pj, "w") as f:
                    f.write(json.dumps({"event": "start", "plan_sha256": plan_sha}) + "\n")
                    f.write(json.dumps({"event": "program", "row": r0["row"]}) + "\n")
                    if term_ev != "crash_tail":
                        f.write(json.dumps({"event": term_ev, "why": term_ev}) + "\n")
                row_got, err = vb.verify_partial_journal(pj, plan_sha)
                self.assertEqual((row_got, err), (r0["row"], None))
                rows = dict(self.snap["rows"])
                rows[r0["row"]] = r0["word"] & 0xFFFF
                card = FakeCard(rows, busy_reads=0)

                class _MM:
                    def close(self):
                        pass

                class _MV:
                    def __getitem__(self, i):
                        return card[i]

                    def __setitem__(self, i, v):
                        card[i] = v

                    def release(self):
                        pass

                vb.open_card = lambda _bdf, read_only=False: (_MM(), _MV())
                log_ok = []
                a_ok = _burn_args(complete_partial=True, partial_journal=pj)
                a_ok.outdir = os.path.join(self.d, "out-%s" % term_ev)
                self.assertEqual(vb.cmd_card(a_ok, log=log_ok.append), vb.RC_OK, log_ok)
                self.assertEqual(card.programs, [(r0["row"], r0["word"])])

    def test_confirm_and_step_prompt_oserror_return_fault(self):
        # 100% b9a113d parity: TTY OSError at BOTH confirm (BURN prompt) AND step_confirm (GO prompt)
        # exits RC_FAULT (3) with "run verify" and a "fault" journal event; SIGHUP at confirm still exits RC_ABORTED (2).
        orig = (vb.is_root, vb.host_checks, vb.open_card, vb.fuseplan_crosscheck, vb.tty_input, vb.session)
        self.addCleanup(lambda: [setattr(vb, n, fn) for n, fn in zip(
            ("is_root", "host_checks", "open_card", "fuseplan_crosscheck", "tty_input", "session"), orig)])
        vb.is_root = lambda: True
        vb.host_checks = lambda bdf: None
        vb.fuseplan_crosscheck = lambda *a, **k: True
        vb.session = lambda *a, **k: orig[5](*a, **{**k, "sleep": noop, "clock": Clock()})

        def _attach_card():
            c = FakeCard(dict(self.snap["rows"]), busy_reads=0)

            class _MM:
                def close(self):
                    pass

            class _MV:
                def __getitem__(self, i):
                    return c[i]

                def __setitem__(self, i, v):
                    c[i] = v

                def release(self):
                    pass

            vb.open_card = lambda _bdf, read_only=False: (_MM(), _MV())
            return c

        # 1. OSError at confirm (BURN <n> prompt) AND step_confirm (GO <row> prompt) -> RC_FAULT (3).
        for label, yes_flag, step_flag in (
            ("confirm_burn_prompt", False, False),
            ("step_confirm_go_prompt", True, True),
        ):
            with self.subTest(oserror_at=label):
                card = _attach_card()
                vb.tty_input = lambda _p: (_ for _ in ()).throw(OSError(errno.EIO, "tty hangup"))
                a = self.card_args("burn")
                a.yes = yes_flag
                a.step = step_flag
                a.outdir = os.path.join(self.d, "eio-" + label)
                log = []
                rc = vb.cmd_card(a, log=log.append)
                self.assertEqual(rc, vb.RC_FAULT, log)
                self.assertEqual(card.programs, [])
                self.assertTrue(any("run verify" in x for x in log), log)
                jfiles = [os.path.join(a.outdir, x) for x in os.listdir(a.outdir) if x.endswith(".jsonl")]
                self.assertEqual(len(jfiles), 1)
                with open(jfiles[0]) as f:
                    evs = [json.loads(ln) for ln in f if ln.strip()]
                self.assertTrue(any(e["event"] == "fault" for e in evs), evs)
                self.assertFalse(any(e["event"] in ("interrupted", "aborted") for e in evs), evs)
                end_ev = [e for e in evs if e["event"] == "end"][0]
                self.assertEqual(end_ev["rc"], vb.RC_FAULT)

        # 2. SIGHUP (via Guard -> KeyboardInterrupt) at confirm (BURN <n> prompt) still returns RC_ABORTED (2).
        card_hup = _attach_card()
        vb.tty_input = lambda _p: (_ for _ in ()).throw(KeyboardInterrupt("signal %d" % signal.SIGHUP))
        a_hup = self.card_args("burn")
        a_hup.yes = False
        a_hup.step = False
        a_hup.outdir = os.path.join(self.d, "sighup-confirm")
        log_hup = []
        rc_hup = vb.cmd_card(a_hup, log=log_hup.append)
        self.assertEqual(rc_hup, vb.RC_ABORTED, log_hup)
        self.assertEqual(card_hup.programs, [])
        jfiles_h = [os.path.join(a_hup.outdir, x) for x in os.listdir(a_hup.outdir) if x.endswith(".jsonl")]
        self.assertEqual(len(jfiles_h), 1)
        with open(jfiles_h[0]) as f:
            evs_h = [json.loads(ln) for ln in f if ln.strip()]
        self.assertTrue(any(e["event"] == "interrupted" for e in evs_h), evs_h)

    def test_journal_enforces_write_time_utc(self):
        # Caller-supplied utc kwarg must never overwrite Journal's write-time UTC stamp.
        jp = os.path.join(self.d, "utc-guard.jsonl")
        j = vb.Journal(jp)
        j("test_ev", utc="2000-01-01T00:00:00Z", payload=42)
        j.close()
        with open(jp) as f:
            ev = json.loads(f.readline())
        self.assertEqual(ev["event"], "test_ev")
        self.assertEqual(ev["payload"], 42)
        self.assertNotEqual(ev["utc"], "2000-01-01T00:00:00Z")
        self.assertRegex(ev["utc"], r"^\d{8}T\d{6}Z$")




# ---------------------------------------------------------------- extended groups (MIG/SYS_PIPE, NVDEC, NVJPG/OFA)

class ExtendedGroupsTest(Base):
    ALL_12_EXT_REGS = (
        "OPT_SYS_PIPE_DISABLE", "OPT_SYS_PIPE_DEFECTIVE", "OPT_SYS_PIPE_STATUS",
        "OPT_NVDEC_DISABLE", "OPT_NVDEC_STATUS",
        "OPT_NVJPG_DISABLE", "OPT_NVJPG_STATUS",
        "OPT_OFA_DISABLE", "OPT_OFA_STATUS",
        "OPT_NVLINK_DISABLE", "OPT_NVLINK_DEFECTIVE", "OPT_NVLINK_STATUS",
    )
    EXT_REGS_DEFAULT = {
        "OPT_SYS_PIPE_DISABLE": "0x000000fe",
        "OPT_SYS_PIPE_DEFECTIVE": "0x00000000",
        "OPT_SYS_PIPE_STATUS": "0x000000fe",
        "OPT_NVDEC_DISABLE": "0x0000001f",
        "OPT_NVDEC_STATUS": "0x0000001f",
        "OPT_NVJPG_DISABLE": "0x00000001",
        "OPT_NVJPG_STATUS": "0x00000001",
        "OPT_OFA_DISABLE": "0x00000001",
        "OPT_OFA_STATUS": "0x00000001",
        "OPT_NVLINK_DISABLE": "0x00000007",
        "OPT_NVLINK_DEFECTIVE": "0x00000000",
        "OPT_NVLINK_STATUS": "0x00000007",
    }
    MKO_ZERO = {"nvdec": 0, "nvjpg_ofa": 0}

    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp(prefix="burn-ext-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.host_calls = []
        orig = vb.host_checks
        vb.host_checks = lambda bdf: self.host_calls.append(bdf) or "offline test: no PCI access"
        self.addCleanup(setattr, vb, "host_checks", orig)
        orig_lock = vb.take_lock
        vb.take_lock = lambda path=None: os.open(os.path.join(self.d, "lock"), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(setattr, vb, "take_lock", orig_lock)

    def _need_node(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node not found")
        return node

    def _ext_snap(self, blk9_data=0x0004, blk23_data=0x0FEF, reg_overrides=None):
        s = copy.deepcopy(self.snap_obj)
        # Ensure chain 1 block 23 has exact blk23_data and add chain 1 block 9 at row 251.
        for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1):
            w = int(s["rows"][r], 16)
            if w and not fc.has_bit5(w) and fc.decode(w)[:2] == (1, 23):
                s["rows"][r] = "%#010x" % fc.encode(1, 23, blk23_data)
        s["rows"][251] = "%#010x" % fc.encode(1, 9, blk9_data)
        s["rows_nonzero"] = sum(1 for x in s["rows"] if int(x, 16) != 0)
        regs = dict(self.EXT_REGS_DEFAULT)
        if reg_overrides:
            regs.update(reg_overrides)
        s["regs"].update(regs)
        s["row_read_watch"] = sorted(set(s["row_read_watch"]) | set(self.EXT_REGS_DEFAULT))
        return s

    def _make_geom_snap(self, name, *, gpc_dis=0x13, gpc_def=0x00, tpc_dis=None, tpc_def=None,
                        pes_dis=0x00703F, pes_def=0x000000, fbp_dis=0x852, fbp_def=0x840,
                        pcie_done=False, extra_regs=None, with_ext=False,
                        blk9_data=0x0004, blk23_data=0x0FEF):
        s = self._ext_snap(blk9_data=blk9_data, blk23_data=blk23_data) if with_ext else copy.deepcopy(self.snap_obj)
        s["label"] = name
        rows = {i: int(v, 16) for i, v in enumerate(s["rows"])}
        blocks, bit5 = fc.replay(rows)
        self.assertIsNone(bit5)
        if tpc_dis is None:
            tpc_dis = [0xFF, 0xFF, 0x01, 0x01, 0xFF, 0x01, 0x01, 0x01]
        if tpc_def is None:
            tpc_def = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]
        field_vals = {
            "fbio_disable": fc.pair_expand(fbp_dis),
            "fbpa_disable": fc.pair_expand(fbp_dis),
            "rop_l2_disable": fc.pair_expand(fbp_dis),
            "fbp_disable": fbp_dis,
            "gpc_disable": gpc_dis,
            "pes_disable": pes_dis,
        }
        for i in range(8):
            field_vals["tpc_gpc%d_disable" % i] = tpc_dis[i]
        if pcie_done:
            field_vals.update({
                "disable_gen3_speed_bit9": 0,
                "pcie_magic_gen4_dis": 0,
                "pcie_boot_gen23_dis": 0,
                "pcie_boot_gen3_dis": 0,
            })
        for k, v in field_vals.items():
            f = fc.BY_KEY[k]
            fc.set_bits(blocks, f.chain, f.bit, f.width, v)
        last_row_for = {}
        for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1):
            w = rows[r]
            if w and not fc.has_bit5(w):
                c, b, _ = fc.decode(w)
                last_row_for[(c, b)] = r
        for (c, b), d in blocks.items():
            rows[last_row_for[(c, b)]] = fc.encode(c, b, d)
        s["rows"] = ["%#010x" % rows[i] for i in range(512)]
        rep, bit5 = fc.replay(rows)
        self.assertIsNone(bit5)
        dec = fc.decode_fields(rep)
        s["regs"]["GPC_DISABLE"] = s["regs"]["GPC_STATUS"] = "%#010x" % dec["gpc_disable"]
        s["regs"]["GPC_DEFECTIVE"] = "%#010x" % gpc_def
        s["regs"]["PES_DISABLE"] = "%#010x" % dec["pes_disable"]
        s["regs"]["PES_DEFECTIVE"] = "%#010x" % pes_def
        s["regs"]["FBP_DISABLE"] = s["regs"]["FBP_STATUS"] = "%#010x" % dec["fbp_disable"]
        s["regs"]["FBP_DEFECTIVE"] = "%#010x" % fbp_def
        s["regs"]["FBP_R_820368"] = "%#010x" % dec["fbpa_disable"]
        s["regs"]["FBIO_DISABLE"] = "%#010x" % dec["fbio_disable"]
        s["regs"]["ROP_L2_DISABLE"] = "%#010x" % dec["rop_l2_disable"]
        pe_def = fc.pair_expand(fbp_def)
        s["regs"]["FBPA_DEFECTIVE"] = s["regs"]["FBIO_DEFECTIVE"] = s["regs"]["ROP_L2_DEFECTIVE"] = "%#010x" % pe_def
        s["regs"]["OPT_DISABLE_GEN3_SPEED"] = "%#010x" % dec["disable_gen3_speed_bit9"]
        s["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % fc.magic_from_blocks(rep)
        s["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "%#010x" % dec["pcie_boot_gen23_dis"]
        s["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "%#010x" % dec["pcie_boot_gen3_dis"]
        s["per_gpc"]["tpc_disable"] = ["%#x" % dec["tpc_gpc%d_disable" % i] for i in range(8)]
        s["per_gpc"]["tpc_status"] = list(s["per_gpc"]["tpc_disable"])
        s["per_gpc"]["tpc_defective"] = ["%#x" % tpc_def[i] for i in range(8)]
        s["sm_status_now"] = fc.sm_count(dec)
        s["sm_ceiling_nondefective"] = sum(
            2 * (8 - bin(tpc_def[i] & 0xFF).count("1")) for i in range(8) if not (gpc_def >> i) & 1
        )
        if extra_regs:
            s["regs"].update(extra_regs)
            s["row_read_watch"] = sorted(set(s["row_read_watch"]) | set(extra_regs))
        return s

    def _apply_records_to_snap(self, base_snap: dict, records: list, ext_update=False) -> dict:
        out = copy.deepcopy(base_snap)
        for rec in records:
            out["rows"][rec["row"]] = rec["record"]
        rep, bit5 = fc.replay({i: fc.u32(v, "r") for i, v in enumerate(out["rows"])})
        self.assertIsNone(bit5)
        dec = fc.decode_fields(rep, fc.FIELDS + fc.KEEP_FIELDS)
        out["regs"]["GPC_DISABLE"] = "%#010x" % dec["gpc_disable"]
        out["regs"]["GPC_STATUS"] = "%#010x" % dec["gpc_disable"]
        out["regs"]["PES_DISABLE"] = "%#010x" % dec["pes_disable"]
        out["regs"]["FBP_DISABLE"] = "%#010x" % dec["fbp_disable"]
        out["regs"]["FBP_STATUS"] = "%#010x" % dec["fbp_disable"]
        out["regs"]["FBP_R_820368"] = "%#010x" % dec["fbpa_disable"]
        out["regs"]["FBIO_DISABLE"] = "%#010x" % dec["fbio_disable"]
        out["regs"]["ROP_L2_DISABLE"] = "%#010x" % dec["rop_l2_disable"]
        out["regs"]["OPT_DISABLE_GEN3_SPEED"] = "%#010x" % dec["disable_gen3_speed_bit9"]
        out["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "%#010x" % fc.magic_from_blocks(rep)
        out["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "%#010x" % dec["pcie_boot_gen23_dis"]
        out["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "%#010x" % dec["pcie_boot_gen3_dis"]
        out["per_gpc"]["tpc_disable"] = ["%#010x" % dec["tpc_gpc%d_disable" % i] for i in range(8)]
        out["per_gpc"]["tpc_status"] = ["%#010x" % dec["tpc_gpc%d_disable" % i] for i in range(8)]
        out["sm_status_now"] = fc.sm_count(dec)
        out["rows_nonzero"] = sum(1 for x in out["rows"] if int(x, 16) != 0)
        if ext_update:
            out["regs"]["OPT_SYS_PIPE_DISABLE"] = "%#010x" % dec["sys_pipe_disable"]
            out["regs"]["OPT_SYS_PIPE_STATUS"] = "%#010x" % dec["sys_pipe_disable"]
            out["regs"]["OPT_NVDEC_DISABLE"] = "%#010x" % dec["nvdec_disable"]
            out["regs"]["OPT_NVDEC_STATUS"] = "%#010x" % dec["nvdec_disable"]
            out["regs"]["OPT_NVJPG_DISABLE"] = "%#010x" % dec["nvjpg_ofa_bit146"]
            out["regs"]["OPT_NVJPG_STATUS"] = "%#010x" % dec["nvjpg_ofa_bit146"]
            out["regs"]["OPT_OFA_DISABLE"] = "%#010x" % dec["nvjpg_ofa_bit371"]
            out["regs"]["OPT_OFA_STATUS"] = "%#010x" % dec["nvjpg_ofa_bit371"]
            out["regs"]["OPT_NVLINK_DISABLE"] = "%#010x" % dec["keep_nvlink"]
        return out

    def _make_post_green(self, base_snap=None):
        snap = self._ext_snap() if base_snap is None else base_snap
        core_plan = self._export_plan(snap, {"compute": True, "memory": True, "pcie": True})
        return self._apply_records_to_snap(snap, core_plan["burn"]), core_plan

    @staticmethod
    def _snap_bytes(obj: dict) -> bytes:
        return (json.dumps(obj, indent=2) + "\n").encode("utf-8")

    @staticmethod
    def _snap_die_id(snap_obj: dict) -> str:
        rows = snap_obj["rows"]
        return "".join(
            "%08x" % ((int(r, 16) if isinstance(r, str) else int(r)) & 0xFFFFFFFF)
            for r in rows[8:16]
        )

    def test_owner_sweep_phrase_accept_untested_and_legacy_both_validate(self):
        """ffcheck/vfi_burn accept 'ACCEPT UNTESTED <card>' and the older 'I RAN THE SWEEP <card>'; anything else is refused."""
        for i, (phrase, ok) in enumerate((("ACCEPT UNTESTED card1", True), ("I RAN THE SWEEP card1", True),
                                          ("ACCEPT UNTESTED card2", False), ("I RAN THE SWEEP card2", False),
                                          ("ACCEPT UNTESTED card1 ", False), ("accept untested card1", False))):
            with self.subTest(phrase=phrase):
                p, _sha, _ms, _obj = self._make_sweep("phr-%d.json" % i, mode="owner_attestation", nvdec_mask=0,
                                                      nvjpg_ofa=0, extra={"attestation_phrase": phrase})
                if ok:
                    info = vb.load_media_sweep(p, ["nvdec", "nvjpg_ofa"])
                    self.assertEqual(info["mode"], "owner_attestation")
                else:
                    with self.assertRaises((ValueError, fc.PlanError)):
                        vb.load_media_sweep(p, ["nvdec", "nvjpg_ofa"])

    def _make_sweep(self, name="sweep.json", *, snap=None, die_id=None, snapshot_sha256=None,
                    nvdec_mask=0, nvjpg_ofa=0, schema="ga100-media-sweep-v1",
                    utc="2026-01-02T00:00:00Z", tool="tools/burn/media_sweep.py",
                    mode="log", log_sha256="22" * 32, attested_card=None,
                    extra=None, drop=()):
        snap_src = self.snap_obj if snap is None else snap
        obj = {}
        if schema is not None:
            obj["schema"] = schema
        if utc is not None:
            obj["utc"] = utc
        if tool is not None:
            obj["tool"] = tool
        if die_id is None:
            die_id = self._snap_die_id(snap_src)
        obj["die_id"] = die_id
        if snapshot_sha256 is None:
            snapshot_sha256 = hashlib.sha256(self._snap_bytes(snap_src)).hexdigest()
        obj["snapshot_sha256"] = snapshot_sha256
        if mode is not None:
            obj["mode"] = mode
        if mode == "log":
            if log_sha256 is not None:
                obj["log_sha256"] = log_sha256
        elif mode == "owner_attestation":
            card_lbl = "card1" if attested_card is None else attested_card
            obj["attested_card"] = card_lbl
            obj["attestation_phrase"] = "I RAN THE SWEEP " + card_lbl
        if nvdec_mask is not None:
            obj["nvdec_mask"] = nvdec_mask
        if nvjpg_ofa is not None:
            obj["nvjpg_ofa"] = nvjpg_ofa
        if extra:
            obj.update(extra)
        for k in drop:
            obj.pop(k, None)
        path = self._write_json(name, obj)
        sha = fc.sha256_file(path)
        ms_obj = {"sha256": sha}
        for k in ("die_id", "snapshot_sha256", "utc", "tool", "mode", "log_sha256", "attested_card",
                  "nvdec_mask", "nvjpg_ofa"):
            if k in obj:
                ms_obj[k] = obj[k]
        return path, sha, obj, ms_obj

    @staticmethod
    def _sweep_opt(ms_obj, groups):
        if ms_obj is None:
            return None
        out = {}
        for k in ("sha256", "die_id", "snapshot_sha256", "utc", "tool", "mode", "log_sha256", "attested_card"):
            if k in ms_obj:
                out[k] = ms_obj[k]
        if groups.get("nvdec") and "nvdec_mask" in ms_obj:
            out["nvdec_mask"] = ms_obj["nvdec_mask"]
        if groups.get("nvjpg_ofa") and "nvjpg_ofa" in ms_obj:
            out["nvjpg_ofa"] = ms_obj["nvjpg_ofa"]
        return out

    def _export_raw(self, snap_bytes: bytes, groups: dict, media_keep_off=None, media_sweep=None,
                    allow_postburn_snap_sha=False):
        node = self._need_node()
        html = os.path.join(HERE, "..", "tools", "fuseplan", "fuseplan.html")
        exp = os.path.join(HERE, "..", "tools", "burn", "fuseplan_export.js")
        cmd = [node, exp, html, "-", json.dumps(groups)]
        if isinstance(media_keep_off, dict):
            if media_keep_off.get("nvdec") is not None:
                cmd += ["--media-keep-off-nvdec", str(media_keep_off["nvdec"])]
            if media_keep_off.get("nvjpg_ofa") is not None:
                cmd += ["--media-keep-off-nvjpg-ofa", str(media_keep_off["nvjpg_ofa"])]
        if media_sweep is not None:
            cmd += ["--media-sweep", str(media_sweep)]
        if allow_postburn_snap_sha:
            cmd += ["--allow-postburn-snap-sha"]
        return subprocess.run(cmd, input=snap_bytes, capture_output=True)

    def _export_plan(self, snap_obj: dict, groups: dict, media_keep_off=None, media_sweep=None,
                     allow_postburn_snap_sha=False) -> dict:
        r = self._export_raw(self._snap_bytes(snap_obj), groups,
                             media_keep_off=media_keep_off, media_sweep=media_sweep,
                             allow_postburn_snap_sha=allow_postburn_snap_sha)
        self.assertEqual(r.returncode, 0, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace"))
        return json.loads(r.stdout)

    def _batch_node_run(self, items: list, html_text=None) -> list:
        """Evaluate multiple FusePlan.run/exportPlan cases in a single Node invocation."""
        node = self._need_node()
        if html_text is None:
            with open(os.path.join(HERE, "..", "tools", "fuseplan", "fuseplan.html"), "r", encoding="utf-8") as f:
                html_text = f.read()
        script = (
            "const fs=require('fs'), vm=require('vm');"
            "const data=JSON.parse(fs.readFileSync(0,'utf8'));"
            "const m=data.html.match(/<script id=\"fuseplan-core\">([\\s\\S]*?)<\\/script>/);"
            "if(!m) process.exit(2);"
            "const ctx={}; vm.createContext(ctx); vm.runInContext(m[1], ctx);"
            "const fp=ctx.FusePlan;"
            "const out=data.items.map(it=>{"
            "  const opts={groups: it.groups};"
            "  if(it.media_keep_off !== undefined && it.media_keep_off !== null) opts.media_keep_off = it.media_keep_off;"
            "  if(it.media_sweep !== undefined && it.media_sweep !== null) opts.media_sweep = it.media_sweep;"
            "  const rep=fp.run(it.snap, opts);"
            "  return {planState: rep.planState, errors: rep.errors, refusals: rep.refusals,"
            "          exported: rep.planState==='ok' ? fp.exportPlan(rep) : null};"
            "});"
            "process.stdout.write(JSON.stringify(out));"
        )
        payload = json.dumps({"html": html_text, "items": items}).encode("utf-8")
        r = subprocess.run([node, "-e", script], input=payload, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        return json.loads(r.stdout)

    def _write_json(self, name: str, obj: dict) -> str:
        path = os.path.join(self.d, name)
        with open(path, "wb") as f:
            f.write(self._snap_bytes(obj))
        return path

    def _after_ext(self, pre_snap_obj: dict, plan_loaded: dict, n=None, reg_overrides=None) -> str:
        s = copy.deepcopy(pre_snap_obj)
        pre_rows = {i: int(x, 16) for i, x in enumerate(pre_snap_obj["rows"])}
        for r in plan_loaded["records"][:n]:
            pre_rows[r["row"]] = r["word"]
        s["rows"] = ["%#010x" % pre_rows[i] for i in range(512)]
        fin = fc.decode_fields(fc.replay(pre_rows)[0], fc.FIELDS + fc.KEEP_FIELDS)
        for key, reg in fc.SNAP_FUSED.items():
            s["regs"][reg] = "%#010x" % fin[key]
        s["per_gpc"]["tpc_disable"] = ["%#x" % fin["tpc_gpc%d_disable" % i] for i in range(8)]
        for key, (reg, bit) in fc.SNAP_PCIE.items():
            v = (int(s["regs"][reg], 16) & ~(1 << bit)) | (fin[key] << bit)
            s["regs"][reg] = "%#010x" % v
        if "sys_pipe" in plan_loaded["groups"]:
            s["regs"]["OPT_SYS_PIPE_DISABLE"] = "%#010x" % fin["sys_pipe_disable"]
            s["regs"]["OPT_SYS_PIPE_STATUS"] = "%#010x" % fin["sys_pipe_disable"]
        if "nvdec" in plan_loaded["groups"]:
            s["regs"]["OPT_NVDEC_DISABLE"] = "%#010x" % fin["nvdec_disable"]
            s["regs"]["OPT_NVDEC_STATUS"] = "%#010x" % fin["nvdec_disable"]
        if "nvjpg_ofa" in plan_loaded["groups"]:
            s["regs"]["OPT_NVJPG_DISABLE"] = "%#010x" % fin["nvjpg_ofa_bit146"]
            s["regs"]["OPT_NVJPG_STATUS"] = "%#010x" % fin["nvjpg_ofa_bit146"]
            s["regs"]["OPT_OFA_DISABLE"] = "%#010x" % fin["nvjpg_ofa_bit371"]
            s["regs"]["OPT_OFA_STATUS"] = "%#010x" % fin["nvjpg_ofa_bit371"]
        if "OPT_NVLINK_DISABLE" in s["regs"]:
            s["regs"]["OPT_NVLINK_DISABLE"] = "%#010x" % fin["keep_nvlink"]
        if reg_overrides:
            s["regs"].update(reg_overrides)
        return self._write_json("after-ext-%d.json" % len(os.listdir(self.d)), s)

    def _ns(self, **kw):
        defaults = {
            "allow_group": [],
            "media_keep_off_nvdec": None,
            "media_keep_off_nvjpg_ofa": None,
            "media_sweep": None,
        }
        defaults.update(kw)
        return argparse.Namespace(**defaults)

    def test_table_parity_core_js_vs_ffcheck(self):
        """Red Line #5a: exact coordinate parity between FusePlan (fuseplan.html) and ffcheck.py."""
        node = self._need_node()
        html = os.path.join(HERE, "..", "tools", "fuseplan", "fuseplan.html")
        script = (
            "const fs=require('fs'), vm=require('vm');"
            "const m=fs.readFileSync(process.argv[1],'utf8')"
            ".match(/<script id=\"fuseplan-core\">([\\s\\S]*?)<\\/script>/);"
            "if(!m) process.exit(2);"
            "const ctx={}; vm.createContext(ctx); vm.runInContext(m[1], ctx);"
            "const fp=ctx.FusePlan;"
            "process.stdout.write(JSON.stringify({"
            "FIELDS: fp.FIELDS, KEEP_FIELDS: fp.KEEP_FIELDS,"
            " EXTENDED_GROUPS: fp.EXTENDED_GROUPS, GROUPS: fp.GROUPS"
            "}));"
        )
        r = subprocess.run([node, "-e", script, html], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        js = json.loads(r.stdout)

        # Burnable fields: 18 core (10 compute + 4 memory + 4 pcie) + 4 extended = 22 fields with exact coordinates.
        js_burnable = [f for f in js["FIELDS"] if f["group"] != "nvlink"]
        py_burnable = list(fc.FIELDS)
        self.assertEqual(len(py_burnable), 22)
        self.assertEqual(sum(1 for f in py_burnable if f.group in fc.CORE_GROUPS), 18)
        self.assertEqual(sum(1 for f in py_burnable if f.group in fc.EXTENDED_GROUPS), 4)
        self.assertEqual(
            [(f["key"], f["chain"], f["bit"], f["width"], f["group"], f.get("defectKey", "")) for f in js_burnable],
            [(f.key, f.chain, f.bit, f.width, f.group, f.defect_key) for f in py_burnable],
        )

        # Verify extended groups match and default OFF in core.js while core groups default ON.
        self.assertEqual(set(js["EXTENDED_GROUPS"]), set(fc.EXTENDED_GROUPS))
        self.assertEqual(set(fc.EXTENDED_GROUPS), {"sys_pipe", "nvdec", "nvjpg_ofa"})
        for g in fc.CORE_GROUPS:
            self.assertTrue(js["GROUPS"][g]["def"], g)
        for g in fc.EXTENDED_GROUPS:
            self.assertFalse(js["GROUPS"][g]["def"], g)
        self.assertFalse(js["GROUPS"]["nvlink"]["def"])

        # Verify KEEP_FIELDS coordinate parity (DEVIDA, DEVIDB, c2 b39 bit1) + NVLink protection at (1, 368, 3).
        js_keep_coords = [(f["chain"], f["bit"], f["width"]) for f in js["KEEP_FIELDS"]]
        py_keep_by_key = {f.key: (f.chain, f.bit, f.width) for f in fc.KEEP_FIELDS}
        self.assertEqual(set(py_keep_by_key), {"keep_devida", "keep_devidb", "keep_c2_b39_bit1", "keep_nvlink"})
        self.assertEqual(
            [py_keep_by_key["keep_devida"], py_keep_by_key["keep_devidb"], py_keep_by_key["keep_c2_b39_bit1"]],
            js_keep_coords,
        )
        js_nvlink = [f for f in js["FIELDS"] if f["key"] == "nvlink_disable"]
        self.assertEqual(len(js_nvlink), 1)
        self.assertEqual((js_nvlink[0]["chain"], js_nvlink[0]["bit"], js_nvlink[0]["width"]),
                         py_keep_by_key["keep_nvlink"])
        self.assertEqual(py_keep_by_key["keep_nvlink"], (1, 368, 3))

    def test_default_plan_byte_identical_to_baseline(self):
        """Red Line #5b: default core-only plan export is byte-identical to frozen synth-plan.json."""
        with open(SNAP_PATH, "rb") as f:
            snap_raw = f.read()
        with open(PLAN_PATH, "rb") as f:
            want_raw = f.read()
        for groups in (
            {"compute": True, "memory": True, "pcie": True},
            {"compute": True, "memory": True, "pcie": True,
             "sys_pipe": False, "nvdec": False, "nvjpg_ofa": False, "nvlink": False},
        ):
            with self.subTest(groups=groups):
                r = self._export_raw(snap_raw, groups)
                self.assertEqual(r.returncode, 0, r.stdout.decode("utf-8", "replace"))
                self.assertEqual(r.stdout, want_raw)
                got_obj = json.loads(r.stdout)
                self.assertNotIn("allow_extended_groups", got_obj)
                self.assertNotIn("media_keep_off", got_obj)
                self.assertEqual(got_obj["groups"], self.plan_obj["groups"])
                self.assertEqual(got_obj["burn"], self.plan_obj["burn"])
                self.assertEqual(got_obj["targets"], self.plan_obj["targets"])

    def test_red_line_5b_multi_geometry_green_parity(self):
        """Red Line #5b across diverse synthetic die geometries: byte-identical to b9a113d and pinned digests."""
        geoms = [
            ("synth_c03_126sm", copy.deepcopy(self.snap_obj)),
            ("golden_128sm_fbpa_blk8", self._make_geom_snap(
                "golden_128sm_fbpa_blk8", gpc_dis=0x13, gpc_def=0x00, tpc_def=[0] * 8, fbp_dis=0xC40, fbp_def=0x840)),
            ("dead_gpc7_110sm_fbp09", self._make_geom_snap(
                "dead_gpc7_110sm_fbp09", gpc_dis=0x93, gpc_def=0x80,
                tpc_dis=[0xFF, 0xFF, 0x01, 0x05, 0xFF, 0x01, 0x01, 0xFF],
                tpc_def=[0, 0, 0, 0x04, 0, 0, 0, 0xFF],
                pes_dis=0xE0703F, pes_def=0xE00000, fbp_dis=0x02D, fbp_def=0x009)),
            ("dead_gpc5_112sm_fbp24", self._make_geom_snap(
                "dead_gpc5_112sm_fbp24", gpc_dis=0x33, gpc_def=0x20,
                tpc_dis=[0xFF, 0xFF, 0x01, 0x01, 0xFF, 0xFF, 0x01, 0x01],
                tpc_def=[0, 0, 0, 0, 0, 0xFF, 0, 0],
                pes_dis=0x03F03F, pes_def=0x038000, fbp_dis=0x02D, fbp_def=0x024)),
            ("mixed_tpc_pes_116sm_fbp408", self._make_geom_snap(
                "mixed_tpc_pes_116sm_fbp408", gpc_dis=0x13, gpc_def=0x00,
                tpc_dis=[0xFF, 0xFF, 0x03, 0x01, 0xFF, 0x01, 0x01, 0x01],
                tpc_def=[0x01, 0x02, 0x01, 0x01, 0x04, 0x01, 0, 0],
                pes_dis=0x00703F, pes_def=0x000001, fbp_dis=0x419, fbp_def=0x408)),
            ("pcie_already_gen4_124sm", self._make_geom_snap(
                "pcie_already_gen4_124sm", tpc_def=[0, 0, 0x01, 0, 0, 0x01, 0, 0], pcie_done=True)),
            ("four_fbp_64gb_compute_pcie", self._make_geom_snap(
                "four_fbp_64gb_compute_pcie", fbp_dis=0x852, fbp_def=0x852)),
            ("ext_regs_inconsistent_on_green", self._make_geom_snap(
                "ext_regs_inconsistent_on_green",
                extra_regs={
                    "OPT_SYS_PIPE_DISABLE": "0x000001ff", "OPT_SYS_PIPE_DEFECTIVE": "0x00000000",
                    "OPT_SYS_PIPE_STATUS": "0x000000fe",
                    "OPT_NVDEC_DISABLE": "0x0000003f", "OPT_NVDEC_STATUS": "0x0000000f",
                    "OPT_NVJPG_DISABLE": "0x00000002", "OPT_NVJPG_STATUS": "0x00000001",
                    "OPT_OFA_DISABLE": "0x00000001", "OPT_OFA_STATUS": "0xbadf5040",
                    "OPT_NVLINK_DISABLE": "0x0000000f", "OPT_NVLINK_DEFECTIVE": "0x00000000",
                    "OPT_NVLINK_STATUS": "0x00000007",
                })),
        ]
        subsets = [
            ("cmp", {"compute": True, "memory": True, "pcie": True}),
            ("cp", {"compute": True, "memory": False, "pcie": True}),
            ("c", {"compute": True, "memory": False, "pcie": False}),
            ("m", {"compute": False, "memory": True, "pcie": False}),
            ("p", {"compute": False, "memory": False, "pcie": True}),
        ]
        # Pinned SHA-256 digests of b9a113d exportPlan output (works in non-git archives too).
        pinned = {
            ("synth_c03_126sm", "cmp"): "30d59380ba8cc42d88ea2df1f8deb7e59c5b7170299f64b6082510523452daae",
            ("synth_c03_126sm", "cp"): "ba97f5c6095ec1edee70d8b85f8598c4524026f04d1c2aafaf98afa3394d55ef",
            ("synth_c03_126sm", "c"): "7c209192eeedac273a77908cdef82df61c9c601fb434574d07f641d582477a0f",
            ("synth_c03_126sm", "m"): "c1a239cc2df166b86490b61cc47fe041d2ccc18c040e36cbdb47a7b97296b653",
            ("synth_c03_126sm", "p"): "29eab266a1859e7a555eda326e234c969b2662df1d62816021e6548b57a59a38",
            ("golden_128sm_fbpa_blk8", "cmp"): "f6e73a60c16a23b95961c8ca45a06936d067eae8c67373d7ca6322bbc32c1ae5",
            ("golden_128sm_fbpa_blk8", "cp"): "1f16e33abddcbe0f9a63e0c7e74c29125983a08471ae3db72151bcb2af852400",
            ("golden_128sm_fbpa_blk8", "c"): "fd708d9244cc3429a25b24114c4ea703e631384c90de086dfe17ac58214ddc61",
            ("golden_128sm_fbpa_blk8", "m"): "26e619e6d71a201104ef0a66a5302012d61d32b78c977b139770c49cec496b0d",
            ("golden_128sm_fbpa_blk8", "p"): "21ea1031c26db332c9d07f7e1a0eaf7a56f077de45a38000064f6e7338862369",
            ("dead_gpc7_110sm_fbp09", "cmp"): "024ab2a1118e73928c91bd2c708d19a7cf6a8aa0a141efe58e735224b0383559",
            ("dead_gpc7_110sm_fbp09", "cp"): "e32ff128e3461145301cce0e92800f2c036937992c4f0e002ea5df50c66ef53b",
            ("dead_gpc7_110sm_fbp09", "c"): "e5eb7a510df07c6a2de69f15f49862f12c342bb7d69bf447fd73db8ebb4b67f0",
            ("dead_gpc7_110sm_fbp09", "m"): "f7bbc1a30edd495b9276c60ab3fca9e6d2a76f5a049e638321084a43b414cd9c",
            ("dead_gpc7_110sm_fbp09", "p"): "6e994cb1eff71dca6aa5395ad24517a33bb9b44d4a447446c2f80cccd907641d",
            ("dead_gpc5_112sm_fbp24", "cmp"): "6cb85054952f00e098b4fd6f8616df8681b978edc282773295a8cacd1e5bb182",
            ("dead_gpc5_112sm_fbp24", "cp"): "bd58a3ae38921f696d2e51e3b91b382aa6334a4f8db382d99f225a2bb311fca3",
            ("dead_gpc5_112sm_fbp24", "c"): "2ad6a685072542d894c5bcf864c6bc5da2edb006558c657149354e8569759e42",
            ("dead_gpc5_112sm_fbp24", "m"): "d1a045bc07f04a408c14593dd079b6b051bfc7581d0ff0cd0f787a17d0c7fd69",
            ("dead_gpc5_112sm_fbp24", "p"): "4fcb09d2e4b2b450bdfdc8c4c6dd13c7e86fa8aa040c79db572ceb1c3bf1bad8",
            ("mixed_tpc_pes_116sm_fbp408", "cmp"): "36add5d555ee31e53c3ecb1e79a20b36f9041f9a0da293eaa398cebe74e57411",
            ("mixed_tpc_pes_116sm_fbp408", "cp"): "6f64516d5ae880ff10bf61d3a75bb2e2a406b93347c5fb3cd48c12a138517896",
            ("mixed_tpc_pes_116sm_fbp408", "c"): "61b46e73d4ec575ef750369a9437f13a42dad2ffc3002f19d5f99946867f1a09",
            ("mixed_tpc_pes_116sm_fbp408", "m"): "75140fbdd0cb23d836c8a6853e4b765831603abb89f07fe18b069fe3096065e5",
            ("mixed_tpc_pes_116sm_fbp408", "p"): "8560e71c890fec9a3824b6c7974ea9c572185a7342b24c038666f0a2b70f9c0a",
            ("pcie_already_gen4_124sm", "cmp"): "e3f6699f9ffc859b01bd3a48ef01b36f67d1c77c1d619f80b2f1993fc97c045a",
            ("pcie_already_gen4_124sm", "cp"): "d07b0ba6e1a3208088bef83b40923c427502eab414141fdc3126ec4da087681b",
            ("pcie_already_gen4_124sm", "c"): "2959e904571d0d7434667484dc3ec3f05099939c592ac2b391570e3024da834d",
            ("pcie_already_gen4_124sm", "m"): "64dc91d6870ff08b1f53b7d2c71bd50069598e2548ca05a651f92f2265e17064",
            ("pcie_already_gen4_124sm", "p"): "noop",
            ("four_fbp_64gb_compute_pcie", "cmp"): "0552673e0abb68f07f13c7cee70d1612f9857aedbadf8888516b41defd5f0708",
            ("four_fbp_64gb_compute_pcie", "cp"): "0e308e000ec1f97d2b3b6cda30ed96ecc0d085c224a712492c86ae7f884c47fb",
            ("four_fbp_64gb_compute_pcie", "c"): "65c5090dfccb1224900cccc85d6dff7714c4fda842b789af34d1c388a4264462",
            ("four_fbp_64gb_compute_pcie", "m"): "noop",
            ("four_fbp_64gb_compute_pcie", "p"): "d9db61a01b3aea06f809d51391f96c90d9a2ea75f280b13323c3f62d6bcac995",
            ("ext_regs_inconsistent_on_green", "cmp"): "30d59380ba8cc42d88ea2df1f8deb7e59c5b7170299f64b6082510523452daae",
            ("ext_regs_inconsistent_on_green", "cp"): "ba97f5c6095ec1edee70d8b85f8598c4524026f04d1c2aafaf98afa3394d55ef",
            ("ext_regs_inconsistent_on_green", "c"): "7c209192eeedac273a77908cdef82df61c9c601fb434574d07f641d582477a0f",
            ("ext_regs_inconsistent_on_green", "m"): "c1a239cc2df166b86490b61cc47fe041d2ccc18c040e36cbdb47a7b97296b653",
            ("ext_regs_inconsistent_on_green", "p"): "29eab266a1859e7a555eda326e234c969b2662df1d62816021e6548b57a59a38",
        }
        items, meta = [], []
        by_name = dict(geoms)
        for gname, gsnap in geoms:
            txt = json.dumps(gsnap)
            for sname, sgrp in subsets:
                items.append({"snap": txt, "groups": sgrp})
                meta.append((gname, sname))
        cur_out = self._batch_node_run(items)
        # If git history has b9a113d, compare directly against b9a113d:tools/fuseplan/fuseplan.html as well.
        b9_out = None
        repo_root = os.path.join(HERE, "..")
        if os.path.exists(os.path.join(repo_root, ".git")) and shutil.which("git"):
            chk = subprocess.run(["git", "-C", repo_root, "cat-file", "-e", "b9a113d:tools/fuseplan/fuseplan.html"],
                                 capture_output=True)
            if chk.returncode == 0:
                b9_html = subprocess.check_output(
                    ["git", "-C", repo_root, "show", "b9a113d:tools/fuseplan/fuseplan.html"]
                ).decode("utf-8")
                b9_out = self._batch_node_run(items, html_text=b9_html)
        for idx, (gname, sname) in enumerate(meta):
            res = cur_out[idx]
            got_sig = hashlib.sha256(res["exported"].encode("utf-8")).hexdigest() if res["exported"] else res["planState"]
            self.assertEqual(got_sig, pinned[(gname, sname)], (gname, sname))
            if b9_out is not None:
                self.assertEqual(res["planState"], b9_out[idx]["planState"], (gname, sname))
                self.assertEqual(res["exported"], b9_out[idx]["exported"], (gname, sname))
            if res["planState"] == "ok":
                errs = fc.check_plan(fc.load_snapshot(by_name[gname]), fc.load_plan(json.loads(res["exported"])))["errors"]
                self.assertEqual(errs, [], (gname, sname, errs))

    def test_core_only_ignores_inconsistent_extended_regs(self):
        """Core-only Green plans pass Python + Node byte-identically even when unselected ext regs are bad."""
        with open(PLAN_PATH, "rb") as f:
            want_raw = f.read()
        bad_sets = [
            ("sys_pipe_mismatch", {"OPT_SYS_PIPE_DISABLE": "0x000000ff"}),
            ("sys_pipe_wide", {"OPT_SYS_PIPE_DISABLE": "0x000001fe"}),
            ("nvdec_mismatch", {"OPT_NVDEC_DISABLE": "0x0000000f"}),
            ("nvdec_wide", {"OPT_NVDEC_DISABLE": "0x0000003f"}),
            ("media_and_nvlink_wide", {
                "OPT_NVJPG_DISABLE": "0x00000002", "OPT_OFA_STATUS": "0xbadf5040",
                "OPT_NVLINK_DISABLE": "0x0000000f",
            }),
        ]
        core_groups = {"compute": True, "memory": True, "pcie": True}
        want_str = want_raw.decode("utf-8").rstrip("\n")
        node_items = []
        for label, overrides in bad_sets:
            with self.subTest(case=label):
                s = copy.deepcopy(self.snap_obj)
                regs = dict(self.EXT_REGS_DEFAULT)
                regs.update(overrides)
                s["regs"].update(regs)
                s["row_read_watch"] = sorted(set(s["row_read_watch"]) | set(regs))
                self.assertEqual(fc.check_plan(fc.load_snapshot(s), self.plan)["errors"], [])
                node_items.append({"snap": json.dumps(s), "groups": core_groups})
        for (label, _), nr in zip(bad_sets, self._batch_node_run(node_items)):
            self.assertEqual(nr["planState"], "ok", (label, nr))
            self.assertEqual(nr["exported"], want_str, label)
        # End-to-end cmd_check on core-only plan with inconsistent extended regs passes RC_OK (via fuseplan_export.js).
        s_bad = copy.deepcopy(self.snap_obj)
        s_bad["regs"].update(dict(self.EXT_REGS_DEFAULT, OPT_SYS_PIPE_DISABLE="0x000001ff",
                                  OPT_NVDEC_DISABLE="0x0000003f", OPT_OFA_STATUS="0xbadf5040"))
        s_bad["row_read_watch"] = sorted(set(s_bad["row_read_watch"]) | set(self.EXT_REGS_DEFAULT))
        sp = self._write_json("core-inconsistent-ext.json", s_bad)
        log = []
        self.assertEqual(vb.cmd_check(self._ns(plan=PLAN_PATH, snapshot=sp), log=log.append), vb.RC_OK, log)

    def test_extended_groups_positive_blocks_defects_check_and_verify(self):
        ext_groups = {"compute": False, "memory": False, "pcie": False,
                      "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}
        ext_allow = ["sys_pipe", "nvdec", "nvjpg_ofa"]

        # 1. All 3 extended groups on a post-Green snapshot with clean SYS_PIPE (OPT_SYS_PIPE_DEFECTIVE = 0x00)
        #    and extra non-zero bits in block 9 (0xa5a4) to prove only bit 2 clears (0xa5a0).
        snap_obj, _ = self._make_post_green(self._ext_snap(blk9_data=0xA5A4, blk23_data=0x0FEF))
        sw1_p, sw1_sha, _, _ = self._make_sweep("pos-sweep1.json", snap=snap_obj, nvdec_mask=0, nvjpg_ofa=0)
        plan_obj = self._export_plan(snap_obj, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw1_p)
        self.assertEqual(plan_obj.get("allow_extended_groups"), ["nvdec", "nvjpg_ofa", "sys_pipe"])
        self.assertEqual(plan_obj.get("media_keep_off"), self.MKO_ZERO)
        self.assertEqual(plan_obj.get("media_sweep", {}).get("sha256"), sw1_sha)
        snap_l = fc.load_snapshot(snap_obj)
        plan_l = fc.load_plan(plan_obj)
        res = fc.check_plan(snap_l, plan_l, allowed_groups=set(ext_allow))
        self.assertEqual(res["errors"], [])

        # Block 1:8 preserves post-Green FBPA + GPC bits (0x0006) and clears only NVDEC (0xf806 -> 0x0006).
        b8 = [(i, r) for i, r in enumerate(plan_l["records"]) if (r["chain"], r["block"]) == (1, 8)]
        self.assertEqual(len(b8), 1)
        i8, r8 = b8[0]
        self.assertEqual(i8, 0)
        self.assertEqual((r8["old"], r8["new"]), (0xF806, 0x0006))
        self.assertEqual(r8["fields"], ["nvdec_disable"])

        # Block 1:9 clears ONLY bit 2 (0xa5a4 -> 0xa5a0).
        b9 = [r for r in plan_l["records"] if (r["chain"], r["block"]) == (1, 9)]
        self.assertEqual(len(b9), 1)
        self.assertEqual((b9[0]["old"], b9[0]["new"]), (0xA5A4, 0xA5A0))
        self.assertEqual(b9[0]["fields"], ["nvjpg_ofa_bit146"])

        # Block 1:23 appears ONCE clearing bit 3 (nvjpg_ofa_bit371) + bits 4..11 (sys_pipe), preserving NVLink 0..2 = 0x7.
        b23 = [r for r in plan_l["records"] if (r["chain"], r["block"]) == (1, 23)]
        self.assertEqual(len(b23), 1)
        self.assertEqual((b23[0]["old"], b23[0]["new"]), (0x0FEF, 0x0007))
        self.assertEqual(set(b23[0]["fields"]), {"nvjpg_ofa_bit371", "sys_pipe_disable"})
        self.assertEqual(res["final"]["keep_nvlink"], 0x7)

        # 2. Standard 0x0004 -> 0x0000 in block 9 + OPT_SYS_PIPE_DEFECTIVE = 0x80 (7/8 pipes, pipe 7 preserved).
        snap_def, _ = self._make_post_green(self._ext_snap(blk9_data=0x0004, blk23_data=0x0FEF,
                                                           reg_overrides={"OPT_SYS_PIPE_DEFECTIVE": "0x00000080"}))
        sweep_p, sweep_sha, _, _ = self._make_sweep("pos-sweep-def.json", snap=snap_def, nvdec_mask=0, nvjpg_ofa=0)
        plan_def = self._export_plan(snap_def, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sweep_p)
        self.assertEqual(plan_def["targets"]["sys_pipe_disable"], "0x80")
        plan_def_l = fc.load_plan(plan_def)
        b9_std = [r for r in plan_def_l["records"] if (r["chain"], r["block"]) == (1, 9)][0]
        self.assertEqual((b9_std["old"], b9_std["new"]), (0x0004, 0x0000))
        b23_def = [r for r in plan_def_l["records"] if (r["chain"], r["block"]) == (1, 23)][0]
        self.assertEqual((b23_def["old"], b23_def["new"]), (0x0FEF, 0x0807))
        res_def = fc.check_plan(fc.load_snapshot(snap_def), plan_def_l, allowed_groups=set(ext_allow))
        self.assertEqual(res_def["errors"], [])
        self.assertEqual(res_def["summary"]["sys_pipe_after"], 0x80)
        self.assertEqual(res_def["final"]["keep_nvlink"], 0x7)

        # End-to-end vfi_burn.cmd_check and vfi_burn.cmd_verify with --allow-group, --media-keep-off-*, --media-sweep.
        snap_p = self._write_json("ext-snap.json", snap_def)
        plan_p = self._write_json("ext-plan.json", plan_def)
        log = []
        a_chk = self._ns(plan=plan_p, snapshot=snap_p, allow_group=ext_allow,
                         media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p)
        self.assertEqual(vb.cmd_check(a_chk, log=log.append), vb.RC_OK, log)
        self.assertIn("media-sweep-sha256 " + sweep_sha, log)

        after_ok = self._after_ext(snap_def, plan_def_l)
        vlog = []
        a_ver = self._ns(plan=plan_p, snapshot=snap_p, after=after_ok, allow_group=ext_allow,
                         media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p)
        # Plans with nvdec or nvjpg_ofa return RC_MEDIA_UNVERIFIED (7), NEVER COMPLETE (0).
        self.assertEqual(vb.cmd_verify(a_ver, log=vlog.append), vb.RC_MEDIA_UNVERIFIED, vlog)
        self.assertTrue(any("REGISTERS AT TARGET; ENGINES NOT VERIFIED" in x
                            and "SYS_PIPE 0x80 (7 pipes)" in x and "NVDEC 0x00 (5 engines)" in x
                            for x in vlog), vlog)
        self.assertFalse(any("COMPLETE:" in x for x in vlog), vlog)

        # sys_pipe-only plan (no media groups) after Green burn returns RC_OK (0) COMPLETE and RC_PARTIAL (6) at n=0.
        post_green, _ = self._make_post_green()
        sp_plan = self._export_plan(post_green, {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})
        sp_plan_l = fc.load_plan(sp_plan)
        sp_snap_p = self._write_json("sp-only-snap.json", post_green)
        sp_plan_p = self._write_json("sp-only-plan.json", sp_plan)
        sp_after_p = self._after_ext(post_green, sp_plan_l)
        sp_log = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=sp_plan_p, snapshot=sp_snap_p, after=sp_after_p, allow_group=["sys_pipe"]),
            log=sp_log.append), vb.RC_OK, sp_log)
        self.assertTrue(any(x.startswith("COMPLETE:") for x in sp_log), sp_log)
        sp_after_0 = self._after_ext(post_green, sp_plan_l, n=0)
        sp_log0 = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=sp_plan_p, snapshot=sp_snap_p, after=sp_after_0, allow_group=["sys_pipe"]),
            log=sp_log0.append), vb.RC_PARTIAL, sp_log0)
        self.assertFalse(any("ENGINES NOT VERIFIED" in x for x in sp_log0), sp_log0)
        sp_after_0_def = self._after_ext(post_green, sp_plan_l, n=0,
                                         reg_overrides={"OPT_SYS_PIPE_DEFECTIVE": "0x00000040"})
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=sp_plan_p, snapshot=sp_snap_p, after=sp_after_0_def, allow_group=["sys_pipe"]),
            log=lambda *_: None), vb.RC_FAULT)

        # Complete-burn verify MUST fail if any extended or NVLink register did not reach target / moved.
        for bad_reg, bad_val in (
            ("OPT_SYS_PIPE_STATUS", "0x000000fe"),
            ("OPT_NVDEC_STATUS", "0x0000001f"),
            ("OPT_OFA_STATUS", "0x00000001"),
            ("OPT_NVJPG_STATUS", "0x00000001"),
            ("OPT_SYS_PIPE_DEFECTIVE", "0x000000c0"),
            ("OPT_NVLINK_DISABLE", "0x00000006"),
            ("OPT_NVLINK_DEFECTIVE", "0x00000001"),
        ):
            with self.subTest(complete_bad=bad_reg):
                ap = self._after_ext(snap_def, plan_def_l, reg_overrides={bad_reg: bad_val})
                a_v = self._ns(plan=plan_p, snapshot=snap_p, after=ap, allow_group=ext_allow,
                               media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p)
                self.assertEqual(vb.cmd_verify(a_v, log=lambda *_: None), vb.RC_FAULT)

        # Partial-burn verify: RC_PARTIAL (6) when n=0 (no media bit touched); RC_MEDIA_PARTIAL_UNVERIFIED (8) +
        # "ENGINES NOT VERIFIED" at n=1 (nvdec touched) and n=2 (nvdec + nvjpg_ofa_bit146 touched).
        after_part_0 = self._after_ext(snap_def, plan_def_l, n=0)
        vlog_p0 = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_p, snapshot=snap_p, after=after_part_0, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p),
            log=vlog_p0.append), vb.RC_PARTIAL, vlog_p0)
        self.assertFalse(any("ENGINES NOT VERIFIED" in x for x in vlog_p0), vlog_p0)

        for n_done in (1, 2):
            with self.subTest(partial_media_n=n_done):
                ap_m = self._after_ext(snap_def, plan_def_l, n=n_done)
                vlog_pm = []
                rc_pm = vb.cmd_verify(
                    self._ns(plan=plan_p, snapshot=snap_p, after=ap_m, allow_group=ext_allow,
                             media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p),
                    log=vlog_pm.append)
                self.assertEqual(rc_pm, vb.RC_MEDIA_PARTIAL_UNVERIFIED, vlog_pm)
                self.assertEqual(rc_pm, 8)
                self.assertTrue(any("ENGINES NOT VERIFIED" in x for x in vlog_pm), vlog_pm)

        # nvjpg_ofa-only 2-record plan: n=0 -> RC_PARTIAL (6); n=1 (bit 146 burned) -> RC_MEDIA_PARTIAL_UNVERIFIED (8).
        sw_pg_p, _, _, _ = self._make_sweep("pos-sweep-pg.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)
        jo_plan = self._export_plan(post_green, {"compute": False, "memory": False, "pcie": False, "nvjpg_ofa": True},
                                    media_keep_off={"nvjpg_ofa": 0}, media_sweep=sw_pg_p)
        jo_plan_l = fc.load_plan(jo_plan)
        jo_plan_p = self._write_json("jo-only-plan.json", jo_plan)
        jo_after_0 = self._after_ext(post_green, jo_plan_l, n=0)
        jo_log0 = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=jo_plan_p, snapshot=sp_snap_p, after=jo_after_0, allow_group=["nvjpg_ofa"],
                     media_keep_off_nvjpg_ofa=0, media_sweep=sw_pg_p),
            log=jo_log0.append), vb.RC_PARTIAL, jo_log0)
        self.assertFalse(any("ENGINES NOT VERIFIED" in x for x in jo_log0), jo_log0)
        jo_after_1 = self._after_ext(post_green, jo_plan_l, n=1)
        jo_log1 = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=jo_plan_p, snapshot=sp_snap_p, after=jo_after_1, allow_group=["nvjpg_ofa"],
                     media_keep_off_nvjpg_ofa=0, media_sweep=sw_pg_p),
            log=jo_log1.append), vb.RC_MEDIA_PARTIAL_UNVERIFIED, jo_log1)
        self.assertTrue(any("ENGINES NOT VERIFIED" in x for x in jo_log1), jo_log1)

        # Partial-burn verify MUST fail on EVERY row-vs-register contradiction (including OPT_SYS_PIPE_DEFECTIVE moved).
        partial_contradictions_n1 = [
            ("sys_pipe_status_zero", {"OPT_SYS_PIPE_STATUS": "0x00000000"}),
            ("sys_pipe_disable_zero_only", {"OPT_SYS_PIPE_DISABLE": "0x00000000"}),
            ("sys_pipe_both_zero", {"OPT_SYS_PIPE_DISABLE": "0x00000000", "OPT_SYS_PIPE_STATUS": "0x00000000"}),
            ("sys_pipe_defective_moved", {"OPT_SYS_PIPE_DEFECTIVE": "0x000000c0"}),
            ("nvdec_status_stale", {"OPT_NVDEC_STATUS": "0x0000001f"}),
            ("nvdec_disable_stale_only", {"OPT_NVDEC_DISABLE": "0x0000001f"}),
            ("nvdec_both_stale", {"OPT_NVDEC_DISABLE": "0x0000001f", "OPT_NVDEC_STATUS": "0x0000001f"}),
            ("nvjpg_status_zero", {"OPT_NVJPG_STATUS": "0x00000000"}),
            ("ofa_status_zero", {"OPT_OFA_STATUS": "0x00000000"}),
            ("ofa_both_zero", {"OPT_OFA_DISABLE": "0x00000000", "OPT_OFA_STATUS": "0x00000000"}),
            ("nvjpg_both_zero", {"OPT_NVJPG_DISABLE": "0x00000000", "OPT_NVJPG_STATUS": "0x00000000"}),
            ("nvjpg_ofa_all_zero", {
                "OPT_NVJPG_DISABLE": "0x00000000", "OPT_NVJPG_STATUS": "0x00000000",
                "OPT_OFA_DISABLE": "0x00000000", "OPT_OFA_STATUS": "0x00000000",
            }),
            ("nvlink_disable_mismatch", {"OPT_NVLINK_DISABLE": "0x00000006"}),
            ("nvlink_defective_moved", {"OPT_NVLINK_DEFECTIVE": "0x00000001"}),
        ]
        for label, overrides in partial_contradictions_n1:
            with self.subTest(partial_n1_bad=label):
                ap = self._after_ext(snap_def, plan_def_l, n=1, reg_overrides=overrides)
                a_v = self._ns(plan=plan_p, snapshot=snap_p, after=ap, allow_group=ext_allow,
                               media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p)
                self.assertEqual(vb.cmd_verify(a_v, log=lambda *_: None), vb.RC_FAULT)
        # Also catch OPT_SYS_PIPE_DEFECTIVE moved and NVJPG/OFA pair mismatch at n=2.
        for label, overrides in (
            ("sys_pipe_defective_moved_n2", {"OPT_SYS_PIPE_DEFECTIVE": "0x000000c0"}),
            ("nvjpg_ofa_both_one_n2", {
                "OPT_NVJPG_DISABLE": "0x00000001", "OPT_NVJPG_STATUS": "0x00000001",
                "OPT_OFA_DISABLE": "0x00000001", "OPT_OFA_STATUS": "0x00000001",
            }),
        ):
            with self.subTest(partial_n2_bad=label):
                ap = self._after_ext(snap_def, plan_def_l, n=2, reg_overrides=overrides)
                a_v = self._ns(plan=plan_p, snapshot=snap_p, after=ap, allow_group=ext_allow,
                               media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p)
                self.assertEqual(vb.cmd_verify(a_v, log=lambda *_: None), vb.RC_FAULT)

    def test_extended_groups_refusals(self):
        ext_groups = {"compute": False, "memory": False, "pcie": False,
                      "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}
        ext_allow = ["sys_pipe", "nvdec", "nvjpg_ofa"]
        snap_obj, _ = self._make_post_green(self._ext_snap(blk9_data=0x0004, blk23_data=0x0FEF))
        sweep_p, _, _, ms_obj = self._make_sweep("ref-sweep.json", snap=snap_obj, nvdec_mask=0, nvjpg_ofa=0)
        ms_opt = self._sweep_opt(ms_obj, ext_groups)
        plan_obj = self._export_plan(snap_obj, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sweep_p)
        plan_l = fc.load_plan(plan_obj)
        snap_l = fc.load_snapshot(snap_obj)
        snap_p = self._write_json("ref-snap.json", snap_obj)
        plan_p = self._write_json("ref-plan.json", plan_obj)
        after_p = self._after_ext(snap_obj, plan_l)

        # 1. Missing or partial --allow-group refused by cmd_check, cmd_verify, cmd_card (even unprivileged), and check_plan.
        orig_root, orig_open = vb.is_root, vb.open_card
        vb.is_root = lambda: True
        vb.open_card = lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("open_card must not be called"))
        self.addCleanup(lambda: (setattr(vb, "is_root", orig_root), setattr(vb, "open_card", orig_open)))
        for partial_allow in ([], ["sys_pipe", "nvdec"]):
            with self.subTest(allow_group=partial_allow):
                log_c = []
                self.assertEqual(vb.cmd_check(
                    self._ns(plan=plan_p, snapshot=snap_p, allow_group=partial_allow,
                             media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p),
                    log=log_c.append), vb.RC_REFUSED)
                self.assertTrue(any("--allow-group" in x for x in log_c), log_c)
                self.assertEqual(vb.cmd_verify(
                    self._ns(plan=plan_p, snapshot=snap_p, after=after_p, allow_group=partial_allow,
                             media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p),
                    log=lambda *_: None), vb.RC_REFUSED)
                for cmd in ("arm-check", "burn"):
                    log_card = []
                    self.assertEqual(vb.cmd_card(
                        self._ns(
                            cmd=cmd, bdf="0000:00:00.0", plan=plan_p, snapshot=snap_p,
                            plan_sha256=fc.sha256_file(plan_p), snapshot_sha256=fc.sha256_file(snap_p),
                            outdir=self.d, yes=False, step=True, test_row_only=False,
                            complete_partial=False, allow_group=partial_allow,
                            media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p,
                        ), log=log_card.append), vb.RC_REFUSED)
                    self.assertTrue(any("--allow-group" in x for x in log_card), (cmd, log_card))
                self.assertEqual(self.host_calls, [])
                errs = fc.check_plan(snap_l, plan_l, allowed_groups=set(partial_allow))["errors"]
                self.assertTrue(any("--allow-group" in e for e in errs), errs)

        # 1b. Default check_plan(snap, ext_plan) with no allowed_groups (and None) refuses extended plans.
        for errs_def in (fc.check_plan(snap_l, plan_l)["errors"],
                         fc.check_plan(snap_l, plan_l, allowed_groups=None)["errors"]):
            self.assertTrue(any("--allow-group" in e for e in errs_def), errs_def)

        # 1c. Unused --allow-group not in plan["groups"] is refused in check, verify, arm-check, and burn.
        log_extra = []
        self.assertEqual(vb.cmd_check(
            self._ns(plan=PLAN_PATH, snapshot=SNAP_PATH, allow_group=["sys_pipe"]),
            log=log_extra.append), vb.RC_REFUSED)
        self.assertTrue(any("not in plan.groups" in x for x in log_extra), log_extra)
        self.assertEqual(vb.cmd_card(
            self._ns(
                cmd="burn", bdf="0000:00:00.0", plan=PLAN_PATH, snapshot=SNAP_PATH,
                plan_sha256=fc.sha256_file(PLAN_PATH), snapshot_sha256=fc.sha256_file(SNAP_PATH),
                outdir=self.d, yes=False, step=False, test_row_only=False, complete_partial=False,
                allow_group=["sys_pipe"],
            ), log=lambda *_: None), vb.RC_REFUSED)
        post_green = snap_obj
        sp_only = self._export_plan(post_green, {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})
        sp_s = self._write_json("unused-allow-snap.json", post_green)
        sp_p = self._write_json("unused-allow-plan.json", sp_only)
        sp_a = self._after_ext(post_green, fc.load_plan(sp_only))
        self.assertEqual(vb.cmd_check(
            self._ns(plan=sp_p, snapshot=sp_s, allow_group=["sys_pipe", "nvdec"]),
            log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=sp_p, snapshot=sp_s, after=sp_a, allow_group=["sys_pipe", "nvdec"]),
            log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(self.host_calls, [])

        # 2. Missing or mismatched allow_extended_groups key in plan JSON -> load_plan & check_plan REFUSE.
        for label, mut in (
            ("missing", lambda p: p.pop("allow_extended_groups")),
            ("empty", lambda p: p.__setitem__("allow_extended_groups", [])),
            ("partial", lambda p: p.__setitem__("allow_extended_groups", ["sys_pipe", "nvdec"])),
            ("duplicate", lambda p: p.__setitem__("allow_extended_groups", ["sys_pipe", "sys_pipe", "nvdec", "nvjpg_ofa"])),
            ("non_list", lambda p: p.__setitem__("allow_extended_groups", "sys_pipe")),
        ):
            with self.subTest(allow_key=label):
                bad_p = copy.deepcopy(plan_obj)
                mut(bad_p)
                with self.assertRaises(fc.PlanError):
                    fc.load_plan(bad_p)
        # Core-only Green plan MUST refuse allow_extended_groups: [] AND ["sys_pipe"] in BOTH load_plan and check_plan.
        for bad_val in ([], ["sys_pipe"]):
            with self.subTest(core_allow_ext=bad_val):
                core_with_ext_key = copy.deepcopy(self.plan_obj)
                core_with_ext_key["allow_extended_groups"] = bad_val
                with self.assertRaises(fc.PlanError):
                    fc.load_plan(core_with_ext_key)
                loaded_core = fc.load_plan(self.plan_obj)
                loaded_core["allow_extended_groups"] = bad_val
                errs_ce = fc.check_plan(self.snap, loaded_core)["errors"]
                self.assertTrue(any("allow_extended_groups" in e for e in errs_ce), errs_ce)
        loaded_tampered = fc.load_plan(plan_obj)
        loaded_tampered["allow_extended_groups"] = ["sys_pipe"]
        errs_t = fc.check_plan(snap_l, loaded_tampered, allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("allow_extended_groups" in e for e in errs_t), errs_t)

        # 3. Independent 12-register presence & row_read_watch test: dropping ANY 1 of the 12 is refused by
        #    check_plan, Node export, and cmd_verify (never KeyError).
        self.assertEqual(fc.check_plan(self.snap, self.plan)["errors"], [])
        node_missing_items = []
        node_missing_meta = []
        after_base_obj = load(after_p)
        for rname in self.ALL_12_EXT_REGS:
            with self.subTest(missing_reg=rname):
                s_miss = copy.deepcopy(snap_obj)
                s_miss["regs"].pop(rname)
                errs = fc.check_plan(fc.load_snapshot(s_miss), plan_l, allowed_groups=set(ext_allow))["errors"]
                self.assertTrue(any(rname in e for e in errs), errs)
                node_missing_items.append({"snap": json.dumps(s_miss), "groups": ext_groups,
                                           "media_keep_off": self.MKO_ZERO, "media_sweep": ms_opt})
                node_missing_meta.append(("reg", rname))
                a_miss = copy.deepcopy(after_base_obj)
                a_miss["regs"].pop(rname)
                p_am = self._write_json("after-miss-reg-%s.json" % rname, a_miss)
                vlog_m = []
                self.assertEqual(vb.cmd_verify(
                    self._ns(plan=plan_p, snapshot=snap_p, after=p_am, allow_group=ext_allow,
                             media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p),
                    log=vlog_m.append), vb.RC_REFUSED)
                self.assertTrue(any(rname in x for x in vlog_m), vlog_m)
            with self.subTest(missing_watch=rname):
                s_mw = copy.deepcopy(snap_obj)
                s_mw["row_read_watch"].remove(rname)
                errs = fc.check_plan(fc.load_snapshot(s_mw), plan_l, allowed_groups=set(ext_allow))["errors"]
                self.assertTrue(any("row_read_watch" in e and rname in e for e in errs), errs)
                node_missing_items.append({"snap": json.dumps(s_mw), "groups": ext_groups,
                                           "media_keep_off": self.MKO_ZERO, "media_sweep": ms_opt})
                node_missing_meta.append(("watch", rname))
                a_mw = copy.deepcopy(after_base_obj)
                a_mw["row_read_watch"].remove(rname)
                p_aw = self._write_json("after-miss-watch-%s.json" % rname, a_mw)
                vlog_w = []
                self.assertEqual(vb.cmd_verify(
                    self._ns(plan=plan_p, snapshot=snap_p, after=p_aw, allow_group=ext_allow,
                             media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sweep_p),
                    log=vlog_w.append), vb.RC_REFUSED)
                self.assertTrue(any("row_read_watch" in x and rname in x for x in vlog_w), vlog_w)
        node_missing_res = self._batch_node_run(node_missing_items)
        for (kind, rname), nr in zip(node_missing_meta, node_missing_res):
            self.assertNotEqual(nr["planState"], "ok", (kind, rname, nr))
            msg = " ".join(nr["errors"] + nr["refusals"])
            self.assertIn(rname, msg, (kind, rname, msg))

        # 4. Out-of-field value test for EVERY ONE of the 12 registers in BOTH check_plan directly and Node export.
        wide_cases = [
            ("OPT_SYS_PIPE_DISABLE", "0x000001fe"),
            ("OPT_SYS_PIPE_DEFECTIVE", "0x00000100"),
            ("OPT_SYS_PIPE_STATUS", "0x000001fe"),
            ("OPT_NVDEC_DISABLE", "0x0000003f"),
            ("OPT_NVDEC_STATUS", "0x0000003f"),
            ("OPT_NVJPG_DISABLE", "0x00000002"),
            ("OPT_NVJPG_STATUS", "0x00000002"),
            ("OPT_OFA_DISABLE", "0x00000002"),
            ("OPT_OFA_STATUS", "0x00000002"),
            ("OPT_NVLINK_DISABLE", "0x00000008"),
            ("OPT_NVLINK_DEFECTIVE", "0x00000008"),
            ("OPT_NVLINK_STATUS", "0x00000008"),
        ]
        node_wide_items = []
        for rname, bad_val in wide_cases:
            with self.subTest(out_of_field=rname):
                s_w = copy.deepcopy(snap_obj)
                s_w["regs"][rname] = bad_val
                errs = fc.check_plan(fc.load_snapshot(s_w), plan_l, allowed_groups=set(ext_allow))["errors"]
                self.assertTrue(any(rname in e and "wider than" in e for e in errs), (rname, errs))
                node_wide_items.append({"snap": json.dumps(s_w), "groups": ext_groups,
                                        "media_keep_off": self.MKO_ZERO, "media_sweep": ms_opt})
        node_wide_res = self._batch_node_run(node_wide_items)
        for (rname, _), nr in zip(wide_cases, node_wide_res):
            self.assertNotEqual(nr["planState"], "ok", (rname, nr))
            msg = " ".join(nr["errors"] + nr["refusals"])
            self.assertTrue(rname in msg or (rname == "OPT_SYS_PIPE_DEFECTIVE" and "sys_pipe_defective" in msg),
                            (rname, msg))

        # 5. Live != replay mismatches for SYS_PIPE, NVDEC, NVJPG/OFA pair, and NVLink -> REFUSES in Python + Node.
        live_bad_cases = [
            ("sys_pipe_live_mismatch", {"OPT_SYS_PIPE_DISABLE": "0x000000fc", "OPT_SYS_PIPE_STATUS": "0x000000fc"}),
            ("nvdec_live_mismatch", {"OPT_NVDEC_DISABLE": "0x0000000f", "OPT_NVDEC_STATUS": "0x0000000f"}),
            ("nvjpg_ofa_live_mismatch", {"OPT_NVJPG_DISABLE": "0x00000000", "OPT_NVJPG_STATUS": "0x00000000"}),
            ("nvlink_live_mismatch", {"OPT_NVLINK_DISABLE": "0x00000006", "OPT_NVLINK_STATUS": "0x00000006"}),
        ]
        node_live_items = []
        for label, overrides in live_bad_cases:
            with self.subTest(mismatch=label):
                s_bad = copy.deepcopy(snap_obj)
                s_bad["regs"].update(overrides)
                errs = fc.check_plan(fc.load_snapshot(s_bad), plan_l, allowed_groups=set(ext_allow))["errors"]
                self.assertTrue(any("replay" in e for e in errs), errs)
                node_live_items.append({"snap": json.dumps(s_bad), "groups": ext_groups,
                                        "media_keep_off": self.MKO_ZERO, "media_sweep": ms_opt})
        for (label, _), nr in zip(live_bad_cases, self._batch_node_run(node_live_items)):
            self.assertNotEqual(nr["planState"], "ok", (label, nr))

        # 6. Status != disable mismatches -> REFUSES in Python + Node.
        status_bad_cases = [
            ("nvdec_status_diff", {"OPT_NVDEC_DISABLE": "0x0000000f", "OPT_NVDEC_STATUS": "0x0000001f"}, "OPT_NVDEC_STATUS"),
            ("nvdec_status_extra_bit", {"OPT_NVDEC_STATUS": "0x0000001e"}, "OPT_NVDEC_STATUS"),
            ("sys_pipe_status_diff", {"OPT_SYS_PIPE_STATUS": "0x000000ff"}, "OPT_SYS_PIPE_STATUS"),
            ("nvjpg_status_diff", {"OPT_NVJPG_STATUS": "0x00000000"}, "OPT_NVJPG_STATUS"),
            ("ofa_status_diff", {"OPT_OFA_STATUS": "0x00000000"}, "OPT_OFA_STATUS"),
        ]
        node_st_items = []
        for label, overrides, needle in status_bad_cases:
            with self.subTest(status_bad=label):
                s_bad = copy.deepcopy(snap_obj)
                s_bad["regs"].update(overrides)
                errs = fc.check_plan(fc.load_snapshot(s_bad), plan_l, allowed_groups=set(ext_allow))["errors"]
                self.assertTrue(any(needle in e for e in errs), errs)
                node_st_items.append({"snap": json.dumps(s_bad), "groups": ext_groups,
                                      "media_keep_off": self.MKO_ZERO, "media_sweep": ms_opt})
        for (label, _, _), nr in zip(status_bad_cases, self._batch_node_run(node_st_items)):
            self.assertNotEqual(nr["planState"], "ok", (label, nr))

        # 7. Tampered block 23 clearing NVLink bit 0 (0x7 -> 0x6) -> REFUSES.
        bad_nvlink = copy.deepcopy(plan_obj)
        r23 = [r for r in bad_nvlink["burn"] if (r["chain"], r["block"]) == (1, 23)][0]
        r23["new"] = "0x0006"
        r23["record"] = "%#010x" % fc.encode(1, 23, 0x0006)
        errs_nvl = fc.check_plan(snap_l, fc.load_plan(bad_nvlink), allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("belongs to no field" in e or "keep_nvlink" in e for e in errs_nvl), errs_nvl)

        # 8. Tampered block 9 touching bit 0 -> REFUSES.
        bad_b9 = copy.deepcopy(plan_obj)
        r9 = [r for r in bad_b9["burn"] if (r["chain"], r["block"]) == (1, 9)][0]
        r9["new"] = "0x0001"
        r9["record"] = "%#010x" % fc.encode(1, 9, 0x0001)
        errs_b9 = fc.check_plan(snap_l, fc.load_plan(bad_b9), allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("belongs to no field" in e for e in errs_b9), errs_b9)

        # 9. Tampered sys_pipe_disable target 0x00 when OPT_SYS_PIPE_DEFECTIVE == 0x80 -> REFUSES.
        snap_def80 = copy.deepcopy(snap_obj)
        snap_def80["regs"]["OPT_SYS_PIPE_DEFECTIVE"] = "0x00000080"
        errs_def = fc.check_plan(fc.load_snapshot(snap_def80), plan_l, allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("defective" in e.lower() or "SYS_PIPE target" in e for e in errs_def), errs_def)

    def test_media_keep_off_masks_and_redisable_recovery(self):
        post_green, _ = self._make_post_green()
        ext_groups = {"compute": False, "memory": False, "pcie": False,
                      "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}
        ext_allow = ["nvdec", "nvjpg_ofa", "sys_pipe"]
        sw0_p, _, _, _ = self._make_sweep("mko-sw0.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)
        sw02_p, _, _, _ = self._make_sweep("mko-sw02.json", snap=post_green, nvdec_mask=0x02, nvjpg_ofa=0)

        # 1. Node refuses nvdec/nvjpg_ofa without media_keep_off (even with valid --media-sweep).
        r_no_mko = self._export_raw(self._snap_bytes(post_green), ext_groups,
                                    media_keep_off=None, media_sweep=sw0_p)
        self.assertNotEqual(r_no_mko.returncode, 0)
        self.assertIn("media_keep_off", r_no_mko.stdout.decode("utf-8", "replace"))
        r_part_mko = self._export_raw(self._snap_bytes(post_green), ext_groups,
                                      media_keep_off={"nvdec": 0}, media_sweep=sw0_p)
        self.assertNotEqual(r_part_mko.returncode, 0)

        # 2. load_plan and check_plan refuse missing, malformed, out-of-range, or stray media_keep_off.
        valid_plan = self._export_plan(post_green, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw0_p)
        for label, mut in (
            ("missing", lambda p: p.pop("media_keep_off")),
            ("non_dict", lambda p: p.__setitem__("media_keep_off", [0, 0])),
            ("missing_nvdec", lambda p: p["media_keep_off"].pop("nvdec")),
            ("missing_nvjpg", lambda p: p["media_keep_off"].pop("nvjpg_ofa")),
            ("extra_key", lambda p: p["media_keep_off"].__setitem__("sys_pipe", 0)),
            ("nvdec_oob", lambda p: p["media_keep_off"].__setitem__("nvdec", 0x20)),
            ("nvdec_neg", lambda p: p["media_keep_off"].__setitem__("nvdec", -1)),
            ("nvdec_bool", lambda p: p["media_keep_off"].__setitem__("nvdec", True)),
            ("nvjpg_oob", lambda p: p["media_keep_off"].__setitem__("nvjpg_ofa", 2)),
            ("nvjpg_bool", lambda p: p["media_keep_off"].__setitem__("nvjpg_ofa", False)),
        ):
            with self.subTest(bad_plan_mko=label):
                bp = copy.deepcopy(valid_plan)
                mut(bp)
                with self.assertRaises(fc.PlanError):
                    fc.load_plan(bp)
        # Stray media_keep_off on a plan without media groups -> refused by load_plan and check_plan.
        core_mko = copy.deepcopy(self.plan_obj)
        core_mko["media_keep_off"] = {"nvdec": 0}
        with self.assertRaises(fc.PlanError):
            fc.load_plan(core_mko)
        loaded_core = fc.load_plan(self.plan_obj)
        loaded_core["media_keep_off"] = {"nvdec": 0}
        self.assertTrue(fc.check_plan(self.snap, loaded_core)["errors"])
        # Direct check_plan check when loaded plan dict has media_keep_off removed.
        loaded_no_mko = fc.load_plan(valid_plan)
        loaded_no_mko.pop("media_keep_off")
        self.assertTrue(any("media_keep_off" in e for e in fc.check_plan(
            fc.load_snapshot(post_green), loaded_no_mko, allowed_groups=set(ext_allow))["errors"]))

        # 3. CLI --media-keep-off-* missing, mismatched, or stray for unselected group -> RC_REFUSED.
        snap_p = self._write_json("mko-snap.json", post_green)
        plan_p = self._write_json("mko-plan.json", valid_plan)
        for label, nv_arg, jo_arg in (
            ("missing_both", None, None),
            ("missing_nvdec", None, 0),
            ("missing_nvjpg", 0, None),
            ("mismatch_nvdec", 0x02, 0),
            ("mismatch_nvjpg", 0, 1),
        ):
            with self.subTest(cli_mko=label):
                log_m = []
                self.assertEqual(vb.cmd_check(
                    self._ns(plan=plan_p, snapshot=snap_p, allow_group=ext_allow,
                             media_keep_off_nvdec=nv_arg, media_keep_off_nvjpg_ofa=jo_arg,
                             media_sweep=sw0_p),
                    log=log_m.append), vb.RC_REFUSED)
                self.assertTrue(any("--media-keep-off-" in x for x in log_m), log_m)
        # Stray CLI --media-keep-off-* on core-only or sys_pipe-only plan -> RC_REFUSED.
        for label, kw in (("stray_nvdec", {"media_keep_off_nvdec": 0}),
                          ("stray_nvjpg", {"media_keep_off_nvjpg_ofa": 0})):
            with self.subTest(stray_cli=label):
                self.assertEqual(vb.cmd_check(self._ns(plan=PLAN_PATH, snapshot=SNAP_PATH, **kw),
                                              log=lambda *_: None), vb.RC_REFUSED)
        # CLI type parsers accept dec & hex and reject out-of-range values.
        self.assertEqual(vb.nvdec_keep_off_type("0x02"), 2)
        self.assertEqual(vb.nvdec_keep_off_type("31"), 31)
        self.assertEqual(vb.nvjpg_ofa_keep_off_type("1"), 1)
        for bad_s in ("-1", "32", "0x20", "abc"):
            with self.assertRaises(argparse.ArgumentTypeError):
                vb.nvdec_keep_off_type(bad_s)
        for bad_s in ("-1", "2", "0x2", "yes"):
            with self.assertRaises(argparse.ArgumentTypeError):
                vb.nvjpg_ofa_keep_off_type(bad_s)

        # 4. Non-zero keep-off mask (nvdec=0x02, keeping NVDEC1 off -> target 0x02).
        plan_k02 = self._export_plan(post_green, ext_groups,
                                     media_keep_off={"nvdec": 0x02, "nvjpg_ofa": 0}, media_sweep=sw02_p)
        self.assertEqual(plan_k02["media_keep_off"], {"nvdec": 2, "nvjpg_ofa": 0})
        self.assertEqual(plan_k02["targets"]["nvdec_disable"], "0x2")
        r8_k02 = [r for r in plan_k02["burn"] if (r["chain"], r["block"]) == (1, 8)][0]
        self.assertEqual((int(r8_k02["new"], 16) >> 11) & 0x1F, 0x02)
        plan_k02_l = fc.load_plan(plan_k02)
        self.assertEqual(fc.check_plan(fc.load_snapshot(post_green), plan_k02_l, allowed_groups=set(ext_allow))["errors"], [])
        self.assertTrue(vb.fuseplan_crosscheck(self._snap_bytes(post_green), plan_k02_l,
                                               lambda *_: None, media_sweep_path=sw02_p))
        # Tampered target 0x00 (subset) when media_keep_off.nvdec is 0x02 -> refused.
        tampered_k02 = copy.deepcopy(plan_k02)
        tampered_k02["targets"]["nvdec_disable"] = "0x0"
        self.assertTrue(any("media_keep_off target" in e for e in fc.check_plan(
            fc.load_snapshot(post_green), fc.load_plan(tampered_k02), allowed_groups=set(ext_allow))["errors"]))
        # Superset media target mismatch (nvdec=0x03 while media_keep_off.nvdec=0x02, and
        # nvjpg_ofa=1 while media_keep_off.nvjpg_ofa=0) MUST be refused (target-only and target+record).
        sup_t_only = copy.deepcopy(plan_k02)
        sup_t_only["targets"]["nvdec_disable"] = "0x3"
        errs_sup1 = fc.check_plan(fc.load_snapshot(post_green), fc.load_plan(sup_t_only),
                                  allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("media_keep_off target" in e for e in errs_sup1), errs_sup1)
        sup_both = copy.deepcopy(plan_k02)
        sup_both["targets"]["nvdec_disable"] = "0x3"
        r8_sup = [r for r in sup_both["burn"] if (r["chain"], r["block"]) == (1, 8)][0]
        new_b8_03 = (int(r8_sup["new"], 16) & 0x07FF) | (0x03 << 11)
        r8_sup["new"] = "%#06x" % new_b8_03
        r8_sup["record"] = "%#010x" % fc.encode(1, 8, new_b8_03)
        errs_sup2 = fc.check_plan(fc.load_snapshot(post_green), fc.load_plan(sup_both),
                                  allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("media_keep_off target" in e for e in errs_sup2), errs_sup2)
        sup_jo = copy.deepcopy(plan_k02)
        sup_jo["targets"]["nvjpg_ofa_bit146"] = "0x1"
        errs_sup_jo = fc.check_plan(fc.load_snapshot(post_green), fc.load_plan(sup_jo),
                                    allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("media_keep_off target" in e for e in errs_sup_jo), errs_sup_jo)

        # cmd_check & cmd_verify with nvdec=0x02: RC_MEDIA_UNVERIFIED at 0x02, RC_FAULT at 0x00.
        plan_k02_p = self._write_json("mko02-plan.json", plan_k02)
        self.assertEqual(vb.cmd_check(
            self._ns(plan=plan_k02_p, snapshot=snap_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0x02, media_keep_off_nvjpg_ofa=0, media_sweep=sw02_p),
            log=lambda *_: None), vb.RC_OK)
        after_k02_ok = self._after_ext(post_green, plan_k02_l)
        vlog_02 = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_k02_p, snapshot=snap_p, after=after_k02_ok, allow_group=ext_allow,
                     media_keep_off_nvdec=0x02, media_keep_off_nvjpg_ofa=0, media_sweep=sw02_p),
            log=vlog_02.append), vb.RC_MEDIA_UNVERIFIED, vlog_02)
        self.assertTrue(any("REGISTERS AT TARGET; ENGINES NOT VERIFIED" in x and "NVDEC 0x02 (4 engines)" in x
                            for x in vlog_02), vlog_02)
        after_k02_bad = self._after_ext(post_green, plan_k02_l,
                                        reg_overrides={"OPT_NVDEC_DISABLE": "0x00000000",
                                                       "OPT_NVDEC_STATUS": "0x00000000"})
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_k02_p, snapshot=snap_p, after=after_k02_bad, allow_group=ext_allow,
                     media_keep_off_nvdec=0x02, media_keep_off_nvjpg_ofa=0, media_sweep=sw02_p),
            log=lambda *_: None), vb.RC_FAULT)

        # 5. Later re-disable records (recovery path):
        #    Start from a cold snapshot where Green + all 3 extended groups are already enabled (0x00 / 0).
        post_media_on = self._apply_records_to_snap(post_green, valid_plan["burn"], ext_update=True)
        self.assertEqual(post_media_on["regs"]["OPT_NVDEC_DISABLE"], "0x00000000")
        self.assertEqual(post_media_on["regs"]["OPT_NVJPG_DISABLE"], "0x00000000")
        self.assertEqual(post_media_on["regs"]["OPT_OFA_DISABLE"], "0x00000000")
        post_media_p = self._write_json("post-media-on.json", post_media_on)
        sw_pm02_p, _, _, _ = self._make_sweep("mko-pm-sw02.json", snap=post_media_on, nvdec_mask=0x02, nvjpg_ofa=0)
        sw_pmjo1_p, _, _, _ = self._make_sweep("mko-pm-swjo1.json", snap=post_media_on, nvdec_mask=0, nvjpg_ofa=1)

        # 5a. Re-disable NVDEC1: OPT_NVDEC_DISABLE 0x00 -> 0x02 with media_keep_off.nvdec = 0x02.
        nv_redis = self._export_plan(
            post_media_on, {"compute": False, "memory": False, "pcie": False, "nvdec": True},
            media_keep_off={"nvdec": 0x02}, media_sweep=sw_pm02_p,
        )
        self.assertEqual(len(nv_redis["burn"]), 1)
        self.assertEqual((nv_redis["burn"][0]["chain"], nv_redis["burn"][0]["block"]), (1, 8))
        self.assertEqual((int(nv_redis["burn"][0]["old"], 16) >> 11) & 0x1F, 0x00)
        self.assertEqual((int(nv_redis["burn"][0]["new"], 16) >> 11) & 0x1F, 0x02)
        nv_redis_l = fc.load_plan(nv_redis)
        self.assertEqual(fc.check_plan(fc.load_snapshot(post_media_on), nv_redis_l, allowed_groups={"nvdec"})["errors"], [])
        self.assertTrue(vb.fuseplan_crosscheck(self._snap_bytes(post_media_on), nv_redis_l,
                                               lambda *_: None, media_sweep_path=sw_pm02_p))
        nv_redis_p = self._write_json("nv-redis.json", nv_redis)
        self.assertEqual(vb.cmd_check(
            self._ns(plan=nv_redis_p, snapshot=post_media_p, allow_group=["nvdec"],
                     media_keep_off_nvdec=0x02, media_sweep=sw_pm02_p),
            log=lambda *_: None), vb.RC_OK)
        nv_after_ok = self._after_ext(post_media_on, nv_redis_l)
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=nv_redis_p, snapshot=post_media_p, after=nv_after_ok,
                     allow_group=["nvdec"], media_keep_off_nvdec=0x02, media_sweep=sw_pm02_p),
            log=lambda *_: None), vb.RC_MEDIA_UNVERIFIED)
        nv_after_bad = self._after_ext(post_media_on, nv_redis_l,
                                       reg_overrides={"OPT_NVDEC_DISABLE": "0x00000000",
                                                      "OPT_NVDEC_STATUS": "0x00000000"})
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=nv_redis_p, snapshot=post_media_p, after=nv_after_bad,
                     allow_group=["nvdec"], media_keep_off_nvdec=0x02, media_sweep=sw_pm02_p),
            log=lambda *_: None), vb.RC_FAULT)

        # 5b. Re-disable NVJPG/OFA: 0 -> 1 with media_keep_off.nvjpg_ofa = 1.
        jo_redis = self._export_plan(
            post_media_on, {"compute": False, "memory": False, "pcie": False, "nvjpg_ofa": True},
            media_keep_off={"nvjpg_ofa": 1}, media_sweep=sw_pmjo1_p,
        )
        self.assertEqual([(r["chain"], r["block"]) for r in jo_redis["burn"]], [(1, 9), (1, 23)])
        jo_redis_l = fc.load_plan(jo_redis)
        self.assertEqual(fc.check_plan(fc.load_snapshot(post_media_on), jo_redis_l, allowed_groups={"nvjpg_ofa"})["errors"], [])
        self.assertTrue(vb.fuseplan_crosscheck(self._snap_bytes(post_media_on), jo_redis_l,
                                               lambda *_: None, media_sweep_path=sw_pmjo1_p))
        jo_redis_p = self._write_json("jo-redis.json", jo_redis)
        self.assertEqual(vb.cmd_check(
            self._ns(plan=jo_redis_p, snapshot=post_media_p, allow_group=["nvjpg_ofa"],
                     media_keep_off_nvjpg_ofa=1, media_sweep=sw_pmjo1_p),
            log=lambda *_: None), vb.RC_OK)
        jo_after_ok = self._after_ext(post_media_on, jo_redis_l)
        vlog_jo = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=jo_redis_p, snapshot=post_media_p, after=jo_after_ok,
                     allow_group=["nvjpg_ofa"], media_keep_off_nvjpg_ofa=1, media_sweep=sw_pmjo1_p),
            log=vlog_jo.append), vb.RC_MEDIA_UNVERIFIED, vlog_jo)
        self.assertTrue(any("NVJPG/OFA kept off" in x for x in vlog_jo), vlog_jo)
        jo_after_bad = self._after_ext(post_media_on, jo_redis_l,
                                       reg_overrides={"OPT_NVJPG_DISABLE": "0x00000000",
                                                      "OPT_NVJPG_STATUS": "0x00000000"})
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=jo_redis_p, snapshot=post_media_p, after=jo_after_bad,
                     allow_group=["nvjpg_ofa"], media_keep_off_nvjpg_ofa=1, media_sweep=sw_pmjo1_p),
            log=lambda *_: None), vb.RC_FAULT)

    def test_media_sweep_gate_and_stray_flags(self):
        """--media-sweep required for media groups, validated across tools, and stray flags refused."""
        post_green, _ = self._make_post_green()
        pg_bytes = self._snap_bytes(post_green)
        ext_groups = {"compute": False, "memory": False, "pcie": False,
                      "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}
        nv_only = {"compute": False, "memory": False, "pcie": False, "nvdec": True}
        jo_only = {"compute": False, "memory": False, "pcie": False, "nvjpg_ofa": True}
        sp_only = {"compute": False, "memory": False, "pcie": False, "sys_pipe": True}
        core_only = {"compute": True, "memory": True, "pcie": True}
        ext_allow = ["nvdec", "nvjpg_ofa", "sys_pipe"]

        sw_ok_p, sw_ok_sha, _, _ = self._make_sweep("ms-ok.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)
        plan_obj = self._export_plan(post_green, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw_ok_p)
        plan_l = fc.load_plan(plan_obj)
        snap_p = self._write_json("ms-snap.json", post_green)
        plan_p = self._write_json("ms-plan.json", plan_obj)
        after_p = self._after_ext(post_green, plan_l)

        # 1. fuseplan_export.js requires --media-sweep for nvdec, nvjpg_ofa, and combined media plans.
        for label, grp, mko in (
            ("nvdec_only", nv_only, {"nvdec": 0}),
            ("nvjpg_only", jo_only, {"nvjpg_ofa": 0}),
            ("all_ext", ext_groups, self.MKO_ZERO),
        ):
            with self.subTest(export_missing_sweep=label):
                r = self._export_raw(pg_bytes, grp, media_keep_off=mko, media_sweep=None)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("--media-sweep", r.stdout.decode("utf-8", "replace"))

        # 2. Stray --media-sweep or --media-keep-off-* refused by BOTH fuseplan_export.js and vfi_burn.py.
        for label, grp, mko, sw in (
            ("core_stray_sweep", core_only, None, sw_ok_p),
            ("core_stray_nvdec", core_only, {"nvdec": 0}, None),
            ("core_stray_nvjpg", core_only, {"nvjpg_ofa": 0}, None),
            ("sys_pipe_stray_sweep", sp_only, None, sw_ok_p),
            ("sys_pipe_stray_nvdec", sp_only, {"nvdec": 0}, None),
            ("sys_pipe_stray_nvjpg", sp_only, {"nvjpg_ofa": 0}, None),
            ("nvdec_stray_nvjpg", nv_only, {"nvdec": 0, "nvjpg_ofa": 0}, sw_ok_p),
            ("nvjpg_stray_nvdec", jo_only, {"nvdec": 0, "nvjpg_ofa": 0}, sw_ok_p),
        ):
            with self.subTest(export_stray=label):
                snap_b = self._snap_bytes(self.snap_obj) if grp is core_only else pg_bytes
                r = self._export_raw(snap_b, grp, media_keep_off=mko, media_sweep=sw)
                self.assertNotEqual(r.returncode, 0, r.stdout.decode("utf-8", "replace"))

        sp_plan_obj = self._export_plan(post_green, sp_only)
        sp_plan_p = self._write_json("ms-sp-plan.json", sp_plan_obj)
        sp_after_p = self._after_ext(post_green, fc.load_plan(sp_plan_obj))
        for label, p_file, s_file, a_file, ag in (
            ("core_only", PLAN_PATH, SNAP_PATH, None, []),
            ("sys_pipe_only", sp_plan_p, snap_p, sp_after_p, ["sys_pipe"]),
        ):
            with self.subTest(cli_stray_sweep=label):
                log_s = []
                self.assertEqual(vb.cmd_check(
                    self._ns(plan=p_file, snapshot=s_file, allow_group=ag, media_sweep=sw_ok_p),
                    log=log_s.append), vb.RC_REFUSED)
                self.assertTrue(any("--media-sweep" in x for x in log_s), log_s)
                if a_file is not None:
                    self.assertEqual(vb.cmd_verify(
                        self._ns(plan=p_file, snapshot=s_file, after=a_file, allow_group=ag, media_sweep=sw_ok_p),
                        log=lambda *_: None), vb.RC_REFUSED)
                for cmd in ("arm-check", "burn"):
                    self.assertEqual(vb.cmd_card(
                        self._ns(
                            cmd=cmd, bdf="0000:00:00.0", plan=p_file, snapshot=s_file,
                            plan_sha256=fc.sha256_file(p_file), snapshot_sha256=fc.sha256_file(s_file),
                            outdir=self.d, yes=False, step=True, test_row_only=False, complete_partial=False,
                            allow_group=ag, media_sweep=sw_ok_p,
                        ), log=lambda *_: None), vb.RC_REFUSED)

        # 3. Bad sweep JSON files refused by BOTH fuseplan_export.js and load_media_sweep.
        card_die_id = self._snap_die_id(post_green)
        other_die_id = "ab" * 32
        self.assertNotEqual(card_die_id, other_die_id)
        poison_one_word = card_die_id[:24] + "ffffffff" + card_die_id[32:]
        snap_file_sha = fc.sha256_file(snap_p)
        bad_sweeps = [
            ("wrong_schema", {"schema": "ga100-media-sweep-v99"}),
            ("empty_utc", {"utc": "   "}),
            ("banana_utc", {"utc": "banana"}),
            ("bad_cal_utc", {"utc": "2026-02-30T00:00:00Z"}),
            ("newline_utc", {"utc": "2000-01-01\n12:00:00Z"}),
            ("missing_tool", {"drop": ("tool",)}),
            ("empty_tool", {"tool": ""}),
            ("missing_mode", {"drop": ("mode",)}),
            ("bad_mode", {"mode": "guess"}),
            ("log_missing_sha", {"mode": "log", "log_sha256": None}),
            ("log_with_attested_card", {"mode": "log", "extra": {"attested_card": "card1"}}),
            ("attest_missing_card", {"mode": "owner_attestation", "drop": ("attested_card", "attestation_phrase")}),
            ("attest_with_log_sha", {"mode": "owner_attestation", "extra": {"log_sha256": "22" * 32}}),
            ("missing_die_id", {"drop": ("die_id",)}),
            ("upper_die_id", {"die_id": card_die_id.upper()}),
            ("short_die_id", {"die_id": "abcd"}),
            ("zero_die_id", {"die_id": "0" * 64}),
            ("poison_word_die_id", {"die_id": poison_one_word}),
            ("wrong_die_id", {"die_id": other_die_id}),
            ("missing_snap_sha", {"drop": ("snapshot_sha256",)}),
            ("bad_snap_sha", {"snapshot_sha256": "not-a-sha"}),
            ("upper_snap_sha", {"snapshot_sha256": snap_file_sha.upper()}),
            ("mismatch_snap_sha", {"snapshot_sha256": "11" * 32}),
            ("missing_nvdec", {"drop": ("nvdec_mask",)}),
            ("missing_nvjpg", {"drop": ("nvjpg_ofa",)}),
            ("oob_nvdec", {"nvdec_mask": 0x20}),
            ("oob_nvjpg", {"nvjpg_ofa": 2}),
            ("mismatch_nvdec", {"nvdec_mask": 0x02}),
            ("mismatch_nvjpg", {"nvjpg_ofa": 1}),
        ]
        for label, kw in bad_sweeps:
            with self.subTest(bad_sweep_file=label):
                p_bad, _, _, _ = self._make_sweep("ms-bad-%s.json" % label, snap=post_green, **kw)
                r = self._export_raw(pg_bytes, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=p_bad)
                r_out = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
                self.assertNotEqual(r.returncode, 0, (label, r_out))
                if label == "wrong_die_id":
                    self.assertNotIn(other_die_id, r_out)
                    self.assertNotIn(card_die_id, r_out)
                if label not in ("mismatch_nvdec", "mismatch_nvjpg"):
                    with self.assertRaises(fc.PlanError) as cm:
                        vb.load_media_sweep(p_bad, ["nvdec", "nvjpg_ofa"],
                                            expected_die_id=card_die_id,
                                            expected_snap_sha256=snap_file_sha)
                    if label == "wrong_die_id":
                        self.assertNotIn(other_die_id, str(cm.exception))
                        self.assertNotIn(card_die_id, str(cm.exception))
                if label in ("missing_die_id", "upper_die_id", "short_die_id", "zero_die_id", "poison_word_die_id"):
                    with self.assertRaises(fc.PlanError):
                        vb.load_media_sweep(p_bad, ["nvdec", "nvjpg_ofa"])

        # Matching snapshot_sha256 is accepted by fuseplan_export.js, load_media_sweep, and cmd_check.
        with open(snap_p, "rb") as f:
            snap_disk_bytes = f.read()
        self.assertEqual(snap_disk_bytes, pg_bytes)
        sw_bound_p, _, _, _ = self._make_sweep("ms-bound.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0,
                                               snapshot_sha256=snap_file_sha)
        r_bound = self._export_raw(snap_disk_bytes, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw_bound_p)
        self.assertEqual(r_bound.returncode, 0, r_bound.stdout.decode("utf-8", "replace"))
        bound_plan_p = self._write_json("ms-bound-plan.json", json.loads(r_bound.stdout))
        self.assertEqual(vb.cmd_check(
            self._ns(plan=bound_plan_p, snapshot=snap_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_bound_p),
            log=lambda *_: None), vb.RC_OK)

        # ffcheck.snap_die_id rejects all-zero and single-word 0xffffffff die rows.
        snap_zero_die = copy.deepcopy(post_green)
        for idx in range(8, 16):
            snap_zero_die["rows"][idx] = "0x00000000"
        with self.assertRaises(fc.PlanError):
            fc.snap_die_id(fc.load_snapshot(snap_zero_die))
        snap_pois_die = copy.deepcopy(post_green)
        snap_pois_die["rows"][11] = "0xffffffff"
        with self.assertRaises(fc.PlanError):
            fc.snap_die_id(fc.load_snapshot(snap_pois_die))

        # 4. ffcheck.load_plan and ffcheck.check_plan refuse missing, malformed, mismatched, and stray media_sweep.
        for label, mut in (
            ("missing", lambda p: p.pop("media_sweep")),
            ("non_dict", lambda p: p.__setitem__("media_sweep", "bad")),
            ("extra_key", lambda p: p["media_sweep"].__setitem__("extra_unknown", "nope")),
            ("missing_sha", lambda p: p["media_sweep"].pop("sha256")),
            ("bad_sha_upper", lambda p: p["media_sweep"].__setitem__("sha256", sw_ok_sha.upper())),
            ("bad_sha_short", lambda p: p["media_sweep"].__setitem__("sha256", "abcd")),
            ("missing_die_id", lambda p: p["media_sweep"].pop("die_id")),
            ("bad_die_id_upper", lambda p: p["media_sweep"].__setitem__("die_id", card_die_id.upper())),
            ("bad_die_id_short", lambda p: p["media_sweep"].__setitem__("die_id", "abcd")),
            ("zero_die_id", lambda p: p["media_sweep"].__setitem__("die_id", "0" * 64)),
            ("poison_word_die_id", lambda p: p["media_sweep"].__setitem__("die_id", poison_one_word)),
            ("missing_snap_sha", lambda p: p["media_sweep"].pop("snapshot_sha256")),
            ("bad_snap_sha_upper", lambda p: p["media_sweep"].__setitem__("snapshot_sha256", snap_file_sha.upper())),
            ("bad_snap_sha_short", lambda p: p["media_sweep"].__setitem__("snapshot_sha256", "abcd")),
            ("missing_tool", lambda p: p["media_sweep"].pop("tool")),
            ("empty_tool", lambda p: p["media_sweep"].__setitem__("tool", "")),
            ("missing_mode", lambda p: p["media_sweep"].pop("mode")),
            ("bad_mode", lambda p: p["media_sweep"].__setitem__("mode", "other")),
            ("log_missing_log_sha", lambda p: p["media_sweep"].pop("log_sha256")),
            ("log_bad_log_sha", lambda p: p["media_sweep"].__setitem__("log_sha256", "abcd")),
            ("log_with_attested_card", lambda p: p["media_sweep"].__setitem__("attested_card", "card1")),
            ("empty_utc", lambda p: p["media_sweep"].__setitem__("utc", "")),
            ("banana_utc", lambda p: p["media_sweep"].__setitem__("utc", "banana")),
            ("bad_cal_utc", lambda p: p["media_sweep"].__setitem__("utc", "2026-02-30T00:00:00Z")),
            ("newline_utc", lambda p: p["media_sweep"].__setitem__("utc", "2000\n01")),
            ("missing_nvdec_mask", lambda p: p["media_sweep"].pop("nvdec_mask")),
            ("missing_nvjpg_ofa", lambda p: p["media_sweep"].pop("nvjpg_ofa")),
            ("nvdec_mask_mismatch", lambda p: p["media_sweep"].__setitem__("nvdec_mask", 0x02)),
            ("nvjpg_ofa_mismatch", lambda p: p["media_sweep"].__setitem__("nvjpg_ofa", 1)),
            ("nvdec_mask_bool", lambda p: p["media_sweep"].__setitem__("nvdec_mask", False)),
            ("nvjpg_ofa_bool", lambda p: p["media_sweep"].__setitem__("nvjpg_ofa", True)),
        ):
            with self.subTest(bad_plan_ms=label):
                bp = copy.deepcopy(plan_obj)
                mut(bp)
                with self.assertRaises(fc.PlanError):
                    fc.load_plan(bp)
                loaded_bp = fc.load_plan(plan_obj)
                mut(loaded_bp)
                errs_ms = fc.check_plan(fc.load_snapshot(post_green), loaded_bp,
                                        allowed_groups=set(ext_allow))["errors"]
                self.assertTrue(any("media_sweep" in e for e in errs_ms), (label, errs_ms))

        # owner_attestation plan mutations refused by load_plan and check_plan.
        sw_att_p, _, _, _ = self._make_sweep("ms-att.json", snap=post_green, mode="owner_attestation",
                                             attested_card="card1", nvdec_mask=0, nvjpg_ofa=0)
        plan_att_obj = self._export_plan(post_green, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw_att_p)
        for label, mut in (
            ("attest_missing_card", lambda p: p["media_sweep"].pop("attested_card")),
            ("attest_empty_card", lambda p: p["media_sweep"].__setitem__("attested_card", "   ")),
            ("attest_spaced_card", lambda p: p["media_sweep"].__setitem__("attested_card", " card1 ")),
            ("attest_with_log_sha", lambda p: p["media_sweep"].__setitem__("log_sha256", "22" * 32)),
        ):
            with self.subTest(bad_att_plan_ms=label):
                bp = copy.deepcopy(plan_att_obj)
                mut(bp)
                with self.assertRaises(fc.PlanError):
                    fc.load_plan(bp)
                loaded_bp = fc.load_plan(plan_att_obj)
                mut(loaded_bp)
                errs_ms = fc.check_plan(fc.load_snapshot(post_green), loaded_bp,
                                        allowed_groups=set(ext_allow))["errors"]
                self.assertTrue(any("media_sweep" in e for e in errs_ms), (label, errs_ms))

        # Wrong-card die_id in plan.media_sweep passes load_plan shape check, but check_plan refuses it without echoing die_id.
        plan_wrong_die = copy.deepcopy(plan_obj)
        plan_wrong_die["media_sweep"]["die_id"] = other_die_id
        loaded_wrong_die = fc.load_plan(plan_wrong_die)
        errs_wd = fc.check_plan(fc.load_snapshot(post_green), loaded_wrong_die,
                                allowed_groups=set(ext_allow))["errors"]
        self.assertTrue(any("die_id" in e for e in errs_wd), errs_wd)
        self.assertNotIn(other_die_id, "\n".join(errs_wd))
        self.assertNotIn(card_die_id, "\n".join(errs_wd))

        # check_plan enforces expected_snap_sha256 when provided.
        errs_ss = fc.check_plan(fc.load_snapshot(post_green), fc.load_plan(plan_obj),
                                allowed_groups=set(ext_allow), expected_snap_sha256="11" * 32)["errors"]
        self.assertTrue(any("snapshot_sha256" in e for e in errs_ss), errs_ss)

        # Stray media_sweep on core-only plan refused by load_plan and check_plan.
        stray_ms = {"sha256": sw_ok_sha, "die_id": card_die_id, "snapshot_sha256": snap_file_sha,
                    "tool": "tools/burn/media_sweep.py", "utc": "2026-01-02T00:00:00Z",
                    "mode": "log", "log_sha256": "22" * 32}
        core_ms = copy.deepcopy(self.plan_obj)
        core_ms["media_sweep"] = dict(stray_ms)
        with self.assertRaises(fc.PlanError):
            fc.load_plan(core_ms)
        loaded_core = fc.load_plan(self.plan_obj)
        loaded_core["media_sweep"] = dict(stray_ms)
        self.assertTrue(any("media_sweep" in e for e in fc.check_plan(self.snap, loaded_core)["errors"]))

        # 5. vfi_burn (check, arm-check, burn, verify) requires --media-sweep and refuses mismatched fields.
        orig_root, orig_open = vb.is_root, vb.open_card
        vb.is_root = lambda: True
        vb.open_card = lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("open_card must not be called"))
        self.addCleanup(lambda: (setattr(vb, "is_root", orig_root), setattr(vb, "open_card", orig_open)))

        # Missing --media-sweep refused on check, verify, arm-check, burn before host/open_card.
        self.assertEqual(vb.cmd_check(
            self._ns(plan=plan_p, snapshot=snap_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=None),
            log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_p, snapshot=snap_p, after=after_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=None),
            log=lambda *_: None), vb.RC_REFUSED)
        for cmd in ("arm-check", "burn"):
            self.assertEqual(vb.cmd_card(
                self._ns(
                    cmd=cmd, bdf="0000:00:00.0", plan=plan_p, snapshot=snap_p,
                    plan_sha256=fc.sha256_file(plan_p), snapshot_sha256=fc.sha256_file(snap_p),
                    outdir=self.d, yes=False, step=True, test_row_only=False, complete_partial=False,
                    allow_group=ext_allow, media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=None,
                ), log=lambda *_: None), vb.RC_REFUSED)
        self.assertEqual(self.host_calls, [])

        # Mismatched sha256 (different tool text -> different sha256, same utc & masks).
        sw_diff_sha_p, _, _, _ = self._make_sweep("ms-diff-sha.json", snap=post_green,
                                                  nvdec_mask=0, nvjpg_ofa=0, tool="other-tool")
        log_sha = []
        self.assertIsNone(vb.load_inputs(
            plan_p, snap_p, log_sha.append, allowed_groups=ext_allow,
            media_keep_off=self.MKO_ZERO, media_sweep_path=sw_diff_sha_p))
        self.assertTrue(any("sha256" in x for x in log_sha), log_sha)
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_p, snapshot=snap_p, after=after_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_diff_sha_p),
            log=lambda *_: None), vb.RC_REFUSED)

        # Wrong-card die_id in sweep file AND in plan.media_sweep refused without echoing raw die_id.
        sw_wrong_die_p, _, _, _ = self._make_sweep(
            "ms-wrong-die.json", snap=post_green, die_id=other_die_id, nvdec_mask=0, nvjpg_ofa=0)
        log_wd_sw = []
        self.assertIsNone(vb.load_inputs(
            plan_p, snap_p, log_wd_sw.append, allowed_groups=ext_allow,
            media_keep_off=self.MKO_ZERO, media_sweep_path=sw_wrong_die_p))
        self.assertTrue(any("die_id" in x for x in log_wd_sw), log_wd_sw)
        self.assertNotIn(other_die_id, "\n".join(log_wd_sw))
        self.assertNotIn(card_die_id, "\n".join(log_wd_sw))

        # Plan has wrong die_id while sweep file has card's die_id (same sha256 -> caught by load_inputs die_id gate).
        plan_bad_die = copy.deepcopy(plan_obj)
        plan_bad_die["media_sweep"]["die_id"] = other_die_id
        plan_bad_die_p = self._write_json("ms-bad-die-plan.json", plan_bad_die)
        log_wd_pl = []
        self.assertIsNone(vb.load_inputs(
            plan_bad_die_p, snap_p, log_wd_pl.append, allowed_groups=ext_allow,
            media_keep_off=self.MKO_ZERO, media_sweep_path=sw_ok_p))
        self.assertTrue(any("plan.media_sweep.die_id does not match --media-sweep" in x for x in log_wd_pl), log_wd_pl)
        self.assertNotIn(other_die_id, "\n".join(log_wd_pl))
        self.assertNotIn(card_die_id, "\n".join(log_wd_pl))

        # Mismatched snapshot_sha256 in sweep file refused by load_inputs and cmd_verify.
        sw_bad_ssha_p, sw_bad_ssha_sha, _, _ = self._make_sweep(
            "ms-bad-ssha.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0, snapshot_sha256="11" * 32)
        plan_ssha = copy.deepcopy(plan_obj)
        plan_ssha["media_sweep"]["sha256"] = sw_bad_ssha_sha
        plan_ssha["media_sweep"]["snapshot_sha256"] = "11" * 32
        plan_ssha_p = self._write_json("ms-bad-ssha-plan.json", plan_ssha)
        log_ssha = []
        self.assertIsNone(vb.load_inputs(
            plan_ssha_p, snap_p, log_ssha.append, allowed_groups=ext_allow,
            media_keep_off=self.MKO_ZERO, media_sweep_path=sw_bad_ssha_p))
        self.assertTrue(any("snapshot_sha256" in x for x in log_ssha), log_ssha)
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_ssha_p, snapshot=snap_p, after=after_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_bad_ssha_p),
            log=lambda *_: None), vb.RC_REFUSED)

        # Mismatched snapshot_sha256 in tampered plan while sweep file matches snapshot (same sha256 -> caught by load_inputs).
        plan_bad_pssha = copy.deepcopy(plan_obj)
        plan_bad_pssha["media_sweep"]["snapshot_sha256"] = "11" * 32
        plan_bad_pssha_p = self._write_json("ms-bad-pssha-plan.json", plan_bad_pssha)
        log_pssha = []
        self.assertIsNone(vb.load_inputs(
            plan_bad_pssha_p, snap_p, log_pssha.append, allowed_groups=ext_allow,
            media_keep_off=self.MKO_ZERO, media_sweep_path=sw_ok_p))
        self.assertTrue(any("--media-sweep snapshot_sha256" in x for x in log_pssha), log_pssha)

        # Mismatched utc, tool, mode, log_sha256, and attested_card in tampered plan (same sha256 -> each load_inputs gate fires).
        for label, base_p, sw_use, mut, want_msg in (
            ("utc", plan_obj, sw_ok_p,
             lambda p: p["media_sweep"].__setitem__("utc", "2026-01-03T00:00:00Z"), "--media-sweep utc"),
            ("tool", plan_obj, sw_ok_p,
             lambda p: p["media_sweep"].__setitem__("tool", "other-tool"), "--media-sweep tool"),
            ("mode", plan_obj, sw_ok_p,
             lambda p: (p["media_sweep"].pop("log_sha256"),
                        p["media_sweep"].update(mode="owner_attestation", attested_card="card1")),
             "--media-sweep mode"),
            ("log_sha256", plan_obj, sw_ok_p,
             lambda p: p["media_sweep"].__setitem__("log_sha256", "33" * 32), "--media-sweep log_sha256"),
            ("attested_card", plan_att_obj, sw_att_p,
             lambda p: p["media_sweep"].__setitem__("attested_card", "card2"), "--media-sweep attested_card"),
        ):
            with self.subTest(plan_ms_field_mismatch=label):
                bp = copy.deepcopy(base_p)
                mut(bp)
                bp_p = self._write_json("ms-bad-%s-plan.json" % label, bp)
                log_m = []
                self.assertIsNone(vb.load_inputs(
                    bp_p, snap_p, log_m.append, allowed_groups=ext_allow,
                    media_keep_off=self.MKO_ZERO, media_sweep_path=sw_use))
                self.assertTrue(any(want_msg in x for x in log_m), (label, log_m))
                self.assertEqual(vb.cmd_verify(
                    self._ns(plan=bp_p, snapshot=snap_p, after=after_p, allow_group=ext_allow,
                             media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_use),
                    log=lambda *_: None), vb.RC_REFUSED)

        # Mismatched nvdec_mask between sweep file and plan (tested via load_inputs + cmd_verify directly,
        # without fuseplan_crosscheck masking load_inputs).
        sw_nv2_p, sw_nv2_sha, _, _ = self._make_sweep("ms-nv2.json", snap=post_green, nvdec_mask=0x02, nvjpg_ofa=0)
        plan_nv_mis = copy.deepcopy(plan_obj)
        plan_nv_mis["media_sweep"]["sha256"] = sw_nv2_sha
        plan_nv_mis_p = self._write_json("ms-nv-mis-plan.json", plan_nv_mis)
        log_nv = []
        self.assertIsNone(vb.load_inputs(
            plan_nv_mis_p, snap_p, log_nv.append, allowed_groups=ext_allow,
            media_keep_off=self.MKO_ZERO, media_sweep_path=sw_nv2_p))
        self.assertTrue(any("nvdec_mask" in x for x in log_nv), log_nv)
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_nv_mis_p, snapshot=snap_p, after=after_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_nv2_p),
            log=lambda *_: None), vb.RC_REFUSED)

        # Mismatched nvjpg_ofa between sweep file and plan (tested via load_inputs + cmd_verify directly).
        sw_jo1_p, sw_jo1_sha, _, _ = self._make_sweep("ms-jo1.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=1)
        plan_jo_mis = copy.deepcopy(plan_obj)
        plan_jo_mis["media_sweep"]["sha256"] = sw_jo1_sha
        plan_jo_mis_p = self._write_json("ms-jo-mis-plan.json", plan_jo_mis)
        log_jo = []
        self.assertIsNone(vb.load_inputs(
            plan_jo_mis_p, snap_p, log_jo.append, allowed_groups=ext_allow,
            media_keep_off=self.MKO_ZERO, media_sweep_path=sw_jo1_p))
        self.assertTrue(any("nvjpg_ofa" in x for x in log_jo), log_jo)
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=plan_jo_mis_p, snapshot=snap_p, after=after_p, allow_group=ext_allow,
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_jo1_p),
            log=lambda *_: None), vb.RC_REFUSED)

        # fuseplan_crosscheck detects tampered plan.media_sweep (utc and die_id) directly.
        plan_l_bad_ms = copy.deepcopy(plan_l)
        plan_l_bad_ms["media_sweep"]["utc"] = "2026-01-03T00:00:00Z"
        self.assertFalse(vb.fuseplan_crosscheck(pg_bytes, plan_l_bad_ms, lambda *_: None, media_sweep_path=sw_ok_p))
        plan_l_bad_die = copy.deepcopy(plan_l)
        plan_l_bad_die["media_sweep"]["die_id"] = other_die_id
        self.assertFalse(vb.fuseplan_crosscheck(pg_bytes, plan_l_bad_die, lambda *_: None, media_sweep_path=sw_ok_p))

    def test_media_sweep_validator_parity_across_js_and_python(self):
        """Shared ga100-media-sweep-v1 validation rules agree 100% across fuseplan_export.js, core.js,
        ffcheck.validate_media_sweep_obj, and vfi_burn.load_media_sweep, plus --allow-postburn-snap-sha."""
        post_green, _ = self._make_post_green()
        pg_bytes = self._snap_bytes(post_green)
        pg_text = pg_bytes.decode("utf-8")
        pg_sha = hashlib.sha256(pg_bytes).hexdigest()
        card_die_id = self._snap_die_id(post_green)
        other_die_id = "ab" * 32
        poison_one_word = card_die_id[:16] + "ffffffff" + card_die_id[24:]
        ext_groups = {"compute": False, "memory": False, "pcie": False,
                      "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}
        media_groups = ["nvdec", "nvjpg_ofa"]

        future_utc = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=600)).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Matrix: (label, sweep_kwargs, expect_ok, check_core_js)
        cases = [
            ("ok_log", {}, True, True),
            ("ok_utc_eq_snap", {"utc": "2026-01-01T00:00:00Z"}, True, True),
            ("ok_owner_attestation", {"mode": "owner_attestation", "attested_card": "card1"}, True, True),
            ("bad_utc_banana", {"utc": "banana"}, False, True),
            ("bad_utc_feb30", {"utc": "2026-02-30T00:00:00Z"}, False, True),
            ("bad_utc_non_leap", {"utc": "2023-02-29T00:00:00Z"}, False, True),
            ("bad_utc_future", {"utc": future_utc}, False, True),
            ("bad_utc_before_snap", {"utc": "2025-12-31T23:59:59Z"}, False, True),
            ("bad_attest_padded_card", {"mode": "owner_attestation", "attested_card": " card1 "}, False, True),
            ("bad_attest_wrong_phrase", {"mode": "owner_attestation", "attested_card": "card1",
                                         "extra": {"attestation_phrase": "I RAN THE SWEEP card2"}}, False, False),
            ("ok_owner_accept_untested", {"mode": "owner_attestation", "attested_card": "card1",
                                          "extra": {"attestation_phrase": "ACCEPT UNTESTED card1"}}, True, True),
            ("bad_attest_accept_untested_other_card", {"mode": "owner_attestation", "attested_card": "card1",
                                                       "extra": {"attestation_phrase": "ACCEPT UNTESTED card2"}}, False, False),
            ("bad_note_multiline", {"extra": {"note": "line1\nline2"}}, False, False),
            ("bad_unknown_key", {"extra": {"bogus_key": 1}}, False, False),
            ("bad_attest_has_log_path", {"mode": "owner_attestation", "extra": {"log_path": "/tmp/fake.log"}}, False, False),
            ("bad_log_path_padded", {"mode": "log", "extra": {"log_path": " /tmp/fake.log "}}, False, False),
            ("bad_snap_sha_missing", {"drop": ("snapshot_sha256",)}, False, True),
            ("bad_snap_sha_malformed", {"snapshot_sha256": "not-hex"}, False, True),
            ("bad_snap_sha_mismatch", {"snapshot_sha256": "11" * 32}, False, False),
            ("bad_tool_missing", {"drop": ("tool",)}, False, True),
            ("bad_tool_empty", {"tool": "   "}, False, True),
            ("bad_tool_multiline", {"tool": "line1\nline2"}, False, True),
            ("bad_mode_missing", {"drop": ("mode",)}, False, True),
            ("bad_mode_invalid", {"mode": "manual"}, False, True),
            ("bad_log_missing_sha", {"mode": "log", "log_sha256": None}, False, True),
            ("bad_log_malformed_sha", {"mode": "log", "log_sha256": "xyz"}, False, True),
            ("bad_log_has_attested_card", {"mode": "log", "extra": {"attested_card": "card1"}}, False, True),
            ("bad_log_has_attestation_phrase", {"mode": "log", "extra": {"attestation_phrase": "I RAN THE SWEEP card1"}}, False, False),
            ("bad_attest_missing_card", {"mode": "owner_attestation", "drop": ("attested_card", "attestation_phrase")}, False, True),
            ("bad_attest_blank_card", {"mode": "owner_attestation", "attested_card": "   "}, False, True),
            ("bad_attest_has_log_sha", {"mode": "owner_attestation", "extra": {"log_sha256": "22" * 32}}, False, True),
            ("bad_attest_has_log_bytes", {"mode": "owner_attestation", "extra": {"log_bytes": 10}}, False, False),
            ("bad_die_all_zero", {"die_id": "0" * 64}, False, True),
            ("bad_die_one_word_poison", {"die_id": poison_one_word}, False, True),
            ("bad_die_wrong_card", {"die_id": other_die_id}, False, True),
            ("bad_attest_missing_card_phrase_kept", {"mode": "owner_attestation", "drop": ("attested_card",)},
             False, False),
            ("bad_attest_missing_phrase", {"mode": "owner_attestation", "attested_card": "card1",
                                           "drop": ("attestation_phrase",)}, False, False),
            ("bad_nvdec_mask_float", {"nvdec_mask": 0.0}, False, False),
            ("bad_nvjpg_ofa_float", {"nvjpg_ofa": 0.0}, False, False),
        ]

        core_items = []
        core_meta = []
        for label, kw, expect_ok, check_core in cases:
            sw_p, sw_sha, sw_obj, ms_obj = self._make_sweep("par-mat-%s.json" % label, snap=post_green, **kw)
            with self.subTest(parity_case=label):
                # 1. fuseplan_export.js
                r_js = self._export_raw(pg_bytes, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw_p)
                js_ok = (r_js.returncode == 0)
                self.assertEqual(js_ok, expect_ok, (label, "fuseplan_export.js", r_js.stdout.decode("utf-8", "replace")))

                # 2. ffcheck.validate_media_sweep_obj (file mode)
                ff_errs, ff_clean = fc.validate_media_sweep_obj(
                    sw_obj, media_groups, is_plan_entry=False, file_sha256=sw_sha,
                    expected_die_id=card_die_id, expected_snap_sha256=pg_sha,
                    expected_snap_utc=post_green["utc"],
                )
                ff_ok = (not ff_errs and ff_clean is not None)
                self.assertEqual(ff_ok, expect_ok, (label, "ffcheck", ff_errs))

                # 3. vfi_burn.load_media_sweep
                try:
                    vb.load_media_sweep(sw_p, media_groups, expected_die_id=card_die_id,
                                        expected_snap_sha256=pg_sha, expected_snap_utc=post_green["utc"])
                    vb_ok = True
                except fc.PlanError:
                    vb_ok = False
                self.assertEqual(vb_ok, expect_ok, (label, "vfi_burn.load_media_sweep"))

            if check_core:
                core_items.append({
                    "snap": pg_text,
                    "groups": ext_groups,
                    "media_keep_off": self.MKO_ZERO,
                    "media_sweep": self._sweep_opt(ms_obj, ext_groups),
                })
                core_meta.append((label, expect_ok))

        # 4. core.js FusePlan.run batch parity
        for (label, expect_ok), nr in zip(core_meta, self._batch_node_run(core_items)):
            with self.subTest(core_js_parity=label):
                self.assertEqual(nr["planState"] == "ok", expect_ok, (label, nr))

        # Raw-text strictness: a duplicate key, a UTF-8 BOM or an exponent number is refused by fuseplan_export.js
        # exactly as the Python loader (vfi_burn.load_media_sweep via ffcheck.parse_json) refuses it.
        _, _, ok_obj, _ = self._make_sweep("par-raw-base.json", snap=post_green)
        ok_text = json.dumps(ok_obj, sort_keys=True)
        raw_cases = [
            ("dup_key_same_value", (ok_text[:-1] + ', "nvdec_mask": %d}' % ok_obj["nvdec_mask"]).encode("utf-8")),
            ("dup_key_mode", (ok_text[:-1] + ', "mode": "log"}').encode("utf-8")),
            ("utf8_bom", b"\xef\xbb\xbf" + ok_text.encode("utf-8")),
            ("exponent_number", ok_text.replace('"nvjpg_ofa": 0', '"nvjpg_ofa": 0e0').encode("utf-8")),
        ]
        ok_path = os.path.join(self.d, "par-raw-ok.json")
        with open(ok_path, "wb") as f:
            f.write(ok_text.encode("utf-8"))
        r_ok = self._export_raw(pg_bytes, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=ok_path)
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout.decode("utf-8", "replace"))
        for label, raw in raw_cases:
            with self.subTest(raw_case=label):
                self.assertNotEqual(raw, ok_text.encode("utf-8"), label)
                rp = os.path.join(self.d, "par-raw-%s.json" % label)
                with open(rp, "wb") as f:
                    f.write(raw)
                r_js = self._export_raw(pg_bytes, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=rp)
                self.assertNotEqual(r_js.returncode, 0, (label, r_js.stdout.decode("utf-8", "replace")))
                with self.assertRaises((fc.PlanError, ValueError), msg=label):
                    vb.load_media_sweep(rp, media_groups, expected_die_id=card_die_id,
                                        expected_snap_sha256=pg_sha, expected_snap_utc=post_green["utc"])

        # ffcheck rejects surrounding whitespace on attested_card and mismatched attestation_phrase.
        _, sw_ws_sha, sw_ws_obj, _ = self._make_sweep(
            "par-ws-card.json", snap=post_green, mode="owner_attestation", attested_card=" card1 ")
        errs_ws, _ = fc.validate_media_sweep_obj(
            sw_ws_obj, media_groups, is_plan_entry=False, file_sha256=sw_ws_sha,
            expected_die_id=card_die_id, expected_snap_sha256=pg_sha)
        self.assertTrue(errs_ws)
        _, sw_ph_sha, sw_ph_obj, _ = self._make_sweep(
            "par-bad-phrase.json", snap=post_green, mode="owner_attestation", attested_card="card1",
            extra={"attestation_phrase": "I RAN THE SWEEP card2"})
        errs_ph, _ = fc.validate_media_sweep_obj(
            sw_ph_obj, media_groups, is_plan_entry=False, file_sha256=sw_ph_sha,
            expected_die_id=card_die_id, expected_snap_sha256=pg_sha)
        self.assertTrue(errs_ph)

        # Valid leap-day UTC on a leap-year snapshot passes all 4 validators.
        leap_snap = copy.deepcopy(post_green)
        leap_snap["utc"] = "2024-02-29T00:00:00+00:00"
        leap_bytes = self._snap_bytes(leap_snap)
        leap_sha = hashlib.sha256(leap_bytes).hexdigest()
        sw_lp, sw_lsha, sw_lobj, ms_lobj = self._make_sweep(
            "par-leap.json", snap=leap_snap, utc="2024-02-29T23:59:59Z", nvdec_mask=0, nvjpg_ofa=0)
        self.assertEqual(self._export_raw(leap_bytes, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw_lp).returncode, 0)
        self.assertEqual(fc.validate_media_sweep_obj(
            sw_lobj, media_groups, is_plan_entry=False, file_sha256=sw_lsha,
            expected_die_id=card_die_id, expected_snap_sha256=leap_sha, expected_snap_utc=leap_snap["utc"])[0], [])
        vb.load_media_sweep(sw_lp, media_groups, expected_die_id=card_die_id,
                            expected_snap_sha256=leap_sha, expected_snap_utc=leap_snap["utc"])
        # ffcheck.check_plan also rejects pre-snapshot and future sweep utc in plan.media_sweep.
        valid_plan = self._export_plan(post_green, ext_groups, media_keep_off=self.MKO_ZERO,
                                       media_sweep=self._make_sweep("par-cp-ok.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)[0])
        for bad_label, bad_u, want_sub in (
            ("plan_before_snap", "2025-12-31T23:59:59Z", "earlier than snapshot"),
            ("plan_future", future_utc, "in the future"),
        ):
            p_bad_u = copy.deepcopy(valid_plan)
            p_bad_u["media_sweep"]["utc"] = bad_u
            if bad_label == "plan_future":
                with self.assertRaises(fc.PlanError):
                    fc.load_plan(p_bad_u)
            else:
                errs_u = fc.check_plan(fc.load_snapshot(post_green), fc.load_plan(p_bad_u),
                                       allowed_groups=set(fc.EXTENDED_GROUPS), expected_snap_sha256=pg_sha)["errors"]
                self.assertTrue(any(want_sub in e for e in errs_u), (bad_label, errs_u))

        # --allow-postburn-snap-sha accepts a sweep bound to the pre-burn snap SHA when run on a different-bytes
        # snapshot of the SAME card (same die_id), including post-burn after.utc > sweep.utc, while still enforcing
        # valid 64-hex snapshot_sha256, exact die_id, and future-UTC cap.
        alt_snap = copy.deepcopy(post_green)
        alt_snap["utc"] = "2026-01-01T00:00:01+00:00"
        alt_bytes = self._snap_bytes(alt_snap)
        self.assertNotEqual(hashlib.sha256(alt_bytes).hexdigest(), pg_sha)

        sw_pre_p, _, _, _ = self._make_sweep("par-pre.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)
        r_no_flag = self._export_raw(alt_bytes, ext_groups, media_keep_off=self.MKO_ZERO,
                                     media_sweep=sw_pre_p, allow_postburn_snap_sha=False)
        self.assertNotEqual(r_no_flag.returncode, 0)
        self.assertIn("snapshot_sha256", r_no_flag.stdout.decode("utf-8", "replace"))

        r_with_flag = self._export_raw(alt_bytes, ext_groups, media_keep_off=self.MKO_ZERO,
                                       media_sweep=sw_pre_p, allow_postburn_snap_sha=True)
        self.assertEqual(r_with_flag.returncode, 0, r_with_flag.stdout.decode("utf-8", "replace"))

        later_post_snap = copy.deepcopy(post_green)
        later_post_snap["utc"] = "2026-01-05T00:00:00+00:00"
        later_post_bytes = self._snap_bytes(later_post_snap)
        self.assertEqual(self._export_raw(later_post_bytes, ext_groups, media_keep_off=self.MKO_ZERO,
                                          media_sweep=sw_pre_p, allow_postburn_snap_sha=True).returncode, 0)
        sw_fut_p, _, _, _ = self._make_sweep("par-fut.json", snap=post_green, utc=future_utc, nvdec_mask=0, nvjpg_ofa=0)
        self.assertNotEqual(self._export_raw(later_post_bytes, ext_groups, media_keep_off=self.MKO_ZERO,
                                             media_sweep=sw_fut_p, allow_postburn_snap_sha=True).returncode, 0)

        for bad_lbl, bad_kw in (
            ("missing_sha", {"drop": ("snapshot_sha256",)}),
            ("malformed_sha", {"snapshot_sha256": "xyz"}),
            ("wrong_die", {"die_id": other_die_id}),
        ):
            p_b, _, _, _ = self._make_sweep("par-postburn-bad-%s.json" % bad_lbl, snap=post_green, **bad_kw)
            r_b = self._export_raw(alt_bytes, ext_groups, media_keep_off=self.MKO_ZERO,
                                   media_sweep=p_b, allow_postburn_snap_sha=True)
            self.assertNotEqual(r_b.returncode, 0, (bad_lbl, r_b.stdout.decode("utf-8", "replace")))

    def test_media_sweep_selected_writes_record_without_phrase_and_needs_owner_attest(self):
        """--selected (CiMP Stage 2 select): no prompt even with closed stdin, same record and phrase field as Mode B,
        journal via=stage2-select, accepted by the burner loader; refused without --owner-attest."""
        script = os.path.join(HERE, "..", "tools", "burn", "media_sweep.py")
        post_green, _ = self._make_post_green()
        snap_p = self._write_json("sel-snap.json", post_green)
        out = os.path.join(self.d, "sel-sweep.json")
        base = [sys.executable, "-I", script, "--snap", snap_p, "--out", out, "--card", "card1",
                "--nvdec-mask", "0", "--nvjpg-ofa", "0"]
        r = subprocess.run(base + ["--selected"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("--selected only applies to --owner-attest", r.stderr)
        self.assertFalse(os.path.exists(out))
        r = subprocess.run(base + ["--owner-attest"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(out))
        r = subprocess.run(base + ["--owner-attest", "--selected"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            doc = json.load(f)
        self.assertEqual(doc["mode"], "owner_attestation")
        self.assertEqual(doc["attestation_phrase"], "ACCEPT UNTESTED card1")
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        with open(os.path.join(self.d, "media-sweep-attestations.jsonl")) as f:
            ev = [json.loads(x) for x in f if x.strip()][-1]
        self.assertEqual(ev["via"], "stage2-select")
        self.assertEqual(ev["tty"], "none (selected in CiMP Stage 2)")
        info = vb.load_media_sweep(out, ["nvdec", "nvjpg_ofa"])
        self.assertEqual(info["mode"], "owner_attestation")

    def test_media_sweep_cli_end_to_end(self):
        """tools/burn/media_sweep.py dual-mode CLI: arg gates, die validation, Mode A parsed log,
        Mode B interactive TTY owner attestation, privacy, mode 0600, and overwrite/attestation audit logs."""
        script = os.path.join(HERE, "..", "tools", "burn", "media_sweep.py")
        post_green, _ = self._make_post_green()
        snap_p = self._write_json("cli-ms-snap.json", post_green)
        with open(snap_p, "rb") as f:
            snap_raw = f.read()
        snap_sha = hashlib.sha256(snap_raw).hexdigest()
        card_die_id = self._snap_die_id(post_green)
        die_id_sha = hashlib.sha256(card_die_id.encode("ascii")).hexdigest()
        nonzero_die_words = [card_die_id[i:i + 8] for i in range(0, 64, 8) if card_die_id[i:i + 8] != "00000000"]
        self.assertTrue(nonzero_die_words)

        def _make_log(fname, die_val=card_die_id, nvdec=("PASS", "FAIL", "PASS", "PASS", "PASS"),
                      nvjpg="PASS", ofa="PASS"):
            lines = ["# volatile functional sweep"]
            if die_val is not None:
                lines.append("DIE_ID=%s" % die_val)
            for idx, st in enumerate(nvdec):
                lines.append("NVDEC%d=%s" % (idx, st))
            if nvjpg is not None:
                lines.append("NVJPG=%s" % nvjpg)
            if ofa is not None:
                lines.append("OFA=%s" % ofa)
            raw = ("\n".join(lines) + "\n").encode("utf-8")
            p = os.path.join(self.d, fname)
            with open(p, "wb") as fh:
                fh.write(raw)
            return p, raw

        def _run_pty(cmd, reply_text):
            master_fd, slave_fd = pty.openpty()
            proc = subprocess.Popen(cmd, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, close_fds=True)
            os.close(slave_fd)
            buf = bytearray()
            sent = False
            deadline = time.monotonic() + 10.0
            try:
                while time.monotonic() < deadline:
                    rlist, _, _ = select.select([master_fd], [], [], 0.1)
                    if rlist:
                        try:
                            chunk = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if not sent and b"Type exact phrase" in buf:
                            os.write(master_fd, (reply_text + "\n").encode("utf-8"))
                            sent = True
                    elif proc.poll() is not None:
                        break
                rc = proc.wait(timeout=5)
            finally:
                os.close(master_fd)
            return rc, buf.decode("utf-8", "replace")

        probe_p, probe_bytes = _make_log("probe-nv1-fail.log")
        out_p = os.path.join(self.d, "out-sweep.json")

        # 1. CLI mode gate: missing both, passing both, --owner-attest without --card, --log without --card, spaced --card -> exit 2.
        for label, extra_args in (
            ("neither_mode", ["--card", "card1", "--nvdec-mask", "0"]),
            ("both_modes", ["--log", probe_p, "--owner-attest", "--card", "card1"]),
            ("attest_no_card", ["--owner-attest", "--nvdec-mask", "0"]),
            ("log_no_card", ["--log", probe_p]),
            ("card_padded", ["--owner-attest", "--card", " card1 ", "--nvdec-mask", "0"]),
        ):
            with self.subTest(cli_gate=label):
                out_g = os.path.join(self.d, "gate-%s.json" % label)
                r = subprocess.run([sys.executable, "-I", script, "--snap", snap_p, "--out", out_g] + extra_args,
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, (label, r.stdout, r.stderr))
                self.assertFalse(os.path.exists(out_g))

        # 2. Refuses all-zero die rows AND 7/8-poisoned die rows (single 0xffffffff word), writing no file.
        for label, bad_rows, want_err in (
            ("all_zero_die", {idx: "0x00000000" for idx in range(8, 16)}, "all zero"),
            ("one_word_poison_die", {12: "0xffffffff"}, "0xffffffff"),
        ):
            with self.subTest(bad_snap_die=label):
                bs = copy.deepcopy(post_green)
                for idx, val in bad_rows.items():
                    bs["rows"][idx] = val
                bs_p = self._write_json("cli-ms-%s.json" % label, bs)
                bs_log, _ = _make_log("probe-%s.log" % label, die_val=self._snap_die_id(bs))
                out_b = os.path.join(self.d, "out-%s.json" % label)
                r = subprocess.run([sys.executable, "-I", script, "--snap", bs_p, "--out", out_b, "--log", bs_log, "--card", "card1"],
                                   capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0, (label, r.stdout, r.stderr))
                self.assertIn(want_err, r.stderr, (label, r.stderr))
                self.assertFalse(os.path.exists(out_b))

        # 2b. Snapshot with UTC in the future is refused by media_sweep.py.
        fut_snap = copy.deepcopy(post_green)
        fut_snap["utc"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        fut_snap_p = self._write_json("cli-ms-future-snap.json", fut_snap)
        out_fut = os.path.join(self.d, "out-fut.json")
        r_fut = subprocess.run([sys.executable, "-I", script, "--snap", fut_snap_p, "--out", out_fut,
                                "--log", probe_p, "--card", "card1"], capture_output=True, text=True)
        self.assertNotEqual(r_fut.returncode, 0)
        self.assertIn("ahead of current UTC", r_fut.stderr)
        self.assertFalse(os.path.exists(out_fut))

        # 3. Mode A (--log --card card1): requires interactive TTY (stdin AND stdout) + exact 'I RAN THE SWEEP card1',
        #    derives nvdec_mask=2 and nvjpg_ofa=0, writes log_path + mode-0600 audit journal, re-hashes log on load.
        modea_cmd = [sys.executable, "-I", script, "--snap", snap_p, "--out", out_p,
                     "--log", probe_p, "--card", "card1", "--note", "bench sweep ok"]
        r_a_notty = subprocess.run(modea_cmd, input="I RAN THE SWEEP card1\n", capture_output=True, text=True)
        self.assertNotEqual(r_a_notty.returncode, 0)
        self.assertIn("TTY", r_a_notty.stderr)
        self.assertFalse(os.path.exists(out_p))

        # PTY stdin with piped (non-TTY) stdout MUST also be refused!
        m_fd, s_fd = pty.openpty()
        try:
            os.write(m_fd, b"I RAN THE SWEEP card1\n")
            p_pipe_out = subprocess.Popen(modea_cmd, stdin=s_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
            os.close(s_fd)
            s_fd = -1
            _po, pe = p_pipe_out.communicate(timeout=5)
            self.assertNotEqual(p_pipe_out.returncode, 0)
            self.assertIn("TTY", pe.decode("utf-8", "replace"))
            self.assertFalse(os.path.exists(out_p))
        finally:
            if s_fd >= 0:
                os.close(s_fd)
            os.close(m_fd)

        for bad_reply in ("I RAN THE SWEEP card1 ", "I RAN THE SWEEP card2", "i ran the sweep card1"):
            with self.subTest(mode_a_pty_bad_reply=repr(bad_reply)):
                rc_b, out_b = _run_pty(modea_cmd, bad_reply)
                self.assertNotEqual(rc_b, 0, out_b)
                self.assertFalse(os.path.exists(out_p))

        rc_a, combined_out = _run_pty(modea_cmd, "I RAN THE SWEEP card1")
        self.assertEqual(rc_a, 0, combined_out)
        self.assertEqual(os.stat(out_p).st_mode & 0o777, 0o600)
        self.assertIn("die_id_sha256: " + die_id_sha[:12], combined_out)
        self.assertNotIn(card_die_id, combined_out)
        for w in nonzero_die_words:
            self.assertNotIn(w, combined_out)

        doc = load(out_p)
        out_sha = fc.sha256_file(out_p)
        self.assertEqual(doc["schema"], "ga100-media-sweep-v1")
        self.assertEqual(doc["tool"], "tools/burn/media_sweep.py")
        self.assertEqual(doc["mode"], "log")
        self.assertTrue(fc.is_valid_utc_iso8601(doc["utc"]))
        self.assertEqual(doc["die_id"], card_die_id)
        self.assertEqual(doc["snapshot_sha256"], snap_sha)
        self.assertEqual(doc["nvdec_mask"], 2)
        self.assertEqual(doc["nvjpg_ofa"], 0)
        self.assertEqual(doc["log_path"], os.path.normpath(os.path.abspath(probe_p)))
        self.assertEqual(doc["log_sha256"], hashlib.sha256(probe_bytes).hexdigest())
        self.assertEqual(doc["log_bytes"], len(probe_bytes))
        self.assertEqual(doc["note"], "bench sweep ok")
        self.assertEqual(doc["journal_path"], os.path.normpath(os.path.join(self.d, "media-sweep-attestations.jsonl")))

        # Audit journal entry written for Mode A with all required fields, mode 0600, no raw die_id.
        audit_a_p = os.path.join(self.d, "media-sweep-attestations.jsonl")
        self.assertTrue(os.path.exists(audit_a_p))
        self.assertEqual(os.stat(audit_a_p).st_mode & 0o777, 0o600)
        with open(audit_a_p) as fh:
            raw_audit_a = fh.read()
        self.assertNotIn(card_die_id, raw_audit_a)
        for w in nonzero_die_words:
            self.assertNotIn(w, raw_audit_a)
        a_evs = [json.loads(ln) for ln in raw_audit_a.splitlines() if ln.strip()]
        self.assertEqual(len(a_evs), 1, a_evs)
        self.assertEqual(a_evs[0]["event"], "log_sweep")
        self.assertEqual(a_evs[0]["mode"], "log")
        self.assertEqual(a_evs[0]["utc"], doc["utc"])
        self.assertEqual(a_evs[0]["card"], "card1")
        self.assertEqual(a_evs[0]["snapshot_sha256"], snap_sha)
        self.assertEqual(a_evs[0]["log_path"], doc["log_path"])
        self.assertEqual(a_evs[0]["log_sha256"], doc["log_sha256"])
        self.assertEqual(a_evs[0]["nvdec_mask"], 2)
        self.assertEqual(a_evs[0]["nvjpg_ofa"], 0)
        self.assertEqual(a_evs[0]["sweep_sha256"], out_sha)
        self.assertEqual(a_evs[0]["sha256"], out_sha)
        self.assertTrue(a_evs[0]["tty"])

        # Emitted Mode A artifact passes load_media_sweep, fuseplan_export.js, ffcheck.check_plan, cmd_check (with/without --log-file).
        ms_loaded = vb.load_media_sweep(out_p, ["nvdec", "nvjpg_ofa"],
                                        expected_die_id=card_die_id, expected_snap_sha256=snap_sha,
                                        expected_snap_utc=post_green["utc"])
        self.assertEqual((ms_loaded["die_id"], ms_loaded["mode"], ms_loaded["nvdec_mask"], ms_loaded["nvjpg_ofa"]),
                         (card_die_id, "log", 2, 0))
        self.assertEqual(ms_loaded["log_path"], doc["log_path"])
        ext_groups = {"compute": False, "memory": False, "pcie": False,
                      "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}
        r_exp = self._export_raw(snap_raw, ext_groups, media_keep_off={"nvdec": 2, "nvjpg_ofa": 0}, media_sweep=out_p)
        self.assertEqual(r_exp.returncode, 0, r_exp.stdout.decode("utf-8", "replace"))
        exp_plan = json.loads(r_exp.stdout)
        self.assertEqual(exp_plan["media_sweep"]["mode"], "log")
        self.assertEqual(fc.check_plan(fc.load_snapshot(post_green), fc.load_plan(exp_plan),
                                       allowed_groups={"nvdec", "nvjpg_ofa", "sys_pipe"},
                                       expected_snap_sha256=snap_sha)["errors"], [])
        exp_plan_p = self._write_json("cli-ms-plan.json", exp_plan)
        self.assertEqual(vb.cmd_check(
            self._ns(plan=exp_plan_p, snapshot=snap_p, allow_group=["nvdec", "nvjpg_ofa", "sys_pipe"],
                     media_keep_off_nvdec=2, media_keep_off_nvjpg_ofa=0, media_sweep=out_p, log_file=probe_p),
            log=lambda *_: None), vb.RC_OK)

        # Log re-hash fails closed when probe log on disk is modified, and explicit --log-file catches mismatches/missing.
        with open(probe_p, "wb") as fh:
            fh.write(probe_bytes + b"# tampered\n")
        try:
            with self.assertRaises(fc.PlanError):
                vb.load_media_sweep(out_p, ["nvdec", "nvjpg_ofa"], expected_die_id=card_die_id, expected_snap_sha256=snap_sha)
            errs_tm, _ = fc.validate_media_sweep_obj(
                doc, ["nvdec", "nvjpg_ofa"], is_plan_entry=False, file_sha256=out_sha,
                expected_die_id=card_die_id, expected_snap_sha256=snap_sha)
            self.assertTrue(any("log_sha256 mismatch" in e for e in errs_tm), errs_tm)
            r_exp_tm = self._export_raw(snap_raw, ext_groups, media_keep_off={"nvdec": 2, "nvjpg_ofa": 0}, media_sweep=out_p)
            self.assertNotEqual(r_exp_tm.returncode, 0)
            self.assertIn("log_sha256 mismatch", r_exp_tm.stdout.decode("utf-8", "replace"))
            self.assertEqual(vb.cmd_check(
                self._ns(plan=exp_plan_p, snapshot=snap_p, allow_group=["nvdec", "nvjpg_ofa", "sys_pipe"],
                         media_keep_off_nvdec=2, media_keep_off_nvjpg_ofa=0, media_sweep=out_p),
                log=lambda *_: None), vb.RC_REFUSED)
        finally:
            with open(probe_p, "wb") as fh:
                fh.write(probe_bytes)

        # Explicit --log-file pointing to missing or different log file fails closed.
        other_log_p, _ = _make_log("probe-other.log", nvdec=("PASS",) * 5)
        for bad_lf in (other_log_p, os.path.join(self.d, "no-such-probe.log")):
            self.assertEqual(vb.cmd_check(
                self._ns(plan=exp_plan_p, snapshot=snap_p, allow_group=["nvdec", "nvjpg_ofa", "sys_pipe"],
                         media_keep_off_nvdec=2, media_keep_off_nvjpg_ofa=0, media_sweep=out_p, log_file=bad_lf),
                log=lambda *_: None), vb.RC_REFUSED)

        # Audit journal verification fails closed when journal is tampered (missing match, bad card/tty/sha/corrupt JSON).
        with open(audit_a_p, "rb") as fh:
            orig_audit_a_bytes = fh.read()
        try:
            for j_lbl, bad_j_bytes in (
                ("corrupt_json", b"{not-json\n"),
                ("no_matching_sha", (json.dumps(dict(a_evs[0], sha256="99" * 32, sweep_sha256="99" * 32)) + "\n").encode()),
                ("missing_tty", (json.dumps(dict(a_evs[0], tty="")) + "\n").encode()),
                ("wrong_log_sha", (json.dumps(dict(a_evs[0], log_sha256="88" * 32)) + "\n").encode()),
                ("wrong_mask", (json.dumps(dict(a_evs[0], nvdec_mask=0)) + "\n").encode()),
            ):
                with self.subTest(audit_tamper=j_lbl):
                    with open(audit_a_p, "wb") as fh:
                        fh.write(bad_j_bytes)
                    with self.assertRaises(fc.PlanError):
                        vb.load_media_sweep(out_p, ["nvdec", "nvjpg_ofa"], expected_die_id=card_die_id, expected_snap_sha256=snap_sha)
                    r_j_tm = self._export_raw(snap_raw, ext_groups, media_keep_off={"nvdec": 2, "nvjpg_ofa": 0}, media_sweep=out_p)
                    self.assertNotEqual(r_j_tm.returncode, 0, j_lbl)
        finally:
            with open(audit_a_p, "wb") as fh:
                fh.write(orig_audit_a_bytes)

        # Pure offline validation still works when log_path and journal_path do not exist locally.
        off_doc = copy.deepcopy(doc)
        off_doc["log_path"] = "/nonexistent-offline-host/probe-nv1-fail.log"
        off_doc["journal_path"] = "/nonexistent-offline-host/media-sweep-attestations.jsonl"
        off_dir = os.path.join(self.d, "offline-only")
        os.makedirs(off_dir, exist_ok=True)
        off_p = os.path.join(off_dir, "offline-sweep.json")
        with open(off_p, "w") as fh:
            json.dump(off_doc, fh)
        vb.load_media_sweep(off_p, ["nvdec", "nvjpg_ofa"], expected_die_id=card_die_id,
                            expected_snap_sha256=snap_sha, expected_snap_utc=post_green["utc"])
        self.assertEqual(self._export_raw(snap_raw, ext_groups, media_keep_off={"nvdec": 2, "nvjpg_ofa": 0},
                                          media_sweep=off_p).returncode, 0)

        # Mode A negative checks: disagreeing CLI masks, wrong DIE_ID, missing DIE_ID.
        bad_die_log, _ = _make_log("probe-wrong-die.log", die_val="cd" * 32)
        no_die_log, _ = _make_log("probe-no-die.log", die_val=None)
        for label, extra_args, want_err in (
            ("disagree_nvdec", ["--log", probe_p, "--card", "card1", "--nvdec-mask", "0x00"], "disagrees with probe log"),
            ("disagree_nvjpg", ["--log", probe_p, "--card", "card1", "--nvjpg-ofa", "1"], "disagrees with probe log"),
            ("wrong_die_log", ["--log", bad_die_log, "--card", "card1"], "does not match snapshot die ID"),
            ("missing_die_log", ["--log", no_die_log, "--card", "card1"], "missing required DIE_ID"),
        ):
            with self.subTest(mode_a_refusal=label):
                out_bad = os.path.join(self.d, "modea-bad-%s.json" % label)
                r_b = subprocess.run([sys.executable, "-I", script, "--snap", snap_p, "--out", out_bad] + extra_args,
                                     capture_output=True, text=True)
                self.assertNotEqual(r_b.returncode, 0, (label, r_b.stdout, r_b.stderr))
                self.assertIn(want_err, r_b.stderr, (label, r_b.stderr))
                self.assertFalse(os.path.exists(out_bad))
                if label == "wrong_die_log":
                    self.assertNotIn("cd" * 32, r_b.stdout + r_b.stderr)
                    self.assertNotIn(card_die_id, r_b.stdout + r_b.stderr)

        # 4. Mode B (--owner-attest --card card1): non-TTY refused, PTY trailing-space/wrong phrase refused,
        #    exact phrase writes mode 0600 JSON + mode 0600 attestation audit journal and passes downstream gates.
        att_dir = os.path.join(self.d, "att-out")
        os.makedirs(att_dir, exist_ok=True)
        out_att = os.path.join(att_dir, "att-sweep.json")
        r_notty = subprocess.run(
            [sys.executable, "-I", script, "--snap", snap_p, "--out", out_att,
             "--owner-attest", "--card", "card1", "--nvdec-mask", "0", "--nvjpg-ofa", "0"],
            input="I RAN THE SWEEP card1\n", capture_output=True, text=True,
        )
        self.assertNotEqual(r_notty.returncode, 0)
        self.assertIn("TTY", r_notty.stderr)
        self.assertFalse(os.path.exists(out_att))

        r_nomask = subprocess.run(
            [sys.executable, "-I", script, "--snap", snap_p, "--out", out_att, "--owner-attest", "--card", "card1"],
            input="I RAN THE SWEEP card1\n", capture_output=True, text=True,
        )
        self.assertNotEqual(r_nomask.returncode, 0)
        self.assertFalse(os.path.exists(out_att))

        att_cmd = [sys.executable, "-I", script, "--snap", snap_p, "--out", out_att,
                   "--owner-attest", "--card", "card1", "--nvdec-mask", "0", "--nvjpg-ofa", "0"]
        for bad_reply in ("ACCEPT UNTESTED card1 ", "ACCEPT UNTESTED card2", "accept untested card1",
                          "I RAN THE SWEEP card1"):
            with self.subTest(pty_bad_reply=repr(bad_reply)):
                rc_b, out_b = _run_pty(att_cmd, bad_reply)
                self.assertNotEqual(rc_b, 0, out_b)
                self.assertFalse(os.path.exists(out_att))

        rc_ok, pty_out = _run_pty(att_cmd, "ACCEPT UNTESTED card1")
        self.assertEqual(rc_ok, 0, pty_out)
        self.assertIn("cannot be tested before burning on an 8 GB card", pty_out)
        self.assertEqual(os.stat(out_att).st_mode & 0o777, 0o600)
        self.assertIn("die_id_sha256: " + die_id_sha[:12], pty_out)
        self.assertNotIn(card_die_id, pty_out)
        for w in nonzero_die_words:
            self.assertNotIn(w, pty_out)

        att_doc = load(out_att)
        self.assertEqual(att_doc["mode"], "owner_attestation")
        self.assertEqual(att_doc["attested_card"], "card1")
        self.assertEqual(att_doc["attestation_phrase"], "ACCEPT UNTESTED card1")
        self.assertEqual(att_doc["die_id"], card_die_id)
        self.assertEqual(att_doc["snapshot_sha256"], snap_sha)
        att_sha = fc.sha256_file(out_att)

        audit_att_p = os.path.join(att_dir, "media-sweep-attestations.jsonl")
        self.assertTrue(os.path.exists(audit_att_p))
        self.assertEqual(os.stat(audit_att_p).st_mode & 0o777, 0o600)
        with open(audit_att_p) as fh:
            raw_audit = fh.read()
        self.assertNotIn(card_die_id, raw_audit)
        for w in nonzero_die_words:
            self.assertNotIn(w, raw_audit)
        att_evs = [json.loads(ln) for ln in raw_audit.splitlines() if ln.strip()]
        self.assertEqual(len(att_evs), 1)
        self.assertEqual(att_evs[0]["event"], "attestation")
        self.assertEqual(att_evs[0]["card"], "card1")
        self.assertEqual(att_evs[0]["die_id_sha256"], die_id_sha)
        self.assertEqual(att_evs[0]["sha256"], att_sha)
        self.assertIs(att_evs[0]["overwrite"], False)
        self.assertIsInstance(att_evs[0]["tmux"], bool)
        self.assertIsInstance(att_evs[0]["screen"], bool)
        self.assertTrue(att_evs[0]["tty"])

        # Emitted Mode B artifact passes load_media_sweep, fuseplan_export.js, ffcheck.check_plan, cmd_check.
        vb.load_media_sweep(out_att, ["nvdec", "nvjpg_ofa"],
                            expected_die_id=card_die_id, expected_snap_sha256=snap_sha)
        r_att_exp = self._export_raw(snap_raw, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=out_att)
        self.assertEqual(r_att_exp.returncode, 0, r_att_exp.stdout.decode("utf-8", "replace"))
        att_plan = json.loads(r_att_exp.stdout)
        self.assertEqual(att_plan["media_sweep"]["mode"], "owner_attestation")
        self.assertEqual(att_plan["media_sweep"]["attested_card"], "card1")
        att_plan_p = self._write_json("cli-ms-att-plan.json", att_plan)
        self.assertEqual(vb.cmd_check(
            self._ns(plan=att_plan_p, snapshot=snap_p, allow_group=["nvdec", "nvjpg_ofa", "sys_pipe"],
                     media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=out_att),
            log=lambda *_: None), vb.RC_OK)

        # 5. Overwrite without --force refused; --force overwrites mode 0600 and appends mode 0600 overwrite audit event.
        probe_all_pass_p, _ = _make_log("probe-all-pass.log", nvdec=("PASS",) * 5)
        prior_sha = fc.sha256_file(out_p)
        r_noforce = subprocess.run(
            [sys.executable, "-I", script, "--snap", snap_p, "--out", out_p, "--log", probe_all_pass_p, "--card", "card1"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(r_noforce.returncode, 0)
        self.assertIn("--force", r_noforce.stderr)
        self.assertEqual(load(out_p)["nvdec_mask"], 2)

        rc_force, out_force = _run_pty(
            [sys.executable, "-I", script, "--snap", snap_p, "--out", out_p,
             "--log", probe_all_pass_p, "--card", "card1", "--force"],
            "I RAN THE SWEEP card1",
        )
        self.assertEqual(rc_force, 0, out_force)
        self.assertEqual(os.stat(out_p).st_mode & 0o777, 0o600)
        self.assertEqual(load(out_p)["nvdec_mask"], 0)
        new_sha = fc.sha256_file(out_p)
        self.assertNotEqual(prior_sha, new_sha)

        audit_ov_p = os.path.join(self.d, "media-sweep-attestations.jsonl")
        self.assertTrue(os.path.exists(audit_ov_p))
        self.assertEqual(os.stat(audit_ov_p).st_mode & 0o777, 0o600)
        with open(audit_ov_p) as fh:
            ov_evs = [json.loads(ln) for ln in fh if ln.strip()]
        ov_matches = [e for e in ov_evs if e.get("event") == "overwrite"]
        self.assertEqual(len(ov_matches), 1, ov_evs)
        self.assertEqual(ov_matches[0]["prior_sha256"], prior_sha)
        self.assertEqual(ov_matches[0]["new_sha256"], new_sha)
        self.assertEqual(ov_matches[0]["mode"], "log")
        self.assertEqual(ov_matches[0]["out_path"], os.path.abspath(out_p))

    def test_complete_partial_syspipe_halftake_warns_do_not_cold_boot_on_all_exits(self):
        """Mid-complete-partial on an extended sys_pipe half-take warns do NOT cold-boot on every pre-completion
        exit (STOP, EOF, Ctrl-C, SIGHUP, TTY OSError, confirm abort, FuseError, uncertain interrupt, journal fault)
        while preserving exact rc (2/3), and clears once the partial row finishes programming."""
        post_green, _ = self._make_post_green()
        sp_grp = {"compute": False, "memory": False, "pcie": False, "sys_pipe": True}
        plan_obj = self._export_plan(post_green, sp_grp)
        plan_l = fc.load_plan(plan_obj)
        snap_l = fc.load_snapshot(post_green)
        res = fc.check_plan(snap_l, plan_l, allowed_groups={"sys_pipe"})
        self.assertEqual(res["errors"], [])
        self.assertEqual(len(plan_l["records"]), 1)
        rec = plan_l["records"][0]
        pr = rec["row"]
        word = rec["word"]
        half = word & 0xFFFF
        self.assertTrue(half != 0 and half != word and (half & ~word) == 0)

        want_pnote = (
            "Row %d still holds a partial record, which a cold boot would apply: do NOT cold-boot on your own; "
            "keep the journal and stop for an owner decision." % pr
        )
        conflicting = (
            "cold-boot before anything else",
            "Cold-boot the card.",
            "Cold-boot it, take a cold snapshot",
            "uncertain: cold-boot",
            "cold-boot, take a cold snapshot, run verify.",
        )

        def _make_card(**kw):
            rows = dict(snap_l["rows"])
            rows[pr] = half
            return FakeCard(rows, **kw)

        def _assert_pnote(log_lines, label):
            joined = "\n".join(log_lines)
            self.assertIn(want_pnote, joined, (label, log_lines))
            for bad in conflicting:
                self.assertNotIn(bad, joined, (label, bad, log_lines))

        # 1. confirm abort -> RC_ABORTED (2) with pnote, no conflicting cold-boot text.
        log_c = []
        rc_c = vb.session(fm.Bar0(_make_card()), plan_l, snap_l, res, "burn",
                          log=log_c.append, confirm=lambda _tb: False,
                          complete_partial=True, partial_row=pr, sleep=noop, clock=Clock())
        self.assertEqual(rc_c, vb.RC_ABORTED)
        _assert_pnote(log_c, "confirm_abort")

        # 2. confirm Ctrl-C -> RC_ABORTED (2) with pnote.
        log_cki = []
        rc_cki = vb.session(fm.Bar0(_make_card()), plan_l, snap_l, res, "burn",
                            log=log_cki.append,
                            confirm=lambda _tb: (_ for _ in ()).throw(KeyboardInterrupt("ctrl-c")),
                            complete_partial=True, partial_row=pr, sleep=noop, clock=Clock())
        self.assertEqual(rc_cki, vb.RC_ABORTED)
        _assert_pnote(log_cki, "confirm_ctrlc")

        # 3. step_confirm exits: STOP, EOF, Ctrl-C, SIGHUP -> RC_ABORTED (2); TTY OSError -> RC_FAULT (3).
        for label, kind, want_rc in (
            ("step_stop", "stop", vb.RC_ABORTED),
            ("step_eof", "eof", vb.RC_ABORTED),
            ("step_ctrlc", "ctrlc", vb.RC_ABORTED),
            ("step_sighup", "sighup", vb.RC_ABORTED),
            ("step_oserror", "oserror", vb.RC_FAULT),
        ):
            with self.subTest(halftake_exit=label):
                log_s = []
                g = vb.Guard()
                orig_tty = vb.tty_input
                try:
                    if kind == "stop":
                        q_stop = ["STOP"]
                        vb.tty_input = lambda _p, _q=q_stop: _q.pop(0) if _q else None
                    elif kind == "eof":
                        vb.tty_input = lambda _p: None
                    elif kind == "ctrlc":
                        vb.tty_input = lambda _p: g._handler(signal.SIGINT, None)
                    elif kind == "sighup":
                        vb.tty_input = lambda _p: g._handler(signal.SIGHUP, None)
                    elif kind == "oserror":
                        vb.tty_input = lambda _p: (_ for _ in ()).throw(OSError(errno.EIO, "tty hangup"))
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc_s = vb.session(fm.Bar0(_make_card()), plan_l, snap_l, res, "burn",
                                          log=log_s.append, confirm=lambda _tb: True,
                                          step_confirm=vb.step_confirm, complete_partial=True,
                                          partial_row=pr, guard=g, sleep=noop, clock=Clock())
                finally:
                    vb.tty_input = orig_tty
                self.assertEqual(rc_s, want_rc, (label, log_s))
                _assert_pnote(log_s, label)

        # 4. FuseError before partial row finishes programming -> RC_FAULT (3) with pnote.
        log_fe = []
        rc_fe = vb.session(fm.Bar0(_make_card(poison_program_row=pr)), plan_l, snap_l, res, "burn",
                           log=log_fe.append, confirm=lambda _tb: True,
                           complete_partial=True, partial_row=pr, sleep=noop, clock=Clock())
        self.assertEqual(rc_fe, vb.RC_FAULT)
        _assert_pnote(log_fe, "fuse_error")

        # 5. KeyboardInterrupt while state["uncertain"] during PROGRAM -> RC_FAULT (3) with pnote.
        def _ki_on_program(_s):
            if card_u.commands and card_u.commands[-1] == fm.CMD_PROGRAM:
                raise KeyboardInterrupt("mid-program")
        card_u = _make_card()
        log_u = []
        rc_u = vb.session(fm.Bar0(card_u), plan_l, snap_l, res, "burn",
                          log=log_u.append, confirm=lambda _tb: True,
                          complete_partial=True, partial_row=pr, sleep=_ki_on_program, clock=Clock())
        self.assertEqual(rc_u, vb.RC_FAULT)
        _assert_pnote(log_u, "uncertain_interrupt")

        # 6. Journal failure before partial row finishes programming (armed journal fails, then STOP) -> RC_FAULT (3) with pnote.
        def _jfail_armed(ev, **_kw):
            if ev == "armed":
                raise OSError(errno.ENOSPC, "disk full")
        log_jf = []
        orig_tty = vb.tty_input
        try:
            q_jf = ["STOP"]
            vb.tty_input = lambda _p: q_jf.pop(0) if q_jf else None
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_jf = vb.session(fm.Bar0(_make_card()), plan_l, snap_l, res, "burn",
                                   log=log_jf.append, confirm=lambda _tb: True,
                                   step_confirm=vb.step_confirm, complete_partial=True,
                                   partial_row=pr, journal=_jfail_armed, sleep=noop, clock=Clock())
        finally:
            vb.tty_input = orig_tty
        self.assertEqual(rc_jf, vb.RC_FAULT)
        self.assertTrue(any("journal could not record" in x for x in log_jf), log_jf)
        _assert_pnote(log_jf, "jfail_before_complete")

        # 7. End-to-end vb.cmd_card with --complete-partial --partial-journal --allow-group sys_pipe --step and STOP.
        snap_p = self._write_json("cp-sp-snap.json", post_green)
        plan_p = self._write_json("cp-sp-plan.json", plan_obj)
        plan_sha = fc.sha256_file(plan_p)
        snap_sha = fc.sha256_file(snap_p)
        pj_p = os.path.join(self.d, "cp-sp-partial.jsonl")
        with open(pj_p, "w") as fh:
            for ev in (
                {"event": "start", "mode": "burn", "plan_sha256": plan_sha},
                {"event": "program", "row": pr, "record": "%#010x" % word},
                {"event": "fault", "why": "half-take", "programmed": 0},
                {"event": "end", "rc": vb.RC_FAULT},
            ):
                fh.write(json.dumps(ev) + "\n")

        class _DummyClose:
            def close(self):
                pass

        class _ReleasableCard(FakeCard):
            def release(self):
                pass

        def _make_rel_card():
            rows = dict(snap_l["rows"])
            rows[pr] = half
            return _ReleasableCard(rows)

        orig_cc = (vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.tty_input, vb.session)
        try:
            vb.is_root = lambda: True
            vb.take_lock = lambda path=None: os.open(os.path.join(self.d, "cp-sp-lock"), os.O_RDWR | os.O_CREAT, 0o600)
            vb.host_checks = lambda _bdf: None
            vb.open_card = lambda _bdf, read_only=False: (_DummyClose(), _make_rel_card())
            vb.session = lambda *a, **k: orig_cc[5](*a, sleep=noop, clock=Clock(), **k)
            replies = ["ENABLE sys_pipe", "BURN 1", "STOP"]
            vb.tty_input = lambda _p: replies.pop(0)
            log_cc = []
            with contextlib.redirect_stdout(io.StringIO()):
                rc_cc = vb.cmd_card(
                    self._ns(
                        cmd="burn", bdf="0000:00:00.0", plan=plan_p, snapshot=snap_p,
                        plan_sha256=plan_sha, snapshot_sha256=snap_sha,
                        outdir=os.path.join(self.d, "cp-sp-out"), yes=False, step=True,
                        test_row_only=False, complete_partial=True, partial_journal=pj_p,
                        allow_group=["sys_pipe"],
                    ), log=log_cc.append,
                )
        finally:
            vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.tty_input, vb.session = orig_cc
        self.assertEqual(rc_cc, vb.RC_ABORTED, log_cc)
        _assert_pnote(log_cc, "cmd_card_stop")

        # 8. Once the partial row finishes programming cleanly, pnote clears completely.
        log_done = []
        rc_done = vb.session(fm.Bar0(_make_card()), plan_l, snap_l, res, "burn",
                             log=log_done.append, confirm=lambda _tb: True,
                             complete_partial=True, partial_row=pr, sleep=noop, clock=Clock())
        self.assertEqual(rc_done, vb.RC_OK, log_done)
        self.assertNotIn("still holds a partial record", "\n".join(log_done))

        # 8b. 'other rows' refusal AND 'done-prefix' refusal append pnote when a partial row is pending,
        #     and omit conflicting 'Take a new cold snapshot' on 'other rows' refusal (while keeping exact
        #     b9a113d text when no partial row is pending).
        rows_other_partial = dict(snap_l["rows"])
        rows_other_partial[pr] = half
        rows_other_partial[fc.FF_ROW_MIN] ^= 1
        log_other_p = []
        rc_other_p = vb.session(fm.Bar0(FakeCard(rows_other_partial)), plan_l, snap_l, res, "burn",
                                log=log_other_p.append, complete_partial=True, partial_row=pr,
                                sleep=noop, clock=Clock())
        self.assertEqual(rc_other_p, vb.RC_REFUSED)
        _assert_pnote(log_other_p, "other_rows_with_partial")
        self.assertNotIn("Take a new cold snapshot", "\n".join(log_other_p))

        # No partial pending -> exact b9a113d 'other rows' refusal text without pnote.
        rows_other_only = dict(snap_l["rows"])
        rows_other_only[fc.FF_ROW_MIN] ^= 1
        log_other_clean = []
        rc_other_clean = vb.session(fm.Bar0(FakeCard(rows_other_only)), plan_l, snap_l, res, "burn",
                                    log=log_other_clean.append, sleep=noop, clock=Clock())
        self.assertEqual(rc_other_clean, vb.RC_REFUSED)
        self.assertIn("Take a new cold snapshot and a new plan.", "\n".join(log_other_clean))
        self.assertNotIn("do NOT cold-boot", "\n".join(log_other_clean))

        # Multi-row plan (nvjpg_ofa + sys_pipe = 2 rows): row 0 partial + row 1 already done -> 'done-prefix' refusal with pnote.
        ext2_grp = {"compute": False, "memory": False, "pcie": False, "sys_pipe": True, "nvjpg_ofa": True}
        sw2_p, _, _, _ = self._make_sweep("cp-done-prefix-sw.json", snap=post_green, nvjpg_ofa=0)
        plan2_obj = self._export_plan(post_green, ext2_grp, media_keep_off={"nvjpg_ofa": 0}, media_sweep=sw2_p)
        plan2_l = fc.load_plan(plan2_obj)
        res2 = fc.check_plan(snap_l, plan2_l, allowed_groups={"sys_pipe", "nvjpg_ofa"})
        self.assertEqual(res2["errors"], [])
        self.assertGreaterEqual(len(plan2_l["records"]), 2)
        r_a, r_b = plan2_l["records"][0], plan2_l["records"][1]
        half_a = r_a["word"] & (r_a["word"] - 1)
        self.assertTrue(half_a != 0 and half_a != r_a["word"] and (half_a & ~r_a["word"]) == 0)
        rows_dp_partial = dict(snap_l["rows"])
        rows_dp_partial[r_a["row"]] = half_a
        rows_dp_partial[r_b["row"]] = r_b["word"]
        log_dp_p = []
        rc_dp_p = vb.session(fm.Bar0(FakeCard(rows_dp_partial)), plan2_l, snap_l, res2, "burn",
                             log=log_dp_p.append, complete_partial=True, partial_row=r_a["row"],
                             sleep=noop, clock=Clock())
        self.assertEqual(rc_dp_p, vb.RC_REFUSED)
        self.assertIn("not the first 1 of the plan", "\n".join(log_dp_p))
        self.assertIn("Row %d still holds a partial record, which a cold boot would apply: do NOT cold-boot on your own"
                      % r_a["row"], "\n".join(log_dp_p))

        # Done-prefix refusal without partial row -> no pnote.
        rows_dp_clean = dict(snap_l["rows"])
        rows_dp_clean[r_b["row"]] = r_b["word"]
        log_dp_clean = []
        rc_dp_clean = vb.session(fm.Bar0(FakeCard(rows_dp_clean)), plan2_l, snap_l, res2, "burn",
                                 log=log_dp_clean.append, sleep=noop, clock=Clock())
        self.assertEqual(rc_dp_clean, vb.RC_REFUSED)
        self.assertIn("not the first 1 of the plan", "\n".join(log_dp_clean))
        self.assertNotIn("do NOT cold-boot", "\n".join(log_dp_clean))

        # Post-completion FuseError (status-after bad PLM) uses normal cold-boot guidance, NOT pnote.
        log_post_fe = []
        rc_post_fe = vb.session(
            fm.Bar0(_make_card(after_program=(pr, fm.PLM_FC, [0xFFFFFFFF, 0xFFFFFEFE]))),
            plan_l, snap_l, res, "burn", log=log_post_fe.append, confirm=lambda _tb: True,
            complete_partial=True, partial_row=pr, sleep=noop, clock=Clock())
        self.assertEqual(rc_post_fe, vb.RC_FAULT, log_post_fe)
        self.assertIn("Cold-boot it, take a cold snapshot and run verify.", "\n".join(log_post_fe))
        self.assertNotIn("still holds a partial record", "\n".join(log_post_fe))

        # Post-completion journal failure (only on status-after) uses normal cold-boot guidance, NOT pnote.
        def _jfail_post(ev, **_kw):
            if ev == "status-after":
                raise OSError(errno.ENOSPC, "disk full")
        log_post_jf = []
        with contextlib.redirect_stderr(io.StringIO()):
            rc_post_jf = vb.session(
                fm.Bar0(_make_card()), plan_l, snap_l, res, "burn",
                log=log_post_jf.append, confirm=lambda _tb: True,
                complete_partial=True, partial_row=pr, journal=_jfail_post, sleep=noop, clock=Clock())
        self.assertEqual(rc_post_jf, vb.RC_FAULT, log_post_jf)
        self.assertIn("cold-boot, take a cold snapshot, run verify.", "\n".join(log_post_jf))
        self.assertNotIn("still holds a partial record", "\n".join(log_post_jf))

    def test_extended_burn_needs_no_enable_line_and_yes_forbidden(self):
        post_green, _ = self._make_post_green()
        snap_p = self._write_json("en-snap.json", post_green)
        snap_sha = fc.sha256_file(snap_p)
        card_die_id = self._snap_die_id(post_green)
        want_die_hash = hashlib.sha256(card_die_id.encode("ascii")).hexdigest()[:16]
        # Use sentinel historical UTC "2026-01-02T00:00:00Z" to prove Journal records write-time utc separately from sweep_utc.
        sw0_p, sw0_sha, _, _ = self._make_sweep("en-sw0.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0,
                                                mode="log", log_sha256="22" * 32,
                                                extra={"log_path": "/nonexistent-offline-bench/probe-card1.log"},
                                                utc="2026-01-02T00:00:00Z", tool="sweep-bin")
        sw02_p, sw02_sha, _, _ = self._make_sweep("en-sw02.json", snap=post_green, nvdec_mask=0x02, nvjpg_ofa=0,
                                                  mode="owner_attestation", attested_card="card1",
                                                  utc="2026-01-02T00:00:00Z", tool="sweep-bin")

        locks = []
        opened = []
        root_calls = []
        seen_sessions = []
        orig = (vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.session, vb.fuseplan_crosscheck,
                vb.tty_input, sys.stdin)
        self.addCleanup(lambda: (
            setattr(vb, "is_root", orig[0]),
            setattr(vb, "take_lock", orig[1]),
            setattr(vb, "host_checks", orig[2]),
            setattr(vb, "open_card", orig[3]),
            setattr(vb, "session", orig[4]),
            setattr(vb, "fuseplan_crosscheck", orig[5]),
            setattr(vb, "tty_input", orig[6]),
            setattr(sys, "stdin", orig[7]),
        ))

        class _DummyM:
            def close(self):
                pass

            def release(self):
                pass

        vb.is_root = lambda: root_calls.append(1) or True
        vb.take_lock = lambda path=None: locks.append(1) or os.open(os.path.join(self.d, "en-lock"), os.O_RDWR | os.O_CREAT, 0o600)
        vb.host_checks = lambda bdf: None
        vb.open_card = lambda bdf, read_only=False: opened.append((bdf, read_only)) or (_DummyM(), _DummyM())
        vb.session = lambda bar, *a, **k: seen_sessions.append((bar.no_program, k.get("confirm") is not None, k.get("step_confirm") is not None)) or vb.RC_OK
        vb.fuseplan_crosscheck = lambda *a, **k: True

        # Build all 4 plan shapes: single-group (sys_pipe, nvdec=0x02, nvjpg_ofa=0) and multi-group (all 3).
        plan_cases = [
            (
                "sys_pipe_only",
                {"compute": False, "memory": False, "pcie": False, "sys_pipe": True},
                ["sys_pipe"], None, None, None,
                "ENABLE sys_pipe",
                [
                    " ENABLE sys_pipe",
                    "ENABLE sys_pipe ",
                    "ENABLE  sys_pipe",
                    "ENABLE sys_pipe extra",
                    "ENABLE sys_pipe SWEEP ",
                    "ENABLE nvdec+sys_pipe",
                    "enable sys_pipe",
                ],
            ),
            (
                "nvdec_only",
                {"compute": False, "memory": False, "pcie": False, "nvdec": True},
                ["nvdec"], {"nvdec": 0x02}, sw02_p,
                (sw02_sha, "2026-01-02T00:00:00Z", "sweep-bin", "owner_attestation", "card1"),
                "ENABLE nvdec SWEEP nvdec=0x02",
                [
                    "ENABLE nvdec",
                    "ENABLE nvdec SWEEP nvdec=0x00",
                    "ENABLE nvdec SWEEP nvdec=2",
                    " ENABLE nvdec SWEEP nvdec=0x02",
                    "ENABLE nvdec SWEEP nvdec=0x02 ",
                    "ENABLE  nvdec SWEEP nvdec=0x02",
                    "ENABLE nvdec SWEEP nvdec=0x02 extra",
                    "ENABLE nvdec+sys_pipe SWEEP nvdec=0x02",
                ],
            ),
            (
                "nvjpg_ofa_only",
                {"compute": False, "memory": False, "pcie": False, "nvjpg_ofa": True},
                ["nvjpg_ofa"], {"nvjpg_ofa": 0}, sw0_p,
                (sw0_sha, "2026-01-02T00:00:00Z", "sweep-bin", "log", "22" * 32),
                "ENABLE nvjpg_ofa SWEEP nvjpg_ofa=0",
                [
                    "ENABLE nvjpg_ofa",
                    "ENABLE nvjpg_ofa SWEEP nvjpg_ofa=1",
                    " ENABLE nvjpg_ofa SWEEP nvjpg_ofa=0",
                    "ENABLE nvjpg_ofa SWEEP nvjpg_ofa=0 ",
                    "ENABLE  nvjpg_ofa SWEEP nvjpg_ofa=0",
                    "ENABLE nvjpg_ofa SWEEP nvjpg_ofa=0 extra",
                    "ENABLE nvdec+nvjpg_ofa SWEEP nvjpg_ofa=0",
                ],
            ),
            (
                "multi_all_ext",
                {"compute": False, "memory": False, "pcie": False,
                 "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True},
                ["sys_pipe", "nvdec", "nvjpg_ofa"], self.MKO_ZERO, sw0_p,
                (sw0_sha, "2026-01-02T00:00:00Z", "sweep-bin", "log", "22" * 32),
                "ENABLE nvdec+nvjpg_ofa+sys_pipe SWEEP nvdec=0x00,nvjpg_ofa=0",
                [
                    "nvdec+nvjpg_ofa+sys_pipe",
                    "ENABLE nvdec+nvjpg_ofa+sys_pipe",
                    "ENABLE sys_pipe+nvdec+nvjpg_ofa SWEEP nvdec=0x00,nvjpg_ofa=0",
                    "ENABLE nvdec+nvjpg_ofa+sys_pipe SWEEP nvjpg_ofa=0,nvdec=0x00",
                    "ENABLE nvdec+nvjpg_ofa+sys_pipe SWEEP nvdec=0x02,nvjpg_ofa=0",
                    " ENABLE nvdec+nvjpg_ofa+sys_pipe SWEEP nvdec=0x00,nvjpg_ofa=0",
                    "ENABLE nvdec+nvjpg_ofa+sys_pipe SWEEP nvdec=0x00,nvjpg_ofa=0 ",
                    "ENABLE  nvdec+nvjpg_ofa+sys_pipe SWEEP nvdec=0x00,nvjpg_ofa=0",
                    "ENABLE nvdec+nvjpg_ofa+sys_pipe SWEEP nvdec=0x00,nvjpg_ofa=0 extra",
                    "enable nvdec+nvjpg_ofa+sys_pipe SWEEP nvdec=0x00,nvjpg_ofa=0",
                    "BURN 3",
                    "",
                    KeyboardInterrupt("ctrl-c"),
                    OSError(errno.EIO, "hangup"),
                ],
            ),
        ]

        for label, grp, allow, mko, sw_path, sw_meta, want_tok, bad_toks in plan_cases:
            plan_obj = self._export_plan(post_green, grp, media_keep_off=mko, media_sweep=sw_path)
            plan_p = self._write_json("en-plan-%s.json" % label, plan_obj)
            plan_sha = fc.sha256_file(plan_p)

            def make_args(cmd="burn", yes=False, step=True, outdir=None, _p=plan_p, _ps=plan_sha,
                          _al=allow, _mko=mko, _sw=sw_path):
                return self._ns(
                    cmd=cmd, bdf="0000:00:00.0", plan=_p, snapshot=snap_p,
                    plan_sha256=_ps, snapshot_sha256=snap_sha,
                    outdir=outdir or os.path.join(self.d, "j-unused-" + label),
                    yes=yes, step=step, test_row_only=False, complete_partial=False,
                    allow_group=_al,
                    media_keep_off_nvdec=_mko.get("nvdec") if _mko else None,
                    media_keep_off_nvjpg_ofa=_mko.get("nvjpg_ofa") if _mko else None,
                    media_sweep=_sw,
                )

            locks.clear()
            opened.clear()
            root_calls.clear()

            # 1. --yes is forbidden before root / lock / open_card / tty_input.
            vb.tty_input = lambda _p: (_ for _ in ()).throw(AssertionError("must not prompt on --yes"))
            log_y = []
            self.assertEqual(vb.cmd_card(make_args("burn", yes=True, step=True), log=log_y.append), vb.RC_REFUSED)
            self.assertTrue(any("--yes is forbidden" in x for x in log_y), (label, log_y))
            self.assertEqual((root_calls, locks, opened), ([], [], []), label)

            # 1b. Omitting both --step and --no-step (step=None) is REFUSED on extended burn before root/lock/open.
            log_none = []
            self.assertEqual(vb.cmd_card(make_args("burn", yes=False, step=None), log=log_none.append), vb.RC_REFUSED)
            self.assertTrue(any("require explicit --step" in x for x in log_none), (label, log_none))
            self.assertEqual((root_calls, locks, opened), ([], [], []), label)

            # 2. --no-step (step=False) IS allowed on extended burn (still prompts BURN <N>, never --yes)
            #    and runs cleanly without per-row GO prompts while printing the continuous-burn warning.
            sys.stdin = io.StringIO("")
            vb.tty_input = lambda _p: (_ for _ in ()).throw(AssertionError("no ENABLE prompt expected on --no-step: %r" % (_p,)))
            log_ns = []
            out_ns = os.path.join(self.d, "j-burn-nostep-" + label)
            self.assertEqual(vb.cmd_card(make_args("burn", yes=False, step=False, outdir=out_ns),
                                         log=log_ns.append), vb.RC_OK)
            warn_ns = [x for x in log_ns if "enables opt-in extended group(s)" in x]
            self.assertEqual(len(warn_ns), 1, (label, log_ns))
            self.assertIn("--no-step", warn_ns[0])
            self.assertNotIn("SWEEP nvdec=", warn_ns[0])
            self.assertEqual(seen_sessions[-1], (False, True, False))
            locks.clear()
            opened.clear()
            root_calls.clear()

            # 3. No separate ENABLE line: the burner never prompts before the session (BURN + GO per row cover the rows),
            #    prints the extended-group warning with the media record metadata, and never echoes a mask or the die ID.
            sys.stdin = io.StringIO("")
            vb.tty_input = lambda _p: (_ for _ in ()).throw(AssertionError("no ENABLE prompt expected: %r" % (_p,)))
            log_ok = []
            out_burn = os.path.join(self.d, "j-burn-ok-" + label)
            self.assertEqual(vb.cmd_card(make_args("burn", yes=False, step=True, outdir=out_burn),
                                         log=log_ok.append), vb.RC_OK)
            warn = [x for x in log_ok if "enables opt-in extended group(s)" in x]
            self.assertEqual(len(warn), 1, (label, log_ok))
            self.assertIn("BURN confirmation and GO per row", warn[0])
            self.assertNotIn("SWEEP nvdec=", warn[0])
            self.assertNotIn("SWEEP nvjpg_ofa=", warn[0])
            self.assertNotIn(card_die_id, warn[0])
            if sw_meta is not None:
                self.assertIn(sw_meta[0][:12], warn[0])
                self.assertIn("mode=" + sw_meta[3], warn[0])
                self.assertIn("utc=" + sw_meta[1], warn[0])
                if sw_meta[3] == "log":
                    self.assertIn("source=(log_path=probe-card1.log log_sha256=" + sw_meta[4][:12] + ")", warn[0])
                    self.assertIn("probe log is not on disk here, so it was NOT re-hashed", warn[0])
                else:
                    self.assertIn("source=(attested_card=" + sw_meta[4] + ")", warn[0])
                    self.assertNotIn("NOT re-hashed", warn[0])
            self.assertEqual(len(opened), 1)
            self.assertEqual(seen_sessions[-1], (False, True, True))
            jfiles = [os.path.join(out_burn, x) for x in os.listdir(out_burn) if x.endswith(".jsonl")]
            self.assertEqual(len(jfiles), 1)
            with open(jfiles[0]) as f:
                raw_journal = f.read()
            self.assertNotIn(card_die_id, raw_journal)
            jevents = [json.loads(ln) for ln in raw_journal.splitlines() if ln.strip()]
            want_groups_ordered = [g for g in fc.GROUP_ORDER if g in grp and grp[g]]
            start_ev = [e for e in jevents if e["event"] == "start"][0]
            self.assertEqual(start_ev["groups"], want_groups_ordered)
            self.assertEqual(start_ev["allow_group"], sorted(allow))
            ext_ev = [e for e in jevents if e["event"] == "extended_confirm"]
            self.assertEqual(len(ext_ev), 1)
            self.assertEqual(ext_ev[0]["groups"], want_groups_ordered)
            self.assertEqual(ext_ev[0]["typed"], "BURN confirmation + GO per row")
            ms_evs = [e for e in jevents if e["event"] == "media_sweep"]
            if sw_meta is not None:
                self.assertEqual(start_ev["media_keep_off"], mko)
                self.assertEqual(start_ev["media_sweep_sha256"], sw_meta[0])
                self.assertEqual(len(ms_evs), 1)
                self.assertNotEqual(ms_evs[0]["utc"], "2026-01-02T00:00:00Z")
                self.assertEqual(ms_evs[0]["sweep_utc"], sw_meta[1])
                self.assertEqual(ms_evs[0]["sha256"], sw_meta[0])
                self.assertEqual(ms_evs[0]["tool"], sw_meta[2])
                self.assertEqual(ms_evs[0]["mode"], sw_meta[3])
                self.assertEqual(ms_evs[0]["snapshot_sha256"], snap_sha)
                if sw_meta[3] == "log":
                    self.assertEqual(ms_evs[0]["log_sha256"], sw_meta[4])
                    self.assertNotIn("attested_card", ms_evs[0])
                else:
                    self.assertEqual(ms_evs[0]["attested_card"], sw_meta[4])
                    self.assertNotIn("log_sha256", ms_evs[0])
                self.assertEqual(ms_evs[0]["die_id_sha256"], want_die_hash)
                self.assertEqual(len(ms_evs[0]["die_id_sha256"]), 16)
            else:
                self.assertNotIn("media_sweep_sha256", start_ev)
                self.assertEqual(ms_evs, [])

            # 6. arm-check does NOT require --step or prompt for ENABLE, still journals media_sweep (write-time utc, no raw die_id).
            sys.stdin = io.StringIO("")
            vb.tty_input = lambda _p: (_ for _ in ()).throw(AssertionError("arm-check must not prompt"))
            out_ac = os.path.join(self.d, "j-armcheck-ok-" + label)
            self.assertEqual(vb.cmd_card(make_args("arm-check", yes=False, step=False, outdir=out_ac),
                                         log=lambda *_: None), vb.RC_OK)
            self.assertEqual(seen_sessions[-1], (True, False, False))
            ac_files = [os.path.join(out_ac, x) for x in os.listdir(out_ac) if x.endswith(".jsonl")]
            self.assertEqual(len(ac_files), 1)
            with open(ac_files[0]) as f:
                raw_ac = f.read()
            self.assertNotIn(card_die_id, raw_ac)
            ac_evs = [json.loads(ln) for ln in raw_ac.splitlines() if ln.strip()]
            self.assertFalse(any(e["event"] == "extended_confirm" for e in ac_evs))
            if sw_meta is not None:
                ac_ms = [e for e in ac_evs if e["event"] == "media_sweep"]
                self.assertEqual(len(ac_ms), 1)
                self.assertNotEqual(ac_ms[0]["utc"], "2026-01-02T00:00:00Z")
                self.assertEqual(ac_ms[0]["sweep_utc"], sw_meta[1])
                self.assertEqual(ac_ms[0]["sha256"], sw_meta[0])
                self.assertEqual(ac_ms[0]["tool"], sw_meta[2])
                self.assertEqual(ac_ms[0]["mode"], sw_meta[3])
                self.assertEqual(ac_ms[0]["snapshot_sha256"], snap_sha)
                self.assertEqual(ac_ms[0]["die_id_sha256"], want_die_hash)

    def test_green_complete_gate_for_extended_groups(self):
        """Strict Red line 7: combined core+ext refused on pre/post-Green; partial-Green
        (incl. ONLY memory pending, ONLY compute pending, ONLY pcie pending) refused for ext-only plans."""
        pre_green = self._ext_snap()
        post_green, core_plan = self._make_post_green(pre_green)
        partial_green = self._apply_records_to_snap(pre_green, core_plan["burn"][:2])
        sw_post_p, _, _, ms_post_obj = self._make_sweep("gc-sweep-post.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)
        sw_pre_p, _, _, _ = self._make_sweep("gc-sweep-pre.json", snap=pre_green, nvdec_mask=0, nvjpg_ofa=0)

        # Single-core-group-pending snapshots via _make_geom_snap.
        base_done = dict(
            gpc_dis=0x00, gpc_def=0x00,
            tpc_dis=[0, 0, 0, 0, 0, 0x01, 0, 0], tpc_def=[0, 0, 0, 0, 0, 0x01, 0, 0],
            pes_dis=0x000000, pes_def=0x000000, fbp_dis=0x840, fbp_def=0x840,
            pcie_done=True, with_ext=True,
        )
        only_mem_pending = self._make_geom_snap("only_mem_pending", **{**base_done, "fbp_dis": 0x852})
        only_comp_pending = self._make_geom_snap(
            "only_comp_pending", **{**base_done, "tpc_dis": [0x01, 0, 0, 0, 0, 0x01, 0, 0]})
        only_pcie_pending = self._make_geom_snap("only_pcie_pending", **{**base_done, "pcie_done": False})

        ext_combos = [
            ("sys_pipe", {"compute": False, "memory": False, "pcie": False, "sys_pipe": True}, None),
            ("nvdec", {"compute": False, "memory": False, "pcie": False, "nvdec": True}, {"nvdec": 0}),
            ("nvjpg_ofa", {"compute": False, "memory": False, "pcie": False, "nvjpg_ofa": True}, {"nvjpg_ofa": 0}),
            ("all_ext", {"compute": False, "memory": False, "pcie": False,
                         "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}, self.MKO_ZERO),
        ]
        # Build reference ext-only plans on post_green once in a single Node batch.
        pg_txt = self._snap_bytes(post_green).decode("utf-8")
        ref_res = self._batch_node_run([
            {"snap": pg_txt, "groups": grp, "media_keep_off": mko,
             "media_sweep": self._sweep_opt(ms_post_obj, grp) if mko is not None else None}
            for _, grp, mko in ext_combos
        ])
        ref_plans = {}
        ref_raw_objs = {}
        for (g_label, _, _), nr in zip(ext_combos, ref_res):
            self.assertEqual(nr["planState"], "ok", (g_label, nr))
            p_obj = json.loads(nr["exported"])
            ref_raw_objs[g_label] = p_obj
            ref_plans[g_label] = (fc.load_plan(p_obj), set(p_obj["allow_extended_groups"]))

        # 1. Pre-Green and every partial-Green snapshot (incl. ONLY memory, ONLY compute,
        #    ONLY pcie pending) MUST be refused for ext-only plans in BOTH ffcheck and Node.
        bad_snaps = (
            ("pre_green", pre_green),
            ("partial_green", partial_green),
            ("only_memory_pending", only_mem_pending),
            ("only_compute_pending", only_comp_pending),
            ("only_pcie_pending", only_pcie_pending),
        )
        node_items, meta = [], []
        for s_label, bad_snap in bad_snaps:
            bad_snap_l = fc.load_snapshot(bad_snap)
            bad_txt = self._snap_bytes(bad_snap).decode("utf-8")
            _, _, _, bad_ms = self._make_sweep("gc-bad-%s.json" % s_label, snap=bad_snap, nvdec_mask=0, nvjpg_ofa=0)
            for g_label, grp, mko in ext_combos:
                node_items.append({
                    "snap": bad_txt, "groups": grp, "media_keep_off": mko,
                    "media_sweep": self._sweep_opt(bad_ms, grp) if mko is not None else None,
                })
                meta.append((s_label, g_label))
                p_ref_l, allow = ref_plans[g_label]
                errs = fc.check_plan(bad_snap_l, p_ref_l, allowed_groups=allow)["errors"]
                self.assertTrue(any("already at Green target" in e for e in errs),
                                (s_label, g_label, errs))
        for (s_label, g_label), nr in zip(meta, self._batch_node_run(node_items)):
            self.assertNotEqual(nr["planState"], "ok", (s_label, g_label, nr))
            msg = " ".join(nr["errors"] + nr["refusals"])
            self.assertIn("already at Green target", msg, (s_label, g_label, msg))

        # 2a. Partial core+extended plans on pre-Green are STILL refused in BOTH Node and ffcheck.
        partial_combined_cases = [
            ("compute_nvdec", {"compute": True, "memory": False, "pcie": False, "nvdec": True},
             {"nvdec": 0}, True, "nvdec", ["compute"]),
            ("memory_sys_pipe", {"compute": False, "memory": True, "pcie": False, "sys_pipe": True},
             None, False, "sys_pipe", ["memory"]),
            ("pcie_nvjpg_ofa", {"compute": False, "memory": False, "pcie": True, "nvjpg_ofa": True},
             {"nvjpg_ofa": 0}, True, "nvjpg_ofa", ["pcie"]),
        ]
        s_pre_l = fc.load_snapshot(pre_green)
        s_pre_bytes = self._snap_bytes(pre_green)
        for c_label, grp, mko, needs_sw, ref_key, add_core in partial_combined_cases:
            with self.subTest(partial_combined=c_label):
                r_exp = self._export_raw(s_pre_bytes, grp, media_keep_off=mko, media_sweep=sw_pre_p if needs_sw else None)
                self.assertNotEqual(r_exp.returncode, 0, (c_label, r_exp.stdout.decode("utf-8", "replace")))
                self.assertIn("already at Green target", r_exp.stdout.decode("utf-8", "replace"))
                comb_obj = copy.deepcopy(ref_raw_objs[ref_key])
                comb_obj["groups"] = [g for g in fc.GROUP_ORDER if g in set(comb_obj["groups"]) | set(add_core)]
                for f in fc.FIELDS:
                    if f.group in add_core:
                        comb_obj["targets"][f.key] = "0x0"
                comb_l = fc.load_plan(comb_obj)
                errs_c = fc.check_plan(s_pre_l, comb_l, allowed_groups=set(comb_l["allow_extended_groups"]))["errors"]
                self.assertTrue(any("already at Green target" in e for e in errs_c), (c_label, errs_c))

        # 2b. Full all-core + extended 1-shot plans SUCCEED on both pre-Green and post-Green in Node + ffcheck.
        full_combined_cases = [
            ("cmp_sys_pipe", {"compute": True, "memory": True, "pcie": True, "sys_pipe": True},
             None, False, {"sys_pipe"}),
            ("cmp_all_ext", {"compute": True, "memory": True, "pcie": True,
                             "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True},
             self.MKO_ZERO, True, {"sys_pipe", "nvdec", "nvjpg_ofa"}),
        ]
        for snap_label, s_obj, s_sw in (("pre_green", pre_green, sw_pre_p), ("post_green", post_green, sw_post_p)):
            s_l = fc.load_snapshot(s_obj)
            for c_label, grp, mko, needs_sw, allow in full_combined_cases:
                with self.subTest(full_combined=c_label, snap=snap_label):
                    plan_obj = self._export_plan(s_obj, grp, media_keep_off=mko, media_sweep=s_sw if needs_sw else None)
                    errs_ok = fc.check_plan(s_l, fc.load_plan(plan_obj), allowed_groups=allow)["errors"]
                    self.assertEqual(errs_ok, [], (c_label, snap_label, errs_ok))

    def test_ext_reg_parity_and_nvlink_bits(self):
        """Unticked ext/NVLink regs ignored equally by ffcheck and Node fuseplan_export.js;
        all 3 NVLink bits (368/369/370) checked on block-23 writers."""
        post_green, _ = self._make_post_green()
        sw_pg_p, _, _, _ = self._make_sweep("par-sweep-pg.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)
        nv_grp = {"compute": False, "memory": False, "pcie": False, "nvdec": True}
        sp_grp = {"compute": False, "memory": False, "pcie": False, "sys_pipe": True}
        jo_grp = {"compute": False, "memory": False, "pcie": False, "nvjpg_ofa": True}

        # 1. nvdec-only passes with bad/over-wide OPT_NVLINK_* and OPT_SYS_PIPE_* (and OPT_NVJPG_*/OPT_OFA_*)
        #    in BOTH ffcheck.check_plan AND Node fuseplan_export.js.
        s_bad_for_nv = copy.deepcopy(post_green)
        s_bad_for_nv["regs"].update({
            "OPT_NVLINK_DISABLE": "0x00000099",
            "OPT_NVLINK_STATUS": "0x00000099",
            "OPT_NVLINK_DEFECTIVE": "0x00000008",
            "OPT_SYS_PIPE_DISABLE": "0x000000fe",
            "OPT_SYS_PIPE_STATUS": "0x000001ff",
            "OPT_SYS_PIPE_DEFECTIVE": "0x00000001",
            "OPT_NVJPG_DISABLE": "0x00000002",
            "OPT_OFA_STATUS": "0xbadf5040",
        })
        sw_nv_p, _, _, _ = self._make_sweep("par-sweep-nv.json", snap=s_bad_for_nv, nvdec_mask=0, nvjpg_ofa=0)
        nv_plan = self._export_plan(s_bad_for_nv, nv_grp, media_keep_off={"nvdec": 0}, media_sweep=sw_nv_p)
        nv_plan_l = fc.load_plan(nv_plan)
        self.assertEqual(len(nv_plan_l["records"]), 1)
        self.assertEqual((nv_plan_l["records"][0]["chain"], nv_plan_l["records"][0]["block"]), (1, 8))
        self.assertEqual(fc.check_plan(fc.load_snapshot(s_bad_for_nv), nv_plan_l, allowed_groups={"nvdec"})["errors"], [])
        nv_sp = self._write_json("par-nv-snap.json", s_bad_for_nv)
        nv_pp = self._write_json("par-nv-plan.json", nv_plan)
        self.assertEqual(vb.cmd_check(
            self._ns(plan=nv_pp, snapshot=nv_sp, allow_group=["nvdec"], media_keep_off_nvdec=0, media_sweep=sw_nv_p),
            log=lambda *_: None), vb.RC_OK)

        # nvdec-only also passes in BOTH Python and Node when unticked OPT_NVLINK_*, OPT_SYS_PIPE_*, OPT_NVJPG_*, OPT_OFA_* are absent.
        s_minimal_nv = copy.deepcopy(post_green)
        for rname in list(fc.NVLINK_REGS) + list(fc.EXTENDED_REGS["sys_pipe"]) + list(fc.EXTENDED_REGS["nvjpg_ofa"]):
            s_minimal_nv["regs"].pop(rname, None)
            if rname in s_minimal_nv["row_read_watch"]:
                s_minimal_nv["row_read_watch"].remove(rname)
        sw_min_p, _, _, _ = self._make_sweep("par-sweep-min.json", snap=s_minimal_nv, nvdec_mask=0, nvjpg_ofa=0)
        nv_min_plan = self._export_plan(s_minimal_nv, nv_grp, media_keep_off={"nvdec": 0}, media_sweep=sw_min_p)
        self.assertEqual(fc.check_plan(fc.load_snapshot(s_minimal_nv), fc.load_plan(nv_min_plan),
                                       allowed_groups={"nvdec"})["errors"], [])

        # Symmetric parity: sys_pipe-only ignores bad OPT_NVDEC_*/OPT_NVJPG_*/OPT_OFA_*;
        # nvjpg_ofa-only ignores bad OPT_SYS_PIPE_*/OPT_NVDEC_*.
        s_bad_for_sp = copy.deepcopy(post_green)
        s_bad_for_sp["regs"].update({
            "OPT_NVDEC_DISABLE": "0x0000003f", "OPT_NVDEC_STATUS": "0x00000000",
            "OPT_NVJPG_DISABLE": "0x00000002", "OPT_OFA_STATUS": "0xbadf5040",
        })
        sp_plan = self._export_plan(s_bad_for_sp, sp_grp)
        self.assertEqual(fc.check_plan(fc.load_snapshot(s_bad_for_sp), fc.load_plan(sp_plan),
                                       allowed_groups={"sys_pipe"})["errors"], [])

        s_bad_for_jo = copy.deepcopy(post_green)
        s_bad_for_jo["regs"].update({
            "OPT_SYS_PIPE_DISABLE": "0x000001fe", "OPT_SYS_PIPE_STATUS": "0x000001ff",
            "OPT_SYS_PIPE_DEFECTIVE": "0x00000001", "OPT_NVDEC_DISABLE": "0x0000003f",
        })
        sw_jo_p, _, _, _ = self._make_sweep("par-sweep-jo.json", snap=s_bad_for_jo, nvdec_mask=0, nvjpg_ofa=0)
        jo_plan = self._export_plan(s_bad_for_jo, jo_grp, media_keep_off={"nvjpg_ofa": 0}, media_sweep=sw_jo_p)
        self.assertEqual(fc.check_plan(fc.load_snapshot(s_bad_for_jo), fc.load_plan(jo_plan),
                                       allowed_groups={"nvjpg_ofa"})["errors"], [])

        # 2. NVLink bits 368 (0x6), 369 (0x5), and 370 (0x3) all checked on BOTH
        #    block-23 writers (sys_pipe-only AND nvjpg_ofa-only) in BOTH ffcheck and Node fuseplan_export.js.
        sp_ref_l = fc.load_plan(self._export_plan(post_green, sp_grp))
        jo_ref_l = fc.load_plan(self._export_plan(post_green, jo_grp, media_keep_off={"nvjpg_ofa": 0}, media_sweep=sw_pg_p))
        for bit_label, bad_nl in (("bit368_0x6", 0x6), ("bit369_0x5", 0x5), ("bit370_0x3", 0x3)):
            s_nl = copy.deepcopy(post_green)
            s_nl["regs"]["OPT_NVLINK_DISABLE"] = "%#010x" % bad_nl
            s_nl["regs"]["OPT_NVLINK_STATUS"] = "%#010x" % bad_nl
            s_nl_l = fc.load_snapshot(s_nl)
            s_nl_b = self._snap_bytes(s_nl)
            sw_nl_p, _, _, _ = self._make_sweep("par-sweep-nl-%s.json" % bit_label, snap=s_nl, nvdec_mask=0, nvjpg_ofa=0)
            for g_name, grp, ref_l, mko, sw in (
                ("sys_pipe", sp_grp, sp_ref_l, None, None),
                ("nvjpg_ofa", jo_grp, jo_ref_l, {"nvjpg_ofa": 0}, sw_nl_p),
            ):
                with self.subTest(nvlink_bit=bit_label, group=g_name):
                    errs = fc.check_plan(s_nl_l, ref_l, allowed_groups={g_name})["errors"]
                    self.assertTrue(any("OPT_NVLINK_DISABLE" in e for e in errs), (bit_label, g_name, errs))
                    r_js = self._export_raw(s_nl_b, grp, media_keep_off=mko, media_sweep=sw)
                    self.assertNotEqual(r_js.returncode, 0, (bit_label, g_name))
                    self.assertIn("OPT_NVLINK_DISABLE", r_js.stdout.decode("utf-8", "replace"))

    def test_sys_pipe_dead_gpc_target_and_defective_subset(self):
        # 1. Dead GPC 0 (OPT_GPC_DEFECTIVE=0x01, OPT_SYS_PIPE_DEFECTIVE=0x80):
        # SYS_PIPE target MUST be 0x80 (OPT_SYS_PIPE_DEFECTIVE directly), NEVER ORed with GPC_DISABLE (0x81 halts GFW).
        dead_pre = self._make_geom_snap(
            "dead_gpc0_ext", gpc_dis=0x13, gpc_def=0x01,
            tpc_dis=[0xFF, 0xFF, 0x01, 0x01, 0xFF, 0x01, 0x01, 0x01],
            tpc_def=[0xFF, 0, 0, 0, 0, 0x01, 0, 0],
            pes_dis=0x00703F, pes_def=0x000007, fbp_dis=0x852, fbp_def=0x840, with_ext=True,
        )
        dead_pre["regs"]["OPT_SYS_PIPE_DEFECTIVE"] = "0x00000080"
        # Case A: 1-shot combined compute+memory+pcie+sys_pipe on pre-Green dead-GPC snapshot succeeds
        # and still targets OPT_SYS_PIPE_DEFECTIVE=0x80 (NEVER ORed with dead GPC 0).
        comb_dead = self._export_plan(dead_pre,
                                      {"compute": True, "memory": True, "pcie": True, "sys_pipe": True})
        self.assertEqual(comb_dead["targets"]["sys_pipe_disable"], "0x80")
        self.assertEqual(fc.check_plan(fc.load_snapshot(dead_pre), fc.load_plan(comb_dead),
                                       allowed_groups={"sys_pipe"})["errors"], [])

        # Case B: Post-Green sys_pipe-only on dead-GPC0 snapshot (OPT_GPC_DISABLE=0x01, OPT_SYS_PIPE_DEFECTIVE=0x80).
        dead_post, _ = self._make_post_green(dead_pre)
        self.assertEqual(dead_post["regs"]["GPC_DISABLE"], "0x00000001")
        plan_sp = self._export_plan(dead_post, {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})
        self.assertEqual(plan_sp["targets"]["sys_pipe_disable"], "0x80")
        self.assertEqual(int(plan_sp["burn"][0]["new"], 16), 0x080F)
        plan_sp_l = fc.load_plan(plan_sp)
        self.assertEqual(fc.check_plan(fc.load_snapshot(dead_post), plan_sp_l, allowed_groups={"sys_pipe"})["errors"], [])
        self.assertTrue(vb.fuseplan_crosscheck(self._snap_bytes(dead_post), plan_sp_l, lambda *_: None))

        # Tampered plan targeting sys_pipe_disable=0x81 MUST be refused (target mismatch).
        bad_sp81 = copy.deepcopy(plan_sp)
        bad_sp81["targets"]["sys_pipe_disable"] = "0x81"
        b23_bad = [r for r in bad_sp81["burn"] if (r["chain"], r["block"]) == (1, 23)][0]
        b23_bad["new"] = "0x081f"
        b23_bad["record"] = "%#010x" % fc.encode(1, 23, 0x081F)
        errs_bad = fc.check_plan(fc.load_snapshot(dead_post), fc.load_plan(bad_sp81), allowed_groups={"sys_pipe"})["errors"]
        self.assertTrue(any("SYS_PIPE target" in e or "primary SYS_PIPE 0" in e for e in errs_bad), errs_bad)

        # Forged record setting sys_pipe_disable=0x81 with target 0x80 MUST hit the primary SYS_PIPE 0 bit-0 guard.
        forged_sp81 = copy.deepcopy(plan_sp)
        b23_f = [r for r in forged_sp81["burn"] if (r["chain"], r["block"]) == (1, 23)][0]
        b23_f["new"] = "0x081f"
        b23_f["record"] = "%#010x" % fc.encode(1, 23, 0x081F)
        errs_forged = fc.check_plan(fc.load_snapshot(dead_post), fc.load_plan(forged_sp81), allowed_groups={"sys_pipe"})["errors"]
        self.assertTrue(any("primary SYS_PIPE 0" in e for e in errs_forged), errs_forged)

        dead_sp_snap_p = self._write_json("dead-post-snap.json", dead_post)
        dead_sp_plan_p = self._write_json("dead-post-plan.json", plan_sp)
        dead_after_ok = self._after_ext(dead_post, plan_sp_l)
        vlog_ok = []
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=dead_sp_plan_p, snapshot=dead_sp_snap_p, after=dead_after_ok, allow_group=["sys_pipe"]),
            log=vlog_ok.append), vb.RC_OK, vlog_ok)
        self.assertTrue(any(x.startswith("COMPLETE:") and "SYS_PIPE 0x80 (7 pipes)" in x for x in vlog_ok), vlog_ok)
        dead_after_bad = self._after_ext(dead_post, plan_sp_l,
                                         reg_overrides={"OPT_SYS_PIPE_DISABLE": "0x00000081",
                                                        "OPT_SYS_PIPE_STATUS": "0x00000081"})
        self.assertEqual(vb.cmd_verify(
            self._ns(plan=dead_sp_plan_p, snapshot=dead_sp_snap_p, after=dead_after_bad, allow_group=["sys_pipe"]),
            log=lambda *_: None), vb.RC_FAULT)

        # 2. OPT_SYS_PIPE_DEFECTIVE=0x01 with OPT_SYS_PIPE_DISABLE=0xFE refused by BOTH Python and Node.
        post_green, _ = self._make_post_green()
        valid_sp = self._export_plan(post_green, {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})
        bad_subset = copy.deepcopy(post_green)
        bad_subset["regs"]["OPT_SYS_PIPE_DEFECTIVE"] = "0x00000001"
        bad_subset["regs"]["OPT_SYS_PIPE_DISABLE"] = "0x000000fe"
        bad_subset["regs"]["OPT_SYS_PIPE_STATUS"] = "0x000000fe"
        py_errs = fc.check_plan(fc.load_snapshot(bad_subset), fc.load_plan(valid_sp),
                                allowed_groups={"sys_pipe"})["errors"]
        self.assertTrue(any("marks pipes defective" in e for e in py_errs), py_errs)
        r_js = self._export_raw(self._snap_bytes(bad_subset),
                                {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})
        self.assertNotEqual(r_js.returncode, 0)
        self.assertIn("marks pipes defective", r_js.stdout.decode("utf-8", "replace"))

    def test_verify_rejects_overwide_extended_and_nvlink_regs(self):
        """cmd_verify must reject over-wide words for EVERY extended + NVLink register on COMPLETE and PARTIAL paths."""
        ext_groups = {"compute": False, "memory": False, "pcie": False,
                      "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True}
        ext_allow = ["sys_pipe", "nvdec", "nvjpg_ofa"]
        snap_obj, _ = self._make_post_green(self._ext_snap(blk9_data=0x0004, blk23_data=0x0FEF))
        sw_p, _, _, _ = self._make_sweep("wide-sweep.json", snap=snap_obj, nvdec_mask=0, nvjpg_ofa=0)
        plan_obj = self._export_plan(snap_obj, ext_groups, media_keep_off=self.MKO_ZERO, media_sweep=sw_p)
        plan_l = fc.load_plan(plan_obj)
        snap_p = self._write_json("wide-snap.json", snap_obj)
        plan_p = self._write_json("wide-plan.json", plan_obj)

        # For each of the 12 registers, test BOTH 0xbadf5040 AND a high-bit overflow whose low bits equal the valid value.
        overwide_bit = {
            "OPT_SYS_PIPE_DISABLE": 0x100,
            "OPT_SYS_PIPE_DEFECTIVE": 0x100,
            "OPT_SYS_PIPE_STATUS": 0x100,
            "OPT_NVDEC_DISABLE": 0x20,
            "OPT_NVDEC_STATUS": 0x20,
            "OPT_NVJPG_DISABLE": 0x2,
            "OPT_NVJPG_STATUS": 0x2,
            "OPT_OFA_DISABLE": 0x2,
            "OPT_OFA_STATUS": 0x2,
            "OPT_NVLINK_DISABLE": 0x8,
            "OPT_NVLINK_DEFECTIVE": 0x8,
            "OPT_NVLINK_STATUS": 0x8,
        }
        self.assertEqual(set(overwide_bit), set(self.ALL_12_EXT_REGS))
        for path_kind, n in (("complete", None), ("partial_n1", 1), ("partial_n2", 2)):
            base_after = load(self._after_ext(snap_obj, plan_l, n=n))
            for rname in self.ALL_12_EXT_REGS:
                cur_val = int(base_after["regs"][rname], 16)
                for bad_val in (0xBADF5040, cur_val | overwide_bit[rname]):
                    with self.subTest(path=path_kind, reg=rname, val=hex(bad_val)):
                        ap = self._after_ext(snap_obj, plan_l, n=n, reg_overrides={rname: "%#010x" % bad_val})
                        a_v = self._ns(plan=plan_p, snapshot=snap_p, after=ap, allow_group=ext_allow,
                                       media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_p)
                        self.assertEqual(vb.cmd_verify(a_v, log=lambda *_: None), vb.RC_FAULT)

    def test_second_pass_extension_after_green_burn(self):
        """Extension plan (sys_pipe + nvdec + nvjpg_ofa) built strictly as Pass 2 from a post-Green-burn cold snapshot."""
        post_green, core_plan = self._make_post_green()
        ext_allow = ["nvdec", "nvjpg_ofa", "sys_pipe"]
        next_row = max(r["row"] for r in core_plan["burn"]) + 1
        snap_raw = self._snap_bytes(post_green)
        sw_p, _, _, _ = self._make_sweep("pass2-sweep.json", snap=post_green, nvdec_mask=0, nvjpg_ofa=0)

        # Combined core+ext on post-Green is now allowed (core groups are already at target so only ext rows emit).
        comb_pg = self._export_plan(
            post_green,
            {"compute": True, "memory": True, "pcie": True, "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True},
            media_keep_off=self.MKO_ZERO, media_sweep=sw_p,
        )
        self.assertEqual(fc.check_plan(fc.load_snapshot(post_green), fc.load_plan(comb_pg),
                                       allowed_groups=set(ext_allow))["errors"], [])
        self.assertEqual([(r["chain"], r["block"]) for r in comb_pg["burn"]], [(1, 8), (1, 9), (1, 23)])

        ext_plan_obj = self._export_plan(
            post_green,
            {"compute": False, "memory": False, "pcie": False, "sys_pipe": True, "nvdec": True, "nvjpg_ofa": True},
            media_keep_off=self.MKO_ZERO, media_sweep=sw_p,
        )
        self.assertEqual(ext_plan_obj["allow_extended_groups"], ext_allow)
        self.assertEqual(ext_plan_obj["media_keep_off"], self.MKO_ZERO)
        recs = ext_plan_obj["burn"]
        self.assertEqual([r["row"] for r in recs], [next_row, next_row + 1, next_row + 2])
        self.assertEqual([(r["chain"], r["block"]) for r in recs], [(1, 8), (1, 9), (1, 23)])
        # Block 8 preserves post-Green fbpa/gpc bits and clears only nvdec (bits 11..15).
        self.assertEqual(int(recs[0]["old"], 16) & 0x07FF, int(recs[0]["new"], 16) & 0x07FF)
        self.assertEqual((int(recs[0]["new"], 16) >> 11) & 0x1F, 0)
        # Block 23 preserves NVLink bits 0..2 (0x7) and clears bit 3 + sys_pipe.
        self.assertEqual(int(recs[2]["new"], 16) & 0x0007, 0x7)
        self.assertEqual(int(recs[2]["new"], 16), 0x0007)

        snap_loaded = fc.load_snapshot(post_green)
        plan_loaded = fc.load_plan(ext_plan_obj)
        res = fc.check_plan(snap_loaded, plan_loaded, allowed_groups=set(ext_allow))
        self.assertEqual(res["errors"], [], res["errors"])
        self.assertTrue(vb.fuseplan_crosscheck(snap_raw, plan_loaded, lambda _m: None, media_sweep_path=sw_p))

        # End-to-end cmd_check and cmd_verify on the 3-row Pass 2 extension plan.
        after_ext = self._apply_records_to_snap(post_green, ext_plan_obj["burn"], ext_update=True)
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "post-green.json")
            pp = os.path.join(td, "ext-plan.json")
            ap = os.path.join(td, "post-ext.json")
            for path, obj in ((sp, post_green), (pp, ext_plan_obj), (ap, after_ext)):
                with open(path, "wb") as f:
                    f.write(self._snap_bytes(obj))
            self.assertEqual(vb.cmd_check(
                self._ns(plan=pp, snapshot=sp, allow_group=ext_allow,
                         media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_p),
                log=lambda _m: None), vb.RC_OK)
            vlog = []
            self.assertEqual(vb.cmd_verify(
                self._ns(plan=pp, snapshot=sp, after=ap, allow_group=ext_allow,
                         media_keep_off_nvdec=0, media_keep_off_nvjpg_ofa=0, media_sweep=sw_p),
                log=vlog.append), vb.RC_MEDIA_UNVERIFIED, vlog)
            self.assertTrue(any("REGISTERS AT TARGET; ENGINES NOT VERIFIED" in x for x in vlog), vlog)
            self.assertFalse(any("COMPLETE:" in x for x in vlog), vlog)


    def test_col_row_remap_ecc_guards_in_ffcheck(self):
        rows_00 = {6: 0x86500003, 7: 0x86500003, 48: 0x000FDFD6, 49: 0xA62FDFD6}
        rows_11 = {6: 0xB6500003, 7: 0xB6500003, 48: 0x000FDFD6, 49: 0xA62FDFD6}
        rows_10 = {6: 0x96500003, 7: 0x96500003, 48: 0x000FDFD6, 49: 0xA62FDFD6}
        rows_done = {6: 0xB6500003, 7: 0xB6500003, 48: 0x000FDFF6, 49: 0xA62FDFF6}

        # (1,1) ECC kill bit set -> col_row_remap refused
        errs_11, writes_11 = fc.compute_expected_column_writes(rows_11, ["col_row_remap"])
        self.assertTrue(any("col_row_remap refused" in e and "bit 29" in e and "0x57" in e for e in errs_11), errs_11)
        self.assertEqual(writes_11, [])

        # (0,0) OPT_ECC_EN unset and col_ecc omitted -> col_row_remap refused
        errs_00, writes_00 = fc.compute_expected_column_writes(rows_00, ["col_row_remap"])
        self.assertTrue(any("col_row_remap refused" in e and "OPT_ECC_EN" in e for e in errs_00), errs_00)
        self.assertEqual(writes_00, [])

        # (0,0) paired with col_ecc -> allowed, col_ecc ordered first
        errs_pair, writes_pair = fc.compute_expected_column_writes(rows_00, ["col_ecc", "col_row_remap"])
        self.assertEqual(errs_pair, [])
        self.assertEqual([w["group"] for w in writes_pair], ["col_ecc", "col_ecc", "col_row_remap", "col_row_remap"])

        # (1,0) OPT_ECC_EN already 1/1 -> col_row_remap alone allowed
        errs_10, writes_10 = fc.compute_expected_column_writes(rows_10, ["col_row_remap"])
        self.assertEqual(errs_10, [])
        self.assertEqual([(w["row"], w["bit"]) for w in writes_10], [(48, 5), (49, 5)])

        # r48/49 bit 5 already 1/1 -> no-op allowed
        errs_done, writes_done = fc.compute_expected_column_writes(rows_done, ["col_row_remap"])
        self.assertEqual(errs_done, [])
        self.assertEqual(writes_done, [])

    def test_red_yes_forbidden_and_nostep_allowed_and_oneshot_green_yellow_red(self):
        """1-shot Green+Yellow+Red plan verifies cleanly; vfi_burn still forbids --yes on Red while allowing --no-step."""
        pre = self._make_geom_snap("oneshot_pre", with_ext=True)
        pre["rows"][6] = "0x86500003"
        pre["rows"][7] = "0x86500003"
        pre["rows"][48] = "0x000fdfd6"
        pre["rows"][49] = "0xa62fdfd6"
        snap_p = self._write_json("oneshot-red-snap.json", pre)
        snap_sha = fc.sha256_file(snap_p)

        red_groups = ["nvlink", "col_fp64", "col_ecc", "col_row_remap"]
        grp = {
            "compute": True, "memory": True, "pcie": True,
            "sys_pipe": True,
            "nvlink": True, "col_fp64": True, "col_ecc": True, "col_row_remap": True,
        }
        import sys as _sys
        _cimp_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "cimp")
        if _cimp_dir not in _sys.path:
            _sys.path.insert(0, _cimp_dir)
        import cimp_plan as cp
        st, pbytes, det = cp.run_fuseplan_export(
            self._snap_bytes(pre), grp, allow_red_groups=red_groups,
        )
        self.assertEqual(st, "ok", det)
        plan_obj = json.loads(pbytes.decode("utf-8"))
        plan_p = self._write_json("oneshot-red-plan.json", plan_obj)
        plan_sha = fc.sha256_file(plan_p)

        plan_l = fc.load_plan(plan_obj)
        snap_l = fc.load_snapshot(pre)
        res = fc.check_plan(snap_l, plan_l, allowed_groups={"sys_pipe"} | set(red_groups))
        self.assertEqual(res["errors"], [], res)
        col_grps = [w["group"] for w in plan_l["column_writes"]]
        self.assertEqual(col_grps, ["col_fp64", "col_fp64", "col_ecc", "col_ecc", "col_row_remap", "col_row_remap"])

        # Also test a Red-only plan on post-Green so --yes refusal on Red (without ext groups) is directly exercised!
        post_green, _ = self._make_post_green()
        post_green["rows"][6] = "0x86500003"
        post_green["rows"][7] = "0x86500003"
        post_green["rows"][48] = "0x000fdfd6"
        post_green["rows"][49] = "0xa62fdfd6"
        pg_snap_p = self._write_json("oneshot-pg-red-snap.json", post_green)
        pg_snap_sha = fc.sha256_file(pg_snap_p)
        st_ro, pbytes_ro, det_ro = cp.run_fuseplan_export(
            self._snap_bytes(post_green),
            {"compute": False, "memory": False, "pcie": False, "nvlink": True, "col_fp64": True},
            allow_red_groups=["nvlink", "col_fp64"],
        )
        self.assertEqual(st_ro, "ok", det_ro)
        ro_plan_p = self._write_json("oneshot-ro-plan.json", json.loads(pbytes_ro.decode("utf-8")))
        ro_plan_sha = fc.sha256_file(ro_plan_p)

        class _DummyM:
            def close(self): pass
            def release(self): pass

        locks, opened, root_calls, seen_sessions = [], [], [], []
        orig = (vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.session, vb.fuseplan_crosscheck)
        try:
            vb.is_root = lambda: root_calls.append(1) or True
            vb.take_lock = lambda path=None: locks.append(1) or os.open(os.path.join(self.d, "red.lock"), os.O_RDWR | os.O_CREAT, 0o600)
            vb.host_checks = lambda bdf: None
            vb.open_card = lambda bdf, read_only=False: opened.append((bdf, read_only)) or (_DummyM(), _DummyM())
            vb.session = lambda bar, *a, **k: seen_sessions.append((bar.no_program, k.get("confirm") is not None, k.get("step_confirm") is not None)) or vb.RC_OK
            vb.fuseplan_crosscheck = lambda *a, **k: True

            # 1. --yes MUST be refused on Red-only plan before root/lock/open
            a_ro_yes = self._ns(
                cmd="burn", bdf="0000:00:00.0", plan=ro_plan_p, snapshot=pg_snap_p,
                plan_sha256=ro_plan_sha, snapshot_sha256=pg_snap_sha,
                outdir=os.path.join(self.d, "j-ro-yes"),
                yes=True, step=True, test_row_only=False, complete_partial=False,
                allow_group=["nvlink", "col_fp64"],
            )
            log_y = []
            self.assertEqual(vb.cmd_card(a_ro_yes, log=log_y.append), vb.RC_REFUSED)
            self.assertTrue(any("--yes is forbidden for Red groups" in x for x in log_y), log_y)
            self.assertEqual((root_calls, locks, opened), ([], [], []))

            # 1b. Omitting both --step and --no-step (step=None) MUST be refused on Red plan before root/lock/open
            a_ro_none = self._ns(
                cmd="burn", bdf="0000:00:00.0", plan=ro_plan_p, snapshot=pg_snap_p,
                plan_sha256=ro_plan_sha, snapshot_sha256=pg_snap_sha,
                outdir=os.path.join(self.d, "j-ro-none"),
                yes=False, step=None, test_row_only=False, complete_partial=False,
                allow_group=["nvlink", "col_fp64"],
            )
            log_rn = []
            self.assertEqual(vb.cmd_card(a_ro_none, log=log_rn.append), vb.RC_REFUSED)
            self.assertTrue(any("require explicit --step" in x for x in log_rn), log_rn)
            self.assertEqual((root_calls, locks, opened), ([], [], []))

            # 2. --no-step IS allowed on 1-shot Green+Yellow+Red plan (confirm=True, step_confirm=False, never --yes)
            a_comb_ns = self._ns(
                cmd="burn", bdf="0000:00:00.0", plan=plan_p, snapshot=snap_p,
                plan_sha256=plan_sha, snapshot_sha256=snap_sha,
                outdir=os.path.join(self.d, "j-red-ns"),
                yes=False, step=False, test_row_only=False, complete_partial=False,
                allow_group=["sys_pipe"] + red_groups,
            )
            log_ns = []
            self.assertEqual(vb.cmd_card(a_comb_ns, log=log_ns.append), vb.RC_OK, log_ns)
            self.assertTrue(any("--no-step (BurnAll)" in x for x in log_ns), log_ns)
            self.assertEqual(seen_sessions[-1], (False, True, False))
        finally:
            vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.session, vb.fuseplan_crosscheck = orig

        # 3. Real FakeCard session burn order: Green/Yellow FF MUST burn BEFORE column writes!
        otp_pre = {r: snap_l["rows"][r] for r in range(512)}
        card_ord = FakeCard(otp_pre)
        j_ord_path = os.path.join(self.d, "oneshot-order.jsonl")
        j_ord = vb.Journal(j_ord_path)
        rc_ord = vb.session(fm.Bar0(card_ord), plan_l, snap_l, res, "burn",
                            log=lambda *_: None, sleep=lambda *_: None, clock=Clock(), journal=j_ord)
        self.assertEqual(rc_ord, vb.RC_OK)
        j_evs = [json.loads(ln) for ln in open(j_ord_path, encoding="utf-8").read().splitlines() if ln.strip()]
        prog_seq = [e["event"] for e in j_evs if e["event"] in ("program", "program-column")]
        first_col = prog_seq.index("program-column")
        last_col = len(prog_seq) - 1 - prog_seq[::-1].index("program-column")
        # All Green/Yellow FF rows precede column writes; all 6 column writes run contiguously
        self.assertGreater(first_col, 0, prog_seq)
        self.assertEqual(prog_seq[first_col:last_col + 1], ["program-column"] * 6)
        self.assertEqual(prog_seq[:first_col], ["program"] * first_col)

        # 4. --test-row-only on 1-shot plan burns ONLY Green FF row 1 (ZERO column writes!)
        card_tr = FakeCard(dict(otp_pre))
        j_tr_path = os.path.join(self.d, "oneshot-tr.jsonl")
        j_tr = vb.Journal(j_tr_path)
        rc_tr = vb.session(fm.Bar0(card_tr), plan_l, snap_l, res, "burn", test_row_only=True,
                           log=lambda *_: None, sleep=lambda *_: None, clock=Clock(), journal=j_tr)
        self.assertEqual(rc_tr, vb.RC_OK)
        tr_evs = [json.loads(ln) for ln in open(j_tr_path, encoding="utf-8").read().splitlines() if ln.strip()]
        tr_progs = [e for e in tr_evs if e["event"] in ("program", "program-column")]
        self.assertEqual(len(tr_progs), 1, tr_progs)
        self.assertEqual(tr_progs[0]["event"], "program")
        self.assertEqual(tr_progs[0]["row"], plan_l["records"][0]["row"])
        self.assertEqual(card_tr.otp[6], otp_pre[6])  # column row 6 untouched!

        # 5. --test-row-only on a column-write-only plan MUST refuse (never burn half a column pair!)
        st_co, pbytes_co, det_co = cp.run_fuseplan_export(
            self._snap_bytes(post_green),
            {"compute": False, "memory": False, "pcie": False, "col_fp64": True},
            allow_red_groups=["col_fp64"],
        )
        self.assertEqual(st_co, "ok", det_co)
        co_plan_l = fc.load_plan(json.loads(pbytes_co.decode("utf-8")))
        pg_l = fc.load_snapshot(post_green)
        co_res = fc.check_plan(pg_l, co_plan_l, allowed_groups={"col_fp64"})
        self.assertEqual(co_res["errors"], [], co_res)
        card_co = FakeCard({r: pg_l["rows"][r] for r in range(512)})
        co_log = []
        rc_co = vb.session(fm.Bar0(card_co), co_plan_l, pg_l, co_res, "burn", test_row_only=True,
                           log=co_log.append, sleep=lambda *_: None, clock=Clock())
        self.assertEqual(rc_co, vb.RC_REFUSED, co_log)
        self.assertTrue(any("column-write-only" in x for x in co_log), co_log)


_ORIG_VB_OPEN = getattr(vb, "open", None)


def _offline_vb_open(file, *args, **kwargs):
    if isinstance(file, (str, bytes, os.PathLike)):
        p_s = os.fsdecode(file)
        if p_s.startswith("/sys/bus/pci/devices/") and p_s.endswith("/device"):
            raise FileNotFoundError(p_s)
    return open(file, *args, **kwargs)


def setUpModule():
    vb.open = _offline_vb_open


def tearDownModule():
    if _ORIG_VB_OPEN is None:
        if hasattr(vb, "open"):
            delattr(vb, "open")
    else:
        vb.open = _ORIG_VB_OPEN


if __name__ == "__main__":
    unittest.main()
