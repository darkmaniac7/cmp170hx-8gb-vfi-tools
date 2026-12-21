"""Offline regression tests for the OPT_SYS_PIPE_DISABLE GPC 0 silicon fix.

Covers:
- GPC_DEFECTIVE=0x01, OPT_SYS_PIPE_DEFECTIVE=0x80 die plans target 0x80 (NEVER 0x81)
  in BOTH Node fuseplan (core.js / fuseplan.html) and Python ffcheck / cimp_plan / vfi_burn.
- Any plan targeting or replaying sys_pipe_disable=0x81 (disabling primary SYS_PIPE 0 bit 0
  when bit 0 is not defective) is refused by BOTH Python ffcheck and Node core.js.
- Single-row recovery plan (0x81 -> 0x80 on chain 1 block 23) succeeds end-to-end across
  Node fuseplan, Python ffcheck, vfi_burn check, and vfi_burn verify.
- Frozen core SHA-256 pin table matches all 18 files cleanly.
"""
from __future__ import annotations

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
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(REPO, "tools")
BURN_DIR = os.path.join(TOOLS, "burn")
CIMP_DIR = os.path.join(TOOLS, "cimp")
FUSEPLAN_HTML = os.path.join(TOOLS, "fuseplan", "fuseplan.html")
EXPORT_JS = os.path.join(BURN_DIR, "fuseplan_export.js")
SYNTH_SNAP = os.path.join(REPO, "tests", "burn_fixtures", "synth-snap.json")

for _p in (TOOLS, BURN_DIR, CIMP_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cimp_burn as cb  # noqa: E402
import cimp_plan as cp  # noqa: E402
import ffcheck as fc  # noqa: E402
import vfi_burn as vb  # noqa: E402


def _make_gpc0_defective_post_green_snap(*, sys_dis: int = 0xFE, sys_def: int = 0x80) -> dict:
    """Build a realistic post-Green vfi_snap.py --rows --ext snapshot with GPC 0 defective and OPT_SYS_PIPE_DEFECTIVE=0x80."""
    with open(SYNTH_SNAP, "r", encoding="utf-8") as fh:
        snap = json.load(fh)

    rows = [int(x, 16) for x in snap["rows"]]
    base, bit5 = fc.replay(rows)
    assert bit5 is None

    last_used = max(r for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1) if rows[r] != 0)
    next_r = last_used + 1

    def put_block(chain: int, block: int, val: int) -> None:
        nonlocal next_r
        rows[next_r] = fc.encode(chain, block, val)
        next_r += 1

    b5_old = base.get((1, 5), 0)
    put_block(1, 5, (b5_old & 0x7) | ((0xC03000 & 0x1FFF) << 3))
    put_block(1, 6, ((0xC03000 >> 13) & 0x7FF) | ((0xC03000 & 0x1F) << 11))
    put_block(1, 7, (0xC03000 >> 5) & 0xFFFF)
    b8_val = ((0xC03000 >> 21) & 0x7) | (0x01 << 3) | (0x1F << 11)
    put_block(1, 8, b8_val)
    put_block(1, 9, 0x0004)

    rep_mid, _ = fc.replay(rows)
    tgt_fields = {
        "tpc_gpc0_disable": 0xFF,
        "tpc_gpc1_disable": 0x00,
        "tpc_gpc2_disable": 0x00,
        "tpc_gpc3_disable": 0x00,
        "tpc_gpc4_disable": 0x00,
        "tpc_gpc5_disable": 0x00,
        "tpc_gpc6_disable": 0x00,
        "tpc_gpc7_disable": 0x00,
        "pes_disable": 0x000007,
        "fbp_disable": 0x840,
        "rop_l2_disable": 0xC03000,
    }
    work_blocks = dict(rep_mid)
    touched = set()
    for key, val in tgt_fields.items():
        f = fc.BY_KEY[key]
        for bit_i in range(f.width):
            cbit = f.bit + bit_i
            blk = cbit // 16
            boff = cbit % 16
            cur = work_blocks.get((f.chain, blk), 0)
            if (val >> bit_i) & 1:
                cur |= (1 << boff)
            else:
                cur &= ~(1 << boff)
            work_blocks[(f.chain, blk)] = cur
            touched.add((f.chain, blk))
    for key in ("disable_gen3_speed_bit9", "pcie_magic_gen4_dis", "pcie_boot_gen23_dis", "pcie_boot_gen3_dis"):
        f = fc.BY_KEY[key]
        blk = f.bit // 16
        boff = f.bit % 16
        cur = work_blocks.get((f.chain, blk), 0)
        cur &= ~(1 << boff)
        work_blocks[(f.chain, blk)] = cur
        touched.add((f.chain, blk))
    for (ch, blk) in sorted(touched):
        if work_blocks[(ch, blk)] != rep_mid.get((ch, blk), 0):
            put_block(ch, blk, work_blocks[(ch, blk)])

    b23_val = 0x000F | ((sys_dis & 0xFF) << 4)
    put_block(1, 23, b23_val)

    rep_fin, bit5_fin = fc.replay(rows)
    assert bit5_fin is None
    dec = fc.decode_fields(rep_fin, fc.FIELDS)

    snap["rows"] = ["0x%08x" % w for w in rows]
    snap["rows_nonzero"] = sum(1 for w in rows if w != 0)
    snap["ext_regs_captured"] = True
    snap["regs"]["GPC_DISABLE"] = "0x%08x" % dec["gpc_disable"]
    snap["regs"]["GPC_DEFECTIVE"] = "0x00000001"
    snap["regs"]["GPC_STATUS"] = "0x%08x" % dec["gpc_disable"]
    snap["regs"]["PES_DISABLE"] = "0x%08x" % dec["pes_disable"]
    snap["regs"]["PES_DEFECTIVE"] = "0x00000007"
    snap["regs"]["FBP_DISABLE"] = "0x%08x" % dec["fbp_disable"]
    snap["regs"]["FBP_DEFECTIVE"] = "0x00000840"
    snap["regs"]["FBP_STATUS"] = "0x%08x" % dec["fbp_disable"]
    snap["regs"]["FBP_R_820368"] = "0x%08x" % dec["fbpa_disable"]
    snap["regs"]["FBPA_DEFECTIVE"] = "0x00c03000"
    snap["regs"]["FBIO_DISABLE"] = "0x%08x" % dec["fbio_disable"]
    snap["regs"]["FBIO_DEFECTIVE"] = "0x00c03000"
    snap["regs"]["ROP_L2_DISABLE"] = "0x%08x" % dec["rop_l2_disable"]
    snap["regs"]["ROP_L2_DEFECTIVE"] = "0x00c03000"
    snap["regs"]["OPT_DISABLE_GEN3_SPEED"] = "0x00000000"
    snap["regs"]["OPT_PCIE_BOOT_GEN23_DIS"] = "0x00000000"
    snap["regs"]["OPT_PCIE_BOOT_GEN3_DIS"] = "0x00000000"
    snap["regs"]["OPT_PCIE_MAGIC_BITS_D"] = "0x%08x" % fc.magic_from_blocks(rep_fin)

    snap["regs"]["OPT_SYS_PIPE_DISABLE"] = "0x%08x" % sys_dis
    snap["regs"]["OPT_SYS_PIPE_DEFECTIVE"] = "0x%08x" % sys_def
    snap["regs"]["OPT_SYS_PIPE_STATUS"] = "0x%08x" % sys_dis
    snap["regs"]["OPT_NVDEC_DISABLE"] = "0x0000001f"
    snap["regs"]["OPT_NVDEC_STATUS"] = "0x0000001f"
    snap["regs"]["OPT_NVJPG_DISABLE"] = "0x00000001"
    snap["regs"]["OPT_NVJPG_STATUS"] = "0x00000001"
    snap["regs"]["OPT_OFA_DISABLE"] = "0x00000001"
    snap["regs"]["OPT_OFA_STATUS"] = "0x00000001"
    snap["regs"]["OPT_NVLINK_DISABLE"] = "0x00000007"
    snap["regs"]["OPT_NVLINK_DEFECTIVE"] = "0x00000000"
    snap["regs"]["OPT_NVLINK_STATUS"] = "0x00000007"

    snap["per_gpc"]["tpc_disable"] = ["0xff", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0"]
    snap["per_gpc"]["tpc_defective"] = ["0xff", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0"]
    snap["per_gpc"]["tpc_status"] = ["0xff", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0", "0x0"]
    snap["sm_status_now"] = 112
    snap["sm_ceiling_nondefective"] = 112

    ext_watch = [
        "OPT_SYS_PIPE_DISABLE", "OPT_SYS_PIPE_DEFECTIVE", "OPT_SYS_PIPE_STATUS",
        "OPT_NVDEC_DISABLE", "OPT_NVDEC_STATUS",
        "OPT_NVJPG_DISABLE", "OPT_NVJPG_STATUS",
        "OPT_OFA_DISABLE", "OPT_OFA_STATUS",
        "OPT_NVLINK_DISABLE", "OPT_NVLINK_DEFECTIVE", "OPT_NVLINK_STATUS",
    ]
    rw = list(snap.get("row_read_watch") or [])
    for rname in ext_watch:
        if rname not in rw:
            rw.append(rname)
    snap["row_read_watch"] = rw
    return snap


def _export_node_plan(snap: dict, groups: dict) -> dict:
    raw = json.dumps(snap).encode("utf-8")
    proc = subprocess.run(
        ["node", EXPORT_JS, FUSEPLAN_HTML, "-", json.dumps(groups)],
        input=raw,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def _apply_plan_after_snap(snap: dict, plan_loaded: dict) -> dict:
    after = copy.deepcopy(snap)
    rows = [int(x, 16) for x in after["rows"]]
    for rec in plan_loaded["records"]:
        rows[rec["row"]] = rec["word"]
    rep, bit5 = fc.replay(rows)
    assert bit5 is None
    dec = fc.decode_fields(rep, fc.FIELDS)
    after["rows"] = ["0x%08x" % w for w in rows]
    after["rows_nonzero"] = sum(1 for w in rows if w != 0)
    after["regs"]["OPT_SYS_PIPE_DISABLE"] = "0x%08x" % dec["sys_pipe_disable"]
    after["regs"]["OPT_SYS_PIPE_STATUS"] = "0x%08x" % dec["sys_pipe_disable"]
    return after


class SysPipeGpc0RegressionTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="syspipe-gpc0-")
        self.addCleanup(shutil.rmtree, self.td, True)

    def _wjson(self, name: str, obj: dict) -> str:
        p = os.path.join(self.td, name)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=1)
        return p

    def test_gpc0_defective_targets_0x80_not_0x81_across_node_python_and_cimp_plan(self):
        snap = _make_gpc0_defective_post_green_snap(sys_dis=0xFE, sys_def=0x80)
        plan = _export_node_plan(snap, {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})

        self.assertEqual(plan["targets"]["sys_pipe_disable"], "0x80")
        self.assertEqual(len(plan["burn"]), 1)
        self.assertEqual((plan["burn"][0]["chain"], plan["burn"][0]["block"]), (1, 23))
        self.assertEqual(int(plan["burn"][0]["old"], 16), 0x0FEF)
        self.assertEqual(int(plan["burn"][0]["new"], 16), 0x080F)

        plan_l = fc.load_plan(plan)
        res = fc.check_plan(fc.load_snapshot(snap), plan_l, allowed_groups={"sys_pipe"})
        self.assertEqual(res["errors"], [], res)
        self.assertEqual(res["summary"]["sys_pipe_after"], 0x80)

        snap_p = self._wjson("snap.json", snap)
        plan_p = self._wjson("plan.json", plan)
        after_ok = self._wjson("after-ok.json", _apply_plan_after_snap(snap, plan_l))
        self.assertEqual(
            vb.cmd_check(argparse.Namespace(
                plan=plan_p, snapshot=snap_p, allow_group=["sys_pipe"],
                media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
            ), log=lambda *_: None),
            vb.RC_OK,
        )
        self.assertEqual(
            vb.cmd_verify(argparse.Namespace(
                plan=plan_p, snapshot=snap_p, after=after_ok, allow_group=["sys_pipe"],
                media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
            ), log=lambda *_: None),
            vb.RC_OK,
        )

        # Post-verify rejects 0x81
        after_bad_obj = _apply_plan_after_snap(snap, plan_l)
        after_bad_obj["regs"]["OPT_SYS_PIPE_DISABLE"] = "0x00000081"
        after_bad_obj["regs"]["OPT_SYS_PIPE_STATUS"] = "0x00000081"
        after_bad_p = self._wjson("after-bad.json", after_bad_obj)
        self.assertEqual(
            vb.cmd_verify(argparse.Namespace(
                plan=plan_p, snapshot=snap_p, after=after_bad_p, allow_group=["sys_pipe"],
                media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
            ), log=lambda *_: None),
            vb.RC_FAULT,
        )

        # cimp_plan preview agrees on target 0x80 (NOT 0x81)
        info = cp.inspect_snapshot(snap_p)
        ext_rows = {row["key"]: row for row in cp.inspect_extended_fuses(info)}
        sp_prev = ext_rows["sys_pipe"]
        self.assertIn("0x80", sp_prev["target"])
        self.assertNotIn("0x81", sp_prev["target"])

    def test_plan_targeting_0x81_refused_by_both_python_ffcheck_and_node_core_js(self):
        snap = _make_gpc0_defective_post_green_snap(sys_dis=0xFE, sys_def=0x80)
        plan = _export_node_plan(snap, {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})

        bad_tgt = copy.deepcopy(plan)
        bad_tgt["targets"]["sys_pipe_disable"] = "0x81"
        bad_tgt["burn"][0]["new"] = "0x081f"
        bad_tgt["burn"][0]["record"] = "0x%08x" % fc.encode(1, 23, 0x081F)
        errs_tgt = fc.check_plan(fc.load_snapshot(snap), fc.load_plan(bad_tgt), allowed_groups={"sys_pipe"})["errors"]
        self.assertTrue(errs_tgt, "expected ffcheck refusal on 0x81 target")

        forged_rec = copy.deepcopy(plan)
        forged_rec["burn"][0]["new"] = "0x081f"
        forged_rec["burn"][0]["record"] = "0x%08x" % fc.encode(1, 23, 0x081F)
        errs_bit0 = fc.check_plan(fc.load_snapshot(snap), fc.load_plan(forged_rec), allowed_groups={"sys_pipe"})["errors"]
        self.assertTrue(any("primary SYS_PIPE 0" in e for e in errs_bit0), errs_bit0)

        js_probe = r"""
const fs = require('fs');
const vm = require('vm');
const html = fs.readFileSync(process.argv[1], 'utf8');
const m = html.match(/<script id="fuseplan-core">([\s\S]*?)<\/script>/);
const ctx = {}; vm.createContext(ctx); vm.runInContext(m[1], ctx);
const FP = ctx.FusePlan;
const snap = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const rowNum = parseInt(process.argv[3], 10);
const rows = new Map();
snap.rows.forEach((v, r) => rows.set(r, parseInt(v, 16)));
const forged = [{ row: rowNum, chain: 1, block: 23, oldValue: 0x0fef, newValue: 0x081f, word: FP.encode(1, 23, 0x081f) }];
const simA = FP.simulatePlan(rows, forged, { sys_pipe_disable: 0x81 }, ['sys_pipe_disable'], false, 0x80);
const simB = FP.simulatePlan(rows, forged, { sys_pipe_disable: 0x80 }, ['sys_pipe_disable']);
console.log(JSON.stringify({ simA, simB }));
"""
        snap_p = self._wjson("snap-node.json", snap)
        out = subprocess.check_output(
            ["node", "-e", js_probe, FUSEPLAN_HTML, snap_p, str(plan["burn"][0]["row"])],
            text=True,
            timeout=15,
        )
        res = json.loads(out)
        self.assertFalse(res["simA"]["ok"])
        self.assertTrue(any("disables primary SYS_PIPE 0" in e for e in res["simA"]["errors"]), res["simA"])
        self.assertFalse(res["simB"]["ok"])
        self.assertTrue(any("disables primary SYS_PIPE 0" in e for e in res["simB"]["errors"]), res["simB"])

    def test_recovery_0x81_to_0x80_single_row_plan_succeeds_end_to_end(self):
        snap_halted = _make_gpc0_defective_post_green_snap(sys_dis=0x81, sys_def=0x80)
        plan = _export_node_plan(snap_halted, {"compute": False, "memory": False, "pcie": False, "sys_pipe": True})

        self.assertEqual(plan["targets"]["sys_pipe_disable"], "0x80")
        self.assertEqual(len(plan["burn"]), 1)
        rec = plan["burn"][0]
        self.assertEqual((rec["chain"], rec["block"]), (1, 23))
        self.assertEqual(int(rec["old"], 16), 0x081F)
        self.assertEqual(int(rec["new"], 16), 0x080F)

        plan_l = fc.load_plan(plan)
        res = fc.check_plan(fc.load_snapshot(snap_halted), plan_l, allowed_groups={"sys_pipe"})
        self.assertEqual(res["errors"], [], res)
        self.assertEqual(res["summary"]["sys_pipe_before"], 0x81)
        self.assertEqual(res["summary"]["sys_pipe_after"], 0x80)

        snap_p = self._wjson("snap-halted.json", snap_halted)
        plan_p = self._wjson("plan-recovery.json", plan)
        after_p = self._wjson("after-recovered.json", _apply_plan_after_snap(snap_halted, plan_l))
        self.assertEqual(
            vb.cmd_check(argparse.Namespace(
                plan=plan_p, snapshot=snap_p, allow_group=["sys_pipe"],
                media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
            ), log=lambda *_: None),
            vb.RC_OK,
        )
        self.assertEqual(
            vb.cmd_verify(argparse.Namespace(
                plan=plan_p, snapshot=snap_p, after=after_p, allow_group=["sys_pipe"],
                media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
            ), log=lambda *_: None),
            vb.RC_OK,
        )

    def test_frozen_core_pin_table_passes_18_of_18(self):
        msgs = []
        self.assertTrue(cb.verify_core_pin(REPO, log=msgs.append), msgs)
        self.assertEqual(len(cb.FROZEN_CORE_SHA256), 18)


if __name__ == "__main__":
    unittest.main()
