"""Red / Full A100 / Column-ECC / NVLink / Software A100 Automation offline test suite.

All synthetic tests run completely offline with FakeCard OTP simulation and zero PCI touches.
Optional real-artifact checks activate only when caller passes environment variables:
  CIMP_RED_TEST_SNAP, CIMP_RED_TEST_DUMPS_DIR, CIMP_RED_TEST_IFR,
  CIMP_RED_TEST_FLASHER, CIMP_RED_TEST_SPI_ROM, CIMP_RED_TEST_OC_PAYLOAD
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
import glob
import hashlib
import json
import os
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
TOOLS = os.path.join(REPO, "tools")
BURN_DIR = os.path.join(TOOLS, "burn")
CIMP_DIR = os.path.join(TOOLS, "cimp")

for _p in (HERE, TOOLS, BURN_DIR, CIMP_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ffcheck as fc  # noqa: E402
import ffmacro as fm  # noqa: E402
import vfi_burn as vb  # noqa: E402
if "ga100vfi" not in sys.modules:
    try:
        import ga100vfi  # noqa: F401
    except ImportError:
        for _name, _attrs in (("ga100vfi", ()), ("ga100vfi.bar0", ("Bar0", "restore")),
                              ("ga100vfi.classify", ("classify",)), ("ga100vfi.glitch", ("Attempt", "Card"))):
            _m = types.ModuleType(_name)
            for _a in _attrs:
                setattr(_m, _a, type(_a, (), {}) if _a[0].isupper() else (lambda *x, **k: None))
            sys.modules[_name] = _m

import vfi_common as vc  # noqa: E402
import cimp as cimp_mod  # noqa: E402
import cimp_a100 as ca  # noqa: E402
import cimp_burn as cb  # noqa: E402
import cimp_plan as cp  # noqa: E402
import cimp_ui as cui  # noqa: E402
from test_burn import FakeCard, Clock, noop  # noqa: E402

SYNTH_SNAP_PATH = os.path.join(HERE, "burn_fixtures", "synth-snap.json")
SYNTH_BDF = "0000:fe:00.0"

GOOD_IOMEM = (
    "00000000-0009ffff : System RAM\n"
    "a0000000-bfffffff : PCI Bus 0000:fe\n"
    "380000000000-383fffffffff : PCI Bus 0000:fe\n"
    "  380000000000-381fffffffff : 0000:fe:00.0\n"
)

SMALL_IOMEM = (
    "00000000-0009ffff : System RAM\n"
    "380000000000-380fffffffff : PCI Bus 0000:fe\n"
)

GOOD_LSPCI_VV = (
    "fe:00.0 3D controller: NVIDIA Corporation Device 20c2 (rev a1)\n"
    "\tCapabilities: [bb0 v1] Physical Resizable BAR\n"
    "\t\tBAR 1: current size: 64GB, supported: 64MB 128MB 256MB 512MB 1GB 2GB 4GB 8GB 16GB 32GB 64GB 128GB\n"
)

NO_REBAR_LSPCI_VV = (
    "fe:00.0 3D controller: NVIDIA Corporation Device 20c2 (rev a1)\n"
    "\tCapabilities: [60] Power Management version 3\n"
)

CLEAN_MODULES = "ext4 999424 1 - Live 0xffffffffc0100000\nvfio 57344 0 - Live 0xffffffffc0200000\n"
DIRTY_MODULES = "nvidia 56000000 0 - Live 0xffffffffc0300000\next4 999424 1 - Live 0xffffffffc0100000\n"

GOOD_NVFLASH_VERSION = (
    "NVIDIA Firmware Update Utility (Version 5.821.0)\n"
    "Sign-On Message       : GA100 PG199 SKU 230\n"
    "Version               : 92.00.A0.00.03\n"
    "Device ID             : 0x20B5\n"
    "License Placeholder   : Present\n"
    "InfoROM Version       : 1001.0230.00.03\n"
)

BAD_DID_NVFLASH_VERSION = (
    "NVIDIA Firmware Update Utility (Version 5.821.0)\n"
    "Version               : 92.00.4A.00.01\n"
    "Device ID             : 0x20C2\n"
    "License Placeholder   : Present\n"
)

UNSIGNED_NVFLASH_VERSION = (
    "NVIDIA Firmware Update Utility (Version 5.821.0)\n"
    "Version               : 92.00.A0.00.03\n"
    "Device ID             : 0x20B5\n"
    "License Placeholder   : Not Present\n"
)

OC_UNSUPPORTED_VERSION = (
    "NVIDIA Firmware Update Utility (Version 5.821.0)\n"
    "ERROR: Cannot recognize the image or unsupported bin file format.\n"
)


def _ff_word(chain: int, block: int, data16: int) -> int:
    return ((data16 & 0xFFFF) << 16) | ((block & 0x3FF) << 6) | (chain & 0x1F)


def _make_fake_elf64(path: Path) -> Path:
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2          # ELFCLASS64
    hdr[5] = 1          # ELFDATA2LSB
    hdr[6] = 1          # EV_CURRENT
    struct.pack_into("<H", hdr, 16, 2)   # ET_EXEC
    struct.pack_into("<H", hdr, 18, 62)  # EM_X86_64
    path.write_bytes(bytes(hdr))
    os.chmod(path, 0o755)
    return path


def _make_fake_pe_exe(path: Path) -> Path:
    data = b"MZ" + b"\x90" * 62 + b"PE\x00\x00" + b"\x00" * 64
    path.write_bytes(data)
    os.chmod(path, 0o755)
    return path


def _make_synthetic_rom_bytes(size: int = 0x100000) -> bytes:
    buf = bytearray(b"\xff" * size)
    buf[0:4] = b"NVGI"
    buf[0x5E00:0x5E02] = b"\x55\xaa"
    buf[0x5E02] = 0x80
    return bytes(buf)


def _make_synthetic_ifr(include_een: bool = False, include_ecc: bool = False) -> bytes:
    """Build a valid native NVFlash ROM v1.2 InfoROM image with BRD, OBD, RRL, RPR (and optional EEN/ECC)."""
    def _obj(tag: bytes, ver: int, sub: int, body: bytes) -> bytes:
        size = 8 + len(body)
        hdr = bytearray(size)
        hdr[0:3] = tag
        hdr[3] = ver
        hdr[4] = sub
        struct.pack_into("<H", hdr, 5, size)
        hdr[7] = 0
        hdr[8:] = body
        hdr[7] = (-sum(hdr)) & 0xFF
        return bytes(hdr)

    objs = [
        (b"BRD", _obj(b"BRD", 1, 0, b"\x11\x22\x33\x44" * 4)),
        (b"OBD", _obj(b"OBD", 1, 0, b"TEST-BOARD-0001\x00")),
        (b"RRL", _obj(b"RRL", 1, 0, b"\xaa\xbb\xcc\xdd" * 8)),
        (b"RPR", _obj(b"RPR", 1, 0, b"\x55\x66\x77\x88" * 4)),
    ]
    if include_een:
        objs.append((b"EEN", _obj(b"EEN", 1, 0, bytes(0x68))))
    if include_ecc:
        objs.append((b"ECC", _obj(b"ECC", 6, 0, bytes(0x40))))

    rom = bytearray(ca.IFR_ROM_SIZE)
    rom[0:8] = b"ROM\x01\x02\x70\x00\x00"
    cursor = ca.IFR_ROM_SIZE
    body = bytearray()
    for slot, (tag, blob) in zip(ca.IFR_DIRECTORY, objs):
        struct.pack_into("<3sH", rom, slot, tag, cursor)
        body.extend(blob)
        cursor += len(blob)
    return bytes(rom) + bytes(body)


def _simulate_cold_boot_snapshot(base_snap_obj: dict, otp_rows: dict[int, int]) -> dict:
    """Construct a faithful cold post-burn snapshot by replaying burned OTP rows into live registers."""
    snap = copy.deepcopy(base_snap_obj)
    snap["rows"] = ["0x%08x" % (otp_rows[r] & 0xFFFFFFFF) for r in range(512)]
    blocks, _bit5 = fc.replay([otp_rows[r] & 0xFFFFFFFF for r in range(512)])

    cur_core = fc.decode_fields(blocks, fc.FIELDS)
    regs = snap["regs"]
    # Update core floorsweep + PCIe registers from replay
    regs["GPC_DISABLE"] = "0x%08x" % cur_core["gpc_disable"]
    regs["FBP_DISABLE"] = "0x%08x" % cur_core["fbp_disable"]
    regs["FBIO_DISABLE"] = "0x%08x" % cur_core["fbio_disable"]
    if "FBP_R_820368" in regs:
        regs["FBP_R_820368"] = "0x%08x" % cur_core["fbpa_disable"]
    if "FBPA_DISABLE" in regs:
        regs["FBPA_DISABLE"] = "0x%08x" % cur_core["fbpa_disable"]
    if "ROP_L2_DISABLE" in regs:
        regs["ROP_L2_DISABLE"] = "0x%08x" % cur_core["rop_l2_disable"]
    if "PES_DISABLE" in regs:
        regs["PES_DISABLE"] = "0x%08x" % cur_core["pes_disable"]
    pg = snap.setdefault("per_gpc", {})
    pg["tpc_disable"] = ["0x%08x" % cur_core["tpc_gpc%d_disable" % g] for g in range(8)]

    # PCIe bits
    for key, (rname, bit) in fc.SNAP_PCIE.items():
        v = int(regs[rname], 0)
        if cur_core[key]:
            v |= (1 << bit)
        else:
            v &= ~(1 << bit)
        regs[rname] = "0x%08x" % v

    # Extended + NVLink registers from block 8, 9, 23
    b8 = blocks.get((1, 8), 0)
    b9 = blocks.get((1, 9), 0)
    b23 = blocks.get((1, 23), 0)
    if "OPT_SYS_PIPE_DISABLE" in regs:
        regs["OPT_SYS_PIPE_DISABLE"] = "0x%08x" % ((b23 >> 4) & 0xFF)
    if "OPT_SYS_PIPE_STATUS" in regs:
        regs["OPT_SYS_PIPE_STATUS"] = "0x%08x" % ((b23 >> 4) & 0xFF)
    if "OPT_NVDEC_DISABLE" in regs:
        regs["OPT_NVDEC_DISABLE"] = "0x%08x" % ((b8 >> 11) & 0x1F)
    if "OPT_NVDEC_STATUS" in regs:
        regs["OPT_NVDEC_STATUS"] = "0x%08x" % ((b8 >> 11) & 0x1F)
    if "OPT_NVJPG_DISABLE" in regs:
        regs["OPT_NVJPG_DISABLE"] = "0x%08x" % ((b9 >> 2) & 1)
    if "OPT_NVJPG_STATUS" in regs:
        regs["OPT_NVJPG_STATUS"] = "0x%08x" % ((b9 >> 2) & 1)
    if "OPT_OFA_DISABLE" in regs:
        regs["OPT_OFA_DISABLE"] = "0x%08x" % ((b23 >> 3) & 1)
    if "OPT_OFA_STATUS" in regs:
        regs["OPT_OFA_STATUS"] = "0x%08x" % ((b23 >> 3) & 1)
    if "OPT_NVLINK_DISABLE" in regs:
        regs["OPT_NVLINK_DISABLE"] = "0x%08x" % (b23 & 0x7)
    if "OPT_NVLINK_STATUS" in regs:
        regs["OPT_NVLINK_STATUS"] = "0x%08x" % (b23 & 0x7)

    # DEVIDA + PCI DID (identity.device + pci_did)
    b37 = blocks.get((2, 37))
    b38 = blocks.get((2, 38))
    if b37 is not None and b38 is not None:
        devida = ((b37 >> 1) & 0x7FFF) | ((b38 & 1) << 15)
        if "DEVIDA" in regs:
            regs["DEVIDA"] = "0x%08x" % devida
        snap["pci_did"] = "0x%04x" % devida
        if isinstance(snap.get("identity"), dict):
            snap["identity"]["device"] = "0x%04x" % devida

    # Update per_gpc.tpc_reconfig from C1/O24..O28 if present
    if isinstance(pg.get("tpc_reconfig"), list) and len(pg["tpc_reconfig"]) == 8:
        red_dec = fc.decode_fields(blocks, fc.RED_FIELDS)
        pg["tpc_reconfig"] = ["0x%08x" % red_dec["reconfig_gpc%d" % g] for g in range(8)]

    regs["DSOV"] = "0x00000001"
    regs["EFP"] = "0x00000000"
    return snap


def _make_post_green_ext_synth_snap(o79_upper: int = 0x2D, reconfig_blocks: dict[int, int] | None = None) -> dict:
    """Build a synthetic cold --ext snapshot that already has Green (compute/memory/pcie) complete,
    stock CMP speed_select/reconfig/nvlink/DEVIDA, and realistic asymmetric r48/r49 column rows."""
    base = json.loads(Path(SYNTH_SNAP_PATH).read_text(encoding="utf-8"))
    snap_parsed = fc.load_snapshot(base)
    otp = {r: snap_parsed["rows"][r] for r in range(512)}

    # First run Green plan through FakeCard so Green is authentically complete on OTP rows
    raw_base = json.dumps(base).encode("utf-8")
    st, pbytes, det = cp.run_fuseplan_export(raw_base, {"compute": True, "memory": True, "pcie": True})
    assert st == "ok" and pbytes is not None, det
    g_plan = fc.load_plan(fc.parse_json(pbytes))
    g_res = fc.check_plan(snap_parsed, g_plan)
    assert not g_res["errors"], g_res["errors"]
    card = FakeCard(otp)
    rc = vb.session(fm.Bar0(card), g_plan, snap_parsed, g_res, "burn", log=noop, sleep=noop, clock=Clock())
    assert rc == vb.RC_OK, f"Green setup burn failed rc={rc}"

    # Append stock CMP Red FF records right after Green so replay matches a freshly Green-burned card
    last_used = max(r for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1) if card.otp[r] != 0)
    nxt = last_used + 1
    extra_ff = [
        _ff_word(2, 78, 0xDB6D),
        _ff_word(2, 79, ((o79_upper & 0xFF) << 8) | 0xB6),
    ]
    rc_map = reconfig_blocks if reconfig_blocks is not None else {26: 0x0101}
    for blk in range(24, 29):
        if blk in rc_map:
            extra_ff.append(_ff_word(1, blk, rc_map[blk]))
    for w in extra_ff:
        card.otp[nxt] = w
        nxt += 1

    # Realistic stock column fuses (r6/r7: b26=1 FP64 cap, b27=0, b28=0, b29=0; r48 != r49 with b5=0)
    card.otp[6] = 0x86500003
    card.otp[7] = 0x86500003
    card.otp[48] = 0x000FDFD6
    card.otp[49] = 0xA62FDFD6

    # Populate --ext live registers and row_read_watch
    ext_regs = {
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
    base["regs"].update(ext_regs)
    watch = list(base.get("row_read_watch") or [])
    for k in ext_regs:
        if k not in watch:
            watch.append(k)
    base["row_read_watch"] = watch
    base.setdefault("per_gpc", {})["tpc_reconfig"] = ["0x00000000"] * 8
    return _simulate_cold_boot_snapshot(base, card.otp)


def _export_and_check(snap_obj: dict, groups: dict, *, allow_red_groups=None,
                      devid_target: int | None = None, include_devidb: bool = True):
    snap_raw = json.dumps(snap_obj).encode("utf-8")
    snap = fc.load_snapshot(snap_obj)
    st, pbytes, detail = cp.run_fuseplan_export(
        snap_raw, groups,
        allow_red_groups=allow_red_groups,
        devid_target=devid_target,
        include_devidb=include_devidb,
    )
    if st != "ok" or pbytes is None:
        return st, None, None, detail
    plan_obj = fc.parse_json(pbytes)
    plan = fc.load_plan(plan_obj)
    allowed = {g for g in groups if groups[g] and (g in fc.EXTENDED_GROUPS or g in fc.RED_GROUPS)}
    if allow_red_groups:
        allowed |= set(allow_red_groups)
    res = fc.check_plan(snap, plan, allowed_groups=allowed)
    return st, plan, res, detail


class TestDualPciDid(unittest.TestCase):
    def test_allowed_pci_devices_includes_20c2_and_20b5(self):
        self.assertIn("0x20c2", vc.ALLOWED_8GB_DEVICES)
        self.assertIn("0x20b5", vc.ALLOWED_8GB_DEVICES)
        self.assertIn(0x20C2, fc.ALLOWED_8GB_DEVICES)
        self.assertIn(0x20B5, fc.ALLOWED_8GB_DEVICES)

    def test_snapshot_accepts_20c2_20b5_and_rejects_other(self):
        base = json.loads(Path(SYNTH_SNAP_PATH).read_text(encoding="utf-8"))
        s_legacy = fc.load_snapshot(base)
        self.assertEqual(s_legacy["pci_did"], "0x20c2")

        s20b5 = copy.deepcopy(base)
        s20b5["identity"]["device"] = "0x20b5"
        parsed = fc.load_snapshot(s20b5)
        self.assertEqual(parsed["pci_did"], "0x20b5")

        sbad = copy.deepcopy(base)
        sbad["identity"]["device"] = "0x20b0"
        with self.assertRaises(fc.PlanError):
            fc.load_snapshot(sbad)

    def test_cimp_plan_inspect_preserves_pci_did(self):
        s20b5 = _make_post_green_ext_synth_snap()
        s20b5["identity"]["device"] = "0x20b5"
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "s20b5.json")
            Path(p).write_text(json.dumps(s20b5), encoding="utf-8")
            info = cp.inspect_snapshot(p)
            self.assertEqual(info["summary"]["pci_did"], "0x20b5")


class TestRedEndToEndFakeCardSynthetic(unittest.TestCase):
    def test_full_lifecycle_yellow_red_column_devid_verify_and_rollback(self):
        snap_post_green = _make_post_green_ext_synth_snap(o79_upper=0x2D, reconfig_blocks={26: 0x0101})

        # Step A: Yellow pass (sys_pipe)
        st, y_plan, y_res, det = _export_and_check(snap_post_green, {"sys_pipe": True})
        self.assertEqual(st, "ok", det)
        self.assertEqual(y_res["errors"], [])
        y_snap = fc.load_snapshot(snap_post_green)
        y_card = FakeCard({r: y_snap["rows"][r] for r in range(512)})
        y_rc = vb.session(fm.Bar0(y_card), y_plan, y_snap, y_res, "burn", log=noop, sleep=noop, clock=Clock())
        self.assertEqual(y_rc, vb.RC_OK)
        snap_after_yellow = _simulate_cold_boot_snapshot(snap_post_green, y_card.otp)

        # Step B: Full Red FF + Column pass (speed_select, reconfig, nvlink, col_fp64, col_ecc, col_row_remap, a100_devid)
        red_groups = [
            "speed_select", "reconfig", "nvlink",
            "col_fp64", "col_ecc", "col_row_remap", "a100_devid",
        ]
        groups_dict = {g: True for g in red_groups}
        st, r_plan, r_res, det = _export_and_check(
            snap_after_yellow, groups_dict, allow_red_groups=red_groups,
        )
        self.assertEqual(st, "ok", det)
        self.assertEqual(r_res["errors"], [])

        # Verify exact FF record words and ordering (speed_select + reconfig strictly BEFORE a100_devid)
        words = [r["word"] for r in r_plan["records"]]
        self.assertIn(0x00001382, words)  # C2/O78 = 0x0000
        self.assertIn(0x2D0013C2, words)  # C2/O79 = 0x2D00 (preserves die-private upper byte!)
        self.assertIn(0x00000681, words)  # C1/O26 = 0x0000
        self.assertIn(0x416A0942, words)  # C2/O37 = 0x416A (0x20B5)
        self.assertIn(0x41EA0982, words)  # C2/O38 = 0x41EA (0x20F5)
        idx_o78 = words.index(0x00001382)
        idx_o79 = words.index(0x2D0013C2)
        idx_rc = words.index(0x00000681)
        idx_dv = words.index(0x416A0942)
        self.assertLess(idx_o78, idx_dv)
        self.assertLess(idx_o79, idx_dv)
        self.assertLess(idx_rc, idx_dv)

        # Verify exact 6 delta-only column writes
        cws = r_plan["column_writes"]
        self.assertEqual(len(cws), 6)
        for cw in cws:
            self.assertEqual(cw["delta_mask"], 1 << cw["bit"])
            self.assertEqual(cw["after"], cw["before"] | cw["delta_mask"])

        # Simulate full burn via FakeCard with per-row step_confirm
        r_snap = fc.load_snapshot(snap_after_yellow)
        r_card = FakeCard({r: r_snap["rows"][r] for r in range(512)})
        stepped_rows = []
        r_rc = vb.session(
            fm.Bar0(r_card), r_plan, r_snap, r_res, "burn",
            log=noop, sleep=noop, clock=Clock(),
            confirm=lambda items: True,
            step_confirm=lambda rec: (stepped_rows.append(rec["row"]) or True),
        )
        self.assertEqual(r_rc, vb.RC_OK)
        self.assertEqual(len(stepped_rows), len(cws) + len(r_plan["records"]))

        # Verify FakeCard received pure single-bit delta masks on EVERY column row write!
        col_progs = [(addr, wdata) for addr, wdata in r_card.programs if addr < fc.FF_ROW_MIN]
        self.assertEqual(len(col_progs), 6)
        for addr, wdata in col_progs:
            self.assertEqual(bin(wdata).count("1"), 1, f"row {addr} received non-delta wdata {wdata:#x}")
        # Verify r48/r49 asymmetry preserved and ONLY bit 5 flipped
        self.assertEqual(r_card.otp[48], 0x000FDFF6)
        self.assertEqual(r_card.otp[49], 0xA62FDFF6)
        # Verify r6/r7 bits 27+28 set and bit 29 STILL 0!
        self.assertEqual(r_card.otp[6], 0x9E500003)
        self.assertEqual(r_card.otp[7], 0x9E500003)
        self.assertEqual((r_card.otp[6] >> 29) & 1, 0)
        self.assertEqual((r_card.otp[7] >> 29) & 1, 0)

        # Step C: Cold boot -> 0x20B5 snapshot -> vfi_burn verify + Node no-op check
        snap_after_red = _simulate_cold_boot_snapshot(snap_after_yellow, r_card.otp)
        self.assertEqual(snap_after_red["pci_did"], "0x20b5")

        with tempfile.TemporaryDirectory() as td:
            p_pre = os.path.join(td, "pre.json")
            p_plan = os.path.join(td, "plan.json")
            p_post = os.path.join(td, "post.json")
            Path(p_pre).write_text(json.dumps(snap_after_yellow), encoding="utf-8")
            Path(p_post).write_text(json.dumps(snap_after_red), encoding="utf-8")
            # Re-export exact canonical plan bytes
            st_e, p_bytes, det_e = cp.run_fuseplan_export(
                Path(p_pre).read_bytes(), groups_dict, allow_red_groups=red_groups,
            )
            self.assertEqual(st_e, "ok", det_e)
            Path(p_plan).write_bytes(p_bytes)

            v_logs = []
            v_rc = vb.cmd_verify(
                argparse.Namespace(
                    plan=p_plan, snapshot=p_pre, after=p_post,
                    allow_group=red_groups,
                    media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
                ),
                log=v_logs.append,
            )
            self.assertEqual(v_rc, vb.RC_OK, "\n".join(v_logs))
            self.assertTrue(any("COMPLETE" in ln for ln in v_logs), "\n".join(v_logs))

            # Node no-op check on post-burn 0x20B5 snapshot
            st_n, _, det_n = cp.run_fuseplan_export(
                Path(p_post).read_bytes(), groups_dict, allow_red_groups=red_groups,
            )
            self.assertEqual(st_n, "noop", det_n)

            # Step D: Rollback 0x20B5 -> 0x20C2 on the rebranded card!
            st_rb, rb_plan, rb_res, det_rb = _export_and_check(
                snap_after_red, {"a100_devid": True},
                allow_red_groups=["a100_devid"], devid_target=0x20C2,
            )
            self.assertEqual(st_rb, "ok", det_rb)
            self.assertEqual(rb_res["errors"], [])
            rb_words = [r["word"] for r in rb_plan["records"]]
            self.assertEqual(rb_words, [0x41840942, 0x41840982])

            rb_snap = fc.load_snapshot(snap_after_red)
            rb_card = FakeCard({r: rb_snap["rows"][r] for r in range(512)})
            rb_rc = vb.session(fm.Bar0(rb_card), rb_plan, rb_snap, rb_res, "burn",
                               log=noop, sleep=noop, clock=Clock())
            self.assertEqual(rb_rc, vb.RC_OK)
            snap_rolled_back = _simulate_cold_boot_snapshot(snap_after_red, rb_card.otp)
            self.assertEqual(snap_rolled_back["pci_did"], "0x20c2")

            # Verify rollback cleanly
            p_rb_plan = os.path.join(td, "rb-plan.json")
            p_rb_post = os.path.join(td, "rb-post.json")
            st_rb2, rb_bytes, _ = cp.run_fuseplan_export(
                Path(p_post).read_bytes(), {"a100_devid": True},
                allow_red_groups=["a100_devid"], devid_target=0x20C2,
            )
            self.assertEqual(st_rb2, "ok")
            Path(p_rb_plan).write_bytes(rb_bytes)
            Path(p_rb_post).write_text(json.dumps(snap_rolled_back), encoding="utf-8")
            rb_vlogs = []
            rb_vrc = vb.cmd_verify(
                argparse.Namespace(
                    plan=p_rb_plan, snapshot=p_post, after=p_rb_post,
                    allow_group=["a100_devid"],
                    media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
                ),
                log=rb_vlogs.append,
            )
            self.assertEqual(rb_vrc, vb.RC_OK, "\n".join(rb_vlogs))

    def test_idempotent_column_resume_skips_already_programmed_row(self):
        snap_obj = _make_post_green_ext_synth_snap()
        col_groups = ["col_fp64", "col_ecc", "col_row_remap"]
        st, plan, res, det = _export_and_check(
            snap_obj, {g: True for g in col_groups}, allow_red_groups=col_groups,
        )
        self.assertEqual(st, "ok", det)
        self.assertEqual(res["errors"], [])
        self.assertEqual(len(plan["column_writes"]), 6)

        # Simulate prior partial burn where row 6 bit 27 already took in OTP
        snap = fc.load_snapshot(snap_obj)
        otp = {r: snap["rows"][r] for r in range(512)}
        otp[6] |= (1 << 27)
        card = FakeCard(otp)
        rc = vb.session(fm.Bar0(card), plan, snap, res, "burn", log=noop, sleep=noop, clock=Clock())
        self.assertEqual(rc, vb.RC_OK)
        # Only 5 remaining column writes programmed (row 6 bit 27 skipped!)
        self.assertEqual(len(card.programs), 5)
        self.assertNotIn((6, 1 << 27), card.programs)
        self.assertEqual(card.otp[6], 0x9E500003)
        self.assertEqual(card.otp[7], 0x9E500003)
        self.assertEqual(card.otp[48], 0x000FDFF6)
        self.assertEqual(card.otp[49], 0xA62FDFF6)


class TestDynamicReconfigAndDiePrivateO79(unittest.TestCase):
    def test_dynamic_reconfig_scans_all_five_blocks(self):
        for rc_map, want_words in [
            ({26: 0x0001, 27: 0x0100}, [0x00000681, 0x000006C1]),
            ({24: 0x0100, 28: 0x0001}, [0x00000601, 0x00000701]),
            ({25: 0x0101}, [0x00000641]),
        ]:
            snap_obj = _make_post_green_ext_synth_snap(reconfig_blocks=rc_map)
            st, plan, res, det = _export_and_check(
                snap_obj, {"reconfig": True}, allow_red_groups=["reconfig"],
            )
            self.assertEqual(st, "ok", det)
            self.assertEqual(res["errors"], [])
            self.assertEqual([r["word"] for r in plan["records"]], want_words)

    def test_o79_upper_byte_preserved_across_dies_and_tamper_refused(self):
        for upper in (0x2B, 0x2D, 0x2E, 0x2F, 0x31):
            snap_obj = _make_post_green_ext_synth_snap(o79_upper=upper)
            st, plan, res, det = _export_and_check(
                snap_obj, {"speed_select": True}, allow_red_groups=["speed_select"],
            )
            self.assertEqual(st, "ok", det)
            self.assertEqual(res["errors"], [])
            want_o79 = _ff_word(2, 79, upper << 8)
            self.assertEqual([r["word"] for r in plan["records"]], [0x00001382, want_o79])

            # Tamper upper byte to hardcoded 0x2E (when upper != 0x2E) -> ffcheck MUST refuse!
            if upper != 0x2E:
                bad_plan = copy.deepcopy(plan)
                bad_plan["records"][1]["new"] = 0x2E00
                bad_plan["records"][1]["word"] = _ff_word(2, 79, 0x2E00)
                bad_res = fc.check_plan(fc.load_snapshot(snap_obj), bad_plan, allowed_groups={"speed_select"})
                self.assertTrue(bad_res["errors"], "Tampered O79 upper byte was not refused")

    def test_no_devidb_emits_only_c2_o37(self):
        snap_obj = _make_post_green_ext_synth_snap()
        st, plan, res, det = _export_and_check(
            snap_obj,
            {"speed_select": True, "reconfig": True, "a100_devid": True},
            allow_red_groups=["speed_select", "reconfig", "a100_devid"],
            include_devidb=False,
        )
        self.assertEqual(st, "ok", det)
        self.assertEqual(res["errors"], [])
        words = [r["word"] for r in plan["records"]]
        self.assertIn(0x416A0942, words)
        self.assertNotIn(0x41EA0982, words)


class TestRedAndColumnRefusals(unittest.TestCase):
    def test_column_static_denylist_and_defense_in_depth(self):
        # r6/r7 bit 29 (OPT_ECC_EN_CONTROL permanent kill), r0/r1, defect rows 16..47, unknown bit, non-delta mask
        bad_writes = [
            {"row": 6, "bit": 29, "delta_mask": 1 << 29, "before": 0x86500003, "after": 0xA6500003, "group": "col_ecc", "field": "bad", "name": "OPT_ECC_EN_CONTROL"},
            {"row": 7, "bit": 29, "delta_mask": 1 << 29, "before": 0x86500003, "after": 0xA6500003, "group": "col_ecc", "field": "bad", "name": "OPT_ECC_EN_CONTROL"},
            {"row": 0, "bit": 0, "delta_mask": 1, "before": 0, "after": 1, "group": "col_ecc", "field": "bad", "name": "r0"},
            {"row": 1, "bit": 0, "delta_mask": 1, "before": 0, "after": 1, "group": "col_ecc", "field": "bad", "name": "r1"},
            {"row": 16, "bit": 5, "delta_mask": 0x20, "before": 0, "after": 0x20, "group": "col_row_remap", "field": "bad", "name": "defect"},
            {"row": 47, "bit": 5, "delta_mask": 0x20, "before": 0, "after": 0x20, "group": "col_row_remap", "field": "bad", "name": "defect"},
            {"row": 6, "bit": 28, "delta_mask": 0x96500003, "before": 0x86500003, "after": 0x96500003, "group": "col_ecc", "field": "opt_ecc_en", "name": "OPT_ECC_EN"},
        ]
        for cw in bad_writes:
            errs = fc.validate_column_write_static(cw)
            self.assertTrue(errs, f"Static validator failed to refuse {cw}")

        # Defense-in-depth in ffmacro.program_column_row
        card = FakeCard({r: 0 for r in range(512)})
        card.otp[6] = 0x86500003
        card.reg[fm.EFP_STATUS] = 1
        card.reg[fm.EN_SW_OVERRIDE] = 1
        bar = fm.Bar0(card)
        fm.arm(bar)
        with self.assertRaises(fm.FuseError):
            fm.program_column_row(bar, 6, 1 << 29, 0x86500003)
        with self.assertRaises(fm.FuseError):
            fm.program_column_row(bar, 16, 1 << 5, 0)
        with self.assertRaises(fm.FuseError):
            fm.program_column_row(bar, 6, 0x86500003 | (1 << 28), 0x86500003)  # non-delta refused!
        self.assertEqual(card.programs, [])

    def test_cold_dump_eligibility_refusals(self):
        # col_ecc refused if r6/r7 bit 29 is set
        s_b29 = _make_post_green_ext_synth_snap()
        s_b29["rows"][6] = "0x%08x" % (0x86500003 | (1 << 29))
        st, _pl, _res, det = _export_and_check(s_b29, {"col_ecc": True}, allow_red_groups=["col_ecc"])
        self.assertNotEqual(st, "ok", "col_ecc must refuse when r6 bit 29 is set")

        # col_fp64 refused if r6/r7 bit 26 is 0 OR asymmetric bit 27
        s_nob26 = _make_post_green_ext_synth_snap()
        s_nob26["rows"][6] = "0x%08x" % (0x86500003 & ~(1 << 26))
        s_nob26["rows"][7] = "0x%08x" % (0x86500003 & ~(1 << 26))
        st, _pl, _res, det = _export_and_check(s_nob26, {"col_fp64": True}, allow_red_groups=["col_fp64"])
        self.assertNotEqual(st, "ok", "col_fp64 must refuse when bit 26 is 0")

        s_asym27 = _make_post_green_ext_synth_snap()
        s_asym27["rows"][6] = "0x%08x" % (0x86500003 | (1 << 27))
        st_a, _pl, _res, _det = _export_and_check(s_asym27, {"col_fp64": True}, allow_red_groups=["col_fp64"])
        self.assertNotEqual(st_a, "ok", "col_fp64 must refuse when bit 27 is asymmetric across r6/r7")

        # col_opengl refused if r6/r7 bit 19 is set
        s_b19 = _make_post_green_ext_synth_snap()
        s_b19["rows"][7] = "0x%08x" % (0x86500003 | (1 << 19))
        st, _pl, _res, det = _export_and_check(s_b19, {"col_opengl": True}, allow_red_groups=["col_opengl"])
        self.assertNotEqual(st, "ok", "col_opengl must refuse when bit 19 is set")

        # col_row_remap refused if r6/r7 bit 29 (OPT_ECC_EN_CONTROL) is set ((1,1) die)
        s_rrm_b29 = _make_post_green_ext_synth_snap()
        s_rrm_b29["rows"][6] = "0x%08x" % (0x86500003 | (1 << 28) | (1 << 29))
        s_rrm_b29["rows"][7] = "0x%08x" % (0x86500003 | (1 << 28) | (1 << 29))
        st_r29, _pl, _res, det_r29 = _export_and_check(s_rrm_b29, {"col_row_remap": True}, allow_red_groups=["col_row_remap"])
        self.assertNotEqual(st_r29, "ok", "col_row_remap must refuse on (1,1) bit-29 die")
        self.assertIn("0x57", det_r29)

        # col_row_remap refused alone on (0,0) die when OPT_ECC_EN bit 28 is unset and col_ecc not selected
        s_rrm_00 = _make_post_green_ext_synth_snap()
        st_r00, _pl, _res, det_r00 = _export_and_check(s_rrm_00, {"col_row_remap": True}, allow_red_groups=["col_row_remap"])
        self.assertNotEqual(st_r00, "ok", "col_row_remap alone must refuse when OPT_ECC_EN is unset")
        self.assertIn("OPT_ECC_EN", det_r00)

        # col_row_remap allowed alone once OPT_ECC_EN bit 28 is already 1/1
        s_rrm_10 = _make_post_green_ext_synth_snap()
        s_rrm_10["rows"][6] = "0x%08x" % (0x86500003 | (1 << 28))
        s_rrm_10["rows"][7] = "0x%08x" % (0x86500003 | (1 << 28))
        st_r10, pl_r10, res_r10, det_r10 = _export_and_check(s_rrm_10, {"col_row_remap": True}, allow_red_groups=["col_row_remap"])
        self.assertEqual(st_r10, "ok", det_r10)
        self.assertEqual(res_r10["errors"], [])
        self.assertEqual(len(pl_r10["column_writes"]), 2)

        # TUI Stage 2 on a (1,1) die: Spacebar refuses col_row_remap and [R] A100 preset skips BOTH col_ecc and col_row_remap
        import cimp_ui as ui
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "b29-snap.json"
            sp.write_text(json.dumps(s_rrm_b29), encoding="utf-8")
            cfg_p = Path(td) / "config.json"
            cfg_p.write_text(json.dumps({"version": 1, "default_profile": "default", "profiles": {"default": {"bench_host": "bench.local"}}}), encoding="utf-8")
            os.chmod(cfg_p, 0o600)
            old_cfg = os.environ.get("CIMP_CONFIG")
            os.environ["CIMP_CONFIG"] = str(cfg_p)
            try:
                st_ui = ui.UIState(cimp_mod, "default", card_label="b29card", snap_path=str(sp), start_stage=2)
                ok_u, msg_u = st_ui.unlock_red()
                self.assertTrue(ok_u, msg_u)
                keys = [it["key"] for it in st_ui.ext_fuses]
                rr_idx = keys.index("col_row_remap")
                self.assertFalse(st_ui.ext_fuses[rr_idx]["live_regs_ok"])
                st_ui.fuse_cursor = rr_idx
                ok_tog, msg_tog = st_ui.toggle_fuse_at_cursor()
                self.assertFalse(ok_tog)
                self.assertIn("0x57", msg_tog)
                ok_pre, msg_pre = st_ui.enable_red_a100_preset()
                self.assertTrue(ok_pre, msg_pre)
                self.assertNotIn("col_ecc", st_ui.selected_red_groups())
                self.assertNotIn("col_row_remap", st_ui.selected_red_groups())
                self.assertIn("a100_devid", st_ui.selected_red_groups())
            finally:
                if old_cfg is None:
                    os.environ.pop("CIMP_CONFIG", None)
                else:
                    os.environ["CIMP_CONFIG"] = old_cfg

    def test_a100_devid_preconditions_refused(self):
        # 1. Green incomplete -> refused
        raw_incomplete = json.loads(Path(SYNTH_SNAP_PATH).read_text(encoding="utf-8"))
        st, _, _, _ = _export_and_check(raw_incomplete, {"a100_devid": True}, allow_red_groups=["a100_devid"])
        self.assertNotEqual(st, "ok")

        # 2. Missing speed_select / reconfig before DEVIDA -> refused
        snap_pg = _make_post_green_ext_synth_snap()
        st_no_ss, _, _, det_no_ss = _export_and_check(
            snap_pg, {"reconfig": True, "a100_devid": True}, allow_red_groups=["reconfig", "a100_devid"],
        )
        self.assertNotEqual(st_no_ss, "ok", "DEVIDA without speed_select must refuse")

        st_no_rc, _, _, det_no_rc = _export_and_check(
            snap_pg, {"speed_select": True, "a100_devid": True}, allow_red_groups=["speed_select", "a100_devid"],
        )
        self.assertNotEqual(st_no_rc, "ok", "DEVIDA without reconfig must refuse")

        # 3. Reordered plan placing DEVIDA BEFORE speed_select -> ffcheck MUST refuse!
        st_ok, good_plan, good_res, det_ok = _export_and_check(
            snap_pg,
            {"speed_select": True, "reconfig": True, "a100_devid": True},
            allow_red_groups=["speed_select", "reconfig", "a100_devid"],
        )
        self.assertEqual(st_ok, "ok", det_ok)
        self.assertEqual(good_res["errors"], [])
        reordered = copy.deepcopy(good_plan)
        reordered["records"] = list(reversed(reordered["records"]))
        # Keep sequential row numbers to test ordering gate specifically
        first_row = good_plan["records"][0]["row"]
        for i, rec in enumerate(reordered["records"]):
            rec["row"] = first_row + i
        reord_res = fc.check_plan(
            fc.load_snapshot(snap_pg), reordered,
            allowed_groups={"speed_select", "reconfig", "a100_devid"},
        )
        self.assertTrue(reord_res["errors"], "DEVIDA ordered before speed_select/reconfig must refuse")

        # 4. Fewer than 12 blank FF rows remaining before row 488 -> refused!
        snap_tight = _make_post_green_ext_synth_snap()
        # Fill FF rows up to row 475 so after 5 Red FF records (476..480) only 7 blank rows remain (< 12!)
        for r in range(340, 476):
            if int(snap_tight["rows"][r], 0) == 0:
                snap_tight["rows"][r] = "0x%08x" % _ff_word(2, 78, 0xDB6D)
        st_tight, _, _, _ = _export_and_check(
            snap_tight,
            {"speed_select": True, "reconfig": True, "a100_devid": True},
            allow_red_groups=["speed_select", "reconfig", "a100_devid"],
        )
        self.assertNotEqual(st_tight, "ok", "DEVIDA with <12 blank FF rows remaining must refuse")

    def test_vfi_burn_refuses_yes_and_no_step_for_red(self):
        snap_pg = _make_post_green_ext_synth_snap()
        with tempfile.TemporaryDirectory() as td:
            p_snap = os.path.join(td, "snap.json")
            p_plan = os.path.join(td, "plan.json")
            Path(p_snap).write_text(json.dumps(snap_pg), encoding="utf-8")
            st, pbytes, det = cp.run_fuseplan_export(
                Path(p_snap).read_bytes(), {"speed_select": True}, allow_red_groups=["speed_select"],
            )
            self.assertEqual(st, "ok", det)
            Path(p_plan).write_bytes(pbytes)
            psha = fc.sha256_file(p_plan)
            ssha = fc.sha256_file(p_snap)

            # Isolate lock path AND vb.take_lock (vfi_burn copies LOCK_PATH at import and binds it as default arg)
            iso_lock = os.path.join(td, "vfi-burn.lock")
            _orig_cl_lock = vb.cardlock.LOCK_PATH
            _orig_vb_lock = vb.LOCK_PATH
            _orig_take_lock = vb.take_lock
            vb.cardlock.LOCK_PATH = iso_lock
            vb.LOCK_PATH = iso_lock
            vb.take_lock = lambda path=iso_lock: _orig_take_lock(iso_lock)
            try:
                return self._run_red_refusal_cases(td, p_snap, p_plan, psha, ssha)
            finally:
                vb.cardlock.LOCK_PATH = _orig_cl_lock
                vb.LOCK_PATH = _orig_vb_lock
                vb.take_lock = _orig_take_lock

    def _run_red_refusal_cases(self, td, p_snap, p_plan, psha, ssha):
            # --yes MUST be refused for Red
            logs_yes = []
            rc_yes = vb.cmd_card(
                argparse.Namespace(
                    cmd="burn", bdf=SYNTH_BDF, plan=p_plan, snapshot=p_snap,
                    plan_sha256=psha, snapshot_sha256=ssha, outdir=td,
                    allow_group=["speed_select"], allow_red_group=[],
                    yes=True, step=True, test_row_only=False,
                    complete_partial=False, partial_journal="",
                    media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
                ),
                log=logs_yes.append,
            )
            self.assertEqual(rc_yes, vb.RC_REFUSED)
            self.assertTrue(any("--yes" in ln for ln in logs_yes), "\n".join(logs_yes))

            # --no-step (step=False) MUST be refused for Red
            logs_ns = []
            rc_ns = vb.cmd_card(
                argparse.Namespace(
                    cmd="burn", bdf=SYNTH_BDF, plan=p_plan, snapshot=p_snap,
                    plan_sha256=psha, snapshot_sha256=ssha, outdir=td,
                    allow_group=["speed_select"], allow_red_group=[],
                    yes=False, step=False, test_row_only=False,
                    complete_partial=False, partial_journal="",
                    media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
                ),
                log=logs_ns.append,
            )
            self.assertEqual(rc_ns, vb.RC_REFUSED)
            self.assertTrue(any("--no-step" in ln for ln in logs_ns), "\n".join(logs_ns))

            # Clean zero-ceremony Red burn: never prompts for ENABLE RED or ENABLE/SWEEP before session() (BURN <n> + GO <row>)
            prompts_seen = []
            seen_sessions = []
            orig = (vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.session, vb.tty_input)
            class _DM:
                def close(self): pass
                def release(self): pass
            try:
                vb.is_root = lambda: True
                vb.take_lock = lambda path=None: os.open(os.path.join(td, "rlock"), os.O_RDWR | os.O_CREAT, 0o600)
                vb.host_checks = lambda bdf: None
                vb.open_card = lambda bdf, read_only=False: (_DM(), _DM())
                vb.session = lambda bar, *a, **k: seen_sessions.append((k.get("confirm") is not None, k.get("step_confirm") is not None)) or vb.RC_OK
                vb.tty_input = lambda p: prompts_seen.append(p) or ""
                logs_ok = []
                rc_ok = vb.cmd_card(
                    argparse.Namespace(
                        cmd="burn", bdf=SYNTH_BDF, plan=p_plan, snapshot=p_snap,
                        plan_sha256=psha, snapshot_sha256=ssha, outdir=td,
                        allow_group=["speed_select"], allow_red_group=[],
                        yes=False, step=True, test_row_only=False,
                        complete_partial=False, partial_journal="",
                        media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
                    ),
                    log=logs_ok.append,
                )
            finally:
                vb.is_root, vb.take_lock, vb.host_checks, vb.open_card, vb.session, vb.tty_input = orig
            self.assertEqual(rc_ok, vb.RC_OK, "\n".join(logs_ok))
            self.assertEqual(prompts_seen, [], "Red burn must not prompt for ENABLE RED before BURN <n> / GO <row>")
            self.assertEqual(seen_sessions, [(True, True)])


class TestA100PreflightAndSoftwareAutomation(unittest.TestCase):
    def _setup_good_kit(self, td: str):
        base = Path(td)
        flasher = _make_fake_elf64(base / "nvflashk")
        rom = base / "a100_20b5.rom"
        rom.write_bytes(_make_synthetic_rom_bytes())
        bdir = base / "backups"
        bdir.mkdir()
        (bdir / "stock-cmp.rom").write_bytes(_make_synthetic_rom_bytes(0x80000))
        (bdir / "stock-cmp.ifr").write_bytes(_make_synthetic_ifr())
        ca.create_backup_manifest(bdir, "stock-cmp.rom", "stock-cmp.ifr", card="testcard", bdf=SYNTH_BDF)
        return flasher, rom, bdir

    def test_remote_preflight_bound_driver_isolation(self):
        # Remote telemetry must not read local host /sys/bus/pci/devices/<bdf>/driver,
        # and remote non-stub bound_driver or sys_module_nvidia=True must refuse.
        with tempfile.TemporaryDirectory() as td:
            flasher, rom, bdir = self._setup_good_kit(td)
            plan_20b5 = {
                "groups": ["a100_devid"],
                "writes": [
                    {"row": 336, "value_hex": "0x416a0942", "desc": "DEVIDA"},
                    {"row": 337, "value_hex": "0x41ea0982", "desc": "DEVIDB"},
                ],
            }
            r_ok = ca.run_preflight(
                bdf="0000:0c:00.0", flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM, lspci_vv_text=GOOD_LSPCI_VV, modules_text=CLEAN_MODULES,
                sys_module_nvidia=False, bound_driver="pci-stub", class_hex="0x030200",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertTrue(r_ok["ok"], r_ok["errors"])
            r_none_drv = ca.run_preflight(
                bdf="0000:0c:00.0", flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM, lspci_vv_text=GOOD_LSPCI_VV, modules_text=CLEAN_MODULES,
                sys_module_nvidia=None, bound_driver=None, class_hex="0x030200",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertTrue(r_none_drv["ok"], r_none_drv["errors"])
            r_mlx = ca.run_preflight(
                bdf="0000:0c:00.0", flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM, lspci_vv_text=GOOD_LSPCI_VV, modules_text=CLEAN_MODULES,
                sys_module_nvidia=False, bound_driver="mlx5_core", class_hex="0x030200",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertFalse(r_mlx["ok"])
            self.assertTrue(any("mlx5_core" in e for e in r_mlx["errors"]))
            r_nv = ca.run_preflight(
                bdf="0000:0c:00.0", flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM, lspci_vv_text=GOOD_LSPCI_VV, modules_text=CLEAN_MODULES,
                sys_module_nvidia=True, bound_driver="pci-stub", class_hex="0x030200",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertFalse(r_nv["ok"])
            pf_bad_drv = cb.check_a100_preflight_for_burn(
                plan_20b5, bdf="0000:0c:00.0", flasher_path=str(flasher), rom_path=str(rom),
                backup_dir=str(bdir), iomem_text=GOOD_IOMEM, lspci_vv_text=GOOD_LSPCI_VV,
                modules_text=CLEAN_MODULES, pci_class_text="0x030200",
                bound_driver="vfio-pci", sys_module_nvidia=False, check_host=True,
            )
            self.assertFalse(pf_bad_drv["ok"])
            self.assertTrue(any("vfio-pci" in e for e in pf_bad_drv["errors"]))

    def test_audit_fixes_unbound_driver_signals_dieid_devid_rescue_ffcheck(self):
        import subprocess
        # Fix 0: unbound PCI device shell check ([ -L .../driver ]) returns "" not "driver"
        with tempfile.TemporaryDirectory() as td:
            fake_dev = Path(td) / "0000:0c:00.0"
            fake_dev.mkdir()
            cmd_unbound = f'[ -L "{fake_dev}/driver" ] && basename "$(readlink -f "{fake_dev}/driver")" || true'
            out_u = subprocess.check_output(["bash", "-c", cmd_unbound], text=True).strip()
            self.assertEqual(out_u, "", "unbound device must yield empty bound_driver, not 'driver'")
            stub_dir = Path(td) / "pci-stub"
            stub_dir.mkdir()
            (fake_dev / "driver").symlink_to(stub_dir)
            out_b = subprocess.check_output(["bash", "-c", cmd_unbound], text=True).strip()
            self.assertEqual(out_b, "pci-stub")

        # Fix 1: _uninterrupted_write ignores SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP and restores them
        import signal
        before_sigs = {s: signal.getsignal(s) for s in ca._UNINTERRUPTED_SIGNALS}
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGTSTP"):
            if hasattr(signal, name):
                self.assertIn(getattr(signal, name), ca._UNINTERRUPTED_SIGNALS)
        with ca._uninterrupted_write():
            for s in ca._UNINTERRUPTED_SIGNALS:
                self.assertEqual(signal.getsignal(s), signal.SIG_IGN)
        for s, h in before_sigs.items():
            self.assertEqual(signal.getsignal(s), h)

        # Fix 2 & Fix 3: die-ID bound backup verification + flash-vbios 0x20B5 guard
        with tempfile.TemporaryDirectory() as td:
            flasher, rom, bdir = self._setup_good_kit(td)
            snap_a = _make_post_green_ext_synth_snap()
            did_a = ca.die_id_sha256_from_snapshot(snap_a)
            snap_b = copy.deepcopy(snap_a)
            snap_b["rows"][8] = (int(snap_b["rows"][8], 16) ^ 0x1) if isinstance(snap_b["rows"][8], str) else (snap_b["rows"][8] ^ 1)
            did_b = ca.die_id_sha256_from_snapshot(snap_b)
            self.assertNotEqual(did_a, did_b)

            # Unbound manifest (no die_id_sha256) must FAIL when expected_die_id_sha256 is supplied
            r_unb = ca.verify_backup_dir(bdir, card="testcard", expected_die_id_sha256=did_a)
            self.assertFalse(r_unb["ok"])
            self.assertIn("die_id_sha256", r_unb["error"])

            # Bind manifest to card A -> passes for A, refuses for B
            ca.create_backup_manifest(bdir, "stock-cmp.rom", "stock-cmp.ifr",
                                      card="testcard", bdf=SYNTH_BDF, pci_did="0x20c2", die_id_sha256=did_a)
            self.assertTrue(ca.verify_backup_dir(bdir, card="testcard", expected_die_id_sha256=did_a)["ok"])
            r_wrong = ca.verify_backup_dir(bdir, card="testcard", expected_die_id_sha256=did_b)
            self.assertFalse(r_wrong["ok"])
            self.assertIn("another card", r_wrong["error"])

            # Burn gate refuses another card's backup when expected_die_id_sha256 mismatches
            plan_20b5 = {"groups": ["a100_devid"], "writes": [{"row": 336, "value_hex": "0x416a0942", "desc": "DEVIDA"}]}
            pf_wrong = cb.check_a100_preflight_for_burn(
                plan_20b5, flasher_path=str(flasher), rom_path=str(rom), backup_dir=str(bdir),
                card="testcard", expected_die_id_sha256=did_b, check_host=False,
            )
            self.assertFalse(pf_wrong["ok"])

            # flash-vbios refuses 0x20C2 and mismatched snapshot die-ID before -6
            iom_p = Path(td) / "iomem"
            lsp_p = Path(td) / "lspci"
            mod_p = Path(td) / "modules"
            sna_p = Path(td) / "snap_a.json"
            snb_p = Path(td) / "snap_b.json"
            iom_p.write_text(GOOD_IOMEM, encoding="utf-8")
            lsp_p.write_text(GOOD_LSPCI_VV, encoding="utf-8")
            mod_p.write_text(CLEAN_MODULES, encoding="utf-8")
            sna_p.write_text(json.dumps(snap_a), encoding="utf-8")
            snb_p.write_text(json.dumps(snap_b), encoding="utf-8")
            rc_20c2 = ca.main(argv=[
                "flash-vbios", "--bdf", SYNTH_BDF, "--flasher", str(flasher), "--rom", str(rom),
                "--backup-dir", str(bdir), "--card", "testcard", "--dry-run",
                "--iomem-file", str(iom_p), "--lspci-file", str(lsp_p), "--modules-file", str(mod_p),
                "--class-hex", "0x030200", "--device-hex", "0x20c2", "--snapshot", str(sna_p),
            ])
            self.assertEqual(rc_20c2, 1, "flash-vbios must refuse 0x20C2 card")
            rc_wrong_did = ca.main(argv=[
                "flash-vbios", "--bdf", SYNTH_BDF, "--flasher", str(flasher), "--rom", str(rom),
                "--backup-dir", str(bdir), "--card", "testcard", "--dry-run",
                "--iomem-file", str(iom_p), "--lspci-file", str(lsp_p), "--modules-file", str(mod_p),
                "--class-hex", "0x030200", "--device-hex", "0x20b5", "--snapshot", str(snb_p),
            ])
            self.assertEqual(rc_wrong_did, 1, "flash-vbios must refuse backup from another die ID")

        # Fix 4: standalone rescue/park/preflight accept both 0x20c210de and 0x20b510de
        for rel in ("tools/vfi_park.py", "tools/vfi_rescue.py", "tools/vfi_preflight.py"):
            src = (Path(REPO) / rel).read_text(encoding="utf-8")
            self.assertIn("ALLOWED_8GB_CFG_IDS", src, f"{rel} must accept ALLOWED_8GB_CFG_IDS")

        # Fix 5: ffcheck requires live tpc_reconfig for reconfig, live DEVIDA for a100_devid, and valid DEVIDB
        snap_base = _make_post_green_ext_synth_snap()
        st, p_rc, _, detail = _export_and_check(
            snap_base, {"reconfig": True}, allow_red_groups=("reconfig",),
        )
        self.assertEqual(st, "ok", detail)
        snap_no_trc = copy.deepcopy(snap_base)
        snap_no_trc.get("per_gpc", {}).pop("tpc_reconfig", None)
        res_no_trc = fc.check_plan(fc.load_snapshot(snap_no_trc), p_rc, allowed_groups=("reconfig",))
        self.assertTrue(any("tpc_reconfig" in e for e in res_no_trc["errors"]), res_no_trc["errors"])

        st2, p_dev, _, detail2 = _export_and_check(
            snap_base,
            {"speed_select": True, "reconfig": True, "a100_devid": True},
            allow_red_groups=("speed_select", "reconfig", "a100_devid"),
        )
        self.assertEqual(st2, "ok", detail2)
        snap_no_devida = copy.deepcopy(snap_base)
        snap_no_devida.get("regs", {}).pop("DEVIDA", None)
        res_no_dev = fc.check_plan(
            fc.load_snapshot(snap_no_devida), p_dev,
            allowed_groups=("speed_select", "reconfig", "a100_devid"),
        )
        self.assertTrue(any("DEVIDA" in e for e in res_no_dev["errors"]), res_no_dev["errors"])

        # Corrupt replayed DEVIDB to an unexpected value (0x2082) -> ffcheck must refuse
        snap_bad_b = copy.deepcopy(snap_base)
        otp_b = {i: (int(v, 16) if isinstance(v, str) else int(v)) for i, v in enumerate(snap_bad_b["rows"])}
        next_free = next(r for r in range(300, 488) if otp_b[r] == 0)
        otp_b[next_free] = _ff_word(2, 38, 0x4104)
        snap_bad_b = _simulate_cold_boot_snapshot(snap_bad_b, otp_b)
        res_bad_b = fc.check_plan(
            fc.load_snapshot(snap_bad_b), p_dev,
            allowed_groups=("speed_select", "reconfig", "a100_devid"),
        )
        self.assertTrue(any("DEVIDB" in e for e in res_bad_b["errors"]), res_bad_b["errors"])

    def test_live_die_id_read_and_flash_override_refusal(self):
        from unittest import mock
        tools_dir = str(Path(REPO) / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import cardlock
        import vfi_common as vc
        import vfi_snap as vs

        # 1. Exercise real read_live_die_id_sha256 with REAL mmap bar.mm + bar.mm.close() (no .mv, enforces mv32.release())
        import mmap
        import struct as _st
        want_words = [0x11223344 + i for i in range(8)]
        want_did = ca.die_id_sha256_from_rows(want_words)

        class _RealMmapBar0:
            def __init__(self, bdf):
                self.mm = mmap.mmap(-1, 0x830000)
                _st.pack_into("<I", self.mm, vs.CTRL, 4 << 16)  # idle FUSECTRL
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                self.mm.close()  # raises BufferError if memoryview(bar.mm) was not released!
                return False

        def _fake_read_fuse_rows(rd, wr, idle, rows, timeout=0.2, stop=None):
            self.assertTrue(idle())
            return {r: want_words[r - 8] for r in rows}

        r_fd, w_fd = os.pipe()
        os.close(w_fd)
        with mock.patch.object(cardlock, "take", return_value=r_fd) as m_take,              mock.patch.object(vc, "cfg_dword", return_value=0x0002),              mock.patch.object(vc, "Bar0", _RealMmapBar0),              mock.patch.object(vs, "read_fuse_rows", side_effect=_fake_read_fuse_rows):
            got_did = ca.read_live_die_id_sha256(SYNTH_BDF)
        m_take.assert_called_once_with(cardlock.LOCK_PATH)
        self.assertEqual(got_did, want_did)
        # Decode off (COMMAND & 2 == 0) returns "" cleanly under cardlock without touching BAR0
        r_fd2, w_fd2 = os.pipe()
        os.close(w_fd2)
        with mock.patch.object(cardlock, "take", return_value=r_fd2) as m_take2,              mock.patch.object(vc, "cfg_dword", return_value=0x0000),              mock.patch.object(vc, "Bar0", side_effect=AssertionError("must not map BAR0 when decode off")):
            got_off = ca.read_live_die_id_sha256(SYNTH_BDF)
        m_take2.assert_called_once_with(cardlock.LOCK_PATH)
        self.assertEqual(got_off, "")

        # 2. Non---dry-run flash-vbios must HARD REFUSE whenever any offline test override flag is set
        with tempfile.TemporaryDirectory() as td:
            flasher, rom, bdir = self._setup_good_kit(td)
            mod_p = Path(td) / "modules"
            mod_p.write_text(CLEAN_MODULES, encoding="utf-8")
            for extra in (
                ["--modules-file", str(mod_p)],
                ["--device-hex", "0x20b5"],
                ["--class-hex", "0x030200"],
                ["--iomem-file", str(mod_p)],
                ["--lspci-file", str(mod_p)],
            ):
                rc = ca.main(argv=[
                    "flash-vbios", "--bdf", SYNTH_BDF, "--flasher", str(flasher), "--rom", str(rom),
                    "--backup-dir", str(bdir), "--card", "testcard", *extra,
                ])
                self.assertEqual(rc, 1, f"non-dry-run flash-vbios must refuse override {extra}")

    def test_a100_kit_fetch_autoload_img_sync_paste_explainer(self):
        import io as _io
        import struct as _st
        from unittest import mock

        # 1. fetch_a100_kit: refuses non-https, refuses SHA-256 mismatch, downloads + caches cleanly on match
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                ca.fetch_a100_kit(td, base_url="http://example.com/kit")

            fake_blobs = {
                fn: ("PAYLOAD-" + fn).encode("utf-8") for fn in ca.A100_KIT_FILES
            }
            patched_manifest = {
                fn: {"sha256": ca.sha256_bytes(blob), "mode": meta["mode"], "role": meta["role"]}
                for fn, (meta, blob) in ((fn, (ca.A100_KIT_FILES[fn], fake_blobs[fn])) for fn in ca.A100_KIT_FILES)
            }

            class _Resp:
                def __init__(self, data: bytes):
                    self._data = data
                def read(self):
                    return self._data
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False

            def _good_opener(req, timeout=60):
                fname = req.full_url.rsplit("/", 1)[-1]
                return _Resp(fake_blobs[fname])

            def _bad_opener(req, timeout=60):
                return _Resp(b"TAMPERED")

            with mock.patch.object(ca, "A100_KIT_FILES", patched_manifest):
                with self.assertRaises(ValueError):
                    ca.fetch_a100_kit(Path(td) / "bad", base_url="https://cmp.wiki/downloads/a100-kit", opener=_bad_opener)
                self.assertEqual(list((Path(td) / "bad").glob("*")), [], "tampered download must leave no partial files")

                res1 = ca.fetch_a100_kit(Path(td) / "good", base_url="https://cmp.wiki/downloads/a100-kit", opener=_good_opener)
                self.assertTrue(res1["ok"])
                self.assertTrue(all(v["status"] == "downloaded" for v in res1["files"].values()))
                # Second call uses verified cache
                res2 = ca.fetch_a100_kit(Path(td) / "good", base_url="https://cmp.wiki/downloads/a100-kit", opener=_bad_opener)
                self.assertTrue(all(v["status"] == "cached" for v in res2["files"].values()))

                # Autoload resolution discovers fetched kit cleanly without CLI/env args
                rp = ca.resolve_a100_paths("default", "c1", kit_dir=Path(td) / "good")
                self.assertEqual(rp["flasher"], str(Path(td) / "good" / ca.A100_KIT_FLASHER_NAME))
                self.assertEqual(rp["rom"], str(Path(td) / "good" / ca.A100_KIT_ROM_NAME))
                self.assertEqual(rp["nvflash"], str(Path(td) / "good" / ca.A100_KIT_NVFLASH_NAME))

        # 2. patch_ifr target_pci_did=0x20B5 updates ONLY IMG+24 (0x20C2 -> 0x20B5) and preserves every other object
        # Build synthetic IFR with a valid 64-byte IMG object at did=0x20C2
        img_obj = bytearray(b"IMG\x01\x00\x40\x00\x00" + b"1001.0108.01.02\x00" + bytes(40))
        _st.pack_into("<HHHH", img_obj, 24, 0x20C2, 0x10DE, 0x1585, 0x10DE)
        base_ifr = bytearray(_make_synthetic_ifr(include_een=False, include_ecc=False))
        # Append IMG object into next free directory slot of synthetic IFR
        orig_objs = ca.parse_ifr(bytes(base_ifr))
        img_off = len(base_ifr)
        slot = 14 + 5 * (len(orig_objs) - 1)
        base_ifr[slot:slot + 5] = _st.pack("<3sH", b"IMG", img_off)
        base_ifr.extend(img_obj)
        patched_20b5, changes = ca.patch_ifr(bytes(base_ifr), enable_ecc=True, target_pci_did=0x20B5)
        self.assertIn("IMG(did->0x20b5)", changes)
        self.assertIn("EEN", changes)
        self.assertIn("ECC", changes)
        pobjs = ca.parse_ifr(patched_20b5)
        self.assertEqual(_st.unpack_from("<H", pobjs[b"IMG"], 24)[0], 0x20B5)
        self.assertEqual(_st.unpack_from("<H", pobjs[b"IMG"], 28)[0], 0x1585)
        self.assertTrue(ca.een_is_enabled(pobjs[b"EEN"]))

        # 2b. patch_ifr refuses unexpected IMG+24 device ID or non-0x10DE vendor ID at IMG+26
        bad_did_ifr = bytearray(base_ifr)
        _st.pack_into("<HH", bad_did_ifr, img_off + 24, 0x1234, 0x10DE)
        with self.assertRaises(ValueError):
            ca.patch_ifr(bytes(bad_did_ifr), enable_ecc=True, target_pci_did=0x20B5)
        bad_vid_ifr = bytearray(base_ifr)
        _st.pack_into("<HH", bad_vid_ifr, img_off + 24, 0x20C2, 0x10DF)
        with self.assertRaises(ValueError):
            ca.patch_ifr(bytes(bad_vid_ifr), enable_ecc=True, target_pci_did=0x20B5)

        # 2c. probe_bench_a100_recovery refuses when multiple GA100 cards match with no explicit --bdf
        class _FakeCimp:
            @staticmethod
            def bench_env(profile, eff, cards):
                return (None, {}, [])
            @staticmethod
            def shell_q(s):
                return "'" + str(s) + "'"
        sep = "__CIMP_REC_SEP__"
        multi_out = f"0000:01:00.0\n0000:0c:00.0\n{sep}\n\n{sep}\n\n{sep}\n"
        single_out = f"0000:0c:00.0\n{sep}\n0x20b5\n{sep}\n0x1585\n{sep}\n\tRegion 1: Memory at 0 [size=64M]\n"
        with mock.patch.object(ca.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=multi_out, stderr="")):
            rmulti = ca.probe_bench_a100_recovery(_FakeCimp, "default", {}, {}, bdf="")
            self.assertFalse(rmulti["ok"])
            self.assertTrue(rmulti.get("multi_card"))
            self.assertEqual(rmulti.get("bdfs"), ["0000:01:00.0", "0000:0c:00.0"])
        with mock.patch.object(ca.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=single_out, stderr="")):
            rone = ca.probe_bench_a100_recovery(_FakeCimp, "default", {}, {}, bdf="")
            self.assertTrue(rone["ok"])
            self.assertTrue(rone["in_recovery_mode"])
            self.assertEqual(rone["bdf"], "0000:0c:00.0")

        # 3. cimp_ui bracketed paste swallow + STAGE2_EXPLAIN completeness
        import cimp_ui as ui
        class _PasteScr:
            def __init__(self, seq):
                self._seq = list(seq)
            def getch(self):
                return self._seq.pop(0) if self._seq else -1
            def nodelay(self, flag):
                pass
            def timeout(self, ms):
                pass
        paste_seq = [27] + [ord(c) for c in "[200~q\ns\n"] + [27] + [ord(c) for c in "[201~"] + [ord("x")]
        pscr = _PasteScr(paste_seq)
        self.assertEqual(ui._read_key_no_paste(pscr), ui._PASTE_SWALLOWED)
        self.assertEqual(ui._read_key_no_paste(pscr), ord("x"))

        for req_k in ("compute", "memory", "pcie", "sys_pipe", "nvdec", "nvjpg_ofa",
                      "speed_select", "reconfig", "col_fp64", "col_ecc", "col_row_remap",
                      "a100_devid", "nvlink", "col_opengl", "pcie_magic_d"):
            self.assertIn(req_k, ui.STAGE2_EXPLAIN, f"STAGE2_EXPLAIN missing {req_k}")

    def test_pty_bracketed_paste_remote_backup_bar1_and_stage7(self):
        import pty as _pty
        import select as _sel
        import subprocess as _sub
        import time
        from unittest import mock
        import cimp_ui as ui

        # 1. Real PTY curses test: ESC[200~GO 336\nESC[201~ must NOT cancel or leak
        child_code = (
            "import curses, json, os, sys\n"
            "sys.path.insert(0, os.path.abspath('tools/cimp'))\n"
            "import cimp_ui as ui\n"
            "def _run(scr):\n"
            "    v1 = ui._prompt_line(scr, 'TestPrompt')\n"
            "    scr.nodelay(True)\n"
            "    leaked = []\n"
            "    for _ in range(16):\n"
            "        c = scr.getch()\n"
            "        if c == -1: break\n"
            "        leaked.append(c)\n"
            "    scr.nodelay(False)\n"
            "    v2 = ui._prompt_line(scr, 'EscPrompt')\n"
            "    return {'v1': v1, 'leaked': leaked, 'v2': v2}\n"
            "res = curses.wrapper(_run)\n"
            "with open(sys.argv[1], 'w') as fh: json.dump(res, fh)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            out_json = os.path.join(td, "pty_res.json")
            master_fd, slave_fd = _pty.openpty()
            env = dict(os.environ, TERM="xterm-256color", ESCDELAY="25")
            proc = _sub.Popen(
                [sys.executable, "-c", child_code, out_json],
                stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
                cwd=os.getcwd(), env=env, close_fds=True,
            )
            os.close(slave_fd)
            def _wait_pty(needle: bytes, timeout: float = 8.0) -> bytes:
                buf = b""
                end = time.monotonic() + timeout
                while time.monotonic() < end:
                    if needle in buf:
                        return buf
                    rem = max(0.02, end - time.monotonic())
                    if _sel.select([master_fd], [], [], min(0.1, rem))[0]:
                        try:
                            chunk = os.read(master_fd, 4096)
                            if not chunk:
                                break
                            buf += chunk
                        except OSError:
                            break
                return buf

            try:
                # Wait until _prompt_line has called curses.flushinp() and rendered TestPrompt
                got_p1 = _wait_pty(b"TestPrompt")
                self.assertIn(b"TestPrompt", got_p1)
                # Send bracketed paste containing a newline (must NOT cancel or auto-submit)
                os.write(master_fd, b"\x1b[200~GO 336\n\x1b[201~")
                got_paste = _wait_pty(b"GO 336")
                self.assertIn(b"GO 336", got_paste)
                # Manual Enter submits "GO 336"
                os.write(master_fd, b"\r")
                got_p2 = _wait_pty(b"EscPrompt")
                self.assertIn(b"EscPrompt", got_p2)
                # Standalone ESC still cancels the second prompt
                os.write(master_fd, b"\x1b")
                deadline = time.monotonic() + 8.0
                while proc.poll() is None and time.monotonic() < deadline:
                    if _sel.select([master_fd], [], [], 0.1)[0]:
                        try:
                            os.read(master_fd, 4096)
                        except OSError:
                            break
                proc.wait(timeout=3)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except Exception:
                        proc.kill()
                        try:
                            proc.wait(timeout=2)
                        except Exception:
                            pass
                try:
                    os.close(master_fd)
                except OSError:
                    pass
            self.assertEqual(proc.returncode, 0)
            res = json.loads(Path(out_json).read_text(encoding="utf-8"))
            self.assertEqual(res["v1"], "GO 336")
            self.assertEqual(res["leaked"], [])
            self.assertEqual(res["v2"], "")

        # 2. Slow paste resets idle timeout on each byte instead of leaking its tail
        class _SlowPasteScr:
            def __init__(self):
                self.seq = [ord(c) for c in "[200~"] + [ord("A"), -1, ord("B"), -1, ord("C")] + [27] + [ord(c) for c in "[201~"] + [ord("Z")]
            def getch(self):
                if not self.seq:
                    return -1
                c = self.seq.pop(0)
                if c == -1:
                    time.sleep(0.03)
                return c
            def nodelay(self, f):
                pass
            def timeout(self, ms):
                pass
        sscr = _SlowPasteScr()
        is_p, payload = ui._consume_bracketed_paste(sscr, idle_s=0.05, total_s=1.0, restore_timeout=1000)
        self.assertTrue(is_p)
        self.assertEqual(bytes(payload), b"ABC")
        self.assertEqual(sscr.getch(), ord("Z"))

        # 3. BAR1 alone distinguishes recovery vs active A100 VBIOS even if subsys stays 0x1585
        class _FakeCimp:
            @staticmethod
            def bench_env(profile, eff, cards):
                return (None, {}, [])
            @staticmethod
            def shell_q(s):
                return "'" + str(s) + "'"
        sep = "__CIMP_REC_SEP__"
        active_1585 = f"0000:0c:00.0\n{sep}\n0x20b5\n{sep}\n0x1585\n{sep}\n\tRegion 1: Memory at 0 [size=128G]\n"
        with mock.patch.object(ca.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=active_1585, stderr="")):
            r_act = ca.probe_bench_a100_recovery(_FakeCimp, "default", {}, {}, bdf="")
            self.assertTrue(r_act["ok"])
            self.assertFalse(r_act["in_recovery_mode"])
            self.assertTrue(r_act["a100_vbios_active"])

        # 4. run_remote_a100_backup: refuses 0x20b5, pulls & verifies 0600 backup on 0x20c2, caches on re-run
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            snap_p = td_p / "c2-cold.json"
            snap_obj = _make_post_green_ext_synth_snap()
            snap_p.write_text(json.dumps(snap_obj), encoding="utf-8")
            exp_die = ca.die_id_sha256_from_snapshot(snap_p)
            fake_nv = td_p / "nvflash"
            fake_nv.write_bytes(b"\x7fELF" + bytes(60))
            fake_nv.chmod(0o700)
            bdir = td_p / "backups" / "c2"

            # Refuse when card is already 0x20b5
            with mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "bdf": "0000:0c:00.0", "pci_did": "0x20b5"}):
                with self.assertRaises(ValueError):
                    ca.run_remote_a100_backup(_FakeCimp, "default", {"bench_host": "bench"}, {}, card_label="c2", snap_path=str(snap_p), nvflash_path=str(fake_nv), backup_dir=str(bdir))

            # Prepare realistic remote files that mocked scp pulls back
            rem_dir = td_p / "remote_out"
            rem_dir.mkdir()
            (rem_dir / "c2-stock.rom").write_bytes(b"\x55\xaa" + bytes(ca.MIN_STOCK_ROM_BYTES))
            (rem_dir / "c2-stock.ifr").write_bytes(_make_synthetic_ifr(include_een=False, include_ecc=False))
            ca.create_backup_manifest(rem_dir, "c2-stock.rom", "c2-stock.ifr", card="c2", bdf="0000:0c:00.0", pci_did="0x20c2", die_id_sha256=exp_die)

            def _fake_sub(cmd, **kw):
                if cmd[0] == "scp" and cmd[-2].startswith("cimp-bench:"):
                    fname = cmd[-2].rsplit("/", 1)[-1]
                    Path(cmd[-1]).write_bytes((rem_dir / fname).read_bytes())
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "bdf": "0000:0c:00.0", "pci_did": "0x20c2"}), \
                 mock.patch.object(ca.subprocess, "run", side_effect=_fake_sub):
                r1 = ca.run_remote_a100_backup(_FakeCimp, "default", {"bench_host": "bench"}, {}, card_label="c2", snap_path=str(snap_p), nvflash_path=str(fake_nv), backup_dir=str(bdir))
                self.assertTrue(r1["ok"])
                self.assertFalse(r1["cached"])
                # Second call uses verified local cache without touching bench
                r2 = ca.run_remote_a100_backup(_FakeCimp, "default", {"bench_host": "bench"}, {}, card_label="c2", snap_path=str(snap_p), nvflash_path=str(fake_nv), backup_dir=str(bdir))
                self.assertTrue(r2["ok"])
                self.assertTrue(r2["cached"])

        # 5. Stage 2 hotkey bar fits within 80 cols + Stage 7 hides [F] when a100_vbios_active + [F] catches SystemExit & toggles paste
        self.assertLessEqual(len("[Spc]Tog [A]Core [Y]Yel [R]Red [M]HBM [Enter]Lock->3 [Bksp]Bk [?]Help [Q]Quit"), 79)
        self.assertLessEqual(len("[Spc]Tog [A]Grn [Y]Yel [R]A100 [D]Kit [K]Bkup [Enter]Lock->3 [?]Help [Q]Quit"), 79)
        self.assertNotIn("lack NVLink fingers", ui.STAGE2_EXPLAIN["nvlink"][2])
        self.assertNotIn("lane training", ui.STAGE2_EXPLAIN["col_ecc"][2])
        self.assertNotIn("serdes", ui.STAGE2_EXPLAIN["pcie_magic_d"][2])
        self.assertIn("sets the DP speed-select undo bit", ui.STAGE2_EXPLAIN["col_fp64"][2])

        # Missing Region 1 in lspci -vv -> unknown (NOT recovery mode, NOT active)
        missing_bar1 = f"0000:0c:00.0\n{sep}\n0x20b5\n{sep}\n0x1533\n{sep}\n(lspci failed)\n"
        with mock.patch.object(ca.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=missing_bar1, stderr="")):
            r_unk = ca.probe_bench_a100_recovery(_FakeCimp, "default", {}, {}, bdf="")
            self.assertTrue(r_unk["ok"])
            self.assertFalse(r_unk["bar1_known"])
            self.assertIsNone(r_unk["bar1_gib"])
            self.assertFalse(r_unk["in_recovery_mode"])
            self.assertFalse(r_unk["a100_vbios_active"])

        # PCIe link down (header type 7f / rev ff) -> clean refusal telling operator to Cold Cycle
        link_down_vv = f"0000:01:00.0\n{sep}\n0x20c2\n{sep}\n0x1585\n{sep}\n01:00.0 3D controller (rev ff) (prog-if ff)\n\t!!! Unknown header type 7f\n"
        with mock.patch.object(ca.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=link_down_vv, stderr="")):
            r_ld = ca.probe_bench_a100_recovery(_FakeCimp, "default", {}, {}, bdf="")
            self.assertFalse(r_ld["ok"])
            self.assertTrue(r_ld.get("link_down"))
            self.assertIn("Cold Cycle", r_ld.get("error", ""))

        # Delayed first '[' after ESC still recognized within 30ms, and truncated paste calls curses.flushinp()
        class _DelayedTruncPasteScr:
            def __init__(self):
                self.seq = [-1, ord("["), ord("2"), ord("0"), ord("0"), ord("~"), ord("X")]
            def getch(self):
                return self.seq.pop(0) if self.seq else -1
            def nodelay(self, f): pass
            def timeout(self, ms): pass
        dscr = _DelayedTruncPasteScr()
        with mock.patch.object(ui.curses, "flushinp") as m_fl:
            is_dp, dp_pay = ui._consume_bracketed_paste(dscr, idle_s=0.02, total_s=0.1, restore_timeout=1000)
        self.assertTrue(is_dp)
        self.assertEqual(bytes(dp_pay), b"X")
        self.assertEqual(m_fl.call_count, 1)

        # 6. Stage 7 [F] catches SystemExit without exiting curses and toggles bracketed paste around endwin
        import cimp as cimp_mod
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg_p = td_p / "config.json"
            snap_p = td_p / "c2-cold.json"
            snap_p.write_text(json.dumps(_make_post_green_ext_synth_snap()), encoding="utf-8")
            with mock.patch.dict(os.environ, {"CIMP_CONFIG": str(cfg_p)}):
                cimp_mod.save_file({
                    "version": 1, "default_profile": "default",
                    "profiles": {"default": {"bench_host": "bench.invalid", "bench_mac": "00:00:5e:00:00:01", "power": "manual", "card": "c2", "log_dir": str(td_p / "logs")}},
                })
                st7 = ui.UIState(cimp_mod, "default", card_label="c2", snap_path=str(snap_p), start_stage=7)
                st7.a100_recovery_state = {"ok": True, "is_20b5": True, "in_recovery_mode": True, "a100_vbios_active": False, "bar1_gib": 0.0625}

                class _FakeScr7:
                    def __init__(self, keys):
                        self._keys = list(keys)
                        self.drawn = []
                    def getmaxyx(self):
                        return (36, 120)
                    def erase(self): pass
                    def refresh(self): pass
                    def keypad(self, f): pass
                    def timeout(self, ms): pass
                    def nodelay(self, f): pass
                    def addnstr(self, y, x, s, n, *a):
                        self.drawn.append(str(s)[:n])
                    def getch(self):
                        return self._keys.pop(0) if self._keys else ord("q")

                scr7 = _FakeScr7([ord("f"), ord("q")])
                paste_events = []
                fake_paths = {"flasher": str(snap_p), "rom": str(snap_p), "nvflash": str(snap_p), "backup_dir": str(td_p)}
                with mock.patch.object(ui.curses, "noecho"), \
                     mock.patch.object(ui.curses, "cbreak"), \
                     mock.patch.object(ui.curses, "curs_set"), \
                     mock.patch.object(ui.curses, "has_colors", return_value=False), \
                     mock.patch.object(ui.curses, "flushinp"), \
                     mock.patch.object(ui.curses, "endwin") as m_ew, \
                     mock.patch.object(ui, "_ui_tick"), \
                     mock.patch.object(ui, "_set_bracketed_paste", side_effect=paste_events.append), \
                     mock.patch.object(ca, "resolve_a100_paths", return_value=fake_paths), \
                     mock.patch.object(ca, "run_remote_a100_flash", side_effect=SystemExit("ssh timeout boom")):
                    rc7 = ui._curses_loop(scr7, st7)
                self.assertEqual(rc7, 0)
                self.assertEqual(m_ew.call_count, 1)
                self.assertEqual(paste_events, [False, True])
                self.assertIn("ssh timeout boom", st7.status_msg)

                # Once a100_vbios_active is True, Stage 7 hides [F]FlashA100 and shows A100 VBIOS ACTIVE
                st7.a100_recovery_state = {"ok": True, "is_20b5": True, "in_recovery_mode": False, "a100_vbios_active": True, "bar1_gib": 128.0}
                scr7b = _FakeScr7([ord("q")])
                with mock.patch.object(ui.curses, "noecho"), \
                     mock.patch.object(ui.curses, "cbreak"), \
                     mock.patch.object(ui.curses, "curs_set"), \
                     mock.patch.object(ui.curses, "has_colors", return_value=False), \
                     mock.patch.object(ui, "_ui_tick"), \
                     mock.patch.object(st7, "plan_targets_a100_devid", return_value=True):
                    ui._curses_loop(scr7b, st7)
                joined = "\n".join(scr7b.drawn)
                self.assertIn("A100 VBIOS ACTIVE", joined)
                self.assertNotIn("[F]FlashA100", joined)

    def test_preflight_pass_and_every_hard_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            flasher, rom, bdir = self._setup_good_kit(td)
            ok_res = ca.run_preflight(
                bdf=SYNTH_BDF,
                flasher=str(flasher),
                rom=str(rom),
                backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM,
                lspci_vv_text=GOOD_LSPCI_VV,
                modules_text=CLEAN_MODULES,
                sys_module_nvidia=False,
                bound_driver="",
                class_hex="0x030200",
                list_output="NVIDIA display adapters present in system:\n <0> GA100 (10DE,20C2,10DE,1513) S:00,B:FE,D:00,F:00\n",
                version_output=GOOD_NVFLASH_VERSION,
                check_list=True,
            )
            self.assertTrue(ok_res["ok"], ok_res["errors"])

            # 1. Small (< 128 GiB) MMIO window -> REFUSED
            r_mmio = ca.run_preflight(
                bdf=SYNTH_BDF, flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=SMALL_IOMEM, lspci_vv_text=GOOD_LSPCI_VV, modules_text=CLEAN_MODULES,
                sys_module_nvidia=False, bound_driver="", class_hex="0x030200",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertFalse(r_mmio["ok"])
            self.assertTrue(any("128" in e or "MMIO" in e for e in r_mmio["errors"]))

            # 2. Missing Physical Resizable BAR -> REFUSED
            r_rebar = ca.run_preflight(
                bdf=SYNTH_BDF, flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM, lspci_vv_text=NO_REBAR_LSPCI_VV, modules_text=CLEAN_MODULES,
                sys_module_nvidia=False, bound_driver="", class_hex="0x030200",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertFalse(r_rebar["ok"])
            self.assertTrue(any("Resizable BAR" in e for e in r_rebar["errors"]))

            # 3. Loaded nvidia module -> REFUSED
            r_drv = ca.run_preflight(
                bdf=SYNTH_BDF, flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM, lspci_vv_text=GOOD_LSPCI_VV, modules_text=DIRTY_MODULES,
                sys_module_nvidia=True, bound_driver="", class_hex="0x030200",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertFalse(r_drv["ok"])
            self.assertTrue(any("nvidia" in e.lower() for e in r_drv["errors"]))

            # 4. Non-0x0302 PCI class -> REFUSED
            r_cls = ca.run_preflight(
                bdf=SYNTH_BDF, flasher=str(flasher), rom=str(rom), backup_dir=str(bdir),
                iomem_text=GOOD_IOMEM, lspci_vv_text=GOOD_LSPCI_VV, modules_text=CLEAN_MODULES,
                sys_module_nvidia=False, bound_driver="", class_hex="0x030000",
                version_output=GOOD_NVFLASH_VERSION,
            )
            self.assertFalse(r_cls["ok"])
            self.assertTrue(any("0x0302" in e for e in r_cls["errors"]))

            # 5. Windows .exe PE flasher -> REFUSED
            win_exe = _make_fake_pe_exe(Path(td) / "nvflashk.exe")
            ok_pe, msg_pe = ca.verify_flasher_elf(win_exe)
            self.assertFalse(ok_pe)
            self.assertIn("Windows PE", msg_pe)

            # 6. OC payload / non-0x20B5 / unsigned ROM -> REFUSED
            oc_path = Path(td) / "a100_oc.payload.bin"
            oc_path.write_bytes(b"\x55\xaa" + b"\x00" * 1024)
            r_oc = ca.verify_target_rom(flasher, oc_path, version_output=OC_UNSUPPORTED_VERSION)
            self.assertFalse(r_oc["ok"])
            r_bad_did = ca.verify_target_rom(flasher, rom, version_output=BAD_DID_NVFLASH_VERSION)
            self.assertFalse(r_bad_did["ok"])
            r_uns = ca.verify_target_rom(flasher, rom, version_output=UNSIGNED_NVFLASH_VERSION)
            self.assertFalse(r_uns["ok"])

            # 7. Tampered backup SHA-256 -> REFUSED
            (bdir / "stock-cmp.ifr").write_bytes(b"TAMPERED")
            bk_bad = ca.verify_backup_dir(bdir)
            self.assertFalse(bk_bad["ok"])
            self.assertIn("SHA-256", bk_bad["error"])

    def test_cimp_burn_auto_preflight_gate_blocks_20b5_and_allows_20c2_rollback(self):
        snap_pg = _make_post_green_ext_synth_snap()
        st, plan_20b5, _, det = _export_and_check(
            snap_pg,
            {"speed_select": True, "reconfig": True, "a100_devid": True},
            allow_red_groups=["speed_select", "reconfig", "a100_devid"],
        )
        self.assertEqual(st, "ok", det)

        # Missing flasher/rom/backup_dir -> MUST refuse before burning 0x20B5!
        pf_fail = cb.check_a100_preflight_for_burn(plan_20b5, check_host=False)
        self.assertTrue(pf_fail["required"])
        self.assertFalse(pf_fail["ok"])
        self.assertGreaterEqual(len(pf_fail["errors"]), 3)

        # Rollback plan (0x20C2) MUST NOT require A100 VBIOS preflight!
        plan_rb = {"groups": ["a100_devid"], "devid_target": 0x20C2, "records": [{"chain": 2, "block": 37, "new": 0x4184}]}
        pf_rb = cb.check_a100_preflight_for_burn(plan_rb, check_host=False)
        self.assertFalse(pf_rb["required"])
        self.assertTrue(pf_rb["ok"])

    def test_synthetic_inforom_patch_and_oc_payload_inspect(self):
        stock_ifr = _make_synthetic_ifr(include_een=False, include_ecc=False)
        orig_objs = ca.parse_ifr(stock_ifr)
        self.assertIn(b"RRL", orig_objs)
        self.assertNotIn(b"EEN", orig_objs)
        self.assertNotIn(b"ECC", orig_objs)

        patched, changes = ca.patch_ifr(stock_ifr, enable_ecc=True)
        self.assertTrue(changes)
        new_objs = ca.parse_ifr(patched)
        self.assertIn(b"EEN", new_objs)
        self.assertIn(b"ECC", new_objs)
        self.assertTrue(ca.een_is_enabled(new_objs[b"EEN"]))
        for k in (b"BRD", b"OBD", b"RRL", b"RPR"):
            self.assertEqual(new_objs[k], orig_objs[k], f"{k!r} object altered")

        # Synthetic OC payload inspection
        with tempfile.TemporaryDirectory() as td:
            spi = bytearray(b"\xff" * (0x5E00 + 0x42400))
            spi[0:4] = b"NVGI"
            payload = bytearray(b"\x00" * 0x42400)
            payload[0:2] = b"\x55\xaa"
            payload[0x03EBF6] = 0xAA  # synthetic boost table patch byte
            struct.pack_into("<h", payload, 0x041D67, -1000)
            struct.pack_into("<h", payload, 0x041D69, 1000)
            spi[0x5E00:0x5E00 + 0x42400] = payload
            # Make base SPI have stock bytes so OC diff matches boost + clock-offset expectations
            spi[0x5E00 + 0x03EBF6] = 0x55
            struct.pack_into("<h", spi, 0x5E00 + 0x041D67, 0)
            struct.pack_into("<h", spi, 0x5E00 + 0x041D69, 0)

            p_spi = Path(td) / "full_spi.rom"
            p_oc = Path(td) / "a100_oc.payload.bin"
            p_spi.write_bytes(bytes(spi))
            p_oc.write_bytes(bytes(payload))

            info = ca.inspect_oc_payload(p_oc, p_spi)
            self.assertTrue(info["ok"], info.get("error"))
            self.assertFalse(info["spi_flash_allowed"])
            self.assertEqual(info["clock_offset_limits_mhz"]["min"], -1000)
            self.assertEqual(info["clock_offset_limits_mhz"]["max"], 1000)
            self.assertIn("NVreg_RegistryDwords", info["install_snippet"])


class TestRedStage2Tui(unittest.TestCase):
    def test_tui_red_unlock_preset_and_plan_lock(self):
        with tempfile.TemporaryDirectory() as td:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = td
            try:
                p_inc = os.path.join(td, "inc.json")
                p_pg = os.path.join(td, "pg.json")
                Path(p_inc).write_text(Path(SYNTH_SNAP_PATH).read_text(encoding="utf-8"), encoding="utf-8")
                snap_pg = _make_post_green_ext_synth_snap()
                Path(p_pg).write_text(json.dumps(snap_pg), encoding="utf-8")

                # 1. Incomplete Green (stock cold snapshot) now allows Red unlock for 1-shot Green+Yellow+Red+A100,
                #    while a UIState without any snapshot loaded still refuses unlock_red().
                st_empty = cui.UIState(cimp_mod, "default")
                self.assertFalse(st_empty.red_unlock_ready()[0])
                self.assertFalse(st_empty.unlock_red()[0])
                st_inc = cui.UIState(cimp_mod, "default", snap_path=p_inc)
                st_inc.load_snapshot(p_inc)
                self.assertTrue(st_inc.red_unlock_ready()[0])
                ok_u, _ = st_inc.unlock_red()
                self.assertTrue(ok_u)
                self.assertTrue(st_inc.red_unlocked)
                self.assertEqual(st_inc.selected_red_groups(), [])

                # 2. Complete Green -> zero-ceremony unlock_red() unlocks Red directly (no ENABLE RED typed string!)
                st = cui.UIState(cimp_mod, "default", snap_path=p_pg)
                st.load_snapshot(p_pg)
                self.assertTrue(st.red_unlock_ready()[0])
                ok_u2, _ = st.unlock_red()
                self.assertTrue(ok_u2)
                self.assertTrue(st.red_unlocked)
                # All Red items start OFF by default
                self.assertEqual(st.selected_red_groups(), [])
                keys = [x["key"] for x in st.ext_fuses]
                for rk in cp.RED_GROUPS:
                    self.assertIn(rk, keys)
                # a100_magic stays permanently LOCKED
                magic = [x for x in st.ext_fuses if x["key"] == "a100_magic"][0]
                self.assertFalse(magic["burnable"])

                # 3. [R] Red A100 preset computes valid preview + locks & cross-checks cleanly
                ok_p, msg_p = st.enable_red_a100_preset()
                self.assertTrue(ok_p, msg_p)
                self.assertIsNotNone(st.preview)
                self.assertEqual(st.preview["state"], "ok", st.preview.get("detail"))
                self.assertEqual(len(st.preview["plan"]["column_writes"]), 6)

                # 4. Individual Red toggle works directly with Space (no extra confirmation ceremony)
                idx_nvl = keys.index("nvlink")
                st.fuse_cursor = idx_nvl
                ok_t, msg_t = st.toggle_fuse_at_cursor()
                self.assertTrue(ok_t, msg_t)
                self.assertTrue(st.groups["nvlink"])
                self.assertEqual(st.preview["state"], "ok", st.preview.get("detail"))

                # 5. Lock plan locally (writes + runs vb.cmd_check Python + Node cross-check)
                st.plan_path = os.path.join(td, "red-plan.json")
                locked = st.lock_plan_and_brief(sync_bench=False)
                self.assertTrue(locked, "\n".join(st.activity[-5:]))
                self.assertTrue(os.path.isfile(st.plan_path))
                self.assertIn("a100_devid", st.prehunt_brief["groups"])
                self.assertEqual(len(st.prehunt_brief["column_writes"]), 6)
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg

    def test_tui_oneshot_all_a100_preset_on_stock_card_and_b29_skip(self):
        """Stage 2 [R] -> ALL selects 1-shot Green+Yellow+Red+A100 on a stock pre-Green card,
        auto-skipping col_ecc/col_row_remap on a b29=1 ECC-kill die."""
        import subprocess
        import cimp as cimp_mod
        import cimp_ui as cui

        def _make_stock_pre_green_ext(b29_kill: bool = False) -> dict:
            base = json.loads(Path(SYNTH_SNAP_PATH).read_text(encoding="utf-8"))
            snap_parsed = fc.load_snapshot(base)
            otp = {r: snap_parsed["rows"][r] for r in range(512)}
            last_used = max(r for r in range(fc.FF_ROW_MIN, fc.FF_ROW_MAX + 1) if otp[r] != 0)
            nxt = last_used + 1
            for w in (_ff_word(2, 78, 0xDB6D), _ff_word(2, 79, (0x2D << 8) | 0xB6), _ff_word(1, 26, 0x0101)):
                otp[nxt] = w
                nxt += 1
            otp[6] = 0xB6500003 if b29_kill else 0x86500003
            otp[7] = 0xB6500003 if b29_kill else 0x86500003
            otp[48] = 0x000FDFD6
            otp[49] = 0xA62FDFD6
            ext_regs = {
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
            base["regs"].update(ext_regs)
            watch = list(base.get("row_read_watch") or [])
            for k in ext_regs:
                if k not in watch:
                    watch.append(k)
            base["row_read_watch"] = watch
            base.setdefault("per_gpc", {})["tpc_reconfig"] = ["0x00000000"] * 8
            return _simulate_cold_boot_snapshot(base, otp)

        with tempfile.TemporaryDirectory() as td:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = td
            try:
                # 1. Clean (0,0) stock card: [R] -> ALL selects all Green + Yellow + Red A100 in 1 shot
                p_stock = os.path.join(td, "stock-clean.json")
                Path(p_stock).write_text(json.dumps(_make_stock_pre_green_ext(b29_kill=False)), encoding="utf-8")
                sw_clean = os.path.join(td, "stock-clean-media-sweep.json")
                subprocess.run([
                    sys.executable, os.path.join(REPO, "tools", "burn", "media_sweep.py"),
                    "--snap", p_stock, "--out", sw_clean,
                    "--owner-attest", "--selected", "--card", "s1",
                    "--nvdec-mask", "0", "--nvjpg-ofa", "0",
                ], check=True, capture_output=True)

                st = cui.UIState(cimp_mod, "default", card_label="s1", snap_path=p_stock)
                st.load_snapshot(p_stock)
                self.assertTrue(st.unlock_red()[0])
                ok_all, msg_all = st.enable_red_a100_preset(include_yellow=True, media_sweep_path=sw_clean)
                self.assertTrue(ok_all, msg_all)
                for g in ("compute", "memory", "pcie", "sys_pipe", "nvdec", "nvjpg_ofa",
                          "speed_select", "reconfig", "col_fp64", "col_ecc", "col_row_remap", "a100_devid"):
                    self.assertTrue(st.groups.get(g), f"expected {g} selected in 1-shot ALL")
                self.assertEqual(st.preview["state"], "ok", st.preview.get("detail"))
                self.assertEqual(len(st.preview["plan"]["column_writes"]), 6)
                st.plan_path = os.path.join(td, "oneshot-all-plan.json")
                self.assertTrue(st.lock_plan_and_brief(sync_bench=False), "\n".join(st.activity[-5:]))
                self.assertIn("a100_devid", st.prehunt_brief["groups"])
                self.assertIn("compute", st.prehunt_brief["groups"])
                self.assertIn("sys_pipe", st.prehunt_brief["groups"])
                # Item 5: (2,39) lists only disable_gen3_speed_bit9, NOT unchanged pcie_devidb
                rec_239 = [r for r in st.preview["plan"]["records"] if r["chain"] == 2 and r["block"] == 39]
                self.assertEqual(len(rec_239), 1)
                self.assertIn("disable_gen3_speed_bit9", rec_239[0]["fields"])
                self.assertNotIn("pcie_devidb", rec_239[0]["fields"])
                # Item 1: real FakeCard session burns Green/Yellow FF -> 6 Column writes -> Red FF (DEVIDA dead last!)
                p_obj = json.loads(Path(st.plan_path).read_text(encoding="utf-8"))
                p_l = fc.load_plan(p_obj)
                s_l = fc.load_snapshot(json.loads(Path(p_stock).read_text(encoding="utf-8")))
                c_res = fc.check_plan(s_l, p_l, allowed_groups=set(p_l["allow_extended_groups"]) | set(p_l["allow_red_groups"]))
                self.assertEqual(c_res["errors"], [], c_res)
                f_card = FakeCard({r: s_l["rows"][r] for r in range(512)})
                j_p = os.path.join(td, "oneshot-a100.jsonl")
                rc_f = vb.session(fm.Bar0(f_card), p_l, s_l, c_res, "burn",
                                  log=noop, sleep=noop, clock=Clock(), journal=vb.Journal(j_p))
                self.assertEqual(rc_f, vb.RC_OK)
                evs = [json.loads(ln) for ln in Path(j_p).read_text().splitlines() if ln.strip()]
                seq_ev = [(e["event"], e.get("row")) for e in evs if e["event"] in ("program", "program-column")]
                col_idxs = [i for i, (ev, _) in enumerate(seq_ev) if ev == "program-column"]
                self.assertEqual(len(col_idxs), 6)
                self.assertGreater(col_idxs[0], 0)
                self.assertLess(col_idxs[-1], len(seq_ev) - 1)
                # Final 2 programmed records MUST be a100_devid blocks (2,37) and (2,38)
                devid_rows = [r["row"] for r in p_l["records"] if r["chain"] == 2 and r["block"] in (37, 38)]
                self.assertEqual([r for _, r in seq_ev[-2:]], devid_rows)

                # Item 6: Unchecking compute then calling preset logs auto-included pending Green group name
                st.groups["compute"] = False
                ok_re, msg_re = st.enable_red_a100_preset(include_yellow=False)
                self.assertTrue(ok_re, msg_re)
                self.assertIn("auto-included pending Green: compute", msg_re)

                # Item 3: Loading a different physical card die resets red_unlocked and clears Red groups!
                other_snap = _make_stock_pre_green_ext(b29_kill=False)
                other_snap["rows"][8] = "0xdeadbeef"
                p_other = os.path.join(td, "other-card.json")
                Path(p_other).write_text(json.dumps(other_snap), encoding="utf-8")
                self.assertTrue(st.red_unlocked)
                self.assertTrue(st.selected_red_groups())
                self.assertTrue(st.load_snapshot(p_other))
                self.assertFalse(st.red_unlocked)
                self.assertEqual(st.selected_red_groups(), [])

                # 2. b29=1 ECC-kill stock card: [R] -> ALL skips col_ecc & col_row_remap cleanly!
                p_b29 = os.path.join(td, "stock-b29.json")
                Path(p_b29).write_text(json.dumps(_make_stock_pre_green_ext(b29_kill=True)), encoding="utf-8")
                sw_b29 = os.path.join(td, "stock-b29-media-sweep.json")
                subprocess.run([
                    sys.executable, os.path.join(REPO, "tools", "burn", "media_sweep.py"),
                    "--snap", p_b29, "--out", sw_b29,
                    "--owner-attest", "--selected", "--card", "s2",
                    "--nvdec-mask", "0", "--nvjpg-ofa", "0",
                ], check=True, capture_output=True)

                st2 = cui.UIState(cimp_mod, "default", card_label="s2", snap_path=p_b29)
                st2.load_snapshot(p_b29)
                self.assertTrue(st2.unlock_red()[0])
                ok_b29, msg_b29 = st2.enable_red_a100_preset(include_yellow=True, media_sweep_path=sw_b29)
                self.assertTrue(ok_b29, msg_b29)
                self.assertFalse(st2.groups.get("col_ecc"))
                self.assertFalse(st2.groups.get("col_row_remap"))
                self.assertTrue(st2.groups.get("a100_devid"))
                self.assertTrue(st2.groups.get("compute"))
                self.assertEqual(st2.preview["state"], "ok", st2.preview.get("detail"))
                self.assertEqual(len(st2.preview["plan"]["column_writes"]), 2)  # col_fp64 only
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg


class TestRealArtifactsOptional(unittest.TestCase):
    def test_real_post_green_snapshot_full_otp_lifecycle(self):
        snap_path = os.environ.get("CIMP_RED_TEST_SNAP", "").strip()
        if not snap_path:
            self.skipTest("set CIMP_RED_TEST_SNAP to run real post-Green snapshot simulation")
        snap_pg = json.loads(Path(snap_path).read_text(encoding="utf-8"))

        # Step 1: Yellow (sys_pipe)
        st, y_plan, y_res, det = _export_and_check(snap_pg, {"sys_pipe": True})
        self.assertEqual(st, "ok", det)
        self.assertEqual(y_res["errors"], [])
        y_snap = fc.load_snapshot(snap_pg)
        y_card = FakeCard({r: y_snap["rows"][r] for r in range(512)})
        self.assertEqual(
            vb.session(fm.Bar0(y_card), y_plan, y_snap, y_res, "burn", log=noop, sleep=noop, clock=Clock()),
            vb.RC_OK,
        )
        snap_y = _simulate_cold_boot_snapshot(snap_pg, y_card.otp)

        # Step 2: Full Red + Column
        red_groups = [
            "speed_select", "reconfig", "nvlink",
            "col_fp64", "col_ecc", "col_row_remap", "a100_devid",
        ]
        gdict = {g: True for g in red_groups}
        st, r_plan, r_res, det = _export_and_check(snap_y, gdict, allow_red_groups=red_groups)
        self.assertEqual(st, "ok", det)
        self.assertEqual(r_res["errors"], [])

        words = [r["word"] for r in r_plan["records"]]
        self.assertIn(0x00001382, words)
        self.assertIn(0x2D0013C2, words)
        self.assertIn(0x00000681, words)
        self.assertIn(0x416A0942, words)
        self.assertIn(0x41EA0982, words)

        r_snap = fc.load_snapshot(snap_y)
        r_card = FakeCard({r: r_snap["rows"][r] for r in range(512)})
        self.assertEqual(
            vb.session(fm.Bar0(r_card), r_plan, r_snap, r_res, "burn", log=noop, sleep=noop, clock=Clock()),
            vb.RC_OK,
        )
        self.assertEqual(r_card.otp[48], 0x000FDFF6)
        self.assertEqual(r_card.otp[49], 0xA62FDFF6)
        self.assertEqual((r_card.otp[6] >> 27) & 3, 3)
        self.assertEqual((r_card.otp[7] >> 27) & 3, 3)
        self.assertEqual((r_card.otp[6] >> 29) & 1, 0)

        snap_red = _simulate_cold_boot_snapshot(snap_y, r_card.otp)
        self.assertEqual(snap_red["pci_did"], "0x20b5")

        with tempfile.TemporaryDirectory() as td:
            p_pre, p_plan, p_post = os.path.join(td, "pre.json"), os.path.join(td, "plan.json"), os.path.join(td, "post.json")
            Path(p_pre).write_text(json.dumps(snap_y), encoding="utf-8")
            Path(p_post).write_text(json.dumps(snap_red), encoding="utf-8")
            st_e, pbytes, _ = cp.run_fuseplan_export(Path(p_pre).read_bytes(), gdict, allow_red_groups=red_groups)
            self.assertEqual(st_e, "ok")
            Path(p_plan).write_bytes(pbytes)
            vlogs = []
            self.assertEqual(
                vb.cmd_verify(
                    argparse.Namespace(
                        plan=p_plan, snapshot=p_pre, after=p_post, allow_group=red_groups,
                        media_keep_off_nvdec=None, media_keep_off_nvjpg_ofa=None, media_sweep=None,
                    ),
                    log=vlogs.append,
                ),
                vb.RC_OK, "\n".join(vlogs),
            )

            # Step 3: Rollback to 0x20C2
            st_rb, rb_plan, rb_res, det_rb = _export_and_check(
                snap_red, {"a100_devid": True}, allow_red_groups=["a100_devid"], devid_target=0x20C2,
            )
            self.assertEqual(st_rb, "ok", det_rb)
            self.assertEqual(rb_res["errors"], [])
            self.assertEqual([r["word"] for r in rb_plan["records"]], [0x41840942, 0x41840982])
            rb_snap = fc.load_snapshot(snap_red)
            rb_card = FakeCard({r: rb_snap["rows"][r] for r in range(512)})
            self.assertEqual(
                vb.session(fm.Bar0(rb_card), rb_plan, rb_snap, rb_res, "burn", log=noop, sleep=noop, clock=Clock()),
                vb.RC_OK,
            )
            snap_rb = _simulate_cold_boot_snapshot(snap_red, rb_card.otp)
            self.assertEqual(snap_rb["pci_did"], "0x20c2")

    def test_real_saved_dumps_o79_upper_byte_preservation(self):
        dumps_dir = os.environ.get("CIMP_RED_TEST_DUMPS_DIR", "").strip()
        if not dumps_dir:
            self.skipTest("set CIMP_RED_TEST_DUMPS_DIR to sweep saved card dumps")
        checked = 0
        seen_uppers = set()
        for p in sorted(glob.glob(os.path.join(dumps_dir, "*.json"))):
            try:
                raw_obj = json.loads(Path(p).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            rows_arr = None
            if isinstance(raw_obj, dict) and isinstance(raw_obj.get("ff_rows"), dict):
                rows_arr = [0] * 512
                for k, v in raw_obj["ff_rows"].items():
                    idx = int(k)
                    if 0 <= idx < 512:
                        rows_arr[idx] = int(v, 0) if isinstance(v, str) else int(v)
            elif isinstance(raw_obj, dict) and isinstance(raw_obj.get("rows"), dict):
                try:
                    rows_arr = fc.load_snapshot(raw_obj, require_cold=False)["rows"]
                except ValueError:
                    continue
            else:
                continue
            blocks, bit5 = fc.replay(rows_arr)
            if bit5 is not None or (2, 78) not in blocks or (2, 79) not in blocks:
                continue
            o78, o79 = blocks[(2, 78)], blocks[(2, 79)]
            if o78 != 0xDB6D or (o79 & 0xFF) != 0xB6:
                continue
            rc_map = {blk: blocks[(1, blk)] for blk in range(24, 29) if blocks.get((1, blk), 0) != 0}
            # Project this card's real O78/O79/RECONFIG onto a Green-complete snapshot and verify both JS and Python
            post_g = _make_post_green_ext_synth_snap(o79_upper=(o79 >> 8) & 0xFF, reconfig_blocks=rc_map)
            st_r, rplan, rres, det_r = _export_and_check(
                post_g, {"speed_select": True, "reconfig": True},
                allow_red_groups=["speed_select", "reconfig"],
            )
            self.assertEqual(st_r, "ok", f"{os.path.basename(p)}: {det_r}")
            self.assertEqual(rres["errors"], [], f"{os.path.basename(p)}: {rres['errors']}")
            o79_recs = [r for r in rplan["records"] if (r["chain"], r["block"]) == (2, 79)]
            self.assertEqual(len(o79_recs), 1)
            self.assertEqual(o79_recs[0]["new"], o79 & 0xFF00, f"{os.path.basename(p)}: O79 upper byte mismatch")
            rc_recs = sorted(r["block"] for r in rplan["records"] if r["chain"] == 1 and 24 <= r["block"] <= 28)
            self.assertEqual(rc_recs, sorted(rc_map.keys()), f"{os.path.basename(p)}: dynamic reconfig blocks mismatch")
            seen_uppers.add((o79 >> 8) & 0xFF)
            checked += 1
        self.assertGreaterEqual(checked, 5, f"Expected multiple real dumps, checked {checked}")
        self.assertGreaterEqual(len(seen_uppers), 4, f"Expected diverse die-private O79 upper bytes, got {seen_uppers}")

    def test_real_inforom_round_trip(self):
        ifr_path = os.environ.get("CIMP_RED_TEST_IFR", "").strip()
        if not ifr_path:
            self.skipTest("set CIMP_RED_TEST_IFR to run real stock IFR round-trip test")
        stock = Path(ifr_path).read_bytes()
        orig = ca.parse_ifr(stock)
        self.assertIn(b"RRL", orig)

        with tempfile.TemporaryDirectory() as td:
            out_p = Path(td) / "patched.ifr"
            rc = ca.main(argv=["patch-inforom", "--input", ifr_path, "--output", str(out_p), "--enable-ecc"])
            self.assertEqual(rc, 0)
            patched = out_p.read_bytes()
            new_objs = ca.parse_ifr(patched)
            self.assertIn(b"EEN", new_objs)
            self.assertIn(b"ECC", new_objs)
            self.assertTrue(ca.een_is_enabled(new_objs[b"EEN"]))
            for tag, blob in orig.items():
                if tag == b"ROM":
                    continue
                self.assertEqual(new_objs[tag], blob, f"Original object {tag!r} modified")

    def test_real_flasher_version_spi_pass_and_oc_refuse(self):
        fl_path = os.environ.get("CIMP_RED_TEST_FLASHER", "").strip()
        rom_path = os.environ.get("CIMP_RED_TEST_SPI_ROM", "").strip()
        oc_path = os.environ.get("CIMP_RED_TEST_OC_PAYLOAD", "").strip()
        if not (fl_path and rom_path and oc_path):
            self.skipTest("set CIMP_RED_TEST_FLASHER, CIMP_RED_TEST_SPI_ROM, CIMP_RED_TEST_OC_PAYLOAD")

        ok_elf, elf_msg = ca.verify_flasher_elf(fl_path, require_exec=True)
        self.assertTrue(ok_elf, elf_msg)

        spi_res = ca.verify_target_rom(fl_path, rom_path)
        self.assertTrue(spi_res["ok"], spi_res.get("error"))
        self.assertEqual(spi_res["device_id"].lower(), "0x20b5")
        self.assertEqual(spi_res["license_placeholder"].lower(), "present")

        oc_res = ca.verify_target_rom(fl_path, oc_path)
        self.assertFalse(oc_res["ok"], "OC payload must be HARD REFUSED as SPI ROM")

        oc_info = ca.inspect_oc_payload(oc_path, rom_path)
        self.assertTrue(oc_info["ok"], oc_info.get("error"))
        self.assertFalse(oc_info["spi_flash_allowed"])
        self.assertTrue(oc_info["expected_patch_verified"])
        self.assertEqual(oc_info["clock_offset_limits_mhz"]["min"], -1000)
        self.assertEqual(oc_info["clock_offset_limits_mhz"]["max"], 1000)


class TestA100NonEccFlashAndStage6Count(unittest.TestCase):
    """Tests for Stage 7 [F] --auto-ecc (flashing A100 VBIOS on non-ECC / (1,1)-locked cards),
    disable_een, verify-live --allow-ecc-disabled, and Stage 6 combined BURN count display."""

    @staticmethod
    def _make_stock_ifr_with_img(did: int = 0x20C2) -> bytes:
        img_obj = bytearray(b"IMG\x01\x00\x40\x00\x00" + b"1001.0108.01.02\x00" + bytes(40))
        struct.pack_into("<HHHH", img_obj, 24, did, 0x10DE, 0x1585, 0x10DE)
        base_ifr = bytearray(_make_synthetic_ifr(include_een=False, include_ecc=False))
        orig_objs = ca.parse_ifr(bytes(base_ifr))
        img_off = len(base_ifr)
        slot = 14 + 5 * (len(orig_objs) - 1)
        base_ifr[slot:slot + 5] = struct.pack("<3sH", b"IMG", img_off)
        base_ifr.extend(img_obj)
        return bytes(base_ifr)

    def test_disable_een_and_patch_ifr_disable_ecc(self):
        stock_ifr = self._make_stock_ifr_with_img(0x20C2)
        # On stock IFR (no EEN yet), disable_ecc appends disabled EEN + ECC and syncs IMG -> 0x20B5.
        patched_off, changes_off = ca.patch_ifr(stock_ifr, disable_ecc=True, target_pci_did=0x20B5)
        objs_off = ca.parse_ifr(patched_off)
        self.assertIn(b"EEN", objs_off)
        self.assertIn(b"ECC", objs_off)
        self.assertFalse(ca.een_is_enabled(objs_off[b"EEN"]))
        self.assertIn("IMG(did->0x20b5)", changes_off)

        # On an IFR that already has EEN=ON, disable_ecc flips EEN parity back to disabled while preserving other objects.
        patched_on, _ = ca.patch_ifr(stock_ifr, enable_ecc=True, target_pci_did=0x20B5)
        self.assertTrue(ca.een_is_enabled(ca.parse_ifr(patched_on)[b"EEN"]))
        re_disabled, changes_dis = ca.patch_ifr(patched_on, disable_ecc=True, target_pci_did=0x20B5)
        objs_dis = ca.parse_ifr(re_disabled)
        self.assertFalse(ca.een_is_enabled(objs_dis[b"EEN"]))
        self.assertIn("EEN(disabled)", changes_dis)
        self.assertEqual(objs_dis[b"IMG"], ca.parse_ifr(patched_on)[b"IMG"])
        self.assertEqual(objs_dis[b"ECC"], ca.parse_ifr(patched_on)[b"ECC"])

        # Mutually exclusive flags must fail closed.
        with self.assertRaises(ValueError):
            ca.patch_ifr(stock_ifr, enable_ecc=True, disable_ecc=True)

    def test_stage7_flash_auto_ecc_non_ecc_and_locked_and_ecc_active(self):
        from unittest import mock
        bdf = "0000:05:00.0"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_fl = td_p / "nvflash"
            fake_fl.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 44)
            fake_fl.chmod(0o755)
            fake_rom = td_p / "a100.rom"
            fake_rom.write_bytes(b"\x55\xaa" + b"\x00" * 1022)
            bdir = td_p / "bk"
            bdir.mkdir()
            (bdir / "manifest.json").write_text("{}", encoding="utf-8")

            def _run_case(st_bar0: dict, *, initial_een_on: bool = False, extra_flags: list[str] | None = None):
                ifr_dir = td_p / ("ifr_" + str(abs(hash((st_bar0["r6"], st_bar0["r7"], st_bar0["opt_ecc"], initial_een_on, tuple(extra_flags or ()))))))
                ifr_dir.mkdir(exist_ok=True)
                stock = self._make_stock_ifr_with_img(0x20C2)
                if initial_een_on:
                    stock, _ = ca.patch_ifr(stock, enable_ecc=True, target_pci_did=0x20B5)
                flashed_blob: list[bytes] = []
                fv_calls: list[int] = []

                def _fake_nv(nv_bin, bdf_arg, log_p, *nv_args):
                    if nv_args[0] == "--save":
                        out_f = Path(nv_args[1])
                        out_f.write_bytes(flashed_blob[-1] if flashed_blob else stock)
                        return 0
                    if nv_args[0] == "--flashinforom":
                        flashed_blob.append(Path(nv_args[1]).read_bytes())
                        return 0
                    return 0

                def _fake_fv(fv_a, **kw):
                    fv_calls.append(1)
                    return 0

                argv = [
                    "stage7-flash", "--bdf", bdf, "--card", "c1",
                    "--flasher", str(fake_fl), "--nvflash", str(fake_fl),
                    "--rom", str(fake_rom), "--backup-dir", str(bdir),
                    "--ifr-backup-dir", str(ifr_dir),
                ] + (extra_flags or ["--auto-ecc"])
                ns = ca.build_parser().parse_args(argv)
                ident = {"bdf": bdf, "vendor": "0x10de", "device": "0x20b5", "subsystem_device": "0x1585"}
                with mock.patch.object(ca, "_cardlock_flock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda *x: False)), \
                     mock.patch.object(ca, "_check_live_device", return_value=ident), \
                     mock.patch.object(ca, "_read_bar0_inforom_guard", return_value=st_bar0), \
                     mock.patch.object(ca, "_cmd_flash_vbios", side_effect=_fake_fv), \
                     mock.patch.object(ca, "_run_nvflash", side_effect=_fake_nv):
                    rc = ca._cmd_stage7_flash(ns)
                return rc, len(fv_calls), flashed_blob

            # 1. Card WITHOUT hardware ECC burned (r6/r7 b28=(0,0), OPT_ECC_EN=0): --auto-ecc MUST flash VBIOS + EEN=OFF!
            rc1, fv1, blob1 = _run_case({"live_sw": [], "gfw_raw": 0x0, "opt_ecc": 0, "r6": 0x0, "r7": 0x0, "ecid_human": ""})
            self.assertEqual(rc1, 0)
            self.assertEqual(fv1, 1)
            self.assertEqual(len(blob1), 1)
            objs1 = ca.parse_ifr(blob1[0])
            self.assertFalse(ca.een_is_enabled(objs1[b"EEN"]))
            self.assertEqual(struct.unpack_from("<H", objs1[b"IMG"], 24)[0], 0x20B5)

            # 2. (1,1) ECC-locked die (r6 b29=1) with pre-enabled EEN=ON IFR: --auto-ecc MUST flash VBIOS + actively disable EEN!
            rc2, fv2, blob2 = _run_case(
                {"live_sw": [], "gfw_raw": 0x0, "opt_ecc": 0, "r6": (1 << 29), "r7": 0x0, "ecid_human": ""},
                initial_een_on=True,
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(fv2, 1)
            self.assertEqual(len(blob2), 1)
            self.assertFalse(ca.een_is_enabled(ca.parse_ifr(blob2[0])[b"EEN"]))

            # 3. Card WITH hardware ECC active (r6/r7 b28=(1,1), b29=(0,0), OPT_ECC_EN=1): --auto-ecc MUST flash VBIOS + EEN=ON!
            rc3, fv3, blob3 = _run_case({"live_sw": [], "gfw_raw": 0x0, "opt_ecc": 1, "r6": (1 << 28), "r7": (1 << 28), "ecid_human": ""})
            self.assertEqual(rc3, 0)
            self.assertEqual(fv3, 1)
            self.assertEqual(len(blob3), 1)
            self.assertTrue(ca.een_is_enabled(ca.parse_ifr(blob3[0])[b"EEN"]))

            # 4. Active SW-IFF on non-ECC card: --auto-ecc MUST still fail closed BEFORE -6 (0 flash calls)!
            rc4, fv4, blob4 = _run_case({"live_sw": ["EN_SW_OVERRIDE=0x1"], "gfw_raw": 0x0, "opt_ecc": 0, "r6": 0x0, "r7": 0x0, "ecid_human": ""})
            self.assertEqual(rc4, 1)
            self.assertEqual(fv4, 0)
            self.assertEqual(blob4, [])

            # 5. Explicit --enable-ecc on non-ECC card MUST STILL fail closed BEFORE -6!
            rc5, fv5, blob5 = _run_case(
                {"live_sw": [], "gfw_raw": 0x0, "opt_ecc": 0, "r6": 0x0, "r7": 0x0, "ecid_human": ""},
                extra_flags=["--enable-ecc"],
            )
            self.assertEqual(rc5, 1)
            self.assertEqual(fv5, 0)
            self.assertEqual(blob5, [])

            # 6. Mutually exclusive --enable-ecc --auto-ecc MUST fail closed!
            rc6, fv6, blob6 = _run_case(
                {"live_sw": [], "gfw_raw": 0x0, "opt_ecc": 1, "r6": (1 << 28), "r7": (1 << 28), "ecid_human": ""},
                extra_flags=["--enable-ecc", "--auto-ecc"],
            )
            self.assertEqual(rc6, 1)
            self.assertEqual(fv6, 0)

            # 7. Offline patch-inforom --auto-ecc --input MUST fail closed!
            in_ifr = td_p / "in.ifr"
            in_ifr.write_bytes(_make_synthetic_ifr(include_een=False, include_ecc=False))
            pi_off = ca.build_parser().parse_args([
                "patch-inforom", "--input", str(in_ifr), "--output", str(td_p / "out.ifr"), "--auto-ecc",
            ])
            self.assertEqual(ca._cmd_patch_inforom(pi_off), 1)

            # 8. Unreadable BAR0 under --auto-ecc MUST fail closed BEFORE -6 (0 flash calls)!
            fv_err: list[int] = []
            ns_err = ca.build_parser().parse_args([
                "stage7-flash", "--bdf", bdf, "--card", "c1",
                "--flasher", str(fake_fl), "--nvflash", str(fake_fl),
                "--rom", str(fake_rom), "--backup-dir", str(bdir),
                "--ifr-backup-dir", str(td_p / "ifr_err"), "--auto-ecc",
            ])
            ident = {"bdf": bdf, "vendor": "0x10de", "device": "0x20b5", "subsystem_device": "0x1585"}
            with mock.patch.object(ca, "_cardlock_flock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda *x: False)), \
                 mock.patch.object(ca, "_check_live_device", return_value=ident), \
                 mock.patch.object(ca, "_read_bar0_inforom_guard", side_effect=ValueError("BAR0 dead")), \
                 mock.patch.object(ca, "_cmd_flash_vbios", side_effect=lambda *a, **k: (fv_err.append(1) or 0)):
                self.assertEqual(ca._cmd_stage7_flash(ns_err), 1)
            self.assertEqual(fv_err, [])

    def test_run_remote_a100_flash_default_uses_auto_ecc(self):
        import subprocess
        from unittest import mock
        bdf = "0000:05:00.0"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            rom_p = td_p / "a100.rom"
            rom_p.write_bytes(b"\x55\xaa" + b"\x00" * 1022)
            fl_p = td_p / "nvflashk"
            fl_p.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 57)
            fl_p.chmod(0o755)
            bk_p = td_p / "bk"
            bk_p.mkdir()
            (bk_p / "manifest.json").write_text("{}", encoding="utf-8")
            import shlex as _shlex
            fake_cimp = mock.MagicMock()
            fake_cimp.bench_env.return_value = (1, {}, [])
            fake_cimp.shell_q = _shlex.quote
            cmds: list[list[str]] = []

            def _fake_sub(cmd, **kw):
                cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "ok", "")

            with mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "is_20b5": True, "bdf": bdf}), \
                 mock.patch.object(ca, "die_id_sha256_from_snapshot", return_value="a" * 64), \
                 mock.patch.object(ca, "verify_backup_dir", return_value={"ok": True, "die_id_sha256": "a" * 64, "files": {"stock_rom": {"path": str(rom_p), "sha256": "c" * 64}, "stock_ifr": {"path": str(rom_p), "sha256": "d" * 64}}}), \
                 mock.patch.object(ca.sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(ca.sys.stdout, "isatty", return_value=True), \
                 mock.patch.object(ca.subprocess, "run", side_effect=_fake_sub):
                rc = ca.run_remote_a100_flash(
                    fake_cimp, "default", {"bench_host": "bench", "bench_user": "root", "bench_dir": "/opt/vfi"}, {},
                    card_label="c1", snap_path=str(rom_p), flasher_path=str(fl_p), rom_path=str(rom_p),
                    backup_dir=str(bk_p), nvflash_path=str(fl_p), bdf=bdf, log=lambda _m: None,
                )
            self.assertEqual(rc, 0)
            last_cmd = " ".join(cmds[-1])
            self.assertIn("stage7-flash", last_cmd)
            self.assertIn("--auto-ecc", last_cmd)
            self.assertNotIn("--enable-ecc", last_cmd)

            # Stage 7 [F] in cimp_ui.py must pass enable_ecc=None (auto-detect live ECC fuses) rather than hardcoding True.
            import inspect as _inspect
            ui_src = _inspect.getsource(cui)
            idx_f = ui_src.index("ca.run_remote_a100_flash(")
            call_blk = ui_src[idx_f:ui_src.index(")", idx_f) + 1]
            self.assertIn("enable_ecc=None", call_blk)
            self.assertNotIn("enable_ecc=True", call_blk)

    def test_verify_live_allow_ecc_disabled(self):
        base_report = {
            "errors": [],
            "checks": {
                "pci_device_id": "0x20B510DE",
                "pci_sub_device_id": "0x153310DE",
                "vbios": "92.00.A0.00.03",
                "memory_mib": 81920,
                "bar1_mib": 131072,
                "ecc_current": "Disabled",
                "pcie_gen_max": "4",
                "sm_count": 126,
                "ecc_post_ok": True,
                "ecc_uncorr_dram_post": "[N/A]",
                "ecc_uncorr_sram_post": "[N/A]",
                "ecc_corr_dram_post": "[N/A]",
                "ecc_corr_sram_post": "[N/A]",
                "remapped_uncorr_post": "[N/A]",
                "remapped_corr_post": "[N/A]",
                "remapped_fail_post": "[N/A]",
                "dmesg_ok": True,
                "xid_count": 0,
            },
            "sweep_requested": False,
            "sweep": None,
        }
        ok_strict, errs_strict = ca.evaluate_live_a100_report(base_report, require_sweep=False)
        self.assertFalse(ok_strict)
        self.assertTrue(any("--allow-ecc-disabled" in e for e in errs_strict))

        ok_off, errs_off = ca.evaluate_live_a100_report(base_report, require_sweep=False, allow_ecc_disabled=True)
        self.assertTrue(ok_off, errs_off)

        # Must still fail on Xids even when --allow-ecc-disabled is set.
        bad_xid = json.loads(json.dumps(base_report))
        bad_xid["checks"]["xid_count"] = 1
        ok_xid, _ = ca.evaluate_live_a100_report(bad_xid, require_sweep=False, allow_ecc_disabled=True)
        self.assertFalse(ok_xid)

        # Must still fail on unreadable ecc_current even with --allow-ecc-disabled.
        bad_ecc = json.loads(json.dumps(base_report))
        bad_ecc["checks"]["ecc_current"] = "[N/A]"
        ok_bad, _ = ca.evaluate_live_a100_report(bad_ecc, require_sweep=False, allow_ecc_disabled=True)
        self.assertFalse(ok_bad)

    def test_stage6_what_you_will_type_includes_column_writes(self):
        from unittest import mock
        class _FakeScr:
            def __init__(self):
                self.lines = []
            def getmaxyx(self):
                return (40, 140)
            def addnstr(self, y, x, s, n, attr=0):
                self.lines.append(s[:n])

        with tempfile.TemporaryDirectory() as td:
            env_iso = {
                "HOME": td,
                "XDG_CONFIG_HOME": os.path.join(td, "xdg_cfg"),
                "CIMP_CONFIG": os.path.join(td, "xdg_cfg", "cimp", "config.json"),
            }
            with mock.patch.dict(os.environ, env_iso):
                st = cui.UIState(cimp_mod, profile="default", card_label="card1")
                st.preburn_brief = {
                    "records": [{"row": 255 + i, "word": 0x1, "fields": ["f"]} for i in range(22)],
                    "column_writes": [
                        {"row": 6, "bit": 27, "group": "col_fp64"},
                        {"row": 7, "bit": 27, "group": "col_fp64"},
                        {"row": 6, "bit": 28, "group": "col_ecc"},
                        {"row": 7, "bit": 28, "group": "col_ecc"},
                        {"row": 48, "bit": 5, "group": "col_row_remap"},
                        {"row": 49, "bit": 5, "group": "col_row_remap"},
                    ],
                    "groups": ["compute", "memory", "pcie", "col_fp64", "col_ecc", "col_row_remap", "a100_devid"],
                }
                col = {k: 0 for k in ("title", "green", "yellow", "red", "cyan", "dim", "magenta", "header", "pill_cyan")}
                scr = _FakeScr()
                with mock.patch.object(st, "preburn_ready_for_stage6", return_value=(True, "")):
                    cui._draw_stage6_launcher(scr, st, col, 3, 35)
                joined = "\n".join(scr.lines)
                self.assertIn("BURN 28", joined)
                self.assertNotIn("BURN 22", joined)
                self.assertIn("22 FF rows 255..276 + 6 col write(s)", joined)
                self.assertIn("col r6,7,48,49", joined)

                # Column-write-only plan must show BURN 6 and disable [X] Test Row 1.
                st_col = cui.UIState(cimp_mod, profile="default", card_label="card1")
                st_col.preburn_brief = {
                    "records": [],
                    "column_writes": st.preburn_brief["column_writes"],
                    "groups": ["col_fp64", "col_ecc", "col_row_remap"],
                }
                scr2 = _FakeScr()
                with mock.patch.object(st_col, "preburn_ready_for_stage6", return_value=(True, "")):
                    cui._draw_stage6_launcher(scr2, st_col, col, 3, 35)
                joined2 = "\n".join(scr2.lines)
                self.assertIn("BURN 6", joined2)
                self.assertIn("[X] Test Row 1 is disabled for column-write-only plans", joined2)

    def test_een_post_toggle_verification_and_random_journal_fuzz(self):
        import random
        base_ifr = self._make_stock_ifr_with_img(0x20C2)
        base_with_een, _ = ca.patch_ifr(base_ifr, enable_ecc=False)
        een_off = next(
            struct.unpack_from("<H", base_with_een, slot + 3)[0]
            for slot in ca.IFR_DIRECTORY if base_with_een[slot:slot + 3] == b"EEN"
        )

        def _make_ifr_with_words(words: list[int]) -> bytes:
            assert len(words) == 26
            buf = bytearray(base_with_een)
            for idx_w, w in enumerate(words):
                struct.pack_into("<I", buf, een_off + 8 + idx_w * 4, w & 0xFFFFFFFF)
            return bytes(buf)

        # Popcount-1 first nonzero dword followed by an odd-parity next dword MUST fail closed on disable!
        bad_next = _make_ifr_with_words([0x00000001, 0x7FFFFFFF] + [0xFFFFFFFF] * 24)
        bad_een = ca.parse_ifr(bad_next)[b"EEN"]
        self.assertTrue(ca.een_is_enabled(bad_een))
        with self.assertRaises(ValueError):
            ca.disable_een(bad_een)
        with self.assertRaises(ValueError):
            ca.patch_ifr(bad_next, disable_ecc=True)

        # Popcount-1 followed by normal erased 0xFFFFFFFF dword disables cleanly.
        good_next = _make_ifr_with_words([0x00000001] + [0xFFFFFFFF] * 25)
        out_good, chg_good = ca.patch_ifr(good_next, disable_ecc=True)
        self.assertFalse(ca.een_is_enabled(ca.parse_ifr(out_good)[b"EEN"]))
        self.assertIn("EEN(disabled)", chg_good)

        # Popcount-1 in last dword (exhausting journal on clear) MUST fail closed.
        last_bit = _make_ifr_with_words([0] * 25 + [0x00000001])
        with self.assertRaises(ValueError):
            ca.disable_een(ca.parse_ifr(last_bit)[b"EEN"])
        with self.assertRaises(ValueError):
            ca.patch_ifr(last_bit, disable_ecc=True)

        # Popcount-1 followed by all zeros MUST fail closed (exhausted).
        zero_tail = _make_ifr_with_words([0x80000000] + [0] * 25)
        with self.assertRaises(ValueError):
            ca.patch_ifr(zero_tail, disable_ecc=True)

        # Deterministic 2,000-journal fuzz: neither enable nor disable may ever return the wrong EEN state.
        rng = random.Random(20261222)
        for _ in range(2000):
            words = [rng.choice((0, 1, 0x80000000, 0x7FFFFFFF, 0xFFFFFFFF, rng.getrandbits(32))) for _ in range(26)]
            cand = _make_ifr_with_words(words)
            for want_en in (False, True):
                try:
                    res_ifr, _ = ca.patch_ifr(cand, enable_ecc=want_en, disable_ecc=(not want_en))
                except ValueError:
                    continue
                self.assertEqual(ca.een_is_enabled(ca.parse_ifr(res_ifr)[b"EEN"]), want_en)

    def test_bar0_all_ones_fuse_rows_refused(self):
        from unittest import mock
        import io as _io, contextlib as _cl

        for r6, r7 in ((0xFFFFFFFF, 0x0), (0x0, 0xFFFFFFFF), (0xFFFFFFFF, 0xFFFFFFFF)):
            with self.assertRaises(ValueError):
                ca._resolve_live_ecc_fuses({"r6": r6, "r7": r7, "opt_ecc": 0})

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            nvf = tdp / "nvflash"
            nvf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 62) + b"\x00" * 44)
            nvf.chmod(0o700)
            bdir = tdp / "bk"
            bdir.mkdir()
            args = argparse.Namespace(
                input="", output="", inspect=False, overwrite=False,
                bdf="0000:41:00.0", backup_dir=str(bdir), nvflash=str(nvf),
                enable_ecc=False, auto_ecc=True, allow_preboot_img=False,
                target_did="", preflight_only=True, dry_run=False,
            )
            fake_ident = {"bdf": "0000:41:00.0", "device": "20b5", "subsystem_device": "1533"}
            err_buf = _io.StringIO()
            with mock.patch.object(ca, "_check_live_device", return_value=fake_ident),                  mock.patch.object(ca, "_read_bar0_inforom_guard", side_effect=ValueError("BAR0 fuse row 6 read all-ones (0xffffffff; unreadable)")),                  _cl.redirect_stderr(err_buf):
                rc = ca._cmd_patch_inforom(args, _locked=True)
            self.assertEqual(rc, 1)
            self.assertIn("REFUSED", err_buf.getvalue())
            self.assertIn("all-ones", err_buf.getvalue())

            # Direct stdlib BAR0 resource0 mmap test: FUSERDATA=0xFFFFFFFF on row 6 must raise ValueError.
            pci_root = tdp / "sys_pci"
            dev_dir = pci_root / "0000:41:00.0"
            dev_dir.mkdir(parents=True)
            cfg = bytearray(64)
            struct.pack_into("<HHH", cfg, 0, 0x10DE, 0x20B5, 0x0002)
            (dev_dir / "config").write_bytes(bytes(cfg))
            res0 = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", res0, ca._REG_FUSECTRL, 4 << 16)
            struct.pack_into("<I", res0, ca._REG_EN_SW_OVERRIDE, 0)
            struct.pack_into("<I", res0, ca._REG_IFF_SW_FUSING, 0)
            struct.pack_into("<I", res0, ca._REG_IFF_RECORD, ca._IFF_RECORD_FACTORY)
            struct.pack_into("<I", res0, ca._REG_GFW_BOOT, 0x000003FF)
            struct.pack_into("<I", res0, ca._REG_OPT_ECC_EN, 0)
            struct.pack_into("<I", res0, ca._REG_DEBUGCTRL, 0)
            struct.pack_into("<I", res0, ca._REG_FUSERDATA, 0xFFFFFFFF)
            (dev_dir / "resource0").write_bytes(bytes(res0))

            class _FakeBar0Mmap:
                def __init__(self, buf: bytearray):
                    self._buf = buf
                def __buffer__(self, flags):
                    return memoryview(self._buf)
                def close(self):
                    pass

            orig_pack_into = ca.struct.pack_into
            def _hw_pack_into(fmt, buf, off, *vals):
                if isinstance(buf, _FakeBar0Mmap):
                    if off == ca._REG_FUSECTRL and vals == (0x1,):
                        # Hardware completes CMD_READ and returns FUSECTRL to idle (4 << 16).
                        return orig_pack_into(fmt, buf._buf, off, 4 << 16)
                    return orig_pack_into(fmt, buf._buf, off, *vals)
                return orig_pack_into(fmt, buf, off, *vals)

            with mock.patch.object(ca, "_PCI_SYSFS_DEVICES_ROOT", str(pci_root)),                  mock.patch.object(ca.mmap, "mmap", return_value=_FakeBar0Mmap(res0)),                  mock.patch.object(ca.struct, "pack_into", side_effect=_hw_pack_into):
                with self.assertRaises(ValueError) as ctx:
                    ca._read_bar0_inforom_guard("0000:41:00.0")
            self.assertIn("all-ones", str(ctx.exception))

    def test_auto_ecc_diagnostic_messages_for_device_block_and_pre_cold_cycle(self):
        from unittest import mock
        import io as _io, contextlib as _cl

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            nvf = tdp / "nvflash"
            nvf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 62) + b"\x00" * 44)
            nvf.chmod(0o700)
            bdir = tdp / "bk"
            bdir.mkdir()
            args = argparse.Namespace(
                input="", output="", inspect=False, overwrite=False,
                bdf="0000:41:00.0", backup_dir=str(bdir), nvflash=str(nvf),
                enable_ecc=False, auto_ecc=True, allow_preboot_img=False,
                target_did="", preflight_only=True, dry_run=False,
            )

            # Case 1: Active fuses on 0x20C2 -> must say device state blocked EEN, NOT "fuses not active".
            out1 = _io.StringIO()
            st_active = {"live_sw": [], "gfw_raw": 0x000003FF, "opt_ecc": 1, "r6": 1 << 28, "r7": 1 << 28, "ecid_human": ""}
            with mock.patch.object(ca, "_check_live_device", return_value={"bdf": "0000:41:00.0", "device": "20c2", "subsystem_device": "1557"}),                  mock.patch.object(ca, "_guard_live_20f1_inforom", return_value=st_active),                  _cl.redirect_stdout(out1):
                rc1 = ca._cmd_patch_inforom(args, _locked=True)
            self.assertEqual(rc1, 0)
            s1 = out1.getvalue()
            self.assertIn("device state blocks EEN", s1)
            self.assertIn("0x20C2", s1)
            self.assertNotIn("hardware ECC fuses not active", s1)
            self.assertIn("patch-inforom --bdf 0000:41:00.0", s1)
            self.assertIn("--enable-ecc", s1)

            # Case 2: Active fuses on 0x20F5 with stock subsys 0x1557 -> must name 0x20F5 subsys block.
            out2 = _io.StringIO()
            with mock.patch.object(ca, "_check_live_device", return_value={"bdf": "0000:41:00.0", "device": "20f5", "subsystem_device": "1557"}),                  mock.patch.object(ca, "_guard_live_20f1_inforom", return_value=st_active),                  _cl.redirect_stdout(out2):
                rc2 = ca._cmd_patch_inforom(args, _locked=True)
            self.assertEqual(rc2, 0)
            s2 = out2.getvalue()
            self.assertIn("device state blocks EEN", s2)
            self.assertIn("0x20F5", s2)
            self.assertIn("0x1557", s2)
            self.assertIn("--enable-ecc", s2)

            # Case 3: col_ecc burned (b28=(1,1)) but OPT_ECC_EN=0 (pre-cold-cycle) -> explains cold cycle + follow-up command.
            out3 = _io.StringIO()
            st_pre = {"live_sw": [], "gfw_raw": 0x000003FF, "opt_ecc": 0, "r6": 1 << 28, "r7": 1 << 28, "ecid_human": ""}
            with mock.patch.object(ca, "_check_live_device", return_value={"bdf": "0000:41:00.0", "device": "20b5", "subsystem_device": "1533"}),                  mock.patch.object(ca, "_guard_live_20f1_inforom", return_value=st_pre),                  _cl.redirect_stdout(out3):
                rc3 = ca._cmd_patch_inforom(args, _locked=True)
            self.assertEqual(rc3, 0)
            s3 = out3.getvalue()
            self.assertIn("OPT_ECC_EN=0", s3)
            self.assertIn("cold cycle", s3.lower())
            self.assertIn("patch-inforom --bdf 0000:41:00.0", s3)
            self.assertIn("--enable-ecc", s3)

    def test_stage7_tui_auto_allow_ecc_disabled_and_strict_default(self):
        from unittest import mock
        import io as _io, contextlib as _cl, types as _types, inspect as _inspect

        def _write_snap(path: Path, *, r6: int, r7: int, did: str = "0x20b5", dsov: int | None = 1,
                        en_sw: int | None = 0, opt_ecc: int | None = None, zero_die: bool = False) -> str:
            rows = ["0x00000000"] * 512
            rows[6] = "0x%08x" % r6
            rows[7] = "0x%08x" % r7
            if not zero_die:
                for i in range(8, 16):
                    rows[i] = "0x123456%02x" % i
            regs = {"DEVIDA": did}
            if dsov is not None:
                regs["DSOV"] = "0x%08x" % dsov
            if en_sw is not None:
                regs["EN_SW_OVERRIDE"] = "0x%08x" % en_sw
            if opt_ecc is not None:
                regs["OPT_ECC_EN"] = "0x%08x" % opt_ecc
            doc = {"identity": {"device": did, "vendor": "0x10de"}, "regs": regs, "rows": rows, "bdf": "0000:41:00.0"}
            path.write_text(json.dumps(doc), encoding="utf-8")
            return str(path)

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            sn_nonecc = _write_snap(tdp / "post_nonecc.json", r6=0x0, r7=0x0, did="0x20b5")
            sn_locked_post = _write_snap(tdp / "post_locked.json", r6=1 << 29, r7=1 << 29, did="0x20b5")
            sn_locked_pre = _write_snap(tdp / "pre_locked.json", r6=1 << 29, r7=1 << 29, did="0x20c2")
            sn_ecc_on = _write_snap(tdp / "post_ecc.json", r6=1 << 28, r7=1 << 28, did="0x20b5", opt_ecc=1)
            sn_pre_stock = _write_snap(tdp / "pre_stock.json", r6=0x0, r7=0x0, did="0x20c2")
            sn_zero = _write_snap(tdp / "zero_stub.json", r6=0x0, r7=0x0, did="0x20b5", zero_die=True)
            sn_poison = _write_snap(tdp / "poison.json", r6=0xFFFFFFFF, r7=0x0, did="0x20b5")
            sn_no_dsov = _write_snap(tdp / "no_dsov.json", r6=1 << 28, r7=0x0, did="0x20b5", dsov=None)
            sn_dsov0 = _write_snap(tdp / "dsov0.json", r6=0x0, r7=0x0, did="0x20b5", dsov=0)
            sn_no_ensw = _write_snap(tdp / "no_ensw.json", r6=0x0, r7=0x0, did="0x20b5", en_sw=None)
            sn_ensw1 = _write_snap(tdp / "ensw1.json", r6=1 << 28, r7=1 << 28, did="0x20b5", en_sw=1, opt_ecc=0)

            # 1. Verified post-burn non-ECC card -> allow_ecc_disabled=True in Stage 7 [D] local & notice printed.
            st_nonecc = _types.SimpleNamespace(
                eff={"bdf": "0000:41:00.0"}, profile="default", card_label="c1",
                cards={"c1": {"bdf": "0000:41:00.0"}}, cimp=None,
                snap_path=sn_pre_stock, after_snap_path=sn_nonecc, info=None, session_sshpass="",
            )
            ok_off, rsn_off = cui._stage7_allow_ecc_disabled(st_nonecc, diag_snap=sn_nonecc)
            self.assertTrue(ok_off)
            self.assertIn("col_ecc not burned", rsn_off)

            import cimp_diag as _cd_mod
            seen_argv: list[list[str]] = []
            buf = _io.StringIO()
            with mock.patch.object(cui, "_select_post_burn_diag_snapshot", return_value=sn_nonecc),                  mock.patch.object(_cd_mod, "main", side_effect=lambda av: (seen_argv.append(list(av)) or 0)),                  _cl.redirect_stdout(buf):
                rc_d, msg_d = cui.run_stage7_diag(st_nonecc, target_mode="local")
            self.assertEqual(rc_d, 0)
            self.assertIn("--allow-ecc-disabled", seen_argv[-1])
            self.assertIn("--allow-ecc-disabled", buf.getvalue())
            self.assertIn("allow_ecc_disabled=1", msg_d)

            # 2. Verified post-burn (1,1) ECC-locked snapshot -> allows ECC disabled.
            st_locked_post = _types.SimpleNamespace(
                snap_path=sn_locked_pre, after_snap_path=sn_locked_post, cimp=None, card_label="c1", profile="default"
            )
            ok_lk, rsn_lk = cui._stage7_allow_ecc_disabled(st_locked_post, diag_snap=sn_locked_post)
            self.assertTrue(ok_lk)
            self.assertIn("ECC-locked", rsn_lk)

            # 3. NO fallback to unverified st.snap_path when no verified post-burn snapshot exists (R15-1):
            #    neither a stale 0x20B5 snap_path nor a b29-locked snap_path may relax ECC checks!
            for unverified_st in (
                _types.SimpleNamespace(snap_path=sn_nonecc, after_snap_path="", cimp=None, card_label="c1", profile="default"),
                _types.SimpleNamespace(snap_path=sn_locked_pre, after_snap_path="", cimp=None, card_label="c1", profile="default"),
                _types.SimpleNamespace(snap_path=sn_locked_pre, after_snap_path="", cimp=None, card_label="c1", profile="default", _verify_owed=lambda: True),
            ):
                ok_u, _ = cui._stage7_allow_ecc_disabled(unverified_st)
                self.assertFalse(ok_u)

            # 4. Active ECC fuses -> STRICT DEFAULT (allow_ecc_disabled=False, flag NOT passed).
            st_ecc = _types.SimpleNamespace(
                eff={"bdf": "0000:41:00.0"}, profile="default", card_label="c1",
                cards={"c1": {"bdf": "0000:41:00.0"}}, cimp=None,
                snap_path=sn_pre_stock, after_snap_path=sn_ecc_on, info=None, session_sshpass="",
            )
            seen_argv.clear()
            with mock.patch.object(cui, "_select_post_burn_diag_snapshot", return_value=sn_ecc_on),                  mock.patch.object(_cd_mod, "main", side_effect=lambda av: (seen_argv.append(list(av)) or 0)):
                rc_e, msg_e = cui.run_stage7_diag(st_ecc, target_mode="local")
            self.assertEqual(rc_e, 0)
            self.assertNotIn("--allow-ecc-disabled", seen_argv[-1])
            self.assertNotIn("allow_ecc_disabled=1", msg_e)

            # 5. Missing DSOV, DSOV=0, missing EN_SW_OVERRIDE, EN_SW_OVERRIDE=1, all-zero stub, poisoned r6,
            #    or pending verify/hold -> STRICT DEFAULT (R15-2).
            for bad_snap in (sn_zero, sn_poison, sn_no_dsov, sn_dsov0, sn_no_ensw, sn_ensw1):
                ok_b, _ = cui._stage7_allow_ecc_disabled(st_nonecc, diag_snap=bad_snap)
                self.assertFalse(ok_b, f"bad snapshot must fail closed: {bad_snap}")
            st_owed = _types.SimpleNamespace(
                snap_path=sn_pre_stock, after_snap_path=sn_nonecc, cimp=None, card_label="c1", profile="default",
                _verify_owed=lambda: True,
            )
            self.assertFalse(cui._stage7_allow_ecc_disabled(st_owed, diag_snap=sn_nonecc)[0])

            # 6. Remote bench Stage 7 [D] passes --allow-ecc-disabled and records it in the saved qualify receipt (R15-3).
            ws_dir = tdp / "ws"
            (ws_dir / "qualify").mkdir(parents=True)
            fake_cimp_ssh = _types.SimpleNamespace(ssh_base=lambda _eff: ["ssh", "bench"])
            st_bench = _types.SimpleNamespace(
                eff={"bench_host": "192.0.2.50", "bdf": "0000:41:00.0"}, profile="default", card_label="c1",
                cards={"c1": {"bdf": "0000:41:00.0"}}, cimp=fake_cimp_ssh,
                snap_path=sn_pre_stock, after_snap_path=sn_nonecc, info=None, session_sshpass="",
            )
            bench_cmds = []
            def _fake_bench_run(cmd, **kw):
                bench_cmds.append(list(cmd))
                out_j = json.dumps({"all_passed": True, "cards": [{"index": 0, "bdf": "0000:41:00.0", "passed": True, "sm_health": {"passed": True}, "idle_leakage": {"passed": True, "idle_w": 42.0, "status": "PASS"}, "vram_health": {"status": "PASS"}}]}).encode("utf-8")
                return _types.SimpleNamespace(returncode=0, stdout=out_j, stderr=b"")
            from ten_gb import state as _tgb_st
            fake_ws = _types.SimpleNamespace(root=ws_dir)
            with mock.patch.object(cui, "_select_post_burn_diag_snapshot", return_value=sn_nonecc),                  mock.patch.object(_tgb_st.FleetWorkspace, "open", return_value=fake_ws):
                rc_b, msg_b = cui.run_stage7_diag(st_bench, target_mode="bench", runner=_fake_bench_run)
            self.assertEqual(rc_b, 0, msg_b)
            self.assertIn("--allow-ecc-disabled", bench_cmds[-1][-1])
            rec_files = list((ws_dir / "qualify").glob("qualify_bench_*.json"))
            self.assertEqual(len(rec_files), 1)
            rec_doc = json.loads(rec_files[0].read_text(encoding="utf-8"))
            self.assertIs(rec_doc.get("allow_ecc_disabled"), True)
            self.assertIn("col_ecc not burned", rec_doc.get("allow_ecc_disabled_reason", ""))

            # 7. Stage 7 [T] media flow wires auto_allow_ecc_off to BOTH run_media_functional_test calls.
            ui_src = _inspect.getsource(cui)
            t_start = ui_src.index("def _run_stage7_media_test_flow(")
            t_end = ui_src.index("def _stage7_hotkeys(", t_start)
            t_blk = ui_src[t_start:t_end]
            self.assertGreaterEqual(t_blk.count("allow_ecc_disabled=auto_allow_ecc_off"), 2)

            # 8. stage7-flash Step 3 failure prints RECOVERY command after VBIOS flash (R15-5).
            err_s7 = _io.StringIO()
            s7_args = argparse.Namespace(
                bdf="0000:41:00.0", card="c1", flasher="/tmp/nvflashk", nvflash="/tmp/nvflash",
                rom="/tmp/a100.rom", backup_dir="/tmp/bk", ifr_backup_dir="/tmp/ifr", snapshot="",
                enable_ecc=False, auto_ecc=True, allow_preboot_img=False, dry_run=False,
            )
            with mock.patch.object(ca, "_cardlock_flock", return_value=_cl.nullcontext()),                  mock.patch.object(ca, "_cmd_patch_inforom", side_effect=[0, 1]),                  mock.patch.object(ca, "_cmd_flash_vbios", return_value=0),                  _cl.redirect_stderr(err_s7):
                rc_s7 = ca._cmd_stage7_flash(s7_args)
            self.assertEqual(rc_s7, 1)
            self.assertIn("RECOVERY:", err_s7.getvalue())
            self.assertIn("cimp a100 patch-inforom --bdf 0000:41:00.0 --backup-dir /tmp/ifr --nvflash /tmp/nvflash --auto-ecc", err_s7.getvalue())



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
