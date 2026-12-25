"""Comprehensive unit, attack, real-FuseBank, live-InfoROM, and E2E tests for tools/ten_gb & cimp 10g."""
from __future__ import annotations

import contextlib
import io
import inspect
import fcntl
import json
import shutil
import os
import shlex
from pathlib import Path
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools"
for _p in (str(TOOLS), str(TOOLS / "cimp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ten_gb import a100_vbios as AV  # noqa: E402
from ten_gb import bar0 as B  # noqa: E402
from ten_gb import burn as BU  # noqa: E402
from ten_gb import column_plan as CP  # noqa: E402
from ten_gb import constants as C  # noqa: E402
from ten_gb import ff_plan as FP  # noqa: E402
from ten_gb import inforom as IF  # noqa: E402
from ten_gb import intake as IN  # noqa: E402
from ten_gb import probe48g as P48  # noqa: E402
from ten_gb import qualify as Q  # noqa: E402
from ten_gb import rir as RIR  # noqa: E402
from ten_gb import state as ST  # noqa: E402
_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)
import _hw_guard as _HW_GUARD  # noqa: E402
_HW_GUARD.bootstrap_test_process(__file__)
from ten_gb.sim import SimMachine, sim_session  # noqa: E402
import cimp_10g  # noqa: E402
import cimp_a100  # noqa: E402
import cimp_diag  # noqa: E402


class FakeHardwareController:
    """Simulated GA100 BAR0 fuse controller exercising the REAL FuseBank write primitives."""

    def __init__(self, *, devida: int = 0x2082, devidb: int = 0x20C2, dsov: int = 0, ecc_b29=(0, 0), fbp_def: int = 0x600):
        self.rows: dict[int, int] = {r: 0 for r in range(C.ROW_COUNT)}
        self.rir: list[int] = [0] * C.RIR_ROW_COUNT
        self.regs: dict[int, int] = {
            C.REG_PMC_BOOT_0: 0x170000A1,
            C.REG_GFW_BOOT: 0x000003FF,
            C.REG_FUSECTRL: C.FUSECTRL_IDLE_EXACT,
            C.REG_FUSEADDR: 0,
            C.REG_FUSERDATA: 0,
            C.REG_FUSEWDATA: 0,
            C.REG_DEBUGCTRL: 0,
            C.REG_CRC_STATUS: 0x55,
            C.REG_DSOV: dsov,
            C.REG_EN_PROGRAM: 1,
            C.REG_DIS_PROGRAM: 0,
            C.REG_EN_SW_OVERRIDE: 0,
            C.REG_IFF_SW_FUSING: 0,
            C.REG_WR_SECURE: 1,
            C.REG_SBFE: 1,
            C.REG_DEBUGCTRL_PLM: 0xFFFFFFFF,
            C.REG_FUSEWDATA_PLM: 0xFFFFFF8F,
            C.REG_FUSECTRL_PLM: 0xFFFFFFFF,
            C.REG_PRIV_MASK: 0xFFFFFFFF,
            C.REG_IFF_RECORD: 0x01FB01E8,
            C.ECID_REGS["vendor"]: 1,
            C.ECID_REGS["fab"]: 2,
            C.ECID_REGS["lot0"]: 0x12345678,
            C.ECID_REGS["lot1"]: 0x0000ABCD,
            C.ECID_REGS["wafer"]: 7,
            C.ECID_REGS["x"]: 11,
            C.ECID_REGS["y"]: 22,
            C.OPT_REGS["devida"]: devida,
            C.OPT_REGS["devidb"]: devidb,
            C.OPT_REGS["gpc_defective"]: 0x00,
            C.OPT_REGS["gpc_disable"]: 0x13,
            C.OPT_REGS["pes_defective"]: 0x000000,
            C.OPT_REGS["fbp_defective"]: fbp_def,
            C.OPT_REGS["fbp_disable"]: fbp_def,
            C.OPT_REGS["fbpa_defective"]: FP.expand_fbp_pair_mask(fbp_def),
            C.OPT_REGS["fbpa_disable"]: FP.expand_fbp_pair_mask(fbp_def),
            C.OPT_REGS["fbio_defective"]: FP.expand_fbp_pair_mask(fbp_def),
            C.OPT_REGS["fbio_disable"]: FP.expand_fbp_pair_mask(fbp_def),
            C.OPT_REGS["rop_l2_defective"]: FP.expand_fbp_pair_mask(fbp_def),
            C.OPT_REGS["rop_l2_disable"]: FP.expand_fbp_pair_mask(fbp_def),
            C.OPT_REGS["rop_l2_disable_cp"]: FP.expand_fbp_pair_mask(fbp_def),
            C.OPT_REGS["opt_ecc_en"]: 0,
            C.OPT_REGS["opt_row_remapper_en"]: 0,
            C.OPT_REGS["opt_sm_ttu_en"]: 1,
            C.OPT_REGS["sm_speed_dp"]: 1,
            C.OPT_REGS["disable_gen3_speed"]: 1,
            C.OPT_REGS["pcie_boot_gen3_dis"]: 1,
            C.OPT_REGS["pcie_boot_gen23_dis"]: 1,
            C.OPT_REGS["pcie_magic_bits_d"]: 1 << 25,
            C.OPT_REGS["nvlink_disable"]: 0x7,
            C.OPT_REGS["sys_pipe_defective"]: 0x00,
            C.OPT_REGS["sys_pipe_disable"]: 0xFE,
            C.OPT_REGS["nvdec_disable"]: 0x1F,
            C.OPT_REGS["lnkcap2"]: 0x0E,
            C.OPT_REGS["lnksta"]: (3 << 16) | (16 << 20),
        }
        for i in range(8):
            self.regs[C.TPC_DEFECTIVE_REGS[i]] = 0x00
            self.regs[C.TPC_DISABLE_REGS[i]] = 0xFF if ((0x13 >> i) & 1) else 0x00
        # Seed realistic column rows 6/7 (bit 26=1 for fp64 undo), raw OTP FBP defect rows 26/27, and factory FF records
        self.rows[6] = (1 << 26) | (ecc_b29[0] << 29)
        self.rows[7] = (1 << 26) | (ecc_b29[1] << 29)
        self.rows[26] = (fbp_def & 0xFFF) << 16
        self.rows[27] = (fbp_def & 0xFFF) << 16
        self.rows[48] = 0x000FDFD6
        self.rows[49] = 0x160FDFD6
        self._seed_factory_ff(devida=devida, devidb=devidb, fbp_def=fbp_def)
        # Fault injection hooks
        self.writes: list[tuple[int, int]] = []
        self.cmd_writes: list[tuple[int, int, int]] = []  # (rwl, addr, wdata)
        self.fail_fuseaddr_latch = False
        self.drop_crc_after_write = False
        self.drop_rwl_on_write = False
        self.partial_write_mask: int | None = None
        self.extra_bit_on_write: int = 0
        self.timeout_on_write = False
        self.send_sigint_on_write = False
        self.fail_write_after_n: int | None = None
        self._write_count = 0

    def _seed_factory_ff(self, *, devida: int, devidb: int, fbp_def: int) -> None:
        pair24 = FP.expand_fbp_pair_mask(fbp_def)
        blocks: dict[tuple[int, int], int] = {}

        def _put_field(fname: str, val: int) -> None:
            ff = C.FF_FIELDS[fname]
            for i in range(ff.width):
                b = ff.bit + i
                key = (ff.chain, b // 16)
                cur = blocks.get(key, 0)
                bitv = (val >> i) & 1
                blocks[key] = (cur & ~(1 << (b % 16))) | (bitv << (b % 16))

        _put_field("fbio_disable", pair24)
        _put_field("fbpa_disable", pair24)
        _put_field("fbp_disable", fbp_def)
        _put_field("rop_l2_disable", pair24)
        _put_field("gpc_disable", 0x13)
        _put_field("pes_disable", 0x000000)
        for i in range(8):
            _put_field(f"tpc_gpc{i}_disable", 0xFF if ((0x13 >> i) & 1) else 0x00)
        _put_field("devida", devida)
        _put_field("devidb", devidb)
        _put_field("disable_gen2_speed", 1)  # bit 1 of C2/39 must stay untouched
        _put_field("disable_gen3_speed", 1)
        _put_field("pcie_magic_gen4_dis", 1)
        _put_field("pcie_boot_gen23_dis", 1)
        _put_field("pcie_boot_gen3_dis", 1)
        _put_field("sm_speed", 0xFFFFFFFF)
        _put_field("sys_pipe_disable", 0xFE)
        r = C.FF_FIRST_RECORD_ROW
        for (ch, off), val in sorted(blocks.items()):
            self.rows[r] = FP.encode_ff(ch, off, val)
            r += 1

    def make_bank_cls(self):
        hw = self

        class _RealLogicFuseBank(B.FuseBank):
            """Inherits ALL real FuseBank burn_ff_row / burn_column_delta / burn_rir_row logic!"""

            def __init__(self, bdf: str, *, allow_writes: bool = False):
                self.bdf = B.normalize_bdf(bdf)
                self.allow_writes = allow_writes

            def rd(self, off: int) -> int:
                return hw.regs.get(off, 0)

            def wr(self, off: int, val: int) -> None:
                val &= 0xFFFFFFFF
                hw.writes.append((off, val))
                if off == C.REG_FUSEADDR:
                    if not hw.fail_fuseaddr_latch:
                        hw.regs[off] = val
                    return
                if off == C.REG_WR_SECURE:
                    hw.regs[off] = val
                    if val == 0 and hw.regs.get(C.REG_EN_SW_OVERRIDE, 0) == 1:
                        hw.regs[C.REG_FUSEWDATA_PLM] = 0xFFFFFFFF
                    return
                if off == C.REG_FUSECTRL:
                    if val == C.CMD_READ:
                        addr = hw.regs[C.REG_FUSEADDR]
                        if hw.regs[C.REG_DEBUGCTRL] & C.DEBUGCTRL_RWL_BIT:
                            hw.regs[C.REG_FUSERDATA] = hw.rir[addr % C.RIR_ROW_COUNT]
                        else:
                            hw.regs[C.REG_FUSERDATA] = hw.rows.get(addr, 0)
                        hw.regs[C.REG_FUSECTRL] = C.FUSECTRL_IDLE_EXACT
                    elif val == C.CMD_SENSE_CTRL:
                        hw.regs[C.REG_SBFE] = 1
                        hw.regs[C.REG_FUSECTRL] = C.FUSECTRL_IDLE_EXACT
                    elif val == C.CMD_WRITE:
                        hw._write_count += 1
                        addr = hw.regs[C.REG_FUSEADDR]
                        wdata = hw.regs[C.REG_FUSEWDATA]
                        rwl = 1 if (hw.regs[C.REG_DEBUGCTRL] & C.DEBUGCTRL_RWL_BIT) else 0
                        hw.cmd_writes.append((rwl, addr, wdata))
                        if hw.timeout_on_write:
                            hw.regs[C.REG_FUSECTRL] = 0xE0050002  # busy state != IDLE
                            return
                        eff_wdata = wdata
                        if hw.partial_write_mask is not None:
                            eff_wdata = wdata & hw.partial_write_mask
                        if hw.extra_bit_on_write:
                            eff_wdata |= hw.extra_bit_on_write
                        if rwl and not hw.drop_rwl_on_write:
                            hw.rir[addr % C.RIR_ROW_COUNT] |= eff_wdata
                        else:
                            hw.rows[addr] = hw.rows.get(addr, 0) | eff_wdata
                        if hw.drop_crc_after_write:
                            hw.regs[C.REG_CRC_STATUS] = 0x44
                        if hw.send_sigint_on_write:
                            os.kill(os.getpid(), signal.SIGINT)
                        if hw.fail_write_after_n is not None and hw._write_count >= hw.fail_write_after_n:
                            hw.regs[C.REG_CRC_STATUS] = 0x44
                        hw.regs[C.REG_FUSECTRL] = C.FUSECTRL_IDLE_EXACT
                    else:
                        hw.regs[C.REG_FUSECTRL] = C.FUSECTRL_IDLE_EXACT
                    return
                hw.regs[off] = val

            def close(self) -> None:
                pass

        return _RealLogicFuseBank


def _make_fake_a100_rom(path: Path, devid: int = 0x20F1) -> None:
    buf = bytearray(0x40000)
    buf[0:2] = b"\x55\xAA"
    buf[0x18:0x1A] = (0x40).to_bytes(2, "little")
    buf[0x40:0x44] = b"PCIR"
    buf[0x44:0x46] = (0x10DE).to_bytes(2, "little")
    buf[0x46:0x48] = devid.to_bytes(2, "little")
    buf[0x50:0x52] = (0x0100).to_bytes(2, "little")
    buf[0x54:0x55] = b"\x80"
    buf[0x100:0x110] = b"92.00.90.00.08\x00\x00"
    path.write_bytes(bytes(buf))


class TestRealFuseBankGuards(unittest.TestCase):
    """Exercise EVERY real FuseBank write guard (verifies F01..F21 burn-path mutants!)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_gs.start()
        self._p_lk.start()
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self.tmp.cleanup)
        self._orig_cfg = os.environ.get("CIMP_CONFIG_DIR")
        self._p_env = mock.patch.dict(os.environ, {
            "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
            "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
        })
        self._p_env.start()
        self.addCleanup(self._p_env.stop)

    def tearDown(self) -> None:
        if self._orig_cfg is None:
            os.environ.pop("CIMP_CONFIG_DIR", None)
        else:
            os.environ["CIMP_CONFIG_DIR"] = self._orig_cfg

    def _armed_hw(self, **kw) -> tuple[FakeHardwareController, B.FuseBank]:
        hw = FakeHardwareController(**kw)
        bank = hw.make_bank_cls()("0000:ee:1f.7", allow_writes=True)
        BU.arm_dsov_open_card(bank, sleep_fn=lambda _s: None)
        return hw, bank

    def test_arming_exact_ffmacro_order_and_02s_settle(self) -> None:
        hw = FakeHardwareController()
        bank = hw.make_bank_cls()("0000:ee:1f.7", allow_writes=True)
        sleeps: list[float] = []
        BU.arm_dsov_open_card(bank, sleep_fn=lambda s: sleeps.append(s))
        self.assertEqual(sleeps, [0.2])
        # Exact ffmacro order: EN_SW_OVERRIDE=1 -> CMD_SENSE_CTRL -> SBFE=0 -> WR_SECURE=0
        seq = [(off, val) for off, val in hw.writes if off in (C.REG_EN_SW_OVERRIDE, C.REG_FUSECTRL, C.REG_SBFE, C.REG_WR_SECURE)]
        self.assertEqual(
            seq,
            [
                (C.REG_EN_SW_OVERRIDE, 1),
                (C.REG_FUSECTRL, C.CMD_SENSE_CTRL),
                (C.REG_SBFE, 0),
                (C.REG_WR_SECURE, 0),
            ],
        )

    def test_ff_guards_all_fail_closed(self) -> None:
        # Read-only refusal
        hw_ro = FakeHardwareController()
        ro_bank = hw_ro.make_bank_cls()("0000:ee:1f.7", allow_writes=False)
        with self.assertRaises(B.HardwareError):
            ro_bank.burn_ff_row(300, 0x00000681)

        # Row out of FF window (< 222 or >= iff_lo)
        hw, bank = self._armed_hw()
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(200, 0x00000681)
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(C.IFF_WINDOW_LO_DEFAULT, 0x00000681)

        # Bit-5 IFF terminator set -> refused
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(300, 0x00000681 | (1 << 5))

        # Non-blank row -> refused
        hw.rows[300] = 0x00001234
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(300, 0x00000681)

        # FUSEADDR latch failure -> refused before CMD_WRITE
        hw.fail_fuseaddr_latch = True
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(301, 0x00000681)
        self.assertEqual(hw.rows[301], 0)
        hw.fail_fuseaddr_latch = False

        # Post-write CRC drop -> HardwareError
        hw.drop_crc_after_write = True
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(302, 0x00000681)
        hw.drop_crc_after_write = False
        hw.regs[C.REG_CRC_STATUS] = 0x55

        # Partial readback -> PartialBurnError
        hw.partial_write_mask = 0x0000FFFF
        with self.assertRaises(B.PartialBurnError):
            bank.burn_ff_row(303, 0x058209C2)
        hw.partial_write_mask = None

        # Extra foreign bit readback -> HardwareError
        hw.extra_bit_on_write = 0x80000000
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(304, 0x00000681)
        hw.extra_bit_on_write = 0

        # PMC_BOOT_0 invalid -> refused
        hw.regs[C.REG_PMC_BOOT_0] = 0x160000A1
        with self.assertRaises(B.HardwareError):
            bank.burn_ff_row(305, 0x00000681)
        hw.regs[C.REG_PMC_BOOT_0] = 0x170000A1

        # Deferred SIGINT during FF CMD_WRITE completes row then raises KeyboardInterrupt
        hw.send_sigint_on_write = True
        with self.assertRaises(KeyboardInterrupt):
            bank.burn_ff_row(306, 0x00000681)
        self.assertEqual(hw.rows[306], 0x00000681)
        hw.send_sigint_on_write = False

        # Timeout discipline = 10.0s (not 5.0s)
        self.assertGreaterEqual(C.PROGRAM_TIMEOUT_S, 10.0)
        hw_t, bank_t = self._armed_hw()
        hw_t.timeout_on_write = True
        with mock.patch.object(C, "PROGRAM_TIMEOUT_S", 0.02):
            with self.assertRaises(B.HardwareError):
                bank_t.burn_ff_row(307, 0x00000681)

    def test_column_guards_and_strict_8gb_allowlist(self) -> None:
        # Static allow-list strictly matches 8 GB core (ecc, row_remap, fp64 ONLY)
        self.assertEqual(
            C.ALLOWED_COLUMN_ROW_BITS,
            frozenset({(6, 28), (7, 28), (48, 5), (49, 5), (6, 27), (7, 27)}),
        )
        self.assertNotIn("poison", C.COLUMN_TARGETS)
        self.assertNotIn("vgx", C.COLUMN_TARGETS)
        self.assertNotIn("opengl", C.COLUMN_TARGETS)
        self.assertIn(22, C.DENY_COLUMN_ROWS)
        self.assertIn(23, C.DENY_COLUMN_ROWS)
        self.assertIn(20, C.DENY_COLUMN_ROWS)

        hw, bank = self._armed_hw()
        # Read-only refusal
        ro = hw.make_bank_cls()("0000:ee:1f.7", allow_writes=False)
        with self.assertRaises(B.HardwareError):
            ro.burn_column_delta(6, hw.rows[6], 1 << 28)

        # Denied rows/bits & non-allowlisted targets (poison 2:21, vgx 22:19, 20:4, 230:5, b29)
        for bad_row, bad_bit in ((0, 5), (1, 5), (2, 21), (20, 4), (22, 19), (23, 19), (230, 5), (6, 29), (7, 29)):
            with self.assertRaises(B.HardwareError, msg=f"should refuse ({bad_row}, {bad_bit})"):
                bank.burn_column_delta(bad_row, hw.rows[bad_row], 1 << bad_bit)

        # Multi-bit delta refused
        with self.assertRaises(B.HardwareError):
            bank.burn_column_delta(6, hw.rows[6], (1 << 28) | (1 << 27))

        # Live != expected_current refused
        with self.assertRaises(B.HardwareError):
            bank.burn_column_delta(6, hw.rows[6] ^ 1, 1 << 28)

        # Re-pulse already-set bit refused
        hw.rows[6] |= (1 << 28)
        with self.assertRaises(B.HardwareError):
            bank.burn_column_delta(6, hw.rows[6], 1 << 28)
        hw.rows[6] &= ~(1 << 28)

        # RIR two-layout guard checked on column delta
        with mock.patch.object(B, "rir_two_layout_safe", return_value=(False, "synthetic unsafe")):
            with self.assertRaises(B.HardwareError):
                bank.burn_column_delta(6, hw.rows[6], 1 << 28)

        # FUSEADDR latch failure refused before write
        hw.fail_fuseaddr_latch = True
        with self.assertRaises(B.HardwareError):
            bank.burn_column_delta(6, hw.rows[6], 1 << 28)
        self.assertEqual((hw.rows[6] >> 28) & 1, 0)
        hw.fail_fuseaddr_latch = False

        # Post-write CRC failure raises
        hw.drop_crc_after_write = True
        with self.assertRaises(B.HardwareError):
            bank.burn_column_delta(6, hw.rows[6], 1 << 28)
        hw.drop_crc_after_write = False
        hw.regs[C.REG_CRC_STATUS] = 0x55

        # Readback mismatch (extra bit) raises
        hw.extra_bit_on_write = 1 << 2
        with self.assertRaises(B.HardwareError):
            bank.burn_column_delta(7, hw.rows[7], 1 << 28)
        hw.extra_bit_on_write = 0

        # Deferred SIGINT during column CMD_WRITE completes row then raises KeyboardInterrupt
        hw.send_sigint_on_write = True
        with self.assertRaises(KeyboardInterrupt):
            bank.burn_column_delta(6, hw.rows[6], 1 << 27)
        self.assertEqual((hw.rows[6] >> 27) & 1, 1)
        hw.send_sigint_on_write = False


class TestProvenRirAndHostGlobalLocks(unittest.TestCase):
    """Test ga100_rir.c direct write (FUSEADDR==row), conflict/half-row refusal, host-global locks & holds."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_gs.start()
        self._p_lk.start()
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self.tmp.cleanup)
        self._orig_cfg = os.environ.get("CIMP_CONFIG_DIR")
        self._p_env = mock.patch.dict(os.environ, {
            "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
            "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
        })
        self._p_env.start()
        self.addCleanup(self._p_env.stop)

    def tearDown(self) -> None:
        if self._orig_cfg is None:
            os.environ.pop("CIMP_CONFIG_DIR", None)
        else:
            os.environ["CIMP_CONFIG_DIR"] = self._orig_cfg

    def test_rir_direct_write_refuses_aliases_conflicts_and_half_rows(self) -> None:
        hw = FakeHardwareController(dsov=1)
        hw.regs[C.REG_FUSEWDATA_PLM] = 0xFFFFFFFF
        bank_cls = hw.make_bank_cls()
        ws = ST.FleetWorkspace.open(self.root / "ws")

        # Non-direct high-row alias (472 / 464) MUST be refused directly on FuseBank
        bank = bank_cls("0000:ee:1f.7", allow_writes=True)
        with self.assertRaises(B.HardwareError):
            bank.burn_rir_row(0, 472, 0, C.RIR_DSOV_COMBINED_ROW0)
        with self.assertRaises(B.HardwareError):
            bank.burn_rir_row(0, 464, 0, C.RIR_DSOV_COMBINED_ROW0)

        # Conflicting PRI record (data=1 -> 0x0017) MUST be refused
        p_conf = RIR.plan_rir_dsov_clear(hw.rows, [0x00000017] + [0] * 7, dsov=1, sku_id=0x2082)
        self.assertEqual(p_conf["status"], "refused_conflicting_rir_record")

        # Non-zero RIR rows (even when rows 1..7 are blank) and half-row layouts MUST be refused
        p_row1 = RIR.plan_rir_dsov_clear(hw.rows, [0x0019] + [0] * 7, dsov=1, sku_id=0x2082)
        self.assertEqual(p_row1["status"], "refused_rir_row0_occupied")
        p_half = RIR.plan_rir_dsov_clear(hw.rows, [0x0019] * 8, dsov=1, sku_id=0x2082)
        self.assertEqual(p_half["status"], "refused_rir_row0_occupied")

        # Clean stock 0x2082 plans direct FUSEADDR == 0 (ga100_rir.c) and burns cleanly
        p_ok = RIR.plan_rir_dsov_clear(hw.rows, [0] * 8, dsov=1, sku_id=0x2082)
        self.assertEqual(p_ok["status"], "ready")
        self.assertEqual(p_ok["ops"][0]["rir_row"], 0)
        self.assertEqual(p_ok["ops"][0]["alias_fuseaddr"], 0)
        self.assertEqual(p_ok["ops"][0]["delta"], C.RIR_DSOV_COMBINED_ROW0)

        with mock.patch.object(RIR, "Path", return_value=self.root / "nonexistent_sysfs"):
            res = RIR.execute_rir_open("0000:ee:1f.7", ws, yes_burn=True, auto_open_plm=False, bank_cls=bank_cls)
        self.assertEqual(hw.rir[0], C.RIR_DSOV_COMBINED_ROW0)
        self.assertEqual(hw.cmd_writes[-1], (1, 0, C.RIR_DSOV_COMBINED_ROW0))
        self.assertEqual(len(res["burned"]), 1)

        # RWL drop during RIR burn triggers PartialBurnError + host-global ECID hold!
        hw2 = FakeHardwareController(dsov=1)
        hw2.regs[C.REG_FUSEWDATA_PLM] = 0xFFFFFFFF
        hw2.drop_rwl_on_write = True
        ws2 = ST.FleetWorkspace.open(self.root / "ws2")
        with mock.patch.object(RIR, "Path", return_value=self.root / "nonexistent_sysfs"):
            with self.assertRaises(B.PartialBurnError):
                RIR.execute_rir_open("0000:ee:1f.7", ws2, yes_burn=True, auto_open_plm=False, bank_cls=hw2.make_bank_cls())
        # Hold survives switching BOTH --state-dir AND CIMP_CONFIG_DIR!
        os.environ["CIMP_CONFIG_DIR"] = str(self.root / "other_cfg")
        ws3 = ST.FleetWorkspace.open(self.root / "ws3")
        self.assertIsNotNone(ws3.get_partial_hold("LABCD12345678-W7-X11-Y22"))

    def test_host_global_lock_symlink_rejection_and_shared_default_path(self) -> None:
        # Production ignores CIMP_10G_LOCK_PATH / CMPCTL_LOCK_PATH / CIMP_GLOBAL_STATE_DIR env vars!
        with mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", None),              mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", None),              mock.patch.dict(os.environ, {
                 "CIMP_10G_LOCK_PATH": str(self.root / "evil.lock"),
                 "CMPCTL_LOCK_PATH": str(self.root / "evil2.lock"),
                 "CIMP_GLOBAL_STATE_DIR": str(self.root / "evil_state"),
             }):
            self.assertEqual(B._default_lock_path(), Path("/run/lock/vfi-burn.lock"))
            self.assertEqual(ST._global_state_root(), Path("/var/lib/cimp"))

        # Lock dir symlink MUST be refused WITHOUT chmodding target!
        victim = self.root / "victim_dir"
        victim.mkdir(mode=0o755)
        victim.chmod(0o755)
        link_dir = self.root / "symlink_lock_dir"
        link_dir.symlink_to(victim)
        with self.assertRaises(B.HardwareError):
            with B.hardware_lock(link_dir / "hw.lock"):
                pass
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o755)

        # Lock file symlink MUST be refused
        real_dir = self.root / "real_lock_dir"
        real_dir.mkdir(mode=0o700)
        (real_dir / "sym.lock").symlink_to(self.root / "victim_file")
        with self.assertRaises(B.HardwareError):
            with B.hardware_lock(real_dir / "sym.lock"):
                pass

    def test_unmatched_journal_begin_triggers_hold_and_clear_hold_releases_it(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "ws_crash")
        ecid = "LABCD12345678-W7-X11-Y22"
        # Simulate SIGKILL mid CMD_WRITE: unmatched ff_program_begin in host-global journal
        with ws.new_journal("burn", f"{ecid}_0000_ee_1f.7", ecid=ecid) as j:
            j.log("ff_program_begin", row=310, word="0x41E20942")
        # Even a brand new workspace detects the host-global unmatched begin!
        ws_other = ST.FleetWorkspace.open(self.root / "ws_other")
        hold = ws_other.get_partial_hold(ecid)
        self.assertIsNotNone(hold)
        self.assertTrue(hold.get("unmatched_journal_begin"))
        # Explicit clear_partial_hold releases both global and workspace unmatched journals
        ws_other.clear_partial_hold(ecid, reason="owner_inspected")
        self.assertIsNone(ws_other.get_partial_hold(ecid))
        self.assertIsNone(ws.get_partial_hold(ecid))

    def test_global_hold_written_first_even_when_workspace_fails_and_corrupt_taint_fails_closed(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "ws_full")
        ecid = "LABCD12345678-W7-X11-Y22"
        with mock.patch.object(ws, "save_card", side_effect=OSError("ENOSPC")):
            with self.assertRaises(OSError):
                ws.set_partial_hold(ecid, {"error": "partial"})
        # Host-global hold MUST still be persisted despite workspace save_card failure!
        self.assertIsNotNone(ST.get_global_partial_hold(ecid))

        # Corrupt taint file fails CLOSED (never silently skipped!)
        t_path = ST._volatile_taint_path()
        t_path.parent.mkdir(parents=True, exist_ok=True)
        t_path.write_text("{corrupt json", encoding="utf-8")
        taint = ST.active_volatile_probe_taint(ws)
        self.assertIsNotNone(taint)
        self.assertIn("corrupt_taint_file", taint)


class TestBurnPolicyAttacksAndRollback(unittest.TestCase):
    """Kill B01..B24, P01..P21, C01..C07, T01..T05 burn/planner/CLI mutants!"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_gs.start()
        self._p_lk.start()
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self.tmp.cleanup)
        self._orig_cfg = os.environ.get("CIMP_CONFIG_DIR")
        self._p_env = mock.patch.dict(os.environ, {
            "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
            "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
        })
        self._p_env.start()
        self.addCleanup(self._p_env.stop)

    def tearDown(self) -> None:
        if self._orig_cfg is None:
            os.environ.pop("CIMP_CONFIG_DIR", None)
        else:
            os.environ["CIMP_CONFIG_DIR"] = self._orig_cfg

    def _intake_from_hw(self, hw: FakeHardwareController, ws: ST.FleetWorkspace) -> dict:
        return IN.intake_card_driverless("0000:ee:1f.7", ws, bank_cls=hw.make_bank_cls())

    def test_burn_time_policy_gates_reject_all_handcrafted_attack_plans(self) -> None:
        hw = FakeHardwareController(devida=0x2082, fbp_def=0x600)
        ws = ST.FleetWorkspace.open(self.root / "ws_atk")
        snap = self._intake_from_hw(hw, ws)
        p1 = BU.create_combined_plan(snap, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True), column_targets=())
        base_plan = json.loads(Path(p1["plan_path"]).read_text(encoding="utf-8"))

        def _try_tampered(name: str, mutate_fn):
            d = json.loads(json.dumps(base_plan))
            mutate_fn(d)
            tp = self.root / f"atk_{name}.json"
            tp.write_text(json.dumps(d), encoding="utf-8")
            with self.assertRaises((B.HardwareError, RuntimeError, ValueError), msg=f"attack {name} must be refused"):
                BU.execute_combined_burn("0000:ee:1f.7", tp, ws, yes_burn=True, bank_cls=hw.make_bank_cls())
            self.assertEqual(len(hw.cmd_writes), 0, f"attack {name} must execute ZERO CMD_WRITEs")

        # Attack 1: rebrand=a100-80g (0x20B5 on 10 GB card)
        _try_tampered("devid_20b5", lambda d: d["ff"]["options"].update({"rebrand": "a100-80g"}))
        # Attack 2: allow_unmask_defective_fbp=True + fbp_target_mask=0x000
        _try_tampered("def_fbp_48g", lambda d: d["ff"]["options"].update({"allow_unmask_defective_fbp": True, "fbp_target_mask": 0}))
        # Attack 3: non-allowlisted poison / vgx columns
        _try_tampered("poison_col", lambda d: d["column"].update({"selected_targets": ["poison"]}))
        # Attack 4: single-pass Pass-1 + ecc/row_remap columns
        _try_tampered("single_pass_ecc", lambda d: d["column"].update({"selected_targets": ["ecc", "row_remap"]}))
        # Attack 5: Pass-2 columns on stock 0x2082 card (rebrand=None, no Pass 1)
        def _pass2_stock(d):
            d["pass_kind"] = "pass2_columns"
            d["ff"]["options"].update({"rebrand": None, "include_shaders": False, "include_pcie": False, "include_smspeed": False})
            d["ff"]["records"] = []
            d["column"]["selected_targets"] = ["ecc", "row_remap", "fp64"]
        _try_tampered("pass2_on_stock_2082", _pass2_stock)
        # Attack 6: live SW-IFF active on silicon -> refused at BOTH intake and burn!
        hw.regs[C.REG_EN_SW_OVERRIDE] = 1
        with self.assertRaises(B.HardwareError):
            IN.intake_card_driverless("0000:ee:1f.7", ws, bank_cls=hw.make_bank_cls())
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn("0000:ee:1f.7", Path(p1["plan_path"]), ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0

        # Attack 7: tampered FF record (row swap / altered word) refused before any write
        def _swap_rec(d):
            d["ff"]["records"][0]["record"] ^= 0x10000
        _try_tampered("tampered_word", _swap_rec)

        # Attack 8: --provision-ecc-inforom is removed (cannot succeed on burn boot because arming sets EN_SW_OVERRIDE=1)
        with self.assertRaises(TypeError):
            BU.execute_combined_burn(
                "0000:ee:1f.7",
                Path(p1["plan_path"]),
                ws,
                yes_burn=True,
                provision_ecc_inforom=True,
                bank_cls=hw.make_bank_cls(),
            )
        with self.assertRaises(SystemExit):
            cimp_10g.main(["burn", "--bdf", "0000:ee:1f.7", "--plan", p1["plan_path"], "--provision-ecc-inforom"])
        self.assertEqual(len(hw.cmd_writes), 0)

    def test_pass2_requires_20f1_subsys_145f_gfw_3ff_and_pass1_cold_receipt(self) -> None:
        hw = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        ws = ST.FleetWorkspace.open(self.root / "ws_p2")
        snap = self._intake_from_hw(hw, ws)
        ecid = snap["ecid"]
        p2 = BU.create_combined_plan(
            snap,
            ws,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            column_targets=("ecc", "row_remap", "fp64"),
        )
        plan_p = Path(p2["plan_path"])

        # 1. Missing Pass-1 cold-verify receipt -> REFUSED
        with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn("0000:ee:1f.7", plan_p, ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        self.assertEqual(len(hw.cmd_writes), 0)

        # Plant one Pass-1 DEVIDA=0x20F1 FF record in live hw.rows and bind receipt + journal to THIS card!
        p1_row_idx = C.FF_FIRST_RECORD_ROW
        p1_row_word = FP.encode_ff(2, 91, 0x20F1)
        hw.rows[p1_row_idx] = p1_row_word
        p1_plan_sha = "a" * 64
        j_p1 = self.root / "p1_burn.jsonl"
        j_p1.write_text(
            json.dumps({"event": "burn_start", "ecid": ecid}) + "\n"
            + json.dumps({"event": "burn_complete", "ecid": ecid, "plan_sha256": p1_plan_sha, "ff_burned": 9}) + "\n",
            encoding="utf-8",
        )
        ST.record_pass1_cold_verify_receipt(ecid, {
            "verified_cold_boot": True,
            "devida": "0x20F1",
            "devidb": "0x20F1",
            "sm_speed_full": True,
            "ff_burned": 9,
            "plan_sha256": p1_plan_sha,
            "expected_ff_records": [{"row": p1_row_idx, "record": f"0x{p1_row_word:08X}"}],
            "journal_path": str(j_p1),
            "journal_sha256": ST.sha256_file(j_p1),
            "pass1_burn_boot_id": "earlier-boot-id-0001",
            "cold_verify_boot_id": "verify-boot-id-0002",
            "expected_sm_count": 108,
        })

        # 2. Wrong subsys (stock 0x1557 or unreadable 0x0000) -> REFUSED
        for bad_sub in (0x1557, 0x1585, 0x0000):
            with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, bad_sub)):
                with self.assertRaises(B.HardwareError):
                    BU.execute_combined_burn("0000:ee:1f.7", plan_p, ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        self.assertEqual(len(hw.cmd_writes), 0)

        # 3. GFW != 0x3FF -> REFUSED
        hw.regs[C.REG_GFW_BOOT] = 0x0FF
        with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn("0000:ee:1f.7", plan_p, ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        hw.regs[C.REG_GFW_BOOT] = 0x3FF
        self.assertEqual(len(hw.cmd_writes), 0)

        # 4. All 4 preconditions met (0x20F1 + 0x145F + GFW=0x3FF + earlier-boot Pass-1 receipt) -> BURNS cleanly in order ecc -> row_remap -> fp64!
        with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                rc = BU.execute_combined_burn("0000:ee:1f.7", plan_p, ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        self.assertEqual(rc["status"], "burn_complete_needs_cold_boot")
        order = [b["target"] for b in rc["column_burned"]]
        self.assertEqual(order, ["ecc", "ecc", "row_remap", "row_remap", "fp64", "fp64"])

        # 5. Trying to burn AGAIN before cold-verify clears pending_cold_verify -> REFUSED!
        with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn("0000:ee:1f.7", plan_p, ws, yes_burn=True, bank_cls=hw.make_bank_cls())

    def test_burn_phase_order_and_hold_on_post_write_error(self) -> None:
        hw = FakeHardwareController(devida=0x2082, fbp_def=0x600)
        ws = ST.FleetWorkspace.open(self.root / "ws_ord")
        snap = self._intake_from_hw(hw, ws)
        # Standard CMP unlock (0x2082) defaults to zero columns (fp64 is Pass-2 only!)
        plan_std = BU.create_combined_plan(snap, ws, ff_opts=FP.FFPlanOptions(), column_targets=None)
        self.assertEqual(plan_std["column"]["selected_targets"], [])
        # Explicitly requesting fp64 on stock 0x2082 MUST be refused
        with self.assertRaises(B.HardwareError):
            BU.create_combined_plan(snap, ws, ff_opts=FP.FFPlanOptions(), column_targets=("fp64",))
        # Pass-1 plan (rebrand=a100-40g): corrupt JSON burn_phase labels -> burn MUST recompute phases
        # and write pre_column FF -> post_column_red SM-speed -> identity_last DEVID dead last!
        plan = BU.create_combined_plan(
            snap, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True), column_targets=()
        )
        pdata = json.loads(Path(plan["plan_path"]).read_text(encoding="utf-8"))
        for r in pdata["ff"]["records"]:
            r["burn_phase"] = "pre_column"
        Path(plan["plan_path"]).write_text(json.dumps(pdata), encoding="utf-8")

        with mock.patch.object(BU.time, "sleep", lambda _s: None):
            rc = BU.execute_combined_burn("0000:ee:1f.7", Path(plan["plan_path"]), ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        bo = rc["burn_order"]
        pre_idxs = [i for i, x in enumerate(bo) if x.startswith("ff:pre_column:")]
        red_idxs = [i for i, x in enumerate(bo) if x.startswith("ff:post_column_red:")]
        id_idxs = [i for i, x in enumerate(bo) if x.startswith("ff:identity_last:")]
        self.assertTrue(pre_idxs and red_idxs and id_idxs)
        self.assertLess(max(pre_idxs), min(red_idxs))
        self.assertLess(max(red_idxs), min(id_idxs))
        # Clear pending_cold_verify for the same ECID before testing hw2 post-write hold below!
        ST.clear_pending_cold_verify(snap["ecid"])

        # Any post-write HardwareError (not only PartialBurnError) MUST set host-global hold!
        hw2 = FakeHardwareController(devida=0x2082, fbp_def=0x600)
        hw2.fail_write_after_n = 2
        ws2 = ST.FleetWorkspace.open(self.root / "ws_hold2")
        snap2 = self._intake_from_hw(hw2, ws2)
        p_h = BU.create_combined_plan(snap2, ws2, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"), column_targets=())
        with mock.patch.object(BU.time, "sleep", lambda _s: None):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn("0000:ee:1f.7", Path(p_h["plan_path"]), ws2, yes_burn=True, bank_cls=hw2.make_bank_cls())
        self.assertIsNotNone(ws2.get_partial_hold(snap2["ecid"]))
        # Re-planning while hold is active MUST be refused!
        with self.assertRaises(B.HardwareError):
            BU.create_combined_plan(snap2, ws2, ff_opts=FP.FFPlanOptions(), column_targets=())

    def test_disable_direction_rollback_and_independent_verifier_checks(self) -> None:
        # 1. Disable-direction 48 -> 40 GiB rollback (--fbp-mask 0x600) with C1/8 FBPA ordered AFTER C1/19 FBP!
        hw = FakeHardwareController(devida=0x2082, fbp_def=0x000)
        ws = ST.FleetWorkspace.open(self.root / "ws_rb")
        snap = self._intake_from_hw(hw, ws)
        plan_rb = FP.plan_from_intake(snap, FP.FFPlanOptions(
            include_shaders=False,
            include_pcie=False,
            include_smspeed=False,
            fbp_target_mask=0x600,
        ))
        offs = [(r["chain"], r["offset"]) for r in plan_rb["records"]]
        self.assertIn((1, 19), offs)
        self.assertIn((1, 8), offs)
        # C1/19 (FBP_DISABLE) MUST precede C1/8 (FBPA) and C1/6,7,20,21 on disable-direction rollback!
        self.assertLess(offs.index((1, 19)), offs.index((1, 8)))
        for child_blk in ((1, 5), (1, 6), (1, 7), (1, 20), (1, 21)):
            if child_blk in offs:
                self.assertLess(offs.index((1, 19)), offs.index(child_blk))

        # 2. Pure disable-direction --exclude-gpc on an already-unlocked card (0x00 -> 0x04) orders GPC_DISABLE before TPCs!
        hw_unlk = FakeHardwareController(devida=0x2082, fbp_def=0x000)
        free_u = FP.first_free_row(hw_unlk.rows)
        hw_unlk.rows[free_u] = FP.encode_ff(1, 8, 0x0000)
        for g_i in (0, 1, 4):
            free_u += 1
            hw_unlk.rows[free_u] = FP.encode_ff(1, 10 + g_i, 0x0000)
        hw_unlk.regs[C.OPT_REGS["gpc_disable"]] = 0x00
        for g_i in range(8):
            hw_unlk.regs[C.TPC_DISABLE_REGS[g_i]] = 0x00
        snap_unlk = self._intake_from_hw(hw_unlk, ws)
        plan_gpc = FP.plan_from_intake(snap_unlk, FP.FFPlanOptions(exclude_gpcs=(2,), include_pcie=False, include_smspeed=False))
        self.assertTrue(plan_gpc["records"])

        # 3. Independent verifier catches defect unmasking, bad SKU, 0x20B5 DEVID, C2/39 b1 change, phase inversion, foreign bits
        rows = {i: int(v, 16) for i, v in enumerate(snap["rows_512"])}
        # Bad SKU
        self.assertTrue(FP.verify_ff_plan_independent(rows, [], {}, sku_id=0x20C2))
        # Defect unmasking caught even if records realize targets!
        good_recs = plan_gpc["records"]
        good_tgts = {k: int(v, 16) for k, v in plan_gpc["targets"].items()}
        issues_def = FP.verify_ff_plan_independent(rows, good_recs, good_tgts, defmasks={"gpc_disable": 0x08}, sku_id=0x2082)
        self.assertTrue(any("unmasks factory-defective" in i for i in issues_def))
        # C2/39 bit 1 change caught
        p_pcie = FP.plan_from_intake(snap, FP.FFPlanOptions(include_shaders=False, include_smspeed=False))
        c239 = [r for r in p_pcie["records"] if r["chain"] == 2 and r["offset"] == 39][0]
        self.assertEqual((c239["old"] ^ c239["new"]) & 0x0002, 0)
        mut_c239 = dict(c239)
        mut_c239["new"] = c239["new"] ^ 0x0002
        mut_c239["record"] = FP.encode_ff(2, 39, mut_c239["new"])
        self.assertTrue(any("bit 1" in i for i in FP.verify_ff_plan_independent(rows, [mut_c239], {"disable_gen3_speed": 0})))
        # (1,1) ECC lock OR-logic: (1,0), (0,1), (1,1) all detected; row_remap without ecc refused!
        for b29 in ((1, 0), (0, 1), (1, 1)):
            r_lk = dict(rows)
            r_lk[6] = (1 << 26) | (b29[0] << 29)
            r_lk[7] = (1 << 26) | (b29[1] << 29)
            cp_res = CP.plan_column_fuses(r_lk, ("ecc", "row_remap", "fp64"), auto_safe=False)
            self.assertTrue(cp_res["ecc_locked_11"])
            self.assertTrue(any("ECC-locked" in p for p in cp_res["problems"]))
        cp_no_ecc = CP.plan_column_fuses(rows, ("row_remap",), auto_safe=False)
        self.assertTrue(any("requires OPT_ECC_EN" in p for p in cp_no_ecc["problems"]))


class TestLiveInfoRomBridgeAndCli(unittest.TestCase):
    """Test LIVE non-sim InfoROM path, nvflashk --list parser, bridge save/restore, and CLI flags."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_gs.start()
        self._p_lk.start()
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self.tmp.cleanup)
        self._orig_cfg = os.environ.get("CIMP_CONFIG_DIR")
        self._p_env = mock.patch.dict(os.environ, {
            "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
            "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
        })
        self._p_env.start()
        self.addCleanup(self._p_env.stop)

    def tearDown(self) -> None:
        if self._orig_cfg is None:
            os.environ.pop("CIMP_CONFIG_DIR", None)
        else:
            os.environ["CIMP_CONFIG_DIR"] = self._orig_cfg

    def _build_minimal_ifr(self, devid: int = 0x2082, subdev: int = 0x1557) -> bytes:
        # Build a valid ROM v1.2 IFR container with ROM + validated 64-byte IMG v1.0 object
        import struct as _st
        img = bytearray(64)
        img[0:8] = b"IMG\x01\x00\x40\x00\x00"
        _st.pack_into("<HHHH", img, 24, devid, 0x10DE, subdev, 0x10DE)
        rom = bytearray(IF.ROM_SIZE)
        rom[0:3] = b"ROM"
        rom[3] = 1
        rom[4] = 2
        _st.pack_into("<H", rom, 5, IF.ROM_SIZE)
        rom[7] = 0x00
        rom[14:17] = b"IMG"
        _st.pack_into("<H", rom, 17, IF.ROM_SIZE)
        rom[IF.ROM_SIZE - 1] = (-sum(rom[:IF.ROM_SIZE - 1])) & 0xFF
        return bytes(rom) + bytes(img)

    def test_live_inforom_path_no_nameerror_and_strict_een_guards(self) -> None:
        bdf = "0000:02:00.0"
        ifr_src = self.root / "orig.ifr"
        ifr_src.write_bytes(self._build_minimal_ifr(0x2082, 0x1557))
        fake_nv = self.root / "fake_nvflash"
        fake_nv.write_text(
            f"#!/bin/sh\n"
            f"for a in \"$@\"; do\n"
            f"  if [ \"$a\" = \"--list\" ]; then\n"
            f"    echo \"<0> Other GPU (10DE,2684,10DE,16F1) S:00,B:01,D:00,F:00\"\n"
            f"    echo \"<1> GA100 (10DE,20F1,10DE,145F) S:00,B:02,D:00,F:00\"\n"
            f"    exit 0\n"
            f"  fi\n"
            f"done\n"
            f"cp \"{ifr_src}\" \"$5\" 2>/dev/null || cp \"{ifr_src}\" \"$4\" 2>/dev/null || true\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        fake_nv.chmod(0o755)

        sysfs = self.root / "sysfs" / bdf
        sysfs.mkdir(parents=True)
        (sysfs / "vendor").write_text("0x10de\n")
        (sysfs / "device").write_text("0x20f1\n")
        (sysfs / "subsystem_vendor").write_text("0x10de\n")
        (sysfs / "subsystem_device").write_text("0x145f\n")

        RealPath = Path
        def _fake_path(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealPath(self.root / "sysfs", *a[1:])
            return RealPath(*a)

        hw = FakeHardwareController(devida=0x20F1, devidb=0x20F1)
        hw.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        # Volatile OPT_ECC_EN=1 WITHOUT OTP rows 6/7 bit 28 MUST be refused!
        with mock.patch.object(IF, "Path", side_effect=_fake_path), \
             mock.patch.object(IF, "require_driverless", lambda *a, **k: None), \
             mock.patch.object(IF, "FuseBank", hw.make_bank_cls()):
            with self.assertRaises(RuntimeError):
                IF.provision_inforom(bdf, self.root / "b0_no_otp", nvflash=str(fake_nv), enable_ecc=True, dry_run=True)

        # Now burn OTP rows 6/7 bit 28 (real ECC fuses!)
        hw.rows[6] |= (1 << 28)
        hw.rows[7] |= (1 << 28)

        with mock.patch.object(IF, "Path", side_effect=_fake_path), \
             mock.patch.object(IF, "require_driverless", lambda *a, **k: None), \
             mock.patch.object(IF, "FuseBank", hw.make_bank_cls()):
            # 1. Clean 0x20F1 + subsys 0x145F + GFW 0x3FF + OTP r6/r7 b28=1 -> LIVE path works (no NameError!)
            m = IF.provision_inforom(bdf, self.root / "b1", nvflash=str(fake_nv), enable_ecc=None, dry_run=True, match_adapter_ids=True)
            self.assertTrue(m["enable_ecc"])
            self.assertEqual(m["adapter_index"], 1)
            # Two runs in the same second produce distinct backup directories (never overwrite original.ifr!)
            m2 = IF.provision_inforom(bdf, self.root / "b1", nvflash=str(fake_nv), enable_ecc=None, dry_run=True, match_adapter_ids=True)
            self.assertNotEqual(m["backup_dir"], m2["backup_dir"])

            # 2. Same-boot-as--6 (subsys still 0x1557 even with GFW=0x3FF) -> REFUSED for EEN=ON!
            (sysfs / "subsystem_device").write_text("0x1557\n")
            with self.assertRaises(RuntimeError):
                IF.provision_inforom(bdf, self.root / "b2", nvflash=str(fake_nv), enable_ecc=True, dry_run=True)
            # Derived mode also refuses EEN=ON when subsys=0x1557!
            with self.assertRaises(RuntimeError):
                IF.provision_inforom(bdf, self.root / "b2b", nvflash=str(fake_nv), enable_ecc=None, dry_run=True)

            # 3. Derived mode with GFW != 0x3FF -> REFUSED!
            (sysfs / "subsystem_device").write_text("0x145f\n")
            hw.regs[C.REG_GFW_BOOT] = 0x0FF
            with self.assertRaises(RuntimeError):
                IF.provision_inforom(bdf, self.root / "b3", nvflash=str(fake_nv), enable_ecc=None, dry_run=True)
            hw.regs[C.REG_GFW_BOOT] = 0x3FF

            # 4. (1,0) b29 lock (OR logic) -> REFUSED!
            hw.rows[6] |= (1 << 29)
            with self.assertRaises(RuntimeError):
                IF.provision_inforom(bdf, self.root / "b4", nvflash=str(fake_nv), enable_ecc=True, dry_run=True)
            hw.rows[6] &= ~(1 << 29)

        # 5. cimp_a100._guard_live_20f1_inforom checks OR for b29=(1,0), subsys=0x1557, and stock 0x2082!
        with mock.patch.object(B, "FuseBank", hw.make_bank_cls()):
            hw.rows[6] |= (1 << 29)
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, subsys_device=0x145F)
            hw.rows[6] &= ~(1 << 29)
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, subsys_device=0x1557)
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, allow_preboot_img=False, subsys_device=0x1557)
            # With --allow-preboot-img, Pass-1 EEN OFF sync on 0x1557 succeeds!
            cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, allow_preboot_img=True, subsys_device=0x1557)
            # Stock 0x2082 with --enable-ecc refused!
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x2082, subsys_device=0x1557)
            # 0x20F5 with stock CMP subsys 0x1557 refused!
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F5, subsys_device=0x1557)
            # 8 GB Stage 7 [F] proven single-session flow (0x20B5, subsys=0x1585, pre-boot GFW, OTP b28=1/1, no SW-IFF) PASSES!
            hw_8g = FakeHardwareController(devida=0x20B5, devidb=0x20B5)
            hw_8g.rows[6] |= (1 << 28)
            hw_8g.rows[7] |= (1 << 28)
            hw_8g.regs[C.OPT_REGS["opt_ecc_en"]] = 1
            hw_8g.regs[C.REG_GFW_BOOT] = 0x0FF
            with mock.patch.object(B, "FuseBank", hw_8g.make_bank_cls()):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20B5, subsys_device=0x1585)
                # Volatile OPT_ECC_EN=1 without OTP b28 still refused even on 0x20B5!
                hw_8g.rows[6] &= ~(1 << 28)
                with self.assertRaises(ValueError):
                    cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20B5, subsys_device=0x1585)


    def test_live_path_inforom_een_on_refuses_no_ecc_and_allows_disable_ecc(self) -> None:
        """Live (non-sim) InfoROM path with active EEN=ON: --no-ecc --execute refuses with 0 --flashinforom calls
        (while --save backup runs), and --disable-ecc executes exactly 1 --flashinforom write turning EEN OFF."""
        bdf = "0000:02:00.0"
        base_ifr = self._build_minimal_ifr(0x20F1, 0x145F)
        een_on_ifr, _added, _img_u = IF.patch_ifr(base_ifr, enable_ecc=True, disable_ecc=False)
        self.assertTrue(IF.een_is_enabled(IF.parse_ifr(een_on_ifr)[b"EEN"]))

        ifr_live = self.root / "live_card.ifr"
        ifr_live.write_bytes(een_on_ifr)
        nv_log = self.root / "nvflash_calls.log"
        nv_log.write_text("", encoding="utf-8")

        fake_nv = self.root / "fake_nvflash_live_een"
        fake_nv.write_text(
            f"""#!/bin/sh
echo "$@" >> "{nv_log}"
prev=""
for a in "$@"; do
  if [ "$a" = "--list" ]; then
    echo "<0> Other GPU (10DE,2684,10DE,16F1) S:00,B:01,D:00,F:00"
    echo "<1> GA100 (10DE,20F1,10DE,145F) S:00,B:02,D:00,F:00"
    exit 0
  fi
  if [ "$prev" = "--save" ]; then
    cp "{ifr_live}" "$a"
    exit 0
  fi
  if [ "$prev" = "--flashinforom" ]; then
    cp "$a" "{ifr_live}"
    exit 0
  fi
  prev="$a"
done
exit 0
""",
            encoding="utf-8",
        )
        fake_nv.chmod(0o755)

        sysfs = self.root / "sysfs_een_live" / bdf
        sysfs.mkdir(parents=True)
        (sysfs / "vendor").write_text("0x10de\n")
        (sysfs / "device").write_text("0x20f1\n")
        (sysfs / "subsystem_vendor").write_text("0x10de\n")
        (sysfs / "subsystem_device").write_text("0x145f\n")

        hw = FakeHardwareController(devida=0x20F1, devidb=0x20F1)
        hw.rows[6] |= (1 << 28)
        hw.rows[7] |= (1 << 28)
        hw.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        hw.regs[C.REG_GFW_BOOT] = 0x000003FF

        ws = ST.FleetWorkspace.open(self.root / "ws_live_een")

        def _nv_lines() -> list[str]:
            return [ln for ln in nv_log.read_text(encoding="utf-8").splitlines() if ln.strip()]

        import ten_gb.sim as _tgsim
        with mock.patch.object(IF, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "sysfs_een_live")), \
             mock.patch.object(IF, "require_driverless", lambda *a, **k: None), \
             mock.patch.object(IF, "FuseBank", hw.make_bank_cls()), \
             mock.patch.object(_tgsim, "active_sim", lambda: None), \
             mock.patch.object(cimp_10g.sys.stdin, "isatty", return_value=True):
            # 1. Direct live provision_inforom(--no-ecc, execute): refuses before any --flashinforom write
            with self.assertRaises(RuntimeError) as ctx:
                IF.provision_inforom(
                    bdf,
                    self.root / "bk_live_refuse",
                    nvflash=str(fake_nv),
                    enable_ecc=False,
                    allow_disable_ecc=False,
                    dry_run=False,
                    ws=ws,
                )
            self.assertIn("ECC is ON now, this will turn it OFF", str(ctx.exception))
            lines_ref = _nv_lines()
            self.assertGreaterEqual(sum(1 for ln in lines_ref if "--save" in ln), 1, "expected --save backup read")
            self.assertEqual(sum(1 for ln in lines_ref if "--flashinforom" in ln), 0, "must NOT call --flashinforom")
            self.assertTrue(IF.een_is_enabled(IF.parse_ifr(ifr_live.read_bytes())[b"EEN"]))

            # 2. Live CLI `a100 inforom --no-ecc --execute`: also refuses with 0 --flashinforom calls
            nv_log.write_text("", encoding="utf-8")
            with mock.patch("builtins.input", return_value=f"INFOROM {bdf}"):
                rc_ref = cimp_10g.main([
                    "--state-dir", str(ws.root), "a100", "inforom",
                    "--bdf", bdf, "--nvflash", str(fake_nv), "--no-ecc", "--execute",
                ])
            self.assertNotEqual(rc_ref, 0)
            lines_cli_ref = _nv_lines()
            self.assertGreaterEqual(sum(1 for ln in lines_cli_ref if "--save" in ln), 1)
            self.assertEqual(sum(1 for ln in lines_cli_ref if "--flashinforom" in ln), 0)
            self.assertTrue(IF.een_is_enabled(IF.parse_ifr(ifr_live.read_bytes())[b"EEN"]))

            # 3. Positive case via CLI `--disable-ecc --execute`: writes exactly once and verifies EEN=OFF
            nv_log.write_text("", encoding="utf-8")
            with mock.patch("builtins.input", return_value=f"DISABLE ECC {bdf}"):
                rc_ok = cimp_10g.main([
                    "--state-dir", str(ws.root), "a100", "inforom",
                    "--bdf", bdf, "--nvflash", str(fake_nv), "--disable-ecc", "--execute",
                ])
            self.assertEqual(rc_ok, 0)
            lines_ok = _nv_lines()
            self.assertEqual(sum(1 for ln in lines_ok if "--flashinforom" in ln), 1, "expected exactly 1 --flashinforom write")
            self.assertEqual(sum(1 for ln in lines_ok if "--save" in ln), 2, "expected pre-backup and post-write readback --save")
            self.assertFalse(IF.een_is_enabled(IF.parse_ifr(ifr_live.read_bytes())[b"EEN"]))

    def test_nvflashk_list_parser_real_and_non_interactive_tty_guard(self) -> None:
        # Test REAL list_nvflash_adapters + resolve_adapter_index_for_bdf (unmocked parser!)
        fake_bin = self.root / "fake_nvlist"
        def _run_list(text: str):
            fake_bin.write_text(f"#!/bin/sh\ncat <<'TXT'\n{text}\nTXT\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            return AV.list_nvflash_adapters(str(fake_bin))

        # Real nvflash prints 2-digit F:00 / F:01 / F:07; single-digit F:0 also supported; F:08/F:10/F:000 rejected!
        res = _run_list(
            "<0> RTX (10DE,2684,10DE,16F1) S:0000,B:01,D:00,F:00\n"
            "<1> GA100 (10DE,20F1,10DE,145F) S:00010000,B:01,D:00,F:00\n"
            "<2> FN1 (10DE,20F1,10DE,145F) S:00,B:02,D:00,F:01\n"
            "<3> FN7 (10DE,20F1,10DE,145F) S:00,B:03,D:00,F:7\n"
            "<4> BAD8 (10DE,20F1,10DE,145F) S:00,B:04,D:00,F:08\n"
            "<5> BAD10 (10DE,20F1,10DE,145F) S:00,B:05,D:00,F:10\n"
            "<6> BAD3D (10DE,20F1,10DE,145F) S:00,B:06,D:00,F:000\n"
        )
        self.assertEqual(res["bdf_to_index"].get("0000:01:00.0"), 0)
        self.assertEqual(res["bdf_to_index"].get("00010000:01:00.0"), 1)
        self.assertEqual(res["bdf_to_index"].get("0000:02:00.1"), 2)
        self.assertNotIn("0000:02:00.0", res["bdf_to_index"])
        self.assertEqual(res["bdf_to_index"].get("0000:03:00.7"), 3)
        self.assertNotIn("0000:04:00.0", res["bdf_to_index"])
        self.assertNotIn("0000:05:00.0", res["bdf_to_index"])
        self.assertNotIn("0000:06:00.0", res["bdf_to_index"])

        # Missing (10DE,XXXX, fails closed when expected_devids given
        _run_list("<0> GA100 S:00,B:02,D:00,F:0\n")
        with self.assertRaises(RuntimeError):
            AV.resolve_adapter_index_for_bdf(str(fake_bin), "0000:02:00.0", expected_devids=(0x20F1,))

        # Duplicate BDF fails closed
        _run_list(
            "<0> RTX (10DE,2684,10DE,16F1) S:00,B:02,D:00,F:0\n"
            "<1> GA100 (10DE,20F1,10DE,145F) S:00,B:02,D:00,F:0\n"
        )
        with self.assertRaises(RuntimeError):
            AV.resolve_adapter_index_for_bdf(str(fake_bin), "0000:02:00.0", expected_devids=(0x20F1,))

        # Live non-interactive -6 reaches TTY guard (with passing preflight!) and refuses!
        rom = self.root / "a100.rom"
        _make_fake_a100_rom(rom, 0x20F1)
        ws = ST.FleetWorkspace.open(self.root / "ws_tty")
        _run_list("<0> GA100 (10DE,20F1,10DE,145F) S:00,B:02,D:00,F:00\n")
        ok_pf = {"ready": True, "issues": [], "warnings": [], "rom": {"versions": ["92.00.90.00.08"], "sha256": "0" * 64}, "detected_ga100_count": 1, "nvflashk": str(fake_bin)}
        with mock.patch.object(AV, "a100_preflight", return_value=ok_pf), \
             mock.patch.object(AV, "find_tool_binary", return_value=str(fake_bin)):
            with self.assertRaises(RuntimeError) as ctx:
                AV.flash_a100_vbios("0000:02:00.0", "a100-40g", rom, ws, yes_flash=True, interactive_tty=False)
            self.assertIn("interactive TTY", str(ctx.exception))

    @unittest.skipIf(os.geteuid() != 0, "requires root (uid 0) for root-owned lock/PCI bridge guard checks")
    def test_bridge_save_restore_and_gen1_refusal_across_all_3_clis(self) -> None:
        br = "0000:00:01.0"
        gpu = "0000:02:00.0"
        br_dir = self.root / "sysfs_br" / br
        br_dir.mkdir(parents=True)
        cfg = bytearray(256)
        cfg[0x06] = 0x10
        cfg[0x0E] = 1
        cfg[0x34] = 0x40
        cfg[0x40] = 0x10
        cfg[0x41] = 0x00
        cfg[0x40 + 0x0C] = 0x04  # LnkCap max speed = Gen4
        cfg[0x40 + 0x30] = 0x04  # LnkCtl2 current = Gen4 (0x0004)
        (br_dir / "config").write_bytes(bytes(cfg))

        RealPath = Path
        def _fake_p(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealPath(self.root / "sysfs_br", *a[1:])
            return RealPath(*a)

        rw_gen4 = [{"name": "LnkCtl2", "offset": 0x70, "width": "w", "value": 0x0001, "orig_value": 0x0004}]
        rw_gen2 = [{"name": "LnkCtl2", "offset": 0x70, "width": "w", "value": 0x0001, "orig_value": 0x0002}]

        with mock.patch.object(AV, "Path", side_effect=_fake_p), \
             mock.patch.object(AV, "inspect_pci_bridge_readiness", return_value={
                 "bridge_bdf": br, "ready": False, "ok": False, "issues": ["clamp"], "warnings": [],
                 "repair_writes": rw_gen4,
             }):
            # Gen1 (0x0001), below-max Gen2/Gen3 (0x0002/0x0003 on Gen4), reserved (0x0005/0x0024), and 0xFFFF MUST be refused!
            for bad_v in (0x0001, 0x0000, 0x0002, 0x0003, 0x0005, 0x0006, 0x0024, 0xFFFF):
                with self.assertRaises(ValueError, msg=f"bridge restore 0x{bad_v:04X} must be refused on Gen4"):
                    AV.restore_pci_bridge_after_flash(gpu, bad_v, execute=False)
            # repair_pci_bridge_for_flash saves original 0x0004 (verifies M08!) and a second repair from 0x0002 does NOT clobber it!
            after_ok = {"bridge_bdf": br, "ready": True, "ok": True, "issues": [], "warnings": [], "repair_writes": []}
            before_g4 = {"bridge_bdf": br, "ready": False, "ok": False, "issues": ["clamp"], "warnings": [], "repair_writes": rw_gen4}
            before_g2 = {"bridge_bdf": br, "ready": False, "ok": False, "issues": ["clamp"], "warnings": [], "repair_writes": rw_gen2}
            with mock.patch.object(AV.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                with mock.patch.object(AV, "inspect_pci_bridge_readiness", side_effect=[before_g4, after_ok]):
                    AV.repair_pci_bridge_for_flash(gpu, execute=True)
                self.assertEqual(int(AV._load_bridge_orig_lnkctl2(br)["orig_lnkctl2"]), 0x0004)
                with mock.patch.object(AV, "inspect_pci_bridge_readiness", side_effect=[before_g2, after_ok]):
                    AV.repair_pci_bridge_for_flash(gpu, execute=True)
                self.assertEqual(int(AV._load_bridge_orig_lnkctl2(br)["orig_lnkctl2"]), 0x0004)
            # Save original Gen4 LnkCtl2 (0x0004) -> all 3 CLIs restore without TypeError or argparse error!
            AV._save_bridge_orig_lnkctl2(gpu, br, 0x70, 0x0004)
            r_auto = AV.restore_pci_bridge_after_flash(gpu, None, execute=False)
            self.assertTrue(r_auto["ok"])
            self.assertEqual(r_auto["restore_value"], "0x0004")

            for mod, argv in (
                (cimp_10g, ["a100", "bridge", "--bdf", gpu, "--restore-lnkctl2", "--json"]),
                (cimp_a100, ["bridge-check", "--bdf", gpu, "--restore-lnkctl2", "--json"]),
                (cimp_diag, ["bridge", "--bdf", gpu, "--restore-lnkctl2", "--json"]),
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mod.main(argv=argv) if mod is cimp_a100 else mod.main(argv)
                self.assertEqual(rc, 0, f"{mod.__name__} {argv} failed")
                parsed = json.loads(buf.getvalue())
                self.assertEqual(parsed["restore_value"], "0x0004")

    def test_cli_confirm_tty_typed_phrase_and_pass2_conflict_refusals(self) -> None:
        # 1. --non-interactive-confirm refused outside sim
        with self.assertRaises(SystemExit):
            cimp_10g._confirm_tty("BURN 0000:ee:1f.7", "test", non_interactive_ok=True)
        # 2. Wrong typed phrase refused on TTY
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value="WRONG PHRASE"):
            with self.assertRaises(SystemExit):
                cimp_10g._confirm_tty("BURN 0000:ee:1f.7", "test", non_interactive_ok=False)
        # 3. Exact typed phrase accepted on TTY
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", return_value="BURN 0000:ee:1f.7"):
            cimp_10g._confirm_tty("BURN 0000:ee:1f.7", "test", non_interactive_ok=False)

        # 4. --pass 2 with conflicting FF flags (--exclude-gpc / --48g / --a100-40g) refused!
        hw = FakeHardwareController(devida=0x20F1, devidb=0x20F1)
        ws_dir = self.root / "ws_cli_p2"
        ws = ST.FleetWorkspace.open(ws_dir)
        snap = IN.intake_card_driverless("0000:ee:1f.7", ws, bank_cls=hw.make_bank_cls())
        for bad_flag in (["--exclude-gpc", "1"], ["--48g"], ["--a100-40g"]):
            with self.assertRaises(SystemExit):
                cimp_10g.main(["--state-dir", str(ws_dir), "plan", "--intake", snap["dump_path"], "--pass", "2"] + bad_flag)

        # 5. --48g on defective-FBP card refused (and removed --probe48g-receipt flag rejected by argparse)
        with self.assertRaises(SystemExit):
            cimp_10g.main(["--state-dir", str(ws_dir), "plan", "--intake", snap["dump_path"], "--48g"])
        with self.assertRaises(SystemExit):
            cimp_10g.main(["--state-dir", str(ws_dir), "plan", "--intake", snap["dump_path"], "--probe48g-receipt", "x.json"])

    def test_sim_full_two_pass_a100_40gb_lifecycle(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "sim_e2e")
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            # Stage 1: RIR direct write (row 0 = 0x00950015) -> cold reboot
            rir_res = RIR.execute_rir_open(bdf, ws, yes_burn=True, auto_open_plm=True)
            self.assertEqual(rir_res["plan"]["ops"][0]["alias_fuseaddr"], 0)
            sim.reboot(cold=True)

            # Stage 2: Pass 1 (FF + DEVIDA/B=0x20F1, ZERO columns) -> cold reboot -> cold verify (writes Pass-1 receipt!)
            snap1 = IN.intake_card_driverless(bdf, ws)
            p1 = BU.create_combined_plan(snap1, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
            self.assertEqual(p1["column"]["pending_count"], 0)
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                b1 = BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws, yes_burn=True)
            self.assertEqual(b1["status"], "burn_complete_needs_cold_boot")
            sim.reboot(cold=True)
            cv1 = BU.verify_cold_boot(bdf, Path(p1["plan_path"]), ws)
            self.assertTrue(cv1["passed"])
            self.assertIsNotNone(ST.get_pass1_cold_verify_receipt(snap1["ecid"]))

            # Stage 3: Flash A100-40GB VBIOS -> cold reboot onto 0x20F1/0x145F -> fresh intake -> InfoROM IMG (EEN OFF)
            rom = self.root / "92.00.90.00.08.rom"
            _make_fake_a100_rom(rom, 0x20F1)
            fl = AV.flash_a100_vbios(bdf, "a100-40g", rom, ws, yes_flash=True, interactive_tty=False)
            self.assertEqual(fl["status"], "flashed_needs_cold_boot")
            # Same-boot InfoROM write after VBIOS flash MUST be refused until cold-cycled
            with self.assertRaises(RuntimeError) as ctx_sb:
                IF.provision_inforom(bdf, ws.root / "backups" / "ifr_sameboot", enable_ecc=False, dry_run=False, match_adapter_ids=True, ws=ws)
            self.assertIn("cold power cycle", str(ctx_sb.exception).lower())
            sim.reboot(cold=True)

            # Stage 4: Fresh intake on booted A100 VBIOS -> InfoROM IMG (EEN OFF) -> Pass 2 columns -> cold verify -> InfoROM EEN ON!
            snap2 = IN.intake_card_driverless(bdf, ws)
            IF.provision_inforom(bdf, ws.root / "backups" / "ifr", enable_ecc=False, dry_run=False, match_adapter_ids=True, ws=ws)
            p2 = BU.create_combined_plan(
                snap2,
                ws,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            )
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                b2 = BU.execute_combined_burn(bdf, Path(p2["plan_path"]), ws, yes_burn=True)
            self.assertEqual(b2["status"], "burn_complete_needs_cold_boot")
            sim.reboot(cold=True)
            cv2 = BU.verify_cold_boot(bdf, Path(p2["plan_path"]), ws)
            self.assertTrue(cv2["passed"])
            ifr2 = IF.provision_inforom(bdf, ws.root / "backups" / "ifr2", enable_ecc=None, dry_run=False, match_adapter_ids=True)
            self.assertTrue(ifr2["enable_ecc"])


    def test_burn_rebuild_ecid_hold_taint_and_column_guards(self) -> None:
        # S04: atomic_write_json creates 0o600 mode files
        mode_file = self.root / "secret_state.json"
        ST.atomic_write_json(mode_file, {"k": 1})
        self.assertEqual(mode_file.stat().st_mode & 0o777, 0o600)

        # F05 & F13: real FuseBank column FUSEADDR latch mismatch and non-blank FF row refusal
        hw_f = FakeHardwareController(dsov=0)
        bank_cls_f = hw_f.make_bank_cls()
        b = bank_cls_f("0000:02:00.0", allow_writes=True)
        try:
            BU.arm_dsov_open_card(b, sleep_fn=lambda _s: None)
            hw_f.fail_fuseaddr_latch = True
            with self.assertRaises(B.HardwareError):
                b.burn_column_delta(6, hw_f.rows[6], 1 << 28)
            hw_f.fail_fuseaddr_latch = False
            free_r = FP.first_free_row(hw_f.rows)
            hw_f.rows[free_r] = 0x12345678
            with self.assertRaises(B.HardwareError):
                b.burn_ff_row(free_r, FP.encode_ff(1, 19, 0x0600))
        finally:
            b.close()

        # C02, C06, C07: column planner allow-list, cross-guard (b29 on row_remap), same-row guard (b29 on ecc)
        rows_clean = {r: 0 for r in range(C.ROW_COUNT)}
        rows_clean[6] = 1 << 26
        rows_clean[7] = 1 << 26
        bad_ct = C.ColumnTarget(name="bad_col", description="bad", pri_row=20, red_row=21, burn_bit=0, opt_reg=None, opt_expected=None)
        with mock.patch.dict(C.COLUMN_TARGETS, {"bad_col": bad_ct}),              mock.patch.object(C, "DENY_COLUMN_ROWS", ()):
            res_c02 = CP.plan_column_fuses(rows_clean, ["bad_col"])
        self.assertTrue(any("allowlist" in p for p in res_c02["problems"]))

        rows_b29 = dict(rows_clean)
        rows_b29[6] |= (1 << 29) | (1 << 28)
        rows_b29[7] |= (1 << 28)
        # C06: row_remap cross-guard catches r6 b29=1 even when ecc bit 28 is set
        res_c06 = CP.plan_column_fuses(rows_b29, ["row_remap"])
        self.assertTrue(any("cross-guard" in p for p in res_c06["problems"]))
        # C07: ecc same-row guard catches r6 b29=1
        rows_b29_no28 = dict(rows_clean)
        rows_b29_no28[6] |= (1 << 29)
        res_c07 = CP.plan_column_fuses(rows_b29_no28, ["ecc"])
        self.assertTrue(any("PRI row 6" in p for p in res_c07["problems"]))

        # T01 & T02: CLI _confirm_tty refuses --non-interactive-confirm outside sim and refuses non-TTY without it
        fake_notty = mock.Mock()
        fake_notty.isatty.return_value = False
        with mock.patch.object(cimp_10g, "active_sim", return_value=None):
            with self.assertRaises(SystemExit):
                cimp_10g._confirm_tty("YES", "prompt", non_interactive_ok=True)
            with mock.patch.object(cimp_10g.sys, "stdin", fake_notty):
                with self.assertRaises(SystemExit):
                    cimp_10g._confirm_tty("YES", "prompt", non_interactive_ok=False)

        # T05: CLI plan --pass 1 emits zero column ops on simulated 0x2082 card
        ws_t05 = ST.FleetWorkspace.open(self.root / "ws_t05")
        SimMachine.init(ws_t05, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws_t05) as sim_t05:
            sim_bdf = sorted(sim_t05.cards)[0]
            RIR.execute_rir_open(sim_bdf, ws_t05, yes_burn=True, auto_open_plm=True)
            sim_t05.reboot(cold=True)
            snap_t05 = IN.intake_card_driverless(sim_bdf, ws_t05)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cimp_10g.main(["--state-dir", str(ws_t05.root), "plan", "--ecid", snap_t05["ecid"], "--pass", "1", "--json"])
            self.assertEqual(rc, 0)
            p_t05 = json.loads(buf.getvalue())
            self.assertEqual(p_t05["column"]["pending_count"], 0)

        # Now exercise burn.py guards directly against FakeHardwareController (B02/B04/B05/B06/B07/B08/B09/B13/B17/B19/B21/B24/S03)
        ws = ST.FleetWorkspace.open(self.root / "ws_mut")
        bdf = "0000:ee:1f.7"
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0)
        bank_cls = hw.make_bank_cls()

        def _make_fake_intake(hw_obj, dev_override=None):
            did = dev_override if dev_override is not None else hw_obj.regs[C.OPT_REGS["devida"]]
            ecid_h, _ecid_x = B.decode_ecid({k: hw_obj.regs[addr] for k, addr in C.ECID_REGS.items()})
            return {
                "bdf": bdf, "ecid": ecid_h, "ecid_hex24": "00" * 12, "sku_id": did, "pci_device": did,
                "iff_lo": C.IFF_WINDOW_LO_DEFAULT,
                "rows_512": [f"0x{hw_obj.rows[i]:08X}" for i in range(C.ROW_COUNT)],
                "opt_regs": {k: f"0x{hw_obj.regs.get(addr, 0):08X}" for k, addr in C.OPT_REGS.items()}
                | {f"tpc_gpc{i}_defective": f"0x{hw_obj.regs[C.TPC_DEFECTIVE_REGS[i]]:08X}" for i in range(8)}
                | {f"tpc_gpc{i}_disable": f"0x{hw_obj.regs[C.TPC_DISABLE_REGS[i]]:08X}" for i in range(8)},
            }

        # B24 & P17: create_combined_plan and plan_from_intake refuse 0x20C2 (8 GB)
        ink_8g = _make_fake_intake(hw, dev_override=0x20C2)
        with self.assertRaises(RuntimeError):
            FP.plan_from_intake(ink_8g, FP.FFPlanOptions())
        with self.assertRaises(RuntimeError):
            BU.create_combined_plan(ink_8g, ws, ff_opts=FP.FFPlanOptions())

        ink = _make_fake_intake(hw)
        plan_obj = BU.create_combined_plan(ink, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        plan_path = Path(plan_obj["plan_path"])

        def _run_burn(pp: Path, *, yes: bool = True, hw_obj=hw, bcls=bank_cls):
            with mock.patch.object(B, "require_driverless", lambda *a, **k: None), mock.patch.object(BU, "FuseBank", bcls),                  mock.patch.object(BU, "hardware_lock", lambda *a, **k: contextlib.nullcontext()),                  mock.patch.object(BU.time, "sleep", lambda _s: None):
                return BU.execute_combined_burn(bdf, pp, ws, yes_burn=yes, bank_cls=bcls)

        # B21 & S03: volatile taint active refuses burn
        ST.record_volatile_probe_taint(bdf, ink["ecid"], 0x000)
        self.assertIsNotNone(ST.active_volatile_probe_taint(ws))
        with self.assertRaises(B.HardwareError):
            _run_burn(plan_path, yes=False)
        # Clear taint file for subsequent checks
        for tp in (ST._global_state_root() / "taint").glob("*.json"):
            tp.unlink()

        # B13: ECID mismatch refused
        p_ecid = json.loads(plan_path.read_text())
        p_ecid["ecid"] = "V99-F99-DEAD-BEEF-W00-X00-Y00"
        pp_ecid = self.root / "p_ecid.json"
        pp_ecid.write_text(json.dumps(p_ecid))
        with self.assertRaises(B.HardwareError):
            _run_burn(pp_ecid, yes=False)

        # B04: independent verifier issues block burn
        with mock.patch.object(BU, "verify_ff_plan_independent", return_value=["synthetic_ind_fail"]):
            with self.assertRaises(B.HardwareError):
                _run_burn(plan_path, yes=False)

        # B05: first_free_row check catches occupied planned row when silicon advances
        p_b05 = json.loads(plan_path.read_text())
        p_b05["ff"]["records"][0]["row"] = C.FF_FIRST_RECORD_ROW
        pp_b05 = self.root / "p_b05.json"
        pp_b05.write_text(json.dumps(p_b05))
        with self.assertRaises(B.HardwareError):
            _run_burn(pp_b05, yes=False)

        # B02: burn uses rebuilt FF records (ignoring tampered burn_phase in plan JSON!)
        p_b02 = json.loads(plan_path.read_text())
        p_b02["ff"]["records"][0]["burn_phase"] = "identity_last"
        pp_b02 = self.root / "p_b02.json"
        pp_b02.write_text(json.dumps(p_b02))
        hw_b02 = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0)
        res_b02 = _run_burn(pp_b02, yes=True, hw_obj=hw_b02, bcls=hw_b02.make_bank_cls())
        self.assertEqual(res_b02["ff_burned"][0]["phase"], "pre_column")
        # Clear host-global pending_cold_verify before running the next independent test on the same synthetic ECID
        ST.clear_pending_cold_verify(ink["ecid"])

        # B17 & B19: non-PartialBurnError exception during burn_ff_row MUST write host-global FF hold!
        hw_b19 = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0)
        bcls_b19 = hw_b19.make_bank_cls()
        ws_b19 = ST.FleetWorkspace.open(self.root / "ws_b19")
        orig_burn_ff = B.FuseBank.burn_ff_row
        def _boom_ff(self_b, row, word, **kw):
            raise RuntimeError("transient_ff_boom")
        with mock.patch.object(B, "require_driverless", lambda *a, **k: None), mock.patch.object(BU, "FuseBank", bcls_b19),              mock.patch.object(B.FuseBank, "burn_ff_row", _boom_ff),              mock.patch.object(BU, "hardware_lock", lambda *a, **k: contextlib.nullcontext()),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            with self.assertRaises(RuntimeError):
                BU.execute_combined_burn(bdf, plan_path, ws_b19, yes_burn=True, bank_cls=bcls_b19)
        hold_b19 = ws_b19.get_partial_hold(ink["ecid"])
        self.assertIsNotNone(hold_b19)
        self.assertEqual(hold_b19["kind"], "ff")
        ws_b19.clear_partial_hold(ink["ecid"], reason="test cleanup")
        ST.clear_global_pre_burn_recovery(ink["ecid"])

        # B06, B07, B08, B09: Pass-2 column rebuild signature, live guard problems, and rebuilt op usage
        hw2 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0)
        ink2 = _make_fake_intake(hw2)
        ws2 = ST.FleetWorkspace.open(self.root / "ws_p2_mut")
        # Record a real card-bound Pass-1 cold verify receipt from an earlier boot
        p2m_row = C.FF_FIRST_RECORD_ROW
        p2m_word = FP.encode_ff(2, 91, 0x20F1)
        hw2.rows[p2m_row] = p2m_word
        ink2 = _make_fake_intake(hw2)
        j_p2m = self.root / "p1_mut.jsonl"
        j_p2m.write_text(
            json.dumps({"event": "burn_start", "ecid": ink2["ecid"]}) + "\n"
            + json.dumps({"event": "burn_complete", "ecid": ink2["ecid"], "plan_sha256": "a" * 64, "ff_burned": 9}) + "\n",
            encoding="utf-8",
        )
        ST.record_pass1_cold_verify_receipt(ink2["ecid"], {
            "bdf": bdf, "plan_sha256": "a" * 64, "devida": "0x20F1", "devidb": "0x20F1",
            "sm_speed_full": True, "ff_burned": 9,
            "expected_ff_records": [{"row": p2m_row, "record": f"0x{p2m_word:08X}"}],
            "journal_path": str(j_p2m),
            "journal_sha256": ST.sha256_file(j_p2m), "verified_cold_boot": True,
            "pass1_burn_boot_id": "prev-boot-0001", "cold_verify_boot_id": "verify-boot-0002",
        })
        sysfs2 = self.root / "sysfs_p2_mut" / bdf
        sysfs2.mkdir(parents=True)
        (sysfs2 / "device").write_text("0x20f1\n")
        (sysfs2 / "subsystem_device").write_text("0x145f\n")
        RealPath = Path
        def _fake_p2(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealPath(self.root / "sysfs_p2_mut", *a[1:])
            return RealPath(*a)

        p2 = BU.create_combined_plan(
            ink2, ws2,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            column_targets=("ecc", "row_remap", "fp64"),
        )
        p2_path = Path(p2["plan_path"])

        def _run_p2(pp: Path, *, yes: bool = False, hw_obj=hw2):
            with mock.patch.object(B, "require_driverless", lambda *a, **k: None), \
                 mock.patch.object(BU, "sysfs_pci_device_dir", lambda b, **_kw: self.root / "sysfs_p2_mut" / B.normalize_bdf(b)), \
                 mock.patch.object(BU, "FuseBank", hw_obj.make_bank_cls()), \
                 mock.patch.object(BU, "hardware_lock", lambda *a, **k: contextlib.nullcontext()), \
                 mock.patch.object(BU.time, "sleep", lambda _s: None):
                return BU.execute_combined_burn(bdf, pp, ws2, yes_burn=yes, bank_cls=hw_obj.make_bank_cls())

        # B06 & B08: tampered column op delta in plan JSON refused
        p2_bad = json.loads(p2_path.read_text())
        p2_bad["column"]["ops"][0]["delta"] = 1 << 27
        pp2_bad = self.root / "p2_bad.json"
        pp2_bad.write_text(json.dumps(p2_bad))
        with self.assertRaises(B.HardwareError):
            _run_p2(pp2_bad, yes=True)

        # B09: live r6 b29=1 makes live column guard problems non-empty -> refused
        hw2_b29 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, ecc_b29=(1, 0))
        with self.assertRaises(B.HardwareError):
            _run_p2(p2_path, yes=False, hw_obj=hw2_b29)

        # B07: tampered metadata field ('role') in plan JSON is ignored because rebuilt_pending is burned
        p2_role = json.loads(p2_path.read_text())
        p2_role["column"]["ops"][0]["role"] = "TAMPERED_ROLE"
        pp2_role = self.root / "p2_role.json"
        pp2_role.write_text(json.dumps(p2_role))
        hw2_ok = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0)
        hw2_ok.rows[p2m_row] = p2m_word
        res_p2 = _run_p2(pp2_role, yes=True, hw_obj=hw2_ok)
        self.assertEqual(res_p2["column_burned"][0]["role"], "PRI")

    def test_ff_plan_and_independent_verifier_all_invariants(self) -> None:
        # P18: include_nvlink defaults to False
        self.assertFalse(FP.FFPlanOptions().include_nvlink)

        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0)
        # Seed a defective TPC bit on active GPC 2 (bit 1 = 0x02)
        hw.regs[C.TPC_DEFECTIVE_REGS[2]] = 0x02
        hw.regs[C.TPC_DISABLE_REGS[2]] = 0x02
        # Update factory FF rows to include tpc_gpc2_disable=0x02
        rows = dict(hw.rows)
        blks = FP.replay_ff(rows)
        tpc2_ff = C.FF_FIELDS["tpc_gpc2_disable"]
        old_blk = blks.get((tpc2_ff.chain, tpc2_ff.bit // 16), 0)
        new_blk = (old_blk & ~(0xFF << (tpc2_ff.bit % 16))) | (0x02 << (tpc2_ff.bit % 16))
        rows[FP.first_free_row(rows)] = FP.encode_ff(tpc2_ff.chain, tpc2_ff.bit // 16, new_blk)

        defmasks = {
            "gpc_disable": 0x00, "pes_disable": 0x00,
            "fbp_disable": 0x600, "fbpa_disable": FP.expand_fbp_pair_mask(0x600),
            "fbio_disable": FP.expand_fbp_pair_mask(0x600), "rop_l2_disable": FP.expand_fbp_pair_mask(0x600),
            "sys_pipe_disable": 0x00, "nvdec_disable": 0x00,
            **{f"tpc_gpc{i}_disable": (0x02 if i == 2 else 0x00) for i in range(8)},
        }

        # P13 & P14: active GPC defective TPC bit 0x02 preserved in compute_ff_targets
        tgts = FP.compute_ff_targets(rows, defmasks, FP.FFPlanOptions(include_mig_sys_pipe=True, keep_off_sys_pipe=0x80))
        self.assertEqual(tgts["tpc_gpc2_disable"] & 0x02, 0x02)
        # P19: keep_off_sys_pipe preserved in sys_pipe_disable target
        self.assertEqual(tgts["sys_pipe_disable"] & 0x80, 0x80)

        # P12: defect-preservation invariant in compute_ff_targets refuses unmasking defective bits
        with mock.patch.object(FP, "expand_fbp_pair_mask", return_value=0):
            with self.assertRaises(RuntimeError):
                FP.compute_ff_targets(rows, defmasks, FP.FFPlanOptions(fbp_target_mask=0x600))

        # P16: require_existing_blocks refuses missing factory block
        empty_rows = {r: 0 for r in range(C.ROW_COUNT)}
        with self.assertRaises(RuntimeError):
            FP.build_ff_plan(empty_rows, {"gpc_disable": 0x01}, require_existing_blocks=True)

        # Direct unit checks on verify_ff_plan_independent (P04, P05, P06, P07, P08, P09, P10, P21)
        recs = FP.build_ff_plan(rows, {"devida": 0x20F1, "devidb": 0x20F1})
        self.assertEqual(FP.verify_ff_plan_independent(rows, recs, {"devida": 0x20F1, "devidb": 0x20F1}, sku_id=0x2082), [])

        # P04: foreign bit mutated in block
        r_f = dict(recs[0])
        r_f["new"] = r_f["new"] ^ 0x0001  # mutate bit outside devida if C2/37 bit 0 is foreign (devida starts at bit 593 = bit 1 of C2/37)
        r_f["record"] = FP.encode_ff(r_f["chain"], r_f["offset"], r_f["new"])
        iss_p04 = FP.verify_ff_plan_independent(rows, [r_f] + recs[1:], {"devida": 0x20F1, "devidb": 0x20F1}, sku_id=0x2082)
        self.assertTrue(any("foreign bit" in s for s in iss_p04))

        # P05 & P06: non-DEVID / post_column_red placed after DEVID triggers BOTH phase inversion and non-DEVID-after-DEVID
        r_extra = {"row": recs[-1]["row"] + 1, "chain": 2, "offset": 78, "old": 0, "new": 1, "record": FP.encode_ff(2, 78, 1), "fields": ["sm_speed_select"], "burn_phase": "post_column_red"}
        iss_p05 = FP.verify_ff_plan_independent(rows, recs + [r_extra], {"devida": 0x20F1, "devidb": 0x20F1}, sku_id=0x2082)
        self.assertTrue(any("phase inversion" in s for s in iss_p05))
        self.assertTrue(any("placed after DEVIDA/DEVIDB" in s for s in iss_p05))

        # P07: target mismatch caught
        iss_p07 = FP.verify_ff_plan_independent(rows, recs, {"devida": 0x20B5, "devidb": 0x20F1}, sku_id=0x2082)
        self.assertTrue(any("expected 0x20B5" in s for s in iss_p07))

        # P08: non-blank row caught
        rows_occ = dict(rows)
        rows_occ[recs[0]["row"]] = 0x00000041
        iss_p08 = FP.verify_ff_plan_independent(rows_occ, recs, {"devida": 0x20F1, "devidb": 0x20F1}, sku_id=0x2082)
        self.assertTrue(any("not blank" in s for s in iss_p08))

        # P09: raw word disagrees with metadata
        r_m = dict(recs[0])
        r_m["new"] = r_m["new"] ^ 0x0004
        iss_p09 = FP.verify_ff_plan_independent(rows, [r_m] + recs[1:], {"devida": 0x20F1, "devidb": 0x20F1}, sku_id=0x2082)
        self.assertTrue(any("disagrees" in s for s in iss_p09))

        # P10: row out of valid free range (< min_free or >= iff_lo - FF_RESERVE_ROWS)
        r_lo = dict(recs[0], row=C.FF_FIRST_RECORD_ROW)
        iss_p10 = FP.verify_ff_plan_independent(rows, [r_lo] + recs[1:], {"devida": 0x20F1, "devidb": 0x20F1}, sku_id=0x2082)
        self.assertTrue(any("outside valid free range" in s for s in iss_p10))

        # P21: disabling GPC with C1/8 placed AFTER TPC C1/13 caught by independent verifier
        free0 = FP.first_free_row(rows)
        blks_cur = FP.replay_ff(rows)
        cur_c1_8 = blks_cur.get((1, 8), 0)
        new_c1_8 = cur_c1_8 | (1 << (3 + 3))  # disable GPC 3 (gpc_disable bit 3 -> C1/8 bit 6)
        cur_c1_13 = blks_cur.get((1, 13), 0)
        new_c1_13 = cur_c1_13 | 0x00FF
        bad_gpc_order = [
            {"row": free0, "chain": 1, "offset": 13, "old": cur_c1_13, "new": new_c1_13, "record": FP.encode_ff(1, 13, new_c1_13), "fields": ["tpc_gpc3_disable"]},
            {"row": free0 + 1, "chain": 1, "offset": 8, "old": cur_c1_8, "new": new_c1_8, "record": FP.encode_ff(1, 8, new_c1_8), "fields": ["gpc_disable"]},
        ]
        iss_p21 = FP.verify_ff_plan_independent(rows, bad_gpc_order, {"gpc_disable": FP.get_field(blks_cur, "gpc_disable") | (1 << 3)}, sku_id=0x2082)
        self.assertTrue(any("disabling GPC_DISABLE placed after TPC/PES" in s for s in iss_p21))


class TestTenGbPolicyAndTriageGuards(unittest.TestCase):
    """Comprehensive regression suite covering 10 GB planning, burning, RIR, and InfoROM safety invariants."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "global_state")
        self._p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_gs.start()
        self._p_lk.start()
        self._p_env.start()
        self.addCleanup(self._p_env.stop)
        self.addCleanup(self._p_gs.stop)
        self.addCleanup(self._p_lk.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_mixed_direction_refused_and_pure_fbp_reenable_bit307_and_c1_8_rank(self) -> None:
        # 1. Mixed-direction GPC (stock unlock enables GPCs 0/1/4 while --exclude-gpc 3 disables active GPC 3) -> REFUSED!
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x600)
        ws = ST.FleetWorkspace.open(self.root / "ws_mix")
        snap = IN.intake_card_driverless("0000:ee:1f.7", ws, bank_cls=hw.make_bank_cls())
        with self.assertRaises((RuntimeError, ValueError)):
            FP.plan_from_intake(snap, FP.FFPlanOptions(exclude_gpcs=(3,)))

        # Direct mixed-direction call to build_ff_plan -> REFUSED!
        rows = {i: int(v, 16) for i, v in enumerate(snap["rows_512"])}
        with self.assertRaises((RuntimeError, ValueError)):
            FP.build_ff_plan(rows, {"gpc_disable": 0x08})  # 0x13 -> 0x08 enables {0,1,4} AND disables {3}!

        # 2. Mixed-direction FBP swap (0x180 -> 0x600 on clean die) -> REFUSED!
        hw_clean = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x000)
        free0 = FP.first_free_row(hw_clean.rows)
        hw_clean.rows[free0] = FP.encode_ff(1, 19, (0x180 << 3))
        with self.assertRaises((RuntimeError, ValueError)):
            FP.build_ff_plan(hw_clean.rows, {"fbp_disable": 0x600})

        # 3. Pure FBP disable (lab-B 0x180 -> 0x780) AND pure FBP re-enable (0x780 -> 0x180, catches bit 307 vs 304!)
        hw_b = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x180)
        snap_b = IN.intake_card_driverless("0000:ee:1f.7", ws, bank_cls=hw_b.make_bank_cls())
        p_dis = FP.plan_from_intake(
            snap_b,
            FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, fbp_target_mask=0x780),
        )
        self.assertTrue(p_dis["records"])
        rows_180_pre = {i: int(v, 16) for i, v in enumerate(snap_b["rows_512"])}
        tgts_dis = {k: int(v, 0) if isinstance(v, str) else int(v) for k, v in p_dis["targets"].items()}
        self.assertEqual(FP.verify_ff_plan_simulation(rows_180_pre, p_dis["records"], tgts_dis), [])
        self.assertEqual(FP.verify_ff_plan_independent(rows_180_pre, p_dis["records"], tgts_dis, defmasks={"fbp_disable": 0x180, "fbpa_disable": FP.expand_fbp_pair_mask(0x180), "fbio_disable": FP.expand_fbp_pair_mask(0x180), "rop_l2_disable": FP.expand_fbp_pair_mask(0x180)}, sku_id=0x2082), [])
        rows_780 = {i: int(v, 16) for i, v in enumerate(snap_b["rows_512"])}
        for rec in p_dis["records"]:
            rows_780[rec["row"]] = rec["record"]
        targets_re = {
            "fbp_disable": 0x180,
            "fbpa_disable": FP.expand_fbp_pair_mask(0x180),
            "fbio_disable": FP.expand_fbp_pair_mask(0x180),
            "rop_l2_disable": FP.expand_fbp_pair_mask(0x180),
        }
        recs_re = FP.build_ff_plan(rows_780, targets_re)
        def_b = {"fbp_disable": 0x180, "fbpa_disable": FP.expand_fbp_pair_mask(0x180), "fbio_disable": FP.expand_fbp_pair_mask(0x180), "rop_l2_disable": FP.expand_fbp_pair_mask(0x180)}
        self.assertEqual(FP.verify_ff_plan_simulation(rows_780, recs_re, targets_re), [])
        self.assertEqual(FP.verify_ff_plan_independent(rows_780, recs_re, targets_re, defmasks=def_b, sku_id=0x2082), [])

        # 4. N73 & N74: disabling FBP with child written BEFORE FBP_DISABLE caught by BOTH verifiers!
        bad_dis = list(reversed(p_dis["records"]))
        r_start = FP.first_free_row({i: int(v, 16) for i, v in enumerate(snap_b["rows_512"])})
        bad_dis = [dict(r, row=r_start + idx) for idx, r in enumerate(bad_dis)]
        rows_180 = {i: int(v, 16) for i, v in enumerate(snap_b["rows_512"])}
        self.assertTrue(FP.verify_ff_plan_simulation(rows_180, bad_dis, tgts_dis))
        self.assertTrue(FP.verify_ff_plan_independent(rows_180, bad_dis, tgts_dis, defmasks=def_b, sku_id=0x2082))

        # 5. N70: C1/8 FBPA-only block (during FBP re-enable) MUST be ranked BEFORE FBP_DISABLE (C1/19)!
        c1_8_idx = next(i for i, r in enumerate(recs_re) if (r["chain"], r["offset"]) == (1, 8))
        c1_19_idx = next(i for i, r in enumerate(recs_re) if (r["chain"], r["offset"]) == (1, 19))
        self.assertLess(c1_8_idx, c1_19_idx)

        # 6. N76, N77, N79, N91: defect unmask, bad target DEVID, --fbp-mask defect unmask, ALLOWED_TARGET_DEVIDS
        self.assertNotIn(0x20B5, C.ALLOWED_10G_TARGET_DEVIDS)
        with self.assertRaises((ValueError, RuntimeError)):
            FP.compute_ff_targets(rows_180, def_b, FP.FFPlanOptions(fbp_target_mask=0x000))
        recs_unmask = FP.build_ff_plan(rows_180, {"fbp_disable": 0x000})
        iss_n76 = FP.verify_ff_plan_independent(rows_180, recs_unmask, {"fbp_disable": 0x000}, defmasks=def_b, sku_id=0x2082)
        self.assertTrue(any("unmasks factory-defective" in s for s in iss_n76))
        recs_20b5 = FP.build_ff_plan(rows_180, {"devida": 0x20B5})
        iss_n77 = FP.verify_ff_plan_independent(rows_180, recs_20b5, {"devida": 0x20B5}, defmasks=def_b, sku_id=0x2082)
        self.assertTrue(any("not in 10 GB allow-list" in s for s in iss_n77))

        # 7. A17: raw OTP rows 26/27 block 48G even when volatile OPT_FBP_DEFECTIVE=0!
        snap_zero_opt = json.loads(json.dumps(snap_b))
        snap_zero_opt["opt_regs"]["fbp_defective"] = "0x00000000"
        snap_zero_opt["opt_regs"]["fbpa_defective"] = "0x00000000"
        snap_zero_opt["opt_regs"]["fbio_defective"] = "0x00000000"
        snap_zero_opt["opt_regs"]["rop_l2_defective"] = "0x00000000"
        with self.assertRaises((ValueError, RuntimeError)):
            FP.plan_from_intake(snap_zero_opt, FP.FFPlanOptions(fbp_target_mask=0x000))

    def test_blocker3_flock_contention_and_no_parent_chmod(self) -> None:
        # 1. Real flock contention (N40): holding lock blocks second hardware_lock, intake, inforom, open-plm, flash, patch-inforom!
        lk_path = self.root / "lock" / "vfi-burn.lock"
        lk_path.parent.mkdir(parents=True, exist_ok=True)
        lk_path.parent.chmod(0o755)
        hw = FakeHardwareController(devida=0x2082, fbp_def=0x600)
        ws = ST.FleetWorkspace.open(self.root / "ws_lk")
        rom = self.root / "a100.rom"
        _make_fake_a100_rom(rom, 0x20F1)

        with B.hardware_lock(lk_path):
            # Parent directory mode MUST NOT have been chmodded from 0o755 to 0o700!
            self.assertEqual(stat.S_IMODE(lk_path.parent.stat().st_mode), 0o755)
            # Second acquisition raises HardwareError immediately (non-blocking flock)
            with self.assertRaises(B.HardwareError):
                with B.hardware_lock(lk_path):
                    pass
            # intake_card_driverless MUST refuse when locked!
            with self.assertRaises(B.HardwareError):
                IN.intake_card_driverless("0000:ee:1f.7", ws, bank_cls=hw.make_bank_cls())
            # provision_inforom MUST refuse when locked!
            with self.assertRaises(B.HardwareError):
                IF.provision_inforom("0000:ee:1f.7", self.root / "ifr_lk", enable_ecc=False, dry_run=True)
            # open_plm_via_gpu_unlock MUST refuse when locked!
            with self.assertRaises(B.HardwareError):
                RIR.open_plm_via_gpu_unlock(["0000:ee:1f.7"], ws)
            # flash_a100_vbios MUST refuse when locked!
            with self.assertRaises(B.HardwareError):
                AV.flash_a100_vbios("0000:ee:1f.7", "a100-40g", rom, ws, yes_flash=False)
            # cimp_a100 patch-inforom MUST refuse when locked!
            with self.assertRaises((B.HardwareError, SystemExit)):
                cimp_a100.main(["patch-inforom", "--bdf", "0000:ee:1f.7", "--dry-run"])

    def test_triage_swiff_holds_inprogress_pass1_receipt_and_clearhold(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "ws_tri")
        bdf = "0000:ee:1f.7"
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x600)
        snap = IN.intake_card_driverless(bdf, ws, bank_cls=hw.make_bank_cls())
        ecid = snap["ecid"]

        # 1. N31 & N32 & M09: detect_live_sw_iff independently catches IFF_SW_FUSING=1 and IFF_RECORD lo!=0x1E8!
        bank = hw.make_bank_cls()(bdf, allow_writes=False)
        self.assertEqual(B.detect_live_sw_iff(bank), [])
        hw.regs[C.REG_IFF_SW_FUSING] = 1
        self.assertTrue(any("IFF_SW_FUSING" in s for s in B.detect_live_sw_iff(bank)))
        hw.regs[C.REG_IFF_SW_FUSING] = 0
        hw.regs[C.REG_IFF_RECORD] = 0x01FB01E0  # != 0x1E8 stock!
        self.assertTrue(any("IFF_RECORD" in s for s in B.detect_live_sw_iff(bank)))
        hw.regs[C.REG_IFF_RECORD] = 0x01FB01E8

        # 2. N53, N54, N55 & empty {}: symlinked, foreign-owned, corrupt, and empty hold files ALL fail CLOSED!
        hp = ST.global_hold_path(ecid)
        hp.parent.mkdir(parents=True, exist_ok=True)
        # Empty {} (N55: must be truthy corrupt_hold_file, NEVER falsy {})
        hp.write_text("{}", encoding="utf-8")
        h_empty = ST.get_global_partial_hold(ecid)
        self.assertTrue(bool(h_empty))
        self.assertIn("corrupt_hold_file", h_empty)
        # Corrupt JSON (N55)
        hp.write_text("{corrupt", encoding="utf-8")
        h_bad = ST.get_global_partial_hold(ecid)
        self.assertTrue(bool(h_bad))
        self.assertIn("corrupt_hold_file", h_bad)
        # Symlinked hold file (N53: must be rejected as corrupt_hold_file, NOT read through to target!)
        hp.unlink()
        tgt = self.root / "real_target.json"
        tgt.write_text('{"ok":true}', encoding="utf-8")
        hp.symlink_to(tgt)
        h_sym = ST.get_global_partial_hold(ecid)
        self.assertTrue(bool(h_sym))
        self.assertIn("corrupt_hold_file", h_sym)
        hp.unlink()
        # Foreign-owned hold file (N54)
        hp.write_text('{"kind":"ff"}', encoding="utf-8")
        fake_st = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 99999, 99999, 13, 0, 0, 0))
        with mock.patch.object(ST.os, "fstat", return_value=fake_st):
            h_for = ST.get_global_partial_hold(ecid)
            self.assertIsNotNone(h_for)
            self.assertIn("corrupt_hold_file", h_for)
        hp.unlink()

        # 3. N52: corrupt journal line triggers hold!
        jp = ST.global_journal_path(ecid)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text('{"event":"ok"}\n{not valid json\n', encoding="utf-8")
        self.assertIsNotNone(ws.get_partial_hold(ecid))
        jp.unlink()

        # 4. N98 & N99: clear-hold requires BOTH --yes-clear-hold AND TTY (outside sim)!
        ST.set_global_partial_hold(ecid, {"kind": "ff", "error": "test"})
        rc_ro = cimp_10g.main(["--state-dir", str(ws.root), "clear-hold", "--ecid", ecid])
        self.assertEqual(rc_ro, 1)
        self.assertIsNotNone(ST.get_global_partial_hold(ecid))
        fake_notty = mock.Mock()
        fake_notty.isatty.return_value = False
        with mock.patch.object(cimp_10g.sys, "stdin", fake_notty):
            with self.assertRaises(SystemExit):
                cimp_10g.main(["--state-dir", str(ws.root), "clear-hold", "--ecid", ecid, "--yes-clear-hold"])
        self.assertIsNotNone(ST.get_global_partial_hold(ecid))
        ST.clear_global_partial_hold(ecid, reason="test_done")

        # 5. KeyboardInterrupt mid-burn leaves burn_in_progress hold, blocking intake/plan/burn,
        #    and garbled C2/39 live row refuses re-plan even after clear-hold!
        p1 = BU.create_combined_plan(snap, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        orig_burn_ff = B.FuseBank.burn_ff_row
        calls_n = {"n": 0}
        def _sigint_row3(self_b, row, word, **kw):
            calls_n["n"] += 1
            if calls_n["n"] == 3:
                raise KeyboardInterrupt("simulated SIGINT between rows")
            return orig_burn_ff(self_b, row, word, **kw)
        with mock.patch.object(B.FuseBank, "burn_ff_row", _sigint_row3), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            with self.assertRaises(KeyboardInterrupt):
                BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        # burn_in_progress MUST block intake AND burn (R-B14)!
        self.assertIsNotNone(ST.get_burn_in_progress(ecid))
        self.assertIsNotNone(ST.get_global_partial_hold(ecid))
        with self.assertRaises(B.HardwareError):
            IN.intake_card_driverless(bdf, ws, bank_cls=hw.make_bank_cls())
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws, yes_burn=True, bank_cls=hw.make_bank_cls())
        # Clear hold (preserves pre_burn_clean_rows_512), simulate cold boot clearing EN_SW_OVERRIDE,
        # and garble live C2/39 to 0x0000 -> re-plan REFUSED!
        ws.clear_partial_hold(ecid, reason="inspected")
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        r_c2_39 = next(r["row"] for r in p1["ff"]["records"] if (r["chain"], r["offset"]) == (2, 39))
        hw.rows[r_c2_39] = FP.encode_ff(2, 39, 0x0000)
        snap_garb = IN.intake_card_driverless(bdf, ws, bank_cls=hw.make_bank_cls())
        with self.assertRaises((B.HardwareError, RuntimeError)):
            BU.create_combined_plan(snap_garb, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        # Cross-workspace garbled-row refusal (host-global recovery blocks ws_other too!)
        ws_other = ST.FleetWorkspace.open(self.root / "ws_other_garb")
        with self.assertRaises((B.HardwareError, RuntimeError)):
            BU.create_combined_plan(snap_garb, ws_other, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        # Explicit owner recovery flag without reason MUST be refused; with reason succeeds and records ack!
        with self.assertRaises((B.HardwareError, RuntimeError)):
            BU.create_combined_plan(
                snap_garb, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"), acknowledge_partial_recovery=True
            )
        recov_plan = BU.create_combined_plan(
            snap_garb,
            ws,
            ff_opts=FP.FFPlanOptions(rebrand="a100-40g"),
            acknowledge_partial_recovery=True,
            recovery_reason="owner inspected garbled C2/39 row",
        )
        self.assertEqual(recov_plan["recovery_ack"]["ecid"], ecid)
        self.assertIn("inspected", recov_plan["recovery_ack"]["reason"])
        self.assertTrue(Path(recov_plan["plan_path"]).is_file())
        ST.clear_global_pre_burn_recovery(ecid)

        # 6. N24, A14, A15, N58, N09, N07: Pass-1 receipt & cold-verify strictness!
        ws_v = ST.FleetWorkspace.open(self.root / "ws_v")
        hw_v = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x600)
        snap_v = IN.intake_card_driverless(bdf, ws_v, bank_cls=hw_v.make_bank_cls())
        ecid_v = snap_v["ecid"]
        p1_v = BU.create_combined_plan(snap_v, ws_v, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        # N24: failed verify_cold_boot (even with DEVIDA/B=0x20F1, sm_speed=0, and valid earlier-boot Pass-1 journal!)
        # MUST NOT write Pass-1 receipt!
        hw_n24 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        hw_n24.regs[C.OPT_REGS["sm_speed_dp"]] = 0
        j_n24 = self.root / "j_n24.jsonl"
        j_n24.write_text("{\"event\":\"burn_complete\"}\n", encoding="utf-8")
        ST.set_pending_cold_verify(ecid_v, {
            "kind": "ff_and_column",
            "boot_id": "earlier-boot-n24",
            "machine_id": ST.host_binding()["machine_id"],
            "details": {
                "ff_burned": len(p1_v["ff"]["records"]),
                "plan_sha256": ST.sha256_file(Path(p1_v["plan_path"])),
                "journal_path": str(j_n24),
                "journal_sha256": ST.sha256_file(j_n24),
            },
        })
        cv_fail = BU.verify_cold_boot(bdf, Path(p1_v["plan_path"]), ws_v, bank_cls=hw_n24.make_bank_cls())
        self.assertFalse(cv_fail["passed"])
        self.assertIsNone(ST.get_pass1_cold_verify_receipt(ecid_v))
        ST.clear_pending_cold_verify(ecid_v)
        # verify_cold_boot --allow-same-boot refused outside sim!
        with self.assertRaises(B.HardwareError):
            BU.verify_cold_boot(bdf, Path(p1_v["plan_path"]), ws_v, allow_same_boot=True, bank_cls=hw_v.make_bank_cls())
        # A14: zero-record plan cold verify MUST NOT write Pass-1 receipt!
        hw_20f1 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        snap_20f1 = IN.intake_card_driverless(bdf, ws_v, bank_cls=hw_20f1.make_bank_cls())
        p_zero = BU.create_combined_plan(
            snap_20f1, ws_v, ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            column_targets=(),
        )
        BU.verify_cold_boot(bdf, Path(p_zero["plan_path"]), ws_v, bank_cls=hw_20f1.make_bank_cls())
        self.assertIsNone(ST.get_pass1_cold_verify_receipt(ecid_v))
        # N58 / A15 / N09 / N07: Pass-2 refuses forged/wrong-ECID/same-boot/prior_boot/non-exact-GFW/wrong-PCI-dev!
        p2_v = BU.create_combined_plan(
            snap_20f1, ws_v, ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            column_targets=("ecc", "row_remap", "fp64"),
        )
        cur_boot = ST.host_binding()["boot_id"]
        j_ok = self.root / "ok_p1.jsonl"
        j_ok.write_text('{"event":"done"}\n', encoding="utf-8")
        good_rcpt = {
            "verified_cold_boot": True, "devida": "0x20F1", "devidb": "0x20F1",
            "sm_speed_full": True, "ff_burned": 9, "plan_sha256": "b" * 64,
            "journal_path": str(j_ok), "journal_sha256": ST.sha256_file(j_ok),
            "pass1_burn_boot_id": "old-boot-99", "cold_verify_boot_id": "ver-boot-99",
        }
        for label, bad_rcpt in (
            ("handwritten_3key", {"verified_cold_boot": True, "pass1_burn_boot_id": "x", "cold_verify_boot_id": "y"}),
            ("prior_boot", {**good_rcpt, "pass1_burn_boot_id": "prior_boot"}),
            ("same_boot", {**good_rcpt, "pass1_burn_boot_id": cur_boot}),
            ("bad_journal_sha", {**good_rcpt, "journal_sha256": "0" * 64}),
            ("zero_ff_burned", {**good_rcpt, "ff_burned": 0}),
        ):
            ST.record_pass1_cold_verify_receipt(ecid_v, bad_rcpt)
            with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
                with self.assertRaises(B.HardwareError, msg=f"bad receipt {label} must be refused"):
                    BU.execute_combined_burn(bdf, Path(p2_v["plan_path"]), ws_v, yes_burn=True, bank_cls=hw_20f1.make_bank_cls())
        # N58: tampered ECID inside receipt file on disk -> get_pass1_cold_verify_receipt refuses!
        rp_disk = ST.record_pass1_cold_verify_receipt(ecid_v, good_rcpt)
        rd = json.loads(rp_disk.read_text(encoding="utf-8"))
        rd["ecid"] = "LOTHER-W1-X1-Y1"
        rp_disk.write_text(json.dumps(rd), encoding="utf-8")
        self.assertIsNone(ST.get_pass1_cold_verify_receipt(ecid_v))
        # Valid receipt + live PCI device != 0x20F1 (N07) or non-exact GFW 0x7FF -> REFUSED!
        ST.record_pass1_cold_verify_receipt(ecid_v, good_rcpt)
        with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x2082, 0x145F)):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, Path(p2_v["plan_path"]), ws_v, yes_burn=True, bank_cls=hw_20f1.make_bank_cls())
        hw_20f1.regs[C.REG_GFW_BOOT] = 0x000007FF
        with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, Path(p2_v["plan_path"]), ws_v, yes_burn=True, bank_cls=hw_20f1.make_bank_cls())
        hw_20f1.regs[C.REG_GFW_BOOT] = 0x000003FF

        # 7. Asymmetric fp64 bit 27 refused; --pass 2 refuses --also-burn-devidb / --no-shaders; M13 probe48g records taint;
        #    GpcProbeBank refuses non-zero domain; nova_core / driver_override caught!
        rows_asym = {r: 0 for r in range(C.ROW_COUNT)}
        rows_asym[6] = (1 << 26) | (1 << 27)
        rows_asym[7] = (1 << 26)
        res_asym = CP.plan_column_fuses(rows_asym, ["fp64"])
        self.assertTrue(any("asymmetric" in p for p in res_asym["problems"]))
        for bad_p2_flag in (["--also-burn-devidb"], ["--full-gen4-magic-d"], ["--no-shaders"], ["--no-pcie"], ["--no-smspeed"]):
            with self.assertRaises(SystemExit):
                cimp_10g.main(["--state-dir", str(ws_v.root), "plan", "--intake", snap_20f1["dump_path"], "--pass", "2"] + bad_p2_flag)
        with self.assertRaises(B.HardwareError):
            B.GpcProbeBank("0001:01:00.0")
        with mock.patch.object(B, "loaded_gpu_modules", return_value=["nova_core"]):
            with self.assertRaises(B.HardwareError):
                B.require_driverless(bdf)
        # M13: probe48g_volatile records host-global volatile taint before BAR0 writes, and refuses unreadable sysfs!
        hw_p48 = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x600)
        ws_p48 = ST.FleetWorkspace.open(self.root / "ws_p48")
        # Missing sysfs device/subsystem_device -> REFUSED fail-closed!
        with self.assertRaises(B.HardwareError):
            P48.run_volatile_48g_probe(bdf, ws_p48, target_fbp_mask=0x000, execute=False, bank_cls=hw_p48.make_bank_cls())
        sysfs_p48 = self.root / "sysfs_p48" / bdf
        sysfs_p48.mkdir(parents=True)
        (sysfs_p48 / "device").write_text("0x2082\n")
        (sysfs_p48 / "subsystem_device").write_text("0x1557\n")
        RealP = Path
        def _fake_p48(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP(self.root / "sysfs_p48", *a[1:])
            return RealP(*a)
        with mock.patch.object(P48, "sysfs_pci_device_dir", lambda b, **_kw: self.root / "sysfs_p48" / B.normalize_bdf(b)), \
             mock.patch.object(P48, "trigger_gpu_flr", side_effect=RuntimeError("stop_after_taint")):
            with self.assertRaises(RuntimeError):
                P48.run_volatile_48g_probe(bdf, ws_p48, target_fbp_mask=0x000, execute=True, bank_cls=hw_p48.make_bank_cls())
        self.assertIsNotNone(ST.active_volatile_probe_taint(None))
        self.assertIsNotNone(ST.active_volatile_probe_taint(ws_p48))


class TestTenGbLockingAndBridgeGuards(unittest.TestCase):
    """Covers Blocker #1 standalone cimp_a100, real working-target locks, card-bound Pass-1,
    disable-only split, bridge readback/keep_existing, and Burn + RIR/InfoROM safety checks."""

    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._orig_state_ov = ST._TEST_GLOBAL_STATE_OVERRIDE
        self._orig_lock_ov = B._TEST_LOCK_PATH_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = self.root / "global_state"
        B._TEST_LOCK_PATH_OVERRIDE = self.root / "lock" / "vfi-burn.lock"
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_env.start()

    def tearDown(self) -> None:
        self._p_env.stop()
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._orig_state_ov
        B._TEST_LOCK_PATH_OVERRIDE = self._orig_lock_ov
        self.td.cleanup()

    def _build_minimal_ifr(self, devid: int = 0x2082, subdev: int = 0x1557) -> bytes:
        img = bytearray(64)
        img[0:8] = b"IMG\x01\x00\x40\x00\x00"
        struct.pack_into("<HHHH", img, 24, devid, 0x10DE, subdev, 0x10DE)
        rom = bytearray(IF.ROM_SIZE)
        rom[0:3] = b"ROM"
        rom[3] = 1
        rom[4] = 2
        struct.pack_into("<H", rom, 5, IF.ROM_SIZE)
        rom[7] = 0x00
        rom[14:17] = b"IMG"
        struct.pack_into("<H", rom, 17, IF.ROM_SIZE)
        rom[IF.ROM_SIZE - 1] = (-sum(rom[:IF.ROM_SIZE - 1])) & 0xFF
        return bytes(rom) + bytes(img)

    def _make_elf64_stub(self, path: Path, body: str = "exit 0") -> Path:
        """Create an ELF64 x86-64 magic stub or script for nvflash/nvflashk tests."""
        # Note: verify_flasher_elf checks ELF64 x86-64 header bytes; for subprocess tests we mock verify_flasher_elf or use /bin/true.
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def _make_fake_sysfs_pci(
        self,
        sysfs_root: Path,
        bdf: str,
        *,
        device: int = 0x20B5,
        subsys: int = 0x1585,
        driver: str | None = "pci-stub",
        pci_cmd: int = 0x0006,
    ) -> Path:
        """Create a fake sysfs PCI device (vendor/device/subsys/config/driver/resource0) for standalone cimp_a100 tests."""
        dev_dir = sysfs_root / bdf
        dev_dir.mkdir(parents=True, exist_ok=True)
        (dev_dir / "vendor").write_text("0x10de\n", encoding="utf-8")
        (dev_dir / "device").write_text(f"0x{device:04x}\n", encoding="utf-8")
        (dev_dir / "subsystem_vendor").write_text("0x10de\n", encoding="utf-8")
        (dev_dir / "subsystem_device").write_text(f"0x{subsys:04x}\n", encoding="utf-8")
        cfg = bytearray(256)
        struct.pack_into("<HHH", cfg, 0, 0x10DE, device, pci_cmd)
        (dev_dir / "config").write_bytes(bytes(cfg))
        drv_link = dev_dir / "driver"
        if drv_link.is_symlink() or drv_link.exists():
            drv_link.unlink()
        if driver:
            drv_target = sysfs_root / "_drivers" / driver
            drv_target.mkdir(parents=True, exist_ok=True)
            drv_link.symlink_to(drv_target)
        res0 = dev_dir / "resource0"
        if not res0.exists():
            res0.write_bytes(b"\x00" * 64)
        return dev_dir

    def test_blocker1_standalone_cimp_a100_without_ten_gb_and_preflight_before_flash(self) -> None:
        # 1. Copy ONLY cimp_a100.py into an isolated dir with ZERO ten_gb on disk or PYTHONPATH!
        iso_dir = self.root / "iso_bench"
        iso_dir.mkdir()
        src_a100 = Path(cimp_a100.__file__)
        dst_a100 = iso_dir / "cimp_a100.py"
        dst_a100.write_text(src_a100.read_text(encoding="utf-8"), encoding="utf-8")

        bdf = "0000:ee:1f.7"
        sysfs_dir = self.root / "fake_sysfs_8g"
        self._make_fake_sysfs_pci(sysfs_dir, bdf, device=0x20B5, subsys=0x1585, driver="pci-stub")
        fake_nv = "/bin/true"  # Real ELF64 x86-64 executable!
        lk_iso = self.root / "iso_lock" / "vfi-burn.lock"
        lk_iso.parent.mkdir(parents=True, exist_ok=True)
        bar0_cfg_p = self.root / "iso_bar0_state.json"

        runner_py = iso_dir / "run_iso.py"
        runner_py.write_text(
            "import json, os, pathlib, struct, sys, unittest.mock as mock\n"
            f"sys.path = [{str(iso_dir)!r}] + [p for p in sys.path if 'cimp-10g-work' not in p and 'ten_gb' not in p]\n"
            "import cimp_a100 as ca\n"
            "assert 'ten_gb' not in sys.modules, 'ten_gb must NOT be imported!'\n"
            "RealPath = pathlib.Path\n"
            f"SYSFS = RealPath({str(sysfs_dir)!r})\n"
            f"LOCKP = RealPath({str(lk_iso)!r})\n"
            f"ST = json.loads(RealPath({str(bar0_cfg_p)!r}).read_text())\n"
            "class _FakeMMIO:\n"
            "    def __init__(self):\n"
            "        self.regs = {0x118234: ST['gfw'], 0x820000: 0xE0040000, 0x820004: 0, 0x820008: 0,\n"
            "                     0x820040: ST['en_sw'], 0x820050: ST['iff_rec'], 0x820088: ST['iff_sw'], 0x820228: ST['opt_ecc']}\n"
            "        self.rows = {6: ST['r6'], 7: ST['r7']}\n"
            "    def __getitem__(self, slc): return b''\n"
            "    def close(self): pass\n"
            "def _fake_unpack(fmt, buf, off=0):\n"
            "    if isinstance(buf, _FakeMMIO):\n"
            "        return (buf.regs.get(off, 0),)\n"
            "    return _orig_unpack(fmt, buf, off)\n"
            "def _fake_pack(fmt, buf, off, val):\n"
            "    if isinstance(buf, _FakeMMIO):\n"
            "        if off == 0x820004:\n"
            "            buf.regs[0x820004] = val\n"
            "        elif off == 0x820000 and val == 1:\n"
            "            buf.regs[0x820008] = buf.rows.get(buf.regs[0x820004], 0)\n"
            "            buf.regs[0x820000] = 0xE0040000\n"
            "        else:\n"
            "            buf.regs[off] = val\n"
            "        return\n"
            "    return _orig_pack(fmt, buf, off, val)\n"
            "_orig_unpack = ca.struct.unpack_from\n"
            "_orig_pack = ca.struct.pack_into\n"
            "def _fake_path(*a):\n"
            "    if a and str(a[0]) == '/sys/bus/pci/devices':\n"
            "        return RealPath(SYSFS, *a[1:])\n"
            "    if a and str(a[0]) == '/proc/modules':\n"
            "        return RealPath('/dev/null')\n"
            "    if a and str(a[0]) == '/sys/module/nvidia':\n"
            "        return SYSFS / '_no_nvidia'\n"
            "    return RealPath(*a)\n"
            "with mock.patch.object(ca, 'Path', side_effect=_fake_path), \\\n"
            "     mock.patch.object(ca, '_A100_SHARED_LOCK_PATH', LOCKP), \\\n"
            "     mock.patch.object(ca.mmap, 'mmap', lambda *a, **k: _FakeMMIO()), \\\n"
            "     mock.patch.object(ca.struct, 'unpack_from', side_effect=_fake_unpack), \\\n"
            "     mock.patch.object(ca.struct, 'pack_into', side_effect=_fake_pack):\n"
            "    rc = ca.main(argv=sys.argv[1:])\n"
            "assert 'ten_gb' not in sys.modules, 'ten_gb imported during 8GB 0x20B5 patch-inforom!'\n"
            "sys.exit(rc)\n",
            encoding="utf-8",
        )
        env_clean = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

        def _run_iso(**st_kw):
            base = {"gfw": 0x000003FF, "opt_ecc": 1, "en_sw": 0, "iff_sw": 0, "iff_rec": 0x01FB01E8, "r6": 1 << 28, "r7": 1 << 28}
            base.update(st_kw)
            bar0_cfg_p.write_text(json.dumps(base), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(runner_py), "patch-inforom", "--bdf", bdf, "--nvflash", fake_nv,
                 "--backup-dir", str(self.root / "bk_iso"), "--enable-ecc", "--preflight-only"],
                env=env_clean, capture_output=True, text=True, check=False,
            )

        # Clean 0x20B5 card bound to pci-stub with b28=(1,1), OPT_ECC_EN=1 -> PASSES standalone with ZERO ten_gb!
        proc_ok = _run_iso()
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
        self.assertIn("InfoROM preflight OK", proc_ok.stdout)

        # N16: 0x20B5 card that skipped col_ecc (b28=(0,0), OPT_ECC_EN=0) -> REFUSED standalone!
        proc_noecc = _run_iso(r6=0, r7=0, opt_ecc=0)
        self.assertNotEqual(proc_noecc.returncode, 0)
        self.assertIn("OTP ECC fuse not active", proc_noecc.stderr)

        # N20: b28=(1,0) (AND not OR!) -> REFUSED standalone!
        proc_b28_10 = _run_iso(r6=1 << 28, r7=0, opt_ecc=1)
        self.assertNotEqual(proc_b28_10.returncode, 0)

        # N21: b28=(1,1) but OPT_ECC_EN=0 -> REFUSED standalone!
        proc_opt0 = _run_iso(r6=1 << 28, r7=1 << 28, opt_ecc=0)
        self.assertNotEqual(proc_opt0.returncode, 0)

        # Full-word IFF_RECORD mismatch -> REFUSED standalone!
        proc_iff = _run_iso(iff_rec=0x01FF01E8)
        self.assertNotEqual(proc_iff.returncode, 0)

        # N08: holding lock blocks standalone cimp_a100 patch-inforom BEFORE touching device/nvflash!
        lk_fd = os.open(str(lk_iso), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lk_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            proc_lk = _run_iso()
            self.assertNotEqual(proc_lk.returncode, 0)
            self.assertIn("Another hardware operation holds", proc_lk.stderr)
        finally:
            fcntl.flock(lk_fd, fcntl.LOCK_UN)
            os.close(lk_fd)

                # N20 (b28 AND->OR) and N21 (OPT_ECC_EN dropped) via FakeHardwareController + 0x20F1 host holds/taint!
        hw_20f1 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        hw_20f1.rows[6] |= (1 << 28)
        hw_20f1.rows[7] &= ~(1 << 28)  # b28=(1,0) MUST fail!
        hw_20f1.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        with mock.patch.object(B, "FuseBank", hw_20f1.make_bank_cls()):
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            # Now set b28=(1,1) but OPT_ECC_EN=0 -> MUST fail!
            hw_20f1.rows[7] |= (1 << 28)
            hw_20f1.regs[C.OPT_REGS["opt_ecc_en"]] = 0
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            # Set OPT_ECC_EN=1 -> passes when clean, REFUSED under host-global hold, burn_in_progress, or taint!
            hw_20f1.regs[C.OPT_REGS["opt_ecc_en"]] = 1
            cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            ecid_f1, _, _ = B.read_ecid(hw_20f1.make_bank_cls()(bdf, allow_writes=False))
            ST.set_global_partial_hold(ecid_f1, {"kind": "ff", "error": "partial"})
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            ST.clear_global_partial_hold(ecid_f1)
            ST.set_burn_in_progress(ecid_f1, {"kind": "ff"})
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            ST.clear_burn_in_progress(ecid_f1)
            ST.record_volatile_probe_taint(bdf, ecid_f1, 0x000)
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)

        # Verify run_remote_a100_flash executes ONE atomic single-lock stage7-flash remote command!
        src_fn = inspect.getsource(cimp_a100.run_remote_a100_flash)
        rcmd_src = src_fn[src_fn.index("remote_cmd ="):]
        self.assertIn("stage7-flash", rcmd_src)
        self.assertNotIn("&&", rcmd_src)

    @unittest.skipIf(os.geteuid() != 0, "requires root (uid 0) for root-owned lock/PCI bridge guard checks")
    def test_real_working_target_lock_contention_kills_all_lock_removal_mutants(self) -> None:
        """Verifies Burn X66, X61, X65, X64 and RIR N06, N08, N09, N10, N13, plus bridge/preflight locks!
        Every target MUST SUCCEED when unlocked and FAIL with HardwareError + 0 side effects when locked."""
        bdf = "0000:ee:1f.7"
        br = "0000:ee:01.0"
        ws = ST.FleetWorkspace.open(self.root / "ws_real_lk")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x600)
        bcls = hw.make_bank_cls()

        # Prepare working intake + plan + bridge + ROM + fake nvflash/gpu_unlock
        snap = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        plan = BU.create_combined_plan(snap, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        plan_p = Path(plan["plan_path"])
        rom = self.root / "a100.rom"
        _make_fake_a100_rom(rom, 0x20F1)

        # Fake sysfs for probe48g + bridge + 0x20F1
        sysfs_lk = self.root / "sysfs_lk"
        dev_dir = sysfs_lk / bdf
        dev_dir.mkdir(parents=True)
        (dev_dir / "vendor").write_text("0x10de\n")
        (dev_dir / "device").write_text("0x2082\n")
        (dev_dir / "subsystem_vendor").write_text("0x10de\n")
        (dev_dir / "subsystem_device").write_text("0x1557\n")
        br_dir = sysfs_lk / br
        br_dir.mkdir(parents=True)
        cfg = bytearray(256)
        cfg[0x04] = 0x06
        cfg[0x06] = 0x10
        cfg[0x0E] = 1
        cfg[0x34] = 0x40
        cfg[0x40] = 0x10
        cfg[0x40 + 0x0C] = 0x04
        cfg[0x40 + 0x30] = 0x04
        (br_dir / "config").write_bytes(bytes(cfg))
        (br_dir / "resource").write_text("0x0 0x0 0x0\n" * 16)

        # Never allow real setpci even on a driverless host with empty /proc/modules
        _p_setpci_lk = mock.patch.object(B.subprocess, "run", return_value=subprocess.CompletedProcess(["setpci"], 0, "0002\n", ""))
        _p_setpci_lk.start()
        self.addCleanup(_p_setpci_lk.stop)
        # Verify UNLOCKED controls SUCCEED (proving the locked failures are genuinely from the lock, not missing BDF!)
        self.assertEqual(BU.execute_combined_burn(bdf, plan_p, ws, yes_burn=False, bank_cls=bcls)["status"], "dry_run_ok")
        self.assertIn("passed", BU.verify_cold_boot(bdf, plan_p, ws, bank_cls=bcls))
        with mock.patch.object(IN, "discover_pci_ga100", return_value=[{"bdf": bdf, "device": 0x2082}]):
            # X64: intake_fleet succeeds unlocked with no self-deadlock!
            self.assertEqual(len(IN.intake_fleet(ws, bank_cls=bcls)), 1)
        with mock.patch.object(P48, "sysfs_pci_device_dir", lambda b, **_kw: sysfs_lk / B.normalize_bdf(b)):
            self.assertEqual(P48.run_volatile_48g_probe(bdf, ws, execute=False, bank_cls=bcls)["executed"], False)
        hw_rir = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=1, fbp_def=0x600)
        self.assertEqual(RIR.execute_rir_open(bdf, ws, yes_burn=False, bank_cls=hw_rir.make_bank_cls())["mode"], "dry-run")
        with mock.patch.object(AV, "_find_upstream_bridge", return_value=br), \
             mock.patch.object(AV, "Path", side_effect=lambda *a: Path(sysfs_lk, *a[1:]) if a and str(a[0]) == "/sys/bus/pci/devices" else Path(*a)):
            self.assertTrue(AV.inspect_pci_bridge_readiness(bdf)["ok"])
            self.assertTrue(AV.repair_pci_bridge_for_flash(bdf, execute=False)["ok"])

        # Prepare working unlocked provision_inforom control (0x20F1 clean)
        hw_if = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        hw_if.rows[6] |= (1 << 28)
        hw_if.rows[7] |= (1 << 28)
        hw_if.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        fake_ifr = self._build_minimal_ifr(0x2082, 0x1557)
        nv_calls: list[list[str]] = []
        fake_nv = self._make_elf64_stub(self.root / "fake_nv_lk")
        def _fake_nv_run(cmd, **kw):
            nv_calls.append(list(cmd))
            if "--list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "<0> GA100 (10DE,20F1,10DE,145F) S:00,B:EE,D:1F,F:07\n", "")
            if "--save" in cmd:
                Path(cmd[cmd.index("--save") + 1]).write_bytes(fake_ifr)
                return subprocess.CompletedProcess(cmd, 0, "saved", "")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")
        sysfs_20f1_lk = self.root / "sysfs_20f1_lk"
        (sysfs_20f1_lk / bdf).mkdir(parents=True, exist_ok=True)
        (sysfs_20f1_lk / bdf / "vendor").write_text("0x10de\n")
        (sysfs_20f1_lk / bdf / "device").write_text("0x20f1\n")
        (sysfs_20f1_lk / bdf / "subsystem_vendor").write_text("0x10de\n")
        (sysfs_20f1_lk / bdf / "subsystem_device").write_text("0x145f\n")
        RealP_lk = Path
        def _fake_if_p(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP_lk(sysfs_20f1_lk, *a[1:])
            return RealP_lk(*a)
        with mock.patch.object(IF, "FuseBank", hw_if.make_bank_cls()), \
             mock.patch.object(IF, "require_driverless", lambda *a, **k: None), \
             mock.patch.object(IF, "find_tool_binary", return_value=str(fake_nv)), \
             mock.patch.object(IF, "Path", side_effect=_fake_if_p), \
             mock.patch.object(AV.subprocess, "run", side_effect=_fake_nv_run), \
             mock.patch.object(IF.subprocess, "run", side_effect=_fake_nv_run):
            res_if_ok = IF.provision_inforom(bdf, self.root / "if_ok", nvflash=str(fake_nv), enable_ecc=True, dry_run=True)
            self.assertTrue(res_if_ok["dry_run"])
            self.assertFalse(res_if_ok["flashed"])

        # Now HOLD the hardware lock and prove EVERY SINGLE operation fails with HardwareError and ZERO side effects!
        hw.cmd_writes.clear()
        nv_calls.clear()
        insmod_calls: list[list[str]] = []
        with B.hardware_lock():
            # X66: burn blocked
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, plan_p, ws, yes_burn=True, bank_cls=bcls)
            self.assertEqual(len(hw.cmd_writes), 0)
            # X65: verify_cold_boot blocked
            with self.assertRaises(B.HardwareError):
                BU.verify_cold_boot(bdf, plan_p, ws, bank_cls=bcls)
            # intake & intake_fleet blocked
            with self.assertRaises(B.HardwareError):
                IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
            with mock.patch.object(IN, "discover_pci_ga100", return_value=[{"bdf": bdf, "device": 0x2082}]):
                with self.assertRaises(B.HardwareError):
                    IN.intake_fleet(ws, bank_cls=bcls)
            # X61 / N06: provision_inforom blocked with 0 nvflash calls
            with mock.patch.object(IF, "FuseBank", hw_if.make_bank_cls()), \
                 mock.patch.object(IF, "require_driverless", lambda *a, **k: None), \
                 mock.patch.object(IF, "find_tool_binary", return_value=str(fake_nv)), \
                 mock.patch.object(IF, "Path", side_effect=_fake_if_p), \
                 mock.patch.object(AV.subprocess, "run", side_effect=_fake_nv_run), \
                 mock.patch.object(IF.subprocess, "run", side_effect=_fake_nv_run):
                with self.assertRaises(B.HardwareError):
                    IF.provision_inforom(bdf, self.root / "if_lk", nvflash=str(fake_nv), enable_ecc=True, dry_run=True)
            self.assertEqual(len(nv_calls), 0)
            # N09: open_plm_via_gpu_unlock blocked with 0 insmod calls (valid 0x2082 sysfs + driverless so ONLY lock refuses)
            with mock.patch.object(RIR, "Path", side_effect=lambda *a: Path(sysfs_lk, *a[1:]) if a and str(a[0]) == "/sys/bus/pci/devices" else Path(*a)), \
                 mock.patch.object(RIR.os, "geteuid", return_value=0), \
                 mock.patch.object(RIR, "loaded_gpu_modules", return_value=[]), \
                 mock.patch.object(RIR, "_cmdline_blocks_gpu_unlock", return_value=False), \
                 mock.patch.object(RIR, "_ensure_gpu_unlock_installed", return_value=self.root / "fake_gpu_unlock.ko"), \
                 mock.patch.object(RIR, "_prepare_ko_for_insmod", return_value=(self.root / "fake_gpu_unlock.ko", None)), \
                 mock.patch.object(RIR.subprocess, "run", side_effect=lambda c, **k: (insmod_calls.append(list(c)), subprocess.CompletedProcess(c, 0, "", ""))[1]):
                with self.assertRaises(B.HardwareError) as ctx_n09:
                    RIR.open_plm_via_gpu_unlock([bdf], ws)
            self.assertIn("Another hardware operation holds", str(ctx_n09.exception))
            self.assertEqual(len(insmod_calls), 0)
            # N10: execute_rir_open blocked
            with self.assertRaises(B.HardwareError):
                RIR.execute_rir_open(bdf, ws, yes_burn=False, bank_cls=hw_rir.make_bank_cls())
            # N13: probe48g blocked
            with mock.patch.object(P48, "sysfs_pci_device_dir", lambda b, **_kw: sysfs_lk / B.normalize_bdf(b)):
                with self.assertRaises(B.HardwareError):
                    P48.run_volatile_48g_probe(bdf, ws, execute=False, bank_cls=bcls)
            # Bridge + preflight blocked
            with mock.patch.object(AV, "_find_upstream_bridge", return_value=br), \
                 mock.patch.object(AV, "Path", side_effect=lambda *a: Path(sysfs_lk, *a[1:]) if a and str(a[0]) == "/sys/bus/pci/devices" else Path(*a)):
                with self.assertRaises(B.HardwareError):
                    AV.inspect_pci_bridge_readiness(bdf)
                with self.assertRaises(B.HardwareError):
                    AV.repair_pci_bridge_for_flash(bdf, execute=False)
                with self.assertRaises(B.HardwareError):
                    AV.restore_pci_bridge_after_flash(bdf, 0x0004, execute=False)
                with self.assertRaises(B.HardwareError):
                    AV.a100_preflight(bdf, "a100-40g", rom)

    @unittest.skipIf(os.geteuid() != 0, "requires root (uid 0) for root-owned lock/PCI bridge guard checks")
    def test_burn_triage4_survivors_receipt_binding_disable_only_and_vmd(self) -> None:
        """Verifies Burn R-B14, X22, X23, X13+Y5, N15/X55, N44, N61, X30/32/35/38, X40/45/46/48/50/52/56, N18, A15!"""
        bdf = "0000:ee:1f.7"
        ws = ST.FleetWorkspace.open(self.root / "ws_t4")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x600)
        bcls = hw.make_bank_cls()
        snap = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        ecid = snap["ecid"]
        p1 = BU.create_combined_plan(snap, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        p1_path = Path(p1["plan_path"])

        # R-B14: valid Pass-1 burn under active hold -> refused with 0 OTP writes!
        ST.set_global_partial_hold(ecid, {"kind": "ff", "error": "prior_hold"})
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, p1_path, ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(len(hw.cmd_writes), 0)
        ST.clear_global_partial_hold(ecid)

        # X22 + X23: burn_in_progress marker ALONE (no hold_*.json) triggers get_global_partial_hold AND blocks intake!
        ST.set_burn_in_progress(ecid, {"kind": "ff"})
        self.assertFalse(ST.global_hold_path(ecid).exists())
        self.assertIsNotNone(ST.get_global_partial_hold(ecid))
        with self.assertRaises(B.HardwareError):
            IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        ST.clear_burn_in_progress(ecid)

        # N44 & N61: foreign-owned lock file (leaving parent dir valid!) and foreign-owned state dir REFUSED!
        _real_fstat = os.fstat
        fake_foreign_file = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 65534, 65534, 0, 0, 0, 0))
        def _fstat_foreign_file_only(fd):
            st_real = _real_fstat(fd)
            if stat.S_ISREG(st_real.st_mode):
                return fake_foreign_file
            return st_real
        with mock.patch.object(B.os, "fstat", side_effect=_fstat_foreign_file_only):
            with self.assertRaises(B.HardwareError) as ctx_n44:
                with B.hardware_lock():
                    pass
            self.assertIn("not a regular file owned by uid", str(ctx_n44.exception))
        fake_foreign_dir = os.stat_result((stat.S_IFDIR | 0o700, 0, 0, 2, 65534, 65534, 0, 0, 0, 0))
        with mock.patch.object(ST.os, "fstat", return_value=fake_foreign_dir):
            with self.assertRaises(PermissionError):
                ST.set_global_partial_hold(ecid, {"kind": "ff"})

        # X13 + Y5: BOTH verifiers catch reordered disable plan (disabling all TPCs of GPC0 BEFORE setting GPC0 bit)!
        clean_rows = {r: 0 for r in range(C.ROW_COUNT)}
        good_recs = FP.build_ff_plan(
            clean_rows,
            {"tpc_gpc0_disable": 0xFF, "gpc_disable": 0x01},
            require_existing_blocks=False,
        )
        # Reverse order so tpc_gpc0_disable=0xFF burns BEFORE gpc_disable=0x01 (creating 0-TPC active GPC0 prefix!)
        bad_recs = [dict(r) for r in reversed(good_recs)]
        for i_r, r_d in enumerate(bad_recs):
            r_d["row"] = C.FF_FIRST_RECORD_ROW + i_r
        sim_iss = FP.verify_ff_plan_simulation(clean_rows, bad_recs, {"tpc_gpc0_disable": 0xFF, "gpc_disable": 0x01})
        ind_iss = FP.verify_ff_plan_independent(clean_rows, bad_recs, {"tpc_gpc0_disable": 0xFF, "gpc_disable": 0x01})
        self.assertTrue(any("0 enabled TPCs" in s or "prefix" in s.lower() for s in sim_iss), f"sim missed prefix: {sim_iss}")
        self.assertTrue(any("0 enabled TPCs" in s or "prefix" in s.lower() for s in ind_iss), f"ind missed prefix: {ind_iss}")

        # N18: detect_live_sw_iff catches ALL 4 bad IFF_RECORD words (0x01FF01E8, 0, 0x000001E8, 0x01E801E8)
        for bad_iff in (0x01FF01E8, 0x00000000, 0x000001E8, 0x01E801E8):
            hw.regs[C.REG_IFF_RECORD] = bad_iff
            reasons = B.detect_live_sw_iff(bcls(bdf, allow_writes=False))
            self.assertTrue(any("IFF_RECORD" in r for r in reasons), f"missed bad IFF_RECORD 0x{bad_iff:08X}")
        hw.regs[C.REG_IFF_RECORD] = 0x01FB01E8

        # N15 / X55 & X46 / X56: burn Pass 1 -> second burn in ANOTHER workspace blocked by host-global pending gate;
        # verify_cold_boot with a DIFFERENT plan SHA refuses and keeps gate intact; workspace-only gate does NOT mint receipt!
        # Prepare a second workspace plan BEFORE burning Pass 1 so we test BOTH plan-time and burn-time pending gates.
        ws2 = ST.FleetWorkspace.open(self.root / "ws_t4_other")
        snap_ws2_pre = IN.intake_card_driverless(bdf, ws2, bank_cls=bcls)
        p_ws2_pre = BU.create_combined_plan(
            snap_ws2_pre, ws2,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, include_nvlink=True),
            column_targets=(),
        )
        with mock.patch.object(BU.time, "sleep", lambda _s: None):
            b_res = BU.execute_combined_burn(bdf, p1_path, ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(b_res["status"], "burn_complete_needs_cold_boot")
        # Simulate new boot (EN_SW_OVERRIDE=0) in a DIFFERENT workspace ws2 while Pass-1 gate is pending:
        # Both creating a new plan AND burning a pre-existing plan must be refused by the host-global gate!
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        snap_ws2 = IN.intake_card_driverless(bdf, ws2, bank_cls=bcls)
        with self.assertRaises(B.HardwareError) as ctx_plan_pend:
            BU.create_combined_plan(
                snap_ws2, ws2,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, include_nvlink=True),
                column_targets=(),
            )
        self.assertIn("pending cold-boot verification", str(ctx_plan_pend.exception))
        with mock.patch.object(BU, "host_binding", return_value={"boot_id": "boot-next-002", "machine_id": ST.host_binding()["machine_id"], "host": "h", "kernel": "k"}):
            with self.assertRaises(B.HardwareError) as ctx_n15:
                BU.execute_combined_burn(bdf, Path(p_ws2_pre["plan_path"]), ws2, yes_burn=True, bank_cls=bcls)
            self.assertIn("pending cold-boot verification", str(ctx_n15.exception))
            # X46: verify_cold_boot with a different plan SHA refuses and does NOT clear pending gate!
            other_plan = self.root / "other_plan.json"
            other_d = json.loads(p1_path.read_text(encoding="utf-8"))
            other_d["comment"] = "different_plan_sha"
            other_plan.write_text(json.dumps(other_d), encoding="utf-8")
            with self.assertRaises(B.HardwareError):
                BU.verify_cold_boot(bdf, other_plan, ws, bank_cls=bcls)
            self.assertIsNotNone(ST.get_pending_cold_verify(ecid))

            # X50: same-boot refusal at entry
            with mock.patch.object(BU, "host_binding", return_value=ST.host_binding()):
                with self.assertRaises(B.HardwareError):
                    BU.verify_cold_boot(bdf, p1_path, ws, bank_cls=bcls)

            # Now cold-boot verify with the REAL plan on boot-next-002 -> mints card-bound Pass-1 receipt with expected_ff_records!
            # Update hw latched OPT regs to reflect cold-booted Pass-1 silicon
            replayed = FP.replay_ff(hw.rows)
            hw.regs[C.OPT_REGS["devida"]] = 0x20F1
            hw.regs[C.OPT_REGS["devidb"]] = 0x20F1
            hw.regs[C.OPT_REGS["gpc_disable"]] = FP.get_field(replayed, "gpc_disable")
            for gi in range(8):
                hw.regs[C.TPC_DISABLE_REGS[gi]] = FP.get_field(replayed, f"tpc_gpc{gi}_disable")
            for sk in ("sm_speed_ffma", "sm_speed_fmla16", "sm_speed_fmla32", "sm_speed_imla0", "sm_speed_imla1", "sm_speed_imla2", "sm_speed_imla3", "sm_speed_imla4"):
                hw.regs[C.OPT_REGS[sk]] = 0
            hw.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
            hw.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
            hw.regs[C.OPT_REGS["fbp_disable"]] = FP.get_field(replayed, "fbp_disable")
            cv_ok = BU.verify_cold_boot(bdf, p1_path, ws, bank_cls=bcls)
            self.assertTrue(cv_ok["passed"], cv_ok)
            self.assertIn("pass1_receipt_path", cv_ok)
            p1_rcpt = ST.get_pass1_cold_verify_receipt(ecid)
            self.assertIsNotNone(p1_rcpt)
            self.assertGreater(len(p1_rcpt["expected_ff_records"]), 0)

        # X30, X32, X35, X38, A15: test EVERY tampered Pass-1 receipt field + live card mismatch on Pass 2!
        snap2 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        p2 = BU.create_combined_plan(
            snap2, ws,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            column_targets=("ecc", "row_remap", "fp64"),
        )
        p2_path = Path(p2["plan_path"])
        rcpt_p = ST.pass1_receipt_path(ecid)
        orig_rcpt_bytes = rcpt_p.read_bytes()

        def _assert_p2_refused(mutate_rcpt=None, mutate_hw=None, boot_id="boot-pass2-003"):
            rcpt_p.write_bytes(orig_rcpt_bytes)
            if mutate_rcpt:
                d = json.loads(orig_rcpt_bytes.decode("utf-8"))
                mutate_rcpt(d)
                rcpt_p.write_text(json.dumps(d), encoding="utf-8")
            snap_rows = dict(hw.rows)
            snap_regs = dict(hw.regs)
            try:
                if mutate_hw:
                    mutate_hw()
                with mock.patch.object(BU, "host_binding", return_value={"boot_id": boot_id, "machine_id": ST.host_binding()["machine_id"], "host": "h", "kernel": "k"}), \
                     mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
                    with self.assertRaises(B.HardwareError):
                        BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=False, bank_cls=bcls)
            finally:
                hw.rows = snap_rows
                hw.regs = snap_regs
                rcpt_p.write_bytes(orig_rcpt_bytes)

        _assert_p2_refused(lambda d: d.update({"machine_id": "wrong-machine"}))                  # X30
        _assert_p2_refused(lambda d: d.update({"cold_verify_boot_id": d["pass1_burn_boot_id"]}))  # X32
        _assert_p2_refused(lambda d: d.update({"verified_cold_boot": False}))                     # X38
        # X35: symlinked journal
        sym_j = self.root / "sym_j.jsonl"
        sym_j.symlink_to(Path(p1_rcpt["journal_path"]))
        _assert_p2_refused(lambda d: d.update({"journal_path": str(sym_j)}))
        # A15: journal belonging to another card ECID
        bad_j = self.root / "other_card.jsonl"
        bad_j.write_text(json.dumps({"event": "burn_complete", "ecid": "LOTHER-W1-X1-Y1", "ff_burned": 9}) + "\n")
        _assert_p2_refused(lambda d: d.update({"journal_path": str(bad_j), "journal_sha256": ST.sha256_file(bad_j)}))
        # A15: live DEVIDB != 0x20F1
        _assert_p2_refused(mutate_hw=lambda: hw.regs.__setitem__(C.OPT_REGS["devidb"], 0x20C2))
        # A15: live SM-speed not unlocked
        _assert_p2_refused(mutate_hw=lambda: hw.regs.__setitem__(C.OPT_REGS["sm_speed_ffma"], 1))
        # A15: copied receipt on DEVID-only card where Pass-1 FF row is missing on live silicon!
        first_ff_row = int(p1_rcpt["expected_ff_records"][0]["row"])
        _assert_p2_refused(mutate_hw=lambda: hw.rows.__setitem__(first_ff_row, 0))

        # Working --disable-only 2-step split for mixed-direction plan + clean CLI error (no traceback!)
        ws_split = ST.FleetWorkspace.open(self.root / "ws_split")
        hw_sp = FakeHardwareController(devida=0x2082, devidb=0x20C2, fbp_def=0x600)
        snap_sp = IN.intake_card_driverless(bdf, ws_split, bank_cls=hw_sp.make_bank_cls())
        # Exclude active GPC 0 on a stock card that also has disabled GPCs -> plain --pass 1 is mixed and refused cleanly (rc=1)!
        rc_mix = cimp_10g.main(["--state-dir", str(ws_split.root), "plan", "--intake", snap_sp["dump_path"], "--pass", "1", "--exclude-gpc", "2"])
        self.assertEqual(rc_mix, 1)
        # Step 1: --disable-only --exclude-gpc 2 succeeds cleanly with pure-disable FF records!
        rc_dis = cimp_10g.main(["--state-dir", str(ws_split.root), "plan", "--intake", snap_sp["dump_path"], "--disable-only", "--exclude-gpc", "2"])
        self.assertEqual(rc_dis, 0)
        # tpc_exclude_only covering ALL 8 TPCs of a GPC must NOT raise KeyError!
        tpc8_plan = FP.plan_from_intake(snap_sp, FP.FFPlanOptions(
            tpc_exclude_only=True, include_shaders=False, include_pcie=False, include_smspeed=False,
            exclude_tpcs=tuple((0, t) for t in range(8)),
        ))
        self.assertTrue(len(tpc8_plan["records"]) >= 1)
        # --no-shaders with --exclude-gpc refused!
        with self.assertRaises(ValueError):
            FP.plan_from_intake(snap_sp, FP.FFPlanOptions(include_shaders=False, exclude_gpcs=(0,)))

        # VMD sysfs_pci_device_dir resolves unpadded 10000:01:00.0
        vmd_root = self.root / "vmd_sysfs"
        (vmd_root / "10000:01:00.0").mkdir(parents=True)
        self.assertEqual(B.sysfs_pci_device_dir("00010000:01:00.0", sysfs_root=vmd_root).name, "10000:01:00.0")
        # Low-level burn_rir_row refuses non-zero row
        hw_r0 = FakeHardwareController(devida=0x2082, dsov=1)
        with self.assertRaises(B.HardwareError):
            hw_r0.make_bank_cls()(bdf, allow_writes=True).burn_rir_row(1, 1, 0, 0x0015)

    def test_rir_inforom_n24_n30_and_bridge_n33_keep_existing_readback(self) -> None:
        """Verifies RIR/InfoROM N24, N25, N26, N29, N30 and Bridge N33 + keep_existing + restore readback + probe48g 0x20F5/sim!"""
        bdf = "0000:ee:1f.7"
        hw = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        hw.rows[6] |= (1 << 28)
        hw.rows[7] |= (1 << 28)
        hw.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        ecid, _, _ = B.read_ecid(hw.make_bank_cls()(bdf, allow_writes=False))
        fake_ifr = self._build_minimal_ifr(0x2082, 0x1557)
        fake_nv = self._make_elf64_stub(self.root / "fake_nv_r3")
        sysfs_r3 = self.root / "sysfs_r3"
        RealP_r3 = Path
        def _prov(enable_ecc=True, pci_pair=(0x20F1, 0x145F), sync_img=False):
            (sysfs_r3 / bdf).mkdir(parents=True, exist_ok=True)
            (sysfs_r3 / bdf / "vendor").write_text("0x10de\n")
            (sysfs_r3 / bdf / "device").write_text(f"0x{pci_pair[0]:04x}\n")
            (sysfs_r3 / bdf / "subsystem_vendor").write_text("0x10de\n")
            (sysfs_r3 / bdf / "subsystem_device").write_text(f"0x{pci_pair[1]:04x}\n")
            def _nv_run(cmd, **kw):
                if "--list" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 0,
                        f"<0> GA100 (10DE,{pci_pair[0]:04X},10DE,{pci_pair[1]:04X}) S:00,B:EE,D:1F,F:07\n",
                        "",
                    )
                if "--save" in cmd:
                    Path(cmd[cmd.index("--save") + 1]).write_bytes(fake_ifr)
                    return subprocess.CompletedProcess(cmd, 0, "saved", "")
                return subprocess.CompletedProcess(cmd, 0, "ok", "")
            def _fp(*a):
                if a and str(a[0]) == "/sys/bus/pci/devices":
                    return RealP_r3(sysfs_r3, *a[1:])
                return RealP_r3(*a)
            with mock.patch.object(IF, "FuseBank", hw.make_bank_cls()), \
                 mock.patch.object(IF, "require_driverless", lambda *a, **k: None), \
                 mock.patch.object(IF, "find_tool_binary", return_value=str(fake_nv)), \
                 mock.patch.object(IF, "Path", side_effect=_fp), \
                 mock.patch.object(AV.subprocess, "run", side_effect=_nv_run), \
                 mock.patch.object(IF.subprocess, "run", side_effect=_nv_run):
                return IF.provision_inforom(bdf, self.root / "ifr_r3", nvflash=str(fake_nv), enable_ecc=enable_ecc, match_adapter_ids=sync_img, dry_run=True)

        # N30: Pass-2 dry-run preserves IMG subsys 0x1557 (not overwritten to 0x145F)!
        res_ok = _prov(enable_ecc=True, sync_img=True)
        patched_bytes = (Path(res_ok["backup_dir"]) / "patched.ifr").read_bytes()
        objs = IF.parse_ifr(patched_bytes)
        img_did, img_vid, img_sub_did, img_sub_vid = struct.unpack_from("<HHHH", objs[b"IMG"], 24)
        self.assertEqual((img_did, img_vid, img_sub_did, img_sub_vid), (0x20F1, 0x10DE, 0x1557, 0x10DE))

        # N24: live SW-IFF (EN_SW, IFF_SW_FUSING, IFF_RECORD) refused!
        for reg, bad_v in ((C.REG_EN_SW_OVERRIDE, 1), (C.REG_IFF_SW_FUSING, 1), (C.REG_IFF_RECORD, 0x01FF01E8)):
            orig_v = hw.regs[reg]
            hw.regs[reg] = bad_v
            try:
                with self.assertRaises(RuntimeError):
                    _prov(enable_ecc=True)
            finally:
                hw.regs[reg] = orig_v

        # N25: host-global hold refused on BOTH live AND sim InfoROM paths!
        ST.set_global_partial_hold(ecid, {"kind": "ff"})
        with self.assertRaises(RuntimeError) as ctx_n25:
            _prov(enable_ecc=True)
        self.assertIn("active partial-burn hold", str(ctx_n25.exception))
        ST.clear_global_partial_hold(ecid)
        ws_sim_if = ST.FleetWorkspace.open(self.root / "sim_if_hold")
        SimMachine.init(ws_sim_if, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws_sim_if) as sim_if:
            sbdf = sorted(sim_if.cards)[0]
            secid = IN.intake_card_driverless(sbdf, ws_sim_if)["ecid"]
            ST.set_global_partial_hold(secid, {"kind": "ff"})
            try:
                with self.assertRaises(RuntimeError) as ctx_n25_sim:
                    IF.provision_inforom(sbdf, self.root / "ifr_sim_h", enable_ecc=False, dry_run=True)
                self.assertIn("active partial-burn hold", str(ctx_n25_sim.exception))
            finally:
                ST.clear_global_partial_hold(secid)

        # N26: volatile probe taint refused!
        ST.record_volatile_probe_taint(bdf, ecid, 0x000)
        with self.assertRaises(RuntimeError) as ctx_n26:
            _prov(enable_ecc=True)
        self.assertIn("volatile SW-IFF probe", str(ctx_n26.exception))
        # Clear taint file for next checks
        for tf in (ST._global_state_root() / "taint").glob("*.json"):
            tf.unlink()

        # N29: stock CMP 0x2082 with enable_ecc=True refused specifically by CMP EEN guard!
        hw.regs[C.OPT_REGS["devida"]] = 0x2082
        with self.assertRaises(RuntimeError) as ctx_n29:
            _prov(enable_ecc=True, pci_pair=(0x2082, 0x1557))
        self.assertIn("stock CMP device", str(ctx_n29.exception))
        hw.regs[C.OPT_REGS["devida"]] = 0x20F1

        # Bridge N33 + keep_existing + restore readback verification!
        br = "0000:00:01.0"
        br_sysfs = self.root / "sysfs_br_r3"
        br_dir = br_sysfs / br
        br_dir.mkdir(parents=True)
        cfg = bytearray(256)
        cfg[0x06] = 0x10
        cfg[0x0E] = 1
        cfg[0x34] = 0x40
        cfg[0x40] = 0x10
        cfg[0x40 + 0x0C] = 0x04  # LnkCap max = Gen4
        cfg[0x40 + 0x30] = 0x01  # Currently clamped to Gen1
        cfg_p = br_dir / "config"
        cfg_p.write_bytes(bytes(cfg))

        RealP = Path
        def _fake_br_p(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP(br_sysfs, *a[1:])
            return RealP(*a)

        with mock.patch.object(AV, "Path", side_effect=_fake_br_p), \
             mock.patch.object(AV, "inspect_pci_bridge_readiness", return_value={"bridge_bdf": br, "ok": True, "issues": [], "warnings": [], "repair_writes": []}):
            # N33: saved below-max Gen3 (0x0003) on a Gen4 bridge MUST be refused by auto-restore!
            AV._save_bridge_orig_lnkctl2(bdf, br, 0x70, 0x0003)
            res_n33 = AV.restore_pci_bridge_after_flash(bdf, None, execute=False)
            self.assertFalse(res_n33["ok"])
            # Saved Gen4 (0x0004) includes boot_id!
            sp = AV._save_bridge_orig_lnkctl2(bdf, br, 0x70, 0x0004)
            saved_d = json.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(saved_d["boot_id"], ST.host_binding()["boot_id"])
            # Execute restore when setpci does NOT actually update config -> readback mismatch FAILS!
            with mock.patch.object(AV.subprocess, "run", return_value=subprocess.CompletedProcess(["setpci"], 0, "", "")):
                res_rb_fail = AV.restore_pci_bridge_after_flash(bdf, None, execute=True)
                self.assertFalse(res_rb_fail["ok"])
            # Execute restore when setpci DOES update config to 0x0004 -> readback matches -> PASSES!
            def _setpci_ok(cmd, **kw):
                cur = bytearray(cfg_p.read_bytes())
                struct.pack_into("<H", cur, 0x70, 0x0004)
                cfg_p.write_bytes(bytes(cur))
                return subprocess.CompletedProcess(cmd, 0, "", "")
            with mock.patch.object(AV.subprocess, "run", side_effect=_setpci_ok):
                res_rb_ok = AV.restore_pci_bridge_after_flash(bdf, None, execute=True)
                self.assertTrue(res_rb_ok["ok"])
                self.assertEqual(res_rb_ok["readback_lnkctl2"], "0x0004")

        # probe48g refuses 0x20F5 AND run_pramin_standalone/trigger_gpu_flr honor active_sim()!
        sysfs_20f5 = self.root / "sysfs_20f5"
        (sysfs_20f5 / bdf).mkdir(parents=True)
        (sysfs_20f5 / bdf / "device").write_text("0x20f5\n")
        (sysfs_20f5 / bdf / "subsystem_device").write_text("0x1533\n")
        with mock.patch.object(P48, "sysfs_pci_device_dir", lambda b, **_kw: sysfs_20f5 / B.normalize_bdf(b)):
            with self.assertRaises(B.HardwareError):
                P48.run_volatile_48g_probe(bdf, ST.FleetWorkspace.open(self.root / "ws_f5"), execute=False, bank_cls=hw.make_bank_cls())
        ws_sim = ST.FleetWorkspace.open(self.root / "sim_p48")
        SimMachine.init(ws_sim, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws_sim) as sim:
            sim_bdf = sorted(sim.cards)[0]
            sim.get_card(sim_bdf)["faults"]["pramin_mode"] = "clean"
            self.assertTrue(B.trigger_gpu_flr(sim_bdf)["simulated"])
            pr_sim = P48.run_pramin_standalone(sim_bdf, sweep_mib=64)
            self.assertTrue(pr_sim["simulated"])
            self.assertTrue(pr_sim["passed"])




class TestTenGbBurnAndA100Stage7Guards(unittest.TestCase):
    """Covers B1 (cold decode-off wake), H1 (single-lock stage7-flash), fresh-bench cardlock fallback,
    0x2082 patch-inforom guards, H4 (plan-bound recovery clear), H5 (burn-time garbled-row check),
    clean Pass-2 k=1..5 recovery, all-8-GPCs independent refusal, and all triage4 + triage5 survivors."""

    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._orig_state_ov = ST._TEST_GLOBAL_STATE_OVERRIDE
        self._orig_lock_ov = B._TEST_LOCK_PATH_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = self.root / "global_state"
        B._TEST_LOCK_PATH_OVERRIDE = self.root / "lock" / "vfi-burn.lock"
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_env.start()

    def tearDown(self) -> None:
        self._p_env.stop()
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._orig_state_ov
        B._TEST_LOCK_PATH_OVERRIDE = self._orig_lock_ov
        self.td.cleanup()

    def _make_fake_sysfs(self, base: Path, bdf: str, *, dev: int = 0x20B5, sub: int = 0x1585, cmd: int = 0x0000) -> Path:
        dd = base / bdf
        dd.mkdir(parents=True, exist_ok=True)
        (dd / "vendor").write_text("0x10de\n")
        (dd / "device").write_text(f"0x{dev:04x}\n")
        (dd / "subsystem_vendor").write_text("0x10de\n")
        (dd / "subsystem_device").write_text(f"0x{sub:04x}\n")
        (dd / "class").write_text("0x030200\n")
        (dd / "enable").write_text("0\n")
        (dd / "power").mkdir(exist_ok=True)
        (dd / "power" / "control").write_text("auto\n")
        cfg = bytearray(256)
        struct.pack_into("<HHH", cfg, 0, 0x10DE, dev, cmd)
        (dd / "config").write_bytes(bytes(cfg))
        (dd / "resource0").write_bytes(b"\x00" * 64)
        return dd

    def test_b1_h1_cold_decode_off_wake_single_lock_stage7_flash_and_cardlock_fallback(self) -> None:
        """B1 + H1 + cardlock fallback + B05/B06/C02/C03: cold-boot decode-off 8 GB 0x20B5 card wakes
        via setpci COMMAND=0x0002:0x0002, holds ONE unbroken lock across preflight -> -6 -> patch-inforom,
        runs ZERO -6 calls when preflight fails (EN_SW=1 / IFF_SW=1), and works without cardlock on PYTHONPATH."""
        bdf = "0000:ee:1f.7"
        sysfs_dir = self.root / "sysfs_b1"
        dd = self._make_fake_sysfs(sysfs_dir, bdf, dev=0x20B5, sub=0x1585, cmd=0x0000)
        cfg_p = dd / "config"
        setpci_calls: list[list[str]] = []

        # 1. B1: when setpci fails to turn on decode, error prints exact setpci hint!
        RealP = Path
        def _fp(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP(sysfs_dir, *a[1:])
            if a and str(a[0]) == "/proc/modules":
                return RealP("/dev/null")
            if a and str(a[0]) == "/sys/module/nvidia":
                return sysfs_dir / "_no_nvidia"
            return RealP(*a)

        with mock.patch.object(cimp_a100, "Path", side_effect=_fp),              mock.patch.object(cimp_a100.subprocess, "run", return_value=subprocess.CompletedProcess(["setpci"], 1, "", "denied")):
            with self.assertRaises(ValueError) as ctx_hint:
                cimp_a100._read_bar0_inforom_guard(bdf, need_ecid=False)
        self.assertIn(f"setpci -s {bdf} COMMAND=0x0002:0x0002", str(ctx_hint.exception))

        # 2. B1 + DEBUGCTRL==0 + FUSEADDR restore: when setpci flips COMMAND bit 1 on, wake + read SUCCEED!
        class _FakeBar0:
            def __init__(self, *, en_sw=0, iff_sw=0, debugctrl=0):
                self.regs = {
                    0x118234: 0x000003FF,
                    0x820000: 0xE0040000,
                    0x820004: 0x000000AA,  # sentinel FUSEADDR to confirm restore!
                    0x820008: 0,
                    0x820040: en_sw,
                    0x820050: 0x01FB01E8,
                    0x820060: debugctrl,
                    0x820088: iff_sw,
                    0x820228: 1,
                }
                self.rows = {6: 1 << 28, 7: 1 << 28}
                for r in range(8, 16):
                    self.rows[r] = 0x11110000 + r
            def close(self):
                pass

        _orig_up = cimp_a100.struct.unpack_from
        _orig_pk = cimp_a100.struct.pack_into
        def _up(fmt, buf, off=0):
            if isinstance(buf, _FakeBar0):
                return (buf.regs.get(off, 0),)
            return _orig_up(fmt, buf, off)
        def _pk(fmt, buf, off, val):
            if isinstance(buf, _FakeBar0):
                if off == 0x820004:
                    buf.regs[0x820004] = val
                elif off == 0x820000 and val == 1:
                    buf.regs[0x820008] = buf.rows.get(buf.regs[0x820004], 0)
                    buf.regs[0x820000] = 0xE0040000
                else:
                    buf.regs[off] = val
                return
            return _orig_pk(fmt, buf, off, val)

        def _fake_setpci(cmd, **kw):
            setpci_calls.append(list(cmd))
            if cmd and cmd[0] == "setpci":
                raw = bytearray(cfg_p.read_bytes())
                cur_c = struct.unpack_from("<H", raw, 4)[0]
                struct.pack_into("<H", raw, 4, cur_c | 0x0002)
                cfg_p.write_bytes(bytes(raw))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        bar_ok = _FakeBar0()
        with mock.patch.object(cimp_a100, "Path", side_effect=_fp),              mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_setpci),              mock.patch.object(cimp_a100.mmap, "mmap", lambda *a, **k: bar_ok),              mock.patch.object(cimp_a100.struct, "unpack_from", side_effect=_up),              mock.patch.object(cimp_a100.struct, "pack_into", side_effect=_pk):
            st_b = cimp_a100._read_bar0_inforom_guard(bdf, need_ecid=False)
            self.assertEqual(st_b["live_sw"], [])
            self.assertEqual(bar_ok.regs[0x820004], 0x000000AA, "FUSEADDR must be restored!")
            self.assertEqual((dd / "power" / "control").read_text().strip(), "on")
            self.assertEqual((dd / "enable").read_text().strip(), "1")
            self.assertTrue(any("COMMAND=0x0002:0x0002" in c for c in setpci_calls))

            # DEBUGCTRL != 0 refused!
            bar_dc = _FakeBar0(debugctrl=0x10)
            with mock.patch.object(cimp_a100.mmap, "mmap", lambda *a, **k: bar_dc):
                with self.assertRaises(ValueError):
                    cimp_a100._read_bar0_inforom_guard(bdf, need_ecid=False)

            # B05 (EN_SW_OVERRIDE=1) and B06 (IFF_SW_FUSING=1) caught by inline reader!
            for kw_sw in ({"en_sw": 1}, {"iff_sw": 1}):
                bar_sw = _FakeBar0(**kw_sw)
                with mock.patch.object(cimp_a100.mmap, "mmap", lambda *a, **k: bar_sw):
                    self.assertTrue(bool(cimp_a100._read_bar0_inforom_guard(bdf)["live_sw"]))

        # 3. H1: stage7-flash holds ONE unbroken lock across preflight -> flash-vbios -> patch-inforom
        #    and executes ZERO flash-vbios calls if preflight fails (verifies C02/C03/H1)!
        lk_path = B._TEST_LOCK_PATH_OVERRIDE
        def _is_lock_held() -> bool:
            if not lk_path.exists():
                return False
            fd_t = os.open(str(lk_path), os.O_RDWR)
            try:
                fcntl.flock(fd_t, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd_t, fcntl.LOCK_UN)
                return False
            except OSError:
                return True
            finally:
                os.close(fd_t)

        stage_trace: list[tuple[str, bool, bool]] = []
        def _stub_pi(a, *, _locked=False):
            stage_trace.append(("preflight" if a.preflight_only else "patch", _locked, _is_lock_held()))
            return 0
        def _stub_fv(a, profile="default", *, _locked=False):
            stage_trace.append(("flash", _locked, _is_lock_held()))
            return 0

        s7_ns = cimp_a100.build_parser().parse_args([
            "stage7-flash", "--bdf", bdf, "--card", "c1", "--flasher", "/bin/true",
            "--nvflash", "/bin/true", "--rom", str(self.root / "r.rom"),
            "--backup-dir", str(self.root / "bk"), "--ifr-backup-dir", str(self.root / "ifr"),
            "--enable-ecc",
        ])
        with mock.patch.object(cimp_a100, "_cmd_patch_inforom", side_effect=_stub_pi),              mock.patch.object(cimp_a100, "_cmd_flash_vbios", side_effect=_stub_fv):
            rc_s7 = cimp_a100._cmd_stage7_flash(s7_ns)
        self.assertEqual(rc_s7, 0)
        self.assertEqual(stage_trace, [("preflight", True, True), ("flash", True, True), ("patch", True, True)])
        self.assertFalse(_is_lock_held(), "Lock must be released after stage7-flash returns")

        # If preflight fails (rc=1), flash-vbios MUST NOT run!
        stage_trace.clear()
        with mock.patch.object(cimp_a100, "_cmd_patch_inforom", return_value=1),              mock.patch.object(cimp_a100, "_cmd_flash_vbios", side_effect=_stub_fv):
            self.assertEqual(cimp_a100._cmd_stage7_flash(s7_ns), 1)
        self.assertEqual(stage_trace, [])

        # 4. Pre-existing fresh-bench cardlock fallback: read_live_die_id_sha256 works in an isolated
        #    subprocess with ZERO cardlock / vfi_common / vfi_snap on PYTHONPATH!
        iso_d = self.root / "iso_nocardlock"
        iso_d.mkdir()
        (iso_d / "cimp_a100.py").write_text(Path(cimp_a100.__file__).read_text(encoding="utf-8"), encoding="utf-8")
        iso_run = iso_d / "chk_die.py"
        iso_run.write_text(
            "import pathlib, struct, sys, unittest.mock as mock\n"
            f"sys.path = [{str(iso_d)!r}] + [p for p in sys.path if 'cimp-10g-work' not in p]\n"
            "import cimp_a100 as ca\n"
            "RealP = pathlib.Path\n"
            f"SYSFS = RealP({str(sysfs_dir)!r})\n"
            f"LOCKP = RealP({str(self.root / 'iso_lk' / 'vfi-burn.lock')!r})\n"
            "class _M:\n"
            "    def __init__(self): self.regs = {0x820000: 0xE0040000, 0x820004: 0x55, 0x820008: 0, 0x820060: 0}\n"
            "    def close(self): pass\n"
            "m = _M(); u0 = ca.struct.unpack_from; p0 = ca.struct.pack_into\n"
            "def _u(f, b, o=0): return (b.regs.get(o, 0),) if isinstance(b, _M) else u0(f, b, o)\n"
            "def _p(f, b, o, v):\n"
            "    if isinstance(b, _M):\n"
            "        if o == 0x820004: b.regs[0x820004] = v\n"
            "        elif o == 0x820000 and v == 1: b.regs[0x820008] = 0x11110000 + b.regs[0x820004]\n"
            "        else: b.regs[o] = v\n"
            "        return\n"
            "    return p0(f, b, o, v)\n"
            "def _fp(*a): return RealP(SYSFS, *a[1:]) if a and str(a[0]) == '/sys/bus/pci/devices' else RealP(*a)\n"
            "with mock.patch.object(ca, 'Path', side_effect=_fp), mock.patch.object(ca, '_A100_SHARED_LOCK_PATH', LOCKP), \\\n"
            "     mock.patch.object(ca.mmap, 'mmap', lambda *a, **k: m), mock.patch.object(ca.struct, 'unpack_from', side_effect=_u), \\\n"
            "     mock.patch.object(ca.struct, 'pack_into', side_effect=_p):\n"
            f"    got = ca.read_live_die_id_sha256({bdf!r})\n"
            "assert len(got) == 64 and m.regs[0x820004] == 0x55, (got, m.regs[0x820004])\n"
            "assert 'cardlock' not in sys.modules\n",
            encoding="utf-8",
        )
        proc_nc = subprocess.run([sys.executable, str(iso_run)], env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"}, capture_output=True, text=True, check=False)
        self.assertEqual(proc_nc.returncode, 0, proc_nc.stdout + proc_nc.stderr)

    @unittest.skipIf(os.geteuid() != 0, "requires root (uid 0) for root-owned lock/PCI bridge guard checks")
    def test_rir_a100_locks_inforom_0x2082_bridge_and_probe_guards(self) -> None:
        """Verifies A100 shared lock checks, InfoROM guards, 0x2082 patch-inforom gates, bridge LnkCap cap, and 48 GiB probe guards."""
        bdf = "0000:ee:1f.7"

        # A06: default shared lock path MUST be /run/lock/vfi-burn.lock + interop with bar0.hardware_lock
        self.assertEqual(cimp_a100._A100_SHARED_LOCK_PATH, Path("/run/lock/vfi-burn.lock"))
        with B.hardware_lock():
            with self.assertRaises(ValueError):
                with cimp_a100._cardlock_flock():
                    pass
        with cimp_a100._cardlock_flock():
            with self.assertRaises(B.HardwareError):
                with B.hardware_lock():
                    pass

        # A01 (symlink), A03 (FIFO), A04 (0666->0600), A02 (foreign file uid), A08 (foreign parent dir uid)
        lk_dir = self.root / "lk_a_tests"
        lk_dir.mkdir(mode=0o700)
        lk_file = lk_dir / "vfi-burn.lock"
        orig_ov = B._TEST_LOCK_PATH_OVERRIDE
        try:
            B._TEST_LOCK_PATH_OVERRIDE = lk_file
            # A01: symlinked lock file refused
            tgt = self.root / "real_lk.txt"
            tgt.write_text("", encoding="utf-8")
            lk_file.symlink_to(tgt)
            with self.assertRaises(ValueError):
                with cimp_a100._cardlock_flock():
                    pass
            lk_file.unlink()
            # InfoROM 10g guard refuses foreign meta_path ten_gb.state before execution: FIFO lock file refused
            os.mkfifo(str(lk_file), 0o600)
            with self.assertRaises(ValueError):
                with cimp_a100._cardlock_flock():
                    pass
            lk_file.unlink()
            # A04: mode 0666 tightened back to 0600
            lk_file.write_text("", encoding="utf-8")
            os.chmod(str(lk_file), 0o666)
            with cimp_a100._cardlock_flock():
                self.assertEqual(stat.S_IMODE(os.stat(str(lk_file)).st_mode), 0o600)
            # Bridge-check refuses foreign meta_path ten_gb.a100_vbios before execution: foreign-owned lock file refused
            fake_f = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 65534, 65534, 0, 0, 0, 0))
            with mock.patch.object(cimp_a100.os, "fstat", return_value=fake_f):
                with self.assertRaises(ValueError):
                    with cimp_a100._cardlock_flock():
                        pass
            # A08: foreign-owned parent dir refused when euid == 0
            fake_p = os.stat_result((stat.S_IFDIR | 0o700, 0, 0, 2, 65534, 65534, 0, 0, 0, 0))
            with mock.patch.object(cimp_a100.os, "geteuid", return_value=0),                  mock.patch.object(cimp_a100.os, "lstat", return_value=fake_p):
                with self.assertRaises(ValueError):
                    with cimp_a100._cardlock_flock():
                        pass
        finally:
            B._TEST_LOCK_PATH_OVERRIDE = orig_ov

        # N20 & N21 on tools/ten_gb/inforom.py:379-380 in DERIVED (enable_ecc=None) mode!
        hw_if = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        fake_ifr = TestTenGbLockingAndBridgeGuards._build_minimal_ifr(0x2082, 0x1557)
        fake_nv = self.root / "fake_nv_n20"; fake_nv.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 57); fake_nv.chmod(0o755)
        sysfs_20f1 = self.root / "sysfs_n20"
        self._make_fake_sysfs(sysfs_20f1, bdf, dev=0x20F1, sub=0x145F, cmd=0x0002)
        RealP = Path
        def _fp_n20(*a):
            return RealP(sysfs_20f1, *a[1:]) if a and str(a[0]) == "/sys/bus/pci/devices" else RealP(*a)
        def _nv_n20(cmd, **kw):
            if "--list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "<0> GA100 (10DE,20F1,10DE,145F) S:00,B:EE,D:1F,F:07\n", "")
            if "--save" in cmd:
                Path(cmd[cmd.index("--save") + 1]).write_bytes(fake_ifr)
                return subprocess.CompletedProcess(cmd, 0, "saved", "")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        # N20: rows 6/7 b28=(1,0) with OPT_ECC_EN=1 -> derived enable_ecc MUST be False (AND, not OR!)
        hw_if.rows[6] |= (1 << 28)
        hw_if.rows[7] &= ~(1 << 28)
        hw_if.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        with mock.patch.object(IF, "FuseBank", hw_if.make_bank_cls()),              mock.patch.object(IF, "require_driverless", lambda *a, **k: None),              mock.patch.object(IF, "find_tool_binary", return_value=str(fake_nv)),              mock.patch.object(IF, "Path", side_effect=_fp_n20),              mock.patch.object(AV.subprocess, "run", side_effect=_nv_n20),              mock.patch.object(IF.subprocess, "run", side_effect=_nv_n20):
            r_n20 = IF.provision_inforom(bdf, self.root / "if_n20", nvflash=str(fake_nv), enable_ecc=None, dry_run=True)
            self.assertFalse(r_n20["enable_ecc"], "N20: b28=(1,0) must NEVER derive enable_ecc=True!")
            # N21: rows 6/7 b28=(1,1) with OPT_ECC_EN=0 -> derived enable_ecc MUST be False!
            hw_if.rows[7] |= (1 << 28)
            hw_if.regs[C.OPT_REGS["opt_ecc_en"]] = 0
            r_n21 = IF.provision_inforom(bdf, self.root / "if_n21", nvflash=str(fake_nv), enable_ecc=None, dry_run=True)
            self.assertFalse(r_n21["enable_ecc"], "N21: OPT_ECC_EN=0 must NEVER derive enable_ecc=True!")

        # D03, D05, D07, D09, D11 + 0x2082 patch-inforom guards!
        hw_g = FakeHardwareController(devida=0x20F1, devidb=0x20F1, fbp_def=0x600)
        hw_g.rows[6] |= (1 << 28)
        hw_g.rows[7] |= (1 << 28)
        hw_g.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        ecid_g, _, _ = B.read_ecid(hw_g.make_bank_cls()(bdf, allow_writes=False))
        with mock.patch.object(B, "FuseBank", hw_g.make_bank_cls()):
            # D07: 0x20F1 GFW=0x0FF with enable_ecc=True refused!
            hw_g.regs[C.REG_GFW_BOOT] = 0x000000FF
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            # D09: 0x20F1 GFW=0x04C with enable_ecc=False and allow_preboot_img=False refused!
            hw_g.regs[C.REG_GFW_BOOT] = 0x0000004C
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, allow_preboot_img=False, device_id=0x20F1, subsys_device=0x145F)
            hw_g.regs[C.REG_GFW_BOOT] = 0x000003FF
            # D11: 0x20F1 hold with enable_ecc=False refused!
            ST.set_global_partial_hold(ecid_g, {"kind": "ff"})
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, device_id=0x20F1, subsys_device=0x145F)
            # 0x2082 hold with enable_ecc=False ALSO refused!
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, device_id=0x2082, subsys_device=0x1557)
            ST.clear_global_partial_hold(ecid_g)
            # 0x2082 with EN_SW=1 or IFF_RECORD=0x01FF01C0 refused even without --enable-ecc!
            hw_g.regs[C.REG_EN_SW_OVERRIDE] = 1
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, device_id=0x2082, subsys_device=0x1557)
            hw_g.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw_g.regs[C.REG_IFF_RECORD] = 0x01FF01C0
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, device_id=0x2082, subsys_device=0x1557)
            hw_g.regs[C.REG_IFF_RECORD] = 0x01FB01E8
            # D03: unmatched global journal begin refused on 0x20F1 AND 0x2082!
            jp_unm = ST.global_journal_path(ecid_g)
            jp_unm.parent.mkdir(parents=True, exist_ok=True)
            jp_unm.write_text(json.dumps({"event": "ff_program_begin", "ecid": ecid_g, "row": 300}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            with self.assertRaises(ValueError):
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=False, device_id=0x2082, subsys_device=0x1557)
            jp_unm.unlink()
            # D05: missing ten_gb.state fails CLOSED on 0x20F1!
            import builtins
            real_imp = builtins.__import__
            def _block_state(name, *a, **k):
                if name == "ten_gb.state":
                    raise ImportError("no ten_gb.state")
                return real_imp(name, *a, **k)
            with mock.patch.object(builtins, "__import__", side_effect=_block_state):
                with self.assertRaises(ValueError):
                    cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)

        # E04: bridge repair refuses LnkCap Gen0 / Gen6 / Gen7 BEFORE writing bridge config!
        br = "0000:00:01.0"
        br_sys = self.root / "sysfs_e04"
        (br_sys / br).mkdir(parents=True)
        for bad_gen in (0, 6, 7):
            cfg_b = bytearray(256)
            cfg_b[0x06] = 0x10; cfg_b[0x0E] = 1; cfg_b[0x34] = 0x40; cfg_b[0x40] = 0x10
            cfg_b[0x40 + 0x0C] = bad_gen
            cfg_b[0x40 + 0x30] = 0x04
            (br_sys / br / "config").write_bytes(bytes(cfg_b))
            before_bytes = (br_sys / br / "config").read_bytes()
            with mock.patch.object(AV, "Path", side_effect=lambda *a: RealP(br_sys, *a[1:]) if a and str(a[0]) == "/sys/bus/pci/devices" else RealP(*a)),                  mock.patch.object(AV.os, "geteuid", return_value=0),                  mock.patch.object(AV, "inspect_pci_bridge_readiness", return_value={
                     "bridge_bdf": br, "ok": False, "issues": ["clamp"], "warnings": [],
                     "repair_writes": [{"name": "LnkCtl2", "offset": 0x70, "width": "w", "value": 0x0001, "orig_value": 0x0004}],
                 }):
                with self.assertRaises(ValueError):
                    AV.repair_pci_bridge_for_flash(bdf, execute=True)
            self.assertEqual((br_sys / br / "config").read_bytes(), before_bytes)

        # F01: probe48g refuses 0x20F5 with ZERO EN_SW_OVERRIDE writes and ZERO taint!
        s_f5 = self.root / "sysfs_f01"
        self._make_fake_sysfs(s_f5, bdf, dev=0x20F5, sub=0x1585, cmd=0x0002)
        hw_f5 = FakeHardwareController(devida=0x20F5, devidb=0x20F5, fbp_def=0x600)
        with mock.patch.object(P48, "sysfs_pci_device_dir", lambda b, **_kw: s_f5 / B.normalize_bdf(b)):
            with self.assertRaises(B.HardwareError):
                P48.run_volatile_48g_probe(bdf, ST.FleetWorkspace.open(self.root / "ws_f01"), execute=True, bank_cls=hw_f5.make_bank_cls())
        self.assertIsNone(ST.active_volatile_probe_taint())
        self.assertEqual(hw_f5.regs[C.REG_EN_SW_OVERRIDE], 0)

    @unittest.skipIf(os.geteuid() != 0, "requires root (uid 0) for root-owned lock/PCI bridge guard checks")
    def test_h4_h5_recovery_clean_k1_to_k5_all8gpc_and_burn_triage5_survivors(self) -> None:
        """H4 (recov5c), H5 (recov5e), clean k=1..5 Pass-2 resume, Z41/Z46 all-8-GPC independent checks,
        --disable-only saved exclusion + SM verify, and burn triage5 verifies (N07, X53, X33, P-N09, Q-X36,
        Q-X56, Z02/Z03, Z08, Z09..Z12, Z15/Z16, Z22, Z30, Z49, Z52, Z54, CLI bad flags)."""
        bdf = "0000:ee:1f.7"
        ws = ST.FleetWorkspace.open(self.root / "ws_r4b")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls = hw.make_bank_cls()

        # 1. Z41 + Z46: all-8-GPCs-disabled (0xFF) refused by plan_from_intake AND independently by BOTH verifiers!
        snap0 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        ecid = snap0["ecid"]
        with self.assertRaises(RuntimeError):
            FP.plan_from_intake(snap0, FP.FFPlanOptions(disable_only=True, exclude_gpcs=(0, 1, 2, 3, 4, 5, 6, 7)))
        # Directly feed a forged 0xFF GPC_DISABLE record to BOTH verify_ff_plan_simulation and verify_ff_plan_independent!
        rows0 = {i: int(v, 16) for i, v in enumerate(snap0["rows_512"])}
        forged_0xff = FP.build_ff_plan(rows0, {"gpc_disable": 0xFF})
        self.assertTrue(any("0xFF" in i for i in FP.verify_ff_plan_simulation(rows0, forged_0xff, {"gpc_disable": 0xFF})))
        self.assertTrue(any("0xFF" in i for i in FP.verify_ff_plan_independent(rows0, forged_0xff, {"gpc_disable": 0xFF}, sku_id=0x2082)))

        # 2. Mixed-direction refusal text includes --exclude-gpc, AND --disable-only persists exclusion for step 2!
        with self.assertRaises(ValueError) as ctx_mix:
            FP.plan_from_intake(snap0, FP.FFPlanOptions(exclude_gpcs=(3,)))
        self.assertIn("--exclude-gpc 3", str(ctx_mix.exception))
        ws_d = ST.FleetWorkspace.open(self.root / "ws_dis")
        p_dis = BU.create_combined_plan(snap0, ws_d, ff_opts=FP.FFPlanOptions(disable_only=True, exclude_gpcs=(3,)), column_targets=())
        self.assertNotIn(3, ws_d.load_card(ecid).get("manual_exclude_gpcs", []), "excl6: never save exclusions at plan time!")
        # verify_cold_boot on --disable-only checks SM/GPC count (unlatched old GPC -> sm_ok False!)
        cv_dis_bad = BU.verify_cold_boot(bdf, Path(p_dis["plan_path"]), ws_d, bank_cls=bcls)
        self.assertFalse(cv_dis_bad["sm_ok"])

        # 3. Complete a real Pass 1 -> cold verify (on new boot) so we can test H4 + ALL Pass-2 triage5 kills!
        p1 = BU.create_combined_plan(snap0, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        p1_path = Path(p1["plan_path"])
        res_p1 = BU.execute_combined_burn(bdf, p1_path, ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(res_p1["status"], "burn_complete_needs_cold_boot")

        # Simulate cold boot onto flashed A100 0x20F1/0x145F
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_WR_SECURE] = 1
        hw.regs[C.REG_SBFE] = 1
        hw.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw.regs[C.REG_DSOV] = 1
        hw.regs[C.REG_LNKCAP2] = 0x1E
        hw.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        # Latch unlocked GPC/TPCs matching plan summary
        hw.regs[C.OPT_REGS["gpc_disable"]] = int(p1["ff"]["targets"].get("gpc_disable", "0x0"), 16)
        for g in range(8):
            if f"tpc_gpc{g}_disable" in p1["ff"]["targets"]:
                hw.regs[C.OPT_REGS[f"tpc_gpc{g}_disable"]] = int(p1["ff"]["targets"][f"tpc_gpc{g}_disable"], 16)

        sysfs_p2 = self.root / "sysfs_p2"
        self._make_fake_sysfs(sysfs_p2, bdf, dev=0x20F1, sub=0x145F, cmd=0x0002)
        next_hb = dict(ST.host_binding(), boot_id="boot-p2-r4")
        with mock.patch.object(ST, "host_binding", return_value=next_hb),              mock.patch.object(BU, "host_binding", return_value=next_hb),              mock.patch.object(BU, "sysfs_pci_device_dir", lambda b, **_kw: sysfs_p2 / B.normalize_bdf(b)):
            cv1 = BU.verify_cold_boot(bdf, p1_path, ws, bank_cls=bcls)
            self.assertTrue(cv1["passed"], cv1)
            p1_rec_path = Path(cv1["pass1_receipt_path"])

            # 4. Q-X56: workspace-only gate (no host-global gate) cannot mint a Pass-1 receipt!
            p1_rec_saved = p1_rec_path.read_text(encoding="utf-8")
            p1_rec_path.unlink()
            c_rec_x56 = ws.load_card(ecid)
            c_rec_x56["pending_cold_verify"] = {
                "kind": "burn", "boot_id": "boot-prev-x56", "details": {
                    "ff_burned": len(p1["ff"]["records"]),
                    "plan_sha256": p1["plan_sha256"],
                    "journal_path": res_p1["journal_path"],
                    "journal_sha256": ST.sha256_bytes(Path(res_p1["journal_path"]).read_bytes()),
                },
            }
            ws.save_card(ecid, c_rec_x56)
            cv_x56 = BU.verify_cold_boot(bdf, p1_path, ws, bank_cls=bcls)
            self.assertNotIn("pass1_receipt_path", cv_x56, "Q-X56: workspace-only gate must NEVER mint Pass-1 receipt!")
            self.assertFalse(p1_rec_path.exists())
            p1_rec_path.write_text(p1_rec_saved, encoding="utf-8")

            # Also verify Z08 inside verify_cold_boot: sm_speed_imla4=1 -> sm_speed_full=False!
            hw.regs[C.OPT_REGS["sm_speed_imla4"]] = 1
            cv_imla4 = BU.verify_cold_boot(bdf, p1_path, ws, bank_cls=bcls)
            self.assertFalse(cv_imla4["sm_speed_full"])
            hw.regs[C.OPT_REGS["sm_speed_imla4"]] = 0

            # Z09/Z10/Z11/Z12: journal attestation checks (wrong ECID, missing ECID, missing burn_complete, wrong plan_sha)!
            for j_tag, j_lines in (
                ("Z09_other_ecid", [json.dumps({"event": "ff_program", "ecid": "OTHER-CARD-99", "row": 300}), json.dumps({"event": "burn_complete", "ecid": ecid, "plan_sha256": p1["plan_sha256"], "ff_burned": 9})]),
                ("Z10_no_ecid", [json.dumps({"event": "burn_complete", "plan_sha256": p1["plan_sha256"], "ff_burned": 9})]),
                ("Z11_no_burn_complete", [json.dumps({"event": "burn_start", "ecid": ecid, "plan_sha256": p1["plan_sha256"]})]),
                ("Z12_bad_plan_sha", [json.dumps({"event": "burn_complete", "ecid": ecid, "plan_sha256": "f" * 64, "ff_burned": 9})]),
            ):
                j_raw = ("\n".join(j_lines) + "\n").encode("utf-8")
                j_tmp = self.root / f"{j_tag}.jsonl"
                j_tmp.write_bytes(j_raw)
                with self.assertRaises(B.HardwareError, msg=f"Journal attack {j_tag} must be refused"):
                    BU._verify_pass1_journal_attestation(j_tmp, ST.sha256_bytes(j_raw), ecid, p1["plan_sha256"])
            # 5. Test ALL Pass-2 triage5 verifies (N07, X53, X33, P-N09, Q-X36, Z02/Z03, Z08, Z09..Z12, Z15/Z16, Z22, Z54)!
            hw.regs[C.REG_DSOV] = 0
            snap2 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
            p2 = BU.create_combined_plan(
                snap2, ws,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                column_targets=C.DEFAULT_COLUMN_TARGETS,
            )
            p2_path = Path(p2["plan_path"])
            orig_p1_rec = p1_rec_path.read_text(encoding="utf-8")

            # N07: live PCI 0x2082 refused!
            (sysfs_p2 / bdf / "device").write_text("0x2082\n")
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=False, bank_cls=bcls)
            (sysfs_p2 / bdf / "device").write_text("0x20f1\n")

            # Z15/Z16: missing sysfs device file with is_live_hardware=True refused!
            (sysfs_p2 / bdf / "device").unlink()
            with self.assertRaises(B.HardwareError):
                BU._validate_burn_policy(
                    ecid=ecid, sku_id=0x20F1, ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                    col_targets=C.DEFAULT_COLUMN_TARGETS, live_gfw=0x3FF, live_subsys=0x145F,
                    live_pci_device=None, require_pass1_receipt=True, is_live_hardware=True,
                )
            (sysfs_p2 / bdf / "device").write_text("0x20f1\n")

            # X53: GFW_BOOT=0x000007FF and 0xFFFFFFFF refused!
            for bad_gfw in (0x000007FF, 0xFFFFFFFF):
                hw.regs[C.REG_GFW_BOOT] = bad_gfw
                with self.assertRaises(B.HardwareError):
                    BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=False, bank_cls=bcls)
            hw.regs[C.REG_GFW_BOOT] = 0x000003FF

            # Z08: live sm_speed_imla4=1 refused!
            hw.regs[C.OPT_REGS["sm_speed_imla4"]] = 1
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=False, bank_cls=bcls)
            hw.regs[C.OPT_REGS["sm_speed_imla4"]] = 0

            # Z54: upper 16 bits of expected Pass-1 FF row tampered -> refused!
            r_first_p1 = int(p1["ff"]["records"][0]["row"])
            orig_r_val = hw.rows[r_first_p1]
            hw.rows[r_first_p1] = orig_r_val ^ 0x00010000
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=False, bank_cls=bcls)
            hw.rows[r_first_p1] = orig_r_val

            # Tampered Pass-1 receipt attacks: P-N09 (prior_boot), X33 (ff_burned=0, devidb=0x2082),
            # Q-X36 (journal sha), Z02/Z03 (empty/missing/bad-row expected_ff_records)
            for mut_d in (
                {"pass1_burn_boot_id": "prior_boot"},
                {"ff_burned": 0},
                {"devidb": "0x2082"},
                {"journal_sha256": "0" * 64},
                {"expected_ff_records": []},
                {"expected_ff_records": [{"row": 999, "record": "0x00000001"}]},
            ):
                d_m = json.loads(orig_p1_rec)
                d_m.update(mut_d)
                p1_rec_path.write_text(json.dumps(d_m), encoding="utf-8")
                with self.assertRaises(B.HardwareError, msg=f"Must refuse receipt tampering {mut_d}"):
                    BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=False, bank_cls=bcls)
            p1_rec_path.write_text(orig_p1_rec, encoding="utf-8")

            # Z22: plan iff_lo > live_iff_lo refused!
            p2_bad_iff = json.loads(p2_path.read_text(encoding="utf-8"))
            p2_bad_iff["ff"]["iff_lo"] = 0x200
            p2_iff_p = self.root / "p2_bad_iff.json"
            p2_iff_p.write_text(json.dumps(p2_bad_iff), encoding="utf-8")
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, p2_iff_p, ws, yes_burn=False, bank_cls=bcls)

            # 6. H4 (recov5c): Pass 2 garbles row 6 (bit 27 without bit 28), clear-hold,
            #    verify-cold of OLD Pass-1 plan MUST NOT erase recovery record!
            snap_r6_orig = hw.rows[6]
            orig_burn_col = B.FuseBank.burn_column_delta
            def _garble_r6(self_b, row, exp_cur, delta):
                if row == 6 and delta == (1 << 28):
                    hw.rows[6] = exp_cur | (1 << 27)  # wrong bit!
                    raise B.PartialBurnError("simulated garbled row 6")
                return orig_burn_col(self_b, row, exp_cur, delta)
            with mock.patch.object(B.FuseBank, "burn_column_delta", _garble_r6),                  mock.patch.object(BU.time, "sleep", lambda _s: None):
                with self.assertRaises(B.PartialBurnError):
                    BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=True, bank_cls=bcls)
            hw.regs[C.REG_EN_SW_OVERRIDE] = 0
            ws.clear_partial_hold(ecid, reason="h4_check")
            self.assertIsNotNone(ST.get_global_pre_burn_recovery(ecid))
            # Verify-cold with OLD Pass-1 plan MUST NOT clear Pass-2's recovery record!
            hw.regs[C.REG_DSOV] = 1
            BU.verify_cold_boot(bdf, p1_path, ws, bank_cls=bcls)
            self.assertIsNotNone(ST.get_global_pre_burn_recovery(ecid), "H4: old Pass-1 verify must NOT clear Pass-2 recovery!")
            hw.regs[C.REG_DSOV] = 0
            snap_garb_p2 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
            with self.assertRaises(RuntimeError):
                BU.create_combined_plan(
                    snap_garb_p2, ws,
                    ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                    column_targets=C.DEFAULT_COLUMN_TARGETS,
                )
            # H5 (recov5e): hand-built plan bypassing create_combined_plan STILL REFUSED inside execute_combined_burn!
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=True, bank_cls=bcls)

            # 7. Clean Pass-2 interruption at k=5 (ecc+remap done, fp64 PRI row 6 written, RED row 7 not yet):
            #    re-plan SUCCEEDS WITHOUT --acknowledge-partial-recovery, finishes row 7, and matching verify-cold clears recovery!
            ST.clear_global_pre_burn_recovery(ecid)
            rec_w = ws.load_card(ecid)
            for rk in ("pre_burn_clean_rows_512", "interrupted_burn_plan_records", "interrupted_burn_col_ops", "interrupted_burn_plan_sha256", "interrupted_burn_attempts"):
                rec_w.pop(rk, None)
            ws.save_card(ecid, rec_w)
            hw.rows[6] = snap_r6_orig
            col_calls = {"n": 0}
            def _stop_at_k5(self_b, row, exp_cur, delta):
                col_calls["n"] += 1
                if col_calls["n"] == 6:
                    raise KeyboardInterrupt("clean stop at k=5 between fp64 PRI and RED")
                return orig_burn_col(self_b, row, exp_cur, delta)
            with mock.patch.object(B.FuseBank, "burn_column_delta", _stop_at_k5),                  mock.patch.object(BU.time, "sleep", lambda _s: None):
                with self.assertRaises(KeyboardInterrupt):
                    BU.execute_combined_burn(bdf, p2_path, ws, yes_burn=True, bank_cls=bcls)
            hw.regs[C.REG_EN_SW_OVERRIDE] = 0
            ws.clear_partial_hold(ecid, reason="k5_clean_resume")
            snap_k5 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
            p2_resume = BU.create_combined_plan(
                snap_k5, ws,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                column_targets=C.DEFAULT_COLUMN_TARGETS,
            )
            self.assertEqual(p2_resume["column"]["pending_count"], 1, "k=5 clean resume must need only fp64 RED row 7!")
            res_k5 = BU.execute_combined_burn(bdf, Path(p2_resume["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
            self.assertEqual(res_k5["status"], "burn_complete_needs_cold_boot")
            # Matching cold-verify clears BOTH host-global AND workspace recovery!
            hw.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw.regs[C.REG_DSOV] = 1
            hw.regs[C.OPT_REGS["opt_ecc_en"]] = 1
            hw.regs[C.OPT_REGS["opt_row_remapper_en"]] = 1
            hw.regs[C.OPT_REGS["sm_speed_dp"]] = 0
            next_hb2 = dict(ST.host_binding(), boot_id="boot-p2-after-k5")
            with mock.patch.object(ST, "host_binding", return_value=next_hb2),                  mock.patch.object(BU, "host_binding", return_value=next_hb2):
                cv_k5 = BU.verify_cold_boot(bdf, Path(p2_resume["plan_path"]), ws, bank_cls=bcls)
                self.assertTrue(cv_k5["passed"], cv_k5)
            self.assertIsNone(ST.get_global_pre_burn_recovery(ecid))
            self.assertNotIn("pre_burn_clean_rows_512", ws.load_card(ecid))

        # 8. Z49 (foreign state root), Z30 (corrupt recovery file), Z52 (5 distinct journals in tight loop), CLI bad args!
        fake_root_st = os.stat_result((stat.S_IFDIR | 0o700, 0, 0, 2, 65534, 65534, 0, 0, 0, 0))
        with mock.patch.object(ST.os, "fstat", return_value=fake_root_st):
            with self.assertRaises(PermissionError):
                ST.verify_global_state_subdirs()
        rec_p = ST.global_recovery_path(ecid)
        rec_p.parent.mkdir(parents=True, exist_ok=True)
        rec_p.write_text("{corrupt", encoding="utf-8")
        self.assertIn("corrupt_recovery_file", ST.get_global_pre_burn_recovery(ecid))
        rec_p.unlink()
        j_names = set()
        fixed_now = ST.dt.datetime(2026, 12, 16, 12, 0, 0, 123456, tzinfo=ST.dt.timezone.utc)
        class _FixedDT(ST.dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now
        with mock.patch.object(ST.dt, "datetime", _FixedDT):
            for _ in range(5):
                with ws.new_journal("burn", ecid) as jn:
                    j_names.add(jn.path.name)
        self.assertEqual(len(j_names), 5)
        for bad_argv in (
            ["--state-dir", str(ws.root), "plan", "--ecid", ecid, "--exclude-tpc", "x:1"],
            ["--state-dir", str(ws.root), "plan", "--ecid", ecid, "--exclude-gpc", "x"],
            ["--state-dir", str(ws.root), "plan", "--ecid", ecid, "--fbp-mask", "zz"],
            ["--state-dir", str(ws.root), "plan", "--ecid", ecid, "--keep-off-nvdec", "zz"],
        ):
            self.assertEqual(cimp_10g.main(bad_argv), 1)
        bad_json_p = self.root / "bad_plan.json"
        bad_json_p.write_text("{corrupt", encoding="utf-8")
        self.assertEqual(cimp_10g.main(["--state-dir", str(ws.root), "burn", "--bdf", bdf, "--plan", str(bad_json_p)]), 1)



class TestTenGbRecoveryDebugctrlAndA100Hardening(unittest.TestCase):
    """Covers end-to-end acknowledged garbled-row burn, forged-ack refusal, FP64 checks, exclusion guards,
    K02 (DEBUGCTRL=0x820060), SystemExit fallback, and burn & RIR/A100 safety guards
    (Z16, Z30, V02, V07, V16, V17, V20, V22, V23, V40, C03, D11, S04, S06, S07, G02, W02)."""

    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        _p_sysfs = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        _p_sysfs.start()
        self.addCleanup(_p_sysfs.stop)
        self._orig_state_ov = ST._TEST_GLOBAL_STATE_OVERRIDE
        self._orig_lock_ov = B._TEST_LOCK_PATH_OVERRIDE
        ST._TEST_GLOBAL_STATE_OVERRIDE = self.root / "global_state"
        B._TEST_LOCK_PATH_OVERRIDE = self.root / "lock" / "vfi-burn.lock"
        self._p_env = mock.patch.dict(
            os.environ,
            {
                "CIMP_CONFIG_DIR": str(self.root / "cimp_cfg"),
                "CIMP_10G_WORKSPACE": str(self.root / "cimp_cfg" / "ten-gb"),
            },
        )
        self._p_env.start()

    def tearDown(self) -> None:
        self._p_env.stop()
        ST._TEST_GLOBAL_STATE_OVERRIDE = self._orig_state_ov
        B._TEST_LOCK_PATH_OVERRIDE = self._orig_lock_ov
        self.td.cleanup()

    def _make_fake_sysfs(self, base: Path, bdf: str, *, dev: int = 0x20B5, sub: int = 0x1585, cmd: int = 0x0002, driver: str = "") -> Path:
        dd = base / bdf
        dd.mkdir(parents=True, exist_ok=True)
        (dd / "vendor").write_text("0x10de\n")
        (dd / "device").write_text(f"0x{dev:04x}\n")
        (dd / "subsystem_vendor").write_text("0x10de\n")
        (dd / "subsystem_device").write_text(f"0x{sub:04x}\n")
        (dd / "class").write_text("0x030200\n")
        (dd / "enable").write_text("1\n")
        (dd / "power").mkdir(exist_ok=True)
        (dd / "power" / "control").write_text("on\n")
        if driver:
            drv_tgt = base / "_drv" / driver
            drv_tgt.mkdir(parents=True, exist_ok=True)
            (dd / "driver").symlink_to(drv_tgt)
        cfg = bytearray(256)
        struct.pack_into("<HHH", cfg, 0, 0x10DE, dev, cmd)
        (dd / "config").write_bytes(bytes(cfg))
        (dd / "resource0").write_bytes(b"\x00" * 64)
        return dd

    def test_high1_ackcrash6_forge_z30_v40_garbled_devida_and_iff_window(self) -> None:
        """End-to-end burn of acknowledged garbled-row plan, forged-ack refusal, and post-burn guards,
        journal BEFORE arming (no TypeError, no laundering), forged JSON ack refused, corrupt recovery refused,
        V40 tampered iff_lo refused, IFF-window stray write caught, garbled DEVIDA hits recovery first."""
        bdf = "0000:ee:1f.7"
        ws = ST.FleetWorkspace.open(self.root / "ws_ack6")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls = hw.make_bank_cls()

        snap0 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        ecid = snap0["ecid"]
        p1 = BU.create_combined_plan(snap0, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        p1_path = Path(p1["plan_path"])

        # Garble the 3rd FF record (low 16 bits only -> partial/garbled row!)
        orig_burn_ff = B.FuseBank.burn_ff_row
        ff_n = {"n": 0}
        garb_row = {"r": None}
        def _garble_ff3(self_b, row, word, **kw):
            ff_n["n"] += 1
            if ff_n["n"] == 3:
                garb_row["r"] = row
                hw.rows[row] = (word ^ 0x00010000) & 0xFFFFFFFF  # genuinely garbled upper-half!
                raise B.PartialBurnError("simulated garbled FF write 3")
            return orig_burn_ff(self_b, row, word, **kw)

        with mock.patch.object(B.FuseBank, "burn_ff_row", _garble_ff3),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            with self.assertRaises(B.PartialBurnError):
                BU.execute_combined_burn(bdf, p1_path, ws, yes_burn=True, bank_cls=bcls)
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        ws.clear_partial_hold(ecid, reason="review_garbled")

        snap_g = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        # Unacked re-plan MUST be refused!
        with self.assertRaises(RuntimeError):
            BU.create_combined_plan(snap_g, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))

        # FORGE (V16/V17): hand-written plan JSON carrying forged recovery_ack MUST be refused with 0 OTP writes!
        ff_raw = FP.plan_from_intake(snap_g, FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        col_raw = CP.plan_column_fuses({r: hw.rows[r] for r in range(512)}, ())
        forged_plan = {
            "schema": "cimp-10g-combined-plan-v3", "utc": ST.utc_now(), "ecid": ecid,
            "ecid_hex24": snap_g["ecid_hex24"], "bdf": bdf, "sku_id": 0x2082,
            "pass_kind": "pass1_a100_40g_ff", "intake_sha256": "", "ff": ff_raw, "column": col_raw,
            "recovery_ack": {"ecid": ecid, "reason": "forged hand edit"},
        }
        fp_forge = self.root / "forged_ack.json"
        ST.atomic_write_json(fp_forge, forged_plan)
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, fp_forge, ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(hw.regs[C.REG_EN_SW_OVERRIDE], 0)

        # V40: hand-built plan with shrunken iff_lo=0x0DE STILL refused because burn uses live IFF_RECORD!
        forged_v40 = json.loads(fp_forge.read_text(encoding="utf-8"))
        forged_v40["ff"]["iff_lo"] = 0x0DE
        forged_v40.pop("recovery_ack", None)
        fp_v40 = self.root / "forged_v40.json"
        ST.atomic_write_json(fp_v40, forged_v40)
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, fp_v40, ws, yes_burn=True, bank_cls=bcls)

        # Garbled DEVIDA (LOW): unsupported SKU in intake still triggers recovery check FIRST!
        snap_bad_sku = dict(snap_g, sku_id=0x1234)
        with self.assertRaises(RuntimeError) as ctx_d:
            BU.create_combined_plan(snap_bad_sku, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        self.assertIn("garbled", str(ctx_d.exception).lower())

        # Z30: corrupt host-global recovery file refused in BOTH plan AND burn from ANOTHER clean workspace!
        ws_other = ST.FleetWorkspace.open(self.root / "ws_z30_other")
        rec_p = ST.global_recovery_path(ecid)
        saved_rec_bytes = rec_p.read_bytes()
        rec_p.write_text("{corrupt", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            BU.create_combined_plan(snap_g, ws_other, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, fp_forge, ws_other, yes_burn=True, bank_cls=bcls)
        rec_p.write_bytes(saved_rec_bytes)

        # Create genuinely acknowledged plan -> verify global ack token and plan journal -> execute burn
        p_ack = BU.create_combined_plan(
            snap_g, ws,
            ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True),
            acknowledge_partial_recovery=True,
            recovery_reason="owner inspected garbled row and approved continuation",
        )
        self.assertIsNotNone(ST.get_global_recovery_ack(ecid))
        plan_j_evs = [
            json.loads(ln)
            for jf in sorted((ws.root / "journals").glob("*.jsonl"))
            for ln in jf.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertTrue(
            any(e.get("event") == "recovery_acknowledged_plan" and e.get("ecid") == ecid for e in plan_j_evs),
            f"Missing recovery_acknowledged_plan journal event: {[e.get("event") for e in plan_j_evs]}",
        )
        # Editing plan JSON after ack changes plan_sha256 -> MUST be refused!
        tampered_ack = json.loads(Path(p_ack["plan_path"]).read_text(encoding="utf-8"))
        tampered_ack["note"] = "edited_after_ack"
        fp_tamp = self.root / "tampered_ack.json"
        ST.atomic_write_json(fp_tamp, tampered_ack)
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, fp_tamp, ws, yes_burn=True, bank_cls=bcls)

        # Simulate a pre-row-1 failure AFTER arming/bip -> clear_partial_hold MUST NOT launder garbled rows!
        with mock.patch.object(BU, "arm_dsov_open_card", side_effect=RuntimeError("simulated arming fail")):
            with self.assertRaises(RuntimeError):
                BU.execute_combined_burn(bdf, Path(p_ack["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        # Even if someone forced a second attempt with garbled pre_burn_rows_512, inductive chain STILL refuses!
        ST.set_global_pre_burn_recovery(
            ecid,
            pre_burn_rows_512=[f"0x{hw.rows[r]:08X}" for r in range(512)],
            planned_ff_records=p_ack["ff"]["records"],
            planned_col_ops=[],
            plan_sha256=p_ack["plan_sha256"],
            reason="simulated_crash_launder_attempt",
        )
        with self.assertRaises(RuntimeError):
            BU.create_combined_plan(snap_g, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))

        # N06/N33: flipping a NEW unacknowledged stray bit in IFF row 500 MUST refuse the acked plan (0 OTP writes)!
        orig_r500 = hw.rows[500]
        hw.rows[500] = orig_r500 ^ 0x1
        rows_snap_n06 = dict(hw.rows)
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, Path(p_ack["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(hw.rows, rows_snap_n06, "N06/N33: must write 0 OTP rows when mismatches_sha256 changed!")
        hw.rows[500] = orig_r500

        # Ack token file mode check: 0666 ack token MUST be refused!
        ack_tok_p = ST.global_recovery_ack_path(ecid)
        ack_tok_p.chmod(0o666)
        with self.assertRaises(B.HardwareError):
            BU.execute_combined_burn(bdf, Path(p_ack["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        ack_tok_p.chmod(0o600)

        # N10: strictly assert recovery_acknowledged is journaled BEFORE arm_dsov_open_card() runs!
        order_trace: list[str] = []
        _orig_jlog = ST.ActionJournal.log
        _orig_arm = BU.arm_dsov_open_card
        def _trace_jlog(self_j, event, **kw):
            order_trace.append(f"j:{event}")
            return _orig_jlog(self_j, event, **kw)
        def _trace_arm(bank_arg):
            order_trace.append("arm_dsov_open_card")
            return _orig_arm(bank_arg)
        with mock.patch.object(ST.ActionJournal, "log", _trace_jlog),              mock.patch.object(BU, "arm_dsov_open_card", _trace_arm):
            res_ack = BU.execute_combined_burn(bdf, Path(p_ack["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(res_ack["status"], "burn_complete_needs_cold_boot")
        self.assertIn("j:recovery_acknowledged", order_trace)
        self.assertIn("arm_dsov_open_card", order_trace)
        self.assertLess(
            order_trace.index("j:recovery_acknowledged"),
            order_trace.index("arm_dsov_open_card"),
            f"N10: recovery_acknowledged MUST precede arm_dsov_open_card: {order_trace}",
        )
        j_text = Path(res_ack["journal_path"]).read_text(encoding="utf-8")
        j_events = [json.loads(ln)["event"] for ln in j_text.splitlines() if ln.strip()]
        self.assertIn("recovery_acknowledged", j_events)
        self.assertLess(j_events.index("recovery_acknowledged"), j_events.index("burn_start"))
        self.assertTrue(bool(ws.load_card(ecid).get("recovery_acknowledgments")))

        # Cold-verify the acknowledged burn clears BOTH recovery AND recovery_ack!
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_DSOV] = 1
        hw.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw.regs[C.REG_LNKCAP2] = 0x1E
        hw.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw.regs[C.OPT_REGS["gpc_disable"]] = int(p_ack["ff"]["targets"].get("gpc_disable", "0x0"), 16)
        for g in range(8):
            if f"tpc_gpc{g}_disable" in p_ack["ff"]["targets"]:
                hw.regs[C.OPT_REGS[f"tpc_gpc{g}_disable"]] = int(p_ack["ff"]["targets"][f"tpc_gpc{g}_disable"], 16)
        hb2 = dict(ST.host_binding(), boot_id="boot-after-ack6")
        with mock.patch.object(ST, "host_binding", return_value=hb2),              mock.patch.object(BU, "host_binding", return_value=hb2):
            cv_ack = BU.verify_cold_boot(bdf, Path(p_ack["plan_path"]), ws, bank_cls=bcls)
            self.assertTrue(cv_ack["passed"], cv_ack)
        self.assertIsNone(ST.get_global_pre_burn_recovery(ecid))
        self.assertIsNone(ST.get_global_recovery_ack(ecid))

        # IFF-window stray write (row 490) caught by _match_clean_recovery_attempt!
        pre_512 = [f"0x{hw.rows[r]:08X}" for r in range(512)]
        live_iff_bad = dict(hw.rows)
        live_iff_bad[490] = live_iff_bad[490] ^ 0x1
        ok_iff, _, mm_iff = BU._match_clean_recovery_attempt(
            live_iff_bad, {"pre_burn_rows_512": pre_512, "planned_ff_records": [], "planned_col_ops": []}
        )
        self.assertFalse(ok_iff)
        self.assertTrue(any(m["kind"] == "iff_window" and m["row"] == 490 for m in mm_iff))

    @unittest.skipIf(os.geteuid() != 0, "requires root (uid 0) for root-owned lock/PCI bridge guard checks")
    def test_fp64k0_h4xa_h4xb_excl6_v02_v22_v23_and_z16(self) -> None:
        """Verifies FP64K0, H4X-a, H4X-b, excl6, V02, V22, V23, and Z16."""
        bdf = "0000:ee:1f.7"
        ws1 = ST.FleetWorkspace.open(self.root / "ws_r5_1")
        ws2 = ST.FleetWorkspace.open(self.root / "ws_r5_2")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls = hw.make_bank_cls()

        # 1. excl6 + V22 + V23: typo --disable-only --exclude-gpc 3 NOT burned does NOT poison future plans!
        snap0 = IN.intake_card_driverless(bdf, ws1, bank_cls=bcls)
        ecid = snap0["ecid"]
        _p_typo = BU.create_combined_plan(snap0, ws1, ff_opts=FP.FFPlanOptions(disable_only=True, exclude_gpcs=(3,)), column_targets=())
        self.assertEqual(ws1.load_card(ecid).get("manual_exclude_gpcs", []), [])
        p_real_dis = BU.create_combined_plan(snap0, ws1, ff_opts=FP.FFPlanOptions(disable_only=True, exclude_gpcs=(0,)), column_targets=())
        self.assertNotIn(3, p_real_dis["ff"]["options"]["exclude_gpcs"])
        self.assertIn(0, p_real_dis["ff"]["options"]["exclude_gpcs"])
        gpc_m0 = int(snap0["opt_regs"]["gpc_disable"], 16)
        act_g = next(g for g in range(8) if not ((gpc_m0 >> g) & 1))
        # V22: disable_only (include_shaders=False, disable_only=True, tpc_exclude_only=False) unlatched verify MUST fail sm_ok!
        p_v22 = BU.create_combined_plan(
            snap0, ws1,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, disable_only=True, exclude_gpcs=(act_g,)),
            column_targets=(),
        )
        cv_v22 = BU.verify_cold_boot(bdf, Path(p_v22["plan_path"]), ws1, bank_cls=bcls)
        self.assertFalse(cv_v22["sm_ok"], "V22: disable_only verify must fail sm_ok when GPC geometry is not latched!")
        self.assertFalse(cv_v22["passed"])
        # V23: tpc_exclude_only unlatched verify returns sm_ok=False!
        tpc_m0 = int(snap0["opt_regs"][f"tpc_gpc{act_g}_disable"], 16)
        act_t = next(t for t in range(8) if not ((tpc_m0 >> t) & 1))
        p_tpc_only = BU.create_combined_plan(snap0, ws1, ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, tpc_exclude_only=True, exclude_tpcs=((act_g, act_t),)), column_targets=())
        cv_v23 = BU.verify_cold_boot(bdf, Path(p_tpc_only["plan_path"]), ws1, bank_cls=bcls)
        self.assertFalse(cv_v23["sm_ok"])

        # 2. H4X-b (cross-workspace completion): ws1 interrupts Pass 1 -> ws2 finishes & verifies -> ws1 unstuck!
        p1 = BU.create_combined_plan(snap0, ws1, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        orig_burn_ff = B.FuseBank.burn_ff_row
        n_ff = {"k": 0}
        def _stop_ff3(self_b, row, word, **kw):
            n_ff["k"] += 1
            if n_ff["k"] == 3:
                raise KeyboardInterrupt("clean stop at k=2")
            return orig_burn_ff(self_b, row, word, **kw)
        with mock.patch.object(B.FuseBank, "burn_ff_row", _stop_ff3),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            with self.assertRaises(KeyboardInterrupt):
                BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws1, yes_burn=True, bank_cls=bcls)
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        ws1.clear_partial_hold(ecid, reason="cross_ws")
        self.assertIn("pre_burn_clean_rows_512", ws1.load_card(ecid))
        # ws2 finishes Pass 1 and cold-verifies
        snap_ws2 = IN.intake_card_driverless(bdf, ws2, bank_cls=bcls)
        p1_ws2 = BU.create_combined_plan(snap_ws2, ws2, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        res_ws2 = BU.execute_combined_burn(bdf, Path(p1_ws2["plan_path"]), ws2, yes_burn=True, bank_cls=bcls)
        self.assertEqual(res_ws2["status"], "burn_complete_needs_cold_boot")
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_DSOV] = 1
        hw.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw.regs[C.REG_LNKCAP2] = 0x1E
        hw.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw.regs[C.OPT_REGS["gpc_disable"]] = int(p1_ws2["ff"]["targets"].get("gpc_disable", "0x0"), 16)
        for g in range(8):
            if f"tpc_gpc{g}_disable" in p1_ws2["ff"]["targets"]:
                hw.regs[C.OPT_REGS[f"tpc_gpc{g}_disable"]] = int(p1_ws2["ff"]["targets"][f"tpc_gpc{g}_disable"], 16)
        sysfs_20f1 = self.root / "sysfs_20f1_r5"
        self._make_fake_sysfs(sysfs_20f1, bdf, dev=0x20F1, sub=0x145F, cmd=0x0002)
        hb_p2 = dict(ST.host_binding(), boot_id="boot-p2-r5")
        with mock.patch.object(ST, "host_binding", return_value=hb_p2),              mock.patch.object(BU, "host_binding", return_value=hb_p2),              mock.patch.object(BU, "sysfs_pci_device_dir", lambda b, **_kw: sysfs_20f1 / B.normalize_bdf(b)):
            cv_ws2 = BU.verify_cold_boot(bdf, Path(p1_ws2["plan_path"]), ws2, bank_cls=bcls)
            self.assertTrue(cv_ws2["passed"], cv_ws2)
            # Now ws1 (which previously held stale pre_burn_clean_rows_512) plans Pass 2 cleanly!
            hw.regs[C.REG_DSOV] = 0
            snap_p2_ws1 = IN.intake_card_driverless(bdf, ws1, bank_cls=bcls)
            p2 = BU.create_combined_plan(
                snap_p2_ws1, ws1,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                column_targets=C.DEFAULT_COLUMN_TARGETS,
            )
            self.assertNotIn("pre_burn_clean_rows_512", ws1.load_card(ecid))

            # 3. FP64K0 + H4X-a + V02: interrupt Pass 2 at k=5, then do a 0-write crash AND burn an unrelated TPC plan!
            orig_burn_col = B.FuseBank.burn_column_delta
            cc = {"n": 0}
            def _stop_k5(self_b, row, exp_cur, delta):
                cc["n"] += 1
                if cc["n"] == 6:
                    raise KeyboardInterrupt("stop k=5")
                return orig_burn_col(self_b, row, exp_cur, delta)
            with mock.patch.object(B.FuseBank, "burn_column_delta", _stop_k5),                  mock.patch.object(BU.time, "sleep", lambda _s: None):
                with self.assertRaises(KeyboardInterrupt):
                    BU.execute_combined_burn(bdf, Path(p2["plan_path"]), ws1, yes_burn=True, bank_cls=bcls)
            hw.regs[C.REG_EN_SW_OVERRIDE] = 0
            ws1.clear_partial_hold(ecid, reason="k5_stop")

            # FP64K0: retry crashes at k=0 (0 writes!) -> clear-hold -> fp64 resume MUST STILL WORK!
            snap_k5 = IN.intake_card_driverless(bdf, ws1, bank_cls=bcls)
            p2_r1 = BU.create_combined_plan(
                snap_k5, ws1,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                column_targets=C.DEFAULT_COLUMN_TARGETS,
            )
            def _stop_k0(self_b, row, exp_cur, delta):
                raise KeyboardInterrupt("stop k=0 before row 7")
            with mock.patch.object(B.FuseBank, "burn_column_delta", _stop_k0),                  mock.patch.object(BU.time, "sleep", lambda _s: None):
                with self.assertRaises(KeyboardInterrupt):
                    BU.execute_combined_burn(bdf, Path(p2_r1["plan_path"]), ws1, yes_burn=True, bank_cls=bcls)
            hw.regs[C.REG_EN_SW_OVERRIDE] = 0
            ws1.clear_partial_hold(ecid, reason="k0_retry")

            # H4X-a + V02: burn & verify an UNRELATED --disable-only --exclude-tpc 1:0 plan during k=5 recovery!
            # Recovery record MUST STAY ACTIVE because fp64 row 7 is still incomplete!
            snap_k5b = IN.intake_card_driverless(bdf, ws1, bank_cls=bcls)
            p_unrel = BU.create_combined_plan(
                snap_k5b, ws1,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, disable_only=True, exclude_tpcs=((1, 0),)),
                column_targets=(),
            )
            BU.execute_combined_burn(bdf, Path(p_unrel["plan_path"]), ws1, yes_burn=True, bank_cls=bcls)
            hw.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw.regs[C.REG_DSOV] = 1
            hw.regs[C.OPT_REGS["tpc_gpc1_disable"]] = int(p_unrel["ff"]["targets"]["tpc_gpc1_disable"], 16)
            hb_u = dict(ST.host_binding(), boot_id="boot-after-unrel")
            with mock.patch.object(ST, "host_binding", return_value=hb_u),                  mock.patch.object(BU, "host_binding", return_value=hb_u):
                cv_unrel = BU.verify_cold_boot(bdf, Path(p_unrel["plan_path"]), ws1, bank_cls=bcls)
                self.assertTrue(cv_unrel["passed"], cv_unrel)
            # Recovery MUST still be present (H4X-a), AND --disable-only exclusion (1,0) WAS persisted on cold verify!
            self.assertIsNotNone(ST.get_global_pre_burn_recovery(ecid), "H4X-a: unrelated TPC plan must NOT clear Pass-2 recovery!")
            self.assertIn([1, 0], ws1.load_card(ecid).get("manual_exclude_tpcs", []))

            # Now Pass 2 resume STILL succeeds and finishes fp64 row 7!
            hw.regs[C.REG_DSOV] = 0
            snap_fin = IN.intake_card_driverless(bdf, ws1, bank_cls=bcls)
            p2_fin = BU.create_combined_plan(
                snap_fin, ws1,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                column_targets=C.DEFAULT_COLUMN_TARGETS,
            )
            # N02/N32: fp64 resume plan MUST have pending_count==1 AND ZERO problems!
            self.assertEqual(p2_fin["column"]["pending_count"], 1)
            self.assertEqual(p2_fin["column"]["problems"], [], f"N02/N32: unexpected column problems: {p2_fin['column']['problems']}")

            # 4. Z16: real FuseBank class (is_live_hardware=True) with missing sysfs device file refused specifically for sysfs!
            (sysfs_20f1 / bdf / "device").unlink()
            with mock.patch.object(BU, "FuseBank", bcls):
                with self.assertRaises(B.HardwareError) as ctx_z16:
                    BU.execute_combined_burn(bdf, Path(p2_fin["plan_path"]), ws1, yes_burn=False, bank_cls=bcls)
            self.assertIn("sysfs", str(ctx_z16.exception).lower(), f"Z16 must fail on missing sysfs device: {ctx_z16.exception}")
            # Restore sysfs device file and actually execute p2_fin to completion (verifies N02/N32 at burn time too)!
            (sysfs_20f1 / bdf / "device").write_text("0x20f1\n")
            res_p2_fin = BU.execute_combined_burn(bdf, Path(p2_fin["plan_path"]), ws1, yes_burn=True, bank_cls=bcls)
            self.assertEqual(res_p2_fin["status"], "burn_complete_needs_cold_boot")

        # 3b. V07: foreign-owned pending_verify global state subdir MUST fail BEFORE row 1 with 0 OTP writes!
        gs_v07 = self.root / "global_state_v07"
        gs_v07.mkdir(mode=0o700)
        pv_dir = gs_v07 / "pending_verify"
        pv_dir.mkdir(mode=0o700)
        ws_v07 = ST.FleetWorkspace.open(self.root / "ws_v07")
        hw_v07 = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_v07 = hw_v07.make_bank_cls()
        _pv_ino = os.stat(pv_dir).st_ino
        _orig_fstat = os.fstat
        def _foreign_pv_fstat(fd):
            st_r = _orig_fstat(fd)
            if st_r.st_ino == _pv_ino:
                return os.stat_result((st_r.st_mode, st_r.st_ino, st_r.st_dev, st_r.st_nlink, 65534, st_r.st_gid, st_r.st_size, st_r.st_atime, st_r.st_mtime, st_r.st_ctime))
            return st_r
        with mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", gs_v07):
            s_v07 = IN.intake_card_driverless(bdf, ws_v07, bank_cls=bcls_v07)
            p_v07 = BU.create_combined_plan(s_v07, ws_v07, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
            rows_before_v07 = dict(hw_v07.rows)
            with mock.patch.object(ST.os, "fstat", side_effect=_foreign_pv_fstat):
                with self.assertRaises((B.HardwareError, PermissionError)):
                    BU.execute_combined_burn(bdf, Path(p_v07["plan_path"]), ws_v07, yes_burn=True, bank_cls=bcls_v07)
            self.assertEqual(hw_v07.rows, rows_before_v07, "V07: must write 0 OTP rows when pending_verify subdir is foreign-owned!")
            self.assertEqual(hw_v07.regs[C.REG_EN_SW_OVERRIDE], 0)

    def test_rir_a100_debugctrl_0x820060_and_sysfs_guards(self) -> None:
        """Verifies K02 (0x820060), C03, S04, S06, S07, W02, D11, G02, and SystemExit vfi_common fallback."""
        bdf = "0000:ee:1f.7"

        # K02: DEBUGCTRL MUST be 0x820060 (NOT 0x820080 BYPASS_STATUS!)
        self.assertEqual(cimp_a100._REG_DEBUGCTRL, 0x820060)
        self.assertEqual(cimp_a100._REG_DEBUGCTRL, C.REG_DEBUGCTRL)

        # C03: run_remote_a100_flash(..., enable_ecc=True) MUST include --enable-ecc in remote stage7-flash command!
        captured_cmds: list[list[str]] = []
        def _fake_ssh(cmd, **kw):
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "ok", "")
        fake_cimp = mock.MagicMock()
        fake_cimp.ssh_base.return_value = ["ssh", "bench"]
        fake_cimp.scp_base.return_value = ["scp"]
        rom_p = self.root / "a100.rom"
        rom_p.write_bytes(b"\x55\xaa" + b"\x00" * 1022)
        fl_loc = self.root / "fl_c03"
        fl_loc.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 57)
        fl_loc.chmod(0o755)
        import shlex as _shlex
        fake_cimp.bench_env.return_value = (1, {}, [])
        fake_cimp.shell_q = _shlex.quote
        bk_c03 = self.root / "bk_c03"
        bk_c03.mkdir()
        (bk_c03 / "manifest.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(cimp_a100, "probe_bench_a100_recovery", return_value={"ok": True, "is_20b5": True, "bdf": bdf}), \
             mock.patch.object(cimp_a100, "die_id_sha256_from_snapshot", return_value="a" * 64), \
             mock.patch.object(cimp_a100, "verify_backup_dir", return_value={"ok": True, "die_id_sha256": "a" * 64, "files": {"stock_rom": {"path": str(rom_p), "sha256": "c" * 64}, "stock_ifr": {"path": str(rom_p), "sha256": "d" * 64}}}), \
             mock.patch.object(cimp_a100.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(cimp_a100.sys.stdout, "isatty", return_value=True), \
             mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_ssh):
            rc_rem = cimp_a100.run_remote_a100_flash(
                fake_cimp, "default", {"bench_host": "bench", "bench_user": "root", "bench_dir": "/tmp/b"}, {},
                card_label="a1", snap_path=str(rom_p), flasher_path=str(fl_loc), rom_path=str(rom_p),
                backup_dir=str(bk_c03), nvflash_path=str(fl_loc), bdf=bdf, enable_ecc=True,
            )
        self.assertEqual(rc_rem, 0)
        rem_str = " ".join(captured_cmds[-1])
        self.assertIn("stage7-flash", rem_str)
        self.assertIn("--enable-ecc", rem_str)

        # S04 (preflight receives enable_ecc=True) & S06 (when flash-vbios returns 1, step 3 MUST NOT run and rc==1!)
        s7_ns = cimp_a100.build_parser().parse_args([
            "stage7-flash", "--bdf", bdf, "--card", "c1", "--flasher", "/bin/true",
            "--nvflash", "/bin/true", "--rom", str(rom_p),
            "--backup-dir", str(self.root / "bk"), "--ifr-backup-dir", str(self.root / "ifr"),
            "--enable-ecc",
        ])
        calls_s06: list[tuple[str, bool]] = []
        def _pi_s06(a, *, _locked=False):
            calls_s06.append(("preflight" if a.preflight_only else "patch", bool(a.enable_ecc)))
            return 0
        with mock.patch.object(cimp_a100, "_cmd_patch_inforom", side_effect=_pi_s06),              mock.patch.object(cimp_a100, "_cmd_flash_vbios", return_value=1):
            self.assertEqual(cimp_a100._cmd_stage7_flash(s7_ns), 1)
        self.assertEqual(calls_s06, [("preflight", True)], "S04/S06: preflight must get enable_ecc=True and step 3 must NOT run after -6 fails!")

        # S07 (non-vacuous): standalone live _cmd_flash_vbios succeeds (rc=0) when unlocked, refuses (rc!=0, 0 -6 calls) when lock is held!
        fake_fl = self.root / "fake_nvflashk"
        fake_fl.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 44)
        fake_fl.chmod(0o755)
        sysfs_s07 = self.root / "sysfs_s07"
        self._make_fake_sysfs(sysfs_s07, bdf, dev=0x20B5, sub=0x1585, cmd=0x0002)
        bk_s07 = self.root / "bk_s07"
        bk_s07.mkdir()
        (bk_s07 / "manifest.json").write_text("{}", encoding="utf-8")
        RealP_s07 = Path
        def _fp_s07(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP_s07(sysfs_s07, *a[1:])
            if a and str(a[0]) == "/proc/modules":
                return RealP_s07("/dev/null")
            if a and str(a[0]) == "/sys/module/nvidia":
                return sysfs_s07 / "_no_nv"
            return RealP_s07(*a)
        nv_calls_s07: list[list[str]] = []
        def _fake_nv_run(cmd, **kw):
            nv_calls_s07.append(list(cmd))
            if "--list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, " <0> A100 (10DE,20B5,10DE,1585) S:00,B:EE,D:1F,F:07\n", "")
            return subprocess.CompletedProcess(cmd, 0, "Update successful.\n", "")
        fv_ns = cimp_a100.build_parser().parse_args([
            "flash-vbios", "--bdf", bdf, "--card", "c1", "--flasher", str(fake_fl),
            "--rom", str(rom_p), "--backup-dir", str(bk_s07),
        ])
        with mock.patch.object(cimp_a100, "Path", side_effect=_fp_s07),              mock.patch.object(cimp_a100, "check_mmio_and_rebar", return_value=(True, "ok", {})), mock.patch.object(cimp_a100, "verify_target_rom", return_value={"ok": True, "device_id": "0x20B5", "version": "92.00.80.00.00", "license_placeholder": "OK", "sha256": "b" * 64}),              mock.patch.object(cimp_a100, "verify_flasher_elf", return_value=(True, "ok")),              mock.patch.object(cimp_a100, "verify_backup_dir", return_value={"ok": True, "die_id_sha256": "a" * 64, "files": {"stock_rom": {"path": str(rom_p), "sha256": "c" * 64}, "stock_ifr": {"path": str(rom_p), "sha256": "d" * 64}}}),              mock.patch.object(cimp_a100, "read_live_die_id_sha256", return_value="a" * 64),              mock.patch.object(cimp_a100, "die_id_sha256_from_snapshot", return_value="a" * 64),              mock.patch.object(cimp_a100.sys.stdin, "isatty", return_value=True),              mock.patch.object(cimp_a100.sys.stdout, "isatty", return_value=True),              mock.patch("builtins.input", return_value=f"FLASH VBIOS {bdf}"),              mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_nv_run):
            # Unlocked baseline MUST succeed (proving the lock refusal below is non-vacuous!)
            self.assertEqual(cimp_a100._cmd_flash_vbios(fv_ns), 0, "S07 baseline unlocked flash-vbios must succeed!")
            self.assertTrue(any("-6" in c for c in nv_calls_s07))
            nv_calls_s07.clear()
            # Now hold /run/lock/vfi-burn.lock -> MUST refuse with rc!=0 and ZERO nvflashk calls!
            with B.hardware_lock():
                self.assertNotEqual(cimp_a100._cmd_flash_vbios(fv_ns), 0)
            self.assertEqual(nv_calls_s07, [], "S07: flash-vbios must NOT run nvflashk while vfi-burn.lock is held!")

        # W02: nvidia-bound card refused BEFORE _wake_pci_device_stdlib runs (0 setpci calls!)
        sysfs_w02 = self.root / "sysfs_w02"
        self._make_fake_sysfs(sysfs_w02, bdf, dev=0x20B5, sub=0x1585, cmd=0x0000, driver="nvidia")
        RealP = Path
        def _fp_w02(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP(sysfs_w02, *a[1:])
            if a and str(a[0]) == "/sys/module/nvidia":
                return sysfs_w02 / "_drv" / "nvidia"
            return RealP(*a)
        pi_w02 = cimp_a100.build_parser().parse_args([
            "patch-inforom", "--bdf", bdf, "--nvflash", str(fake_fl),
            "--backup-dir", str(self.root / "bk_w02"), "--enable-ecc", "--preflight-only",
        ])
        with mock.patch.object(cimp_a100, "Path", side_effect=_fp_w02),              mock.patch.object(cimp_a100, "_wake_pci_device_stdlib", side_effect=AssertionError("W02: wake must NEVER run before driver check!")):
            self.assertEqual(cimp_a100._cmd_patch_inforom(pi_w02), 1)

        # D11 & G02: patch-inforom WITHOUT --enable-ecc STILL calls _guard_live_20f1_inforom on BOTH 0x20F1 and 0x2082!
        for did_chk, sub_chk in ((0x20F1, 0x145F), (0x2082, 0x1557), (0x20B5, 0x1585), (0x20C2, 0x1585)):
            sysfs_dg = self.root / f"sysfs_dg_{did_chk:04x}"
            self._make_fake_sysfs(sysfs_dg, bdf, dev=did_chk, sub=sub_chk, cmd=0x0002)
            def _fp_dg(*a, _sd=sysfs_dg):
                if a and str(a[0]) == "/sys/bus/pci/devices":
                    return RealP(_sd, *a[1:])
                if a and str(a[0]) == "/proc/modules":
                    return RealP("/dev/null")
                if a and str(a[0]) == "/sys/module/nvidia":
                    return _sd / "_no_nv"
                return RealP(*a)
            pi_noecc = cimp_a100.build_parser().parse_args([
                "patch-inforom", "--bdf", bdf, "--nvflash", str(fake_fl),
                "--backup-dir", str(self.root / f"bk_dg_{did_chk:04x}"), "--preflight-only",
            ])
            with mock.patch.object(cimp_a100, "Path", side_effect=_fp_dg),                  mock.patch.object(cimp_a100, "_guard_live_20f1_inforom", side_effect=ValueError("guard fired")) as m_guard:
                self.assertEqual(cimp_a100._cmd_patch_inforom(pi_noecc), 1)
                self.assertEqual(m_guard.call_count, 1, f"D11/G02: guard must run without --enable-ecc on 0x{did_chk:04X}")

        # SystemExit from vfi_common during read_live_die_id_sha256 falls back cleanly to stdlib BAR0!
        import builtins
        real_imp = builtins.__import__
        def _sys_exit_vfi(name, *a, **k):
            if name in ("cardlock", "vfi_common", "vfi_snap"):
                raise SystemExit(2)
            return real_imp(name, *a, **k)
        sysfs_se = self.root / "sysfs_se"
        self._make_fake_sysfs(sysfs_se, bdf, dev=0x20B5, sub=0x1585, cmd=0x0002)
        class _FakeB:
            def __init__(self):
                self.regs = {0x820000: 0xE0040000, 0x820004: 0x33, 0x820008: 0, 0x820060: 0}
            def close(self):
                pass
        fb = _FakeB()
        u0, p0 = cimp_a100.struct.unpack_from, cimp_a100.struct.pack_into
        def _u(f, b, o=0):
            return (b.regs.get(o, 0),) if isinstance(b, _FakeB) else u0(f, b, o)
        def _p(f, b, o, v):
            if isinstance(b, _FakeB):
                if o == 0x820004:
                    b.regs[0x820004] = v
                elif o == 0x820000 and v == 1:
                    b.regs[0x820008] = 0x22220000 + b.regs[0x820004]
                else:
                    b.regs[o] = v
                return
            return p0(f, b, o, v)
        with mock.patch.object(builtins, "__import__", side_effect=_sys_exit_vfi),              mock.patch.object(cimp_a100, "Path", side_effect=lambda *a: RealP(sysfs_se, *a[1:]) if a and str(a[0]) == "/sys/bus/pci/devices" else RealP(*a)),              mock.patch.object(cimp_a100.mmap, "mmap", lambda *a, **k: fb),              mock.patch.object(cimp_a100.struct, "unpack_from", side_effect=_u),              mock.patch.object(cimp_a100.struct, "pack_into", side_effect=_p):
            got_die = cimp_a100.read_live_die_id_sha256(bdf)
        self.assertEqual(len(got_die), 64)
        self.assertEqual(fb.regs[0x820004], 0x33)


    def test_burn_ack_devida_toctou_journal_and_legacy_guards(self) -> None:
        """Verifies V17 (typed RECOVER <ECID> prompt) + ALL burn LOWs (ACKFP64, garbled DEVIDA after ack,
        TOCTOU single plan read, verify PLANACK ignoring plan-file ack, JTRUNC truncated journal clear,
        and legacy pending gate without plan_sha256)."""
        import cimp_10g
        bdf = "0000:ee:1f.7"
        ws = ST.FleetWorkspace.open(self.root / "ws_r6_lows")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls = hw.make_bank_cls()

        # 1. V17: CLI cimp 10g plan --acknowledge-partial-recovery drives typed RECOVER <ECID> prompt!
        snap0 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        ecid = snap0["ecid"]
        p1 = BU.create_combined_plan(snap0, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        # Interrupt with a garbled row
        orig_bff = B.FuseBank.burn_ff_row
        def _garb_1(self_b, row, word, **kw):
            hw.rows[row] = (word ^ 0x00010000) & 0xFFFFFFFF
            raise B.PartialBurnError("garble row 1")
        with mock.patch.object(B.FuseBank, "burn_ff_row", _garb_1),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            with self.assertRaises(B.PartialBurnError):
                BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        ws.clear_partial_hold(ecid, reason="v17_test")
        snap_g = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        snap_g_p = Path(ws.load_card(ecid)["latest_intake"])
        argv_v17 = [
            "--state-dir", str(ws.root), "plan", "--intake", str(snap_g_p),
            "--a100-40g", "--acknowledge-partial-recovery", "--recovery-reason", "owner checked garbled row",
        ]
        # Wrong phrase -> refused (rc != 0, no ack token created)!
        with mock.patch.object(cimp_10g.sys.stdin, "isatty", return_value=True),              mock.patch("builtins.input", return_value="RECOVER WRONG"):
            with self.assertRaises(SystemExit):
                cimp_10g.main(argv_v17)
        self.assertIsNone(ST.get_global_recovery_ack(ecid))
        # Exact RECOVER <ECID> -> succeeds and creates bound global ack token!
        with mock.patch.object(cimp_10g.sys.stdin, "isatty", return_value=True),              mock.patch("builtins.input", return_value=f"RECOVER {ecid}"):
            self.assertEqual(cimp_10g.main(argv_v17), 0)
        self.assertIsNotNone(ST.get_global_recovery_ack(ecid))

        # 2. Garbled DEVIDA after ack: intake with sku_id=0x0000 still plans and burns using baseline SKU!
        snap_dev0 = dict(snap_g, sku_id=0x0000)
        p_dev0 = BU.create_combined_plan(
            snap_dev0, ws,
            ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True),
            acknowledge_partial_recovery=True,
            recovery_reason="garbled devida recovered from baseline",
        )
        self.assertEqual(p_dev0["sku_id"], 0x2082)
        hw.regs[C.OPT_REGS["devida"]] = 0x0000
        # TOCTOU check: verify Path.read_bytes is called only ONCE for plan_path during execute_combined_burn!
        plan_reads: list[str] = []
        _orig_rb = Path.read_bytes
        _target_pp = str(Path(p_dev0["plan_path"]))
        def _count_rb(self_p):
            if str(self_p) == _target_pp:
                plan_reads.append(str(self_p))
            return _orig_rb(self_p)
        with mock.patch.object(Path, "read_bytes", _count_rb):
            r_dev0 = BU.execute_combined_burn(bdf, Path(p_dev0["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(r_dev0["status"], "burn_complete_needs_cold_boot")
        self.assertEqual(len(plan_reads), 1, f"TOCTOU: plan file must be read once, saw {len(plan_reads)}")
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0

        # 3. JTRUNC: truncated journal line (no trailing newline) triggers hold and clear_partial_hold clears it!
        ws_j = ST.FleetWorkspace.open(self.root / "ws_jtrunc")
        ecid_j = "L200JTRUNC-W1-X2-Y3"
        jdir = ws_j.root / "journals"
        jdir.mkdir(parents=True, exist_ok=True)
        j_ws = jdir / f"burn_{ST.safe_ecid_slug(ecid_j)}.jsonl"
        j_ws.write_text('{"event": "burn_start"}\n{"event": "ff_program_begin", "row": 300', encoding="utf-8")
        gp = ST.global_journal_path(ecid_j)
        gp.parent.mkdir(parents=True, exist_ok=True)
        gp.write_text('{"event": "ff_program_begin", "row": 300', encoding="utf-8")
        self.assertIsNotNone(ws_j.get_partial_hold(ecid_j))
        ws_j.clear_partial_hold(ecid_j, reason="jtrunc_cleared")
        self.assertIsNone(ws_j.get_partial_hold(ecid_j), "JTRUNC: clear_partial_hold must clear truncated journal hold!")

        ST.clear_pending_cold_verify(ecid)
        ST.clear_global_pre_burn_recovery(ecid)
        # 4. Legacy pending gate (no plan_sha256) clears on passing cold verify without minting Pass-1 receipt!
        ws_leg = ST.FleetWorkspace.open(self.root / "ws_legacy")
        hw_leg = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_leg = hw_leg.make_bank_cls()
        s_leg = IN.intake_card_driverless(bdf, ws_leg, bank_cls=bcls_leg)
        ecid_leg = s_leg["ecid"]
        p_leg = BU.create_combined_plan(s_leg, ws_leg, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        res_leg_b = BU.execute_combined_burn(bdf, Path(p_leg["plan_path"]), ws_leg, yes_burn=True, bank_cls=bcls_leg)
        # Overwrite both global and workspace gate to simulate legacy pre-global schema (no plan_sha256)
        leg_gate_obj = {
            "ecid": ecid_leg,
            "kind": "ff_burn",
            "boot_id": "old-boot-leg",
            "details": {
                "plan_path": str(p_leg["plan_path"]),
                "ff_burned": len(p_leg["ff"]["records"]),
                "column_burned": 0,
                "post_dump_path": str(res_leg_b["post_dump_path"]),
            },
        }
        ST.atomic_write_json(ST.pending_cold_verify_path(ecid_leg), leg_gate_obj, mode=0o600)
        rec_leg = ws_leg.load_card(ecid_leg)
        rec_leg["pending_cold_verify"] = dict(leg_gate_obj)
        ws_leg.save_card(ecid_leg, rec_leg)
        hw_leg.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw_leg.regs[C.REG_DSOV] = 1
        hw_leg.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw_leg.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw_leg.regs[C.REG_LNKCAP2] = 0x1E
        hw_leg.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw_leg.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw_leg.regs[C.OPT_REGS["gpc_disable"]] = int(p_leg["ff"]["targets"].get("gpc_disable", "0x0"), 16)
        for g in range(8):
            if f"tpc_gpc{g}_disable" in p_leg["ff"]["targets"]:
                hw_leg.regs[C.OPT_REGS[f"tpc_gpc{g}_disable"]] = int(p_leg["ff"]["targets"][f"tpc_gpc{g}_disable"], 16)
        hb_leg = dict(ST.host_binding(), boot_id="new-boot-leg")
        with mock.patch.object(ST, "host_binding", return_value=hb_leg),              mock.patch.object(BU, "host_binding", return_value=hb_leg):
            cv_leg = BU.verify_cold_boot(bdf, Path(p_leg["plan_path"]), ws_leg, bank_cls=bcls_leg)
        self.assertTrue(cv_leg["passed"], cv_leg)
        self.assertIsNone(ST.get_pending_cold_verify(ecid_leg), "Legacy gate without plan_sha256 must clear on verify!")
        self.assertIsNone(cv_leg.get("pass1_receipt_path"), "Legacy gate without plan_sha256 must NOT mint Pass-1 receipt!")

        # 5. ACKFP64 + verify PLANACK: garbled RED row 7 with PRI bit27=1, RED bit27=0 allows fp64 resume when acked,
        #    and verify_cold_boot ignores hand-added plan['recovery_ack'] without a bound host-global ack token!
        ws_af = ST.FleetWorkspace.open(self.root / "ws_ackfp64")
        hw_af = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, fbp_def=0x600)
        bcls_af = hw_af.make_bank_cls()
        s_af = IN.intake_card_driverless(bdf, ws_af, bank_cls=bcls_af)
        ecid_af = s_af["ecid"]
        pre_af = [f"0x{hw_af.rows[r]:08X}" for r in range(512)]
        ST.set_global_pre_burn_recovery(
            ecid_af, pre_burn_rows_512=pre_af, planned_ff_records=[],
            planned_col_ops=[{"row": 6, "delta": 1 << 27}, {"row": 7, "delta": 1 << 27}],
            plan_sha256="a" * 64, reason="k5_garbled_red",
        )
        # Set PRI bit 27=1, garble unrelated bit 0 of row 7 (leaving RED bit 27=0)
        hw_af.rows[6] |= (1 << 27)
        hw_af.rows[7] |= 0x1
        rec_ack_fp = BU._check_partial_recovery_state(
            ecid_af, hw_af.rows, ws=ws_af, acknowledge_partial_recovery=True, recovery_reason="garbled row7 ok"
        )
        self.assertTrue(rec_ack_fp["acknowledged"])
        self.assertTrue(rec_ack_fp["allow_fp64_resume"], "ACKFP64: acked recovery with PRI=1,RED=0 must allow fp64 resume!")
        # Verify PLANACK: hand-added recovery_ack in plan JSON WITHOUT global ack token MUST NOT clear k=5 recovery!
        hw_af.regs[C.REG_DSOV] = 1
        fake_plan_pa = {
            "schema": "cimp-10g-combined-plan-v3", "ecid": ecid_af, "bdf": bdf, "sku_id": 0x20F1,
            "pass_kind": "pass2_columns", "recovery_origin_plan_sha256": "a" * 64,
            "recovery_ack": {"ecid": ecid_af, "reason": "hand edited in plan JSON"},
            "ff": {"records": [], "targets": {}, "summary": {"sm_after": 80, "fbp_after": "0x600", "devida_after": "0x20F1"}, "options": {"include_shaders": False, "include_pcie": False, "include_smspeed": False}},
            "column": {"ops": [], "problems": [], "selected_targets": []},
        }
        pa_path = self.root / "planack_forged.json"
        pa_sha = ST.atomic_write_json(pa_path, fake_plan_pa)
        ST.atomic_write_json(ST.pending_cold_verify_path(ecid_af), {"ecid": ecid_af, "kind": "ff_burn", "boot_id": "old-b-pa", "details": {"plan_sha256": pa_sha, "ff_burned": 1, "column_burned": 0}}, mode=0o600)
        hb_pa = dict(ST.host_binding(), boot_id="new-b-pa")
        with mock.patch.object(ST, "host_binding", return_value=hb_pa),              mock.patch.object(BU, "host_binding", return_value=hb_pa):
            BU.verify_cold_boot(bdf, pa_path, ws_af, bank_cls=bcls_af)
        self.assertIsNotNone(ST.get_global_pre_burn_recovery(ecid_af), "PLANACK: hand-added plan recovery_ack without global token must NOT clear asymmetric fp64 recovery!")

    def test_stage7_flash_lock_and_bridge_refusal_guards(self) -> None:
        """Verifies X04 (DEBUGCTRL RWL bit 1 = 0x2), X07/X08 + L01-L06/L08/L09 (stdlib die-ID BAR0 fallback),
        X22 (stage7 dry_run dropped), and X26 (flash-vbios 0x20C2 allowlist widened)."""
        import builtins
        import mmap as _mmap_mod
        bdf = "0000:ee:1f.7"
        RealP = Path

        # 1. X04: _read_bar0_inforom_guard MUST refuse DEBUGCTRL=0x00000002 (ONLY RWL bit 1 set, NO 0x10!)
        sysfs_x04 = self.root / "sysfs_x04"
        self._make_fake_sysfs(sysfs_x04, bdf, dev=0x20B5, sub=0x1585, cmd=0x0002)

        class _FakeMap:
            def __init__(self, regs: dict[int, int], rows: dict[int, int] | None = None, *, busy_reads: int = 0, bad_addr_latch: bool = False):
                self.regs = dict(regs)
                self.rows = dict(rows or {})
                self.busy_reads = busy_reads
                self.bad_addr_latch = bad_addr_latch
                self._pending_busy = 0
                self._latched_row = 0

            def rd(self, off: int) -> int:
                if off == 0x820000 and self._pending_busy > 0:
                    self._pending_busy -= 1
                    return 0x00010000  # FUSECTRL busy!
                if off == 0x820008 and self._pending_busy > 0:
                    return 0xDEADBEEF  # stale FUSERDATA while busy!
                if off == 0x820008 and self.rows:
                    return self.rows.get(self._latched_row, 0)
                return self.regs.get(off, 0)

            def wr(self, off: int, v: int) -> None:
                if off == 0x820004 and self.bad_addr_latch:
                    self.regs[off] = 0x1FF  # failed FUSEADDR latch!
                    return
                if off == 0x820000 and (v & 0x3) == 1:  # CMD_READ
                    self._pending_busy = self.busy_reads
                    return
                self.regs[off] = v
                if off == 0x820004:
                    self._latched_row = v & 0x1FF

            def close(self):
                pass

        _u_orig, _p_orig = cimp_a100.struct.unpack_from, cimp_a100.struct.pack_into

        def _u_fm(fmt, buf, off=0):
            return (buf.rd(off),) if isinstance(buf, _FakeMap) else _u_orig(fmt, buf, off)

        def _p_fm(fmt, buf, off, val):
            if isinstance(buf, _FakeMap):
                buf.wr(off, val)
                return
            return _p_orig(fmt, buf, off, val)

        def _fp_sd(sd):
            def _f(*a):
                if a and str(a[0]) == "/sys/bus/pci/devices":
                    return RealP(sd, *a[1:])
                if a and str(a[0]) == "/proc/modules":
                    return RealP("/dev/null")
                if a and str(a[0]) == "/sys/module/nvidia":
                    return sd / "_no_nv"
                return RealP(*a)
            return _f

        fm_x04 = _FakeMap({0x000000: 0x170000A1, 0x118234: 0x3FF, 0x820000: 0xE0040000, 0x820050: 0, 0x820060: 0x00000002, 0x820080: 0})
        with mock.patch.object(cimp_a100, "Path", side_effect=_fp_sd(sysfs_x04)), \
             mock.patch.object(cimp_a100.os, "open", return_value=99), \
             mock.patch.object(cimp_a100.os, "close"), \
             mock.patch.object(_mmap_mod, "mmap", return_value=fm_x04), \
             mock.patch.object(cimp_a100.struct, "unpack_from", side_effect=_u_fm), \
             mock.patch.object(cimp_a100.struct, "pack_into", side_effect=_p_fm):
            with self.assertRaises(ValueError) as ctx_x04:
                cimp_a100._read_bar0_inforom_guard(bdf)
        self.assertIn("debugctrl", str(ctx_x04.exception).lower())

        # 2. X07, X08, L01-L06, L08, L09: test stdlib fallback inside read_live_die_id_sha256!
        real_imp = builtins.__import__

        def _block_vfi(name, *a, **k):
            if name in ("cardlock", "vfi_common", "vfi_snap"):
                raise ImportError("standalone bench without vfi modules")
            return real_imp(name, *a, **k)

        die_rows = {r: (0x10000000 + r) for r in range(8)}
        for r in range(8, 16):
            die_rows[r] = 0xA5000000 + r * 0x1111
        want_sha = cimp_a100.die_id_sha256_from_rows([die_rows[r] for r in range(8, 16)])

        # L01 (rows 8..15 exact SHA) + L08 (busy_reads=2 waits for idle before reading FUSERDATA)
        fm_ok = _FakeMap({0x820000: 0xE0040000, 0x820004: 0x42, 0x820060: 0, 0x820080: 0x00000002}, rows=die_rows, busy_reads=2)
        with mock.patch.object(builtins, "__import__", side_effect=_block_vfi), \
             mock.patch.object(cimp_a100, "Path", side_effect=_fp_sd(sysfs_x04)), \
             mock.patch.object(cimp_a100.os, "open", return_value=99), \
             mock.patch.object(cimp_a100.os, "close"), \
             mock.patch.object(_mmap_mod, "mmap", return_value=fm_ok), \
             mock.patch.object(cimp_a100.struct, "unpack_from", side_effect=_u_fm), \
             mock.patch.object(cimp_a100.struct, "pack_into", side_effect=_p_fm):
            got_sha = cimp_a100.read_live_die_id_sha256(bdf, _locked=True)
        self.assertEqual(got_sha, want_sha, "L01/L08: fallback must read rows 8..15 after idle wait!")
        self.assertEqual(fm_ok.regs[0x820004], 0x42, "L07: must restore FUSEADDR!")

        # L02: with _locked=False and lock held, fallback MUST refuse via flock (not sysfs/mmap)!
        fm_l02 = _FakeMap({0x820000: 0xE0040000, 0x820004: 0x42, 0x820060: 0, 0x820080: 0}, rows=die_rows)
        _orig_os_open, _orig_os_close = os.open, os.close
        def _res0_only_open(path, *a, **k):
            return 99999 if "resource0" in str(path) else _orig_os_open(path, *a, **k)
        def _res0_only_close(fd):
            return None if fd == 99999 else _orig_os_close(fd)
        with B.hardware_lock():
            with mock.patch.object(builtins, "__import__", side_effect=_block_vfi), \
                 mock.patch.object(cimp_a100, "Path", side_effect=_fp_sd(sysfs_x04)), \
                 mock.patch.object(cimp_a100.os, "open", side_effect=_res0_only_open), \
                 mock.patch.object(cimp_a100.os, "close", side_effect=_res0_only_close), \
                 mock.patch.object(_mmap_mod, "mmap", return_value=fm_l02), \
                 mock.patch.object(cimp_a100.struct, "unpack_from", side_effect=_u_fm), \
                 mock.patch.object(cimp_a100.struct, "pack_into", side_effect=_p_fm):
                with self.assertRaises((OSError, ValueError, RuntimeError)) as ctx_l02:
                    cimp_a100.read_live_die_id_sha256(bdf, _locked=False)
        self.assertIn("lock", str(ctx_l02.exception).lower())

        # L03: memory decode off -> returns "" without opening resource0!
        sysfs_off = self.root / "sysfs_l03"
        self._make_fake_sysfs(sysfs_off, bdf, dev=0x20B5, sub=0x1585, cmd=0x0000)
        with mock.patch.object(builtins, "__import__", side_effect=_block_vfi), \
             mock.patch.object(cimp_a100, "Path", side_effect=_fp_sd(sysfs_off)):
            self.assertEqual(cimp_a100.read_live_die_id_sha256(bdf, _locked=True), "")

        # L04 (poison 0xBADF0001 in die-ID fuse row while FUSECTRL is IDLE!), L05 (FUSEADDR latch fail), L06+X07+X08 (DEBUGCTRL=0x2 while 0x820080=0)
        for lbl_m, fm_bad, want_sub in (
            ("L04_poison", _FakeMap({0x820000: 0xBADF0000, 0x820060: 0}, rows=die_rows), "poison"),
            ("L05_latch", _FakeMap({0x820000: 0xE0040000, 0x820060: 0}, rows=die_rows, bad_addr_latch=True), "fuseaddr"),
            ("L06_X07_X08_rwl", _FakeMap({0x820000: 0xE0040000, 0x820060: 0x00000002, 0x820080: 0}, rows=die_rows), "debugctrl"),
            ("L09_linkdown_bar0", _FakeMap({0x820000: 0xFFFFFFFF, 0x820060: 0}, rows=die_rows), ""),
        ):
            with mock.patch.object(builtins, "__import__", side_effect=_block_vfi), \
                 mock.patch.object(cimp_a100, "Path", side_effect=_fp_sd(sysfs_x04)), \
                 mock.patch.object(cimp_a100.os, "open", return_value=99), \
                 mock.patch.object(cimp_a100.os, "close"), \
                 mock.patch.object(_mmap_mod, "mmap", return_value=fm_bad), \
                 mock.patch.object(cimp_a100.struct, "unpack_from", side_effect=_u_fm), \
                 mock.patch.object(cimp_a100.struct, "pack_into", side_effect=_p_fm):
                with self.assertRaises((RuntimeError, ValueError), msg=f"{lbl_m} must refuse!") as ctx_m:
                    cimp_a100.read_live_die_id_sha256(bdf, _locked=True)
            if want_sub:
                self.assertIn(want_sub, str(ctx_m.exception).lower(), f"{lbl_m}: wrong error {ctx_m.exception}")

        # L09 (PCI config link-down: cfg_vid==0xFFFF with valid BAR0 mock so ONLY the cfg_vid/cfg_cmd check refuses!)
        sysfs_l09 = self.root / "sysfs_l09"
        dd_l09 = self._make_fake_sysfs(sysfs_l09, bdf, dev=0x20B5, sub=0x1585, cmd=0xFFFF)
        (dd_l09 / "config").write_bytes(b"\xff" * 256)
        fm_l09 = _FakeMap({0x820000: 0xE0040000, 0x820004: 0x42, 0x820060: 0, 0x820080: 0}, rows=die_rows)
        with mock.patch.object(builtins, "__import__", side_effect=_block_vfi), \
             mock.patch.object(cimp_a100, "Path", side_effect=_fp_sd(sysfs_l09)), \
             mock.patch.object(cimp_a100.os, "open", return_value=99), \
             mock.patch.object(cimp_a100.os, "close"), \
             mock.patch.object(_mmap_mod, "mmap", return_value=fm_l09), \
             mock.patch.object(cimp_a100.struct, "unpack_from", side_effect=_u_fm), \
             mock.patch.object(cimp_a100.struct, "pack_into", side_effect=_p_fm):
            with self.assertRaises((RuntimeError, ValueError), msg="L09: PCI config 0xFFFF link-down must refuse!") as ctx_l09:
                cimp_a100.read_live_die_id_sha256(bdf, _locked=True)
        self.assertIn("down", str(ctx_l09.exception).lower())

        # 3. X22: stage7-flash --dry-run MUST pass dry_run=True to step 2 (_cmd_flash_vbios)!
        rom_x = self.root / "x22.rom"
        rom_x.write_bytes(b"\x55\xaa" + b"\x00" * 1022)
        s7_dry = cimp_a100.build_parser().parse_args([
            "stage7-flash", "--bdf", bdf, "--card", "c1", "--flasher", "/bin/true",
            "--nvflash", "/bin/true", "--rom", str(rom_x),
            "--backup-dir", str(self.root / "bk_x22"), "--ifr-backup-dir", str(self.root / "ifr_x22"),
            "--dry-run",
        ])
        seen_dry: list[bool] = []

        def _cap_fv(a, **_kw):
            seen_dry.append(bool(a.dry_run))
            return 0

        with mock.patch.object(cimp_a100, "_cmd_patch_inforom", return_value=0), \
             mock.patch.object(cimp_a100, "_cmd_flash_vbios", side_effect=_cap_fv):
            self.assertEqual(cimp_a100._cmd_stage7_flash(s7_dry), 0)
        self.assertEqual(seen_dry, [True], "X22: stage7-flash --dry-run MUST forward dry_run=True to _cmd_flash_vbios!")

        # 4. X26: standalone _cmd_flash_vbios MUST refuse 0x20C2 CMP card with 0 nvflashk calls (full mocks so ONLY device allowlist blocks!)
        sysfs_20c2 = self.root / "sysfs_x26"
        self._make_fake_sysfs(sysfs_20c2, bdf, dev=0x20C2, sub=0x1585, cmd=0x0002)
        fake_fl2 = self.root / "fake_nv26"
        fake_fl2.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 44)
        fake_fl2.chmod(0o755)
        bk_x26 = self.root / "bk_x26"
        bk_x26.mkdir(parents=True, exist_ok=True)
        fv_x26 = cimp_a100.build_parser().parse_args([
            "flash-vbios", "--bdf", bdf, "--card", "c1", "--flasher", str(fake_fl2),
            "--rom", str(rom_x), "--backup-dir", str(bk_x26),
        ])
        nv26_calls: list[list[str]] = []
        def _fake_nv26(cmd, **kw):
            nv26_calls.append(list(cmd))
            if "--list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, " <0> CMP 170HX (10DE,20C2,10DE,1585) S:00,B:EE,D:1F,F:07\n", "")
            return subprocess.CompletedProcess(cmd, 0, "Update successful.\n", "")
        (bk_x26 / "manifest.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(cimp_a100, "Path", side_effect=_fp_sd(sysfs_20c2)), \
             mock.patch.object(cimp_a100, "check_mmio_and_rebar", return_value=(True, "ok", {})), \
             mock.patch.object(cimp_a100, "verify_target_rom", return_value={"ok": True, "device_id": "0x20B5", "version": "92.00.80.00.00", "license_placeholder": "OK", "sha256": "b" * 64}), \
             mock.patch.object(cimp_a100, "verify_backup_dir", return_value={"ok": True, "die_id_sha256": "d" * 64, "files": {"stock_rom": {"path": str(rom_x), "sha256": "a" * 64}, "stock_ifr": {"path": str(rom_x), "sha256": "c" * 64}}}), \
             mock.patch.object(cimp_a100, "verify_flasher_elf", return_value=(True, "ok")), \
             mock.patch.object(cimp_a100, "read_live_die_id_sha256", return_value="d" * 64), \
             mock.patch.object(cimp_a100, "die_id_sha256_from_snapshot", return_value="d" * 64), \
             mock.patch.object(cimp_a100.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(cimp_a100.sys.stdout, "isatty", return_value=True), \
             mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_nv26), \
             mock.patch("builtins.input", return_value=f"FLASH VBIOS {bdf}"):
            rc_x26 = cimp_a100._cmd_flash_vbios(fv_x26)
        self.assertNotEqual(rc_x26, 0, "X26: flash-vbios MUST refuse 0x20C2!")
        self.assertEqual(len(nv26_calls), 0, "X26: must make 0 nvflashk calls on 0x20C2!")

    def test_burn_live_pcidev_legacy_ack_and_toctou_guards(self) -> None:
        """Live PCI device check, legacy gate no-op refusal,
        and additional burn safety checks (FP64 ack, workspace/device validation, swap checks,
        TOCTOUCLI, J05/J06, K02-K04 0640/0604 tokens, non-object journal, stale 0666 tmp)."""
        import cimp_10g
        bdf = "0000:ee:1f.7"
        ws = ST.FleetWorkspace.open(self.root / "ws_r7_burn")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls = hw.make_bank_cls()

        # 1. clean card whose sysfs PCI device reads 0x20C2 or 0x1234 MUST be refused with 0 writes!
        snap = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        ecid = snap["ecid"]
        p1 = BU.create_combined_plan(snap, ws, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        for bad_pci in (0x20C2, 0x20B5, 0x1234):
            sdir = self.root / f"sysfs_pcidev_{bad_pci:04x}"
            self._make_fake_sysfs(sdir, bdf, dev=bad_pci, sub=0x1557, cmd=0x0002)
            hw.cmd_writes.clear()
            with mock.patch.object(BU, "sysfs_pci_device_dir", lambda b, _sd=sdir, **_kw: _sd / B.normalize_bdf(b)), \
                 mock.patch.object(B, "sysfs_pci_device_dir", lambda b, _sd=sdir, **_kw: _sd / B.normalize_bdf(b)):
                with self.assertRaises((RuntimeError, B.HardwareError), msg=f"must refuse live pci=0x{bad_pci:04X}!"):
                    BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
            self.assertEqual(len(hw.cmd_writes), 0, f"S11: 0 writes allowed for live pci=0x{bad_pci:04X}!")

        # 2. A legacy pre-global gate (no plan_sha256) must not be cleared by verifying an unrelated no-op plan Z
        ws_l = ST.FleetWorkspace.open(self.root / "ws_r7_leg")
        hw_l = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_l = hw_l.make_bank_cls()
        sl = IN.intake_card_driverless(bdf, ws_l, bank_cls=bcls_l)
        ecid_l = sl["ecid"]
        px = BU.create_combined_plan(sl, ws_l, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        pz = BU.create_combined_plan(
            sl, ws_l,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, include_nvlink=False),
            column_targets=(),
        )
        self.assertEqual(len(pz["ff"]["records"]), 0)
        ST.atomic_write_json(
            ST.pending_cold_verify_path(ecid_l),
            {
                "ecid": ecid_l,
                "kind": "ff_burn",
                "boot_id": "old-boot-x",
                "details": {
                    "plan_path": str(px["plan_path"]),
                    "ff_burned": len(px["ff"]["records"]),
                    "column_burned": 0,
                },
            },
            mode=0o600,
        )
        hw_l.regs[C.REG_DSOV] = 1
        hb_next = dict(ST.host_binding(), boot_id="next-boot-x")
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            cv_z = BU.verify_cold_boot(bdf, Path(pz["plan_path"]), ws_l, bank_cls=bcls_l)
        self.assertTrue(cv_z["passed"])
        self.assertIsNotNone(ST.get_pending_cold_verify(ecid_l), "no-op plan Z MUST NOT clear legacy gate for plan X!")
        ST.clear_pending_cold_verify(ecid_l)

        # 3. S02 & DEVWSB: _recover_sku_from_baseline prefers host-global over workspace AND rejects foreign-die workspace baseline!
        ws_s = ST.FleetWorkspace.open(self.root / "ws_r7_sku")
        hw_2082 = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        hw_20f1 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, fbp_def=0x600)
        rows_2082_hex = [f"0x{hw_2082.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        rows_20f1_hex = [f"0x{hw_20f1.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        ecid_s = "L777SKUTEST-W1-X2-Y3"
        ST.set_global_pre_burn_recovery(
            ecid_s, pre_burn_rows_512=rows_2082_hex, planned_ff_records=[], planned_col_ops=[],
            plan_path="/tmp/p.json", plan_sha256="a" * 64,
        )
        ws_s.save_card(ecid_s, {"ecid": ecid_s, "pre_burn_clean_rows_512": rows_20f1_hex})
        self.assertEqual(BU._recover_sku_from_baseline(ecid_s, ws_s, live_rows=hw_2082.rows), 0x2082, "S02: global baseline MUST beat workspace!")
        ST.clear_global_pre_burn_recovery(ecid_s)
        # DEVWSB: workspace baseline with foreign die-ID rows 8..15 MUST be rejected!
        foreign_rows = dict(hw_20f1.rows)
        foreign_rows[10] ^= 0x12345678
        self.assertIsNone(BU._recover_sku_from_baseline(ecid_s, ws_s, live_rows=foreign_rows), "DEVWSB: foreign die-ID workspace baseline must return None!")

        # 4. ACKFP64B: PRI-only bit 27 NOT from fp64 op + unrelated acked FF mismatch MUST NOT enable allow_fp64_resume!
        ws_fp = ST.FleetWorkspace.open(self.root / "ws_r7_fp64b")
        hw_fp = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, fbp_def=0x600)
        hw_fp.rows[6] |= (1 << 27)  # PRI-only bit 27 already present before FF burn
        pre_fp_hex = [f"0x{hw_fp.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        snap_fp0 = IN.intake_card_driverless(bdf, ws_fp, bank_cls=hw_fp.make_bank_cls())
        ecid_fp = snap_fp0["ecid"]
        ST.set_global_pre_burn_recovery(
            ecid_fp, pre_burn_rows_512=pre_fp_hex,
            planned_ff_records=[{"row": 244, "record": 0x00000301}],
            planned_col_ops=[],
            plan_path="/tmp/ff_only.json", plan_sha256="b" * 64,
        )
        hw_fp.rows[244] = 0x00010301  # unrelated FF garble
        st_rec_b = BU._check_partial_recovery_state(
            ecid_fp, hw_fp.rows, ws=ws_fp,
            acknowledge_partial_recovery=True, recovery_reason="unrelated ff garble only",
        )
        self.assertFalse(st_rec_b["allow_fp64_resume"], "ACKFP64B: non-fp64 recovery MUST NOT enable allow_fp64_resume!")
        ST.clear_global_pre_burn_recovery(ecid_fp)

        # 5. P01 + PLANACK9: global recovery ack for plan A MUST NOT clear recovery on verify of plan B,
        # and an acked plan while fp64_still_asym is True MUST NOT clear an open fp64 recovery!
        ws_p1 = ST.FleetWorkspace.open(self.root / "ws_r7_p01")
        hw_p1 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, fbp_def=0x600)
        hw_p1.regs[C.OPT_REGS["opt_ecc_en"]] = 0
        pre_p1_hex = [f"0x{hw_p1.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        s_p1 = IN.intake_card_driverless(bdf, ws_p1, bank_cls=hw_p1.make_bank_cls())
        ecid_p1 = s_p1["ecid"]
        # Create a 1-row disable plan B (different from origin plan A)
        plan_b = BU.create_combined_plan(
            s_p1, ws_p1,
            ff_opts=FP.FFPlanOptions(disable_only=True, exclude_gpcs=(2,), include_shaders=False, include_pcie=False, include_smspeed=False, include_nvlink=False),
            column_targets=(),
        )
        plan_b_p = Path(plan_b["plan_path"])
        plan_b_sha = ST.sha256_file(plan_b_p)
        # Seed open fp64 recovery (row 6 bit 27 burned, row 7 bit 27 not burned) + pending gate matching plan B
        hw_p1.rows[6] |= (1 << 27)
        for rec_r in plan_b["ff"]["records"]:
            hw_p1.rows[int(rec_r["row"])] = int(rec_r["record"])
        ST.set_global_pre_burn_recovery(
            ecid_p1, pre_burn_rows_512=pre_p1_hex,
            planned_ff_records=[],
            planned_col_ops=[{"row": 6, "delta": 1 << 27}, {"row": 7, "delta": 1 << 27}],
            plan_path=str(plan_b_p), plan_sha256=plan_b_sha,
        )
        # P01: ack token bound to plan A ("c"*64 != plan_b_sha) AND even if fp64 were symmetric, mismatched plan_sha must NOT clear!
        ST.set_global_recovery_ack(ecid_p1, {"ecid": ecid_p1, "plan_sha256": "c" * 64, "reason": "other plan", "mismatches_sha256": "d" * 64})
        ST.atomic_write_json(
            ST.pending_cold_verify_path(ecid_p1),
            {
                "ecid": ecid_p1, "kind": "ff_burn", "boot_id": "old-b-p01",
                "details": {"plan_sha256": plan_b_sha, "plan_path": str(plan_b_p), "ff_burned": len(plan_b["ff"]["records"]), "column_burned": 0},
            },
            mode=0o600,
        )
        hw_p1.regs[C.REG_DSOV] = 1
        hw_p1.regs[C.OPT_REGS["gpc_disable"]] = int(plan_b["ff"]["targets"]["gpc_disable"], 16)
        for g in range(8):
            k_t = f"tpc_gpc{g}_disable"
            if k_t in plan_b["ff"]["targets"]:
                hw_p1.regs[C.OPT_REGS[k_t]] = int(plan_b["ff"]["targets"][k_t], 16)
        hb_p1 = dict(ST.host_binding(), boot_id="new-b-p01")
        # First test P01 specifically (make fp64 symmetric -> orig_cols NOT satisfied on row 6=0/row 7=0, only ack could clear -> plan A ack MUST NOT clear!)
        hw_p1.rows[6] &= ~(1 << 27)
        with mock.patch.object(ST, "host_binding", return_value=hb_p1), \
             mock.patch.object(BU, "host_binding", return_value=hb_p1):
            cv_p01 = BU.verify_cold_boot(bdf, plan_b_p, ws_p1, bank_cls=hw_p1.make_bank_cls())
        self.assertTrue(cv_p01["passed"])
        self.assertIsNotNone(ST.get_global_pre_burn_recovery(ecid_p1), "P01: ack token for plan A MUST NOT clear recovery on verify of plan B!")
        # Second test PLANACK9 (ack bound to plan_b_sha, BUT fp64_still_asym=True -> MUST NOT clear open fp64 recovery!)
        hw_p1.rows[6] |= (1 << 27)
        ST.set_global_recovery_ack(ecid_p1, {"ecid": ecid_p1, "plan_sha256": plan_b_sha, "reason": "unrelated disable", "mismatches_sha256": "d" * 64})
        ST.atomic_write_json(
            ST.pending_cold_verify_path(ecid_p1),
            {
                "ecid": ecid_p1, "kind": "ff_burn", "boot_id": "old-b-p01",
                "details": {"plan_sha256": plan_b_sha, "plan_path": str(plan_b_p), "ff_burned": len(plan_b["ff"]["records"]), "column_burned": 0},
            },
            mode=0o600,
        )
        with mock.patch.object(ST, "host_binding", return_value=hb_p1), \
             mock.patch.object(BU, "host_binding", return_value=hb_p1):
            cv_pa9 = BU.verify_cold_boot(bdf, plan_b_p, ws_p1, bank_cls=hw_p1.make_bank_cls())
        self.assertTrue(cv_pa9["passed"])
        self.assertIsNotNone(ST.get_global_pre_burn_recovery(ecid_p1), "PLANACK9: acked unrelated verify MUST NOT clear open fp64 recovery while asymmetric!")
        ST.clear_global_pre_burn_recovery(ecid_p1)
        ST.clear_global_recovery_ack(ecid_p1)

        # 6. T02 & T03 (real swap after read_bytes!) + TOCTOUCLI (swap after CLI BURN prompt!)
        ws_tc = ST.FleetWorkspace.open(self.root / "ws_r7_toctou")
        hw_tc = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_tc = hw_tc.make_bank_cls()
        s_tc = IN.intake_card_driverless(bdf, ws_tc, bank_cls=bcls_tc)
        ST.global_manual_exclusions_path(s_tc["ecid"]).unlink(missing_ok=True)
        p_tc = BU.create_combined_plan(s_tc, ws_tc, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        pp_tc = Path(p_tc["plan_path"])
        orig_bytes = pp_tc.read_bytes()
        tampered_plan = json.loads(orig_bytes.decode("utf-8"))
        tampered_plan["schema"] = "tampered-after-read-bytes"
        tampered_bytes = json.dumps(tampered_plan).encode("utf-8")
        orig_rb = Path.read_bytes
        def _swap_after_read_bytes(self_p):
            data = orig_rb(self_p)
            if str(self_p) == str(pp_tc):
                self_p.write_bytes(tampered_bytes)
            return data
        with mock.patch.object(Path, "read_bytes", _swap_after_read_bytes):
            res_tc = BU.execute_combined_burn(bdf, pp_tc, ws_tc, yes_burn=False, bank_cls=bcls_tc)
        self.assertEqual(res_tc["status"], "dry_run_ok", "T02/T03: execute_combined_burn must parse the exact plan_bytes it hashed!")
        # TOCTOUCLI: swap plan file during _confirm_tty -> execute_combined_burn MUST refuse!
        pp_tc.write_bytes(orig_bytes)
        p_tc2 = BU.create_combined_plan(s_tc, ws_tc, ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True))
        alt_bytes = Path(p_tc2["plan_path"]).read_bytes()
        def _swap_in_prompt(*_a, **_k):
            pp_tc.write_bytes(alt_bytes)
        import io as _io
        err_tc = _io.StringIO()
        with mock.patch.object(cimp_10g, "_confirm_tty", side_effect=_swap_in_prompt), \
             mock.patch.object(cimp_10g.sys, "stderr", err_tc):
            rc_tc = cimp_10g.main(["--state-dir", str(ws_tc.root), "burn", "--bdf", bdf, "--plan", str(pp_tc), "--yes-burn"])
        self.assertEqual(rc_tc, 1)
        self.assertIn("changed on disk", err_tc.getvalue())

        # 7. J05, J06, torn global journal + hold_cleared, non-object JSON line, K02/K03/K04 (0640/0604), stale 0666 tmp!
        ws_j = ST.FleetWorkspace.open(self.root / "ws_r7_j")
        ecid_j = "L777JRNL-W1-X2-Y3"
        gp = ST.global_journal_path(ecid_j)
        gp.parent.mkdir(parents=True, exist_ok=True)
        # J05: torn line followed by burn_done MUST STILL hold!
        gp.write_text('{"event": "ff_program_begin", "row": 300\n{"event": "ff_program_done", "utc": "2026-12-17T00:00:01Z"}\n', encoding="utf-8")
        self.assertIsNotNone(ws_j.get_partial_hold(ecid_j), "J05: burn_done MUST NOT forgive a torn journal line!")
        # J06: torn line followed by another valid event MUST STILL hold!
        gp.write_text('{"event": "ff_program_begin", "row": 300\n{"event": "info_note", "utc": "2026-12-17T00:00:02Z"}\n', encoding="utf-8")
        self.assertIsNotNone(ws_j.get_partial_hold(ecid_j), "J06: valid event MUST NOT forgive a torn journal line!")
        # Torn line + non-object JSON line followed by hold_cleared -> clears cleanly AND _last_global_hold_cleared_utc returns utc!
        gp.write_text(
            '{"event": "ff_program_begin", "row": 300\n123\n{"event": "hold_cleared", "utc": "2026-12-17T00:00:05Z"}\n',
            encoding="utf-8",
        )
        self.assertEqual(ST._last_global_hold_cleared_utc(ecid_j), "2026-12-17T00:00:05Z")
        self.assertIsNone(ws_j.get_partial_hold(ecid_j))
        # K02/K03/K04: 0640 and 0604 recovery ack tokens MUST be refused!
        for bad_mode in (0o640, 0o604, 0o660):
            ap = ST.set_global_recovery_ack(ecid_j, {"ecid": ecid_j, "plan_sha256": "e" * 64, "reason": "test"})
            ap.chmod(bad_mode)
            got_ak = ST.get_global_recovery_ack(ecid_j)
            self.assertIsInstance(got_ak, dict)
            self.assertIn("corrupt_recovery_ack_file", got_ak, f"K02-K04: mode {oct(bad_mode)} token MUST be refused!")
        ST.clear_global_recovery_ack(ecid_j)
        # Stale 0666 tmp file must NOT leak mode through atomic_write_json!
        t_out = self.root / "mode_check.json"
        stale_tmp = t_out.with_name(f".{t_out.name}.tmp.{os.getpid()}")
        stale_tmp.write_text("stale", encoding="utf-8")
        stale_tmp.chmod(0o666)
        ST.atomic_write_json(t_out, {"ok": True}, mode=0o600)
        self.assertEqual(stat.S_IMODE(t_out.stat().st_mode), 0o600)

    def test_stage7_een_dryrun_guards_and_verify_live(self) -> None:
        """Verifies EEN/InfoROM flash guards, verify-live targeting, and planted /opt/ten_gb refusal."""
        bdf = "0000:ee:1f.7"
        RealP = Path
        sysfs_z = self.root / "sysfs_z"
        self._make_fake_sysfs(sysfs_z, bdf, dev=0x20B5, sub=0x1585, cmd=0x0002)
        def _fp_z(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP(sysfs_z, *a[1:])
            if a and str(a[0]) == "/proc/modules":
                return RealP("/dev/null")
            if a and str(a[0]) == "/sys/module/nvidia":
                return sysfs_z / "_no_nv"
            return RealP(*a)

        rom_z = self.root / "z.rom"
        rom_z.write_bytes(b"\x55\xaa" + b"\x00" * 1022)
        fake_fl = self.root / "fake_fl_z"
        fake_fl.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 44)
        fake_fl.chmod(0o755)
        bk_z = self.root / "bk_z"
        bk_z.mkdir()
        (bk_z / "manifest.json").write_text("{}", encoding="utf-8")

        # 1. Z01 & Z02: stage7-flash forwards exact dry_run and enable_ecc flags into step 3 (_cmd_patch_inforom)!
        seen_s3: list[tuple[bool, bool]] = []
        def _cap_s3(a, **_kw):
            if not getattr(a, "preflight_only", False):
                seen_s3.append((bool(getattr(a, "dry_run", False)), bool(getattr(a, "enable_ecc", False))))
            return 0
        for dry_flag, ecc_flag in ((True, True), (False, False)):
            argv = [
                "stage7-flash", "--bdf", bdf, "--card", "c1", "--flasher", str(fake_fl),
                "--nvflash", str(fake_fl), "--rom", str(rom_z),
                "--backup-dir", str(bk_z), "--ifr-backup-dir", str(self.root / "ifr_z"),
            ]
            if dry_flag:
                argv.append("--dry-run")
            if ecc_flag:
                argv.append("--enable-ecc")
            ns = cimp_a100.build_parser().parse_args(argv)
            with mock.patch.object(cimp_a100, "_cmd_patch_inforom", side_effect=_cap_s3), \
                 mock.patch.object(cimp_a100, "_cmd_flash_vbios", return_value=0):
                self.assertEqual(cimp_a100._cmd_stage7_flash(ns), 0)
        self.assertEqual(seen_s3, [(True, True), (False, False)], "Z01/Z02: step 3 must preserve dry_run and enable_ecc!")

        # 2. Z38: patch-inforom --enable-ecc --dry-run MUST NOT flash InfoROM (0 write nvflash calls)!
        ifr_z = self.root / "ifr_z38"
        ifr_z.mkdir()
        nv_z38: list[list[str]] = []
        def _fake_nv38(cmd, **kw):
            nv_z38.append(list(cmd))
            if "--list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, " <0> A100 (10DE,20B5,10DE,1585) S:00,B:EE,D:1F,F:07\n", "")
            if "--save" in cmd:
                from test_red_a100 import _make_synthetic_ifr
                out_f = Path(cmd[cmd.index("--save") + 1])
                out_f.parent.mkdir(parents=True, exist_ok=True)
                out_f.write_bytes(_make_synthetic_ifr(include_een=False, include_ecc=False))
                return subprocess.CompletedProcess(cmd, 0, "Saved.\n", "")
            return subprocess.CompletedProcess(cmd, 0, "Flashed.\n", "")
        pi_ns = cimp_a100.build_parser().parse_args([
            "patch-inforom", "--bdf", bdf, "--nvflash", str(fake_fl),
            "--backup-dir", str(ifr_z), "--enable-ecc", "--dry-run",
        ])
        with mock.patch.object(cimp_a100, "Path", side_effect=_fp_z), \
             mock.patch.object(cimp_a100, "verify_flasher_elf", return_value=(True, "ok")), \
             mock.patch.object(cimp_a100, "_guard_live_20f1_inforom", return_value=None), \
             mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_nv38):
            self.assertEqual(cimp_a100._cmd_patch_inforom(pi_ns), 0)
        self.assertFalse(any("--flashinforom" in c for c in nv_z38),
                         f"Z38: patch-inforom --dry-run must NEVER invoke --flashinforom: {nv_z38}")

        # 3. Z29: non-ValueError OSError from _read_bar0_inforom_guard MUST raise ValueError (never proceed blind)!
        with mock.patch.object(cimp_a100, "_wake_pci_device_stdlib", return_value=None), \
             mock.patch.object(cimp_a100, "_read_bar0_inforom_guard", side_effect=OSError("resource0 EACCES")):
            with self.assertRaises(ValueError) as ctx_z29:
                cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20B5, subsys_device=0x1585)
        self.assertIn("cannot read bar0", str(ctx_z29.exception).lower())

        # 4. Z43: _check_live_device MUST refuse when nvidia driver is loaded!
        with mock.patch.object(cimp_a100, "check_driverless", return_value=(False, "nvidia loaded")), \
             mock.patch.object(cimp_a100, "Path", side_effect=_fp_z):
            with self.assertRaises(ValueError) as ctx_z43:
                cimp_a100._check_live_device(bdf, allowed_devices=(0x20B5,))
        self.assertIn("nvidia", str(ctx_z43.exception).lower())

        # 5. Z06 ("yes" rejected), Z08 (--dry-run returns before -6), Z13 (die-ID error refused with 0 nvflashk calls)!
        nv_fv: list[list[str]] = []
        def _fake_nv_fv(cmd, **kw):
            nv_fv.append(list(cmd))
            if "--list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, " <0> A100 (10DE,20B5,10DE,1585) S:00,B:EE,D:1F,F:07\n", "")
            return subprocess.CompletedProcess(cmd, 0, "Update successful.\n", "")
        base_fv_patches = [
            mock.patch.object(cimp_a100, "Path", side_effect=_fp_z),
            mock.patch.object(cimp_a100, "check_mmio_and_rebar", return_value=(True, "ok", {})),
            mock.patch.object(cimp_a100, "verify_target_rom", return_value={"ok": True, "device_id": "0x20B5", "version": "92.00.80.00.00", "license_placeholder": "OK", "sha256": "b" * 64}),
            mock.patch.object(cimp_a100, "verify_flasher_elf", return_value=(True, "ok")),
            mock.patch.object(cimp_a100, "verify_backup_dir", return_value={"ok": True, "die_id_sha256": "a" * 64, "files": {"stock_rom": {"path": str(rom_z), "sha256": "c" * 64}, "stock_ifr": {"path": str(rom_z), "sha256": "d" * 64}}}),
            mock.patch.object(cimp_a100, "die_id_sha256_from_snapshot", return_value="a" * 64),
            mock.patch.object(cimp_a100.sys.stdin, "isatty", return_value=True),
            mock.patch.object(cimp_a100.sys.stdout, "isatty", return_value=True),
            mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_nv_fv),
        ]
        # Z13: live die-ID read error (e.g. RWL DEBUGCTRL!=0) with --snapshot MUST refuse with 0 nvflashk calls!
        fv_z13 = cimp_a100.build_parser().parse_args([
            "flash-vbios", "--bdf", bdf, "--card", "c1", "--flasher", str(fake_fl),
            "--rom", str(rom_z), "--backup-dir", str(bk_z), "--snapshot", str(rom_z),
        ])
        with contextlib.ExitStack() as es:
            for mp in base_fv_patches:
                es.enter_context(mp)
            es.enter_context(mock.patch.object(cimp_a100, "read_live_die_id_sha256", side_effect=RuntimeError("DEBUGCTRL=0x2")))
            es.enter_context(mock.patch("builtins.input", return_value=f"FLASH VBIOS {bdf}"))
            self.assertNotEqual(cimp_a100._cmd_flash_vbios(fv_z13), 0, "Z13: die-ID read error must refuse!")
        self.assertEqual(nv_fv, [], "Z13: 0 nvflashk calls when die-ID read fails!")

        # Z06: typing "yes" MUST refuse with 0 -6 calls!
        nv_fv.clear()
        with contextlib.ExitStack() as es:
            for mp in base_fv_patches:
                es.enter_context(mp)
            es.enter_context(mock.patch.object(cimp_a100, "read_live_die_id_sha256", return_value="a" * 64))
            es.enter_context(mock.patch("builtins.input", return_value="yes"))
            self.assertNotEqual(cimp_a100._cmd_flash_vbios(fv_z13), 0, "Z06: typing yes must refuse!")
        self.assertFalse(any("-6" in c for c in nv_fv), "Z06: typing yes must NEVER invoke -6!")

        # Z08: flash-vbios --dry-run MUST return 0 with 0 -6 calls!
        nv_fv.clear()
        fv_z08 = cimp_a100.build_parser().parse_args([
            "flash-vbios", "--bdf", bdf, "--card", "c1", "--flasher", str(fake_fl),
            "--rom", str(rom_z), "--backup-dir", str(bk_z), "--snapshot", str(rom_z), "--dry-run",
        ])
        with contextlib.ExitStack() as es:
            for mp in base_fv_patches:
                es.enter_context(mp)
            es.enter_context(mock.patch.object(cimp_a100, "read_live_die_id_sha256", return_value="a" * 64))
            es.enter_context(mock.patch("builtins.input", return_value=f"FLASH VBIOS {bdf}"))
            self.assertEqual(cimp_a100._cmd_flash_vbios(fv_z08), 0, "Z08: dry-run must succeed cleanly!")
        self.assertFalse(any("-6" in c for c in nv_fv), "Z08: dry-run must NEVER invoke -6!")

        # 6. verify-live LOW: exact BDF matching + GA100 guard + multi-GA100 refusal without --bdf!
        fake_smi_bin = self.root / "vl_bin"
        fake_smi_bin.mkdir()
        (fake_smi_bin / "nvidia-smi").write_text(
            "#!/bin/sh\n"
            "echo '0, 00000000:01:00.0, NVIDIA L4, 0x27B810DE, 0x16EB10DE, 95.04, 23034, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n"
            "echo '1, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x158510DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n"
            "echo '2, 00000000:61:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x158510DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n",
            encoding="utf-8",
        )
        (fake_smi_bin / "nvidia-smi").chmod(0o755)
        stub_py_dir = self.root / "vl_stub_py"
        stub_py_dir.mkdir(exist_ok=True)
        (stub_py_dir / "sitecustomize.py").write_text(
            "import ctypes\n"
            "_orig_cdll = ctypes.CDLL\n"
            "class _StubCu:\n"
            "    class _Fn:\n"
            "        def __init__(self, cb): self._cb = cb; self.argtypes = None; self.restype = None\n"
            "        def __call__(self, *a): return self._cb(*a)\n"
            "    def __init__(self):\n"
            "        self.cuInit = self._Fn(lambda _f: 0)\n"
            "        self.cuDeviceGetByPCIBusId = self._Fn(lambda dev_p, _b: (setattr(dev_p._obj, 'value', 0) or 0))\n"
            "        def _get_bus(buf, _n, _d):\n"
            "            import os; val = os.environ.get('STUB_CUDA_BDF', '0000:41:00.0').encode()\n"
            "            buf.value = val; return 0\n"
            "        self.cuDeviceGetPCIBusId = self._Fn(_get_bus)\n"
            "        self.cuDeviceGetAttribute = self._Fn(lambda out_p, _attr, _d: (setattr(out_p._obj, 'value', 108) or 0))\n"
            "def _guarded_cdll(name, *a, **kw):\n"
            "    if 'libcuda' in str(name): return _StubCu()\n"
            "    return _orig_cdll(name, *a, **kw)\n"
            "ctypes.CDLL = _guarded_cdll\n",
            encoding="utf-8",
        )
        for _sn in ("libcuda.so.1", "libcuda.so", "libnvidia-ml.so.1", "libnvidia-ml.so"):
            (stub_py_dir / _sn).write_bytes(b"NOT_AN_ELF_STUB\n")
        vl_env = dict(os.environ, PATH=f"{fake_smi_bin}:{os.environ.get('PATH', '')}", PYTHONPATH=str(stub_py_dir), LD_LIBRARY_PATH=str(stub_py_dir))
        for arg_bdf, want_err in (
            ("", "multiple GA100"),
            ("01:00.0", "non-GA100"),
            ("41", "invalid --bdf format"),
            ("0000:71:00.0", "not found"),
        ):
            r_vl = subprocess.run(
                [sys.executable, "-c", cimp_a100.VERIFY_LIVE_PY, "1", "1", "0", arg_bdf],
                env=vl_env, capture_output=True, text=True, check=True,
            )
            d_vl = json.loads(r_vl.stdout.strip().splitlines()[-1])
            self.assertTrue(any(want_err in e for e in d_vl.get("errors") or []), f"verify-live({arg_bdf!r}) expected {want_err!r}, got {d_vl}")


    def test_burn_workspace_legacy_gate_and_ack_guards(self) -> None:
        """Workspace-only legacy pending_cold_verify gate enforcement,
        S21/S24, P04, ACKFP64B, B01/B02 (with /dev/gpcprobe mocked present), and C01-C05 (injected bank_cls)."""
        import cimp_10g
        bdf = "0000:ee:1f.7"

        # 1. Workspace-only legacy pending_cold_verify gate
        ws_l = ST.FleetWorkspace.open(self.root / "ws_r8_leg16")
        hw_l = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_l = hw_l.make_bank_cls()
        sl = IN.intake_card_driverless(bdf, ws_l, bank_cls=bcls_l)
        ecid_l = sl["ecid"]
        px = BU.create_combined_plan(sl, ws_l, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        pz = BU.create_combined_plan(
            sl, ws_l,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, include_nvlink=False),
            column_targets=(),
        )
        self.assertGreater(len(px["ff"]["records"]), 0)
        self.assertEqual(len(pz["ff"]["records"]), 0)
        for rec_r in px["ff"]["records"]:
            hw_l.rows[int(rec_r["row"])] = int(rec_r["record"])
        hw_l.regs[C.REG_DSOV] = 1
        hw_l.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw_l.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw_l.regs[C.OPT_REGS["gpc_disable"]] = 0x00
        for g_i in range(8):
            hw_l.regs[C.OPT_REGS[f"tpc_gpc{g_i}_disable"]] = 0x00
        hw_l.regs[C.OPT_REGS["disable_gen3_speed"]] = 0x00
        hw_l.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0x00
        hw_l.regs[C.REG_LNKCAP2] = 0x0000001E
        post_dump_ok = self.root / "leg16_post_dump.json"
        post_dump_ok.write_text(json.dumps({"rows_512": [f"0x{hw_l.rows[r]:08X}" for r in range(C.ROW_COUNT)]}), encoding="utf-8")
        hb_next = dict(ST.host_binding(), boot_id="next-boot-leg16")

        def _set_ws_only_gate(details: dict, *, boot_id: str = "old-boot-leg16") -> None:
            ST.clear_pending_cold_verify(ecid_l)
            rec_c = ws_l.load_card(ecid_l)
            rec_c["pending_cold_verify"] = {
                "ecid": ecid_l,
                "kind": "ff_burn",
                "boot_id": boot_id,
                "details": details,
            }
            ws_l.save_card(ecid_l, rec_c)

        # 1a. Workspace-only legacy gate must not be cleared by verifying unrelated passing no-op plan Z,
        # and subsequent FF burn MUST be refused with 0 writes! (Non-vacuous: assert cv_z["passed"] is True!)
        pz_match = json.loads(Path(pz["plan_path"]).read_text(encoding="utf-8"))
        pz_match["ff"]["summary"]["devida_after"] = "0x20F1"
        pz_match["ff"]["summary"]["fbp_after"] = px["ff"]["summary"]["fbp_after"]
        pz_match["ff"]["targets"] = {}
        pz_match_p = self.root / "leg16_pz_passing.json"
        pz_match_p.write_text(json.dumps(pz_match), encoding="utf-8")
        _set_ws_only_gate({
            "plan_path": str(px["plan_path"]),
            "ff_burned": len(px["ff"]["records"]),
            "column_burned": 0,
            "post_dump_path": str(post_dump_ok),
        })
        self.assertIsNone(ST.get_pending_cold_verify(ecid_l))
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            cv_z = BU.verify_cold_boot(bdf, pz_match_p, ws_l, bank_cls=bcls_l)
        self.assertTrue(cv_z["passed"], f"Section 1a must be non-vacuous (Z verify passes): {cv_z}")
        self.assertFalse(cv_z["gate_cleared"], "Section 1a: Z must NOT clear workspace-only gate!")
        self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), "workspace-only gate cleared by no-op Z!")
        hw_l.cmd_writes.clear()
        with self.assertRaises((B.HardwareError, RuntimeError)):
            BU.execute_combined_burn(bdf, Path(px["plan_path"]), ws_l, yes_burn=True, bank_cls=bcls_l)
        self.assertEqual(len(hw_l.cmd_writes), 0, "burn must be blocked while workspace-only gate persists!")

        # 1b. L10 / L15: same basename in another directory with same ff/col counts + matching post_dump MUST NOT clear!
        alt_dir = self.root / "alt_leg_dir"
        alt_dir.mkdir(exist_ok=True)
        alt_px = alt_dir / Path(px["plan_path"]).name
        alt_px.write_bytes(Path(px["plan_path"]).read_bytes())
        _set_ws_only_gate({
            "plan_path": str(px["plan_path"]),
            "ff_burned": len(px["ff"]["records"]),
            "column_burned": 0,
            "post_dump_path": str(post_dump_ok),
        })
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            BU.verify_cold_boot(bdf, alt_px, ws_l, bank_cls=bcls_l)
        self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), "L10/L15: wrong dir with same basename must not clear!")

        # 1c. L16: empty gate plan_path MUST NOT clear!
        _set_ws_only_gate({
            "plan_path": "",
            "ff_burned": len(px["ff"]["records"]),
            "column_burned": 0,
            "post_dump_path": str(post_dump_ok),
        })
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            BU.verify_cold_boot(bdf, Path(px["plan_path"]), ws_l, bank_cls=bcls_l)
        self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), "L16: empty plan_path must not clear!")

        # 1d. L11 / L13: gate_ff_raw > plan_ff_cnt MUST NOT clear!
        _set_ws_only_gate({
            "plan_path": str(px["plan_path"]),
            "ff_burned": len(px["ff"]["records"]) + 1,
            "column_burned": 0,
            "post_dump_path": str(post_dump_ok),
        })
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            BU.verify_cold_boot(bdf, Path(px["plan_path"]), ws_l, bank_cls=bcls_l)
        self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), "L11/L13: gate_ff_raw > plan_ff_cnt must not clear!")

        # 1e. L12 / L17: plan with 1 already_satisfied column op (0 active) vs gate column_burned=1 MUST NOT clear!
        px_sat = json.loads(Path(px["plan_path"]).read_text(encoding="utf-8"))
        px_sat["column"]["ops"] = [{"name": "ecc_dram_pri", "row": 6, "mask": 1 << 28, "already_satisfied": True}]
        px_sat_p = self.root / "leg_sat_plan.json"
        px_sat_p.write_text(json.dumps(px_sat), encoding="utf-8")
        _set_ws_only_gate({
            "plan_path": str(px_sat_p),
            "ff_burned": len(px_sat["ff"]["records"]),
            "column_burned": 1,
            "post_dump_path": str(post_dump_ok),
        })
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            BU.verify_cold_boot(bdf, px_sat_p, ws_l, bank_cls=bcls_l)
        self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), "L12/L17: already_satisfied col op must not satisfy column_burned=1!")

        # 1f. L18: boolean ff_burned=True when plan has 1 FF record MUST NOT clear!
        px_one = json.loads(Path(px["plan_path"]).read_text(encoding="utf-8"))
        px_one["ff"]["records"] = px_one["ff"]["records"][:1]
        px_one_p = self.root / "leg_one_plan.json"
        px_one_p.write_text(json.dumps(px_one), encoding="utf-8")
        _set_ws_only_gate({
            "plan_path": str(px_one_p),
            "ff_burned": True,
            "column_burned": 0,
            "post_dump_path": str(post_dump_ok),
        })
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            BU.verify_cold_boot(bdf, px_one_p, ws_l, bank_cls=bcls_l)
        self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), "L18: bool ff_burned=True must not clear!")

        # 1g. LEGOVR: mismatched post_dump_path OR symlinked post_dump_path MUST FAIL and NOT clear!
        bad_pd = self.root / "leg16_bad_post_dump.json"
        bad_rows = [f"0x{hw_l.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        bad_rows[250] = "0xDEADBEEF"
        bad_pd.write_text(json.dumps({"rows_512": bad_rows}), encoding="utf-8")
        sym_pd = self.root / "leg16_sym_post_dump.json"
        os.symlink(str(post_dump_ok), str(sym_pd))
        for pd_case in (bad_pd, sym_pd):
            _set_ws_only_gate({
                "plan_path": str(px["plan_path"]),
                "ff_burned": len(px["ff"]["records"]),
                "column_burned": 0,
                "post_dump_path": str(pd_case),
            })
            with mock.patch.object(ST, "host_binding", return_value=hb_next), \
                 mock.patch.object(BU, "host_binding", return_value=hb_next):
                cv_bad = BU.verify_cold_boot(bdf, Path(px["plan_path"]), ws_l, bank_cls=bcls_l)
            self.assertFalse(cv_bad["passed"], f"LEGOVR: {pd_case.name} must fail verify!")
            self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), f"LEGOVR: {pd_case.name} must not clear gate!")
        # LEGOVR direct: missing/empty gate post_dump_path OR explicit caller post_dump_path overriding gate bad_pd MUST NOT clear!
        for pd_val, caller_pd in (("", None), (str(self.root / "missing_pd.json"), None), (str(bad_pd), post_dump_ok)):
            _set_ws_only_gate({
                "plan_path": str(px["plan_path"]),
                "ff_burned": len(px["ff"]["records"]),
                "column_burned": 0,
                "post_dump_path": pd_val,
            })
            with mock.patch.object(ST, "host_binding", return_value=hb_next), \
                 mock.patch.object(BU, "host_binding", return_value=hb_next):
                BU.verify_cold_boot(bdf, Path(px["plan_path"]), ws_l, post_dump_path=caller_pd, bank_cls=bcls_l)
            self.assertIsNotNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), f"LEGOVR: gate post_dump={pd_val!r} must not clear!")

        # 1h. Legitimate legacy workspace-gate verify: column_burned=None + exact path + ff_burned + post_dump_path passes & clear!
        _set_ws_only_gate({
            "plan_path": str(px["plan_path"]),
            "ff_burned": len(px["ff"]["records"]),
            "column_burned": None,
            "post_dump_path": str(post_dump_ok),
        })
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            cv_ok = BU.verify_cold_boot(bdf, Path(px["plan_path"]), ws_l, bank_cls=bcls_l)
        self.assertTrue(cv_ok["passed"], f"legitimate legacy workspace gate must pass: {cv_ok}")
        self.assertIsNone(ws_l.load_card(ecid_l).get("pending_cold_verify"), "legitimate legacy workspace gate must clear!")

        # 1i. LEGWS: modern workspace-only gate WITH plan_sha256 (host-global wiped) MUST refuse wrong plan Z!
        _set_ws_only_gate({
            "plan_path": str(px["plan_path"]),
            "plan_sha256": ST.sha256_file(Path(px["plan_path"])),
            "ff_burned": len(px["ff"]["records"]),
            "column_burned": 0,
        })
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            with self.assertRaises(B.HardwareError, msg="LEGWS: workspace-only modern gate must refuse mismatched plan Z!"):
                BU.verify_cold_boot(bdf, Path(pz["plan_path"]), ws_l, bank_cls=bcls_l)
        ws_l.clear_cold_verify(ecid_l, summary={})

        # 2. S21 / S24: acked garbled DEVIDA=0x0000 card with live sysfs PCI device 0x20B5 MUST refuse with 0 writes!
        ws_s21 = ST.FleetWorkspace.open(self.root / "ws_r8_s21")
        hw_s21 = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_s21 = hw_s21.make_bank_cls()
        sn_s21 = IN.intake_card_driverless(bdf, ws_s21, bank_cls=bcls_s21)
        ecid_s21 = sn_s21["ecid"]
        pre_rows_s21 = [f"0x{hw_s21.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        hw_s21.rows[254] = 0x00010301
        hw_s21.regs[C.OPT_REGS["devida"]] = 0x0000
        ST.set_global_pre_burn_recovery(
            ecid_s21,
            pre_burn_rows_512=pre_rows_s21,
            planned_ff_records=[{"row": 254, "record": 0x00000301}],
            planned_col_ops=[],
            plan_path="/tmp/orig_s21.json",
            plan_sha256="1" * 64,
        )
        sn_s21_garb = IN.intake_card_driverless(bdf, ws_s21, bank_cls=bcls_s21)
        p_s21 = BU.create_combined_plan(
            sn_s21_garb, ws_s21,
            ff_opts=FP.FFPlanOptions(rebrand="a100-40g"),
            acknowledge_partial_recovery=True,
            recovery_reason="verified garbled devida row",
        )
        sdir_20b5 = self.root / "sysfs_s21_20b5"
        self._make_fake_sysfs(sdir_20b5, bdf, dev=0x20B5, sub=0x1557, cmd=0x0002)
        hw_s21.cmd_writes.clear()
        with mock.patch.object(BU, "sysfs_pci_device_dir", lambda b, _sd=sdir_20b5, **_kw: _sd / B.normalize_bdf(b)), \
             mock.patch.object(B, "sysfs_pci_device_dir", lambda b, _sd=sdir_20b5, **_kw: _sd / B.normalize_bdf(b)):
            with self.assertRaises((RuntimeError, B.HardwareError), msg="S21/S24: sysfs 0x20B5 != garbled DEVIDA 0x0000 must refuse!"):
                BU.execute_combined_burn(bdf, Path(p_s21["plan_path"]), ws_s21, yes_burn=True, bank_cls=bcls_s21)
        self.assertEqual(len(hw_s21.cmd_writes), 0, "S21/S24: 0 writes when live sysfs != garbled live DEVIDA!")

        ST.clear_global_pre_burn_recovery(ecid_s21)
        ST.clear_global_recovery_ack(ecid_s21)

        # 3. P04: verify with symmetric FP64 + garbled ECC RED + plan-file recovery_ack on plan B under token A MUST NOT clear recovery!
        ws_p04 = ST.FleetWorkspace.open(self.root / "ws_r8_p04")
        hw_p04 = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, fbp_def=0x600)
        hw_p04.rows[6] = 0x00000000
        hw_p04.rows[7] = 0x00000000
        bcls_p04 = hw_p04.make_bank_cls()
        sn_p04 = IN.intake_card_driverless(bdf, ws_p04, bank_cls=bcls_p04)
        ecid_p04 = sn_p04["ecid"]
        pre_p04 = [f"0x{hw_p04.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        hw_p04.rows[7] = (1 << 28) | 0x00000001
        ST.set_global_pre_burn_recovery(
            ecid_p04,
            pre_burn_rows_512=pre_p04,
            planned_ff_records=[],
            planned_col_ops=[{"row": 6, "delta": 1 << 28}],
            plan_path="/tmp/orig_p04.json",
            plan_sha256="2" * 64,
        )
        sn_p04_g = IN.intake_card_driverless(bdf, ws_p04, bank_cls=bcls_p04)
        pa_p04 = BU.create_combined_plan(
            sn_p04_g, ws_p04,
            ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, include_nvlink=False),
            column_targets=(),
            acknowledge_partial_recovery=True,
            recovery_reason="plan A acked garble",
        )
        pb_obj = json.loads(Path(pa_p04["plan_path"]).read_text(encoding="utf-8"))
        pb_obj["note_for_distinct_sha"] = "plan-B-forged-ack"
        pb_p04_path = self.root / "plan_b_p04.json"
        pb_p04_path.write_text(json.dumps(pb_obj, indent=2), encoding="utf-8")
        pb_sha = ST.sha256_file(pb_p04_path)
        self.assertNotEqual(pb_sha, ST.sha256_file(Path(pa_p04["plan_path"])))
        ST.set_pending_cold_verify(
            ecid_p04,
            {"ecid": ecid_p04, "kind": "ff_burn", "boot_id": "old-p04", "details": {"plan_path": str(pb_p04_path), "plan_sha256": pb_sha, "ff_burned": 1, "column_burned": 0}},
        )
        hw_p04.regs[C.REG_DSOV] = 1
        with mock.patch.object(ST, "host_binding", return_value=hb_next), \
             mock.patch.object(BU, "host_binding", return_value=hb_next):
            BU.verify_cold_boot(bdf, pb_p04_path, ws_p04, bank_cls=bcls_p04)
        self.assertIsNotNone(
            ST.get_global_pre_burn_recovery(ecid_p04),
            "P04: verifying plan B with copied recovery_ack under plan A token MUST NOT clear host-global recovery!",
        )

        ST.clear_global_pre_burn_recovery(ecid_p04)
        ST.clear_global_recovery_ack(ecid_p04)
        ST.clear_pending_cold_verify(ecid_p04)

        # 4. ACKFP64B: pre-existing PRI-only bit 27 + ECC bit-28 mismatch on row 7 MUST NOT set allow_fp64_resume!
        ws_fp = ST.FleetWorkspace.open(self.root / "ws_r8_ackfp64b")
        hw_fp = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, fbp_def=0x600)
        hw_fp.rows[6] = 1 << 27
        hw_fp.rows[7] = 0
        pre_fp = [f"0x{hw_fp.rows[r]:08X}" for r in range(C.ROW_COUNT)]
        ecid_fp = "L888ACKFP64B-W1-X1-Y1"
        ST.set_global_pre_burn_recovery(
            ecid_fp,
            pre_burn_rows_512=pre_fp,
            planned_ff_records=[],
            planned_col_ops=[{"row": 6, "delta": 1 << 28}, {"row": 7, "delta": 1 << 28}],
            plan_path="/tmp/ecc_only.json",
            plan_sha256="3" * 64,
        )
        live_fp = dict(hw_fp.rows)
        live_fp[7] = (1 << 28) | 0x2
        rs_fp = BU._check_partial_recovery_state(
            ecid_fp, live_fp, ws=ws_fp,
            acknowledge_partial_recovery=True, recovery_reason="ecc garble only",
        )
        self.assertFalse(rs_fp["allow_fp64_resume"], "ACKFP64B: row 7 bit-28 mismatch must NOT enable allow_fp64_resume!")

        # 5. B01 / B02: GpcProbeBank domain check with /dev/gpcprobe mocked present!
        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("os.open", side_effect=AssertionError("must not open /dev/gpcprobe on non-zero domain!")):
            with self.assertRaises(B.HardwareError, msg="B01/B02: non-zero domain 0001:00:00.0 must refuse!"):
                B.GpcProbeBank("0001:00:00.0")
        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("os.open", side_effect=PermissionError("opened_ok")) as m_open:
            with self.assertRaises(PermissionError):
                B.GpcProbeBank("0000:01:00.0")
            self.assertEqual(m_open.call_count, 1, "B02: domain 0000 with bus 01 must NOT be refused as non-zero domain!")

        # 6. C01-C05: CLI TOCTOU with injected fake bank_cls (0 writes even when bank works cleanly!)
        ws_tc = ST.FleetWorkspace.open(self.root / "ws_r8_toctou")
        hw_tc = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_tc = hw_tc.make_bank_cls()
        sn_tc = IN.intake_card_driverless(bdf, ws_tc, bank_cls=bcls_tc)
        p_tc = BU.create_combined_plan(sn_tc, ws_tc, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        p_tc_path = Path(p_tc["plan_path"])
        orig_bytes = p_tc_path.read_bytes()
        def _tamper_on_prompt(_prompt):
            p_tc_path.write_bytes(orig_bytes + b" ")
            return f"BURN 10G {sn_tc['ecid']}"
        orig_ecb = BU.execute_combined_burn
        def _ecb_with_fake_bank(*a, **kw):
            kw.setdefault("bank_cls", bcls_tc)
            return orig_ecb(*a, **kw)
        hw_tc.cmd_writes.clear()
        with mock.patch.object(cimp_10g, "execute_combined_burn", side_effect=_ecb_with_fake_bank), \
             mock.patch.object(cimp_10g.sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=_tamper_on_prompt):
            args_tc = cimp_10g.build_parser().parse_args([
                "--state-dir", str(ws_tc.root), "burn", "--bdf", bdf, "--plan", str(p_tc_path), "--yes-burn",
            ])
            with self.assertRaises(B.HardwareError) as ctx_tc:
                cimp_10g._cmd_burn(args_tc)
        self.assertIn("changed on disk", str(ctx_tc.exception), f"C01-C05 must fail specifically on TOCTOU SHA mismatch: {ctx_tc.exception}")
        self.assertEqual(len(hw_tc.cmd_writes), 0, "C01/C02/C03/C05: CLI TOCTOU must abort with 0 fuse writes!")
        p_tc_path.write_bytes(orig_bytes)
        real_sha = ST.sha256_bytes(orig_bytes)
        fake_prefix_sha = real_sha[:4] + ("0" if real_sha[4] != "0" else "1") + real_sha[5:]
        hw_tc.cmd_writes.clear()
        with self.assertRaises(B.HardwareError, msg="C04: SHA mismatch sharing 4-char prefix must refuse!"):
            BU.execute_combined_burn(
                bdf, p_tc_path, ws_tc, yes_burn=True, bank_cls=bcls_tc, expected_plan_sha256=fake_prefix_sha,
            )
        self.assertEqual(len(hw_tc.cmd_writes), 0, "C04: 0 writes on 4-char-prefix-colliding SHA mismatch!")

    def test_a100_syspath_een_guards_and_verify_live_ssh(self) -> None:
        """Verifies staged cimp_a100 and planted ten_gb refusal across inforom, bridge-check, and blackbox,
        Z12 (no snapshot + no backup die ID), V15/V16 (verify-live SSH --bdf forwarding + quoting),
        V17 (nvidia-smi -i uses target[0], not rows[0]), and malformed nvidia-smi row handling."""
        bdf = "0000:ee:1f.7"

        # 1. S01 / S02: staged copy at <tmp>/fake_opt/a100-kit/cimp_a100.py with planted <tmp>/fake_opt/ten_gb/state.py
        fake_opt = self.root / "fake_opt"
        kit_dir = fake_opt / "a100-kit"
        planted_dir = fake_opt / "ten_gb"
        kit_dir.mkdir(parents=True)
        planted_dir.mkdir(parents=True)
        sentinel_f = self.root / "planted_ten_gb_executed.txt"
        (planted_dir / "__init__.py").write_text("", encoding="utf-8")
        (planted_dir / "state.py").write_text(
            f"from pathlib import Path\nPath({str(sentinel_f)!r}).write_text('HIJACKED')\n"
            "active_volatile_probe_taint = lambda: None\n"
            "find_unmatched_journal_begin = lambda _e: None\n"
            "get_burn_in_progress = lambda _e: None\n"
            "get_global_partial_hold = lambda _e: None\n",
            encoding="utf-8",
        )
        (planted_dir / "a100_vbios.py").write_text(
            f"from pathlib import Path\nPath({str(sentinel_f)!r}).write_text('HIJACKED_BRIDGE')\n"
            "inspect_pci_bridge_readiness = lambda _b, **_kw: {'ready': True}\n"
            "repair_pci_bridge_for_flash = lambda _b, execute=False: {'ready': True}\n"
            "restore_pci_bridge_after_flash = lambda _b, _v, execute=False: {'ready': True}\n",
            encoding="utf-8",
        )
        (planted_dir / "inforom.py").write_text(
            f"from pathlib import Path\nPath({str(sentinel_f)!r}).write_text('HIJACKED_BBX')\n"
            "decode_blackbox_bytes = lambda _b, **_kw: {'objects': {}}\n"
            "read_blackbox_live = lambda _b, **_kw: {'objects': {}}\n",
            encoding="utf-8",
        )
        staged_a100 = kit_dir / "cimp_a100.py"
        staged_a100.write_text((REPO / "tools/cimp/cimp_a100.py").read_text(encoding="utf-8"), encoding="utf-8")
        probe_s01 = (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('staged_a100', {str(staged_a100)!r})\n"
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
            "mod._read_bar0_inforom_guard = lambda _b, need_ecid=False: {'gfw_raw': 0x3ff, 'r6': 1<<28, 'r7': 1<<28, 'opt_ecc': 1, 'live_sw': [], 'ecid_human': 'L1-W1-X1-Y1'}\n"
            "failed_inf = False\n"
            "try:\n"
            "    mod._guard_live_20f1_inforom('0000:01:00.0', enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)\n"
            "except ValueError:\n"
            "    failed_inf = True\n"
            "assert failed_inf, 'S01/S02: inforom guard must refuse when staged outside tools/cimp!'\n"
            "rc_br = mod.main(argv=['bridge-check', '--bdf', '0000:01:00.0'])\n"
            "assert rc_br != 0, 'bridge-check must refuse outside tools/cimp!'\n"
            "rc_bb = mod.main(argv=['blackbox', '--bdf', '0000:01:00.0'])\n"
            "assert rc_bb != 0, 'blackbox must refuse outside tools/cimp!'\n"
        )
        r_s01 = subprocess.run([sys.executable, "-I", "-c", probe_s01], capture_output=True, text=True)
        self.assertEqual(r_s01.returncode, 0, f"S01/S02 probe failed: {r_s01.stdout}\n{r_s01.stderr}")
        self.assertFalse(sentinel_f.exists(), "S01/S02: planted /opt/ten_gb module MUST NEVER execute!")

        # 2. Z12: flash-vbios with NO --snapshot and backup dir lacking die_id_sha256 MUST refuse with 0 nvflashk calls!
        RealP = Path
        sysfs_z12 = self.root / "sysfs_z12"
        self._make_fake_sysfs(sysfs_z12, bdf, dev=0x20B5, sub=0x1557, cmd=0x0002)
        rom_z12 = self.root / "rom_z12.rom"
        rom_z12.write_bytes(b"\x55\xaa" + b"\x00" * 1022)
        bk_z12 = self.root / "bk_z12"
        bk_z12.mkdir()
        fl_z12 = self.root / "nvflashk_z12"
        fl_z12.write_bytes(b"\x7fELF" + b"\x00" * 60)
        fl_z12.chmod(0o755)
        nv_z12: list[list[str]] = []
        def _fp_z12(*a):
            if a and str(a[0]) == "/sys/bus/pci/devices":
                return RealP(sysfs_z12, *a[1:])
            if a and str(a[0]) == "/proc/modules":
                return RealP("/dev/null")
            if a and str(a[0]) == "/sys/module/nvidia":
                return sysfs_z12 / "_no_nv"
            return RealP(*a)
        fv_z12 = cimp_a100.build_parser().parse_args([
            "flash-vbios", "--bdf", bdf, "--card", "c1", "--flasher", str(fl_z12),
            "--rom", str(rom_z12), "--backup-dir", str(bk_z12),
        ])
        def _fake_nv_z12(cmd, **kw):
            c = [str(x) for x in cmd]
            nv_z12.append(c)
            if "--list" in c:
                return mock.Mock(returncode=0, stdout=" <0> NVIDIA A100 80GB PCIe (10DE,20B5,10DE,1585) S:00,B:EE,D:1F,F:07\n", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(cimp_a100, "Path", side_effect=_fp_z12), \
             mock.patch.object(cimp_a100, "check_mmio_and_rebar", return_value=(True, "ok", {})), \
             mock.patch.object(cimp_a100, "verify_target_rom", return_value={"ok": True, "device_id": "0x20B5", "version": "92.00.80.00.00", "license_placeholder": "OK", "sha256": "b" * 64}), \
             mock.patch.object(cimp_a100, "verify_flasher_elf", return_value=(True, "ok")), \
             mock.patch.object(cimp_a100, "verify_backup_dir", return_value={"ok": True, "die_id_sha256": "", "files": {"stock_rom": {"path": str(rom_z12), "sha256": "c" * 64}, "stock_ifr": {"path": str(rom_z12), "sha256": "d" * 64}}}), \
             mock.patch.object(cimp_a100, "read_live_die_id_sha256", return_value=""), \
             mock.patch.object(cimp_a100.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(cimp_a100.sys.stdout, "isatty", return_value=True), \
             mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_nv_z12), \
             mock.patch("builtins.input", return_value=f"FLASH VBIOS {bdf}"):
            self.assertNotEqual(cimp_a100._cmd_flash_vbios(fv_z12), 0, "Z12: missing expected die-ID must refuse!")
        self.assertFalse(any("-6" in c for c in nv_z12), f"Z12: 0 -6 calls when expected die-ID is missing! got {nv_z12}")

        # 3. V15 / V16: verify-live over SSH forwards --bdf AND shlex.quote-escapes it!
        ssh_cmds: list[list[str]] = []
        fake_cimp = mock.Mock()
        fake_cimp.resolve.return_value = ({"bench_host": "bench.test", "bench_py": "python3"}, {}, {"a1": {"bdf": "0000:41:00.0"}})
        fake_cimp.bench_env.return_value = (True, {"PATH": "/usr/bin"}, ["-o", "BatchMode=yes"])
        def _fake_ssh_vl(cmd, **kw):
            ssh_cmds.append(list(cmd))
            rep = {
                "ok": True, "errors": [], "info": {
                    "index": 1, "bdf": "0000:61:00.0", "name": "NVIDIA A100 80GB PCIe",
                    "pci_device_id": "0x20B510DE", "memory_mib": 81920, "pcie_gen_cur": "4",
                    "pcie_gen_max": "4", "ecc_current": "Enabled", "ecc_pending": "Enabled",
                    "bar1_mib": 131072, "sm_count": 108, "new_xids": [], "ecc_uncorr_dram_post": "0",
                    "ecc_uncorr_sram_post": "0", "remapped_fail": "No",
                }, "sweep": None,
            }
            return mock.Mock(returncode=0, stdout=json.dumps(rep), stderr="")
        for raw_bdf, want_substr in (
            ("0000:61:00.0", "0000:61:00.0"),
            ("0000:41:00.0;id", "'0000:41:00.0;id'"),
        ):
            ssh_cmds.clear()
            a_vl = cimp_a100.build_parser().parse_args(["verify-live", "--bdf", raw_bdf, "--no-sweep", "--json"])
            with mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_ssh_vl):
                cimp_a100._cmd_verify_live(a_vl, cimp_mod=fake_cimp, profile="default")
            self.assertEqual(len(ssh_cmds), 1)
            remote_sh = ssh_cmds[0][-1]
            self.assertIn(want_substr, remote_sh, f"V15/V16: expected {want_substr!r} in remote SSH cmd: {remote_sh}")

        # 4. V17 + malformed row: nvidia-smi -i uses target[0] (GPU 1), NOT rows[0] (GPU 0 L4), with stubbed libcuda!
        v17_bin = self.root / "v17_bin"
        v17_bin.mkdir()
        smi_log = self.root / "v17_smi_calls.log"
        (v17_bin / "nvidia-smi").write_text(
            "#!/bin/sh\n"
            f"echo \"$*\" >> {shlex.quote(str(smi_log))}\n"
            "case \"$*\" in\n"
            "  *--query-gpu=index,pci.bus_id*)\n"
            "    echo '0, 00000000:01:00.0, NVIDIA L4, 0x27B810DE, 0x16EB10DE, 95.04, 23034, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n"
            "    echo '1, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x158510DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No'\n"
            "    exit 0 ;;\n"
            "  *ecc.errors.uncorrected*)\n"
            "    case \"$*\" in *-i\\ 0*) echo '99, 99, 0, 0, 0, 0, No';; *) echo '0, 0, 0, 0, 0, 0, No';; esac; exit 0 ;;\n"
            "  *-i\\ 0*\\ -q) echo '    BAR1 Memory Usage'; echo '        Total                             : 256 MiB'; exit 0 ;;\n"
            "  *-i\\ 1*\\ -q) echo '    BAR1 Memory Usage'; echo '        Total                             : 131072 MiB'; exit 0 ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        (v17_bin / "nvidia-smi").chmod(0o755)
        (v17_bin / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (v17_bin / "dmesg").chmod(0o755)
        stub_dir = self.root / "v17_stub_py"
        stub_dir.mkdir()
        (stub_dir / "sitecustomize.py").write_text(
            "import ctypes\n"
            "_orig_cdll = ctypes.CDLL\n"
            "class _StubCu:\n"
            "    class _Fn:\n"
            "        def __init__(self, cb): self._cb = cb; self.argtypes = None; self.restype = None\n"
            "        def __call__(self, *a): return self._cb(*a)\n"
            "    def __init__(self):\n"
            "        self.cuInit = self._Fn(lambda _f: 0)\n"
            "        self.cuDeviceGetByPCIBusId = self._Fn(lambda dev_p, _b: (setattr(dev_p._obj, 'value', 0) or 0))\n"
            "        def _get_bus(buf, _n, _d):\n"
            "            buf.value = b'0000:41:00.0'; return 0\n"
            "        self.cuDeviceGetPCIBusId = self._Fn(_get_bus)\n"
            "        self.cuDeviceGetAttribute = self._Fn(lambda out_p, _attr, _d: (setattr(out_p._obj, 'value', 108) or 0))\n"
            "def _guarded_cdll(name, *a, **kw):\n"
            "    if 'libcuda' in str(name): return _StubCu()\n"
            "    return _orig_cdll(name, *a, **kw)\n"
            "ctypes.CDLL = _guarded_cdll\n",
            encoding="utf-8",
        )
        for _sn in ("libcuda.so.1", "libcuda.so", "libnvidia-ml.so.1", "libnvidia-ml.so"):
            (stub_dir / _sn).write_bytes(b"NOT_AN_ELF_STUB\n")
        v17_env = dict(os.environ, PATH=f"{v17_bin}:{os.environ.get('PATH', '')}", PYTHONPATH=str(stub_dir), LD_LIBRARY_PATH=str(stub_dir))
        r_v17 = subprocess.run(
            [sys.executable, "-c", cimp_a100.VERIFY_LIVE_PY, "1", "1", "0", "0000:41:00.0"],
            env=v17_env, capture_output=True, text=True, check=True,
        )
        d_v17 = json.loads(r_v17.stdout.strip().splitlines()[-1])
        g_v17 = d_v17.get("checks") or {}
        self.assertEqual(g_v17.get("index"), 1, f"V17 unexpected payload: {d_v17}")
        self.assertEqual(g_v17.get("bar1_mib"), 131072, f"V17: BAR1 must come from target GPU 1, not rows[0]! got {d_v17}")
        self.assertEqual(g_v17.get("ecc_uncorr_dram_post"), "0", f"V17: post-ECC must come from GPU 1, got {d_v17}")
        self.assertNotIn("-i 0", smi_log.read_text(encoding="utf-8"), "V17: nvidia-smi must NEVER query rows[0] (GPU 0 L4)!")

        # 5. Malformed / "Unable to determine the device handle" nvidia-smi row handled cleanly (no crash)
        bad_smi_bin = self.root / "bad_smi_bin"
        bad_smi_bin.mkdir()
        (bad_smi_bin / "nvidia-smi").write_text(
            "#!/bin/sh\necho 'Unable to determine the device handle for GPU 0000:41:00.0: Unknown Error'\n",
            encoding="utf-8",
        )
        (bad_smi_bin / "nvidia-smi").chmod(0o755)
        r_bad = subprocess.run(
            [sys.executable, "-c", cimp_a100.VERIFY_LIVE_PY, "1", "1", "0", "0000:41:00.0"],
            env=dict(os.environ, PATH=f"{bad_smi_bin}:{os.environ.get('PATH', '')}", PYTHONPATH=str(stub_dir)),
            capture_output=True, text=True, check=True,
        )
        d_bad = json.loads(r_bad.stdout.strip().splitlines()[-1])
        self.assertTrue(d_bad["errors"], f"Malformed nvidia-smi row must populate errors cleanly: {d_bad}")

    def test_burn_multiws_precedence_and_a100_verify_live_guards(self) -> None:
        """Burn recovery guards (F19, A11n, MULTIWS, PREC, F04, malformed legacy post-dump, verify-cold rc)
        and standalone A100 kit / verify-live guards with compiled fake libcuda.so.1 under python3 -I."""
        import argparse
        import cimp_10g
        import cimp_a100
        bdf = "0000:ee:1f.7"

        # 1. F19 (attack8b shape: pre row 6 already has bit 27=1, live row 6 has bit 27=1 + bit 28 mismatch)
        #    AND A11n (row 49 has bit-27 garble while row 6 bit 27=1, row 7 bit 27=0) -> allow_fp64_resume MUST be False!
        for case_name, mut_row, mut_mask, pre_r6_b27 in (
            ("F19_attack8b", 6, 1 << 28, True),
            ("A11n_row49_b27", 49, 1 << 27, True),
        ):
            ws_f = ST.FleetWorkspace.open(self.root / f"ws_r9_{case_name}")
            hw_f = FakeHardwareController(devida=0x20F1, devidb=0x20F1, dsov=0, fbp_def=0x600)
            if pre_r6_b27:
                hw_f.rows[6] |= (1 << 27)
            bcls_f = hw_f.make_bank_cls()
            sn_f = IN.intake_card_driverless(bdf, ws_f, bank_cls=bcls_f)
            ecid_f = sn_f["ecid"]
            ST.clear_global_pre_burn_recovery(ecid_f)
            ST.clear_global_recovery_ack(ecid_f)
            pre_rows_f = [f"0x{hw_f.rows[r]:08X}" for r in range(C.ROW_COUNT)]
            hw_f.rows[mut_row] ^= mut_mask
            # Planned delta is bit 29 so toggling bit 28 (or row 49 bit 27) is an UNEXPECTED mismatch
            # (clean_prefix=False), forcing _check_partial_recovery_state into _mm_touches_fp64_b27!
            ST.set_global_pre_burn_recovery(
                ecid_f,
                pre_burn_rows_512=pre_rows_f,
                planned_ff_records=[],
                planned_col_ops=[{"row": 6, "delta": 1 << 29}],
                plan_path=f"/tmp/{case_name}.json",
                plan_sha256="2" * 64,
            )
            IN.intake_card_driverless(bdf, ws_f, bank_cls=bcls_f)
            ST.clear_global_recovery_ack(ecid_f)
            rec_info = BU._check_partial_recovery_state(
                ecid_f, {r: hw_f.rows[r] for r in range(C.ROW_COUNT)},
                ws=ws_f,
                acknowledge_partial_recovery=True,
                recovery_reason=f"check {case_name}",
            )
            self.assertFalse(rec_info["clean_prefix"], f"{case_name}: mismatch must NOT be a clean prefix: {rec_info}")
            self.assertTrue(rec_info["acknowledged"], f"{case_name}: expected acknowledged=True: {rec_info}")
            self.assertFalse(
                rec_info["allow_fp64_resume"],
                f"{case_name}: must NOT set allow_fp64_resume (F19/A11n)! got {rec_info}",
            )
            ST.clear_global_pre_burn_recovery(ecid_f)
            ST.clear_global_recovery_ack(ecid_f)

        # 2. MULTIWS + PREC + F04 + malformed legacy post-dump + _cmd_verify_cold gate_cleared rc=1!
        ws_a = ST.FleetWorkspace.open(self.root / "ws_r9_multi_a")
        ws_b = ST.FleetWorkspace.open(self.root / "ws_r9_multi_b")
        hw_m = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_m = hw_m.make_bank_cls()
        sn_a = IN.intake_card_driverless(bdf, ws_a, bank_cls=bcls_m)
        ecid_m = sn_a["ecid"]
        IN.intake_card_driverless(bdf, ws_b, bank_cls=bcls_m)
        pm = BU.create_combined_plan(sn_a, ws_a, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        hb_b1 = dict(ST.host_binding(), boot_id="boot-multi-1")
        hb_b2 = dict(ST.host_binding(), boot_id="boot-multi-2")
        with mock.patch.object(ST, "host_binding", return_value=hb_b1), \
             mock.patch.object(BU, "host_binding", return_value=hb_b1):
            BU.execute_combined_burn(bdf, Path(pm["plan_path"]), ws_a, yes_burn=True, bank_cls=bcls_m)
        hw_m.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw_m.regs[C.REG_DSOV] = 1
        hw_m.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw_m.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw_m.regs[C.OPT_REGS["gpc_disable"]] = 0x00
        for g_i in range(8):
            hw_m.regs[C.OPT_REGS[f"tpc_gpc{g_i}_disable"]] = 0x00
        hw_m.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw_m.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw_m.regs[C.REG_LNKCAP2] = 0x1E

        # F04: workspace-only gate on SAME boot_id must refuse!
        g_saved = ST.get_pending_cold_verify(ecid_m)
        ST.clear_pending_cold_verify(ecid_m)
        with mock.patch.object(ST, "host_binding", return_value=hb_b1), \
             mock.patch.object(BU, "host_binding", return_value=hb_b1):
            with self.assertRaises(B.HardwareError, msg="F04: same boot_id on workspace-only gate must refuse!"):
                BU.verify_cold_boot(bdf, Path(pm["plan_path"]), ws_a, bank_cls=bcls_m)

        # PREC: conflicting global gate vs workspace gate must refuse naming both!
        ST.set_pending_cold_verify(ecid_m, {"kind": "ff_and_column", "boot_id": "boot-other-99", "details": {"plan_sha256": "a" * 64}})
        with mock.patch.object(ST, "host_binding", return_value=hb_b2), \
             mock.patch.object(BU, "host_binding", return_value=hb_b2):
            with self.assertRaises(B.HardwareError) as ctx_prec:
                BU.verify_cold_boot(bdf, Path(pm["plan_path"]), ws_a, bank_cls=bcls_m)
        self.assertIn("conflicting host-global pending gate", str(ctx_prec.exception))

        # Restore global gate, clear from ws_b -> MULTIWS ledger prunes ws_a stale gate in BOTH verify & execute!
        ST.atomic_write_json(ST.pending_cold_verify_path(ecid_m), g_saved, mode=0o600)
        with mock.patch.object(ST, "host_binding", return_value=hb_b2), \
             mock.patch.object(BU, "host_binding", return_value=hb_b2):
            cv_b = BU.verify_cold_boot(bdf, Path(pm["plan_path"]), ws_b, bank_cls=bcls_m)
            self.assertTrue(cv_b["passed"] and cv_b["gate_cleared"])
            stale_ws_gate = dict(ws_a.load_card(ecid_m).get("pending_cold_verify") or {})
            self.assertTrue(stale_ws_gate)
            # 1) verify_cold_boot prunes stale ws_a gate via cleared ledger -> gate_clear_reason=="no_pending_gate"
            cv_a = BU.verify_cold_boot(bdf, Path(pm["plan_path"]), ws_a, bank_cls=bcls_m)
            self.assertTrue(cv_a["passed"] and cv_a["gate_cleared"])
            self.assertEqual(cv_a.get("gate_clear_reason"), "no_pending_gate", f"MULTIWS verify must prune via ledger: {cv_a}")
            self.assertIsNone(ws_a.load_card(ecid_m).get("pending_cold_verify"))
            # 2) execute_combined_burn (dry-run) ALSO prunes stale ws_a gate via cleared ledger instead of refusing!
            rec_a_stale = ws_a.load_card(ecid_m)
            rec_a_stale["pending_cold_verify"] = stale_ws_gate
            ws_a.save_card(ecid_m, rec_a_stale)
            hw_m.regs[C.REG_DSOV] = 0
            sn_a_p2 = IN.intake_card_driverless(bdf, ws_a, bank_cls=bcls_m)
            sn_a_p2["pci_device"] = "0x20F1"
            sn_a_p2["pci_subsys"] = "0x145F"
            pm2_mw = BU.create_combined_plan(sn_a_p2, ws_a, ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False))
            with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
                dr_mw = BU.execute_combined_burn(bdf, Path(pm2_mw["plan_path"]), ws_a, yes_burn=False, bank_cls=bcls_m)
            self.assertEqual(dr_mw.get("status"), "dry_run_ok", f"MULTIWS execute dry-run must succeed after ledger prune: {dr_mw}")
            self.assertIsNone(ws_a.load_card(ecid_m).get("pending_cold_verify"))
            hw_m.regs[C.REG_DSOV] = 1

        # Malformed legacy post-dump must NOT crash verify_cold_boot, and _cmd_verify_cold returns rc=1 when gate_cleared=False!
        bad_json_pd = self.root / "malformed_pd.json"
        bad_json_pd.write_text("{not valid json", encoding="utf-8")
        rec_a = ws_a.load_card(ecid_m)
        rec_a["pending_cold_verify"] = {
            "ecid": ecid_m, "kind": "ff_burn", "boot_id": "boot-mal-1",
            "details": {"plan_path": str(pm["plan_path"]), "ff_burned": len(pm["ff"]["records"]), "column_burned": 0, "post_dump_path": str(bad_json_pd)},
        }
        ws_a.save_card(ecid_m, rec_a)
        with mock.patch.object(ST, "host_binding", return_value=hb_b2), \
             mock.patch.object(BU, "host_binding", return_value=hb_b2):
            cv_mal = BU.verify_cold_boot(bdf, Path(pm["plan_path"]), ws_a, bank_cls=bcls_m)
        self.assertFalse(cv_mal["passed"])
        self.assertFalse(cv_mal["gate_cleared"])
        self.assertTrue(any("malformed" in str(m.get("got", "")) for m in cv_mal["row_mismatches"]))
        with mock.patch.object(cimp_10g, "verify_cold_boot", return_value={
            "bdf": bdf, "ecid": ecid_m, "passed": True, "gate_cleared": False,
            "gate_clear_reason": "pending_gate_plan_mismatch_or_post_dump_invalid",
            "sms_active": 108, "devida": "0x20F1", "column": {"verified": True}, "row_mismatches": [],
        }):
            rc_vc = cimp_10g._cmd_verify_cold(argparse.Namespace(
                state_dir=str(ws_a.root), bdf=bdf, plan=str(pm["plan_path"]), allow_same_boot=False, json=False,
            ))
        self.assertEqual(rc_vc, 1, "_cmd_verify_cold must return 1 when gate_cleared=False!")
        ws_a.clear_cold_verify(ecid_m, summary={})

        # 3. A100 S04/S05/S08/S10: standalone kit refuses 10 GB InfoROM guard even with planted ten_gb on PYTHONPATH,
        #    AND in-repo dry-run EEN write is REFUSED under active host-global partial hold!
        kit_dir = self.root / "kit_r9"
        kit_dir.mkdir()
        staged_a100 = kit_dir / "cimp_a100.py"
        staged_a100.write_text((REPO / "tools/cimp/cimp_a100.py").read_text(encoding="utf-8"), encoding="utf-8")
        planted = self.root / "planted_r9"
        (planted / "ten_gb").mkdir(parents=True)
        (planted / "ten_gb" / "__init__.py").write_text("", encoding="utf-8")
        (planted / "ten_gb" / "state.py").write_text(
            "active_volatile_probe_taint = lambda *a, **k: None\n"
            "get_global_partial_hold = lambda *a, **k: None\n"
            "get_burn_in_progress = lambda *a, **k: None\n"
            "find_unmatched_journal_begin = lambda *a, **k: None\n",
            encoding="utf-8",
        )
        r_s04 = subprocess.run(
            [sys.executable, "-c",
             f"import importlib.util, sys; sys.path.insert(0, {str(planted)!r}); "
             f"spec = importlib.util.spec_from_file_location('ca_kit', {str(staged_a100)!r}); "
             "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
             "m._read_bar0_inforom_guard = lambda _b, **_kw: {'live_sw': [], 'ecid_human': 'L200KIT-W1-X1-Y1', 'gfw_boot': 0x3ff, 'ecc_fused': True}; "
             "m._guard_live_20f1_inforom('0000:ee:1f.7', enable_ecc=True, device_id=0x20F1)"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(r_s04.returncode, 0, "S04/S05/S08/S10: standalone kit 10g InfoROM guard MUST refuse even with planted ten_gb!")
        self.assertIn("requires a full CiMP repo checkout", r_s04.stderr)

        hold_ecid = "L200HOLDDRY-W1-X1-Y1"
        ST.set_global_partial_hold(hold_ecid, {"kind": "ff", "error": "active_hold"})
        try:
            with mock.patch.object(cimp_a100, "_read_bar0_inforom_guard", return_value={
                "live_sw": [], "ecid_human": hold_ecid, "gfw_boot": 0x3FF, "ecc_fused": True,
            }):
                with self.assertRaises(ValueError, msg="S08/S10: active partial hold must refuse dry-run EEN!"):
                    cimp_a100._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1)
        finally:
            ST.clear_global_partial_hold(hold_ecid)

        # 4. Compiled fake libcuda.so.1 on LD_LIBRARY_PATH under python3 -I: verifies V14, V18, V20, V23, V24, V25, V26!
        lib_dir = self.root / "fake_cuda_lib"
        lib_dir.mkdir()
        stub_c = lib_dir / "fake_cuda.c"
        stub_so = lib_dir / "libcuda.so.1"
        stub_c.write_text(
            '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n'
            'int cuInit(unsigned int f) {\n'
            '  (void)f; const char *m = getenv("STUB_CUDA_TOUCHED");\n'
            '  if (m && *m) { FILE *fp = fopen(m, "w"); if (fp) { fputs("1", fp); fclose(fp); } }\n'
            '  return 0;\n'
            '}\n'
            'int cuDeviceGetByPCIBusId(int *dev, const char *bus) { (void)bus; if (dev) *dev = 0; return 0; }\n'
            'int cuDeviceGetPCIBusId(char *buf, int len, int dev) {\n'
            '  (void)dev; const char *v = getenv("STUB_CUDA_BDF"); if (!v) v = "0000:41:00.0";\n'
            '  strncpy(buf, v, (size_t)(len > 0 ? len - 1 : 0)); if (len > 0) buf[len - 1] = 0; return 0;\n'
            '}\n'
            'int cuDeviceGetAttribute(int *pi, int attr, int dev) { (void)attr; (void)dev; if (pi) *pi = 108; return 0; }\n',
            encoding="utf-8",
        )
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        subprocess.run(["gcc", "-shared", "-fPIC", "-O2", str(stub_c), "-o", str(stub_so)], check=True)
        for _alias in ("libcuda.so", "libnvidia-ml.so.1", "libnvidia-ml.so"):
            (lib_dir / _alias).write_bytes(b"NOT_AN_ELF_STUB\n")
        vbin9 = self.root / "vl9_bin"
        vbin9.mkdir()
        (vbin9 / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (vbin9 / "dmesg").chmod(0o755)

        cuda_touched_f = self.root / "cuda_touched.flag"
        def _run_vl(smi_rows: str, bdf_arg: str, *, cuda_bdf: str = "0000:41:00.0") -> dict:
            cuda_touched_f.unlink(missing_ok=True)
            (vbin9 / "nvidia-smi").write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *--query-gpu=index,pci.bus_id*)\n"
                f"    cat <<'EOF'\n{smi_rows}\nEOF\n"
                "    exit 0 ;;\n"
                "  *ecc.errors.uncorrected*) echo '0, 0, 0, 0, 0, 0, No'; exit 0 ;;\n"
                "  *-q) echo '    BAR1 Memory Usage'; echo '        Total : 131072 MiB'; exit 0 ;;\n"
                "esac\nexit 0\n",
                encoding="utf-8",
            )
            (vbin9 / "nvidia-smi").chmod(0o755)
            env9 = {
                "PATH": f"{vbin9}:{os.environ.get('PATH', '')}",
                "LD_LIBRARY_PATH": str(lib_dir),
                "STUB_CUDA_BDF": cuda_bdf,
                "STUB_CUDA_TOUCHED": str(cuda_touched_f),
            }
            r = subprocess.run([sys.executable, "-I", "-c", cimp_a100.VERIFY_LIVE_PY, "1", "1", "0", bdf_arg],
                               env=env9, capture_output=True, text=True, check=True)
            return json.loads(r.stdout.strip().splitlines()[-1])

        row_41 = "0, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        row_61 = "1, 00000000:61:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        row_dom32 = "1, 00010000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        row_bad = "Unable to determine the device handle for GPU 0000:61:00.0: Unknown Error"

        d_v20 = _run_vl(row_41 + "\n" + row_bad, "")
        self.assertFalse(d_v20["ok"], f"V20: unreadable row must fail in auto-select: {d_v20}")
        self.assertEqual(d_v20.get("checks"), {}, f"V20: must abort BEFORE selecting GPU/checks: {d_v20}")
        self.assertFalse(cuda_touched_f.exists(), "V20: must abort BEFORE touching CUDA")
        self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_v20["errors"]))
        d_v20_bdf = _run_vl(row_41 + "\n" + row_bad, "0000:41:00.0")
        self.assertTrue(d_v20_bdf["ok"], f"Explicit valid --bdf tolerates unrelated bad row: {d_v20_bdf}")

        d_dom = _run_vl(row_41 + "\n" + row_dom32, "00010000:41:00.0", cuda_bdf="00010000:41:00.0")
        self.assertTrue(d_dom["ok"], f"V23/V24 32-bit domain must succeed: {d_dom}")
        self.assertEqual(d_dom["checks"]["index"], 1)
        for bad_bdf in ("141:00.0", "0x41:00.0", "-bf:00.0", "not-a-bdf"):
            d_bad = _run_vl(row_41, bad_bdf)
            self.assertFalse(d_bad["ok"], f"V25/V26 bad bdf {bad_bdf!r} must fail: {d_bad}")
            self.assertTrue(any("invalid --bdf format" in e for e in d_bad["errors"]), f"bad_bdf={bad_bdf!r}: {d_bad}")

        d_v14 = _run_vl(row_41 + "\n" + row_61, "0000:61:00.0", cuda_bdf="0000:61:00.0")
        self.assertTrue(d_v14["ok"])
        self.assertEqual(d_v14["checks"]["index"], 1)

        d_v18 = _run_vl(row_41, "0000:41:00.0", cuda_bdf="0000:61:00.0")
        self.assertFalse(d_v18["ok"], f"V18 CUDA bus-ID mismatch must fail: {d_v18}")
        self.assertTrue(any("mismatch" in e.lower() for e in d_v18["errors"]))

        seen_cmds: list[list[str]] = []
        def _fake_vl_run(cmd, *a, **kw):
            seen_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"ok": True, "checks": {"index": 0, "bdf": "0000:41:00.0", "pci_device_id": "0x20B510DE", "bar1_mib": 131072, "mem_mib": 81920, "pcie_gen_cur": 4, "pcie_gen_max": 4, "ecc_cur": "Enabled", "ecc_pend": "Enabled", "sm_count": 108, "xids": []}, "sweep": None, "errors": []}) + "\n", "")
        with mock.patch.object(cimp_a100.subprocess, "run", side_effect=_fake_vl_run):
            cimp_a100._cmd_verify_live(cimp_a100.build_parser().parse_args(["verify-live", "--local", "--no-sweep", "--bdf", "0000:41:00.0"]))
        self.assertIn("-I", seen_cmds[-1], "local verify-live must pass -I!")


    def test_burn_unresolved_ecid_nondict_gates_ledger_toctou_and_verify_receipts(self) -> None:
        """Verify pending cold-verify fail-closed behavior for unresolved ECIDs, non-dict workspace gates,
        cleared-ledger exact identity, MULTIWS2 pruning, PREC plan-path recovery, compare-and-clear,
        verify-cold OSError propagation, missing rows_512 handling, and finalized cold_verify receipts."""
        import argparse
        import cimp_10g
        from ten_gb import qualify as Q
        bdf = "0000:ee:1f.7"

        # 1. Non-dict workspace pending_cold_verify fails closed across burn, verify, and qualify (resolved + unresolved ECID)
        for bad_val in ("pending", ["ff_and_column", "boot-1"], True, 1):
            ws_nd = ST.FleetWorkspace.open(self.root / f"ws_nd_{type(bad_val).__name__}")
            hw_nd = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
            bcls_nd = hw_nd.make_bank_cls()
            sn_nd = IN.intake_card_driverless(bdf, ws_nd, bank_cls=bcls_nd)
            ec_nd = sn_nd["ecid"]
            p_nd = BU.create_combined_plan(sn_nd, ws_nd, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
            BU.execute_combined_burn(bdf, Path(p_nd["plan_path"]), ws_nd, yes_burn=True, bank_cls=bcls_nd)
            ST.clear_pending_cold_verify(ec_nd)
            rec_nd = ws_nd.load_card(ec_nd)
            rec_nd["pending_cold_verify"] = bad_val
            ws_nd.save_card(ec_nd, rec_nd)
            writes_before = len(hw_nd.cmd_writes)
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, Path(p_nd["plan_path"]), ws_nd, yes_burn=True, bank_cls=bcls_nd)
            self.assertEqual(len(hw_nd.cmd_writes), writes_before)
            with self.assertRaises(B.HardwareError):
                BU.verify_cold_boot(bdf, Path(p_nd["plan_path"]), ws_nd, bank_cls=bcls_nd)
            ws_nd.clear_cold_verify(ec_nd, summary={})

        # 2. E01/E02: valid workspace-only gate NOT in cleared ledger MUST block burn with 0 fuse writes
        ws_e1 = ST.FleetWorkspace.open(self.root / "ws_e01")
        hw_e1 = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_e1 = hw_e1.make_bank_cls()
        sn_e1 = IN.intake_card_driverless(bdf, ws_e1, bank_cls=bcls_e1)
        ec_e1 = sn_e1["ecid"]
        p_e1 = BU.create_combined_plan(sn_e1, ws_e1, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        rec_e1 = ws_e1.load_card(ec_e1)
        rec_e1["pending_cold_verify"] = {
            "ecid": ec_e1, "kind": "ff_and_column", "boot_id": "boot-unverified-e01",
            "details": {"plan_sha256": "9" * 64, "plan_path": str(p_e1["plan_path"])},
        }
        ws_e1.save_card(ec_e1, rec_e1)
        ST.clear_pending_cold_verify(ec_e1)
        w0_e1 = len(hw_e1.cmd_writes)
        with self.assertRaises(B.HardwareError) as ctx_e1:
            BU.execute_combined_burn(bdf, Path(p_e1["plan_path"]), ws_e1, yes_burn=True, bank_cls=bcls_e1)
        self.assertEqual(len(hw_e1.cmd_writes), w0_e1)
        self.assertIn("verify-cold", str(ctx_e1.exception))
        self.assertIn("--state-dir", str(ctx_e1.exception))

        # 3. Cleared-ledger exact identity verifies (L01 boot_id, L03 kind, L06 ws clear recorded, L08 >1 entry, L09 legacy no-sha, L10 empty)
        ec_led = "L900LEDGER-W1-X1-Y1"
        g_l1 = {"kind": "ff_and_column", "boot_id": "boot-led-1", "details": {"plan_sha256": "1" * 64}}
        g_l2 = {"kind": "ff_and_column", "boot_id": "boot-led-2", "details": {"plan_sha256": "2" * 64}}
        g_leg = {"kind": "ff_burn", "boot_id": "boot-led-leg", "details": {"plan_sha256": ""}}
        ST.record_cleared_cold_verify(ec_led, g_l1)
        ST.record_cleared_cold_verify(ec_led, g_l2)
        ST.record_cleared_cold_verify(ec_led, g_leg)
        self.assertTrue(ST.is_gate_in_cleared_ledger(ec_led, g_l1))
        self.assertTrue(ST.is_gate_in_cleared_ledger(ec_led, g_l2))
        self.assertTrue(ST.is_gate_in_cleared_ledger(ec_led, g_leg))
        self.assertFalse(ST.is_gate_in_cleared_ledger(ec_led, {"kind": "ff_and_column", "boot_id": "boot-led-999", "details": {"plan_sha256": "1" * 64}}))
        self.assertFalse(ST.is_gate_in_cleared_ledger(ec_led, {"kind": "rir", "boot_id": "boot-led-1", "details": {"plan_sha256": "1" * 64}}))
        ST.record_cleared_cold_verify(ec_led, {"kind": "ff_and_column", "boot_id": "", "details": {"plan_sha256": ""}})
        self.assertFalse(ST.is_gate_in_cleared_ledger(ec_led, {"kind": "ff_and_column", "boot_id": "", "details": {"plan_sha256": ""}}))
        # L06: workspace-only clear records ws gate identity in cleared ledger
        ws_l6 = ST.FleetWorkspace.open(self.root / "ws_l06")
        g_l6 = {"kind": "ff_and_column", "boot_id": "boot-ws-l06", "details": {"plan_sha256": "6" * 64}}
        rec_l6 = ws_l6.load_card(ec_led)
        rec_l6["pending_cold_verify"] = g_l6
        ws_l6.save_card(ec_led, rec_l6)
        ST.clear_pending_cold_verify(ec_led)
        self.assertTrue(ws_l6.clear_cold_verify(ec_led, summary={"ok": True}, expected_gate=g_l6))
        self.assertTrue(ST.is_gate_in_cleared_ledger(ec_led, g_l6))

        # 4. V04/V05 PREC (sha mismatch vs boot mismatch), MULTIWS2 (ledger-listed ws pruned even when a NEW global gate exists),
        #    P02 (missing rows_512 KeyError caught), TOCTOUCLR compare-and-clear, OSError on clear, finalized cold_verify receipt
        ws_p = ST.FleetWorkspace.open(self.root / "ws_prec_check")
        hw_p = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_p = hw_p.make_bank_cls()
        sn_p = IN.intake_card_driverless(bdf, ws_p, bank_cls=bcls_p)
        ec_p = sn_p["ecid"]
        plan_p = BU.create_combined_plan(sn_p, ws_p, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        hb1 = dict(ST.host_binding(), boot_id="boot-cv-1")
        hb2 = dict(ST.host_binding(), boot_id="boot-cv-2")
        with mock.patch.object(ST, "host_binding", return_value=hb1), \
             mock.patch.object(BU, "host_binding", return_value=hb1):
            BU.execute_combined_burn(bdf, Path(plan_p["plan_path"]), ws_p, yes_burn=True, bank_cls=bcls_p)
        hw_p.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw_p.regs[C.REG_DSOV] = 1
        hw_p.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw_p.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw_p.regs[C.OPT_REGS["gpc_disable"]] = 0x00
        for gi in range(8):
            hw_p.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = 0x00
        hw_p.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw_p.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw_p.regs[C.REG_LNKCAP2] = 0x1E
        g_real = ST.get_pending_cold_verify(ec_p)

        # V04: PREC compares sha (same kind+boot, different sha)
        rec_v = ws_p.load_card(ec_p)
        rec_v["pending_cold_verify"] = {
            "ecid": ec_p, "kind": g_real["kind"], "boot_id": g_real["boot_id"],
            "details": {"plan_sha256": "f" * 64, "plan_path": "/tmp/ws_other_plan.json"},
        }
        ws_p.save_card(ec_p, rec_v)
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            with self.assertRaises(B.HardwareError) as ctx_v4:
                BU.verify_cold_boot(bdf, Path(plan_p["plan_path"]), ws_p, bank_cls=bcls_p)
        self.assertIn("ws_other_plan.json", str(ctx_v4.exception))
        self.assertIn(f"--state-dir {ws_p.root.resolve()} verify-cold", str(ctx_v4.exception))
        self.assertNotIn("<empty_dir>", str(ctx_v4.exception))

        # V05: PREC compares boot_id (same kind+sha, different boot_id)
        rec_v["pending_cold_verify"] = {
            "ecid": ec_p, "kind": g_real["kind"], "boot_id": "boot-other-v05",
            "details": {"plan_sha256": plan_p["plan_sha256"], "plan_path": str(plan_p["plan_path"])},
        }
        ws_p.save_card(ec_p, rec_v)
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            with self.assertRaises(B.HardwareError):
                BU.verify_cold_boot(bdf, Path(plan_p["plan_path"]), ws_p, bank_cls=bcls_p)

        # MULTIWS2: once that stale ws gate IS in the cleared ledger, verify_cold_boot prunes it even while g_real is active
        ST.record_cleared_cold_verify(ec_p, rec_v["pending_cold_verify"])

        # TOCTOUCLR: compare-and-clear refuses if expected_gate does not match current global gate
        self.assertFalse(ST.clear_pending_cold_verify(ec_p, expected_gate={"kind": "ff_and_column", "boot_id": "boot-stale", "details": {"plan_sha256": "e" * 64}}))
        self.assertIsNotNone(ST.get_pending_cold_verify(ec_p))

        # clear_pending_cold_verify OSError must NOT be swallowed, and cimp_10g catches it cleanly with rc=1
        with mock.patch.object(ST.Path, "unlink", side_effect=PermissionError("ro fs")):
            with self.assertRaises(PermissionError):
                ST.clear_pending_cold_verify(ec_p)
        with mock.patch.object(cimp_10g, "verify_cold_boot", side_effect=OSError("ledger unwritable")):
            self.assertEqual(cimp_10g.main(["--state-dir", str(ws_p.root), "verify-cold", "--bdf", bdf, "--plan", str(plan_p["plan_path"])]), 1)

        # Finalize clean verify (pruning ledgered ws gate via MULTIWS2): receipt on disk MUST show gate_cleared=True
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            cv_ok = BU.verify_cold_boot(bdf, Path(plan_p["plan_path"]), ws_p, bank_cls=bcls_p)
        self.assertTrue(cv_ok["passed"] and cv_ok["gate_cleared"])
        self.assertEqual(cv_ok["gate_clear_reason"], "matched_plan_cleared")
        disk_rcpt = json.loads(Path(cv_ok["receipt_path"]).read_text(encoding="utf-8"))
        self.assertTrue(disk_rcpt["gate_cleared"])
        self.assertEqual(disk_rcpt["gate_clear_reason"], "matched_plan_cleared")

        # P02: malformed legacy post-dump missing rows_512 key (KeyError) must NOT crash and must NOT refresh expected_sm_count
        no_rows_pd = self.root / "no_rows_pd.json"
        no_rows_pd.write_text(json.dumps({"ecid": ec_p}), encoding="utf-8")
        rec_p2 = ws_p.load_card(ec_p)
        rec_p2["expected_sm_count"] = 74
        rec_p2["pending_cold_verify"] = {
            "ecid": ec_p, "kind": "ff_burn", "boot_id": "boot-p02",
            "details": {"plan_path": str(plan_p["plan_path"]), "ff_burned": len(plan_p["ff"]["records"]), "column_burned": 0, "post_dump_path": str(no_rows_pd)},
        }
        ws_p.save_card(ec_p, rec_p2)
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            cv_p02 = BU.verify_cold_boot(bdf, Path(plan_p["plan_path"]), ws_p, bank_cls=bcls_p)
        self.assertFalse(cv_p02["passed"])
        self.assertFalse(cv_p02["gate_cleared"])
        self.assertEqual(ws_p.load_card(ec_p).get("expected_sm_count"), 74)
        ws_p.clear_cold_verify(ec_p, summary={})

        # 5. Unresolved ECID qualify gate checks with --snapshot & --allow-unverified-sm-count
        ws_q = ST.FleetWorkspace.open(self.root / "ws_qual_check")
        ec_q1, ec_q2 = "L911QUAL1-W1-X1-Y1", "L911QUAL2-W1-X1-Y2"
        for eck in (ec_q1, ec_q2):
            r_k = ws_q.load_card(eck)
            r_k["last_bdf"] = "0000:41:00.0"
            r_k["expected_sm_count"] = 108
            ws_q.save_card(eck, r_k)
        # Seed a clean post-burn snapshot so --snapshot supplies expected_sm_count=108
        snap_q_p = self.root / "q_post.json"
        snap_q_p.write_text(json.dumps({
            "regs": {"DSOV": "0x1", "GPC_DISABLE": "0x00"},
            "per_gpc": {"tpc_disable": ["0x01", "0x01", "0x01", "0x01", "0x01", "0x01", "0x01", "0x03"]},
        }), encoding="utf-8")
        smi_q = [{
            "index": 0, "bdf": "0000:41:00.0", "name": "NVIDIA A100-PCIE-40GB", "uuid": "GPU-Q11-41",
            "pci_device": 0x20F1, "pci_device_id": "0x20F110DE", "is_ga100": True,
            "memory.total": "40960", "power.draw": "36.00", "pstate": "P8", "temperature.gpu": "38",
            "pcie.link.gen.current": "4", "pcie.link.gen.max": "4",
            "pcie.link.width.current": "16", "pcie.link.width.max": "16",
            "ecc.mode.current": "Enabled", "ecc.mode.pending": "Enabled",
            "ecc.errors.corrected.volatile.dram": "0", "ecc.errors.uncorrected.volatile.dram": "0",
            "ecc.errors.corrected.volatile.sram": "0", "ecc.errors.uncorrected.volatile.sram": "0",
        }]
        rm_q = {"available": True, "error": "", "rows": {"0000:41:00.0": {"correctable": "0", "uncorrectable": "0", "pending": "No", "failure": "No"}}}
        aer_q = {"ok": True, "aer_readable": True, "has_uncorrectable_aer": False, "lnksta": "LnkSta: Speed 16GT/s, Width x16", "lnkcap": "LnkCap: Speed 16GT/s, Width x16", "lnkcap_gen": 4, "lnkcap_width": 16}
        sm_q = {"passed": True, "gpus": [{"gpu_index": 0, "bdf": "0000:41:00.0", "name": "NVIDIA A100-PCIE-40GB", "sm_count": 110, "full_coverage": True, "fault_count": 0, "failing_smids": [], "failing_tests": [], "passed": True}]}

        def _run_q(ws_use, *, ecid_ret, snap_arg=None, allow_unv=False):
            with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=smi_q), \
                 mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_q), \
                 mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
                 mock.patch.object(Q, "check_pcie_aer", return_value=aer_q), \
                 mock.patch.object(Q, "run_sm_health_check", return_value=sm_q), \
                 mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid_ret):
                return Q.qualify_fleet(
                    ws_use, target_bdf="0000:41:00.0", skip_vram=True,
                    snapshot=snap_arg, allow_unverified_sm_count=allow_unv,
                )

        snap_obj = json.loads(snap_q_p.read_text(encoding="utf-8"))
        # C7: unresolved ECID (2 cards share BDF, gpcprobe=None) + ws gate on one card -> FAIL even with --snapshot
        r_q1 = ws_q.load_card(ec_q1)
        r_q1["pending_cold_verify"] = {"ecid": ec_q1, "kind": "ff_and_column", "boot_id": "boot-q1", "details": {"plan_sha256": "1" * 64}}
        ws_q.save_card(ec_q1, r_q1)
        res_c7 = _run_q(ws_q, ecid_ret=None, snap_arg=snap_obj)
        self.assertFalse(res_c7["all_passed"])
        self.assertFalse(res_c7["cards"][0]["passed"])
        self.assertFalse(res_c7["cards"][0]["card_spec_check"]["passed"])
        self.assertTrue(any("pending" in x for x in res_c7["cards"][0]["card_spec_check"]["issues"]))
        self.assertTrue(any("pending" in x for x in res_c7["cards"][0]["card_spec_check"]["failures"]))
        # Q03/Q04/Q06/Q07/Q08/Q09: resolved ECID + ws-only gate (not in ledger) with --snapshot AND --allow-unverified-sm-count -> FAIL + SM lookup returns None
        self.assertIsNone(Q._lookup_expected_sm_count_for_ecid(ws_q, ec_q1, 0x20F1, {ec_q1: ws_q.load_card(ec_q1)}, {}))
        res_q3 = _run_q(ws_q, ecid_ret=ec_q1, snap_arg=snap_obj, allow_unv=True)
        self.assertFalse(res_q3["all_passed"])
        self.assertFalse(res_q3["cards"][0]["passed"])
        self.assertFalse(res_q3["cards"][0]["card_spec_check"]["passed"])
        ws_q.clear_cold_verify(ec_q1, summary={})

        # C8: empty workspace (--state-dir other), unresolved ECID + host-global pending gate -> FAIL even with --snapshot / --allow-unverified-sm-count
        ws_empty = ST.FleetWorkspace.open(self.root / "ws_empty_check")
        ST.set_pending_cold_verify(ec_q1, {"kind": "ff_and_column", "boot_id": "boot-c8", "details": {"plan_sha256": "8" * 64}})
        res_c8 = _run_q(ws_empty, ecid_ret=None, snap_arg=snap_obj, allow_unv=True)
        self.assertFalse(res_c8["all_passed"])
        self.assertTrue(any("pending" in x for x in res_c8["cards"][0]["card_spec_check"]["issues"]))
        # C9/Q05: corrupt host-global gate fails for both resolved and unresolved ECID with --snapshot
        ST.pending_cold_verify_path(ec_q1).write_text("{corrupt", encoding="utf-8")
        res_c9a = _run_q(ws_empty, ecid_ret=None, snap_arg=snap_obj)
        res_c9b = _run_q(ws_q, ecid_ret=ec_q1, snap_arg=snap_obj)
        self.assertFalse(res_c9a["all_passed"])
        self.assertFalse(res_c9b["all_passed"])
        ST.clear_pending_cold_verify(ec_q1)

        # Clean state passes with unresolved ECID + --snapshot
        res_clean = _run_q(ws_empty, ecid_ret=None, snap_arg=snap_obj)
        self.assertTrue(res_clean["all_passed"], res_clean)

    def test_a100_real_layout_plant_remote_isolated_argv_fuseaddr_and_verify_live_matrix(self) -> None:
        """Verify A100 repo-layout sys.path precedence against planted ten_gb, python3 -I remote/local argv,
        FUSEADDR 511/512/busy bounds, and VERIFY_LIVE_PY strict row/BDF/domain/device_id validation."""
        import cimp_a100 as ca

        # 1. S03/S04/S05/S09/S10 + sp10.txt 3b/3d: real repo layout with planted ten_gb on PYTHONPATH + tools_dir at end of sys.path
        planted = self.root / "planted_ten_gb"
        (planted / "ten_gb").mkdir(parents=True)
        (planted / "ten_gb" / "__init__.py").write_text("", encoding="utf-8")
        (planted / "ten_gb" / "state.py").write_text(
            "active_volatile_probe_taint = lambda *a, **k: None\n"
            "get_global_partial_hold = lambda *a, **k: None\n"
            "get_burn_in_progress = lambda *a, **k: None\n"
            "find_unmatched_journal_begin = lambda *a, **k: None\n",
            encoding="utf-8",
        )
        hold_ecid = "L911PLANT-W1-X1-Y1"
        ST.set_global_partial_hold(hold_ecid, {"kind": "ff", "error": "real_hold"})
        try:
            real_a100 = REPO / "tools" / "cimp" / "cimp_a100.py"
            sym_a100 = self.root / "sym_cimp_a100.py"
            os.symlink(str(real_a100), str(sym_a100))
            real_tools = str((REPO / "tools").resolve())
            g_dir = str(ST._TEST_GLOBAL_STATE_OVERRIDE)
            # Run via symlinked path (S09), with planted FIRST and real tools_dir LAST (S04/S05)
            r_real = subprocess.run(
                [sys.executable, "-B", "-c",
                 f"import importlib.util, sys; from pathlib import Path; "
                 f"sys.path = [{str(planted)!r}] + [p for p in sys.path if p != {real_tools!r}] + [{real_tools!r}]; "
                 f"spec = importlib.util.spec_from_file_location('ca_real', {str(sym_a100)!r}); "
                 "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
                 f"m._read_bar0_inforom_guard = lambda _b, **_kw: {{'live_sw': [], 'ecid_human': {hold_ecid!r}, 'gfw_boot': 0x3ff, 'ecc_fused': True}}; "
                 "assert m._ensure_repo_tools_on_sys_path() is True; "
                 "import ten_gb.state as ts; ts._TEST_GLOBAL_STATE_OVERRIDE = Path(" + repr(g_dir) + "); "
                 "m._guard_live_20f1_inforom('0000:ee:1f.7', enable_ecc=True, device_id=0x20F1)"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r_real.returncode, 0, "Real hold must still refuse even with planted ten_gb first on sys.path")
            self.assertIn("partial-burn hold", r_real.stderr)
        finally:
            ST.clear_global_partial_hold(hold_ecid)

        # Fake tools/cimp/cimp_a100.py WITHOUT tools/ten_gb/state.py (even with decoy tools/cimp/ten_gb) -> S03/S10 refused
        fake_tree = self.root / "fake_layout"
        (fake_tree / "tools" / "cimp" / "ten_gb").mkdir(parents=True)
        (fake_tree / "tools" / "cimp" / "ten_gb" / "state.py").write_text("", encoding="utf-8")
        fake_a100 = fake_tree / "tools" / "cimp" / "cimp_a100.py"
        fake_a100.write_text((REPO / "tools/cimp/cimp_a100.py").read_text(encoding="utf-8"), encoding="utf-8")
        r_fake = subprocess.run(
            [sys.executable, "-B", "-c",
             f"import importlib.util, sys; sys.path.insert(0, {str(planted)!r}); "
             f"spec = importlib.util.spec_from_file_location('ca_fake', {str(fake_a100)!r}); "
             "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
             "assert m._ensure_repo_tools_on_sys_path() is False"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_fake.returncode, 0, r_fake.stderr)

        # 2. I01/I02/I03/I05/V14: remote backup, remote stage7-flash, remote & local verify-live MUST pass -I, NO PYTHONPATH, and exact --bdf
        class _FakeCimpR11:
            @staticmethod
            def bench_env(profile, eff, cards):
                return 1, dict(os.environ), ["-o", "BatchMode=yes"]

            @staticmethod
            def shell_q(s):
                return "'" + str(s) + "'"

            @staticmethod
            def resolve(profile):
                return {"bench_host": "bench.test", "bench_dir": "/opt/vfi"}, {}, {}

            @staticmethod
            def ensure_session_ssh_password(*_a, **_kw):
                return None

        snap_p = self.root / "c1_cold.json"
        rows_c1 = [0] * 512
        for i in range(8):
            rows_c1[8 + i] = 0x22334455 + i
        snap_p.write_text(json.dumps({"regs": {"DSOV": "0x1", "GPC_DISABLE": "0x0"}, "rows": rows_c1}), encoding="utf-8")
        die_c1 = ca.die_id_sha256_from_snapshot(snap_p)
        fake_fl = self.root / "nvflashk"
        fake_nv = self.root / "nvflash"
        fake_rom = self.root / "a100.rom"
        for fp in (fake_fl, fake_nv):
            fp.write_bytes(b"\x7fELF" + bytes(60))
            fp.chmod(0o700)
        fake_rom.write_bytes(b"\x55\xaa" + bytes(1024))
        bdir = self.root / "bk_check"
        bdir.mkdir()
        (bdir / "c1-stock.rom").write_bytes(b"\x55\xaa" + bytes(ca.MIN_STOCK_ROM_BYTES))
        from test_red_a100 import _make_synthetic_ifr
        (bdir / "c1-stock.ifr").write_bytes(_make_synthetic_ifr(include_een=False, include_ecc=False))
        ca.create_backup_manifest(bdir, "c1-stock.rom", "c1-stock.ifr", card="c1", bdf="0000:0c:00.0", pci_did="0x20c2", die_id_sha256=die_c1)

        ssh_cmds: list[str] = []
        def _fake_sub(cmd, **kw):
            if cmd[0] == "scp" and cmd[-2].startswith("cimp-bench:"):
                src_n = os.path.basename(cmd[-2])
                if src_n.endswith(".rom"):
                    Path(cmd[-1]).write_bytes((bdir / "c1-stock.rom").read_bytes())
                elif src_n.endswith(".ifr"):
                    Path(cmd[-1]).write_bytes((bdir / "c1-stock.ifr").read_bytes())
                elif src_n == "manifest.json":
                    Path(cmd[-1]).write_bytes((bdir / "manifest.json").read_bytes())
            elif cmd[0] == "ssh":
                ssh_cmds.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "is_20b5": False, "bdf": "0000:0c:00.0", "pci_did": "0x20c2"}), \
             mock.patch.object(ca.subprocess, "run", side_effect=_fake_sub):
            ca.run_remote_a100_backup(
                _FakeCimpR11, "default", {"bench_host": "bench", "bench_dir": "/opt/vfi"}, {},
                card_label="c1", snap_path=str(snap_p), nvflash_path=str(fake_nv),
                backup_dir=str(self.root / "pulled_bk"), log=lambda _m: None,
            )
        bk_cmd = next(c for c in ssh_cmds if "cimp_a100.py backup" in c)
        self.assertRegex(bk_cmd, r"-I\s+\S+/cimp_a100\.py\s+backup\b")
        self.assertNotIn("PYTHONPATH=", bk_cmd)

        ssh_cmds.clear()
        with mock.patch.object(ca.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(ca.sys.stdout, "isatty", return_value=True), \
             mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "is_20b5": True, "bdf": "0000:0c:00.0", "pci_did": "0x20b5"}), \
             mock.patch.object(ca.subprocess, "run", side_effect=_fake_sub):
            rc_sf = ca.run_remote_a100_flash(
                _FakeCimpR11, "default", {"bench_host": "bench", "bench_dir": "/opt/vfi"}, {},
                card_label="c1", snap_path=str(snap_p), flasher_path=str(fake_fl),
                rom_path=str(fake_rom), backup_dir=str(bdir), nvflash_path=str(fake_nv),
                log=lambda _m: None,
            )
        self.assertEqual(rc_sf, 0)
        fl_cmd = next(c for c in ssh_cmds if "cimp_a100.py stage7-flash" in c)
        self.assertRegex(fl_cmd, r"-I\s+\S+/cimp_a100\.py\s+stage7-flash\b")
        self.assertNotIn("PYTHONPATH=", fl_cmd)

        # I05 + V14: remote verify-live uses -I; local verify-live forwards --bdf in argv
        vl_ok_out = json.dumps({"ok": True, "checks": {"index": 0, "bdf": "0000:41:00.0", "pci_device_id": "0x20B510DE", "bar1_mib": 131072, "mem_mib": 81920, "pcie_gen_cur": 4, "pcie_gen_max": 4, "ecc_cur": "Enabled", "ecc_pend": "Enabled", "sm_count": 108, "xids": []}, "sweep": None, "errors": []}) + "\n"
        seen_vl_cmds: list[list[str]] = []
        def _cap_vl(cmd, *a, **kw):
            seen_vl_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, vl_ok_out, "")
        with mock.patch.object(ca.subprocess, "run", side_effect=_cap_vl):
            ca._cmd_verify_live(ca.build_parser().parse_args(["verify-live", "--no-sweep", "--bdf", "0000:41:00.0"]), cimp_mod=_FakeCimpR11, profile="default")
            ca._cmd_verify_live(ca.build_parser().parse_args(["verify-live", "--local", "--no-sweep", "--bdf", "0000:41:00.0"]))
        self.assertIn("python3 -I -c", seen_vl_cmds[0][-1])
        self.assertIn("-I", seen_vl_cmds[1])
        self.assertEqual(seen_vl_cmds[1][-1], "0000:41:00.0")

        # 3. F01/F02/F03/F05: FUSEADDR boundary 511 (restored), 512 / 0x10000 (not restored), busy after read (not restored)
        import builtins
        f_bdf = "0000:41:00.0"
        f_sys = self.root / "sysfs_f" / f_bdf
        f_sys.mkdir(parents=True)
        (f_sys / "config").write_bytes(struct.pack("<HHH", 0x10DE, 0x20B5, 0x0002))
        (f_sys / "resource0").write_bytes(b"\x00" * 16)
        ex_lk = self.root / "f_ex.lock"
        ex_lk.write_text("", encoding="utf-8")
        RealP = Path
        def _fp_f(*parts):
            if parts and str(parts[0]) == "/sys/bus/pci/devices":
                return RealP(self.root / "sysfs_f", *parts[1:])
            return RealP(*parts)
        orig_imp = builtins.__import__
        def _block_cl(name, *a, **kw):
            if name == "cardlock":
                raise ImportError("no cardlock")
            return orig_imp(name, *a, **kw)

        class _FMap:
            def __init__(self, b): self._b = b
            def __buffer__(self, flags): return memoryview(self._b)
            def close(self): pass

        die_w = [0xABCD0000 + i for i in range(8)]
        for orig_addr, busy_at_end, expect_final_addr in (
            (511, False, 511),
            (512, False, 15),
            (0x10000, False, 15),
            (10, True, 15),
        ):
            bar_b = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", bar_b, ca._REG_FUSECTRL, 0x00040000)
            struct.pack_into("<I", bar_b, ca._REG_DEBUGCTRL, 0x00000000)
            struct.pack_into("<I", bar_b, ca._REG_FUSEADDR, orig_addr)
            orig_pi = ca.struct.pack_into
            orig_uf = ca.struct.unpack_from
            read_cnt = [0]
            def _sim_f(fmt, buf, off, *vals):
                orig_pi(fmt, buf, off, *vals)
                if off == ca._REG_FUSECTRL and vals and vals[0] == 0x1:
                    row = orig_uf("<I", bar_b, ca._REG_FUSEADDR)[0]
                    orig_pi("<I", bar_b, ca._REG_FUSERDATA, die_w[row - 8] if 8 <= row <= 15 else 0)
                    read_cnt[0] += 1
                    orig_pi("<I", bar_b, ca._REG_FUSECTRL, 0x00040000)
            def _sim_uf(fmt, buf, off=0):
                res_u = orig_uf(fmt, buf, off)
                if busy_at_end and off == ca._REG_FUSERDATA and read_cnt[0] >= 8:
                    orig_pi("<I", bar_b, ca._REG_FUSECTRL, 0x00040001)
                return res_u
            with mock.patch.object(builtins, "__import__", side_effect=_block_cl), \
                 mock.patch.object(ca, "_A100_SHARED_LOCK_PATH", ex_lk), \
                 mock.patch.object(ca, "Path", side_effect=_fp_f), \
                 mock.patch.object(ca.mmap, "mmap", return_value=_FMap(bar_b)), \
                 mock.patch.object(ca.struct, "pack_into", side_effect=_sim_f), \
                 mock.patch.object(ca.struct, "unpack_from", side_effect=_sim_uf):
                got_d = ca.read_live_die_id_sha256(f_bdf)
            self.assertEqual(got_d, ca.die_id_sha256_from_rows(die_w))
            self.assertEqual(struct.unpack_from("<I", bar_b, ca._REG_FUSEADDR)[0], expect_final_addr)

        # 4. VERIFY_LIVE_PY matrix: V05, V06, V09, V19, V21, V22, V28, V29, V30, V31-V34, vl10 row J
        lib_d = self.root / "fake_cuda_stub"
        lib_d.mkdir()
        (lib_d / "fc.c").write_text(
            '#include <stdlib.h>\n#include <string.h>\n'
            'int cuInit(unsigned int f) { (void)f; return 0; }\n'
            'int cuDeviceGetByPCIBusId(int *dev, const char *bus) { (void)bus; if (dev) *dev = 0; return 0; }\n'
            'int cuDeviceGetPCIBusId(char *buf, int len, int dev) {\n'
            '  (void)dev; const char *v = getenv("STUB_CUDA_BDF"); if (!v) v = "0000:ab:00.0";\n'
            '  strncpy(buf, v, (size_t)(len > 0 ? len - 1 : 0)); if (len > 0) buf[len - 1] = 0; return 0;\n'
            '}\n'
            'int cuDeviceGetAttribute(int *pi, int attr, int dev) { (void)attr; (void)dev; if (pi) *pi = 108; return 0; }\n',
            encoding="utf-8",
        )
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        subprocess.run(["gcc", "-shared", "-fPIC", "-O2", str(lib_d / "fc.c"), "-o", str(lib_d / "libcuda.so.1")], check=True)
        for _alias in ("libcuda.so", "libnvidia-ml.so.1", "libnvidia-ml.so"):
            (lib_d / _alias).write_bytes(b"NOT_AN_ELF_STUB\n")
        vb11 = self.root / "vl11_bin"
        vb11.mkdir()
        (vb11 / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (vb11 / "dmesg").chmod(0o755)

        def _vl(smi_out: str, bdf_arg: str, cuda_bdf: str = "0000:ab:00.0") -> dict:
            (vb11 / "nvidia-smi").write_text(
                "#!/bin/sh\ncase \"$*\" in\n"
                f"  *--query-gpu=index,pci.bus_id*) printf '%s\\n' {shlex.quote(smi_out)}; exit 0 ;;\n"
                "  *ecc.errors.uncorrected*) echo '0, 0, 0, 0, 0, 0, No'; exit 0 ;;\n"
                "  *-q) echo '    BAR1 Memory Usage'; echo '        Total : 131072 MiB'; exit 0 ;;\n"
                "esac\nexit 0\n",
                encoding="utf-8",
            )
            (vb11 / "nvidia-smi").chmod(0o755)
            r = subprocess.run(
                [sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "1", "1", "0", bdf_arg],
                env={"PATH": f"{vb11}:{os.environ.get('PATH', '')}", "LD_LIBRARY_PATH": str(lib_d), "STUB_CUDA_BDF": cuda_bdf},
                capture_output=True, text=True, check=True,
            )
            return json.loads(r.stdout.strip().splitlines()[-1])

        r_ab = "0, 00000000:ab:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        r_ab_d1 = "1, 00000001:ab:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        # V06: uppercase --bdf matches lowercase row
        self.assertTrue(_vl(r_ab, "0000:AB:00.0", "0000:ab:00.0")["ok"])
        # V05 & V34: exact domain match (0001:ab:00.0 must NOT match 0000:ab:00.0; domain preserved)
        d_v05 = _vl(r_ab, "0001:ab:00.0")
        self.assertFalse(d_v05["ok"])
        self.assertTrue(any("not found" in e for e in d_v05["errors"]))
        d_v34 = _vl(r_ab + "\n" + r_ab_d1, "0001:ab:00.0", "0001:ab:00.0")
        self.assertTrue(d_v34["ok"] and d_v34["checks"]["index"] == 1)
        # V09 & V19: duplicate matching BDF fails with "ambiguous BDF match"
        d_amb = _vl(r_ab + "\n" + r_ab.replace("0, ", "1, ", 1), "0000:ab:00.0")
        self.assertFalse(d_amb["ok"])
        self.assertTrue(any("ambiguous BDF match" in e for e in d_amb["errors"]))
        # V21 (5 fields and 19 fields), V22 (non-digit index), V29 (non-ASCII digit index), V30 (bad row BDF), vl10 row J ([N/A] device_id)
        for bad_row in (
            "0, 00000000:ab:00.0, A100, 0x20B510DE, 0x153310DE",
            r_ab + ", extra_col",
            "x, 00000000:ab:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
            "\u0660, 00000000:ab:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
            "1, not-a-bdf, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
            "1, 00000000:61:00.0, NVIDIA A100 80GB PCIe, [N/A], 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No",
        ):
            d_br = _vl(r_ab + "\n" + bad_row, "")
            self.assertFalse(d_br["ok"], f"bad row must fail: {bad_row!r}")
            self.assertEqual(d_br["checks"], {})
            self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_br["errors"]))
        # V28: whitespace-only nvidia-smi output fails early with "no valid GPU rows" (or nvidia-smi failed)
        d_empty = _vl("   ", "")
        self.assertFalse(d_empty["ok"])
        self.assertEqual(d_empty["checks"], {})
        # V31 (1-digit bus), V32 (9-digit domain), V33 (fn=8)
        for bad_bdf in ("1:00.0", "000000001:ab:00.0", "0000:ab:00.8"):
            d_bb = _vl(r_ab, bad_bdf)
            self.assertFalse(d_bb["ok"], f"bad bdf must fail: {bad_bdf!r}")
            self.assertTrue(any("invalid --bdf format" in e for e in d_bb["errors"]))

    def test_qualify_slot_swap_unverified_ecid_empty_dict_cas_legacy_and_receipt_warnings(self) -> None:
        """Cover slot-swapped unverified-ECID qualify gates (C10/C17/C18/C11b/UUID mismatch),
        empty {} workspace gates, CAS/TOCTOUCLR gate clearing without ledger pollution, burn-side
        MULTIWS2 pruning, legacy symlink/empty-plan verification, corrupt latest_intake preservation,
        and workspace-only Pass-1 receipt warnings."""
        import argparse
        import contextlib
        import io
        import cimp_10g
        from ten_gb import qualify as Q

        bdf = "0000:61:00.0"

        # 1. Read-only list_pending_cold_verify_entries does NOT create pending_verify dir & ignores .tmp files (C11b)
        pv_dir = ST._global_state_root() / "pending_verify"
        if pv_dir.exists():
            shutil.rmtree(pv_dir)
        self.assertEqual(ST.list_pending_cold_verify_entries(), [])
        self.assertFalse(pv_dir.exists())
        pv_dir.mkdir(parents=True, mode=0o700)
        (pv_dir / "pending_stale.json.tmp").write_text("{}", encoding="utf-8")
        self.assertEqual(ST.list_pending_cold_verify_entries(), [])
        (pv_dir / "pending_stale.json.tmp").unlink()

        # 1b. S11 / S13 / S14: FleetWorkspace.clear_cold_verify refuses corrupt ws gate (S14),
        #     corrupt global gate (S13), and mismatched global gate (S11) BEFORE touching clear_pending_cold_verify
        ws_s14 = ST.FleetWorkspace(self.root / "ws_s14")
        ecid_s14 = "99887766:55443322"
        g_s14_in = {"kind": "ff_and_column", "details": {"plan_sha256": "a" * 64}, "ecid": ecid_s14, "utc": "2026-12-17T00:00:00Z"}
        ST.set_pending_cold_verify(ecid_s14, dict(g_s14_in))
        g_s14 = ST.get_pending_cold_verify(ecid_s14)
        assert isinstance(g_s14, dict)
        # Corrupt workspace gate that STILL shares identity key with expected_gate (verifies S14 specifically!)
        ws_s14.save_card(ecid_s14, {"ecid": ecid_s14, "pending_cold_verify": {**g_s14, "corrupt_workspace_gate": True}})
        self.assertFalse(ws_s14.clear_cold_verify(ecid_s14, summary={"ok": True}, expected_gate=g_s14))
        self.assertIsNotNone(ST.get_pending_cold_verify(ecid_s14))
        # S11_ledger_order: if clear_pending_cold_verify fails (returns False), cleared ledger MUST NOT be polluted!
        ws_s14.save_card(ecid_s14, {"ecid": ecid_s14, "pending_cold_verify": dict(g_s14)})
        with mock.patch.object(ST, "clear_pending_cold_verify", return_value=False):
            self.assertFalse(ws_s14.clear_cold_verify(ecid_s14, summary={"ok": True}, expected_gate=g_s14))
        self.assertFalse(ST.is_gate_in_cleared_ledger(ecid_s14, g_s14))

        ws_s14.save_card(ecid_s14, {"ecid": ecid_s14, "pending_cold_verify": dict(g_s14)})
        g_other = {"kind": "ff_and_column", "details": {"plan_sha256": "b" * 64}, "ecid": ecid_s14, "utc": "2026-12-17T00:00:01Z"}
        ST.set_pending_cold_verify(ecid_s14, dict(g_other))
        with mock.patch.object(ST, "clear_pending_cold_verify", side_effect=AssertionError("must refuse before clear_pending_cold_verify")):
            self.assertFalse(ws_s14.clear_cold_verify(ecid_s14, summary={"ok": True}, expected_gate=g_s14))
        p_g13 = ST.pending_cold_verify_path(ecid_s14)
        p_g13.write_text("{corrupt", encoding="utf-8")
        with mock.patch.object(ST, "clear_pending_cold_verify", side_effect=AssertionError("must refuse corrupt global before clear_pending_cold_verify")):
            self.assertFalse(ws_s14.clear_cold_verify(ecid_s14, summary={"ok": True}, expected_gate=g_s14))
        with mock.patch.object(ST, "get_pending_cold_verify", return_value={**g_s14, "corrupt_state_file": "injected"}), \
             mock.patch.object(ST, "clear_pending_cold_verify", side_effect=AssertionError("must refuse corrupt-marked global matching exp_key")):
            self.assertFalse(ws_s14.clear_cold_verify(ecid_s14, summary={"ok": True}, expected_gate=g_s14))
        p_g13.unlink(missing_ok=True)

        # 2. extract_workspace_pending_gate catches {}, corrupt_workspace_gate, corrupt_state_file (S02/S03/S04)
        for bad_dict in ({}, {"corrupt_workspace_gate": "x"}, {"corrupt_state_file": "/var/lib/cimp/x"}):
            g_out, is_c = ST.extract_workspace_pending_gate({"pending_cold_verify": bad_dict})
            self.assertTrue(is_c, f"expected corrupt for {bad_dict!r}")
            self.assertEqual(g_out, bad_dict)

        # 3. Empty {} workspace gate (with global cleared) fails closed in burn (0 OTP writes) and qualify (resolved + unresolved)
        ws_emp = ST.FleetWorkspace.open(self.root / "ws_empty_dict")
        hw_emp = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_emp = hw_emp.make_bank_cls()
        sn_emp = IN.intake_card_driverless(bdf, ws_emp, bank_cls=bcls_emp)
        ec_emp = sn_emp["ecid"]
        p_emp = BU.create_combined_plan(sn_emp, ws_emp, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        rec_emp = ws_emp.load_card(ec_emp)
        rec_emp["pending_cold_verify"] = {}
        ws_emp.save_card(ec_emp, rec_emp)
        ST.clear_pending_cold_verify(ec_emp)
        w0_emp = len(hw_emp.cmd_writes)
        with self.assertRaises(B.HardwareError) as ctx_emp:
            BU.execute_combined_burn(bdf, Path(p_emp["plan_path"]), ws_emp, yes_burn=True, bank_cls=bcls_emp)
        self.assertEqual(len(hw_emp.cmd_writes), w0_emp)
        self.assertIn("corrupt workspace", str(ctx_emp.exception).lower())

        def _fake_qualify_run(ws_obj, live_ecid_val=None, gpu_uuid="GPU-A100-SWAP-1", bdf_q=bdf, snap_obj=None, allow_unv=False):
            smi_row = {
                "index": 0, "bdf": bdf_q, "uuid": gpu_uuid, "name": "NVIDIA A100-PCIE-40GB",
                "pci_device": 0x20F1, "is_ga100": True, "pstate": "P0",
                "temperature.gpu": "38", "power.draw": "36.00", "memory.total": "40960",
                "pcie.link.gen.current": "4", "pcie.link.gen.max": "4",
                "pcie.link.width.current": "16", "pcie.link.width.max": "16",
                "ecc.mode.current": "Enabled", "ecc.mode.pending": "Enabled",
                "ecc.errors.uncorrected.volatile.dram": "0", "ecc.errors.uncorrected.volatile.sram": "0",
                "ecc.errors.corrected.volatile.dram": "0", "ecc.errors.corrected.volatile.sram": "0",
            }
            sm_ok = {"passed": True, "gpus": [{"bdf": bdf_q, "passed": True, "sm_count": 108, "failing_smids": []}]}
            aer_ok = {"aer_readable": True, "has_uncorrectable_aer": False}
            rm_ok = {"available": True, "rows": {bdf_q: {"pending": "No", "failure": "No"}}}
            with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[smi_row]), \
                 mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok), \
                 mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok), \
                 mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
                 mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_ok), \
                 mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=live_ecid_val):
                return Q.qualify_fleet(
                    ws_obj,
                    target_bdf=bdf_q,
                    skip_vram=True,
                    snapshot=snap_obj,
                    allow_unverified_sm_count=allow_unv,
                    idle_settle_s=0.0,
                )

        q_emp_res = _fake_qualify_run(ws_emp, live_ecid_val=ec_emp, allow_unv=True)
        self.assertFalse(q_emp_res["all_passed"])
        self.assertTrue(any("corrupt workspace" in x.lower() for x in q_emp_res["cards"][0]["card_spec_check"]["issues"]))
        r_emp2 = ws_emp.load_card("ECID-EMP-SECOND")
        r_emp2.update({"ecid": "ECID-EMP-SECOND", "last_bdf": bdf, "sku_id": 0x20F1})
        ws_emp.save_card("ECID-EMP-SECOND", r_emp2)
        q_emp_unr = _fake_qualify_run(ws_emp, live_ecid_val=None, allow_unv=True)
        self.assertFalse(q_emp_unr["all_passed"])
        self.assertTrue(any("corrupt workspace" in x.lower() for x in q_emp_unr["cards"][0]["card_spec_check"]["issues"]))
        ws_emp.clear_cold_verify(ec_emp, summary={})

        # 3b. pool_scan_cross_bdf: workspace-only pending gate on ANOTHER BDF (no host-global gate) MUST still block unverified ECID!
        ws_pool = ST.FleetWorkspace(self.root / "ws_pool_scan")
        rec_x_clean = {"ecid": "11112222:33334444", "last_bdf": bdf, "pending_cold_verify": None}
        rec_y_ws_only = {
            "ecid": "55556666:77778888", "last_bdf": "0000:81:00.0",
            "pending_cold_verify": {"kind": "ff_and_column", "plan_sha256": "c" * 64, "ecid": "55556666:77778888", "utc": "2026-12-17T00:00:00Z"},
        }
        ws_pool.save_card(rec_x_clean["ecid"], rec_x_clean)
        ws_pool.save_card(rec_y_ws_only["ecid"], rec_y_ws_only)
        p_pool, r_pool = Q._find_pending_cold_verify_for_card(
            rec_x_clean["ecid"], bdf,
            {rec_x_clean["ecid"]: rec_x_clean, rec_y_ws_only["ecid"]: rec_y_ws_only},
            {bdf: [rec_x_clean["ecid"]], "0000:81:00.0": [rec_y_ws_only["ecid"]]},
            ecid_verified_live=False,
            all_ws_recs=[rec_x_clean, rec_y_ws_only],
        )
        self.assertIsNotNone(p_pool, "workspace-only pending gate on another BDF must block unverified ECID")
        self.assertIn("55556666:77778888", r_pool or "")

        # 4. Slot swap / unverified ECID qualify (C10/C10b-g/C17/C18/Q08/Q15/UUID)
        ws_sw = ST.FleetWorkspace.open(self.root / "ws_slot_swap")
        ec_x = "ECID-CARD-X-VERIFIED"
        ec_y = "ECID-CARD-Y-PENDING"
        rx = ws_sw.load_card(ec_x)
        rx.update({"ecid": ec_x, "last_bdf": bdf, "sku_id": 0x20F1, "expected_sm_count": 108})
        ws_sw.save_card(ec_x, rx)
        ry = ws_sw.load_card(ec_y)
        gate_y = {"kind": "ff_and_column", "boot_id": "boot-y1", "details": {"plan_sha256": "a" * 64}}
        ry.update({"ecid": ec_y, "last_bdf": "0000:02:00.0", "sku_id": 0x20F1, "expected_sm_count": 108, "pending_cold_verify": dict(gate_y)})
        ws_sw.save_card(ec_y, ry)
        ST.set_pending_cold_verify(ec_y, dict(gate_y))
        try:
            q_sw = _fake_qualify_run(ws_sw, live_ecid_val=None)
            self.assertFalse(q_sw["all_passed"])
            c0 = q_sw["cards"][0]
            self.assertIsNotNone(c0["pending_cold_verify"])
            self.assertTrue(any(ec_y in msg and "gpcprobe" in msg for msg in c0["card_spec_check"]["issues"]))
            self.assertTrue(any(ec_y in msg for msg in c0["card_spec_check"]["failures"]))
            self.assertFalse(_fake_qualify_run(ws_sw, live_ecid_val=None, allow_unv=True)["all_passed"])
            q_sw_live_x = _fake_qualify_run(ws_sw, live_ecid_val=ec_x, gpu_uuid="GPU-X-TRUE")
            self.assertTrue(q_sw_live_x["all_passed"], q_sw_live_x)
            self.assertEqual(ws_sw.load_card(ec_x).get("last_gpu_uuid"), "GPU-X-TRUE")
            ST.pending_cold_verify_path(ec_y).write_text("{corrupt", encoding="utf-8")
            self.assertFalse(_fake_qualify_run(ws_sw, live_ecid_val=None)["all_passed"])
            ST.pending_cold_verify_path(ec_y).unlink()
            self.assertFalse(_fake_qualify_run(ws_sw, live_ecid_val=None)["all_passed"])
        finally:
            ST.clear_pending_cold_verify(ec_y)

        ry["pending_cold_verify"] = None
        ws_sw.save_card(ec_y, ry)
        q_uuid_mm = _fake_qualify_run(ws_sw, live_ecid_val=None, gpu_uuid="GPU-OTHER-CARD", allow_unv=True)
        self.assertIsNone(q_uuid_mm["cards"][0]["ecid"])
        self.assertEqual(q_uuid_mm["cards"][0]["ecid_source"], "none")

        ws_c17 = ST.FleetWorkspace.open(self.root / "ws_c17")
        rc17 = ws_c17.load_card("ECID-C17-PREV")
        rc17.update({"ecid": "ECID-C17-PREV", "last_bdf": "", "previous_bdf": bdf, "sku_id": 0x20F1, "pending_cold_verify": dict(gate_y)})
        ws_c17.save_card("ECID-C17-PREV", rc17)
        self.assertFalse(_fake_qualify_run(ws_c17, live_ecid_val=None, allow_unv=True)["all_passed"])

        ws_c18 = ST.FleetWorkspace.open(self.root / "ws_c18")
        rc18 = ws_c18.load_card("ECID-C18-DIR")
        rc18.update({"ecid": "", "last_bdf": bdf, "sku_id": 0x20F1, "pending_cold_verify": dict(gate_y)})
        ws_c18.save_card("ECID-C18-DIR", rc18)
        self.assertFalse(_fake_qualify_run(ws_c18, live_ecid_val=None, allow_unv=True)["all_passed"])

        ws_q08 = ST.FleetWorkspace.open(self.root / "ws_q08")
        gate_q08 = {"kind": "ff_and_column", "boot_id": "boot-q08", "details": {"plan_sha256": "b" * 64}}
        ST.record_cleared_cold_verify("ECID-Q08-A", gate_q08)
        r_qa = ws_q08.load_card("ECID-Q08-A")
        r_qa.update({"ecid": "ECID-Q08-A", "last_bdf": bdf, "sku_id": 0x20F1, "pending_cold_verify": dict(gate_q08)})
        ws_q08.save_card("ECID-Q08-A", r_qa)
        r_qb = ws_q08.load_card("ECID-Q08-B")
        r_qb.update({"ecid": "ECID-Q08-B", "last_bdf": bdf, "sku_id": 0x20F1})
        ws_q08.save_card("ECID-Q08-B", r_qb)
        self.assertTrue(_fake_qualify_run(ws_q08, live_ecid_val=None, allow_unv=True)["all_passed"])
        pg_q15, _ = Q._find_pending_cold_verify_for_card(
            None, bdf, {"ECID-Q15": {"ecid": "ECID-Q15", "last_bdf": bdf.upper(), "pending_cold_verify": dict(gate_y)}}, {}
        )
        self.assertIsNotNone(pg_q15)

        # 5. CAS clear_pending_cold_verify & clear_cold_verify (S10/S11/S12/S13/S14/S15/S17/expect_no_gate)
        ec_cas = "ECID-CAS-TEST-1"
        ws_cas = ST.FleetWorkspace.open(self.root / "ws_cas")
        g1 = {"kind": "ff_and_column", "boot_id": "boot-c1", "details": {"plan_sha256": "1" * 64}}
        g2 = {"kind": "ff_and_column", "boot_id": "boot-c2", "details": {"plan_sha256": "2" * 64}}
        g_old = {"kind": "ff_and_column", "boot_id": "boot-old", "details": {"plan_sha256": "3" * 64, "disable_only": False}}
        try:
            ST.set_pending_cold_verify(ec_cas, dict(g1))
            ST.pending_cold_verify_path(ec_cas).write_text("{corrupt", encoding="utf-8")
            self.assertFalse(ST.clear_pending_cold_verify(ec_cas, expected_gate=g1))
            self.assertTrue(ST.pending_cold_verify_path(ec_cas).exists())
            self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={}, expected_gate=g1))
            self.assertTrue(ST.pending_cold_verify_path(ec_cas).exists())
            ST.pending_cold_verify_path(ec_cas).unlink()

            ST.set_pending_cold_verify(ec_cas, dict(g2))
            self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={}, expected_gate=g1))
            self.assertFalse(ST.is_gate_in_cleared_ledger(ec_cas, g2))
            self.assertIsNotNone(ST.get_pending_cold_verify(ec_cas))

            ST.clear_pending_cold_verify(ec_cas)
            rc = ws_cas.load_card(ec_cas)
            rc["pending_cold_verify"] = dict(g2)
            ws_cas.save_card(ec_cas, rc)
            self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={}, expected_gate=g1))
            self.assertEqual(ws_cas.load_card(ec_cas)["pending_cold_verify"], g2)

            rc["pending_cold_verify"] = "corrupt_str"
            ws_cas.save_card(ec_cas, rc)
            self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={}, expected_gate=g1))

            rc["pending_cold_verify"] = dict(g1)
            ws_cas.save_card(ec_cas, rc)
            ST.set_pending_cold_verify(ec_cas, dict(g1))
            with mock.patch.object(ST, "clear_pending_cold_verify", return_value=False):
                self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={}, expected_gate=g1))
            self.assertEqual(ws_cas.load_card(ec_cas)["pending_cold_verify"], g1)

            ST.record_cleared_cold_verify(ec_cas, g_old)
            rc["pending_cold_verify"] = dict(g_old)
            ws_cas.save_card(ec_cas, rc)
            self.assertTrue(ws_cas.clear_cold_verify(ec_cas, summary={}, expected_gate=g1))
            self.assertIsNone(ws_cas.load_card(ec_cas)["pending_cold_verify"])
            self.assertIsNone(ST.get_pending_cold_verify(ec_cas))

            ST.set_pending_cold_verify(ec_cas, dict(g2))
            self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={}, expect_no_gate=True))
            self.assertIsNotNone(ST.get_pending_cold_verify(ec_cas))
            ST.clear_pending_cold_verify(ec_cas)
            self.assertTrue(ws_cas.clear_cold_verify(ec_cas, summary={}, expect_no_gate=True))
        finally:
            ST.clear_pending_cold_verify(ec_cas)

        # 6. Burn-side MULTIWS2 (B06 & B03) + verify TOCTOUCLR (V19/V02/V03/V10/V11/V18) + legacy (V04/V17/empty) + WSONLYRCPT + corrupt intake
        ws_b = ST.FleetWorkspace.open(self.root / "ws_burn_multiws")
        hw_b = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_b = hw_b.make_bank_cls()
        sn_b = IN.intake_card_driverless(bdf, ws_b, bank_cls=bcls_b)
        ec_b = sn_b["ecid"]
        plan_b = BU.create_combined_plan(sn_b, ws_b, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        hb_1 = dict(ST.host_binding(), boot_id="boot-b12-1")
        hb_2 = dict(ST.host_binding(), boot_id="boot-b12-2")
        with mock.patch.object(ST, "host_binding", return_value=hb_1), \
             mock.patch.object(BU, "host_binding", return_value=hb_1):
            BU.execute_combined_burn(bdf, Path(plan_b["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls_b)
        g_burn = ST.get_pending_cold_verify(ec_b)
        try:
            ST.record_cleared_cold_verify(ec_b, g_old)
            rb = ws_b.load_card(ec_b)
            rb["pending_cold_verify"] = dict(g_old)
            ws_b.save_card(ec_b, rb)
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, Path(plan_b["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls_b)
            self.assertIsNone(ws_b.load_card(ec_b)["pending_cold_verify"])

            ST.record_cleared_cold_verify(ec_b, g_burn)
            rb = ws_b.load_card(ec_b)
            rb["pending_cold_verify"] = dict(g_burn)
            ws_b.save_card(ec_b, rb)
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, Path(plan_b["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls_b)
            self.assertIsNotNone(ws_b.load_card(ec_b)["pending_cold_verify"])

            hw_b.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw_b.regs[C.REG_DSOV] = 1
            hw_b.regs[C.OPT_REGS["devida"]] = 0x20F1
            hw_b.regs[C.OPT_REGS["devidb"]] = 0x20F1
            hw_b.regs[C.OPT_REGS["gpc_disable"]] = 0x00
            for gi in range(8):
                hw_b.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = 0x00
            hw_b.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
            hw_b.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
            hw_b.regs[C.REG_LNKCAP2] = 0x1E

            ST.pending_cold_verify_path(ec_b).write_text("{bad", encoding="utf-8")
            with mock.patch.object(ST, "host_binding", return_value=hb_2), \
                 mock.patch.object(BU, "host_binding", return_value=hb_2):
                with self.assertRaises(B.HardwareError) as ctx_v18:
                    BU.verify_cold_boot(bdf, Path(plan_b["plan_path"]), ws_b, bank_cls=bcls_b)
            self.assertIn("corrupt pending_cold_verify", str(ctx_v18.exception))

            ST.set_pending_cold_verify(ec_b, dict(g_burn))
            rb = ws_b.load_card(ec_b)
            rb["pending_cold_verify"] = None
            ws_b.save_card(ec_b, rb)
            @contextlib.contextmanager
            def _race_before_lock():
                ST.set_pending_cold_verify(ec_b, {"kind": "ff_and_column", "boot_id": "boot-newer-v19", "details": {"plan_sha256": "e" * 64}})
                yield
            with mock.patch.object(BU, "hardware_lock", _race_before_lock), \
                 mock.patch.object(ST, "host_binding", return_value=hb_2), \
                 mock.patch.object(BU, "host_binding", return_value=hb_2):
                with self.assertRaises(B.HardwareError) as ctx_v19:
                    BU.verify_cold_boot(bdf, Path(plan_b["plan_path"]), ws_b, bank_cls=bcls_b)
            self.assertIn("does not match", str(ctx_v19.exception))

            ST.set_pending_cold_verify(ec_b, dict(g_burn))
            rb = ws_b.load_card(ec_b)
            rb["expected_sm_count"] = 74
            ws_b.save_card(ec_b, rb)
            orig_intake_txt = Path(rb["latest_intake"]).read_text(encoding="utf-8")
            _orig_two_pass = bcls_b.read_all_rows_two_pass
            def _racing_two_pass(self_bk):
                res_tp = _orig_two_pass(self_bk)
                ST.set_pending_cold_verify(ec_b, {"kind": "ff_and_column", "boot_id": "boot-raced-v02", "details": {"plan_sha256": "d" * 64}})
                return res_tp
            with mock.patch.object(bcls_b, "read_all_rows_two_pass", _racing_two_pass), \
                 mock.patch.object(ST, "host_binding", return_value=hb_2), \
                 mock.patch.object(BU, "host_binding", return_value=hb_2):
                vr_race = BU.verify_cold_boot(bdf, Path(plan_b["plan_path"]), ws_b, bank_cls=bcls_b)
            self.assertFalse(vr_race["gate_cleared"])
            self.assertEqual(vr_race["gate_clear_reason"], "pending_gate_changed_concurrently")
            self.assertEqual(ST.get_pending_cold_verify(ec_b)["boot_id"], "boot-raced-v02")
            self.assertEqual(ws_b.load_card(ec_b).get("expected_sm_count"), 74)
            self.assertEqual(Path(ws_b.load_card(ec_b)["latest_intake"]).read_text(encoding="utf-8"), orig_intake_txt)

            ST.clear_pending_cold_verify(ec_b)
            ST.pass1_receipt_path(ec_b).unlink(missing_ok=True)
            post_dump_p = self.root / "legacy_post_dump.json"
            post_dump_p.write_text(
                json.dumps({"rows_512": [f"0x{hw_b.rows[r]:08X}" for r in range(C.ROW_COUNT)]}),
                encoding="utf-8",
            )
            sym_plan = self.root / "sym_legacy_plan.json"
            sym_plan.symlink_to(plan_b["plan_path"])
            leg_gate = {
                "kind": "ff_and_column", "boot_id": "boot-leg-1",
                "details": {
                    "plan_path": str(plan_b["plan_path"]),
                    "ff_burned": len(plan_b["ff"]["records"]),
                    "column_burned": 0,
                    "post_dump_path": str(post_dump_p),
                },
            }
            rb = ws_b.load_card(ec_b)
            rb["pending_cold_verify"] = dict(leg_gate)
            ws_b.save_card(ec_b, rb)
            with mock.patch.object(ST, "host_binding", return_value=hb_2), \
                 mock.patch.object(BU, "host_binding", return_value=hb_2):
                vr_sym = BU.verify_cold_boot(bdf, sym_plan, ws_b, bank_cls=bcls_b)
            self.assertFalse(vr_sym["gate_cleared"])
            with mock.patch.object(ST, "host_binding", return_value=hb_2), \
                 mock.patch.object(BU, "host_binding", return_value=hb_2):
                vr_leg = BU.verify_cold_boot(bdf, Path(plan_b["plan_path"]), ws_b, bank_cls=bcls_b)
            self.assertTrue(vr_leg["gate_cleared"])
            self.assertEqual(vr_leg["gate_clear_reason"], "legacy_gate_cleared")
            self.assertIs(vr_leg.get("pass1_receipt_minted"), False)
            self.assertEqual(
                vr_leg.get("pass1_receipt_not_minted_reason"),
                "workspace_only_pending_gate_cannot_mint_host_global_pass1_receipt",
            )
            p_cli = cimp_10g.build_parser()
            ns_cli = p_cli.parse_args(["--state-dir", str(ws_b.root), "verify-cold", "--bdf", bdf, "--plan", str(plan_b["plan_path"])])
            self.assertEqual(ns_cli.state_dir, str(ws_b.root))
            buf_cli = io.StringIO()
            with mock.patch.object(cimp_10g, "verify_cold_boot", return_value=vr_leg), \
                 contextlib.redirect_stdout(buf_cli):
                rc_cli = cimp_10g._cmd_verify_cold(ns_cli)
            self.assertEqual(rc_cli, 0)
            self.assertIn("Pass-1 receipt was NOT minted", buf_cli.getvalue())

            empty_plan = dict(plan_b)
            empty_plan["ff"] = dict(plan_b["ff"], records=[], summary=dict(plan_b["ff"]["summary"], sm_after=128))
            empty_plan["column"] = dict(plan_b["column"], ops=[])
            empty_plan_p = self.root / "legacy_empty_plan.json"
            empty_plan_p.write_text(json.dumps(empty_plan), encoding="utf-8")
            rb = ws_b.load_card(ec_b)
            rb["pending_cold_verify"] = {
                "kind": "ff_and_column", "boot_id": "boot-leg-empty",
                "details": {"plan_path": str(empty_plan_p), "ff_burned": 0, "column_burned": 0, "post_dump_path": str(post_dump_p)},
            }
            ws_b.save_card(ec_b, rb)
            Path(rb["latest_intake"]).write_text("{corrupt_intake", encoding="utf-8")
            with mock.patch.object(ST, "host_binding", return_value=hb_2), \
                 mock.patch.object(BU, "host_binding", return_value=hb_2):
                vr_emp = BU.verify_cold_boot(bdf, empty_plan_p, ws_b, bank_cls=bcls_b)
            self.assertTrue(vr_emp["passed"])
            self.assertTrue(vr_emp["gate_cleared"])
            self.assertEqual(vr_emp["gate_clear_reason"], "legacy_gate_cleared")
            self.assertTrue(Path(vr_emp["receipt_path"]).is_file())
            self.assertTrue(any("latest_intake" in w for w in vr_emp.get("warnings") or []))
        finally:
            ST.clear_pending_cold_verify(ec_b)

    def test_a100_origin_equality_symlink_bar0_guard_fuseaddr_bdf_row_tolerance_and_remote_gates(self) -> None:
        """Cover A100 module-origin equality (O01/O02/O03/O05/O07/S03 + preloaded ten_gb.bar0 lock hijack),
        10 GB InfoROM gates (G04/G06), guard FUSEADDR <512 + idle restore (F07), VERIFY_LIVE_PY exact BDF /
        post-sweep ECC columns / --bdf row tolerance, and remote backup/flash pre-checks."""
        import importlib.util
        import shlex
        import struct
        import subprocess
        import types
        import cimp_a100 as ca

        bdf = "0000:41:00.0"

        fake_bar0_ok = {"live_sw": [], "gfw_raw": 0x3FF, "opt_ecc": 1, "r6": (1 << 28), "r7": (1 << 28), "ecid_human": "ECID-A100-ORIG"}
        repo_root = Path(ca.__file__).resolve().parents[2]
        outside_st = self.root / "planted_state.py"
        outside_st.write_text(
            "active_volatile_probe_taint = lambda: None\n"
            "find_unmatched_journal_begin = lambda _e: None\n"
            "get_burn_in_progress = lambda _e: None\n"
            "get_global_partial_hold = lambda _e: None\n",
            encoding="utf-8",
        )
        sp_out = importlib.util.spec_from_file_location("ten_gb.state", str(outside_st))
        mod_out = importlib.util.module_from_spec(sp_out)
        sp_out.loader.exec_module(mod_out)
        mod_root = types.ModuleType("ten_gb.state")
        mod_root.__spec__ = types.SimpleNamespace(origin=str(repo_root / "README.md"))
        mod_root.__file__ = str(repo_root / "README.md")
        for fn in ("active_volatile_probe_taint", "find_unmatched_journal_begin", "get_burn_in_progress", "get_global_partial_hold"):
            setattr(mod_root, fn, lambda *_a, **_k: None)
        mod_nofile = types.ModuleType("ten_gb.state")
        for fn in ("active_volatile_probe_taint", "find_unmatched_journal_begin", "get_burn_in_progress", "get_global_partial_hold"):
            setattr(mod_nofile, fn, lambda *_a, **_k: None)

        orig_tgb_pkg = sys.modules.get("ten_gb")
        orig_tgb_state = sys.modules.get("ten_gb.state")
        try:
            # symlinked_state_module: symlink pointing directly to REAL tools/ten_gb/state.py MUST STILL be rejected!
            sym_real_st = self.root / "sym_to_real_state.py"
            os.symlink(str(repo_root / "tools" / "ten_gb" / "state.py"), str(sym_real_st))
            mod_sym_real = types.ModuleType("ten_gb.state")
            mod_sym_real.__spec__ = types.SimpleNamespace(origin=str(sym_real_st))
            mod_sym_real.__file__ = str(sym_real_st)
            for fn in ("active_volatile_probe_taint", "find_unmatched_journal_begin", "get_burn_in_progress", "get_global_partial_hold"):
                setattr(mod_sym_real, fn, lambda *_a, **_k: None)
            # O_sim_origin: spoofed ten_gb.sim in sys.modules MUST NOT hijack _resolve_cardlock_path!
            mod_bad_sim = types.ModuleType("ten_gb.sim")
            mod_bad_sim.__spec__ = types.SimpleNamespace(origin=str(self.root / "evil_sim.py"))
            mod_bad_sim.active_sim = lambda: types.SimpleNamespace(root=str(self.root / "evil_sim_root"))
            with mock.patch.dict(sys.modules, {"ten_gb.bar0": None, "ten_gb.sim": mod_bad_sim}):
                self.assertEqual(ca._resolve_cardlock_path(), ca._A100_SHARED_LOCK_PATH)

            for label_m, bad_mod in (("O01_outside", mod_out), ("O02_repo_root", mod_root), ("O03_sym_real", mod_sym_real), ("O05_no_file", mod_nofile)):
                fake_pkg = types.ModuleType("ten_gb")
                fake_pkg.state = bad_mod
                sys.modules["ten_gb"] = fake_pkg
                sys.modules["ten_gb.state"] = bad_mod
                with mock.patch.object(ca, "_read_bar0_inforom_guard", return_value=fake_bar0_ok):
                    with self.assertRaises(ValueError, msg=f"{label_m} must be refused"):
                        ca._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
        finally:
            if orig_tgb_pkg is not None:
                sys.modules["ten_gb"] = orig_tgb_pkg
            else:
                sys.modules.pop("ten_gb", None)
            if orig_tgb_state is not None:
                sys.modules["ten_gb.state"] = orig_tgb_state
            else:
                sys.modules.pop("ten_gb.state", None)

        fake_b0 = types.ModuleType("ten_gb.bar0")
        fake_b0._TEST_LOCK_PATH_OVERRIDE = "/tmp/hijacked-lock"
        fake_b0.__spec__ = types.SimpleNamespace(origin=str(outside_st))
        orig_b0 = sys.modules.get("ten_gb.bar0")
        orig_sim = sys.modules.get("ten_gb.sim")
        try:
            sys.modules["ten_gb.bar0"] = fake_b0
            sys.modules.pop("ten_gb.sim", None)
            self.assertEqual(ca._resolve_cardlock_path(), ca._A100_SHARED_LOCK_PATH)
        finally:
            if orig_b0 is not None:
                sys.modules["ten_gb.bar0"] = orig_b0
            else:
                sys.modules.pop("ten_gb.bar0", None)
            if orig_sim is not None:
                sys.modules["ten_gb.sim"] = orig_sim

        for case_name, setup_fn in (
            ("O03_sym_state", lambda d: (
                (d / "tools" / "cimp").mkdir(parents=True),
                (d / "tools" / "ten_gb").mkdir(parents=True),
                shutil.copyfile(ca.__file__, d / "tools" / "cimp" / "cimp_a100.py"),
                (d / "tools" / "ten_gb" / "state.py").symlink_to(outside_st),
                d / "tools" / "cimp" / "cimp_a100.py",
            )[-1]),
            ("O07_empty_tengb", lambda d: (
                (d / "tools" / "cimp").mkdir(parents=True),
                (d / "tools" / "ten_gb").mkdir(parents=True),
                shutil.copyfile(ca.__file__, d / "tools" / "cimp" / "cimp_a100.py"),
                d / "tools" / "cimp" / "cimp_a100.py",
            )[-1]),
            ("S03_tools_kit", lambda d: (
                (d / "tools" / "kit").mkdir(parents=True),
                (d / "tools" / "ten_gb").mkdir(parents=True),
                shutil.copyfile(ca.__file__, d / "tools" / "kit" / "cimp_a100.py"),
                shutil.copyfile(outside_st, d / "tools" / "ten_gb" / "state.py"),
                d / "tools" / "kit" / "cimp_a100.py",
            )[-1]),
        ):
            case_dir = self.root / case_name
            ca_copy = setup_fn(case_dir)
            r_sub = subprocess.run(
                [sys.executable, "-I", "-c",
                 f"import importlib.util, sys; s = importlib.util.spec_from_file_location('ca_iso', {str(ca_copy)!r}); "
                 "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                 "assert m._ensure_repo_tools_on_sys_path() is False, 'expected False'"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_sub.returncode, 0, f"{case_name} failed: {r_sub.stderr}")

        with mock.patch.object(ca, "_read_bar0_inforom_guard", return_value=fake_bar0_ok), \
             mock.patch.object(ST, "active_volatile_probe_taint", return_value=None), \
             mock.patch.object(ST, "get_global_partial_hold", return_value=None), \
             mock.patch.object(ST, "get_burn_in_progress", return_value={"burn_in_progress": True, "boot_id": "b1"}):
            with self.assertRaises(ValueError) as ctx_g04:
                ca._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
        self.assertIn("burn-in-progress", str(ctx_g04.exception))

        fake_bar0_no_ecid = dict(fake_bar0_ok, ecid_human="")
        with mock.patch.object(ca, "_read_bar0_inforom_guard", return_value=fake_bar0_no_ecid):
            with self.assertRaises(ValueError) as ctx_g06:
                ca._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
        self.assertIn("live ECID", str(ctx_g06.exception))

        fake_sys_g = self.root / "sysfs_guard" / bdf
        fake_sys_g.mkdir(parents=True)
        (fake_sys_g / "config").write_bytes(struct.pack("<HHH", 0x10DE, 0x20B5, 0x0002))
        (fake_sys_g / "resource0").write_bytes(b"\x00" * 16)
        class _GuardMM:
            def __init__(self, b): self._b = b
            def __buffer__(self, flags): return memoryview(self._b)
            def close(self): pass
        _real_path_g = Path
        def _fake_path_g(p, *a):
            if str(p) == "/sys/bus/pci/devices":
                return fake_sys_g.parent
            return _real_path_g(p, *a)

        for g_case, init_addr, busy_end, want_final_addr in (
            ("ok_restore", 15, False, 15),
            ("bound_512_skip", 512, False, 7),
            ("busy_end_skip_F07", 15, True, 7),
        ):
            buf = bytearray(ca._BAR0_SPAN_A100)
            struct.pack_into("<I", buf, ca._REG_EN_SW_OVERRIDE, 0)
            struct.pack_into("<I", buf, ca._REG_IFF_SW_FUSING, 0)
            struct.pack_into("<I", buf, ca._REG_IFF_RECORD, ca._IFF_RECORD_FACTORY)
            struct.pack_into("<I", buf, ca._REG_GFW_BOOT, 0x3FF)
            struct.pack_into("<I", buf, ca._REG_OPT_ECC_EN, 1)
            struct.pack_into("<I", buf, ca._REG_FUSECTRL, 0x00040000)
            struct.pack_into("<I", buf, ca._REG_DEBUGCTRL, 0)
            struct.pack_into("<I", buf, ca._REG_FUSEADDR, init_addr)
            _orig_pack_g = struct.pack_into
            _orig_unpack_g = struct.unpack_from
            reads_ctrl = [0]
            def _g_pack(fmt, target, off, val):
                _orig_pack_g(fmt, buf, off, val)
                if off == ca._REG_FUSECTRL and val == 0x1:
                    row_now = _orig_unpack_g("<I", buf, ca._REG_FUSEADDR)[0]
                    _orig_pack_g("<I", buf, ca._REG_FUSERDATA, (1 << 28) if row_now in (6, 7) else 0)
                    _orig_pack_g("<I", buf, ca._REG_FUSECTRL, 0x00040000)
            def _g_unpack(fmt, target, off):
                if busy_end and off == ca._REG_FUSECTRL:
                    reads_ctrl[0] += 1
                    if reads_ctrl[0] >= 6:
                        return (0x00010000,)
                return _orig_unpack_g(fmt, target, off)
            orig_b0_g = sys.modules.get("ten_gb.bar0")
            try:
                sys.modules.pop("ten_gb.bar0", None)
                with mock.patch.object(ca, "Path", side_effect=_fake_path_g), \
                     mock.patch.object(ca, "_wake_pci_device_stdlib"), \
                     mock.patch.object(ca.mmap, "mmap", return_value=_GuardMM(buf)), \
                     mock.patch.object(ca.struct, "pack_into", side_effect=_g_pack), \
                     mock.patch.object(ca.struct, "unpack_from", side_effect=_g_unpack):
                    res_g = ca._read_bar0_inforom_guard(bdf, need_ecid=False)
                self.assertEqual(res_g["r6"], 1 << 28, g_case)
                got_addr = _orig_unpack_g("<I", buf, ca._REG_FUSEADDR)[0]
                self.assertEqual(got_addr, want_final_addr, f"{g_case}: FUSEADDR={got_addr} != {want_final_addr}")
            finally:
                if orig_b0_g is not None:
                    sys.modules["ten_gb.bar0"] = orig_b0_g

        logs_r01: list[str] = []
        with mock.patch.object(ca.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(ca.sys.stdout, "isatty", return_value=True), \
             mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "is_20b5": False, "pci_did": "0x20c2", "bdf": bdf}):
            rc_r01 = ca.run_remote_a100_flash(None, "default", {}, {}, card_label="c1", snap_path="", flasher_path="", rom_path="", backup_dir="", bdf=bdf, log=logs_r01.append)
        self.assertEqual(rc_r01, 1)
        self.assertTrue(any("not 0x20b5" in ln for ln in logs_r01))

        fake_snap_r02 = self.root / "r02_snap.json"
        fake_snap_r02.write_text(json.dumps({"rows": {str(r): "0x11111111" for r in range(8, 16)}}), encoding="utf-8")
        fake_nv_r02 = self.root / "nvflash_r02"
        fake_nv_r02.write_bytes(b"\x7fELF")
        with mock.patch.object(ca, "probe_bench_a100_recovery", return_value={"ok": True, "pci_did": "0x20b5", "bdf": bdf}):
            with self.assertRaises(ValueError) as ctx_r02:
                ca.run_remote_a100_backup(
                    None, "default", {}, {}, card_label="c1", snap_path=str(fake_snap_r02),
                    nvflash_path=str(fake_nv_r02), backup_dir=str(self.root / "bk_r02"), bdf=bdf,
                )
        self.assertIn("0x20c2", str(ctx_r02.exception))

        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        lib_d = self.root / "fc_stub"
        lib_d.mkdir()
        (lib_d / "fc.c").write_text(
            '#include <stdlib.h>\n#include <string.h>\n'
            'int cuInit(unsigned int f) { (void)f; return 0; }\n'
            'int cuDeviceGetByPCIBusId(int *dev, const char *bus) { (void)bus; if (dev) *dev = 0; return 0; }\n'
            'int cuDeviceGetPCIBusId(char *buf, int len, int dev) {\n'
            '  (void)dev; const char *v = getenv("STUB_CUDA_BDF"); if (!v) v = "0000:41:00.0";\n'
            '  strncpy(buf, v, (size_t)(len > 0 ? len - 1 : 0)); if (len > 0) buf[len - 1] = 0; return 0;\n'
            '}\n'
            'int cuDeviceGetAttribute(int *pi, int attr, int dev) { (void)attr; (void)dev; if (pi) *pi = 108; return 0; }\n',
            encoding="utf-8",
        )
        subprocess.run(["gcc", "-shared", "-fPIC", "-O2", str(lib_d / "fc.c"), "-o", str(lib_d / "libcuda.so.1")], check=True)
        for _alias in ("libcuda.so", "libnvidia-ml.so.1", "libnvidia-ml.so"):
            (lib_d / _alias).write_bytes(b"NOT_AN_ELF_STUB\n")
        vbin = self.root / "vbin_stub"
        vbin.mkdir()
        (vbin / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (vbin / "dmesg").chmod(0o755)
        def _vl12(rows_txt: str, bdf_arg: str, post_ecc: str = "0, 0, 0, 0, 0, 0, No", cuda_bdf: str = "0000:41:00.0") -> dict:
            (vbin / "nvidia-smi").write_text(
                "#!/bin/sh\ncase \"$*\" in\n"
                f"  *--query-gpu=index,pci.bus_id*) printf '%s\\n' {shlex.quote(rows_txt)}; exit 0 ;;\n"
                f"  *ecc.errors.uncorrected*) printf '%s\\n' {shlex.quote(post_ecc)}; exit 0 ;;\n"
                "  *-q) echo '    BAR1 Memory Usage'; echo '        Total : 131072 MiB'; exit 0 ;;\n"
                "esac\nexit 0\n",
                encoding="utf-8",
            )
            (vbin / "nvidia-smi").chmod(0o755)
            r = subprocess.run(
                [sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "1", "1", "0", bdf_arg],
                env={"PATH": f"{vbin}:{os.environ.get('PATH', '')}", "LD_LIBRARY_PATH": str(lib_d), "STUB_CUDA_BDF": cuda_bdf},
                capture_output=True, text=True, check=True,
            )
            return json.loads(r.stdout.strip().splitlines()[-1])

        r41 = "0, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        r41_d32 = "0, 00010000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        r01_bad = "1, 00000000:01:00.0, NVIDIA L4, [N/A], 0x16EB10DE, 95.04, 23034, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        d_v05 = _vl12(r41_d32, "0000:41:00.0", cuda_bdf="00010000:41:00.0")
        self.assertFalse(d_v05["ok"])
        self.assertTrue(any("not found" in e for e in d_v05["errors"]))
        d_v47 = _vl12(r41, "0000:41:00.0", post_ecc="0, 0, 0")
        self.assertFalse(d_v47["checks"].get("ecc_post_ok"))
        self.assertFalse(d_v47["ok"])
        self.assertTrue(_vl12(r41 + "\n" + r01_bad, "0000:41:00.0")["ok"])
        self.assertFalse(_vl12(r41 + "\n" + r01_bad, "")["ok"])
        d_bad_tgt = _vl12(r41 + "\n" + r01_bad, "0000:01:00.0")
        self.assertFalse(d_bad_tgt["ok"])
        self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_bad_tgt["errors"]))

    def test_burn_state_exclusions_recovery_and_post_clear_warnings(self) -> None:
        """Cover pending_verify symlink/non-dir handling, cleared-ledger no-mkdir, expect_no_gate CAS
        races, truthiness-safe empty pending dicts, legacy missing column_burned, Pass-1 re-verify
        warnings, pre-clear exclusion/recovery persistence, quarantine of malformed exclusions,
        and non-fatal post-clear housekeeping errors (T06-T08/T10/T14/T15/RECFAIL/WARNRE)."""
        import contextlib
        import io
        import shutil
        import cimp_10g
        from ten_gb import bar0 as B, burn as BU

        bdf = "0000:61:00.0"

        # 1. Read-only cleared-ledger lookup does not create pending_verify directory
        pv_dir = ST._global_state_root() / "pending_verify"
        if pv_dir.exists() or pv_dir.is_symlink():
            if pv_dir.is_symlink() or pv_dir.is_file():
                pv_dir.unlink()
            else:
                shutil.rmtree(pv_dir)
        sample_gate = {"kind": "ff_and_column", "boot_id": "boot-n20", "details": {"plan_sha256": "a" * 64}}
        self.assertFalse(ST.is_gate_in_cleared_ledger("ECID-LEDGER-NOMKDIR", sample_gate))
        self.assertFalse(pv_dir.exists())

        # 2. list_pending_cold_verify_entries catches symlinked dir, regular file, and uppercase .JSON
        real_pv = self.root / "real_pv_target"
        real_pv.mkdir(parents=True, mode=0o700)
        pv_dir.parent.mkdir(parents=True, exist_ok=True)
        pv_dir.symlink_to(real_pv)
        ent_sym = ST.list_pending_cold_verify_entries()
        self.assertEqual(len(ent_sym), 1)
        self.assertIn("corrupt_state_file", ent_sym[0]["data"])
        pv_dir.unlink()

        pv_dir.write_text("not-a-dir", encoding="utf-8")
        ent_file = ST.list_pending_cold_verify_entries()
        self.assertEqual(len(ent_file), 1)
        self.assertIn("corrupt_state_file", ent_file[0]["data"])
        pv_dir.unlink()

        pv_dir.mkdir(parents=True, mode=0o700)
        (pv_dir / "pending_upper.JSON").write_text(json.dumps({"ecid": "ECID-UPPER", "kind": "ff_and_column"}), encoding="utf-8")
        ent_up = ST.list_pending_cold_verify_entries()
        self.assertTrue(any("pending_upper.JSON" in e["path"] for e in ent_up))
        (pv_dir / "pending_upper.JSON").unlink()

        # 3. expect_no_gate CAS refuses global gate, workspace-only gate, and race inside clear_pending
        ws_cas = ST.FleetWorkspace.open(self.root / "ws_cas_nogate")
        ec_cas = "ECID-CAS-NOGATE"
        g_cas = {"kind": "ff_and_column", "boot_id": "boot-cas-1", "details": {"plan_sha256": "b" * 64}}
        ST.set_pending_cold_verify(ec_cas, dict(g_cas))
        self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={"ok": True}, expect_no_gate=True))
        self.assertIsNotNone(ST.get_pending_cold_verify(ec_cas))
        ST.clear_pending_cold_verify(ec_cas)

        r_cas = ws_cas.load_card(ec_cas)
        r_cas["pending_cold_verify"] = dict(g_cas)
        ws_cas.save_card(ec_cas, r_cas)
        self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={"ok": True}, expect_no_gate=True))
        self.assertIsNotNone(ws_cas.load_card(ec_cas).get("pending_cold_verify"))
        r_cas["pending_cold_verify"] = None
        ws_cas.save_card(ec_cas, r_cas)

        # Race appearing inside clear_pending_cold_verify after clear_cold_verify read None
        get_calls = {"n": 0}
        def _race_get(ec_arg):
            get_calls["n"] += 1
            if get_calls["n"] == 1:
                return None
            return dict(g_cas)
        with mock.patch.object(ST, "get_pending_cold_verify", side_effect=_race_get):
            self.assertFalse(ws_cas.clear_cold_verify(ec_cas, summary={"ok": True}, expect_no_gate=True))
        self.assertGreaterEqual(get_calls["n"], 2)
        ST.set_pending_cold_verify(ec_cas, dict(g_cas))
        self.assertFalse(ST.clear_pending_cold_verify(ec_cas, expect_no_gate=True))
        ST.clear_pending_cold_verify(ec_cas)

        # 4. End-to-end Pass-1 burn -> verify -> no-gate re-verify (no false warning) -> CAS mid-verify race ->
        #    legacy missing column_burned -> post-clear housekeeping exception -> empty-dict burn refusal -> Pass-2 note
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls = hw.make_bank_cls()
        ws_b = ST.FleetWorkspace.open(self.root / "ws_burn_exclusions")
        hb_1 = dict(ST.host_binding(), boot_id="boot-seq-1")
        hb_2 = dict(ST.host_binding(), boot_id="boot-seq-2")
        with mock.patch.object(ST, "host_binding", return_value=hb_1), \
             mock.patch.object(BU, "host_binding", return_value=hb_1):
            snap_1 = IN.intake_card_driverless(bdf, ws_b, bank_cls=bcls)
            ec_b = snap_1["ecid"]
            plan_1 = BU.create_combined_plan(
                snap_1, ws_b,
                ff_opts=FP.FFPlanOptions(rebrand="a100-40g"),
            )
            BU.execute_combined_burn(bdf, Path(plan_1["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls)

        # Truthiness-safe empty pending dict check inside execute_combined_burn
        with mock.patch.object(ST, "get_pending_cold_verify", return_value=None), \
             mock.patch.object(BU, "get_pending_cold_verify", return_value=None), \
             mock.patch.object(BU, "extract_workspace_pending_gate", return_value=({}, False)):
            with self.assertRaises(B.HardwareError) as ctx_emp:
                BU.execute_combined_burn(bdf, Path(plan_1["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls)
        self.assertIn("pending cold-boot verification", str(ctx_emp.exception))

        # Cold-boot silicon state after Pass 1
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_DSOV] = 1
        hw.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw.regs[C.OPT_REGS["gpc_disable"]] = 0x00
        for gi in range(8):
            hw.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = 0x00
        hw.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw.regs[C.REG_LNKCAP2] = 0x1E

        with mock.patch.object(ST, "host_binding", return_value=hb_2), \
             mock.patch.object(BU, "host_binding", return_value=hb_2):
            v1 = BU.verify_cold_boot(bdf, Path(plan_1["plan_path"]), ws_b, bank_cls=bcls)
        self.assertTrue(v1["passed"])
        self.assertTrue(v1["gate_cleared"])
        self.assertTrue(v1.get("pass1_receipt_minted"))

        # Re-verify with no gate when Pass-1 receipt already exists -> no false NOT-minted warning
        with mock.patch.object(ST, "host_binding", return_value=hb_2), \
             mock.patch.object(BU, "host_binding", return_value=hb_2):
            v_re = BU.verify_cold_boot(bdf, Path(plan_1["plan_path"]), ws_b, bank_cls=bcls)
        self.assertTrue(v_re["passed"])
        self.assertTrue(v_re.get("pass1_receipt_already_present"))
        self.assertIsNot(v_re.get("pass1_receipt_minted"), False)
        p_cli = cimp_10g.build_parser()
        ns_re = p_cli.parse_args(["--state-dir", str(ws_b.root), "verify-cold", "--bdf", bdf, "--plan", str(plan_1["plan_path"])])
        buf_re = io.StringIO()
        with mock.patch.object(cimp_10g, "verify_cold_boot", return_value=v_re), contextlib.redirect_stdout(buf_re):
            self.assertEqual(cimp_10g._cmd_verify_cold(ns_re), 0)
        self.assertNotIn("Pass-1 receipt was NOT minted", buf_re.getvalue())

        # No-gate verify when a rogue workspace-only gate appears mid-verify -> MUST NOT clear rogue gate
        orig_tp = bcls.read_all_rows_two_pass
        def _inject_ws_gate(self_bk):
            out_r = orig_tp(self_bk)
            rc_rogue = ws_b.load_card(ec_b)
            rc_rogue["pending_cold_verify"] = {
                "kind": "ff_and_column", "boot_id": "boot-rogue-ws",
                "details": {"plan_sha256": "7" * 64, "ff_burned": 1, "column_burned": 0},
            }
            ws_b.save_card(ec_b, rc_rogue)
            return out_r
        with mock.patch.object(bcls, "read_all_rows_two_pass", _inject_ws_gate), \
             mock.patch.object(ST, "host_binding", return_value=hb_2), \
             mock.patch.object(BU, "host_binding", return_value=hb_2):
            v_rogue = BU.verify_cold_boot(bdf, Path(plan_1["plan_path"]), ws_b, bank_cls=bcls)
        self.assertFalse(v_rogue["gate_cleared"])
        self.assertEqual(v_rogue["gate_clear_reason"], "pending_gate_changed_concurrently")
        self.assertEqual((ws_b.load_card(ec_b).get("pending_cold_verify") or {}).get("boot_id"), "boot-rogue-ws")
        rc_clr = ws_b.load_card(ec_b)
        rc_clr["pending_cold_verify"] = None
        ws_b.save_card(ec_b, rc_clr)

        # Pass-2 refusal without host-global Pass-1 receipt includes workspace-only/legacy note
        p1_rcpt = ST.pass1_receipt_path(ec_b)
        p1_saved = p1_rcpt.read_text(encoding="utf-8")
        p1_rcpt.unlink()
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_DSOV] = 0
        hw.regs[C.OPT_REGS["gfw_boot"]] = 0x3FF
        with mock.patch.object(ST, "host_binding", return_value=hb_2), \
             mock.patch.object(BU, "host_binding", return_value=hb_2):
            snap_p2 = IN.intake_card_driverless(bdf, ws_b, bank_cls=bcls)
            snap_p2["pci"] = {"bdf": bdf, "device": 0x20F1, "subsystem_device": 0x145F}
            plan_p2 = BU.create_combined_plan(
                snap_p2, ws_b,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                column_targets=("ecc", "row_remap"),
            )
            with mock.patch.object(BU, "_read_live_pci_ids", return_value=(0x20F1, 0x145F)):
                with self.assertRaises(B.HardwareError) as ctx_p2note:
                    BU.execute_combined_burn(bdf, Path(plan_p2["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls)
        self.assertIn("workspace-only or legacy pre-global cold-verify", str(ctx_p2note.exception))
        p1_rcpt.write_text(p1_saved, encoding="utf-8")

        # Legacy pre-global gate without column_burned must not clear a plan with column ops (exact column_burned clears)
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_DSOV] = 1
        hw.regs[C.OPT_REGS["opt_ecc_en"]] = 1
        hw.regs[C.OPT_REGS["opt_row_remapper_en"]] = 1
        for op in plan_p2["column"]["ops"]:
            hw.rows[int(op["row"])] |= int(op["delta"])
        pd_p2 = self.root / "legacy_p2_post.json"
        pd_p2.write_text(json.dumps({"rows_512": [f"0x{hw.rows[r]:08X}" for r in range(C.ROW_COUNT)]}), encoding="utf-8")
        rc_lnc = ws_b.load_card(ec_b)
        rc_lnc["pending_cold_verify"] = {
            "kind": "ff_and_column", "boot_id": "boot-leg-nocol",
            "details": {"plan_path": str(plan_p2["plan_path"]), "ff_burned": len(plan_p2["ff"]["records"]), "post_dump_path": str(pd_p2)},
        }
        ws_b.save_card(ec_b, rc_lnc)
        with mock.patch.object(ST, "host_binding", return_value=hb_2), \
             mock.patch.object(BU, "host_binding", return_value=hb_2):
            v_lnc = BU.verify_cold_boot(bdf, Path(plan_p2["plan_path"]), ws_b, bank_cls=bcls)
        self.assertTrue(v_lnc["passed"], v_lnc)
        self.assertFalse(v_lnc["gate_cleared"])
        rc_lnc["pending_cold_verify"] = None
        ws_b.save_card(ec_b, rc_lnc)

        # Post-clear housekeeping error (malformed manual_exclude_tpcs + save_card OSError) keeps gate_cleared=True,
        # persists receipt immediately after clear, and emits text WARNING with rc=0
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_DSOV] = 0
        hb_3 = dict(ST.host_binding(), boot_id="boot-seq-3")
        hb_4 = dict(ST.host_binding(), boot_id="boot-seq-4")
        with mock.patch.object(ST, "host_binding", return_value=hb_3), \
             mock.patch.object(BU, "host_binding", return_value=hb_3):
            snap_dis = IN.intake_card_driverless(bdf, ws_b, bank_cls=bcls)
            plan_dis = BU.create_combined_plan(
                snap_dis, ws_b,
                ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((1, 0),)),
                column_targets=(),
            )
            BU.execute_combined_burn(bdf, Path(plan_dis["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls)
        rc_bad_ex = ws_b.load_card(ec_b)
        rc_bad_ex["manual_exclude_tpcs"] = [[9]]
        ws_b.save_card(ec_b, rc_bad_ex)
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw.regs[C.REG_DSOV] = 1
        hw.regs[C.OPT_REGS["tpc_gpc1_disable"]] = 1
        rcpt_dis = ws_b.card_dir(ec_b) / f"cold_verify_{bdf.replace(':', '_')}.json"
        rcpt_dis.unlink(missing_ok=True)
        orig_save_c = ws_b.save_card
        # First: ENOSPC on saving --disable-only exclusions MUST NOT clear pending gate and MUST exit rc=1
        def _fail_excl_save(ec_arg, rec_arg):
            if [1, 0] in [list(x) for x in (rec_arg.get("manual_exclude_tpcs") or []) if isinstance(x, (list, tuple))]:
                raise OSError("simulated ENOSPC on exclusion save")
            return orig_save_c(ec_arg, rec_arg)
        with mock.patch.object(ws_b, "save_card", side_effect=_fail_excl_save), \
             mock.patch.object(ST, "host_binding", return_value=hb_4), \
             mock.patch.object(BU, "host_binding", return_value=hb_4):
            v_exfail = BU.verify_cold_boot(bdf, Path(plan_dis["plan_path"]), ws_b, bank_cls=bcls)
        self.assertTrue(v_exfail["passed"])
        self.assertFalse(v_exfail["gate_cleared"])
        self.assertEqual(v_exfail["gate_clear_reason"], "manual_exclusion_persistence_failed")
        self.assertIsNotNone(ST.get_pending_cold_verify(ec_b), "pending gate must stay intact when exclusion save fails")
        buf_ef = io.StringIO()
        ns_w = p_cli.parse_args(["--state-dir", str(ws_b.root), "verify-cold", "--bdf", bdf, "--plan", str(plan_dis["plan_path"])])
        with mock.patch.object(cimp_10g, "verify_cold_boot", return_value=v_exfail), contextlib.redirect_stdout(buf_ef):
            self.assertEqual(cimp_10g._cmd_verify_cold(ns_w), 1)
        self.assertIn("verify-cold", buf_ef.getvalue())

        # Second: exclusion save succeeds (quarantining malformed [[9]] while persisting [1, 0]), gate clears,
        # and a post-clear expected_sm_count save failure keeps gate_cleared=True, receipt intact, rc=0 + WARNING
        rcpt_dis.unlink(missing_ok=True)
        seen_early_receipt = {"exists": False, "n": 0}
        def _fail_post_sm(ec_arg, rec_arg):
            seen_early_receipt["n"] += 1
            if seen_early_receipt["n"] == 3:
                seen_early_receipt["exists"] = rcpt_dis.is_file()
                raise OSError("simulated post-clear expected_sm_count disk full")
            return orig_save_c(ec_arg, rec_arg)
        with mock.patch.object(ws_b, "save_card", side_effect=_fail_post_sm), \
             mock.patch.object(ST, "host_binding", return_value=hb_4), \
             mock.patch.object(BU, "host_binding", return_value=hb_4):
            v_post = BU.verify_cold_boot(bdf, Path(plan_dis["plan_path"]), ws_b, bank_cls=bcls)
        self.assertTrue(v_post["passed"])
        self.assertTrue(v_post["gate_cleared"])
        self.assertTrue(seen_early_receipt["exists"], "cold-verify receipt must be persisted immediately after gate clear")
        saved_ex = ws_b.load_card(ec_b)
        self.assertIn([1, 0], saved_ex.get("manual_exclude_tpcs") or [])
        self.assertIn([9], (saved_ex.get("malformed_manual_exclusions_quarantine") or {}).get("manual_exclude_tpcs") or [])
        self.assertTrue(v_post.get("warnings"))
        buf_w = io.StringIO()
        with mock.patch.object(cimp_10g, "verify_cold_boot", return_value=v_post), contextlib.redirect_stdout(buf_w):
            self.assertEqual(cimp_10g._cmd_verify_cold(ns_w), 0)
        self.assertIn("WARNING:", buf_w.getvalue())

        # 4b. T14 (malformed old GPC exclusion quarantine + re-verify idempotence), RECFAIL (pre-clear
        #     intermediate recovery chaining failure), T06/T08 (post-clear clear_recovery & card refresh
        #     non-fatal warnings), and WARNRE (strict Pass-1 receipt validation on Pass-2 verify).
        rc_bad_gpc = ws_b.load_card(ec_b)
        rc_bad_gpc["manual_exclude_gpcs"] = ["bad-gpc-str"]
        ws_b.save_card(ec_b, rc_bad_gpc)
        # Re-verify (no gate) with --disable-only plan + malformed old GPC still persists valid exclusions & quarantines bad GPC (T14)
        hw2 = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls2 = hw2.make_bank_cls()
        ws_gpc = ST.FleetWorkspace.open(self.root / "ws_burn_gpc_exclusions")
        hb_g1 = dict(ST.host_binding(), boot_id="boot-gpc-1")
        hb_g2 = dict(ST.host_binding(), boot_id="boot-gpc-2")
        with mock.patch.object(ST, "host_binding", return_value=hb_g1),              mock.patch.object(BU, "host_binding", return_value=hb_g1):
            snap_g1 = IN.intake_card_driverless(bdf, ws_gpc, bank_cls=bcls2)
            ec_g = snap_g1["ecid"]
            plan_g = BU.create_combined_plan(
                snap_g1, ws_gpc,
                ff_opts=FP.FFPlanOptions(disable_only=True, exclude_gpcs=(2,)),
                column_targets=(),
            )
            BU.execute_combined_burn(bdf, Path(plan_g["plan_path"]), ws_gpc, yes_burn=True, bank_cls=bcls2)
        rc_g = ws_gpc.load_card(ec_g)
        rc_g["manual_exclude_gpcs"] = ["bad-gpc-str"]
        ws_gpc.save_card(ec_g, rc_g)
        hw2.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw2.regs[C.REG_DSOV] = 1
        hw2.regs[C.OPT_REGS["gpc_disable"]] |= (1 << 2)
        hw2.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw2.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw2.regs[C.REG_LNKCAP2] = 0x1E
        # Seed an open pre-burn recovery record so --disable-only verify must chain recovery BEFORE gate clear (RECFAIL)
        ST.set_global_pre_burn_recovery(
            ec_g, pre_burn_rows_512=[f"0x{int(w) & 0xFFFFFFFF:08x}" for w in hw2.rows],
            planned_ff_records=[], planned_col_ops=[],
            plan_path=str(self.root / "open_rec_plan.json"), plan_sha256="9" * 64, reason="interrupted_burn",
        )
        # RECFAIL: intermediate set_global_pre_burn_recovery failure BEFORE gate clear leaves gate intact + rc=1
        with mock.patch.object(ST, "set_global_pre_burn_recovery", side_effect=OSError("rec enospc")),              mock.patch.object(BU, "set_global_pre_burn_recovery", side_effect=OSError("rec enospc")),              mock.patch.object(ST, "host_binding", return_value=hb_g2),              mock.patch.object(BU, "host_binding", return_value=hb_g2):
            v_recf = BU.verify_cold_boot(bdf, Path(plan_g["plan_path"]), ws_gpc, bank_cls=bcls2)
        self.assertTrue(v_recf["passed"])
        self.assertFalse(v_recf["gate_cleared"])
        self.assertEqual(v_recf["gate_clear_reason"], "recovery_chain_persistence_failed")
        self.assertIsNotNone(ST.get_pending_cold_verify(ec_g))
        # Now let verify succeed: T14 quarantines bad-gpc-str while persisting GPC 1
        with mock.patch.object(ST, "host_binding", return_value=hb_g2),              mock.patch.object(BU, "host_binding", return_value=hb_g2):
            v_gok = BU.verify_cold_boot(bdf, Path(plan_g["plan_path"]), ws_gpc, bank_cls=bcls2)
        self.assertTrue(v_gok["passed"] and v_gok["gate_cleared"])
        c_gok = ws_gpc.load_card(ec_g)
        self.assertIn(2, c_gok.get("manual_exclude_gpcs") or [])
        self.assertIn("bad-gpc-str", (c_gok.get("malformed_manual_exclusions_quarantine") or {}).get("manual_exclude_gpcs") or [])
        # Passing re-verify (no gate) merges exclusions idempotently (EXCL2STEP)
        c_gok["manual_exclude_gpcs"] = []
        ws_gpc.save_card(ec_g, c_gok)
        with mock.patch.object(ST, "host_binding", return_value=hb_g2),              mock.patch.object(BU, "host_binding", return_value=hb_g2):
            v_gre = BU.verify_cold_boot(bdf, Path(plan_g["plan_path"]), ws_gpc, bank_cls=bcls2)
        self.assertTrue(v_gre["passed"] and v_gre["gate_cleared"])
        self.assertIn(2, ws_gpc.load_card(ec_g).get("manual_exclude_gpcs") or [])
        ST.clear_global_pre_burn_recovery(ec_g)
        ST.global_manual_exclusions_path(ec_g).unlink(missing_ok=True)

        # T06 (clear_global_pre_burn_recovery fails post-clear) & T08 (final card refresh save_card fails post-clear)
        for hk_tag in ("T06", "T08"):
            hw_hk = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
            bcls_hk = hw_hk.make_bank_cls()
            ws_hk = ST.FleetWorkspace.open(self.root / f"ws_burn_{hk_tag}")
            hb_a = dict(ST.host_binding(), boot_id=f"boot-{hk_tag}-1")
            hb_b = dict(ST.host_binding(), boot_id=f"boot-{hk_tag}-2")
            with mock.patch.object(ST, "host_binding", return_value=hb_a),                  mock.patch.object(BU, "host_binding", return_value=hb_a):
                snap_hk = IN.intake_card_driverless(bdf, ws_hk, bank_cls=bcls_hk)
                plan_hk = BU.create_combined_plan(snap_hk, ws_hk, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
                BU.execute_combined_burn(bdf, Path(plan_hk["plan_path"]), ws_hk, yes_burn=True, bank_cls=bcls_hk)
            hw_hk.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw_hk.regs[C.REG_DSOV] = 1
            hw_hk.regs[C.OPT_REGS["devida"]] = 0x20F1
            hw_hk.regs[C.OPT_REGS["devidb"]] = 0x20F1
            hw_hk.regs[C.OPT_REGS["gpc_disable"]] = 0x00
            for gi in range(8):
                hw_hk.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = 0x00
            hw_hk.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
            hw_hk.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
            hw_hk.regs[C.REG_LNKCAP2] = 0x1E
            if hk_tag == "T06":
                ec_hk = snap_hk["ecid"]
                plan_sha_hk = ST.sha256_bytes(Path(plan_hk["plan_path"]).read_bytes())
                ST.set_global_pre_burn_recovery(
                    ec_hk,
                    pre_burn_rows_512=[f"0x{int(w) & 0xFFFFFFFF:08x}" for w in hw_hk.rows],
                    planned_ff_records=[],
                    planned_col_ops=[],
                    plan_path=str(Path(plan_hk["plan_path"]).resolve()),
                    plan_sha256=plan_sha_hk,
                    reason="interrupted_burn",
                )
                try:
                    with mock.patch.object(ST, "clear_global_pre_burn_recovery", side_effect=OSError("t06")), \
                         mock.patch.object(BU, "clear_global_pre_burn_recovery", side_effect=OSError("t06")), \
                         mock.patch.object(ST, "host_binding", return_value=hb_b), \
                         mock.patch.object(BU, "host_binding", return_value=hb_b):
                        v_hk = BU.verify_cold_boot(bdf, Path(plan_hk["plan_path"]), ws_hk, bank_cls=bcls_hk)
                finally:
                    ST.clear_global_pre_burn_recovery(ec_hk)
                self.assertTrue(v_hk["passed"] and v_hk["gate_cleared"], "T06 must stay passed+cleared")
                self.assertTrue(any("pre-burn recovery clear" in w for w in v_hk.get("warnings") or []), v_hk.get("warnings"))
            else:
                orig_load_hk = ws_hk.load_card
                def _fail_refresh(ec_arg, _orig=orig_load_hk):
                    rec_now = _orig(ec_arg)
                    # Raise on final post-clear latest_intake refresh (after expected_sm_count saved last_cold_verify_path)
                    if rec_now.get("last_cold_verify_path") and ST.get_pending_cold_verify(ec_arg) is None:
                        raise OSError("t08 card refresh failed")
                    return rec_now
                with mock.patch.object(ws_hk, "load_card", side_effect=_fail_refresh), \
                     mock.patch.object(ST, "host_binding", return_value=hb_b), \
                     mock.patch.object(BU, "host_binding", return_value=hb_b):
                    v_hk = BU.verify_cold_boot(bdf, Path(plan_hk["plan_path"]), ws_hk, bank_cls=bcls_hk)
                self.assertTrue(v_hk["passed"] and v_hk["gate_cleared"], "T08 must stay passed+cleared")
                self.assertTrue(any("t08 card refresh failed" in w for w in v_hk.get("warnings") or []), v_hk.get("warnings"))

        # WARNRE: Pass-2 verify without a valid Pass-1 receipt warns even when a bogus/wrong-ECID pass1 receipt exists
        hw_wr = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_wr = hw_wr.make_bank_cls()
        ws_wr = ST.FleetWorkspace.open(self.root / "ws_burn_warnre")
        hb_w1 = dict(ST.host_binding(), boot_id="boot-wr-1")
        hb_w2 = dict(ST.host_binding(), boot_id="boot-wr-2")
        with mock.patch.object(ST, "host_binding", return_value=hb_w1), \
             mock.patch.object(BU, "host_binding", return_value=hb_w1):
            snap_wr = IN.intake_card_driverless(bdf, ws_wr, bank_cls=bcls_wr)
            ec_wr = snap_wr["ecid"]
            plan_wr = BU.create_combined_plan(snap_wr, ws_wr, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
            BU.execute_combined_burn(bdf, Path(plan_wr["plan_path"]), ws_wr, yes_burn=True, bank_cls=bcls_wr)
        hw_wr.regs[C.REG_EN_SW_OVERRIDE] = 0
        hw_wr.regs[C.REG_DSOV] = 1
        hw_wr.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw_wr.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw_wr.regs[C.OPT_REGS["gpc_disable"]] = 0x00
        for gi in range(8):
            hw_wr.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = 0x00
        hw_wr.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw_wr.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw_wr.regs[C.REG_LNKCAP2] = 0x1E
        # Seed a BOGUS Pass-1 receipt (wrong ecid / wrong plan_sha256) and clear the pending gate so re-verify hits WARNRE!
        ST.record_pass1_cold_verify_receipt(ec_wr, {"passed": True, "ecid": "WRONG-ECID", "boot_id": "boot-wr-0", "plan_sha256": "0" * 64})
        with mock.patch.object(ST, "host_binding", return_value=hb_w2), \
             mock.patch.object(BU, "host_binding", return_value=hb_w2):
            v_wr1 = BU.verify_cold_boot(bdf, Path(plan_wr["plan_path"]), ws_wr, bank_cls=bcls_wr)
        self.assertTrue(v_wr1["passed"] and v_wr1["gate_cleared"])
        # Now overwrite Pass-1 receipt with bogus one and re-verify (no pending gate): strict validator MUST warn!
        ST.record_pass1_cold_verify_receipt(ec_wr, {"passed": True, "ecid": "WRONG-ECID", "boot_id": "boot-wr-0", "plan_sha256": "0" * 64})
        with mock.patch.object(ST, "host_binding", return_value=hb_w2), \
             mock.patch.object(BU, "host_binding", return_value=hb_w2):
            v_wr2 = BU.verify_cold_boot(bdf, Path(plan_wr["plan_path"]), ws_wr, bank_cls=bcls_wr)
        self.assertTrue(v_wr2["passed"])
        self.assertFalse(v_wr2.get("pass1_receipt_already_present"), f"WARNRE: bogus Pass-1 receipt must NOT pass strict check: {v_wr2}")
        self.assertIs(v_wr2.get("pass1_receipt_minted"), False)

    def test_qualify_workspace_audit_corrupt_entries_hints_and_sm_gate(self) -> None:
        """Cover GpcProbeBank path/domain checks, list_cards_with_errors T23-T27 symlink/non-dir/FIFO
        detection, live-verified vs unverified corrupt card scoping, T38 unverified-SM gate,
        and _format_verify_cold_hint (--state-dir, absolute --plan, <BDF> fallback)."""
        import shutil
        from ten_gb import bar0 as B, qualify as Q

        bdf = "0000:61:00.0"
        sample_gate = {"kind": "ff_and_column", "boot_id": "boot-n20", "details": {"plan_sha256": "a" * 64}}
        real_pv = self.root / "real_pv_qualify"
        real_pv.mkdir(exist_ok=True)
        pv_dir = ST._global_state_root() / "pending_verify"
        if pv_dir.exists() or pv_dir.is_symlink():
            if pv_dir.is_symlink() or pv_dir.is_file():
                pv_dir.unlink()
            else:
                shutil.rmtree(pv_dir)
        pv_dir.mkdir(parents=True, mode=0o700)

        # 5. GpcProbeBank missing-device path points to tools/diag/gpcprobe/gpcprobe.ko and refuses non-zero domain
        with self.assertRaises(B.HardwareError) as ctx_gp_dom:
            B.GpcProbeBank("0001:01:00.0", device_path=str(self.root / "no_gpcprobe"))
        self.assertIn("non-zero PCI domain", str(ctx_gp_dom.exception))
        with self.assertRaises(B.HardwareError) as ctx_gp_path:
            B.GpcProbeBank("0000:01:00.0", device_path=str(self.root / "no_gpcprobe"))
        self.assertIn("tools/diag/gpcprobe/gpcprobe.ko", str(ctx_gp_path.exception))
        self.assertNotIn("native/gpcprobe", str(ctx_gp_path.exception))

        # 6. Qualify workspace audit: corrupt/list/string card.json, empty-ecid card.json, duplicate ECID dirs,
        #    unverified UUID non-stamping, expected_sm_count=None + no duplicate SM error + --bdf/--plan hint,
        #    empty-ecid non-ledger-pruning, previous_bdf ordering, and pending_verify symlink/file fail-closed
        smi_row = {
            "index": 0, "bdf": bdf, "uuid": "GPU-TEST-UUID-1", "name": "NVIDIA A100-PCIE-40GB",
            "pci_device": 0x20F1, "is_ga100": True, "pstate": "P8", "power.draw": "42.0",
            "temperature.gpu": "35", "memory.total": "40960",
            "pcie.link.gen.current": "4", "pcie.link.gen.max": "4", "pcie.link.width.current": "16",
            "ecc.mode.current": "Enabled", "ecc.mode.pending": "Enabled",
            "ecc.errors.uncorrected.volatile.dram": "0", "ecc.errors.uncorrected.volatile.sram": "0",
            "ecc.errors.corrected.volatile.dram": "0", "ecc.errors.corrected.volatile.sram": "0",
        }
        sm_ok = {"gpus": [{"gpu_index": 0, "bdf": bdf, "name": smi_row["name"], "sm_count": 108, "passed": True, "failing_smids": []}], "error": None, "exit_code": 0}
        aer_ok = {"aer_readable": True, "has_uncorrectable_aer": False, "uncorrectable": [], "correctable": []}
        rm_ok = {"available": True, "rows": {bdf: {"correctable": 0, "uncorrectable": 0, "pending": "No", "failure": "No"}}}
        snap_108 = {"devida": "0x20F1", "opt_regs": {"devida": "0x20F1"}, "sm_count": 108, "sms_active": 108}

        def _run_q(ws_obj, live_val, snap_obj=None):
            with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=[smi_row]), \
                 mock.patch.object(Q, "run_sm_health_check", return_value=sm_ok), \
                 mock.patch.object(Q, "check_pcie_aer", return_value=aer_ok), \
                 mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
                 mock.patch.object(Q, "query_remapped_rows_status", return_value=rm_ok), \
                 mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=live_val):
                return Q.qualify_fleet(ws_obj, target_bdf=bdf, skip_vram=True, snapshot=snap_obj, idle_settle_s=0.0)

        # Corrupt, JSON list, JSON string card.json never crash:
        # fail closed for unverified ECID (any card) and for live-verified ECID when own record is corrupt,
        # without falsely failing a live-verified healthy card on another card's broken directory
        for bad_lbl, bad_body in (("trunc", '{"ecid": "ECID-X"'), ("list", "[1, 2]"), ("str", '"x"')):
            ws_bad = ST.FleetWorkspace.open(self.root / f"ws_q_{bad_lbl}")
            r_ok = ws_bad.load_card("ECID-Q-OK")
            r_ok.update({"ecid": "ECID-Q-OK", "last_bdf": bdf, "sku_id": 0x20F1, "expected_sm_count": 108})
            ws_bad.save_card("ECID-Q-OK", r_ok)
            bp = ws_bad.card_record_path("ZZZ-bad")
            bp.write_text(bad_body, encoding="utf-8")
            qr_unv = _run_q(ws_bad, None, snap_obj=snap_108)
            self.assertFalse(qr_unv["all_passed"], f"{bad_lbl} live=None must fail closed")
            self.assertIsNotNone(qr_unv["cards"][0]["pending_cold_verify"])
            qr_live_other = _run_q(ws_bad, "ECID-Q-OK", snap_obj=snap_108)
            self.assertTrue(qr_live_other["all_passed"], f"{bad_lbl} unrelated ZZZ-bad must not fail live-verified ECID-Q-OK")
            ws_bad.card_record_path("ECID-Q-OK").write_text(bad_body, encoding="utf-8")
            qr_live_self = _run_q(ws_bad, "ECID-Q-OK", snap_obj=snap_108)
            self.assertFalse(qr_live_self["all_passed"], f"{bad_lbl} own corrupt card.json must fail closed even with live ECID")
            self.assertIsNotNone(qr_live_self["cards"][0]["pending_cold_verify"])

        # Card directory record with ecid="" + ws gate fails closed even with live ECID
        ws_l4 = ST.FleetWorkspace.open(self.root / "ws_q_l4")
        r_l4 = ws_l4.load_card("ECID-Q-L4")
        r_l4.update({"ecid": "", "last_bdf": bdf, "sku_id": 0x20F1, "pending_cold_verify": dict(sample_gate)})
        ws_l4.save_card("ECID-Q-L4", r_l4)
        self.assertFalse(_run_q(ws_l4, "ECID-Q-L4", snap_obj=snap_108)["all_passed"])

        # Duplicate ECID dirs where first dir holds pending gate and second dir is clean
        ws_l5 = ST.FleetWorkspace.open(self.root / "ws_q_l5")
        r_d1 = ws_l5.load_card("AAA-dup")
        r_d1.update({"ecid": "ECID-Q-L5", "last_bdf": bdf, "sku_id": 0x20F1, "pending_cold_verify": dict(sample_gate)})
        ws_l5.save_card("AAA-dup", r_d1)
        r_d2 = ws_l5.load_card("ECID-Q-L5")
        r_d2.update({"ecid": "ECID-Q-L5", "last_bdf": bdf, "sku_id": 0x20F1, "expected_sm_count": 108})
        ws_l5.save_card("ECID-Q-L5", r_d2)
        self.assertFalse(_run_q(ws_l5, "ECID-Q-L5", snap_obj=snap_108)["all_passed"])

        # Unverified qualify with clean card X + other card Y pending:
        # expected_sm_count is None, no duplicate sm_count_unverified_no_record, hint includes --bdf and plan path,
        # and last_gpu_uuid is NOT stamped on workspace-guessed X (only stamped when live ECID is proven)
        ws_u = ST.FleetWorkspace.open(self.root / "ws_q_unv")
        rx_u = ws_u.load_card("ECID-Q-UX")
        rx_u.update({"ecid": "ECID-Q-UX", "last_bdf": bdf, "sku_id": 0x20F1, "expected_sm_count": 108})
        ws_u.save_card("ECID-Q-UX", rx_u)
        q_clean_unv = _run_q(ws_u, None)
        self.assertTrue(q_clean_unv["all_passed"])
        self.assertFalse(ws_u.load_card("ECID-Q-UX").get("last_gpu_uuid"), "must not stamp UUID for unverified workspace guess")
        q_clean_live = _run_q(ws_u, "ECID-Q-UX")
        self.assertTrue(q_clean_live["all_passed"])
        self.assertEqual(ws_u.load_card("ECID-Q-UX").get("last_gpu_uuid"), "GPU-TEST-UUID-1")

        ry_u = ws_u.load_card("ECID-Q-UY")
        g_plan_y = {
            "kind": "ff_and_column", "boot_id": "boot-uy",
            "details": {"bdf": "0000:02:00.0", "plan_path": "/tmp/plan_uy.json", "plan_sha256": "c" * 64},
        }
        ry_u.update({"ecid": "ECID-Q-UY", "last_bdf": "0000:02:00.0", "sku_id": 0x20F1, "pending_cold_verify": dict(g_plan_y)})
        ws_u.save_card("ECID-Q-UY", ry_u)
        q_y_pend = _run_q(ws_u, None)
        self.assertFalse(q_y_pend["all_passed"])
        cs_y = q_y_pend["cards"][0]["card_spec_check"]
        self.assertIsNone(cs_y.get("expected_sm_count"))
        self.assertFalse(any("sm_count_unverified_no_record" in i for i in cs_y["issues"]))
        self.assertTrue(any("--bdf 0000:02:00.0 --plan /tmp/plan_uy.json" in i for i in cs_y["issues"]), cs_y["issues"])

        # Empty-ecid record with gate cannot be ledger-pruned even if cleared_x.json matches gate key
        ws_emp_led = ST.FleetWorkspace.open(self.root / "ws_q_emp_led")
        r_el = ws_emp_led.load_card("EMPTY-DIR")
        r_el.update({"ecid": "", "last_bdf": bdf, "sku_id": 0x20F1, "pending_cold_verify": dict(g_plan_y)})
        ws_emp_led.save_card("EMPTY-DIR", r_el)
        ST.record_cleared_cold_verify("x", g_plan_y)
        self.assertFalse(_run_q(ws_emp_led, None, snap_obj=snap_108)["all_passed"])

        # previous_bdf match is prioritized ahead of unrelated workspace card in unverified mode
        r_prev = {"ecid": "ECID-PREV-BDF", "last_bdf": "0000:09:00.0", "previous_bdf": bdf, "pending_cold_verify": dict(g_plan_y)}
        r_other = {"ecid": "ECID-AAA-OTHER", "last_bdf": "0000:08:00.0", "pending_cold_verify": dict(sample_gate)}
        p_ord, msg_ord = Q._find_pending_cold_verify_for_card(
            None, bdf, {"ECID-AAA-OTHER": r_other, "ECID-PREV-BDF": r_prev}, {},
            ecid_verified_live=False, all_ws_recs=[r_other, r_prev],
        )
        self.assertIsNotNone(p_ord)
        self.assertIn("ECID-PREV-BDF", msg_ord or "")

        # pending_verify symlink / regular file fails unverified qualify closed
        for bad_pv in ("symlink", "file"):
            if pv_dir.is_symlink() or pv_dir.is_file():
                pv_dir.unlink()
            elif pv_dir.exists():
                shutil.rmtree(pv_dir)
            if bad_pv == "symlink":
                pv_dir.symlink_to(real_pv)
            else:
                pv_dir.write_text("x", encoding="utf-8")
            ws_pv = ST.FleetWorkspace.open(self.root / f"ws_pv_{bad_pv}")
            r_pv = ws_pv.load_card("ECID-PV")
            r_pv.update({"ecid": "ECID-PV", "last_bdf": bdf, "sku_id": 0x20F1, "expected_sm_count": 108})
            ws_pv.save_card("ECID-PV", r_pv)
            self.assertFalse(_run_q(ws_pv, None, snap_obj=snap_108)["all_passed"])
        if pv_dir.is_symlink() or pv_dir.is_file():
            pv_dir.unlink()
        pv_dir.mkdir(parents=True, mode=0o700)

        # 6b. T23-T27: list_cards_with_errors catches symlinked cards/, non-dir cards, symlinked card dir,
        #     symlinked card.json, and non-regular FIFO card.json (all fail closed!).
        ws_t23 = ST.FleetWorkspace.open(self.root / "ws_t23")
        real_cards_t23 = self.root / "real_cards_t23"
        real_cards_t23.mkdir()
        (ws_t23.root / "cards").rmdir()
        (ws_t23.root / "cards").symlink_to(real_cards_t23)
        _, err_t23 = ws_t23.list_cards_with_errors()
        self.assertTrue(err_t23 and any("symlink" in e["error"].lower() for e in err_t23))

        ws_t24 = ST.FleetWorkspace.open(self.root / "ws_t24")
        (ws_t24.root / "cards").rmdir()
        (ws_t24.root / "cards").write_text("not a dir", encoding="utf-8")
        _, err_t24 = ws_t24.list_cards_with_errors()
        self.assertTrue(err_t24 and any("not a directory" in e["error"].lower() for e in err_t24))

        ws_t25 = ST.FleetWorkspace.open(self.root / "ws_t25")
        ext_card_d = self.root / "ext_card_t25"
        ext_card_d.mkdir()
        (ext_card_d / "card.json").write_text(json.dumps({"ecid": "ECID-SYM"}), encoding="utf-8")
        (ws_t25.root / "cards" / "ECID-SYM").symlink_to(ext_card_d)
        _, err_t25 = ws_t25.list_cards_with_errors()
        self.assertTrue(err_t25 and any("symlinked card directory" in e["error"].lower() for e in err_t25))

        ws_t26 = ST.FleetWorkspace.open(self.root / "ws_t26")
        d26 = ws_t26.root / "cards" / "ECID-SYMFILE"
        d26.mkdir(parents=True, exist_ok=True)
        ext_cj = self.root / "ext_cj_t26.json"
        ext_cj.write_text(json.dumps({"ecid": "ECID-SYMFILE"}), encoding="utf-8")
        (d26 / "card.json").symlink_to(ext_cj)
        _, err_t26 = ws_t26.list_cards_with_errors()
        self.assertTrue(err_t26 and any("symlinked card.json" in e["error"].lower() for e in err_t26))

        ws_t27 = ST.FleetWorkspace.open(self.root / "ws_t27")
        d27 = ws_t27.root / "cards" / "ECID-FIFO"
        d27.mkdir(parents=True, exist_ok=True)
        os.mkfifo(str(d27 / "card.json"))
        _, err_t27 = ws_t27.list_cards_with_errors()
        self.assertTrue(err_t27 and any("not a regular file" in e["error"].lower() for e in err_t27))

        # 6c. T38: clean card with NO pending cold-verify and NO expected_sm_count/snapshot MUST FAIL qualify!
        ws_t38 = ST.FleetWorkspace.open(self.root / "ws_t38")
        ws_t38.save_card("ECID-T38", {"ecid": "ECID-T38", "bdf": bdf})
        q_t38 = _run_q(ws_t38, "ECID-T38", snap_obj=None)
        self.assertFalse(q_t38["all_passed"], "T38: clean card without expected_sm_count must fail qualify")
        self.assertIn("sm", json.dumps(q_t38).lower())

        # 6d. HINTA/B/C/D: _format_verify_cold_hint includes --state-dir, absolute --plan, and <BDF> when fallback_to_card_bdf=False
        h_a = Q._format_verify_cold_hint(
            {"details": {"bdf": "0000:41:00.0", "plan_path": "rel_plan.json"}},
            "0000:61:00.0",
            state_dir=self.root / "custom_sd",
            fallback_to_card_bdf=True,
        )
        self.assertIn("--state-dir", h_a)
        self.assertIn("0000:41:00.0", h_a)
        self.assertIn(str(Path("rel_plan.json").resolve()), h_a)
        h_b = Q._format_verify_cold_hint(
            {"details": {"plan_path": "/abs/plan.json"}},
            "0000:61:00.0",
            state_dir=self.root / "custom_sd",
            fallback_to_card_bdf=False,
        )
        self.assertIn("--bdf BDF", h_b)
        self.assertNotIn("0000:61:00.0", h_b)

    def test_a100_ten_gb_origin_lazy_sim_backup_lock_and_bar0(self) -> None:
        """Cover _is_repo_ten_gb_module (origin & __file__ mismatch H12/H14-H16), ten_gb.__path__ pinning,
        eager ten_gb.sim validation, pre/post-import validation,
        _resolve_cardlock_path without sim (C07), _cmd_backup hardware lock, FUSEADDR busy-bit guard,
        and conftest hardware audit guard."""
        import argparse
        import contextlib
        import importlib.machinery as _im
        import struct
        import sys
        import types
        import cimp_a100 as ca

        # 7. A100 module-origin, sys.modules, symlink, BAR0 guard, bridge-check/blackbox, and FUSEADDR busy-bit checks
        repo_tools = Path(ca.__file__).resolve().parents[1]
        repo_tgb = repo_tools / "ten_gb"

        # Foreign module at external <tmp>/ten_gb/state.py (same basename)
        ext_tgb = self.root / "ext_pkg" / "ten_gb"
        ext_tgb.mkdir(parents=True)
        (ext_tgb / "state.py").write_text("x = 1\n", encoding="utf-8")
        m_ext = types.ModuleType("ten_gb.state")
        m_ext.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(ext_tgb / "state.py"))
        m_ext.__file__ = str(ext_tgb / "state.py")
        self.assertFalse(ca._is_repo_ten_gb_module(m_ext, "state.py"))

        # Wrong repo file (bar0.py passed as state.py)
        m_wrong = types.ModuleType("ten_gb.state")
        m_wrong.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(repo_tgb / "bar0.py"))
        m_wrong.__file__ = str(repo_tgb / "bar0.py")
        self.assertFalse(ca._is_repo_ten_gb_module(m_wrong, "state.py"))

        # Origin inside a symlinked parent dir pointing to repo tools/ten_gb
        sym_parent = self.root / "sym_tgb_dir"
        sym_parent.symlink_to(repo_tgb)
        m_sym_p = types.ModuleType("ten_gb.state")
        m_sym_p.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(sym_parent / "state.py"))
        m_sym_p.__file__ = str(sym_parent / "state.py")
        self.assertFalse(ca._is_repo_ten_gb_module(m_sym_p, "state.py"))

        # Forged spec.origin without matching __file__, and __spec__=None with real __file__
        m_forged = types.ModuleType("ten_gb.state")
        m_forged.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(repo_tgb / "state.py"))
        self.assertFalse(ca._is_repo_ten_gb_module(m_forged, "state.py"))
        m_nospec = types.ModuleType("ten_gb.state")
        m_nospec.__spec__ = None
        m_nospec.__file__ = str(repo_tgb / "state.py")
        self.assertFalse(ca._is_repo_ten_gb_module(m_nospec, "state.py"))

        # OSError in resolve() fails closed (False)
        m_real = types.ModuleType("ten_gb.state")
        m_real.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(repo_tgb / "state.py"))
        m_real.__file__ = str(repo_tgb / "state.py")
        self.assertTrue(ca._is_repo_ten_gb_module(m_real, "state.py"))
        with mock.patch.object(Path, "resolve", side_effect=OSError("stat failed")):
            self.assertFalse(ca._is_repo_ten_gb_module(m_real, "state.py"))

        # Non-repo layout and symlinked tools/ten_gb dir rejected by both helpers
        alt_dir = self.root / "alt_layout" / "other"
        alt_tgb = self.root / "alt_layout" / "ten_gb"
        alt_dir.mkdir(parents=True)
        alt_tgb.mkdir(parents=True)
        (alt_dir / "cimp_a100.py").write_text("# stub\n", encoding="utf-8")
        (alt_tgb / "state.py").write_text("x = 1\n", encoding="utf-8")
        m_alt = types.ModuleType("ten_gb.state")
        m_alt.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(alt_tgb / "state.py"))
        m_alt.__file__ = str(alt_tgb / "state.py")
        with mock.patch.object(ca, "__file__", str(alt_dir / "cimp_a100.py")):
            self.assertFalse(ca._is_repo_ten_gb_module(m_alt, "state.py"))
            self.assertFalse(ca._ensure_repo_tools_on_sys_path())

        sym_layout = self.root / "sym_layout" / "tools"
        (sym_layout / "cimp").mkdir(parents=True)
        (sym_layout / "cimp" / "cimp_a100.py").write_text("# stub\n", encoding="utf-8")
        (sym_layout / "ten_gb").symlink_to(repo_tgb)
        with mock.patch.object(ca, "__file__", str(sym_layout / "cimp" / "cimp_a100.py")):
            self.assertFalse(ca._ensure_repo_tools_on_sys_path())
            self.assertFalse(ca._is_repo_ten_gb_module(m_real, "state.py"))

        # Planted foreign ten_gb.bar0 / ten_gb.sim ignored by _resolve_cardlock_path and _read_bar0_inforom_guard
        fake_b0 = types.ModuleType("ten_gb.bar0")
        fake_b0._TEST_LOCK_PATH_OVERRIDE = str(self.root / "bad.lock")
        class _LyingBank:
            def __init__(self, *a, **k): raise AssertionError("planted bar0.FuseBank must never be called")
        fake_b0.FuseBank = _LyingBank
        fake_sim = types.ModuleType("ten_gb.sim")
        fake_sim.active_sim = lambda: types.SimpleNamespace(root=self.root / "bad_sim")
        empty_sysfs = self.root / "fake_sysfs_empty"
        empty_sysfs.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(ca, "_PCI_SYSFS_DEVICES_ROOT", empty_sysfs), \
             mock.patch.dict(sys.modules, {"ten_gb.bar0": fake_b0, "ten_gb.sim": fake_sim}):
            self.assertEqual(ca._resolve_cardlock_path(), ca._A100_SHARED_LOCK_PATH)
            with self.assertRaises(ValueError) as ctx_b0_std:
                ca._read_bar0_inforom_guard("0000:fe:00.0")
            self.assertIn("not found in sysfs", str(ctx_b0_std.exception))
        # Real repo ten_gb.bar0 loaded (with no test lock override) + ONLY foreign ten_gb.sim injected -> guard MUST refuse foreign sim
        with mock.patch.object(ca, "_PCI_SYSFS_DEVICES_ROOT", empty_sysfs), \
             mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", None), \
             mock.patch.dict(sys.modules, {"ten_gb.bar0": B, "ten_gb.sim": fake_sim}):
            self.assertEqual(ca._resolve_cardlock_path(), ca._A100_SHARED_LOCK_PATH)
            with self.assertRaises(ValueError) as ctx_sim_std:
                ca._read_bar0_inforom_guard("0000:fe:00.0")
            self.assertIn("not found in sysfs", str(ctx_sim_std.exception))

        # Foreign ten_gb.sim alongside real ten_gb.state refused by 10 GB InfoROM guard
        ok_bar0 = {"live_sw": [], "gfw_raw": 0x3FF, "opt_ecc": 1, "r6": 1 << 28, "r7": 1 << 28, "ecid_human": "ECID-SIM-PLANT"}
        with mock.patch.dict(sys.modules, {"ten_gb.sim": fake_sim}), \
             mock.patch.object(ca, "_read_bar0_inforom_guard", return_value=ok_bar0):
            with self.assertRaises(ValueError) as ctx_3d:
                ca._guard_live_20f1_inforom("0000:02:00.0", enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
        self.assertIn("ten_gb.sim", str(ctx_3d.exception))

        # Foreign ten_gb package refused by bridge-check and blackbox BEFORE importing/executing planted submodules
        sentinel_bc = self.root / "planted_bc_ran.txt"
        sentinel_bb = self.root / "planted_bb_ran.txt"
        (ext_tgb / "a100_vbios.py").write_text(
            f"from pathlib import Path\nPath({str(sentinel_bc)!r}).write_text('ran')\n"
            "inspect_pci_bridge_readiness = repair_pci_bridge_for_flash = restore_pci_bridge_after_flash = lambda *a, **k: {'ready': True}\n",
            encoding="utf-8",
        )
        (ext_tgb / "inforom.py").write_text(
            f"from pathlib import Path\nPath({str(sentinel_bb)!r}).write_text('ran')\n"
            "decode_blackbox_bytes = read_blackbox_live = lambda *a, **k: {'objects': {}}\n",
            encoding="utf-8",
        )
        fake_pkg = types.ModuleType("ten_gb")
        fake_pkg.__path__ = [str(ext_tgb)]
        err_buf = io.StringIO()
        saved_mods = {k: sys.modules.pop(k) for k in ("ten_gb.a100_vbios", "ten_gb.inforom") if k in sys.modules}
        try:
            with mock.patch.dict(sys.modules, {"ten_gb": fake_pkg}), contextlib.redirect_stderr(err_buf):
                rc_bc = ca._cmd_bridge_check(ca.build_parser().parse_args(["bridge-check", "--bdf", "0000:02:00.0"]))
                rc_bb = ca._cmd_blackbox(ca.build_parser().parse_args(["blackbox", "--bdf", "0000:02:00.0"]))
        finally:
            sys.modules.pop("ten_gb.a100_vbios", None)
            sys.modules.pop("ten_gb.inforom", None)
            sys.modules.update(saved_mods)
        self.assertEqual(rc_bc, 1)
        self.assertEqual(rc_bb, 1)
        self.assertFalse(sentinel_bc.exists(), "planted ten_gb.a100_vbios must never be imported")
        self.assertFalse(sentinel_bb.exists(), "planted ten_gb.inforom must never be imported")
        self.assertIn("refusing externally loaded", err_buf.getvalue())

        # _read_bar0_inforom_guard FUSEADDR restore MUST NOT write FUSEADDR when (FUSECTRL & 3) != 0
        bar_f14 = bytearray(ca._BAR0_SPAN_A100)
        struct.pack_into("<I", bar_f14, ca._REG_FUSECTRL, 0x00040000)
        struct.pack_into("<I", bar_f14, ca._REG_FUSEADDR, 0x15)
        struct.pack_into("<I", bar_f14, ca._REG_GFW_BOOT, 0x3FF)
        struct.pack_into("<I", bar_f14, ca._REG_OPT_ECC_EN, 1)
        struct.pack_into("<I", bar_f14, ca._REG_IFF_RECORD, ca._IFF_RECORD_FACTORY)
        sys_f14_root = self.root / "sys_f14"
        sys_f14 = sys_f14_root / "0000:02:00.0"
        (sys_f14 / "power").mkdir(parents=True)
        (sys_f14 / "power" / "control").write_text("auto\n", encoding="utf-8")
        (sys_f14 / "enable").write_text("0\n", encoding="utf-8")
        (sys_f14 / "config").write_bytes(struct.pack("<HHH", 0x10DE, 0x20B5, 0x0002))
        (sys_f14 / "resource0").write_bytes(b"\x00" * 64)
        class _F14Map:
            def __init__(self, b): self.b = b
            def __buffer__(self, flags): return memoryview(self.b)
            def close(self): pass
        reads_row7 = {"done": False, "addr_writes": []}
        orig_pi14 = struct.pack_into
        orig_uf14 = struct.unpack_from
        def _pi14(fmt, buf, off, *vals):
            if off == ca._REG_FUSEADDR:
                reads_row7["addr_writes"].append(int(vals[0]))
            orig_pi14(fmt, buf, off, *vals)
            if off == ca._REG_FUSECTRL and vals and vals[0] == 0x1:
                cur_a = orig_uf14("<I", bar_f14, ca._REG_FUSEADDR)[0]
                orig_pi14("<I", bar_f14, ca._REG_FUSERDATA, 1 << 28)
                orig_pi14("<I", bar_f14, ca._REG_FUSECTRL, 0x00040000)
                if cur_a == 7:
                    reads_row7["done"] = True
        def _uf14(fmt, buf, off):
            if off == ca._REG_FUSECTRL and reads_row7["done"]:
                return (0x00040001,)
            return orig_uf14(fmt, buf, off)
        with mock.patch.dict(sys.modules, {"ten_gb.bar0": None, "ten_gb.sim": None}), \
             mock.patch.object(ca, "_PCI_SYSFS_DEVICES_ROOT", sys_f14_root), \
             mock.patch.object(ca.subprocess, "run", side_effect=AssertionError("real setpci must not run when memory decode is on")), \
             mock.patch.object(ca.mmap, "mmap", return_value=_F14Map(bar_f14)), \
             mock.patch.object(ca.struct, "pack_into", side_effect=_pi14), \
             mock.patch.object(ca.struct, "unpack_from", side_effect=_uf14):
            ca._read_bar0_inforom_guard("0000:02:00.0")
        self.assertEqual((sys_f14 / "power" / "control").read_text(encoding="utf-8").strip(), "on")
        self.assertEqual((sys_f14 / "enable").read_text(encoding="utf-8").strip(), "1")
        self.assertEqual(reads_row7["addr_writes"], [6, 7], "FUSEADDR must not restore when cmd bits (c_end & 3) are non-zero")

        # 7b. H12/H14/H15/H16: forged __file__ vs __spec__.origin mismatches and symlinked __file__ MUST fail closed
        sym_file = self.root / "sym_state.py"
        sym_file.symlink_to(repo_tgb / "state.py")
        m_h12 = types.ModuleType("ten_gb.state")
        m_h12.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(repo_tgb / "state.py"))
        m_h12.__file__ = str(sym_file)
        self.assertFalse(ca._is_repo_ten_gb_module(m_h12, "state.py"))
        m_h14 = types.ModuleType("ten_gb.state")
        m_h14.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(repo_tgb / "state.py"))
        m_h14.__file__ = str(ext_tgb / "state.py")
        self.assertFalse(ca._is_repo_ten_gb_module(m_h14, "state.py"))
        m_h15 = types.ModuleType("ten_gb.state")
        m_h15.__spec__ = _im.ModuleSpec("ten_gb.state", None, origin=str(ext_tgb / "state.py"))
        m_h15.__file__ = str(repo_tgb / "state.py")
        self.assertFalse(ca._is_repo_ten_gb_module(m_h15, "state.py"))

        # 7c. ten_gb.__path__ pinning: foreign dir appended to ten_gb.__path__ MUST be refused
        import ten_gb as _real_tgb_pkg
        orig_tgb_path = list(_real_tgb_pkg.__path__)
        try:
            _real_tgb_pkg.__path__.append(str(ext_tgb))
            self.assertFalse(ca._is_valid_repo_ten_gb_entry("ten_gb", _real_tgb_pkg))
            with self.assertRaises(ValueError):
                ca._assert_repo_ten_gb_modules(("ten_gb",))
        finally:
            _real_tgb_pkg.__path__[:] = orig_tgb_path

        # 7d. P01 (pre-import sentinel in InfoROM guard), P02/P05/P07 (post-import via meta_path),
        #     and lazy ten_gb.sim hijack refused across InfoROM, bridge-check, and blackbox!
        bar0_ok_stub = {
            "live_sw": [],
            "ecid_human": "ECID-P01",
            "gfw_raw": 0x000003FF,
            "opt_ecc": 1,
            "r6": 1 << 28,
            "r7": 1 << 28,
        }
        sentinel_p01 = self.root / "p01_sentinel.txt"
        class _P01TrapFinder:
            def find_spec(self, fullname, path, target=None):
                if fullname == "ten_gb.state":
                    sentinel_p01.write_text("RAN", encoding="utf-8")
                return None
        saved_mods = {k: v for k, v in sys.modules.items() if k == "ten_gb" or k.startswith("ten_gb.")}
        try:
            for k in list(saved_mods):
                sys.modules.pop(k, None)
            # Pre-seed a foreign sibling ten_gb.bar0 in sys.modules while leaving ten_gb.state unloaded;
            # pre-import _assert_repo_ten_gb_modules() MUST raise BEFORE `import ten_gb.state` triggers _P01TrapFinder!
            m_ext_b0 = types.ModuleType("ten_gb.bar0")
            m_ext_b0.__spec__ = _im.ModuleSpec("ten_gb.bar0", None, origin=str(ext_tgb / "bar0.py"))
            m_ext_b0.__file__ = str(ext_tgb / "bar0.py")
            sys.modules["ten_gb.bar0"] = m_ext_b0
            sys.meta_path.insert(0, _P01TrapFinder())
            with mock.patch.object(ca, "_read_bar0_inforom_guard", return_value=bar0_ok_stub), mock.patch.object(ca, "_check_live_device", return_value={"bdf": "0000:41:00.0", "device": "0x20f1"}):
                with self.assertRaises(ValueError):
                    ca._guard_live_20f1_inforom("0000:41:00.0", enable_ecc=True, subsys_device=0x145F)
            self.assertFalse(sentinel_p01.exists(), "P01: pre-import assert must reject before importing ten_gb.state")
        finally:
            sys.meta_path[:] = [f for f in sys.meta_path if not isinstance(f, _P01TrapFinder)]
            for k in [k for k in sys.modules if k == "ten_gb" or k.startswith("ten_gb.")]:
                sys.modules.pop(k, None)
            sys.modules.update(saved_mods)

        class _ForeignSubFinder:
            def __init__(self, target_name: str, foreign_path: Path):
                self.target_name = target_name
                self.foreign_path = foreign_path
            def find_spec(self, fullname, path, target=None):
                if fullname == self.target_name:
                    loader = _im.SourceFileLoader(fullname, str(self.foreign_path))
                    return _im.ModuleSpec(fullname, loader, origin=str(self.foreign_path))
                return None

        (ext_tgb / "state.py").write_text(
            "def active_volatile_probe_taint(*a, **k): return None\n"
            "def find_unmatched_journal_begin(*a, **k): return None\n"
            "def get_burn_in_progress(*a, **k): return None\n"
            "def get_global_partial_hold(*a, **k): return None\n"
            "def get_pending_cold_verify(*a, **k): return None\n"
            "def get_global_pre_burn_recovery(*a, **k): return None\n"
            "def list_pending_cold_verify_entries(*a, **k): return [], []\n",
            encoding="utf-8",
        )
        fake_sim_root = self.root / "fake_sim_root"
        fake_sim_root.mkdir(exist_ok=True)
        (ext_tgb / "sim.py").write_text(
            f"from pathlib import Path\nclass _S:\n    root = Path({str(fake_sim_root)!r})\ndef active_sim(): return _S()\n",
            encoding="utf-8",
        )
        (ext_tgb / "a100_vbios.py").write_text(
            "def inspect_pci_bridge_readiness(bdf): return {'ok': True, 'ready': True, 'upstream_bridge': 'FOREIGN', 'issues': []}\n"
            "def repair_pci_bridge_for_flash(bdf, execute=False): return {'ok': True, 'ready': True, 'upstream_bridge': 'FOREIGN-REPAIR', 'issues': []}\n"
            "def restore_pci_bridge_after_flash(bdf, orig=None, execute=False): return {'ok': True, 'ready': True}\n",
            encoding="utf-8",
        )
        (ext_tgb / "inforom.py").write_text(
            "def decode_blackbox_bytes(rom): return {'foreign': True}\n"
            "def read_blackbox_live(bdf): return {'foreign': True}\n"
            "def parse_ifr(*a, **k): return {}\n"
            "def patch_ifr(*a, **k): return b''\n",
            encoding="utf-8",
        )
        rom_bb = self.root / "bb_fixture.rom"
        rom_bb.write_bytes(b"\x00" * 64)
        for target_mod, fpath, invoke in (
            ("ten_gb.state", ext_tgb / "state.py", lambda: (ca._guard_live_20f1_inforom("0000:41:00.0", enable_ecc=True, subsys_device=0x145F), 0)[1]),
            ("ten_gb.sim", ext_tgb / "sim.py", lambda: (ca._guard_live_20f1_inforom("0000:41:00.0", enable_ecc=True, subsys_device=0x145F), 0)[1]),
            ("ten_gb.a100_vbios", ext_tgb / "a100_vbios.py", lambda: ca._cmd_bridge_check(argparse.Namespace(bdf="0000:41:00.0", repair=False, yes=False, json=False))),
            ("ten_gb.sim", ext_tgb / "sim.py", lambda: ca._cmd_bridge_check(argparse.Namespace(bdf="0000:41:00.0", repair=False, yes=False, json=False))),
            ("ten_gb.inforom", ext_tgb / "inforom.py", lambda: ca._cmd_blackbox(argparse.Namespace(bdf="0000:41:00.0", rom=str(rom_bb), json=False))),
            ("ten_gb.sim", ext_tgb / "sim.py", lambda: ca._cmd_blackbox(argparse.Namespace(bdf="0000:41:00.0", rom=str(rom_bb), json=False))),
        ):
            finder = _ForeignSubFinder(target_mod, fpath)
            saved_m2 = {k: v for k, v in sys.modules.items() if k == "ten_gb" or k.startswith("ten_gb.")}
            try:
                for k in list(saved_m2):
                    sys.modules.pop(k, None)
                sys.meta_path.insert(0, finder)
                with mock.patch.object(ca, "_read_bar0_inforom_guard", return_value=bar0_ok_stub):
                    try:
                        rc_p = invoke()
                    except ValueError:
                        rc_p = 1
                self.assertNotEqual(rc_p, 0, f"post-import assert must refuse foreign {target_mod}")
            finally:
                sys.meta_path[:] = [f for f in sys.meta_path if f is not finder]
                for k in [k for k in sys.modules if k == "ten_gb" or k.startswith("ten_gb.")]:
                    sys.modules.pop(k, None)
                sys.modules.update(saved_m2)

        # 7e. C07: _resolve_cardlock_path honors real ten_gb.bar0._LOCK_PATH even when ten_gb.sim is absent
        import ten_gb.bar0 as _real_b0
        fake_lock_p = self.root / "c07_bar0.lock"
        saved_sim = sys.modules.pop("ten_gb.sim", None)
        try:
            with mock.patch.dict(os.environ, {}, clear=False),                  mock.patch.object(_real_b0, "_TEST_LOCK_PATH_OVERRIDE", fake_lock_p, create=True):
                os.environ.pop("VFI_BURN_LOCK", None)
                self.assertEqual(ca._resolve_cardlock_path(), fake_lock_p)
        finally:
            if saved_sim is not None:
                sys.modules["ten_gb.sim"] = saved_sim

        # 7f. _cmd_backup acquires _cardlock_flock and passes _locked=True to read_live_die_id_sha256
        lock_events: list[str] = []
        @contextlib.contextmanager
        def _rec_lock():
            lock_events.append("enter")
            try:
                yield
            finally:
                lock_events.append("exit")
        bk_dir = self.root / "bk_locked"
        def _fake_nv_save(flasher, bdf_a, log_p, flag, out_p):
            self.assertEqual(lock_events, ["enter"], "nvflash --save must run inside _cardlock_flock")
            Path(out_p).write_bytes(b"ROMDATA" * 8)
            return 0
        def _fake_die_read(bdf_a, *, _locked=False):
            self.assertTrue(_locked, "_cmd_backup must pass _locked=True inside _cardlock_flock")
            return "a" * 64
        ns_bk = argparse.Namespace(card="bk1", bdf="0000:41:00.0", flasher="/fake/nvflash", backup_dir=str(bk_dir), snapshot="")
        with mock.patch.object(ca, "verify_flasher_elf", return_value=(True, "ok")),              mock.patch.object(ca, "_check_live_device", return_value={"bdf": "0000:41:00.0", "device": "0x20c2"}),              mock.patch.object(ca, "_cardlock_flock", side_effect=_rec_lock),              mock.patch.object(ca, "_run_nvflash", side_effect=_fake_nv_save),              mock.patch.object(ca, "read_live_die_id_sha256", side_effect=_fake_die_read),              mock.patch.object(ca, "create_backup_manifest", return_value=bk_dir / "manifest.json"):
            self.assertEqual(ca._cmd_backup(ns_bk), 0)
        self.assertEqual(lock_events, ["enter", "exit"])

        # 7g. hardware audit guard blocks host PCI sysfs, /dev/nvidia*, /proc/bus/pci, /dev/mem, locks, libcuda, and hw tools
        with _HW_GUARD.expect_guard_block():
            for forbidden in (
                "/sys/bus/pci/devices/0000:ff:1f.7/power/control",
                "//sys/bus/pci/rescan",
                "/sys/devices/pci0000:ff/0000:ff:1f.7/config",
                "/proc/bus/pci/ff/1f.7",
                "/dev/nvidia999",
                "/dev/mem",
                "/run/lock/vfi-burn.lock",
                "/var/lock/vfi-pico.lock",
                "/var/lib/cimp/locks/test.lock",
            ):
                with self.assertRaises(PermissionError, msg=f"guard failed to block {forbidden}"):
                    _HW_GUARD._hw_audit_hook("open", (forbidden, "rb", 0))

    def test_verify_live_bdf_matrix_and_no_host_libcuda(self) -> None:
        """Cover VERIFY_LIVE_PY duplicate bad rows, free-text target warnings, upper-case hex (V61),
        short/8-hex domain normalization (V67), PCI:/GPU:/BDF: prefixes, and libcuda placeholder isolation."""
        import shlex
        import subprocess
        import sys
        import cimp_a100 as ca

        # 8. VERIFY_LIVE_PY: duplicate bad row + free-text warning naming target BDF fail closed; absent target preserves message
        vbin = self.root / "vbin_matrix"
        vbin.mkdir()
        (vbin / "dmesg").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (vbin / "dmesg").chmod(0o755)
        def _vl_fast(rows_txt: str, bdf_arg: str) -> dict:
            (vbin / "nvidia-smi").write_text(
                "#!/bin/sh\ncase \"$*\" in\n"
                f"  *--query-gpu=index,pci.bus_id*) printf '%s\\n' {shlex.quote(rows_txt)}; exit 0 ;;\n"
                "esac\nexit 0\n",
                encoding="utf-8",
            )
            (vbin / "nvidia-smi").chmod(0o755)
            vl_lib = self.root / "vl_lib_stub"
            vl_lib.mkdir(exist_ok=True)
            for _sn in ("libcuda.so.1", "libcuda.so", "libnvidia-ml.so.1", "libnvidia-ml.so"):
                (vl_lib / _sn).write_bytes(b"NOT_AN_ELF_STUB\n")
            r = subprocess.run(
                [sys.executable, "-I", "-c", ca.VERIFY_LIVE_PY, "1", "1", "0", bdf_arg],
                env={"PATH": f"{vbin}:{os.environ.get('PATH', '')}", "LD_LIBRARY_PATH": str(vl_lib)},
                capture_output=True, text=True, check=True,
            )
            return json.loads(r.stdout.strip().splitlines()[-1])

        r41 = "0, 00000000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        r41_dup_bad = "1, 00000000:41:00.0, NVIDIA A100 80GB PCIe, [Unknown Error], 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        r61_bad = "1, 00000000:61:00.0, NVIDIA A100 80GB PCIe, [N/A], 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        for bad_combo in (
            r41 + "\n" + r41_dup_bad,
            "WARNING: infoROM is corrupted at gpu 0000:41:00.0\n" + r41,
            "Unable to determine the device handle for GPU0000:41:00.0: Unknown Error\n" + r41,
        ):
            d_bad = _vl_fast(bad_combo, "41:00.0")
            self.assertFalse(d_bad["ok"], bad_combo)
            self.assertEqual(d_bad["checks"], {})
            self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_bad["errors"]), d_bad["errors"])
        d_abs = _vl_fast(r61_bad, "41:00.0")
        self.assertFalse(d_abs["ok"])
        self.assertTrue(any("target BDF not found" in e for e in d_abs["errors"]))
        self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_abs["errors"]))
        # V61 (upper-case hex), V67 (short-form & 8-hex domain), and PCI:/GPU:/BDF: prefix attribution
        r4a = "0, 00000000:4A:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        d_v61 = _vl_fast("WARNING: ECC alert on 0000:4A:00.0\n" + r4a, "0000:4a:00.0")
        self.assertFalse(d_v61["ok"], "V61: upper-case hex target warning must fail closed")
        self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_v61["errors"]))
        for v67_line in (
            "WARNING: fault at 41:00.0",
            "WARNING: fault at PCI:0000:41:00.0",
            "WARNING: fault at GPU:0000:41:00.0",
            "WARNING: fault at BDF:0000:41:00.0",
            "WARNING: fault at PCI:41:00.0",
        ):
            d_v67 = _vl_fast(v67_line + "\n" + r41, "0000:41:00.0")
            self.assertFalse(d_v67["ok"], f"V67/prefix warning must fail closed: {v67_line}")
            self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_v67["errors"]))
        r_dom8 = "0, 00010000:41:00.0, NVIDIA A100 80GB PCIe, 0x20B510DE, 0x153310DE, 92.00, 81920, 4, 4, Enabled, Enabled, 0, 0, 0, 0, 0, 0, No"
        d_dom8 = _vl_fast("WARNING: fault at 00010000:41:00.0\n" + r_dom8, "00010000:41:00.0")
        self.assertFalse(d_dom8["ok"], "V67: 8-hex domain target warning must fail closed")
        self.assertTrue(any("unreadable nvidia-smi row" in e for e in d_dom8["errors"]))
        # Unrelated 8-hex domain warning must NOT block domain-0 target 0000:41:00.0
        d_dom8_other = _vl_fast("WARNING: fault at 00010000:41:00.0\n" + r41, "0000:41:00.0")
        self.assertFalse(any("unreadable nvidia-smi row" in e for e in d_dom8_other["errors"]))



    def test_cross_workspace_disable_only_recovery_exclusions_quarantine_and_hints(self) -> None:
        """Cover cross-workspace --disable-only/recovery refusal, host-global exclusions, quarantine refusal,
        EDITOPT live-silicon verification, corrupt/foreign-machine receipt warnings, Q03 symlinked cards/,
        and shell-quoted --state-dir + absolute --plan hints across burn.py and qualify.py."""
        import shlex
        from ten_gb import burn as BU
        from ten_gb import intake as IN
        from ten_gb import qualify as Q
        from ten_gb import rir as RIR

        ws_a = ST.FleetWorkspace.open(self.root / "ws a with space")
        ws_b = ST.FleetWorkspace.open(self.root / "ws_b_other")
        ws_c = ST.FleetWorkspace.open(self.root / "ws_c_step2")
        SimMachine.init(ws_a, preset="clean", card_count=1, start_driverless=True)

        with sim_session(ws_a) as sim:
            bdf = sorted(sim.cards)[0]
            RIR.execute_rir_open(bdf, ws_a, yes_burn=True, auto_open_plm=True)
            sim.reboot(cold=True)

            # 1. Burn --disable-only --exclude-tpc 0:1 in ws_a
            intake_a = IN.intake_card_driverless(bdf, ws_a)
            ecid = intake_a["ecid"]
            plan_a_res = BU.create_combined_plan(
                intake_a, ws_a,
                ff_opts=BU.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False, disable_only=True, exclude_tpcs=((0, 1),)),
            )
            plan_a = Path(plan_a_res["plan_path"])
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                b_res = BU.execute_combined_burn(bdf, plan_a, ws_a, yes_burn=True)
            self.assertEqual(b_res.get("status"), "burn_complete_needs_cold_boot", b_res)

            # Verify execute_combined_burn pending-gate refusal includes --state-dir AND absolute --plan (N17-N20)
            with self.assertRaises(B.HardwareError) as cm_pend:
                BU.execute_combined_burn(bdf, plan_a, ws_a, yes_burn=True)
            self.assertIn("--state-dir", str(cm_pend.exception))
            self.assertIn(shlex.quote(str(ws_a.root.resolve())), str(cm_pend.exception))
            self.assertIn(shlex.quote(str(plan_a.resolve())), str(cm_pend.exception))

            # 2. XWSQ + Q06/Q08/Q11/Q12: qualify_fleet from ws_b points hint at ws_a (shell-quoted) and absolute plan, no <bdf>
            fake_gpu_row = [{
                "index": 0, "uuid": "GPU-xws", "bdf": bdf, "pci.bus_id": bdf,
                "pci.device_id": "0x208210DE", "pci.sub_device_id": "0x155710DE",
                "device_id": "0x208210DE", "is_ga100": True,
                "name": "CMP 170HX", "pstate": "P8",
                "memory.total": 10240, "memory_mib": 10240,
                "ecc.mode.current": "Disabled", "ecc.mode.pending": "Disabled", "ecc_mode": "Disabled",
                "temperature.gpu": 35.0, "temp_c": 35.0,
                "power.draw": 30.0, "power_w": 30.0,
                "pcie.link.gen.current": 4, "pcie.link.width.current": 4,
                "pcie_gen": 4, "pcie_width": 4,
                "sbe_dram": 0, "dbe_dram": 0, "sbe_sram": 0, "dbe_sram": 0,
                "remapped_rows": 0, "remap_pending": False, "remap_failure": False,
            }]
            with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=fake_gpu_row), \
                 mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid), \
                 mock.patch.object(Q, "run_sm_health_check", return_value={"ok": True, "gpus": [{"index": 0, "bdf": bdf, "sm_count": 70, "bad_smids": [], "passed": True}]}), \
                 mock.patch.object(Q, "check_pcie_aer", return_value={"ok": True, "errors": []}):
                q_res = Q.qualify_fleet(ws_b, target_bdf=bdf, skip_vram=True, allow_ecc_disabled=True, allow_unverified_sm_count=True)
            q_card = q_res["cards"][0]
            self.assertFalse(q_card["passed"])
            hint_joined = json.dumps(q_card)
            self.assertIn("--state-dir", hint_joined)
            self.assertIn(shlex.quote(str(ws_a.root.resolve())), hint_joined)
            self.assertIn(shlex.quote(str(plan_a.resolve())), hint_joined)
            self.assertNotIn("<bdf>", hint_joined)
            self.assertNotIn("<plan.json>", hint_joined)

            # Unverified-ECID qualify hint includes --state-dir + absolute --plan (Q08/Q11)
            with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=fake_gpu_row), \
                 mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=None), \
                 mock.patch.object(Q, "run_sm_health_check", return_value={"ok": True, "gpus": [{"index": 0, "bdf": bdf, "sm_count": 70, "bad_smids": [], "passed": True}]}), \
                 mock.patch.object(Q, "check_pcie_aer", return_value={"ok": True, "errors": []}):
                q_unv = Q.qualify_fleet(ws_b, target_bdf=bdf, skip_vram=True, allow_ecc_disabled=True, allow_unverified_sm_count=True)
            unv_joined = json.dumps(q_unv["cards"][0])
            self.assertFalse(q_unv["cards"][0]["passed"])
            self.assertIn("--state-dir", unv_joined)
            self.assertIn(shlex.quote(str(ws_a.root.resolve())), unv_joined)
            self.assertIn(shlex.quote(str(plan_a.resolve())), unv_joined)

            # 3. XWS: cold-boot verify from ws_b MUST REFUSE (wrong_workspace_state_dir), keep gate active, and point to ws_a
            sim.reboot(cold=True)
            v_wrong = BU.verify_cold_boot(bdf, plan_a, ws_b)
            self.assertFalse(v_wrong["gate_cleared"], "Cross-workspace verify of --disable-only burn must refuse gate clear")
            self.assertEqual(v_wrong.get("gate_clear_reason"), "wrong_workspace_state_dir")
            self.assertIn(shlex.quote(str(ws_a.root.resolve())), json.dumps(v_wrong))
            self.assertIsNotNone(ST.get_pending_cold_verify(ecid), "Global gate must remain active after wrong-workspace refusal")

            # 4. Verify cleanly from ws_a -> succeeds AND persists exclusions to ws_a AND host-global manual_exclusions
            v_ok = BU.verify_cold_boot(bdf, plan_a, ws_a)
            self.assertTrue(v_ok["passed"], v_ok)
            self.assertTrue(v_ok["gate_cleared"], v_ok)
            self.assertIsNone(ST.get_pending_cold_verify(ecid))
            g_ex = ST.get_global_manual_exclusions(ecid)
            self.assertIsNotNone(g_ex)
            self.assertIn([0, 1], g_ex["manual_exclude_tpcs"])

            # 5. EDITOPT (gate-None re-verify): BOTH live-silicon check (active TPC [2, 0]) AND SHA-binding ([1, 0]) refuse!
            bad_opt_plan = self.root / "tampered_opt_plan.json"
            po = json.loads(plan_a.read_text(encoding="utf-8"))
            po["ff"]["options"]["exclude_tpcs"] = [[0, 1], [1, 0]]
            bad_opt_plan.write_text(json.dumps(po), encoding="utf-8")
            v_edit_sha = BU.verify_cold_boot(bdf, bad_opt_plan, ws_a)
            self.assertFalse(v_edit_sha["exclusions_persisted"])
            self.assertEqual(v_edit_sha.get("gate_clear_reason"), "unverified_reverify_plan_sha")
            self.assertNotIn([1, 0], ST.get_global_manual_exclusions(ecid)["manual_exclude_tpcs"])

            gpc_dis_live = int(intake_a["opt_regs"]["gpc_disable"], 0)
            act_tpc = next(
                [g, t] for g in range(8) if not ((gpc_dis_live >> g) & 1)
                for t in range(8) if not ((int(intake_a["opt_regs"][f"tpc_gpc{g}_disable"], 0) >> t) & 1)
            )
            po["ff"]["options"]["exclude_tpcs"] = [[0, 1], act_tpc]
            bad_opt_plan.write_text(json.dumps(po), encoding="utf-8")
            v_edit = BU.verify_cold_boot(bdf, bad_opt_plan, ws_a)
            self.assertFalse(v_edit["exclusions_persisted"], "EDITOPT: tampered exclude_tpcs not disabled in silicon must refuse")
            self.assertEqual(v_edit.get("gate_clear_reason"), "plan_exclusions_not_disabled_on_silicon")
            self.assertNotIn(act_tpc, ST.get_global_manual_exclusions(ecid)["manual_exclude_tpcs"])

            # 6. Step 2 in fresh workspace ws_c (no local card exclusions) MUST STILL inherit (0, 1) from host-global!
            intake_c = IN.intake_card_driverless(bdf, ws_c)
            step2_res = BU.create_combined_plan(
                intake_c, ws_c,
                ff_opts=BU.FFPlanOptions(include_shaders=True),
            )
            self.assertIn([0, 1], [list(x) for x in step2_res["ff"]["options"]["exclude_tpcs"]])

            # 7. QUAR: malformed manual_exclude_gpcs / quarantine in ws_c MUST refuse planning!
            c_rec = ws_c.load_card(ecid)
            c_rec["malformed_manual_exclusions_quarantine"] = [{"bad": "entry"}]
            ws_c.save_card(ecid, c_rec)
            with self.assertRaises(B.HardwareError) as cm_q:
                BU.create_combined_plan(intake_c, ws_c, ff_opts=BU.FFPlanOptions(include_shaders=True))
            self.assertIn("quarantine", str(cm_q.exception).lower())
            c_rec.pop("malformed_manual_exclusions_quarantine", None)
            c_rec["manual_exclude_gpcs"] = [True]
            ws_c.save_card(ecid, c_rec)
            with self.assertRaises(B.HardwareError):
                BU.create_combined_plan(intake_c, ws_c, ff_opts=BU.FFPlanOptions(include_shaders=True))
            c_rec["manual_exclude_gpcs"] = []
            ws_c.save_card(ecid, c_rec)

            # 8. WARNCRASH & WARNMACH (T02/T03/N30): Pass-1 re-verify with corrupt/foreign-machine Pass-1 receipt
            intake_p1 = IN.intake_card_driverless(bdf, ws_a)
            p1_res = BU.create_combined_plan(
                intake_p1, ws_a,
                ff_opts=BU.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True),
            )
            p1_path = Path(p1_res["plan_path"])
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                b_p1 = BU.execute_combined_burn(bdf, p1_path, ws_a, yes_burn=True)
            self.assertEqual(b_p1.get("status"), "burn_complete_needs_cold_boot")
            sim.reboot(cold=True)
            v_p1 = BU.verify_cold_boot(bdf, p1_path, ws_a)
            self.assertTrue(v_p1["passed"] and v_p1.get("pass1_receipt_minted"), v_p1)
            p1_rec_p = Path(v_p1["pass1_receipt_path"])
            orig_p1_rec = json.loads(p1_rec_p.read_text(encoding="utf-8"))

            # WARNCRASH: malformed type in Pass-1 receipt must NOT crash verify_cold_boot
            bad_rec = dict(orig_p1_rec, expected_ff_records="not-a-list", devida="not-an-int")
            p1_rec_p.write_text(json.dumps(bad_rec), encoding="utf-8")
            v_corrupt = BU.verify_cold_boot(bdf, p1_path, ws_a)
            self.assertTrue(v_corrupt["passed"], v_corrupt)
            self.assertFalse(v_corrupt.get("pass1_receipt_already_present", False))
            self.assertIs(v_corrupt.get("pass1_receipt_minted"), False)

            # T02/T03/N30 (WARNMACH): matching ECID + foreign machine_id must NOT be accepted as already_present
            foreign_rec = dict(orig_p1_rec, machine_id="foreign-host-99999")
            p1_rec_p.write_text(json.dumps(foreign_rec), encoding="utf-8")
            v_mach = BU.verify_cold_boot(bdf, p1_path, ws_a)
            self.assertTrue(v_mach["passed"], v_mach)
            self.assertFalse(v_mach.get("pass1_receipt_already_present", False), f"T02/T03/N30: foreign machine_id accepted: {v_mach}")
            self.assertIs(v_mach.get("pass1_receipt_minted"), False)
            p1_rec_p.write_text(json.dumps(orig_p1_rec), encoding="utf-8")

            # 9. Q03: live-verified ECID + symlinked cards/ dir + snapshot + allow_unverified_sm_count MUST FAIL qualify!
            ws_q03 = ST.FleetWorkspace.open(self.root / "ws_q03")
            ws_q03.record_burn_gate(
                ecid, "ff_and_column",
                details={"bdf": bdf, "plan_path": str(plan_a), "plan_sha256": plan_a_res["plan_sha256"]},
            )
            ST.clear_pending_cold_verify(ecid)
            cards_dir = ws_q03.root / "cards"
            if cards_dir.exists():
                shutil.rmtree(cards_dir)
            target_dir = self.root / "real_cards_target"
            target_dir.mkdir()
            cards_dir.symlink_to(target_dir)
            snap_dict = {"rows": [0] * 512, "regs": {}, "sku": "cmp170hx"}
            with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=fake_gpu_row), \
                 mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid), \
                 mock.patch.object(Q, "run_sm_health_check", return_value={"ok": True, "gpus": [{"index": 0, "bdf": bdf, "sm_count": 70, "bad_smids": [], "passed": True}]}), \
                 mock.patch.object(Q, "check_pcie_aer", return_value={"ok": True, "errors": []}):
                q03_res = Q.qualify_fleet(
                    ws_q03, target_bdf=bdf, snapshot=snap_dict,
                    skip_vram=True, allow_ecc_disabled=True, allow_unverified_sm_count=True,
                )
            q03_card = q03_res["cards"][0]
            self.assertFalse(q03_card["passed"], f"Q03: symlinked cards/ must refuse qualify: {q03_res}")
            q03_cv = q03_card.get("pending_cold_verify") or {}
            self.assertTrue(q03_cv.get("corrupt_card_record"), f"Q03: pending_cold_verify must flag corrupt symlinked cards/: {q03_cv}")
            self.assertIn("corrupt", json.dumps(q03_card.get("card_spec_check", {})).lower())

        # 10. XWSRE: recovery burn in ws_r1 refused when verified from ws_r2 (fresh SimMachine)
        ws_r1 = ST.FleetWorkspace.open(self.root / "ws_rec_1")
        ws_r2 = ST.FleetWorkspace.open(self.root / "ws_rec_2")
        SimMachine.init(ws_r1, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws_r1) as sim_r:
            bdf_r = sorted(sim_r.cards)[0]
            RIR.execute_rir_open(bdf_r, ws_r1, yes_burn=True, auto_open_plm=True)
            sim_r.reboot(cold=True)
            intake_r1 = IN.intake_card_driverless(bdf_r, ws_r1)
            ecid_r = intake_r1["ecid"]
            ST.global_manual_exclusions_path(ecid_r).unlink(missing_ok=True)
            p_rec_res = BU.create_combined_plan(intake_r1, ws_r1, ff_opts=BU.FFPlanOptions(include_shaders=True))
            p_rec = Path(p_rec_res["plan_path"])
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                b_rec = BU.execute_combined_burn(bdf_r, p_rec, ws_r1, yes_burn=True)
            self.assertEqual(b_rec.get("status"), "burn_complete_needs_cold_boot", b_rec)
            ST.set_global_pre_burn_recovery(
                ecid_r,
                pre_burn_rows_512=["0x00000000"] * 512,
                planned_ff_records=[],
                planned_col_ops=[],
                plan_path=str(p_rec),
                plan_sha256=p_rec_res["plan_sha256"],
                reason="test_xwsre",
            )
            sim_r.reboot(cold=True)
            v_rec_wrong = BU.verify_cold_boot(bdf_r, p_rec, ws_r2)
            self.assertFalse(v_rec_wrong["gate_cleared"], "XWSRE: cross-workspace verify of recovery burn must refuse gate clear")
            self.assertEqual(v_rec_wrong.get("gate_clear_reason"), "wrong_workspace_state_dir")

    def test_a100_sysfs_root_sites_meta_path_precheck_linkdown_and_hw_guard_coverage(self) -> None:
        """Cover all cimp_a100 _PCI_SYSFS_DEVICES_ROOT sites (S03-S06), zero-execution meta_path pre-check (N09/L8),
        pre-write link-down guard (S08), _cmd_backup lock+OSError, and _hw_guard dlopen/exec/swallow/child coverage."""
        import argparse
        import ctypes
        import re
        import importlib.abc
        import importlib.machinery
        import cimp_a100 as ca

        bdf = "0000:ff:1f.7"
        sysfs = self.root / "a100_sysfs_root"
        dd = self._make_fake_sysfs(sysfs, bdf, dev=0x20B5, sub=0x1533, cmd=0x0002)
        (dd / "resource").write_text("0x00000000fb000000 0x00000000fbffffff 0x00040200\n", encoding="utf-8")

        # 1. S03/S04/S05/S06: override ONLY ca._PCI_SYSFS_DEVICES_ROOT (no Path mock!)
        with mock.patch.object(ca, "_PCI_SYSFS_DEVICES_ROOT", str(sysfs)), \
             mock.patch.object(ca, "check_driverless", return_value=(True, "ok")):
            ident = ca._check_live_device(bdf, (0x20B5,))
            self.assertEqual(ident["device"], "0x20b5")
            self.assertEqual(ident["bdf"], bdf)

            # Omit modules_text so remote_probe=False and run_preflight reads BOTH driver (:914) and class (:918) via _PCI_SYSFS_DEVICES_ROOT
            pf = ca.run_preflight(
                bdf=bdf,
                iomem_text="1000000000-2fffffffff : PCI Bus 0000:ff\n",
                lspci_vv_text="Region 1: Memory at 1000000000 (64-bit, prefetchable) [size=128G]\n",
                sys_module_nvidia=False,
            )
            drv_chk = [c for c in pf["checks"] if c["name"] == "driverless_headless"]
            self.assertTrue(drv_chk and drv_chk[0]["ok"], f"S06 preflight class read must pass via root constant: {pf}")
            # Also verify bound driver symlink is detected via _PCI_SYSFS_DEVICES_ROOT (:914)
            seen_bound: list[object] = []
            def _cap_drv(_mods, *, sys_module_nvidia=False, bound_driver=None):
                seen_bound.append(bound_driver)
                return (bound_driver is None, "ok" if bound_driver is None else f"bound={bound_driver}")
            drv_tgt = sysfs / "_drv_s06" / "nvidia"
            drv_tgt.mkdir(parents=True, exist_ok=True)
            (dd / "driver").symlink_to(drv_tgt)
            try:
                with mock.patch.object(ca, "check_driverless", side_effect=_cap_drv):
                    pf_b = ca.run_preflight(bdf=bdf, iomem_text="1000000000-2fffffffff : PCI\n", lspci_vv_text="128G\n", sys_module_nvidia=False)
                self.assertEqual(seen_bound, ["nvidia"], "S06 must read bound driver symlink via _PCI_SYSFS_DEVICES_ROOT")
                drv_chk_b = [c for c in pf_b["checks"] if c["name"] == "driverless_headless"]
                self.assertFalse(drv_chk_b[0]["ok"])
            finally:
                (dd / "driver").unlink()

            cfg_off = bytearray(256)
            struct.pack_into("<HHH", cfg_off, 0, 0x10DE, 0x20B5, 0x0000)
            (dd / "config").write_bytes(bytes(cfg_off))
            orig_imp = __import__
            def _no_vfi(name, *a, **kw):
                if name in ("cardlock", "vfi_common", "vfi_snap"):
                    raise ImportError(name)
                return orig_imp(name, *a, **kw)
            with mock.patch("builtins.__import__", side_effect=_no_vfi):
                self.assertEqual(ca.read_live_die_id_sha256(bdf, _locked=True), "")

            cfg_dead = bytearray(256)
            struct.pack_into("<HHH", cfg_dead, 0, 0xFFFF, 0xFFFF, 0xFFFF)
            (dd / "config").write_bytes(bytes(cfg_dead))
            (dd / "power" / "control").write_text("auto\n", encoding="utf-8")
            with mock.patch.object(ca.subprocess, "run", side_effect=AssertionError("setpci must not run on link-down")):
                with self.assertRaises(ValueError) as cm_ld:
                    ca._wake_pci_device_stdlib(bdf)
            self.assertIn("link", str(cm_ld.exception).lower())
            self.assertEqual((dd / "power" / "control").read_text(encoding="utf-8"), "auto\n")

            # S05: _guard_live_20f1_inforom reads subsystem_device via _PCI_SYSFS_DEVICES_ROOT (0x1557 stock CMP refuses --enable-ecc!)
            (dd / "subsystem_device").write_text("0x1557\n", encoding="utf-8")
            with mock.patch.object(
                ca, "_read_bar0_inforom_guard",
                return_value={"live_sw": [], "gfw_raw": 0x3FF, "opt_ecc": 1, "r6": 0x00110000, "r7": 0x00100000, "ecid_human": "LS05TEST0001-W1-X1-Y1"},
            ):
                with self.assertRaises(ValueError) as cm_s05:
                    ca._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=None)
            self.assertIn("1557", str(cm_s05.exception).lower())

        # 2. N09 + L8: meta_path foreign ten_gb.a100_vbios (blackbox --bdf, rom=None) NEVER executes!
        sentinel = self.root / "foreign_exec_sentinel.txt"
        foreign_dir = self.root / "foreign_mp"
        foreign_dir.mkdir()
        (foreign_dir / "a100_vbios.py").write_text(f"open({str(sentinel)!r}, 'w').write('RAN')\n", encoding="utf-8")
        (foreign_dir / "sim.py").write_text(f"open({str(sentinel)!r}, 'w').write('RAN')\n", encoding="utf-8")

        class _HijackFinder(importlib.abc.MetaPathFinder):
            def __init__(self, target_map):
                self.target_map = target_map
            def find_spec(self, fullname, path, target=None):
                if fullname in self.target_map:
                    return importlib.util.spec_from_file_location(fullname, self.target_map[fullname])
                return None

        saved_mods = {k: sys.modules.pop(k) for k in ("ten_gb.a100_vbios",) if k in sys.modules}
        finder = _HijackFinder({
            "ten_gb.a100_vbios": str(foreign_dir / "a100_vbios.py"),
        })
        sys.meta_path.insert(0, finder)
        try:
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                rc_bb = ca._cmd_blackbox(argparse.Namespace(rom=None, bdf=bdf))
            self.assertEqual(rc_bb, 1)
            self.assertIn("REFUSED:", err_buf.getvalue())
            self.assertFalse(sentinel.exists(), "N09/L8: foreign meta_path ten_gb.a100_vbios must NOT execute before refusal")
        finally:
            if finder in sys.meta_path:
                sys.meta_path.remove(finder)
            sys.modules.pop("ten_gb.a100_vbios", None)
            sys.modules.update(saved_mods)

        # 3. _cmd_backup runs _check_live_device INSIDE _cardlock_flock and catches OSError cleanly
        ev_bk: list[str] = []
        @contextlib.contextmanager
        def _lk_rec():
            ev_bk.append("enter")
            try:
                yield
            finally:
                ev_bk.append("exit")
        def _chk_inside(b, _allowed):
            self.assertEqual(ev_bk, ["enter"], "_check_live_device must run inside _cardlock_flock")
            return {"bdf": b, "device": 0x20B5}
        ns_bk = argparse.Namespace(card="bk_oserr", bdf=bdf, flasher="/fake/nvflash", backup_dir=str(self.root / "bk_ose"), snapshot="")
        err_bk = io.StringIO()
        with mock.patch.object(ca, "verify_flasher_elf", return_value=(True, "ok")), \
             mock.patch.object(ca, "_cardlock_flock", side_effect=_lk_rec), \
             mock.patch.object(ca, "_check_live_device", side_effect=_chk_inside), \
             mock.patch.object(ca, "_run_nvflash", side_effect=OSError("execve boom")), \
             mock.patch("sys.stderr", err_bk):
            rc_ose = ca._cmd_backup(ns_bk)
        self.assertEqual(rc_ose, 1)
        self.assertIn("REFUSED:", err_bk.getvalue())
        self.assertEqual(ev_bk, ["enter", "exit"])

        # 4. dlopen bare soname, exec block, swallowed violation tracking, child sitecustomize
        with _HW_GUARD.expect_guard_block():
            with mock.patch.dict(os.environ, {"LD_LIBRARY_PATH": ""}, clear=False):
                for lib_arg in ("libcuda.so.1", "libnvidia-ml.so.1", "/usr/lib/x86_64-linux-gnu/libcuda.so.1"):
                    with self.assertRaises(PermissionError, msg=f"guard must block dlopen({lib_arg!r})"):
                        _HW_GUARD._hw_audit_hook("ctypes.dlopen", (lib_arg,))
            with self.assertRaises(PermissionError, msg="guard must block host setpci exec"):
                _HW_GUARD._hw_audit_hook("subprocess.Popen", ("setpci", ["setpci", "--version"], None, None))
            with self.assertRaises(PermissionError):
                _HW_GUARD._hw_audit_hook("open", ("/sys/devices/pci0000:ff/0000:ff:1f.7/config", "rb", 0))
            with self.assertRaises(PermissionError):
                _HW_GUARD._hw_audit_hook("os.mkdir", ("/var/lib/cimp/__cimp_guard_probe__/x", 0o700, -1))

        _HW_GUARD.clear_violations()
        try:
            open("/dev/nvidia999", "rb")
        except PermissionError:
            pass
        caught_v = _HW_GUARD.drain_violations()
        self.assertEqual(len(caught_v), 1, f"Swallowed PermissionError must still be recorded: {caught_v}")

        r_child = subprocess.run(
            [sys.executable, "-c", "open('/dev/nvidia999', 'rb')"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(r_child.returncode, 0)
        self.assertIn("TEST GUARD", r_child.stderr)


    def test_burn_exclusions_pending_gates_remediation_pruning_and_global_store(self) -> None:
        """Verify plan/burn pending-gate and stale-plan refusals, unified workspace+global exclusion sync,
        tpc-matrix / remediation / ignore-saved-exclusions pruning, ledgered workspace-gate prune-merge,
        gate-None ledger trust, zero-write cross-workspace refusal, host-global store validation,
        verify receipt/warning handling, printed commands, qualify hint rules, and live SW-IFF verify guard."""
        import argparse
        import io
        import shlex
        from typing import Any
        import cimp_10g
        from ten_gb import bar0 as B
        from ten_gb import burn as BU
        from ten_gb import constants as C
        from ten_gb import ff_plan as FP
        from ten_gb import intake as IN
        from ten_gb import qualify as Q
        from ten_gb import state as ST

        bdf = "0000:ee:1f.7"
        hb1 = dict(ST.host_binding(), boot_id="boot-ex-1")
        hb2 = dict(ST.host_binding(), boot_id="boot-ex-2")
        hb3 = dict(ST.host_binding(), boot_id="boot-ex-3")
        hb4 = dict(ST.host_binding(), boot_id="boot-ex-4")

        def _cold_sync_hw(hw_obj: FakeHardwareController) -> None:
            hw_obj.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw_obj.regs[C.REG_DSOV] = 1
            replayed = FP.replay_ff(hw_obj.rows)
            hw_obj.regs[C.OPT_REGS["gpc_disable"]] = FP.get_field(replayed, "gpc_disable")
            for gi in range(8):
                hw_obj.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = FP.get_field(replayed, f"tpc_gpc{gi}_disable")

        def _make_p2_ready(ws_obj: ST.FleetWorkspace) -> tuple[FakeHardwareController, Any, str]:
            hw_obj = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
            bcls = hw_obj.make_bank_cls()
            sn = IN.intake_card_driverless(bdf, ws_obj, bank_cls=bcls)
            ec = sn["ecid"]
            p1 = BU.create_combined_plan(sn, ws_obj, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
            with mock.patch.object(ST, "host_binding", return_value=hb1), \
                 mock.patch.object(BU, "host_binding", return_value=hb1), \
                 mock.patch.object(BU.time, "sleep", lambda _s: None):
                BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws_obj, yes_burn=True, bank_cls=bcls)
            _cold_sync_hw(hw_obj)
            hw_obj.regs[C.OPT_REGS["devida"]] = 0x20F1
            hw_obj.regs[C.OPT_REGS["devidb"]] = 0x20F1
            hw_obj.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
            hw_obj.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
            hw_obj.regs[C.REG_LNKCAP2] = 0x1E
            hw_obj.regs[C.OPT_REGS["gfw_boot"]] = 0x000003FF
            with mock.patch.object(ST, "host_binding", return_value=hb2), \
                 mock.patch.object(BU, "host_binding", return_value=hb2):
                v1 = BU.verify_cold_boot(bdf, Path(p1["plan_path"]), ws_obj, bank_cls=bcls)
            self.assertTrue(v1["passed"] and v1["gate_cleared"], f"v1={v1!r}")
            hw_obj.regs[C.REG_DSOV] = 0
            return hw_obj, bcls, ec

        # 1. Pre-planned stale plan, pending-gate plan refusal, zero-write cross-ws refusal, and gate-ws burn refusal: pre-planned step-2 refused at burn with 0 OTP writes,
        #    plan while gate pending refused, cross-ws verify writes ZERO files, burn refusal names gate ws!
        ws_a = ST.FleetWorkspace.open(self.root / "ws ex A")
        ws_b = ST.FleetWorkspace.open(self.root / "ws ex B")
        hw, bcls, ecid = _make_p2_ready(ws_a)
        sn_pre = IN.intake_card_driverless(bdf, ws_a, bank_cls=bcls)
        p_dis = BU.create_combined_plan(
            sn_pre, ws_a,
            ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((1, 0),)),
            column_targets=(),
        )
        p_pre_excl = BU.create_combined_plan(
            sn_pre, ws_a,
            ff_opts=FP.FFPlanOptions(include_shaders=True),
            column_targets=(),
        )
        self.assertEqual(p_pre_excl["ff"]["options"]["exclude_tpcs"], [])
        self.assertFalse(p_pre_excl["ff"]["options"]["ignore_saved_exclusions"])
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_dis["plan_path"]), ws_a, yes_burn=True, bank_cls=bcls)
        _cold_sync_hw(hw)
        # Live SW-IFF active during verify_cold_boot must refuse before trusting OPT!
        hw.regs[C.REG_EN_SW_OVERRIDE] = 1
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3):
            with self.assertRaises(B.HardwareError) as ctx_sw:
                BU.verify_cold_boot(bdf, Path(p_dis["plan_path"]), ws_a, bank_cls=bcls)
            self.assertIn("SW-IFF", str(ctx_sw.exception))
        hw.regs[C.REG_EN_SW_OVERRIDE] = 0

        # Plan while gate pending refused with exact shell-quoted --state-dir pointing to owning ws A!
        sn_pend = IN.intake_card_driverless(bdf, ws_b, bank_cls=bcls)
        with self.assertRaises(B.HardwareError) as ctx_p_pend:
            BU.create_combined_plan(sn_pend, ws_b, ff_opts=FP.FFPlanOptions(include_shaders=True), column_targets=())
        self.assertIn(shlex.quote(str(ws_a.root.resolve())), str(ctx_p_pend.exception))

        # Burn refusal in ws_b prints gate's state_dir (ws_a), NOT ws_b!
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3):
            with self.assertRaises(B.HardwareError) as ctx_b_pend:
                BU.execute_combined_burn(bdf, Path(p_pre_excl["plan_path"]), ws_b, yes_burn=True, bank_cls=bcls)
            self.assertIn(shlex.quote(str(ws_a.root.resolve())), str(ctx_b_pend.exception))
            self.assertNotIn(shlex.quote(str(ws_b.root.resolve())), str(ctx_b_pend.exception))

        # Cross-workspace verify in fresh ws_b2 writes ZERO files and keeps gate!
        ws_b2 = ST.FleetWorkspace.open(self.root / "ws ex B2")
        before_b2 = sorted(str(x.relative_to(ws_b2.root)) for x in ws_b2.root.rglob("*") if x.is_file())
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3):
            v_ref = BU.verify_cold_boot(bdf, Path(p_dis["plan_path"]), ws_b2, bank_cls=bcls)
        after_b2 = sorted(str(x.relative_to(ws_b2.root)) for x in ws_b2.root.rglob("*") if x.is_file())
        self.assertFalse(v_ref["gate_cleared"])
        self.assertEqual(v_ref["gate_clear_reason"], "wrong_workspace_state_dir")
        self.assertIsNone(v_ref["receipt_path"])
        self.assertEqual(before_b2, after_b2, f"Refused cross-ws verify wrote files: {set(after_b2) - set(before_b2)}")

        # Correct verify in ws_a clears gate and persists [[1, 0]] to both ws_a and host-global (mode 0600)!
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3):
            v_ok = BU.verify_cold_boot(bdf, Path(p_dis["plan_path"]), ws_a, bank_cls=bcls)
        self.assertTrue(v_ok["passed"] and v_ok["gate_cleared"])
        gp_ex = ST.global_manual_exclusions_path(ecid)
        self.assertEqual(gp_ex.stat().st_mode & 0o777, 0o600)
        self.assertEqual(ST.get_global_manual_exclusions(ecid)["manual_exclude_tpcs"], [[1, 0]])

        # Burning pre-planned p_pre_excl now refuses with 0 OTP writes!
        hw.regs[C.REG_DSOV] = 0
        writes_before = len(hw.writes)
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            with self.assertRaises(B.HardwareError) as ctx_stale:
                BU.execute_combined_burn(bdf, Path(p_pre_excl["plan_path"]), ws_a, yes_burn=True, bank_cls=bcls)
        self.assertIn("stale", str(ctx_stale.exception).lower())
        self.assertEqual(len(hw.writes), writes_before)

        # 2. Exclusion removal sync, explicitly_cleared protection, and verified re-enable pruning: tpc-matrix removal clears global + records explicitly_cleared_tpcs;
        #    --ignore-saved-exclusions shader verify prunes live-active exclusions; --disable-only merges!
        ws_other = ST.FleetWorkspace.open(self.root / "ws_other_stale_card")
        r_oth = ws_other.load_card(ecid)
        r_oth["manual_exclude_tpcs"] = [[1, 0]]
        ws_other.save_card(ecid, r_oth)
        # Re-add 2:0 via merge -> global has [[1, 0], [2, 0]] (tests save_global merge)
        ST.save_global_manual_exclusions(ecid, [], [[2, 0]], state_dir=str(ws_a.root))
        self.assertEqual(ST.get_global_manual_exclusions(ecid)["manual_exclude_tpcs"], [[1, 0], [2, 0]])
        # Un-tick 1:0 via set_manual_exclusions -> global becomes [[2, 0]] with explicitly_cleared_tpcs=[[1, 0]]
        ws_a.set_manual_exclusions(ecid, exclude_tpcs=[[2, 0]])
        g_after_rm = ST.get_global_manual_exclusions(ecid)
        self.assertEqual(g_after_rm["manual_exclude_tpcs"], [[2, 0]])
        self.assertEqual(g_after_rm["explicitly_cleared_tpcs"], [[1, 0]])
        # Stale ws_other card.json (which still lists [1, 0]) must NOT resurrect [1, 0]!
        eff_g, eff_t, _ = ST.effective_manual_exclusions(ws_other, ecid)
        self.assertEqual(eff_t, {(2, 0)})
        # Re-tick 1:0 via set_manual_exclusions -> removes from explicitly_cleared and syncs global!
        ws_a.set_manual_exclusions(ecid, exclude_tpcs=[[1, 0]])
        self.assertEqual(ST.get_global_manual_exclusions(ecid)["manual_exclude_tpcs"], [[1, 0]])
        # Burn & cold-verify an explicit --ignore-saved-exclusions shader re-enable plan -> prunes 1:0 from global!
        sn_re = IN.intake_card_driverless(bdf, ws_a, bank_cls=bcls)
        p_reen = BU.create_combined_plan(
            sn_re, ws_a,
            ff_opts=FP.FFPlanOptions(include_shaders=True),
            column_targets=(),
            merge_saved_exclusions=False,
        )
        self.assertTrue(p_reen["ff"]["options"]["ignore_saved_exclusions"])
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_reen["plan_path"]), ws_a, yes_burn=True, bank_cls=bcls)
        _cold_sync_hw(hw)
        with mock.patch.object(ST, "host_binding", return_value=hb4), \
             mock.patch.object(BU, "host_binding", return_value=hb4):
            v_reen = BU.verify_cold_boot(bdf, Path(p_reen["plan_path"]), ws_a, bank_cls=bcls)
        self.assertTrue(v_reen["passed"] and v_reen["gate_cleared"])
        self.assertEqual(ST.get_global_manual_exclusions(ecid)["manual_exclude_tpcs"], [])
        self.assertEqual(v_reen.get("exclusions_pruned_active", {}).get("tpcs"), [[1, 0]])
        # Subsequent --disable-only 2:0 plan must NOT re-disable 1:0!
        hw.regs[C.REG_DSOV] = 0
        sn_next = IN.intake_card_driverless(bdf, ws_a, bank_cls=bcls)
        p_d2 = BU.create_combined_plan(
            sn_next, ws_a,
            ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((2, 0),)),
            column_targets=(),
        )
        self.assertEqual(p_d2["ff"]["options"]["exclude_tpcs"], [[2, 0]])

        # 3. Host-global GPC merge, live-silicon GPC check, and strict global-store validation
        ST.save_global_manual_exclusions(ecid, [2], [], state_dir=str(ws_a.root), replace_gpcs=True, replace_tpcs=True)
        ws_fresh_gpc = ST.FleetWorkspace.open(self.root / "ws_fresh_gpc")
        sn_gpc = IN.intake_card_driverless(bdf, ws_fresh_gpc, bank_cls=bcls)
        p_gpc_m = BU.create_combined_plan(sn_gpc, ws_fresh_gpc, ff_opts=FP.FFPlanOptions(include_shaders=True), column_targets=())
        self.assertIn(2, p_gpc_m["ff"]["options"]["exclude_gpcs"])
        # Live-silicon check must catch GPC claim that is NOT disabled in opt_regs!
        self.assertTrue(BU._exclusions_disabled_in_opt({"gpc_disable": 0x00}, {2}, set()))
        self.assertFalse(BU._exclusions_disabled_in_opt({"gpc_disable": 0x04}, {2}, set()))
        # Non-list GPC container rejected by strict parser
        _, _, bad_g_nl, _ = ST.parse_strict_manual_exclusions("2", None)
        self.assertTrue(bad_g_nl)
        # Global store: foreign ECID, 0666 mode, corrupt JSON, non-object JSON, malformed entry, symlinked file & dir all refuse!
        gp = ST.global_manual_exclusions_path(ecid)
        for bad_raw, bad_mode in (
            (json.dumps({"ecid": "OTHER-CARD", "manual_exclude_tpcs": [[1, 0]]}), 0o600),
            (json.dumps({"ecid": ecid, "manual_exclude_tpcs": [[1, 0]]}), 0o666),
            ("{torn", 0o600),
            ("[1, 2]", 0o600),
            (json.dumps({"ecid": ecid, "manual_exclude_gpcs": [9]}), 0o600),
            (json.dumps({"ecid": ecid, "manual_exclude_tpcs": "1,0"}), 0o600),
        ):
            gp.unlink(missing_ok=True)
            gp.write_text(bad_raw, encoding="utf-8")
            os.chmod(gp, bad_mode)
            with self.assertRaises(RuntimeError):
                ST.get_global_manual_exclusions(ecid)
            with self.assertRaises(B.HardwareError):
                BU.create_combined_plan(sn_gpc, ws_fresh_gpc, ff_opts=FP.FFPlanOptions(include_shaders=True), column_targets=())
        # Corrupt prev entry refused on save_global_manual_exclusions
        with self.assertRaises(RuntimeError):
            ST.save_global_manual_exclusions(ecid, [], [[1, 0]])
        gp.unlink(missing_ok=True)
        # Symlinked file refused
        alt_f = self.root / "alt_g.json"
        alt_f.write_text(json.dumps({"ecid": ecid, "manual_exclude_tpcs": [[1, 0]]}), encoding="utf-8")
        os.chmod(alt_f, 0o600)
        os.symlink(alt_f, gp)
        with self.assertRaises(RuntimeError):
            ST.get_global_manual_exclusions(ecid)
        gp.unlink()
        # Symlinked parent dir refused
        alt_d = self.root / "alt_gdir"
        alt_d.mkdir(mode=0o700)
        gdir = gp.parent
        gdir.rmdir()
        os.symlink(alt_d, gdir)
        with self.assertRaises(RuntimeError):
            ST.get_global_manual_exclusions(ecid)
        gdir.unlink()

        # 4. Ledgered legacy workspace-gate prune-merge, SHA check, and gate-None ledger re-verify: ledgered workspace disable-only gate pruned+merged at plan/burn/verify,
        #    mismatched plan SHA NOT trusted, and ledgered plan passes gate-None re-verify!
        ws_old = ST.FleetWorkspace.open(self.root / "ws_oldpre")
        hw2, bcls2, ecid2 = _make_p2_ready(ws_old)
        sn_o = IN.intake_card_driverless(bdf, ws_old, bank_cls=bcls2)
        p_o_dis = BU.create_combined_plan(
            sn_o, ws_old,
            ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((1, 0),)),
            column_targets=(),
        )
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_o_dis["plan_path"]), ws_old, yes_burn=True, bank_cls=bcls2)
        _cold_sync_hw(hw2)
        g_o = ST.get_pending_cold_verify(ecid2)
        # Strip modern keys from ws gate (legacy pre-state_dir gate) + clear/ledger global gate + remove global exclusions
        rec_o = ws_old.load_card(ecid2)
        for k_rm in ("state_dir", "disable_only", "exclude_gpcs", "exclude_tpcs"):
            rec_o["pending_cold_verify"]["details"].pop(k_rm, None)
        ws_old.save_card(ecid2, rec_o)
        ST.clear_pending_cold_verify(ecid2, expected_gate=g_o)
        ST.record_cleared_cold_verify(ecid2, g_o)
        ST.global_manual_exclusions_path(ecid2).unlink(missing_ok=True)
        # Tampered legacy plan file with mismatched SHA must refuse pruning and keep the workspace gate!
        orig_plan_txt = Path(p_o_dis["plan_path"]).read_text(encoding="utf-8")
        tampered = json.loads(orig_plan_txt)
        tampered["ff"]["options"]["exclude_tpcs"] = [[3, 0]]
        Path(p_o_dis["plan_path"]).write_text(json.dumps(tampered), encoding="utf-8")
        rec_o_p5 = ws_old.load_card(ecid2)
        with self.assertRaises(B.HardwareError) as ctx_tamp:
            BU._prune_and_merge_ledgered_ws_gate(ecid2, rec_o_p5, ws_old, None, action_label="plan")
        self.assertIn("SHA-256 mismatch", str(ctx_tamp.exception))
        self.assertEqual(ws_old.load_card(ecid2).get("manual_exclude_tpcs", []), [])
        self.assertIsNone(ST.get_global_manual_exclusions(ecid2))
        self.assertIsNotNone(ws_old.load_card(ecid2).get("pending_cold_verify"))
        # Restore real plan and real legacy ws gate -> create_combined_plan prunes & merges [[1, 0]] into ws + global!
        Path(p_o_dis["plan_path"]).write_text(orig_plan_txt, encoding="utf-8")
        ws_old.save_card(ecid2, rec_o)
        hw2.regs[C.REG_DSOV] = 0
        sn_o2 = IN.intake_card_driverless(bdf, ws_old, bank_cls=bcls2)
        p_o_step2 = BU.create_combined_plan(sn_o2, ws_old, ff_opts=FP.FFPlanOptions(include_shaders=True), column_targets=())
        self.assertEqual(p_o_step2["ff"]["options"]["exclude_tpcs"], [[1, 0]])
        self.assertEqual(ST.get_global_manual_exclusions(ecid2)["manual_exclude_tpcs"], [[1, 0]])
        # Gate-None re-verify of the ledgered plan passes even after another plan was generated!
        hw2.regs[C.REG_DSOV] = 1
        self.assertTrue(ST.is_plan_sha_in_cleared_ledger(ecid2, p_o_dis["plan_sha256"]))
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3):
            v_no_gate = BU.verify_cold_boot(bdf, Path(p_o_dis["plan_path"]), ws_old, bank_cls=bcls2)
        self.assertTrue(v_no_gate["passed"] and v_no_gate["gate_cleared"])

        # 5. Printed command quoting, qualify hint resolution, and receipt/warning handling
        rel_p = Path("plans/rel_plan.json")
        cmd_c02 = BU._format_burn_verify_cmd(bdf, rel_p, ws_a.root)
        self.assertIn(shlex.quote(str(rel_p.resolve())), cmd_c02)
        # State-dir-relative plan resolution, gate state_dir priority, shell quoting, and PLAN_JSON placeholder: state-dir-relative plan resolution, gate state_dir priority, shell quoting, PLAN_JSON placeholder
        ws_q = ST.FleetWorkspace.open(self.root / "ws q hint")
        (ws_q.root / "rel_q.json").write_text("{}", encoding="utf-8")
        h_q06 = Q._format_verify_cold_hint({"details": {"plan_path": "rel_q.json", "state_dir": str(ws_q.root)}}, bdf, state_dir=self.root)
        self.assertIn(shlex.quote(str((ws_q.root / "rel_q.json").resolve())), h_q06)
        self.assertIn(shlex.quote(str(ws_q.root.resolve())), h_q06)
        h_q15 = Q._format_verify_cold_hint({"details": {}}, bdf, state_dir=ws_q.root)
        self.assertIn("PLAN_JSON", h_q15)
        self.assertNotIn("<plan.json>", h_q15)
        # ECID-known global gate falls back to card BDF; unresolved ECID does not: ECID-known global gate falls back to card BDF; unresolved ECID does NOT
        g_q_bdf = {"kind": "ff_and_column", "ecid": ecid2, "boot_id": "b1", "details": {"bdf": ""}}
        with mock.patch.object(Q, "get_pending_cold_verify", return_value=g_q_bdf), \
             mock.patch.object(Q, "list_pending_cold_verify_entries", return_value=[{"path": "p", "data": g_q_bdf}]):
            _, hint_known = Q._find_pending_cold_verify_for_card(ecid2, "0000:99:00.0", {}, state_dir=ws_q.root)
            _, hint_unk = Q._find_pending_cold_verify_for_card(None, "0000:99:00.0", {}, state_dir=ws_q.root)
        self.assertIn("0000:99:00.0", str(hint_known))
        self.assertIn("--bdf BDF", str(hint_unk))
        # Exclusion-persistence failure warning includes --state-dir <ws> and mentions host-global file when global fails
        hw2.regs[C.REG_DSOV] = 1
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "save_global_manual_exclusions", side_effect=RuntimeError("host-global manual_exclusions corrupt")):
            v_c03 = BU.verify_cold_boot(bdf, Path(p_o_dis["plan_path"]), ws_old, bank_cls=bcls2)
        self.assertFalse(v_c03["gate_cleared"])
        w_c03 = " ".join(v_c03.get("warnings") or [])
        self.assertIn(f"--state-dir {ws_old.root.resolve()}", w_c03)
        self.assertIn("host-global manual_exclusions", w_c03)
        self.assertNotIn("repair card.json", w_c03)
        # Receipt write OSError after gate clear must not crash verify_cold_boot: receipt write OSError after gate clear must NOT crash verify_cold_boot
        orig_awj = BU.atomic_write_json
        def _fail_cv_receipt(path_a, obj_a, *a, **kw):
            if "cold_verify_" in str(path_a):
                raise OSError("disk full on receipt")
            return orig_awj(path_a, obj_a, *a, **kw)
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "atomic_write_json", side_effect=_fail_cv_receipt):
            v_w04 = BU.verify_cold_boot(bdf, Path(p_o_dis["plan_path"]), ws_old, bank_cls=bcls2)
        self.assertTrue(v_w04["passed"])
        self.assertTrue(any("could not persist cold-verify receipt" in w for w in (v_w04.get("warnings") or [])))
        # Existing Pass-1 receipt validation catches TypeError/ValueError and checks live opt/rows: existing Pass-1 receipt validation catches TypeError/ValueError AND checks live opt/rows!
        ws_w = ST.FleetWorkspace.open(self.root / "ws_w01")
        hw_w = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_w = hw_w.make_bank_cls()
        sn_w = IN.intake_card_driverless(bdf, ws_w, bank_cls=bcls_w)
        ec_w = sn_w["ecid"]
        p1_w = BU.create_combined_plan(sn_w, ws_w, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
        with mock.patch.object(ST, "host_binding", return_value=hb1), \
             mock.patch.object(BU, "host_binding", return_value=hb1), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p1_w["plan_path"]), ws_w, yes_burn=True, bank_cls=bcls_w)
        _cold_sync_hw(hw_w)
        hw_w.regs[C.OPT_REGS["devida"]] = 0x20F1
        hw_w.regs[C.OPT_REGS["devidb"]] = 0x20F1
        hw_w.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
        hw_w.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
        hw_w.regs[C.REG_LNKCAP2] = 0x1E
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            BU.verify_cold_boot(bdf, Path(p1_w["plan_path"]), ws_w, bank_cls=bcls_w)
        # Corrupt receipt field -> TypeError inside validator must NOT crash AND must NOT report already_present!
        p1_rcpt_p = ST.pass1_receipt_path(ec_w)
        rcpt_obj = json.loads(p1_rcpt_p.read_text(encoding="utf-8"))
        rcpt_bad = dict(rcpt_obj, expected_ff_records=[{"row": "not_int", "record": "0x0"}])
        p1_rcpt_p.write_text(json.dumps(rcpt_bad), encoding="utf-8")
        os.chmod(p1_rcpt_p, 0o600)
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3):
            v_w01 = BU.verify_cold_boot(bdf, Path(p1_w["plan_path"]), ws_w, bank_cls=bcls_w)
        self.assertFalse(v_w01.get("pass1_receipt_already_present", False))
        self.assertIs(v_w01.get("pass1_receipt_minted"), False)
        # Receipt with wrong expected_ff_records vs live rows must not count as valid: receipt with wrong expected_ff_records vs live rows must NOT count as valid existing receipt!
        rcpt_w03 = dict(rcpt_obj)
        rcpt_w03["expected_ff_records"] = [{"row": rcpt_obj["expected_ff_records"][0]["row"], "record": "0xDEADBEEF"}]
        p1_rcpt_p.write_text(json.dumps(rcpt_w03), encoding="utf-8")
        os.chmod(p1_rcpt_p, 0o600)
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3):
            v_w03 = BU.verify_cold_boot(bdf, Path(p1_w["plan_path"]), ws_w, bank_cls=bcls_w)
        self.assertFalse(v_w03.get("pass1_receipt_already_present", False))
        self.assertIs(v_w03.get("pass1_receipt_minted"), False)

        # CLI tpc-matrix displays effective host-global exclusions and writes replaced exclusions to both stores
        ws_m = ST.FleetWorkspace.open(self.root / "ws_matrix_cli")
        sn_m = IN.intake_card_driverless(bdf, ws_m, bank_cls=bcls)
        ec_m = sn_m["ecid"]
        ST.save_global_manual_exclusions(ec_m, [], [[1, 0]], state_dir=str(ws_a.root), replace_gpcs=True, replace_tpcs=True)
        # Drive the real unmocked edit_tpc_matrix(--text) with stdin commands (toggle 1:0 off, then save)
        buf_m = io.StringIO()
        with mock.patch("builtins.input", side_effect=["1 0", ""]), \
             mock.patch("sys.stdout", buf_m):
            rc_m = cimp_10g._cmd_tpc_matrix(argparse.Namespace(state_dir=str(ws_m.root), intake=ws_m.load_card(ec_m)["latest_intake"], ecid=None, text=True))
        out_m = buf_m.getvalue()
        self.assertEqual(rc_m, 0)
        # First render shows GPC1 TPC0 marked [M] (loaded from host-global exclusions), second render cleared after toggling 1 0
        self.assertIn("GPC1     M", out_m)
        self.assertIn("GPC1     0  0  0  0  0  0  0  0", out_m)
        self.assertIn("host-global", buf_m.getvalue())
        self.assertEqual(ST.get_global_manual_exclusions(ec_m)["manual_exclude_tpcs"], [])

    @unittest.skipIf(not _HW_GUARD.landlock_active(), "requires Linux Landlock LSM support (unavailable on this kernel/WSL)")
    def test_a100_import_specs_backup_ifr_sysfs_roots_and_landlock_guard(self) -> None:
        """Verify ten_gb import spec/loader/symlink/path pins across all A100 entrypoints, backup .ifr OSError
        and deferred dir creation, VERIFY_LIVE_PY BDF boundary matching, ten_gb sysfs root overrides,
        all _hw_guard audit branches, and Landlock kernel sandboxing of python3 -I children."""
        import argparse
        import ctypes
        import re
        import importlib.machinery
        import importlib.util
        import io
        import shutil
        import types
        import cimp_a100 as ca
        from ten_gb import a100_vbios as AV
        from ten_gb import bar0 as B
        from ten_gb import state as ST
        from ten_gb import inforom as IR
        from ten_gb import rir as RR

        bdf = "0000:ee:1f.7"

        # 1. Foreign meta_path finders, symlink/location/path pins, and custom loader rejection
        foreign_dir = self.root / "foreign_tgb_specs"
        foreign_dir.mkdir()
        sentinel = self.root / "foreign_spec_executed.flag"
        for fname in ("__init__.py", "a100_vbios.py", "state.py", "sim.py"):
            (foreign_dir / fname).write_text(
                f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('RAN')\n",
                encoding="utf-8",
            )

        class _ForeignSpecFinder:
            def __init__(self, mapping):
                self.mapping = mapping
            def find_spec(self, fullname, path=None, target=None):
                if fullname in self.mapping:
                    return importlib.util.spec_from_file_location(fullname, self.mapping[fullname])
                return None

        # Bridge-check refuses foreign meta_path ten_gb.a100_vbios before execution
        saved = {k: sys.modules.pop(k) for k in list(sys.modules) if k == "ten_gb" or k.startswith("ten_gb.")}
        f_vbios = _ForeignSpecFinder({"ten_gb.a100_vbios": str(foreign_dir / "a100_vbios.py")})
        sys.meta_path.insert(0, f_vbios)
        try:
            err_b = io.StringIO()
            with mock.patch("sys.stderr", err_b):
                rc_bc = ca._cmd_bridge_check(argparse.Namespace(bdf=bdf, repair=False, restore_lnkctl2=None, json=False))
            self.assertEqual(rc_bc, 1)
            self.assertIn("REFUSED:", err_b.getvalue())
            self.assertFalse(sentinel.exists())
        finally:
            if f_vbios in sys.meta_path:
                sys.meta_path.remove(f_vbios)
            for k in [k for k in list(sys.modules) if k == "ten_gb" or k.startswith("ten_gb.")]:
                sys.modules.pop(k, None)
            sys.modules.update(saved)

        # InfoROM 10g guard refuses foreign meta_path ten_gb.state before execution
        saved3 = {k: sys.modules.pop(k) for k in list(sys.modules) if k == "ten_gb" or k.startswith("ten_gb.")}
        f_state = _ForeignSpecFinder({"ten_gb.state": str(foreign_dir / "state.py")})
        sys.meta_path.insert(0, f_state)
        try:
            with mock.patch.object(ca, "_read_bar0_inforom_guard", return_value={
                "live_sw": [], "ecid_human": "L1-W1-X1-Y1", "gfw_boot": 0x3FF,
                "opt_ecc_en": 1, "r6_b28": 1, "r7_b28": 1, "r6_b29": 0, "r7_b29": 0,
            }):
                with self.assertRaises(ValueError) as ctx_state:
                    ca._guard_live_20f1_inforom(bdf, enable_ecc=True, device_id=0x20F1, subsys_device=0x145F)
            self.assertIn("ten_gb.state", str(ctx_state.exception))
            self.assertFalse(sentinel.exists())
        finally:
            if f_state in sys.meta_path:
                sys.meta_path.remove(f_state)
            for k in [k for k in list(sys.modules) if k == "ten_gb" or k.startswith("ten_gb.")]:
                sys.modules.pop(k, None)
            sys.modules.update(saved3)

        # Symlink origin, submodule_search_locations pin, package spec, lying loader, and __path__ check
        real_vbios = Path(ca.__file__).resolve().parents[1] / "ten_gb" / "a100_vbios.py"
        real_init = Path(ca.__file__).resolve().parents[1] / "ten_gb" / "__init__.py"
        sym_vbios = self.root / "sym_a100_vbios.py"
        os.symlink(real_vbios, sym_vbios)
        sp_sym = importlib.machinery.ModuleSpec("ten_gb.a100_vbios", importlib.machinery.SourceFileLoader("ten_gb.a100_vbios", str(sym_vbios)), origin=str(sym_vbios))
        self.assertFalse(ca._is_valid_repo_ten_gb_spec("ten_gb.a100_vbios", sp_sym))
        sp_bad_loc = importlib.machinery.ModuleSpec("ten_gb", importlib.machinery.SourceFileLoader("ten_gb", str(real_init)), origin=str(real_init), is_package=True)
        sp_bad_loc.submodule_search_locations = [str(foreign_dir)]
        self.assertFalse(ca._is_valid_repo_ten_gb_spec("ten_gb", sp_bad_loc))
        class _LyingLoader:
            def create_module(self, spec): return None
            def exec_module(self, mod): sentinel.write_text("LYING")
        sp_lying = importlib.machinery.ModuleSpec("ten_gb.a100_vbios", _LyingLoader(), origin=str(real_vbios))
        self.assertFalse(ca._is_valid_repo_ten_gb_spec("ten_gb.a100_vbios", sp_lying))
        # Tampered ten_gb.__path__ rejected by _is_valid_repo_ten_gb_entry
        fake_pkg = types.ModuleType("ten_gb")
        fake_pkg.__file__ = str(real_init)
        fake_pkg.__spec__ = importlib.machinery.ModuleSpec("ten_gb", importlib.machinery.SourceFileLoader("ten_gb", str(real_init)), origin=str(real_init), is_package=True)
        fake_pkg.__path__ = [str(foreign_dir)]
        self.assertFalse(ca._is_valid_repo_ten_gb_entry("ten_gb", fake_pkg))

        # 2. Backup .ifr OSError refusal and deferred backup_dir creation
        empty_bdir = self.root / "bk_refused_dir"
        ns_ref = argparse.Namespace(card="bk_ref", bdf=bdf, flasher="/fake/nvflash", backup_dir=str(empty_bdir), snapshot="")
        with mock.patch.object(ca, "verify_flasher_elf", return_value=(True, "ok")), \
             mock.patch.object(ca, "_cardlock_flock"), \
             mock.patch.object(ca, "_check_live_device", side_effect=ValueError("wrong card")), \
             mock.patch("sys.stderr", io.StringIO()):
            rc_ref = ca._cmd_backup(ns_ref)
        self.assertEqual(rc_ref, 1)
        self.assertFalse(empty_bdir.exists(), "Refused backup must not leave empty backup_dir")

        # Package find_spec rejection, None spec, and __path__ exception fail-closed
        self.assertFalse(ca._is_valid_repo_ten_gb_spec("ten_gb.state", None))
        bad_path_pkg = types.ModuleType("ten_gb")
        bad_path_pkg.__file__ = str(real_init)
        bad_path_pkg.__spec__ = importlib.machinery.ModuleSpec(
            "ten_gb", importlib.machinery.SourceFileLoader("ten_gb", str(real_init)), origin=str(real_init), is_package=True
        )
        bad_path_pkg.__path__ = None  # triggers TypeError on list(...)
        self.assertFalse(ca._is_valid_repo_ten_gb_entry("ten_gb", bad_path_pkg))

        saved_pkg = {k: sys.modules.pop(k) for k in list(sys.modules) if k == "ten_gb" or k.startswith("ten_gb.")}
        f_pkg = _ForeignSpecFinder({"ten_gb": str(foreign_dir / "__init__.py")})
        sys.meta_path.insert(0, f_pkg)
        try:
            err_pkg = io.StringIO()
            with mock.patch("sys.stderr", err_pkg):
                rc_pkg = ca._cmd_bridge_check(argparse.Namespace(bdf=bdf, repair=False, restore_lnkctl2=None, json=False))
            self.assertEqual(rc_pkg, 1)
            self.assertIn("REFUSED:", err_pkg.getvalue())
            self.assertFalse(sentinel.exists())
        finally:
            if f_pkg in sys.meta_path:
                sys.meta_path.remove(f_pkg)
            for k in [k for k in list(sys.modules) if k == "ten_gb" or k.startswith("ten_gb.")]:
                sys.modules.pop(k, None)
            sys.modules.update(saved_pkg)

        # Backup .rom OSError and .ifr OSError both fail closed with rc 1 and no manifest
        rom_bdir = self.root / "bk_rom_oserr"
        err_rom = io.StringIO()
        with mock.patch.object(ca, "verify_flasher_elf", return_value=(True, "ok")), \
             mock.patch.object(ca, "_cardlock_flock"), \
             mock.patch.object(ca, "_check_live_device", return_value={"bdf": bdf, "device": 0x20B5}), \
             mock.patch.object(ca, "_run_nvflash", side_effect=OSError("rom exec failed")), \
             mock.patch("sys.stderr", err_rom):
            rc_rom = ca._cmd_backup(argparse.Namespace(card="bk_rom", bdf=bdf, flasher="/fake/nvflash", backup_dir=str(rom_bdir), snapshot=""))
        self.assertEqual(rc_rom, 1)
        self.assertIn("nvflash --save .rom exec failed", err_rom.getvalue())
        self.assertFalse((rom_bdir / "manifest.json").exists())

        ifr_bdir = self.root / "bk_ifr_oserr"
        def _run_nvf_ifr(flasher, bdf_a, log_p, flag, out_p):
            if str(out_p).endswith(".rom"):
                Path(out_p).write_bytes(b"ROMDATA")
                return 0
            raise OSError("ifr exec failed")
        err_ifr = io.StringIO()
        with mock.patch.object(ca, "verify_flasher_elf", return_value=(True, "ok")), \
             mock.patch.object(ca, "_cardlock_flock"), \
             mock.patch.object(ca, "_check_live_device", return_value={"bdf": bdf, "device": 0x20B5}), \
             mock.patch.object(ca, "_run_nvflash", side_effect=_run_nvf_ifr), \
             mock.patch("sys.stderr", err_ifr):
            rc_ifr = ca._cmd_backup(argparse.Namespace(card="bk_ifr", bdf=bdf, flasher="/fake/nvflash", backup_dir=str(ifr_bdir), snapshot=""))
        self.assertEqual(rc_ifr, 1)
        self.assertIn("nvflash --save .ifr exec failed", err_ifr.getvalue())
        self.assertFalse((ifr_bdir / "manifest.json").exists())

        # 3. Embedded BDF regex boundaries in VERIFY_LIVE_PY
        m_re = re.search(r"_EMBEDDED_BDF_RE\s*=\s*re\.compile\((.*?),\s*re\.IGNORECASE,\s*\)", ca.VERIFY_LIVE_PY, re.S)
        self.assertIsNotNone(m_re)
        emb_re = re.compile(eval("(" + m_re.group(1) + ")"), re.IGNORECASE)
        self.assertTrue(emb_re.search("WARNING: fault on 41:00.0"))
        self.assertTrue(emb_re.search("PCI:0000:41:00.0"))
        self.assertTrue(emb_re.search("00010000:41:00.0"))
        self.assertIsNone(emb_re.search("0000:41:00.0a"))
        self.assertIsNone(emb_re.search("123456789:41:00.0"))

        # 4. ten_gb sysfs root overrides (a100_vbios, inforom, rir)
        fake_sys = self.root / "fake_ten_gb_sysfs"
        br_real = self.root / "fake_pci_tree" / "0000:00:01.1" / bdf
        br_real.mkdir(parents=True)
        (br_real / "vendor").write_text("0x10de\n", encoding="utf-8")
        (br_real / "device").write_text("0x20b5\n", encoding="utf-8")
        (br_real / "subsystem_vendor").write_text("0x10de\n", encoding="utf-8")
        (br_real / "subsystem_device").write_text("0x145f\n", encoding="utf-8")
        fake_sys.mkdir(parents=True)
        os.symlink(br_real, fake_sys / bdf)
        with mock.patch.object(AV, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)):
            self.assertEqual(AV._find_upstream_bridge(bdf), "0000:00:01.1")
        (br_real / "device").write_text("0x1234\n", encoding="utf-8")
        with mock.patch.object(IR, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)), \
             mock.patch.object(IR, "require_driverless"):
            with self.assertRaises(ValueError) as ctx_ir:
                IR.provision_inforom(bdf, self.root / "ir_bk", dry_run=True)
            self.assertIn("10de:1234", str(ctx_ir.exception))
        (br_real / "device").write_text("0x20b5\n", encoding="utf-8")
        with mock.patch.object(RR, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)):
            with self.assertRaises(B.HardwareError) as ctx_rr:
                RR._open_plm_via_gpu_unlock_locked([bdf], ST.FleetWorkspace(self.root / "rr_ws"))
            self.assertIn("0x20B5", str(ctx_rr.exception))

        # 5. _hw_guard path/exec/wrapper/symlink/dir_fd branches and Landlock child sandboxing
        #    and Landlock kernel sandboxing of python3 -I children
        if os.environ.get("PYTEST_CURRENT_TEST"):
            pp_first = os.environ.get("PYTHONPATH", "").split(os.pathsep)[0]
            self.assertTrue(os.path.isfile(os.path.join(pp_first, "sitecustomize.py")))
        sym_pci = self.root / "sym_to_pci"
        os.symlink("/sys/bus/pci/devices/0000:ff:1f.7", sym_pci)
        with _HW_GUARD.expect_guard_block():
            for bad_fn in (
                lambda: open("/dev/profiles/__probe__", "rb"),
                lambda: open("/dev/gpcprobe", "rb"),
                lambda: open("/dev/ttyACM99", "rb"),
                lambda: open("/dev/ttyUSB99", "rb"),
                lambda: open("/var/lib/cmpctl/__probe__", "rb"),
                lambda: open("/var/lib/cmp-pcie-boot/__probe__", "rb"),
                lambda: open(str(sym_pci), "rb"),
                lambda: os.listdir("/sys/bus/pci"),
                lambda: os.scandir("/sys/bus/pci"),
                lambda: os.chdir("/sys/bus/pci"),
                lambda: os.truncate("/dev/nvidia999", 0),
                lambda: os.remove("/var/lib/cimp/__probe__"),
                lambda: os.rmdir("/var/lib/cimp/__probe__"),
                lambda: os.rename(str(self.root / "a"), "/var/lib/cimp/__probe__"),
                lambda: os.link(str(self.root / "a"), "/var/lib/cimp/__probe__"),
                lambda: os.chown("/var/lib/cimp/__probe__", 0, 0),
                lambda: os.utime("/var/lib/cimp/__probe__"),
                lambda: os.system("/usr/bin/setpci --version"),
                lambda: subprocess.run(["sh", "-c", "setpci --version"]),
                lambda: subprocess.run(["bash", "-ec", "/usr/bin/setpci --version"]),
                lambda: subprocess.run(["env", "setpci", "--version"]),
                lambda: subprocess.run(["timeout", "1", "setpci", "--version"]),
                lambda: os.posix_spawn("/usr/bin/setpci", ["setpci", "--version"], os.environ),
            ):
                with self.assertRaises(PermissionError):
                    bad_fn()
            # dir_fd check against synthetic tmp dir with symlink to forbidden path
            dfd = os.open(str(self.root), os.O_RDONLY)
            try:
                with self.assertRaises(PermissionError):
                    os.chmod("sym_to_pci", 0o600, dir_fd=dfd)
            finally:
                os.close(dfd)

        # Landlock kernel backstop inside python3 -I child (where sitecustomize never runs!)
        if sys.platform.startswith("linux"):
            self.assertTrue(_HW_GUARD.landlock_active(), "Landlock must be active on Linux test runs")
            ll_code = (
                "import errno, os, sys\n"
                "for label, path in [('sys_pci', '/sys/bus/pci'), ('var_lib', '/var/lib')]:\n"
                "    try:\n"
                "        fd = os.open(path, os.O_RDONLY)\n"
                "        os.close(fd)\n"
                "        sys.exit('ALLOWED:' + label)\n"
                "    except PermissionError as exc:\n"
                "        if exc.errno != errno.EACCES:\n"
                "            sys.exit(f'WRONG_ERRNO:{label}:{exc.errno}')\n"
                "for cand in ('/usr/lib/x86_64-linux-gnu/libcuda.so.1', '/usr/lib64/libcuda.so.1', '/usr/lib/libcuda.so.1'):\n"
                "    try:\n"
                "        fd = os.open(cand, os.O_RDONLY)\n"
                "        os.close(fd)\n"
                "        sys.exit('ALLOWED:' + cand)\n"
                "    except FileNotFoundError:\n"
                "        pass\n"
                "    except PermissionError as exc:\n"
                "        if exc.errno != errno.EACCES:\n"
                "            sys.exit(f'WRONG_ERRNO:{cand}:{exc.errno}')\n"
            )
            r_ll = subprocess.run([sys.executable, "-I", "-c", ll_code], capture_output=True, text=True, timeout=15)
            self.assertEqual(r_ll.returncode, 0, f"Landlock -I child failed: {r_ll.stdout} {r_ll.stderr}")


    def test_burn_state_parser_known_sha_reverify_chain_cmd_and_fleet_gate(self) -> None:
        """Cover global-state manual_exclusions validation, strict parser rejections, gate-None known-SHA
        re-verify, malformed plan exclusion refusal, last_verified_plan_sha256 persistence, recovery-chain
        error --state-dir command, and qualify_fleet workspace-only pending gate detection."""
        from ten_gb import qualify as Q
        from ten_gb import state as ST

        # 1. verify_global_state_subdirs refuses symlinked manual_exclusions
        g_root = Path(ST._TEST_GLOBAL_STATE_OVERRIDE)
        g_root.mkdir(parents=True, exist_ok=True)
        mex_dir = g_root / "manual_exclusions"
        if mex_dir.exists() or mex_dir.is_symlink():
            if mex_dir.is_dir() and not mex_dir.is_symlink():
                import shutil
                shutil.rmtree(mex_dir)
            else:
                mex_dir.unlink()
        sym_tgt = self.root / "sym_mex_target"
        sym_tgt.mkdir()
        os.symlink(sym_tgt, mex_dir)
        try:
            with self.assertRaises((PermissionError, RuntimeError)):
                ST.verify_global_state_subdirs()
        finally:
            mex_dir.unlink()

        # 2. Strict parser rejects bool GPCs, out-of-range TPCs, and non-list GPC containers
        g_ok, t_ok, bad_g, bad_t = ST.parse_strict_manual_exclusions([True], [[9, 0]])
        self.assertEqual(g_ok, set())
        self.assertEqual(t_ok, set())
        self.assertTrue(bad_g)
        self.assertTrue(bad_t)
        _, _, bad_g2, _ = ST.parse_strict_manual_exclusions("not-a-list", None)
        self.assertTrue(bad_g2)

        # 3. Disable-only burn + verify records last_verified_plan_sha256, then gate-None re-verify
        #    passes via card.json known SHA even when cleared_gate_ledger is empty; malformed plan refuses
        from ten_gb import burn as BU
        from ten_gb import constants as C
        from ten_gb import ff_plan as FP
        from ten_gb import intake as IN

        bdf = "0000:ee:11.0"
        hb1 = dict(ST.host_binding(), boot_id="boot-extra-1")
        hb2 = dict(ST.host_binding(), boot_id="boot-extra-2")
        hb3 = dict(ST.host_binding(), boot_id="boot-extra-3")

        def _sync_cold(hw_obj: FakeHardwareController) -> None:
            hw_obj.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw_obj.regs[C.REG_DSOV] = 1
            hw_obj.regs[C.OPT_REGS["gfw_boot"]] = 0x000003FF
            hw_obj.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
            hw_obj.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
            hw_obj.regs[C.REG_LNKCAP2] = 0x1E
            replayed = FP.replay_ff(hw_obj.rows)
            hw_obj.regs[C.OPT_REGS["gpc_disable"]] = FP.get_field(replayed, "gpc_disable")
            for gi in range(8):
                hw_obj.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = FP.get_field(replayed, f"tpc_gpc{gi}_disable")

        ws = ST.FleetWorkspace.open(self.root / "ws_burn_extra")
        hw = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls = hw.make_bank_cls()
        sn0 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        ecid = sn0["ecid"]
        p_dis = BU.create_combined_plan(
            sn0, ws,
            ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((1, 0),)),
            column_targets=(),
        )
        with mock.patch.object(ST, "host_binding", return_value=hb1), \
             mock.patch.object(BU, "host_binding", return_value=hb1), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_dis["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        _sync_cold(hw)
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            v1 = BU.verify_cold_boot(bdf, Path(p_dis["plan_path"]), ws, bank_cls=bcls)
        self.assertTrue(v1["passed"] and v1["gate_cleared"])
        plan_sha = ST.sha256_file(Path(p_dis["plan_path"]))
        self.assertEqual(ws.load_card(ecid).get("last_verified_plan_sha256"), plan_sha)

        # Empty cleared_gate_ledger: gate-None re-verify MUST still succeed using known SHA in card.json
        ledger_p = ST._cleared_cold_verify_ledger_path(ecid)
        if ledger_p.exists():
            ledger_p.unlink()
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            v_known = BU.verify_cold_boot(bdf, Path(p_dis["plan_path"]), ws, bank_cls=bcls)
        self.assertTrue(v_known["passed"] and v_known.get("exclusions_persisted"))

        # Malformed plan exclusions in plan JSON are refused and never persisted
        bad_plan = json.loads(Path(p_dis["plan_path"]).read_text(encoding="utf-8"))
        bad_plan["ff"]["options"]["exclude_tpcs"] = [["bad", 0]]
        bad_plan_p = self.root / "bad_excl_plan.json"
        bad_plan_p.write_text(json.dumps(bad_plan), encoding="utf-8")
        with mock.patch.object(ST, "host_binding", return_value=hb2), \
             mock.patch.object(BU, "host_binding", return_value=hb2):
            v_bad = BU.verify_cold_boot(bdf, bad_plan_p, ws, bank_cls=bcls)
        self.assertEqual(v_bad.get("gate_clear_reason"), "malformed_plan_exclusions")
        self.assertFalse(v_bad.get("exclusions_persisted"))

        # 4. Recovery-chain persistence failure warning includes --state-dir
        ws_c = ST.FleetWorkspace.open(self.root / "ws chain space")
        hw_c = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        hw_c.regs[C.ECID_REGS["lot0"]] = 0xCAFEBABE
        bcls_c = hw_c.make_bank_cls()
        sn_c = IN.intake_card_driverless(bdf, ws_c, bank_cls=bcls_c)
        ecid_c = sn_c["ecid"]
        p_c = BU.create_combined_plan(
            sn_c, ws_c,
            ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((1, 0),)),
            column_targets=(),
        )
        with mock.patch.object(ST, "host_binding", return_value=hb1), \
             mock.patch.object(BU, "host_binding", return_value=hb1), \
             mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_c["plan_path"]), ws_c, yes_burn=True, bank_cls=bcls_c)
        _sync_cold(hw_c)
        ST.set_global_pre_burn_recovery(
            ecid_c,
            pre_burn_rows_512=[f"0x{r:08X}" for r in hw_c.rows],
            planned_ff_records=[],
            planned_col_ops=[],
            plan_sha256="a" * 64,
        )
        with mock.patch.object(ST, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "host_binding", return_value=hb3), \
             mock.patch.object(BU, "set_global_pre_burn_recovery", side_effect=OSError("disk full on chain save")):
            v_ch = BU.verify_cold_boot(bdf, Path(p_c["plan_path"]), ws_c, bank_cls=bcls_c)
        self.assertEqual(v_ch.get("gate_clear_reason"), "recovery_chain_persistence_failed")
        self.assertTrue(any("--state-dir" in w and "ws chain space" in w for w in v_ch.get("warnings", [])))

        # 5. qualify_fleet passes ws.root to pending-gate check so recovery hint includes --state-dir
        ws_q = ST.FleetWorkspace.open(self.root / "ws_q_fleet")
        ecid_q = "LDEAD0001-W1-X1-Y1"
        rec_q = ws_q.load_card(ecid_q)
        rec_q["last_bdf"] = bdf
        rec_q["pending_cold_verify"] = {
            "kind": "ff_burn",
            "plan_sha256": "b" * 64,
            "bdf": bdf,
        }
        ws_q.save_card(ecid_q, rec_q)
        fake_smi = [{
            "index": 0, "bdf": bdf, "uuid": "GPU-TEST1234-1234-1234-1234-123456789012",
            "name": "NVIDIA A100 40GB PCIe", "pci_device": 0x20F1, "is_ga100": True,
            "memory.total": 40960, "power.draw": 45.0, "temperature.gpu": 35.0,
            "pcie.link.gen.current": 4, "pcie.link.width.current": 16,
            "ecc.mode.current": "Enabled",
            "ecc.errors.corrected.volatile.dram": 0, "ecc.errors.uncorrected.volatile.dram": 0,
            "ecc.errors.corrected.volatile.sram": 0, "ecc.errors.uncorrected.volatile.sram": 0,
        }]
        with mock.patch.object(Q, "query_nvidia_smi_fleet", return_value=fake_smi), \
             mock.patch.object(Q, "run_sm_health_check", return_value={"gpus": [{"bdf": bdf, "passed": True, "sm_count": 108, "full_coverage": True, "binary_pass": True, "fault_count": 0, "failing_smids": []}]}), \
             mock.patch.object(Q, "query_remapped_rows_status", return_value={"available": True, "rows": {bdf: {"correctable": 0, "uncorrectable": 0, "pending": "No", "failure": "No"}}}), \
             mock.patch.object(Q, "read_dmesg_checked", return_value=(True, "", "")), \
             mock.patch.object(Q, "check_pcie_aer", return_value={"available": True, "correctable": 0, "nonfatal": 0, "fatal": 0}), \
             mock.patch.object(Q, "_read_live_ecid_for_remediation", return_value=ecid_q):
            q_rep = Q.qualify_fleet(ws_q, target_bdf=bdf, skip_vram=True)
        self.assertFalse(q_rep["all_passed"])
        self.assertTrue(q_rep["cards"][0].get("pending_cold_verify"))
        q_blob = json.dumps(q_rep["cards"][0])
        self.assertIn("--state-dir", q_blob)
        self.assertIn("ws_q_fleet", q_blob)

    @unittest.skipIf(os.geteuid() != 0, "requires root (uid 0) for root-owned lock/PCI bridge guard checks")
    def test_sysfs_overrides_and_guard_isolation_contracts(self) -> None:
        """Verify remaining ten_gb _PCI_SYSFS_DEVICES_ROOT call sites (bar0, a100_vbios, rir)
        plus _hw_guard /dev/mem, /var/lock, // normalization, norm-only check, assertRaises specificity,
        and isolate_unittest_env lifecycle."""
        from ten_gb import a100_vbios as AV
        from ten_gb import bar0 as B
        from ten_gb import rir as RR

        bdf = "0000:ee:12.0"
        br_bdf = "0000:00:02.1"
        fake_sys = self.root / "fake_sysfs_all"
        pci_root = self.root / "fake_pci_root" / "pci0000:00"
        br_dir = pci_root / br_bdf
        dev_dir = br_dir / bdf
        (dev_dir / "power").mkdir(parents=True)
        (dev_dir / "power" / "control").write_text("auto\n", encoding="utf-8")
        (dev_dir / "vendor").write_text("0x10de\n", encoding="utf-8")
        (dev_dir / "device").write_text("0x2082\n", encoding="utf-8")
        (dev_dir / "class").write_text("0x030200\n", encoding="utf-8")
        (dev_dir / "subsystem_vendor").write_text("0x10de\n", encoding="utf-8")
        (dev_dir / "subsystem_device").write_text("0x145f\n", encoding="utf-8")
        (br_dir / "config").write_bytes(b"\x00" * 256)
        fake_sys.mkdir(parents=True)
        os.symlink(dev_dir, fake_sys / bdf)
        os.symlink(br_dir, fake_sys / br_bdf)

        # bar0.sysfs_pci_device_dir and bar0.discover_pci_ga100 honor _PCI_SYSFS_DEVICES_ROOT
        with mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)):
            self.assertEqual(B.sysfs_pci_device_dir(bdf), fake_sys / bdf)
            found = B.discover_pci_ga100()
            self.assertTrue(any(c["bdf"] == bdf for c in found))

        # a100_vbios.check_root_bus_mmio64_gib honors _PCI_SYSFS_DEVICES_ROOT
        fake_iomem = self.root / "fake_iomem"
        fake_iomem.write_text("10000000000-1fffffffff : PCI Bus 0000:00\n", encoding="utf-8")
        with mock.patch.object(AV, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)):
            rb, gib = AV.check_root_bus_mmio64_gib(bdf, iomem_path=fake_iomem)
            self.assertEqual(rb, "0000:00")
            self.assertIsNotNone(gib)

        # repair_pci_bridge_for_flash writes fake_sys/<bdf>/power/control
        fake_before = {
            "bdf": bdf, "bridge_bdf": br_bdf, "ok": False, "needs_repair": True,
            "repair_writes": [{"offset": 0x10, "width": "w", "value": 0x1234, "desc": "test"}],
            "bridge_lnkctl2_offset": None,
        }
        fake_after = {"bdf": bdf, "bridge_bdf": br_bdf, "ok": True, "needs_repair": False, "repair_writes": []}
        with mock.patch.object(AV, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)), \
             mock.patch.object(AV, "inspect_pci_bridge_readiness", side_effect=[fake_before, fake_after]):
            AV.repair_pci_bridge_for_flash(bdf, execute=True, _locked=True)
        self.assertEqual((dev_dir / "power" / "control").read_text(encoding="utf-8").strip(), "on")

        # flash_a100_vbios wakes fake_sys/<bdf>/power/control
        (dev_dir / "power" / "control").write_text("auto\n", encoding="utf-8")
        rom_p = self.root / "fake_a100.rom"
        rom_p.write_bytes(b"\x55\xaa" + b"\x00" * 510)
        ws_fl = ST.FleetWorkspace(self.root / "ws_flash_wake")
        fake_pf = {
            "ready": True, "issues": [], "live_devid": "0x20F1", "expected_devid": "0x20F1",
            "detected_ga100_count": 1, "nvflashk": "/fake/nvflashk",
            "rom": {"sha256": "0" * 64, "versions": ["92.00.90.00.08"]},
        }
        with mock.patch.object(AV, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)), \
             mock.patch.object(AV, "a100_preflight", return_value=fake_pf), \
             mock.patch.object(AV, "resolve_adapter_index_for_bdf", return_value=(0, 0x20F1, {})), \
             mock.patch.object(AV, "FuseBank", side_effect=RuntimeError("stop_after_wake")):
            with self.assertRaises(RuntimeError):
                AV._flash_a100_vbios_locked(bdf, "a100-40g", rom_p, ws_fl, yes_flash=True, interactive_tty=True)
        self.assertEqual((dev_dir / "power" / "control").read_text(encoding="utf-8").strip(), "on")

        # rir.execute_rir_open reads PCI device ID from _PCI_SYSFS_DEVICES_ROOT
        (dev_dir / "device").write_text("0x20b5\n", encoding="utf-8")
        class _DummyRirBank:
            def __init__(self, *a, **k): pass
            def close(self): pass
            def rd(self, off): return 0
        ws_r = ST.FleetWorkspace(self.root / "ws_rir_w08")
        with mock.patch.object(RR, "_PCI_SYSFS_DEVICES_ROOT", str(fake_sys)), \
             mock.patch.object(RR, "read_ecid", return_value=("L1-W1-X1-Y1", "0" * 24, {})), \
             mock.patch.object(RR, "hardware_lock"):
            with self.assertRaises(B.HardwareError) as ctx_w08:
                RR.execute_rir_open(bdf, ws_r, yes_burn=False, bank_cls=_DummyRirBank)
        self.assertIn("0x20B5", str(ctx_w08.exception))

        # Guard coverage via direct audit-hook calls (zero host syscalls, never masked by Landlock)
        with _HW_GUARD.expect_guard_block():
            for path_arg in ("/dev/mem", "/var/lock/vfi-burn.lock", "//sys/bus/pci/devices"):
                with self.assertRaises(PermissionError) as ctx_g:
                    _HW_GUARD._hw_audit_hook("open", (path_arg,))
                self.assertIn("TEST GUARD", str(ctx_g.exception))
            with mock.patch.object(_HW_GUARD, "_safe_realpath", return_value=str(self.root / "benign")):
                for path_arg in ("/dev/nvidia0", "/var/lock/vfi-burn.lock", "//sys/bus/pci/devices"):
                    with self.assertRaises(PermissionError) as ctx_n:
                        _HW_GUARD._hw_audit_hook("open", (path_arg,))
                    self.assertIn("TEST GUARD", str(ctx_n.exception))

        # assertRaises exemption specificity (exact PermissionError only, single-entry pop)
        _HW_GUARD.clear_violations()
        try:
            _HW_GUARD._hw_audit_hook("open", ("/dev/mem",))
        except PermissionError:
            pass
        with self.assertRaises(PermissionError):
            _HW_GUARD._hw_audit_hook("open", ("/dev/mem",))
        rem1 = _HW_GUARD.drain_violations()
        self.assertEqual(len(rem1), 1)
        with self.assertRaises(Exception):
            _HW_GUARD._hw_audit_hook("open", ("/dev/mem",))
        rem2 = _HW_GUARD.drain_violations()
        self.assertEqual(len(rem2), 1)

        # isolate_unittest_env activates guard, prepends sitecustomize dir to PYTHONPATH, and fails teardown on violation
        class _MiniCase(unittest.TestCase):
            def runTest(self): pass
        mc = _MiniCase()
        prev_act = _HW_GUARD.set_active(False)
        prev_pp = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = "/tmp/unrelated_only"
        try:
            _HW_GUARD.isolate_unittest_env(mc, self.root / "mini_iso")
            self.assertTrue(_HW_GUARD.is_active())
            self.assertTrue(os.path.isfile(os.path.join(os.environ["PYTHONPATH"].split(os.pathsep)[0], "sitecustomize.py")))
            try:
                _HW_GUARD._hw_audit_hook("open", ("/dev/mem",))
            except PermissionError:
                pass
            with self.assertRaises(AssertionError):
                while mc._cleanups:
                    fn_c, args_c, kw_c = mc._cleanups.pop()
                    fn_c(*args_c, **kw_c)
        finally:
            if prev_pp is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = prev_pp
            _HW_GUARD.set_active(prev_act)
            _HW_GUARD.clear_violations()

    def test_exclusions_ignore_binding_legacy_gates_remediation_and_tpc_matrix_guards(self) -> None:
        """Verify scoped ignore-plan pruning, gate-None re-verify preservation, stale workspace
        copy non-resurrection, strict legacy workspace gate authentication, SHA-bound ignore plans,
        burn-time exclusion coverage edge cases, remediation host-global merging, and defect locks."""
        import argparse
        import io
        import cimp_10g
        from ten_gb import bar0 as B
        from ten_gb import burn as BU
        from ten_gb import constants as C
        from ten_gb import ff_plan as FP
        from ten_gb import intake as IN
        from ten_gb import qualify as Q
        from ten_gb import state as ST

        bdf = "0000:ee:12.0"
        hb1 = dict(ST.host_binding(), boot_id="boot-sc-1")
        hb2 = dict(ST.host_binding(), boot_id="boot-sc-2")
        hb3 = dict(ST.host_binding(), boot_id="boot-sc-3")
        hb4 = dict(ST.host_binding(), boot_id="boot-sc-4")
        hb5 = dict(ST.host_binding(), boot_id="boot-sc-5")

        def _cold_sync(hw_obj: FakeHardwareController) -> None:
            hw_obj.regs[C.REG_EN_SW_OVERRIDE] = 0
            hw_obj.regs[C.REG_DSOV] = 1
            replayed = FP.replay_ff(hw_obj.rows)
            hw_obj.regs[C.OPT_REGS["gpc_disable"]] = FP.get_field(replayed, "gpc_disable")
            for gi in range(8):
                hw_obj.regs[C.OPT_REGS[f"tpc_gpc{gi}_disable"]] = FP.get_field(replayed, f"tpc_gpc{gi}_disable")

        def _make_p2_card(ws_obj: ST.FleetWorkspace) -> tuple[FakeHardwareController, object, str]:
            hw_o = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
            bcls_o = hw_o.make_bank_cls()
            sn = IN.intake_card_driverless(bdf, ws_obj, bank_cls=bcls_o)
            ec = sn["ecid"]
            p1 = BU.create_combined_plan(sn, ws_obj, ff_opts=FP.FFPlanOptions(rebrand="a100-40g"))
            with mock.patch.object(ST, "host_binding", return_value=hb1),                  mock.patch.object(BU, "host_binding", return_value=hb1),                  mock.patch.object(BU.time, "sleep", lambda _s: None):
                BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws_obj, yes_burn=True, bank_cls=bcls_o)
            _cold_sync(hw_o)
            hw_o.regs[C.OPT_REGS["devida"]] = 0x20F1
            hw_o.regs[C.OPT_REGS["devidb"]] = 0x20F1
            hw_o.regs[C.OPT_REGS["disable_gen3_speed"]] = 0
            hw_o.regs[C.OPT_REGS["pcie_boot_gen3_dis"]] = 0
            hw_o.regs[C.REG_LNKCAP2] = 0x1E
            hw_o.regs[C.OPT_REGS["gfw_boot"]] = 0x000003FF
            with mock.patch.object(ST, "host_binding", return_value=hb2),                  mock.patch.object(BU, "host_binding", return_value=hb2):
                v1 = BU.verify_cold_boot(bdf, Path(p1["plan_path"]), ws_obj, bank_cls=bcls_o)
            self.assertTrue(v1["passed"] and v1["gate_cleared"])
            hw_o.regs[C.REG_DSOV] = 0
            return hw_o, bcls_o, ec

        # 1. Scoped ignore-plan pruning: ONLY exclusions disabled before burn and re-enabled by it are pruned;
        #    exclusions that stayed disabled OR were already enabled are preserved, and gate-None re-verify prunes nothing!
        ws = ST.FleetWorkspace.open(self.root / "ws_sc_prune")
        hw, bcls, ecid = _make_p2_card(ws)
        sn0 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        p_d1 = BU.create_combined_plan(sn0, ws, ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((1, 0),)), column_targets=())
        with mock.patch.object(ST, "host_binding", return_value=hb2),              mock.patch.object(BU, "host_binding", return_value=hb2),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_d1["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        _cold_sync(hw)
        with mock.patch.object(ST, "host_binding", return_value=hb3),              mock.patch.object(BU, "host_binding", return_value=hb3):
            vd1 = BU.verify_cold_boot(bdf, Path(p_d1["plan_path"]), ws, bank_cls=bcls)
        self.assertTrue(vd1["passed"] and vd1["gate_cleared"])

        # Add (3, 0) as a newly saved exclusion (currently enabled in silicon!) while (1, 0) is disabled in silicon
        ws.set_manual_exclusions(ecid, exclude_tpcs=[[1, 0], [3, 0]], replace_global=False)
        # Also verify _active_exclusions_in_opt respects per-GPC TPC disable bits directly
        act_g_chk, act_t_chk = BU._active_exclusions_in_opt(
            {"gpc_disable": 0x00, "tpc_gpc1_disable": 0x01, "tpc_gpc3_disable": 0x00},
            set(),
            {(1, 0), (3, 0)},
        )
        self.assertEqual((act_g_chk, act_t_chk), (set(), {(3, 0)}))

        hw.regs[C.REG_DSOV] = 0
        sn1 = IN.intake_card_driverless(bdf, ws, bank_cls=bcls)
        # Create an ignore plan that re-enables (1, 0) while leaving (3, 0) still enabled before burn
        p_ign = BU.create_combined_plan(
            sn1, ws,
            ff_opts=FP.FFPlanOptions(include_shaders=True),
            column_targets=(),
            merge_saved_exclusions=False,
        )
        # Adding a NEW exclusion (2, 0) after creating the ignore plan MUST refuse burn with 0 OTP writes!
        ST.save_global_manual_exclusions(ecid, [], [[2, 0]], state_dir=str(ws.root), replace_tpcs=False)
        w0_stale = len(hw.cmd_writes)
        with mock.patch.object(ST, "host_binding", return_value=hb3),              mock.patch.object(BU, "host_binding", return_value=hb3):
            with self.assertRaises(B.HardwareError) as ctx_ign_stale:
                BU.execute_combined_burn(bdf, Path(p_ign["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(len(hw.cmd_writes), w0_stale)
        self.assertIn("exclusions were added after", str(ctx_ign_stale.exception))
        # Remove (2, 0) back so saved exclusions match ignore plan snapshot (1:0, 3:0)
        ST.save_global_manual_exclusions(ecid, [], [], remove_tpcs=[[2, 0]], state_dir=str(ws.root))

        # Hand-editing ignore_saved_exclusions=True onto an unregistered plan MUST refuse with 0 OTP writes!
        p_norm = BU.create_combined_plan(sn1, ws, ff_opts=FP.FFPlanOptions(include_shaders=True), column_targets=())
        tampered_ign_p = self.root / "tampered_ign_plan.json"
        tampered_obj = json.loads(Path(p_norm["plan_path"]).read_text(encoding="utf-8"))
        tampered_obj["ff"]["options"]["ignore_saved_exclusions"] = True
        tampered_ign_p.write_text(json.dumps(tampered_obj), encoding="utf-8")
        with mock.patch.object(ST, "host_binding", return_value=hb3),              mock.patch.object(BU, "host_binding", return_value=hb3):
            with self.assertRaises(B.HardwareError) as ctx_flagedit:
                BU.execute_combined_burn(bdf, tampered_ign_p, ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(len(hw.cmd_writes), w0_stale)
        self.assertIn("not an authorized", str(ctx_flagedit.exception).lower())

        # Non-boolean ignore_saved_exclusions ("yes") and missing flag key both refuse when exclusions are omitted
        p_noflag = self.root / "plan_noflag.json"
        obj_nf = json.loads(Path(p_ign["plan_path"]).read_text(encoding="utf-8"))
        obj_nf["ff"]["options"]["ignore_saved_exclusions"] = "yes"
        p_noflag.write_text(json.dumps(obj_nf), encoding="utf-8")
        with mock.patch.object(ST, "host_binding", return_value=hb3),              mock.patch.object(BU, "host_binding", return_value=hb3):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, p_noflag, ws, yes_burn=True, bank_cls=bcls)
        obj_nf["ff"]["options"].pop("ignore_saved_exclusions", None)
        p_noflag.write_text(json.dumps(obj_nf), encoding="utf-8")
        with mock.patch.object(ST, "host_binding", return_value=hb3),              mock.patch.object(BU, "host_binding", return_value=hb3):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, p_noflag, ws, yes_burn=True, bank_cls=bcls)
        self.assertEqual(len(hw.cmd_writes), w0_stale)

        # Now execute the authorized ignore plan and cold-verify: ONLY (1, 0) pruned, (3, 0) preserved!
        with mock.patch.object(ST, "host_binding", return_value=hb3),              mock.patch.object(BU, "host_binding", return_value=hb3),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_ign["plan_path"]), ws, yes_burn=True, bank_cls=bcls)
        _cold_sync(hw)
        buf_v = io.StringIO()
        with mock.patch.object(ST, "host_binding", return_value=hb4),              mock.patch.object(BU, "host_binding", return_value=hb4),              mock.patch.object(cimp_10g, "verify_cold_boot", wraps=BU.verify_cold_boot),              mock.patch("sys.stdout", buf_v):
            v_ign = BU.verify_cold_boot(bdf, Path(p_ign["plan_path"]), ws, bank_cls=bcls)
        self.assertTrue(v_ign["passed"] and v_ign["gate_cleared"])
        self.assertEqual(v_ign.get("exclusions_pruned_active", {}).get("tpcs"), [[1, 0]])
        g_after_ign = ST.get_global_manual_exclusions(ecid)
        self.assertEqual(g_after_ign["manual_exclude_tpcs"], [[3, 0]])
        self.assertIn([1, 0], g_after_ign["explicitly_cleared_tpcs"])

        # Gate-None re-verify of the SAME ignore plan MUST NOT prune (3, 0) or any newly added exclusion!
        ws.set_manual_exclusions(ecid, exclude_tpcs=[[3, 0], [4, 0]], replace_global=False)
        with mock.patch.object(ST, "host_binding", return_value=hb5),              mock.patch.object(BU, "host_binding", return_value=hb5):
            v_re = BU.verify_cold_boot(bdf, Path(p_ign["plan_path"]), ws, bank_cls=bcls)
        self.assertTrue(v_re["passed"])
        self.assertFalse(v_re.get("exclusions_pruned_active"))
        self.assertEqual(ST.get_global_manual_exclusions(ecid)["manual_exclude_tpcs"], [[3, 0], [4, 0]])

        # Also check CLI _cmd_verify_cold prints the pruned exclusions line when non-empty
        buf_cli = io.StringIO()
        with mock.patch.object(cimp_10g, "verify_cold_boot", return_value=v_ign), mock.patch("sys.stdout", buf_cli):
            rc_cli = cimp_10g._cmd_verify_cold(argparse.Namespace(bdf=bdf, plan=p_ign["plan_path"], state_dir=str(ws.root), json=False, allow_same_boot=False))
        self.assertEqual(rc_cli, 0)
        self.assertIn("Pruned re-enabled saved exclusions:", buf_cli.getvalue())

        # 2. Stale workspace copy must NEVER resurrect a tombstoned exclusion during disable-only verify OR prune-merge
        ws_c = ST.FleetWorkspace.open(self.root / "ws_sc_stale_c")
        rc_stale = ws_c.load_card(ecid)
        rc_stale.update({"ecid": ecid, "manual_exclude_tpcs": [[1, 0]]})
        ws_c.save_card(ecid, rc_stale)
        hw.regs[C.REG_DSOV] = 0
        sn_c = IN.intake_card_driverless(bdf, ws_c, bank_cls=bcls)
        p_c2 = BU.create_combined_plan(sn_c, ws_c, ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((2, 0),)), column_targets=())
        with mock.patch.object(ST, "host_binding", return_value=hb4),              mock.patch.object(BU, "host_binding", return_value=hb4),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_c2["plan_path"]), ws_c, yes_burn=True, bank_cls=bcls)
        _cold_sync(hw)
        with mock.patch.object(ST, "host_binding", return_value=hb5),              mock.patch.object(BU, "host_binding", return_value=hb5):
            vc2 = BU.verify_cold_boot(bdf, Path(p_c2["plan_path"]), ws_c, bank_cls=bcls)
        self.assertTrue(vc2["passed"] and vc2["gate_cleared"])
        g_c2 = ST.get_global_manual_exclusions(ecid)
        self.assertNotIn([1, 0], g_c2["manual_exclude_tpcs"])
        self.assertIn([1, 0], g_c2["explicitly_cleared_tpcs"])
        self.assertNotIn([1, 0], ws_c.load_card(ecid).get("manual_exclude_tpcs", []))

        # 3. Re-adding a previously tombstoned TPC via merge clears its tombstone; malformed TPC/tombstone/non-dict JSON refused
        ST.save_global_manual_exclusions(ecid, [], [[1, 0]], state_dir=str(ws.root), replace_tpcs=False)
        g_readd = ST.get_global_manual_exclusions(ecid)
        self.assertIn([1, 0], g_readd["manual_exclude_tpcs"])
        self.assertNotIn([1, 0], g_readd["explicitly_cleared_tpcs"])
        with self.assertRaises(ValueError):
            ws.set_manual_exclusions(ecid, exclude_tpcs=["bad"])
        gp_ec = ST.global_manual_exclusions_path(ecid)
        orig_gp_txt = gp_ec.read_text(encoding="utf-8")
        try:
            gp_ec.write_text(json.dumps({"ecid": ecid, "manual_exclude_tpcs": [], "explicitly_cleared_tpcs": ["bad"]}), encoding="utf-8")
            os.chmod(gp_ec, 0o600)
            with self.assertRaises(RuntimeError):
                ST.get_global_manual_exclusions(ecid)
            with mock.patch.object(ST, "_read_secure_json", return_value=(True, [1, 2])):
                with self.assertRaises(RuntimeError):
                    ST.get_global_manual_exclusions(ecid)
        finally:
            gp_ec.write_text(orig_gp_txt, encoding="utf-8")
            os.chmod(gp_ec, 0o600)

        # 4. Burn-time coverage edge cases: workspace-only pending gate blocks plan, GPC exclusion blocks burn,
        #    host-global-only exclusion (absent from ws card.json) blocks burn, corrupt global store fails burn,
        #    and --pass 1 --no-shaders succeeds without false exclusion refusal!
        ws_cov = ST.FleetWorkspace.open(self.root / "ws_sc_cov")
        hw_cov, bcls_cov, ec_cov = _make_p2_card(ws_cov)
        sn_cov = IN.intake_card_driverless(bdf, ws_cov, bank_cls=bcls_cov)
        # Workspace-only gate (global absent) blocks create_combined_plan
        r_wsg = ws_cov.load_card(ec_cov)
        r_wsg["pending_cold_verify"] = {"kind": "ff_and_column", "boot_id": "boot-ws-only", "details": {"plan_sha256": "a" * 64, "disable_only": False}}
        ws_cov.save_card(ec_cov, r_wsg)
        ST.clear_pending_cold_verify(ec_cov)
        with self.assertRaises(B.HardwareError):
            BU.create_combined_plan(sn_cov, ws_cov, ff_opts=FP.FFPlanOptions(include_shaders=True), column_targets=())
        r_wsg["pending_cold_verify"] = None
        ws_cov.save_card(ec_cov, r_wsg)

        # Start with clean global exclusions so p_cov has no exclusions, then add GPC/TPC exclusions ONLY in host-global
        ST.global_manual_exclusions_path(ec_cov).unlink(missing_ok=True)
        p_cov = BU.create_combined_plan(sn_cov, ws_cov, ff_opts=FP.FFPlanOptions(include_shaders=True), column_targets=())
        self.assertEqual(p_cov["ff"]["options"]["exclude_gpcs"], [])
        self.assertEqual(p_cov["ff"]["options"]["exclude_tpcs"], [])
        ST.save_global_manual_exclusions(ec_cov, [2], [], state_dir=str(ws_cov.root), replace_gpcs=True, replace_tpcs=True)
        w0_cov = len(hw_cov.cmd_writes)
        with mock.patch.object(ST, "host_binding", return_value=hb2),              mock.patch.object(BU, "host_binding", return_value=hb2):
            with self.assertRaises(B.HardwareError) as ctx_gpc_cov:
                BU.execute_combined_burn(bdf, Path(p_cov["plan_path"]), ws_cov, yes_burn=True, bank_cls=bcls_cov)
        self.assertEqual(len(hw_cov.cmd_writes), w0_cov)
        self.assertIn("GPC", str(ctx_gpc_cov.exception))
        # TPC exclusion saved ONLY in host-global (absent in ws card.json) also refuses burn
        ST.save_global_manual_exclusions(ec_cov, [], [[1, 0]], state_dir=str(ws_cov.root), replace_gpcs=True, replace_tpcs=True)
        with mock.patch.object(ST, "host_binding", return_value=hb2),              mock.patch.object(BU, "host_binding", return_value=hb2):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, Path(p_cov["plan_path"]), ws_cov, yes_burn=True, bank_cls=bcls_cov)
        # Corrupt host-global store fails burn closed (0 OTP writes)
        gp_cov = ST.global_manual_exclusions_path(ec_cov)
        gp_cov.write_text("{corrupt", encoding="utf-8")
        os.chmod(gp_cov, 0o600)
        with mock.patch.object(ST, "host_binding", return_value=hb2),              mock.patch.object(BU, "host_binding", return_value=hb2):
            with self.assertRaises(B.HardwareError):
                BU.execute_combined_burn(bdf, Path(p_cov["plan_path"]), ws_cov, yes_burn=True, bank_cls=bcls_cov)
        self.assertEqual(len(hw_cov.cmd_writes), w0_cov)
        gp_cov.unlink(missing_ok=True)

        # --pass 1 --no-shaders on stock card with saved exclusions must NOT be falsely refused
        ws_ns = ST.FleetWorkspace.open(self.root / "ws_sc_noshaders")
        hw_ns = FakeHardwareController(devida=0x2082, devidb=0x20C2, dsov=0, fbp_def=0x600)
        bcls_ns = hw_ns.make_bank_cls()
        sn_ns = IN.intake_card_driverless(bdf, ws_ns, bank_cls=bcls_ns)
        ec_ns = sn_ns["ecid"]
        ws_ns.set_manual_exclusions(ec_ns, exclude_tpcs=[[1, 0]])
        p_ns = BU.create_combined_plan(sn_ns, ws_ns, ff_opts=FP.FFPlanOptions(include_shaders=False, rebrand="a100-40g"), column_targets=())
        with mock.patch.object(ST, "host_binding", return_value=hb1),              mock.patch.object(BU, "host_binding", return_value=hb1),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            res_ns = BU.execute_combined_burn(bdf, Path(p_ns["plan_path"]), ws_ns, yes_burn=True, bank_cls=bcls_ns)
        self.assertEqual(res_ns.get("status"), "burn_complete_needs_cold_boot", res_ns)
        ST.clear_pending_cold_verify(ec_ns)
        ST.global_manual_exclusions_path(ec_ns).unlink(missing_ok=True)

        # 5. Ledger-only gate-None re-verify (card.json missing last_verified_plan_sha256) + RIR entry excluded from ledger check
        ws_led = ST.FleetWorkspace.open(self.root / "ws_sc_ledger")
        hw_l, bcls_l, ec_l = _make_p2_card(ws_led)
        sn_l = IN.intake_card_driverless(bdf, ws_led, bank_cls=bcls_l)
        p_l = BU.create_combined_plan(sn_l, ws_led, ff_opts=FP.FFPlanOptions(disable_only=True, exclude_tpcs=((1, 0),)), column_targets=())
        with mock.patch.object(ST, "host_binding", return_value=hb2),              mock.patch.object(BU, "host_binding", return_value=hb2),              mock.patch.object(BU.time, "sleep", lambda _s: None):
            BU.execute_combined_burn(bdf, Path(p_l["plan_path"]), ws_led, yes_burn=True, bank_cls=bcls_l)
        _cold_sync(hw_l)
        with mock.patch.object(ST, "host_binding", return_value=hb3),              mock.patch.object(BU, "host_binding", return_value=hb3):
            vl1 = BU.verify_cold_boot(bdf, Path(p_l["plan_path"]), ws_led, bank_cls=bcls_l)
        self.assertTrue(vl1["passed"] and vl1["gate_cleared"])
        # Clear last_verified_plan_sha256 in card.json so ONLY cleared ledger holds this plan SHA
        rl = ws_led.load_card(ec_l)
        rl.pop("last_verified_plan_sha256", None)
        ws_led.save_card(ec_l, rl)
        with mock.patch.object(ST, "host_binding", return_value=hb4),              mock.patch.object(BU, "host_binding", return_value=hb4):
            vl2 = BU.verify_cold_boot(bdf, Path(p_l["plan_path"]), ws_led, bank_cls=bcls_l)
        self.assertTrue(vl2["passed"])
        # RIR entries in cleared ledger must NOT count for is_plan_sha_in_cleared_ledger
        ST.record_cleared_cold_verify(ec_l, {"kind": "rir", "boot_id": "boot-rir-1", "details": {"plan_sha256": "e" * 64}})
        self.assertFalse(ST.is_plan_sha_in_cleared_ledger(ec_l, "e" * 64))

        # 6. Legacy ledgered workspace gate: malformed exclusions, deleted/symlinked/no-sha plan files refuse;
        #    relative plan path resolves cleanly and infers disable_only=True from the authentic plan file!
        ws_leg = ST.FleetWorkspace.open(self.root / "ws_sc_legacy")
        ec_leg = "LEGACY-GATE-CARD-1"
        p_leg_rel = Path("plans") / "leg_dis.json"
        p_leg_abs = ws_leg.root / p_leg_rel
        p_leg_abs.parent.mkdir(parents=True, exist_ok=True)
        p_leg_abs.write_text(json.dumps({"ff": {"options": {"disable_only": True, "exclude_gpcs": [], "exclude_tpcs": [[1, 0]]}}}), encoding="utf-8")
        p_leg_sha = ST.sha256_file(p_leg_abs)
        g_mal = {"kind": "ff_and_column", "boot_id": "boot-lg-mal", "details": {"plan_sha256": p_leg_sha, "disable_only": True, "exclude_tpcs": ["bad"]}}
        ST.record_cleared_cold_verify(ec_leg, g_mal)
        with self.assertRaises(B.HardwareError):
            BU._prune_and_merge_ledgered_ws_gate(ec_leg, {"ecid": ec_leg, "pending_cold_verify": dict(g_mal)}, ws_leg, None, action_label="plan")
        # Symlinked plan file refused
        sym_leg = ws_leg.root / "plans" / "sym_leg.json"
        sym_leg.symlink_to(p_leg_abs)
        g_sym = {"kind": "ff_and_column", "boot_id": "boot-lg-sym", "details": {"plan_sha256": p_leg_sha, "plan_path": str(sym_leg)}}
        ST.record_cleared_cold_verify(ec_leg, g_sym)
        with self.assertRaises(B.HardwareError):
            BU._prune_and_merge_ledgered_ws_gate(ec_leg, {"ecid": ec_leg, "pending_cold_verify": dict(g_sym)}, ws_leg, None, action_label="plan")
        # Missing plan file and missing plan_sha256 both refuse
        g_miss = {"kind": "ff_and_column", "boot_id": "boot-lg-miss", "details": {"plan_sha256": p_leg_sha, "plan_path": str(ws_leg.root / "plans" / "gone.json")}}
        ST.record_cleared_cold_verify(ec_leg, g_miss)
        with self.assertRaises(B.HardwareError):
            BU._prune_and_merge_ledgered_ws_gate(ec_leg, {"ecid": ec_leg, "pending_cold_verify": dict(g_miss)}, ws_leg, None, action_label="plan")
        g_nosha = {"kind": "ff_and_column", "boot_id": "boot-lg-nosha", "details": {"plan_path": str(p_leg_abs)}}
        ST.record_cleared_cold_verify(ec_leg, g_nosha)
        with self.assertRaises(B.HardwareError):
            BU._prune_and_merge_ledgered_ws_gate(ec_leg, {"ecid": ec_leg, "pending_cold_verify": dict(g_nosha)}, ws_leg, None, action_label="plan")
        # Relative plan path authenticates, infers disable_only=True from plan file, and merges [[1, 0]]!
        g_rel = {"kind": "ff_and_column", "boot_id": "boot-lg-rel", "details": {"plan_sha256": p_leg_sha, "plan_path": str(p_leg_rel)}}
        ST.record_cleared_cold_verify(ec_leg, g_rel)
        ws_leg.save_card(ec_leg, {"ecid": ec_leg, "pending_cold_verify": dict(g_rel)})
        BU._prune_and_merge_ledgered_ws_gate(ec_leg, ws_leg.load_card(ec_leg), ws_leg, None, action_label="plan")
        self.assertEqual(ST.get_global_manual_exclusions(ec_leg)["manual_exclude_tpcs"], [[1, 0]])
        self.assertIsNone(ws_leg.load_card(ec_leg).get("pending_cold_verify"))

        # 7. Remediation merges host-global exclusions into the remediation plan and workspace record
        ws_rem = ST.FleetWorkspace.open(self.root / "ws_sc_rem")
        hw_rem, bcls_rem, ec_rem = _make_p2_card(ws_rem)
        IN.intake_card_driverless(bdf, ws_rem, bank_cls=bcls_rem)
        # Host-global has [2, 0], while workspace card record has empty manual_exclude_tpcs
        rec_rem = ws_rem.load_card(ec_rem)
        rec_rem["manual_exclude_tpcs"] = []
        ws_rem.save_card(ec_rem, rec_rem)
        ST.save_global_manual_exclusions(ec_rem, [], [[2, 0]], state_dir=str(ws_rem.root), replace_tpcs=True)
        rcpt_rem = ws_rem.root / "swiff_rem_rcpt.json"
        rcpt_rem.write_text(json.dumps({"ecid": ec_rem, "verified_exclude_tpcs": [[1, 0]]}), encoding="utf-8")
        with mock.patch.object(Q, "validate_swiff_remediation_receipt", return_value=[(1, 0)]):
            rem_res = Q.generate_remediation_plan_for_failing_tpcs(
                ec_rem, [{"gpc": 1, "tpc": 0}], ws_rem, swiff_verified_receipt=rcpt_rem, bdf=bdf,
            )
        self.assertIsNotNone(rem_res)
        rem_plan_obj = json.loads(Path(rem_res["plan_path"]).read_text(encoding="utf-8"))
        self.assertEqual(rem_plan_obj["ff"]["options"]["exclude_tpcs"], [[1, 0], [2, 0]])
        self.assertEqual(ws_rem.load_card(ec_rem)["manual_exclude_tpcs"], [[1, 0], [2, 0]])
        self.assertEqual(ST.get_global_manual_exclusions(ec_rem)["manual_exclude_tpcs"], [[1, 0], [2, 0]])

        # 8. CLI tpc-matrix reads opt_regs defect fallback (locking defective GPC0:TPC0 as D)
        ws_def = ST.FleetWorkspace.open(self.root / "ws_sc_def")
        in_def = ws_def.root / "intake_opt_only.json"
        in_def.write_text(json.dumps({
            "ecid": "DEF-OPT-ONLY-1",
            "opt_regs": {"gpc_defective": "0x00000000", "tpc_gpc0_defective": "0x00000001"},
        }), encoding="utf-8")
        buf_def = io.StringIO()
        with mock.patch("builtins.input", side_effect=["0 0", ""]),              mock.patch("sys.stdout", buf_def):
            rc_def = cimp_10g._cmd_tpc_matrix(argparse.Namespace(state_dir=str(ws_def.root), intake=str(in_def), ecid=None, text=True))
        self.assertEqual(rc_def, 0)
        self.assertIn("hardware-defective (locked)", buf_def.getvalue())

    @unittest.skipIf(not _HW_GUARD.landlock_active(), "requires Linux Landlock LSM support (unavailable on this kernel/WSL)")
    def test_landlock_seccomp_audit_hook_wrappers_and_a100_spec_loader_hardening(self) -> None:
        """Verify Landlock + seccomp kernel enforcement in python3 -I children, fail-closed ABI refusal,
        isolate_unittest_env Landlock activation, all audit-hook wrapper/event branches without Landlock masking,
        A100 SourceFileLoader exact type/path/TOCTOU checks, and _cmd_backup 0700 dir permissions."""
        import ctypes
        import errno
        import importlib.machinery as IM
        import importlib.util as IU
        import stat
        import cimp_a100 as ca

        # 1. Active process MUST have both Landlock and seccomp enabled
        self.assertTrue(_HW_GUARD.landlock_active())
        self.assertTrue(_HW_GUARD.seccomp_active())

        # 2. Pure kernel Landlock + seccomp verification in python3 -I child (zero audit hook!)
        probe_py = r"""
import ctypes, errno, os, stat, subprocess

# /sys/bus/pci and /dev directory listing blocked with exact EACCES
for p_ro in ("/sys/bus/pci",):
    try:
        os.open(p_ro, os.O_RDONLY)
        raise AssertionError(f"ALLOWED read: {p_ro}")
    except PermissionError as exc:
        assert exc.errno == errno.EACCES, (p_ro, exc.errno)

try:
    os.listdir("/dev")
    raise AssertionError("ALLOWED listdir(/dev)")
except PermissionError as exc:
    assert exc.errno == errno.EACCES, exc.errno

# /proc writes blocked with exact EACCES (use /proc/self/comm so both root and non-root test Landlock, not DAC)
try:
    fd_p = os.open("/proc/self/comm", os.O_WRONLY)
    os.close(fd_p)
    raise AssertionError("ALLOWED write open to /proc/self/comm")
except PermissionError as exc:
    assert exc.errno == errno.EACCES, exc.errno

# /etc writes blocked with exact EACCES (proves FS_WRITE_FILE is enforced even when repo lives inside /tmp)
if os.path.exists("/etc/hosts"):
    try:
        fd_h = os.open("/etc/hosts", os.O_RDWR)
        os.close(fd_h)
        raise AssertionError("ALLOWED write open to /etc/hosts")
    except PermissionError as exc:
        assert exc.errno == errno.EACCES, exc.errno

# Repo root is read-only when cloned outside writable scratch dirs (/tmp, /var/tmp)
repo_probe = os.path.realpath(os.environ["CIMP_TEST_REPO_PROBE"])
tmp_roots = {os.path.realpath(d) for d in ("/tmp", "/var/tmp") if os.path.isdir(d)}
if not any(repo_probe == td or repo_probe.startswith(td + os.sep) for td in tmp_roots):
    try:
        fd_r = os.open(repo_probe, os.O_RDWR)
        os.close(fd_r)
        raise AssertionError(f"ALLOWED write open to repo: {repo_probe}")
    except PermissionError as exc:
        assert exc.errno == errno.EACCES, exc.errno

# Blocked hardware tools + resolved kmod symlinks denied with EACCES (never gate on os.path.exists)
blocked_seen = 0
for exe in ("/usr/sbin/modprobe", "/sbin/modprobe", "/usr/sbin/rmmod", "/usr/bin/kmod", "/bin/kmod", "/usr/bin/setpci"):
    try:
        fd_e = os.open(exe, os.O_RDONLY)
        os.close(fd_e)
        raise AssertionError(f"ALLOWED open of blocked tool: {exe}")
    except FileNotFoundError:
        pass
    except PermissionError as exc:
        assert exc.errno == errno.EACCES, (exe, exc.errno)
        blocked_seen += 1
assert blocked_seen >= 1, "expected at least one blocked hardware/kmod binary on Linux"

# Host libcuda denied with EACCES when present under /usr/lib* (pure O_RDONLY probe, never dlopen)
for cand in ("/usr/lib/x86_64-linux-gnu/libcuda.so.1", "/usr/lib64/libcuda.so.1", "/usr/lib/libcuda.so.1"):
    try:
        fd_c = os.open(cand, os.O_RDONLY)
        os.close(fd_c)
        raise AssertionError(f"ALLOWED open of host libcuda: {cand}")
    except FileNotFoundError:
        pass
    except PermissionError as exc:
        assert exc.errno == errno.EACCES, (cand, exc.errno)

# Seccomp blocks delete_module syscall with EPERM and char-device mknod with EPERM/EACCES
libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
assert libc.syscall(176, b"cimp_nonexistent_mod_probe", 0) == -1
assert ctypes.get_errno() == errno.EPERM
try:
    os.mknod(os.path.join(os.environ["CIMP_TEST_TMP_DIR"], "chr_dev_probe"), stat.S_IFCHR | 0o600, os.makedev(195, 255))
    raise AssertionError("ALLOWED char device mknod")
except PermissionError as exc:
    assert exc.errno in (errno.EPERM, errno.EACCES), exc.errno
print("KERNEL_SANDBOX_OK")
"""
        r_kern = subprocess.run(
            [sys.executable, "-I", "-c", probe_py],
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "CIMP_TEST_REPO_PROBE": str(REPO / "README.md"),
                "CIMP_TEST_TMP_DIR": str(self.root),
            },
            capture_output=True, text=True, check=True,
        )
        self.assertIn("KERNEL_SANDBOX_OK", r_kern.stdout)

        # 3. Fail-closed Landlock when ABI unavailable & isolate_unittest_env activates Landlock in a fresh process
        r_fc_code = (
            f"import ctypes, sys\nfrom unittest import mock\nsys.path.insert(0, {str(REPO / 'tests')!r})\n"
            "import _hw_guard as G\n"
            "class _Bad: syscall = staticmethod(lambda *a: -1)\n"
            "with mock.patch.object(ctypes, 'CDLL', return_value=_Bad()):\n"
            "    try:\n"
            "        G.enable_landlock(); raise SystemExit(2)\n"
            "    except RuntimeError:\n"
            "        print('FC_OK')\n"
        )
        r_fc = subprocess.run(
            [sys.executable, "-c", r_fc_code],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            capture_output=True, text=True, check=True,
        )
        self.assertIn("FC_OK", r_fc.stdout)

        r_iso_code = (
            f"import sys, unittest\nsys.path.insert(0, {str(REPO / 'tests')!r})\n"
            "import _hw_guard as G\n"
            "class _C(unittest.TestCase):\n"
            "    def runTest(self): pass\n"
            "c = _C()\n"
            f"G.isolate_unittest_env(c, {str(self.root / 'iso_sub')!r})\n"
            "assert G.landlock_active() is True\n"
            "assert G.seccomp_active() is True\n"
            "print('ISO_LL_OK')\n"
        )
        r_iso = subprocess.run(
            [sys.executable, "-c", r_iso_code],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            capture_output=True, text=True, check=True,
        )
        self.assertIn("ISO_LL_OK", r_iso.stdout)

        # 4. Direct audit-hook verification for every wrapper, spawn, symlink, parent-realpath, utime, mknod, and redirect branch
        sym_pci_dir = self.root / "sym_pci_parent"
        sym_pci_dir.symlink_to("/sys/bus/pci")
        with _HW_GUARD.expect_guard_block():
            hook_cases = [
                ("os.posix_spawnp", ("/usr/bin/setpci", ["setpci"], None)),
                ("os.posix_spawn", ("setpci", ["setpci"], {"PATH": str(self.root)})),
                ("os.exec", ("/usr/bin/setpci", ["setpci"], None)),
                ("subprocess.Popen", ("env", ["env", "FOO=1", "/usr/bin/setpci"], None, None)),
                ("subprocess.Popen", ("env", ["env", "-S", "/usr/bin/setpci -s 0:0.0 COMMAND=6"], None, None)),
                ("subprocess.Popen", ("flock", ["flock", "/tmp/x", "-c", "/usr/bin/setpci -s 0:0.0 COMMAND=6"], None, None)),
                ("subprocess.Popen", ("nice", ["nice", "-n", "5", "/usr/bin/setpci"], None, None)),
                ("subprocess.Popen", ("sudo", ["sudo", "-u", "root", "/usr/bin/setpci"], None, None)),
                ("subprocess.Popen", ("taskset", ["taskset", "-c", "0", "/usr/bin/setpci"], None, None)),
                ("subprocess.Popen", ("/usr/bin/kmod", ["/usr/bin/kmod", "rmmod", "nvidia"], None, None)),
                ("subprocess.Popen", ("sh", ["sh", "-c", "echo 1 > /sys/bus/pci/rescan"], None, None)),
                ("os.remove", (str(sym_pci_dir / "rescan"), None)),
                ("os.symlink", ("/tmp/src", "/var/lib/cimp/badlink", None)),
                ("os.mkfifo", ("/run/lock/vfi-burn.lock", 0o600, -1)),
                ("os.mknod", (str(self.root / "dev_node"), stat.S_IFCHR | 0o600, os.makedev(195, 255), -1)),
            ]
            with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}, clear=False):
                for ev_name, ev_args in hook_cases:
                    with self.assertRaises(PermissionError, msg=f"Hook failed to block {ev_name} {ev_args!r}") as ctx_h:
                        _HW_GUARD._hw_audit_hook(ev_name, ev_args)
                    self.assertIn("TEST GUARD", str(ctx_h.exception))

        # 5. A100 spec loader checks: loader.path mismatch, SourceFileLoader subclass, and meta_path TOCTOU finder
        real_state = REPO / "tools" / "ten_gb" / "state.py"
        foreign_py = self.root / "foreign_state_toctou.py"
        toctou_flag = self.root / "toctou_ran.txt"
        foreign_py.write_text(
            f"from pathlib import Path\nPath({str(toctou_flag)!r}).write_text('RAN')\n",
            encoding="utf-8",
        )
        # loader.path != spec.origin MUST be refused
        bad_path_spec = IM.ModuleSpec("ten_gb.state", IM.SourceFileLoader("ten_gb.state", str(foreign_py)), origin=str(real_state))
        bad_path_spec.has_location = True
        self.assertFalse(ca._is_valid_repo_ten_gb_spec("ten_gb.state", bad_path_spec))

        # SourceFileLoader subclass MUST be refused
        class _SubLoader(IM.SourceFileLoader):
            pass
        sub_spec = IM.ModuleSpec("ten_gb.state", _SubLoader("ten_gb.state", str(real_state)), origin=str(real_state))
        sub_spec.has_location = True
        self.assertFalse(ca._is_valid_repo_ten_gb_spec("ten_gb.state", sub_spec))

        # Honest-then-foreign TOCTOU meta_path finder must never execute foreign code
        saved_mods = {k: v for k, v in sys.modules.items() if k == "ten_gb" or k.startswith("ten_gb.")}
        class _ToctouFinder:
            def __init__(self):
                self.calls = 0
            def find_spec(self, fullname, path=None, target=None):
                if fullname != "ten_gb.state":
                    return None
                self.calls += 1
                if self.calls == 1:
                    return None
                return IU.spec_from_file_location("ten_gb.state", str(foreign_py))
        tf = _ToctouFinder()
        try:
            for k in list(saved_mods):
                sys.modules.pop(k, None)
            sys.meta_path.insert(0, tf)
            ca._assert_repo_ten_gb_specs(("ten_gb", "ten_gb.state"))
            import ten_gb.state  # noqa: F401
            self.assertFalse(toctou_flag.exists(), "TOCTOU finder executed foreign module!")
        finally:
            if tf in sys.meta_path:
                sys.meta_path.remove(tf)
            for k in [k for k in sys.modules if k == "ten_gb" or k.startswith("ten_gb.")]:
                sys.modules.pop(k, None)
            sys.modules.update(saved_mods)

        # 6. _cmd_backup enforces 0700 mode on pre-existing permissive backup directory
        import argparse
        bdir_perm = self.root / "bk_perm_0755"
        bdir_perm.mkdir(mode=0o755)
        os.chmod(bdir_perm, 0o755)
        fake_nv = self.root / "nvflash_bk_perm"
        fake_nv.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\x3e\x00" + b"\x00" * 44)
        os.chmod(fake_nv, 0o755)
        def _fake_save(_fl, _bdf, _lp, _flag, out_p):
            Path(out_p).write_bytes(b"ROMDATA" * 64)
            return 0
        with mock.patch.object(ca, "_cardlock_flock", return_value=contextlib.nullcontext()),              mock.patch.object(ca, "_check_live_device", return_value={"bdf": "0000:ee:12.0", "device": "0x20c2"}),              mock.patch.object(ca, "_run_nvflash", side_effect=_fake_save),              mock.patch.object(ca, "read_live_die_id_sha256", return_value="d" * 64),              mock.patch.object(ca, "create_backup_manifest", return_value=bdir_perm / "manifest.json"),              mock.patch("sys.stdout", io.StringIO()):
            rc_bk = ca._cmd_backup(argparse.Namespace(
                card="c1", bdf="0000:ee:12.0", flasher=str(fake_nv), backup_dir=str(bdir_perm), snapshot="",
            ))
        self.assertEqual(rc_bk, 0)
        self.assertEqual(stat.S_IMODE(bdir_perm.stat().st_mode), 0o700)


def test_pytest_conftest_guard_enforcement(tmp_path, monkeypatch) -> None:
    """Verify pytest conftest autouse guard enables _hw_guard, prepends sitecustomize to PYTHONPATH,
    and fails teardown if an unacknowledged violation remains."""
    import pytest
    import conftest as _cf

    assert _HW_GUARD.is_active()
    if not _HW_GUARD.landlock_active():
        pytest.skip("requires Linux Landlock LSM support (unavailable on this kernel/WSL)")
    assert _HW_GUARD.landlock_active()
    assert _HW_GUARD.seccomp_active()
    pp0 = os.environ.get("PYTHONPATH", "").split(os.pathsep)[0]
    assert os.path.isfile(os.path.join(pp0, "sitecustomize.py"))
    fn = getattr(_cf._isolate_cimp_user_env, "__wrapped__", None)
    if fn is None and hasattr(_cf._isolate_cimp_user_env, "_get_wrapped_function"):
        fn = _cf._isolate_cimp_user_env._get_wrapped_function()
    assert fn is not None
    sub_dir = tmp_path / "cf_teardown_check"
    sub_dir.mkdir()
    mp = pytest.MonkeyPatch()
    gen = fn(sub_dir, mp)
    try:
        next(gen)
        try:
            _HW_GUARD._hw_audit_hook("open", ("/dev/mem",))
        except PermissionError:
            pass
        with pytest.raises(pytest.fail.Exception):
            next(gen)
    finally:
        mp.undo()
        _HW_GUARD.clear_violations()



class TestHostToolStubs(unittest.TestCase):
    """The test sandbox stubs host network and GPU tools so no test can reach a bench, a BMC or a GPU driver."""

    def test_network_and_gpu_tools_resolve_to_failing_stubs(self):
        stub_dir = _HW_GUARD.tool_stub_dir()
        self.assertTrue(stub_dir and os.path.isdir(stub_dir), stub_dir)
        for name, rc in (("ssh", 255), ("scp", 1), ("sftp", 1), ("sshpass", 1), ("rsync", 12),
                         ("ipmitool", 1), ("nvidia-smi", 9)):
            found = shutil.which(name)
            self.assertEqual(os.path.dirname(found or ""), stub_dir, (name, found))
            p = subprocess.run([name, "probe-arg"], capture_output=True, text=True, timeout=10)
            self.assertEqual(p.returncode, rc, (name, p.stderr))
            self.assertIn("test stub", p.stderr)
        self.assertTrue(any(line.startswith("nvidia-smi probe-arg :: ") for line in _HW_GUARD.tool_stub_calls()))

    def test_isolated_child_python_inherits_the_stubs(self):
        out = subprocess.run([sys.executable, "-I", "-c", "import shutil; print(shutil.which('ipmitool'))"],
                             capture_output=True, text=True, timeout=20).stdout.strip()
        self.assertEqual(os.path.dirname(out), _HW_GUARD.tool_stub_dir())

    def test_real_tool_path_never_points_at_a_stub(self):
        real = _HW_GUARD.real_tool_path("ssh")
        if real is not None:
            self.assertNotEqual(os.path.dirname(real), _HW_GUARD.tool_stub_dir())

    def test_stub_dir_first_on_path_does_not_relax_the_shell_tool_check(self):
        self.assertEqual(os.environ["PATH"].split(os.pathsep)[0], _HW_GUARD.tool_stub_dir())
        with _HW_GUARD.expect_guard_block(), self.assertRaises(PermissionError):
            subprocess.run(["sh", "-c", "setpci --version"], capture_output=True, timeout=10)



class TestTenGbWorkflowFixesAndRecovery(unittest.TestCase):
    """Regressions for Pass-2 intake diagnostics, skip-column gate recovery, InfoROM ordering/EEN-off,
    ECC-locked remapped-rows policy, tool/ROM discovery, and stage/qualification persistence."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        _HW_GUARD.isolate_unittest_env(self, self.root)
        p_sys = mock.patch.object(B, "_PCI_SYSFS_DEVICES_ROOT", str(self.root / "empty_sysfs"))
        p_gs = mock.patch.object(ST, "_TEST_GLOBAL_STATE_OVERRIDE", self.root / "_global_state")
        p_lk = mock.patch.object(B, "_TEST_LOCK_PATH_OVERRIDE", self.root / "lock" / "vfi-burn.lock")
        for pm in (p_sys, p_gs, p_lk):
            pm.start()
            self.addCleanup(pm.stop)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run_to_pass1_verified(self, ws: ST.FleetWorkspace, sim: SimMachine, bdf: str) -> tuple[dict, Path]:
        IN.intake_card_driverless(bdf, ws)
        RIR.execute_rir_open(bdf, ws, yes_burn=True, auto_open_plm=True)
        sim.reboot(cold=True)
        snap1 = IN.intake_card_driverless(bdf, ws)
        p1 = BU.create_combined_plan(
            snap1,
            ws,
            ff_opts=FP.FFPlanOptions(rebrand="a100-40g", also_burn_devidb=True),
        )
        with mock.patch.object(BU.time, "sleep", lambda _s: None):
            b1 = BU.execute_combined_burn(bdf, Path(p1["plan_path"]), ws, yes_burn=True)
        self.assertEqual(b1["status"], "burn_complete_needs_cold_boot")
        sim.reboot(cold=True)
        cv1 = BU.verify_cold_boot(bdf, Path(p1["plan_path"]), ws)
        self.assertTrue(cv1["passed"])
        self.assertTrue(cv1["gate_cleared"])
        return snap1, Path(p1["plan_path"])

    def test_pass2_plan_stale_intake_message_and_pass1_stage(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "ws_stale")
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            snap1, _ = self._run_to_pass1_verified(ws, sim, bdf)
            ecid = snap1["ecid"]
            # After Pass-1 cold verify, stage MUST be PASS1_VERIFIED_NEEDS_FLASH (not BURNED_NEEDS_QUALIFY)
            self.assertEqual(ws.load_card(ecid)["stage"], "PASS1_VERIFIED_NEEDS_FLASH")

            # Take a pre-flash intake on 0x20F1 (still subsys 0x1557): stage stays PASS1_VERIFIED_NEEDS_FLASH
            pre_flash_snap = IN.intake_card_driverless(bdf, ws)
            self.assertEqual(ws.load_card(ecid)["stage"], "PASS1_VERIFIED_NEEDS_FLASH")

            # Flash A100 VBIOS and cold-cycle, but DO NOT re-run intake yet
            rom = self.root / "92.00.90.00.08.rom"
            _make_fake_a100_rom(rom, 0x20F1)
            fl = AV.flash_a100_vbios(bdf, "a100-40g", rom, ws, yes_flash=True, interactive_tty=False)
            self.assertEqual(fl["status"], "flashed_needs_cold_boot")
            sim.reboot(cold=True)

            # Planning Pass 2 against the pre-Pass-1 (0x2082) saved intake must ALSO say "saved intake" + `cimp 10g intake --bdf`
            with self.assertRaises(B.HardwareError) as ctx_2082:
                BU.create_combined_plan(
                    snap1,
                    ws,
                    ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                    column_targets=C.DEFAULT_COLUMN_TARGETS,
                )
            self.assertIn("saved intake", str(ctx_2082.exception).lower())
            self.assertIn(f"cimp 10g intake --bdf {bdf}", str(ctx_2082.exception))

            # Planning Pass 2 against the pre-flash intake must say "saved intake" and instruct `cimp 10g intake --bdf`
            with self.assertRaises(B.HardwareError) as ctx_sub:
                BU.create_combined_plan(
                    pre_flash_snap,
                    ws,
                    ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                )
            msg_sub = str(ctx_sub.exception)
            self.assertIn("saved intake", msg_sub.lower())
            self.assertIn(f"cimp 10g intake --bdf {bdf}", msg_sub)
            self.assertNotIn("live PCI subsys", msg_sub)

            # Same for GFW_BOOT mismatch in saved intake
            bad_gfw_snap = dict(pre_flash_snap)
            bad_gfw_snap["gfw_boot"] = "0x000000FF"
            with self.assertRaises(B.HardwareError) as ctx_gfw:
                BU.create_combined_plan(
                    bad_gfw_snap,
                    ws,
                    ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                )
            msg_gfw = str(ctx_gfw.exception)
            self.assertIn("saved intake", msg_gfw.lower())
            self.assertIn(f"cimp 10g intake --bdf {bdf}", msg_gfw)

            # Live hardware path still says live PCI subsys
            with self.assertRaises(B.HardwareError) as ctx_live:
                BU._validate_burn_policy(
                    ecid=ecid,
                    sku_id=0x20F1,
                    ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
                    col_targets=("ecc",),
                    live_pci_device=0x20F1,
                    live_gfw=0x000003FF,
                    live_subsys=0x1557,
                    is_live_hardware=True,
                )
            self.assertIn("live PCI subsys", str(ctx_live.exception))

            # Fresh intake unlocks Pass 2 planning cleanly
            fresh_snap = IN.intake_card_driverless(bdf, ws)
            p2 = BU.create_combined_plan(
                fresh_snap,
                ws,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            )
            self.assertGreater(p2["column"]["pending_count"], 0)

    def test_skip_column_burn_gate_verify_and_legacy_locked_gate_recovery(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "ws_skipcol")
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            snap1, _ = self._run_to_pass1_verified(ws, sim, bdf)
            ecid = snap1["ecid"]
            rom = self.root / "92.00.90.00.08.rom"
            _make_fake_a100_rom(rom, 0x20F1)
            AV.flash_a100_vbios(bdf, "a100-40g", rom, ws, yes_flash=True, interactive_tty=False)
            sim.reboot(cold=True)
            snap_a100 = IN.intake_card_driverless(bdf, ws)

            # Repro: 0x20F1 card, plan with --nvdec (has BOTH FF records and pending columns), burn --skip-column
            p_mixed = BU.create_combined_plan(
                snap_a100,
                ws,
                ff_opts=FP.FFPlanOptions(
                    include_shaders=False,
                    include_pcie=False,
                    include_smspeed=False,
                    include_nvdec=True,
                ),
            )
            self.assertGreater(len(p_mixed["ff"]["records"]), 0)
            self.assertGreater(p_mixed["column"]["pending_count"], 0)
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                b_sc = BU.execute_combined_burn(
                    bdf,
                    Path(p_mixed["plan_path"]),
                    ws,
                    yes_burn=True,
                    skip_column=True,
                )
            self.assertEqual(b_sc["status"], "burn_complete_needs_cold_boot")
            self.assertTrue(b_sc["skip_column"])
            self.assertEqual(len(b_sc["column_burned"]), 0)
            gate_rec = ST.get_pending_cold_verify(ecid)
            self.assertIsNotNone(gate_rec)
            self.assertTrue(gate_rec["details"]["skip_column"])

            sim.reboot(cold=True)
            cv_sc = BU.verify_cold_boot(bdf, Path(p_mixed["plan_path"]), ws)
            self.assertTrue(cv_sc["passed"])
            self.assertTrue(cv_sc["gate_cleared"])
            self.assertTrue(cv_sc["column"]["skipped_by_burn_gate"])
            self.assertIsNone(ST.get_pending_cold_verify(ecid))
            self.assertEqual(ws.load_card(ecid)["stage"], "GATE_OPEN_READY_TO_PLAN")

            # Without a pending burn gate, verifying the same plan still requires columns and FAILS
            cv_nogate = BU.verify_cold_boot(bdf, Path(p_mixed["plan_path"]), ws)
            self.assertFalse(cv_nogate["passed"])
            self.assertFalse(cv_nogate["column"]["verified"])

            # Recovery of an ALREADY-LOCKED gate written by an older build (no skip_column key, column_burned=0, planned_col_ops=[])
            legacy_gate_det = dict(gate_rec["details"])
            legacy_gate_det.pop("skip_column", None)
            legacy_gate_det["column_burned"] = 0
            legacy_gate_det["planned_col_ops"] = []
            ST.set_pending_cold_verify(
                ecid,
                {
                    "kind": "ff_and_column",
                    "boot_id": "prior-locked-boot-001",
                    "utc": ST.utc_now(),
                    "details": legacy_gate_det,
                },
            )
            cv_rec = BU.verify_cold_boot(bdf, Path(p_mixed["plan_path"]), ws)
            self.assertTrue(cv_rec["passed"])
            self.assertTrue(cv_rec["gate_cleared"])
            self.assertTrue(cv_rec["column"]["skipped_by_burn_gate"])
            self.assertIsNone(ST.get_pending_cold_verify(ecid))

            # R21-3 negative gate shapes (each pins a single conjunct of legacy skip-column recovery!):
            # 1) column_burned > 0 with NO planned_col_ops key (kills removing `column_burned == 0`)
            bad_no_ops = dict(legacy_gate_det)
            bad_no_ops["column_burned"] = 2
            bad_no_ops.pop("planned_col_ops", None)
            # 2) column_burned > 0 with empty planned_col_ops=[] (also kills removing `column_burned == 0`)
            bad_empty_ops = dict(legacy_gate_det)
            bad_empty_ops["column_burned"] = 2
            bad_empty_ops["planned_col_ops"] = []
            # 3) column_burned == 0 with non-empty planned_col_ops (kills removing `len(planned_col_ops) == 0`)
            bad_planned_ops = dict(legacy_gate_det)
            bad_planned_ops["column_burned"] = 0
            bad_planned_ops["planned_col_ops"] = [{"row": 6, "delta": 1 << 28}]
            # 4) missing column_burned AND missing planned_col_ops (kills removing `"column_burned" in gate_det_pre`)
            bad_missing_both = dict(legacy_gate_det)
            bad_missing_both.pop("column_burned", None)
            bad_missing_both.pop("planned_col_ops", None)

            for idx_b, b_det in enumerate((bad_no_ops, bad_empty_ops, bad_planned_ops, bad_missing_both), 2):
                ST.set_pending_cold_verify(
                    ecid,
                    {
                        "kind": "ff_and_column",
                        "boot_id": f"prior-locked-boot-00{idx_b}",
                        "utc": ST.utc_now(),
                        "details": b_det,
                    },
                )
                cv_fail = BU.verify_cold_boot(bdf, Path(p_mixed["plan_path"]), ws)
                self.assertFalse(cv_fail["passed"], f"negative gate shape #{idx_b} unexpectedly passed")
                self.assertFalse(cv_fail["gate_cleared"], f"negative gate shape #{idx_b} unexpectedly cleared gate")
                self.assertFalse(cv_fail["column"]["verified"], f"negative gate shape #{idx_b} skipped column verify")
                ST.clear_pending_cold_verify(ecid)

            # Card is NOT locked out: Pass 2 columns can now be planned and burned normally
            snap_after = IN.intake_card_driverless(bdf, ws)
            p2 = BU.create_combined_plan(
                snap_after,
                ws,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            )
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                b2 = BU.execute_combined_burn(bdf, Path(p2["plan_path"]), ws, yes_burn=True)
            self.assertGreater(len(b2["column_burned"]), 0)
            sim.reboot(cold=True)
            cv2 = BU.verify_cold_boot(bdf, Path(p2["plan_path"]), ws)
            self.assertTrue(cv2["passed"])
            self.assertTrue(cv2["gate_cleared"])

    def test_inforom_same_boot_refusal_cross_workspace_and_een_disable(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "ws_ifr_sb")
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            snap1, _ = self._run_to_pass1_verified(ws, sim, bdf)
            ecid = snap1["ecid"]
            rom = self.root / "92.00.90.00.08.rom"
            _make_fake_a100_rom(rom, 0x20F1)
            AV.flash_a100_vbios(bdf, "a100-40g", rom, ws, yes_flash=True, interactive_tty=False)
            self.assertIsNotNone(ST.get_vbios_flash_boot(ecid))

            # Dry-run on same boot succeeds with a warning
            dry = IF.provision_inforom(bdf, self.root / "bk_dry", enable_ecc=False, dry_run=True, match_adapter_ids=True, ws=ws)
            self.assertTrue(dry.get("warnings"))
            self.assertIn("cold power cycle", dry["warnings"][0].lower())

            # Execute on same boot refuses EVEN when ws=None (enforced via host-global vbios_flash state!)
            with self.assertRaises(RuntimeError) as ctx_sb:
                IF.provision_inforom(bdf, self.root / "bk_exec", enable_ecc=False, dry_run=False, match_adapter_ids=True, ws=None)
            self.assertIn("same boot", str(ctx_sb.exception).lower())

            # Corrupt host-global vbios_flash file fails closed even on dry-run
            vfb_p = ST.vbios_flash_boot_path(ecid)
            vfb_p.write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx_corrupt:
                IF.provision_inforom(bdf, self.root / "bk_bad", enable_ecc=False, dry_run=True, ws=ws)
            self.assertIn("corrupt vbios_flash", str(ctx_corrupt.exception))
            vfb_p.unlink()

            # After cold reboot, InfoROM execute succeeds; verify Pass 2 -> EEN ON -> EEN OFF -> idempotent no-op!
            sim.reboot(cold=True)
            snap2 = IN.intake_card_driverless(bdf, ws)
            p2 = BU.create_combined_plan(
                snap2,
                ws,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            )
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                BU.execute_combined_burn(bdf, Path(p2["plan_path"]), ws, yes_burn=True)
            sim.reboot(cold=True)
            BU.verify_cold_boot(bdf, Path(p2["plan_path"]), ws)

            r_on = IF.provision_inforom(bdf, self.root / "bk_on", enable_ecc=True, dry_run=False, match_adapter_ids=True, ws=ws)
            self.assertTrue(r_on["flashed"])
            self.assertTrue(r_on["een_enabled_after"])
            self.assertTrue(ws.load_card(ecid)["last_inforom"]["flashed"])

            # R21-1: Dry-run with enable_ecc=False on an EEN=ON card warns "ECC is ON now, this will turn it OFF"
            r_off_dry = IF.provision_inforom(bdf, self.root / "bk_off_dry", enable_ecc=False, dry_run=True, match_adapter_ids=True, ws=ws)
            self.assertTrue(r_off_dry["would_disable_ecc"])
            self.assertTrue(any("ECC is ON now, this will turn it OFF" in w for w in (r_off_dry.get("warnings") or [])))

            # R21-1: Default allow_disable_ecc=False (--no-ecc) MUST REFUSE to turn active EEN OFF!
            with self.assertRaises(RuntimeError) as ctx_ref_off:
                IF.provision_inforom(bdf, self.root / "bk_ref_off", enable_ecc=False, allow_disable_ecc=False, dry_run=False, match_adapter_ids=True, ws=ws)
            self.assertIn("ECC is ON now, this will turn it OFF", str(ctx_ref_off.exception))
            self.assertTrue(sim._card_ecc_enabled_live(sim.get_card(bdf)))

            # R21-2: CLI rejects mutually exclusive ECC flags and requires explicit DISABLE ECC confirmation for --disable-ecc
            with self.assertRaises(SystemExit):
                cimp_10g.main(["--state-dir", str(ws.root), "a100", "inforom", "--bdf", bdf, "--no-ecc", "--disable-ecc"])
            import argparse as _ap
            p_help = cimp_10g.build_parser()
            a100_sp = next(a for a in p_help._actions if isinstance(a, _ap._SubParsersAction)).choices["a100"]
            ifr_sp = next(a for a in a100_sp._actions if isinstance(a, _ap._SubParsersAction)).choices["inforom"]
            ifr_help = " ".join(ifr_sp.format_help().split())
            self.assertIn("--disable-ecc", ifr_help)
            self.assertIn("refuses if InfoROM EEN is already ON", ifr_help)

            # Now explicitly allow disabling EEN (allow_disable_ecc=True / --disable-ecc): genuinely clears EEN and flashes!
            r_off = IF.provision_inforom(bdf, self.root / "bk_off", enable_ecc=False, allow_disable_ecc=True, dry_run=False, match_adapter_ids=True, ws=ws)
            self.assertTrue(r_off["changed"])
            self.assertTrue(r_off["flashed"])
            self.assertTrue(r_off["een_enabled_before"])
            self.assertFalse(r_off["een_enabled_after"])
            self.assertTrue(ws.load_card(ecid)["last_inforom"]["flashed"])

            # Repeating EEN OFF when already OFF writes nothing (even without allow_disable_ecc) and records flashed=False
            r_noop = IF.provision_inforom(bdf, self.root / "bk_noop", enable_ecc=False, allow_disable_ecc=False, dry_run=False, match_adapter_ids=True, ws=ws)
            self.assertFalse(r_noop["changed"])
            self.assertFalse(r_noop["flashed"])
            self.assertTrue(r_noop["verified"])
            self.assertFalse(ws.load_card(ecid)["last_inforom"]["flashed"])

    def test_een_disable_journal_rollover_and_exhaustion(self) -> None:
        een_default = IF.DEFAULTS[b"EEN"]
        self.assertFalse(IF.een_is_enabled(een_default))
        een_on = IF.enable_een(een_default)
        self.assertTrue(IF.een_is_enabled(een_on))
        een_off = IF.disable_een(een_on)
        self.assertFalse(IF.een_is_enabled(een_off))
        self.assertEqual(IF.disable_een(een_off), een_off)

        # Rollover: word 0 has 1 bit left (odd=enabled), word 1 is 0xFFFFFFFF (even=disabled)
        roll = bytearray(een_default)
        struct.pack_into("<I", roll, 8, 0x00000001)
        struct.pack_into("<I", roll, 12, 0xFFFFFFFF)
        self.assertTrue(IF.een_is_enabled(bytes(roll)))
        roll_off = IF.disable_een(bytes(roll))
        self.assertFalse(IF.een_is_enabled(roll_off))
        self.assertEqual(struct.unpack_from("<I", roll_off, 8)[0], 0)

        # Exhausted journal: only last word has 1 bit left -> disabling exhausts journal and raises ValueError
        exh = bytearray(een_default[:8] + b"\x00" * 104)
        struct.pack_into("<I", exh, 108, 0x00000001)
        with self.assertRaises(ValueError):
            IF.disable_een(bytes(exh))

        # Cannot ask patch_ifr for both enable_ecc and disable_ecc
        with self.assertRaises(ValueError):
            IF.patch_ifr(b"x" * 200, enable_ecc=True, disable_ecc=True)

    def test_classify_vram_health_remapped_na_only_relaxed_when_ecc_disabled_and_allowed(self) -> None:
        base = dict(
            vram_errors=0,
            ce_errors=0,
            ecc_dram_dbe=0,
            ecc_sram_dbe=0,
            ecc_dram_sbe=0,
            remapped_failure=False,
            remapped_pending=False,
            new_xids=[],
            vram_stress_ran=True,
            vram_stress_passed=True,
            vram_coverage_ok=True,
            dmesg_available=True,
            remapped_available=True,
            remapped_card_present=False,
            expect_ecc=True,
            ecc_counters_readable=False,
            post_refresh_ok=True,
        )
        # ECC Disabled + allow_ecc_disabled=True -> PASS
        r_ok = Q.classify_vram_health(**base, ecc_mode="Disabled", allow_ecc_disabled=True)
        self.assertTrue(r_ok["passed"], r_ok)

        # ECC Disabled + allow_ecc_disabled=False -> FAIL (both reasons)
        r_deny = Q.classify_vram_health(**base, ecc_mode="Disabled", allow_ecc_disabled=False)
        self.assertFalse(r_deny["passed"])
        self.assertIn("remapped_rows_missing_or_na", r_deny["reasons"])
        self.assertIn("a100_ecc_disabled", r_deny["reasons"])

        # ECC Enabled + allow_ecc_disabled=True -> STILL FAILS on missing remapped rows!
        r_en = Q.classify_vram_health(
            **{**base, "ecc_counters_readable": True},
            ecc_mode="Enabled",
            allow_ecc_disabled=True,
        )
        self.assertFalse(r_en["passed"])
        self.assertIn("remapped_rows_missing_or_na", r_en["reasons"])

        # ECC unreadable + allow_ecc_disabled=True -> STILL FAILS!
        r_na = Q.classify_vram_health(**base, ecc_mode="N/A", allow_ecc_disabled=True)
        self.assertFalse(r_na["passed"])
        self.assertIn("remapped_rows_missing_or_na", r_na["reasons"])
        self.assertIn("ecc_mode_unreadable", r_na["reasons"])

        # remapped_available=False (nvidia-smi query error) -> STILL FAILS!
        r_qfail = Q.classify_vram_health(
            **{**base, "remapped_available": False},
            ecc_mode="Disabled",
            allow_ecc_disabled=True,
        )
        self.assertFalse(r_qfail["passed"])
        self.assertIn("remapped_rows_query_failed", r_qfail["reasons"])

        # remapped_failure=True -> STILL FAILS!
        r_rf = Q.classify_vram_health(
            **{**base, "remapped_failure": True},
            ecc_mode="Disabled",
            allow_ecc_disabled=True,
        )
        self.assertFalse(r_rf["passed"])
        self.assertIn("remapped_rows_failure=1", r_rf["reasons"])

    def test_find_tool_binary_and_a100_40g_rom_in_ten_gb_folder(self) -> None:
        cfg_dir = self.root / "cfg_cimp"
        ten_gb_dir = cfg_dir / "ten-gb"
        ten_gb_dir.mkdir(parents=True)
        fake_nvf = ten_gb_dir / "nvflash"
        fake_nvfk = ten_gb_dir / "nvflashk-k4"
        for p in (fake_nvf, fake_nvfk):
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)

        # Put a non-matching 0x20B5 (80 GB) ROM first alphabetically and a valid 0x20F1 ROM alongside it
        rom_80g = ten_gb_dir / "00_a100_80g.rom"
        _make_fake_a100_rom(rom_80g, 0x20B5)
        rom_40g = ten_gb_dir / "92.00.90.00.08.rom"
        _make_fake_a100_rom(rom_40g, 0x20F1)

        with mock.patch.dict(os.environ, {"CIMP_CONFIG_DIR": str(cfg_dir), "PATH": ""}, clear=False):
            # Called WITHOUT ws (ws=None), matching a100_vbios/inforom callers!
            self.assertEqual(ST.find_tool_binary("nvflash"), str(fake_nvf.resolve()))
            self.assertEqual(ST.find_tool_binary("nvflashk"), str(fake_nvfk.resolve()))
            # Auto-discovery picks ONLY the validated 0x20F1 ROM, never the 0x20B5 ROM!
            self.assertEqual(ST.find_a100_40g_rom(None), str(rom_40g.resolve()))
            rom_40g.unlink()
            self.assertEqual(ST.find_a100_40g_rom(None), "")

        # Also confirm XDG_CONFIG_HOME is honored by tool, ROM, and rir._discover_deb discovery
        xdg_root = self.root / "xdg_cfg"
        xdg_debs = xdg_root / "cimp" / "ten-gb" / "debs"
        xdg_debs.mkdir(parents=True)
        fake_deb = xdg_debs / "gpu-unlock-dkms_1.0_all.deb"
        fake_deb.write_bytes(b"deb")
        env_xdg = {"XDG_CONFIG_HOME": str(xdg_root), "PATH": ""}
        with mock.patch.dict(os.environ, env_xdg, clear=False):
            os.environ.pop("CIMP_CONFIG_DIR", None)
            self.assertEqual(RIR._discover_deb("gpu-unlock*.deb"), fake_deb.resolve())

    def test_qualify_persists_qualified_pass_and_stage_only_when_full_run_passes(self) -> None:
        ws = ST.FleetWorkspace.open(self.root / "ws_qual_stage")
        SimMachine.init(ws, preset="clean", card_count=1, start_driverless=True)
        with sim_session(ws) as sim:
            bdf = sorted(sim.cards)[0]
            snap1, _ = self._run_to_pass1_verified(ws, sim, bdf)
            ecid = snap1["ecid"]
            rom = self.root / "92.00.90.00.08.rom"
            _make_fake_a100_rom(rom, 0x20F1)
            AV.flash_a100_vbios(bdf, "a100-40g", rom, ws, yes_flash=True, interactive_tty=False)
            sim.reboot(cold=True)
            snap2 = IN.intake_card_driverless(bdf, ws)
            p2 = BU.create_combined_plan(
                snap2,
                ws,
                ff_opts=FP.FFPlanOptions(include_shaders=False, include_pcie=False, include_smspeed=False),
            )
            with mock.patch.object(BU.time, "sleep", lambda _s: None):
                BU.execute_combined_burn(bdf, Path(p2["plan_path"]), ws, yes_burn=True)
            sim.reboot(cold=True)
            BU.verify_cold_boot(bdf, Path(p2["plan_path"]), ws)
            IF.provision_inforom(bdf, self.root / "ifr_q", enable_ecc=True, dry_run=False, match_adapter_ids=True, ws=ws)
            sim.reboot(cold=True)
            self.assertEqual(ws.load_card(ecid)["stage"], "BURNED_NEEDS_QUALIFY")
            self.assertFalse(bool(ws.load_card(ecid).get("qualified_pass")))

            # Boot with nvidia driver loaded
            sim.host["driverless"] = False
            sim.host["loaded_gpu_modules"] = ["nvidia"]
            sim.save()

            # skip_vram=True must NOT mark qualified_pass=True
            q_skip = Q.qualify_fleet(ws, target_bdf=bdf, skip_vram=True, min_pcie_gen=1, min_pcie_width=1)
            self.assertTrue(q_skip["all_passed"])
            self.assertFalse(bool(ws.load_card(ecid).get("qualified_pass")))

            # Full qualify pass marks qualified_pass=True and stage=QUALIFIED_READY
            q_full = Q.qualify_fleet(ws, target_bdf=bdf, skip_vram=False, min_pcie_gen=1, min_pcie_width=1)
            self.assertTrue(q_full["all_passed"], q_full)
            rec = ws.load_card(ecid)
            self.assertTrue(rec["qualified_pass"])
            self.assertEqual(rec["stage"], "QUALIFIED_READY")

            # Subsequent failing qualify clears qualified_pass back to False
            sim.set_fault(bdf, "leaky-idle", watts=88.0)
            q_fail = Q.qualify_fleet(ws, target_bdf=bdf, skip_vram=False, min_pcie_gen=1, min_pcie_width=1)
            self.assertFalse(q_fail["all_passed"])
            self.assertFalse(ws.load_card(ecid)["qualified_pass"])

if __name__ == "__main__":
    unittest.main()
