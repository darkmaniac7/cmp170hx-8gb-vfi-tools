"""GA100 fuse controller access for the burner: read, sense, arm and program one FF row.

Derived from cmp170hx-ffcalc ffcalc/ffmacro.py (MIT, Copyright (c) 2026 ffcalc contributors; see LICENSE-ffcalc),
the code the lab used for its burns, with the lab's additions:

  * every BAR0 access goes through Bar0: writes are single aligned 32-bit stores to an allowlist of registers and
    values (DEBUGCTRL is never written), and after the first poisoned or dead read nothing touches the card again;
  * the window needs DEBUGCTRL = 0 and the option-shadow PLM (0x8200FC) = 0xffffffff as well as ffcalc's checks;
  * a status register reading 0xBAD0xxxx or 0xBADFxxxx counts as a poisoned controller, not as a value.
"""
from __future__ import annotations

import time

PMC_BOOT_0 = 0x000000
FUSECTRL = 0x820000
FUSEADDR = 0x820004
FUSEDATA = 0x820008
FUSEWDATA = 0x82000C          # record write port
EN_SW_OVERRIDE = 0x820040     # shadow gates take writes only with the software override on (lab, 2026-11-20)
DEBUGCTRL = 0x820060          # FUSEDEBUG in ffcalc; nonzero (RWL) redirects row addresses: never written here
CRC_STATUS = 0x820070         # 0x55 = healthy
EFP_STATUS = 0x820078         # 1 after a sense
DSOV_STATUS = 0x820084        # 0 inside the write window
PLM_FC = 0x8200FC             # option-shadow privilege mask; 0xffffffff in a usable window
WDATA_WR_SECURE = 0x82048C
SBFE_SHADOW = 0x821108

CMD_READ, CMD_PROGRAM, CMD_SENSE = 0x1, 0x2, 0x3
IDLE_STATE = 4
N_ROWS = 512

READ_TIMEOUT_S = 0.2
SENSE_TIMEOUT_S = 2.0
PROGRAM_TIMEOUT_S = 10.0

# register -> allowed values (None = any 32-bit value)
WRITE_ALLOW = {
    FUSEADDR: set(range(N_ROWS)),
    FUSECTRL: {CMD_READ, CMD_PROGRAM, CMD_SENSE},
    FUSEWDATA: None,
    EN_SW_OVERRIDE: {1},
    SBFE_SHADOW: {0},
    WDATA_WR_SECURE: {0},
}
STATUS_REGS = {"PMC_BOOT_0": PMC_BOOT_0, "FUSECTRL": FUSECTRL, "FUSEADDR": FUSEADDR, "EN_SW_OVERRIDE": EN_SW_OVERRIDE,
               "DEBUGCTRL": DEBUGCTRL, "CRC_STATUS": CRC_STATUS, "EFP_STATUS": EFP_STATUS,
               "DSOV_STATUS": DSOV_STATUS, "PLM_FC": PLM_FC, "WDATA_WR_SECURE": WDATA_WR_SECURE,
               "SBFE_SHADOW": SBFE_SHADOW}


class FuseError(RuntimeError):
    """Stop now. The card may be in any state: no retries."""


class Poisoned(FuseError):
    """The controller is poisoned or BAR0 is dead. Nothing else is read or written; cold-boot the card."""


class WriteRefused(FuseError):
    """A write outside the allowlist. A bug, never a card state."""


def is_bad(v: int, off: int = FUSECTRL) -> bool:
    """0xBADFxxxx (poisoned controller), 0xBAD0xxxx (the fuse unit did not answer) or all ones (BAR0 dead).

    Row data (FUSEDATA) can hold any value and is never judged here. All ones is a normal PLM value."""
    if off == FUSEDATA:
        return False
    return (v >> 20) == 0xBAD or (v == 0xFFFFFFFF and off != PLM_FC)


def is_idle(ctrl: int) -> bool:
    return ((ctrl >> 16) & 31) == IDLE_STATE and (ctrl & 3) == 0


class Bar0:
    """BAR0 through a 32-bit view (memoryview cast 'I' over the mmap of resource0, or a fake for tests).

    read_only: any write raises. no_program: PROGRAM and the record write port are refused (arm-check). After a bad
    FUSECTRL or status read the object is latched: every later access raises Poisoned without touching the card.
    """

    def __init__(self, mv32, read_only: bool = False, no_program: bool = False):
        self.mv = mv32
        self.read_only = read_only
        self.no_program = no_program
        self.latched = None
        self.writes = []

    def _gate(self):
        if self.latched:
            raise Poisoned("stopped earlier (%s): no further access; cold-boot the card" % self.latched)

    def rd(self, off: int) -> int:
        self._gate()
        v = self.mv[off // 4]
        if is_bad(v, off):
            self.latched = "%#x read %#010x" % (off, v)
            raise Poisoned("register %#x reads %#010x: controller poisoned or BAR0 dead. Nothing else will be read; "
                           "cold-boot the card" % (off, v))
        return v

    def wr(self, off: int, val: int) -> None:
        self._gate()
        if self.read_only:
            raise WriteRefused("read-only access, refused write %#x = %#x" % (off, val))
        if self.no_program and (off == FUSEWDATA or (off == FUSECTRL and val == CMD_PROGRAM)):
            raise WriteRefused("this run may not program: refused write %#x = %#x" % (off, val))
        allowed = WRITE_ALLOW.get(off, ())
        if off % 4 or off not in WRITE_ALLOW or (allowed is not None and val not in allowed) or not 0 <= val <= 0xFFFFFFFF:
            raise WriteRefused("write outside the allowlist: %#x = %#x" % (off, val))
        self.mv[off // 4] = val           # one aligned 32-bit store
        self.writes.append((off, val))


def status(bar: Bar0) -> dict:
    """FUSECTRL first; then the rest only if it is sane."""
    out = {"FUSECTRL": bar.rd(FUSECTRL)}
    for name, off in STATUS_REGS.items():
        if name != "FUSECTRL":
            out[name] = bar.rd(off)
    return out


def window_problems(st: dict, armed: bool = False) -> list:
    """[] when the controller is in the write window (and, with armed, ready to program)."""
    p = []
    if not is_idle(st["FUSECTRL"]):
        p.append("FUSECTRL %#010x is not idle" % st["FUSECTRL"])
    if st["DEBUGCTRL"] != 0:
        p.append("DEBUGCTRL=%#x (want 0; it redirects row addresses)" % st["DEBUGCTRL"])
    if st["CRC_STATUS"] != 0x55:
        p.append("CRC_STATUS=%#x (want 0x55)" % st["CRC_STATUS"])
    if st["EFP_STATUS"] != 1:
        p.append("EFP_STATUS=%#x (want 1)" % st["EFP_STATUS"])
    if st["DSOV_STATUS"] != 0:
        p.append("DSOV=%#x (want 0: inside the window)" % st["DSOV_STATUS"])
    if st["PLM_FC"] != 0xFFFFFFFF:
        p.append("PLM 0x8200fc=%#010x (want 0xffffffff)" % st["PLM_FC"])
    if st["EN_SW_OVERRIDE"] != 1:
        p.append("EN_SW_OVERRIDE=%#x (want 1)" % st["EN_SW_OVERRIDE"])
    if st["PMC_BOOT_0"] != 0x170000A1:
        p.append("PMC_BOOT_0=%#010x (want 0x170000a1, a GA100)" % st["PMC_BOOT_0"])
    if armed:
        if st["SBFE_SHADOW"] != 0:
            p.append("SBFE shadow=%#x (want 0: armed)" % st["SBFE_SHADOW"])
        if st["WDATA_WR_SECURE"] != 0:
            p.append("WDATA_WR_SECURE=%#x (want 0)" % st["WDATA_WR_SECURE"])
    return p


def entry_problems(st: dict) -> list:
    """Before anything is written: the card must already be in the glitch window (EFP and the override come later)."""
    return [x for x in window_problems(st) if not x.startswith(("EFP_STATUS", "EN_SW_OVERRIDE"))]


def wait_idle(bar: Bar0, timeout: float, sleep=time.sleep, clock=time.monotonic) -> int:
    end = clock() + timeout
    while True:
        c = bar.rd(FUSECTRL)            # raises Poisoned on 0xBADxxxxx
        if is_idle(c):
            return c
        if clock() > end:
            raise FuseError("fuse controller did not return to idle within %.1f s (FUSECTRL=%#010x)" % (timeout, c))
        sleep(0)


def _read_one(bar: Bar0, row: int, sleep, clock) -> int:
    if not 0 <= row < N_ROWS:
        raise FuseError("row %d out of range" % row)
    wait_idle(bar, READ_TIMEOUT_S, sleep, clock)
    bar.wr(FUSEADDR, row)
    if bar.rd(FUSEADDR) != row:
        raise FuseError("FUSEADDR did not latch row %d" % row)
    bar.wr(FUSECTRL, CMD_READ)
    wait_idle(bar, READ_TIMEOUT_S, sleep, clock)
    v = bar.rd(FUSEDATA)
    wait_idle(bar, READ_TIMEOUT_S, sleep, clock)   # row data is never judged: confirm the controller after reading it
    return v


def read_rows(bar: Bar0, rows, sleep=time.sleep, clock=time.monotonic) -> dict:
    """One CMD_READ per row. FUSEADDR is saved once and restored once, after a healthy idle, if it held a row number."""
    wait_idle(bar, READ_TIMEOUT_S, sleep, clock)
    orig = bar.rd(FUSEADDR)
    out = {r: _read_one(bar, r, sleep, clock) for r in rows}
    if 0 <= orig < N_ROWS and bar.rd(FUSEADDR) != orig:
        wait_idle(bar, READ_TIMEOUT_S, sleep, clock)
        bar.wr(FUSEADDR, orig)
    return out


def read_row(bar: Bar0, row: int, sleep=time.sleep, clock=time.monotonic) -> int:
    return read_rows(bar, (row,), sleep, clock)[row]


def enable_sw_override(bar: Bar0) -> None:
    bar.wr(EN_SW_OVERRIDE, 1)
    v = bar.rd(EN_SW_OVERRIDE)
    if v != 1:
        raise FuseError("EN_SW_OVERRIDE reads %#x after writing 1" % v)


def sense(bar: Bar0, sleep=time.sleep, clock=time.monotonic) -> None:
    """CMD_SENSE: re-read the OTP into the shadows. The caller checks the window (DSOV 0, EFP 1, ...) right after."""
    wait_idle(bar, READ_TIMEOUT_S, sleep, clock)
    bar.wr(FUSECTRL, CMD_SENSE)
    sleep(0.2)
    wait_idle(bar, SENSE_TIMEOUT_S, sleep, clock)


def arm(bar: Bar0) -> None:
    """Check the window, clear the SBFE shadow and the WDATA secure gate (both volatile), then require the armed state."""
    p = window_problems(status(bar))
    if p:
        raise FuseError("not in the window before arming: " + "; ".join(p))
    bar.wr(SBFE_SHADOW, 0)
    bar.wr(WDATA_WR_SECURE, 0)
    p = window_problems(status(bar), armed=True)
    if p:
        raise FuseError("not armed: " + "; ".join(p))


def program_row(bar: Bar0, row: int, record: int, sleep=time.sleep, clock=time.monotonic, expect: int = 0) -> str:
    """Burn one record and read it back: 'burned' (the row was blank) or 'completed' (it held part of the record).

    expect is the exact word the caller saw in this row at its row compare: 0, or a strict subset of the record (a
    PROGRAM that half-took; programming such a row again has never been done on a card). The row must still read
    exactly that, or nothing is programmed. Raises without programming when the controller is not armed or the row
    reads anything else; raises after programming when the read-back or the status afterwards is wrong.
    """
    if expect == record or expect & ~record:
        raise FuseError("row %d: %#010x is not blank or a strict part of the record %#010x" % (row, expect, record))
    p = window_problems(status(bar), armed=True)
    if p:
        raise FuseError("not armed before row %d: %s" % (row, "; ".join(p)))
    cur = read_row(bar, row, sleep, clock)
    if cur != expect:
        raise FuseError("row %d reads %#010x, but %#010x at the row compare: refusing to program it"
                        % (row, cur, expect))
    wait_idle(bar, READ_TIMEOUT_S, sleep, clock)
    bar.wr(FUSEADDR, row)
    if bar.rd(FUSEADDR) != row:
        raise FuseError("FUSEADDR did not latch row %d" % row)
    bar.wr(FUSEWDATA, record)
    bar.wr(FUSECTRL, CMD_PROGRAM)
    wait_idle(bar, PROGRAM_TIMEOUT_S, sleep, clock)
    got = read_row(bar, row, sleep, clock)
    if got != record:
        raise FuseError("row %d read back %#010x after programming %#010x" % (row, got, record))
    p = window_problems(status(bar), armed=True)
    if p:
        raise FuseError("after row %d: %s" % (row, "; ".join(p)))
    return "completed" if expect else "burned"


def program_column_row(bar: Bar0, row: int, delta_mask: int, expect_before: int,
                       sleep=time.sleep, clock=time.monotonic) -> str:
    """Burn one single-bit delta into a one-shot column row (0..221) using FUSEWDATA = delta_mask only.

    Never writes before|delta and never copies between even/odd pairs (r48 != r49 on all 8 GB cards).
    Hard refuses control rows 0/1, defect rows 16..47, and r6/r7 bit 29 (OPT_ECC_EN_CONTROL).
    """
    if isinstance(row, bool) or not isinstance(row, int) or not (0 <= row < 222):
        raise FuseError("column row %r out of range 0..221" % (row,))
    if row in (0, 1) or 16 <= row <= 47:
        raise FuseError("column row %d is statically denied (control/defect row)" % row)
    if isinstance(delta_mask, bool) or not isinstance(delta_mask, int) or delta_mask <= 0 or delta_mask > 0xFFFFFFFF:
        raise FuseError("column row %d: invalid delta_mask %r" % (row, delta_mask))
    if delta_mask & (delta_mask - 1):
        raise FuseError("column row %d: delta_mask %#010x must be a single-bit delta (1 << bit)" % (row, delta_mask))
    if row in (6, 7) and (delta_mask & (1 << 29)):
        raise FuseError("column row %d: bit 29 (OPT_ECC_EN_CONTROL) is statically denied" % row)
    if expect_before & delta_mask:
        raise FuseError("column row %d: bit %#010x already set in expect_before %#010x" % (row, delta_mask, expect_before))
    p = window_problems(status(bar), armed=True)
    if p:
        raise FuseError("not armed before column row %d: %s" % (row, "; ".join(p)))
    cur = read_row(bar, row, sleep, clock)
    if cur != expect_before:
        raise FuseError("column row %d reads %#010x, expected %#010x: refusing to program" % (row, cur, expect_before))
    wait_idle(bar, READ_TIMEOUT_S, sleep, clock)
    bar.wr(FUSEADDR, row)
    if bar.rd(FUSEADDR) != row:
        raise FuseError("FUSEADDR did not latch column row %d" % row)
    bar.wr(FUSEWDATA, delta_mask)
    bar.wr(FUSECTRL, CMD_PROGRAM)
    wait_idle(bar, PROGRAM_TIMEOUT_S, sleep, clock)
    got = read_row(bar, row, sleep, clock)
    want_after = (expect_before | delta_mask) & 0xFFFFFFFF
    if got != want_after:
        raise FuseError("column row %d read back %#010x after delta %#010x (expected %#010x)"
                        % (row, got, delta_mask, want_after))
    p = window_problems(status(bar), armed=True)
    if p:
        raise FuseError("after column row %d: %s" % (row, "; ".join(p)))
    return "burned"
