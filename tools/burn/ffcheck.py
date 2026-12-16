"""Offline checks for a burn plan: no hardware, no network.

A plan (the JSON tools/fuseplan exports, in cmp170hx-ffcalc's plan format) is checked here against the cold
snapshot it was made from (tools/vfi_snap.py --rows). This is a second, independent implementation of the rules
the planner applies, written in Python from docs/FUSES.md; the burner refuses any plan that fails it, whatever
the planner said.

Record format and field map: cmp170hx-ffcalc (MIT). Word = data[31:16] | block[15:6] | chain[4:0], bit 5 clear.
Rows 222 to 486 are the FF rows; replayed in row order, the last record for a (chain, block) wins, blank rows are
skipped and a word with bit 5 set ends the pool.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
from collections import namedtuple

FF_ROW_MIN, FF_ROW_MAX, N_ROWS = 222, 486, 512
IFF_START_STOCK = 488            # IFF_RECORD (0x820050) & 0x1ff on every card the lab has read; row 487 sits between
RESERVE_ROWS = 16
ACTIVE_FBP_PROVEN = 10           # 80 GB: the only memory layout the lab has burned
DIE_ID_ROWS = tuple(range(8, 16))
TOTAL_GPC, TPC_PER_GPC, SM_PER_TPC, TOTAL_FBP, GIB_PER_FBP = 8, 8, 2, 12, 8
DEVICE_8GB = 0x20C2
DEVICE_A100 = 0x20B5
ALLOWED_8GB_DEVICES = (DEVICE_8GB, DEVICE_A100)
PMC_BOOT_0_GA100 = 0x170000A1

# Core groups are proven; extended groups require explicit opt-in in the plan JSON and on the burner CLI.
# Red groups require explicit allow_red_groups opt-in and Red safety preconditions.
CORE_GROUPS = ("compute", "memory", "pcie")
EXTENDED_GROUPS = ("sys_pipe", "nvdec", "nvjpg_ofa")
RED_FF_GROUPS = ("speed_select", "reconfig", "nvlink", "a100_devid")
RED_COL_GROUPS = ("col_ecc", "col_row_remap", "col_fp64", "col_opengl")
RED_GROUPS = RED_FF_GROUPS + RED_COL_GROUPS
COLUMN_ORDER = ("col_fp64", "col_ecc", "col_row_remap", "col_opengl")
VALID_GROUPS = CORE_GROUPS + EXTENDED_GROUPS
GROUP_ORDER = ("compute", "memory", "pcie", "nvdec", "nvjpg_ofa", "sys_pipe")
ALL_GROUP_ORDER = GROUP_ORDER + ("speed_select", "reconfig", "nvlink", "a100_devid")
DEVID_MIN_BLANK_ROWS = 12
ALLOWED_DEVID_TARGETS = (DEVICE_A100, DEVICE_8GB)
LAST_BLOCK = {"compute": (1, 8), "memory": (1, 19)}

COLUMN_ALLOWLIST = {
    "col_fp64": {"name": "OPT_SM_SPEED_SELECT_DP_CONTROL", "rows": (6, 7), "bit": 27, "delta_mask": 1 << 27},
    "col_ecc": {"name": "OPT_ECC_EN", "rows": (6, 7), "bit": 28, "delta_mask": 1 << 28},
    "col_row_remap": {"name": "OPT_ROW_REMAPPER_EN", "rows": (48, 49), "bit": 5, "delta_mask": 1 << 5},
    "col_opengl": {"name": "OPT_OPENGL_EN", "rows": (6, 7), "bit": 18, "delta_mask": 1 << 18},
}
ALLOWED_COLUMN_ROW_BITS = {
    (r, spec["bit"]): grp for grp, spec in COLUMN_ALLOWLIST.items() for r in spec["rows"]
}
DENY_COLUMN_ROWS = frozenset((0, 1)) | frozenset(range(16, 48))
DENY_COLUMN_ROW_BITS = frozenset(((6, 29), (7, 29)))

Field = namedtuple("Field", "key name chain bit width group defect_key")

FIELDS = [
    Field("fbio_disable", "OPT_FBIO_DISABLE", 1, 83, 24, "memory", "fbio_defective"),
    Field("fbpa_disable", "OPT_FBPA_DISABLE", 1, 107, 24, "memory", "fbpa_defective"),
    Field("gpc_disable", "OPT_GPC_DISABLE", 1, 131, 8, "compute", "gpc_defective"),
    Field("nvdec_disable", "OPT_NVDEC_DISABLE", 1, 139, 5, "nvdec", ""),
    Field("nvjpg_ofa_bit146", "OPT_NVJPG_OFA_BIT146", 1, 146, 1, "nvjpg_ofa", ""),
] + [
    Field("tpc_gpc%d_disable" % i, "OPT_TPC_GPC%d_DISABLE" % i, 1, 187 + 8 * i, 8, "compute",
          "tpc_gpc%d_defective" % i) for i in range(TOTAL_GPC)
] + [
    Field("pes_disable", "OPT_PES_DISABLE", 1, 251, 24, "compute", "pes_defective"),
    Field("fbp_disable", "OPT_FBP_DISABLE", 1, 307, 12, "memory", "fbp_defective"),
    Field("rop_l2_disable", "OPT_ROP_L2_DISABLE", 1, 319, 24, "memory", "rop_l2_defective"),
    Field("nvjpg_ofa_bit371", "OPT_NVJPG_OFA_BIT371", 1, 371, 1, "nvjpg_ofa", ""),
    Field("sys_pipe_disable", "OPT_SYS_PIPE_DISABLE", 1, 372, 8, "sys_pipe", "sys_pipe_defective"),
    Field("disable_gen3_speed_bit9", "OPT_DISABLE_GEN3_SPEED", 2, 39 * 16 + 9, 1, "pcie", ""),
    Field("pcie_magic_gen4_dis", "PCIE_MAGIC_BITS_D bit 25", 2, 47 * 16 + 3, 1, "pcie", ""),
    Field("pcie_boot_gen23_dis", "OPT_PCIE_BOOT_GEN23_DIS", 2, 49 * 16 + 6, 1, "pcie", ""),
    Field("pcie_boot_gen3_dis", "OPT_PCIE_BOOT_GEN3_DIS", 2, 49 * 16 + 7, 1, "pcie", ""),
]
# Never changed by a plan this tool runs: the device ID (DEVIDA, DEVIDB), block 39 bit 1, and NVLink bits.
KEEP_FIELDS = [
    Field("keep_devida", "chain 2 bits 593 to 608 (DEVIDA)", 2, 593, 16, "keep", ""),
    Field("keep_devidb", "chain 2 bits 609 to 624 (DEVIDB)", 2, 609, 16, "keep", ""),
    Field("keep_c2_b39_bit1", "chain 2 block 39 bit 1", 2, 39 * 16 + 1, 1, "keep", ""),
    Field("keep_nvlink", "chain 1 bits 368 to 370 (NVLINK)", 1, 368, 3, "keep", ""),
]
RED_FIELDS = [
    Field("speed_select_o78", "OPT_SM_SPEED_SELECT_O78", 2, 78 * 16, 16, "speed_select", ""),
    Field("speed_select_o79", "OPT_SM_SPEED_SELECT_O79_LO", 2, 79 * 16, 8, "speed_select", ""),
] + [
    Field("reconfig_gpc%d" % i, "OPT_TPC_GPC%d_RECONFIG" % i, 1, 392 + 8 * i, 8, "reconfig", "")
    for i in range(TOTAL_GPC)
] + [
    Field("nvlink_disable", "OPT_NVLINK_DISABLE", 1, 368, 3, "nvlink", "nvlink_defective"),
    Field("pcie_devida", "OPT_PCIE_DEVIDA", 2, 593, 16, "a100_devid", ""),
    Field("pcie_devidb", "OPT_PCIE_DEVIDB", 2, 609, 16, "a100_devid", ""),
]
BY_KEY = {f.key: f for f in FIELDS}
RED_BY_KEY = {f.key: f for f in RED_FIELDS}
ALL_BY_KEY = dict(BY_KEY, **RED_BY_KEY)
BIT_OWNER = {}
for _f in FIELDS:
    for _i in range(_f.width):
        BIT_OWNER[(_f.chain, _f.bit + _i)] = _f
RED_BIT_OWNER = {}
for _f in RED_FIELDS:
    for _i in range(_f.width):
        RED_BIT_OWNER[(_f.chain, _f.bit + _i)] = _f
FLOORSWEEP = [f for f in FIELDS if f.group in ("compute", "memory")]
PCIE = [f for f in FIELDS if f.group == "pcie"]

# vfi_snap register names: the fused disable word (what the FF records program) and the defective word.
SNAP_FUSED = {"gpc_disable": "GPC_DISABLE", "pes_disable": "PES_DISABLE", "fbp_disable": "FBP_DISABLE",
              "fbpa_disable": "FBP_R_820368", "fbio_disable": "FBIO_DISABLE", "rop_l2_disable": "ROP_L2_DISABLE"}
SNAP_DEFECTIVE = {"gpc_defective": "GPC_DEFECTIVE", "pes_defective": "PES_DEFECTIVE",
                  "fbp_defective": "FBP_DEFECTIVE", "fbpa_defective": "FBPA_DEFECTIVE",
                  "fbio_defective": "FBIO_DEFECTIVE", "rop_l2_defective": "ROP_L2_DEFECTIVE"}
SNAP_PCIE = {"disable_gen3_speed_bit9": ("OPT_DISABLE_GEN3_SPEED", 0),
             "pcie_magic_gen4_dis": ("OPT_PCIE_MAGIC_BITS_D", 25),
             "pcie_boot_gen23_dis": ("OPT_PCIE_BOOT_GEN23_DIS", 0),
             "pcie_boot_gen3_dis": ("OPT_PCIE_BOOT_GEN3_DIS", 0)}
MEDIA_GROUPS = ("nvdec", "nvjpg_ofa")
EXTENDED_REGS = {
    "sys_pipe": ("OPT_SYS_PIPE_DISABLE", "OPT_SYS_PIPE_DEFECTIVE", "OPT_SYS_PIPE_STATUS"),
    "nvdec": ("OPT_NVDEC_DISABLE", "OPT_NVDEC_STATUS"),
    "nvjpg_ofa": ("OPT_NVJPG_DISABLE", "OPT_NVJPG_STATUS", "OPT_OFA_DISABLE", "OPT_OFA_STATUS"),
}
NVLINK_REGS = ("OPT_NVLINK_DISABLE", "OPT_NVLINK_DEFECTIVE", "OPT_NVLINK_STATUS")


# The fields vfi_snap must have watched across its two row passes (its row_read_watch list) for the plan's inputs to
# count as stable: everything a plan or verify is computed from.
REQUIRED_WATCH = frozenset(["PMC_BOOT_0", "DSOV", "CRC_STATUS", "DEBUGCTRL", "IFF_RECORD", "GPC_STATUS", "FBP_STATUS"]
                           + list(SNAP_FUSED.values()) + list(SNAP_DEFECTIVE.values())
                           + [r for r, _ in SNAP_PCIE.values()]
                           + ["TPC_DISABLE_%d" % i for i in range(TOTAL_GPC)]
                           + ["TPC_DEFECTIVE_%d" % i for i in range(TOTAL_GPC)]
                           + ["TPC_STATUS_%d" % i for i in range(TOTAL_GPC)])


class PlanError(ValueError):
    """A file cannot be used: wrong shape, wrong card type, or a read that cannot be trusted."""


# ---------------------------------------------------------------- record format

def encode(chain: int, block: int, data: int) -> int:
    if not (isinstance(chain, int) and 0 <= chain <= 31):
        raise PlanError("chain out of range: %r" % (chain,))
    if not (isinstance(block, int) and 0 <= block <= 1023):
        raise PlanError("block out of range: %r" % (block,))
    if not (isinstance(data, int) and 0 <= data <= 0xFFFF):
        raise PlanError("data out of range: %r" % (data,))
    return (data << 16) | (block << 6) | chain


def has_bit5(word: int) -> bool:
    return bool((word >> 5) & 1)


def decode(word: int):
    if has_bit5(word):
        raise PlanError("not an FF record (bit 5 set): %#010x" % word)
    return word & 0x1F, (word >> 6) & 0x3FF, (word >> 16) & 0xFFFF


def replay(rows: dict):
    """FF rows -> (blocks {(chain, block): data}, bit5 row or None). Blank rows are skipped; bit 5 stops."""
    blocks = {}
    for r in range(FF_ROW_MIN, FF_ROW_MAX + 1):
        w = rows[r]
        if w == 0:
            continue
        if has_bit5(w):
            return blocks, r
        c, b, d = decode(w)
        blocks[(c, b)] = d
    return blocks, None


def get_bits(blocks: dict, chain: int, bit: int, width: int) -> int:
    v = 0
    for i in range(width):
        b = bit + i
        if (blocks.get((chain, b // 16), 0) >> (b % 16)) & 1:
            v |= 1 << i
    return v


def set_bits(blocks: dict, chain: int, bit: int, width: int, value: int) -> None:
    for i in range(width):
        b = bit + i
        k = (chain, b // 16)
        blk = blocks.get(k, 0) & ~(1 << (b % 16))
        blocks[k] = (blk | (((value >> i) & 1) << (b % 16))) & 0xFFFF


def decode_fields(blocks: dict, fields=None) -> dict:
    return {f.key: get_bits(blocks, f.chain, f.bit, f.width) for f in (fields or FIELDS)}


def pair_expand(fbp: int) -> int:
    v = 0
    for n in range(TOTAL_FBP):
        if (fbp >> n) & 1:
            v |= 3 << (2 * n)
    return v


def sm_count(fields: dict) -> int:
    total = 0
    for g in range(TOTAL_GPC):
        if not (fields["gpc_disable"] >> g) & 1:
            total += SM_PER_TPC * (TPC_PER_GPC - bin(fields["tpc_gpc%d_disable" % g] & 0xFF).count("1"))
    return total


def magic_from_blocks(blocks: dict) -> int:
    return ((blocks.get((2, 47), 0) & 0x3FF) << 22) | (blocks.get((2, 46), 0) << 6)


# ---------------------------------------------------------------- input files

_HEX = re.compile(r"^0[xX][0-9a-fA-F]{1,8}$")


def u32(v, what: str) -> int:
    """A JSON number, or a 0x hex string of at most 32 bits. Nothing looser."""
    if isinstance(v, bool):
        raise PlanError("%s: %r is not a number" % (what, v))
    if isinstance(v, int):
        if 0 <= v <= 0xFFFFFFFF:
            return v
        raise PlanError("%s is out of the 32-bit range" % what)
    if isinstance(v, str) and _HEX.match(v.strip()):
        return int(v.strip(), 16)
    raise PlanError("%s is not a 0x hex value of at most 32 bits" % what)   # the value is not echoed: it may be a die ID


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: str):
    return load_json_sha(path)[0]


def _no_dup_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise PlanError("duplicate JSON key %r" % k)
        out[k] = v
    return out


def parse_json(raw: bytes):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys)


def load_json_sha(path: str):
    """(parsed JSON, SHA-256 hex, raw bytes) from one read of the file, so the bytes hashed are the bytes used."""
    with open(path, "rb") as f:
        raw = f.read()
    return parse_json(raw), hashlib.sha256(raw).hexdigest(), raw


def load_snapshot(obj: dict, require_cold: bool = True) -> dict:
    """A tools/vfi_snap.py --rows snapshot of an 8 GB card -> {rows, regs, tpc_disable, tpc_defective}."""
    if not isinstance(obj, dict):
        raise PlanError("snapshot is not a JSON object")
    ident = obj.get("identity") or {}
    if u32(ident.get("vendor", "0x0"), "identity.vendor") != 0x10DE:
        raise PlanError("snapshot is not of an NVIDIA card")
    dev = u32(ident.get("device", "0x0"), "identity.device")
    if dev not in ALLOWED_8GB_DEVICES:
        raise PlanError("snapshot is of device %#06x; this burner runs on the 8 GB card (0x20c2) or A100 80GB rebrand (0x20b5) only" % dev)
    if obj.get("rows_error"):
        raise PlanError("the snapshot's row read failed (rows_error): read the card again")
    if obj.get("rows_match") is not True:
        raise PlanError("the snapshot has no 512-row read whose two passes matched (rows_match): use vfi_snap.py --rows")
    if obj.get("state_unchanged_by_row_read") is not True:
        raise PlanError("the gate or status registers changed during the snapshot's row read: read the card again")
    watched = obj.get("row_read_watch")
    if not isinstance(watched, list) or not REQUIRED_WATCH <= set(watched):
        raise PlanError("the snapshot does not show that the defect, disable and PCIe registers held still during its "
                        "row read (an older vfi_snap?): read the card again with the current tool")
    if obj.get("die_id_match") is False or obj.get("die_id_error"):
        raise PlanError("the snapshot's die ID check failed or found a different card")
    rows_in = obj.get("rows")
    if not isinstance(rows_in, list) or len(rows_in) != N_ROWS:
        raise PlanError("the snapshot must list 512 rows")
    rows = {i: u32(v, "rows[%d]" % i) for i, v in enumerate(rows_in)}
    regs_in = obj.get("regs")
    if not isinstance(regs_in, dict):
        raise PlanError("the snapshot has no regs block")
    regs = {k: u32(v, "regs." + k) for k, v in regs_in.items()}
    need = set(SNAP_FUSED.values()) | set(SNAP_DEFECTIVE.values()) | {r for r, _ in SNAP_PCIE.values()} | {
        "DSOV", "CRC_STATUS", "DEBUGCTRL", "FUSECTRL", "PMC_BOOT_0", "IFF_RECORD"}
    missing = sorted(need - set(regs))
    if missing:
        raise PlanError("the snapshot lacks registers: " + ", ".join(missing))
    if require_cold:
        if regs["DSOV"] != 1:
            raise PlanError("the snapshot was not taken cold (DSOV=%#x): plan from a cold read only" % regs["DSOV"])
        if regs["CRC_STATUS"] != 0x55:
            raise PlanError("the snapshot shows CRC_STATUS=%#x, not 0x55" % regs["CRC_STATUS"])
        if regs["DEBUGCTRL"] != 0:
            raise PlanError("the snapshot shows DEBUGCTRL=%#x: stop" % regs["DEBUGCTRL"])
        c = regs["FUSECTRL"]
        if ((c >> 16) & 31) != 4 or c & 3 or (c >> 20) == 0xBAD:
            raise PlanError("the snapshot shows FUSECTRL=%#010x, not an idle controller" % c)
    if regs["PMC_BOOT_0"] != PMC_BOOT_0_GA100:
        raise PlanError("the snapshot shows PMC_BOOT_0=%#010x, not a GA100 (0x170000a1)" % regs["PMC_BOOT_0"])
    pg = obj.get("per_gpc") or {}
    out = {"rows": rows, "regs": regs, "row_read_watch": set(watched), "utc": snap_utc(obj),
           "pci_did": "%#06x" % dev, "device": dev}
    for name in ("tpc_disable", "tpc_defective"):
        a = pg.get(name)
        if not isinstance(a, list) or len(a) != TOTAL_GPC:
            raise PlanError("the snapshot's per_gpc.%s must list 8 values" % name)
        out[name] = [u32(v, "per_gpc.%s[%d]" % (name, i)) for i, v in enumerate(a)]
    trc = pg.get("tpc_reconfig")
    if isinstance(trc, list) and len(trc) == TOTAL_GPC:
        out["tpc_reconfig"] = [u32(v, "per_gpc.tpc_reconfig[%d]" % i) for i, v in enumerate(trc)]
    return out


def card_words(snap: dict):
    """(fused disable words, defective words) keyed like FIELDS, from a loaded snapshot."""
    fused = {k: snap["regs"][r] for k, r in SNAP_FUSED.items()}
    defective = {k: snap["regs"][r] for k, r in SNAP_DEFECTIVE.items()}
    for i in range(TOTAL_GPC):
        fused["tpc_gpc%d_disable" % i] = snap["tpc_disable"][i]
        defective["tpc_gpc%d_defective" % i] = snap["tpc_defective"][i]
    return fused, defective


MEDIA_SWEEP_SCHEMA = "ga100-media-sweep-v1"
MEDIA_SWEEP_MODES = ("log", "owner_attestation")
ATTEST_JOURNAL_NAME = "media-sweep-attestations.jsonl"
SWEEP_UTC_FUTURE_SKEW_S = 300
_SHA256_LOWER = re.compile(r"^[0-9a-f]{64}$")
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SNAP_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)
_SWEEP_FILE_COMMON_KEYS = {
    "schema", "tool", "utc", "die_id", "snapshot_sha256", "mode",
    "nvdec_mask", "nvjpg_ofa", "note", "journal_path",
}
_SWEEP_FILE_LOG_KEYS = _SWEEP_FILE_COMMON_KEYS | {"log_sha256", "log_bytes", "log_path"}
_SWEEP_FILE_ATTEST_KEYS = _SWEEP_FILE_COMMON_KEYS | {"attested_card", "attestation_phrase"}


def _is_single_line_str(v) -> bool:
    return isinstance(v, str) and bool(v.strip()) and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in v)


def parse_utc_iso8601(v):
    """Parse exact YYYY-MM-DDTHH:MM:SSZ UTC string -> aware UTC datetime, or None if invalid."""
    if not isinstance(v, str) or not _UTC_ISO_RE.fullmatch(v):
        return None
    try:
        return datetime.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def is_valid_utc_iso8601(v) -> bool:
    """True iff v is an exact YYYY-MM-DDTHH:MM:SSZ UTC timestamp representing a valid calendar date/time."""
    return parse_utc_iso8601(v) is not None


def parse_snap_utc(v):
    """Parse snapshot ISO-8601 UTC/offset timestamp -> aware UTC datetime (whole seconds), or None."""
    if isinstance(v, datetime.datetime):
        if v.tzinfo is None:
            return v.replace(tzinfo=datetime.timezone.utc, microsecond=0)
        return v.astimezone(datetime.timezone.utc).replace(microsecond=0)
    if not isinstance(v, str):
        return None
    m = _SNAP_TS_RE.fullmatch(v.strip())
    if not m:
        return None
    y, mo, d, hh, mm, ss, _frac, tz = m.groups()
    try:
        if tz == "Z":
            tzinfo = datetime.timezone.utc
        else:
            sign = 1 if tz[0] == "+" else -1
            tzh, tzm = int(tz[1:3]), int(tz[4:6])
            if tzh > 23 or tzm > 59:
                return None
            tzinfo = datetime.timezone(datetime.timedelta(seconds=sign * (tzh * 3600 + tzm * 60)))
        dt = datetime.datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss), tzinfo=tzinfo)
    except ValueError:
        return None
    return dt.astimezone(datetime.timezone.utc)


def snap_utc(obj):
    """Extract snapshot UTC timestamp (aware datetime, whole seconds) from a raw or loaded snapshot dict, or None."""
    if obj is None:
        return None
    if isinstance(obj, (str, datetime.datetime)):
        return parse_snap_utc(obj)
    if not isinstance(obj, dict):
        return None
    for k in ("utc", "timestamp"):
        if k in obj and obj[k] is not None:
            dt = parse_snap_utc(obj[k])
            if dt is not None:
                return dt
    return None


def is_valid_die_id(v) -> bool:
    """True iff v is 64 lowercase hex chars, not all-zero, and with no 0xffffffff poisoned 32-bit word."""
    if not isinstance(v, str) or not _SHA256_LOWER.fullmatch(v):
        return False
    if v == "0" * 64:
        return False
    if any(v[i:i + 8] == "ffffffff" for i in range(0, 64, 8)):
        return False
    return True


def snap_die_id(snap: dict) -> str:
    """Format die ID rows 8..15 of a loaded (or raw) snapshot as 64 lowercase hex chars."""
    if not isinstance(snap, dict) or "rows" not in snap:
        raise PlanError("snapshot has no rows for die_id")
    rows = snap["rows"]
    words = []
    if isinstance(rows, dict):
        for r in DIE_ID_ROWS:
            if r not in rows:
                raise PlanError("snapshot is missing die ID row %d" % r)
            v = rows[r]
            if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 0xFFFFFFFF):
                raise PlanError("snapshot die ID row %d is out of 32-bit range" % r)
            words.append(v)
    elif isinstance(rows, list):
        if len(rows) < DIE_ID_ROWS[-1] + 1:
            raise PlanError("snapshot has fewer than %d rows for die_id" % (DIE_ID_ROWS[-1] + 1))
        for r in DIE_ID_ROWS:
            words.append(u32(rows[r], "rows[%d]" % r))
    else:
        raise PlanError("snapshot.rows must be a dict or list")
    if all(w == 0 for w in words):
        raise PlanError("snapshot die ID rows 8..15 are all zero")
    if any(w == 0xFFFFFFFF for w in words):
        raise PlanError("snapshot die ID contains poisoned 0xffffffff word in rows 8..15")
    return "".join("%08x" % w for w in words)


def media_sweep_log_target(sweep_clean: dict, *, sweep_path: str | None = None) -> str | None:
    """Return the on-disk path of a Mode A sweep's recorded log_path (as given, or beside the sweep file), else None.
    A log-mode sweep whose log is not found is not re-hashed; callers that prompt the owner say so."""
    if sweep_clean.get("mode") != "log" or not sweep_clean.get("log_path"):
        return None
    raw_lp = sweep_clean["log_path"]
    cands = []
    if os.path.isabs(raw_lp):
        cands.append(raw_lp)
    elif sweep_path:
        cands.append(os.path.join(os.path.dirname(os.path.abspath(sweep_path)) or ".", raw_lp))
    else:
        cands.append(raw_lp)
    if sweep_path:
        sib = os.path.join(os.path.dirname(os.path.abspath(sweep_path)) or ".", os.path.basename(raw_lp))
        if sib not in cands:
            cands.append(sib)
    for cand in cands:
        if os.path.lexists(cand):
            return cand
    return None


def verify_media_sweep_log(sweep_clean: dict, *, sweep_path: str | None = None, log_file: str | None = None) -> list:
    """Re-hash Mode A sweep probe log against log_sha256 (and log_bytes) when explicit log_file is supplied
    or referenced log_path exists on disk. Returns list of error strings (empty on pass or offline skip)."""
    mode = sweep_clean.get("mode")
    if log_file is not None:
        if mode != "log":
            return ["--log-file was supplied, but media sweep mode is %r (expected 'log')" % (mode,)]
        target = log_file
        if not os.path.lexists(target):
            return ["media sweep log file does not exist: %s" % target]
    elif mode == "log" and sweep_clean.get("log_path"):
        target = media_sweep_log_target(sweep_clean, sweep_path=sweep_path)
        if target is None:
            return []
    else:
        return []

    if not os.path.isfile(target):
        return ["media sweep log file is not a regular file: %s" % target]
    try:
        with open(target, "rb") as f:
            raw = f.read()
    except OSError as e:
        return ["cannot read media sweep log file %s: %s" % (target, e)]
    actual_sha = hashlib.sha256(raw).hexdigest()
    exp_sha = sweep_clean.get("log_sha256")
    if not exp_sha or actual_sha != exp_sha:
        return ["media sweep log_sha256 mismatch for %s (expected %s, got %s)"
                % (os.path.basename(target), str(exp_sha)[:12], actual_sha[:12])]
    exp_bytes = sweep_clean.get("log_bytes")
    if exp_bytes is not None and len(raw) != exp_bytes:
        return ["media sweep log_bytes mismatch for %s (expected %d, got %d)"
                % (os.path.basename(target), exp_bytes, len(raw))]
    return []


def verify_media_sweep_journal(sweep_clean: dict, *, sweep_path: str | None = None,
                               journal_path: str | None = None) -> list:
    """Verify the media-sweep audit journal when journal_path is supplied, recorded in the sweep JSON and
    present on disk, or present alongside sweep_path. Fails closed on missing match or field mismatch."""
    if journal_path is not None:
        target = journal_path
        if not os.path.lexists(target):
            return ["media sweep audit journal does not exist: %s" % target]
    else:
        cands = []
        rec_jp = sweep_clean.get("journal_path")
        if rec_jp:
            if os.path.isabs(rec_jp):
                cands.append(rec_jp)
            elif sweep_path:
                cands.append(os.path.join(os.path.dirname(os.path.abspath(sweep_path)) or ".", rec_jp))
            else:
                cands.append(rec_jp)
        if sweep_path:
            sib = os.path.join(os.path.dirname(os.path.abspath(sweep_path)) or ".", ATTEST_JOURNAL_NAME)
            if sib not in cands:
                cands.append(sib)
        target = None
        for cand in cands:
            if os.path.lexists(cand):
                target = cand
                break
        if target is None:
            return []

    if not os.path.isfile(target):
        return ["media sweep audit journal is not a regular file: %s" % target]

    sweep_sha = sweep_clean.get("sha256")
    if not sweep_sha and sweep_path:
        try:
            sweep_sha = sha256_file(sweep_path)
        except OSError as e:
            return ["cannot hash media sweep file for journal check: %s" % e]
    if not sweep_sha:
        if journal_path is not None:
            return ["media sweep sha256 is required to verify audit journal %s" % os.path.basename(target)]
        return []

    try:
        with open(target, "rb") as f:
            raw_lines = f.read().decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as e:
        return ["cannot read media sweep audit journal %s: %s" % (os.path.basename(target), e)]

    events = []
    for lineno, line in enumerate(raw_lines, 1):
        if not line.strip():
            continue
        try:
            ev = json.loads(line, object_pairs_hook=_no_dup_keys)
        except ValueError as e:
            return ["media sweep audit journal %s line %d is not valid JSON: %s"
                    % (os.path.basename(target), lineno, e)]
        if not isinstance(ev, dict):
            return ["media sweep audit journal %s line %d is not a JSON object"
                    % (os.path.basename(target), lineno)]
        events.append(ev)

    matches = [
        ev for ev in events
        if ev.get("event") in ("log_sweep", "attestation")
        and (ev.get("sweep_sha256") == sweep_sha or ev.get("sha256") == sweep_sha)
    ]
    if not matches:
        return ["media sweep audit journal %s has no matching record for sweep sha256 %s"
                % (os.path.basename(target), sweep_sha[:12])]

    ev = matches[-1]
    mode = sweep_clean.get("mode")
    want_event = "log_sweep" if mode == "log" else "attestation"
    if ev.get("event") != want_event:
        return ["media sweep audit journal event %r does not match sweep mode %r" % (ev.get("event"), mode)]
    if ev.get("sha256") != sweep_sha or ("sweep_sha256" in ev and ev["sweep_sha256"] != sweep_sha):
        return ["media sweep audit journal sha256 disagrees with sweep sha256 %s" % sweep_sha[:12]]
    ev_mode = ev.get("mode", "owner_attestation" if ev.get("event") == "attestation" else None)
    if ev_mode != mode:
        return ["media sweep audit journal mode %r does not match sweep mode %r" % (ev_mode, mode)]
    exp_did_sha = hashlib.sha256(sweep_clean["die_id"].encode("ascii")).hexdigest()
    if ev.get("die_id_sha256") != exp_did_sha:
        return ["media sweep audit journal die_id_sha256 does not match sweep die ID"]
    if ev.get("utc") != sweep_clean.get("utc"):
        return ["media sweep audit journal utc %r does not match sweep utc %r" % (ev.get("utc"), sweep_clean.get("utc"))]
    if "snapshot_sha256" in ev and ev["snapshot_sha256"] != sweep_clean.get("snapshot_sha256"):
        return ["media sweep audit journal snapshot_sha256 does not match sweep snapshot_sha256"]
    if not _is_single_line_str(ev.get("tty")):
        return ["media sweep audit journal record is missing interactive TTY confirmation path"]
    ev_card = ev.get("card")
    if not _is_single_line_str(ev_card) or ev_card != ev_card.strip():
        return ["media sweep audit journal record is missing valid card label"]
    if mode == "owner_attestation" and ev_card != sweep_clean.get("attested_card"):
        return ["media sweep audit journal card %r does not match attested_card %r"
                % (ev_card, sweep_clean.get("attested_card"))]
    if mode == "log":
        if ev.get("log_sha256") != sweep_clean.get("log_sha256"):
            return ["media sweep audit journal log_sha256 does not match sweep log_sha256"]
        if "log_path" in sweep_clean and "log_path" in ev and ev["log_path"] != sweep_clean["log_path"]:
            return ["media sweep audit journal log_path does not match sweep log_path"]
    if "nvdec_mask" in sweep_clean and "nvdec_mask" in ev and ev["nvdec_mask"] != sweep_clean["nvdec_mask"]:
        return ["media sweep audit journal nvdec_mask disagrees with sweep nvdec_mask"]
    if "nvjpg_ofa" in sweep_clean and "nvjpg_ofa" in ev and ev["nvjpg_ofa"] != sweep_clean["nvjpg_ofa"]:
        return ["media sweep audit journal nvjpg_ofa disagrees with sweep nvjpg_ofa"]
    return []


PLAN_KEYS = {"sku", "source", "uuid", "fingerprint", "order", "groups", "allow_extended_groups",
             "allow_red_groups", "devid_target", "include_devidb", "column_writes",
             "media_keep_off", "media_sweep", "burn", "targets", "analysis", "warnings"}
REC_KEYS = {"row", "chain", "block", "old", "new", "record", "fields"}
COL_WRITE_KEYS = {"group", "name", "row", "bit", "delta_mask", "before", "after"}


def validate_column_write_static(cw: dict) -> list:
    """Static denylist + allowlist validation for one column_writes entry (pure, no hardware)."""
    errs = []
    row, bit, mask, grp = cw["row"], cw["bit"], cw["delta_mask"], cw["group"]
    if row in DENY_COLUMN_ROWS:
        errs.append("column write row %d is on static denylist (control/defect row)" % row)
    if (row, bit) in DENY_COLUMN_ROW_BITS or (row in (6, 7) and (mask & (1 << 29))):
        errs.append("column write row %d bit %d touches statically denied OPT_ECC_EN_CONTROL (r6/r7 bit 29)" % (row, bit))
    if not (0 <= row < 222):
        errs.append("column write row %d outside column range 0..221" % row)
    if not (0 <= bit <= 31):
        errs.append("column write bit %d outside 0..31" % bit)
    elif mask != (1 << bit):
        errs.append("column write row %d bit %d delta_mask %#010x is not pure single-bit 1<<%d" % (row, bit, mask, bit))
    if grp not in COLUMN_ALLOWLIST:
        errs.append("column write group %r is not on static column allowlist" % (grp,))
    elif ALLOWED_COLUMN_ROW_BITS.get((row, bit)) != grp:
        errs.append("column write (row %d, bit %d) is not on static allowlist for group %r" % (row, bit, grp))
    else:
        spec = COLUMN_ALLOWLIST[grp]
        if cw["name"] != spec["name"]:
            errs.append("column write name %r does not match %r" % (cw["name"], spec["name"]))
    return errs


def compute_expected_column_writes(rows: dict, selected_col_groups) -> tuple[list, list]:
    """Check cold-dump eligibility and compute expected sequential column_writes for selected RED_COL_GROUPS."""
    errs = []
    sel = [g for g in COLUMN_ORDER if g in selected_col_groups]
    if not sel:
        return [], []
    r6, r7 = rows[6], rows[7]
    r48, r49 = rows[48], rows[49]
    rrm_already_both = ((r48 & r49) & (1 << 5)) != 0
    if "col_ecc" in sel and ((r6 | r7) & (1 << 29)):
        errs.append("col_ecc refused: OPT_ECC_EN_CONTROL (r6/r7 bit 29) is set; hardware ECC is permanently locked out")
    if "col_row_remap" in sel and not rrm_already_both:
        if (r6 | r7) & (1 << 29):
            errs.append(
                "col_row_remap refused: OPT_ECC_EN_CONTROL (r6/r7 bit 29) is set; "
                "hardware ECC is permanently locked out and fusing row remapper irreversibly breaks runtime ECC (booter 0x57)"
            )
        elif ((r6 & r7) & (1 << 28)) == 0 and "col_ecc" not in sel:
            errs.append(
                "col_row_remap refused: OPT_ECC_EN (r6/r7 bit 28) is not set on both rows and col_ecc is not selected; "
                "fuse hardware ECC before or alongside the irreversible row remapper"
            )
    if "col_fp64" in sel:
        if ((r6 & r7) & (1 << 26)) == 0:
            errs.append("col_fp64 refused: OPT_SM_SPEED_SELECT_DP (r6/r7 bit 26) is not set on both rows")
        if ((r6 ^ r7) & (1 << 27)) != 0:
            errs.append("col_fp64 refused: OPT_SM_SPEED_SELECT_DP_CONTROL (r6/r7 bit 27) is asymmetric across rows 6 and 7")
    if "col_opengl" in sel and ((r6 | r7) & (1 << 19)):
        errs.append("col_opengl refused: OPT_OPENGL_EN_CONTROL (r6/r7 bit 19) is set")
    if errs:
        return errs, []
    sim = {r: rows[r] for r in (6, 7, 48, 49)}
    out = []
    for g in sel:
        spec = COLUMN_ALLOWLIST[g]
        bit = spec["bit"]
        mask = spec["delta_mask"]
        for r in spec["rows"]:
            cur = sim[r]
            if (cur >> bit) & 1:
                continue
            after = (cur | mask) & 0xFFFFFFFF
            out.append({
                "group": g, "name": spec["name"], "row": r, "bit": bit,
                "delta_mask": mask, "before": cur, "after": after,
            })
            sim[r] = after
    return [], out


def validate_media_sweep_obj(
    obj,
    media_groups=None,
    *,
    is_plan_entry: bool = False,
    file_sha256: str | None = None,
    mko_valid: dict | None = None,
    expected_die_id: str | None = None,
    expected_snap_sha256: str | None = None,
    expected_snap_utc=None,
    now_utc=None,
    sweep_path: str | None = None,
    log_file: str | None = None,
    journal_path: str | None = None,
):
    """Shared validator for both ga100-media-sweep-v1 files (is_plan_entry=False) and plan.media_sweep
    objects (is_plan_entry=True). Returns (errors, clean_dict_or_None). Never echoes raw die_id values."""
    errs = []
    mko = mko_valid or {}
    prefix = "plan.media_sweep" if is_plan_entry else "media sweep"
    req_groups = None if (media_groups is None and not is_plan_entry) else list(media_groups or ())
    if req_groups is not None:
        bad_g = sorted(set(req_groups) - set(MEDIA_GROUPS))
        if bad_g:
            return ["unknown media group(s) for media sweep: %s" % ", ".join(bad_g)], None
    if not isinstance(obj, dict):
        if is_plan_entry:
            return ["plan enables media group(s) (%s) without media_sweep object; generate one with tools/burn/media_sweep.py"
                    % ", ".join(req_groups or ())], None
        return ["media sweep is not a JSON object"], None

    if not is_plan_entry:
        if obj.get("schema") != MEDIA_SWEEP_SCHEMA:
            errs.append("media sweep schema must be '%s' (got %r)" % (MEDIA_SWEEP_SCHEMA, obj.get("schema")))

    mode = obj.get("mode")
    mode_ok = isinstance(mode, str) and mode in MEDIA_SWEEP_MODES
    if not mode_ok:
        errs.append("%s.mode must be 'log' or 'owner_attestation'" % prefix)

    if is_plan_entry:
        req_keys = {"sha256", "die_id", "snapshot_sha256", "tool", "utc", "mode"}
        if mode == "log":
            req_keys.add("log_sha256")
        elif mode == "owner_attestation":
            req_keys.add("attested_card")
        if "nvdec" in (req_groups or ()):
            req_keys.add("nvdec_mask")
        if "nvjpg_ofa" in (req_groups or ()):
            req_keys.add("nvjpg_ofa")
        allowed_keys = req_keys if mode_ok else (req_keys | {"log_sha256", "attested_card"})
        extra_ms = sorted(set(obj) - allowed_keys)
        if extra_ms:
            errs.append("%s has unknown or unselected key(s): %s" % (prefix, ", ".join(extra_ms)))
        miss_ms = sorted(req_keys - set(obj))
        if miss_ms:
            errs.append("%s is missing key(s): %s (generate with tools/burn/media_sweep.py)"
                        % (prefix, ", ".join(miss_ms)))
    else:
        if mode == "log":
            for bad_k in ("attested_card", "attestation_phrase"):
                if bad_k in obj:
                    errs.append("media sweep in 'log' mode must not set %s" % bad_k)
            extra_ms = sorted(set(obj) - _SWEEP_FILE_LOG_KEYS - {"attested_card", "attestation_phrase"})
            if extra_ms:
                errs.append("media sweep has unknown key(s): %s" % ", ".join(extra_ms))
        elif mode == "owner_attestation":
            for bad_k in ("log_sha256", "log_bytes", "log_path"):
                if bad_k in obj:
                    errs.append("media sweep in 'owner_attestation' mode must not set %s" % bad_k)
            extra_ms = sorted(set(obj) - _SWEEP_FILE_ATTEST_KEYS - {"log_sha256", "log_bytes", "log_path"})
            if extra_ms:
                errs.append("media sweep has unknown key(s): %s" % ", ".join(extra_ms))
        else:
            extra_ms = sorted(set(obj) - (_SWEEP_FILE_LOG_KEYS | _SWEEP_FILE_ATTEST_KEYS))
            if extra_ms:
                errs.append("media sweep has unknown key(s): %s" % ", ".join(extra_ms))

    clean = {}
    if is_plan_entry:
        if "sha256" in obj:
            sha = obj["sha256"]
            if not isinstance(sha, str) or not _SHA256_LOWER.fullmatch(sha):
                errs.append("%s.sha256 must be 64 lowercase hex characters" % prefix)
            else:
                clean["sha256"] = sha
    elif file_sha256 is not None:
        if not isinstance(file_sha256, str) or not _SHA256_LOWER.fullmatch(file_sha256):
            errs.append("media sweep file sha256 must be 64 lowercase hex characters")
        else:
            clean["sha256"] = file_sha256

    if "die_id" in obj:
        did = obj["die_id"]
        if not is_valid_die_id(did):
            errs.append("%s.die_id must be 64 lowercase hex characters (non-zero, no 0xffffffff word; "
                        "generate with tools/burn/media_sweep.py)" % prefix)
        else:
            if expected_die_id is not None and did != expected_die_id:
                errs.append("%s.die_id does not match the snapshot die ID (rows 8-15); "
                            "re-run tools/burn/media_sweep.py on this card's cold snapshot" % prefix)
            clean["die_id"] = did
    elif not is_plan_entry:
        errs.append("media sweep is missing required die_id (generate with tools/burn/media_sweep.py)")

    if "snapshot_sha256" in obj:
        ssha = obj["snapshot_sha256"]
        if not isinstance(ssha, str) or not _SHA256_LOWER.fullmatch(ssha):
            errs.append("%s.snapshot_sha256 must be 64 lowercase hex characters" % prefix)
        else:
            if expected_snap_sha256 is not None and ssha != expected_snap_sha256.lower():
                errs.append("%s.snapshot_sha256 %s does not match pre-burn snapshot %s"
                            % (prefix, ssha[:12], expected_snap_sha256.lower()[:12]))
            clean["snapshot_sha256"] = ssha
    elif not is_plan_entry:
        errs.append("media sweep is missing required snapshot_sha256 (generate with tools/burn/media_sweep.py)")

    if "utc" in obj:
        utc = obj["utc"]
        sweep_dt = parse_utc_iso8601(utc)
        if sweep_dt is None:
            errs.append("%s.utc must be a valid ISO-8601 UTC timestamp YYYY-MM-DDTHH:MM:SSZ" % prefix)
        else:
            if now_utc is None:
                now_dt = datetime.datetime.now(datetime.timezone.utc)
            elif isinstance(now_utc, str):
                now_dt = parse_snap_utc(now_utc) or datetime.datetime.now(datetime.timezone.utc)
            elif isinstance(now_utc, datetime.datetime):
                now_dt = now_utc if now_utc.tzinfo is not None else now_utc.replace(tzinfo=datetime.timezone.utc)
            else:
                now_dt = datetime.datetime.now(datetime.timezone.utc)
            if sweep_dt > now_dt + datetime.timedelta(seconds=SWEEP_UTC_FUTURE_SKEW_S):
                errs.append("%s.utc %s is in the future (more than %ds ahead of current UTC time)"
                            % (prefix, utc, SWEEP_UTC_FUTURE_SKEW_S))
            snap_dt = snap_utc(expected_snap_utc)
            if snap_dt is not None and sweep_dt < snap_dt:
                errs.append("%s.utc %s is earlier than snapshot UTC timestamp %s; "
                            "re-run tools/burn/media_sweep.py after taking the snapshot"
                            % (prefix, utc, snap_dt.strftime("%Y-%m-%dT%H:%M:%SZ")))
            clean["utc"] = utc
    elif not is_plan_entry:
        errs.append("media sweep is missing required utc timestamp")

    if "tool" in obj:
        tool = obj["tool"]
        if not _is_single_line_str(tool):
            errs.append("%s.tool must be a non-empty single-line string" % prefix)
        else:
            clean["tool"] = tool.strip()
    elif not is_plan_entry:
        errs.append("media sweep is missing required tool string")

    if mode_ok:
        clean["mode"] = mode
        if mode == "log":
            if "log_sha256" in obj:
                lsha = obj["log_sha256"]
                if not isinstance(lsha, str) or not _SHA256_LOWER.fullmatch(lsha):
                    errs.append("%s.log_sha256 must be 64 lowercase hex characters" % prefix)
                else:
                    clean["log_sha256"] = lsha
            elif not is_plan_entry:
                errs.append("media sweep in 'log' mode requires 64-hex log_sha256")
            if not is_plan_entry and "log_bytes" in obj:
                lb = obj["log_bytes"]
                if isinstance(lb, bool) or not isinstance(lb, int) or lb < 0:
                    errs.append("media sweep log_bytes must be a non-negative integer")
                else:
                    clean["log_bytes"] = lb
            if not is_plan_entry and "log_path" in obj:
                lp = obj["log_path"]
                if not _is_single_line_str(lp) or lp != lp.strip():
                    errs.append("media sweep log_path must be a non-empty single-line path without surrounding whitespace")
                else:
                    clean["log_path"] = lp
        elif mode == "owner_attestation":
            if "attested_card" in obj:
                ac = obj["attested_card"]
                if not _is_single_line_str(ac) or ac != ac.strip():
                    errs.append("%s.attested_card must be a non-empty single-line string without surrounding whitespace" % prefix)
                else:
                    clean["attested_card"] = ac
                    if not is_plan_entry and "attestation_phrase" in obj:
                        ok_phrases = ("ACCEPT UNTESTED " + ac, "I RAN THE SWEEP " + ac)
                        if obj["attestation_phrase"] not in ok_phrases:
                            errs.append("media sweep attestation_phrase must equal %r (or the older %r)" % ok_phrases)
            elif not is_plan_entry:
                errs.append("media sweep in 'owner_attestation' mode requires non-empty attested_card")
            if not is_plan_entry and "attestation_phrase" not in obj:
                errs.append("media sweep in 'owner_attestation' mode requires attestation_phrase "
                            "'ACCEPT UNTESTED <card>' (generate with tools/burn/media_sweep.py --owner-attest)")

    if not is_plan_entry and "note" in obj:
        if not _is_single_line_str(obj["note"]):
            errs.append("media sweep note must be a non-empty single-line string")

    if not is_plan_entry and "journal_path" in obj:
        jp = obj["journal_path"]
        if not _is_single_line_str(jp) or jp != jp.strip():
            errs.append("media sweep journal_path must be a non-empty single-line path without surrounding whitespace")
        else:
            clean["journal_path"] = jp

    if "nvdec_mask" in obj:
        v = obj["nvdec_mask"]
        if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 0x1F):
            errs.append("%s.nvdec_mask must be an integer in 0..0x1f" % prefix)
        elif req_groups is None or "nvdec" in req_groups:
            if "nvdec" in mko and v != mko["nvdec"]:
                errs.append("%s.nvdec_mask %#x does not match media_keep_off.nvdec %#x" % (prefix, v, mko["nvdec"]))
            clean["nvdec_mask"] = v
    elif req_groups is not None and "nvdec" in req_groups and not is_plan_entry:
        errs.append("media sweep is missing required integer nvdec_mask (0..31) for nvdec")

    if "nvjpg_ofa" in obj:
        v = obj["nvjpg_ofa"]
        if isinstance(v, bool) or not isinstance(v, int) or v not in (0, 1):
            errs.append("%s.nvjpg_ofa must be 0 or 1" % prefix)
        elif req_groups is None or "nvjpg_ofa" in req_groups:
            if "nvjpg_ofa" in mko and v != mko["nvjpg_ofa"]:
                errs.append("%s.nvjpg_ofa %d does not match media_keep_off.nvjpg_ofa %d" % (prefix, v, mko["nvjpg_ofa"]))
            clean["nvjpg_ofa"] = v
    elif req_groups is not None and "nvjpg_ofa" in req_groups and not is_plan_entry:
        errs.append("media sweep is missing required integer nvjpg_ofa (0 or 1) for nvjpg_ofa")

    if not is_plan_entry and "nvdec_mask" not in obj and "nvjpg_ofa" not in obj:
        errs.append("media sweep must provide at least one of nvdec_mask or nvjpg_ofa")

    if not errs and not is_plan_entry:
        errs.extend(verify_media_sweep_log(clean, sweep_path=sweep_path, log_file=log_file))
        errs.extend(verify_media_sweep_journal(clean, sweep_path=sweep_path, journal_path=journal_path))

    return errs, (clean if not errs else None)


def _validate_media_sweep(ms_in, media_in_groups: list, mko_valid: dict,
                          expected_die_id: str | None = None, expected_snap_sha256: str | None = None,
                          expected_snap_utc=None):
    """Validate plan.media_sweep via shared validate_media_sweep_obj."""
    return validate_media_sweep_obj(
        ms_in, media_in_groups, is_plan_entry=True, mko_valid=mko_valid,
        expected_die_id=expected_die_id, expected_snap_sha256=expected_snap_sha256,
        expected_snap_utc=expected_snap_utc,
    )

def load_plan(obj: dict) -> dict:
    """A fuseplan export -> {groups, records[{...}], targets, warnings} and optional extended/media keys."""
    if not isinstance(obj, dict):
        raise PlanError("plan is not a JSON object")
    extra = sorted(set(obj) - PLAN_KEYS)
    if extra:
        raise PlanError("plan has keys this tool does not know: " + ", ".join(extra))
    if obj.get("sku") != "8gb":
        raise PlanError("plan is for sku %r; this burner runs 8 GB plans only" % (obj.get("sku"),))
    groups = obj.get("groups")
    if not isinstance(groups, list) or not groups or not all(isinstance(g, str) for g in groups):
        raise PlanError("plan.groups must list the planned groups")
    bad = [g for g in groups if g not in GROUP_ORDER]
    allow_red = obj.get("allow_red_groups")
    if allow_red is not None:
        if (not isinstance(allow_red, list) or not allow_red
                or not all(isinstance(g, str) for g in allow_red)
                or len(set(allow_red)) != len(allow_red)
                or any(g not in RED_GROUPS for g in allow_red)):
            raise PlanError("plan.allow_red_groups must list distinct valid red groups")
        bad = [g for g in bad if g not in RED_GROUPS]
    if bad:
        raise PlanError("plan includes groups this burner never burns: %s (only %s)"
                        % (", ".join(bad), ", ".join(VALID_GROUPS)))
    if len(set(groups)) != len(groups):
        raise PlanError("plan.groups repeats a group")
    red_in_groups = sorted(g for g in groups if g in RED_GROUPS)
    if red_in_groups:
        if allow_red is None or sorted(allow_red) != red_in_groups:
            raise PlanError("plan enables red groups (%s) without matching allow_red_groups opt-in key"
                            % ", ".join(red_in_groups))
    elif "allow_red_groups" in obj:
        raise PlanError("plan sets allow_red_groups without red groups in plan.groups")
    devid_target = None
    include_devidb = True
    if "a100_devid" in groups:
        devid_target = u32(obj["devid_target"], "plan.devid_target") if "devid_target" in obj else DEVICE_A100
        if devid_target not in ALLOWED_DEVID_TARGETS:
            raise PlanError("plan.devid_target %#06x is not supported (only 0x20b5 or 0x20c2)" % devid_target)
        if "include_devidb" in obj:
            if not isinstance(obj["include_devidb"], bool):
                raise PlanError("plan.include_devidb must be a boolean")
            include_devidb = obj["include_devidb"]
    else:
        if "devid_target" in obj:
            raise PlanError("plan sets devid_target without a100_devid in plan.groups")
        if "include_devidb" in obj:
            raise PlanError("plan sets include_devidb without a100_devid in plan.groups")
    col_in_groups = [g for g in RED_COL_GROUPS if g in groups]
    col_writes = []
    if "column_writes" in obj:
        if not col_in_groups:
            raise PlanError("plan sets column_writes without any red column group in plan.groups")
        cw_raw = obj["column_writes"]
        if not isinstance(cw_raw, list):
            raise PlanError("plan.column_writes must be a list")
        for i, cw in enumerate(cw_raw):
            if not isinstance(cw, dict) or set(cw) != COL_WRITE_KEYS:
                raise PlanError("plan.column_writes[%d] must have exactly keys %s" % (i, ", ".join(sorted(COL_WRITE_KEYS))))
            if not isinstance(cw["group"], str) or not isinstance(cw["name"], str):
                raise PlanError("plan.column_writes[%d].group/name must be strings" % i)
            for k in ("row", "bit"):
                if isinstance(cw[k], bool) or not isinstance(cw[k], int):
                    raise PlanError("plan.column_writes[%d].%s must be an integer" % (i, k))
            parsed_cw = {
                "group": cw["group"],
                "name": cw["name"],
                "row": cw["row"],
                "bit": cw["bit"],
                "delta_mask": u32(cw["delta_mask"], "column_writes[%d].delta_mask" % i),
                "before": u32(cw["before"], "column_writes[%d].before" % i),
                "after": u32(cw["after"], "column_writes[%d].after" % i),
            }
            st_errs = validate_column_write_static(parsed_cw)
            if st_errs:
                raise PlanError(st_errs[0])
            col_writes.append(parsed_cw)
    ext_in_groups = sorted(g for g in groups if g in EXTENDED_GROUPS)
    allow_ext = obj.get("allow_extended_groups")
    if ext_in_groups:
        if (not isinstance(allow_ext, list)
                or not all(isinstance(g, str) for g in allow_ext)
                or len(set(allow_ext)) != len(allow_ext)
                or sorted(allow_ext) != ext_in_groups):
            raise PlanError("plan enables extended groups (%s) without matching allow_extended_groups opt-in key"
                            % ", ".join(ext_in_groups))
    elif "allow_extended_groups" in obj:
        raise PlanError("plan sets allow_extended_groups without extended groups in plan.groups")
    media_in_groups = [g for g in MEDIA_GROUPS if g in groups]
    has_mko = "media_keep_off" in obj
    mko_clean = None
    if media_in_groups:
        if not has_mko or not isinstance(obj["media_keep_off"], dict):
            raise PlanError("plan enables media group(s) (%s) without media_keep_off object"
                            % ", ".join(media_in_groups))
        mko_in = obj["media_keep_off"]
        extra_mko = sorted(set(mko_in) - set(media_in_groups))
        if extra_mko:
            raise PlanError("plan.media_keep_off has unknown or unselected key(s): %s" % ", ".join(extra_mko))
        miss_mko = [g for g in media_in_groups if g not in mko_in]
        if miss_mko:
            raise PlanError("plan.media_keep_off is missing key(s) for selected media group(s): %s"
                            % ", ".join(miss_mko))
        mko_clean = {}
        if "nvdec" in media_in_groups:
            v = mko_in["nvdec"]
            if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 0x1F):
                raise PlanError("plan.media_keep_off.nvdec must be an integer in 0..0x1f")
            mko_clean["nvdec"] = v
        if "nvjpg_ofa" in media_in_groups:
            v = mko_in["nvjpg_ofa"]
            if isinstance(v, bool) or not isinstance(v, int) or v not in (0, 1):
                raise PlanError("plan.media_keep_off.nvjpg_ofa must be 0 or 1")
            mko_clean["nvjpg_ofa"] = v
    elif has_mko:
        raise PlanError("plan sets media_keep_off without nvdec or nvjpg_ofa in plan.groups")
    has_ms = "media_sweep" in obj
    ms_clean = None
    if media_in_groups:
        if not has_ms:
            raise PlanError("plan enables media group(s) (%s) without media_sweep object; "
                            "generate one with tools/burn/media_sweep.py" % ", ".join(media_in_groups))
        ms_errs, ms_clean = _validate_media_sweep(obj["media_sweep"], media_in_groups, mko_clean or {})
        if ms_errs:
            raise PlanError(ms_errs[0])
    elif has_ms:
        raise PlanError("plan sets media_sweep without nvdec or nvjpg_ofa in plan.groups")
    burn = obj.get("burn")
    if not isinstance(burn, list) or (not burn and not col_writes):
        raise PlanError("plan has no records to burn")
    recs = []
    for i, r in enumerate(burn):
        if not isinstance(r, dict) or set(r) != REC_KEYS:
            raise PlanError("plan.burn[%d] must have exactly the keys %s" % (i, ", ".join(sorted(REC_KEYS))))
        for k in ("row", "chain", "block"):
            if not isinstance(r[k], int) or isinstance(r[k], bool):
                raise PlanError("plan.burn[%d].%s must be an integer" % (i, k))
        if not isinstance(r["fields"], list) or not all(isinstance(x, str) for x in r["fields"]):
            raise PlanError("plan.burn[%d].fields must be a list of field names" % i)
        recs.append({"row": r["row"], "chain": r["chain"], "block": r["block"],
                     "old": u32(r["old"], "burn[%d].old" % i), "new": u32(r["new"], "burn[%d].new" % i),
                     "word": u32(r["record"], "burn[%d].record" % i), "fields": list(r["fields"])})
    targets_in = obj.get("targets")
    if not isinstance(targets_in, dict):
        raise PlanError("plan.targets must be an object")
    targets = {k: u32(v, "targets." + k) for k, v in targets_in.items()}
    warnings = obj.get("warnings") or []
    if not isinstance(warnings, list):
        raise PlanError("plan.warnings must be a list")
    out = {"groups": list(groups), "records": recs, "targets": targets,
           "warnings": [str(w) for w in warnings]}
    if ext_in_groups:
        out["allow_extended_groups"] = ext_in_groups
    if mko_clean is not None:
        out["media_keep_off"] = mko_clean
    if ms_clean is not None:
        out["media_sweep"] = ms_clean
    if red_in_groups:
        out["allow_red_groups"] = red_in_groups
    if devid_target is not None:
        out["devid_target"] = devid_target
        out["include_devidb"] = include_devidb
    if col_writes:
        out["column_writes"] = col_writes
    return out


# ---------------------------------------------------------------- the check

def record_groups(chain: int, block: int, old: int, new: int, include_red: bool = False):
    """The groups owning the changed bits of this record, or None if any changed bit belongs to no field."""
    gs = set()
    for b in range(16):
        if ((old ^ new) >> b) & 1:
            f = BIT_OWNER.get((chain, block * 16 + b))
            if include_red and f is None:
                f = RED_BIT_OWNER.get((chain, block * 16 + b))
            if f is None:
                return None
            gs.add(f.group)
    return gs


def layout_problems(snap: dict) -> list:
    """The stock layout: the IFF start at row 488 and row 487 blank. Checked on every snapshot, before and after."""
    p = []
    iff = snap["regs"]["IFF_RECORD"] & 0x1FF
    if iff != IFF_START_STOCK:
        p.append("IFF_RECORD puts the IFF start at row %d; only the stock layout (%d) is supported"
                 % (iff, IFF_START_STOCK))
    if snap["rows"][FF_ROW_MAX + 1] != 0:
        p.append("row %d, between the FF rows and the IFF start, is not blank: an unmodeled record there could "
                 "override the plan" % (FF_ROW_MAX + 1))
    return p


def check_plan(snap: dict, plan: dict, allowed_groups=(), expected_snap_sha256: str | None = None) -> dict:
    """Every rule, against the snapshot. Returns {errors, warnings, current, final, summary}; errors empty = OK."""
    errors, warnings = [], []
    rows = snap["rows"]
    base, bit5 = replay(rows)
    if bit5 is not None:
        errors.append("row %d holds %#010x, which has bit 5 set: it ends the FF pool, so the FF state cannot be read "
                      "past it" % (bit5, rows[bit5]))
        return {"errors": errors, "warnings": warnings}
    used = [r for r in range(FF_ROW_MIN, FF_ROW_MAX + 1) if rows[r]]
    max_used = used[-1] if used else FF_ROW_MIN - 1
    errors += layout_problems(snap)
    fused, defective = card_words(snap)
    current = decode_fields(base)
    before_all = decode_fields(base, FIELDS + KEEP_FIELDS)

    # The FF rows must explain what the card reports, or the old block values cannot be trusted.
    for f in FLOORSWEEP:
        live = fused[f.key]
        if live >> f.width:
            errors.append("%s: the register reads %#x, wider than the %d-bit field" % (f.name, live, f.width))
        elif live != current[f.key]:
            errors.append("%s: the card reports %#x but the FF rows replay to %#x" % (f.name, live, current[f.key]))
    for key, (reg, bit) in SNAP_PCIE.items():
        live = (snap["regs"][reg] >> bit) & 1
        if live != current[key]:
            errors.append("%s: the register reads %d but the FF rows replay to %d" % (BY_KEY[key].name, live,
                                                                                    current[key]))
    magic = snap["regs"]["OPT_PCIE_MAGIC_BITS_D"]
    if (magic >> 22) != (base.get((2, 47), 0) & 0x3FF):
        errors.append("PCIE_MAGIC_BITS_D reads %#010x: bits 22 to 31 do not equal chain 2 block 47 bits 0 to 9" % magic)

    # Targets by the lab rule: every floorsweep field to its defective word, every PCIe field to 0,
    # and extended groups only with explicit opt-in, completed Green state, and live register consistency.
    groups = plan["groups"]
    ext_in_groups = [g for g in groups if g in EXTENDED_GROUPS]
    if ext_in_groups:
        plan_allow = plan.get("allow_extended_groups")
        if not isinstance(plan_allow, list) or sorted(plan_allow) != sorted(ext_in_groups):
            errors.append("plan enables extended groups (%s) without matching allow_extended_groups opt-in key"
                          % ", ".join(sorted(ext_in_groups)))
    elif "allow_extended_groups" in plan:
        errors.append("plan sets allow_extended_groups without extended groups in plan.groups")
    red_in_groups = [g for g in groups if g in RED_GROUPS]
    if red_in_groups:
        plan_allow_red = plan.get("allow_red_groups")
        if not isinstance(plan_allow_red, list) or sorted(plan_allow_red) != sorted(red_in_groups):
            errors.append("plan enables red groups (%s) without matching allow_red_groups opt-in key"
                          % ", ".join(sorted(red_in_groups)))
    elif "allow_red_groups" in plan:
        errors.append("plan sets allow_red_groups without red groups in plan.groups")
    allowed_set = set(allowed_groups or ())
    for g in ext_in_groups:
        if g not in allowed_set:
            errors.append("extended group %r requires explicit --allow-group %s" % (g, g))
    for g in red_in_groups:
        if g not in allowed_set:
            errors.append("red group %r requires explicit --allow-group %s" % (g, g))

    media_in_groups = [g for g in MEDIA_GROUPS if g in groups]
    mko_valid = {}
    if media_in_groups:
        mko = plan.get("media_keep_off")
        if not isinstance(mko, dict):
            errors.append("plan enables media group(s) (%s) without media_keep_off object"
                          % ", ".join(media_in_groups))
        else:
            extra_mko = sorted(set(mko) - set(media_in_groups))
            if extra_mko:
                errors.append("plan.media_keep_off has unknown or unselected key(s): %s" % ", ".join(extra_mko))
            miss_mko = [g for g in media_in_groups if g not in mko]
            if miss_mko:
                errors.append("plan.media_keep_off is missing key(s) for selected media group(s): %s"
                              % ", ".join(miss_mko))
            if "nvdec" in media_in_groups and "nvdec" in mko:
                v = mko["nvdec"]
                if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 0x1F):
                    errors.append("plan.media_keep_off.nvdec must be an integer in 0..0x1f")
                else:
                    mko_valid["nvdec"] = v
            if "nvjpg_ofa" in media_in_groups and "nvjpg_ofa" in mko:
                v = mko["nvjpg_ofa"]
                if isinstance(v, bool) or not isinstance(v, int) or v not in (0, 1):
                    errors.append("plan.media_keep_off.nvjpg_ofa must be 0 or 1")
                else:
                    mko_valid["nvjpg_ofa"] = v
        if "media_sweep" not in plan:
            errors.append("plan enables media group(s) (%s) without media_sweep object; "
                          "generate one with tools/burn/media_sweep.py" % ", ".join(media_in_groups))
        else:
            try:
                expected_die = snap_die_id(snap)
            except PlanError as e:
                errors.append(str(e))
                expected_die = None
            ms_errs, _ = _validate_media_sweep(plan["media_sweep"], media_in_groups, mko_valid,
                                               expected_die_id=expected_die,
                                               expected_snap_sha256=expected_snap_sha256,
                                               expected_snap_utc=snap.get("utc"))
            errors.extend(ms_errs)
    else:
        if "media_keep_off" in plan:
            errors.append("plan sets media_keep_off without nvdec or nvjpg_ofa in plan.groups")
        if "media_sweep" in plan:
            errors.append("plan sets media_sweep without nvdec or nvjpg_ofa in plan.groups")

    # Green-complete prerequisite for extended (Yellow) and Red groups:
    # every Green Core field (compute/memory/pcie) must already be at its Green target on the card
    # OR have its group selected in this same single-pass plan.
    if ext_in_groups or red_in_groups:
        for f in FIELDS:
            if f.group not in CORE_GROUPS:
                continue
            if f.group == "pcie":
                green_target = 0
            else:
                d = defective[f.defect_key]
                if d >> f.width:
                    errors.append("%s reads %#x, wider than the %d-bit field" % (f.defect_key, d, f.width))
                green_target = d & ((1 << f.width) - 1)
            if current[f.key] != green_target and f.group not in groups:
                errors.append(
                    "extended/Red groups require %s already at Green target %#x (currently %#x) "
                    "or core group %r selected in the same plan"
                    % (f.name, green_target, current[f.key], f.group)
                )

    regs = snap["regs"]
    watched = snap.get("row_read_watch")
    ext_regs_ok = {}
    writes_b23 = bool(ext_in_groups) and (
        "sys_pipe" in groups or "nvjpg_ofa" in groups
        or any((r["chain"], r["block"]) == (1, 23) for r in plan["records"])
    )
    if "nvlink" in red_in_groups:
        writes_b23 = True
    for g in ext_in_groups:
        req_regs = EXTENDED_REGS[g]
        miss_regs = [r for r in req_regs if r not in regs]
        miss_watch = [r for r in req_regs if watched is not None and r not in watched]
        if miss_regs:
            errors.append("group %s: snapshot lacks register(s) %s; re-read the card with vfi_snap.py --rows --ext"
                          % (g, ", ".join(miss_regs)))
        if miss_watch:
            errors.append("group %s: snapshot row_read_watch lacks %s; re-read the card with vfi_snap.py --rows --ext"
                          % (g, ", ".join(miss_watch)))
        ext_regs_ok[g] = not miss_regs
    if writes_b23:
        miss_nvl = [r for r in NVLINK_REGS if r not in regs]
        miss_nvl_watch = [r for r in NVLINK_REGS if watched is not None and r not in watched]
        if miss_nvl:
            errors.append("block 23: snapshot lacks register(s) %s; re-read the card with vfi_snap.py --rows --ext"
                          % ", ".join(miss_nvl))
        if miss_nvl_watch:
            errors.append("block 23: snapshot row_read_watch lacks %s; re-read the card with vfi_snap.py --rows --ext"
                          % ", ".join(miss_nvl_watch))
    if "nvlink" in groups and not writes_b23:
        miss_nvl2 = [r for r in NVLINK_REGS if r not in regs]
        miss_nvl2_watch = [r for r in NVLINK_REGS if watched is not None and r not in watched]
        if miss_nvl2:
            errors.append("nvlink: snapshot lacks register(s) %s; re-read the card with vfi_snap.py --rows --ext"
                          % ", ".join(miss_nvl2))
        if miss_nvl2_watch:
            errors.append("nvlink: snapshot row_read_watch lacks %s; re-read the card with vfi_snap.py --rows --ext"
                          % ", ".join(miss_nvl2_watch))

    want = {}
    for f in FIELDS:
        if f.group not in groups or f.group in EXTENDED_GROUPS:
            continue
        if f.group == "pcie":
            want[f.key] = 0
            continue
        d = defective[f.defect_key]
        if d >> f.width:
            errors.append("%s reads %#x, wider than the %d-bit field" % (f.defect_key, d, f.width))
        want[f.key] = d & ((1 << f.width) - 1)

    # Check only the extended and NVLink registers required by the ticked extended groups (parity with core.js).
    if "sys_pipe" in groups:
        for rname in EXTENDED_REGS["sys_pipe"]:
            if rname in regs and regs[rname] > 0xFF:
                errors.append("%s reads %#x, wider than the 8-bit field" % (rname, regs[rname]))
        if "OPT_SYS_PIPE_DISABLE" in regs and regs["OPT_SYS_PIPE_DISABLE"] <= 0xFF:
            sp_fused = regs["OPT_SYS_PIPE_DISABLE"]
            if sp_fused != current["sys_pipe_disable"]:
                errors.append("OPT_SYS_PIPE_DISABLE: the card reports %#x but the FF rows replay to %#x"
                              % (sp_fused, current["sys_pipe_disable"]))
            if "OPT_SYS_PIPE_STATUS" in regs and regs["OPT_SYS_PIPE_STATUS"] <= 0xFF and regs["OPT_SYS_PIPE_STATUS"] != sp_fused:
                errors.append("OPT_SYS_PIPE_STATUS reads %#x, differing from OPT_SYS_PIPE_DISABLE %#x"
                              % (regs["OPT_SYS_PIPE_STATUS"], sp_fused))
            if "OPT_SYS_PIPE_DEFECTIVE" in regs and regs["OPT_SYS_PIPE_DEFECTIVE"] <= 0xFF and (regs["OPT_SYS_PIPE_DEFECTIVE"] & ~sp_fused) != 0:
                errors.append("OPT_SYS_PIPE_DEFECTIVE %#x marks pipes defective that are not disabled in OPT_SYS_PIPE_DISABLE %#x"
                              % (regs["OPT_SYS_PIPE_DEFECTIVE"], sp_fused))
        if ext_regs_ok.get("sys_pipe"):
            want["sys_pipe_disable"] = regs["OPT_SYS_PIPE_DEFECTIVE"] & 0xFF

    if "nvdec" in groups:
        for rname in EXTENDED_REGS["nvdec"]:
            if rname in regs and regs[rname] > 0x1F:
                errors.append("%s reads %#x, wider than the 5-bit field" % (rname, regs[rname]))
        if "OPT_NVDEC_DISABLE" in regs and regs["OPT_NVDEC_DISABLE"] <= 0x1F:
            nd_fused = regs["OPT_NVDEC_DISABLE"]
            if nd_fused != current["nvdec_disable"]:
                errors.append("OPT_NVDEC_DISABLE: the card reports %#x but the FF rows replay to %#x"
                              % (nd_fused, current["nvdec_disable"]))
            # Consistency check only: STATUS == DISABLE does not prove zero defects when DISABLE is all ones.
            if "OPT_NVDEC_STATUS" in regs and regs["OPT_NVDEC_STATUS"] <= 0x1F and regs["OPT_NVDEC_STATUS"] != nd_fused:
                errors.append("OPT_NVDEC_STATUS reads %#x, differing from OPT_NVDEC_DISABLE %#x"
                              % (regs["OPT_NVDEC_STATUS"], nd_fused))
        if ext_regs_ok.get("nvdec"):
            if regs["OPT_NVDEC_DISABLE"] == 0x1F:
                warnings.append("NVDEC defect state cannot be read before the burn while OPT_NVDEC_DISABLE is 0x1f; "
                                "verify engines functionally after cold boot")
            if "nvdec" in mko_valid:
                want["nvdec_disable"] = mko_valid["nvdec"]

    if "nvjpg_ofa" in groups:
        for rname in EXTENDED_REGS["nvjpg_ofa"]:
            if rname in regs and regs[rname] > 1:
                errors.append("%s reads %#x, wider than the 1-bit field" % (rname, regs[rname]))
        if ("OPT_NVJPG_DISABLE" in regs and "OPT_NVJPG_STATUS" in regs
                and regs["OPT_NVJPG_DISABLE"] <= 1 and regs["OPT_NVJPG_STATUS"] <= 1
                and regs["OPT_NVJPG_STATUS"] != regs["OPT_NVJPG_DISABLE"]):
            errors.append("OPT_NVJPG_STATUS reads %#x, differing from OPT_NVJPG_DISABLE %#x"
                          % (regs["OPT_NVJPG_STATUS"], regs["OPT_NVJPG_DISABLE"]))
        if ("OPT_OFA_DISABLE" in regs and "OPT_OFA_STATUS" in regs
                and regs["OPT_OFA_DISABLE"] <= 1 and regs["OPT_OFA_STATUS"] <= 1
                and regs["OPT_OFA_STATUS"] != regs["OPT_OFA_DISABLE"]):
            errors.append("OPT_OFA_STATUS reads %#x, differing from OPT_OFA_DISABLE %#x"
                          % (regs["OPT_OFA_STATUS"], regs["OPT_OFA_DISABLE"]))
        if ("OPT_NVJPG_DISABLE" in regs and "OPT_OFA_DISABLE" in regs
                and regs["OPT_NVJPG_DISABLE"] <= 1 and regs["OPT_OFA_DISABLE"] <= 1):
            jf, of = regs["OPT_NVJPG_DISABLE"], regs["OPT_OFA_DISABLE"]
            if sorted([current["nvjpg_ofa_bit146"], current["nvjpg_ofa_bit371"]]) != sorted([jf, of]):
                errors.append("OPT_NVJPG_DISABLE/OPT_OFA_DISABLE: the card reports (%d, %d) but the FF rows replay bits 146,371 to (%d, %d)"
                              % (jf, of, current["nvjpg_ofa_bit146"], current["nvjpg_ofa_bit371"]))
        if ext_regs_ok.get("nvjpg_ofa"):
            if regs["OPT_NVJPG_DISABLE"] == 1 or regs["OPT_OFA_DISABLE"] == 1:
                warnings.append("NVJPG/OFA defect state cannot be read before the burn while disable bits are set; "
                                "verify engines functionally after cold boot")
            if "nvjpg_ofa" in mko_valid:
                want["nvjpg_ofa_bit146"] = mko_valid["nvjpg_ofa"]
                want["nvjpg_ofa_bit371"] = mko_valid["nvjpg_ofa"]

    if writes_b23:
        for rname in NVLINK_REGS:
            if rname in regs and regs[rname] > 0x7:
                errors.append("%s reads %#x, wider than the 3-bit field" % (rname, regs[rname]))
        if "OPT_NVLINK_DISABLE" in regs and regs["OPT_NVLINK_DISABLE"] <= 0x7:
            if regs["OPT_NVLINK_DISABLE"] != before_all["keep_nvlink"]:
                errors.append("OPT_NVLINK_DISABLE: the card reports %#x but the FF rows replay to %#x"
                              % (regs["OPT_NVLINK_DISABLE"], before_all["keep_nvlink"]))

    # Red groups preconditions, targets, and column-fuse validation.
    red_current = decode_fields(base, RED_FIELDS) if red_in_groups else {}
    col_writes = plan.get("column_writes") or []
    if red_in_groups:
        if "nvlink" in groups:
            warnings.append("NVLink: CMP 170HX boards lack physical NVLink fingers; opt-in for full A100 parity or testing.")
            if all(r in regs and regs[r] <= 0x7 for r in NVLINK_REGS):
                want["nvlink_disable"] = regs["OPT_NVLINK_DEFECTIVE"] & 0x7
        o78_has, o79_has = (2, 78) in base, (2, 79) in base
        old_o78, old_o79 = base.get((2, 78), 0), base.get((2, 79), 0)
        speed_cleared = o78_has and o79_has and old_o78 == 0x0000 and (old_o79 & 0xFF) == 0x00
        if "speed_select" in groups:
            if not o78_has or not o79_has:
                errors.append("speed_select: snapshot FF replay lacks C2/O78 or C2/O79")
            elif speed_cleared:
                want["speed_select_o78"] = 0x0000
                want["speed_select_o79"] = 0x00
            elif old_o78 != 0xDB6D or (old_o79 & 0xFF) != 0xB6:
                errors.append("speed_select: expected C2/O78=0xdb6d and C2/O79[7:0]=0xb6 (or already cleared); "
                              "got C2/O78=%#06x C2/O79=%#06x" % (old_o78, old_o79))
            else:
                want["speed_select_o78"] = 0x0000
                want["speed_select_o79"] = 0x00
        reconfig_all_zero = all(red_current["reconfig_gpc%d" % g] == 0 for g in range(TOTAL_GPC))
        if "reconfig" in groups:
            live_trc = snap.get("tpc_reconfig")
            if live_trc is None or len(live_trc) != TOTAL_GPC:
                errors.append("reconfig: snapshot is missing required live per_gpc.tpc_reconfig registers")
            else:
                for g in range(TOTAL_GPC):
                    rk = "reconfig_gpc%d" % g
                    if live_trc[g] > 0xFF:
                        errors.append("OPT_TPC_GPC%d_RECONFIG reads %#x, wider than 8-bit field" % (g, live_trc[g]))
                    elif live_trc[g] != red_current[rk]:
                        errors.append("OPT_TPC_GPC%d_RECONFIG: card reports %#x but FF rows replay to %#x"
                                      % (g, live_trc[g], red_current[rk]))
            for g in range(TOTAL_GPC):
                want["reconfig_gpc%d" % g] = 0x00
        if "a100_devid" in groups:
            dt = plan.get("devid_target", DEVICE_A100)
            inc_b = plan.get("include_devidb", True)
            if (2, 37) not in base or (2, 38) not in base:
                errors.append("a100_devid: snapshot FF replay lacks C2/O37 or C2/O38")
            if "DEVIDA" not in regs:
                errors.append("a100_devid: snapshot is missing required live DEVIDA register")
            elif (regs["DEVIDA"] & 0xFFFF) != red_current["pcie_devida"]:
                errors.append("OPT_PCIE_DEVIDA: card reports %#06x but FF rows replay to %#06x"
                              % (regs["DEVIDA"] & 0xFFFF, red_current["pcie_devida"]))
            if red_current["pcie_devidb"] not in (DEVICE_8GB, 0x20F5):
                errors.append("a100_devid: snapshot FF replay DEVIDB is %#06x (expected 0x20c2 or 0x20f5)"
                              % red_current["pcie_devidb"])
            if dt == DEVICE_A100:
                if not speed_cleared and "speed_select" not in groups:
                    errors.append("a100_devid (0x20b5): speed_select (C2/O78-79) must already be cleared or in the same plan")
                if not reconfig_all_zero and "reconfig" not in groups:
                    errors.append("a100_devid (0x20b5): reconfig (C1/O24..O28) must already be cleared or in the same plan")
                want["pcie_devida"] = DEVICE_A100
                want["pcie_devidb"] = 0x20F5 if inc_b else red_current["pcie_devidb"]
            elif dt == DEVICE_8GB:
                if red_current["pcie_devida"] != DEVICE_A100 and snap.get("device") != DEVICE_A100:
                    errors.append("a100_devid rollback (0x20c2): card DEVIDA is %#06x, not 0x20b5"
                                  % red_current["pcie_devida"])
                want["pcie_devida"] = DEVICE_8GB
                want["pcie_devidb"] = DEVICE_8GB if inc_b else red_current["pcie_devidb"]
        col_selected = [g for g in RED_COL_GROUPS if g in groups]
        if col_selected:
            col_errs, exp_col_writes = compute_expected_column_writes(rows, col_selected)
            errors.extend(col_errs)
            for cw in col_writes:
                errors.extend(validate_column_write_static(cw))
            if not col_errs and col_writes != exp_col_writes:
                errors.append("plan.column_writes does not match expected delta-only column writes for %s"
                              % ", ".join(col_selected))
        elif col_writes:
            errors.append("plan includes column_writes without any red column group in plan.groups")

    expected_target_keys = {f.key for f in (FIELDS + (RED_FIELDS if red_in_groups else [])) if f.group in groups}
    if set(plan["targets"]) != expected_target_keys:
        errors.append("the plan's targets name %s; groups %s need exactly %s"
                      % (sorted(plan["targets"]), groups, sorted(expected_target_keys)))
    for k, v in want.items():
        f_obj = ALL_BY_KEY[k]
        if k in plan["targets"] and plan["targets"][k] != v:
            if f_obj.group == "sys_pipe":
                what = "SYS_PIPE target"
            elif f_obj.group in MEDIA_GROUPS:
                what = "media_keep_off target"
            elif f_obj.defect_key:
                what = "defective word"
            elif f_obj.group == "pcie":
                what = "Gen4 value"
            else:
                what = "target"
            errors.append("%s: the plan's target %#x is not the card's %s %#x"
                          % (f_obj.name, plan["targets"][k], what, v))
    mem_changes = any(want[f.key] != current[f.key] for f in FIELDS if f.group == "memory" and f.key in want)
    if mem_changes:
        fdef = defective["fbp_defective"]
        if TOTAL_FBP - bin(fdef & 0xFFF).count("1") != ACTIVE_FBP_PROVEN:
            errors.append("FBP_DEFECTIVE %#x leaves %d FBPs; the lab has burned only the %d-FBP (80 GB) layout"
                          % (fdef, TOTAL_FBP - bin(fdef & 0xFFF).count("1"), ACTIVE_FBP_PROVEN))
        for k in ("fbio_defective", "fbpa_defective", "rop_l2_defective"):
            if defective[k] != pair_expand(fdef):
                errors.append("%s is %#x, not the pair expansion %#x of FBP_DEFECTIVE %#x: the lab has burned only "
                              "layouts where FBIO, FBPA and ROP_L2 follow the FBP mask"
                              % (k, defective[k], pair_expand(fdef), fdef))

    # Record by record.
    after = dict(base)
    merged = dict(rows)
    seen_rows, seen_blocks = set(), set()
    prev_row = max_used
    order = []
    for i, rec in enumerate(plan["records"]):
        tag = "record %d (row %d)" % (i + 1, rec["row"])
        row, word = rec["row"], rec["word"]
        if not FF_ROW_MIN <= row <= FF_ROW_MAX:
            errors.append("%s: outside the FF rows %d to %d" % (tag, FF_ROW_MIN, FF_ROW_MAX))
            continue
        if rows[row] != 0:
            errors.append("%s: not blank in the snapshot (%#010x)" % (tag, rows[row]))
        if row != prev_row + 1:
            errors.append("%s: rows must follow on from the last used row %d with no gaps" % (tag, max_used))
        prev_row = max(prev_row, row)
        if row in seen_rows:
            errors.append("%s: row used twice" % tag)
        seen_rows.add(row)
        if has_bit5(word):
            errors.append("%s: word %#010x has bit 5 set" % (tag, word))
            continue
        c, b, d = decode(word)
        if (c, b, d) != (rec["chain"], rec["block"], rec["new"]):
            errors.append("%s: word %#010x decodes to chain %d block %d data %#06x, not chain %d block %d data %#06x"
                          % (tag, word, c, b, d, rec["chain"], rec["block"], rec["new"]))
            continue
        if encode(c, b, d) != word:
            errors.append("%s: word does not re-encode to itself" % tag)
        if c not in (1, 2):
            errors.append("%s: chain %d holds no field this tool burns" % (tag, c))
        if (c, b) in seen_blocks:
            errors.append("%s: second record for chain %d block %d" % (tag, c, b))
        seen_blocks.add((c, b))
        if (c, b) not in base:
            errors.append("%s: no FF row holds a record for chain %d block %d, so its other bits are unknown"
                          % (tag, c, b))
        if rec["old"] != base.get((c, b), 0):
            errors.append("%s: planned old value %#06x is not the replayed %#06x" % (tag, rec["old"], base.get((c, b), 0)))
        if d == base.get((c, b), 0):
            errors.append("%s: the record changes nothing" % tag)
        active_order = ALL_GROUP_ORDER if red_in_groups else GROUP_ORDER
        gs = record_groups(c, b, base.get((c, b), 0), d, include_red=bool(red_in_groups))
        g = None
        if gs is None:
            errors.append("%s: changes a bit that belongs to no field this tool burns" % tag)
        elif gs - set(groups):
            unplanned = sorted(gs - set(groups))
            if any(x in EXTENDED_GROUPS for x in unplanned):
                errors.append("%s: changes the %s group, which is not in the plan's groups (belongs to no field enabled by this plan)"
                              % (tag, ", ".join(unplanned)))
            else:
                errors.append("%s: changes the %s group, which is not in the plan's groups" % (tag, ", ".join(unplanned)))
        elif gs:
            g = min(gs, key=active_order.index)
        for bitn in range(16):
            if ((base.get((c, b), 0) ^ d) >> bitn) & 1:
                f = BIT_OWNER.get((c, b * 16 + bitn)) or (RED_BIT_OWNER.get((c, b * 16 + bitn)) if red_in_groups else None)
                if f is not None and f.key not in rec["fields"]:
                    errors.append("%s: changes bit %d of %s but does not list that field" % (tag, bitn, f.name))
        order.append((g, c, b))
        after[(c, b)] = d
        merged[row] = word

    # Lab order: compute, memory, PCIe, then extended/red groups; block 8 last in compute, block 19 last in memory.
    active_order_final = ALL_GROUP_ORDER if red_in_groups else GROUP_ORDER
    gi = [active_order_final.index(g) for g, _, _ in order if g in active_order_final]
    if gi != sorted(gi):
        errors.append("records are not in the lab's order (%s)" % ", ".join(active_order_final))
    for g, last in LAST_BLOCK.items():
        inside = [(c, b) for gg, c, b in order if gg == g]
        if last in inside and inside[-1] != last:
            errors.append("chain %d block %d must be the last %s record" % (last[0], last[1], g))
    pcie = [(c, b) for gg, c, b in order if gg == "pcie"]
    if pcie != sorted(pcie):
        errors.append("PCIe records must go in block order (39, 47, 49): the boot-generation disables (block 49) last")

    if errors:
        return {"errors": errors, "warnings": warnings}

    rep, bit5b = replay(merged)
    if bit5b is not None:
        errors.append("the snapshot plus the plan stops at row %d (bit 5)" % bit5b)
        return {"errors": errors, "warnings": warnings}
    for k in set(rep) | set(after):
        if rep.get(k) != after.get(k):
            errors.append("chain %d block %d: replaying the rows and applying the plan disagree" % k)
    active_keep = [
        f for f in KEEP_FIELDS
        if not (
            (f.key == "keep_nvlink" and "nvlink" in groups)
            or (f.key == "keep_devida" and "a100_devid" in groups)
            or (f.key == "keep_devidb" and "a100_devid" in groups and plan.get("include_devidb", True))
        )
    ]
    check_fields = FIELDS + (RED_FIELDS if red_in_groups else []) + active_keep
    before_check = decode_fields(base, check_fields)
    final = decode_fields(rep, check_fields)
    for f in check_fields:
        if f.key in want:
            if final[f.key] != want[f.key]:
                errors.append("%s: after the plan it decodes to %#x, target %#x" % (f.name, final[f.key], want[f.key]))
        elif final[f.key] != before_check[f.key]:
            errors.append("%s changes (%#x to %#x) but is not planned" % (f.name, before_check[f.key], final[f.key]))
    if "speed_select" in groups and (2, 79) in rep and (2, 79) in base:
        if (rep[(2, 79)] & 0xFF00) != (base[(2, 79)] & 0xFF00):
            errors.append("C2/O79 upper byte [15:8] changed (%#06x -> %#06x); die-private calibration bits must be preserved"
                          % (base[(2, 79)], rep[(2, 79)]))
    delta = magic_from_blocks(base) ^ magic_from_blocks(rep)
    if delta & ~((1 << 25) if "pcie" in groups else 0):
        errors.append("PCIE_MAGIC_BITS_D would change outside bit 25")
    for g in range(TOTAL_GPC):
        if not (final["gpc_disable"] >> g) & 1:
            if final["tpc_gpc%d_disable" % g] & 0xFF == 0xFF:
                errors.append("GPC %d stays on with all 8 TPCs off" % g)
            if (final["pes_disable"] >> (3 * g)) & 7 == 7:
                errors.append("GPC %d stays on with all 3 PES off" % g)
    if mem_changes and not errors:
        pe = pair_expand(final["fbp_disable"])
        for k in ("fbio_disable", "fbpa_disable", "rop_l2_disable"):
            if final[k] != pe:
                errors.append("%s after the plan is %#x, not the pair expansion %#x of the FBP mask"
                              % (BY_KEY[k].name, final[k], pe))
    for f in FLOORSWEEP:
        if f.key in want and final[f.key] & defective[f.defect_key] != defective[f.defect_key]:
            errors.append("%s: would enable a unit marked defective" % f.name)
    if "sys_pipe_disable" in want and (final["sys_pipe_disable"] & 1) and not (regs.get("OPT_SYS_PIPE_DEFECTIVE", 0) & 1):
        errors.append("OPT_SYS_PIPE_DISABLE: would disable primary SYS_PIPE 0 (bit 0) when not defective (sys_pipe %#x, def %#x)"
                      % (final["sys_pipe_disable"], regs.get("OPT_SYS_PIPE_DEFECTIVE", 0)))

    remaining = FF_ROW_MAX - max(max_used, prev_row)
    if "a100_devid" in groups and remaining < DEVID_MIN_BLANK_ROWS:
        errors.append("a100_devid refused: only %d blank FF row(s) remain before row 488 after planning (minimum %d required)"
                      % (remaining, DEVID_MIN_BLANK_ROWS))
    if remaining < RESERVE_ROWS:
        warnings.append("only %d blank FF rows remain after the plan; the lab keeps %d for corrections"
                        % (remaining, RESERVE_ROWS))
    gaps = [r for r in range(FF_ROW_MIN, max_used) if rows[r] == 0]
    if gaps:
        warnings.append("%d blank row(s) sit before the last used row %d" % (len(gaps), max_used))
    summary = {
        "records": len(plan["records"]),
        "column_writes": len(col_writes),
        "first_row": plan["records"][0]["row"] if plan["records"] else None,
        "last_row": prev_row if plan["records"] else None,
        "rows_left": remaining,
        "sm_ceiling_before": sm_count(current), "sm_ceiling_after": sm_count(final),
        "fbp_before": current["fbp_disable"], "fbp_after": final["fbp_disable"],
        "gib_before": GIB_PER_FBP * (TOTAL_FBP - bin(current["fbp_disable"]).count("1")),
        "gib_after": GIB_PER_FBP * (TOTAL_FBP - bin(final["fbp_disable"]).count("1")),
        "pcie_before": {f.key: current[f.key] for f in PCIE}, "pcie_after": {f.key: final[f.key] for f in PCIE},
        "sys_pipe_before": current["sys_pipe_disable"], "sys_pipe_after": final["sys_pipe_disable"],
        "nvdec_before": current["nvdec_disable"], "nvdec_after": final["nvdec_disable"],
        "nvjpg_ofa_before": (current["nvjpg_ofa_bit146"], current["nvjpg_ofa_bit371"]),
        "nvjpg_ofa_after": (final["nvjpg_ofa_bit146"], final["nvjpg_ofa_bit371"]),
    }
    return {"errors": errors, "warnings": warnings, "current": current, "final": final, "summary": summary,
            "after_rows": merged}


def describe(plan: dict, result: dict, done=(), partial=None, col_done=()) -> list:
    """Human lines for the confirmation screen. done: rows already on the card; partial: a half-programmed row."""
    out = []
    col_done_set = set(col_done or ())
    for i, cw in enumerate(plan.get("column_writes") or ()):
        note = "   (already set on card)" if i in col_done_set else "   <- ONE-SHOT COLUMN (delta-only)"
        out.append("  C%d. row %3d  delta %#010x  bit %2d  %#010x -> %#010x  %s (%s)%s"
                   % (i + 1, cw["row"], cw["delta_mask"], cw["bit"], cw["before"], cw["after"],
                      cw["group"], cw["name"], note))
    first = None
    for i, r in enumerate(plan["records"]):
        if r["row"] in done:
            note = "   (already on the card)"
        elif r["row"] == partial:
            first = r["row"]
            note = "   <- half-programmed: complete it (this row only)"
        elif first is None:
            first = r["row"]
            note = "   <- test row" if not done else "   <- next"
        else:
            note = ""
        out.append("  %2d. row %3d  %#010x  chain %d block %2d  %#06x -> %#06x  %s%s"
                   % (i + 1, r["row"], r["word"], r["chain"], r["block"], r["old"], r["new"], ",".join(r["fields"]),
                      note))
    s = result.get("summary")
    if s:
        out.append("  SM ceiling %d -> %d; FBP mask %#05x -> %#05x (%d GB -> %d GB); FF rows left after: %d"
                   % (s["sm_ceiling_before"], s["sm_ceiling_after"], s["fbp_before"], s["fbp_after"],
                      s["gib_before"], s["gib_after"], s["rows_left"]))
        out.append("  PCIe disable bits: " + ", ".join("%s %d -> %d" % (k, s["pcie_before"][k], s["pcie_after"][k])
                                                       for k in s["pcie_before"]))
        if "sys_pipe" in plan["groups"] and "sys_pipe_before" in s:
            sb, sa = s["sys_pipe_before"], s["sys_pipe_after"]
            out.append("  MIG SYS_PIPE_DISABLE 0x%02x -> 0x%02x (%d -> %d pipes)"
                       % (sb, sa, 8 - bin(sb & 0xFF).count("1"), 8 - bin(sa & 0xFF).count("1")))
        if "nvdec" in plan["groups"] and "nvdec_before" in s:
            nb, na = s["nvdec_before"], s["nvdec_after"]
            out.append("  NVDEC_DISABLE 0x%02x -> 0x%02x (%d -> %d engines)"
                       % (nb, na, 5 - bin(nb & 0x1F).count("1"), 5 - bin(na & 0x1F).count("1")))
        if "nvjpg_ofa" in plan["groups"] and "nvjpg_ofa_before" in s:
            jb, ja = s["nvjpg_ofa_before"], s["nvjpg_ofa_after"]
            out.append("  NVJPG/OFA bits 146,371: (%d, %d) -> (%d, %d)" % (jb[0], jb[1], ja[0], ja[1]))
    return out
