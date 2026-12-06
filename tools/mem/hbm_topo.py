#!/usr/bin/env python3
"""Read-only GA100 HBM2e physical stack topology decoder (`cimp mem topo`).

Maps GA100 memory floorsweep registers (FBP_DISABLE, FBP_DEFECTIVE, FBPA_DISABLE /
FBP_R_820368, FBPA_DEFECTIVE, FBIO_DISABLE, FBIO_DEFECTIVE, ROP_L2_DISABLE,
ROP_L2_DEFECTIVE) onto the 6 physical HBM2e stack sites (Site 0..5, 2 FBPs =
16 GiB per site on 8 GiB/FBP dies, 12 FBPs = 96 GiB physical).

Pure Python standard library; strictly read-only (never touches hardware or fuses).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Any

TOPO_SCHEMA = "cimp.mem.topo.v1"

# GA100 physical HBM2e stack sites (Site 0..5 -> 2 FBPs / 4 FBPAs each).
# West edge: Sites 0, 1, 2; East edge: Sites 3, 4, 5.
GA100_HBM_SITES: tuple[dict[str, Any], ...] = (
    {"site": 0, "name": "Site 0", "code": "HBM_A", "side": "West", "pos": "Bottom", "fbps": (0, 2)},
    {"site": 1, "name": "Site 1", "code": "HBM_B", "side": "West", "pos": "Mid",    "fbps": (1, 4)},
    {"site": 2, "name": "Site 2", "code": "HBM_C", "side": "West", "pos": "Top",    "fbps": (3, 5)},
    {"site": 3, "name": "Site 3", "code": "HBM_D", "side": "East", "pos": "Bottom", "fbps": (7, 9)},
    {"site": 4, "name": "Site 4", "code": "HBM_E", "side": "East", "pos": "Mid",    "fbps": (6, 11)},
    {"site": 5, "name": "Site 5", "code": "HBM_F", "side": "East", "pos": "Top",    "fbps": (8, 10)},
)

FBP_TO_SITE: dict[int, int] = {}
for _s in GA100_HBM_SITES:
    for _fbp in _s["fbps"]:
        FBP_TO_SITE[_fbp] = int(_s["site"])

TOTAL_FBPS = 12
TOTAL_SITES = 6
MASK_12_MAX = (1 << 12) - 1
MASK_24_MAX = (1 << 24) - 1

VALID_FBP_STATES = frozenset({"ACTIVE", "DEFECTIVE", "HARVESTED_UNLOCKABLE"})
VALID_STACK_STATES = frozenset({"ACTIVE", "DEFECTIVE", "HARVESTED_UNLOCKABLE", "PARTIAL_STACK"})


def pair_expand(mask12: int) -> int:
    """Expand a 12-bit FBP mask to its 24-bit pair mask (2 bits per FBP: 3 << 2n)."""
    if not isinstance(mask12, int) or isinstance(mask12, bool) or mask12 < 0 or mask12 > MASK_12_MAX:
        raise ValueError("FBP mask out of 12-bit range (0..0xfff): %r" % (mask12,))
    out = 0
    for n in range(TOTAL_FBPS):
        if (mask12 >> n) & 1:
            out |= 3 << (2 * n)
    return out


def parse_mask(raw: Any, bits: int, name: str) -> int:
    """Parse an integer or hex/decimal string mask and enforce 0 <= val < (1 << bits)."""
    if raw is None or isinstance(raw, bool):
        raise ValueError("%s: missing or invalid mask value %r" % (name, raw))
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        txt = raw.strip()
        if not txt:
            raise ValueError("%s: empty mask string" % name)
        try:
            val = int(txt, 0)
        except ValueError as exc:
            raise ValueError("%s: invalid integer/hex mask %r" % (name, raw)) from exc
    else:
        raise ValueError("%s: unsupported mask type %s" % (name, type(raw).__name__))
    max_val = (1 << bits) - 1
    if val < 0 or val > max_val:
        raise ValueError("%s: value %#x outside %d-bit mask range (0..%#x)" % (name, val, bits, max_val))
    return val


def _parse_opt_mask(raw: Any, bits: int, name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, str) and not raw.strip():
        return None
    return parse_mask(raw, bits, name)


def _classify_fbp(is_dis: bool, is_def: bool) -> str:
    if is_def:
        return "DEFECTIVE"
    if is_dis:
        return "HARVESTED_UNLOCKABLE"
    return "ACTIVE"


def _classify_stack(state_a: str, state_b: str) -> str:
    if state_a == state_b:
        return state_a
    return "PARTIAL_STACK"


def _even_odd_counts(mask12: int) -> tuple[int, int]:
    even = sum(1 for n in range(0, TOTAL_FBPS, 2) if (mask12 >> n) & 1)
    odd = sum(1 for n in range(1, TOTAL_FBPS, 2) if (mask12 >> n) & 1)
    return even, odd


def decode_hbm_topology(
    *,
    fbp_disable: Any,
    fbp_defective: Any,
    fbpa_disable: Any = None,
    fbpa_defective: Any = None,
    fbio_disable: Any = None,
    fbio_defective: Any = None,
    rop_l2_disable: Any = None,
    rop_l2_defective: Any = None,
    fbp_status: Any = None,
    gib_per_fbp: int = 8,
    card_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Decode GA100 FBP/FBPA/FBIO/ROP_L2 masks onto the 6 physical HBM2e stacks."""
    if not isinstance(gib_per_fbp, int) or isinstance(gib_per_fbp, bool) or gib_per_fbp not in (4, 8):
        raise ValueError("gib_per_fbp must be 4 (10 GB/48 GiB SKU) or 8 (8 GB/80 GiB SKU), got %r" % (gib_per_fbp,))

    m_fbp_dis = parse_mask(fbp_disable, 12, "FBP_DISABLE")
    m_fbp_def = parse_mask(fbp_defective, 12, "FBP_DEFECTIVE")
    m_fbp_st = _parse_opt_mask(fbp_status, 12, "FBP_STATUS")
    m_fbpa_dis = _parse_opt_mask(fbpa_disable, 24, "FBPA_DISABLE")
    m_fbpa_def = _parse_opt_mask(fbpa_defective, 24, "FBPA_DEFECTIVE")
    m_fbio_dis = _parse_opt_mask(fbio_disable, 24, "FBIO_DISABLE")
    m_fbio_def = _parse_opt_mask(fbio_defective, 24, "FBIO_DEFECTIVE")
    m_rop_dis = _parse_opt_mask(rop_l2_disable, 24, "ROP_L2_DISABLE")
    m_rop_def = _parse_opt_mask(rop_l2_defective, 24, "ROP_L2_DEFECTIVE")

    warnings: list[str] = []
    pair_dis = pair_expand(m_fbp_dis)
    pair_def = pair_expand(m_fbp_def)

    def_not_dis = m_fbp_def & ~m_fbp_dis
    if def_not_dis:
        bad_list = [n for n in range(TOTAL_FBPS) if (def_not_dis >> n) & 1]
        warnings.append(
            "FBP_DEFECTIVE (%#05x) marks FBP(s) %s defective while FBP_DISABLE (%#05x) leaves them enabled."
            % (m_fbp_def, bad_list, m_fbp_dis)
        )

    if m_fbp_st is not None and m_fbp_st != m_fbp_dis:
        warnings.append(
            "FBP_STATUS (%#05x) differs from FBP_DISABLE (%#05x)." % (m_fbp_st, m_fbp_dis)
        )

    pair_consistent = True
    for rname, val, exp in (
        ("FBPA_DISABLE", m_fbpa_dis, pair_dis),
        ("FBIO_DISABLE", m_fbio_dis, pair_dis),
        ("ROP_L2_DISABLE", m_rop_dis, pair_dis),
        ("FBPA_DEFECTIVE", m_fbpa_def, pair_def),
        ("FBIO_DEFECTIVE", m_fbio_def, pair_def),
        ("ROP_L2_DEFECTIVE", m_rop_def, pair_def),
    ):
        if val is not None and val != exp:
            pair_consistent = False
            warnings.append(
                "%s (%#08x) disagrees with pair_expand (%#08x)." % (rname, val, exp)
            )

    fbps: list[dict[str, Any]] = []
    for n in range(TOTAL_FBPS):
        is_dis = bool((m_fbp_dis >> n) & 1)
        is_def = bool((m_fbp_def >> n) & 1)
        state = _classify_fbp(is_dis, is_def)
        shift = 2 * n
        fbp_entry: dict[str, Any] = {
            "fbp": n,
            "site": FBP_TO_SITE[n],
            "parity": "even" if (n % 2 == 0) else "odd",
            "state": state,
            "disabled": is_dis,
            "defective": is_def,
            "defective_enabled_anomaly": bool(is_def and not is_dis),
            "gib": gib_per_fbp if state == "ACTIVE" else 0,
            "potential_gib": 0 if is_def else gib_per_fbp,
            "fbpas": [shift, shift + 1],
            "ltcs": [shift, shift + 1],
            "submasks": {
                "fbpa_disable": ((m_fbpa_dis >> shift) & 3) if m_fbpa_dis is not None else None,
                "fbpa_defective": ((m_fbpa_def >> shift) & 3) if m_fbpa_def is not None else None,
                "fbio_disable": ((m_fbio_dis >> shift) & 3) if m_fbio_dis is not None else None,
                "fbio_defective": ((m_fbio_def >> shift) & 3) if m_fbio_def is not None else None,
                "rop_l2_disable": ((m_rop_dis >> shift) & 3) if m_rop_dis is not None else None,
                "rop_l2_defective": ((m_rop_def >> shift) & 3) if m_rop_def is not None else None,
            },
        }
        fbps.append(fbp_entry)

    stacks: list[dict[str, Any]] = []
    for sdef in GA100_HBM_SITES:
        fa, fb = sdef["fbps"]
        ea, eb = fbps[fa], fbps[fb]
        st = _classify_stack(ea["state"], eb["state"])
        fbp_mask = (1 << fa) | (1 << fb)
        stacks.append({
            "site": sdef["site"],
            "name": sdef["name"],
            "code": sdef["code"],
            "side": sdef["side"],
            "pos": sdef["pos"],
            "fbps": [fa, fb],
            "fbpas": [2 * fa, 2 * fa + 1, 2 * fb, 2 * fb + 1],
            "fbp_mask": "0x%03x" % fbp_mask,
            "state": st,
            "fbp_states": {str(fa): ea["state"], str(fb): eb["state"]},
            "active_fbp_count": int(ea["state"] == "ACTIVE") + int(eb["state"] == "ACTIVE"),
            "defective_fbp_count": int(ea["state"] == "DEFECTIVE") + int(eb["state"] == "DEFECTIVE"),
            "harvested_fbp_count": int(ea["state"] == "HARVESTED_UNLOCKABLE") + int(eb["state"] == "HARVESTED_UNLOCKABLE"),
            "active_gib": ea["gib"] + eb["gib"],
            "ceiling_gib": ea["potential_gib"] + eb["potential_gib"],
            "physical_gib": 2 * gib_per_fbp,
        })

    active_fbps = [e["fbp"] for e in fbps if e["state"] == "ACTIVE"]
    defective_fbps = [e["fbp"] for e in fbps if e["state"] == "DEFECTIVE"]
    harvested_fbps = [e["fbp"] for e in fbps if e["state"] == "HARVESTED_UNLOCKABLE"]

    active_gib = len(active_fbps) * gib_per_fbp
    ceiling_fbp_count = TOTAL_FBPS - len(defective_fbps)
    unlock_ceiling_gib = ceiling_fbp_count * gib_per_fbp
    physical_max_gib = TOTAL_FBPS * gib_per_fbp
    unlockable_gib = len(harvested_fbps) * gib_per_fbp

    even_dis, odd_dis = _even_odd_counts(m_fbp_dis)
    even_def, odd_def = _even_odd_counts(m_fbp_def)
    even_odd_balanced_now = even_dis == odd_dis
    even_odd_balanced_ceiling = even_def == odd_def

    if not even_odd_balanced_now:
        warnings.append(
            "Current FBP_DISABLE (%#05x) has unbalanced even/odd FBPs (%d even, %d odd disabled); GA100 GFW expects symmetric even/odd pairs."
            % (m_fbp_dis, even_dis, odd_dis)
        )
    if not even_odd_balanced_ceiling:
        warnings.append(
            "FBP_DEFECTIVE (%#05x) has unbalanced even/odd FBPs (%d even, %d odd defective)."
            % (m_fbp_def, even_def, odd_def)
        )

    stack_counts = {k: sum(1 for st in stacks if st["state"] == k) for k in sorted(VALID_STACK_STATES)}

    return {
        "schema": TOPO_SCHEMA,
        "read_only": True,
        "card_meta": dict(card_meta or {}),
        "gib_per_fbp": gib_per_fbp,
        "registers": {
            "FBP_DISABLE": "0x%03x" % m_fbp_dis,
            "FBP_DEFECTIVE": "0x%03x" % m_fbp_def,
            "FBP_STATUS": ("0x%03x" % m_fbp_st) if m_fbp_st is not None else None,
            "FBPA_DISABLE": ("0x%06x" % m_fbpa_dis) if m_fbpa_dis is not None else None,
            "FBPA_DEFECTIVE": ("0x%06x" % m_fbpa_def) if m_fbpa_def is not None else None,
            "FBIO_DISABLE": ("0x%06x" % m_fbio_dis) if m_fbio_dis is not None else None,
            "FBIO_DEFECTIVE": ("0x%06x" % m_fbio_def) if m_fbio_def is not None else None,
            "ROP_L2_DISABLE": ("0x%06x" % m_rop_dis) if m_rop_dis is not None else None,
            "ROP_L2_DEFECTIVE": ("0x%06x" % m_rop_def) if m_rop_def is not None else None,
            "expected_pair_disable": "0x%06x" % pair_dis,
            "expected_pair_defective": "0x%06x" % pair_def,
        },
        "summary": {
            "active_fbp_count": len(active_fbps),
            "defective_fbp_count": len(defective_fbps),
            "harvested_fbp_count": len(harvested_fbps),
            "ceiling_fbp_count": ceiling_fbp_count,
            "active_fbps": active_fbps,
            "defective_fbps": defective_fbps,
            "harvested_fbps": harvested_fbps,
            "active_gib": active_gib,
            "unlock_ceiling_gib": unlock_ceiling_gib,
            "unlockable_gib": unlockable_gib,
            "physical_max_gib": physical_max_gib,
            "unlock_eligible_80g": bool(gib_per_fbp == 8 and ceiling_fbp_count == 10),
            "already_at_ceiling": bool(len(harvested_fbps) == 0 and not def_not_dis),
            "pair_rule_consistent": pair_consistent,
            "even_odd_balanced_now": even_odd_balanced_now,
            "even_odd_balanced_ceiling": even_odd_balanced_ceiling,
            "stack_counts": stack_counts,
        },
        "fbps": fbps,
        "stacks": stacks,
        "warnings": warnings,
    }


def _die_id_sha256_from_rows(rows: Any) -> str | None:
    if not isinstance(rows, list) or len(rows) < 16:
        return None
    words: list[int] = []
    for r in range(8, 16):
        v = rows[r]
        try:
            words.append(int(v, 0) if isinstance(v, str) else int(v))
        except (TypeError, ValueError):
            return None
    blob = ",".join("%08x" % (w & 0xFFFFFFFF) for w in words).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def decode_snapshot_dict(snap: dict[str, Any], *, gib_per_fbp: int | None = None) -> dict[str, Any]:
    """Decode GA100 HBM topology from an in-memory vfi_snap.py JSON dictionary."""
    if not isinstance(snap, dict):
        raise ValueError("snapshot root must be a JSON object")
    regs = snap.get("regs")
    if not isinstance(regs, dict):
        raise ValueError("snapshot missing regs dictionary")
    if "FBP_DISABLE" not in regs or "FBP_DEFECTIVE" not in regs:
        raise ValueError("snapshot missing required FBP_DISABLE or FBP_DEFECTIVE register")

    auto_gib = gib_per_fbp
    devida_raw = regs.get("DEVIDA")
    devida_val: int | None = None
    if devida_raw is not None:
        try:
            devida_val = int(devida_raw, 0) if isinstance(devida_raw, str) else int(devida_raw)
        except (TypeError, ValueError):
            devida_val = None
    if auto_gib is None:
        auto_gib = 4 if devida_val == 0x2082 else 8

    meta: dict[str, Any] = {}
    if snap.get("bdf"):
        meta["bdf"] = str(snap["bdf"])
    if devida_val is not None:
        meta["devida"] = "0x%04x" % devida_val
    die_sha = _die_id_sha256_from_rows(snap.get("rows"))
    if die_sha:
        meta["die_id_sha256"] = die_sha

    return decode_hbm_topology(
        fbp_disable=regs.get("FBP_DISABLE"),
        fbp_defective=regs.get("FBP_DEFECTIVE"),
        fbpa_disable=regs.get("FBP_R_820368", regs.get("FBPA_DISABLE")),
        fbpa_defective=regs.get("FBPA_DEFECTIVE"),
        fbio_disable=regs.get("FBIO_DISABLE"),
        fbio_defective=regs.get("FBIO_DEFECTIVE"),
        rop_l2_disable=regs.get("ROP_L2_DISABLE"),
        rop_l2_defective=regs.get("ROP_L2_DEFECTIVE"),
        fbp_status=regs.get("FBP_STATUS"),
        gib_per_fbp=auto_gib,
        card_meta=meta,
    )


def load_snapshot_topo(path: str, *, gib_per_fbp: int | None = None) -> dict[str, Any]:
    """Read a vfi_snap.py JSON file and decode its GA100 HBM physical stack topology."""
    if not path or not os.path.isfile(path):
        raise FileNotFoundError("snapshot file not found: %s" % path)
    with open(path, "r", encoding="utf-8") as fh:
        snap = json.load(fh)
    topo = decode_snapshot_dict(snap, gib_per_fbp=gib_per_fbp)
    topo["card_meta"]["snapshot_path"] = os.path.basename(path)
    return topo


def _short_state(state: str) -> str:
    return {
        "ACTIVE": "ACTIVE",
        "DEFECTIVE": "DEFECTIVE",
        "HARVESTED_UNLOCKABLE": "HARVESTED",
        "PARTIAL_STACK": "PARTIAL",
    }.get(state, state)


def _fbp_tag(fbp_num: int, state: str) -> str:
    code = {"ACTIVE": "ON", "DEFECTIVE": "DEF", "HARVESTED_UNLOCKABLE": "HARV"}.get(state, "?")
    return "F%02d:%s" % (fbp_num, code)


def format_topo_lines(topo: dict[str, Any]) -> list[str]:
    """Render a clean ASCII GA100 6-site HBM2e stack diagram and status table."""
    s = topo["summary"]
    r = topo["registers"]
    meta = topo.get("card_meta") or {}
    stacks = topo["stacks"]
    by_site = {st["site"]: st for st in stacks}

    lines: list[str] = []
    hdr_bits = ["GA100 HBM2e Physical Stack Topology (read-only)"]
    if meta.get("devida"):
        hdr_bits.append("DEVIDA=%s" % meta["devida"])
    if meta.get("die_id_sha256"):
        hdr_bits.append("die=%s" % meta["die_id_sha256"][:12])
    lines.append(" | ".join(hdr_bits))
    lines.append(
        "Capacity: Active %d GiB (%d/12 FBPs) | Unlock ceiling %d GiB (%d/12 FBPs) | Physical max %d GiB (%d GiB/FBP)"
        % (
            s["active_gib"],
            s["active_fbp_count"],
            s["unlock_ceiling_gib"],
            s["ceiling_fbp_count"],
            s["physical_max_gib"],
            topo["gib_per_fbp"],
        )
    )
    lines.append(
        "Masks: FBP_DIS=%s  FBP_DEF=%s  pair_ok=%s  even/odd_balanced=%s"
        % (
            r["FBP_DISABLE"],
            r["FBP_DEFECTIVE"],
            "YES" if s["pair_rule_consistent"] else "NO",
            "YES" if s["even_odd_balanced_now"] else "NO",
        )
    )
    if s["harvested_fbps"]:
        lines.append(
            "Unlockable harvested FBPs: %s (+%d GiB available via 80 GiB FBP unlock)"
            % (s["harvested_fbps"], s["unlockable_gib"])
        )
    elif s["already_at_ceiling"]:
        lines.append("Harvested FBPs: none (card is already at its non-defective FBP ceiling)")
    lines.append("")

    # Compact side-by-side West vs Die vs East ASCII layout (sites ordered Top -> Mid -> Bottom).
    lines.append("Physical Die Layout (6 HBM2e Stacks, 2 FBPs = %d GiB per stack):" % (2 * topo["gib_per_fbp"]))
    lines.append("  West Stacks (HBM_C/B/A)                GA100 Die                East Stacks (HBM_F/E/D)")
    lines.append("  +----------------------------------+   +-----------+   +----------------------------------+")
    row_pairs = ((2, 5, "   Top   "), (1, 4, "  GA100  "), (0, 3, " Bottom  "))
    for w_idx, e_idx, mid_txt in row_pairs:
        ws = by_site[w_idx]
        es = by_site[e_idx]
        wa, wb = ws["fbps"]
        ea, eb = es["fbps"]
        w_txt = "S%d %-9s %s %s" % (
            w_idx, _short_state(ws["state"]), _fbp_tag(wa, ws["fbp_states"][str(wa)]), _fbp_tag(wb, ws["fbp_states"][str(wb)])
        )
        e_txt = "S%d %-9s %s %s" % (
            e_idx, _short_state(es["state"]), _fbp_tag(ea, es["fbp_states"][str(ea)]), _fbp_tag(eb, es["fbp_states"][str(eb)])
        )
        lines.append("  | %-32s |===| %9s |===| %-32s |" % (w_txt[:32], mid_txt[:9], e_txt[:32]))
    lines.append("  +----------------------------------+   +-----------+   +----------------------------------+")
    lines.append("")

    # Per-site table
    lines.append("Site   Code   Side/Pos     FBPs     FBPAs          Active/Ceil  Status")
    lines.append("-" * 82)
    for st in stacks:
        fa, fb = st["fbps"]
        fbp_str = "%d,%d" % (fa, fb)
        fbpa_str = ",".join(str(x) for x in st["fbpas"])
        cap_str = "%2d / %2d GiB" % (st["active_gib"], st["ceiling_gib"])
        detail = st["state"]
        if st["state"] == "PARTIAL_STACK":
            detail = "PARTIAL_STACK (FBP%d=%s, FBP%d=%s)" % (
                fa, _short_state(st["fbp_states"][str(fa)]), fb, _short_state(st["fbp_states"][str(fb)])
            )
        lines.append(
            "Site %d %-6s %-12s %-8s %-14s %-12s %s"
            % (st["site"], st["code"], "%s/%s" % (st["side"], st["pos"]), fbp_str, fbpa_str, cap_str, detail)
        )

    if topo["warnings"]:
        lines.append("")
        lines.append("Warnings:")
        for w in topo["warnings"]:
            lines.append("  [!] %s" % w)

    return lines


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="cimp mem topo",
        description="Read-only GA100 HBM2e 6-stack physical topology decoder from a vfi_snap.py snapshot or explicit hex masks.",
    )
    ap.add_argument("snapshot", nargs="?", default="", help="optional path to a vfi_snap.py JSON snapshot")
    ap.add_argument("--snapshot", dest="snapshot_opt", default="", help="alias for positional SNAPSHOT path")
    ap.add_argument("--fbp-disable", default=None, help="12-bit FBP_DISABLE hex mask (e.g. 0x852 or 0x840)")
    ap.add_argument("--fbp-defective", default=None, help="12-bit FBP_DEFECTIVE hex mask (e.g. 0x840, 0x009, 0x024)")
    ap.add_argument("--fbp-status", default=None, help="optional 12-bit FBP_STATUS hex mask")
    ap.add_argument("--fbpa-disable", default=None, help="optional 24-bit FBPA_DISABLE (FBP_R_820368) hex mask")
    ap.add_argument("--fbpa-defective", default=None, help="optional 24-bit FBPA_DEFECTIVE hex mask")
    ap.add_argument("--fbio-disable", default=None, help="optional 24-bit FBIO_DISABLE hex mask")
    ap.add_argument("--fbio-defective", default=None, help="optional 24-bit FBIO_DEFECTIVE hex mask")
    ap.add_argument("--rop-l2-disable", default=None, help="optional 24-bit ROP_L2_DISABLE hex mask")
    ap.add_argument("--rop-l2-defective", default=None, help="optional 24-bit ROP_L2_DEFECTIVE hex mask")
    ap.add_argument("--gib-per-fbp", type=int, choices=(4, 8), default=None, help="GiB per active FBP (8 for 8 GB/80 GiB cards, 4 for 10 GB/48 GiB cards)")
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON topology report")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    try:
        if a.snapshot and a.snapshot_opt:
            raise ValueError("pass either positional SNAPSHOT or --snapshot PATH, not both")
        snap_arg = a.snapshot or a.snapshot_opt
        if snap_arg:
            topo = load_snapshot_topo(snap_arg, gib_per_fbp=a.gib_per_fbp)
            # Allow explicit CLI overrides only if none were passed, otherwise refuse ambiguity.
            explicit_any = any(
                x is not None
                for x in (
                    a.fbp_disable, a.fbp_defective, a.fbp_status,
                    a.fbpa_disable, a.fbpa_defective,
                    a.fbio_disable, a.fbio_defective,
                    a.rop_l2_disable, a.rop_l2_defective,
                )
            )
            if explicit_any:
                raise ValueError("cannot combine a snapshot path with explicit --fbp-*/--fbpa-*/--fbio-*/--rop-l2-* flags")
        else:
            if a.fbp_disable is None or a.fbp_defective is None:
                ap.error("provide either a SNAPSHOT JSON path or both --fbp-disable and --fbp-defective")
            topo = decode_hbm_topology(
                fbp_disable=a.fbp_disable,
                fbp_defective=a.fbp_defective,
                fbp_status=a.fbp_status,
                fbpa_disable=a.fbpa_disable,
                fbpa_defective=a.fbpa_defective,
                fbio_disable=a.fbio_disable,
                fbio_defective=a.fbio_defective,
                rop_l2_disable=a.rop_l2_disable,
                rop_l2_defective=a.rop_l2_defective,
                gib_per_fbp=a.gib_per_fbp if a.gib_per_fbp is not None else 8,
            )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps(topo, indent=2, sort_keys=True))
    else:
        for ln in format_topo_lines(topo):
            print(ln)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
