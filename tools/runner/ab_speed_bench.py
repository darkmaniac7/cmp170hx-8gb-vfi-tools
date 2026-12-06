#!/usr/bin/env python3
"""Head-to-head A/B speed benchmark for CiMP default vs --fast-shot mode.

Runs N NO_ON_HOLD=1 shots in default mode vs --fast-shot mode on the same card/boot
(or parses two existing logs / adaptive.jsonl files offline with --parse-logs) and
prints a side-by-side timing breakdown table:
  status, rc, shots, wall_s, wall shots/sec, active shots/sec, median ms/shot,
  p95 ms/shot, t_glitch_ms, t_vrm_ms, t_restore_ms, t_classify_ms, early_closed,
  holds, poisons, lost.

Fail-closed invariants:
  - Stops immediately before launching another arm on ANY protected hold
    (goldilocks, partial, dsov0_unconfirmed, dsov0_mistimed, rc 13/15/19, or hold
    log markers), non-zero exit code, incomplete shot count, within-arm boot_id
    contradiction, missing boot_id under same-boot mode, or same-boot boot_id change.
  - Enforces an independent per-invocation limit (run_shots / RUN_SHOTS = shots) on
    every arm regardless of cumulative boot ledger history.
  - Isolates retries in a reused (or unlistable) --log-dir into a brand-new unique
    subdirectory so earlier evidence is preserved untouched and stale timing files
    are never read.
  - Archived --parse-logs requires two distinct files bound to their stated arm modes
    (default fast_shot=0 vs fast-shot fast_shot=1), matching terminal shot counts,
    affirmative completion evidence, zero holds/failures, and matching boot_id under
    default same-boot mode (use --cycle-between to replay cross-boot archives).

Dry-run by default; pass --execute to invoke bootrun.sh on the bench (always NO_ON_HOLD=1).
Pure Python standard library.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import secrets
import shlex
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import fast_shot as FS  # noqa: E402


PROTECTED_HOLD_KINDS = frozenset({"goldilocks", "partial", "dsov0_unconfirmed", "dsov0_mistimed"})
PROTECTED_HOLD_RCS = frozenset({13, 15, 19})
HOLD_LOG_MARKERS = (
    ">>> GOLDILOCKS HELD",
    ">>> PARTIAL HELD",
    "PARTIAL HELD",
    "HOLD SEEN",
    "POSSIBLE_DSOV0_HOLD",
    "HOLD LINE BUT RUNNER RC",
    "dsov0_mistimed",
    "a DSOV-0 frame is held",
)

RE_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
RE_TIMING_LINE = re.compile(
    r"^TIMING\s+n=(\d+)\s+step=(\d+)\s+kind=(\S+)\s+fast_shot=(\d+)\s+early_closed=(\d+)\s+"
    r"t_glitch_ms=([0-9.]+)\s+t_vrm_ms=([0-9.]+)\s+t_restore_ms=([0-9.]+)\s+"
    r"t_classify_ms=([0-9.]+)\s+t_total_ms=([0-9.]+)\s+shots_per_sec=([0-9.]+)"
)
RE_BOOT_ID_LINE = re.compile(
    r"(?:bench\s+up\s+\S+\s+boot_id\s+|boot\s+reuse:[^\n]*\(boot_id\s+)"
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
)
RE_CYCLE_FALLBACK = re.compile(
    r"(?:^power_cycle|^IPMI\s+power|power\s+cycle\s+preflight|running\s+power\s+cycle|boot\s+reuse:\s+bench\s+GPU\s+not\s+clean|boot\s+reuse\s+refused|NOT\s+A\s+FRESH\s+BOOT)",
    re.I,
)
RE_RUNNER_RC = re.compile(r"\brunner[_ ]rc\s*[= ]\s*(\d+)\b", re.I)
RE_TERMINAL_FAIL_LINE = re.compile(
    r"^(?:STOP:|STOPPED:|TIPPED\s|PARK\s+FAILED|Traceback\s+\(most\s+recent\s+call\s+last\):|"
    r"RUNNER\s+TRANSFER\s+FAILED|PREFLIGHT\s+FAILED|IDENTITY\s+MISMATCH|DIE\s+ID\s+MISMATCH|"
    r"TEMP\s+GATE\s+FAILED|PLAN\s+SHA\s+(?:FAILED|MISMATCH)|NOT\s+A\s+FRESH\s+BOOT|glitch\s+ABORT|"
    r"########\s+RUN\s+stopped:\s+(?!GOLDILOCKS))",
    re.I,
)
RE_TEXT_COMPLETE_MARKER = re.compile(
    r"(?:sequence\s+exhausted,\s+no\s+hold\b|\brunner[_ ]rc\s*[= ]\s*0\b)",
    re.I,
)
RE_SEQ_EXHAUSTED_SHOTS = re.compile(
    r"sequence\s+exhausted,\s+no\s+hold\s*\(\s*(\d+)\s+shots?\b",
    re.I,
)
RE_TIMING_SUMMARY_SHOTS = re.compile(r"^TIMING\s+SUMMARY\s+shots=(\d+)\b")
RE_TIMING_SUMMARY_FAST = re.compile(r"^TIMING\s+SUMMARY\b[^\n]*\bfast_shot=([01])\b")
RE_TIMING_SUMMARY_EARLY = re.compile(r"^TIMING\s+SUMMARY\b[^\n]*\bearly_classify=([01])\b")


def parse_timing_records(path: str) -> list[dict]:
    """Parse per-shot timing records from either an adaptive.jsonl file or a bootrun log."""
    records: list[dict] = []
    if not path or not os.path.isfile(path):
        return records
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            ln = raw.strip()
            if not ln:
                continue
            if ln.startswith("{") and ln.endswith("}"):
                try:
                    obj = json.loads(ln)
                except ValueError:
                    continue
                if isinstance(obj, dict) and obj.get("record_type") != "summary" and "t_total_ms" in obj:
                    raw_n = obj.get("n")
                    n_val = raw_n if (isinstance(raw_n, int) and not isinstance(raw_n, bool)) else -1
                    raw_step = obj.get("step")
                    step_val = raw_step if (isinstance(raw_step, int) and not isinstance(raw_step, bool)) else -1
                    raw_fs = obj.get("fast_shot")
                    fs_val = raw_fs if isinstance(raw_fs, bool) else None
                    records.append({
                        "n": n_val,
                        "step": step_val,
                        "kind": str(obj.get("kind", "unknown")),
                        "fast_shot": fs_val,
                        "early_closed": bool(obj.get("early_closed", False)),
                        "t_glitch_ms": float(obj.get("t_glitch_ms", 0.0)),
                        "t_vrm_ms": float(obj.get("t_vrm_ms", 0.0)),
                        "t_restore_ms": float(obj.get("t_restore_ms", 0.0)),
                        "t_classify_ms": float(obj.get("t_classify_ms", 0.0)),
                        "t_total_ms": float(obj.get("t_total_ms", 0.0)),
                        "shots_per_sec": float(obj.get("shots_per_sec", 0.0)),
                    })
                continue
            m = RE_TIMING_LINE.match(ln)
            if m:
                records.append({
                    "n": int(m.group(1)),
                    "step": int(m.group(2)),
                    "kind": m.group(3),
                    "fast_shot": m.group(4) == "1",
                    "early_closed": m.group(5) == "1",
                    "t_glitch_ms": float(m.group(6)),
                    "t_vrm_ms": float(m.group(7)),
                    "t_restore_ms": float(m.group(8)),
                    "t_classify_ms": float(m.group(9)),
                    "t_total_ms": float(m.group(10)),
                    "shots_per_sec": float(m.group(11)),
                })
    return records


def extract_boot_id_info(*paths: str) -> tuple[str | None, list[str], bool]:
    """Collect ALL valid UUID boot_ids across an arm's files and require within-arm agreement.

    Returns (single_boot_id_or_none, sorted_observed_ids, conflict_flag).
    If multiple distinct boot_ids appear across launcher output, runner log, and JSONL footer,
    conflict_flag is True and single_boot_id_or_none is None (never silently 'last wins').
    """
    observed: set[str] = set()
    for p in paths:
        if not p or not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    s = raw.strip()
                    if s.startswith("{") and s.endswith("}"):
                        try:
                            obj = json.loads(s)
                            if isinstance(obj, dict) and obj.get("record_type") == "summary" and obj.get("boot_id"):
                                cand = str(obj["boot_id"]).strip().lower()
                                if RE_UUID.fullmatch(cand):
                                    observed.add(cand)
                        except ValueError:
                            pass
                    for m in RE_BOOT_ID_LINE.finditer(raw):
                        cand = m.group(1).lower()
                        if RE_UUID.fullmatch(cand):
                            observed.add(cand)
        except OSError:
            continue
    obs_list = sorted(observed)
    if len(obs_list) == 1:
        return obs_list[0], obs_list, False
    if len(obs_list) > 1:
        return None, obs_list, True
    return None, [], False


def extract_boot_id(*paths: str) -> str | None:
    """Return the unique verified boot_id UUID across paths, or None if missing or contradictory."""
    bid, _obs, _conflict = extract_boot_id_info(*paths)
    return bid


def inspect_log_terminal_status(*paths: str, shot_count: int | None = None) -> dict:
    """Inspect log/JSONL files for holds, terminal failures, exit codes, declared counts, and completion evidence."""
    saw_hold = False
    saw_fail = False
    saw_complete = False
    saw_nonzero_rc: int | None = None
    last_rc: int | None = None
    fail_detail = ""
    hold_detail = ""
    declared_shots: set[int] = set()
    declared_fast_modes: set[bool] = set()
    declared_early_modes: set[bool] = set()

    for p in paths:
        if not p or not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    s = raw.strip()
                    if not s:
                        continue
                    # Structured JSONL summary record
                    if s.startswith("{") and s.endswith("}"):
                        try:
                            obj = json.loads(s)
                        except ValueError:
                            obj = None
                        if isinstance(obj, dict) and obj.get("record_type") == "summary":
                            rc_v = obj.get("rc")
                            if isinstance(rc_v, int) and not isinstance(rc_v, bool):
                                last_rc = rc_v
                                if rc_v in PROTECTED_HOLD_RCS:
                                    saw_hold = True
                                    hold_detail = hold_detail or ("summary rc=%d" % rc_v)
                                elif rc_v != 0:
                                    saw_fail = True
                                    saw_nonzero_rc = rc_v
                                    fail_detail = fail_detail or ("summary rc=%d" % rc_v)
                            h_ct = obj.get("holds")
                            if isinstance(h_ct, int) and h_ct > 0:
                                saw_hold = True
                                hold_detail = hold_detail or ("summary holds=%d" % h_ct)
                            s_shots = obj.get("shots")
                            if isinstance(s_shots, int) and not isinstance(s_shots, bool):
                                declared_shots.add(s_shots)
                            if isinstance(obj.get("fast_shot"), bool):
                                declared_fast_modes.add(obj["fast_shot"])
                            if isinstance(obj.get("early_classify"), bool):
                                declared_early_modes.add(obj["early_classify"])
                            if obj.get("complete") is False:
                                saw_fail = True
                                fail_detail = fail_detail or "summary complete=false"
                            elif obj.get("complete") is True and rc_v == 0 and (h_ct in (None, 0)):
                                saw_complete = True
                        continue

                    for marker in HOLD_LOG_MARKERS:
                        if marker in raw:
                            saw_hold = True
                            hold_detail = hold_detail or marker
                            break

                    for m_rc in RE_RUNNER_RC.finditer(raw):
                        rc_i = int(m_rc.group(1))
                        last_rc = rc_i
                        if rc_i in PROTECTED_HOLD_RCS:
                            saw_hold = True
                            hold_detail = hold_detail or ("runner rc %d" % rc_i)
                        elif rc_i != 0:
                            saw_fail = True
                            saw_nonzero_rc = rc_i
                            fail_detail = fail_detail or ("runner rc %d" % rc_i)

                    m_seq = RE_SEQ_EXHAUSTED_SHOTS.search(raw)
                    if m_seq:
                        declared_shots.add(int(m_seq.group(1)))

                    m_ts = RE_TIMING_SUMMARY_SHOTS.match(s)
                    if m_ts:
                        declared_shots.add(int(m_ts.group(1)))
                    m_tf = RE_TIMING_SUMMARY_FAST.match(s)
                    if m_tf:
                        declared_fast_modes.add(m_tf.group(1) == "1")
                    m_te = RE_TIMING_SUMMARY_EARLY.match(s)
                    if m_te:
                        declared_early_modes.add(m_te.group(1) == "1")

                    if RE_TERMINAL_FAIL_LINE.search(s):
                        saw_fail = True
                        fail_detail = fail_detail or s[:100]

                    if RE_TEXT_COMPLETE_MARKER.search(raw):
                        saw_complete = True
        except OSError:
            continue

    count_mismatch_detail = ""
    if shot_count is not None and declared_shots:
        bad_counts = sorted(c for c in declared_shots if c != shot_count)
        if bad_counts:
            count_mismatch_detail = "declared %s shots vs %d timing rows" % (
                ",".join(str(c) for c in bad_counts),
                shot_count,
            )

    return {
        "has_hold": saw_hold,
        "has_fail": saw_fail,
        "has_count_mismatch": bool(count_mismatch_detail),
        "count_mismatch_detail": count_mismatch_detail,
        "declared_shots": sorted(declared_shots),
        "declared_fast_modes": sorted(declared_fast_modes),
        "declared_early_modes": sorted(declared_early_modes),
        "has_completion": bool(saw_complete and not saw_hold and not saw_fail and not count_mismatch_detail),
        "last_rc": last_rc,
        "nonzero_rc": saw_nonzero_rc,
        "hold_detail": hold_detail,
        "fail_detail": fail_detail,
    }


def logs_indicate_hold(*paths: str) -> bool:
    """Return True if any log/output file contains a protected-hold marker or hold exit code."""
    return bool(inspect_log_terminal_status(*paths)["has_hold"])


def logs_indicate_cycle_fallback(*paths: str) -> bool:
    """Return True if bootrun stdout/log shows a power-cycle fallback during an arm."""
    for p in paths:
        if not p or not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    if RE_CYCLE_FALLBACK.search(raw.strip()):
                        return True
        except OSError:
            continue
    return False


def _prepare_run_dir(requested_logdir: str) -> tuple[str, bool]:
    """Return a clean invocation directory without overwriting or reusing prior arm files.

    If requested_logdir does not exist, create and use it directly.
    If it already exists and is readable + empty, use it directly.
    If it already exists and is non-empty OR cannot be listed (e.g. PermissionError on a
    write/search-only 0o300 directory), fail closed by atomically allocating a brand-new
    unique child subdirectory (exist_ok=False) so prior files are preserved untouched and
    can never be misread by the retry. Refuses non-directory paths cleanly.
    """
    if not os.path.exists(requested_logdir):
        os.makedirs(requested_logdir, exist_ok=True)
        return requested_logdir, False
    if not os.path.isdir(requested_logdir):
        raise OSError("requested log-dir %r exists and is not a directory" % (requested_logdir,))
    try:
        entries = os.listdir(requested_logdir)
        needs_isolation = bool(entries)
    except OSError:
        # Cannot verify directory is empty (e.g. PermissionError on 0o300 dir):
        # fail closed and allocate a brand-new unique subdirectory rather than reusing it.
        needs_isolation = True
    if not needs_isolation:
        return requested_logdir, False
    stamp = _dt.datetime.now().strftime("%Y%m%dT%H%M%S")
    for _ in range(32):
        sub = os.path.join(requested_logdir, "run-%s-%d-%s" % (stamp, os.getpid(), secrets.token_hex(3)))
        try:
            os.makedirs(sub, exist_ok=False)
            return sub, True
        except FileExistsError:
            continue
    raise RuntimeError("could not allocate unique retry subdirectory under %s" % requested_logdir)


def summarize_records(records: list[dict], *, label: str = "", wall_s: float | None = None) -> dict:
    """Aggregate per-shot timing records into apples-to-apples summary metrics."""
    n = len(records)
    wall_val = round(float(wall_s), 3) if (wall_s is not None and wall_s >= 0) else None
    wall_sps = round((n / wall_val), 2) if (wall_val and wall_val > 0 and n > 0) else None
    if n == 0:
        return {
            "label": label,
            "shots": 0,
            "median_ms": 0.0,
            "p95_ms": 0.0,
            "shots_per_sec": 0.0,
            "wall_s": wall_val,
            "wall_shots_per_sec": wall_sps,
            "t_glitch_ms": 0.0,
            "t_vrm_ms": 0.0,
            "t_restore_ms": 0.0,
            "t_classify_ms": 0.0,
            "early_closed": 0,
            "holds": 0,
            "protected_hold": False,
            "poisons": 0,
            "lost": 0,
        }
    totals = [float(r["t_total_ms"]) for r in records]
    glitches = [float(r["t_glitch_ms"]) for r in records]
    vrms = [float(r.get("t_vrm_ms", 0.0)) for r in records]
    restores = [float(r["t_restore_ms"]) for r in records]
    classifies = [float(r["t_classify_ms"]) for r in records]
    total_s = sum(totals) / 1000.0
    holds = sum(1 for r in records if r.get("kind") in PROTECTED_HOLD_KINDS)
    return {
        "label": label,
        "shots": n,
        "median_ms": round(statistics.median(totals), 2),
        "p95_ms": round(FS._percentile(totals, 95.0), 2),
        "shots_per_sec": round((n / total_s) if total_s > 0 else 0.0, 2),
        "wall_s": wall_val,
        "wall_shots_per_sec": wall_sps,
        "t_glitch_ms": round(statistics.median(glitches), 2),
        "t_vrm_ms": round(statistics.median(vrms), 2),
        "t_restore_ms": round(statistics.median(restores), 2),
        "t_classify_ms": round(statistics.median(classifies), 2),
        "early_closed": sum(1 for r in records if r.get("early_closed")),
        "holds": holds,
        "protected_hold": holds > 0,
        "poisons": sum(1 for r in records if r.get("kind") == "poison"),
        "lost": sum(1 for r in records if r.get("kind") == "lost"),
    }


def format_comparison_table(arms: list[dict], *, valid: bool = True, reason: str = "") -> str:
    """Render a side-by-side comparison table across A/B benchmark arms.

    When valid is False, speedup deltas are withheld and an explicit banner explains why.
    """
    if not arms:
        return "(no benchmark arms)"
    base = arms[0]
    has_pair = len(arms) >= 2
    claim_speedup = bool(valid and has_pair)

    def _speedup_ms(a_val: float, b_val: float) -> str:
        if not claim_speedup or a_val <= 0 or b_val <= 0:
            return "-"
        return "%.2fx (%+.1f ms)" % (a_val / b_val, b_val - a_val)

    def _speedup_sps(a_val: float, b_val: float) -> str:
        if not claim_speedup or a_val <= 0 or b_val <= 0:
            return "-"
        return "%.2fx (%+.2f/s)" % (b_val / a_val, b_val - a_val)

    rows = [
        ("status", [str(x.get("status") or ("OK" if x.get("shots", 0) > 0 and not x.get("protected_hold") else "INCOMPLETE")) for x in arms], ""),
        ("shots", [str(x["shots"]) for x in arms], ""),
        ("median ms/shot", ["%.2f" % x["median_ms"] for x in arms],
         _speedup_ms(base["median_ms"], arms[1]["median_ms"]) if has_pair else ""),
        ("p95 ms/shot", ["%.2f" % x["p95_ms"] for x in arms],
         _speedup_ms(base["p95_ms"], arms[1]["p95_ms"]) if has_pair else ""),
        ("active shots/sec", ["%.2f" % x["shots_per_sec"] for x in arms],
         _speedup_sps(base["shots_per_sec"], arms[1]["shots_per_sec"]) if has_pair else ""),
    ]
    if any(x.get("wall_s") is not None for x in arms):
        rows.append((
            "wall elapsed (s)",
            [("%.2f" % x["wall_s"]) if x.get("wall_s") is not None else "-" for x in arms],
            "",
        ))
        rows.append((
            "wall shots/sec",
            [("%.2f" % x["wall_shots_per_sec"]) if x.get("wall_shots_per_sec") is not None else "-" for x in arms],
            _speedup_sps(base.get("wall_shots_per_sec") or 0.0, arms[1].get("wall_shots_per_sec") or 0.0) if has_pair else "",
        ))
    rows.extend([
        ("t_glitch_ms (med)", ["%.2f" % x["t_glitch_ms"] for x in arms],
         _speedup_ms(base["t_glitch_ms"], arms[1]["t_glitch_ms"]) if has_pair else ""),
        ("t_vrm_ms (med)", ["%.2f" % x["t_vrm_ms"] for x in arms],
         _speedup_ms(base["t_vrm_ms"], arms[1]["t_vrm_ms"]) if has_pair else ""),
        ("t_restore_ms (med)", ["%.2f" % x["t_restore_ms"] for x in arms],
         _speedup_ms(base["t_restore_ms"], arms[1]["t_restore_ms"]) if has_pair else ""),
        ("t_classify_ms (med)", ["%.2f" % x["t_classify_ms"] for x in arms],
         _speedup_ms(base["t_classify_ms"], arms[1]["t_classify_ms"]) if has_pair else ""),
        ("early_closed", [str(x["early_closed"]) for x in arms], ""),
        ("holds", [str(x["holds"]) for x in arms], ""),
        ("poisons", [str(x["poisons"]) for x in arms], ""),
        ("lost", [str(x["lost"]) for x in arms], ""),
    ])
    if any("rc" in x for x in arms):
        rows.append(("exit rc", [str(x.get("rc", "-")) for x in arms], ""))

    headers = ["metric"] + [x["label"] or ("arm%d" % i) for i, x in enumerate(arms)]
    if has_pair:
        headers.append("delta (%s vs %s)" % (arms[1]["label"], base["label"]))

    table_rows = []
    for name, vals, delta in rows:
        r = [name] + vals
        if has_pair:
            r.append(delta)
        table_rows.append(r)

    widths = [max(len(headers[c]), max(len(r[c]) for r in table_rows)) for c in range(len(headers))]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"

    def _fmt(cols: list[str]) -> str:
        cells = []
        for idx, val in enumerate(cols):
            cells.append(val.ljust(widths[idx]) if idx == 0 else val.rjust(widths[idx]))
        return "| " + " | ".join(cells) + " |"

    lines = [sep, _fmt(headers), sep]
    for r in table_rows:
        lines.append(_fmt(r))
    lines.append(sep)
    if not valid:
        lines.append("COMPARISON INVALID / INCOMPLETE: %s (speedup withheld)" % (reason or "incomplete or failed arm"))
    return "\n".join(lines)


def build_arm_specs(
    *,
    shots: int,
    v_mv: int,
    floor_mv: int,
    mode: str = "turbo",
    same_boot: bool = True,
    include_no_early: bool = False,
    restore_wait: float = 3.5,
    gfw_wait: float = 4.0,
    restore_poll_ms: int = 20,
) -> list[dict]:
    """Build ordered A/B arm definitions with independent per-arm invocation shot caps."""
    arm_defs = [
        {"label": "default", "fast_shot": False, "early_classify": False},
        {"label": "fast-shot", "fast_shot": True, "early_classify": True},
    ]
    if include_no_early:
        arm_defs.append({"label": "fast-no-early", "fast_shot": True, "early_classify": False})

    specs: list[dict] = []
    for idx, d in enumerate(arm_defs):
        # Cumulative per-boot SHOTCAP allows reusing one healthy boot across arms, while
        # independent run_shots / RUN_SHOTS hard-caps THIS invocation to `shots` even if
        # bootrun.sh falls back to a fresh boot with 0 prior shots.
        budget = shots * (idx + 1) if same_boot else shots
        cfg = {
            "adaptive": True,
            "mode": mode,
            "min_v": v_mv,
            "max_v": v_mv,
            "budget": budget,
            "run_shots": shots,
            "allow_overlap": False,
            "fast_shot": d["fast_shot"],
            "early_classify": d["early_classify"],
        }
        env = {
            "NO_ON_HOLD": "1",
            "RUNNER": os.path.join(HERE, "adaptive_shots.py"),
            "FLOOR": str(floor_mv),
            "SHOTCAP": str(budget),
            "RUN_SHOTS": str(shots),
            "POISON_RESET": "1",
            "POISON_STREAK": "4",
            "RESTORE_WAIT": str(restore_wait),
            "GFW_WAIT": str(gfw_wait),
            "LOSTRUN": "8",
            "SENT0_CONTINUE": "1",
            "PARTIAL_CONTINUE": "1",
            "TRACE": "0",
            "FAST_SHOT": "1" if d["fast_shot"] else "0",
            "EARLY_CLASSIFY": "1" if d["early_classify"] else "0",
            "RESTORE_POLL_MS": str(restore_poll_ms),
            "NOCYCLE": "auto" if (same_boot or idx == 0) else "0",
        }
        specs.append({
            "label": d["label"],
            "fast_shot": d["fast_shot"],
            "early_classify": d["early_classify"],
            "budget": budget,
            "run_shots": shots,
            "cfg": cfg,
            "env": env,
        })
    return specs


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ab_speed_bench.py",
        description="Head-to-head A/B speed benchmark: default mode vs --fast-shot mode (always NO_ON_HOLD=1).",
        allow_abbrev=False,
    )
    p.add_argument("--card", default="", help="card name in bench.conf (required unless --parse-logs)")
    p.add_argument("--shots", type=int, default=None,
                   help="shots per arm (default 20 for live runs, range 1..200; optional exact-count check for --parse-logs)")
    p.add_argument("--v", dest="v_mv", type=int, default=425,
                   help="safe shallow voltage in mV for timing shots (default 425)")
    p.add_argument("--floor", type=int, default=338, help="hard runner FLOOR in mV (default 338)")
    p.add_argument("--mode", choices=("turbo", "fast3d", "slow"), default="turbo",
                   help="adaptive planner mode for bench shots (default turbo)")
    p.add_argument("--restore-wait", type=float, default=3.5, help="PCIe restore cap in seconds (default 3.5)")
    p.add_argument("--gfw-wait", type=float, default=4.0, help="GFW boot wait cap in seconds (default 4.0)")
    p.add_argument("--restore-poll-ms", type=int, default=20, help="fast-shot BAR0 poll interval in ms (default 20)")
    p.add_argument("--include-no-early", action="store_true",
                   help="also benchmark a third arm with FAST_SHOT=1 EARLY_CLASSIFY=0")
    p.add_argument("--cycle-between", action="store_true",
                   help="force a cold power cycle between arms (or allow cross-boot archives in --parse-logs)")
    p.add_argument("--bootrun", default="", help="launcher script (default tools/runner/bootrun.sh)")
    p.add_argument("--log-dir", default="", help="directory for A/B logs and JSONL telemetry")
    p.add_argument("--parse-logs", nargs=2, metavar=("DEFAULT_LOG", "FAST_LOG"),
                   help="offline mode: parse two existing log or adaptive.jsonl files and print the A/B table")
    p.add_argument("--execute", action="store_true",
                   help="actually run bootrun.sh on the bench (dry-run by default; always NO_ON_HOLD=1)")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON summary")
    return p


def _paths_same_file(path_a: str, path_b: str) -> bool:
    if not path_a or not path_b:
        return False
    if os.path.realpath(path_a) == os.path.realpath(path_b):
        return True
    try:
        if os.path.exists(path_a) and os.path.exists(path_b) and os.path.samefile(path_a, path_b):
            return True
    except OSError:
        pass
    return False


def _check_distinct_shots(recs: list[dict]) -> tuple[int, list[int], bool]:
    """Verify every timing record has a non-negative, distinct shot ID `n`.

    Returns (distinct_count, sorted_duplicate_or_invalid_ids, has_problem).
    """
    seen: set[int] = set()
    bad: set[int] = set()
    for r in recs:
        try:
            nid = int(r["n"])
        except (KeyError, TypeError, ValueError):
            bad.add(-1)
            continue
        if nid < 0 or nid in seen:
            bad.add(nid)
        else:
            seen.add(nid)
    return len(seen), sorted(bad), bool(bad or len(seen) != len(recs))


def _check_arm_mode(
    recs: list[dict],
    term: dict,
    *,
    want_fast: bool,
    want_early: bool | None = None,
) -> tuple[bool, str]:
    """Validate that all timing rows and terminal summaries match the expected arm mode."""
    if any(r.get("fast_shot") is None for r in recs):
        return False, "contains timing records missing explicit fast_shot mode"
    row_modes = {bool(r["fast_shot"]) for r in recs}
    all_modes = row_modes | set(term.get("declared_fast_modes") or [])
    if not all_modes or all_modes != {want_fast}:
        return False, "does not match expected fast_shot=%d (observed %s)" % (
            int(want_fast), ",".join(str(int(m)) for m in sorted(all_modes)) or "none"
        )
    if want_early is not None:
        early_modes = set(term.get("declared_early_modes") or [])
        if early_modes and early_modes != {want_early}:
            return False, "does not match expected early_classify=%d (observed %s)" % (
                int(want_early), ",".join(str(int(m)) for m in sorted(early_modes))
            )
        if not want_early and any(bool(r.get("early_closed", False)) for r in recs):
            return False, "observed early_closed=1 records when early_classify=0 was requested"
    return True, ""


def _validate_parse_logs(
    rec_a: list[dict],
    rec_b: list[dict],
    path_a: str,
    path_b: str,
    expected_shots: int | None,
    *,
    same_boot: bool = True,
) -> tuple[bool, str, list[dict], dict]:
    sum_a = summarize_records(rec_a, label="default")
    sum_b = summarize_records(rec_b, label="fast-shot")
    reasons: list[str] = []
    boot_changed = False
    boot_unverified = False

    if _paths_same_file(path_a, path_b):
        sum_a["status"] = "SAME_FILE"
        sum_b["status"] = "SAME_FILE"
        reasons.append("identical file supplied for both default and fast-shot arms (%s)" % path_a)

    arm_specs = (
        (sum_a, rec_a, path_a, False),
        (sum_b, rec_b, path_b, True),
    )
    for s, recs, pth, want_fast in arm_specs:
        term = inspect_log_terminal_status(pth, shot_count=s["shots"])
        bid, obs_bids, bid_conflict = extract_boot_id_info(pth)
        s["boot_id"] = bid
        if obs_bids:
            s["observed_boot_ids"] = obs_bids
        if term["last_rc"] is not None:
            s["rc"] = term["last_rc"]
        if term["has_hold"]:
            s["holds"] = max(s["holds"], 1)
            s["protected_hold"] = True

        distinct_n, dup_ids, has_dup = _check_distinct_shots(recs)
        s["distinct_shots"] = distinct_n
        if dup_ids:
            s["duplicate_shot_ids"] = dup_ids
        mode_ok, mode_why = _check_arm_mode(recs, term, want_fast=want_fast, want_early=want_fast)

        if s["protected_hold"] or s["holds"] > 0:
            s["status"] = "PROTECTED_HOLD"
            reasons.append("%s contains a protected hold (%s)" % (s["label"], term["hold_detail"] or ("holds=%d" % s["holds"])))
        elif term["has_fail"]:
            s["status"] = "FAILED"
            reasons.append("%s ended in terminal failure (%s)" % (s["label"], term["fail_detail"] or "non-zero exit"))
        elif s["shots"] == 0:
            s["status"] = "EMPTY"
            reasons.append("%s log (%s) has 0 timing records" % (s["label"], pth))
        elif has_dup:
            s["status"] = "DUPLICATE_SHOTS"
            reasons.append(
                "%s contains duplicate or invalid shot IDs (%s: %d distinct of %d rows)"
                % (s["label"], ",".join(str(x) for x in dup_ids), distinct_n, s["shots"])
            )
        elif term["has_count_mismatch"]:
            s["status"] = "INCOMPLETE"
            reasons.append("%s timing count mismatch (%s)" % (s["label"], term["count_mismatch_detail"]))
        elif not term["has_completion"]:
            s["status"] = "INCOMPLETE_EVIDENCE"
            reasons.append("%s lacks clean completion evidence (no runner_rc=0 / sequence exhausted / complete summary)" % s["label"])
        elif not mode_ok:
            s["status"] = "WRONG_ARM_MODE"
            reasons.append("%s archive %s" % (s["label"], mode_why))
        elif bid_conflict:
            s["status"] = "BOOT_ID_CONFLICT"
            boot_changed = True
            reasons.append("%s archive contains contradictory boot_ids (%s)" % (s["label"], ",".join(obs_bids)))
        elif expected_shots is not None and s["shots"] != expected_shots:
            s["status"] = "INCOMPLETE"
            reasons.append("%s has %d/%d requested shots" % (s["label"], s["shots"], expected_shots))
        elif s.get("status") != "SAME_FILE":
            s["status"] = "OK"

    if not reasons and sum_a["shots"] != sum_b["shots"]:
        sum_a["status"] = "COUNT_MISMATCH"
        sum_b["status"] = "COUNT_MISMATCH"
        reasons.append("arm shot counts disagree (%d vs %d)" % (sum_a["shots"], sum_b["shots"]))

    if not reasons and same_boot:
        bid_a = sum_a.get("boot_id")
        bid_b = sum_b.get("boot_id")
        if not bid_a or not bid_b:
            boot_unverified = True
            if not bid_a:
                sum_a["status"] = "BOOT_ID_MISSING"
            if not bid_b:
                sum_b["status"] = "BOOT_ID_MISSING"
            reasons.append("same-boot archived comparison unverified: missing boot_id (pass --cycle-between for cross-boot archives)")
        elif bid_a != bid_b:
            boot_changed = True
            sum_b["status"] = "BOOT_CHANGED"
            reasons.append("same-boot archived comparison invalidated: boot_ids differ (%s vs %s)" % (bid_a, bid_b))

    valid = not reasons
    meta = {
        "same_boot": same_boot,
        "boot_changed": boot_changed,
        "boot_unverified": boot_unverified,
    }
    return valid, "; ".join(reasons), [sum_a, sum_b], meta


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    a = p.parse_args(argv)

    same_boot = not a.cycle_between

    if a.parse_logs:
        if a.shots is not None and not (1 <= a.shots <= 200):
            p.error("--shots must be in 1..200")
        rec_a = parse_timing_records(a.parse_logs[0])
        rec_b = parse_timing_records(a.parse_logs[1])
        valid, reason, arms, meta = _validate_parse_logs(
            rec_a, rec_b, a.parse_logs[0], a.parse_logs[1], a.shots, same_boot=same_boot,
        )
        if a.json:
            print(json.dumps({
                "valid": valid,
                "reason": reason,
                "speedup_claimed": valid,
                "same_boot": meta["same_boot"],
                "boot_changed": meta["boot_changed"],
                "boot_unverified": meta["boot_unverified"],
                "arms": arms,
            }, indent=2, sort_keys=True))
        else:
            print(format_comparison_table(arms, valid=valid, reason=reason))
        return 0 if valid else 1

    shots = 20 if a.shots is None else a.shots
    if not a.card:
        p.error("--card is required unless --parse-logs is used")
    if not (1 <= shots <= 200):
        p.error("--shots must be in 1..200")
    if not (338 <= a.floor <= 825):
        p.error("--floor must be in 338..825")
    if not (a.floor <= a.v_mv <= 825):
        p.error("--v (%d) must be within [--floor (%d)..825]" % (a.v_mv, a.floor))

    bootrun = a.bootrun or os.path.join(HERE, "bootrun.sh")
    stamp = _dt.datetime.now().strftime("%Y%m%dT%H%M%S")
    req_logdir = a.log_dir or os.path.join("hunt-logs", "bench-speed-%s-%s" % (a.card, stamp))
    specs = build_arm_specs(
        shots=shots,
        v_mv=a.v_mv,
        floor_mv=a.floor,
        mode=a.mode,
        same_boot=same_boot,
        include_no_early=a.include_no_early,
        restore_wait=a.restore_wait,
        gfw_wait=a.gfw_wait,
        restore_poll_ms=a.restore_poll_ms,
    )

    if not a.execute:
        payload = {
            "dry_run": True,
            "card": a.card,
            "bootrun": bootrun,
            "log_dir": req_logdir,
            "no_on_hold": True,
            "same_boot": same_boot,
            "shots_per_arm": shots,
            "arms": [
                {
                    "label": s["label"],
                    "fast_shot": s["fast_shot"],
                    "early_classify": s["early_classify"],
                    "budget": s["budget"],
                    "run_shots": s["run_shots"],
                    "cmd": ["bash", bootrun, a.card, json.dumps(s["cfg"], separators=(",", ":"))],
                }
                for s in specs
            ],
        }
        if a.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print("A/B SPEED BENCH (DRY RUN, NO_ON_HOLD=1): card=%s shots=%d/arm v=%dmV log_dir=%s" % (
                a.card, shots, a.v_mv, req_logdir))
            for s in specs:
                cfg_s = json.dumps(s["cfg"], separators=(",", ":"))
                print("  [%s] FAST_SHOT=%s EARLY_CLASSIFY=%s RUN_SHOTS=%s SHOTCAP=%s NOCYCLE=%s bash %s %s %s" % (
                    s["label"], s["env"]["FAST_SHOT"], s["env"]["EARLY_CLASSIFY"], s["env"]["RUN_SHOTS"],
                    s["env"]["SHOTCAP"], s["env"]["NOCYCLE"],
                    shlex.quote(bootrun), shlex.quote(a.card), shlex.quote(cfg_s),
                ))
            print("DRY RUN: nothing was run. Add --execute to run the timed A/B bench on hardware.")
        return 0

    try:
        run_dir, reused_dir_isolated = _prepare_run_dir(req_logdir)
    except (OSError, RuntimeError) as e:
        err_msg = "failed to prepare isolated log directory %r: %s" % (req_logdir, e)
        if a.json:
            print(json.dumps({
                "card": a.card,
                "valid": False,
                "speedup_claimed": False,
                "reason": err_msg,
                "requested_log_dir": req_logdir,
                "arms": [],
            }, indent=2, sort_keys=True))
        else:
            print("REFUSED: %s" % err_msg)
        return 1

    results: list[dict] = []
    abort_reason = ""
    boot_changed = False
    boot_unverified = False
    first_boot_id: str | None = None
    final_rc = 0

    for idx, s in enumerate(specs):
        lbl = s["label"]
        arm_log = os.path.join(run_dir, "arm-%02d-%s.log" % (idx + 1, lbl))
        arm_out = os.path.join(run_dir, "arm-%02d-%s.out" % (idx + 1, lbl))
        arm_jsonl = os.path.join(run_dir, "arm-%02d-%s.jsonl" % (idx + 1, lbl))
        arm_state = os.path.join(run_dir, "arm-%02d-%s-state.json" % (idx + 1, lbl))
        arm_win = os.path.join(run_dir, "arm-%02d-%s-win.json" % (idx + 1, lbl))

        env = dict(os.environ)
        env.update(s["env"])
        env["NO_ON_HOLD"] = "1"
        env["BOOTRUN_LOG"] = arm_log
        env["ADAPT_STATE_IN"] = ""
        env["ADAPT_STATE_OUT"] = arm_state
        env["ADAPT_WIN_OUT"] = arm_win
        env["ADAPT_JSONL_OUT"] = arm_jsonl
        cfg_arg = json.dumps(s["cfg"], separators=(",", ":"), allow_nan=False)

        if not a.json:
            print("==> Arm %d/%d [%s]: shots=%d v=%dmV FAST_SHOT=%s EARLY_CLASSIFY=%s RUN_SHOTS=%s (NO_ON_HOLD=1)" % (
                idx + 1, len(specs), lbl, shots, a.v_mv, env["FAST_SHOT"], env["EARLY_CLASSIFY"], env["RUN_SHOTS"]),
                flush=True)
        t_wall0 = time.monotonic()
        with open(arm_out, "w", encoding="utf-8") as ofh:
            proc = subprocess.run(
                ["bash", bootrun, a.card, cfg_arg],
                env=env,
                stdout=ofh,
                stderr=subprocess.STDOUT,
                text=True,
            )
        wall_s = time.monotonic() - t_wall0

        # Only read files freshly produced by THIS invocation inside run_dir.
        recs = parse_timing_records(arm_jsonl)
        if not recs:
            recs = parse_timing_records(arm_log)
        if not recs:
            recs = parse_timing_records(arm_out)
        summary = summarize_records(recs, label=lbl, wall_s=wall_s)
        summary["rc"] = proc.returncode
        summary["requested_shots"] = shots
        summary["log"] = arm_log
        summary["jsonl"] = arm_jsonl
        cur_boot_id, obs_bids, bid_conflict = extract_boot_id_info(arm_out, arm_log, arm_jsonl)
        summary["boot_id"] = cur_boot_id
        if obs_bids:
            summary["observed_boot_ids"] = obs_bids

        term = inspect_log_terminal_status(arm_log, arm_out, arm_jsonl, shot_count=summary["shots"])
        is_hold = (
            summary["holds"] > 0
            or proc.returncode in PROTECTED_HOLD_RCS
            or term["has_hold"]
        )
        if is_hold:
            summary["holds"] = max(summary["holds"], 1)
            summary["protected_hold"] = True
            summary["status"] = "PROTECTED_HOLD"
            summary["complete"] = False
            results.append(summary)
            abort_reason = (
                "arm %s entered a protected hold state (rc=%d, holds=%d); stopped immediately without launching further arms"
                % (lbl, proc.returncode, summary["holds"])
            )
            final_rc = proc.returncode if proc.returncode != 0 else 1
            if not a.json:
                print("    STOP: %s (see %s)" % (abort_reason, arm_log), flush=True)
            break

        if proc.returncode != 0 or term["has_fail"]:
            summary["status"] = "FAILED"
            summary["complete"] = False
            results.append(summary)
            eff_rc = proc.returncode if proc.returncode != 0 else (term["nonzero_rc"] or 1)
            abort_reason = "arm %s failed (rc=%d%s); stopped immediately without launching further arms" % (
                lbl, eff_rc, ("; " + term["fail_detail"]) if term["fail_detail"] else ""
            )
            final_rc = eff_rc
            if not a.json:
                print("    STOP: %s (see %s)" % (abort_reason, arm_log), flush=True)
            break

        if term["has_count_mismatch"]:
            summary["status"] = "INCOMPLETE"
            summary["complete"] = False
            results.append(summary)
            abort_reason = "arm %s timing count mismatch (%s); stopped immediately" % (lbl, term["count_mismatch_detail"])
            final_rc = 1
            if not a.json:
                print("    STOP: %s (see %s)" % (abort_reason, arm_log), flush=True)
            break

        distinct_n, dup_ids, has_dup = _check_distinct_shots(recs)
        summary["distinct_shots"] = distinct_n
        if dup_ids:
            summary["duplicate_shot_ids"] = dup_ids
        if has_dup:
            summary["status"] = "DUPLICATE_SHOTS"
            summary["complete"] = False
            results.append(summary)
            abort_reason = (
                "arm %s contains duplicate or invalid shot IDs (%s: %d distinct of %d rows); stopped immediately"
                % (lbl, ",".join(str(x) for x in dup_ids), distinct_n, summary["shots"])
            )
            final_rc = 1
            if not a.json:
                print("    STOP: %s (see %s)" % (abort_reason, arm_log), flush=True)
            break

        if summary["shots"] != shots or distinct_n != shots:
            summary["status"] = "INCOMPLETE"
            summary["complete"] = False
            results.append(summary)
            abort_reason = "arm %s completed %d/%d requested distinct shots; stopped immediately" % (lbl, distinct_n, shots)
            final_rc = 1
            if not a.json:
                print("    STOP: %s (see %s)" % (abort_reason, arm_log), flush=True)
            break

        mode_ok, mode_why = _check_arm_mode(
            recs, term, want_fast=bool(s["fast_shot"]), want_early=bool(s["early_classify"]),
        )
        if not mode_ok:
            summary["status"] = "WRONG_ARM_MODE"
            summary["complete"] = False
            results.append(summary)
            abort_reason = "arm %s %s; stopped immediately" % (lbl, mode_why)
            final_rc = 1
            if not a.json:
                print("    STOP: %s (see %s)" % (abort_reason, arm_log), flush=True)
            break

        if bid_conflict:
            boot_changed = True
            summary["status"] = "BOOT_ID_CONFLICT"
            summary["complete"] = False
            results.append(summary)
            abort_reason = "arm %s reported contradictory boot_ids across launcher and timing logs (%s)" % (
                lbl, ", ".join(obs_bids)
            )
            final_rc = 1
            if not a.json:
                print("    STOP: %s (see %s)" % (abort_reason, arm_out), flush=True)
            break

        if same_boot:
            if not cur_boot_id:
                boot_unverified = True
                summary["status"] = "BOOT_ID_MISSING"
                summary["complete"] = False
                results.append(summary)
                abort_reason = "same-boot comparison unverified: arm %s did not report a physical boot_id" % lbl
                final_rc = 1
                if not a.json:
                    print("    STOP: %s (see %s)" % (abort_reason, arm_out), flush=True)
                break
            if idx == 0:
                first_boot_id = cur_boot_id
            else:
                cycled = logs_indicate_cycle_fallback(arm_out, arm_log)
                if cycled or cur_boot_id != first_boot_id:
                    boot_changed = True
                    summary["status"] = "BOOT_CHANGED"
                    summary["complete"] = False
                    results.append(summary)
                    abort_reason = "same-boot comparison invalidated: boot changed on arm %s (%s -> %s)" % (
                        lbl, first_boot_id, cur_boot_id
                    )
                    final_rc = 1
                    if not a.json:
                        print("    STOP: %s (see %s)" % (abort_reason, arm_out), flush=True)
                    break

        summary["status"] = "OK"
        summary["complete"] = True
        results.append(summary)

    same_boot_ok = (
        (not same_boot)
        or (
            first_boot_id is not None
            and not boot_unverified
            and not boot_changed
            and all(r.get("boot_id") == first_boot_id for r in results)
        )
    )
    valid = (
        not abort_reason
        and same_boot_ok
        and len(results) == len(specs)
        and len(results) >= 2
        and all(
            r.get("complete")
            and r.get("rc") == 0
            and not r.get("protected_hold")
            and r.get("holds", 0) == 0
            and r.get("shots") == shots
            for r in results
        )
    )
    if not valid and final_rc == 0:
        final_rc = 1
    if not valid and not abort_reason:
        abort_reason = "incomplete comparison (%d/%d arms completed)" % (len(results), len(specs))

    if a.json:
        print(json.dumps({
            "card": a.card,
            "v_mv": a.v_mv,
            "shots_per_arm": shots,
            "same_boot": same_boot,
            "boot_changed": boot_changed,
            "boot_unverified": boot_unverified,
            "valid": valid,
            "reason": abort_reason,
            "speedup_claimed": valid,
            "log_dir": run_dir,
            "requested_log_dir": req_logdir,
            "reused_dir_isolated": reused_dir_isolated,
            "arms": results,
        }, indent=2, sort_keys=True))
    else:
        print("")
        print(format_comparison_table(results, valid=valid, reason=abort_reason))
        print("Logs: %s" % run_dir)
    return 0 if valid else final_rc


if __name__ == "__main__":
    raise SystemExit(main())
