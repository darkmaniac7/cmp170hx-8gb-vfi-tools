#!/usr/bin/env python3
"""Burn a checked fuse plan onto a CMP 170HX 8 GB card held in the glitch window.

    vfi_burn.py check  --plan plan.json --snapshot cold.json [--allow-group G ...] [--media-sweep F]
    vfi_burn.py status --bdf B
    vfi_burn.py arm-check --bdf B --plan plan.json --snapshot cold.json --plan-sha256 P --snapshot-sha256 S
                          [--allow-group G ...] [--media-sweep F]
    vfi_burn.py burn      --bdf B --plan plan.json --snapshot cold.json --plan-sha256 P --snapshot-sha256 S
                          [--test-row-only] [--step | --no-step] [--yes] [--complete-partial --partial-journal J]
                          [--allow-group G ...] [--media-sweep F]
    vfi_burn.py verify --plan plan.json --snapshot cold.json --after cold-after.json [--allow-group G ...]
                       [--media-sweep F]

check      offline: every rule in ffcheck.py, the planner cross-check (needs Node), and the two SHA-256 sums that
           arm-check and burn require.
status     read-only: the fuse controller registers and whether the window is open. Writes nothing.
arm-check  everything burn does up to and including arming, then stops. It cannot program: the card mapping refuses
           PROGRAM and the record port. Arming is volatile; a cold boot clears it.
burn       the same, then the plan's records in order, the first alone as the test row, each read back and the
           controller checked after it. Any fault stops the run; a poisoned controller stops all access.
verify     offline, after a cold boot: the new cold snapshot against the plan.

Exit codes
  0  done (verify: COMPLETE)
  1  refused. Nothing was programmed. Before the sense nothing at all was written; after it, EN_SW_OVERRIDE, the
     sense and row reads may have run (volatile, cleared by a cold boot).
  2  aborted at a prompt or by a signal between rows. The journal and the log say how many rows were programmed and
     whether the controller is still armed: cold-boot before anything else touches the card.
  3  fault: the card state is uncertain. Stop, cold-boot, take a cold snapshot, run verify. Never retry blindly.
  4  the card is not in the write window, before or after the sense. Nothing was programmed.
  5  the die ID differs from the snapshot: a different card. Nothing was programmed.
  6  verify: PARTIAL, a prefix of the plan is on the card.
  7  verify: REGISTERS AT TARGET; ENGINES NOT VERIFIED (media groups require functional checks).
  8  verify: PARTIAL (REGISTERS AT TARGET FOR DONE ROWS; ENGINES NOT VERIFIED), done rows touched media bits.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import mmap
import os
import re
import shutil
import signal
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(1, os.path.dirname(HERE))
import cardlock  # noqa: E402
import ffcheck as fc  # noqa: E402
import ffmacro as fm  # noqa: E402

RC_OK, RC_REFUSED, RC_ABORTED, RC_FAULT, RC_WINDOW, RC_WRONG_CARD, RC_PARTIAL, RC_MEDIA_UNVERIFIED, RC_MEDIA_PARTIAL_UNVERIFIED = 0, 1, 2, 3, 4, 5, 6, 7, 8
MEDIA_FIELDS = ("nvdec_disable", "nvjpg_ofa_bit146", "nvjpg_ofa_bit371")
BAR0_LEN = 0x1000000
LOCK_PATH = cardlock.LOCK_PATH
FUSEPLAN_HTML = os.path.join(HERE, "..", "fuseplan", "fuseplan.html")
# In-window row reads stop at 487: the lab read rows 0-487 inside a window on one of its cards and every one matched
# the cold read. Rows 488-511 (the IFF window) have never been read with DSOV at 0.
COMPARE_ROWS = range(0, fc.FF_ROW_MAX + 2)
MODES = ("arm-check", "burn")


def stamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


class Journal:
    """JSON lines, mode 0600, fsynced per line. Row values are written for plan rows only; die ID values never."""

    def __init__(self, path):
        self.path = path
        d = os.path.abspath(os.path.dirname(path) or ".")
        base = d
        while not os.path.isdir(base):
            base = os.path.dirname(base)
        os.makedirs(d, mode=0o700, exist_ok=True)
        self.f = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600), "w")
        self.synced = []
        x = d                                      # every directory that got a new entry, up to the one that existed
        while True:
            dfd = os.open(x, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            self.synced.append(x)
            if x == base:
                break
            x = os.path.dirname(x)

    def __call__(self, event, **kw):
        rec = dict(kw)
        rec["event"] = event
        rec["utc"] = stamp()
        self.f.write(json.dumps(rec, sort_keys=True) + "\n")
        self.f.flush()
        os.fsync(self.f.fileno())

    def close(self):
        self.f.close()


class Guard:
    """SIGINT, SIGTERM and SIGHUP never cut into a PROGRAM: inside critical() they are held and raised as
    KeyboardInterrupt when the row is done; outside it they raise at once."""

    SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def __init__(self):
        self.inside = False
        self.pending = None
        self.old = {}

    def _handler(self, signum, _frame):
        if self.inside:
            self.pending = signum
        else:
            raise KeyboardInterrupt("signal %d" % signum)

    def install(self):
        for s in self.SIGNALS:
            self.old[s] = signal.signal(s, self._handler)

    def restore(self):
        for s, h in self.old.items():
            signal.signal(s, h)

    def critical(self):
        guard = self

        class _Ctx:
            def __enter__(self):
                guard.inside = True

            def __exit__(self, *exc):
                guard.inside = False
                s, guard.pending = guard.pending, None
                if s is not None and exc[0] is None:     # a fault inside wins over a held signal
                    raise KeyboardInterrupt("signal %d" % s)
                return False
        return _Ctx()


class _NoGuard:
    def critical(self):
        class _Ctx:
            def __enter__(self):
                pass

            def __exit__(self, *exc):
                return False
        return _Ctx()


# ---------------------------------------------------------------- offline

_INT_DEC_HEX = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


def _parse_keep_off_int(s: str, lo: int, hi: int, flag: str) -> int:
    t = s.strip()
    if not _INT_DEC_HEX.match(t):
        raise argparse.ArgumentTypeError("invalid %s: %r (want decimal or 0x hex integer %d..%d)" % (flag, s, lo, hi))
    v = int(t, 16) if t.lower().startswith("0x") else int(t, 10)
    if not (lo <= v <= hi):
        raise argparse.ArgumentTypeError("%s out of range: %r (want %d..%d)" % (flag, s, lo, hi))
    return v


def nvdec_keep_off_type(s: str) -> int:
    return _parse_keep_off_int(s, 0, 0x1F, "--media-keep-off-nvdec")


def nvjpg_ofa_keep_off_type(s: str) -> int:
    return _parse_keep_off_int(s, 0, 1, "--media-keep-off-nvjpg-ofa")


def _media_keep_off_from_args(a) -> dict:
    out = {}
    nv = getattr(a, "media_keep_off_nvdec", None)
    if nv is not None:
        out["nvdec"] = nv
    jo = getattr(a, "media_keep_off_nvjpg_ofa", None)
    if jo is not None:
        out["nvjpg_ofa"] = jo
    return out


def load_media_sweep(path: str, media_groups=None, expected_die_id=None, expected_snap_sha256=None, *,
                     expected_snap_utc=None, now_utc=None, log_file=None, journal_path=None) -> dict:
    """Load and validate a ga100-media-sweep-v1 JSON file via the shared ffcheck validator.
    Re-hashes referenced/explicit probe log and verifies audit journal when present on disk.
    Returns {sha256, die_id, snapshot_sha256, utc, tool, mode, ...} with mask keys only for requested/present groups."""
    obj, sha, _raw = fc.load_json_sha(path)
    errs, clean = fc.validate_media_sweep_obj(
        obj, media_groups, is_plan_entry=False, file_sha256=sha,
        expected_die_id=expected_die_id, expected_snap_sha256=expected_snap_sha256,
        expected_snap_utc=expected_snap_utc, now_utc=now_utc,
        sweep_path=path, log_file=log_file, journal_path=journal_path,
    )
    if errs or clean is None:
        raise fc.PlanError(errs[0] if errs else "invalid media sweep")
    return clean


def load_inputs(plan_path, snap_path, log, out=None, allowed_groups=None, media_keep_off=None, media_sweep_path=None, log_file=None, journal_path=None):
    """(plan, snapshot, check result) or None after REFUSED lines. out, a dict, receives the SHA-256s and the
    snapshot's raw bytes, exactly the bytes parsed."""
    try:
        plan_obj, plan_sha, _ = fc.load_json_sha(plan_path)
        snap_obj, snap_sha, snap_raw = fc.load_json_sha(snap_path)
        plan = fc.load_plan(plan_obj)
        snap = fc.load_snapshot(snap_obj)
    except (OSError, ValueError) as e:
        log("REFUSED: %s" % e)
        return None
    if out is not None:
        out.update(plan_sha=plan_sha, snap_sha=snap_sha, snap_raw=snap_raw)
    allowed_set = set(allowed_groups or ())
    ext = [g for g in plan["groups"] if g in fc.EXTENDED_GROUPS]
    red = [g for g in plan["groups"] if g in fc.RED_GROUPS]
    if red:
        ext = ext + red
    missing_allow = [g for g in ext if g not in allowed_set]
    if missing_allow:
        log("REFUSED: plan includes opt-in group(s) %s; pass --allow-group <name> to authorize"
            % ", ".join(missing_allow))
        return None
    extra_allow = sorted(allowed_set - set(ext))
    if extra_allow:
        log("REFUSED: --allow-group %s not in plan.groups (%s)"
            % (", ".join(extra_allow), ", ".join(ext) or "none"))
        return None
    cli_mko = {} if media_keep_off is None else dict(media_keep_off)
    bad_mko_keys = sorted(set(cli_mko) - set(fc.MEDIA_GROUPS))
    if bad_mko_keys:
        log("REFUSED: unknown media_keep_off key(s): %s" % ", ".join(bad_mko_keys))
        return None
    plan_mko = plan.get("media_keep_off") if isinstance(plan.get("media_keep_off"), dict) else {}
    if "nvdec" in plan["groups"]:
        nv = cli_mko.get("nvdec")
        if nv is None:
            log("REFUSED: plan includes nvdec; pass --media-keep-off-nvdec <0..31> matching plan.media_keep_off.nvdec")
            return None
        if isinstance(nv, bool) or not isinstance(nv, int) or not (0 <= nv <= 0x1F):
            log("REFUSED: --media-keep-off-nvdec must be an integer in 0..0x1f")
            return None
        pv = plan_mko.get("nvdec")
        if "nvdec" not in plan_mko or isinstance(pv, bool) or not isinstance(pv, int) or nv != pv:
            log("REFUSED: --media-keep-off-nvdec %#x does not match plan.media_keep_off.nvdec %r" % (nv, pv))
            return None
    elif cli_mko.get("nvdec") is not None:
        log("REFUSED: --media-keep-off-nvdec was passed, but nvdec is not in plan.groups")
        return None
    if "nvjpg_ofa" in plan["groups"]:
        jo = cli_mko.get("nvjpg_ofa")
        if jo is None:
            log("REFUSED: plan includes nvjpg_ofa; pass --media-keep-off-nvjpg-ofa <0|1> matching plan.media_keep_off.nvjpg_ofa")
            return None
        if isinstance(jo, bool) or not isinstance(jo, int) or jo not in (0, 1):
            log("REFUSED: --media-keep-off-nvjpg-ofa must be 0 or 1")
            return None
        pv = plan_mko.get("nvjpg_ofa")
        if "nvjpg_ofa" not in plan_mko or isinstance(pv, bool) or not isinstance(pv, int) or jo != pv:
            log("REFUSED: --media-keep-off-nvjpg-ofa %d does not match plan.media_keep_off.nvjpg_ofa %r" % (jo, pv))
            return None
    elif cli_mko.get("nvjpg_ofa") is not None:
        log("REFUSED: --media-keep-off-nvjpg-ofa was passed, but nvjpg_ofa is not in plan.groups")
        return None
    media_in_plan = [g for g in fc.MEDIA_GROUPS if g in plan["groups"]]
    if media_in_plan:
        if not media_sweep_path:
            log("REFUSED: plan includes media group(s) (%s); pass --media-sweep <file> generated by "
                "tools/burn/media_sweep.py matching plan.media_sweep" % ", ".join(media_in_plan))
            return None
        try:
            expected_die_id = fc.snap_die_id(snap)
            sweep_info = load_media_sweep(media_sweep_path, media_in_plan,
                                          expected_die_id=expected_die_id,
                                          expected_snap_sha256=snap_sha,
                                          expected_snap_utc=snap.get("utc"),
                                          log_file=log_file,
                                          journal_path=journal_path)
        except (OSError, ValueError) as e:
            log("REFUSED: --media-sweep: %s" % e)
            return None
        plan_ms = plan.get("media_sweep")
        if not isinstance(plan_ms, dict):
            log("REFUSED: plan enables media group(s) (%s) without media_sweep object; "
                "generate one with tools/burn/media_sweep.py" % ", ".join(media_in_plan))
            return None
        if sweep_info["sha256"] != plan_ms.get("sha256"):
            log("REFUSED: --media-sweep sha256 %s does not match plan.media_sweep.sha256 %r"
                % (sweep_info["sha256"], plan_ms.get("sha256")))
            return None
        if plan_ms.get("die_id") != sweep_info["die_id"] or plan_ms.get("die_id") != expected_die_id:
            log("REFUSED: plan.media_sweep.die_id does not match --media-sweep and snapshot die ID (rows 8-15); "
                "re-run tools/burn/media_sweep.py on this card's cold snapshot")
            return None
        if plan_ms.get("snapshot_sha256") != sweep_info["snapshot_sha256"] or plan_ms.get("snapshot_sha256") != snap_sha.lower():
            log("REFUSED: --media-sweep snapshot_sha256 %s does not match plan/snapshot %s"
                % (sweep_info["snapshot_sha256"][:12], snap_sha.lower()[:12]))
            return None
        if sweep_info["utc"] != plan_ms.get("utc"):
            log("REFUSED: --media-sweep utc %r does not match plan.media_sweep.utc %r"
                % (sweep_info["utc"], plan_ms.get("utc")))
            return None
        if sweep_info["tool"] != plan_ms.get("tool"):
            log("REFUSED: --media-sweep tool %r does not match plan.media_sweep.tool %r"
                % (sweep_info["tool"], plan_ms.get("tool")))
            return None
        if sweep_info["mode"] != plan_ms.get("mode"):
            log("REFUSED: --media-sweep mode %r does not match plan.media_sweep.mode %r"
                % (sweep_info["mode"], plan_ms.get("mode")))
            return None
        if sweep_info["mode"] == "log" and sweep_info.get("log_sha256") != plan_ms.get("log_sha256"):
            log("REFUSED: --media-sweep log_sha256 does not match plan.media_sweep.log_sha256")
            return None
        if sweep_info["mode"] == "owner_attestation" and sweep_info.get("attested_card") != plan_ms.get("attested_card"):
            log("REFUSED: --media-sweep attested_card %r does not match plan.media_sweep.attested_card %r"
                % (sweep_info.get("attested_card"), plan_ms.get("attested_card")))
            return None
        if "nvdec" in media_in_plan and sweep_info["nvdec_mask"] != plan_mko.get("nvdec"):
            log("REFUSED: --media-sweep nvdec_mask %#x does not match plan.media_keep_off.nvdec %r"
                % (sweep_info["nvdec_mask"], plan_mko.get("nvdec")))
            return None
        if "nvjpg_ofa" in media_in_plan and sweep_info["nvjpg_ofa"] != plan_mko.get("nvjpg_ofa"):
            log("REFUSED: --media-sweep nvjpg_ofa %d does not match plan.media_keep_off.nvjpg_ofa %r"
                % (sweep_info["nvjpg_ofa"], plan_mko.get("nvjpg_ofa")))
            return None
        if out is not None:
            out["media_sweep"] = sweep_info
    elif media_sweep_path:
        log("REFUSED: --media-sweep was passed, but neither nvdec nor nvjpg_ofa is in plan.groups")
        return None
    elif log_file:
        log("REFUSED: --log-file was passed, but neither nvdec nor nvjpg_ofa is in plan.groups")
        return None
    res = fc.check_plan(snap, plan, allowed_groups=allowed_set, expected_snap_sha256=snap_sha)
    for w in plan["warnings"]:
        log("plan warning: %s" % w)
    for w in res["warnings"]:
        log("warning: %s" % w)
    if res["errors"]:
        for e in res["errors"]:
            log("REFUSED: %s" % e)
        return None
    return plan, snap, res


def fuseplan_crosscheck(snap_raw: bytes, plan, log, node=None, html=FUSEPLAN_HTML, media_keep_off=None,
                        media_sweep_path=None) -> bool:
    """The planner page's own logic run on the same snapshot bytes must give the same plan, record for record.
    False when it differs, fails, or cannot run (no Node, no page): a skipped cross-check is a refusal."""
    node = node or shutil.which("node")
    if not node or not os.path.exists(html):
        log("REFUSED: the planner cross-check cannot run (%s); install Node"
            % ("Node not found" if not node else "fuseplan.html not found"))
        return False
    groups = {g: (g in plan["groups"]) for g in ("compute", "memory", "pcie", "nvdec", "nvjpg_ofa", "sys_pipe", "nvlink")}
    if plan.get("allow_red_groups"):
        for g in fc.RED_GROUPS:
            groups[g] = g in plan["groups"]
    cmd = [node, os.path.join(HERE, "fuseplan_export.js"), html, "-", json.dumps(groups)]
    if plan.get("allow_red_groups"):
        for g in plan["allow_red_groups"]:
            cmd += ["--allow-red-group", str(g)]
    if "devid_target" in plan:
        cmd += ["--devid-target", "%#06x" % plan["devid_target"]]
    if plan.get("include_devidb") is False:
        cmd += ["--no-devidb"]
    mko = plan.get("media_keep_off") if media_keep_off is None else media_keep_off
    if isinstance(mko, dict):
        if mko.get("nvdec") is not None:
            cmd += ["--media-keep-off-nvdec", str(mko["nvdec"])]
        if mko.get("nvjpg_ofa") is not None:
            cmd += ["--media-keep-off-nvjpg-ofa", str(mko["nvjpg_ofa"])]
    if media_sweep_path:
        cmd += ["--media-sweep", str(media_sweep_path)]
    r = subprocess.run(cmd, input=snap_raw, capture_output=True, timeout=60)
    out = r.stdout.decode("utf-8", "replace")
    if r.returncode != 0:
        log("REFUSED: the planner did not produce a plan (%s)" % (out.strip() or r.stderr.decode("utf-8", "replace"))[:400])
        return False
    try:
        other = fc.load_plan(fc.parse_json(r.stdout))
    except ValueError as e:
        log("REFUSED: unreadable planner output (%s)" % e)
        return False
    if (other["records"] != plan["records"] or other["targets"] != plan["targets"]
            or other["groups"] != plan["groups"]
            or other.get("allow_extended_groups", []) != plan.get("allow_extended_groups", [])
            or other.get("allow_red_groups", []) != plan.get("allow_red_groups", [])
            or other.get("column_writes", []) != plan.get("column_writes", [])
            or other.get("devid_target") != plan.get("devid_target")
            or other.get("include_devidb", True) != plan.get("include_devidb", True)
            or other.get("media_keep_off") != plan.get("media_keep_off")
            or other.get("media_sweep") != plan.get("media_sweep")
            or (plan.get("media_sweep") is not None
                and other.get("media_sweep", {}).get("die_id") != plan["media_sweep"].get("die_id"))):
        log("REFUSED: the planner computes a different plan from this snapshot")
        return False
    col_n = len(plan.get("column_writes") or ())
    col_tail = (" + %d column write(s)" % col_n) if col_n else ""
    log("planner cross-check: the planner computes the same %d records%s from this snapshot" % (len(plan["records"]), col_tail))
    return True


def cmd_check(a, log=print, node=None) -> int:
    io = {}
    ms_path = getattr(a, "media_sweep", None)
    lf_path = getattr(a, "log_file", None)
    got = load_inputs(a.plan, a.snapshot, log, io, allowed_groups=getattr(a, "allow_group", ()),
                      media_keep_off=_media_keep_off_from_args(a), media_sweep_path=ms_path,
                      log_file=lf_path)
    if got is None:
        return RC_REFUSED
    plan, _snap, res = got
    col_n = len(plan.get("column_writes") or ())
    if plan["records"]:
        row_span = "rows %d to %d" % (plan["records"][0]["row"], plan["records"][-1]["row"])
    else:
        row_span = "0 FF rows"
    col_tail = (", %d one-shot column write(s)" % col_n) if col_n else ""
    log("plan checks: OK (%d records, %s%s)" % (len(plan["records"]), row_span, col_tail))
    for line in fc.describe(plan, res):
        log(line)
    if not fuseplan_crosscheck(io["snap_raw"], plan, log, node=node, media_sweep_path=ms_path):
        return RC_REFUSED
    log("plan-sha256 %s" % io["plan_sha"])
    log("snapshot-sha256 %s" % io["snap_sha"])
    if io.get("media_sweep"):
        log("media-sweep-sha256 %s" % io["media_sweep"]["sha256"])
    return RC_OK


def cmd_verify(a, log=print) -> int:
    got = load_inputs(a.plan, a.snapshot, log, allowed_groups=getattr(a, "allow_group", ()),
                      media_keep_off=_media_keep_off_from_args(a),
                      media_sweep_path=getattr(a, "media_sweep", None),
                      log_file=getattr(a, "log_file", None))
    if got is None:
        return RC_REFUSED
    plan, pre, res = got
    try:
        post = fc.load_snapshot(fc.load_json(a.after))
    except (OSError, ValueError) as e:
        log("REFUSED: after-snapshot: %s" % e)
        return RC_REFUSED
    watched = post.get("row_read_watch")
    writes_b23 = ("sys_pipe" in plan["groups"] or "nvjpg_ofa" in plan["groups"]
                  or any((r["chain"], r["block"]) == (1, 23) for r in plan["records"]))
    for g in plan["groups"]:
        if g not in fc.EXTENDED_GROUPS:
            continue
        req_regs = fc.EXTENDED_REGS[g]
        miss_regs = [r for r in req_regs if r not in post["regs"]]
        if miss_regs:
            log("REFUSED: after-snapshot: group %s lacks register(s) %s; re-read the card with vfi_snap.py --rows --ext"
                % (g, ", ".join(miss_regs)))
            return RC_REFUSED
        if watched is not None:
            miss_watch = [r for r in req_regs if r not in watched]
            if miss_watch:
                log("REFUSED: after-snapshot: group %s row_read_watch lacks %s; re-read the card with vfi_snap.py --rows --ext"
                    % (g, ", ".join(miss_watch)))
                return RC_REFUSED
    if writes_b23:
        miss_nvl = [r for r in fc.NVLINK_REGS if r not in post["regs"]]
        if miss_nvl:
            log("REFUSED: after-snapshot: block 23 lacks register(s) %s; re-read the card with vfi_snap.py --rows --ext"
                % ", ".join(miss_nvl))
            return RC_REFUSED
        if watched is not None:
            miss_nvl_watch = [r for r in fc.NVLINK_REGS if r not in watched]
            if miss_nvl_watch:
                log("REFUSED: after-snapshot: block 23 row_read_watch lacks %s; re-read the card with vfi_snap.py --rows --ext"
                    % ", ".join(miss_nvl_watch))
                return RC_REFUSED
    if "nvlink" in plan["groups"] and not writes_b23:
        miss_nvl2 = [r for r in fc.NVLINK_REGS if r not in post["regs"]]
        if miss_nvl2:
            log("REFUSED: after-snapshot: nvlink lacks register(s) %s; re-read the card with vfi_snap.py --rows --ext"
                % ", ".join(miss_nvl2))
            return RC_REFUSED
        if watched is not None:
            miss_nvl2_watch = [r for r in fc.NVLINK_REGS if r not in watched]
            if miss_nvl2_watch:
                log("REFUSED: after-snapshot: nvlink row_read_watch lacks %s; re-read the card with vfi_snap.py --rows --ext"
                    % ", ".join(miss_nvl2_watch))
                return RC_REFUSED
    if any(post["rows"][r] != pre["rows"][r] for r in fc.DIE_ID_ROWS):
        log("MISMATCH: the die ID rows differ: the after-snapshot is of a different card")
        return RC_WRONG_CARD
    lp = fc.layout_problems(post)
    if lp:
        log("MISMATCH: the after-snapshot: %s" % "; ".join(lp))
        return RC_FAULT
    want = {rec["row"]: rec["word"] for rec in plan["records"]}
    col_writes = plan.get("column_writes") or []
    col_all_mask = {}
    for cw in col_writes:
        col_all_mask[cw["row"]] = col_all_mask.get(cw["row"], 0) | cw["delta_mask"]
    odd = [r for r in range(fc.N_ROWS) if r not in want and r not in col_all_mask and post["rows"][r] != pre["rows"][r]]
    if odd:
        log("MISMATCH: rows outside the plan changed: %s" % odd[:20])
        return RC_FAULT
    for crow, cmask in sorted(col_all_mask.items()):
        pre_v, post_v = pre["rows"][crow], post["rows"][crow]
        if (pre_v & ~post_v) or ((post_v ^ pre_v) & ~cmask):
            log("MISMATCH: column row %d changed outside planned delta mask %#010x (pre %#010x post %#010x)"
                % (crow, cmask, pre_v, post_v))
            return RC_FAULT
    col_done = [i for i, cw in enumerate(col_writes) if (post["rows"][cw["row"]] & cw["delta_mask"]) != 0]
    bad = [r for r in want if post["rows"][r] not in (0, want[r])]
    if bad:
        log("MISMATCH: plan rows hold neither blank nor their record: %s" % bad)
        return RC_FAULT
    order = [rec["row"] for rec in plan["records"]]
    done = [r for r in order if post["rows"][r] == want[r]]
    if done != order[:len(done)]:
        log("MISMATCH: the burned rows are not the first %d of the plan" % len(done))
        return RC_FAULT
    # The card must report what its rows say, whatever prefix is on it, and its defect words must not have moved.
    blocks, bit5 = fc.replay(post["rows"])
    red_in_plan = bool(plan.get("allow_red_groups"))
    now = fc.decode_fields(blocks, fc.FIELDS + (fc.RED_FIELDS if red_in_plan else []) + fc.KEEP_FIELDS)
    fused, defective = fc.card_words(post)
    _, pre_def = fc.card_words(pre)
    wrong = [f.name for f in fc.FLOORSWEEP if fused[f.key] != now[f.key]]
    wrong += [fc.BY_KEY[k].name for k, (reg, bit) in fc.SNAP_PCIE.items() if (post["regs"][reg] >> bit) & 1 != now[k]]
    wrong += ["%s moved" % k for k in pre_def if defective[k] != pre_def[k]]
    if "sys_pipe" in plan["groups"]:
        for rname in fc.EXTENDED_REGS["sys_pipe"]:
            if post["regs"][rname] > 0xFF:
                wrong.append("%s reads %#x, wider than its field" % (rname, post["regs"][rname]))
        for rname in ("OPT_SYS_PIPE_DISABLE", "OPT_SYS_PIPE_STATUS"):
            if post["regs"][rname] != now["sys_pipe_disable"]:
                wrong.append("%s %#x != %#x" % (rname, post["regs"][rname], now["sys_pipe_disable"]))
        if post["regs"]["OPT_SYS_PIPE_DEFECTIVE"] != pre["regs"]["OPT_SYS_PIPE_DEFECTIVE"]:
            wrong.append("OPT_SYS_PIPE_DEFECTIVE moved")
    if "nvdec" in plan["groups"]:
        for rname in fc.EXTENDED_REGS["nvdec"]:
            if post["regs"][rname] > 0x1F:
                wrong.append("%s reads %#x, wider than its field" % (rname, post["regs"][rname]))
        for rname in ("OPT_NVDEC_DISABLE", "OPT_NVDEC_STATUS"):
            if post["regs"][rname] != now["nvdec_disable"]:
                wrong.append("%s %#x != %#x" % (rname, post["regs"][rname], now["nvdec_disable"]))
    if "nvjpg_ofa" in plan["groups"]:
        for rname in fc.EXTENDED_REGS["nvjpg_ofa"]:
            if post["regs"][rname] > 1:
                wrong.append("%s reads %#x, wider than its field" % (rname, post["regs"][rname]))
        jf = post["regs"]["OPT_NVJPG_DISABLE"]
        js = post["regs"]["OPT_NVJPG_STATUS"]
        of = post["regs"]["OPT_OFA_DISABLE"]
        os_ = post["regs"]["OPT_OFA_STATUS"]
        if js != jf:
            wrong.append("OPT_NVJPG_STATUS %#x != OPT_NVJPG_DISABLE %#x" % (js, jf))
        if os_ != of:
            wrong.append("OPT_OFA_STATUS %#x != OPT_OFA_DISABLE %#x" % (os_, of))
        if sorted([now["nvjpg_ofa_bit146"], now["nvjpg_ofa_bit371"]]) != sorted([jf, of]):
            wrong.append("OPT_NVJPG/OPT_OFA (%#x,%#x) != rows (%d,%d)"
                         % (jf, of, now["nvjpg_ofa_bit146"], now["nvjpg_ofa_bit371"]))
    if writes_b23:
        for rname in fc.NVLINK_REGS:
            if post["regs"][rname] > 0x7:
                wrong.append("%s reads %#x, wider than its field" % (rname, post["regs"][rname]))
        if post["regs"]["OPT_NVLINK_DISABLE"] != now["keep_nvlink"]:
            wrong.append("OPT_NVLINK_DISABLE %#x != %#x" % (post["regs"]["OPT_NVLINK_DISABLE"], now["keep_nvlink"]))
        if post["regs"]["OPT_NVLINK_DEFECTIVE"] != pre["regs"]["OPT_NVLINK_DEFECTIVE"]:
            wrong.append("OPT_NVLINK_DEFECTIVE moved")
    if "nvlink" in plan["groups"] and not writes_b23:
        for rname in fc.NVLINK_REGS:
            if post["regs"][rname] > 0x7:
                wrong.append("%s reads %#x, wider than its field" % (rname, post["regs"][rname]))
        if post["regs"]["OPT_NVLINK_DISABLE"] != now["nvlink_disable"]:
            wrong.append("OPT_NVLINK_DISABLE %#x != %#x" % (post["regs"]["OPT_NVLINK_DISABLE"], now["nvlink_disable"]))
        if post["regs"]["OPT_NVLINK_DEFECTIVE"] != pre["regs"]["OPT_NVLINK_DEFECTIVE"]:
            wrong.append("OPT_NVLINK_DEFECTIVE moved")
    if "reconfig" in plan["groups"] and "tpc_reconfig" in post:
        for g in range(fc.TOTAL_GPC):
            if post["tpc_reconfig"][g] != now["reconfig_gpc%d" % g]:
                wrong.append("OPT_TPC_GPC%d_RECONFIG %#x != %#x" % (g, post["tpc_reconfig"][g], now["reconfig_gpc%d" % g]))
    if "a100_devid" in plan["groups"] and "DEVIDA" in post["regs"]:
        if (post["regs"]["DEVIDA"] & 0xFFFF) != now["pcie_devida"]:
            wrong.append("DEVIDA %#06x != %#06x" % (post["regs"]["DEVIDA"] & 0xFFFF, now["pcie_devida"]))
    magic_pre, magic_post = pre["regs"]["OPT_PCIE_MAGIC_BITS_D"], post["regs"]["OPT_PCIE_MAGIC_BITS_D"]
    if (magic_pre ^ magic_post) & ~(1 << 25):
        wrong.append("PCIE_MAGIC_BITS_D %#010x (before %#010x)" % (magic_post, magic_pre))
    if bit5 is not None or wrong:
        log("MISMATCH: the card does not report what its rows say: %s" % (wrong or "bit 5 at row %d" % bit5))
        return RC_FAULT
    if len(done) < len(order) or len(col_done) < len(col_writes):
        done_set = set(done)
        done_recs = [rec for rec in plan["records"] if rec["row"] in done_set]
        if any(f in MEDIA_FIELDS for r in done_recs for f in r.get("fields", ())):
            log("PARTIAL (REGISTERS AT TARGET FOR DONE ROWS; ENGINES NOT VERIFIED): %d of %d records on card; "
                "run functional media test (rows %s). Finishing it is a new decision: review before any new window."
                % (len(done), len(order), done))
            return RC_MEDIA_PARTIAL_UNVERIFIED
        col_part = (", %d of %d column writes" % (len(col_done), len(col_writes))) if col_writes else ""
        log("PARTIAL: %d of %d records%s are on the card (rows %s) and the card reports them consistently. Finishing "
            "it is a new decision: review before any new window." % (len(done), len(order), col_part, done))
        return RC_PARTIAL
    if any(now[k] != res["final"][k] for k in res["final"]):
        log("MISMATCH: every record is on the card but the decoded fields differ from the plan's result")
        return RC_FAULT
    ext_bad = []
    if "sys_pipe" in plan["groups"]:
        tgt = post["regs"]["OPT_SYS_PIPE_DEFECTIVE"] & 0xFF
        for rname in ("OPT_SYS_PIPE_DISABLE", "OPT_SYS_PIPE_STATUS"):
            if post["regs"][rname] != tgt:
                ext_bad.append("%s %#x != target %#x" % (rname, post["regs"][rname], tgt))
    if "nvdec" in plan["groups"]:
        tgt = plan["media_keep_off"]["nvdec"]
        for rname in ("OPT_NVDEC_DISABLE", "OPT_NVDEC_STATUS"):
            if post["regs"][rname] != tgt:
                ext_bad.append("%s %#x != target %#x" % (rname, post["regs"][rname], tgt))
    if "nvjpg_ofa" in plan["groups"]:
        tgt = plan["media_keep_off"]["nvjpg_ofa"]
        for rname in ("OPT_NVJPG_DISABLE", "OPT_NVJPG_STATUS", "OPT_OFA_DISABLE", "OPT_OFA_STATUS"):
            if post["regs"][rname] != tgt:
                ext_bad.append("%s %#x != target %#x" % (rname, post["regs"][rname], tgt))
    if writes_b23 and "nvlink" not in plan["groups"]:
        kept_nvlink = res["final"]["keep_nvlink"]
        if post["regs"]["OPT_NVLINK_DISABLE"] != kept_nvlink:
            ext_bad.append("OPT_NVLINK_DISABLE %#x != kept %#x" % (post["regs"]["OPT_NVLINK_DISABLE"], kept_nvlink))
    if "nvlink" in plan["groups"]:
        tgt_nvl = res["final"]["nvlink_disable"]
        if post["regs"]["OPT_NVLINK_DISABLE"] != tgt_nvl:
            ext_bad.append("OPT_NVLINK_DISABLE %#x != target %#x" % (post["regs"]["OPT_NVLINK_DISABLE"], tgt_nvl))
    if ext_bad:
        log("MISMATCH: cold post-burn extended registers did not reach targets: %s" % ", ".join(ext_bad))
        return RC_FAULT
    s = res["summary"]
    ext_notes = []
    if "sys_pipe" in plan["groups"]:
        ext_notes.append("SYS_PIPE 0x%02x (%d pipes)"
                         % (s["sys_pipe_after"], 8 - bin(s["sys_pipe_after"] & 0xFF).count("1")))
    if "nvdec" in plan["groups"]:
        ext_notes.append("NVDEC 0x%02x (%d engines)"
                         % (s["nvdec_after"], 5 - bin(s["nvdec_after"] & 0x1F).count("1")))
    if "nvjpg_ofa" in plan["groups"]:
        ext_notes.append("NVJPG/OFA %s" % ("kept off" if plan["media_keep_off"]["nvjpg_ofa"] else "0 (unverified)"))
    if col_writes:
        ext_notes.append("%d column write(s) verified" % len(col_writes))
    if "a100_devid" in plan["groups"]:
        ext_notes.append("DEVIDA %#06x" % res["final"]["pcie_devida"])
    ext_tail = ("; " + ", ".join(ext_notes)) if ext_notes else ""
    if "nvdec" in plan["groups"] or "nvjpg_ofa" in plan["groups"]:
        log("REGISTERS AT TARGET; ENGINES NOT VERIFIED: all %d records are on the card and cold registers match "
            "targets: SM ceiling %d, FBP mask %#05x (%d GB), PCIe disable bits all as planned%s"
            % (len(order), s["sm_ceiling_after"], s["fbp_after"], s["gib_after"], ext_tail))
        log("Run fuseplan on the after-snapshot too: it should plan nothing.")
        return RC_MEDIA_UNVERIFIED
    log("COMPLETE: all %d records are on the card and the boot applied them: SM ceiling %d, FBP mask %#05x (%d GB), "
        "PCIe disable bits all as planned%s" % (len(order), s["sm_ceiling_after"], s["fbp_after"], s["gib_after"],
                                                 ext_tail))
    log("Run fuseplan on the after-snapshot too: it should plan nothing.")
    return RC_OK


# ---------------------------------------------------------------- on the card

def verify_partial_journal(path: str, plan_sha256: str):
    """Verify a prior burn journal proves a failed, interrupted, or mid-PROGRAM-crashed PROGRAM on one row of
    this exact plan. Returns (row, None) on success or (None, reason)."""
    hint = ("Do NOT cold-boot: a cold boot applies the partial record of the partial row; "
            "keep the window, find the journal (in --outdir, default vfi-burns), else stop for an owner decision")
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
    except OSError as e:
        return None, "cannot read %s: %s; %s" % (path, e, hint)
    if not lines:
        return None, "empty journal; %s" % hint
    events = []
    for i, ln in enumerate(lines, 1):
        try:
            ev = json.loads(ln)
        except ValueError as e:
            return None, "line %d is not valid JSON: %s; %s" % (i, e, hint)
        if not isinstance(ev, dict):
            return None, "line %d is not a JSON object; %s" % (i, hint)
        events.append(ev)
    starts = [ev for ev in events if ev.get("event") == "start"]
    if not starts:
        return None, "missing start event; %s" % hint
    if str(starts[0].get("plan_sha256", "")).lower() != plan_sha256.lower():
        return None, "journal plan_sha256 does not match this plan; %s" % hint
    last_prog_idx = None
    for idx, ev in enumerate(events):
        if ev.get("event") == "program":
            last_prog_idx = idx
    if last_prog_idx is None:
        return None, "journal has no program event; %s" % hint
    row = events[last_prog_idx].get("row")
    if isinstance(row, bool) or not isinstance(row, int):
        return None, "last program event has no integer row; %s" % hint
    tail = events[last_prog_idx + 1:]
    if any(ev.get("event") == "programmed" and ev.get("row") == row for ev in tail):
        return None, "row %d already completed in journal; %s" % (row, hint)
    if any(ev.get("event") == "end" and ev.get("rc") == 0 for ev in tail):
        return None, "journal ended cleanly (rc 0) after program of row %d; %s" % (row, hint)
    if tail and not any(ev.get("event") in ("fault", "poisoned", "interrupted") for ev in tail):
        return None, ("last program event for row %d did not end in fault, poisoned, interrupted, or mid-PROGRAM "
                      "truncation; %s" % (row, hint))
    return row, None


def _is_pure_red_ff(rec: dict) -> bool:
    r_groups = {fc.ALL_BY_KEY[k].group for k in (rec.get("fields") or ()) if k in fc.ALL_BY_KEY}
    return bool(r_groups) and r_groups.issubset(fc.RED_FF_GROUPS)


def session(bar, plan, snap, res, mode, log=print, confirm=None, step_confirm=None, test_row_only=False,
            complete_partial=False, journal=None, guard=None, sleep=None, clock=None, partial_row=None) -> int:
    """arm-check or burn on an open Bar0. Every precondition is checked before the first write that matters.

    A journal write that fails is reported and the run goes on to its normal end, but a run that wrote to the card
    and could not journal everything returns 3: its record is incomplete."""
    if mode not in MODES:
        raise ValueError("unknown mode %r" % (mode,))
    guard = guard or _NoGuard()
    jfail = []

    def jr(event, **kw):
        if journal is None:
            return
        try:
            journal(event, **kw)
        except Exception as e:   # noqa: BLE001 - a full disk must not change what happens to the card
            jfail.append(event)
            try:
                sys.stderr.write("WARN: journal %s failed: %s\n" % (event, e))
            except Exception:   # noqa: BLE001
                pass

    pnote_box = [""]
    rc = _session(bar, plan, snap, res, mode, log, confirm, step_confirm, test_row_only, complete_partial, jr,
                  guard, sleep, clock, partial_row, pnote_box=pnote_box)
    if jfail and bar.writes and rc in (RC_OK, RC_ABORTED, RC_REFUSED, RC_WINDOW, RC_WRONG_CARD):
        if pnote_box[0]:
            _quiet(lambda: log("STOP: the journal could not record %s. Treat the card state as uncertain.%s"
                               % (", ".join(jfail), pnote_box[0])))
        else:
            _quiet(lambda: log("STOP: the journal could not record %s. Treat the card state as uncertain: cold-boot, "
                               "take a cold snapshot, run verify." % ", ".join(jfail)))
        return RC_FAULT
    return rc


def _session(bar, plan, snap, res, mode, log, confirm, step_confirm, test_row_only, complete_partial, jr, guard,
             sleep, clock, partial_row=None, pnote_box=None) -> int:
    kw = {}
    if sleep is not None:
        kw["sleep"] = sleep
    if clock is not None:
        kw["clock"] = clock
    recs = plan["records"]
    # uncertain: a controller transition (sense, arm, PROGRAM) started and has not been confirmed and recorded. An
    # interrupt that lands then (even while a fault is unwinding) is a fault, never a clean abort.
    state = {"armed": False, "programmed": 0, "uncertain": False, "pnote": ""}

    def set_pnote(msg: str) -> None:
        state["pnote"] = msg
        if pnote_box is not None:
            pnote_box[0] = msg

    def armed_note():
        if state["pnote"]:
            return (" The controller is still armed." if state["armed"] else "") + state["pnote"]
        return (" The controller is still armed: cold-boot before anything else touches the card." if state["armed"]
                else " Cold-boot the card.")

    try:
        st = fm.status(bar)
        jr("status-before", **{k: "%#x" % v for k, v in st.items()})
        log("before: " + " ".join("%s=%#x" % (k, v) for k, v in st.items()))
        p = fm.entry_problems(st)
        if p:
            for x in p:
                log("NOT IN THE WINDOW: %s" % x)
            log("nothing was written")
            jr("refused", why=p)
            return RC_WINDOW
        state["uncertain"] = True
        with guard.critical():
            fm.enable_sw_override(bar)
            fm.sense(bar, **kw)
            state["uncertain"] = False
        st = fm.status(bar)
        jr("status-after-sense", **{k: "%#x" % v for k, v in st.items()})
        p = fm.window_problems(st)
        if p:
            for x in p:
                log("NOT IN THE WINDOW after the sense: %s" % x)
            jr("refused", why=p)
            return RC_WINDOW
        log("window: open after the sense (DSOV 0, CRC 0x55, EFP 1, PLM 0xffffffff, DEBUGCTRL 0, idle)")

        die = fm.read_rows(bar, fc.DIE_ID_ROWS, **kw)
        bad = [r for r in fc.DIE_ID_ROWS if die[r] != snap["rows"][r]]
        jr("die-id", match=not bad, rows_differing=bad)
        if bad:
            log("WRONG CARD: die ID rows %s differ from the snapshot. This is not the card the plan was made for." % bad)
            return RC_WRONG_CARD
        log("die ID rows 8-15 match the snapshot")

        live = fm.read_rows(bar, COMPARE_ROWS, **kw)
        col_writes = plan.get("column_writes") or []
        col_all_mask = {}
        for cw in col_writes:
            col_all_mask[cw["row"]] = col_all_mask.get(cw["row"], 0) | cw["delta_mask"]
        want = {r["row"]: r["word"] for r in recs}
        order = [r["row"] for r in recs]
        diff = [r for r in COMPARE_ROWS if live[r] != snap["rows"][r]]
        done = [r for r in diff if want.get(r) == live[r]]
        partial = [r for r in diff if r in want and live[r] != want[r] and live[r] & ~want[r] == 0]
        col_valid_rows = set()
        for crow, cmask in col_all_mask.items():
            if crow in diff:
                sv, lv = snap["rows"][crow], live[crow]
                if (sv & ~lv) == 0 and ((lv ^ sv) & ~cmask) == 0:
                    col_valid_rows.add(crow)
        other = [r for r in diff if r not in done and r not in partial and r not in col_valid_rows]
        col_done = [i for i, cw in enumerate(col_writes) if (live[cw["row"]] & cw["delta_mask"]) != 0]
        col_pending = [cw for i, cw in enumerate(col_writes) if i not in col_done]
        if partial:
            set_pnote(" Row %d still holds a partial record, which a cold boot would apply: do NOT cold-boot on "
                      "your own; keep the journal and stop for an owner decision." % partial[0])
        jr("row-compare", rows="0-%d" % COMPARE_ROWS[-1], differing=len(diff), already_burned=done,
           partial={str(r): "%#010x" % live[r] for r in partial}, other=other)
        if other:
            if state["pnote"]:
                log("REFUSED: rows %s differ from the snapshot and are not plan rows holding their record.%s"
                    % (other[:20], state["pnote"]))
            else:
                log("REFUSED: rows %s differ from the snapshot and are not plan rows holding their record. Take a new cold "
                    "snapshot and a new plan." % other[:20])
            return RC_REFUSED
        if sorted(done) != order[:len(done)]:
            if state["pnote"]:
                log("REFUSED: the plan rows already burned (%s) are not the first %d of the plan.%s"
                    % (done, len(done), state["pnote"]))
            else:
                log("REFUSED: the plan rows already burned (%s) are not the first %d of the plan" % (done, len(done)))
            return RC_REFUSED
        if complete_partial and not partial:
            log("REFUSED: --complete-partial was given but no plan row holds part of its record; run burn without it")
            return RC_REFUSED
        if partial:
            next_row = order[len(done)] if len(done) < len(order) else None
            if partial != [next_row]:
                log("REFUSED: rows %s hold part of their record and are not the next row of the plan. "
                    "Do NOT cold-boot: a cold boot applies the partial record of row(s) %s; keep the window, "
                    "find the journal (in --outdir, default vfi-burns), else stop for an owner decision"
                    % (partial, partial))
                return RC_REFUSED
            if not (mode == "burn" and complete_partial):
                log("REFUSED: row %d holds %#010x, part of its record %#010x (a PROGRAM that half-took, or a record from "
                    "another plan). Do NOT cold-boot: a cold boot applies the partial record of row %d; keep the window, "
                    "find the journal (in --outdir, default vfi-burns), else stop for an owner decision. To complete a "
                    "proven half-take in this window, run burn again with --complete-partial --partial-journal <journal> "
                    "(programming a non-blank row has never been done on a card)."
                    % (partial[0], live[partial[0]], want[partial[0]], partial[0]))
                return RC_REFUSED
            if partial_row is not None and partial != [partial_row]:
                log("REFUSED: partial row %d does not match --partial-journal row %d. "
                    "Do NOT cold-boot: a cold boot applies the partial record of row %d; keep the window, "
                    "find the journal (in --outdir, default vfi-burns), else stop for an owner decision"
                    % (partial[0], partial_row, partial[0]))
                return RC_REFUSED
        log("rows 0-%d match the snapshot%s%s" % (COMPARE_ROWS[-1], " except %d plan row(s) already burned: %s"
                                                   % (len(done), done) if done else "",
                                                   "; row %d is half-programmed" % partial[0] if partial else ""))
        pending = recs[len(done):]
        for line in fc.describe(plan, res, done=done, partial=partial[0] if partial else None, col_done=col_done):
            log(line)

        total_pending = len(col_pending) + len(pending)
        if mode == "arm-check":
            state["uncertain"] = True
            with guard.critical():
                fm.arm(bar)
                state["armed"] = True
                jr("armed", programmed=0, pending=total_pending)
                state["uncertain"] = False
            log("ARMED, every check passed. Nothing was programmed (arm-check; %d record(s) pending). Arming is "
                "volatile: cold-boot the card now." % total_pending)
            return RC_OK
        if not total_pending:
            log("every record of the plan is already on the card: nothing to burn")
            jr("nothing-to-burn")
            return RC_OK

        if test_row_only and not pending and col_pending:
            log("REFUSED: --test-row-only is not supported on column-write-only plans "
                "(burning half a column pair leaves rows asymmetric).")
            jr("refused", why="test-row-only on column-write-only plan")
            return RC_REFUSED
        to_burn = pending[:1] if (test_row_only or partial) else pending
        if partial or test_row_only:
            col_to_burn = []
        else:
            col_to_burn = list(col_pending)
        ff_to_burn = to_burn
        pre_col_ff = [r for r in ff_to_burn if not _is_pure_red_ff(r)]
        red_ff = [r for r in ff_to_burn if _is_pure_red_ff(r)]
        if col_to_burn:
            to_burn = pre_col_ff + col_to_burn + red_ff
        if confirm is not None and not confirm(to_burn):
            jr("aborted", programmed=0, armed=False)
            _quiet(lambda: log("aborted: nothing was programmed and the controller was not armed.%s" % state["pnote"]))
            return RC_ABORTED
        state["uncertain"] = True
        with guard.critical():
            fm.arm(bar)
            state["armed"] = True
            jr("armed", pending=len(to_burn))
            state["uncertain"] = False
        log("armed")

        def _burn_ff_record(rec, is_test_row):
            if step_confirm is not None:
                reason_box = {}
                sc_fn = globals()["step_confirm"]
                if step_confirm is sc_fn:
                    ok = step_confirm(rec, jlog=jr, reason_out=reason_box)
                else:
                    sc_fn.last_reason = None
                    sc_fn.last_why = None
                    ok = step_confirm(rec)
                    if sc_fn.last_reason is not None:
                        reason_box["reason"] = sc_fn.last_reason
                    if sc_fn.last_why is not None:
                        reason_box["why"] = sc_fn.last_why
                if not ok:
                    ab_kw = dict(before_row=rec["row"], programmed=state["programmed"], armed=True)
                    if reason_box.get("reason"):
                        ab_kw["reason"] = reason_box["reason"]
                    if reason_box.get("why"):
                        ab_kw["why"] = reason_box["why"]
                    jr("aborted", **ab_kw)
                    _quiet(lambda: log("aborted before row %d: %d record(s) programmed this run.%s"
                                       % (rec["row"], state["programmed"], armed_note())))
                    return RC_ABORTED
            jr("program", row=rec["row"], record="%#010x" % rec["word"], expect="%#010x" % live[rec["row"]])
            state["uncertain"] = True
            with guard.critical():
                how = fm.program_row(bar, rec["row"], rec["word"], expect=live[rec["row"]], **kw)
                state["programmed"] += 1
                if partial and rec["row"] == partial[0]:
                    set_pnote("")
                jr("programmed", row=rec["row"], result=how)
                state["uncertain"] = False
            log("row %3d: %s %#010x, read back OK, controller OK (%s)%s"
                % (rec["row"], how, rec["word"], ",".join(rec["fields"]),
                   "  <- test row" if is_test_row else ""))
            return None

        # Burn order: Green FF -> Yellow FF -> column writes (ECC before remap) -> Red FF (DEVIDA dead last).
        ff_idx = 0
        for rec in pre_col_ff:
            rc_ab = _burn_ff_record(rec, is_test_row=(ff_idx == 0 and not done and not partial))
            if rc_ab is not None:
                return rc_ab
            ff_idx += 1
        for cw in col_to_burn:
            st_errs = fc.validate_column_write_static(cw)
            if st_errs:
                raise fm.FuseError("refused column write: " + st_errs[0])
            crow, cbit, cmask = cw["row"], cw["bit"], cw["delta_mask"]
            cur_before = live[crow]
            if cur_before & cmask:
                continue
            cw_prompt_rec = {
                "row": crow, "word": cmask,
                "fields": ["%s:bit%d(%#010x->%#010x)" % (cw["group"], cbit, cur_before, cur_before | cmask)],
                "column": True, "group": cw["group"], "name": cw["name"], "bit": cbit,
                "before": cur_before, "after": cur_before | cmask,
            }
            if step_confirm is not None:
                col_reason_box = {}
                sc_fn = globals()["step_confirm"]
                if step_confirm is sc_fn:
                    ok = step_confirm(cw_prompt_rec, jlog=jr, reason_out=col_reason_box)
                else:
                    sc_fn.last_reason = None
                    sc_fn.last_why = None
                    ok = step_confirm(cw_prompt_rec)
                    if sc_fn.last_reason is not None:
                        col_reason_box["reason"] = sc_fn.last_reason
                    if sc_fn.last_why is not None:
                        col_reason_box["why"] = sc_fn.last_why
                if not ok:
                    ab_kw = dict(before_row=crow, programmed=state["programmed"], armed=True, column=True)
                    if col_reason_box.get("reason"):
                        ab_kw["reason"] = col_reason_box["reason"]
                    if col_reason_box.get("why"):
                        ab_kw["why"] = col_reason_box["why"]
                    jr("aborted", **ab_kw)
                    _quiet(lambda: log("aborted before column row %d: %d write(s) programmed this run.%s"
                                       % (crow, state["programmed"], armed_note())))
                    return RC_ABORTED
            jr("program-column", row=crow, bit=cbit, group=cw["group"], name=cw["name"],
               delta_mask="%#010x" % cmask, expect_before="%#010x" % cur_before)
            state["uncertain"] = True
            with guard.critical():
                how = fm.program_column_row(bar, crow, cmask, expect_before=cur_before, **kw)
                live[crow] = (cur_before | cmask) & 0xFFFFFFFF
                state["programmed"] += 1
                jr("programmed-column", row=crow, bit=cbit, after="%#010x" % live[crow], result=how)
                state["uncertain"] = False
            log("col row %3d: %s delta %#010x (bit %d, %#010x -> %#010x), read back OK, controller OK (%s)"
                % (crow, how, cmask, cbit, cur_before, live[crow], cw["group"]))
        for rec in red_ff:
            rc_ab = _burn_ff_record(rec, is_test_row=(ff_idx == 0 and not done and not partial))
            if rc_ab is not None:
                return rc_ab
            ff_idx += 1
        st = fm.status(bar)
        jr("status-after", **{k: "%#x" % v for k, v in st.items()})
        p = fm.window_problems(st, armed=True)
        if p:
            raise fm.FuseError("after the last row: " + "; ".join(p))
        total_ops = len(recs) + len(col_writes)
        done_ops = len(done) + len(col_done)
        left = total_ops - done_ops - state["programmed"]
        log("done: %d record(s) programmed this run; %d of the plan's %d now on the card%s."
            % (state["programmed"], total_ops - left, total_ops,
               "; cold-boot and verify before burning the rest" if partial and left else
               "; run burn again for the rest" if left else ""))
        log("The controller is still armed. Next: full power off (a cold boot), then vfi_snap.py --rows and "
            "vfi_burn.py verify.")
        return RC_OK
    except fm.FuseError as e:
        jr("poisoned" if isinstance(e, fm.Poisoned) else "fault", why=str(e), programmed=state["programmed"])
        _quiet(lambda: log("STOP: %s" % e))
        if state["pnote"]:
            _quiet(lambda: log("%d record(s) verified this run. Treat the card as suspect: no retries.%s"
                               % (state["programmed"], state["pnote"])))
        else:
            _quiet(lambda: log("%d record(s) verified this run. Treat the card as suspect: no retries. Cold-boot it, take a cold "
                               "snapshot and run verify." % state["programmed"]))
        return RC_FAULT
    except (KeyboardInterrupt, EOFError) as e:
        if state["uncertain"]:
            jr("fault", why="interrupted during a controller operation: %r" % e, programmed=state["programmed"])
            if state["pnote"]:
                _quiet(lambda: log("STOP: %s during an unfinished controller operation: %d record(s) verified this run. "
                                   "The card state is uncertain.%s" % (type(e).__name__, state["programmed"], state["pnote"])))
            else:
                _quiet(lambda: log("STOP: %s during an unfinished controller operation: %d record(s) verified this run. The card state is "
                                   "uncertain: cold-boot, take a cold snapshot, run verify." % (type(e).__name__, state["programmed"])))
            return RC_FAULT
        jr("interrupted", why=repr(e), programmed=state["programmed"], armed=state["armed"])
        _quiet(lambda: log("STOPPED by %s between controller operations: %d record(s) programmed and verified this run.%s"
                           % (type(e).__name__, state["programmed"], armed_note())))
        return RC_ABORTED
    except Exception as e:   # noqa: BLE001 - anything unexpected leaves the card state uncertain
        jr("fault", why=repr(e), programmed=state["programmed"])
        if state["pnote"]:
            _quiet(lambda: log("STOP: unexpected %s: %s. The card state is uncertain.%s"
                               % (type(e).__name__, e, state["pnote"])))
        else:
            _quiet(lambda: log("STOP: unexpected %s: %s. The card state is uncertain: cold-boot, take a cold snapshot, run verify."
                               % (type(e).__name__, e)))
        return RC_FAULT


BDF_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")


def bdf_type(s):
    s = s.strip().lower()
    if re.match(r"^[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$", s):
        s = "0000:" + s
    if not BDF_RE.match(s):
        raise argparse.ArgumentTypeError("not a PCI address: %r (want dddd:bb:dd.f)" % s)
    return s


def host_checks(bdf):
    """None when the card may be opened, else the reason. Reads sysfs and 8 bytes of config space only."""
    p = os.path.join("/sys/bus/pci/devices", bdf)
    try:
        if os.geteuid() != 0:
            return "needs root"
        if not os.path.isdir(p):
            return "%s: no such PCI device" % bdf

        def rd(name):
            with open(os.path.join(p, name)) as f:
                return f.read().strip()
        v_id, d_id = rd("vendor").lower(), rd("device").lower()
        if (v_id, d_id) not in (("0x10de", "0x20c2"), ("0x10de", "0x20b5")):
            return "%s is %s:%s, not a CMP 170HX 8 GB (10de:20c2) or A100 80GB rebrand (10de:20b5)" % (bdf, v_id, d_id)
        drv = os.path.join(p, "driver")
        if os.path.lexists(drv) and os.path.basename(os.path.realpath(drv)) != "pci-stub":
            return "%s is bound to %s: only no driver or pci-stub is allowed" % (bdf, os.path.basename(os.path.realpath(drv)))
        fd = os.open(os.path.join(p, "config"), os.O_RDONLY | os.O_CLOEXEC)
        try:
            cfg = os.read(fd, 8)                   # exactly 8 bytes requested, unbuffered
        finally:
            os.close(fd)
        want_cfg_id = (int(d_id, 16) << 16) | 0x10DE
        if len(cfg) != 8 or int.from_bytes(cfg[0:4], "little") != want_cfg_id:
            return "config space does not read 10de:%s (link down?)" % d_id[2:]
        if not int.from_bytes(cfg[4:6], "little") & 2:
            return "memory decode is off (COMMAND bit 1)"
        if os.path.getsize(os.path.join(p, "resource0")) < BAR0_LEN:
            return "BAR0 is smaller than 16 MB"
    except OSError as e:
        return "sysfs: %s" % e
    return None


def take_lock(path=LOCK_PATH):
    """The lock every tool that runs fuse controller commands takes first (tools/cardlock.py)."""
    return cardlock.take(path)


def is_root():
    return os.geteuid() == 0


def open_card(bdf, read_only):
    path = os.path.join("/sys/bus/pci/devices", bdf, "resource0")
    fd = os.open(path, (os.O_RDONLY if read_only else os.O_RDWR) | os.O_SYNC | os.O_CLOEXEC)
    try:
        mm = mmap.mmap(fd, BAR0_LEN, mmap.MAP_SHARED, mmap.PROT_READ | (0 if read_only else mmap.PROT_WRITE))
    finally:
        os.close(fd)
    return mm, memoryview(mm).cast("I")


def cmd_status(a, log=print) -> int:
    if not is_root():
        log("REFUSED: needs root")
        return RC_REFUSED
    try:
        lock = take_lock()
    except OSError as e:
        log("REFUSED: lock %s: %s (another vfi_burn run?)" % (LOCK_PATH, e))
        return RC_REFUSED
    try:
        why = host_checks(a.bdf)
        if why:
            log("REFUSED: " + why)
            return RC_REFUSED
        mm, mv = open_card(a.bdf, read_only=True)
        try:
            bar = fm.Bar0(mv, read_only=True)
            try:
                st = fm.status(bar)
            except fm.Poisoned as e:
                log("STOP: %s" % e)
                return RC_FAULT
            for k, v in st.items():
                log("%-16s %#010x" % (k, v))
            p = fm.entry_problems(st)
            log("window: " + ("open (the sense and the full checks come at arm-check or burn)" if not p
                              else "closed: " + "; ".join(p)))
            return RC_OK if not p else RC_WINDOW
        finally:
            mv.release()
            mm.close()
    finally:
        os.close(lock)


def tty_input(prompt):
    """A prompt answered on a terminal only; None on EOF or a non-terminal stdin, '' on bare Enter."""
    if not sys.stdin.isatty():
        _quiet(lambda: print(prompt + "(stdin is not a terminal: no)"))
        return None
    try:
        return input(prompt)
    except EOFError:
        return None


def step_confirm(rec, jlog=None, reason_out=None) -> bool:
    """Prompt on a TTY for exact 'GO <row>', re-prompting on typos; STOP/ABORT/EOF/non-TTY/signal aborts cleanly."""
    step_confirm.last_reason = None
    step_confirm.last_why = None
    row = rec["row"]
    if rec.get("column"):
        prompt = ("ONE-SHOT COLUMN row %d <- delta %#010x (%s: bit %d, %#010x -> %#010x). "
                  "Type GO %d to burn it (or STOP to abort here): "
                  % (row, rec["word"], rec["group"], rec["bit"], rec["before"], rec["after"], row))
    else:
        prompt = ("row %d <- %#010x (%s). Type GO %d to burn it (or STOP to abort here): "
                  % (row, rec["word"], ",".join(rec["fields"]), row))

    def _abort(reason, why=None):
        step_confirm.last_reason = reason
        step_confirm.last_why = why
        if reason_out is not None:
            reason_out["reason"] = reason
            if why is not None:
                reason_out["why"] = why
        return False

    while True:
        try:
            ans = tty_input(prompt)
        except KeyboardInterrupt as e:
            return _abort("interrupted", why=repr(e))
        if ans is None:
            return _abort("eof")
        norm = " ".join(ans.strip().split())
        if norm.upper() in ("STOP", "ABORT"):
            return _abort("stop")
        parts = norm.split(" ")
        if len(parts) == 2 and parts[0].upper() == "GO" and parts[1] == str(row):
            return True
        try:
            print("  got %r, type exactly GO %d (or STOP to abort cleanly)" % (norm, row), flush=True)
        except KeyboardInterrupt as e:
            return _abort("interrupted", why=repr(e))
        except Exception:   # noqa: BLE001 - console output never crashes the prompt loop
            pass
        if jlog is not None:
            try:
                jlog("reprompt", row=row, answer_len=len(ans))
            except KeyboardInterrupt as e:
                return _abort("interrupted", why=repr(e))
            except Exception as e:   # noqa: BLE001 - a journal failure must warn, not crash the prompt
                try:
                    sys.stderr.write("WARN: journal reprompt failed: %s\n" % e)
                except KeyboardInterrupt as ki:
                    return _abort("interrupted", why=repr(ki))
                except Exception:   # noqa: BLE001
                    pass


step_confirm.last_reason = None
step_confirm.last_why = None


def cmd_card(a, log=print, node=None) -> int:
    io = {}
    ms_path = getattr(a, "media_sweep", None)
    lf_path = getattr(a, "log_file", None)
    got = load_inputs(a.plan, a.snapshot, log, io, allowed_groups=getattr(a, "allow_group", ()),
                      media_keep_off=_media_keep_off_from_args(a), media_sweep_path=ms_path,
                      log_file=lf_path)
    if got is None:
        return RC_REFUSED
    plan, snap, res = got
    sums = (io["plan_sha"], io["snap_sha"])
    if (a.plan_sha256.lower(), a.snapshot_sha256.lower()) != sums:
        log("REFUSED: the files are not the ones checked (plan-sha256 %s, snapshot-sha256 %s); run check again"
            % sums)
        return RC_REFUSED
    if not fuseplan_crosscheck(io["snap_raw"], plan, log, node=node, media_sweep_path=ms_path):
        return RC_REFUSED
    partial_row = None
    if a.cmd == "burn":
        cp_flag = bool(getattr(a, "complete_partial", False))
        pj_path = getattr(a, "partial_journal", None)
        if pj_path and not cp_flag:
            log("REFUSED: --partial-journal requires --complete-partial")
            return RC_REFUSED
        if cp_flag:
            if not pj_path:
                log("REFUSED: --complete-partial requires --partial-journal <path> proving a half-programmed row for "
                    "this plan. Do NOT cold-boot: a cold boot applies the partial record of the partial row; keep the "
                    "window, find the journal (in --outdir, default vfi-burns), else stop for an owner decision")
                return RC_REFUSED
            partial_row, pj_err = verify_partial_journal(pj_path, sums[0])
            if pj_err:
                log("REFUSED: --partial-journal: %s" % pj_err)
                return RC_REFUSED
    ext = [g for g in fc.GROUP_ORDER if g in plan["groups"] and g in fc.EXTENDED_GROUPS]
    ext_confirmed = None
    step_arg = getattr(a, "step", None)
    if a.cmd == "burn" and ext:
        if getattr(a, "yes", False):
            log("REFUSED: --yes is forbidden for extended groups (%s)" % ", ".join(ext))
            return RC_REFUSED
        if step_arg is None:
            log("REFUSED: extended groups (%s) require explicit --step (GO per row) or --no-step (continuous BurnAll after BURN <n>)." % ", ".join(ext))
            return RC_REFUSED
        ms_note = ""
        ms_ev = io.get("media_sweep")
        if ms_ev:
            if ms_ev["mode"] == "log":
                lp_bn = os.path.basename(ms_ev["log_path"]) if ms_ev.get("log_path") else ""
                src_part = ("log_path=%s log_sha256=%s" % (lp_bn, ms_ev["log_sha256"][:12])
                            if lp_bn else "log_sha256=%s" % ms_ev["log_sha256"][:12])
            else:
                src_part = "attested_card=%s" % ms_ev["attested_card"]
            ms_note = (" media record sha256=%s mode=%s utc=%s source=(%s)."
                       % (ms_ev["sha256"][:12], ms_ev["mode"], ms_ev["utc"], src_part))
            if (ms_ev["mode"] == "log" and getattr(a, "log_file", None) is None
                    and fc.media_sweep_log_target(ms_ev, sweep_path=getattr(a, "media_sweep", None)) is None):
                ms_note += (" WARNING: the probe log is not on disk here, so it was NOT re-hashed"
                            " (the sweep file is an unauthenticated record).")
        step_mode_note = (
            "The BURN confirmation and GO per row below cover these rows."
            if getattr(a, "step", False) else
            "Running in --no-step (BurnAll) mode: the single BURN confirmation below covers all rows continuously with per-row read-back and health checks."
        )
        log("WARNING: this burn enables opt-in extended group(s) %s.%s Media engines cannot be tested before the "
            "burn and fuse writes are permanent. %s"
            % (", ".join(ext), ms_note, step_mode_note))
        ext_confirmed = (ext, "BURN confirmation + GO per row" if getattr(a, "step", False) else "BURN confirmation (--no-step)")
    red_ordered = [g for g in fc.ALL_GROUP_ORDER + fc.COLUMN_ORDER if g in plan["groups"] and g in fc.RED_GROUPS]
    if a.cmd == "burn" and red_ordered:
        if getattr(a, "yes", False):
            log("REFUSED: --yes is forbidden for Red groups (%s)" % ", ".join(red_ordered))
            return RC_REFUSED
        if step_arg is None:
            log("REFUSED: Red groups (%s) require explicit --step (GO per row) or --no-step (continuous BurnAll after BURN <n>)." % ", ".join(red_ordered))
            return RC_REFUSED
        col_n = len(plan.get("column_writes") or ())
        red_step_note = (
            "The BURN confirmation and GO per row below cover these rows."
            if getattr(a, "step", False) else
            "Running in --no-step (BurnAll) mode: the single BURN confirmation below covers all column writes and FF rows continuously with per-row read-back and health checks."
        )
        log("WARNING: this burn enables RED tier group(s): %s%s. %s" % (
            ", ".join(red_ordered),
            (" (%d one-shot column write(s))" % col_n) if col_n else "",
            red_step_note,
        ))
    if not is_root():
        log("REFUSED: needs root")
        return RC_REFUSED
    try:
        lock = take_lock()
    except OSError as e:
        log("REFUSED: lock %s: %s (another vfi_burn run?)" % (LOCK_PATH, e))
        return RC_REFUSED
    journal = None
    guard = Guard()
    try:
        why = host_checks(a.bdf)
        if why:
            log("REFUSED: " + why)
            return RC_REFUSED
        journal = Journal(os.path.join(a.outdir, "%s-%s-%d.jsonl" % (stamp(), a.cmd, os.getpid())))
        live_did = snap.get("pci_did", "0x20c2")
        try:
            with open(os.path.join("/sys/bus/pci/devices", a.bdf, "device")) as _df:
                live_did = _df.read().strip().lower()
        except OSError:
            pass
        start_kw = dict(mode=a.cmd, bdf=a.bdf, pci_did=live_did, plan_sha256=sums[0], snapshot_sha256=sums[1],
                        records=len(plan["records"]), groups=plan["groups"],
                        allow_group=sorted(set(getattr(a, "allow_group", ()) or ())),
                        step=bool(getattr(a, "step", False)), yes=bool(getattr(a, "yes", False)),
                        test_row_only=bool(getattr(a, "test_row_only", False)),
                        complete_partial=bool(getattr(a, "complete_partial", False)))
        if plan.get("column_writes"):
            start_kw["column_writes"] = len(plan["column_writes"])
        if plan.get("allow_red_groups"):
            start_kw["allow_red_groups"] = list(plan["allow_red_groups"])
        if plan.get("media_keep_off"):
            start_kw["media_keep_off"] = plan["media_keep_off"]
        if plan.get("media_sweep"):
            start_kw["media_sweep_sha256"] = plan["media_sweep"]["sha256"]
        journal("start", **start_kw)
        if io.get("media_sweep"):
            ms_ev = io["media_sweep"]
            ms_jkw = dict(
                sha256=ms_ev["sha256"],
                sweep_utc=ms_ev["utc"],
                tool=ms_ev["tool"],
                mode=ms_ev["mode"],
                snapshot_sha256=ms_ev["snapshot_sha256"],
                die_id_sha256=hashlib.sha256(ms_ev["die_id"].encode("ascii")).hexdigest()[:16],
            )
            if ms_ev["mode"] == "log":
                ms_jkw["log_sha256"] = ms_ev["log_sha256"]
                if ms_ev.get("log_path"):
                    ms_jkw["log_path"] = os.path.basename(ms_ev["log_path"])
            elif ms_ev["mode"] == "owner_attestation":
                ms_jkw["attested_card"] = ms_ev["attested_card"]
            journal("media_sweep", **ms_jkw)
        if ext_confirmed is not None:
            journal("extended_confirm", groups=ext_confirmed[0], typed=ext_confirmed[1])
        if a.cmd == "burn" and red_ordered:
            journal("red_groups", groups=red_ordered)

        def confirm(to_burn):
            if a.yes:
                return True
            ans = tty_input("Burn %d record(s), rows %d to %d, onto %s? This cannot be undone. Type BURN %d to go on, "
                            "anything else aborts: " % (len(to_burn), to_burn[0]["row"], to_burn[-1]["row"], a.bdf,
                                                        len(to_burn)))
            return (ans or "").strip() == "BURN %d" % len(to_burn)

        mm, mv = open_card(a.bdf, read_only=False)
        bar = fm.Bar0(mv, no_program=(a.cmd == "arm-check"))
        return finish_card(bar, mm, mv, guard, journal, log, lambda: session(
            bar, plan, snap, res, a.cmd, log=log, confirm=confirm if a.cmd == "burn" else None,
            step_confirm=step_confirm if getattr(a, "step", False) else None,
            test_row_only=getattr(a, "test_row_only", False),
            complete_partial=getattr(a, "complete_partial", False), journal=journal, guard=guard,
            partial_row=partial_row))
    finally:
        if journal is not None:
            _quiet(journal.close)
        _quiet(lambda: os.close(lock))


def _quiet(fn):
    try:
        fn()
        return True
    except BaseException:   # noqa: BLE001 - cleanup and console output never decide the outcome
        return False


def finish_card(bar, mm, mv, guard, journal, log, run) -> int:
    """Run the session and finish, with one outcome boundary: nothing that fails while reporting or cleaning up turns
    a run that wrote to the card into exit 1. Signals stay held until the journal's end line is down."""
    guard.install()
    try:
        try:
            rc = run()
        except BaseException as e:   # noqa: BLE001 - reporting failed (a broken stdout, ...)
            rc = RC_FAULT if bar.writes else RC_REFUSED
            _quiet(lambda: sys.stderr.write("STOP: %s: %s (%d writes to the card)\n" % (type(e).__name__, e,
                                                                                       len(bar.writes))))
        try:
            with guard.critical():
                journal("end", rc=rc, writes=len(bar.writes))
        except KeyboardInterrupt:
            pass                     # the end line is down: keep the outcome the session chose
        except BaseException:   # noqa: BLE001
            if bar.writes:
                rc = RC_FAULT
        _quiet(lambda: log("journal: %s" % journal.path))
        return rc
    finally:
        _quiet(guard.restore)
        _quiet(mv.release)
        _quiet(mm.close)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    allow_choices = list(fc.EXTENDED_GROUPS) + list(fc.RED_GROUPS)
    allow_help = "authorize an extended or red group (repeatable)"
    nvdec_mko_help = "5-bit NVDEC keep-off mask (0..31 or 0x00..0x1f; required when plan includes nvdec)"
    nvjpg_mko_help = "NVJPG/OFA keep-off bit (0 or 1; required when plan includes nvjpg_ofa)"
    sweep_help = "path to ga100-media-sweep-v1 JSON sweep artifact (required when plan includes nvdec or nvjpg_ofa)"
    log_file_help = "optional Mode A sweep probe log path to re-hash against log_sha256"
    p = sub.add_parser("check")
    p.add_argument("--plan", required=True)
    p.add_argument("--snapshot", required=True, help="the cold vfi_snap.py --rows snapshot the plan was made from")
    p.add_argument("--allow-group", action="append", default=[], choices=allow_choices, help=allow_help)
    p.add_argument("--allow-red-group", dest="allow_group", action="append", choices=list(fc.RED_GROUPS), help=allow_help)
    p.add_argument("--media-keep-off-nvdec", type=nvdec_keep_off_type, default=None, help=nvdec_mko_help)
    p.add_argument("--media-keep-off-nvjpg-ofa", type=nvjpg_ofa_keep_off_type, default=None, help=nvjpg_mko_help)
    p.add_argument("--media-sweep", default=None, help=sweep_help)
    p.add_argument("--log-file", default=None, help=log_file_help)
    p = sub.add_parser("status")
    p.add_argument("--bdf", type=bdf_type, required=True)
    for name in MODES:
        p = sub.add_parser(name)
        p.add_argument("--bdf", type=bdf_type, required=True)
        p.add_argument("--plan", required=True)
        p.add_argument("--snapshot", required=True)
        p.add_argument("--plan-sha256", required=True, help="from check")
        p.add_argument("--snapshot-sha256", required=True, help="from check")
        p.add_argument("--outdir", default="vfi-burns", help="where the 0600 journal goes")
        p.add_argument("--allow-group", action="append", default=[], choices=allow_choices, help=allow_help)
        p.add_argument("--allow-red-group", dest="allow_group", action="append", choices=list(fc.RED_GROUPS), help=allow_help)
        p.add_argument("--media-keep-off-nvdec", type=nvdec_keep_off_type, default=None, help=nvdec_mko_help)
        p.add_argument("--media-keep-off-nvjpg-ofa", type=nvjpg_ofa_keep_off_type, default=None, help=nvjpg_mko_help)
        p.add_argument("--media-sweep", default=None, help=sweep_help)
        p.add_argument("--log-file", default=None, help=log_file_help)
        if name == "burn":
            p.add_argument("--test-row-only", action="store_true", help="burn only the next record, then stop")
            step_grp = p.add_mutually_exclusive_group()
            step_grp.add_argument("--step", dest="step", action="store_true", default=None,
                                  help="ask GO <row> before every record (recommended; explicit --step or --no-step required for Yellow/Red)")
            step_grp.add_argument("--no-step", dest="step", action="store_false",
                                  help="continuous BurnAll after single BURN <n> (per-row read-back and health checks still run; explicit flag required for Yellow/Red)")
            p.add_argument("--yes", action="store_true", help="skip the BURN <n> prompt (forbidden for extended groups)")
            p.add_argument("--complete-partial", action="store_true",
                           help="program again the next plan row if it holds part of its record (requires --partial-journal)")
            p.add_argument("--partial-journal", default=None,
                           help="prior burn journal proving a failed, interrupted, or mid-PROGRAM-crashed PROGRAM of the partial row")
    p = sub.add_parser("verify")
    p.add_argument("--plan", required=True)
    p.add_argument("--snapshot", required=True, help="the cold snapshot the plan was made from")
    p.add_argument("--after", required=True, help="a cold vfi_snap.py --rows snapshot taken after the burn")
    p.add_argument("--allow-group", action="append", default=[], choices=allow_choices, help=allow_help)
    p.add_argument("--allow-red-group", dest="allow_group", action="append", choices=list(fc.RED_GROUPS), help=allow_help)
    p.add_argument("--media-keep-off-nvdec", type=nvdec_keep_off_type, default=None, help=nvdec_mko_help)
    p.add_argument("--media-keep-off-nvjpg-ofa", type=nvjpg_ofa_keep_off_type, default=None, help=nvjpg_mko_help)
    p.add_argument("--media-sweep", default=None, help=sweep_help)
    p.add_argument("--log-file", default=None, help=log_file_help)
    a = ap.parse_args(argv)
    if a.cmd == "check":
        return cmd_check(a)
    if a.cmd == "verify":
        return cmd_verify(a)
    if a.cmd == "status":
        return cmd_status(a)
    return cmd_card(a)


if __name__ == "__main__":
    sys.exit(main())
