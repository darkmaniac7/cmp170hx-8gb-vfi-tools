#!/usr/bin/env python3
"""Record card-bound volatile functional media sweep evidence as ga100-media-sweep-v1 JSON (mode 0600).

Two valid paths (mutually exclusive; running without either is refused with exit 2; both require
--card <label> and an interactive TTY: Mode A asks for 'I RAN THE SWEEP <card>', Mode B for
'ACCEPT UNTESTED <card>'):
  Mode A (parsed volatile functional sweep probe log + interactive TTY owner confirmation):
    tools/burn/media_sweep.py --snap cold.json --log probe.log --card <label> --out sweep.json
        [--nvdec-mask <0..31|0x00..0x1f>] [--nvjpg-ofa <0|1>] [--note "single line"] [--force]
  Mode B (owner acceptance on an interactive TTY: enable untested engines; no hardware proof. On an 8 GB card the
  engines cannot be tested before burning, because an unburned test needs the glitch window and the nvidia driver):
    tools/burn/media_sweep.py --snap cold.json --owner-attest --card <label> --out sweep.json
        [--nvdec-mask <0..31|0x00..0x1f>] [--nvjpg-ofa <0|1>] [--note "single line"] [--force]
"""
from __future__ import annotations

import argparse
import datetime
import errno
import hashlib
import json
import os
import re
import sys

SCHEMA = "ga100-media-sweep-v1"
TOOL_ID = "tools/burn/media_sweep.py"
ATTEST_JOURNAL_NAME = "media-sweep-attestations.jsonl"
N_ROWS = 512
DIE_ID_ROWS = tuple(range(8, 16))
_INT_DEC_HEX = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_HEX_U32 = re.compile(r"^0[xX][0-9a-fA-F]{1,8}$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_KV_RE = re.compile(r"^\s*([A-Z0-9_]+)\s*=\s*(\S+)\s*$")
_NVDEC_KEYS = tuple("NVDEC%d" % i for i in range(5))
_SNAP_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)


def _no_dup_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON key %r" % (k,))
        out[k] = v
    return out


def _is_clean_path_str(v: str) -> bool:
    return (
        isinstance(v, str)
        and bool(v)
        and v == v.strip()
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in v)
    )


def _parse_snap_utc(v):
    """Parse snapshot ISO-8601 UTC/offset timestamp -> aware UTC datetime (whole seconds), or None."""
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


def _snap_utc_from_obj(obj: dict):
    for k in ("utc", "timestamp"):
        if k in obj and isinstance(obj[k], str):
            dt = _parse_snap_utc(obj[k])
            if dt is not None:
                return dt
    return None


def _u32(v, what: str) -> int:
    if isinstance(v, bool):
        raise ValueError("%s is not a 32-bit integer" % what)
    if isinstance(v, int):
        if 0 <= v <= 0xFFFFFFFF:
            return v
        raise ValueError("%s is out of 32-bit range" % what)
    if isinstance(v, str) and _HEX_U32.fullmatch(v.strip()):
        return int(v.strip(), 16)
    raise ValueError("%s is not a valid 32-bit hex or integer value" % what)


def _parse_int_range(raw: str, lo: int, hi: int, flag: str) -> int:
    s = raw.strip()
    if not _INT_DEC_HEX.fullmatch(s):
        raise argparse.ArgumentTypeError("invalid %s: %r (want decimal or 0x hex integer %d..%d)" % (flag, raw, lo, hi))
    v = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    if not (lo <= v <= hi):
        raise argparse.ArgumentTypeError("%s out of range: %r (want %d..%d)" % (flag, raw, lo, hi))
    return v


def nvdec_mask_type(raw: str) -> int:
    return _parse_int_range(raw, 0, 0x1F, "--nvdec-mask")


def nvjpg_ofa_type(raw: str) -> int:
    return _parse_int_range(raw, 0, 1, "--nvjpg-ofa")


def note_type(raw: str) -> str:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("--note must be a single line with no control characters")
    s = raw.strip()
    if not s:
        raise argparse.ArgumentTypeError("--note must not be empty")
    return s


def card_label_type(raw: str) -> str:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("--card must be a single-line label with no control characters")
    if not raw or raw != raw.strip():
        raise argparse.ArgumentTypeError("--card must be non-empty with no leading or trailing whitespace")
    return raw


def _load_snap_identity_and_utc(snap_path: str):
    """Read cold 512-row snapshot JSON once. Returns (die_id_64hex, die_id_sha256, snapshot_sha256, snap_utc_dt)."""
    with open(snap_path, "rb") as f:
        raw = f.read()
    snap_sha = hashlib.sha256(raw).hexdigest()
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys)
    if not isinstance(obj, dict):
        raise ValueError("snapshot is not a JSON object")
    if obj.get("rows_error"):
        raise ValueError("snapshot reports rows_error; capture a clean cold 512-row snapshot first")
    if obj.get("rows_match") is False:
        raise ValueError("snapshot reports rows_match=false; capture a clean cold 512-row snapshot first")
    if obj.get("die_id_error") or obj.get("die_id_match") is False:
        raise ValueError("snapshot reports die ID error or mismatch")
    rows = obj.get("rows")
    if not isinstance(rows, list) or len(rows) != N_ROWS:
        raise ValueError("snapshot must list %d rows (got %s)"
                         % (N_ROWS, len(rows) if isinstance(rows, list) else type(rows).__name__))
    die_words = [_u32(rows[r], "rows[%d]" % r) for r in DIE_ID_ROWS]
    if all(w == 0 for w in die_words):
        raise ValueError("snapshot die ID rows 8..15 are all zero")
    if any(w == 0xFFFFFFFF for w in die_words):
        raise ValueError("snapshot die ID contains poisoned 0xffffffff word in rows 8..15")
    die_id = "".join("%08x" % w for w in die_words)
    die_id_sha = hashlib.sha256(die_id.encode("ascii")).hexdigest()
    return die_id, die_id_sha, snap_sha, _snap_utc_from_obj(obj)


def load_snap_identity(snap_path: str):
    """Read cold 512-row snapshot JSON once. Returns (die_id_64hex, die_id_sha256, snapshot_sha256)."""
    die_id, die_id_sha, snap_sha, _snap_dt = _load_snap_identity_and_utc(snap_path)
    return die_id, die_id_sha, snap_sha


def parse_sweep_log(log_path: str, expected_die_id: str, cli_nvdec_mask=None, cli_nvjpg_ofa=None) -> dict:
    """Parse structured volatile functional sweep probe log and verify DIE_ID and engine masks.
    Returns {log_sha256, log_bytes, nvdec_mask?, nvjpg_ofa?}."""
    with open(log_path, "rb") as f:
        raw = f.read()
    log_sha = hashlib.sha256(raw).hexdigest()
    log_bytes = len(raw)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("probe log is not valid UTF-8: %s" % e)

    seen_die = None
    nvdec = {}
    nvjpg = None
    ofa = None
    tracked = {"DIE_ID", "NVJPG", "OFA"} | set(_NVDEC_KEYS)

    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _KV_RE.match(stripped)
        if not m:
            continue
        key, val = m.group(1), m.group(2)
        if key not in tracked:
            continue
        if key == "DIE_ID":
            if seen_die is not None:
                raise ValueError("probe log line %d: duplicate DIE_ID entry" % lineno)
            if not _HEX64.fullmatch(val):
                raise ValueError("probe log line %d: DIE_ID must be 64 hex characters" % lineno)
            seen_die = val.lower()
        elif key in _NVDEC_KEYS:
            if key in nvdec:
                raise ValueError("probe log line %d: duplicate %s entry" % (lineno, key))
            if val not in ("PASS", "FAIL"):
                raise ValueError("probe log line %d: %s must be PASS or FAIL (got %r)" % (lineno, key, val))
            nvdec[key] = val
        elif key == "NVJPG":
            if nvjpg is not None:
                raise ValueError("probe log line %d: duplicate NVJPG entry" % lineno)
            if val not in ("PASS", "FAIL"):
                raise ValueError("probe log line %d: NVJPG must be PASS or FAIL (got %r)" % (lineno, val))
            nvjpg = val
        elif key == "OFA":
            if ofa is not None:
                raise ValueError("probe log line %d: duplicate OFA entry" % lineno)
            if val not in ("PASS", "FAIL"):
                raise ValueError("probe log line %d: OFA must be PASS or FAIL (got %r)" % (lineno, val))
            ofa = val

    if seen_die is None:
        raise ValueError("probe log is missing required DIE_ID=<64-hex> line")
    if seen_die != expected_die_id:
        raise ValueError("probe log DIE_ID does not match snapshot die ID (rows 8-15)")

    out = {"log_sha256": log_sha, "log_bytes": log_bytes}
    if nvdec:
        missing_nv = [k for k in _NVDEC_KEYS if k not in nvdec]
        if missing_nv:
            raise ValueError("incomplete NVDEC results in probe log: missing %s" % ", ".join(missing_nv))
        derived_nv = 0
        for i, k in enumerate(_NVDEC_KEYS):
            if nvdec[k] == "FAIL":
                derived_nv |= 1 << i
        if cli_nvdec_mask is not None and cli_nvdec_mask != derived_nv:
            raise ValueError("--nvdec-mask 0x%02x disagrees with probe log derived mask 0x%02x"
                             % (cli_nvdec_mask, derived_nv))
        out["nvdec_mask"] = derived_nv
    elif cli_nvdec_mask is not None:
        raise ValueError("--nvdec-mask was passed, but probe log lacks NVDEC0..NVDEC4=PASS|FAIL results")

    if nvjpg is not None or ofa is not None:
        if nvjpg is None or ofa is None:
            raise ValueError("incomplete NVJPG/OFA results in probe log: need both NVJPG and OFA")
        derived_jo = 0 if (nvjpg == "PASS" and ofa == "PASS") else 1
        if cli_nvjpg_ofa is not None and cli_nvjpg_ofa != derived_jo:
            raise ValueError("--nvjpg-ofa %d disagrees with probe log derived value %d (NVJPG=%s, OFA=%s)"
                             % (cli_nvjpg_ofa, derived_jo, nvjpg, ofa))
        out["nvjpg_ofa"] = derived_jo
    elif cli_nvjpg_ofa is not None:
        raise ValueError("--nvjpg-ofa was passed, but probe log lacks NVJPG=PASS|FAIL and OFA=PASS|FAIL results")

    if "nvdec_mask" not in out and "nvjpg_ofa" not in out:
        raise ValueError("probe log contains neither NVDEC0..NVDEC4 nor NVJPG+OFA results")
    return out


def _sha256_file_if_exists(path: str):
    if not os.path.lexists(path):
        return None
    if os.path.isdir(path):
        raise IsADirectoryError("output path is a directory: %s" % path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _fsync_dir(dirpath: str) -> None:
    dfd = os.open(dirpath, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _append_audit_jsonl(journal_path: str, record: dict) -> None:
    """Append one fsynced JSON line to a mode-0600 audit journal."""
    abs_j = os.path.abspath(journal_path)
    parent = os.path.dirname(abs_j) or "."
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd = os.open(abs_j, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        line = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    _fsync_dir(parent)


def _flush_tty_input() -> None:
    try:
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except Exception:
        pass


def _stdin_tty_name() -> str:
    try:
        return os.ttyname(sys.stdin.fileno())
    except Exception:
        return ""


def prompt_owner_attestation(card_label: str, die_id_sha256: str, nvdec_mask, nvjpg_ofa, *,
                             mode: str = "owner_attestation", log_path: str | None = None,
                             log_sha256: str | None = None) -> str:
    """Require interactive TTY confirmation: exact unstripped 'I RAN THE SWEEP <card>' (log) or 'ACCEPT UNTESTED <card>'."""
    flag = "--log" if mode == "log" else "--owner-attest"
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("%s requires an interactive terminal (TTY stdin and stdout); piped or redirected I/O is refused" % flag)
    want_phrase = ("I RAN THE SWEEP " if mode == "log" else "ACCEPT UNTESTED ") + card_label
    masks = []
    if nvdec_mask is not None:
        masks.append("nvdec_mask=0x%02x" % nvdec_mask)
    if nvjpg_ofa is not None:
        masks.append("nvjpg_ofa=%d" % nvjpg_ofa)
    _flush_tty_input()
    if mode == "log":
        log_bn = os.path.basename(log_path) if log_path else ""
        sys.stdout.write(
            "WARNING: PARSED SWEEP LOG MODE (log file is verified against this card's die ID, "
            "and interactive owner confirmation is required).\n"
            "This artifact records the volatile functional media sweep log %s (log_sha256=%s)\n"
            "on card %s (die_id_sha256=%s, %s).\n"
            "Type exact phrase %r (exact match, no extra spaces; anything else refuses): "
            % (log_bn, (log_sha256 or "")[:12], card_label, die_id_sha256[:12], ", ".join(masks), want_phrase)
        )
    else:
        sys.stdout.write(
            "OWNER ACCEPTANCE MODE (no hardware proof).\n"
            "The media engines cannot be tested before burning on an 8 GB card (an unburned test needs the glitch\n"
            "window and the nvidia driver at the same time). This artifact records that the owner accepts enabling\n"
            "them untested on card %s (die_id_sha256=%s, %s). The real check is the decode test after the burn\n"
            "(Stage 7 [V] reports rc 7/8 until MEDIA OK); a failed engine can be switched off with another record.\n"
            "Type exact phrase %r (exact match, no extra spaces; anything else refuses): "
            % (card_label, die_id_sha256[:12], ", ".join(masks), want_phrase)
        )
    sys.stdout.flush()
    try:
        ans = input()
    except (EOFError, KeyboardInterrupt):
        raise ValueError("owner sweep confirmation interrupted or EOF")
    if ans != want_phrase:
        raise ValueError("owner sweep confirmation phrase did not match exact %r" % want_phrase)
    return want_phrase


def write_atomic_0600(out_path: str, payload: bytes, force: bool = False) -> None:
    """Atomically write payload to out_path with mode 0600; refuse overwriting unless force=True."""
    abs_out = os.path.abspath(out_path)
    if os.path.isdir(abs_out):
        raise IsADirectoryError("output path is a directory: %s" % out_path)
    if os.path.lexists(abs_out) and not force:
        raise FileExistsError("refusing to overwrite existing file %s (pass --force to overwrite)" % out_path)
    parent = os.path.dirname(abs_out) or "."
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = None
    for attempt in range(64):
        cand = os.path.join(parent, ".media-sweep-%d-%d.tmp" % (os.getpid(), attempt))
        try:
            fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            tmp_path = cand
            break
        except FileExistsError:
            continue
    if tmp_path is None:
        raise OSError("could not allocate temporary file in %s" % parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        if force:
            os.replace(tmp_path, abs_out)
            tmp_path = None
        else:
            try:
                os.link(tmp_path, abs_out)
            except FileExistsError:
                raise FileExistsError("refusing to overwrite existing file %s (pass --force to overwrite)" % out_path)
            except OSError as e:
                if e.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV):
                    raise
                if os.path.lexists(abs_out):
                    raise FileExistsError("refusing to overwrite existing file %s (pass --force to overwrite)" % out_path)
                os.replace(tmp_path, abs_out)
                tmp_path = None
            else:
                os.unlink(tmp_path)
                tmp_path = None
        _fsync_dir(parent)
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Write a card-bound ga100-media-sweep-v1 JSON artifact (mode 0600) from a probe log or owner attestation.",
        allow_abbrev=False,
    )
    ap.add_argument("--snap", required=True, help="cold 512-row vfi_snap.py snapshot JSON for this card")
    ap.add_argument("--out", required=True, help="output path for the mode 0600 sweep JSON artifact")
    ap.add_argument("--force", action="store_true", help="overwrite --out if it already exists (logged to audit journal)")
    ap.add_argument("--nvdec-mask", type=nvdec_mask_type, default=None,
                    help="5-bit NVDEC keep-off mask (0..31 or 0x00..0x1f; bit i=1 keeps NVDEC i off)")
    ap.add_argument("--nvjpg-ofa", type=nvjpg_ofa_type, default=None,
                    help="NVJPG/OFA keep-off bit (0=enable tested working pair, 1=keep both off)")
    ap.add_argument("--log", default=None,
                    help="Mode A: structured volatile functional sweep probe log (requires --card and interactive TTY)")
    ap.add_argument("--owner-attest", action="store_true",
                    help="Mode B: interactive TTY owner acceptance of untested engines (typed ACCEPT UNTESTED <card>; requires --card)")
    ap.add_argument("--selected", action="store_true",
                    help="with --owner-attest: no typed phrase; the owner turned NVDEC / NVJPG+OFA on in CiMP Stage 2 "
                         "and that selection is the acceptance (the record is the same; the journal notes via=stage2-select)")
    ap.add_argument("--card", type=card_label_type, default=None,
                    help="card label (required for both modes; typed back as 'I RAN THE SWEEP <card>' with --log, 'ACCEPT UNTESTED <card>' with --owner-attest)")
    ap.add_argument("--note", type=note_type, default=None,
                    help="optional single-line note with no control characters")
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.selected and not a.owner_attest:
        sys.stderr.write("REFUSED: --selected only applies to --owner-attest\n")
        return 2
    if a.log is not None and a.owner_attest:
        sys.stderr.write("REFUSED: specify either --log <file> or --owner-attest, not both\n")
        return 2
    if a.log is None and not a.owner_attest:
        sys.stderr.write(
            "REFUSED: media_sweep.py requires evidence via one of two valid paths (both need --card and an interactive TTY):\n"
            "  1) Parsed sweep log:  --log <probe.log> --card <label>  (contains DIE_ID=<64-hex> and NVDEC0..4 / NVJPG+OFA=PASS|FAIL)\n"
            "  2) Owner acceptance: --owner-attest --card <label> --nvdec-mask/--nvjpg-ofa (typed ACCEPT UNTESTED <card>)\n"
        )
        return 2
    if not a.card:
        flag = "--log" if a.log is not None else "--owner-attest"
        sys.stderr.write("REFUSED: %s requires --card <label> (typed back on a TTY with the card label)\n" % flag)
        return 2

    abs_out = os.path.abspath(a.out)
    try:
        prior_sha = _sha256_file_if_exists(abs_out)
    except OSError as e:
        sys.stderr.write("REFUSED: --out: %s\n" % e)
        return 1
    if prior_sha is not None and not a.force:
        sys.stderr.write("REFUSED: --out: refusing to overwrite existing file %s (pass --force to overwrite)\n" % a.out)
        return 1

    try:
        die_id, die_id_sha, snap_sha, snap_utc_dt = _load_snap_identity_and_utc(a.snap)
    except (OSError, ValueError) as e:
        sys.stderr.write("REFUSED: --snap: %s\n" % e)
        return 1

    now_dt = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    utc = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if snap_utc_dt is not None and now_dt < snap_utc_dt:
        sys.stderr.write(
            "REFUSED: --snap: snapshot UTC timestamp %s is ahead of current UTC time %s; check host clock\n"
            % (snap_utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), utc)
        )
        return 1

    audit_path = os.path.normpath(os.path.join(os.path.dirname(abs_out) or ".", ATTEST_JOURNAL_NAME))
    if not _is_clean_path_str(audit_path):
        sys.stderr.write("REFUSED: --out directory path contains invalid whitespace or control characters\n")
        return 1

    doc = {
        "schema": SCHEMA,
        "tool": TOOL_ID,
        "utc": utc,
        "die_id": die_id,
        "snapshot_sha256": snap_sha,
        "journal_path": audit_path,
    }

    if a.log is not None:
        norm_log_path = os.path.normpath(os.path.abspath(a.log))
        if not _is_clean_path_str(norm_log_path):
            sys.stderr.write("REFUSED: --log path contains invalid whitespace or control characters\n")
            return 1
        try:
            parsed = parse_sweep_log(a.log, die_id, cli_nvdec_mask=a.nvdec_mask, cli_nvjpg_ofa=a.nvjpg_ofa)
        except (OSError, ValueError) as e:
            sys.stderr.write("REFUSED: --log: %s\n" % e)
            return 1
        try:
            prompt_owner_attestation(
                a.card, die_id_sha, parsed.get("nvdec_mask"), parsed.get("nvjpg_ofa"),
                mode="log", log_path=norm_log_path, log_sha256=parsed["log_sha256"],
            )
        except ValueError as e:
            sys.stderr.write("REFUSED: %s\n" % e)
            return 1
        doc["mode"] = "log"
        doc["log_path"] = norm_log_path
        doc["log_sha256"] = parsed["log_sha256"]
        doc["log_bytes"] = parsed["log_bytes"]
        if "nvdec_mask" in parsed:
            doc["nvdec_mask"] = parsed["nvdec_mask"]
        if "nvjpg_ofa" in parsed:
            doc["nvjpg_ofa"] = parsed["nvjpg_ofa"]
    else:
        if a.nvdec_mask is None and a.nvjpg_ofa is None:
            sys.stderr.write("REFUSED: --owner-attest requires at least one of --nvdec-mask or --nvjpg-ofa\n")
            return 1
        if a.selected:
            phrase = "ACCEPT UNTESTED " + a.card
        else:
            try:
                phrase = prompt_owner_attestation(a.card, die_id_sha, a.nvdec_mask, a.nvjpg_ofa, mode="owner_attestation")
            except ValueError as e:
                sys.stderr.write("REFUSED: %s\n" % e)
                return 1
        doc["mode"] = "owner_attestation"
        doc["attested_card"] = a.card
        doc["attestation_phrase"] = phrase
        if a.nvdec_mask is not None:
            doc["nvdec_mask"] = a.nvdec_mask
        if a.nvjpg_ofa is not None:
            doc["nvjpg_ofa"] = a.nvjpg_ofa

    if a.note is not None:
        doc["note"] = a.note

    payload = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    out_sha = hashlib.sha256(payload).hexdigest()
    try:
        write_atomic_0600(abs_out, payload, force=a.force)
    except OSError as e:
        sys.stderr.write("REFUSED: --out: %s\n" % e)
        return 1

    try:
        if prior_sha is not None:
            _append_audit_jsonl(audit_path, {
                "event": "overwrite",
                "mode": doc["mode"],
                "new_sha256": out_sha,
                "out_path": abs_out,
                "prior_sha256": prior_sha,
                "utc": utc,
            })
        audit_rec = {
            "card": a.card,
            "die_id_sha256": die_id_sha,
            "event": "log_sweep" if doc["mode"] == "log" else "attestation",
            "mode": doc["mode"],
            "out_path": abs_out,
            "overwrite": prior_sha is not None,
            "screen": bool(os.environ.get("STY")),
            "sha256": out_sha,
            "snapshot_sha256": snap_sha,
            "sweep_sha256": out_sha,
            "tmux": bool(os.environ.get("TMUX")),
            "tty": _stdin_tty_name() or ("none (selected in CiMP Stage 2)" if a.selected else ""),
            "utc": utc,
        }
        if a.selected:
            audit_rec["via"] = "stage2-select"
        if "nvdec_mask" in doc:
            audit_rec["nvdec_mask"] = doc["nvdec_mask"]
        if "nvjpg_ofa" in doc:
            audit_rec["nvjpg_ofa"] = doc["nvjpg_ofa"]
        if doc["mode"] == "log":
            audit_rec["log_path"] = doc["log_path"]
            audit_rec["log_sha256"] = doc["log_sha256"]
            audit_rec["log_bytes"] = doc["log_bytes"]
        _append_audit_jsonl(audit_path, audit_rec)
    except OSError as e:
        if prior_sha is None:
            try:
                os.unlink(abs_out)
            except OSError:
                pass
        sys.stderr.write("REFUSED: could not append audit journal %s: %s\n" % (audit_path, e))
        return 1

    print("wrote: %s" % a.out)
    print("mode: %s" % doc["mode"])
    print("sha256: %s" % out_sha)
    print("die_id_sha256: %s" % die_id_sha[:12])
    print("snapshot_sha256: %s" % snap_sha)
    if "nvdec_mask" in doc:
        print("nvdec_mask: 0x%02x (%d)" % (doc["nvdec_mask"], doc["nvdec_mask"]))
    if "nvjpg_ofa" in doc:
        print("nvjpg_ofa: %d" % doc["nvjpg_ofa"])
    if "log_path" in doc:
        print("log_path: %s" % doc["log_path"])
    if "log_sha256" in doc:
        print("log_sha256: %s (%d bytes)" % (doc["log_sha256"], doc["log_bytes"]))
    if "attested_card" in doc:
        print("attested_card: %s (OWNER ATTESTATION)" % doc["attested_card"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
