#!/usr/bin/env python3
"""Redacted private (0600) support bundle exporter (`cimp support-bundle`).

Pure Python standard library. Exports a self-contained `.tar.gz` archive containing:
  - support/manifest.json          CiMP version/build/core-pin fingerprint + redaction counts
  - support/profile_sanitized.json non-sensitive profile knobs (all hosts/IPs/MACs/keys redacted)
  - support/logs/...               tail-capped, scrubbed recent run logs and receipts

Never reads SSH private keys, IPMI password files, or raw config secrets.
Output archive is created atomically with 0600 permissions.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import getpass
import io
import json
import os
import platform
import re
import socket
import stat
import sys
import tarfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
REPO = os.path.dirname(TOOLS)

MAX_MEMBER_BYTES = 256 * 1024
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_LOGS = 20

_SAFE_PROFILE_KEYS = (
    "power",
    "ssh_auth",
    "ssh_host_keys",
    "offwait",
    "manual_wait",
    "tmin_c",
    "tstart_c",
    "tcap_s",
    "runner_host",
    "mask_pciehp",
    "bench_port",
)

_SENSITIVE_PROFILE_KEYS = (
    "bench_host",
    "bench_addr",
    "bench_mac",
    "wol_mac",
    "wol_broadcast",
    "ipmi_host",
    "ipmi_user",
    "ipmi_passfile",
    "jump_host",
    "bench_user",
    "ssh_key",
    "bench_host_key_alias",
    "bench_id",
    "bench_dir",
    "bench_py",
    "log_dir",
    "repo_dir",
)

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_SSH_PUB_RE = re.compile(r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{16,}(?:\s+\S+)?")
_URL_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s@]+)@")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(SSHPASS|CIMP_SSH_PASSWORD|password|passwd|api[_-]?key|secret|token|authorization)\b(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
)
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b"
)
_IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}\b")
_LABELED_SERIAL_RE = re.compile(
    r"(?i)\b(serial(?:_number)?|board_serial|s/n)\b(\s*[:=]\s*)(?:\"([^\"]+)\"|'([^']+)'|([A-Za-z0-9_-]{6,}))"
)
_BARE_SERIAL_RE = re.compile(r"\b\d{10,15}\b")
_USER_HOST_RE = re.compile(r"\b[A-Za-z0-9._-]+@[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+\b|\b[A-Za-z0-9._-]+@[A-Za-z0-9-]+\b")
_PRIV_PATH_RE = re.compile(r"(?:/root|/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)(?:/[^\s\"'`|;:,)}]+)?")

_KEEP_IPV4 = frozenset(("127.0.0.1", "0.0.0.0", "255.255.255.255"))

_ALLOWED_LOG_SUFFIXES = (".log", ".out", ".jsonl", ".json", ".txt")
_FORBIDDEN_FILE_PATTERNS = (
    "id_rsa", "id_ed25519", "id_ecdsa", ".pem", ".key", "pass", "secret", "token", "config.json",
)


def _sub_count(pattern: re.Pattern, repl, text: str, counts: dict[str, int], key: str) -> str:
    new_text, n = pattern.subn(repl, text)
    if n:
        counts[key] = counts.get(key, 0) + n
    return new_text


def redact_text(text: str, *, extra_literals: list[str] | tuple[str, ...] = ()) -> tuple[str, dict[str, int]]:
    """Aggressively scrub IPs, MACs, serials, hostnames, credentials, keys, and private paths."""
    if not text:
        return "", {}
    out = str(text)
    counts: dict[str, int] = {}

    out = _sub_count(_PEM_KEY_RE, "[REDACTED_PRIVATE_KEY]", out, counts, "private_keys")
    out = _sub_count(_SSH_PUB_RE, "[REDACTED_SSH_KEY]", out, counts, "ssh_keys")
    out = _sub_count(_URL_CRED_RE, r"\1[REDACTED_CRED]@", out, counts, "url_creds")
    out = _sub_count(_KV_SECRET_RE, r"\1\2[REDACTED_CRED]", out, counts, "kv_creds")
    out = _sub_count(_MAC_RE, "[REDACTED_MAC]", out, counts, "macs")

    def _ip_repl(m: re.Match) -> str:
        ip = m.group(0)
        if ip in _KEEP_IPV4:
            return ip
        counts["ipv4"] = counts.get("ipv4", 0) + 1
        return "[REDACTED_IP]"

    out = _IPV4_RE.sub(_ip_repl, out)
    out = _sub_count(_IPV6_RE, "[REDACTED_IPV6]", out, counts, "ipv6")
    out = _sub_count(_LABELED_SERIAL_RE, r"\1\2[REDACTED_SERIAL]", out, counts, "serials")
    out = _sub_count(_BARE_SERIAL_RE, "[REDACTED_SERIAL]", out, counts, "serials")
    out = _sub_count(_PRIV_PATH_RE, "[REDACTED_PATH]", out, counts, "paths")
    out = _sub_count(_USER_HOST_RE, "[REDACTED_HOST]", out, counts, "user_hosts")

    seen_lits: list[str] = []
    for raw in extra_literals:
        lit = str(raw or "").strip()
        if len(lit) < 4:
            continue
        if lit.lower() in ("root", "localhost", "127.0.0.1", "0.0.0.0", "default", "local", "manual", "ipmi", "wol"):
            continue
        if lit not in seen_lits:
            seen_lits.append(lit)
    seen_lits.sort(key=len, reverse=True)
    for lit in seen_lits:
        pat = re.compile(re.escape(lit), re.IGNORECASE)
        out = _sub_count(pat, "[REDACTED_HOST]", out, counts, "literals")

    if "\u2014" in out or "\u2013" in out:
        out = out.replace("\u2014", "-").replace("\u2013", "-")

    return out, counts


def _collect_profile_literals(eff: dict, cards: dict) -> list[str]:
    lits: list[str] = []
    for k in (
        "bench_host", "bench_addr", "bench_mac", "wol_mac", "ipmi_host",
        "ipmi_user", "jump_host", "bench_host_key_alias", "bench_id",
        "ssh_key", "ipmi_passfile", "bench_dir", "log_dir", "repo_dir",
    ):
        v = str(eff.get(k) or "").strip()
        if v:
            lits.append(v)
    for _cname, cc in (cards or {}).items():
        if isinstance(cc, dict):
            for ck in ("plan_local", "plan_remote", "media_sweep"):
                v = str(cc.get(ck) or "").strip()
                if v:
                    lits.append(v)
    try:
        hn = socket.gethostname()
        if hn:
            lits.append(hn)
            lits.append(hn.split(".", 1)[0])
    except OSError:
        pass
    try:
        home = os.path.expanduser("~")
        if home and home != "/":
            lits.append(home)
    except Exception:
        pass
    try:
        usr = getpass.getuser()
        if usr and usr != "root":
            lits.append(usr)
    except Exception:
        pass
    return lits


def sanitize_profile_summary(profile_name: str, eff: dict, cards: dict, *, extra_literals: list[str]) -> dict:
    """Build a strictly sanitized summary of the profile with zero hosts/IPs/MACs/keys/serials."""
    settings_out: dict[str, object] = {}
    for k in _SAFE_PROFILE_KEYS:
        if k in eff:
            settings_out[k] = eff[k]
    for k in _SENSITIVE_PROFILE_KEYS:
        if k in eff:
            settings_out[k] = "[REDACTED]" if str(eff.get(k) or "").strip() else ""
    cards_out: list[dict] = []
    for idx, (_cname, cc) in enumerate(sorted((cards or {}).items()), start=1):
        if not isinstance(cc, dict):
            continue
        gpc_clean, _ = redact_text(str(cc.get("gpc") or ""), extra_literals=extra_literals)
        smc_clean, _ = redact_text(str(cc.get("smc") or ""), extra_literals=extra_literals)
        cards_out.append({
            "card_index": idx,
            "gpc": gpc_clean,
            "smc": smc_clean,
            "has_die_dump": bool(cc.get("die_dump")),
            "has_plan_sha256": bool(cc.get("plan_sha256")),
            "has_snapshot_sha256": bool(cc.get("snapshot_sha256")),
        })
    return {
        "profile": "[REDACTED_PROFILE]" if profile_name and profile_name != "default" else "default",
        "settings": settings_out,
        "card_count": len(cards_out),
        "cards": cards_out,
    }


def _tail_text(path: Path, max_bytes: int) -> tuple[str, bool]:
    size = path.stat().st_size
    truncated = size > max_bytes
    with open(path, "rb") as fh:
        if truncated:
            fh.seek(size - max_bytes)
            raw = fh.read(max_bytes)
            nl = raw.find(b"\n")
            if nl >= 0 and nl < len(raw) - 1:
                raw = raw[nl + 1:]
        else:
            raw = fh.read()
    text = raw.decode("utf-8", errors="replace")
    if truncated:
        text = "... [truncated to last %d bytes]\n%s" % (max_bytes, text)
    return text, truncated


def _discover_log_files(logs_root: Path | None, max_logs: int) -> list[Path]:
    if logs_root is None or not logs_root.is_dir():
        return []
    found: list[tuple[float, Path]] = []
    for root, dirs, files in os.walk(logs_root, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for fn in files:
            low = fn.lower()
            if not low.endswith(_ALLOWED_LOG_SUFFIXES):
                continue
            if any(pat in low for pat in _FORBIDDEN_FILE_PATTERNS):
                continue
            fp = Path(root) / fn
            try:
                st = fp.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            found.append((st.st_mtime, fp))
    found.sort(key=lambda pair: pair[0], reverse=True)
    return [fp for _, fp in found[: max(0, int(max_logs))]]


def _write_private_atomic(dst: Path, data: bytes) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / (".%s.tmp.%d.%d" % (dst.name, os.getpid(), int(time.time() * 1e6)))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(str(tmp), str(dst))
        os.chmod(str(dst), 0o600)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def build_support_bundle(
    *,
    cimp_mod=None,
    profile: str | None = None,
    logs_dir: str | Path | None = None,
    out_path: str | Path | None = None,
    max_logs: int = DEFAULT_MAX_LOGS,
) -> dict:
    """Create a redacted 0600 .tar.gz support bundle and return its manifest metadata."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    if cimp_mod is None:
        import cimp as cimp_mod  # noqa: E402
    import cimp_burn as cburn  # noqa: E402
    import cimp_update as cupd  # noqa: E402

    warnings: list[str] = []
    prof_name = profile or ""
    eff: dict = {}
    cards: dict = {}
    try:
        prof_name = cimp_mod.pick_profile(profile)
        eff, _src, cards = cimp_mod.resolve(prof_name)
    except (Exception, SystemExit) as e:
        warnings.append("profile unavailable: %s" % type(e).__name__)

    extra_lits = _collect_profile_literals(eff, cards)

    resolved_logs: Path | None = None
    if logs_dir is not None:
        resolved_logs = Path(logs_dir).expanduser().resolve()
        if not resolved_logs.is_dir():
            warnings.append("requested logs dir does not exist")
            resolved_logs = None
    elif eff:
        try:
            ld = cimp_mod.abs_log_dir(eff)
            if ld and os.path.isdir(ld):
                resolved_logs = Path(ld).resolve()
        except Exception:
            pass

    total_redactions: dict[str, int] = {}

    def _merge_counts(c: dict[str, int]) -> None:
        for k, v in c.items():
            total_redactions[k] = total_redactions.get(k, 0) + v

    members: dict[str, bytes] = {}
    prof_summary = sanitize_profile_summary(prof_name, eff, cards, extra_literals=extra_lits)
    prof_raw = json.dumps(prof_summary, indent=2, sort_keys=True) + "\n"
    prof_clean, c_prof = redact_text(prof_raw, extra_literals=extra_lits)
    _merge_counts(c_prof)
    members["profile_sanitized.json"] = prof_clean.encode("utf-8")

    bundle_size = len(members["profile_sanitized.json"])
    truncated_files: list[str] = []
    log_files = _discover_log_files(resolved_logs, max_logs)
    for idx, fp in enumerate(log_files, start=1):
        try:
            rel_name = fp.relative_to(resolved_logs).as_posix() if resolved_logs else fp.name
        except ValueError:
            rel_name = fp.name
        safe_rel = re.sub(r"[^A-Za-z0-9._/-]+", "_", rel_name).lstrip("/")
        safe_rel, _ = redact_text(safe_rel, extra_literals=extra_lits)
        safe_rel = safe_rel.replace("[REDACTED_HOST]", "redacted").replace("[REDACTED_SERIAL]", "redacted")
        try:
            raw_txt, was_trunc = _tail_text(fp, MAX_MEMBER_BYTES)
        except OSError:
            warnings.append("skipped unreadable log #%d" % idx)
            continue
        clean_txt, c_log = redact_text(raw_txt, extra_literals=extra_lits)
        _merge_counts(c_log)
        encoded = clean_txt.encode("utf-8")
        if bundle_size + len(encoded) > MAX_BUNDLE_BYTES:
            truncated_files.append(safe_rel)
            continue
        if was_trunc:
            truncated_files.append(safe_rel + " (tail)")
        members["logs/%s" % safe_rel] = encoded
        bundle_size += len(encoded)

    build_info = cupd.local_build_info(REPO)
    core_pin_ok = bool(cburn.verify_core_pin(REPO, log=lambda _m: None))

    manifest = {
        "schema": "cimp-support-bundle-v1",
        "built_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cimp": {
            "version": build_info.get("version"),
            "build": build_info.get("build"),
            "sha": build_info.get("sha"),
            "short_sha": build_info.get("short_sha"),
            "branch": build_info.get("branch"),
            "dirty": build_info.get("dirty"),
            "core_pin_tag": cburn.CORE_PIN_TAG,
            "core_pin_ok": core_pin_ok,
        },
        "runtime": {
            "python": sys.version.split()[0],
            "system": platform.system(),
            "machine": platform.machine(),
        },
        "redaction": {
            "policy": "all IPs, MACs, serials, hostnames, credentials, SSH keys, and user paths scrubbed",
            "counts": total_redactions,
        },
        "members": [{"path": "support/" + k, "bytes": len(v)} for k, v in sorted(members.items())],
        "truncated": truncated_files,
        "warnings": warnings,
    }
    man_txt, c_man = redact_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", extra_literals=extra_lits)
    _merge_counts(c_man)
    members["manifest.json"] = man_txt.encode("utf-8")

    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%S")
    dst = Path(out_path).expanduser().resolve() if out_path else (Path.cwd() / ("cimp-support-%s.tar.gz" % stamp))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name in sorted(members):
            data = members[name]
            ti = tarfile.TarInfo("support/" + name)
            ti.size = len(data)
            ti.mode = 0o600
            ti.mtime = int(time.time())
            ti.uname = ""
            ti.gname = ""
            ti.uid = 0
            ti.gid = 0
            tf.addfile(ti, io.BytesIO(data))

    _write_private_atomic(dst, buf.getvalue())
    return {
        "ok": True,
        "path": str(dst),
        "mode": "0600",
        "size_bytes": dst.stat().st_size,
        "member_count": len(members),
        "redaction_counts": total_redactions,
        "manifest": manifest,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cimp support-bundle",
        description="Export a private (0600) redacted .tar.gz support bundle (zero MACs/IPs/serials/hostnames/keys).",
        allow_abbrev=False,
    )
    p.add_argument("--out", default=None, help="output .tar.gz path (default ./cimp-support-<UTC>.tar.gz)")
    p.add_argument("--logs", default=None, help="override log directory to include recent scrubbed logs from")
    p.add_argument("--max-logs", type=int, default=DEFAULT_MAX_LOGS,
                   help="maximum number of newest log/receipt files to include (default %d)" % DEFAULT_MAX_LOGS)
    p.add_argument("--json", action="store_true", help="print structured JSON summary")
    return p


def main(cimp_mod=None, profile: str = "", argv: list[str] | None = None) -> int:
    p = build_parser()
    a = p.parse_args(argv)
    if a.max_logs < 0 or a.max_logs > 200:
        p.error("--max-logs must be in 0..200")
    res = build_support_bundle(
        cimp_mod=cimp_mod,
        profile=profile,
        logs_dir=a.logs,
        out_path=a.out,
        max_logs=a.max_logs,
    )
    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print("Wrote redacted support bundle (mode 0600): %s (%d bytes, %d files)" % (
            res["path"], res["size_bytes"], res["member_count"]))
        rc = res["redaction_counts"]
        if rc:
            print("Redacted tokens: %s" % ", ".join("%s=%d" % kv for kv in sorted(rc.items())))
        else:
            print("Redacted tokens: none needed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
