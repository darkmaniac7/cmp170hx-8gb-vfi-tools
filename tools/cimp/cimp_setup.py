#!/usr/bin/env python3
"""Guided bench profile setup wizard (`cimp setup`).

Walks through:
1. Finding a bench on the LAN or entering its IP/hostname (with DHCP reservation guidance).
2. Fetching and displaying the SSH host key SHA256 fingerprint for explicit confirmation
   (refuses conflicting keys in ~/.ssh/known_hosts; always pins strict host-key checking).
3. Selecting SSH auth (key / agent / password -> 0600 file, never echoed or stored in config.json).
4. Selecting power control (wol / ipmi / manual; IPMI password -> 0600 ipmi_passfile, never echoed).
5. Strictly probing the bench read-only to auto-fill permanent NIC MAC, Pico /dev/serial/by-id path,
   existing <bench_dir>/bench_id anchor, and BMC IP address.
6. Enforcing existing identity lock & one-profile-per-bench gates (never weakened).
7. Saving the profile, generating ssh/runner helpers, and running existing `cimp config --test`.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import getpass
import ipaddress
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

_PICO_BY_ID_HINTS = ("pico", "rp2040", "rp2350", "micropython", "2e8a", "raspberry")
_BMC_IP_RE = re.compile(r"^\s*IP Address\s*:\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})\s*$", re.M)
_SSH_FP_RE = re.compile(r"^\s*(\d+)\s+(SHA256:[A-Za-z0-9+/=]+)\s+.*?\(([^)]+)\)\s*$")


def _default_known_hosts_path() -> Path:
    return Path(os.path.expanduser("~")) / ".ssh" / "known_hosts"


def _derive_wol_broadcast(host: str) -> str:
    """Derive /24 directed broadcast for private IPv4 hosts, else 255.255.255.255."""
    try:
        ip = ipaddress.IPv4Address((host or "").strip())
        if ip.is_private or ip.is_link_local:
            parts = str(ip).split(".")
            return "%s.%s.%s.255" % (parts[0], parts[1], parts[2])
    except ValueError:
        pass
    return "255.255.255.255"


def parse_ip_neigh_candidates(neigh_text: str, cimp_mod) -> list[dict[str, str]]:
    """Parse `ip neigh show` output into clean IPv4 unicast neighbor candidates (excluding link-local & loopback)."""
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in (neigh_text or "").splitlines():
        toks = raw.split()
        if not toks:
            continue
        ip_s = toks[0]
        try:
            ip_obj = ipaddress.IPv4Address(ip_s)
            if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local:
                continue
        except ValueError:
            continue
        dev = ""
        mac = ""
        state = toks[-1] if toks else ""
        if state.upper() in ("FAILED", "INCOMPLETE"):
            continue
        for idx, tok in enumerate(toks):
            if tok == "dev" and idx + 1 < len(toks):
                dev = toks[idx + 1]
            elif tok == "lladdr" and idx + 1 < len(toks):
                mac = cimp_mod.normalize_mac(toks[idx + 1])
        dev_low = dev.lower()
        if dev_low == "lo" or dev_low.startswith("loopback"):
            continue
        if not mac:
            continue
        key = (ip_s, mac)
        if key in seen:
            continue
        seen.add(key)
        out.append({"ip": ip_s, "mac": mac, "dev": dev, "state": state})
    out.sort(key=lambda x: (0 if x["state"].upper() == "REACHABLE" else 1, x["ip"]))
    return out


def _local_private_ipv4_targets(*, max_ifaces: int = 2) -> list[str]:
    """Return local /24 private IPv4 neighbor IPs (skipping self, 127.x, 169.254.x, and loopback)."""
    try:
        p = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if p.returncode != 0:
            return []
    except (OSError, subprocess.SubprocessError):
        return []
    targets: list[str] = []
    seen_nets: set[str] = set()
    for raw in p.stdout.splitlines():
        toks = raw.split()
        if len(toks) < 4:
            continue
        dev = toks[1].lower()
        if dev == "lo" or dev.startswith("loopback") or dev.startswith("docker") or dev.startswith("br-"):
            continue
        cidr = ""
        for idx, t in enumerate(toks):
            if t == "inet" and idx + 1 < len(toks):
                cidr = toks[idx + 1]
                break
        if "/" not in cidr:
            continue
        try:
            iface = ipaddress.IPv4Interface(cidr)
        except ValueError:
            continue
        ip_obj = iface.ip
        if not ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            continue
        net24 = ipaddress.IPv4Network(f"{ip_obj}/24", strict=False)
        net_k = str(net24)
        if net_k in seen_nets:
            continue
        seen_nets.add(net_k)
        for host_ip in net24.hosts():
            if host_ip != ip_obj:
                targets.append(str(host_ip))
        if len(seen_nets) >= max_ifaces:
            break
    return targets


def _sweep_lan_ssh_port22(*, connect_timeout: float = 0.25, max_workers: int = 64) -> tuple[set[str], bool]:
    """Bounded parallel TCP port-22 sweep on local private /24s to populate ARP & find live SSH hosts."""
    ips = _local_private_ipv4_targets()
    if not ips:
        return set(), False

    def _probe_one(ip_s: str) -> str:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(connect_timeout)
        try:
            if s.connect_ex((ip_s, 22)) == 0:
                return ip_s
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
        return ""

    open_ips: set[str] = set()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(ips)))) as ex:
            for hit in ex.map(_probe_one, ips):
                if hit:
                    open_ips.add(hit)
        return open_ips, True
    except Exception:
        return set(), False


def discover_lan_neighbors(cimp_mod, *, timeout: float = 5.0, sweep_ssh: bool = True) -> list[dict[str, str]]:
    """Bounded local /24 port-22 sweep + `ip neigh show` (read-only)."""
    ssh_open: set[str] = set()
    if sweep_ssh:
        if hasattr(cimp_mod, "sweep_local_lan_ssh_port22"):
            ssh_open, _swept = cimp_mod.sweep_local_lan_ssh_port22()
        else:
            ssh_open, _swept = _sweep_lan_ssh_port22()
    cands: list[dict[str, str]] = []
    try:
        p = subprocess.run(
            ["ip", "neigh", "show"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if p.returncode == 0:
            cands = parse_ip_neigh_candidates(p.stdout, cimp_mod)
    except (OSError, subprocess.SubprocessError):
        cands = []

    seen_ips: set[str] = set()
    for c in cands:
        c["ssh_open"] = "yes" if c["ip"] in ssh_open else ""
        seen_ips.add(c["ip"])
    for ip_s in sorted(ssh_open):
        if ip_s not in seen_ips:
            cands.append({"ip": ip_s, "mac": "", "dev": "", "state": "SSH:22", "ssh_open": "yes"})
    cands.sort(key=lambda x: (0 if x.get("ssh_open") else 1, 0 if x["state"].upper() == "REACHABLE" else 1, x["ip"]))
    return cands


def _parse_keyscan_lines(stdout: str) -> list[dict[str, str]]:
    """Parse ssh-keyscan output into (host_field, key_type, key_b64, full_line) records."""
    records: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        host_field, ktype, kb64 = parts[0], parts[1], parts[2]
        if ktype not in (
            "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521", "ssh-rsa", "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ):
            continue
        if not re.fullmatch(r"[A-Za-z0-9+/=]{16,4096}", kb64):
            continue
        key_id = (ktype, kb64)
        if key_id in seen:
            continue
        seen.add(key_id)
        records.append({
            "host_field": host_field,
            "key_type": ktype,
            "key_b64": kb64,
            "raw_line": line,
        })
    prio = {"ssh-ed25519": 0}
    records.sort(key=lambda r: (prio.get(r["key_type"], 1 if r["key_type"].startswith("ecdsa-") else 2), r["key_type"]))
    return records


def _fingerprint_key_line(key_line: str, *, timeout: float = 5.0) -> tuple[str, str]:
    """Return (sha256_fingerprint, key_label) using `ssh-keygen -lf -`."""
    try:
        p = subprocess.run(
            ["ssh-keygen", "-lf", "-", "-E", "sha256"],
            input=key_line.strip() + "\n",
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if p.returncode == 0:
            for ln in p.stdout.splitlines():
                m = _SSH_FP_RE.match(ln.strip())
                if m:
                    return m.group(2), f"{m.group(3)} ({m.group(1)}-bit)"
    except (OSError, subprocess.SubprocessError):
        pass
    import base64
    import hashlib
    parts = key_line.strip().split()
    if len(parts) >= 3:
        try:
            blob = base64.b64decode(parts[2].encode("ascii"), validate=True)
            b64 = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
            return f"SHA256:{b64}", parts[1]
        except Exception:
            pass
    return "", ""


def scan_host_keys(host: str, port: int = 22, *, timeout: float = 8.0) -> tuple[list[dict[str, str]], str]:
    """Fetch SSH public host keys from host:port and compute SHA256 fingerprints."""
    cmd = ["ssh-keyscan", "-T", "5", "-p", str(int(port)), "-t", "ed25519,ecdsa,rsa", "--", host]
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return [], "ssh-keyscan not found on PATH (install openssh-client)"
    except subprocess.TimeoutExpired:
        return [], f"ssh-keyscan timed out reaching {host}:{port}"
    except OSError as exc:
        return [], f"ssh-keyscan failed: {exc}"

    recs = _parse_keyscan_lines(p.stdout)
    if not recs:
        err = (p.stderr or "").strip().splitlines()
        detail = err[-1] if err else f"no SSH host keys returned from {host}:{port}"
        return [], detail

    enriched: list[dict[str, str]] = []
    for r in recs:
        fp, label = _fingerprint_key_line(r["raw_line"])
        if not fp:
            continue
        enriched.append({
            "key_type": r["key_type"],
            "key_b64": r["key_b64"],
            "fingerprint": fp,
            "label": label or r["key_type"],
            "raw_line": r["raw_line"],
        })
    if not enriched:
        return [], f"could not compute SSH host key fingerprint for {host}:{port}"
    return enriched, ""


def _host_tokens_for_known_hosts(host: str, port: int, alias: str) -> list[str]:
    tokens: list[str] = []
    hp = f"[{host}]:{int(port)}" if int(port) != 22 else host
    for t in (hp, alias):
        t = (t or "").strip()
        if t and t not in tokens:
            tokens.append(t)
    return tokens


def _known_host_pattern_matches(patterns: list[str], targets: set[str]) -> bool:
    """Return True if any target matches the OpenSSH known_hosts host pattern list."""
    for tok in targets:
        matched = False
        negated = False
        for pat in patterns:
            if not pat:
                continue
            if pat.startswith("!"):
                if fnmatch.fnmatchcase(tok, pat[1:]):
                    negated = True
            elif fnmatch.fnmatchcase(tok, pat):
                matched = True
        if matched and not negated:
            return True
    return False


def inspect_known_hosts(
    known_hosts_path: Path,
    host: str,
    port: int,
    alias: str,
    scanned_keys: list[dict[str, str]],
) -> tuple[str, str]:
    """Compare scanned keys against ~/.ssh/known_hosts.

    Returns (status, detail):
    - ("match", "<fp>")     exact same key already pinned for target host/alias (never adds unseen keys)
    - ("new", "")           no existing entry for target host/alias
    - ("conflict", "<msg>") conflicting key, @revoked key, or known host under another key type (REFUSE!)
    """
    if not known_hosts_path.exists():
        return "new", ""
    if known_hosts_path.is_symlink():
        return "conflict", f"refusing symlinked known_hosts ({known_hosts_path})"
    try:
        text = known_hosts_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return "conflict", f"could not read {known_hosts_path}: {exc}"

    targets = set(_host_tokens_for_known_hosts(host, port, alias))
    scanned_by_type = {k["key_type"]: k["key_b64"] for k in scanned_keys}
    scanned_pairs = {(k["key_type"], k["key_b64"]): k["fingerprint"] for k in scanned_keys}
    scanned_fps = {k["key_b64"]: k["fingerprint"] for k in scanned_keys}

    matched_fp = ""
    conflicts: list[str] = []
    revoked_hits: list[str] = []
    known_types_for_target: set[str] = set()

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0].lower() == "@revoked":
            if len(parts) < 4:
                continue
            hosts_col = [h.strip() for h in parts[1].split(",") if h.strip()]
            rktype, rkb64 = parts[2], parts[3]
            if (rktype, rkb64) in scanned_pairs and ("*" in hosts_col or _known_host_pattern_matches(hosts_col, targets)):
                rfp = scanned_pairs[(rktype, rkb64)]
                revoked_hits.append(f"line {lineno} (@revoked {parts[1]} {rktype}): host key {rfp} is revoked")
            continue
        if parts[0].startswith("@"):
            continue
        if len(parts) < 3:
            continue
        hosts_col = [h.strip() for h in parts[0].split(",") if h.strip()]
        if not _known_host_pattern_matches(hosts_col, targets):
            continue
        ktype, kb64 = parts[1], parts[2]
        known_types_for_target.add(ktype)
        if ktype in scanned_by_type:
            if scanned_by_type[ktype] == kb64:
                matched_fp = scanned_fps.get(kb64, matched_fp or "matched")
            else:
                old_fp, _ = _fingerprint_key_line(f"{parts[0]} {ktype} {kb64}")
                new_fp = scanned_fps.get(scanned_by_type[ktype], "unknown")
                conflicts.append(
                    f"line {lineno} ({parts[0]} {ktype}): stored {old_fp or 'different-key'} != live {new_fp}"
                )

    # Also check OpenSSH hashed entries (including hashed @revoked lines) via `ssh-keygen -F`.
    for tok in sorted(targets):
        try:
            kp = subprocess.run(
                ["ssh-keygen", "-F", tok, "-f", str(known_hosts_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=4.0,
            )
            if kp.returncode == 0 and kp.stdout.strip():
                for raw in kp.stdout.splitlines():
                    ln = raw.strip()
                    if not ln or ln.startswith("#"):
                        continue
                    parts = ln.split()
                    if parts[0].lower() == "@revoked":
                        if len(parts) >= 4:
                            rktype, rkb64 = parts[2], parts[3]
                            if (rktype, rkb64) in scanned_pairs:
                                rfp = scanned_pairs[(rktype, rkb64)]
                                revoked_hits.append(f"hashed @revoked ({tok} {rktype}): host key {rfp} is revoked")
                        continue
                    if parts[0].startswith("@") or len(parts) < 3:
                        continue
                    ktype, kb64 = parts[1], parts[2]
                    known_types_for_target.add(ktype)
                    if ktype in scanned_by_type:
                        if scanned_by_type[ktype] == kb64:
                            matched_fp = scanned_fps.get(kb64, matched_fp or "matched")
                        else:
                            old_fp, _ = _fingerprint_key_line(f"{parts[0]} {ktype} {kb64}")
                            new_fp = scanned_fps.get(scanned_by_type[ktype], "unknown")
                            conflicts.append(
                                f"hashed entry ({tok} {ktype}): stored {old_fp or 'different-key'} != live {new_fp}"
                            )
        except (OSError, subprocess.SubprocessError):
            pass

    if revoked_hits:
        return "conflict", "; ".join(revoked_hits)
    if conflicts:
        return "conflict", "; ".join(conflicts)
    if matched_fp:
        return "match", matched_fp
    if known_types_for_target:
        live_types = ", ".join(sorted(scanned_by_type)) or "none"
        known_types = ", ".join(sorted(known_types_for_target))
        return (
            "conflict",
            f"host is already known in {known_hosts_path} under another key type ({known_types}), "
            f"while live server presented {live_types}; refusing to trust a different key type",
        )
    return "new", ""


def pin_host_keys_to_known_hosts(
    known_hosts_path: Path,
    host: str,
    port: int,
    alias: str,
    confirmed_keys: list[dict[str, str]],
    cimp_mod,
) -> None:
    """Pin ONLY explicitly confirmed host key(s) for a new host into ~/.ssh/known_hosts.

    Never adds unseen keys when status is already 'match' (S1), and refuses any conflict/revoked/type-mismatch.
    """
    status, detail = inspect_known_hosts(known_hosts_path, host, port, alias, confirmed_keys)
    if status == "conflict":
        raise PermissionError(f"REFUSED: SSH host key conflict in {known_hosts_path}: {detail}")
    if status == "match":
        return

    existing_text = ""
    if known_hosts_path.exists():
        if known_hosts_path.is_symlink():
            raise PermissionError(f"REFUSED: symlinked known_hosts ({known_hosts_path})")
        existing_text = known_hosts_path.read_text(encoding="utf-8", errors="replace")

    existing_pairs: set[tuple[str, str, str]] = set()
    for raw in existing_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("@"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            for htok in parts[0].split(","):
                existing_pairs.add((htok.strip(), parts[1], parts[2]))

    tokens = _host_tokens_for_known_hosts(host, port, alias)
    add_lines: list[str] = []
    for rec in confirmed_keys:
        ktype = rec["key_type"]
        kb64 = rec["key_b64"]
        missing_tokens = [t for t in tokens if (t, ktype, kb64) not in existing_pairs]
        if missing_tokens:
            add_lines.append(f"{','.join(missing_tokens)} {ktype} {kb64}")

    if not add_lines:
        return
    new_text = existing_text
    if new_text and not new_text.endswith("\n"):
        new_text += "\n"
    new_text += "\n".join(add_lines) + "\n"
    cimp_mod.write_private(str(known_hosts_path), new_text, mode=0o600)


def choose_best_pico_path(by_id_paths: list[str], acm_paths: list[str]) -> str:
    """Prefer stable /dev/serial/by-id Pico links, then other by-id links, then /dev/ttyACM*."""
    clean_by_id = [p.strip() for p in by_id_paths if p.strip().startswith("/dev/serial/by-id/")]
    for p in clean_by_id:
        low = p.lower()
        if any(h in low for h in _PICO_BY_ID_HINTS):
            return p
    if clean_by_id:
        return sorted(clean_by_id)[0]
    clean_acm = [p.strip() for p in acm_paths if p.strip().startswith("/dev/ttyACM")]
    if clean_acm:
        return sorted(clean_acm)[0]
    return ""


def parse_setup_probe_stdout(stdout: str, nonce: str, cp_mod, cimp_mod) -> dict[str, Any]:
    """Parse combined read-only setup probe output (identity + Pico + BMC + GPUs)."""
    ident = cp_mod._parse_remote_identity_stdout(stdout, nonce)
    by_id: list[str] = []
    acm: list[str] = []
    bmc_ip = ""
    gpus: list[str] = []
    route_mac = ""
    bdir_ok: bool | None = None
    bpy_ok: bool | None = None

    in_bmc = False
    bmc_lines: list[str] = []
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if line == f"CIMP_SETUP_BMC_BEGIN_{nonce}":
            in_bmc = True
            continue
        if line == f"CIMP_SETUP_BMC_END_{nonce}":
            in_bmc = False
            continue
        if in_bmc:
            bmc_lines.append(raw)
            continue
        if line.startswith(f"CIMP_SETUP_PICO_BYID_{nonce}:"):
            val = line.split(":", 1)[1].strip()
            if val:
                by_id.append(val)
        elif line.startswith(f"CIMP_SETUP_PICO_ACM_{nonce}:"):
            val = line.split(":", 1)[1].strip()
            if val:
                acm.append(val)
        elif line.startswith(f"CIMP_SETUP_GPU_{nonce}:"):
            val = line.split(":", 1)[1].strip()
            if val:
                gpus.append(val)
        elif line.startswith(f"CIMP_SETUP_DEF_MAC_{nonce}:"):
            val = cimp_mod.normalize_mac(line.split(":", 1)[1].strip())
            if val:
                route_mac = val
        elif line.startswith(f"CIMP_SETUP_BDIR_OK_{nonce}:"):
            bdir_ok = (line.split(":", 1)[1].strip() == "1")
        elif line.startswith(f"CIMP_SETUP_BPY_OK_{nonce}:"):
            bpy_ok = (line.split(":", 1)[1].strip() == "1")

    if bmc_lines:
        m = _BMC_IP_RE.search("\n".join(bmc_lines))
        if m and m.group(1) not in ("0.0.0.0", "255.255.255.255"):
            bmc_ip = m.group(1)

    live_macs = sorted(ident.get("live_macs") or ())
    usb_macs = sorted(ident.get("usb_macs") or ())
    non_usb = [m for m in live_macs if m not in set(usb_macs)]
    primary_mac = ""
    if route_mac and route_mac in non_usb:
        primary_mac = route_mac
    elif non_usb:
        primary_mac = non_usb[0]
    elif live_macs:
        primary_mac = live_macs[0]

    return {
        "ok_ssh": True,
        "identity": ident,
        "live_macs": live_macs,
        "non_usb_macs": non_usb,
        "usb_macs": usb_macs,
        "primary_mac": primary_mac,
        "bench_id": str(ident.get("bench_id") or "").strip(),
        "pico_by_id": by_id,
        "pico_acm": acm,
        "pico_port": choose_best_pico_path(by_id, acm),
        "bmc_ip": bmc_ip,
        "gpus": gpus,
        "bench_dir_ok": bdir_ok,
        "bench_py_ok": bpy_ok,
    }


def probe_bench_readonly(
    cimp_mod,
    cp_mod,
    eff: dict[str, Any],
    profile: str,
    *,
    known_hosts_path: Path | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run one strict read-only SSH probe to auto-fill permanent MAC, Pico path, BMC IP, and bench_id."""
    host = (eff.get("bench_host") or "").strip()
    user = (eff.get("bench_user") or "root").strip()
    port = int(eff.get("bench_port") or 22)
    alias = (eff.get("bench_host_key_alias") or cimp_mod.default_host_key_alias(host, port)).strip()
    cimp_mod._check_ssh_token("bench_host", host, kind="host")
    cimp_mod._check_ssh_token("bench_user", user, kind="user")
    if alias:
        cimp_mod._check_ssh_token("bench_host_key_alias", alias, kind="host")

    nonce = uuid.uuid4().hex
    id_cmd, id_err = cp_mod._build_remote_identity_probe_cmd(eff, nonce)
    if id_err:
        return {"ok_ssh": False, "err": id_err}

    extra_cmd = (
        f"for p in /dev/serial/by-id/*; do [ -e \"$p\" ] && echo CIMP_SETUP_PICO_BYID_{nonce}:\"$p\"; done; "
        f"for p in /dev/ttyACM*; do [ -e \"$p\" ] && echo CIMP_SETUP_PICO_ACM_{nonce}:\"$p\"; done; "
        f"DEFDEV=$(ip route show default 2>/dev/null | awk 'NR==1{{for(i=1;i<=NF;i++) if($i==\"dev\"){{print $(i+1); exit}}}}'); "
        f"if [ -n \"$DEFDEV\" ]; then "
        f"  DM=$(ethtool -P \"$DEFDEV\" 2>/dev/null | awk '{{print $NF}}'); "
        f"  [ -n \"$DM\" ] || DM=$(cat \"/sys/class/net/$DEFDEV/address\" 2>/dev/null || true); "
        f"  [ -n \"$DM\" ] && echo CIMP_SETUP_DEF_MAC_{nonce}:\"$DM\"; "
        f"fi; "
        f"for GP in /sys/bus/pci/devices/*; do "
        f"  [ -r \"$GP/vendor\" ] && [ -r \"$GP/device\" ] || continue; "
        f"  GV=$(cat \"$GP/vendor\" 2>/dev/null); GD=$(cat \"$GP/device\" 2>/dev/null); "
        f"  case \"$GV:$GD\" in 0x10de:0x2082|0x10de:0x20c2|0x10de:0x20f1|0x10de:0x20b5|0x10de:0x20f5) "
        f"    echo CIMP_SETUP_GPU_{nonce}:\"$(basename \"$GP\")=$GD\" ;; esac; "
        f"done; "
        f"if command -v ipmitool >/dev/null 2>&1; then "
        f"  echo CIMP_SETUP_BMC_BEGIN_{nonce}; "
        f"  ipmitool lan print 2>/dev/null || true; "
        f"  echo CIMP_SETUP_BMC_END_{nonce}; "
        f"fi; "
        f"[ -d {shlex.quote(str(eff.get('bench_dir') or '/opt/vfi'))} ] && echo CIMP_SETUP_BDIR_OK_{nonce}:1 || echo CIMP_SETUP_BDIR_OK_{nonce}:0; "
        f"[ -x {shlex.quote(str(eff.get('bench_py') or '/opt/vfi/venv/bin/python3'))} ] && echo CIMP_SETUP_BPY_OK_{nonce}:1 || echo CIMP_SETUP_BPY_OK_{nonce}:0"
    )
    remote_cmd = id_cmd + "; " + extra_cmd

    kh = known_hosts_path or _default_known_hosts_path()
    kh_s = ('"%s"' % str(kh)) if " " in str(kh) else str(kh)
    pd = cimp_mod.profile_dir(profile)
    real_ssh = cimp_mod.real_tool("ssh", pd)
    env = dict(os.environ)
    if eff.get("ssh_auth") == "password":
        pw = cimp_mod.ssh_password(profile)
        if not pw:
            return {"ok_ssh": False, "err": "ssh_auth=password but no SSH password available"}
        env["SSHPASS"] = pw
    else:
        env.pop("SSHPASS", None)

    cfg_lines = [
        "# temporary strict setup probe ssh_config written by cimp setup",
        "Host cimp-setup-probe",
        f"  HostName {host}",
        f"  User {user}",
        f"  Port {port}",
        "  ConnectTimeout 8",
        "  StrictHostKeyChecking yes",
        f"  UserKnownHostsFile {kh_s}",
    ]
    if alias:
        cfg_lines.append(f"  HostKeyAlias {alias}")
    if eff.get("ssh_auth") == "password":
        cfg_lines += ["  PreferredAuthentications password,keyboard-interactive", "  PubkeyAuthentication no"]
    else:
        cfg_lines += ["  BatchMode yes", "  PasswordAuthentication no"]
        if eff.get("ssh_auth") == "key" and eff.get("ssh_key"):
            key_p = cimp_mod._check_ssh_token("ssh_key", os.path.expanduser(eff["ssh_key"]))
            cfg_lines += [f"  IdentityFile {key_p}", "  IdentitiesOnly yes"]
        elif eff.get("ssh_auth") == "agent":
            cfg_lines += ["  IdentitiesOnly no"]

    tmp_cfg = ""
    old_umask = os.umask(0o077)
    try:
        fd, tmp_cfg = tempfile.mkstemp(prefix="cimp-setup-ssh-")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(cfg_lines) + "\n")
    finally:
        os.umask(old_umask)

    try:
        if eff.get("ssh_auth") == "password":
            cmd = [cimp_mod.real_tool("sshpass", pd), "-e", real_ssh, "-F", tmp_cfg, "--", "cimp-setup-probe", remote_cmd]
        else:
            cmd = [real_ssh, "-F", tmp_cfg, "--", "cimp-setup-probe", remote_cmd]
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok_ssh": False, "err": f"SSH probe timed out reaching {user}@{host}:{port}"}
    except OSError as exc:
        return {"ok_ssh": False, "err": f"SSH probe failed: {exc}"}
    finally:
        if tmp_cfg:
            try:
                os.unlink(tmp_cfg)
            except OSError:
                pass

    if p.returncode != 0:
        err_lines = [ln.strip() for ln in (p.stderr or "").splitlines() if ln.strip()]
        return {"ok_ssh": False, "err": err_lines[-1] if err_lines else f"ssh exited rc={p.returncode}"}
    return parse_setup_probe_stdout(p.stdout, nonce, cp_mod, cimp_mod)


def _prompt(label: str, default: str = "", *, input_fn=input) -> str:
    suffix = f" [{default}]" if default else ""
    ans = input_fn(f"{label}{suffix}: ").strip()
    return ans if ans else default


def _prompt_yes_no(label: str, *, default: bool = False, input_fn=input) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    ans = input_fn(f"{label} {hint}: ").strip().lower()
    if not ans:
        return default
    return ans in ("y", "yes")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cimp setup",
        description="Guided CiMP bench profile setup with strict SSH host-key confirmation and read-only auto-fill.",
    )
    p.add_argument("--profile", default=None, help="Profile name to create or update (default: active or 'default').")
    p.add_argument("--host", default="", help="Bench IP address or hostname.")
    p.add_argument("--user", default="", help="SSH username on bench (default: root).")
    p.add_argument("--port", type=int, default=0, help="SSH port on bench (default: 22).")
    p.add_argument("--auth", choices=("key", "agent", "password"), default="", help="SSH authentication method.")
    p.add_argument("--ssh-key", default="", help="SSH private key path when --auth key.")
    p.add_argument("--power", choices=("wol", "ipmi", "manual"), default="", help="Bench power control method.")
    p.add_argument("--wol-broadcast", default="", help="Wake-on-LAN broadcast address when --power wol.")
    p.add_argument("--ipmi-host", default="", help="BMC IP/hostname when --power ipmi (auto-probed if blank).")
    p.add_argument("--ipmi-user", default="", help="BMC username when --power ipmi (default: ADMIN).")
    p.add_argument("--card", default="", help="Optional default card label (e.g. a1).")
    p.add_argument("--bench-dir", default="", help="Bench tools directory (default /opt/vfi).")
    p.add_argument("--bench-py", default="", help="Bench Python path (default /opt/vfi/venv/bin/python3).")
    p.add_argument("--find", action="store_true", help="Scan LAN neighbor table to help pick the bench IP.")
    p.add_argument(
        "--accept-host-key",
        default="",
        help="Non-interactive exact SHA256:... host key fingerprint to trust (refuses mismatch).",
    )
    p.add_argument("--ssh-password-stdin", action="store_true", help="Read SSH password from stdin (1 line, never echoed) into 0600 file.")
    p.add_argument("--ipmi-password-stdin", action="store_true", help="Read IPMI password from stdin (1 line, never echoed) into 0600 file.")
    p.add_argument("--skip-probe", action="store_true", help="Skip read-only SSH hardware auto-fill probe.")
    p.add_argument("--skip-test", action="store_true", help="Skip running `cimp config --test` at the end.")
    p.add_argument("--yes", action="store_true", help="Non-interactive mode (requires --host and --accept-host-key or already-trusted key).")
    p.add_argument("--cycle-dhcp-probe", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--out", default="", help=argparse.SUPPRESS)
    return p


def run_cycle_dhcp_probe(cimp_mod, profile: str, out_path: str) -> int:
    """Check if a cycling bench reappeared on a new DHCP IP with matching MAC + pinned SSH host key."""
    import json as _json
    prof_name = cimp_mod.validate_profile_name(profile)
    eff, _src, cards = cimp_mod.resolve(prof_name)
    r = cimp_mod.find_bench_by_mac(prof_name, eff, cards, update_config=False)
    cur_host = (eff.get("bench_host") or "").strip()
    payload = None
    rc = 1
    if r.get("ok") and r.get("changed") and r.get("ip") and r.get("ip") != cur_host:
        payload = {
            "status": "moved",
            "ip": r["ip"],
            "previous": r.get("previous") or cur_host,
            "mac": r.get("mac") or "",
            "alias": r.get("alias") or "",
            "detail": r.get("detail") or "",
        }
        rc = 0
    elif (not r.get("ok")) and r.get("candidates"):
        # Only report host_key_mismatch when a host actually answered SSH with a wrong key or wrong NIC/anchor identity.
        fkind = r.get("failure_kind") or cimp_mod._classify_ssh_probe_error(r.get("detail") or "")
        if fkind == "host_key_mismatch":
            mc = list(r.get("mismatch_candidates") or r.get("candidates") or ())
            other_cands = [ip for ip in mc if ip != cur_host] or mc
            if other_cands:
                payload = {
                    "status": "host_key_mismatch",
                    "candidates": other_cands,
                    "mac": r.get("mac") or "",
                    "detail": r.get("detail") or "strict host-key/identity verification failed",
                }
                rc = 2
    if payload and out_path:
        cimp_mod.write_private(out_path, _json.dumps(payload, indent=2, sort_keys=True) + "\n", mode=0o600)
    return rc


def run_setup(
    cimp_mod,
    default_profile: str | None,
    argv: list[str] | None = None,
    *,
    input_fn=input,
    getpass_fn=getpass.getpass,
    known_hosts_path: Path | None = None,
) -> int:
    saved_state = {"saved": False, "profile": ""}
    try:
        return _run_setup_impl(
            cimp_mod,
            default_profile,
            argv,
            input_fn=input_fn,
            getpass_fn=getpass_fn,
            known_hosts_path=known_hosts_path,
            saved_state=saved_state,
        )
    except (KeyboardInterrupt, EOFError):
        if saved_state["saved"]:
            print(f"\nSetup interrupted after saving profile '{saved_state['profile']}'; bench checks skipped.")
        else:
            print("\nSetup cancelled; nothing was saved.")
        return 130


def _run_setup_impl(
    cimp_mod,
    default_profile: str | None,
    argv: list[str] | None = None,
    *,
    input_fn=input,
    getpass_fn=getpass.getpass,
    known_hosts_path: Path | None = None,
    saved_state: dict[str, Any] | None = None,
) -> int:
    a = build_parser().parse_args(argv)
    if getattr(a, "cycle_dhcp_probe", False):
        prof_q = a.profile or default_profile or cimp_mod.pick_profile(None) or "default"
        return run_cycle_dhcp_probe(cimp_mod, prof_q, a.out)
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import cimp_plan as cp  # noqa: E402

    interactive = (not a.yes) and sys.stdin.isatty() and sys.stdout.isatty()
    kh_path = known_hosts_path or _default_known_hosts_path()

    print("=== CiMP Guided Bench Setup ===")
    print("Tip: Set a DHCP reservation on your router (e.g. 192.0.2.10 on a travel hAP) for this bench's")
    print("     permanent NIC MAC so its IP does not change across power cycles.\n")

    # 1. Profile name & existing identity-edit lock gate
    raw_prof = a.profile or default_profile or cimp_mod.pick_profile(None) or "default"
    if interactive and not a.profile:
        raw_prof = _prompt("Profile name", raw_prof, input_fn=input_fn)
    prof_name = cimp_mod.validate_profile_name(raw_prof)

    data = cimp_mod.load_file() or {"version": cimp_mod.VERSION, "default_profile": prof_name, "profiles": {}}
    orig_prof = dict(data["profiles"].get(prof_name, {}))
    prof = dict(orig_prof)

    if orig_prof:
        cur_eff, _cur_cards = cimp_mod._resolve_profile_dict(orig_prof, prof_name, skip_invalid_macs=True)
        ok_free, free_msg = cp.check_identity_edit_lock_free(cimp_mod, prof_name, cfg=cur_eff)
        if not ok_free:
            print(free_msg, file=sys.stderr)
            return 1

    # 2. Find or enter bench IP/hostname
    host = (a.host or "").strip()
    discovered_mac_hint = ""
    if not host and (a.find or interactive):
        want_scan = a.find or _prompt_yes_no("Scan local LAN (port 22 + neighbor table) for bench candidates?", default=True, input_fn=input_fn)
        if want_scan:
            cands = discover_lan_neighbors(cimp_mod)
            if cands:
                has_ssh_hit = any(c.get("ssh_open") for c in cands)
                print("\nDiscovered LAN hosts (port 22 + neighbor table):" if has_ssh_hit else "\nRecently seen LAN neighbors:")
                for idx, c in enumerate(cands, start=1):
                    ssh_tag = " [SSH:22]" if c.get("ssh_open") else ""
                    mac_s = c["mac"] or "unknown-mac"
                    print(f"  [{idx}] {c['ip']:<16}  MAC {mac_s}  ({c['dev']} {c['state']}){ssh_tag}")
                if interactive:
                    pick = _prompt("Enter candidate number, or type bench IP/hostname directly", orig_prof.get("bench_host") or "1", input_fn=input_fn)
                    if pick.isdigit() and 1 <= int(pick) <= len(cands):
                        chosen = cands[int(pick) - 1]
                        host = chosen["ip"]
                        discovered_mac_hint = chosen["mac"]
                    else:
                        host = pick
            else:
                print("No live IPv4 neighbors found in `ip neigh`; enter the bench IP or hostname manually.")
    if not host:
        if not interactive:
            print("ERROR: --host is required in non-interactive setup mode.", file=sys.stderr)
            return 2
        host = _prompt("Bench IP address or hostname", orig_prof.get("bench_host") or "", input_fn=input_fn)
    if not host:
        print("Setup cancelled: bench host is required.", file=sys.stderr)
        return 1
    host = cimp_mod.convert("bench_host", host)

    user = (a.user or "").strip()
    if not user:
        user = _prompt("Bench SSH user", orig_prof.get("bench_user") or "root", input_fn=input_fn) if interactive else (orig_prof.get("bench_user") or "root")
    user = cimp_mod.convert("bench_user", user)

    port = int(a.port) if a.port else int(orig_prof.get("bench_port") or 22)
    if interactive and not a.port:
        port_s = _prompt("Bench SSH port", str(port), input_fn=input_fn)
        port = cimp_mod.convert("bench_port", port_s)
    else:
        port = cimp_mod.convert("bench_port", str(port))

    alias = (orig_prof.get("bench_host_key_alias") or cimp_mod.default_host_key_alias(host, port)).strip()

    # 3. SSH host key fingerprint confirmation (NEVER silent!)
    print(f"\nChecking SSH host key for {host}:{port}...")
    scanned, scan_err = scan_host_keys(host, port)
    if not scanned:
        print(f"REFUSED: could not read SSH host key from {host}:{port} ({scan_err}).", file=sys.stderr)
        print("Ensure the bench is powered on and reachable, then re-run `./cimp setup`.", file=sys.stderr)
        return 1

    kh_status, kh_detail = inspect_known_hosts(kh_path, host, port, alias, scanned)
    if kh_status == "conflict":
        print(f"REFUSED: SSH host key mismatch in {kh_path}!", file=sys.stderr)
        print(f"  {kh_detail}", file=sys.stderr)
        print("Verify the bench console key with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` before updating known_hosts.", file=sys.stderr)
        return 1

    print("Bench SSH host key fingerprint(s):")
    for rec in scanned:
        print(f"  {rec['fingerprint']}  [{rec['label']}]")
    print("Verify on bench console: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")

    keys_to_pin: list[dict[str, str]] = []
    if kh_status == "match":
        print(f"Host key already trusted in {kh_path} ({kh_detail}); no new keys added.")
    else:
        scanned_fps = {r["fingerprint"] for r in scanned}
        if a.accept_host_key:
            want_fp = a.accept_host_key.strip()
            if want_fp not in scanned_fps:
                print(
                    f"REFUSED: --accept-host-key {want_fp!r} does not match scanned fingerprint(s) {sorted(scanned_fps)}.",
                    file=sys.stderr,
                )
                return 1
            keys_to_pin = [r for r in scanned if r["fingerprint"] == want_fp]
        elif interactive:
            primary_key = scanned[0]
            prompt_lbl = (
                f"Trust and pin primary key {primary_key['fingerprint']} [{primary_key['label']}] into {kh_path}?"
                if len(scanned) == 1
                else f"Trust and pin ONLY primary key {primary_key['fingerprint']} [{primary_key['label']}] into {kh_path}?"
            )
            if not _prompt_yes_no(prompt_lbl, default=False, input_fn=input_fn):
                print("Setup aborted: SSH host key was not confirmed.", file=sys.stderr)
                return 1
            keys_to_pin = [primary_key]
        else:
            print(
                "REFUSED: unpinned SSH host key in non-interactive mode. Pass --accept-host-key <SHA256:...> after verifying it.",
                file=sys.stderr,
            )
            return 1

    if keys_to_pin:
        try:
            pin_host_keys_to_known_hosts(kh_path, host, port, alias, keys_to_pin, cimp_mod)
        except PermissionError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    # 4. SSH authentication (password -> 0600 file, never echoed)
    default_key = orig_prof.get("ssh_key") or "~/.ssh/id_ed25519"
    default_auth = orig_prof.get("ssh_auth") or ("key" if os.path.exists(os.path.expanduser(default_key)) else "password")
    auth = (a.auth or "").strip().lower()
    if not auth:
        auth = _prompt("SSH auth method (key / agent / password)", default_auth, input_fn=input_fn).lower() if interactive else default_auth
    auth = cimp_mod.convert("ssh_auth", auth)

    ssh_key = (a.ssh_key or "").strip() or default_key
    ssh_pass_to_store = ""
    if auth == "key":
        if interactive and not a.ssh_key:
            ssh_key = _prompt("SSH private key path", ssh_key, input_fn=input_fn)
        ssh_key = cimp_mod.convert("ssh_key", ssh_key)
    elif auth == "password":
        if a.ssh_password_stdin:
            ssh_pass_to_store = sys.stdin.readline().rstrip("\r\n")
        elif os.environ.get("CIMP_SSH_PASSWORD"):
            ssh_pass_to_store = os.environ["CIMP_SSH_PASSWORD"]
        elif interactive:
            ssh_pass_to_store = getpass_fn(f"SSH password for {user}@{host} (stored in 0600 file, never echoed): ")
        if ssh_pass_to_store:
            cimp_mod.set_session_ssh_password(prof_name, ssh_pass_to_store)

    # 5. Power control (wol / ipmi / manual)
    default_power = orig_prof.get("power") or "wol"
    power = (a.power or "").strip().lower()
    if not power:
        if interactive:
            print("\nPower control: wol (desktop/Z790 without BMC), ipmi (server BMC), or manual (physical button).")
            power = _prompt("Power control method (wol / ipmi / manual)", default_power, input_fn=input_fn).lower()
        else:
            power = default_power
    power = cimp_mod.convert("power", power)

    wol_broadcast = (a.wol_broadcast or orig_prof.get("wol_broadcast") or _derive_wol_broadcast(host)).strip()
    ipmi_host = (a.ipmi_host or orig_prof.get("ipmi_host") or "").strip()
    ipmi_user = (a.ipmi_user or orig_prof.get("ipmi_user") or "ADMIN").strip()
    ipmi_pass_to_store = ""

    if power == "wol":
        if interactive and not a.wol_broadcast:
            wol_broadcast = _prompt("WoL broadcast address", wol_broadcast, input_fn=input_fn)
    elif power == "ipmi":
        if interactive and not a.ipmi_host:
            ipmi_host = _prompt("BMC / IPMI host (leave blank to auto-read from bench)", ipmi_host, input_fn=input_fn)
        if interactive and not a.ipmi_user:
            ipmi_user = _prompt("BMC / IPMI username", ipmi_user, input_fn=input_fn)
        if a.ipmi_password_stdin:
            ipmi_pass_to_store = sys.stdin.readline().rstrip("\r\n")
        elif interactive:
            ipmi_pass_to_store = getpass_fn(f"BMC / IPMI password for {ipmi_user} (stored in 0600 file, never echoed; blank to skip): ")

    # Build candidate profile dict for strict read-only probe
    cand_prof = dict(prof)
    cand_prof.update({
        "bench_host": host,
        "bench_addr": host,
        "bench_user": user,
        "bench_port": port,
        "ssh_auth": auth,
        "ssh_host_keys": "strict",
        "bench_host_key_alias": alias,
        "power": power,
    })
    if auth == "key":
        cand_prof["ssh_key"] = ssh_key
    cleared_power_fields: list[str] = []
    if power == "wol":
        cand_prof["wol_broadcast"] = wol_broadcast
        for stale_k in ("ipmi_host", "ipmi_user", "ipmi_passfile", "ipmi_opts"):
            if stale_k in cand_prof:
                cand_prof.pop(stale_k, None)
                cleared_power_fields.append(stale_k)
    elif power == "ipmi":
        if ipmi_host:
            cand_prof["ipmi_host"] = ipmi_host
        cand_prof["ipmi_user"] = ipmi_user
        for stale_k in ("wol_mac", "wol_broadcast"):
            if stale_k in cand_prof:
                cand_prof.pop(stale_k, None)
                cleared_power_fields.append(stale_k)
    else:
        for stale_k in ("ipmi_host", "ipmi_user", "ipmi_passfile", "ipmi_opts", "wol_mac", "wol_broadcast"):
            if stale_k in cand_prof:
                cand_prof.pop(stale_k, None)
                cleared_power_fields.append(stale_k)
    if cleared_power_fields:
        print(f"Cleared stale power settings for unused mode: {', '.join(cleared_power_fields)}")

    bench_dir_val = (getattr(a, "bench_dir", "") or orig_prof.get("bench_dir") or cimp_mod.DEFAULTS["bench_dir"]).strip()
    bench_py_val = (getattr(a, "bench_py", "") or orig_prof.get("bench_py") or cimp_mod.DEFAULTS["bench_py"]).strip()
    if getattr(a, "bench_dir", ""):
        cand_prof["bench_dir"] = bench_dir_val
    if getattr(a, "bench_py", ""):
        cand_prof["bench_py"] = bench_py_val
    print(f"Bench paths: bench_dir={bench_dir_val}  bench_py={bench_py_val}")

    # 6. Strict read-only SSH probe to auto-fill permanent MAC, Pico by-id, BMC IP, existing bench_id
    probe_res: dict[str, Any] = {"ok_ssh": False, "err": "skipped"}
    if not a.skip_probe:
        print(f"\nProbing {user}@{host}:{port} read-only (StrictHostKeyChecking=yes)...")
        cand_eff, _cand_cards = cimp_mod._resolve_profile_dict(cand_prof, prof_name, skip_invalid_macs=True)
        probe_res = probe_bench_readonly(cimp_mod, cp, cand_eff, prof_name, known_hosts_path=kh_path)
        if probe_res.get("ok_ssh"):
            live_macs = probe_res.get("live_macs") or []
            non_usb_macs = probe_res.get("non_usb_macs") or []
            primary_mac = probe_res.get("primary_mac") or ""
            remote_bid = probe_res.get("bench_id") or ""
            pico_port = probe_res.get("pico_port") or ""
            bmc_ip = probe_res.get("bmc_ip") or ""
            gpus = probe_res.get("gpus") or []

            print(f"  Permanent NIC MAC(s): {', '.join(non_usb_macs or live_macs) or 'none detected'}")
            if remote_bid:
                print(f"  Bench anchor ID:      {remote_bid} (preserved)")
            if pico_port:
                print(f"  Pico serial path:     {pico_port}")
            if bmc_ip:
                print(f"  BMC IP (ipmitool):    {bmc_ip}")
            if gpus:
                print(f"  Seated GA100 GPU(s):  {', '.join(gpus)}")
            bdir_ok = probe_res.get("bench_dir_ok")
            bpy_ok = probe_res.get("bench_py_ok")
            if bpy_ok is not None:
                bdir_tag = "OK" if bdir_ok else "MISSING"
                bpy_tag = "OK" if bpy_ok else "MISSING"
                print(f"  Bench dir / Python:   {bench_dir_val} ({bdir_tag})  |  {bench_py_val} ({bpy_tag})")
                if not bpy_ok and interactive:
                    print(f"  WARNING: bench Python {bench_py_val} was not found or is not executable on {host}.")
                    if _prompt_yes_no("Change bench_dir / bench_py now?", default=True, input_fn=input_fn):
                        bench_dir_val = _prompt("Bench directory (bench_dir)", bench_dir_val, input_fn=input_fn)
                        bench_py_val = _prompt("Bench Python path (bench_py)", bench_py_val, input_fn=input_fn)
                        cand_prof["bench_dir"] = bench_dir_val
                        cand_prof["bench_py"] = bench_py_val

            chosen_mac = primary_mac
            if interactive and len(non_usb_macs) > 1:
                chosen_mac = _prompt("Select permanent NIC MAC for bench_mac", primary_mac, input_fn=input_fn)
            if chosen_mac:
                cand_prof["bench_mac"] = cimp_mod.convert("bench_mac", chosen_mac)
                if power == "wol":
                    cand_prof["wol_mac"] = cand_prof["bench_mac"]
            orig_bid = str(orig_prof.get("bench_id") or "").strip()
            orig_anchored = bool(orig_prof.get("bench_id_anchored"))
            if (orig_bid or orig_anchored) and remote_bid != orig_bid:
                print(
                    f"REFUSED: profile '{prof_name}' is anchored to bench_id={orig_bid!r}, "
                    f"but {host} reports bench_id={remote_bid or '<missing>'!r}. "
                    "Use a new profile name for a different bench or `./cimp config --reanchor-bench-id` explicitly.",
                    file=sys.stderr,
                )
                return 1
            if remote_bid:
                cand_prof["bench_id"] = remote_bid
                cand_prof["bench_id_anchored"] = 1
            if pico_port:
                cand_prof["pico_port"] = pico_port
            if power == "ipmi" and not ipmi_host and bmc_ip:
                ipmi_host = bmc_ip
                cand_prof["ipmi_host"] = ipmi_host
        else:
            print(f"  note: read-only SSH probe did not complete ({probe_res.get('err')}).")
            orig_bid = str(orig_prof.get("bench_id") or "").strip()
            orig_host = str(orig_prof.get("bench_host") or "").strip()
            if (orig_bid or orig_prof.get("bench_id_anchored")) and orig_host and orig_host != host:
                print(
                    f"REFUSED: profile '{prof_name}' is anchored to bench_id={orig_bid!r} on {orig_host} "
                    f"and {host} could not be verified read-only; refusing to repoint without anchor verification.",
                    file=sys.stderr,
                )
                return 1
            if discovered_mac_hint and not cand_prof.get("bench_mac"):
                try:
                    cand_prof["bench_mac"] = cimp_mod.convert("bench_mac", discovered_mac_hint)
                    if power == "wol":
                        cand_prof["wol_mac"] = cand_prof["bench_mac"]
                except ValueError:
                    pass

    if not probe_res.get("ok_ssh"):
        orig_bid = str(orig_prof.get("bench_id") or "").strip()
        orig_host = str(orig_prof.get("bench_host") or "").strip()
        if (orig_bid or orig_prof.get("bench_id_anchored")) and orig_host and orig_host != host:
            print(
                f"REFUSED: profile '{prof_name}' is anchored to bench_id={orig_bid!r} on {orig_host} "
                f"and {host} was not verified read-only; refusing to repoint without anchor verification.",
                file=sys.stderr,
            )
            return 1

    if a.card:
        cand_prof["card"] = a.card.strip()

    # 7. Enforce one-profile-per-bench identity gate BEFORE saving (NEVER weakened!)
    present_macs: list[str] = []
    if probe_res.get("ok_ssh"):
        present_macs.extend(probe_res.get("live_macs") or [])
    for mk in ("bench_mac", "wol_mac"):
        if cand_prof.get(mk) and cand_prof[mk] not in present_macs:
            present_macs.append(cand_prof[mk])
    remote_bid = (probe_res.get("bench_id") or cand_prof.get("bench_id") or "").strip()
    cand_eff_final, _ = cimp_mod._resolve_profile_dict(cand_prof, prof_name, skip_invalid_macs=True)
    conflict_msg, _others = cp.one_profile_per_bench_conflict(
        cimp_mod, prof_name, cand_eff_final, present_macs, remote_id=remote_bid,
    )
    if conflict_msg:
        print(f"REFUSED: {conflict_msg}", file=sys.stderr)
        return 1

    # Write or clear 0600 password files ONLY after all validation & identity gates pass (never echoed).
    if auth == "password" and ssh_pass_to_store:
        ssh_pf = cimp_mod.write_ssh_password_file(prof_name, ssh_pass_to_store)
        print(f"Saved SSH password to 0600 file: {ssh_pf}")
    elif auth != "password":
        rm_pw, old_pf = cimp_mod.clear_ssh_password_file(prof_name)
        if rm_pw:
            print(f"Removed stale 0600 SSH password file: {old_pf} (ssh_auth={auth})")
    if power == "ipmi" and ipmi_pass_to_store:
        ipmi_pf = os.path.join(cimp_mod.profile_dir(prof_name), "ipmi.pass")
        cimp_mod.write_private(ipmi_pf, ipmi_pass_to_store + "\n", mode=0o600)
        cand_prof["ipmi_passfile"] = ipmi_pf
        print(f"Saved IPMI password to 0600 file: {ipmi_pf}")

    # Forget stale BMC MAC cache if ipmi_host changed
    if cand_prof.get("ipmi_host") != orig_prof.get("ipmi_host"):
        try:
            cp.forget_bmc_identity(cimp_mod, prof_name)
        except OSError:
            pass

    # 8. Save profile & generate ssh_config / shims / bench.conf
    data["profiles"][prof_name] = cand_prof
    data.setdefault("default_profile", prof_name)
    data["version"] = cimp_mod.VERSION
    cimp_mod.save_file(data)
    if saved_state is not None:
        saved_state["saved"] = True
        saved_state["profile"] = prof_name
    eff, _src, cards = cimp_mod.resolve(prof_name)
    gen = cimp_mod.generate(prof_name, eff, cards)

    print(f"\nSaved profile '{prof_name}' to {cimp_mod.config_path()}")
    print(f"Generated {gen['ssh_config']} and {gen['bench_conf']}")
    if eff.get("bench_mac"):
        print(
            f"DHCP Tip: Reserve {eff['bench_host']} for permanent MAC {eff['bench_mac']} "
            f"on your router so power cycles keep the same address."
        )
    else:
        print("Note: bench_mac is not set yet; set it with `./cimp --profile %s config --set bench_mac=<mac>` before bench commands." % prof_name)

    if a.skip_test:
        return 0

    print("\nRunning existing `cimp config --test` checks...")
    cimp_mod.ensure_session_ssh_password(prof_name, eff)
    fails = cimp_mod.run_checks(prof_name, eff, cards)
    print("%d check(s) failed" % fails if fails else "all checks passed")
    return 1 if fails else 0


def main(cimp_mod, default_profile: str | None, argv: list[str] | None = None) -> int:
    return run_setup(cimp_mod, default_profile, argv)


if __name__ == "__main__":
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import cimp as _cimp  # noqa: E402
    raise SystemExit(main(_cimp, None, sys.argv[1:]))
