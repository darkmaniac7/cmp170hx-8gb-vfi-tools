#!/usr/bin/env python3
"""Read-only `cimp doctor` ("What's wrong?") diagnostic screen for CiMP AIO.

Checks settings, bench reachability (with bounded /24 DHCP sweep), SSH host key,
power control (WoL NIC/Wake-on-g or read-only BMC status), seated GA100 family,
driver state for the active stage, Pico (8 GB only), temperature, and burnstate.

Design invariants:
- Strictly read-only: never saves config, never toggles power, never loads/unloads
  drivers, never writes registers/fuses, never flashes Pico, never contacts hosts
  beyond the configured bench and local /24 subnet.
- Lock-safe: if a hunt or burn holds the controller or bench lock, never touches
  the GPU or Pico; reports bench busy and marks card/driver/pico/temp NOT CHECKED.
- Sanitized output: strips serials, GPU UUIDs, die IDs, ECIDs, and secrets so
  output can be pasted directly into an issue.
- Exit codes: 0 = no problem, 1 = problem found, 2 = could not finish.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

OK = "OK"
PROBLEM = "PROBLEM"
NOT_CHECKED = "NOT CHECKED"

_SERIAL_RE = re.compile(r"\b132\d{10}\b")
_UUID_RE = re.compile(r"GPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,64}\b")
_ECID_RE = re.compile(r"\b[A-Z0-9]{6,}-W\d+-X\d+-Y\d+\b")

_GA100_8G_IDS = frozenset(("0x20c2", "0x20b5"))
_GA100_10G_IDS = frozenset(("0x2082", "0x20f1"))
_GA100_ALL_IDS = _GA100_8G_IDS | _GA100_10G_IDS | frozenset(("0x20f5",))


def sanitize_doctor_text(text: str, *, secrets: list[str] | tuple[str, ...] = ()) -> str:
    """Redact serials, GPU UUIDs, die IDs, ECIDs, and secrets so output is safe to paste."""
    s = str(text or "")
    for sec in secrets:
        if sec and len(sec) >= 3:
            s = s.replace(sec, "<redacted>")
    s = _SERIAL_RE.sub("<serial>", s)
    s = _UUID_RE.sub("<gpu-uuid>", s)
    s = _ECID_RE.sub("<ecid>", s)
    s = _LONG_HEX_RE.sub("<id>", s)
    s = re.sub(r"(?i)(sshpass|password|pass|token)\s*[=:]\s*\S+", r"\1=<redacted>", s)
    return s


def _make_check(key: str, label: str, status: str, detail: str, *,
                next_step: str = "", command: str = "") -> dict[str, str]:
    return {
        "key": key,
        "label": label,
        "status": status,
        "detail": detail,
        "next_step": next_step,
        "command": command,
    }


def _classify_cards(gpu_entries: list[dict[str, str]]) -> tuple[str, str]:
    """Return (family, summary) where family is '8g', '10g', 'mixed', 'other', or ''."""
    if not gpu_entries:
        return "", "no GA100 GPU found on PCI bus"
    fams: set[str] = set()
    parts: list[str] = []
    for g in gpu_entries:
        did = (g.get("device") or "").lower()
        bdf = g.get("bdf") or "?"
        if did in _GA100_8G_IDS:
            fams.add("8g")
            parts.append(f"8GB {did}@{bdf}")
        elif did in _GA100_10G_IDS:
            fams.add("10g")
            parts.append(f"10GB {did}@{bdf}")
        elif did in _GA100_ALL_IDS:
            fams.add("other")
            parts.append(f"GA100 {did}@{bdf}")
    if not fams:
        return "", "no GA100 GPU found on PCI bus"
    fam = "mixed" if len(fams) > 1 else next(iter(fams))
    return fam, ", ".join(parts[:3])


def _read_local_log_temperature(cimp_mod, eff: dict[str, Any]) -> tuple[float | None, str]:
    """Read latest temperature from local runner logs without touching Pico or hardware."""
    try:
        log_dir = Path(cimp_mod.abs_log_dir(eff))
        if not log_dir.is_dir():
            return None, ""
        cands = sorted(log_dir.glob("*/adaptive-state.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True)
        for p in cands[:3]:
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                t = d.get("latest_temp_c")
                if isinstance(t, (int, float)) and 0.0 < float(t) < 120.0:
                    return float(t), "from latest hunt log"
            except (OSError, ValueError):
                continue
        logs = sorted(log_dir.glob("*/boot-*.log"), key=lambda p: p.stat().st_mtime_ns, reverse=True)
        for p in logs[:2]:
            try:
                txt = p.read_text(encoding="utf-8", errors="replace")
                matches = re.findall(r"temp_raw=(\d{2,4})", txt)
                if matches:
                    val = int(matches[-1]) / 10.0
                    if 0.0 < val < 120.0:
                        return val, "from latest boot log"
            except (OSError, ValueError):
                continue
    except Exception:
        pass
    return None, ""


def _build_readonly_ssh_probe_cmd(eff: dict[str, Any], nonce: str, *, skip_hw: bool = False) -> str:
    """Build a strictly read-only remote probe script (lock check, NICs/WoL, PCI GPUs/driver, Pico, nvidia-smi temp)."""
    pico_q = shlex.quote(str(eff.get("pico_port") or ""))
    return (
        f"echo DOC_OK_{nonce}; "
        f"BUSY={1 if skip_hw else 0}; "
        f"for LF in /run/lock/vfi-burn.lock /run/lock/vfi-pico.lock; do "
        f"  if [ -e \"$LF\" ] && command -v flock >/dev/null 2>&1; then "
        f"    flock -n \"$LF\" true 2>/dev/null || BUSY=1; "
        f"  fi; "
        f"done; "
        f"echo DOC_BUSY_{nonce}:$BUSY; "
        f"for ND in /sys/class/net/*; do "
        f"  N=$(basename \"$ND\"); [ \"$N\" = lo ] && continue; "
        f"  [ -d \"$ND/device\" ] || continue; "
        f"  MAC=$(ethtool -P \"$N\" 2>/dev/null | awk '{{print $NF}}'); "
        f"  [ -n \"$MAC\" ] || MAC=$(cat \"$ND/address\" 2>/dev/null || true); "
        f"  WOL=''; "
        f"  if command -v ethtool >/dev/null 2>&1; then "
        f"    WOL=$(ethtool \"$N\" 2>/dev/null | awk -F: '/^[[:space:]]*Wake-on:/{{gsub(/[[:space:]]/,\"\",$2); print $2; exit}}'); "
        f"  fi; "
        f"  echo DOC_NIC_{nonce}:\"$N|$MAC|$WOL\"; "
        f"done; "
        f"if [ \"$BUSY\" = 0 ]; then "
        f"  NVMOD=0; grep -q '^nvidia ' /proc/modules 2>/dev/null && NVMOD=1; "
        f"  echo DOC_NVMOD_{nonce}:$NVMOD; "
        f"  for GP in /sys/bus/pci/devices/*; do "
        f"    [ -r \"$GP/vendor\" ] && [ -r \"$GP/device\" ] || continue; "
        f"    GV=$(cat \"$GP/vendor\" 2>/dev/null); GD=$(cat \"$GP/device\" 2>/dev/null); "
        f"    case \"$GV:$GD\" in 0x10de:0x2082|0x10de:0x20c2|0x10de:0x20f1|0x10de:0x20b5|0x10de:0x20f5) "
        f"      DRV=''; [ -L \"$GP/driver\" ] && DRV=$(basename \"$(readlink -f \"$GP/driver\")\" 2>/dev/null || true); "
        f"      echo DOC_GPU_{nonce}:\"$(basename \"$GP\")|$GD|$DRV\" ;; esac; "
        f"  done; "
        f"  PPORT={pico_q}; "
        f"  if [ -n \"$PPORT\" ] && [ -e \"$PPORT\" ]; then echo DOC_PICO_{nonce}:present; "
        f"  elif ls /dev/serial/by-id/* 2>/dev/null | grep -qiE 'pico|rp2040|rp2350|micropython|2e8a'; then echo DOC_PICO_{nonce}:detected; "
        f"  elif ls /dev/ttyACM* >/dev/null 2>&1; then echo DOC_PICO_{nonce}:ttyacm; "
        f"  else echo DOC_PICO_{nonce}:missing; fi; "
        f"  if [ \"$NVMOD\" = 1 ] && command -v nvidia-smi >/dev/null 2>&1; then "
        f"    T=$(nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader,nounits 2>/dev/null | head -n1 | tr -d '[:space:]'); "
        f"    [ -n \"$T\" ] && echo DOC_NVTEMP_{nonce}:$T; "
        f"  fi; "
        f"fi"
    )


def _parse_probe_stdout(stdout: str, nonce: str, cimp_mod) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "busy": False,
        "nics": [],
        "nv_loaded": None,
        "gpus": [],
        "pico": "",
        "nv_temp_c": None,
    }
    for raw in (stdout or "").splitlines():
        ln = raw.strip()
        if ln == f"DOC_OK_{nonce}":
            out["ok"] = True
        elif ln.startswith(f"DOC_BUSY_{nonce}:"):
            out["busy"] = (ln.split(":", 1)[1].strip() == "1")
        elif ln.startswith(f"DOC_NIC_{nonce}:"):
            parts = ln.split(":", 1)[1].split("|")
            if len(parts) >= 3:
                out["nics"].append({
                    "dev": parts[0].strip(),
                    "mac": cimp_mod.normalize_mac(parts[1].strip()),
                    "wol": parts[2].strip(),
                })
        elif ln.startswith(f"DOC_NVMOD_{nonce}:"):
            out["nv_loaded"] = (ln.split(":", 1)[1].strip() == "1")
        elif ln.startswith(f"DOC_GPU_{nonce}:"):
            parts = ln.split(":", 1)[1].split("|")
            if len(parts) >= 3:
                out["gpus"].append({
                    "bdf": parts[0].strip(),
                    "device": parts[1].strip().lower(),
                    "driver": parts[2].strip(),
                })
        elif ln.startswith(f"DOC_PICO_{nonce}:"):
            out["pico"] = ln.split(":", 1)[1].strip()
        elif ln.startswith(f"DOC_NVTEMP_{nonce}:"):
            try:
                out["nv_temp_c"] = float(ln.split(":", 1)[1].strip())
            except ValueError:
                pass
    return out


def _run_readonly_ssh_probe(cimp_mod, profile: str, eff: dict[str, Any], *, timeout: float = 6.0, skip_hw: bool = False) -> dict[str, Any]:
    """Run one strictly read-only, StrictHostKeyChecking=yes SSH probe (never writes config/known_hosts)."""
    host = (eff.get("bench_host") or "").strip()
    user = (eff.get("bench_user") or "root").strip()
    port = int(eff.get("bench_port") or 22)
    alias = (eff.get("bench_host_key_alias") or cimp_mod.default_host_key_alias(host, port)).strip()
    try:
        cimp_mod._check_ssh_token("bench_host", host, kind="host")
        cimp_mod._check_ssh_token("bench_user", user, kind="user")
        if alias:
            cimp_mod._check_ssh_token("bench_host_key_alias", alias, kind="host")
    except (ValueError, SystemExit) as e:
        return {"ok": False, "kind": "other", "err": str(e)}

    nonce = uuid.uuid4().hex
    remote_cmd = _build_readonly_ssh_probe_cmd(eff, nonce, skip_hw=skip_hw)
    pd = cimp_mod.profile_dir(profile)
    real_ssh = cimp_mod.real_tool("ssh", pd)
    env = dict(os.environ)
    if eff.get("ssh_auth") == "password":
        pw = cimp_mod.ssh_password(profile)
        if not pw:
            return {"ok": False, "kind": "auth", "err": "ssh_auth=password but no SSH password stored/provided"}
        env["SSHPASS"] = pw
    else:
        env.pop("SSHPASS", None)

    kh_path = os.path.join(os.path.expanduser("~"), ".ssh", "known_hosts")
    kh_val = ('"%s"' % kh_path) if " " in kh_path else kh_path
    cfg_lines = [
        "# temporary read-only doctor ssh_config",
        "Host cimp-doctor-probe",
        f"  HostName {host}",
        f"  User {user}",
        f"  Port {port}",
        "  ConnectTimeout 4",
        "  StrictHostKeyChecking yes",
        f"  UserKnownHostsFile {kh_val}",
    ]
    if alias:
        cfg_lines.append(f"  HostKeyAlias {alias}")
    if eff.get("jump_host"):
        cimp_mod._check_ssh_token("jump_host", eff["jump_host"], kind="jumphost")
        cfg_lines.append(f"  ProxyJump {eff['jump_host']}")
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
        fd, tmp_cfg = tempfile.mkstemp(prefix="cimp-doctor-ssh-")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(cfg_lines) + "\n")
    finally:
        os.umask(old_umask)

    try:
        if eff.get("ssh_auth") == "password":
            cmd = [cimp_mod.real_tool("sshpass", pd), "-e", real_ssh, "-F", tmp_cfg, "--", "cimp-doctor-probe", remote_cmd]
        else:
            cmd = [real_ssh, "-F", tmp_cfg, "--", "cimp-doctor-probe", remote_cmd]
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "kind": "unreachable", "err": f"SSH connection timed out to {host}:{port}"}
    except OSError as exc:
        return {"ok": False, "kind": "other", "err": str(exc)}
    finally:
        if tmp_cfg:
            try:
                os.unlink(tmp_cfg)
            except OSError:
                pass

    if p.returncode != 0:
        err_txt = (p.stderr or p.stdout or "").strip()
        last_ln = (err_txt.splitlines() or [f"ssh exited rc={p.returncode}"])[-1][:140]
        kind = cimp_mod._classify_ssh_probe_error(err_txt)
        low = err_txt.lower()
        if kind == "other" and ("permission denied" in low or "authentication failed" in low):
            kind = "auth"
        return {"ok": False, "kind": kind, "err": last_ln}

    parsed = _parse_probe_stdout(p.stdout, nonce, cimp_mod)
    if not parsed["ok"]:
        return {"ok": False, "kind": "other", "err": "SSH probe returned incomplete output"}
    return parsed


def _check_bmc_readonly(eff: dict[str, Any], profile: str = "", *, timeout: float = 4.0) -> tuple[str, str, str, str]:
    """Read-only IPMI chassis power status check (never writes or toggles power)."""
    ipmi_host = (eff.get("ipmi_host") or "").strip()
    ipmi_user = (eff.get("ipmi_user") or "").strip()
    pf = os.path.expanduser(eff.get("ipmi_passfile") or "")
    if not (ipmi_host and ipmi_user and pf and os.path.isfile(pf)):
        return (
            PROBLEM,
            "IPMI settings incomplete (check ipmi_host, ipmi_user, ipmi_passfile)",
            "Configure IPMI credentials with `./cimp setup` or `./cimp config`.",
            f"./cimp --profile {profile} setup" if profile else "./cimp setup",
        )
    if not shutil.which("ipmitool"):
        return (NOT_CHECKED, "ipmitool not installed locally", "", "")
    opts = (eff.get("ipmi_opts") or "-I lanplus").split()
    cmd = ["ipmitool"] + opts + ["-H", ipmi_host, "-U", ipmi_user, "-f", pf, "chassis", "power", "status"]
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return (
            PROBLEM,
            f"BMC at {ipmi_host} timed out",
            "Check BMC LAN cable, power, and ipmi_host address.",
            "",
        )
    except OSError as exc:
        return (NOT_CHECKED, f"could not run ipmitool ({exc})", "", "")
    if p.returncode == 0:
        st_txt = (p.stdout or "").strip().splitlines()
        msg = st_txt[0] if st_txt else "answered"
        return (OK, f"BMC {ipmi_host}: {msg}", "", "")
    err = ((p.stderr or p.stdout or "").strip().splitlines() or [f"rc={p.returncode}"])[-1][:80]
    return (
        PROBLEM,
        f"BMC {ipmi_host} check failed ({err})",
        "Check ipmi_host, ipmi_user, ipmi_passfile, and BMC network access.",
        f"./cimp --profile {profile} setup" if profile else "./cimp setup",
    )


def _check_burnstate_readonly(cimp_mod, cp_mod, profile: str, eff: dict[str, Any]) -> dict[str, str]:
    """Read-only burnstate check using real cimp_plan.load_burnstate."""
    card = (eff.get("card") or "").strip()
    try:
        bs = cp_mod.load_burnstate(cimp_mod, profile, card, cfg=eff)
    except Exception as exc:
        return _make_check(
            "burnstate", "Burnstate", PROBLEM,
            f"burnstate conflict or read error ({exc})",
            next_step="Inspect bench identity/burnstate before continuing (do not delete files by hand).",
            command=f"./cimp --profile {profile} burnstate show",
        )
    armed = str(bs.get("armed_boot_id") or "").strip()
    if armed in ("__corrupt__", "__conflict__", "__unsupported__"):
        return _make_check(
            "burnstate", "Burnstate", PROBLEM,
            f"burnstate flagged {armed} ({bs.get('reason') or 'unreadable'})",
            next_step="Do not delete burnstate by hand; inspect with burnstate show or Stage 7.",
            command=f"./cimp --profile {profile} burnstate show",
        )
    pp = cp_mod._extract_partial_pending_list(bs) if hasattr(cp_mod, "_extract_partial_pending_list") else []
    if pp:
        return _make_check(
            "burnstate", "Burnstate", PROBLEM,
            "partial OTP row write pending (do NOT cold-boot)",
            next_step="Stop for an explicit owner decision; do NOT cold-boot until reviewed.",
            command=f"./cimp --profile {profile} burnstate show",
        )
    susp = cp_mod._extract_suspect_list(bs) if hasattr(cp_mod, "_extract_suspect_list") else []
    if susp:
        return _make_check(
            "burnstate", "Burnstate", PROBLEM,
            "card marked SUSPECT after a previous fault",
            next_step="Review the card in Stage 7 [S] before planning another burn.",
            command=f"./cimp --profile {profile} burnstate show",
        )
    vrs = cp_mod._extract_vr_list(bs) if hasattr(cp_mod, "_extract_vr_list") else []
    if armed:
        return _make_check(
            "burnstate", "Burnstate", PROBLEM,
            "controller was armed; cold power cycle required before next action",
            next_step="Run a verified cold power cycle before hunting, burning, or verifying.",
            command=f"./cimp --profile {profile} cycle",
        )
    if vrs:
        return _make_check(
            "burnstate", "Burnstate", PROBLEM,
            f"{len(vrs)} post-burn cold verification(s) owed",
            next_step="Run Stage 7 [C] Cold Cycle (if not yet cycled) then [V] Cold Verify.",
            command=f"./cimp --profile {profile} start",
        )
    return _make_check("burnstate", "Burnstate", OK, "clean; no owed safety gates")


def run_doctor(
    cimp_mod,
    profile: str,
    *,
    stage: int = 1,
    demo_mode: bool = False,
) -> dict[str, Any]:
    """Run all 9 read-only doctor checks in strict order.

    Returns dict with keys:
      profile, stage, exit_code (0/1/2), checks (list of 9 dicts),
      next_step (str), next_command (str), busy (bool), elapsed_s (float).
    """
    t0 = time.monotonic()
    prof_name = cimp_mod.validate_profile_name(profile)
    if demo_mode:
        checks = [
            _make_check("settings", "Settings", OK, "SIMULATED EXAMPLE profile (strict SSH, power=wol)"),
            _make_check("bench_reachable", "Bench reachable", OK, "192.0.2.42 answered (simulated)"),
            _make_check("ssh_host_key", "SSH host key", OK, "strict host key matched (simulated)"),
            _make_check("power", "Power control", OK, "WoL MAC matched live NIC, Wake-on: g (simulated)"),
            _make_check("card", "Card & family", OK, "8GB 0x20c2@0000:01:00.0 (simulated)"),
            _make_check("driver", "Driver state", OK, "nvidia unloaded (ready for 8 GB glitching)"),
            _make_check("pico", "Pico glitcher", OK, "Pico serial device present (simulated)"),
            _make_check("temperature", "Temperature", OK, "40.2 C (simulated)"),
            _make_check("burnstate", "Burnstate", OK, "clean; no owed safety gates"),
        ]
        return {
            "profile": prof_name,
            "stage": int(stage),
            "exit_code": 0,
            "checks": checks,
            "next_step": "SIMULATED EXAMPLE: all checks OK (offline demo; no live hardware queried).",
            "next_command": "",
            "busy": False,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }

    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import cimp_plan as cp_mod  # noqa: E402

    try:
        eff, _src, cards = cimp_mod.resolve(prof_name)
    except (SystemExit, ValueError, OSError) as exc:
        return {
            "profile": prof_name,
            "stage": int(stage),
            "exit_code": 2,
            "checks": [
                _make_check("settings", "Settings", PROBLEM, f"could not load profile: {exc}",
                            next_step="Fix or recreate the profile with `./cimp setup`.",
                            command=f"./cimp --profile {prof_name} setup"),
            ],
            "next_step": "Fix or recreate the profile with `./cimp setup`.",
            "next_command": f"./cimp --profile {prof_name} setup",
            "busy": False,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }

    secrets_to_scrub: list[str] = []
    try:
        pw_s = cimp_mod.ssh_password(prof_name)
        if pw_s:
            secrets_to_scrub.append(pw_s)
    except Exception:
        pass

    checks: list[dict[str, str]] = []
    busy = False

    # 1. Settings (reusing cimp.check_required; strictly read-only)
    probs = list(cimp_mod.check_required(eff, cards, need_card_read=False))
    bhost = (eff.get("bench_host") or "").strip()
    if not bhost and "bench_host" not in " ".join(probs):
        probs.append("bench_host is not set")
    if (eff.get("ssh_host_keys") or "").strip().lower() != "strict":
        probs.append("ssh_host_keys is not strict")
    if probs:
        checks.append(_make_check(
            "settings", "Settings", PROBLEM, "; ".join(probs),
            next_step="Run guided setup to complete profile settings.",
            command=f"./cimp --profile {prof_name} setup",
        ))
    else:
        pmode = (eff.get("power") or "wol").strip().lower()
        checks.append(_make_check("settings", "Settings", OK, f"{bhost} (strict SSH, power={pmode})"))

    # Check local controller lock BEFORE any bench/Pico access
    local_lock_busy = False
    try:
        local_lock_busy = bool(cimp_mod.controller_lock_busy(prof_name))
    except Exception:
        local_lock_busy = False

    # 2 & 3. Bench reachable + SSH host key (single time-boxed strict probe; C1 sweep if unreachable)
    probe: dict[str, Any] = {"ok": False, "kind": "not_run", "err": ""}
    bench_ok = False
    downstream_reason = "bench unreachable"
    if not bhost:
        downstream_reason = "fix the step above first"
        checks.append(_make_check(
            "bench_reachable", "Bench reachable", NOT_CHECKED, "bench_host is not configured",
        ))
        checks.append(_make_check("ssh_host_key", "SSH host key", NOT_CHECKED, "bench_host is not configured"))
    else:
        probe = _run_readonly_ssh_probe(cimp_mod, prof_name, eff, timeout=6.0, skip_hw=local_lock_busy)
        if probe.get("ok"):
            bench_ok = True
            checks.append(_make_check("bench_reachable", "Bench reachable", OK, f"{bhost} answered SSH"))
            checks.append(_make_check("ssh_host_key", "SSH host key", OK, "strict host key matched"))
        elif probe.get("kind") == "host_key_mismatch":
            downstream_reason = "fix the step above first"
            checks.append(_make_check("bench_reachable", "Bench reachable", OK, f"{bhost} answered SSH"))
            checks.append(_make_check(
                "ssh_host_key", "SSH host key", PROBLEM,
                f"host key mismatch or unpinned ({probe.get('err')})",
                next_step="Verify the bench SSH host key on its console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and re-run setup.",
                command=f"./cimp --profile {prof_name} setup",
            ))
        elif probe.get("kind") == "auth":
            downstream_reason = "fix the step above first"
            checks.append(_make_check("bench_reachable", "Bench reachable", OK, f"{bhost} answered SSH"))
            checks.append(_make_check(
                "ssh_host_key", "SSH host key", PROBLEM,
                f"SSH login failed ({probe.get('err')})",
                next_step="Check SSH key or stored password with `./cimp setup`.",
                command=f"./cimp --profile {prof_name} setup",
            ))
        else:
            # Unreachable at configured IP -> run bounded C1 MAC sweep (read-only: update_config=False!)
            moved_ip = ""
            moved_mismatch = False
            if (eff.get("bench_mac") or eff.get("wol_mac")) and not eff.get("jump_host"):
                r_fb = cimp_mod.find_bench_by_mac(prof_name, eff, cards, update_config=False)
                if r_fb.get("ok") and r_fb.get("changed") and r_fb.get("ip"):
                    moved_ip = str(r_fb["ip"]).strip()
                elif (not r_fb.get("ok")) and (
                    r_fb.get("failure_kind") == "host_key_mismatch"
                    or cimp_mod._classify_ssh_probe_error(r_fb.get("detail") or "") == "host_key_mismatch"
                ):
                    moved_mismatch = True
            if moved_ip:
                downstream_reason = "fix the step above first"
                checks.append(_make_check(
                    "bench_reachable", "Bench reachable", PROBLEM,
                    f"bench moved via DHCP: {bhost} -> {moved_ip} (MAC + host key verified; not saved)",
                    next_step=f"Update profile to the verified new address {moved_ip} (and add a router DHCP reservation).",
                    command=f"./cimp --profile {prof_name} config --find-bench",
                ))
                checks.append(_make_check("ssh_host_key", "SSH host key", OK, f"pinned host key matched at moved IP {moved_ip}"))
            elif moved_mismatch:
                downstream_reason = "fix the step above first"
                checks.append(_make_check(
                    "bench_reachable", "Bench reachable", PROBLEM,
                    f"{bhost} unreachable; another host with this MAC failed strict host-key verification",
                    next_step="Verify the bench console SSH host key before updating known_hosts.",
                    command=f"./cimp --profile {prof_name} setup",
                ))
                checks.append(_make_check("ssh_host_key", "SSH host key", PROBLEM, "strict host-key check failed on candidate IP"))
            else:
                wsl_nat = False
                wsl_nat_msg = ""
                if hasattr(cimp_mod, "detect_wsl_nat_mode"):
                    try:
                        wsl_nat, wsl_nat_msg = cimp_mod.detect_wsl_nat_mode(bhost)
                    except Exception:
                        wsl_nat, wsl_nat_msg = False, ""
                pmode_u = (eff.get("power") or "wol").strip().lower()
                if wsl_nat and wsl_nat_msg:
                    det_unreach = f"{bhost} unreachable ({probe.get('err') or 'no SSH answer'}); WSL NAT mode cannot see LAN MAC addresses"
                    wake_hint = f"{wsl_nat_msg} Then re-run Doctor."
                    unreach_cmd = ""
                else:
                    det_unreach = f"{bhost} unreachable ({probe.get('err') or 'no SSH answer'})"
                    wake_hint = (
                        "Check bench power LED, Ethernet light, BIOS ErP off / Wake by PCI-E on, or press the power button."
                        if pmode_u == "wol" else
                        "Check bench power LED, Ethernet light, and network/VPN route, or power on the bench."
                    )
                    unreach_cmd = f"./cimp --profile {prof_name} config --find-bench" if (eff.get("bench_mac") or eff.get("wol_mac")) else ""
                checks.append(_make_check(
                    "bench_reachable", "Bench reachable", PROBLEM,
                    det_unreach,
                    next_step=wake_hint,
                    command=unreach_cmd,
                ))
                checks.append(_make_check("ssh_host_key", "SSH host key", NOT_CHECKED, "bench unreachable"))

    # 4. Power method
    pmode = (eff.get("power") or "wol").strip().lower()
    if pmode == "manual":
        checks.append(_make_check("power", "Power control", OK, "manual power button mode"))
    elif pmode == "ipmi":
        pst, pdet, pnext, pcmd = _check_bmc_readonly(eff, prof_name)
        checks.append(_make_check("power", "Power control", pst, pdet, next_step=pnext, command=pcmd))
    elif pmode == "wol":
        saved_bcasts = [t for t in re.split(r"[\s,]+", (eff.get("wol_broadcast") or "").strip()) if t]
        local_bcasts: list[str] = []
        if hasattr(cimp_mod, "local_private_ipv4_broadcasts"):
            try:
                local_bcasts = list(cimp_mod.local_private_ipv4_broadcasts())
            except Exception:
                local_bcasts = []
        has_255_or_local = (
            ("255.255.255.255" in saved_bcasts)
            or any(b in local_bcasts for b in saved_bcasts)
        )
        stale_only = bool(saved_bcasts and local_bcasts and not has_255_or_local)
        stale_note = "; saved broadcast is for another network; CiMP also sends to this one" if stale_only else ""
        if not bench_ok:
            if downstream_reason == "fix the step above first":
                checks.append(_make_check("power", "Power control", NOT_CHECKED, downstream_reason))
            else:
                checks.append(_make_check("power", "Power control", NOT_CHECKED, f"{downstream_reason} (cannot check NIC Wake-on-g){stale_note}"))
        else:
            want_mac = cimp_mod.normalize_mac(eff.get("wol_mac") or eff.get("bench_mac") or "")
            nics = probe.get("nics") or []
            matched_nic = next((n for n in nics if want_mac and n.get("mac") == want_mac), None)
            if not want_mac:
                checks.append(_make_check(
                    "power", "Power control", PROBLEM, "wol_mac / bench_mac not set",
                    next_step="Set bench_mac / wol_mac via `./cimp setup`.",
                    command=f"./cimp --profile {prof_name} setup",
                ))
            elif matched_nic is None:
                checks.append(_make_check(
                    "power", "Power control", PROBLEM,
                    f"configured WoL MAC {want_mac} not found on live bench NICs",
                    next_step="Re-run setup to pin the bench's permanent NIC MAC.",
                    command=f"./cimp --profile {prof_name} setup",
                ))
            else:
                wol_flags = (matched_nic.get("wol") or "").strip()
                dev_name = matched_nic.get("dev") or "nic"
                if not wol_flags:
                    checks.append(_make_check(
                        "power", "Power control", NOT_CHECKED,
                        f"MAC matched {dev_name}, but ethtool Wake-on status unavailable{stale_note}",
                    ))
                elif "g" in wol_flags:
                    checks.append(_make_check(
                        "power", "Power control", OK,
                        f"WoL MAC on {dev_name}, Wake-on: {wol_flags}{stale_note}",
                    ))
                else:
                    checks.append(_make_check(
                        "power", "Power control", PROBLEM,
                        f"NIC {dev_name} has Wake-on: {wol_flags} (missing 'g')",
                        next_step=f"Enable Wake-on-LAN in BIOS (ErP off, PCI-E PME on) and run `ethtool -s {dev_name} wol g` on the bench.",
                    ))
    else:
        checks.append(_make_check("power", "Power control", PROBLEM, f"unknown power mode {pmode!r}"))

    # 5, 6, 7, 8: Card, Driver, Pico, Temperature (lock-safe!)
    remote_busy = bool(probe.get("busy")) if bench_ok else False
    busy = local_lock_busy or remote_busy
    card_family = ""

    if busy:
        busy_why = "bench busy (active hunt or burn holds lock; card/Pico untouched)"
        checks.append(_make_check("card", "Card & family", NOT_CHECKED, busy_why,
                                  next_step="Wait for the active hunt or burn to finish; do not interrupt or cold-cycle."))
        checks.append(_make_check("driver", "Driver state", NOT_CHECKED, busy_why))
        checks.append(_make_check("pico", "Pico glitcher", NOT_CHECKED, busy_why))
        checks.append(_make_check("temperature", "Temperature", NOT_CHECKED, busy_why))
    elif not bench_ok:
        checks.append(_make_check("card", "Card & family", NOT_CHECKED, downstream_reason))
        checks.append(_make_check("driver", "Driver state", NOT_CHECKED, downstream_reason))
        checks.append(_make_check("pico", "Pico glitcher", NOT_CHECKED, downstream_reason))
        checks.append(_make_check("temperature", "Temperature", NOT_CHECKED, downstream_reason))
    else:
        gpus = probe.get("gpus") or []
        card_family, card_summary = _classify_cards(gpus)
        if not card_family:
            checks.append(_make_check(
                "card", "Card & family", PROBLEM, card_summary,
                next_step="Check GPU riser power/seating and cold-boot the bench.",
            ))
        else:
            checks.append(_make_check("card", "Card & family", OK, card_summary))

        # 6. Driver state against active stage
        nv_loaded = probe.get("nv_loaded")
        gpu_drivers = sorted({g.get("driver") for g in gpus if g.get("driver")})
        needs_driverless = (int(stage) < 6) if card_family == "10g" else (int(stage) < 7)
        if nv_loaded is None:
            checks.append(_make_check("driver", "Driver state", NOT_CHECKED, "could not read /proc/modules"))
        elif needs_driverless and (nv_loaded or "nvidia" in gpu_drivers):
            checks.append(_make_check(
                "driver", "Driver state", PROBLEM,
                "nvidia driver is loaded during glitch/fuse stage",
                next_step="Reboot the bench into the driverless glitch boot entry (nvidia must be unloaded/blacklisted).",
            ))
        else:
            drv_txt = ", ".join(gpu_drivers) if gpu_drivers else ("nvidia loaded" if nv_loaded else "unbound / driverless")
            checks.append(_make_check("driver", "Driver state", OK, drv_txt))

        # 7. Pico (8 GB only; "not needed" for 10 GB)
        if card_family == "10g":
            checks.append(_make_check("pico", "Pico glitcher", OK, "not needed for 10 GB"))
        elif not card_family:
            checks.append(_make_check("pico", "Pico glitcher", NOT_CHECKED, "card family unknown"))
        else:
            pico_st = probe.get("pico") or ""
            if pico_st in ("present", "detected", "ttyacm"):
                checks.append(_make_check("pico", "Pico glitcher", OK, f"Pico serial device {pico_st}"))
            else:
                checks.append(_make_check(
                    "pico", "Pico glitcher", PROBLEM,
                    "Pico serial device not found on bench (required for 8 GB)",
                    next_step="Plug in the Pico USB cable on the bench and verify its path.",
                    command=f"./cimp --profile {prof_name} pico status",
                ))

        # 8. Temperature (read-only: nvidia-smi when loaded or latest local log; never takes Pico lock!)
        temp_c = probe.get("nv_temp_c")
        temp_src = "from nvidia-smi" if temp_c is not None else ""
        if temp_c is None:
            temp_c, temp_src = _read_local_log_temperature(cimp_mod, eff)
        if temp_c is None:
            checks.append(_make_check("temperature", "Temperature", NOT_CHECKED, "no read-only temp reading yet"))
        elif temp_c >= 75.0:
            checks.append(_make_check(
                "temperature", "Temperature", PROBLEM,
                f"{temp_c:.1f} C ({temp_src}; too hot)",
                next_step="Check bench fan/cooling and let the card cool down before hunting or burning.",
            ))
        else:
            checks.append(_make_check("temperature", "Temperature", OK, f"{temp_c:.1f} C ({temp_src})"))

    # 9. Burnstate (local read-only; always runs even when bench is off!)
    checks.append(_check_burnstate_readonly(cimp_mod, cp_mod, prof_name, eff))

    # Sanitize every check detail and pick exactly ONE next step for the first blocking PROBLEM (or busy)
    for chk in checks:
        chk["detail"] = sanitize_doctor_text(chk["detail"], secrets=secrets_to_scrub)
        chk["next_step"] = sanitize_doctor_text(chk["next_step"], secrets=secrets_to_scrub)
        chk["command"] = sanitize_doctor_text(chk["command"], secrets=secrets_to_scrub)

    first_prob = next((c for c in checks if c["status"] == PROBLEM), None)
    if first_prob is not None:
        next_step = first_prob["next_step"] or f"Resolve {first_prob['label']}: {first_prob['detail']}"
        next_cmd = first_prob["command"]
        exit_code = 1
    elif busy:
        next_step = "Bench is busy with an active hunt or burn; wait for it to finish before taking action."
        next_cmd = ""
        exit_code = 0
    else:
        next_step = "No blocking problems found; ready to proceed."
        next_cmd = ""
        exit_code = 0

    return {
        "profile": prof_name,
        "stage": int(stage),
        "exit_code": exit_code,
        "checks": checks,
        "next_step": next_step,
        "next_command": next_cmd,
        "busy": busy,
        "elapsed_s": round(time.monotonic() - t0, 2),
    }


def _wrap_prefixed(text: str, width: int, *, first_prefix: str = "", cont_prefix: str = "",
                   break_long_words: bool = False) -> list[str]:
    """Wrap text cleanly with prefix on line 1 and continuation indent on subsequent lines; never truncates."""
    raw = str(text or "").strip() or ""
    avail = max(16, int(width) - len(first_prefix))
    cont_avail = max(16, int(width) - len(cont_prefix))
    eff_w = min(avail, cont_avail)
    wrapped = textwrap.wrap(
        raw,
        width=eff_w,
        break_long_words=break_long_words,
        break_on_hyphens=False,
    ) if raw else [""]
    out: list[str] = []
    for idx, seg in enumerate(wrapped):
        out.append((first_prefix if idx == 0 else cont_prefix) + seg)
    return out


def format_doctor_lines(res: dict[str, Any], *, width: int = 78) -> list[str]:
    """Format read-only doctor CLI output. Wraps problem details and NEXT STEP; never truncates NEXT STEP or RUN."""
    w = max(40, int(width))
    lines: list[str] = [
        f"CiMP Doctor (profile={res['profile']}, stage={res['stage']}, {res['elapsed_s']:.1f}s)",
        "-" * min(w, 76),
    ]
    for chk in res.get("checks") or ():
        tag = f"[{chk['status']:<11}]"
        lbl = f"{chk['label']:<15}"
        pfx = f"{tag} {lbl} "
        det = str(chk.get("detail") or "")
        rem = max(16, w - len(pfx))
        if chk.get("status") == PROBLEM or len(det) > rem:
            lines.extend(_wrap_prefixed(det, w, first_prefix=pfx, cont_prefix=" " * len(pfx), break_long_words=False))
        else:
            lines.append(pfx + det)
    lines.append("-" * min(w, 76))
    lines.extend(_wrap_prefixed(
        str(res.get("next_step") or "None"),
        w,
        first_prefix="NEXT STEP: ",
        cont_prefix="           ",
        break_long_words=False,
    ))
    if res.get("next_command"):
        lines.append("RUN:       " + str(res["next_command"]))
    return lines


def build_doctor_tui_rows(res: dict[str, Any], height: int, width: int) -> dict[str, Any]:
    """Build wrapped TUI rows for Doctor overlay so PROBLEM details, NEXT STEP, and RUN are never truncated.

    Returns dict with keys:
      check_rows: list of (status, badge, label, detail_line, is_cont)
      next_lines: list[str] (wrapped to fit width, as many lines as fit in height)
      run_lines:  list[str] (unbroken if <= inner_w, else wrapped with break_long_words=True so no chars are lost)
    """
    h = max(8, int(height))
    w = max(30, int(width))
    inner_w = max(16, w - 4)

    next_lines = _wrap_prefixed(
        str(res.get("next_step") or "None"),
        inner_w,
        first_prefix="NEXT STEP: ",
        cont_prefix="           ",
        break_long_words=False,
    )
    run_cmd = str(res.get("next_command") or "").strip()
    if not run_cmd:
        run_lines: list[str] = []
    elif len("RUN: " + run_cmd) <= inner_w:
        run_lines = ["RUN: " + run_cmd]
    else:
        run_lines = _wrap_prefixed(
            run_cmd,
            inner_w,
            first_prefix="RUN: ",
            cont_prefix="     ",
            break_long_words=True,
        )

    # Reserve rows: row 0 header, row 1 sub-header, divider (1), footer bar (1), plus next_lines + run_lines
    footer_need = 1 + len(next_lines) + len(run_lines)
    avail_for_checks = max(1, (h - 3) - footer_need)

    check_rows: list[tuple[str, str, str, str, bool]] = []
    for chk in (res.get("checks") or ()):
        st_tag = str(chk.get("status") or NOT_CHECKED)
        badge = f"[{st_tag:<11}]"
        lbl = f"{str(chk.get('label') or '')[:15]:<15}"
        det_w = max(10, inner_w - len(badge) - 1 - len(lbl) - 1)
        det = str(chk.get("detail") or "")
        if st_tag == PROBLEM:
            segs = textwrap.wrap(det, width=det_w, break_long_words=False, break_on_hyphens=False) or [""]
        else:
            segs = [det[:det_w]] if len(det) > det_w else [det]
        for idx, seg in enumerate(segs):
            check_rows.append((st_tag, badge, lbl, seg, idx > 0))

    if len(check_rows) > avail_for_checks:
        kept: list[tuple[str, str, str, str, bool]] = []
        prob_rows = [r for r in check_rows if r[0] == PROBLEM]
        if len(prob_rows) <= avail_for_checks:
            rem_non_prob = avail_for_checks - len(prob_rows)
            for r in check_rows:
                if r[0] == PROBLEM:
                    kept.append(r)
                elif rem_non_prob > 0:
                    kept.append(r)
                    rem_non_prob -= 1
            check_rows = kept
        else:
            check_rows = prob_rows[:avail_for_checks]

    return {
        "check_rows": check_rows,
        "next_lines": next_lines,
        "run_lines": run_lines,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cimp doctor",
        description="Read-only 'What\\'s wrong?' bench diagnostic with one clear next step.",
    )
    p.add_argument("--stage", type=int, default=1, choices=range(1, 8), help="Current workflow stage (1..7, default 1).")
    p.add_argument("--json", action="store_true", help="Print structured JSON output.")
    return p


def main(cimp_mod, default_profile: str | None, argv: list[str] | None = None) -> int:
    try:
        a = build_parser().parse_args(argv)
        prof = default_profile or cimp_mod.pick_profile(None) or "default"
        res = run_doctor(cimp_mod, prof, stage=a.stage)
    except KeyboardInterrupt:
        print("cimp doctor interrupted.", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"cimp doctor could not finish: {exc}", file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        for ln in format_doctor_lines(res, width=78):
            print(ln)
    return int(res.get("exit_code", 2))


if __name__ == "__main__":
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import cimp as _cimp  # noqa: E402
    raise SystemExit(main(_cimp, None, sys.argv[1:]))
