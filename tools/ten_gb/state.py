"""ECID-keyed fleet workspace, atomic 0600 JSON/JSONL persistence, and cold-boot gates.

Every card in an 8-16 GPU server is tracked by its immutable ECID (never by
PCI slot BDF alone, which can shift if cards are moved or risers change).
Every destructive or armed action records an fsynced 0600 journal entry and
sets a pending cold-boot verification gate that clears only after a new host
boot_id (or explicit operator override) passes cold verification.
"""
from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any
import re
import secrets
import stat
import tempfile

DEFAULT_WORKSPACE = Path(os.environ.get("CIMP_10G_WORKSPACE") or (Path.home() / ".config" / "cimp" / "ten-gb"))


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def host_binding() -> dict[str, str]:
    from .sim import active_sim

    sim = active_sim()
    if sim is not None:
        return sim.host_binding()
    boot_id = "unknown"
    p_boot = Path("/proc/sys/kernel/random/boot_id")
    if p_boot.exists():
        boot_id = p_boot.read_text().strip()
    machine_id = "unknown"
    p_mach = Path("/etc/machine-id")
    if p_mach.exists():
        machine_id = p_mach.read_text().strip()
    u = os.uname()
    return {
        "host": u.nodename,
        "kernel": u.release,
        "boot_id": boot_id,
        "machine_id": machine_id,
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def safe_ecid_slug(ecid_human: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", ecid_human.strip())


def _atomic_write_bytes(path: Path, raw: bytes, *, mode: int = 0o600) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    try:
        try:
            os.fchmod(fd, mode)
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    _fsync_dir(path.parent)
    return sha256_bytes(raw)


def atomic_write_json(path: Path, data: object, *, mode: int = 0o600) -> str:
    raw = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _atomic_write_bytes(path, raw, mode=mode)


def atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> str:
    return _atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def _fsync_dir(path: Path) -> None:
    try:
        dfd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


class ActionJournal:
    """Append-only, mode-0600, fsynced-per-line JSONL hardware action journal."""

    def __init__(self, path: Path, *, mirror_path: Path | None = None):
        self.path = path
        self.mirror_path = mirror_path
        path.parent.mkdir(parents=True, exist_ok=True)
        oflags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
        self._fd = os.open(str(path), oflags, 0o600)
        _fsync_dir(path.parent)
        self._mirror_fd: int | None = None
        if mirror_path is not None:
            _ensure_secure_dir(mirror_path.parent)
            self._mirror_fd = os.open(str(mirror_path), oflags, 0o600)
            st = os.fstat(self._mirror_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                os.close(self._mirror_fd)
                self._mirror_fd = None
                raise PermissionError(f"Refusing non-regular or foreign-owned journal {mirror_path}")
            os.fchmod(self._mirror_fd, 0o600)
            _fsync_dir(mirror_path.parent)

    def log(self, event: str, **fields) -> None:
        rec = {"utc": utc_now(), "event": event, **fields}
        line = (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8")
        # Write host-global mirror FIRST so crash/SIGKILL leaves an authoritative record
        if self._mirror_fd is not None:
            os.write(self._mirror_fd, line)
            os.fsync(self._mirror_fd)
        os.write(self._fd, line)
        os.fsync(self._fd)

    def close(self) -> None:
        try:
            if self._mirror_fd is not None:
                os.close(self._mirror_fd)
                self._mirror_fd = None
        finally:
            os.close(self._fd)

    def __enter__(self) -> "ActionJournal":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


@dataclass
class FleetWorkspace:
    """Directory structure and card-state ledger for one server."""

    root: Path

    @classmethod
    def open(cls, root: Path | str | None = None, *, read_only: bool = False) -> "FleetWorkspace":
        if root is not None:
            p = Path(root)
        elif "CIMP_10G_WORKSPACE" in os.environ:
            p = Path(os.environ["CIMP_10G_WORKSPACE"])
        elif "CMPCTL_WORKSPACE" in os.environ:
            p = Path(os.environ["CMPCTL_WORKSPACE"])
        else:
            if os.environ.get("CIMP_CONFIG_DIR"):
                base_cfg = Path(os.environ["CIMP_CONFIG_DIR"])
            elif os.environ.get("XDG_CONFIG_HOME", "").strip():
                base_cfg = Path(os.environ["XDG_CONFIG_HOME"].strip()) / "cimp"
            else:
                base_cfg = Path.home() / ".config" / "cimp"
            p = base_cfg / "ten-gb"
        ws = cls(p.resolve())
        if not read_only:
            for sub in ("cards", "plans", "journals", "backups", "qualify", "exports"):
                (ws.root / sub).mkdir(parents=True, exist_ok=True)
        return ws

    def card_dir(self, ecid_human: str) -> Path:
        d = self.root / "cards" / safe_ecid_slug(ecid_human)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def card_record_path(self, ecid_human: str) -> Path:
        return self.card_dir(ecid_human) / "card.json"

    def load_card(self, ecid_human: str) -> dict:
        p = self.root / "cards" / safe_ecid_slug(ecid_human) / "card.json"
        if not p.exists():
            return {
                "ecid": ecid_human,
                "ecid_hex24": "",
                "last_bdf": "",
                "sku_id": 0,
                "manual_exclude_gpcs": [],
                "manual_exclude_tpcs": [],
                "stage": "new",
                "pending_cold_verify": None,
                "partial_burn_hold": None,
                "history": [],
            }
        return json.loads(p.read_text(encoding="utf-8"))

    def save_card(self, ecid_human: str, rec: dict) -> Path:
        rec["updated_utc"] = utc_now()
        p = self.card_record_path(ecid_human)
        atomic_write_json(p, rec)
        return p

    def list_cards_with_errors(self) -> tuple[list[tuple[str, dict]], list[dict]]:
        """List (dir_name, record) pairs plus any corrupt/unreadable/non-dict card.json entries."""
        valid: list[tuple[str, dict]] = []
        corrupt: list[dict] = []
        cards_root = self.root / "cards"
        if cards_root.is_symlink():
            return [], [{"dir": "cards", "path": str(cards_root), "error": "symlinked cards directory"}]
        if not cards_root.exists():
            return valid, corrupt
        if not cards_root.is_dir():
            return [], [{"dir": "cards", "path": str(cards_root), "error": "cards path is not a directory"}]
        for d in sorted(cards_root.iterdir()):
            if d.is_symlink():
                corrupt.append({"dir": d.name, "path": str(d), "error": "symlinked card directory"})
                continue
            if not d.is_dir():
                continue
            p = d / "card.json"
            if p.is_symlink():
                corrupt.append({"dir": d.name, "path": str(p), "error": "symlinked card.json"})
                continue
            if not p.exists():
                continue
            if not p.is_file():
                corrupt.append({"dir": d.name, "path": str(p), "error": "card.json is not a regular file"})
                continue
            try:
                obj = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError) as exc:
                corrupt.append({"dir": d.name, "path": str(p), "error": f"unreadable or corrupt card.json: {exc}"})
                continue
            if not isinstance(obj, dict):
                corrupt.append({
                    "dir": d.name,
                    "path": str(p),
                    "error": f"corrupt card.json: expected JSON object, got {type(obj).__name__}",
                })
                continue
            valid.append((d.name, obj))
        return valid, corrupt

    def list_cards(self) -> list[dict]:
        valid, _corrupt = self.list_cards_with_errors()
        return [rec for _, rec in valid]

    def claim_bdf(self, ecid_human: str, bdf: str) -> list[str]:
        """Clear `last_bdf` on any other archived card record that previously occupied `bdf`.

        Preserves all historical receipts/dumps in the moved-out card's ECID directory
        while preventing duplicate-BDF ghost rows when cards are swapped between servers.
        """
        target = bdf.strip().lower()
        if not target:
            return []
        cleared: list[str] = []
        for rec in self.list_cards():
            other_ecid = str(rec.get("ecid") or "")
            if not other_ecid or other_ecid == ecid_human:
                continue
            if (rec.get("last_bdf") or "").strip().lower() == target:
                rec["previous_bdf"] = rec.get("last_bdf", "")
                rec["last_bdf"] = ""
                self.save_card(other_ecid, rec)
                cleared.append(other_ecid)
        return cleared

    def find_card_by_bdf(self, bdf: str) -> dict | None:
        target = bdf.strip().lower()
        matches = [
            rec for rec in self.list_cards()
            if (rec.get("last_bdf") or "").strip().lower() == target
        ]
        if not matches:
            return None
        if len(matches) == 1:
            return matches[0]
        # Prefer the most recently updated record if a legacy workspace has duplicate last_bdf
        matches.sort(key=lambda r: str(r.get("updated_utc") or ""), reverse=True)
        return matches[0]

    def record_burn_gate(self, ecid_human: str, kind: str, *, details: dict) -> None:
        hb = host_binding()
        det_copy = dict(details) if isinstance(details, dict) else {}
        det_copy.setdefault("state_dir", str(self.root.resolve()))
        gate_obj = {
            "kind": kind,
            "utc": utc_now(),
            "boot_id": hb["boot_id"],
            "machine_id": hb["machine_id"],
            "details": det_copy,
        }
        # Persist host-global pending cold-verify gate FIRST so another workspace cannot bypass it!
        set_pending_cold_verify(ecid_human, gate_obj)
        rec = self.load_card(ecid_human)
        rec["pending_cold_verify"] = gate_obj
        rec["stage"] = "PENDING_COLD_VERIFY"
        rec.setdefault("history", []).append({
            "utc": utc_now(),
            "action": f"burn_{kind}",
            "boot_id": hb["boot_id"],
            "details": det_copy,
        })
        self.save_card(ecid_human, rec)

    def clear_cold_verify(
        self,
        ecid_human: str,
        *,
        summary: dict,
        expected_gate: dict | None = None,
        expect_no_gate: bool = False,
    ) -> bool:
        g_gate = get_pending_cold_verify(ecid_human)
        rec = self.load_card(ecid_human)
        ws_gate, ws_corrupt = extract_workspace_pending_gate(rec)
        if expect_no_gate:
            if g_gate is not None or ws_gate is not None or ws_corrupt:
                return False
        elif expected_gate is not None:
            exp_key = _gate_identity_key(expected_gate)
            if isinstance(g_gate, dict) and "corrupt_state_file" in g_gate:
                return False
            if ws_corrupt:
                return False
            if g_gate is not None and _gate_identity_key(g_gate) != exp_key:
                return False
            if ws_gate is not None and _gate_identity_key(ws_gate) != exp_key:
                if not is_gate_in_cleared_ledger(ecid_human, ws_gate):
                    return False
        if not clear_pending_cold_verify(
            ecid_human,
            expected_gate=expected_gate,
            expect_no_gate=expect_no_gate,
        ):
            return False
        if isinstance(g_gate, dict) and "corrupt_state_file" not in g_gate:
            record_cleared_cold_verify(ecid_human, g_gate)
        if ws_gate is not None and not ws_corrupt:
            record_cleared_cold_verify(ecid_human, ws_gate)
        prev_gate = ws_gate or g_gate or {}
        prev_kind = prev_gate.get("kind")
        prev_det = prev_gate.get("details") if isinstance(prev_gate.get("details"), dict) else {}
        prev_pass_kind = str(prev_det.get("pass_kind") or "")
        prev_dis_only = bool(prev_det.get("disable_only")) or prev_pass_kind == "disable_only"
        prev_skip_col = bool(prev_det.get("skip_column")) or bool((summary or {}).get("column_skipped_by_burn_gate"))
        rec["pending_cold_verify"] = None
        if prev_kind == "ff_and_column":
            if prev_pass_kind == "pass1_a100_40g_ff":
                rec["stage"] = "PASS1_VERIFIED_NEEDS_FLASH"
            elif prev_dis_only or prev_skip_col:
                rec["stage"] = "GATE_OPEN_READY_TO_PLAN"
            else:
                rec["stage"] = "BURNED_NEEDS_QUALIFY"
            rec["needs_remediation_burn"] = False
            rec["qualified_pass"] = None
        elif prev_kind == "rir":
            rec["stage"] = "GATE_OPEN_READY_TO_PLAN"
        rec.setdefault("history", []).append({
            "utc": utc_now(),
            "action": "cold_verify_pass",
            "boot_id": host_binding()["boot_id"],
            "summary": summary,
        })
        self.save_card(ecid_human, rec)
        return True

    def set_partial_hold(self, ecid_human: str, info: dict) -> None:
        # Always persist the host-global ECID hold FIRST so a full/unwritable workspace
        # cannot prevent the host-global hold from taking effect.
        set_global_partial_hold(ecid_human, info)
        rec = self.load_card(ecid_human)
        rec["partial_burn_hold"] = {"utc": utc_now(), **info}
        rec["stage"] = "HOLD_PARTIAL_BURN"
        self.save_card(ecid_human, rec)

    def get_partial_hold(self, ecid_human: str) -> dict | None:
        g_hold = get_global_partial_hold(ecid_human)
        if g_hold:
            return g_hold
        j_hold = find_unmatched_journal_begin(ecid_human, ws=self)
        if j_hold:
            return j_hold
        try:
            rec = self.load_card(ecid_human)
        except (OSError, json.JSONDecodeError) as exc:
            return {"corrupt_card_record": str(self.card_record_path(ecid_human)), "error": str(exc)}
        if "partial_burn_hold" in rec and rec["partial_burn_hold"] is not None:
            local_h = rec["partial_burn_hold"]
            if isinstance(local_h, dict) and len(local_h) == 0:
                return {"corrupt_hold_file": str(self.card_record_path(ecid_human)), "error": "empty partial_burn_hold dict"}
            if local_h:
                return local_h
        return None

    def clear_partial_hold(self, ecid_human: str, *, reason: str = "owner_verified") -> dict:
        """Explicitly clear a partial-burn hold after owner inspection and log the clearance."""
        bip = get_burn_in_progress(ecid_human)
        if isinstance(bip, dict) and bip.get("pre_burn_rows_512"):
            # Preserve host-global pre-burn recovery snapshot across workspaces (covers BOTH FF & column rows).
            set_global_pre_burn_recovery(
                ecid_human,
                pre_burn_rows_512=bip["pre_burn_rows_512"],
                planned_ff_records=bip.get("planned_ff_records") or [],
                planned_col_ops=bip.get("planned_col_ops") or [],
                plan_path=str(bip.get("plan_path") or ""),
                plan_sha256=str(bip.get("plan_sha256") or ""),
                reason=reason,
            )
            try:
                rec_pre = self.load_card(ecid_human)
                attempt_entry = {
                    "utc": utc_now(),
                    "plan_path": str(bip.get("plan_path") or ""),
                    "plan_sha256": str(bip.get("plan_sha256") or ""),
                    "pre_burn_rows_512": list(bip["pre_burn_rows_512"]),
                    "planned_ff_records": list(bip.get("planned_ff_records") or []),
                    "planned_col_ops": list(bip.get("planned_col_ops") or []),
                }
                if not rec_pre.get("pre_burn_clean_rows_512"):
                    rec_pre["pre_burn_clean_rows_512"] = list(bip["pre_burn_rows_512"])
                    rec_pre["interrupted_burn_plan_records"] = list(bip.get("planned_ff_records") or [])
                    rec_pre["interrupted_burn_col_ops"] = list(bip.get("planned_col_ops") or [])
                    rec_pre["interrupted_burn_plan_sha256"] = str(bip.get("plan_sha256") or "")
                attempts = list(rec_pre.get("interrupted_burn_attempts") or [])
                if not attempts or (
                    attempts[-1].get("pre_burn_rows_512") != attempt_entry["pre_burn_rows_512"]
                    or str(attempts[-1].get("plan_sha256") or "") != attempt_entry["plan_sha256"]
                ):
                    attempts.append(attempt_entry)
                rec_pre["interrupted_burn_attempts"] = attempts
                self.save_card(ecid_human, rec_pre)
            except OSError:
                pass
        clear_global_partial_hold(ecid_human, reason=reason)
        slug = safe_ecid_slug(ecid_human)
        jdir = self.root / "journals"
        if jdir.is_dir():
            for jp in sorted(jdir.glob(f"*{slug}*.jsonl")):
                if _scan_journal_file_unmatched(jp):
                    oflags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
                    fd = os.open(str(jp), oflags)
                    try:
                        c_rec = {"utc": utc_now(), "event": "hold_cleared", "ecid": ecid_human, "reason": reason}
                        os.write(fd, ("\n" + json.dumps(c_rec, sort_keys=True) + "\n").encode("utf-8"))
                        os.fsync(fd)
                    finally:
                        os.close(fd)
        rec = self.load_card(ecid_human)
        prev = rec.get("partial_burn_hold")
        rec["partial_burn_hold"] = None
        if rec.get("stage") == "HOLD_PARTIAL_BURN":
            rec["stage"] = "HOLD_CLEARED_NEEDS_INTAKE"
        rec.setdefault("history", []).append({
            "utc": utc_now(),
            "action": "clear_partial_hold",
            "reason": reason,
            "boot_id": host_binding().get("boot_id", "unknown"),
            "previous_hold": prev,
        })
        self.save_card(ecid_human, rec)
        return {"ecid": ecid_human, "cleared": True, "reason": reason, "previous_hold": prev}

    def set_manual_exclusions(
        self,
        ecid_human: str,
        *,
        exclude_gpcs: list[int] | None = None,
        exclude_tpcs: list[list[int]] | None = None,
        replace_global: bool = True,
    ) -> dict:
        g_norm: list[int] | None = None
        t_norm: list[list[int]] | None = None
        if exclude_gpcs is not None:
            g_set, _, bad_g, _ = parse_strict_manual_exclusions(exclude_gpcs, None)
            if bad_g:
                raise ValueError(f"Malformed manual_exclude_gpcs: {bad_g!r}")
            g_norm = sorted(g_set)
        if exclude_tpcs is not None:
            _, t_set, _, bad_t = parse_strict_manual_exclusions(None, exclude_tpcs)
            if bad_t:
                raise ValueError(f"Malformed manual_exclude_tpcs: {bad_t!r}")
            t_norm = [[g, t] for g, t in sorted(t_set)]
        # Write host-global FIRST so an insecure/corrupt/unwritable global store fails closed before card.json changes.
        if g_norm is not None or t_norm is not None:
            save_global_manual_exclusions(
                ecid_human,
                g_norm,
                t_norm,
                state_dir=str(self.root.resolve()),
                replace_gpcs=(replace_global and g_norm is not None),
                replace_tpcs=(replace_global and t_norm is not None),
            )
        rec = self.load_card(ecid_human)
        if g_norm is not None:
            rec["manual_exclude_gpcs"] = g_norm
        if t_norm is not None:
            rec["manual_exclude_tpcs"] = t_norm
        self.save_card(ecid_human, rec)
        return rec

    def new_journal(self, prefix: str, tag: str, *, ecid: str | None = None) -> ActionJournal:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        nonce = secrets.token_hex(3)
        safe_tag = re.sub(r"[^A-Za-z0-9._-]+", "_", tag)
        path = self.root / "journals" / f"{stamp}_{nonce}_{prefix}_{safe_tag}.jsonl"
        mirror = global_journal_path(ecid) if ecid else None
        return ActionJournal(path, mirror_path=mirror)


TOOL_ALIASES: dict[str, tuple[str, ...]] = {
    "nvflash": ("nvflash", "nvflash_linux"),
    "nvflashk": ("nvflashk-k4", "nvflashk", "nvflashk_linux"),
}


def _cimp_config_dir() -> Path:
    env_cfg = os.environ.get("CIMP_CONFIG_DIR")
    if env_cfg:
        return Path(env_cfg)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "cimp"
    return Path.home() / ".config" / "cimp"


def _dedup_paths(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for p in paths:
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def find_tool_binary(name_or_path: str, ws: FleetWorkspace | None = None) -> str | None:
    """Locate an external flasher binary (nvflash, nvflashk-k4, etc.) across CiMP kit, ten-gb, and standard paths."""
    import shutil as _shutil

    if "/" in name_or_path:
        p = Path(name_or_path)
        return str(p.resolve()) if p.is_file() and os.access(p, os.X_OK) else None

    names = TOOL_ALIASES.get(name_or_path, (name_or_path,))
    cimp_cfg = _cimp_config_dir()
    search_dirs: list[Path] = [cimp_cfg / "a100-kit"]
    if ws is not None:
        search_dirs.extend([ws.root / "bin", ws.root])
    env_ws = os.environ.get("CIMP_10G_WORKSPACE")
    if env_ws:
        ew = Path(env_ws)
        search_dirs.extend([ew / "bin", ew])
    search_dirs.extend([
        cimp_cfg / "ten-gb" / "bin",
        cimp_cfg / "ten-gb",
        Path("/usr/local/bin"),
        Path("/opt/cmpctl/bin"),
        Path("/var/lib/cmpctl/bin"),
    ])
    for d in _dedup_paths(search_dirs):
        if not d.is_dir():
            continue
        for n in names:
            cand = d / n
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand.resolve())
    for n in names:
        hit = _shutil.which(n)
        if hit:
            return hit
    return None


def find_a100_40g_rom(ws: FleetWorkspace | None = None) -> str:
    """Auto-discover a validated A100-PCIE-40GB (0x20F1) VBIOS ROM from standard CiMP directories."""
    from .a100_vbios import inspect_vbios_rom

    cimp_cfg = _cimp_config_dir()
    search_dirs: list[Path] = [cimp_cfg / "a100-kit"]
    if ws is not None:
        search_dirs.extend([ws.root / "roms", ws.root / "bin", ws.root])
    env_ws = os.environ.get("CIMP_10G_WORKSPACE")
    if env_ws:
        ew = Path(env_ws)
        search_dirs.extend([ew / "roms", ew / "bin", ew])
    search_dirs.extend([
        cimp_cfg / "ten-gb" / "roms",
        cimp_cfg / "ten-gb" / "bin",
        cimp_cfg / "ten-gb",
    ])

    def _rom_sort_key(p: Path) -> tuple[int, str]:
        nl = p.name.lower()
        if "92.00.90.00.08" in nl or "9200900008" in nl:
            return (0, nl)
        if "20f1" in nl or "a100" in nl:
            return (1, nl)
        return (2, nl)

    for d in _dedup_paths(search_dirs):
        if not d.is_dir():
            continue
        try:
            entries = sorted(
                (p for p in d.iterdir() if p.name.lower().endswith(".rom") and not p.is_symlink() and p.is_file()),
                key=_rom_sort_key,
            )
        except OSError:
            continue
        for cand in entries:
            try:
                st = cand.stat()
                if st.st_size < 0x10000 or st.st_size > 4 * 1024 * 1024:
                    continue
                info = inspect_vbios_rom(cand)
            except Exception:
                continue
            if info.get("primary_device_id") == 0x20F1 and not info.get("forbidden"):
                return str(cand.resolve())
    return ""


HOST_GLOBAL_STATE_DIR = Path("/var/lib/cimp")

_JOURNAL_BEGIN_EVENTS = frozenset(("ff_program_begin", "column_program_begin", "rir_program_begin"))
_JOURNAL_DONE_EVENTS = frozenset((
    "ff_program_done",
    "column_program_done",
    "rir_program_done",
    "hold_cleared",
))


# In-process test-only hook (never read from production environment variables).
_TEST_GLOBAL_STATE_OVERRIDE: Path | None = None


def _global_state_root() -> Path:
    """Host-global, root-owned state root (independent of HOME, CIMP_CONFIG_DIR, and env vars).

    Only active simulator sessions or explicit in-process unit test hooks may redirect
    away from /var/lib/cimp.
    """
    from .sim import active_sim

    sim = active_sim()
    if sim is not None:
        return (sim.root / "_global_state").resolve()
    if _TEST_GLOBAL_STATE_OVERRIDE is not None:
        return Path(_TEST_GLOBAL_STATE_OVERRIDE)
    return HOST_GLOBAL_STATE_DIR


def _ensure_secure_dir(path: Path) -> Path:
    """Create/verify a 0700 non-symlink directory owned by the caller (never chmods symlinks)."""
    uid = os.geteuid()
    root_dir = _global_state_root()
    parts_to_create: list[Path] = []
    cur = path
    while not cur.exists() and not cur.is_symlink():
        parts_to_create.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    # Verify existing anchor is not a symlink and (if at or under state root) is owned by caller
    if cur.is_symlink():
        raise PermissionError(f"Refusing symlinked state directory component: {cur}")
    for d in reversed(parts_to_create):
        try:
            os.mkdir(str(d), 0o700)
        except FileExistsError:
            pass
    # Verify every component from root_dir down to path is a non-symlink directory owned by uid
    check_dirs: list[Path] = [path]
    if path != root_dir and root_dir in path.parents:
        check_dirs.insert(0, root_dir)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    for d in check_dirs:
        dfd = os.open(str(d), dir_flags)
        try:
            st = os.fstat(dfd)
            if not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"State path {d} is not a directory")
            if st.st_uid != uid:
                raise PermissionError(f"State directory {d} owned by uid {st.st_uid}, expected {uid}")
            os.fchmod(dfd, 0o700)
        finally:
            os.close(dfd)
    return path


def _read_secure_json(path: Path, *, strict_mode: bool = False) -> tuple[bool, dict | None]:
    """Read a host-global JSON state file failing closed on symlinks, wrong owner, insecure mode, EACCES, or corruption."""
    # Verify parent directory itself is not a symlink (fail closed cleanly on EACCES for non-root callers)
    try:
        if path.parent.is_symlink():
            return True, {"corrupt_state_file": str(path), "error": f"parent directory {path.parent} is a symlink"}
    except OSError as exc:
        return True, {"corrupt_state_file": str(path), "error": f"parent directory {path.parent} unreadable: {exc}"}
    oflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        fd = os.open(str(path), oflags)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        return True, {"corrupt_state_file": str(path), "error": f"unreadable or symlinked state file: {exc}"}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return True, {"corrupt_state_file": str(path), "error": "not a regular file"}
        uid = os.geteuid()
        if st.st_uid != uid:
            return True, {"corrupt_state_file": str(path), "error": f"unexpected owner uid {st.st_uid} (expected {uid})"}
        if strict_mode and (st.st_mode & 0o077) != 0:
            return True, {
                "corrupt_state_file": str(path),
                "error": f"insecure file mode {oct(st.st_mode & 0o777)} (expected 0o600)",
            }
        raw = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            raw += chunk
    except OSError as exc:
        return True, {"corrupt_state_file": str(path), "error": str(exc)}
    finally:
        os.close(fd)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return True, {"corrupt_state_file": str(path), "error": f"corrupt JSON: {exc}"}
    if not isinstance(data, dict):
        return True, {"corrupt_state_file": str(path), "error": "JSON root is not an object"}
    return True, data


def _global_holds_dir() -> Path:
    """Host-global 0700 hold directory under /var/lib/cimp/holds (independent of HOME/CIMP_CONFIG_DIR)."""
    return _ensure_secure_dir(_global_state_root() / "holds")


def _global_journals_dir() -> Path:
    return _ensure_secure_dir(_global_state_root() / "journals")


def _global_taint_dir() -> Path:
    return _ensure_secure_dir(_global_state_root() / "taint")


def _global_pass1_dir() -> Path:
    return _ensure_secure_dir(_global_state_root() / "pass1_receipts")


def _global_vbios_flash_dir() -> Path:
    return _ensure_secure_dir(_global_state_root() / "vbios_flash")


def global_hold_path(ecid_human: str) -> Path:
    return _global_state_root() / "holds" / f"hold_{safe_ecid_slug(ecid_human)}.json"


def global_journal_path(ecid_human: str) -> Path:
    return _global_state_root() / "journals" / f"journal_{safe_ecid_slug(ecid_human)}.jsonl"


def pass1_receipt_path(ecid_human: str) -> Path:
    return _global_state_root() / "pass1_receipts" / f"pass1_{safe_ecid_slug(ecid_human)}.json"


def vbios_flash_boot_path(ecid_human: str) -> Path:
    return _global_state_root() / "vbios_flash" / f"vbios_flash_{safe_ecid_slug(ecid_human)}.json"


def record_vbios_flash_boot(ecid_human: str, info: dict[str, Any]) -> Path:
    """Persist host-global record of the boot_id when VBIOS was flashed for this ECID."""
    _global_vbios_flash_dir()
    p = vbios_flash_boot_path(ecid_human)
    hb = host_binding()
    payload = {
        "schema": "cimp-10g-vbios-flash-boot-v1",
        "utc": utc_now(),
        "ecid": ecid_human,
        "boot_id": hb["boot_id"],
        "machine_id": hb["machine_id"],
        **info,
    }
    atomic_write_json(p, payload, mode=0o600)
    return p


def get_vbios_flash_boot(ecid_human: str) -> dict[str, Any] | None:
    """Read host-global VBIOS flash boot record (fails closed on symlink/corrupt/unreadable)."""
    found, data = _read_secure_json(vbios_flash_boot_path(ecid_human), strict_mode=True)
    return data if found else None


def set_global_partial_hold(ecid_human: str, details: dict) -> Path:
    """Persist an ECID-keyed partial-burn hold in the host-global /var/lib/cimp/holds store."""
    _global_holds_dir()
    p = global_hold_path(ecid_human)
    payload = {"utc": utc_now(), "ecid": ecid_human, "host": host_binding(), **details}
    atomic_write_json(p, payload, mode=0o600)
    return p


def _global_in_progress_dir() -> Path:
    return _ensure_secure_dir(_global_state_root() / "in_progress")


def _global_pending_verify_dir() -> Path:
    return _ensure_secure_dir(_global_state_root() / "pending_verify")


def burn_in_progress_path(ecid_human: str) -> Path:
    return _global_state_root() / "in_progress" / f"inprog_{safe_ecid_slug(ecid_human)}.json"


def pending_cold_verify_path(ecid_human: str) -> Path:
    return _global_state_root() / "pending_verify" / f"pending_{safe_ecid_slug(ecid_human)}.json"


def set_burn_in_progress(ecid_human: str, details: dict) -> Path:
    """Write host-global burn-in-progress marker BEFORE Row 1 so any signal/crash leaves a hold."""
    _global_in_progress_dir()
    p = burn_in_progress_path(ecid_human)
    hb = host_binding()
    payload = {
        "schema": "cimp.10g.burn_in_progress.v1",
        "utc": utc_now(),
        "ecid": ecid_human,
        "boot_id": hb.get("boot_id", "unknown"),
        "machine_id": hb.get("machine_id", "unknown"),
        "burn_in_progress": True,
        **details,
    }
    atomic_write_json(p, payload, mode=0o600)
    return p


def get_burn_in_progress(ecid_human: str) -> dict | None:
    p = burn_in_progress_path(ecid_human)
    exists, data = _read_secure_json(p)
    if not exists:
        return None
    if not isinstance(data, dict) or len(data) == 0 or "corrupt_state_file" in data:
        return {
            "corrupt_hold_file": str(p),
            "burn_in_progress": True,
            "error": (data or {}).get("error", "empty or corrupt burn-in-progress marker"),
        }
    return data


def clear_burn_in_progress(ecid_human: str) -> None:
    p = burn_in_progress_path(ecid_human)
    try:
        if p.exists() or p.is_symlink():
            p.unlink()
    except OSError:
        pass


def set_pending_cold_verify(ecid_human: str, details: dict) -> Path:
    """Persist host-global pending cold-verify gate keyed by ECID."""
    _global_pending_verify_dir()
    p = pending_cold_verify_path(ecid_human)
    hb = host_binding()
    payload = {
        "schema": "cimp.10g.pending_cold_verify.v1",
        "utc": utc_now(),
        "ecid": ecid_human,
        "boot_id": hb.get("boot_id", "unknown"),
        "machine_id": hb.get("machine_id", "unknown"),
        **details,
    }
    atomic_write_json(p, payload, mode=0o600)
    return p


def get_pending_cold_verify(ecid_human: str) -> dict | None:
    p = pending_cold_verify_path(ecid_human)
    exists, data = _read_secure_json(p)
    if not exists:
        return None
    if not isinstance(data, dict) or len(data) == 0 or "corrupt_state_file" in data:
        return {"corrupt_state_file": str(p), "error": (data or {}).get("error", "empty or corrupt pending_cold_verify")}
    if data.get("ecid") != ecid_human:
        return {"corrupt_state_file": str(p), "error": f"pending_cold_verify ECID mismatch: {data.get('ecid')!r}"}
    return data


def _cleared_cold_verify_ledger_path(ecid_human: str) -> Path:
    return _global_state_root() / "pending_verify" / f"cleared_{safe_ecid_slug(ecid_human)}.json"


def _gate_identity_key(gate: dict | None) -> tuple[str, str, str] | None:
    if not isinstance(gate, dict):
        return None
    det = gate.get("details") if isinstance(gate.get("details"), dict) else {}
    bid = str(gate.get("boot_id") or "").strip()
    psha = str(det.get("plan_sha256") or "").strip().lower()
    kind = str(gate.get("kind") or "").strip()
    if not (bid or psha):
        return None
    return (kind, bid, psha)


def record_cleared_cold_verify(ecid_human: str, gate: dict | None) -> None:
    """Append a cleared gate identity to the host-global ledger so stale second-workspace copies can prune safely."""
    gkey = _gate_identity_key(gate)
    if gkey is None:
        return
    _global_pending_verify_dir()
    p = _cleared_cold_verify_ledger_path(ecid_human)
    entries: list[dict] = []
    exists, data = _read_secure_json(p)
    if exists and isinstance(data, dict) and isinstance(data.get("cleared"), list):
        entries = [e for e in data["cleared"] if isinstance(e, dict)]
    rec_e = {"kind": gkey[0], "boot_id": gkey[1], "plan_sha256": gkey[2], "utc": utc_now()}
    if not any(
        (e.get("kind"), e.get("boot_id"), e.get("plan_sha256")) == gkey for e in entries
    ):
        entries.append(rec_e)
    atomic_write_json(p, {"schema": "cimp.10g.cleared_cold_verify.v1", "ecid": ecid_human, "cleared": entries[-64:]}, mode=0o600)


def is_gate_in_cleared_ledger(ecid_human: str, gate: dict | None) -> bool:
    gkey = _gate_identity_key(gate)
    if gkey is None:
        return False
    p = _cleared_cold_verify_ledger_path(ecid_human)
    exists, data = _read_secure_json(p)
    if not exists or not isinstance(data, dict) or not isinstance(data.get("cleared"), list):
        return False
    return any(
        isinstance(e, dict)
        and (str(e.get("kind") or ""), str(e.get("boot_id") or ""), str(e.get("plan_sha256") or "").lower()) == gkey
        for e in data["cleared"]
    )


def is_plan_sha_in_cleared_ledger(ecid_human: str, plan_sha256: str) -> bool:
    """Return True if plan_sha256 matches a non-RIR burn entry in the host-global cleared cold-verify ledger."""
    target = str(plan_sha256 or "").strip().lower()
    if not target:
        return False
    p = _cleared_cold_verify_ledger_path(ecid_human)
    exists, data = _read_secure_json(p)
    if not exists or not isinstance(data, dict) or not isinstance(data.get("cleared"), list):
        return False
    return any(
        isinstance(e, dict)
        and str(e.get("kind") or "") != "rir"
        and str(e.get("plan_sha256") or "").strip().lower() == target
        for e in data["cleared"]
    )


def extract_workspace_pending_gate(rec: dict | None) -> tuple[dict | None, bool]:
    """Extract workspace pending_cold_verify fail-closed: any non-None non-dict value is treated as corrupt."""
    if not isinstance(rec, dict):
        return None, False
    if "pending_cold_verify" not in rec or rec["pending_cold_verify"] is None:
        return None, False
    raw = rec["pending_cold_verify"]
    if not isinstance(raw, dict):
        return {"corrupt_workspace_gate": repr(raw), "error": f"non-dict workspace pending_cold_verify ({type(raw).__name__})"}, True
    is_corrupt = ("corrupt_workspace_gate" in raw) or ("corrupt_state_file" in raw) or (len(raw) == 0)
    return raw, is_corrupt


def list_pending_cold_verify_entries() -> list[dict]:
    """List all pending_*.json (or symlink/corrupt pending_*.json) entries under host-global pending_verify without creating dirs."""
    pdir = _global_state_root() / "pending_verify"
    found: list[dict] = []
    if pdir.is_symlink():
        return [{"path": str(pdir), "data": {"corrupt_state_file": str(pdir), "error": "symlinked pending_verify dir"}}]
    if not pdir.exists():
        return found
    if not pdir.is_dir():
        return [{"path": str(pdir), "data": {"corrupt_state_file": str(pdir), "error": "pending_verify is not a dir"}}]
    for entry in sorted(pdir.iterdir(), key=lambda x: x.name):
        if not (entry.name.startswith("pending_") and entry.name.lower().endswith(".json")):
            continue
        exists, data = _read_secure_json(entry)
        if not exists or not isinstance(data, dict) or len(data) == 0 or "corrupt_state_file" in data:
            found.append({"path": str(entry), "data": {"corrupt_state_file": str(entry)}})
        else:
            found.append({"path": str(entry), "data": data})
    return found


def clear_pending_cold_verify(
    ecid_human: str,
    *,
    expected_gate: dict | None = None,
    expect_no_gate: bool = False,
) -> bool:
    p = pending_cold_verify_path(ecid_human)
    if expect_no_gate:
        if get_pending_cold_verify(ecid_human) is not None:
            return False
    elif expected_gate is not None:
        cur = get_pending_cold_verify(ecid_human)
        if cur is not None:
            if "corrupt_state_file" in cur:
                return False
            if _gate_identity_key(cur) != _gate_identity_key(expected_gate):
                return False
    try:
        if p.exists() or p.is_symlink():
            p.unlink()
    except FileNotFoundError:
        pass
    return True


def get_global_partial_hold(ecid_human: str) -> dict | None:
    p = global_hold_path(ecid_human)
    exists, data = _read_secure_json(p)
    if exists:
        if not isinstance(data, dict) or len(data) == 0 or "corrupt_state_file" in data:
            return {"corrupt_hold_file": str(p), "error": (data or {}).get("error", "empty or corrupt hold file")}
        return data
    bip = get_burn_in_progress(ecid_human)
    if bip is not None:
        return {
            "kind": "burn_in_progress_interrupted",
            "burn_in_progress": True,
            "ecid": ecid_human,
            "error": (
                "An OTP burn was interrupted before completion (signal, crash, or power loss between rows). "
                "Inspect the hardware journal and live rows, then run `cimp 10g clear-hold` only after verifying state."
            ),
            "details": bip,
        }
    return None


def _scan_journal_file_unmatched(path: Path) -> dict | None:
    """Return an active hold dict if `path` ends with an unmatched *_program_begin or is corrupt."""
    if path.parent.is_symlink():
        return {"unmatched_journal_begin": True, "journal": str(path), "error": "symlinked journal parent"}
    oflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        fd = os.open(str(path), oflags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return {"unmatched_journal_begin": True, "journal": str(path), "error": f"unreadable journal: {exc}"}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {"unmatched_journal_begin": True, "journal": str(path), "error": "journal is not a regular file"}
        raw = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            raw += chunk
    except OSError as exc:
        return {"unmatched_journal_begin": True, "journal": str(path), "error": str(exc)}
    finally:
        os.close(fd)

    open_begin: dict | None = None
    corrupt_err: dict | None = None
    for lineno, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError as exc:
            corrupt_err = {
                "unmatched_journal_begin": True,
                "journal": str(path),
                "line": lineno,
                "error": f"corrupt journal JSON (possible mid-write power loss): {exc}",
            }
            continue
        if not isinstance(rec, dict):
            corrupt_err = {
                "unmatched_journal_begin": True,
                "journal": str(path),
                "line": lineno,
                "error": "corrupt journal JSON (non-object line)",
            }
            continue
        ev = str(rec.get("event") or "")
        if ev in _JOURNAL_BEGIN_EVENTS:
            open_begin = rec
        elif ev == "hold_cleared":
            open_begin = None
            corrupt_err = None
        elif ev in _JOURNAL_DONE_EVENTS:
            open_begin = None
    if open_begin is not None:
        return {
            "unmatched_journal_begin": True,
            "journal": str(path),
            "event": open_begin.get("event"),
            "details": open_begin,
            "error": (
                f"Journal {path.name} ends on unmatched {open_begin.get('event')} "
                "(interrupted CMD_WRITE / SIGKILL / power loss). Inspect card rows before clearing hold."
            ),
        }
    if corrupt_err is not None:
        return corrupt_err
    return None


def _last_global_hold_cleared_utc(ecid_human: str) -> str:
    gp = global_journal_path(ecid_human)
    if not gp.is_file() or gp.is_symlink():
        return ""
    last = ""
    try:
        lines = gp.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and rec.get("event") == "hold_cleared":
            last = str(rec.get("utc") or "")
    return last


def find_unmatched_journal_begin(ecid_human: str, *, ws: FleetWorkspace | None = None) -> dict | None:
    """Check host-global and workspace journals for an interrupted CMD_WRITE (unmatched *_program_begin)."""
    slug = safe_ecid_slug(ecid_human)
    gpath = global_journal_path(ecid_human)
    hit = _scan_journal_file_unmatched(gpath)
    if hit:
        return hit
    cleared_utc = _last_global_hold_cleared_utc(ecid_human)
    if ws is not None:
        jdir = ws.root / "journals"
        if jdir.is_dir():
            for jp in sorted(jdir.glob(f"*{slug}*.jsonl")):
                hit = _scan_journal_file_unmatched(jp)
                if hit:
                    ev_utc = str((hit.get("details") or {}).get("utc") or "")
                    if cleared_utc and ev_utc and cleared_utc >= ev_utc:
                        continue
                    return hit
    return None


def clear_global_partial_hold(ecid_human: str, *, reason: str = "owner_verified") -> None:
    p = global_hold_path(ecid_human)
    try:
        if p.exists() or p.is_symlink():
            p.unlink()
    except OSError:
        pass
    clear_burn_in_progress(ecid_human)
    # Append an explicit hold_cleared record to the host-global journal if present so
    # an acknowledged crash/SIGKILL entry does not re-trigger indefinitely.
    gp = global_journal_path(ecid_human)
    if gp.is_file() and not gp.is_symlink():
        oflags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
        fd = os.open(str(gp), oflags)
        try:
            rec = {"utc": utc_now(), "event": "hold_cleared", "ecid": ecid_human, "reason": reason}
            os.write(fd, ("\n" + json.dumps(rec, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)


def record_pass1_cold_verify_receipt(ecid_human: str, details: dict) -> Path:
    """Persist a host-global cold-verified Pass-1 A100-40GB receipt bound to ECID and boot_id."""
    _global_pass1_dir()
    p = pass1_receipt_path(ecid_human)
    hb = host_binding()
    payload = {
        "schema": "cimp.10g.pass1_cold_verified.v1",
        "utc": utc_now(),
        "ecid": ecid_human,
        "boot_id": hb.get("boot_id", "unknown"),
        "machine_id": hb.get("machine_id", "unknown"),
        **details,
    }
    atomic_write_json(p, payload, mode=0o600)
    return p


def get_pass1_cold_verify_receipt(ecid_human: str) -> dict | None:
    p = pass1_receipt_path(ecid_human)
    exists, data = _read_secure_json(p)
    if not exists or not data or "corrupt_state_file" in data:
        return None
    if data.get("ecid") != ecid_human:
        return None
    return data


def _volatile_taint_path() -> Path:
    return _global_state_root() / "taint" / "volatile_probe_taint.json"


def record_volatile_probe_taint(bdf: str, ecid_human: str, target_fbp_mask: int) -> Path:
    """Record in host-global /var/lib/cimp/taint that a volatile SW-IFF probe ran on this boot_id."""
    _global_taint_dir()
    hb = host_binding()
    p = _volatile_taint_path()
    payload = {
        "utc": utc_now(),
        "boot_id": hb.get("boot_id", "unknown"),
        "machine_id": hb.get("machine_id", "unknown"),
        "bdf": bdf,
        "ecid": ecid_human,
        "target_fbp_mask": f"0x{target_fbp_mask & 0xFFF:03X}",
    }
    atomic_write_json(p, payload, mode=0o600)
    return p


def active_volatile_probe_taint(ws: FleetWorkspace | None = None) -> dict | None:
    """Return active volatile-probe taint dict for this boot_id, failing CLOSED on corrupt/unreadable files."""
    hb = host_binding()
    cur_boot = hb.get("boot_id", "unknown")
    cur_mach = hb.get("machine_id", "unknown")
    candidates = [_volatile_taint_path()]
    if ws is not None:
        candidates.append(ws.root / "volatile_probe_taint.json")
    for p in candidates:
        exists, d = _read_secure_json(p)
        if not exists:
            continue
        if not d or "corrupt_state_file" in d:
            return {"corrupt_taint_file": str(p), "error": (d or {}).get("error", "unreadable taint file")}
        if d.get("boot_id") == cur_boot and d.get("machine_id") == cur_mach:
            return d
    return None


def _global_recovery_dir() -> Path:
    return _ensure_secure_dir(_global_state_root() / "recovery")


def global_recovery_path(ecid_human: str) -> Path:
    return _global_state_root() / "recovery" / f"rec_{safe_ecid_slug(ecid_human)}.json"


def verify_global_state_subdirs() -> None:
    """Pre-validate ownership and permissions of host-global state root and all subdirs before row 1."""
    root = _global_state_root()
    _ensure_secure_dir(root)
    for sub in ("holds", "in_progress", "pending_verify", "pass1_receipts", "recovery", "journals", "taint", "manual_exclusions"):
        _ensure_secure_dir(root / sub)


def set_global_pre_burn_recovery(
    ecid_human: str,
    *,
    pre_burn_rows_512: list[str],
    planned_ff_records: list[dict],
    planned_col_ops: list[dict],
    plan_path: str = "",
    plan_sha256: str = "",
    reason: str = "",
) -> Path:
    """Persist host-global pre-burn 512-row baseline (preserving earliest baseline and chaining clean retries)."""
    _global_recovery_dir()
    p = global_recovery_path(ecid_human)
    attempt = {
        "utc": utc_now(),
        "plan_path": plan_path,
        "plan_sha256": plan_sha256,
        "reason": reason,
        "pre_burn_rows_512": list(pre_burn_rows_512),
        "planned_ff_records": list(planned_ff_records),
        "planned_col_ops": list(planned_col_ops),
    }
    exists, existing = _read_secure_json(p)
    if exists and isinstance(existing, dict) and existing.get("pre_burn_rows_512") and "corrupt_state_file" not in existing:
        # Preserve the original earliest clean baseline; append distinct retries without duplicating same-state crashes.
        attempts = list(existing.get("attempts") or [])
        if not attempts:
            attempts.append({
                "utc": existing.get("utc", ""),
                "plan_path": existing.get("plan_path", ""),
                "plan_sha256": existing.get("plan_sha256", ""),
                "reason": existing.get("reason", ""),
                "pre_burn_rows_512": list(existing["pre_burn_rows_512"]),
                "planned_ff_records": list(existing.get("planned_ff_records") or []),
                "planned_col_ops": list(existing.get("planned_col_ops") or []),
            })
        last_att = attempts[-1]
        same_state_retry = (
            last_att.get("pre_burn_rows_512") == attempt["pre_burn_rows_512"]
            and str(last_att.get("plan_sha256") or "") == str(plan_sha256 or "")
        )
        if not same_state_retry:
            attempts.append(attempt)
        updated = dict(existing)
        updated["attempts"] = attempts
        if plan_sha256:
            updated["latest_plan_sha256"] = plan_sha256
        atomic_write_json(p, updated, mode=0o600)
        return p
    payload = {
        "schema": "cimp.10g.pre_burn_recovery.v2",
        "utc": attempt["utc"],
        "ecid": ecid_human,
        "host": host_binding(),
        "plan_path": plan_path,
        "plan_sha256": plan_sha256,
        "latest_plan_sha256": plan_sha256,
        "reason": reason,
        "pre_burn_rows_512": list(pre_burn_rows_512),
        "planned_ff_records": list(planned_ff_records),
        "planned_col_ops": list(planned_col_ops),
        "attempts": [attempt],
    }
    atomic_write_json(p, payload, mode=0o600)
    return p


def get_global_pre_burn_recovery(ecid_human: str) -> dict | None:
    p = global_recovery_path(ecid_human)
    exists, data = _read_secure_json(p)
    if not exists:
        return None
    if not isinstance(data, dict) or len(data) == 0 or "corrupt_state_file" in data:
        return {
            "corrupt_recovery_file": str(p),
            "error": (data or {}).get("error", "corrupt or unreadable pre-burn recovery file"),
        }
    return data


def global_recovery_ack_path(ecid_human: str) -> Path:
    return _global_recovery_dir() / f"ack_{safe_ecid_slug(ecid_human)}.json"


def global_recovery_cleared_path(ecid_human: str) -> Path:
    return _global_recovery_dir() / f"cleared_{safe_ecid_slug(ecid_human)}.json"


def set_global_recovery_ack(ecid_human: str, payload: dict) -> Path:
    _global_recovery_dir()
    p = global_recovery_ack_path(ecid_human)
    data = dict(payload)
    data["ecid"] = ecid_human
    data["host"] = host_binding()
    data.setdefault("utc", utc_now())
    atomic_write_json(p, data, mode=0o600)
    return p


def get_global_recovery_ack(ecid_human: str) -> dict | None:
    p = global_recovery_ack_path(ecid_human)
    exists, data = _read_secure_json(p, strict_mode=True)
    if not exists:
        return None
    if not isinstance(data, dict) or len(data) == 0 or "corrupt_state_file" in data:
        return {
            "corrupt_recovery_ack_file": str(p),
            "error": (data or {}).get("error", "corrupt or unreadable recovery ack file"),
        }
    return data


def clear_global_recovery_ack(ecid_human: str) -> None:
    p = global_recovery_ack_path(ecid_human)
    try:
        if p.exists() or p.is_symlink():
            p.unlink()
    except OSError:
        pass


def get_cleared_recovery_origin_shas(ecid_human: str) -> set[str]:
    p = global_recovery_cleared_path(ecid_human)
    exists, data = _read_secure_json(p)
    if not exists or not isinstance(data, dict) or "corrupt_state_file" in data:
        return set()
    return {str(s) for s in (data.get("origin_shas") or []) if s}


def clear_global_pre_burn_recovery(ecid_human: str, *, completed_origin_sha: str = "") -> None:
    p = global_recovery_path(ecid_human)
    prev_origin = ""
    try:
        exists, prev = _read_secure_json(p)
        if exists and isinstance(prev, dict) and "corrupt_state_file" not in prev:
            prev_origin = str(prev.get("plan_sha256") or "")
    except Exception:
        prev_origin = ""
    try:
        if p.exists() or p.is_symlink():
            p.unlink()
    except OSError:
        pass
    clear_global_recovery_ack(ecid_human)
    shas_to_mark = {s for s in (prev_origin, completed_origin_sha) if s}
    if shas_to_mark:
        try:
            cp = global_recovery_cleared_path(ecid_human)
            cur_shas = get_cleared_recovery_origin_shas(ecid_human) | shas_to_mark
            atomic_write_json(cp, {"ecid": ecid_human, "utc": utc_now(), "origin_shas": sorted(cur_shas)}, mode=0o600)
        except OSError:
            pass


def _global_manual_exclusions_dir() -> Path:
    d = _global_state_root() / "manual_exclusions"
    _ensure_secure_dir(d)
    return d


def global_manual_exclusions_path(ecid_human: str) -> Path:
    return _global_state_root() / "manual_exclusions" / f"{safe_ecid_slug(ecid_human)}.json"


def parse_strict_manual_exclusions(
    raw_gpcs: Any,
    raw_tpcs: Any,
) -> tuple[set[int], set[tuple[int, int]], list[Any], list[Any]]:
    """Parse manual GPC/TPC exclusion lists strictly (no bools, strings, dicts, or out-of-range ints)."""
    valid_g: set[int] = set()
    valid_t: set[tuple[int, int]] = set()
    bad_g: list[Any] = []
    bad_t: list[Any] = []
    if raw_gpcs is not None:
        if isinstance(raw_gpcs, (list, tuple)):
            for g in raw_gpcs:
                if isinstance(g, int) and not isinstance(g, bool) and 0 <= g < 8:
                    valid_g.add(g)
                else:
                    bad_g.append(g)
        else:
            bad_g.append(raw_gpcs)
    if raw_tpcs is not None:
        if isinstance(raw_tpcs, (list, tuple)):
            for t in raw_tpcs:
                if (
                    isinstance(t, (list, tuple))
                    and len(t) == 2
                    and isinstance(t[0], int)
                    and not isinstance(t[0], bool)
                    and isinstance(t[1], int)
                    and not isinstance(t[1], bool)
                    and 0 <= t[0] < 8
                    and 0 <= t[1] < 8
                ):
                    valid_t.add((t[0], t[1]))
                else:
                    bad_t.append(t)
        else:
            bad_t.append(raw_tpcs)
    return valid_g, valid_t, bad_g, bad_t


def get_global_manual_exclusions(ecid_human: str) -> dict | None:
    """Load host-global manual GPC/TPC exclusions for ecid_human; fails closed on symlink, mode, owner, ECID, or corruption."""
    p = global_manual_exclusions_path(ecid_human)
    exists, data = _read_secure_json(p, strict_mode=True)
    if not exists:
        return None
    if not isinstance(data, dict) or "corrupt_state_file" in data:
        err = (data or {}).get("error", "corrupt or unreadable file") if isinstance(data, dict) else "expected JSON object"
        raise RuntimeError(f"Corrupt or insecure host-global manual_exclusions file {p}: {err}")
    if data.get("ecid") != ecid_human:
        raise RuntimeError(
            f"ECID mismatch in host-global manual_exclusions file {p}: got {data.get('ecid')!r}, expected {ecid_human!r}"
        )
    _, _, bad_g, bad_t = parse_strict_manual_exclusions(
        data.get("manual_exclude_gpcs"), data.get("manual_exclude_tpcs")
    )
    if bad_g or bad_t:
        raise RuntimeError(
            f"Malformed host-global manual_exclusions file {p}: gpcs={bad_g!r}, tpcs={bad_t!r}"
        )
    _, _, bad_cg, bad_ct = parse_strict_manual_exclusions(
        data.get("explicitly_cleared_gpcs"), data.get("explicitly_cleared_tpcs")
    )
    if bad_cg or bad_ct:
        raise RuntimeError(
            f"Malformed explicitly_cleared fields in host-global manual_exclusions file {p}: "
            f"gpcs={bad_cg!r}, tpcs={bad_ct!r}"
        )
    raw_auth_ign = data.get("authorized_ignore_plans")
    if raw_auth_ign is not None:
        if not isinstance(raw_auth_ign, dict):
            raise RuntimeError(
                f"Malformed authorized_ignore_plans in host-global manual_exclusions file {p}: expected object"
            )
        for k_sha, v_ent in raw_auth_ign.items():
            if not isinstance(k_sha, str) or len(k_sha) != 64 or any(c not in "0123456789abcdef" for c in k_sha.lower()):
                raise RuntimeError(
                    f"Malformed authorized_ignore_plans SHA key {k_sha!r} in host-global manual_exclusions file {p}"
                )
            if not isinstance(v_ent, dict):
                raise RuntimeError(
                    f"Malformed authorized_ignore_plans entry for {k_sha} in host-global manual_exclusions file {p}"
                )
            _, _, abg, abt = parse_strict_manual_exclusions(v_ent.get("gpcs"), v_ent.get("tpcs"))
            if abg or abt:
                raise RuntimeError(
                    f"Malformed authorized_ignore_plans exclusions for {k_sha} in {p}: gpcs={abg!r}, tpcs={abt!r}"
                )
    return data


def save_global_manual_exclusions(
    ecid_human: str,
    exclude_gpcs: list[int] | None = None,
    exclude_tpcs: list[list[int]] | None = None,
    *,
    plan_sha256: str = "",
    state_dir: str = "",
    replace_gpcs: bool = False,
    replace_tpcs: bool = False,
    remove_gpcs: list[int] | None = None,
    remove_tpcs: list[list[int]] | None = None,
    authorized_ignore_entry: tuple[str, list[int], list[list[int]]] | None = None,
) -> Path:
    """Merge, delta-remove, or replace host-global manual GPC/TPC exclusions for ecid_human (0600, atomic)."""
    _global_manual_exclusions_dir()
    p = global_manual_exclusions_path(ecid_human)
    if p.is_symlink():
        raise RuntimeError(f"Refusing symlinked host-global manual_exclusions file: {p}")
    prev = get_global_manual_exclusions(ecid_human) or {}
    prev_g, prev_t, p_bad_g, p_bad_t = parse_strict_manual_exclusions(
        prev.get("manual_exclude_gpcs"), prev.get("manual_exclude_tpcs")
    )
    if p_bad_g or p_bad_t:
        raise RuntimeError(f"Corrupt host-global manual_exclusions entry in {p}: gpcs={p_bad_g!r} tpcs={p_bad_t!r}")
    prev_cg, prev_ct, p_bad_cg, p_bad_ct = parse_strict_manual_exclusions(
        prev.get("explicitly_cleared_gpcs"), prev.get("explicitly_cleared_tpcs")
    )
    if p_bad_cg or p_bad_ct:
        raise RuntimeError(
            f"Corrupt host-global explicitly_cleared entry in {p}: gpcs={p_bad_cg!r} tpcs={p_bad_ct!r}"
        )

    if exclude_gpcs is None:
        g_set = set(prev_g)
        cg_set = set(prev_cg)
    else:
        in_g, _, bad_in_g, _ = parse_strict_manual_exclusions(exclude_gpcs, None)
        if bad_in_g:
            raise ValueError(f"Invalid GPC exclusion list {bad_in_g!r}")
        if replace_gpcs:
            removed_g = prev_g - in_g
            g_set = set(in_g)
            cg_set = (prev_cg | removed_g) - in_g
        else:
            g_set = prev_g | in_g
            cg_set = prev_cg - in_g

    if exclude_tpcs is None:
        t_set = set(prev_t)
        ct_set = set(prev_ct)
    else:
        _, in_t, _, bad_in_t = parse_strict_manual_exclusions(None, exclude_tpcs)
        if bad_in_t:
            raise ValueError(f"Invalid TPC exclusion list {bad_in_t!r}")
        if replace_tpcs:
            removed_t = prev_t - in_t
            t_set = set(in_t)
            ct_set = (prev_ct | removed_t) - in_t
        else:
            t_set = prev_t | in_t
            ct_set = prev_ct - in_t

    if remove_gpcs is not None:
        rm_g, _, bad_rm_g, _ = parse_strict_manual_exclusions(remove_gpcs, None)
        if bad_rm_g:
            raise ValueError(f"Invalid remove GPC list {bad_rm_g!r}")
        g_set -= rm_g
        cg_set |= rm_g
    if remove_tpcs is not None:
        _, rm_t, _, bad_rm_t = parse_strict_manual_exclusions(None, remove_tpcs)
        if bad_rm_t:
            raise ValueError(f"Invalid remove TPC list {bad_rm_t!r}")
        t_set -= rm_t
        ct_set |= rm_t

    auth_ign: dict[str, dict[str, Any]] = {}
    prev_auth = prev.get("authorized_ignore_plans")
    if isinstance(prev_auth, dict):
        for k_sha, v_ent in prev_auth.items():
            if isinstance(k_sha, str) and isinstance(v_ent, dict):
                auth_ign[k_sha.lower()] = {
                    "gpcs": list(v_ent.get("gpcs") or []),
                    "tpcs": [list(x) for x in (v_ent.get("tpcs") or [])],
                    "utc": str(v_ent.get("utc") or ""),
                }
    if authorized_ignore_entry is not None:
        a_sha, a_gpcs, a_tpcs = authorized_ignore_entry
        a_sha_norm = str(a_sha or "").strip().lower()
        ag_s, at_s, abg, abt = parse_strict_manual_exclusions(a_gpcs, a_tpcs)
        if abg or abt or len(a_sha_norm) != 64:
            raise ValueError(f"Invalid authorized_ignore_entry: sha={a_sha!r} gpcs={abg!r} tpcs={abt!r}")
        auth_ign[a_sha_norm] = {
            "gpcs": sorted(ag_s),
            "tpcs": [[g, t] for g, t in sorted(at_s)],
            "utc": utc_now(),
        }
        if len(auth_ign) > 32:
            for old_k in list(auth_ign.keys())[:-32]:
                del auth_ign[old_k]

    shas = [str(x).strip().lower() for x in (prev.get("plan_sha256s") or []) if str(x).strip()]
    psha_norm = str(plan_sha256 or "").strip().lower()
    if psha_norm and psha_norm not in shas:
        shas.append(psha_norm)
    obj = {
        "schema": "cimp-10g-global-exclusions-v1",
        "ecid": ecid_human,
        "utc": utc_now(),
        "manual_exclude_gpcs": sorted(g_set),
        "manual_exclude_tpcs": [[g, t] for g, t in sorted(t_set)],
        "explicitly_cleared_gpcs": sorted(cg_set),
        "explicitly_cleared_tpcs": [[g, t] for g, t in sorted(ct_set)],
        "plan_sha256s": shas[-32:],
        "last_state_dir": str(state_dir or ""),
    }
    if auth_ign:
        obj["authorized_ignore_plans"] = auth_ign
    atomic_write_json(p, obj, mode=0o600)
    return p


def record_global_authorized_ignore_plan(
    ecid_human: str,
    plan_sha256: str,
    ignored_gpcs: list[int],
    ignored_tpcs: list[list[int]],
    *,
    state_dir: str = "",
) -> Path:
    """Record the exact plan SHA-256 and acknowledged saved exclusions for an --ignore-saved-exclusions plan."""
    return save_global_manual_exclusions(
        ecid_human,
        exclude_gpcs=None,
        exclude_tpcs=None,
        state_dir=state_dir,
        authorized_ignore_entry=(plan_sha256, ignored_gpcs, ignored_tpcs),
    )


def get_global_authorized_ignore_plan(
    ecid_human: str,
    plan_sha256: str,
) -> tuple[set[int], set[tuple[int, int]]] | None:
    """Return acknowledged (gpcs, tpcs) if plan_sha256 was created on this host with --ignore-saved-exclusions."""
    psha = str(plan_sha256 or "").strip().lower()
    if not psha:
        return None
    data = get_global_manual_exclusions(ecid_human)
    if not isinstance(data, dict):
        return None
    auth_map = data.get("authorized_ignore_plans")
    if not isinstance(auth_map, dict):
        return None
    ent = auth_map.get(psha)
    if not isinstance(ent, dict):
        return None
    g_s, t_s, bg, bt = parse_strict_manual_exclusions(ent.get("gpcs"), ent.get("tpcs"))
    if bg or bt:
        raise RuntimeError(f"Corrupt authorized_ignore_plans entry for {psha}")
    return g_s, t_s


def effective_manual_exclusions(
    ws: FleetWorkspace,
    ecid_human: str,
    *,
    card_rec: dict | None = None,
) -> tuple[set[int], set[tuple[int, int]], dict[str, Any]]:
    """Compute effective manual GPC/TPC exclusions across workspace and host-global stores, failing closed on corruption."""
    rec = card_rec if card_rec is not None else ws.load_card(ecid_human)
    q_mal = rec.get("malformed_manual_exclusions_quarantine")
    if q_mal is not None and (
        (isinstance(q_mal, dict) and any(bool(v) for v in q_mal.values()))
        or (not isinstance(q_mal, dict) and bool(q_mal))
    ):
        raise RuntimeError(
            f"card.json has quarantined malformed manual exclusions ({q_mal}); "
            "inspect and repair card.json before continuing."
        )
    ws_gpcs, ws_tpcs, ws_bad_g, ws_bad_t = parse_strict_manual_exclusions(
        rec.get("manual_exclude_gpcs"), rec.get("manual_exclude_tpcs")
    )
    if ws_bad_g or ws_bad_t:
        raise RuntimeError(
            f"malformed manual exclusions in card.json (gpcs={ws_bad_g!r}, tpcs={ws_bad_t!r}); "
            "repair card.json before continuing."
        )
    g_raw = get_global_manual_exclusions(ecid_human)
    g_gpcs: set[int] = set()
    g_tpcs: set[tuple[int, int]] = set()
    cleared_gpcs: set[int] = set()
    cleared_tpcs: set[tuple[int, int]] = set()
    if isinstance(g_raw, dict):
        g_gpcs, g_tpcs, _, _ = parse_strict_manual_exclusions(
            g_raw.get("manual_exclude_gpcs"), g_raw.get("manual_exclude_tpcs")
        )
        cleared_gpcs, cleared_tpcs, _, _ = parse_strict_manual_exclusions(
            g_raw.get("explicitly_cleared_gpcs"), g_raw.get("explicitly_cleared_tpcs")
        )
    eff_gpcs = (ws_gpcs - cleared_gpcs) | g_gpcs
    eff_tpcs = (ws_tpcs - cleared_tpcs) | g_tpcs
    return eff_gpcs, eff_tpcs, {
        "ws_gpcs": ws_gpcs,
        "ws_tpcs": ws_tpcs,
        "global_gpcs": g_gpcs,
        "global_tpcs": g_tpcs,
        "cleared_gpcs": cleared_gpcs,
        "cleared_tpcs": cleared_tpcs,
    }
