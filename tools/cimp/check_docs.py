#!/usr/bin/env python3
"""CiMP Documentation Currency, Accuracy, Link & Hygiene Checker.

Standalone, standard-library-only verification script that audits CiMP Markdown
documentation (README.md, docs/*.md, docs/walkthrough/*.md, and component
READMEs) against the live codebase:

  1. Live CLI top-level subcommands, key sub-subcommands, and --help epilog
     vs README.md and docs/CIMP.md.
  2. Live Stage 1-7 TUI keybindings, Stage 2 [M] HBM overlay keys, Stage 4
     hunt mode presets, and Stage 6 [A] BurnAll vs docs/CIMP.md (plus internal
     cimp_ui.py [?] Help overlay parity).
  3. Live CORE_PIN_TAG, memtest_vulkan v0.5.0 SHA-256 pins, all live IFTTT
     codes in mem_runner.py, and technical accuracy / v2.2 feature coverage.
  4. Relative Markdown links, heading/HTML anchors, image references, and
     unreferenced PNG assets across all repository *.md files.
  5. Public-doc hygiene (no GPU serials, private LAN IPs, internal lab paths,
     or em/en dashes) and per-doc staleness vs owning subsystem commits.

Exit codes:
  0  No FAIL findings (and no WARN findings when --strict is set).
  1  One or more FAIL findings (or WARN findings under --strict).
  2  Invalid repository path or runtime usage error.
"""
from __future__ import annotations

import argparse
import ast
import collections
import dataclasses
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


# Historical CORE_PIN_TAG values that must never linger in current docs.
KNOWN_STALE_PINS: tuple[str, ...] = ("0063882f", "1766de8b", "97e046e5", "7418de89", "c6b77f89", "5f0d1a2c")

# Canonical IFTTT verdict codes expected in tools/mem/mem_runner.py.
CANONICAL_IFTTT_CODES: tuple[str, ...] = (
    "RESET_TO_ACTIVATE_HW_REMAP",
    "VERIFIED_CLEAN_80GB",
    "VERIFIED_CLEAN",
    "UNLOCK_READY_RETEST_80GB",
    "RETIRE_64K_PAGES",
    "ITERATE_CAPTURE",
    "FBP_FUSE_LAST_RESORT",
    "DEVICE_HEALTH_FAULT",
    "CAPACITY_UNVERIFIED",
    "HEALTH_EVIDENCE_INCOMPLETE",
    "RESTORE_FAILED",
    "WORKER_FAILED",
)

# Subsystem path mapping used for git staleness checks.
DOC_SUBSYSTEMS: dict[str, tuple[str, ...]] = {
    "README.md": ("tools/cimp/", "tools/mem/", "tools/burn/", "tests/"),
    "docs/CIMP.md": ("tools/cimp/",),
    "docs/FUSES.md": ("tools/burn/ffcheck.py", "tools/fuseplan/src/core.js"),
    "docs/HBM_BAD_BLOCKS.md": ("tools/mem/", "tools/cimp/cimp_mem.py"),
    "tools/mem/README.md": ("tools/mem/", "tools/cimp/cimp_mem.py"),
    "docs/PICO_FLASH.md": ("tools/cimp/cimp_pico.py", "firmware/"),
    "docs/walkthrough/WALKTHROUGH.md": ("tools/cimp/cimp_ui.py", "tools/cimp/cimp.py"),
    "docs/walkthrough/QUICKSTART.md": ("tools/cimp/cimp_ui.py", "tools/cimp/cimp.py"),
    "docs/walkthrough/RECOVERY.md": ("tools/cimp/cimp_ui.py", "tools/cimp/cimp_burn.py"),
    "docs/walkthrough/KNOWN_ISSUES.md": ("tools/cimp/cimp_ui.py", "tools/cimp/cimp_plan.py"),
    "docs/GUIDE.md": ("tools/cimp/", "tools/burn/", "tools/pcie/"),
    "docs/AUTONOMOUS_AGENT.md": ("tools/cimp/", "tools/hunter/"),
    "AGENTS.md": ("tools/cimp/", "tools/hunter/"),
    "tools/burn/README.md": ("tools/burn/",),
}

# Subsystem commit lag thresholds.
STALE_WARN_COMMITS = 10


@dataclasses.dataclass
class Finding:
    severity: str  # PASS, INFO, WARN, FAIL
    category: str
    target: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)


def default_repo_path() -> Path:
    here = Path(__file__).resolve()
    if len(here.parents) >= 3 and (here.parents[2] / "tools" / "cimp" / "cimp.py").is_file():
        return here.parents[2]
    return Path.cwd().resolve()


def load_module_from_path(name: str, path: Path, extra_sys_paths: list[Path]) -> Any:
    for sp in extra_sys_paths:
        s = str(sp)
        if s not in sys.path:
            sys.path.insert(0, s)
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_cimp_cli(repo: Path, args: list[str]) -> tuple[int, str]:
    cimp_py = repo / "tools" / "cimp" / "cimp.py"
    proc = subprocess.run(
        [sys.executable, "-I", str(cimp_py), *args],
        cwd=str(repo),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout


def strip_fenced_code_blocks(text: str) -> str:
    """Replace fenced code block interiors with empty lines (preserving line count)."""
    out: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        m = re.match(r"^(`{3,}|~{3,})", stripped)
        if not fence_char:
            if m:
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                out.append("")
            else:
                out.append(line)
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char).strip() == "":
                fence_char = ""
                fence_len = 0
            out.append("")
    return "\n".join(out)


def slugify(heading: str) -> str:
    """GitHub-compatible Markdown heading slugifier."""
    h = heading.strip()
    h = re.sub(r"\s+#+\s*$", "", h)
    h = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", h)
    h = re.sub(r"[`*_~]", "", h).lower()
    h = re.sub(r"[^\w\- ]", "", h)
    return h.replace(" ", "-")


def collect_markdown_files(repo: Path) -> tuple[list[Path], list[Path]]:
    """Return (primary_docs, all_repo_docs), excluding .git and caches."""
    primary: list[Path] = []
    readme = repo / "README.md"
    if readme.is_file():
        primary.append(readme.resolve())
    docs_dir = repo / "docs"
    if docs_dir.is_dir():
        for p in sorted(docs_dir.rglob("*.md")):
            primary.append(p.resolve())

    skip_dirs = {".git", ".pytest_cache", "__pycache__", "node_modules"}
    all_docs: list[Path] = []
    for p in sorted(repo.rglob("*.md")):
        if any(part in skip_dirs for part in p.relative_to(repo).parts):
            continue
        all_docs.append(p.resolve())
    return primary, all_docs


def parse_choices_from_help(help_text: str) -> list[str]:
    m = re.search(r"\{([a-z0-9_,-]+)\}", help_text)
    if not m:
        return []
    return [c.strip() for c in m.group(1).split(",") if c.strip()]


def extract_live_tui_metadata(cimp_ui_path: Path) -> dict[str, Any]:
    """Parse live Stage 1-7 hotkeys, HUNT_MODES, HBM overlay keys, and [?] Help from cimp_ui.py."""
    src = cimp_ui_path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(src, filename=str(cimp_ui_path))

    hunt_modes: list[dict[str, str]] = []
    adaptive_submodes: list[str] = []
    hotkeys_by_stage: dict[int, str] = {}
    stage2_red_hotkeys = ""
    stage7_extra_tokens: list[str] = []
    hbm_overlay_bar = ""
    help_stage_keys: dict[int, list[tuple[str, str]]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    if tgt.id == "ADAPTIVE_SUBMODES" and isinstance(node.value, (ast.Tuple, ast.List)):
                        adaptive_submodes = [
                            elt.value for elt in node.value.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        ]
                    elif tgt.id == "HUNT_MODES" and isinstance(node.value, (ast.Tuple, ast.List)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Dict):
                                entry: dict[str, str] = {}
                                for k, v in zip(elt.keys, elt.values):
                                    if isinstance(k, ast.Constant) and isinstance(v, ast.Constant):
                                        if k.value in ("key", "label"):
                                            entry[str(k.value)] = str(v.value)
                                if entry:
                                    hunt_modes.append(entry)
                    elif tgt.id == "hotkeys_by_stage" and isinstance(node.value, ast.Dict):
                        for k, v in zip(node.value.keys, node.value.values):
                            if isinstance(k, ast.Constant) and isinstance(k.value, int) and isinstance(v, ast.Constant):
                                hotkeys_by_stage[k.value] = str(v.value)
                    elif tgt.id == "bar" and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        if "[R]RunMemtest" in node.value.value:
                            hbm_overlay_bar = node.value.value.strip()
                    elif tgt.id == "stage_keys" and isinstance(node.value, ast.Dict):
                        for k, v in zip(node.value.keys, node.value.values):
                            if isinstance(k, ast.Constant) and isinstance(k.value, int) and isinstance(v, ast.List):
                                pairs: list[tuple[str, str]] = []
                                for item in v.elts:
                                    if isinstance(item, ast.Tuple) and len(item.elts) == 2:
                                        a0, a1 = item.elts
                                        if isinstance(a0, ast.Constant) and isinstance(a1, ast.Constant):
                                            pairs.append((str(a0.value), str(a1.value)))
                                help_stage_keys[k.value] = pairs

    m_s2 = re.search(r'def _stage2_hotkeys\(\) -> str:(.*?)^\s{4}def ', src, re.S | re.M)
    if m_s2:
        m_ret = re.search(r'return\s+"([^"]+)"', m_s2.group(1))
        if m_ret:
            stage2_red_hotkeys = m_ret.group(1)

    m_s7 = re.search(r'def _stage7_hotkeys\(\) -> str:(.*?)^\s{4}def ', src, re.S | re.M)
    if m_s7:
        stage7_extra_tokens = re.findall(r'"(\[[^"]+\][^"]*)"', m_s7.group(1))

    return {
        "hunt_modes": hunt_modes,
        "adaptive_submodes": adaptive_submodes,
        "hotkeys_by_stage": hotkeys_by_stage,
        "stage2_red_hotkeys": stage2_red_hotkeys,
        "stage7_extra_tokens": stage7_extra_tokens,
        "hbm_overlay_bar": hbm_overlay_bar,
        "help_stage_keys": help_stage_keys,
    }


def extract_ifttt_codes(mem_runner_path: Path) -> list[str]:
    txt = mem_runner_path.read_text(encoding="utf-8", errors="replace")
    return sorted(set(re.findall(r'"code":\s*"([A-Z0-9_]+)"', txt)))


def split_cimp_stages(cimp_md: str) -> dict[int, str]:
    """Slice docs/CIMP.md Stage-by-stage walkthrough into per-stage text."""
    m_start = re.search(r"^### Stage-by-stage walkthrough\s*$", cimp_md, re.M)
    if not m_start:
        return {}
    tail = cimp_md[m_start.end():]
    m_end = re.search(r"^### ", tail, re.M)
    block = tail[:m_end.start()] if m_end else tail
    matches = list(re.finditer(r"^([1-7])\.\s+\*\*Stage\s+\1:", block, re.M))
    stages: dict[int, str] = {}
    for idx, m in enumerate(matches):
        s_num = int(m.group(1))
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(block)
        stages[s_num] = block[start:end]
    return stages


def check_cli_coverage(
    repo: Path,
    readme_txt: str,
    cimp_md: str,
    findings: list[Finding],
) -> dict[str, Any]:
    _, ver_out = run_cimp_cli(repo, ["--version"])
    ver_out = ver_out.strip()
    _, help_out = run_cimp_cli(repo, ["--help"])
    live_cmds = parse_choices_from_help(help_out)

    # 1a. Top-level commands in docs/CIMP.md and README.md.
    aliases = {"ui", "test"}
    readme_optional = {"ladder", "classify", "burnstate", "cycle"}
    missing_cimp_ref: list[str] = []
    missing_readme_ref: list[str] = []
    for cmd in live_cmds:
        if cmd in aliases:
            continue
        pat = re.compile(rf"\bcimp\s+(?:\[[^\]]+\]\s+)?{re.escape(cmd)}\b")
        if not pat.search(cimp_md):
            missing_cimp_ref.append(cmd)
        if not pat.search(readme_txt) and cmd not in readme_optional:
            missing_readme_ref.append(cmd)

    if missing_cimp_ref:
        findings.append(Finding(
            "WARN", "CLI-TOP", "docs/CIMP.md",
            f"Live top-level subcommands missing `cimp <cmd>` reference: {', '.join(missing_cimp_ref)}",
        ))
    else:
        findings.append(Finding(
            "PASS", "CLI-TOP", "docs/CIMP.md",
            f"All {len([c for c in live_cmds if c not in aliases])} live top-level subcommands referenced",
        ))

    if missing_readme_ref:
        findings.append(Finding(
            "WARN", "CLI-TOP", "README.md",
            f"Live user-facing subcommands not referenced in README.md: {', '.join(missing_readme_ref)}",
        ))
    else:
        findings.append(Finding(
            "PASS", "CLI-TOP", "README.md",
            "All major user-facing top-level subcommands referenced in README.md",
        ))

    # 1b. Dedicated level-2 (##) section check in docs/CIMP.md for major subcommands.
    cimp_headings = "\n".join(re.findall(r"^##\s+(.+)$", strip_fenced_code_blocks(cimp_md), re.M)).lower()
    section_map = {
        "a100": "a100",
        "diag": "diag",
        "10g": "10g",
        "media": "media",
        "support-bundle": "support-bundle",
        "pico": "pico",
        "mem": "mem",
        "observe": "observer",
        "update": "update",
        "version": "version",
        "burn": "burn",
        "plan": "plan",
        "hunt": "hunt",
        "watch": "watch",
        "config": "config",
        "cycle": "cycle",
        "burnstate": "burnstate",
        "start": "start",
    }
    missing_sections = [cmd for cmd, needle in section_map.items() if cmd in live_cmds and needle not in cimp_headings]
    if missing_sections:
        findings.append(Finding(
            "WARN", "CLI-SECTIONS", "docs/CIMP.md",
            f"Missing dedicated ## reference sections for live commands: {', '.join(missing_sections)}",
        ))
    else:
        findings.append(Finding(
            "PASS", "CLI-SECTIONS", "docs/CIMP.md",
            "All major live top-level commands have dedicated sections in docs/CIMP.md",
        ))

    # 1c. Live key sub-subcommands vs docs/CIMP.md and README.md.
    sub_help_cache: dict[str, str] = {}
    discovered_subs: dict[str, list[str]] = {}
    for parent in ("pico", "media", "a100", "diag", "10g", "burn", "burnstate"):
        _, out = run_cimp_cli(repo, [parent, "--help"])
        sub_help_cache[parent] = out
        discovered_subs[parent] = parse_choices_from_help(out)

    # cimp mem dispatches run/topo in cimp_mem.py and plan/diag-snippet/compare in badblk_plan.py.
    _, mem_help = run_cimp_cli(repo, ["mem", "--help"])
    sub_help_cache["mem"] = mem_help
    mem_subs: list[str] = []
    for candidate in ("run", "topo", "plan", "diag-snippet", "compare"):
        rc_s, out_s = run_cimp_cli(repo, ["mem", candidate, "--help"])
        if rc_s == 0 and ("usage:" in out_s.lower() or "cimp mem" in out_s.lower()):
            mem_subs.append(candidate)
    discovered_subs["mem"] = mem_subs

    # Check cimp mem --help description lists run, topo, compare (normalize argparse line wraps).
    mem_help_norm = re.sub(r"\s+", " ", mem_help)
    mem_help_missing = [s for s in ("run", "topo", "compare") if s in mem_subs and f"mem {s}" not in mem_help_norm]
    if mem_help_missing:
        findings.append(Finding(
            "WARN", "CLI-HELP-MEM", "tools/mem/badblk_plan.py",
            f"`./cimp mem --help` summary omits live subcommands: {', '.join(mem_help_missing)}",
        ))
    else:
        findings.append(Finding("PASS", "CLI-HELP-MEM", "tools/mem/badblk_plan.py", "`./cimp mem --help` lists all subcommands"))

    # Check key sub-subcommands in docs/CIMP.md (exact `cimp <parent> <sub>` or `<sub_token>` inside section).
    key_sub_checks: dict[str, list[str]] = {
        "mem": ["run", "topo", "plan", "diag-snippet", "compare"],
        "pico": ["status", "list", "verify-uf2", "flash", "fetch", "build", "setup-host"],
        "media": ["test"],
        "a100": ["fetch-kit", "remote-backup", "preflight", "bridge-check", "blackbox", "backup", "flash-vbios", "patch-inforom", "oc-payload", "verify-live"],
        "diag": ["sm-check", "vram-stress", "pramin", "qualify", "blackbox", "bridge"],
        "10g": ["intake", "probe48g", "rir", "plan", "tpc-matrix", "burn", "verify-cold", "a100"],
        "burn": ["check", "status", "arm-check", "run", "verify", "resolve"],
        "burnstate": ["show", "clear-verify", "ack-suspect", "ack-media", "bind-replan", "rebind"],
    }
    for parent, subs in key_sub_checks.items():
        live_sub_set = set(discovered_subs.get(parent, []))
        missing_in_cimp: list[str] = []
        for s in subs:
            if live_sub_set and s not in live_sub_set:
                continue
            # Match either `cimp <parent> <s>` or backticked `<s>` inside docs/CIMP.md when parent has a section.
            full_pat = re.compile(rf"\bcimp\s+{re.escape(parent)}\s+{re.escape(s)}\b")
            tok_pat = re.compile(rf"`{re.escape(s)}`")
            has_parent_section = section_map.get(parent, parent) in cimp_headings
            if not full_pat.search(cimp_md) and not (has_parent_section and tok_pat.search(cimp_md)):
                missing_in_cimp.append(f"{parent} {s}")
        if missing_in_cimp:
            findings.append(Finding(
                "WARN", f"CLI-SUB:{parent}", "docs/CIMP.md",
                f"Live sub-subcommands not documented in docs/CIMP.md: {', '.join(missing_in_cimp)}",
            ))
        else:
            findings.append(Finding(
                "PASS", f"CLI-SUB:{parent}", "docs/CIMP.md",
                f"All {len(subs)} live `cimp {parent}` sub-subcommands covered",
            ))

    # Check README.md CiMP command table coverage for top-level commands.
    readme_table_m = re.search(r"\| Command \| What it is for \|(.*?)\n\n", readme_txt, re.S)
    readme_table = readme_table_m.group(1) if readme_table_m else ""
    table_expected = [c for c in live_cmds if c not in aliases]
    table_missing = [
        c for c in table_expected
        if not re.search(rf"\bcimp\s+{re.escape(c)}\b", readme_table)
    ]
    if table_missing:
        findings.append(Finding(
            "WARN", "CLI-README-TABLE", "README.md",
            f"README.md CiMP command table omits live commands: {', '.join(table_missing)}",
        ))
    else:
        findings.append(Finding("PASS", "CLI-README-TABLE", "README.md", "README.md CiMP command table covers all live commands"))

    # 1d. Check ./cimp --help epilog vs live subcommands.
    epilog_part = help_out.split("options:")[-1] if "options:" in help_out else help_out
    epilog_expected = ("burnstate", "a100", "observe", "media", "pico", "support-bundle", "version", "update")
    epilog_missing = [
        c for c in epilog_expected
        if c in live_cmds and not re.search(rf"\bcimp\s+(?:[a-z0-9_-]+\s*/\s*)*{re.escape(c)}\b", epilog_part)
    ]
    if epilog_missing:
        findings.append(Finding(
            "WARN", "CLI-HELP-EPILOG", "tools/cimp/cimp.py",
            f"`./cimp --help` epilog omits live commands: {', '.join(epilog_missing)}",
        ))
    else:
        findings.append(Finding("PASS", "CLI-HELP-EPILOG", "tools/cimp/cimp.py", "`./cimp --help` epilog lists all live commands"))

    return {
        "version": ver_out,
        "live_top_commands": live_cmds,
        "live_subcommands": discovered_subs,
    }


def check_tui_keybindings(
    repo: Path,
    cimp_md: str,
    md_text: dict[Path, str],
    findings: list[Finding],
) -> dict[str, Any]:
    ui_path = repo / "tools" / "cimp" / "cimp_ui.py"
    tui = extract_live_tui_metadata(ui_path)
    stages_md = split_cimp_stages(cimp_md)

    # Expected key tokens per stage derived from live cimp_ui.py.
    # Third element (optional regex) disambiguates keys that collide with cross-stage mentions.
    stage_checks: dict[int, list[tuple[str, str, str | None]]] = {
        1: [
            ("[T]", "Test", None), ("[F]", "MAC", None), ("[U]", "PicoFW", None), ("[W]", "Update", None),
            ("[P]", "PowerON", None), ("[R]", "Read", None), ("[E]", "ReadExt", None),
            ("[L]", "Load", None), ("[O]", "LiveTemp", None),
        ],
        2: [
            ("[Space]", "Toggle", None), ("[A]", "Core", None), ("[Y]", "Yellow", None),
            ("[R]", "Red/A100", None), ("[X]", "Adv", None), ("[M]", "HBM", None),
            ("[D]", "Kit", r"\[D\].*(?:Kit|fetch)|(?:Kit|fetch).*\[D\]"),
            ("[K]", "Backup", r"\[K\].*(?:Backup|Bkup|VBIOS)|(?:Backup|Bkup|VBIOS).*\[K\]"),
        ],
        3: [("[L]", "LockLocal", None), ("[S]", "Lock+Sync", None)],
        4: [
            ("[A]", "SubMode", r"\[A\].*(?:SubMode|sub-?mode|turbo|trough)|SubMode"),
            ("[X]", "Adv", None), ("[U]", "PicoFW", None),
            ("[G]", "Hunt", None), ("[P]", "STOP", None), ("[T]", "Probe", None),
            ("[O]", "LiveTemp", None), ("[V]", "Gate", None),
        ],
        5: [("[R]", "VerifyAll", None), ("[A]", "ArmCheck", None), ("[C]", "Confirm", None), ("[B]", "Burn", None)],
        6: [
            ("[B]", "StepBurn", None),
            ("[A]", "BurnAll", r"\[A\].*BurnAll|BurnAll.*\[A\]"),
            ("[X]", "TestRow1", None),
        ],
        7: [
            ("[C]", "ColdCycle", None),
            ("[F]", "FlashA100", r"\[F\].*(?:Flash|VBIOS|A100)|(?:Flash|VBIOS).*\[F\]"),
            ("[V]", "Verify", None), ("[A]", "AbandonVerify", None), ("[S]", "AckSuspect", None),
            ("[T]", "TestMedia", r"\[T\].*(?:TestMedia|media|decode)|TestMedia"),
            ("[K]", "AckMedia", None), ("[U]", "UsePartial", None), ("[M]", "HBM", None),
            ("[D]", "Diag", r"\[D\].*(?:Diag|SM/BF16|qualify)|Diag"),
        ],
    }

    for s_num, specs in stage_checks.items():
        s_txt = stages_md.get(s_num, "")
        missing: list[str] = []
        for k, lbl, ctx_pat in specs:
            if ctx_pat:
                found = bool(re.search(ctx_pat, s_txt, re.I))
            else:
                found = k in s_txt
            if not found:
                missing.append(f"{k}({lbl})")
        if s_num == 6 and "BURN ALL" not in cimp_md:
            missing.append("BURN ALL(typed)")
        if missing:
            findings.append(Finding(
                "WARN", f"TUI-STAGE{s_num}", "docs/CIMP.md",
                f"Stage {s_num} walkthrough missing live keybinding(s): {', '.join(missing)}",
            ))
        else:
            findings.append(Finding(
                "PASS", f"TUI-STAGE{s_num}", "docs/CIMP.md",
                f"Stage {s_num} walkthrough covers all {len(specs)} live keybindings",
            ))

    # Stage 2 [M] HBM overlay keys check.
    hbm_bar = tui.get("hbm_overlay_bar", "")
    live_hbm_keys = re.findall(r"\[([A-Za-z0-9/]+)\]([A-Za-z0-9/]+)", hbm_bar)
    m_hbm_sec = re.search(r"^### Stage 2 `\[M\]` HBM Overlay.*?(?=^##|\Z)", cimp_md, re.M | re.S)
    hbm_sec_txt = m_hbm_sec.group(0) if m_hbm_sec else ""
    required_hbm = [
        ("[R]", "RunMemtest"), ("[T]", "Topo"), ("[L]", "Log"), ("[A]", "Addr"),
        ("[D]", "Diag"), ("[O]", "Open"), ("[W]", "Save"), ("[B]", "Base"),
        ("[S]", "Snip"), ("[G]", "64/80G"), ("[P]", "Phys"), ("[E]", "Export"), ("[C]", "Clear"),
    ]
    missing_hbm = [f"{k}({lbl})" for k, lbl in required_hbm if k not in hbm_sec_txt]
    if missing_hbm:
        findings.append(Finding(
            "WARN", "TUI-HBM-OVERLAY", "docs/CIMP.md",
            f"Stage 2 [M] HBM overlay section omits live keybinding(s): {', '.join(missing_hbm)}",
        ))
    else:
        findings.append(Finding(
            "PASS", "TUI-HBM-OVERLAY", "docs/CIMP.md",
            f"Stage 2 [M] HBM overlay covers all {len(required_hbm)} live keybindings",
        ))

    # Stage 4 HUNT_MODES count/numbering check (live is 1..6 with 1=adaptive).
    hunt_modes = tui.get("hunt_modes", [])
    live_mode_count = len(hunt_modes)
    first_mode_key = hunt_modes[0]["key"] if hunt_modes else ""
    if live_mode_count == 6 and first_mode_key == "adaptive":
        stale_mode_docs: list[str] = []
        stale_mode_pat = re.compile(
            r"\[1\]\.\.\[5\]|\[1-5\]|keys `1` to `5`|`1` to `5` pick a hunt mode|mode `\[5\]` Attach|`1` slow single-dip"
        )
        for p, txt in md_text.items():
            rel = str(p.relative_to(repo))
            if stale_mode_pat.search(txt):
                stale_mode_docs.append(rel)
        if stale_mode_docs:
            findings.append(Finding(
                "WARN", "TUI-STAGE4-MODES", ", ".join(stale_mode_docs),
                "Docs still describe old Stage 4 modes 1..5 (live cimp_ui.py has 1..6: "
                "1=Adaptive Turbo + [A]SubMode, 2=Slow, 3=Train, 4=Init, 5=Overlap, 6=Watch)",
            ))
        else:
            findings.append(Finding(
                "PASS", "TUI-STAGE4-MODES", "docs/",
                "All docs match live Stage 4 1..6 hunt mode numbering",
            ))

        # Also check cimp_ui.py's own [?] Help overlay parity.
        help_s4 = tui.get("help_stage_keys", {}).get(4, [])
        help_s4_flat = " ".join(f"{k} {v}" for k, v in help_s4)
        if "[1-5]" in help_s4_flat or "[1-6]" not in help_s4_flat:
            findings.append(Finding(
                "WARN", "TUI-INTERNAL-HELP", "tools/cimp/cimp_ui.py",
                "In-app [?] Help overlay for Stage 4 still lists [1-5] (1:Slow..5:Watch) instead of live [1-6] + [A]SubMode/[X]Adv/[U]PicoFW",
            ))
        else:
            findings.append(Finding(
                "PASS", "TUI-INTERNAL-HELP", "tools/cimp/cimp_ui.py",
                "In-app [?] Help overlay matches live Stage 4 [1-6] modes",
            ))

    return {
        "hunt_modes": hunt_modes,
        "adaptive_submodes": tui.get("adaptive_submodes", []),
        "live_hbm_overlay_keys": [f"[{k}]{v}" for k, v in live_hbm_keys],
        "hotkeys_by_stage": tui.get("hotkeys_by_stage", {}),
    }


def check_pins_ifttt_and_accuracy(
    repo: Path,
    md_text: dict[Path, str],
    findings: list[Finding],
) -> dict[str, Any]:
    cb = load_module_from_path(
        "cimp_burn", repo / "tools" / "cimp" / "cimp_burn.py",
        [repo / "tools" / "cimp", repo / "tools" / "burn", repo / "tools"],
    )
    mr = load_module_from_path(
        "mem_runner", repo / "tools" / "mem" / "mem_runner.py",
        [repo / "tools" / "mem", repo / "tools" / "cimp", repo / "tools" / "burn", repo / "tools"],
    )
    live_pin = str(cb.CORE_PIN_TAG).lower()
    mv_ver = str(mr.MEMTEST_VULKAN_VERSION)
    mv_bin_sha = str(mr.MEMTEST_VULKAN_BIN_SHA256).lower()
    mv_arch_sha = str(mr.MEMTEST_VULKAN_ARCHIVE_SHA256).lower()
    live_ifttt = extract_ifttt_codes(repo / "tools" / "mem" / "mem_runner.py")

    # 3a. Stale CORE_PIN_TAG scan across all docs.
    stale_pin_hits: list[str] = []
    burn_pin_rx = re.compile(r"\bburn-([0-9a-f]{8})\b")
    for p, txt in md_text.items():
        rel = str(p.relative_to(repo))
        for sp in KNOWN_STALE_PINS:
            if sp in txt:
                stale_pin_hits.append(f"{rel} (`{sp}`)")
        for m in burn_pin_rx.finditer(txt):
            found_pin = m.group(1).lower()
            if found_pin != live_pin:
                stale_pin_hits.append(f"{rel} (`burn-{found_pin}`)")

    if stale_pin_hits:
        findings.append(Finding(
            "FAIL", "PIN-CORE-STALE", ", ".join(stale_pin_hits),
            f"Stale CORE_PIN_TAG reference(s) found (live CORE_PIN_TAG is `{live_pin}`)",
        ))
    else:
        findings.append(Finding(
            "PASS", "PIN-CORE-STALE", "all *.md",
            f"Zero stale CORE_PIN_TAG references across all docs (live `{live_pin}`)",
        ))

    # Note whether live CORE_PIN_TAG appears anywhere in docs (informational when docs use <pin8>).
    pin_in_docs = [str(p.relative_to(repo)) for p, txt in md_text.items() if live_pin in txt]
    if not pin_in_docs:
        findings.append(Finding(
            "INFO", "PIN-CORE-REF", "docs/CIMP.md",
            f"Live CORE_PIN_TAG `{live_pin}` is not hardcoded in docs (docs/CIMP.md references `<pin8>` dynamically)",
        ))
    else:
        findings.append(Finding(
            "PASS", "PIN-CORE-REF", ", ".join(pin_in_docs),
            f"Live CORE_PIN_TAG `{live_pin}` referenced accurately",
        ))

    # 3b. memtest_vulkan v0.5.0 SHA-256 pin check.
    bad_mv_sha: list[str] = []
    for p, txt in md_text.items():
        rel = str(p.relative_to(repo))
        for m in re.finditer(r"memtest_vulkan", txt, re.I):
            window = txt[max(0, m.start() - 120):min(len(txt), m.end() + 260)]
            for sha_m in re.finditer(r"\b([0-9a-f]{64})\b", window, re.I):
                d = sha_m.group(1).lower()
                if d not in (mv_bin_sha, mv_arch_sha):
                    bad_mv_sha.append(f"{rel} ({d[:16]}...)")
    if bad_mv_sha:
        findings.append(Finding(
            "FAIL", "PIN-MEMTEST-SHA", ", ".join(sorted(set(bad_mv_sha))),
            f"Mismatched memtest_vulkan SHA-256 digest in docs (live bin={mv_bin_sha[:16]}..., arch={mv_arch_sha[:16]}...)",
        ))
    else:
        findings.append(Finding(
            "PASS", "PIN-MEMTEST-SHA", "all *.md",
            f"Zero mismatched memtest_vulkan v{mv_ver} SHA-256 digests",
        ))

    cimp_md = md_text.get((repo / "docs" / "CIMP.md").resolve(), "")
    hbm_md = md_text.get((repo / "docs" / "HBM_BAD_BLOCKS.md").resolve(), "")
    readme_md = md_text.get((repo / "README.md").resolve(), "")
    fuses_md = md_text.get((repo / "docs" / "FUSES.md").resolve(), "")
    wt_md = md_text.get((repo / "docs" / "walkthrough" / "WALKTHROUGH.md").resolve(), "")
    qs_md = md_text.get((repo / "docs" / "walkthrough" / "QUICKSTART.md").resolve(), "")
    mem_readme_md = md_text.get((repo / "tools" / "mem" / "README.md").resolve(), "")

    for rel, txt in (("docs/CIMP.md", cimp_md), ("docs/HBM_BAD_BLOCKS.md", hbm_md)):
        if mv_bin_sha in txt:
            findings.append(Finding(
                "PASS", "PIN-MEMTEST-DOC", rel,
                f"Pinned memtest_vulkan v{mv_ver} ELF SHA-256 present",
            ))
        else:
            findings.append(Finding(
                "WARN", "PIN-MEMTEST-DOC", rel,
                f"Missing pinned memtest_vulkan v{mv_ver} ELF SHA-256 (`{mv_bin_sha}`)",
            ))

    # 3c. Live IFTTT codes in mem_runner.py vs docs/CIMP.md and docs/HBM_BAD_BLOCKS.md.
    missing_canon = [c for c in CANONICAL_IFTTT_CODES if c not in live_ifttt]
    if missing_canon:
        findings.append(Finding(
            "WARN", "IFTTT-CODEBASE", "tools/mem/mem_runner.py",
            f"Expected canonical IFTTT code(s) not found in mem_runner.py: {', '.join(missing_canon)}",
        ))
    else:
        findings.append(Finding(
            "PASS", "IFTTT-CODEBASE", "tools/mem/mem_runner.py",
            f"All {len(CANONICAL_IFTTT_CODES)} canonical IFTTT codes verified live in mem_runner.py",
        ))

    for rel, txt in (("docs/CIMP.md", cimp_md), ("docs/HBM_BAD_BLOCKS.md", hbm_md)):
        missing_codes = [c for c in live_ifttt if c not in txt]
        if missing_codes:
            findings.append(Finding(
                "WARN", "IFTTT-COVERAGE", rel,
                f"Missing {len(missing_codes)}/{len(live_ifttt)} live IFTTT code(s): {', '.join(missing_codes)}",
            ))
        else:
            findings.append(Finding(
                "PASS", "IFTTT-COVERAGE", rel,
                f"All {len(live_ifttt)}/{len(live_ifttt)} live IFTTT codes documented",
            ))

    # 3d. Dangerous / contradictory technical accuracy checks.
    # FAIL: stale GPC0-halting SYS_PIPE formula in docs/CIMP.md or anywhere else.
    bad_syspipe_docs: list[str] = []
    bad_syspipe_rx = re.compile(r"\(OPT_SYS_PIPE_DEFECTIVE\s*\|\s*GPC_DISABLE\)")
    for p, txt in md_text.items():
        if bad_syspipe_rx.search(txt):
            bad_syspipe_docs.append(str(p.relative_to(repo)))
    if bad_syspipe_docs:
        findings.append(Finding(
            "FAIL", "ACCURACY-SYSPIPE-GPC0", ", ".join(bad_syspipe_docs),
            "Doc still states `sys_pipe` targets `(OPT_SYS_PIPE_DEFECTIVE | GPC_DISABLE)` "
            "(v2.2 silicon fix targets `OPT_SYS_PIPE_DEFECTIVE & 0xFF` directly; ORing `GPC_DISABLE` halts GPC0-defective cards at GFW 0x01)",
        ))
    else:
        findings.append(Finding(
            "PASS", "ACCURACY-SYSPIPE-GPC0", "all *.md",
            "Zero stale `(OPT_SYS_PIPE_DEFECTIVE | GPC_DISABLE)` references",
        ))

    # WARN: README.md Shot 1 claims Green+Yellow+Red in one shot, contradicting cimp_plan.py Green-only Pass 1.
    if re.search(r"Shot 1:.*Green core.*Yellow.*Red", readme_md, re.I):
        findings.append(Finding(
            "WARN", "ACCURACY-PASS-SPLIT", "README.md",
            "README.md A100 conversion Shot 1 combines Green + Yellow + Red, but live `cimp_plan.py` enforces Green Core as Pass 1 (cold-verified) before Pass 2 Yellow + Red",
        ))
    else:
        findings.append(Finding(
            "PASS", "ACCURACY-PASS-SPLIT", "README.md",
            "README.md A100 pass ordering aligns with cimp_plan.py",
        ))

    # WARN: docs/FUSES.md claiming CiMP never plans column burns / lab has burned none.
    if "never offers or plans a column burn" in fuses_md or "The lab has burned none." in fuses_md:
        findings.append(Finding(
            "WARN", "ACCURACY-FUSES-RED", "docs/FUSES.md",
            "docs/FUSES.md still claims `The lab has burned none` and `never offers or plans a column burn`, contradicting live `--col-ecc`/`--col-row-remap`/`--col-fp64`/`--col-opengl` and Stage 2 [R]",
        ))
    else:
        findings.append(Finding("PASS", "ACCURACY-FUSES-RED", "docs/FUSES.md", "docs/FUSES.md reflects live Red column-fuse support"))

    # WARN: docs/HBM_BAD_BLOCKS.md claiming HW row remapper is still experimental/unpublished.
    if "row remapping is disabled; community driver and" in hbm_md and "still experimental and not published" in hbm_md:
        findings.append(Finding(
            "WARN", "ACCURACY-HBM-REMAP", "docs/HBM_BAD_BLOCKS.md",
            "Section 4 still claims row remapping patches are experimental/unpublished without documenting native A100 HW ECC + Hardware Row Remapper (`Xid 63`, `RESET_TO_ACTIVATE_HW_REMAP`)",
        ))
    else:
        findings.append(Finding("PASS", "ACCURACY-HBM-REMAP", "docs/HBM_BAD_BLOCKS.md", "docs/HBM_BAD_BLOCKS.md covers native A100 Hardware Row Remapper"))

    # WARN: docs/CIMP.md stale "unproven on silicon" / NVLink "Never offered" / "partial-burn verified".
    cimp_stale_claims: list[str] = []
    if "Extended tier status (unproven on silicon)" in cimp_md:
        cimp_stale_claims.append("Extended tier marked unproven on silicon")
    if "| NVLink Enable | `nvlink` | Red (Locked) | Locked | Never offered" in cimp_md:
        cimp_stale_claims.append("`nvlink` marked Red (Locked) / Never offered (live `--nvlink` is Red opt-in)")
    if "arm-checked and partial-burn verified on silicon" in cimp_md:
        cimp_stale_claims.append("burner still described as `arm-checked and partial-burn verified`")
    if cimp_stale_claims:
        findings.append(Finding(
            "WARN", "ACCURACY-CIMP-STATUS", "docs/CIMP.md",
            "; ".join(cimp_stale_claims),
        ))
    else:
        findings.append(Finding("PASS", "ACCURACY-CIMP-STATUS", "docs/CIMP.md", "docs/CIMP.md tier and verification status is current"))

    # WARN: WALKTHROUGH.md still documents removed Yellow `ENABLE` line.
    if "#### The ENABLE line" in wt_md:
        findings.append(Finding(
            "WARN", "ACCURACY-WT-ENABLE", "docs/walkthrough/WALKTHROUGH.md",
            "Section 7 still documents the removed Yellow `ENABLE ... SWEEP ...` prompt (live Stage 6 uses standard `BURN <n>` + `GO <row>`)",
        ))

    # INFO: README.md internal fleet count mismatch ("all eight" vs "All seven").
    if "all eight 8 GB cards" in readme_md and "All seven now run" in readme_md:
        findings.append(Finding(
            "INFO", "ACCURACY-README-FLEET", "README.md",
            "Intro paragraph mixes `all eight 8 GB cards` (December A100 conversion) with `All seven now run` (November CMP note)",
        ))

    # INFO: README.md Tests section vs live tests/test_*.py files.
    tests_dir = repo / "tests"
    if tests_dir.is_dir():
        live_tests = sorted(p.name for p in tests_dir.glob("test_*.py"))
        missing_tests = [t for t in live_tests if t not in readme_md]
        if missing_tests:
            findings.append(Finding(
                "INFO", "COVERAGE:README-TESTS", "README.md",
                f"Tests section omits {len(missing_tests)}/{len(live_tests)} live test file(s): {', '.join(missing_tests)}",
            ))
        else:
            findings.append(Finding(
                "PASS", "COVERAGE:README-TESTS", "README.md",
                f"All {len(live_tests)} live tests/test_*.py files listed in README.md",
            ))

    # 3e. v2.2 feature coverage matrix across primary docs.
    v22_checks: list[tuple[str, str, str, list[str]]] = [
        ("WARN", "docs/CIMP.md", cimp_md, [
            "cimp mem run", "cimp mem topo", "cimp mem compare", "--temp-driver", "--mock-dmesg",
            "OPT_SYS_PIPE_DISABLE", "RunMemtest", "Topo", "BurnAll", "cimp media", "cimp a100", "cimp support-bundle",
        ]),
        ("WARN", "README.md", readme_md, [
            "cimp mem run", "cimp mem topo", "Hardware Row Remapper", "OPT_SYS_PIPE_DISABLE",
            "cimp a100", "cimp media", "cimp observe", "cimp support-bundle",
        ]),
        ("WARN", "docs/FUSES.md", fuses_md, [
            "OPT_SYS_PIPE_DISABLE", "GPC 0", "STRAP3", "DEVIDA", "DEVIDB",
        ]),
        ("WARN", "docs/HBM_BAD_BLOCKS.md", hbm_md, [
            "cimp mem run", "cimp mem topo", "cimp mem compare", "Hardware Row Remapper",
            "Xid 63", "RESET_TO_ACTIVATE_HW_REMAP", "INSUFFICIENT_EVIDENCE", "--temp-driver",
        ]),
        ("WARN", "tools/mem/README.md", mem_readme_md, [
            "cimp mem run", "cimp mem topo", "cimp mem compare",
        ]),
        ("INFO", "docs/walkthrough/WALKTHROUGH.md", wt_md, [
            "cimp mem run", "cimp mem topo", "cimp media", "cimp pico", "cimp observe", "cimp a100", "cimp support-bundle",
        ]),
        ("INFO", "docs/walkthrough/QUICKSTART.md", qs_md, [
            "cimp mem run", "cimp media", "cimp pico",
        ]),
    ]
    for sev, rel, txt, terms in v22_checks:
        missing = [t for t in terms if t not in txt]
        if missing:
            findings.append(Finding(
                sev, f"COVERAGE:{rel}", rel,
                f"Missing v2.1/v2.2 term(s): {', '.join(missing)}",
            ))
        else:
            findings.append(Finding(
                "PASS", f"COVERAGE:{rel}", rel,
                f"All {len(terms)} required v2.1/v2.2 terms present",
            ))

    return {
        "core_pin_tag": live_pin,
        "memtest_vulkan_version": mv_ver,
        "memtest_vulkan_bin_sha256": mv_bin_sha,
        "memtest_vulkan_archive_sha256": mv_arch_sha,
        "live_ifttt_codes": live_ifttt,
    }


def check_links_and_assets(
    repo: Path,
    all_md_files: list[Path],
    md_text: dict[Path, str],
    findings: list[Finding],
) -> dict[str, Any]:
    anchors_by_file: dict[Path, set[str]] = {}
    for p in all_md_files:
        txt = md_text[p]
        anchors = set(re.findall(r'<a\s+(?:id|name)="([^"]+)"', txt))
        cnt: collections.Counter[str] = collections.Counter()
        no_code = strip_fenced_code_blocks(txt)
        for h in re.findall(r"^#{1,6}\s+(.+)$", no_code, re.M):
            s = slugify(h)
            n = cnt[s]
            cnt[s] += 1
            anchors.add(s if n == 0 else f"{s}-{n}")
        anchors_by_file[p] = anchors

    referenced_imgs: set[Path] = set()
    local_links_checked = 0
    external_links_skipped = 0
    broken_links: list[str] = []
    broken_anchors: list[str] = []
    img_exts = {".png", ".jpg", ".jpeg", ".webp", ".svg"}

    link_rx = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(([^)]+)\)")
    for p in all_md_files:
        rel = str(p.relative_to(repo))
        no_code = strip_fenced_code_blocks(md_text[p])
        for m in link_rx.finditer(no_code):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            # Strip optional Markdown link title ("title" or 'title') and angle brackets.
            if raw_target.startswith("<") and ">" in raw_target:
                url = raw_target[1:raw_target.index(">")].strip()
            else:
                url = raw_target.split()[0].strip()
            if re.match(r"^(?:https?:|mailto:|data:)", url, re.I):
                external_links_skipped += 1
                continue
            local_links_checked += 1
            path_part, _, frag = url.partition("#")
            if path_part:
                target = (p.parent / path_part).resolve()
                if not target.exists():
                    broken_links.append(f"{rel} -> `{url}`")
                    continue
                if target.suffix.lower() in img_exts:
                    referenced_imgs.add(target)
                anchor_file = target
            else:
                anchor_file = p
            if frag and anchor_file in anchors_by_file and frag not in anchors_by_file[anchor_file]:
                broken_anchors.append(f"{rel} -> `{url}`")

    if broken_links:
        for bl in broken_links:
            findings.append(Finding("FAIL", "BROKEN-LINK", bl.split(" -> ")[0], f"Missing target {bl}"))
    else:
        findings.append(Finding(
            "PASS", "LINKS", f"{len(all_md_files)} *.md files",
            f"All {local_links_checked} local Markdown links resolve cleanly (0 broken targets; {external_links_skipped} external URL(s) skipped offline)",
        ))

    if broken_anchors:
        for ba in broken_anchors:
            findings.append(Finding("WARN", "BROKEN-ANCHOR", ba.split(" -> ")[0], f"Missing heading/HTML anchor {ba}"))
    else:
        findings.append(Finding(
            "PASS", "ANCHORS", f"{len(all_md_files)} *.md files",
            "All relative heading and HTML anchors resolve cleanly (0 broken anchors)",
        ))

    skip_dirs = {".git", ".pytest_cache", "__pycache__", "node_modules"}
    all_pngs = {
        p.resolve() for p in repo.rglob("*.png")
        if not any(part in skip_dirs for part in p.relative_to(repo).parts)
    }
    unreferenced = sorted(str(p.relative_to(repo)) for p in (all_pngs - referenced_imgs))
    if unreferenced:
        findings.append(Finding(
            "INFO", "UNREFERENCED-PNG", ", ".join(unreferenced[:5]),
            f"{len(unreferenced)} PNG file(s) not referenced from any Markdown file: {', '.join(unreferenced)}",
        ))
    else:
        findings.append(Finding(
            "PASS", "ASSETS-PNG", "docs/",
            f"All {len(all_pngs)} PNG files are referenced from Markdown docs",
        ))

    return {
        "markdown_files_checked": len(all_md_files),
        "local_links_checked": local_links_checked,
        "external_links_skipped": external_links_skipped,
        "links_total": local_links_checked + external_links_skipped,
        "broken_links": len(broken_links),
        "broken_anchors": len(broken_anchors),
        "pngs_on_disk": len(all_pngs),
        "pngs_referenced": len(referenced_imgs & all_pngs),
        "pngs_unreferenced": unreferenced,
    }


def _valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(x) <= 255 for x in parts)
    except ValueError:
        return False


def check_hygiene(
    repo: Path,
    all_md_files: list[Path],
    md_text: dict[Path, str],
    findings: list[Finding],
) -> dict[str, int]:
    # Build internal-path literals dynamically so this checker stays public-repo clean.
    internal_lab = "/".join(("", "root", "lab", ""))
    internal_nas = "/".join(("", "mnt", "nas"))
    rfc1918_rx = re.compile(
        r"(?<![\d.])(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])"
    )
    serial_rx = re.compile(r"\b132\d{10}\b")
    dash_rx = re.compile(r"[\u2014\u2013]")

    hit_counts: dict[str, int] = {
        "gpu_serial": 0,
        "private_lan_ip": 0,
        "internal_path": 0,
        "em_en_dash": 0,
    }

    for p in all_md_files:
        rel = str(p.relative_to(repo))
        for lineno, line in enumerate(md_text[p].splitlines(), 1):
            if serial_rx.search(line):
                hit_counts["gpu_serial"] += 1
                findings.append(Finding("FAIL", "HYGIENE:gpu_serial", f"{rel}:{lineno}", "Matched 13-digit NVIDIA GPU serial pattern"))
            for m in rfc1918_rx.finditer(line):
                if _valid_ipv4(m.group(0)):
                    hit_counts["private_lan_ip"] += 1
                    findings.append(Finding("FAIL", "HYGIENE:private_lan_ip", f"{rel}:{lineno}", f"Matched private LAN IP `{m.group(0)}`"))
            if internal_lab in line or internal_nas in line:
                hit_counts["internal_path"] += 1
                findings.append(Finding("FAIL", "HYGIENE:internal_path", f"{rel}:{lineno}", "Matched internal lab/NAS filesystem path"))
            if dash_rx.search(line):
                hit_counts["em_en_dash"] += 1
                findings.append(Finding("FAIL", "HYGIENE:em_en_dash", f"{rel}:{lineno}", "Contains Unicode em dash or en dash"))

    total_hits = sum(hit_counts.values())
    if total_hits == 0:
        findings.append(Finding(
            "PASS", "HYGIENE", f"{len(all_md_files)} *.md files",
            "0 hygiene hits (no GPU serials, private LAN IPs, internal lab paths, or em/en dashes)",
        ))
    return hit_counts


def check_git_freshness(
    repo: Path,
    primary_docs: list[Path],
    findings: list[Finding],
    disable_git: bool = False,
) -> list[dict[str, Any]]:
    if disable_git or not (repo / ".git").exists():
        findings.append(Finding("INFO", "FRESHNESS", str(repo), "Git history unavailable or --no-git set; skipped staleness check"))
        return []

    def git_out(args: list[str]) -> str:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""

    rows: list[dict[str, Any]] = []
    tracked_list = sorted(set(
        [str(p.relative_to(repo)) for p in primary_docs] + list(DOC_SUBSYSTEMS.keys())
    ))

    stale_warn_docs: list[str] = []
    for rel in tracked_list:
        if not (repo / rel).is_file():
            continue
        doc_full_sha = git_out(["log", "-1", "--format=%H", "--", rel])
        doc_short = git_out(["log", "-1", "--format=%h", "--", rel])
        doc_date = git_out(["log", "-1", "--format=%ci", "--", rel])
        doc_subj = git_out(["log", "-1", "--format=%s", "--", rel])
        subs = list(DOC_SUBSYSTEMS.get(rel, ()))
        behind: int | None = None
        sub_short = ""
        sub_date = ""
        if subs and doc_full_sha:
            cnt_s = git_out(["rev-list", "--count", f"{doc_full_sha}..HEAD", "--", *subs])
            behind = int(cnt_s) if cnt_s.isdigit() else None
            sub_short = git_out(["log", "-1", "--format=%h", "--", *subs])
            sub_date = git_out(["log", "-1", "--format=%ci", "--", *subs])
            if behind is not None and behind >= STALE_WARN_COMMITS:
                stale_warn_docs.append(f"{rel} ({behind} commits behind {', '.join(subs)})")
        rows.append({
            "doc": rel,
            "doc_sha": doc_short,
            "doc_date": doc_date,
            "doc_subject": doc_subj,
            "subsystems": subs,
            "subsystem_sha": sub_short,
            "subsystem_date": sub_date,
            "subsystem_commits_behind": behind,
        })

    if stale_warn_docs:
        findings.append(Finding(
            "INFO", "FRESHNESS-LAG", "subsystem-mapped docs",
            f"{len(stale_warn_docs)} doc(s) trail their subsystem by >= {STALE_WARN_COMMITS} commits: "
            + "; ".join(stale_warn_docs),
        ))
    else:
        findings.append(Finding(
            "PASS", "FRESHNESS-LAG", "subsystem-mapped docs",
            f"All mapped docs are within {STALE_WARN_COMMITS} commits of their subsystem",
        ))
    return rows


def run_audit(repo: Path, disable_git: bool = False) -> dict[str, Any]:
    cimp_py = repo / "tools" / "cimp" / "cimp.py"
    if not cimp_py.is_file():
        raise FileNotFoundError(f"Not a CiMP repository (missing {cimp_py})")

    primary_docs, all_md_files = collect_markdown_files(repo)
    md_text = {p: p.read_text(encoding="utf-8", errors="replace") for p in all_md_files}
    readme_txt = md_text.get((repo / "README.md").resolve(), "")
    cimp_md = md_text.get((repo / "docs" / "CIMP.md").resolve(), "")

    findings: list[Finding] = []
    cli_info = check_cli_coverage(repo, readme_txt, cimp_md, findings)
    tui_info = check_tui_keybindings(repo, cimp_md, md_text, findings)
    pin_info = check_pins_ifttt_and_accuracy(repo, md_text, findings)
    link_info = check_links_and_assets(repo, all_md_files, md_text, findings)
    hygiene_info = check_hygiene(repo, all_md_files, md_text, findings)
    freshness_rows = check_git_freshness(repo, primary_docs, findings, disable_git=disable_git)

    counts = {
        "pass": sum(1 for f in findings if f.severity == "PASS"),
        "info": sum(1 for f in findings if f.severity == "INFO"),
        "warn": sum(1 for f in findings if f.severity == "WARN"),
        "fail": sum(1 for f in findings if f.severity == "FAIL"),
    }

    head_sha = ""
    if not disable_git and (repo / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
        )
        if proc.returncode == 0:
            head_sha = proc.stdout.strip()

    return {
        "version": cli_info["version"],
        "repo": str(repo),
        "head_sha": head_sha,
        "counts": counts,
        "cli": cli_info,
        "tui": tui_info,
        "pins_and_ifttt": pin_info,
        "links_and_assets": link_info,
        "hygiene": hygiene_info,
        "freshness": freshness_rows,
        "findings": [f.to_dict() for f in findings],
    }


def print_human_report(report: dict[str, Any], quiet: bool = False) -> None:
    counts = report["counts"]
    cli = report["cli"]
    pins = report["pins_and_ifttt"]
    links = report["links_and_assets"]

    print(f"=== CiMP DOC CURRENCY & INTEGRITY CHECK ({report['version']}) ===")
    print(f"Repo: {report['repo']} (HEAD: {report['head_sha'] or 'n/a'})")
    print(
        f"Markdown files: {links['markdown_files_checked']} | "
        f"Links: {links['local_links_checked']} local verified "
        f"(broken: {links['broken_links']}, anchors: {links['broken_anchors']}; "
        f"{links['external_links_skipped']} external skipped) | "
        f"PNGs: {links['pngs_on_disk']} (ref: {links['pngs_referenced']}, unref: {len(links['pngs_unreferenced'])})"
    )
    print(
        f"CORE_PIN_TAG: {pins['core_pin_tag']} | "
        f"memtest_vulkan v{pins['memtest_vulkan_version']} SHA-256: {pins['memtest_vulkan_bin_sha256'][:16]}... | "
        f"IFTTT codes: {len(pins['live_ifttt_codes'])}"
    )
    print(f"Live top-level CLI ({len(cli['live_top_commands'])}): {', '.join(cli['live_top_commands'])}")
    print(
        f"Summary: PASS={counts['pass']}  WARN={counts['warn']}  FAIL={counts['fail']}  INFO={counts['info']}"
    )

    if not quiet and report["freshness"]:
        print("\n=== DOC FRESHNESS VS SUBSYSTEM COMMITS ===")
        for r in report["freshness"]:
            lag = f"behind={r['subsystem_commits_behind']}" if r["subsystem_commits_behind"] is not None else "n/a"
            date_s = (r["doc_date"] or "")[:19]
            subj = (r["doc_subject"] or "")[:55]
            print(f"  {r['doc']:34s} | {r['doc_sha'] or '-------':7s} {date_s:19s} | {lag:11s} | {subj}")

    print("\n=== FINDINGS ===")
    for sev in ("FAIL", "WARN", "INFO", "PASS"):
        if quiet and sev == "PASS":
            continue
        grp = [f for f in report["findings"] if f["severity"] == sev]
        if not grp:
            continue
        print(f"[{sev}] ({len(grp)}):")
        for f in grp:
            print(f"  - {f['category']} ({f['target']}): {f['detail']}")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="check_docs.py",
        description="CiMP documentation currency, accuracy, link, asset, and public-hygiene checker.",
    )
    ap.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Path to CiMP repository root (default: auto-detected from script location or cwd).",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output to stdout.",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on any WARN finding in addition to FAIL findings.",
    )
    ap.add_argument(
        "--no-git",
        action="store_true",
        help="Skip git log freshness and subsystem staleness queries.",
    )
    ap.add_argument(
        "--quiet",
        action="store_true",
        help="Omit PASS details and freshness table in human-readable output.",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    repo = (args.repo or default_repo_path()).resolve()
    try:
        report = run_audit(repo, disable_git=args.no_git)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    counts = report["counts"]
    exit_code = 1 if (counts["fail"] > 0 or (args.strict and counts["warn"] > 0)) else 0
    report["exit_code"] = exit_code

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report, quiet=args.quiet)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
