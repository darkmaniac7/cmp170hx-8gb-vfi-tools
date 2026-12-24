# 10 GB CMP 170HX Software AIO & Post-Unlock Diagnostics (`cimp 10g`, `cimp diag`)

CiMP includes two standalone, stdlib-only tool suites alongside the 8 GB VFI glitch core:

1. **`cimp diag`** (`tools/cimp/cimp_diag.py`): post-unlock GA100 diagnostics that work on **both** 8 GB (`0x20C2` / `0x20B5`)
   and 10 GB (`0x2082` / `0x20F1`) cards.
2. **`cimp 10g`** (`tools/cimp/cimp_10g.py`): software-only 10 GB CMP 170HX (`0x2082`) intake, volatile diagnostic stack probing,
   RIR DSOV unlock, strict-order FF and column fuse burning, and two-pass A100-PCIE-40GB (`0x20F1`, HPE `92.00.90.00.08`) conversion.

The 10 GB engine (`tools/ten_gb/`) and CUDA/C diagnostic helpers (`tools/diag/`) are adapted from
[`mattbelli/cmpctl`](https://github.com/mattbelli/cmpctl) under the MIT License (`tools/ten_gb/LICENSE-cmpctl`).
The optional read-only Linux kernel module `tools/diag/gpcprobe/gpcprobe.c` is licensed separately under
**GPL-2.0** (`SPDX-License-Identifier: GPL-2.0`, full license text in `tools/diag/gpcprobe/LICENSE`),
adapted from `matstatman/gpcprobe` (see `tools/diag/gpcprobe/README.md`).

## Unified Auto-Detecting TUI (`./cimp start`, 8 GB & 10 GB)

`./cimp start` supports both 8 GB (`0x20C2` / `0x20B5`, Pico voltage glitch) and 10 GB (`0x2082` / `0x20F1`, software RIR, no Pico needed) workflows from one entrypoint (`tools/cimp/cimp_10g_ui.py`):

- **Automatic local detection (`--mode auto`, default):** When no remote `bench_host` is configured and no 8 GB-only flags (`--snapshot`, `--plan`, `--hunt-plan`, or explicit `--stage`) are passed, `./cimp start` performs a read-only `/sys/bus/pci/devices` scan for GA100 PCI IDs (`0x2082`, `0x20F1`, `0x20C2`, `0x20B5`).
  - If only 10 GB family cards (`0x2082` / `0x20F1`) are present locally, `./cimp start` launches directly into the 6-stage **10 GB Software AIO TUI** with no Pico or Auto-Hunt stages.
  - If both 8 GB and 10 GB cards are present, Stage 1 displays a mixed-bench callout and lets you switch cleanly between modes with `[0]` (10 GB Software AIO) and `[8]` (8 GB Pico VFI).
- **Remote SSH bench detection:** When a remote `bench_host` is configured, running Stage 1 `[T]` (`config --test`) detects seated GA100 GPUs over SSH, marks the Pico port check `SKIP` (non-failing) when only 10 GB cards are present, and surfaces `[0]` to switch into the 6-stage 10 GB TUI targeting that remote bench (if `bench_user` is non-root, passwordless `sudo -n` is required for remote refresh/BAR0 commands; refresh fails closed rather than falling back to a non-root workspace).
- **Explicit mode flags:** `./cimp start --mode 10g [--state-dir <DIR>] [--summary]` or `./cimp start --mode 8g`.
- **6-stage 10 GB TUI flow:** `[1:Intake] > [2:RIR Unlock] > [3:TPC & Plan] > [4:Burn OTP] > [5:A100 Flash] > [6:Verify & Diag]`. Every destructive operation suspends curses (deferring parent `SIGINT`/`SIGTERM`/`SIGHUP` so Ctrl-C never kills a child burner mid-row), takes the controller lock on remote benches, and invokes `cimp_10g.py` or `cimp_diag.py` under `python3 -I` on the live interactive TTY so hardware locks, host-global holds/in-progress markers/pending cold-verify gates, and exact typed confirmations are always enforced (never passing `--non-interactive-confirm`). Cold cycling (`[C]` and `cimp cycle`) refuses with `DO NOT COLD-BOOT` whenever a 10 GB hold or burn-in-progress marker is active; Stage 5 flash/InfoROM refuses while a hold or Pass-1 cold verify is owed.

### Illustrated 6-Stage 10 GB TUI Walkthrough

| Stage 1: Auto-Detect & 10 GB Intake (No Pico) | Stage 2: Software RIR DSOV Unlock (Row 0 Dry-Run) |
|---|---|
| ![Stage 1 Unified Auto-Detect and 10 GB Intake](walkthrough/img/11-unified-10g-diag/11-unified-10g-01-intake.png) | ![Stage 2 10 GB Software RIR Unlock](walkthrough/img/11-unified-10g-diag/11-unified-10g-02-rir-unlock.png) |

| Stage 3: Strict-Order Pass 1 / Pass 2 Planner | Stage 3 `[M]`: Interactive 8x8 GPC / TPC Matrix |
|---|---|
| ![Stage 3 Strict-Order 10 GB Fuse Planner](walkthrough/img/11-unified-10g-diag/11-unified-10g-03-tpc-plan.png) | ![Stage 3 Interactive 8x8 GPC TPC Matrix Editor](walkthrough/img/11-unified-10g-diag/11-unified-10g-04-tpc-matrix.png) |

| Stage 5: BDF-Pinned HPE A100-PCIE-40GB Flash & InfoROM | Stage 6: Post-Conversion Qualification (`cimp diag`) |
|---|---|
| ![Stage 5 HPE A100-PCIE-40GB VBIOS Flash and InfoROM](walkthrough/img/11-unified-10g-diag/11-unified-10g-05-a100-flash.png) | ![Stage 6 Post-Conversion Qualification Report](walkthrough/img/11-unified-10g-diag/11-unified-10g-06-verify-diag.png) |

## Post-Unlock Diagnostics (`cimp diag`, 8 GB & 10 GB)

| Command | Purpose |
|---|---|
| `./cimp diag sm-check (--bdf <BDF> \| --gpu N \| --all) [--iters 3] [--snapshot <snap.json>]` | Compiles and runs `tools/diag/sm_health_check.cu` under `CUDA_DEVICE_ORDER=PCI_BUS_ID` (UUID-pinned to ordinal 0 with BDF verification when `--bdf`/`--gpu` is used, refusing implicit multi-GPU runs; `--all` intersects caller `CUDA_VISIBLE_DEVICES`, accepting numeric indices only when `CUDA_DEVICE_ORDER=PCI_BUS_ID` is set and requiring GPU UUIDs otherwise). Strictly verifies nested SM and subpartition coverage, fault count, pass flag, and exit code (`0` only), and emits advisory `%smid -> candidate (GPC, TPC)` mappings when `--snapshot` is passed (supporting both 10 GB intakes and real 8 GB `vfi_snap` dict-of-lists `per_gpc` snapshots). |
| `./cimp diag vram-stress (--bdf <BDF> \| --gpu N) [--fraction 0.94] [--passes 2]` | Compiles and runs `tools/diag/vram_stress.cu` (`<gpu> <fraction> <passes>`, `0.05..0.98`, UUID-pinned with BDF verification when `--bdf` is used; refuses implicit GPU 0 runs) allocating 512 MiB chunks across free VRAM for 3 address-salted 64-bit patterns plus a checked 64 MiB pinned H2D/D2H Copy Engine check. Fails closed on non-zero `errors`, `sm_errors`, `ce_errors`, BDF mismatch, or non-zero exit status. |
| `./cimp diag pramin --bdf <BDF> [--sweep-mib 64]` | Compiles and runs pure-C `tools/diag/pramin_probe.c` for a driverless L2-evicting BAR0 PRAMIN sweep (`52..512 MiB`). Enforces `require_driverless` (including `nova_core` and `driver_override`), shared `hardware_lock`, GA100 `PMC_BOOT_0` verification, and an in-binary fail-closed sysfs driver re-check immediately before writing BAR0. |
| `./cimp diag qualify [--gpu N \| --bdf <BDF> \| --all \| --all-gpus] [--skip-vram] [--vram-fraction 0.94] [--idle-settle S] [--min-pcie-gen 3] [--min-pcie-width 4] [--allow-ecc-disabled] [--allow-partial-vram] [--allow-unverified-sm-count] [--snapshot <snap.json>] [--remediate --swiff-verified-receipt <json>]` | Unified qualification gate held under `/run/lock/vfi-burn.lock`, filtering to GA100 devices by default (including explicit `--gpu`/`--bdf` unless `--all-gpus` is set), isolating both `sm_health_check` and `vram_stress` to each target GPU via `CUDA_VISIBLE_DEVICES=<UUID>` + ordinal 0 + BDF verification (and intersecting caller `CUDA_VISIBLE_DEVICES` on `sm-check --all`, `qualify --all`, and bare `qualify`, accepting numeric indices only when `CUDA_DEVICE_ORDER=PCI_BUS_ID` is set and requiring GPU UUIDs otherwise), capturing `dmesg` Xid baseline before SM testing and matching new Xids by monotonic timestamp or ordered suffix/prefix alignment, applying fixed per-model idle limits with zero thermal inflation (40 GB: P8 48/60 W, P0 52/60 W; 80 GB: P8 60/75 W, P0 68/75 W; CMP: P8 48/60 W, P0 info 55/75 W; `--idle-settle S` waits up to S seconds for warm GPUs to cool below 50 C and records temperature), verifying exact SM count against a post-burn `--snapshot` or the card's own ECID cold-verify record, verifying memory floor and minimum observed pre/post/AER PCIe link speed/width plus `LnkCap` against `--min-pcie-gen` and `--min-pcie-width` (configurable via `diag_min_pcie_gen`, `diag_min_pcie_width`, `diag_idle_settle_s`), enforcing a 50 percent VRAM coverage floor, failing native A100 cards with ECC disabled, failing closed on post-stress `nvidia-smi` refresh or missing/`[N/A]` remap rows, and verifying PCIe AER (`lspci -vv`). Remediation targets one GPU at a time, requires live ECID confirmation and a validated SW-IFF receipt matching actual failing candidates, builds a true TPC-only FF plan first, and persists `manual_exclude_tpcs` only after planning succeeds. Also reachable in Stage 7 via `[D]` (forwarding `--idle-settle`, `--min-pcie-gen`, `--min-pcie-width`, and the verified post-burn snapshot). |
| `./cimp diag blackbox (--rom <file.rom> \| --bdf <BDF>)` | Read-only InfoROM Blackbox decoder (`BBX`/`DEM`/`OMS`/`EEN`/`ECC`/`RPR`/`IMG` + JFS records across all standard zlib stream headers, matching strict NVIDIA `900-XXXXX-XXXX-XXX` board part numbers without absorbing adjacent serials). Also available as `./cimp a100 blackbox`. |
| `./cimp diag bridge --bdf <BDF> [--repair --yes \| --restore-lnkctl2 [HEX] --yes]` | Inspects upstream PCIe bridge `MEM32`/`PREF64` windows and Gen1 `LnkCtl2` clamp before `nvflashk` (saving original `LnkCtl2`), or restores `LnkCtl2` after flashing (refusing Gen1/poisoned values). Also available as `./cimp a100 bridge-check`. |

## 10 GB CMP 170HX (`0x2082`) Software AIO (`cimp 10g`)

Workspace intakes, plans, backups, and `0600` fsynced journals live under `${XDG_CONFIG_HOME:-~/.config}/cimp/ten-gb` (override with `--state-dir` or `CIMP_CONFIG_DIR`).
Host-global safety state lives under operator-owned `0700` `/var/lib/cimp/` (holds in `holds/`, burn-in-progress crash markers in `in_progress/`, pending cold-verify gates in `pending_verify/`, crash-resilient mirrored journals in `journals/`, pre-burn recovery baselines in `recovery/`, volatile probe taint in `taint/`, Pass-1 cold-verify receipts in `pass1_receipts/`, VBIOS flash boot markers in `vbios_flash/`, and saved manual exclusions plus authorized `--ignore-saved-exclusions` plan bindings in `manual_exclusions/`), independent of `HOME`, `--state-dir`, and environment variables, opened with `O_NOFOLLOW` and failing closed on empty, corrupt, or unreadable files.
Hardware locks share `/run/lock/vfi-burn.lock` with CiMP's 8 GB core and InfoROM path across the entire span of intake, RIR open-plm/burn, FF/column burn, VBIOS flash, and InfoROM provisioning (opened with `O_NOFOLLOW`, ownership verification, and no production environment overrides).
CiMP's 8 GB VFI frozen core (`tools/burn/*`, `tools/fuseplan/*`) is untouched.

### Workflow

1. **Driverless intake and 40/48 GiB binning:**
   ```sh
   ./cimp 10g intake --bdf 0000:01:00.0
   ```
   Captures a two-pass 512+8-row fuse dump, ECID, RIR slot usage, `(1,1)` `b29` ECC-lock status, and 6-stack HBM / `ROP_L2_CP`
   topology (`48G FULL ECC candidate`, `48G split-ECC / PRAMIN probe`, or `40G max`). Refuses intake if either host-global
   volatile taint is active or live silicon `EN_SW_OVERRIDE` / `IFF_SW_FUSING` / custom `IFF_RECORD` registers are set.
   Add `--live-peek` when `nvidia.ko` + `/dev/gpcprobe` are loaded for read-only inspection (build and load with `make -C tools/diag/gpcprobe && sudo insmod tools/diag/gpcprobe/gpcprobe.ko`; see `tools/diag/gpcprobe/README.md`).

2. **Software RIR DSOV unlock (10 GB `0x2082` only):**
   ```sh
   ./cimp 10g rir open-plm --bdf 0000:01:00.0 --execute
   ./cimp 10g rir burn --bdf 0000:01:00.0 --yes-burn
   ```
   Strictly allow-lists stock `0x2082` everywhere (`open-plm`, `plan`, and `burn` refuse `0x20C2`, `0x20B5`, and `0x20F1`).
   Uses the lab-proven `ga100_rir.c` direct write (`FUSEADDR == 0`, requiring blank RIR row 0 `0x00000000`
   for `0x00950015`; non-zero RIR rows are refused until proven on hardware), holds `/run/lock/vfi-burn.lock`
   across both `open-plm` and `burn`, records a host-global burn-in-progress marker before writing, and engages
   a host-global ECID hold on any readback error or stray write. Dry-run never loads `gpu_unlock.ko`. Perform a full S5/AC cold power cycle so `DSOV=0` latches, then run a fresh intake to clear the RIR gate and refresh the saved snapshot:
   ```sh
   ./cimp 10g intake --bdf 0000:01:00.0
   ```

3. **Optional volatile diagnostic stack probe (zero OTP writes, diagnostic only):**
   ```sh
   ./cimp 10g probe48g screen
   ./cimp 10g probe48g run --bdf 0000:01:00.0 --fbp-mask 0x000 --execute
   ```
   Refuses cards already flashed to A100 VBIOS (`0x20F1`/`0x20B5` or non-CMP subsystem IDs). Records a host-global boot taint
   before touching BAR0, triggers strict GPU-only PCIe FLR (restoring `reset_method` afterwards), verifies live `STATUS_OPT_FBP`
   and `FBPA_NUM_ACTIVE`, and runs a diagnostic PRAMIN sweep. A cold power cycle is required before any subsequent intake, plan,
   or burn. Permanent unmasking of factory-defective FBPs is disabled in this build (`--48g` is only allowed on clean dies
   with `OPT_FBP_DEFECTIVE == 0x000`).

4. **Strict-order two-pass A100-PCIE-40GB (`0x20F1`) conversion:**
   - **Pass 1 (FF + `DEVIDA`/`DEVIDB=0x20F1`, zero columns):**
     ```sh
     ./cimp 10g plan --ecid <ECID> --pass 1
     ./cimp 10g burn --bdf 0000:01:00.0 --plan <plan.json> --yes-burn
     ```
     Pass 1 writes FF records (`C2/39` bit 1 preserved, NVLink opt-in via `--nvlink`) with `DEVIDA`/`DEVIDB=0x20F1` dead last
     and zero column writes. Arming follows `ffmacro.py` (`EN_SW_OVERRIDE=1` -> `CMD_SENSE_CTRL` with 0.2 s settle ->
     `SBFE=0` -> `WR_SECURE=0`) and verifies all armed registers including `PMC_BOOT_0`. Cold-cycle and run:
     ```sh
     ./cimp 10g verify-cold --bdf 0000:01:00.0 --plan <plan.json>
     ```
     Passing cold verification records a host-global Pass-1 cold-verify receipt in `/var/lib/cimp/pass1_receipts/`.
   - **Flash HPE A100-PCIE-40GB VBIOS (`92.00.90.00.08`), cold-cycle, fresh intake, then InfoROM IMG (`EEN OFF`):**
     ```sh
     ./cimp 10g a100 preflight --bdf 0000:01:00.0 --rom 92.00.90.00.08.rom
     ./cimp 10g a100 bridge --bdf 0000:01:00.0 --repair --yes
     ./cimp 10g a100 flash --bdf 0000:01:00.0 --rom 92.00.90.00.08.rom --execute
     ./cimp 10g a100 bridge --bdf 0000:01:00.0 --restore-lnkctl2 --yes
     # Full S5/AC cold power cycle onto signed A100 VBIOS (subsys=0x145F, GFW=0x3FF), then:
     ./cimp 10g intake --bdf 0000:01:00.0
     ./cimp 10g a100 inforom --bdf 0000:01:00.0 --match-img-ids --no-ecc --execute
     ```
     `a100 flash` backs up stock VBIOS via BAR0 `NV_PROM` (zero Falcon touch), resolves and verifies the `nvflashk --list`
     adapter index by normalized BDF (failing closed on missing/duplicate BDFs, missing device IDs, or `--index` mismatch),
     executes single-op `nvflashk -6` interactively, and records the flash boot ID in `/var/lib/cimp/vbios_flash/`.
     Cold-cycle onto the A100 VBIOS (`subsys=0x145F`, `GFW=0x3FF`) before running `a100 inforom --execute` (same-boot InfoROM
     writes after `a100 flash` are refused) and run a fresh `cimp 10g intake --bdf 0000:01:00.0` so Pass 2 planning sees the
     booted A100 subsystem and `GFW_BOOT`.
   - **Pass 2 (guarded single-bit column fuses + InfoROM EEN ON):**
     ```sh
     ./cimp 10g plan --ecid <ECID> --pass 2
     ./cimp 10g burn --bdf 0000:01:00.0 --plan <plan.json> --yes-burn
     ```
     At burn time, `execute_combined_burn` treats the plan file only as a request and re-runs every policy gate from live
     silicon. Permitted column targets strictly match the 8 GB core allow-list (`ecc`, `row_remap`, `fp64` only; control/defect
     rows `0`, `1`, and `16..47` and `r6/r7` bit 29 are statically denied). All three column targets (`ecc`, `row_remap`,
     and `fp64`) are Pass-2 only and require live `DEVIDA == 0x20F1`, live PCI subsystem `0x145F`, exact live
     `GFW_BOOT == 0x000003FF`, and a verified host-global Pass-1 cold-verify receipt bound to the real Pass-1 burn journal
     from an earlier boot. `(1,1)` ECC-locked dies (`r6 b29 OR r7 b29`) automatically skip `ecc` and `row_remap`.
     After one cold cycle and `verify-cold`, enable InfoROM EEN only when OTP rows `6`/`7` bit 28 and live `OPT_ECC_EN` confirm ECC (skip on `(1,1)` ECC-locked dies), then cold-cycle before booting `nvidia-open` for qualification:
     ```sh
     ./cimp 10g verify-cold --bdf 0000:01:00.0 --plan <pass2_plan.json>
     ./cimp 10g a100 inforom --bdf 0000:01:00.0 --execute
     ```
     `a100 inforom` holds `/run/lock/vfi-burn.lock` across its full span, checks host-global holds, taint, live SW-IFF, and
     same-boot `vbios_flash` markers, derives EEN strictly from OTP rows `6`/`7` bit 28 plus live `OPT_ECC_EN == 1` (`--no-ecc`
     keeps EEN off during Pass-1 IMG sync and refuses if EEN is already on; turning active ECC off requires explicit `--disable-ecc`
     with typed `DISABLE ECC <BDF>` confirmation), and refuses EEN ON whenever either `r6/r7` bit 29
     is set, `GFW != 0x000003FF`, or the card is still running stock CMP subsystem `0x1557` (while preserving the proven
     single-session Stage 7 `[F]` flow on 8 GB `0x20B5` cards).

5. **Inspecting or clearing a partial-burn hold:**
   ```sh
   ./cimp 10g clear-hold --ecid <ECID>
   ./cimp 10g clear-hold --ecid <ECID> --reason "verified_rows" --yes-clear-hold
   ```
   Any post-write error, readback mismatch, stray write, or mid-write crash/power loss (detected via unmatched
   `*_program_begin` journal entries or the host-global burn-in-progress marker) blocks subsequent planning and burning
   until inspected and cleared explicitly, and preserves a host-global 512-row recovery baseline under
   `/var/lib/cimp/recovery`. Clean ordered prefixes of an interrupted FF or Pass-2 column burn can be re-planned and
   finished automatically; unexpected or garbled rows are refused at both plan and burn time unless explicitly
   acknowledged with `--acknowledge-partial-recovery --recovery-reason <reason>` (requiring typed `RECOVER <ECID>`
   confirmation and logged into the burn journal). The recovery record clears only when `verify-cold` passes for the
   matching burn.

6. **Post-unlock qualification and safety notes:**
   - Run `./cimp a100 verify-live --local --bdf <BDF>` (auto-sizes sweep to ~90 percent VRAM: 36 GiB on 40 GiB or 43 GiB on 48 GiB; pass `--no-sweep` for quick nvidia-smi/BAR1/ECC checks, and `--expect-sm <N>` / `--state-dir <dir>` / `CIMP_10G_WORKSPACE` or `--allow-unverified-sm` for 0x20F1 SM verification) and `./cimp diag qualify` to verify UUID-pinned SM/BF16 health, calibrated `P8`/`P0` idle power leakage, PCIe link/AER,
     VRAM coverage (at least 50 percent of total VRAM unless `--allow-partial-vram`), post-stress DRAM/SRAM ECC, Row Remapper
     status, and per-BDF `dmesg` Xids.
   - Pure enable-direction plans write child blocks before parent enables; pure disable-direction plans (such as
     `cimp 10g plan --disable-only --exclude-gpc <list>` or rolling back a 48 GiB card to 40 GiB via
     `--disable-only --fbp-mask 0x600`) write parent disables before child blocks and persist explicit GPC/TPC exclusions;
     mixed-direction plans that both enable and disable GPCs or FBPs in one pass are refused so every interrupted prefix
     remains bootable (split into `--disable-only`, burn, cold verify, then `--pass 1` on the next boot).
   - External binaries (`nvflash`, `nvflashk-k4`, `gpu-unlock` packages) and validated A100-PCIE-40GB (`0x20F1`) VBIOS ROMs
     are auto-discovered from `~/.config/cimp/a100-kit`, `~/.config/cimp/ten-gb/` (and `bin/`/`roms/`), or `PATH` and are never bundled in the repository.
   - Stage 6 `[U]` automatically passes `--allow-ecc-disabled` (with an on-screen notice) when verified 512-row intake fuses confirm a `(1,1)` ECC-locked die, while keeping strict ECC enforcement on ECC-capable cards (`remapped_rows` `[N/A]` is only relaxed when ECC is both disabled and explicitly allowed).

### Remote 10 GB bench setup (SSH from a controller)

When running `./cimp start` from a separate controller host against a remote 10 GB bench, configure SSH access and the bench Python interpreter explicitly (no Pico or `/opt/vfi/venv` is required on a 10 GB bench, and CiMP does not silently fall back to another Python interpreter if `bench_py` is missing):

```sh
./cimp config --set bench_host=<bench-ip> --set bench_user=root \
  --set ssh_auth=key --set ssh_key=~/.ssh/id_ed25519 \
  --set bench_py=/usr/bin/python3
./cimp config --test
./cimp start --mode 10g --summary
```

- `ssh_auth=key` and `ssh_key` select the SSH private key for non-interactive remote probes and staged runs (or use `ssh_auth=password` with `sshpass` for interactive password sessions).
- `bench_py` defaults to `/opt/vfi/venv/bin/python` (created by `./cimp pico setup-host` on 8 GB Pico benches). On a fresh 10 GB bench without that venv, set `bench_py=/usr/bin/python3` (or run `./cimp pico setup-host` if you also use the bench for 8 GB cards).
- If `bench_user` is not `root`, the remote account needs passwordless `sudo -n` for BAR0 fuse access and `/var/lib/cimp` safety checks.
- For automated cold power cycles (`./cimp cycle` / Stage 4 `[C]`), also configure `bench_mac` and your IPMI or Wake-on-LAN settings (`./cimp config --test` checks them before any cycle).

### Host-global state, cross-workspace verification, and moving a card between hosts

CiMP stores 10 GB safety state under `/var/lib/cimp/` (mode `0700`, owned by the operator UID):

- `pending_verify/`, `holds/`, `journals/`, `recovery/`, `taint/`, `pass1_receipts/`, `vbios_flash/`, and `manual_exclusions/`.
- Every exclusion update (`--disable-only` cold verification, `cimp 10g tpc-matrix`, and `cimp diag qualify --remediate`) persists to both the workspace `card.json` and `/var/lib/cimp/manual_exclusions/<ecid>.json`. Removing an exclusion in `tpc-matrix` records an explicit tombstone; verifying a shader re-enable plan built with `--ignore-saved-exclusions` prunes (and prints) only those saved exclusions that were disabled in the gate's pre-burn rows and became enabled by that verified burn (never on gate-None re-verify, and never touching unburned exclusions).
- Planning is refused while any cold-boot verification gate is pending for the card. Burning refuses stale plans that omit current saved exclusions; `--ignore-saved-exclusions` plans are bound by plan SHA-256 to the saved exclusion set at plan time and are refused if hand-edited or if new exclusions were added afterwards.
- Verifying a workspace-bound gate (`--disable-only` or open pre-burn recovery) from a different `--state-dir` is refused with zero files written; re-run `verify-cold` using the exact `--state-dir` printed in the refusal message.

### Recovering conflicting host-global vs workspace pending gates

If `verify-cold` reports a conflicting host-global pending gate vs workspace pending gate, verify the host-global gate in its owning workspace first using the exact `cimp 10g --state-dir STATE_DIR verify-cold --bdf BDF --plan PLAN_JSON` command printed in the refusal, then verify the workspace gate in its own workspace.

Note on workspace-only Pass-1 cold verification: clearing a legacy or workspace-only pending gate without a matching host-global gate under `/var/lib/cimp/pending_verify` clears the workspace gate but does not mint a host-global Pass-1 receipt under `/var/lib/cimp/pass1_receipts` (`pass1_receipt_minted=false`), so subsequent Pass-2 column burns remain refused.

### Moving a card to another host or reinstalling the OS between passes

Pass-1 cold-verify receipts under `/var/lib/cimp/pass1_receipts/` are bound to the host `machine_id`, and `/var/lib/cimp/manual_exclusions/` stays on the original host. If you move a card or reinstall the OS between Pass 1 and Pass 2:

1. Copy the workspace directory (`--state-dir`) to the new host so `card.json` retains `manual_exclude_gpcs` / `manual_exclude_tpcs` and the Pass-1 plan/dump history (or re-enter any manual exclusions via `cimp 10g tpc-matrix` after fresh intake on the new host).
2. Run a fresh `cimp 10g intake --bdf BDF` on the new host, then verify the Pass-1 state and record exclusions before running `--pass 2`. If a host-global Pass-1 receipt is absent or bound to the previous `machine_id`, Pass-2 column burns are refused by design until a Pass-1 cold-verify receipt exists on the current host.
