# CiMP Quick Start: 8 GB (Pico VFI) & 10 GB (Software RIR)

The shortest safe path from a fresh checkout to a cold-verified unlock and post-conversion qualification. Each step
links to [WALKTHROUGH.md](WALKTHROUGH.md) or [TEN_GB.md](../TEN_GB.md). If anything on screen differs from what is
described here, stop and check [RECOVERY.md](RECOVERY.md).

> **Before you start.** OTP fuses are permanent: every confirmed fuse write is irreversible. Only you, the human at an
> interactive keyboard, type confirmation words; never a script, never an agent. One profile per physical 8 GB bench.
> When unsure, press Esc (or Enter on an empty line), leave the bench as it is, and ask the bench owner. Full safety
> rules: [Read this first](WALKTHROUGH.md#read-this-first).

## Pick your track

Check your card with `lspci -nn | grep 10de:` on a driverless boot:

| PCI ID | Card | Hardware needed | Go to |
|---|---|---|---|
| `10de:20c2` (or converted `10de:20b5`) | **CMP 170HX 8 GB** | RP2350 Pico 2 + 4 spring needles | [Track A: 8 GB Pico VFI](#track-a-8-gb-pico-vfi-10de20c2---a100-80gb) |
| `10de:2082` (or converted `10de:20f1`) | **CMP 170HX 10 GB** | **None** (software RIR unlock, no Pico) | [Track B: 10 GB Software AIO](#track-b-10-gb-software-aio-10de2082---a100-40gb-no-pico) |

`./cimp start` auto-detects seated GA100 PCI IDs and launches the matching TUI automatically (switch modes anytime with
`[0]` / `[8]`, or force with `./cimp start --mode 8g` or `--mode 10g`).

---

## Track A: 8 GB Pico VFI (`10de:20c2` -> A100-80GB)

### A1. Set up once per bench

Full detail: [Section 1](WALKTHROUGH.md#s1).

1. Prepare the bench: Secure Boot off, `iomem=relaxed pci=noaer`, card bound to `pci-stub`, `nvidia` and `nouveau`
   blacklisted, Node.js installed, Pico 2 flashed (`./cimp pico flash --board pico2_w --local`), and host venv built
   (`./cimp pico setup-host`). Write down the bench IP, its **built-in** NIC's globally administered MAC (first octet
   without bit `0x02`, never BMC USB / virtual / randomized), and `/dev/serial/by-id/...`.
2. Create your profile on the controller and enroll the bench SSH host key after verifying its fingerprint:
   ```sh
   ./cimp config
   ./cimp config --test
   ```
   You want `all checks passed` (`SKIP log dir readable` and `SKIP card values from first read` are normal on a first
   run). A `FAIL no nvidia/nouveau driver on bench` means **stop** and fix the bench boot first. With multiple profiles,
   put `--profile <name>` right after `./cimp`.
3. Pin the bench identity (type `INIT BENCH bench-a` yourself) and confirm nothing is owed:
   ```sh
   ./cimp config --set bench_id=bench-a --init-bench-id
   ./cimp burn status --card card1
   ./cimp burnstate show
   ```
   `burnstate show` must report `armed=none` and every counter `0`.
4. Optional for native A100 80GB conversion: fetch and SHA-256 verify the signed A100 kit once:
   ```sh
   ./cimp a100 fetch-kit
   ```

### A2. Unlock & convert in the 7-stage console (`./cimp start`)

Full detail: [Section 2](WALKTHROUGH.md#s2) (Green) and [Section 10](WALKTHROUGH.md#s10) (1-shot A100). Use a terminal
of at least `120 x 40`. Open Single-Pane Observer v2 (`./cimp observe`, `http://127.0.0.1:8766`) in a browser to watch
shots, burn progress, and verification receipts live.

```sh
./cimp start
```

| Stage | Press | You type | You should see |
|---|---|---|---|
| 1 Welcome | `T` | | `Bench checks: ALL PASS` |
| | `R` (Green) or `E` (`--ext` for A100), then `Enter` | | `Auto-identified seated GPU by silicon Die ID` -> `LOADED: card1-cold-...json`, `SM 70 -> 126`, `64 GB -> 80 GB` |
| 2 Fuses | Green: check 3 core groups `[x]`. 1-shot A100: `[K]` backup stock VBIOS, then `[R]` -> `[R]` -> `ALL`. Optional `[M]` -> `[T]` HBM topo / `[R]` memtest. Press `Enter` | `ALL` (for 1-shot A100) or `A100` (Red preset) | `PLAN READY` (Python + Node cross-check PASS; `a100_devid` ordered dead last; `(1,1)` ECC-kill dies auto-skip ECC cols) |
| 3 Brief | read, `S`, then `Enter` | | Every invariant `PASS`, then `Bench plan synced & SHA verified` |
| 4 Auto-Hunt | `1` (Adaptive Turbo / `trough`), `G` | `HUNT` | `RUNNER: RUNNING`, `STARTING`; wait for `GOLDILOCKS HELD` (auto-advances to Stage 5) |
| 5 Hold Gate | read brief, `C`, then `B` | | Four `[PASS]` lines, then `CONFIRMED` and `READY` |
| 6 Burn | `B` (StepBurn) or `A` (BurnAll) | `BURN <n>`, then `GO <row>` per row (or `BURN ALL` then one `BURN <n>` for Green/Yellow/Red/1-shot) | `programmed ..., read back OK` per write, then `BURN COMPLETE (rc=0)`; `Enter` opens Stage 7 |
| 7 Verify | `C` | `CYCLE` | `COLD CYCLE VERIFIED: boot_id changed` |
| | If A100 `0x20B5` recovery mode: `F`, then `C` | `FLASH VBIOS <BDF>`, then `CYCLE` | Signed HPE A100 VBIOS + InfoROM `IMG` patched (auto-detects live ECC fuses: `EEN=ON` if active, `EEN=OFF` on non-ECC / `(1,1)`-locked cards), then `[A100 VBIOS ACTIVE: 10de:20b5, 128 GiB BAR1]` |
| | `V` | | `[COMPLETE] ALL TARGETS VERIFIED ON COLD BOOT!` and `fuseplan no-op check: OK` |
| | Optional post-verify checks: `T` (Media/ECC), `M` -> `R` (80 GiB `cimp mem run`), `D` (`cimp diag qualify`) | `TEMP DRIVER` (at Stage 7 `[T]` on bench) | NVDEC/NVJPG/OFA + HW ECC PASS, `VERIFIED_CLEAN_80GB`, `qualify PASS`; `Q` exits |

![Stage 1 Zero-Flag Auto-Profile and Silicon Die-ID Auto-Identification](img/10-v22-features/10-v22-features-03-stage1-auto-id.png)

Key 8 GB stage rules:

- **Post-driver `RECONFIG_OVERRIDE` guard:** after any `--temp-driver` memory or media test, cold-cycle (`[7]` -> `[C]`)
  before another cold snapshot or hunt; Stage 1 `[R]`/`[E]` and `bootrun.sh` refuse dirty boots automatically.
- **Native A100 ECC ordering:** once `col_ecc` and `col_row_remap` are burned, complete `a100_devid` (`0x20B5`) plus
  Stage 7 `[F]` signed A100 VBIOS/InfoROM flashing and a cold cycle **before** loading `nvidia.ko` for `[T]` Media/ECC.
- **Stage 4:** keys `1`..`6` pick hunt modes (`1` Adaptive Turbo / `trough`, `2` Slow Single-Dip, `3` Community Train,
  `4` Init-Phase Scan, `5` Push3 Overlap, `6` Watch Active Run). Wait after `STARTING`; do not press `G` twice. Press `P`
  to stop. Hunting never burns (`NO_ON_HOLD=1`).
- **Stage 5:** do **not** press `A` (ArmCheck) unless rehearsing; it consumes the held window.
- **Stage 6:** `[B]` burns row by row (`GO <row>`; typing `STOP` or pressing Ctrl-C between rows ends the burn cleanly
  with `rc=2` and cold verify owed, so remaining rows require `[C]`, `[V]`, and a new hold). `[A]` BurnAll
  runs all locked writes (Green, Yellow, Red, or 1-shot Combined) continuously after typed `BURN ALL` and one live-TTY
  `BURN <n>` with per-row readback and health checks (never `--yes`).
- **Stage 7:** never press Ctrl-C during a cold cycle. Always `[C]` before `[V]`. Confirm nothing is owed afterwards:
  `./cimp burnstate show | head -3` must show `armed=none` and all counts `0`.

---

## Track B: 10 GB Software AIO (`10de:2082` -> A100-40GB, No Pico)

Full detail: [TEN_GB.md](../TEN_GB.md) and [Section 10](WALKTHROUGH.md#s10). No Pico, no probes, and no `/opt/vfi/venv`
are required.

### B1. Bench prerequisites

- Linux host with Secure Boot off (`/sys/kernel/security/lockdown` = `[none]`), `iomem=relaxed pci=noaer`, and `10de:2082`
  bound to `pci-stub` (no `nvidia`/`nouveau` loaded during intake, RIR, burn, or flash).
- Place the signed HPE A100-PCIE-40GB ROM (`92.00.90.00.08`) and `nvflashk-k4` in `~/.config/cimp/a100-kit` or
  `~/.config/cimp/ten-gb/`, and place the `gpu_unlock` `.deb` package in `~/.config/cimp/ten-gb/debs/`.
- **Local bench:** run `./cimp start` directly (auto-detects `0x2082` / `0x20F1`).
- **Remote SSH controller:** configure SSH with `bench_py=/usr/bin/python3`, test, and launch:
  ```sh
  ./cimp config --set bench_host=<bench-ip> --set bench_user=root \
    --set ssh_auth=key --set ssh_key=~/.ssh/id_ed25519 --set bench_py=/usr/bin/python3
  ./cimp config --test
  ./cimp start --mode 10g
  ```

### B2. Unlock & convert in the 6-stage 10 GB console

| Stage | Press | You type | You should see |
|---|---|---|---|
| 1 Intake | `I` (optional `P` live peek; optional `V` -> `DRY`/`EXEC` volatile probe) | | 512+8-row dump saved, ECID, RIR status, 40 vs 48 GiB HBM binning |
| 2 RIR Unlock | `O` (open PLMs via `gpu_unlock.ko`), `D` (dry-run), `B` (burn row-0 `0x00950015`), then **cold-cycle (`C`)** and **Stage 1 `I` Intake** (or Stage 2 `I`) | `OPENPLM`, then `BURN RIR <BDF>` | Row-0 RIR written and read back; after cold cycle, fresh intake confirms `DSOV=0` and clears the RIR gate |
| 3 TPC & Plan | Optional `M` (8x8 GPC/TPC matrix), then `1` (Pass 1: FF + `DEVID=0x20F1`, 0 cols; or toggle `X` first for a `--disable-only` split plan) | | `PASS 1 STRICT-ORDER PLAN` (`DEVIDA`/`DEVIDB=0x20F1` dead last, zero columns) |
| 4 Burn OTP | `D` (dry-run), `B` (Pass-1 burn), then **cold-cycle (`C`)** and `V` (`verify-cold`) | `BURN 10G <ECID>` | All Pass-1 FF rows burned -> cold-verified (`pass1_receipt` minted under `/var/lib/cimp/`, stage `PASS1_VERIFIED_NEEDS_FLASH`) |
| 5 A100 Flash | `R` (only if ROM not auto-discovered), `P` (preflight), `G` (bridge inspect), `W` (bridge clamp if needed), `F` (flash HPE `92.00.90.00.08`), `L` (restore bridge), then **cold-cycle (`C`)**, **Stage 1 `I` Intake**, and Stage 5 `I` (InfoROM dry-run) -> `K` (InfoROM `EEN OFF`) | `REPAIR`, `FLASH A100-40G <BDF>`, `RESTORE`, `INFOROM <BDF>` | Stock ROM backed up via BAR0 `NV_PROM`, A100 VBIOS flashed; after cold cycle, fresh intake sees `0x20F1` (`subsys=0x145F`, `GFW=0x3FF`) and InfoROM `IMG` (`EEN OFF`) syncs cleanly |
| 3 -> 4 -> 5 (Pass 2) | Stage 3 `2` (Pass 2 cols: `ecc`, `row_remap`, `fp64`), Stage 4 `D`/`B` -> **cold-cycle (`C`)** -> `V`, then (ECC-capable dies) Stage 5 `E` (`EEN ON`) -> `I` -> `K` -> **cold-cycle (`C`)** | `BURN 10G <ECID>`, `INFOROM <BDF>` | Guarded columns verified on cold boot (`(1,1)` ECC-kill dies auto-skip ECC and skip `EEN ON`); InfoROM `EEN ON` latches after cold cycle |
| 6 Verify & Diag | Load `nvidia-open`, press `U` (`cimp diag qualify`; auto-passes `--allow-ecc-disabled` on verified `(1,1)` ECC-locked dies; also `S` SMCheck, `V` VRAMStress, `B` Blackbox; `Q` quits). Optionally run `./cimp a100 verify-live --local --bdf <BDF>` from CLI | | `SM=PASS | Idle=... (PASS) | AER=OK | VRAM=PASS` (stage `QUALIFIED_READY`) |

Key 10 GB rules:

- **Strict two-pass order:** Pass 2 column burns are refused until Pass 1 is cold-verified and the card is booted live on
  signed A100 VBIOS (`subsys=0x145F`, `GFW=0x3FF`).
- **Host-global `/var/lib/cimp/` safety state:** holds, burn-in-progress crash markers, pending cold-verify gates,
  Pass-1 receipts, and manual TPC exclusions persist independently of `HOME` and `--state-dir`. Never delete files under
  `/var/lib/cimp/`.

---

## Stop and ask the owner if

- any preflight check fails, especially the `nvidia/nouveau` driver check or a bench identity / MAC line;
- a refusal names another profile (`one profile per physical bench`) or a conflicting host-global vs workspace pending
  gate ([RECOVERY.md](RECOVERY.md));
- an 8 GB burn ends with anything other than `rc=0` or a clean `STOP` (`rc=2`), or a 10 GB burn trips an ECID hold or
  in-progress crash marker: do not cycle on your own; copy the burn journal and call the owner;
- you see **"Do NOT cold-boot"**, or a refusal that a row "may have half-taken", anywhere: touch nothing, keep the
  window open;
- `[V]` says anything other than `COMPLETE` or `PARTIAL` (on 8 GB: `PARTIAL N of M` resumes via [Section 3](WALKTHROUGH.md#s3); `NOTHING PROGRAMMED` just needs a fresh hold);
- the screen asks you for `ABANDON`, `SUSPECT`, `REBIND`, `REANCHOR`, `REPLACE NICS`, `MEDIA OK`, `RECOVER`,
  `CLEAR HOLD`, or any confirmation word you did not expect.

Other useful CiMP commands (`./cimp --help`, [`docs/CIMP.md`](../CIMP.md), [`docs/TEN_GB.md`](../TEN_GB.md)):
- `./cimp pico status` / `./cimp pico flash`: verify and flash fresh RP2350 Pico 2 firmware (8 GB, Stage 1/4 `[U]`).
- `./cimp mem run` / `./cimp mem topo`: SHA-256-pinned `memtest_vulkan` v0.5.0 runner + IFTTT loop and 6-stack HBM2e topology decoder (Stage 2/7 `[M]`).
- `./cimp media test`: in-app NVDEC, NVJPG, OFA, and HBM2e ECC hardware verification (Stage 7 `[T]`).
- `./cimp diag qualify` / `sm-check` / `vram-stress` / `pramin`: unified post-unlock diagnostics for both 8 GB and 10 GB cards.
- `./cimp a100`, `./cimp 10g`, `./cimp observe`, `./cimp telemetry`, `./cimp support-bundle`: A100 conversion tools, 10 GB CLI, Single-Pane Observer v2, opt-in telemetry, and redacted support bundle.
