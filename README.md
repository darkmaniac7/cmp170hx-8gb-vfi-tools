![CMP 170HX to A100 - CiMP v2.2 AIO Overview](docs/walkthrough/img/10-v22-features/cimp-social-preview-1280x640.png)

# CMP 170HX (8 GB & 10 GB) to A100: CiMP Bench & Conversion Toolkit

Unified end-to-end toolkit for unlocking NVIDIA CMP 170HX **8 GB** (`10de:20c2`, Pico 2 voltage-glitch VFI) and **10 GB** (`10de:2082`, software RIR unlock, no Pico required) cards into native NVIDIA A100 PCIe GPUs: auto-detecting terminal UI (`./cimp start`), guarded OTP fuse burner (`./cimp burn`, `./cimp 10g`), interactive 8x8 TPC matrix editor, signed A100 VBIOS/InfoROM conversion, post-unlock SM/VRAM qualification (`./cimp diag`), and Pico firmware fixes built on [dalzyu/pico-ga100vfi](https://github.com/dalzyu/pico-ga100vfi).

<a href="https://isaacmaple.com/"><img src="https://cmp.wiki/shared/im-mark.svg" width="20" height="20" alt="" align="top"></a> Built and maintained by [Isaac Maple](https://isaacmaple.com/).

## Start Here: Guides & Illustrated Walkthrough

- **[Live Demo Playbook & Troubleshooting Card (`docs/DEMO_PLAYBOOK.md`)](docs/DEMO_PLAYBOOK.md)** - one-page presenter script (`cimp.cmd` on Windows/WSL, `./cimp demo`, `./cimp setup`) plus a quick-reference recovery card for hAP LAN, VPN routes, WoL, Pico, and no-hold runs.
- **[CiMP on Windows from Scratch (`docs/WINDOWS.md`)](docs/WINDOWS.md)** - numbered WSL2 + Ubuntu setup, mirrored networking, required packages, `./cimp setup`, desktop shortcuts, updating, and uninstalling.
- **[Everything on One Machine (`docs/ONE_MACHINE.md`)](docs/ONE_MACHINE.md)** - running CiMP directly on the bench with its own screen: what works locally for 10 GB and 8 GB cards, and why unattended cold-cycling needs a second controller.
- **[Copying a Bench Drive (`docs/SECOND_BENCH.md`)](docs/SECOND_BENCH.md)** - cloning a working bench drive for a second bench: identifying drives first, resetting hostname, `machine-id`, SSH host keys, MAC-bound network config, and `/opt/vfi/bench_id`, then running `./cimp setup`.
- **[1-Page Quick Start (`docs/walkthrough/QUICKSTART.md`)](docs/walkthrough/QUICKSTART.md)** - two-track quick start for both 8 GB (`0x20C2`, Pico 2 VFI) and 10 GB (`0x2082`, software RIR, no Pico) cards.
- **[Illustrated 10-Chapter Walkthrough (`docs/walkthrough/WALKTHROUGH.md`)](docs/walkthrough/WALKTHROUGH.md)** - visual step-by-step console guide covering setup, Green/Yellow/Red burning, resuming interrupted burns, fault handling, bench identity, CLI tools, AI-assisted hunting, and Chapter 10's unified 10 GB AIO, full native A100 conversion, and `cimp diag` qualification.
- **[Full Hardware & Software Bench Guide (`docs/GUIDE.md`)](docs/GUIDE.md)** - complete 8 GB Pico VFI route from candidate card and needle wiring through glitching, burning, 80 GB memory, PCIe Gen4, and full native A100 conversion.
- **[10 GB Software AIO & Post-Unlock Diagnostics (`docs/TEN_GB.md`)](docs/TEN_GB.md)** - illustrated 6-stage TUI guide for 10 GB CMP 170HX cards (software RIR unlock with no Pico, 8x8 TPC matrix, A100-PCIE-40GB flash) plus `./cimp diag` qualification for both 8 GB and 10 GB cards.
- **[Recovery Guide (`docs/walkthrough/RECOVERY.md`)](docs/walkthrough/RECOVERY.md)** & **[Known Issues (`docs/walkthrough/KNOWN_ISSUES.md`)](docs/walkthrough/KNOWN_ISSUES.md)** - every 8 GB and 10 GB banner, refusal, exit code, and safe rollback step.
- **[Full A100 Conversion Reference (`docs/ALLSPARK.md`)](docs/ALLSPARK.md)**, **[Fuse Reference (`docs/FUSES.md`)](docs/FUSES.md)**, **[Offline Fuse Planner (`tools/fuseplan/`)](tools/fuseplan/README.md)**, and **[HBM Bad-Block Triage (`docs/HBM_BAD_BLOCKS.md`)](docs/HBM_BAD_BLOCKS.md)**.

## Pick Your Card: 8 GB Pico VFI vs 10 GB Software AIO

`./cimp start` auto-detects seated GA100 PCI IDs and opens the right workflow automatically (switch anytime between 8 GB and 10 GB with `[0]` / `[8]`, or launch explicitly with `--mode 8g` / `--mode 10g`).

| | 8 GB CMP 170HX (`10de:20c2`) | 10 GB CMP 170HX (`10de:2082`) |
|---|---|---|
| **DSOV unlock method** | Hardware Pico 2 voltage glitch (VFI) | Software RIR write (`0x00950015` row 0) |
| **Pico / probes needed?** | Yes (RP2350 Pico 2 / 2 W + 4 spring needles) | **No** (software-only, zero probes) |
| **TUI workflow (`./cimp start`)** | 7 stages (Welcome, Fuses, Brief, Auto-Hunt, Hold Gate, Burn, Verify) | 6 stages (Intake, RIR Unlock, TPC & Plan, Burn OTP, A100 Flash, Verify & Diag) |
| **Native A100 target** | **A100 80GB PCIe** (`0x20B5`, HPE `92.00.A0.00.03`, 80 GiB HBM2e, 128 GiB BAR1) | **A100 40GB PCIe** (`0x20F1`, HPE `92.00.90.00.08`, 40/48 GiB HBM2e, 64 GiB BAR1) |
| **Fuse pass order** | 1-shot (`[R]` -> `ALL`) or staged 2-pass (Green -> Yellow/Red) | Strict 2-pass (Pass 1 FF + `0x20F1` -> Flash -> Pass 2 ECC/FP64 cols) |
| **Live monitoring & qualification** | `./cimp observe`, `./cimp mem run`, `./cimp media test`, `./cimp diag qualify` | `./cimp 10g`, `./cimp a100 verify-live`, `./cimp diag qualify` |

```mermaid
flowchart LR
    Start["./cimp start (Auto-Detect GA100 PCI ID)"]
    Start -->|"10de:20c2 / 0x20B5 (8 GB)"| G8A["8 GB 7-Stage TUI (Pico 2 VFI)"]
    Start -->|"10de:2082 / 0x20F1 (10 GB)"| G10A["10 GB 6-Stage TUI (Software RIR, No Pico)"]
    G8A --> G8B["Stage 2 Plan (1-Shot ALL or 2-Pass) + Stage 4 Trough Hunt"]
    G8B --> G8C["Stage 6 Guarded OTP Burn (StepBurn or BurnAll)"]
    G8C --> G8D["Stage 7 Cold Cycle, A100-80GB Flash & Cold Verify"]
    G10A --> G10B["Stage 1-2 Intake & Software RIR DSOV Unlock"]
    G10B --> G10C["Stage 3-4 8x8 TPC Matrix & Pass 1 OTP Burn"]
    G10C --> G10D["Stage 5 A100-40GB Flash -> Pass 2 ECC/FP64 Columns"]
    G8D --> Verify["Verified Native A100: cimp media, cimp mem, cimp diag qualify"]
    G10D --> Verify
```

### Single-Pane Observer v2 (`./cimp observe`)

Run `./cimp observe` with zero flags on the controller machine (binds loopback `127.0.0.1:8766` by default, read-only,
zero external CDN requests) to monitor the entire bench workflow from one live browser pane: 7-stage pipeline stepper,
real-time glitch hunt KPIs with dual-axis trough/thermal sparkline and warm-start status, fuse plan and burn progress,
silicon geometry snapshot, Stage 7 Media & ECC receipt, 80 GiB HBM IFTTT verdict with GA100 Hardware Row Remapper
telemetry, unified activity timeline, and collapsible multi-boot power-cycle inspector.

![Single-Pane Observer v2 Desktop Overview](docs/walkthrough/img/10-v22-features/10-v22-features-01-observer-overview.png)

<details>
<summary>View Stage 7 Media/ECC PASS, 80 GiB HBM VERIFIED_CLEAN_80GB, Unified Activity Timeline, and Boot & Power Cycle Inspector</summary>

![Single-Pane Observer v2 Verification and Boot Cycle Inspector](docs/walkthrough/img/10-v22-features/10-v22-features-02-observer-verify.png)

</details>

### CiMP All-in-One Console (`./cimp start`, 8 GB Pico VFI)

Launch `./cimp start` with zero flags to auto-select your sole configured profile and auto-identify the seated GPU by
silicon Die ID on Stage 1 cold read (or pass `--card <label>` explicitly). Screenshots below show live TUI renders on
synthetic demo data (a hold on shot 6 is an illustrative demo sequence, not a typical cold-start shot count).

| Stage 2 `[R]` -> `ALL`: 1-Shot Full A100 Plan | Stage 4: Live Adaptive Turbo / Trough Hunt (Demo Data) |
|---|---|
| ![Stage 2 1-Shot Full A100 Fuse Plan](docs/walkthrough/img/10-v22-features/10-v22-features-07-stage2-oneshot-all.png) | ![Stage 4 Live Adaptive Trough Hunt Dashboard (Synthetic Demo Data)](docs/walkthrough/img/10-v22-features/10-v22-features-08-stage4-trough-hunt.png) |

| Stage 6 `[A]`: All-Tier BurnAll Confirmation (Demo Data) | Stage 7: Native A100-80GB Cold Verify & Media/ECC (Demo Data) |
|---|---|
| ![Stage 6 All-Tier BurnAll Continuous Confirmation](docs/walkthrough/img/10-v22-features/10-v22-features-06-stage6-burnall.png) | ![Stage 7 Native A100 80GB Cold Verify and Diagnostics](docs/walkthrough/img/10-v22-features/10-v22-features-09-stage7-a100-verify.png) |

| Stage 2 `[M]` -> `[T]`: GA100 6-Stack HBM2e Topology | Stage 2 `[M]` -> `[R]`: Pinned `memtest_vulkan` & IFTTT |
|---|---|
| ![Stage 2 GA100 6-Stack HBM2e Topology](docs/walkthrough/img/10-v22-features/10-v22-features-04-stage2-hbm-topo.png) | ![Stage 2 Pinned memtest_vulkan and IFTTT Verdict](docs/walkthrough/img/10-v22-features/10-v22-features-05-stage2-mem-run.png) |

### Unified 10 GB Software AIO & Diagnostics (`./cimp start`, No Pico Required)

Launch `./cimp start` with zero flags on a local host or configured SSH bench: CiMP scans seated GA100 PCI IDs and automatically routes 10 GB (`0x2082` / `0x20F1`) cards into the 6-stage Software AIO workflow (or switch anytime between 8 GB and 10 GB with `[0]` / `[8]`). See [all 6 stages in `docs/TEN_GB.md`](docs/TEN_GB.md#illustrated-6-stage-10-gb-tui-walkthrough) and [Chapter 10 of `WALKTHROUGH.md`](docs/walkthrough/WALKTHROUGH.md#s10).

| Stage 1: Auto-Detect & 10 GB Intake (No Pico) | Stage 3: Strict-Order Pass 1 / Pass 2 Planner |
|---|---|
| ![Stage 1 Unified Auto-Detect and 10 GB Intake](docs/walkthrough/img/11-unified-10g-diag/11-unified-10g-01-intake.png) | ![Stage 3 Strict-Order 10 GB Fuse Planner](docs/walkthrough/img/11-unified-10g-diag/11-unified-10g-03-tpc-plan.png) |

| Stage 3 `[M]`: Interactive 8x8 GPC / TPC Matrix | Stage 6: Post-Conversion Qualification (`cimp diag`) |
|---|---|
| ![Stage 3 Interactive 8x8 GPC TPC Matrix Editor](docs/walkthrough/img/11-unified-10g-diag/11-unified-10g-04-tpc-matrix.png) | ![Stage 6 Post-Conversion Qualification Report](docs/walkthrough/img/11-unified-10g-diag/11-unified-10g-06-verify-diag.png) |

### Full Native A100 Conversion (8 GB -> A100-80GB & 10 GB -> A100-40GB, Zero Disassembly)

CiMP automates the complete software conversion path for **both** CMP 170HX variants under unmodified stock `nvidia-open`:

- **8 GB (`10de:20c2`) -> Native NVIDIA A100 80GB PCIe (`10de:20b5:10de:1533`, `128 GiB` BAR1, PCIe Gen4, 80 GiB HBM2e with HW ECC + Hardware Row Remapper, MIG, 5x NVDEC, NVJPG, OFA):**
  1. **Fetch & verify the A100 kit once:** `./cimp a100 fetch-kit` (or Stage 2 `[D]`) downloads and SHA-256 verifies the signed HPE A100 ROM (`92.00.A0.00.03`), runtime OC payload, `nvflashk-k4`, and `nvflash` into `~/.config/cimp/a100-kit` for automatic discovery.
  2. **Back up stock VBIOS & InfoROM before changing PCI ID:** Stage 2 `[R]` -> `[K]` (or `./cimp a100 remote-backup`) saves the card's stock `0x20C2` ROM + InfoROM from the bench over SSH and verifies them locally against the card's die ID (rows 8-15).
  3. **Fuse unlock (single-pass 1-shot or staged 2-pass):**
     - **1-shot full A100 (single Goldilocks hold):** Capture a cold `--ext` snapshot (Stage 1 `[E]`), back up stock VBIOS + InfoROM (Stage 2 `[K]`), then press Stage 2 `[R]` -> type **`ALL`** to combine all pending Green Core (`compute`, `memory`, `pcie`) + Yellow (`sys_pipe`, `nvdec`, `nvjpg_ofa`; `OPT_SYS_PIPE_DISABLE` targets `OPT_SYS_PIPE_DEFECTIVE & 0xFF` directly so primary `SYS_PIPE 0` stays intact on `GPC 0`-defective dies) + Red (`speed_select`, `reconfig`, `col_fp64`, `col_ecc`, `col_row_remap`, and `a100_devid` `DEVIDA=0x20B5` / `DEVIDB=0x20F5`, with `a100_devid` burned dead last and `(1,1)` ECC-kill dies auto-skipping `col_ecc`/`col_row_remap`) in one plan. Shared FF blocks merge cleanly, and Stage 6 `[A]` BurnAll (`--no-step`) works across Green, Yellow, Red, and Combined plans after typed `BURN ALL` and one `BURN <n>` (`--yes` remains forbidden for Yellow and Red).
     - **Staged 2-pass (optional):** Burn Green Core first, cold-cycle (`[C]`) and cold-verify (`[V]`), capture a fresh cold `--ext` snapshot, then burn Yellow + Red (`[R]` -> `A100` or individual toggles).
  4. **In-TUI VBIOS, InfoROM & hardware verification:** Cold-cycle in Stage 7 (`[C]`), press **`[F]`** when `10de:20b5` recovery mode is detected to flash the signed A100 VBIOS and sync/patch InfoROM (`IMG` PCI device ID `0x20C2 -> 0x20B5`; live BAR0 auto-detection sets `EEN=ON` when hardware ECC fuses are active and keeps `EEN=OFF` on `(1,1)` ECC-locked or non-ECC cards so A100 VBIOS still flashes cleanly without GSP Booter `0x57`), cold-cycle (`[C]`) and verify (`[V]`), then validate NVDEC/NVJPG/OFA + HBM2e ECC (`./cimp media test` / Stage 7 `[T]`), 80 GiB HBM (`./cimp mem run`, with live streaming output, clean `Ctrl+C` restore, and native A100 Hardware Row Remapper `Xid 63` self-healing), and SM/BF16/leakage/AER qualification (`./cimp diag qualify` / Stage 7 `[D]`; Stage 7 `[T]` and `[D]` automatically pass `--allow-ecc-disabled` with an on-screen notice when verified fuses show a non-ECC or `(1,1)`-locked card, while keeping strict ECC enforcement on ECC-capable cards; from CLI pass `--allow-ecc-disabled` to `cimp a100 verify-live`, `cimp media test`, or `cimp diag qualify`). Note: once `col_ecc` and `col_row_remap` are burned, complete `a100_devid` (`0x20B5`) plus signed A100 VBIOS and InfoROM patching BEFORE loading `nvidia.ko` for Media/ECC tests; after any `--temp-driver` test run, cold-cycle (`[7]` -> `[C]`) before taking another cold snapshot or hunt (`bootrun.sh` and Stage 1 `[R]` enforce the `RECONFIG_OVERRIDE` cold-cycle guard automatically).
- **10 GB (`10de:2082`) -> Native NVIDIA A100 40GB PCIe (`10de:20f1`, HPE `92.00.90.00.08`, 40/48 GiB HBM2e, 64 GiB BAR1, HW ECC + FP64 + opt-in `--mig` / `--nvdec` / `--nvjpg-ofa`, no Pico):**
  1. **Driverless intake & binning:** `./cimp start` (or `./cimp 10g intake --bdf <BDF>`) dumps 512+8 rows, decodes RIR slots, checks `(1,1)` ECC lock status, and bins 40 vs 48 GiB capacity.
  2. **Software RIR DSOV unlock:** Open BAR0 PLMs (`gpu_unlock.ko`) and write proven row-0 `0x00950015`, cold-cycle so `DSOV=0` latches permanently, then run a fresh intake (`Stage 1 [I]` / `./cimp 10g intake`) to clear the RIR gate.
  3. **Strict two-pass burn & VBIOS cross-flash:** Pass 1 burns FF records (with optional 8x8 TPC matrix exclusions) and `DEVID=0x20F1` dead last (zero columns) -> cold-cycle + `verify-cold` -> flash signed HPE `92.00.90.00.08` ROM -> cold-cycle onto A100 VBIOS (`subsys=0x145F`, `GFW=0x3FF`) -> fresh intake -> InfoROM `IMG` (`EEN OFF`) -> Pass 2 burns guarded single-bit columns (`ecc`, `row_remap`, `fp64`) -> cold-cycle + `verify-cold` -> enable InfoROM `EEN ON` (on ECC-capable dies) -> cold-cycle -> qualify with `./cimp a100 verify-live` and `./cimp diag qualify`. Full details in [`docs/TEN_GB.md`](docs/TEN_GB.md).

**How it is meant to be used:** an LLM coding agent with a shell on your controller machine runs the whole thing.
It plans each phase, power-cycles the bench, shoots, reads the logs, picks the next phase and stops when a goldilocks
is held, through one command, `cimp`. You do the physical work (cards, harness, probe, fan) and every burn decision.
Every step also works by hand. Both ways are laid out under [CiMP](#cimp-the-whole-bench-behind-one-command).

**Which model to use (as of November 2026):** if you do not have CVP or Daybreak access, Gemini 4 Neon is the best
model to use for this right now. It gives the fewest refusals from the glitch and fuse work being wrongly labeled
"cyber".

**New here? Start with [`docs/GUIDE.md`](docs/GUIDE.md):** the whole route in order, from choosing and preparing a
card, through the glitch and the hand-off to the burn, to what comes after it: checking the card, 80 GB under the
driver ([`driver/`](driver/README.md)) and PCIe Gen3 and Gen4 at every boot ([`tools/pcie/`](tools/pcie/README.md)).

For the community-compiled reference covering the full CMP 170HX to A100 conversion (10 GB RIR and 8 GB voltage-glitch gates, BAR0 fuse-write mechanics, ordered FF and column burns, A100 VBIOS cross-flash, ECC, MIG, vGPU, SR-IOV and brick recovery; with thanks to everyone involved who helped make it happen), see [`docs/ALLSPARK.md`](docs/ALLSPARK.md).

For the fuses themselves, [`docs/FUSES.md`](docs/FUSES.md) lists every field: its register, its place in the fuse
chains, how to compute its value from your own read, and how sure each entry is. [`tools/fuseplan/`](tools/fuseplan/README.md)
is the standalone offline browser calculator that computes those words from a `vfi_snap.py --rows` read without touching hardware. To burn fuses on a held card, use CiMP's interactive step-by-step burner (`./cimp start` Stage 6 or `./cimp burn run`, wrapping `tools/burn/vfi_burn.py`).

With this glitch setup (and an earlier standalone burn tool before `tools/burn/` was added), the lab first finished
seven 8 GB cards in CMP mode during November 2026. Compute went from 70 SMs to 122, 122, 120, 118 and 108 on the first
five (126, 126, 124, 122 and 112 with the RECONFIG override), and on 2026-11-21 to 106 on card E (ceiling 110) and 120
on card C (ceiling 124). Those seven cards received the 80 GB memory layout and PCIe Gen4 fuses (including
`PCIE_BOOT_GEN23_DISABLE` on 2026-11-21, hit in two or three slow-dip shots per already-burned card), and ran in the
lab's EPYC server at 81920 MiB each with [`driver/`](driver/README.md) and PCIe Gen4 x16 via
[`tools/pcie/`](tools/pcie/README.md).

In December 2026, the lab converted its 8 GB cards end-to-end in software (no CH341A or hardware disassembly) into
native NVIDIA A100 80GB PCIe cards (`10de:20b5:10de:1533`, signed HPE VBIOS `92.00.A0.00.03`, `80 GiB` HBM2e per card
with hardware ECC and Hardware Row Remapper, `128 GiB` BAR1, PCIe Gen4, MIG, 5x NVDEC, NVJPG, and OFA verified under
unmodified stock `nvidia-open`). The initial CMP cards fell to four glitch routes:

- **Card G:** the community pulse train.
- **Card H:** where that train did not work, by mapping where the glitch lands in the GPU's boot and then slowing the
  rail's fall ([`docs/SWEET_SPOT.md`](docs/SWEET_SPOT.md)).
- **Card E:** it went from under straight to link loss or a skipped fuse check on every shape push2 can make. It
  needed firmware that lets a PMBus write run across the reset release (push3, [`docs/PUSH3.md`](docs/PUSH3.md)), so
  the rail can still be low at the release and come back up a few µs after it
  ([`docs/OVERLAP_EDGE.md`](docs/OVERLAP_EDGE.md)).
- **Card C:** one VID step shallower with a slow ramp, so its real NVVDD trough matched card E's winning 334 mV. Its
  regulator undershoots the command by about 60 mV, so the shots that looked right on the command were too deep.
  Mapping its poison edge took hundreds of shots; a 100 ms reset that clears a poisoned fuse controller in-boot
  (`POISON_RESET`, [`docs/RUNNER.md`](docs/RUNNER.md)) made each poison cost seconds instead of a power cycle.

[`tools/hunter/goldilocks_hunt.py`](tools/hunter/goldilocks_hunt.py) plans, runs and reads back the strategy for a
person or an LLM agent, and [CiMP](#cimp-the-whole-bench-behind-one-command) puts the configuration, a live status panel
and the hunter behind one command. One-step dither (`revert` 2) is in the firmware too, but it did not finish a card: see
[What moves the window](#what-moves-the-window). The method, wiring, parts and results are on cmp.wiki:

- [Voltage-glitch unlock: lab method on a Pico 2 W](https://cmp.wiki/wiki/Voltage-glitch_unlock:_lab_method_on_a_Pico_2_W)
- [Voltage-glitch unlock: lab results and fuse findings](https://cmp.wiki/wiki/Voltage-glitch_unlock:_lab_results_and_fuse_findings)
- [Voltage-glitch unlock (GA100VFI)](https://cmp.wiki/wiki/Voltage-glitch_unlock_(GA100VFI)), the community page
- [Fuse reference: every field and how to compute it](https://cmp.wiki/wiki/Fuse_reference:_every_field_and_how_to_compute_it)

> **Burning FF records is permanent and can brick a card.** `cimp hunt`, `cimp watch`, and `tools/fuseplan/` only
> glitch, read or compute plans (`cimp hunt` never burns, `NO_ON_HOLD=1`); a glitch by itself changes nothing
> permanent, and a power cycle returns an unburned card to stock. The burner core (`tools/burn/vfi_burn.py`, wrapped by
> `./cimp burn` and `./cimp start`) is verified end-to-end on silicon across Green, Yellow, and full Red A100 conversions; only a person at an interactive
> terminal can run it (`--step` by default, never `--yes`). You probe a powered card's board with needles and pull its
> reset line; a slipped probe can damage
> the card or the host. Use at your own risk. The after-the-burn parts write only volatile state: `tools/pcie/` writes
> PCIe registers of a finished card under the driver (redone at every boot; a wrong step can halt the host), and
> `driver/` changes how the driver sizes memory.

## CiMP: the whole bench behind one command

(Yes, the name is on purpose.)

CiMP (`./cimp`, or `python3 tools/cimp/cimp.py`) is the front door to everything in this repository. You describe
your bench once, and it drives the launcher, the runner and the hunter for you, shows you what the bench is doing in
plain words, and tells you when to touch the fan. Standard library Python on the controller (plus Node.js on the
controller for `plan` / `burn check` and on the bench host for `arm-check` / `burn`). `cimp hunt` and `cimp watch` only
glitch and read (`NO_ON_HOLD=1`, never burn) and hand over when a goldilocks is held; the guarded OTP burner (`./cimp burn`
and Stage 6 of `./cimp start`, backed by `tools/burn/vfi_burn.py`) performs the interactive step-by-step fuse burns (verified end-to-end on silicon across Green, Yellow MIG/media, and Red native A100 conversions) and only a person at an interactive
terminal can run it.

First card with CiMP? Start with the step-by-step [quick start](docs/walkthrough/QUICKSTART.md) (full walkthrough with screenshots, recovery guide and known issues in [`docs/walkthrough/`](docs/walkthrough/)).

| Command | What it is for |
|---|---|
| `./cimp start` (`./cimp ui`) | Unified auto-detecting terminal UI: routes 10 GB (`0x2082`/`0x20F1`) cards into the 6-stage Software AIO TUI (no Pico, `[0]`/`[8]` switch) and 8 GB (`0x20C2`/`0x20B5`) cards into the 7-stage Pico VFI UI, with zero-flag auto-profile selection and silicon Die-ID auto-identification (`die_<8hex>` for new cards; or pass `--card <label>` explicitly), bench check, cold read (`RECONFIG_OVERRIDE` guard), fuse checkboxes, `[M]` HBM topology & pinned `memtest_vulkan` runner, required bench sync, auto-hunt compass, pre-burn brief, interactive `[B]` StepBurn / `[A]` BurnAll (Green, Yellow, Red, or 1-shot Combined), cold cycle, and verify. See [`docs/CIMP.md`](docs/CIMP.md#start-all-in-one-single-screen-terminal-ui). |
| `./cimp setup` | Guided bench profile setup: find a bench on the LAN or enter its IP, verify and pin the SSH host key SHA256 fingerprint, choose WoL / IPMI / manual (with DHCP reservation guidance), store optional SSH/IPMI passwords in `0600` files (never echoed or stored in `config.json`), probe permanent MAC / Pico `/dev/serial/by-id` / BMC IP read-only while enforcing existing identity and `bench_id` gates, and run `./cimp config --test`. |
| `./cimp demo` | Offline isolated `SIMULATED EXAMPLE` through the real CiMP AIO TUI and Mission Control Observer (`intake -> hunt -> hold -> burn -> verify`) using synthetic temporary state only (no serials, UUIDs, or ECIDs; unable to reach SSH, serial, IPMI, WoL, `/dev/mem`, telemetry, or real profiles). |
| `./cimp doctor` | Read-only "What's wrong?" check (settings, bench reachability + local `/24` DHCP sweep, strict host key, WoL/BMC power, card family, driver, Pico, temp, burnstate) with `OK` / `PROBLEM` / `NOT CHECKED` and one next step (also `[!]` in both 8 GB and 10 GB TUIs). |
| `./cimp config` | Set up a bench once, interactively: the bench host, required `bench_mac` / `wol_mac` or explicit `bench_id` expectation verified against the bench's live permanent physical NICs (`/sys/class/net/<if>/device`, `addr_assign_type == 0`, preferring non-USB NICs; plus TTY-only `--init-bench-id` requiring typed `INIT BENCH <id>` and owner-only `--reanchor-bench-id` requiring typed `REANCHOR <profile>` to recover a missing or garbled anchor on an armed bench without clearing burnstate, or `REPLACE NICS <profile>` to move the anchor after you replace one of the bench's NICs), ssh (key or password, jump host), power control (Wake-on-LAN, IPMI, or "press the button" with `POWER=manual`), the Pico port, the log directory, the temperature gate, and your cards. Identity edits refuse while the bench lock is held. Profiles keep several benches apart (`--profile`), one profile per physical bench: a second profile naming a NIC of the same bench is refused. It writes `bench.conf` and the ssh settings for you. |
| `./cimp config --test` | Read-only checks of all of that (ping, ssh, the Pico port, the bench's Python, no `nvidia` or `nouveau` module in `/proc/modules` (FAIL, never PASS, when it cannot be read), and whether a `HotPlug+` PCIe root port needs `mask_pciehp=1`): exit 1 if anything is wrong. Run it before every session. |
| `./cimp plan ...` | Inspect a cold `vfi_snap.py --rows` snapshot (or capture one with `--snap`, which requires configured bench identity and refuses to overwrite existing snapshot files), choose proven unlock groups (`compute`, `memory`, `pcie`), compute and cross-check the burn plan (Python + Node), save mode 0600, optionally `--register` the card profile, and print a `--brief` / `--json` verification summary. |
| `./cimp hunt ...` | The goldilocks hunter with your profile's settings (`NO_ON_HOLD=1`, never burns): plan a phase, dry-run it, then run it for real with `--execute`. It stops on any hold, poison, latch or outcome it does not know. |
| `./cimp watch` | A live panel in a second terminal: the phase in plain words, temperature with age and `STALE` flagging when idle/held, opt-in `--live-temp` polling under a non-blocking `/run/lock/vfi-pico.lock` lock, a fan cue, and the last eight shots as words. `--log` gives one line per change. |
| `./cimp burn ...` | Guarded interactive OTP fuse burner CLI wrapping `tools/burn/vfi_burn.py` (end-to-end verified on silicon across Green, Yellow, and Red native A100 burns; interactive human terminal only): `check`, `status`, `arm-check` (uses up the hold), interactive TTY `run` (`ssh -t`, `--step` default, never `--yes`), and cold post-burn `verify` (run `./cimp cycle` first; includes fuseplan no-op check and clears `verify_required`). |
| `./cimp cycle` | Cold power-cycle the bench (`cycle.sh`, `45s` post-burn `offwait` floor), verify physical-NIC identity (cached physical NICs used only when the bench is hung or powered off before IPMI recovery) and that `/proc/sys/kernel/random/boot_id` changed, and clear the armed marker in `bench-burnstate.json` while keeping `verify_required` active bench-wide across profiles targeting the same bench until `./cimp burn verify --card <label> --capture` (or owner-only `./cimp burnstate clear-verify --card <label>` / `./cimp burn resolve`). |
| `./cimp burnstate ...` | Inspect bench-wide cross-profile `bench-burnstate.json` (`show`, verified against live physical NICs with no endpoint/IP/DNS inference, surfacing owed state even under conflicts or unidentified legacy records; permanent retirement sidecars live in `retired-id-*.json`, `retired-mac-*.json`, and `burnstate.retired.json`; unidentified legacy owed records and extended-branch state fail closed), or run owner-only interactive `clear-verify --card <label>` (alias: `./cimp burn resolve --card <label>`, `ABANDON <label>`), `ack-suspect --card <label>` (`SUSPECT`), `bind-replan --card <label>` (`REPLAN <label>`, binds a die-less legacy replan entry to its fresh post-abandon capture), and `rebind --profile <p>` (`REBIND <profile>`, exits non-zero when refused) actions logged to `burnstate-journal.jsonl`. |
| `./cimp mem ...` | HBM memory toolkit (`tools/cimp/cimp_mem.py`, `docs/HBM_BAD_BLOCKS.md`, `docs/CIMP.md`): SHA-256-pinned `memtest_vulkan` v0.5.0 runner + IFTTT loop (`cimp mem run`, also Stage 2 `[M]` -> `[R] RunMemtest`), read-only 6-stack GA100 HBM2e topology decoder (`cimp mem topo`, Stage 2 `[M]` -> `[T] Topo`), receipt comparator (`cimp mem compare`), and 64 KiB bad-block triage/retirement planner alongside native A100 Hardware Row Remapper (`Xid 63`) guidance. |
| `./cimp a100 ...` | Native A100 80GB/40GB PCIe conversion helper (`tools/cimp/cimp_a100.py`): `fetch-kit`, `remote-backup`, `preflight`, `bridge-check`, `blackbox`, `backup`, `flash-vbios`, `patch-inforom`, `oc-payload`, and `verify-live`. |
| `./cimp diag ...` | Post-unlock GA100 diagnostics for both 8 GB and 10 GB cards (`tools/cimp/cimp_diag.py`, [`docs/TEN_GB.md`](docs/TEN_GB.md)): `sm-check` (IMC/SMEM/RegFile/FP64/FP16/BF16 WMMA + advisory `%smid -> GPC:TPC`), `vram-stress`, driverless `pramin` sweep (`52..512 MiB`), `qualify` (BDF-joined SM/BF16, per-model idle leakage, PCIe AER, ECC/Xid), `blackbox`, and `bridge`. |
| `./cimp 10g ...` | Software-only 10 GB CMP 170HX (`0x2082`) AIO unlocker (`tools/cimp/cimp_10g.py`, [`docs/TEN_GB.md`](docs/TEN_GB.md)): `intake`, fail-closed volatile `probe48g`, software `rir` DSOV unlock, live-rebuilt strict-order `plan`/`burn`/`verify-cold`, interactive `tpc-matrix`, and two-pass A100-PCIE-40GB (`0x20F1`) `a100` conversion. |
| `./cimp media ...` | In-app GA100 hardware media and memory verifier (`cimp media test`): exercises 5x NVDEC decode, NVJPG, OFA optical flow, and HBM2e ECC sweeps with private (`0600`) receipts (`--local`, `--host`, or `--temp-driver`). |
| `./cimp observe` | Read-only Single-Pane Observer v2 web dashboard (`cimp observe`, zero-flag profile auto-discovery, loopback `127.0.0.1:8766` default) showing the 7-stage bench pipeline, live glitch hunt KPIs and dual-axis trough/thermal sparkline, fuse plan & burn progress, silicon geometry, Stage 7 Media/ECC PASS card, 80 GiB HBM IFTTT & Hardware Row Remapper telemetry, unified activity timeline, and collapsible multi-boot power-cycle inspector (`--json` works offline). |
| `./cimp pico ...` | Fresh-Pico firmware verification, flashing (normal 150 MHz `pwmvid` `lab-psr1-push3` UF2s in `firmware/prebuilt/` with `board=` and `build=` verification via `picotool` or `RP2350` mass-storage, plus opt-in `--auto-bootsel`), reproducible source build, and `ga100vfi` host setup (`docs/PICO_FLASH.md`). |
| `./cimp support-bundle` | Export an atomic private (`0600`) redacted `.tar.gz` diagnostic archive (`cimp support-bundle`) with zero MACs, IPs, GPU serials, hostnames, die IDs, or private keys. |
| `./cimp telemetry ...` | Opt-in hardware-free glitch physics telemetry (`status`, `on`, `off`, `preview`, `export`, `send`); prompts `[y/N]` up front on first interactive launch (default OFF), includes a random per-install ID (not derived from hardware) to group repeat runs, honors `DO_NOT_TRACK=1`/`CIMP_TELEMETRY=0` everywhere, and enforces strict schema allowlists plus a fail-closed privacy firewall (zero IPs, MACs, serials, paths, credentials, or die IDs). |
| `./cimp version`, `./cimp update` | Show the local CiMP version and build number (`v2.2.0 b<N> (<sha>)`, also shown top-right in `./cimp start`), check the repository for newer commits, and interactively pull fast-forward updates (`git pull --ff-only`) while re-verifying the frozen core SHA-256 pin. |
| `./cimp ladder`, `./cimp classify` | What each frame means; name every shot in a log. |

Every boot it runs goes through the same checks before a shot is fired: a fresh-boot guard (a short uptime and a boot
id that changed across the power cycle), the plan files' checksums
on both machines, a preflight (firmware marker, who owns the rail, the card's VRM profile, no driver), the card's
identity (GPC and SM masks) **and, since 2026-11-22, its die ID**: fuse rows 8 to 15 must match the dump your plan was
made from. Two of the lab's cards reported identical masks, and only the die ID told them apart. Then a two-sided
temperature gate, and the first shot of every boot is never scored.

### Before either way

```sh
# Skip git clone if you already have the checkout.
git clone https://github.com/darkmaniac7/cmp170hx-8gb-vfi-tools && cd cmp170hx-8gb-vfi-tools

# Track A: 8 GB card (10de:20c2, Pico 2 VFI bench)
# 1. Plug in a fresh Pico 2 and run `./cimp pico flash --board pico2_w --local` (docs/PICO_FLASH.md).
# 2. Bench host: `/opt/vfi/venv` with patched ga100vfi (`./cimp pico setup-host`), Node.js, and a glitch boot with no nvidia driver.
# 3. Controller: ssh key to the bench + power control (IPMI, Wake-on-LAN, or POWER=manual).
./cimp config                         # set bench_mac / wol_mac (or bench_id) and add your card
./cimp config --test                  # every check green before you go on
./cimp start                          # auto-detects card and launches the 7-stage 8 GB TUI

# Track B: 10 GB card (10de:2082, software RIR, NO Pico required)
# Local Linux host with Secure Boot off, iomem=relaxed, pci=noaer, and no nvidia/nouveau loaded:
./cimp start                          # auto-detects 0x2082/0x20F1 locally and opens the 6-stage 10 GB TUI
# Remote SSH 10 GB bench (no Pico or /opt/vfi/venv required):
./cimp config --set bench_host=<bench-ip> --set bench_user=root \
  --set ssh_auth=key --set ssh_key=~/.ssh/id_ed25519 --set bench_py=/usr/bin/python3
./cimp config --test && ./cimp start --mode 10g
```

### With an agent (the way it is meant to run)

The repository has an [`AGENTS.md`](AGENTS.md) (with `CLAUDE.md` and `GEMINI.md` pointing to it), which most coding
agents read on their own when they open the repository. It holds the rules they never break, a first-session
walk-through that guides you from an empty bench to the first hunt, the loop, the exit codes, how to talk to the
person at the bench, what to do on a hold, and a troubleshooting table. Give the agent a shell on the machine with
this checkout (it reaches the bench over ssh, as configured), then paste something like this and fill in the card:

```text
You are running a voltage-glitch campaign on a CMP 170HX 8 GB card with the tools in this repository.
Read AGENTS.md and follow it, then README.md, docs/AUTONOMOUS_AGENT.md and docs/SWEET_SPOT.md, and run
`./cimp hunt strategy`.
Card: <label> (already set up in cimp). Goal: hold a goldilocks frame on it, then stop and tell me.
Loop: `./cimp config --test`; plan one phase with `./cimp hunt <phase> --out <file>`; dry-run it with
`./cimp hunt run <file> --card <label>` and show me the first dry run before you execute anything; run it with
`--execute`; follow it with `./cimp watch --log`; when it ends, `./cimp hunt tally <run dir>` and pick the next
phase from the strategy.
Stop and ask me on any hold, a poison or latch you cannot clear, an outcome you do not recognise, and anything
physical (cards, probes, harness, fan). Never sense, arm or burn fuses yourself.
Keep a journal of every run, and cite the run log for every claim.
```

From there it can run all night: many boots and thousands of shots, every one logged the same way. It will ask you
for the fan when `cimp watch` says so, and it hands over when a goldilocks is held. What stays with people, and the
guard rails, are in `docs/AUTONOMOUS_AGENT.md`. The burner core is verified end-to-end on silicon across Green, Yellow, and full Red A100 conversions;
only a person at an interactive terminal can run it (`cimp hunt` never burns, `NO_ON_HOLD=1`, and `cimp burn run`
refuses non-TTY stdin and has no `--yes`).

### By hand

For a guided single-screen flow, run `./cimp start` (auto-detects 8 GB vs 10 GB; pass `--card <label>` or `--mode 8g|10g` explicitly; see [`docs/CIMP.md`](docs/CIMP.md#start-all-in-one-single-screen-terminal-ui) and [`docs/TEN_GB.md`](docs/TEN_GB.md)). Every step also works directly from the CLI:

```sh
# --- 8 GB (10de:20c2, Pico 2 VFI) ---
./cimp hunt strategy                                 # the search order and the stop rules, worth reading once
./cimp hunt train --out plan.json                    # plan a hunt phase (or use Stage 4 Mode 1 Adaptive Turbo / trough)
./cimp hunt run plan.json --card <label>             # dry run: every boot and shot it would fire
./cimp hunt run plan.json --card <label> --execute   # power-cycle and shoot; stops on a hold
./cimp watch                                         # live terminal panel (or `./cimp observe` for browser Observer v2)
./cimp hunt tally hunt-logs/<run>                    # what happened, per cell, and which phase to plan next
./cimp burn run --card <label>                       # once a goldilocks is held: interactive step-by-step OTP burn (TTY only)
./cimp cycle                                         # cold power-cycle (cycle.sh), verify boot_id, clear armed marker
./cimp burn verify --card <label> --capture          # capture cold post-burn snapshot, verify + no-op check, clear verify_required
./cimp burnstate show                                # inspect bench-wide burnstate (owner-only escapes in RECOVERY.md)

# --- 10 GB (10de:2082, Software RIR, no Pico) ---
./cimp 10g intake --bdf 0000:01:00.0                 # driverless 512+8-row dump, RIR decode, 40/48 GiB binning
./cimp 10g rir open-plm --bdf 0000:01:00.0 --execute # open BAR0 PLMs via gpu_unlock.ko (0x2082 only)
./cimp 10g rir burn --bdf 0000:01:00.0 --yes-burn    # burn proven row-0 0x00950015 RIR DSOV record
# Full S5/AC cold power cycle so DSOV=0 latches, then refresh intake (clears RIR gate):
./cimp 10g intake --bdf 0000:01:00.0
./cimp 10g plan --ecid <ECID> --pass 1               # build Pass-1 strict-order FF + 0x20F1 plan (zero columns)
./cimp 10g burn --bdf 0000:01:00.0 --plan <plan.json> --yes-burn
# Full S5/AC cold power cycle, then cold-verify Pass 1 and flash signed HPE A100-PCIE-40GB VBIOS:
./cimp 10g verify-cold --bdf 0000:01:00.0 --plan <plan.json>
./cimp 10g a100 flash --bdf 0000:01:00.0 --rom 92.00.90.00.08.rom --execute
# Full S5/AC cold power cycle onto A100 VBIOS (subsys=0x145F, GFW=0x3FF), refresh intake, sync InfoROM (EEN OFF):
./cimp 10g intake --bdf 0000:01:00.0
./cimp 10g a100 inforom --bdf 0000:01:00.0 --match-img-ids --no-ecc --execute
# Pass 2 guarded columns -> cold-cycle -> verify-cold -> InfoROM EEN ON (ECC-capable dies) -> cold-cycle:
./cimp 10g plan --ecid <ECID> --pass 2
./cimp 10g burn --bdf 0000:01:00.0 --plan <pass2.json> --yes-burn
./cimp 10g verify-cold --bdf 0000:01:00.0 --plan <pass2.json>
./cimp 10g a100 inforom --bdf 0000:01:00.0 --execute

# --- Post-conversion qualification (both 8 GB A100-80GB and 10 GB A100-40GB) ---
./cimp a100 verify-live --local --bdf 0000:01:00.0   # nvidia-smi, BAR1, ECC, and ~90% VRAM sweep
./cimp diag qualify --bdf 0000:01:00.0               # UUID-pinned SM/BF16, VRAM+CE, idle power leakage, PCIe AER, ECC/Xid
```

A card is a few values from `tools/vfi_snap.py` on a cold boot: `./cimp config --set card.b.tag="card B"
--set card.b.gpc=0x00000023 --set "card.b.smc=SM now=70 ceiling=110"`. If you will burn from a plan, also give
`plan_local`, `plan_remote` and `plan_files`, and set `die_dump` to the 512-row dump among them (a dump with `ff_rows`,
or the file `vfi_snap.py --rows` writes): then a different card in the slot stops the run at preflight.

### Which phase first

- **A stock card (70 SMs):** start with the community train (`hunt train`) and cap it at one or two hundred shots;
  in the lab's logs it produced one stock hit in 5,335 train shots. Then follow `docs/SWEET_SPOT.md` (`readmap`,
  `init`, `slow`); for a card that goes from under straight to link loss, the push3 overlap edge (`hunt overlap`,
  `docs/OVERLAP_EDGE.md`).
- **An already-burned card that needs one more record** (the lab's GEN23 pass): the single slow dip. It hit four
  burned cards in two or three shots each, at a real NVVDD trough of 309 to 322 mV:

  ```sh
  ./cimp hunt slow --v 381,375,368,362,356 --s1-from -55 --s1-to -55 --reps 3 \
        --poison-reset --out g23.json
  ```

  Sentinel-0 continuation (`SENT0_CONTINUE=1`) is now on by default for hunter plans because on two cards a clean
  `DSOV=1` sentinel-0 frame came one step before the hit (pass `--stop-on-sent0` for legacy strict stop behavior).
  You can pass any generated hunt plan into the TUI with `./cimp start --card <label> --hunt-plan g23.json` or load it
  interactively in Stage 4 with `[L]`. Keep `TRACE` off and the NVVDD probe lead off the card for
  production hunts; `TRACE` requires debug firmware (`fw=lab-psr1-push3-debug`) plus the NVVDD lead and is only for
  short trough-offset calibration runs. Do not reuse the recipe from a card's first unlock: on one burned card the
  community train it had hit with before gave 500 shots of "under" or a lost link and never a single DSOV 0 frame.

### What the lab learned that applies to every card

- **Never score the first shot of a boot.** It starts from the idle rail and lands 26 to 40 mV shallower; none of
  the lab's 12 goldilocks frames was a first shot. The runner already skips it.
- **Aim by the real trough, not the command.** The regulator undershoots by 39 to 60 mV depending on the card (steady
  within a card). With an NVVDD probe and `--trace`, two shallow shots tell you the offset.
- **On a burned card a lost link needs a cold power cycle.** A reset, a rail dip or a PCI rescan does not bring it
  back. The launcher power-cycles for you; budget the time.
- **Temperature is a gate, not a knob.** Within a recipe it made no measurable difference to losses. Keep it in a
  band and let the depth do the work.
- **Identify cards by die ID.** See above.

`docs/CIMP.md` has every command, setting, profile, environment variable and the watch panel in detail;
`docs/AUTONOMOUS_AGENT.md` has the agent's side: what it controls, its loop, its stop rules and the guard rails
(`cimp config --yes`, `--json` and `watch --log` are made for it).

## What is here

| Path | What |
|---|---|
| `firmware/` | Thirteen patches (`0001..0013`) against pico-ga100vfi (`git am`-ready), with a README. The current firmware is push3 (`fw=lab-psr1-push3`, `0011`): push2 plus one change, a PMBus write may run across the reset release (`docs/PUSH3.md`). push2 (`0009`): `PEX_RST` released by a primed hardware alarm from SRAM, on time from the first shot of a boot, and a timeline that fails closed (card kept in reset on a failed step). Also: each card's own VRM profile restored after every shot, a classifier that stops at a poisoned fuse controller and no longer writes EN_SW_OVERRIDE unless asked, an unlock that always writes and reads back the config registers, lab knobs, per-step timing telemetry, a passive BAR0 snapshot, and serial replies read to the end of the line |
| `cimp`, `tools/cimp/` | CiMP, one command for both 8 GB and 10 GB benches: auto-detecting terminal UI (`start` / `ui`: 7-stage 8 GB Pico VFI + 6-stage 10 GB Software AIO via `cimp_10g_ui.py`), configurator with profiles (`config`), status panel (`watch`), hunter (`hunt`, `NO_ON_HOLD=1`), fuse planner (`plan`), safe interactive burner CLI (`burn`), cold power-cycle verifier (`cycle`), burnstate inspector (`burnstate`), 10 GB software AIO CLI (`10g`, `cimp_10g.py`), post-unlock diagnostics (`diag`, `cimp_diag.py`), HBM memory suite (`mem`), A100 conversion (`a100`), media/ECC verifier (`media`), Pico firmware flasher (`pico`), Single-Pane Observer v2 (`observe`), redacted diagnostics (`support-bundle`), opt-in glitch telemetry (`telemetry`), build/update checker (`version`, `update`), and ladder (`ladder`, `classify`); see `docs/CIMP.md` and `docs/TEN_GB.md` |
| `tools/ten_gb/` | Standalone stdlib-only 10 GB CMP 170HX (`0x2082`) software RIR unlock, 40/48 GiB binning, volatile stack probe, strict-order Pass 1 / Pass 2 OTP fuse planner/burner with `/var/lib/cimp/` host-global safety gates, HPE A100-PCIE-40GB VBIOS/InfoROM flash, and offline hardware simulator (`sim.py`); see `docs/TEN_GB.md` |
| `tools/burn/` | Guarded 8 GB OTP fuse burner core (`vfi_burn.py`, `ffcheck.py`, `ffmacro.py`, `fuseplan_export.js`, `media_sweep.py`; end-to-end verified on silicon across Green, Yellow, and Red native A100 conversions; interactive human terminal only); see `tools/burn/README.md` |
| `tools/mem/`, `docs/HBM_BAD_BLOCKS.md` | HBM bad-block triage (`badblk_plan.py`), SHA-256-pinned `memtest_vulkan` v0.5.0 runner + headless Vulkan ICD + IFTTT loop (`mem_runner.py`, `./cimp mem run`), and read-only 6-stack GA100 HBM2e topology decoder (`hbm_topo.py`, `./cimp mem topo`) |
| `tools/hunter/trough_hunter.py` | Analytical VRM trough-finder backend (`--mode trough` in `goldilocks_hunt.py` / Stage 4): 2-shot ADC trough calibration, shallow warm-up dwell, overlap escalation with per-pass caps, compact `slow_short`/`slow_mid` probes, and verified Stage 6 `rc=4` floor feedback |
| `tools/hunter/goldilocks_hunt.py` | The goldilocks hunter: plans each phase of `docs/SWEET_SPOT.md` (community train ladder, fuse-read window map, init-phase release-edge scan, slow-slew edge scan, dwell, and the push3 overlap edge) with every step checked against push2's release rule (or push3's, for plans that opt in), drives `bootrun.sh` through a plan (dry run unless `--execute`, stops on poison, latch, holds and unknown outcomes), and tallies runner logs per cell (counts, GFW/DSOV/CRC/mask/sentinel codes, edges, partial CRC codes, the first shot of each boot left out) into the next phase. Never senses or burns; standard library only |
| `tools/runner/` | The push2 per-boot runner (`bisect_shots.py`), park and preflight, and the launchers: `bootrun.sh` (power cycle, fresh-boot guard, plan checksum, host guard, preflight, identity, temperature gate, runner, hold hook), `firstshot.sh` (one fresh boot per step) and `campaign.sh` (a ladder across boots), as the lab ran them; see `docs/RUNNER.md`. Since 2026-11-21 the runner also has the lab's behaviour from cards G and H: read-only stall reads, compass frames, no parks with a 100 ms `PEX_RST` recovery and a healthy-read gate, opt-in shooting through stalls and partials, the sentinel rule for DSOV 0, and a machine-readable line per shot |
| `tools/planner/` | The planner and hunter: an append-only shot ledger, a log parser, a next-shot planner (loss island, delay sweep, CRC compass, drift loop) under never-rules, and `hunt.py`, which runs plan, launch, ingest in a loop with stop rules (dry run unless `--execute`). Example card and family files, an empty ledger and a small synthetic sample; see `tools/planner/README.md` |
| `tools/hostsim/` | Host simulation of the firmware's shot timeline: compares push2 and push3 shot by shot (`run.sh`, 90 checks) |
| `tools/diag/` | Post-unlock GA100 diagnostic suite (`sm_health_check.cu`, `vram_stress.cu`, `pramin_probe.c`, optional GPL-2.0 `gpcprobe/` kernel module; driven by `./cimp diag`) plus two gentle 700 mV Pico bench checks (`timing_controls.py`, `enswtest.py`) |
| `tools/vfi_preflight.py` | Read-only checks before a session: firmware marker, who controls the rail, the card's six VRM profile registers (stops on a leftover fast value), host lockdown, driver, config space, FUSECTRL, GFW boot progress |
| `tools/vfi_park.py` | Hold NVVDD at stock under PMBus, pulse PEX_RST, wait, read config space, hand the rail back |
| `tools/vfi_rescue.py` | The same sequence step by step with diagnostics, for a card whose link is gone after a crash |
| `tools/fuseplan/` | Offline fuse planner (`fuseplan.html`, one file, no network): SM and memory ceilings, the 80 GB check, the PCIe fields and, from a complete read, the FF record words in the lab order with a simulation and an export for `ffcalc sim`. Computes only; matched the lab's burned records on its seven cards |
| `tools/vfi_snap.py` | Register snapshot (fuse status, gates, SM count, FB partitions, the PCIe option words) to a 0600 JSON file; `--rows` adds two passes over the 512 fuse rows with the controller's READ command |
| `tools/vfi_trace.py` | NVVDD trace capture per shot with its outcome (debug firmware), back-to-back or first-shot mode |
| `tools/vfi_hunt.py` | Stop-and-hold hunter: shots at one setting until a clean goldilocks, which it leaves held |
| `tools/vfi_edge.py` | Edge tracker: walks the train timing along a card's lethal edge in short cells, with a crash budget |
| `tools/vfi_common.py` | Shared code: park, poison-safe classify, bounds, the no-dip check, per-boot shot ledger |
| `tools/pcie/` | After the burn: PCIe Gen3, then Gen4, at every boot on finished cards, as the lab runs it on its EPYC server. A systemd service with a crash-loop guard, the driver walk to Gen3 (`cmp-rmwalk`), the seven E1 PHY writes with single 32-bit stores (`cmp-e1steps`, refuses a card whose `OPT_PCIE_BOOT_GEN23_DIS` is still set), one retrain to Gen4, a Gen3/Gen4 switch and a link monitor; see `tools/pcie/README.md` |
| `driver/` | After the burn: `fb-geometry-80g.patch` for the cmpunlocker driver (open-gpu-kernel-modules 615.71.09). It gives a card 80 GiB only when the card's own masks show 10 of 12 FB partitions active, keeps 64 GiB otherwise, with a kill switch and a log-only mode; see `driver/README.md` |
| `tests/` | Offline tests against a simulated Pico, voltage controller and card, a fake `ga100vfi` package for the runner, fake `ssh`/`scp`/power tools for the launchers, and a fake sysfs, BAR0 and `setpci` for `tools/pcie/` |
| `docs/walkthrough/` | Illustrated 10-chapter CiMP walkthrough (`WALKTHROUGH.md`), 2-track `QUICKSTART.md`, `RECOVERY.md`, `KNOWN_ISSUES.md`, and terminal screenshots (`img/`) |
| `docs/TEN_GB.md` | 10 GB CMP 170HX (`0x2082`) Software AIO guide (6-stage TUI, RIR unlock, 8x8 TPC matrix, A100-PCIE-40GB flash, host-global `/var/lib/cimp` safety) and `./cimp diag` qualification reference for both 8 GB and 10 GB cards |
| `tools/cimp/cimp_a100.py` | A100 conversion automation (`fetch-kit`, `remote-backup`, `preflight`, `bridge-check`, `blackbox`, `backup`, `flash-vbios`, `patch-inforom`, `oc-payload`, `verify-live`) |
| `tools/diag/sm_health_check.cu` | Standalone SM80 post-unlock per-SM health checker: sweeps all 128 immediate constant cache (`c[0][0x160..0x35C]`) parameter slots across all 4 warp subpartitions (`warpid % 4`) against indexed `LDC`, plus 48 KiB SMEM walking-1/0 and FP32/INT32/FP64/WMMA checks (`nvcc -O3 -arch=sm_80 -o sm_health_check tools/diag/sm_health_check.cu && ./sm_health_check --all`, or run via `./cimp diag sm-check`) |
| `docs/GUIDE.md` | Start here: the whole route from candidate card to Gen4 x16 at 80 GiB, in order, with checklists, the troubleshooting table and where to read more |
| `docs/ALLSPARK.md` | Community-compiled CMP 170HX to A100 unlock guide (2026-11-18 to 2026-12-14), with thanks to everyone involved: RIR and voltage-glitch gates, BAR0 fuse-write mechanics, ordered FF and column burns, A100 VBIOS cross-flash, ECC, MIG, vGPU, SR-IOV and recovery |
| `docs/OVERLAP_EDGE.md` | What finished card E: the map of the release-edge window push3 opened, the shot, and how to scan it on another card |
| `docs/PUSH3.md` | The push3 firmware change: what changed, why it is safe, how it was checked, how to flash it and the BOOTSEL trap |
| `docs/CIMP.md` | CiMP: commands, every setting, profiles, environment variables, ssh keys and passwords, the watch panel |
| `docs/SWEET_SPOT.md` | The strategy that finished cards G and H, in order, with both cards as worked examples and their data: the community train, the fuse-read map, the init phase, the slow slew, the hold |
| `docs/METHOD.md` | How the lab searches now, and why: on-time release first, park-normalized shots, slow slew and a lower restore against link loss, restore 588 mV against the controller latch, delay as a knob and the 47 µs rule, CRC as a compass, what one card showed, the search order that worked best |
| `docs/MEASUREMENTS.md` | What the bench measured: write time, release slip, the 36 µs width floor, EN_SW_OVERRIDE, sticky poison, the controller-off latch |
| `docs/RUNNER.md` | How to use the runner and the launchers |
| `AGENTS.md` | Instructions for an LLM agent that runs the bench: the rules, a first-session walk-through, the loop, exit codes, talking to the person at the bench, holds, troubleshooting (`CLAUDE.md` and `GEMINI.md` point to it) |
| `docs/AUTONOMOUS_AGENT.md` | Running the bench with an LLM agent: access, the loop, the goldilocks hunter's loop and stop rules, the guard rails, what stays with people |
| `docs/UPSTREAM_PR.md` | Pull request text for the firmware patches |

## Setup

### Controller machine (the PC you run `cimp` on)

The controller needs `bash`, `ssh`, `scp` and `python3` on `PATH`, and nothing else: the plan-file SHA gate
pulls the bench copies with scp and hashes both sides with Python's `hashlib`, so no `sha256sum` and no GNU
coreutils are required (on macOS the Xcode Command Line Tools cover ssh, scp and python3).
`./cimp config --test` checks all of it. One exception today: the power-cycle probes in
`tools/runner/bootrun.sh` still shell out to `timeout`, which stock macOS does not ship, so macOS users
need `brew install coreutils` with its `gnubin` directory first on `PATH` until those probes move to
ssh's own timeouts.

### Common bench host preparation (both 8 GB and 10 GB)

1. **Secure Boot off.** `/sys/kernel/security/lockdown` must show `[none]`, or every BAR0 and config write is refused.
2. **Driverless boot for intake, glitching, and burning.** Bind your card (`10de:20c2` for 8 GB, `10de:2082` for 10 GB) to `pci-stub` and keep `nvidia` and `nouveau` blacklisted on the bench boot. A driver build that applies fuse overrides at probe time can write to a card whose DSOV reads 0.
3. **Kernel parameters.** Boot with `iomem=relaxed pci=noaer`.
4. **Memory decode on** for a cold card with no driver (`vfi_preflight.py --enable-decode`, or `setpci -s <bdf> COMMAND=0x0002`; CiMP's 10 GB intake and 8 GB preflight handle this automatically).

### 10 GB (`10de:2082`) software-only setup (no Pico required)

- **Local host:** Python 3 standard library only; no Pico, no spring needles, and no `/opt/vfi/venv` required. Install `gcc` / `nvcc` on the qualification host if you run `./cimp diag` SM/VRAM/PRAMIN checks. Run `./cimp start` directly on the bench.
- **Remote SSH controller -> 10 GB bench:** Set `bench_py=/usr/bin/python3` (plus `ssh_auth=key` and `ssh_key`) in `./cimp config`; see [`docs/TEN_GB.md`](docs/TEN_GB.md#remote-10-gb-bench-setup-ssh-from-a-controller).

### 8 GB (`10de:20c2`) Pico 2 VFI hardware & firmware setup

Hardware, wiring and probe placement: see the
[method page](https://cmp.wiki/wiki/Voltage-glitch_unlock:_lab_method_on_a_Pico_2_W#Parts_and_host) and [`docs/GUIDE.md`](docs/GUIDE.md). In short: a
Raspberry Pi Pico 2 W class board (RP2350), four needles on the back of the card (SDA, SCL, PEX_RST_BUF*, ground),
an optional fifth on NVVDD for the debug build's ADC. No soldering. Take the NVVDD lead off while you glitch: on the
lab's bench an attached lead made one card crash 30 to 70 mV earlier.

- **Node.js on the bench and controller:** required by 8 GB `cimp plan`, `cimp burn check`, `arm-check`, and `burn` cross-checks.
- **Fastest firmware + host setup:** plug in a fresh Pico 2 and run `./cimp pico flash --board pico2_w --local` (prebuilt verified UF2s in `firmware/prebuilt/`, [`docs/PICO_FLASH.md`](docs/PICO_FLASH.md)), then `./cimp pico setup-host` to build `/opt/vfi/venv` on the bench. Or build from source:

```sh
git clone https://github.com/dalzyu/pico-ga100vfi && cd pico-ga100vfi
git checkout e1ebd97                       # the base these patches were made against
git am /path/to/cmp170hx-8gb-vfi-tools/firmware/*.patch
# build per docs/BUILD.md, e.g. for an official Pico 2 W (RP2350A):
#   cmake -S firmware -B build -G Ninja -DPICO_BOARD=pico2_w -DBOARD_RP2350A=ON [-DDEBUG=ON]
python3 -m venv ~/vfi-venv && ~/vfi-venv/bin/pip install ./host
```

Flash the Pico before any lead touches PEX_RST. With all thirteen patches the firmware reports `fw=lab-psr1-push3 board=<board> build=p3-r1`
(`-debug` in the debug build; patch 0012 changes only the host package). The debug build (`-DDEBUG=ON`) is needed only
for NVVDD traces; it samples NVVDD on GP26 on RP2350A boards (GP42 on RP2350B).

## Use

Every tool takes `--bdf` (the card's PCI address) and `--port` (the Pico's serial port), or reads `VFI_BDF` and
`VFI_PORT`. Run as root, with the venv's Python:

```sh
export VFI_BDF=0000:05:00.0                                # yours: lspci -Dn -d 10de:20c2
export VFI_PORT=/dev/serial/by-id/usb-Raspberry_Pi_...     # yours
PY=~/vfi-venv/bin/python

sudo -E $PY tools/vfi_preflight.py --bdf $VFI_BDF --enable-decode
sudo -E $PY tools/vfi_snap.py --rows --label cold-baseline       # keep this file private
sudo -E $PY tools/vfi_hunt.py --v-dip 356 --budget 200            # stops and holds on a clean goldilocks
sudo -E $PY tools/vfi_snap.py --label held                       # read the held state
# After a hold, stop here: the park below drops the held state. Park only when you are done with it.
sudo -E $PY tools/vfi_park.py                                     # always end here
```

The goldilocks hunter (`docs/SWEET_SPOT.md`), from the machine that runs `bootrun.sh`:

```sh
H=tools/hunter/goldilocks_hunt.py
python3 $H strategy                                       # the strategy and the stop rules
python3 $H train --out plan-train.json                    # phase 2: the community train, shallow to deep
python3 $H run plan-train.json --card example             # dry run; add --execute --log-dir logs/train to shoot
python3 $H tally logs/train                               # the map and the next phase (readmap, init, slow, dwell)
```

More examples:

```sh
# first-shot mode: park before every shot
sudo -E $PY tools/vfi_hunt.py --v-dip 331 --t-dip 0 --budget 100 --first-shot
# edge tracker: 10-shot cells, start on the safe side, rotate two depths
sudo -E $PY tools/vfi_edge.py --v-dips 356,356,362 --t-dip-start -140 --crash-budget 60
# NVVDD traces (debug build), two cells, five shots each
sudo -E $PY tools/vfi_trace.py --out traces.json --shots 5 338:-60 331:0
# link gone after a crash
sudo -E $PY tools/vfi_rescue.py
# the lab's per-boot runner, by hand: a ladder in 5-shot cells, park before every shot (docs/RUNNER.md)
sudo -E PARK_EACH=1 $PY -I tools/runner/bisect_shots.py 'card X' '[[450,-60,3,198,750,1,2],[381,-60,3,80,750,0,5]]'
# the same at a 330 us delay (step fields 11 and 12 are delay and gap)
sudo -E PARK_EACH=1 $PY -I tools/runner/bisect_shots.py 'card X' '[[381,-60,3,80,750,0,5,0,-20,0,330]]'
```

Exit codes of `tools/vfi_*.py`: 0 done (or goldilocks held), 1 nothing found or a check failed, 3 stopped by a
safety check (the message says which), 4 park or rescue failed, 5 serial or sysfs error. The runner and the
launcher have their own (`docs/RUNNER.md`).

If one CPU core of your host is suspect, the tools run fine under `taskset`.

## Running a campaign unattended

`tools/runner/bootrun.sh` runs one boot per call: power cycle (Wake-on-LAN or IPMI), fresh-boot guard, plan
checksum, host guard, preflight, card identity, temperature gate, then the runner with a time limit. When the runner
holds a goldilocks, the launcher runs your `ON_HOLD` command if you set one, and otherwise stops and reports. Hosts,
addresses and the card table live in `tools/runner/bench.conf` (start from `bench.conf.example`). `firstshot.sh`
runs one fresh boot per step and `campaign.sh` walks a ladder across boots. `tools/planner/hunt.py` plans the next
shots from a ledger of every earlier shot, runs a launcher, reads its log back and plans again, inside a budget and a
set of stop rules. The lab drove this loop with an LLM agent first; `docs/AUTONOMOUS_AGENT.md` describes what the
agent gets, the loop, the guard rails and what stays with people.

## Shot outcomes

| Outcome | What the reads show | Meaning |
|---|---|---|
| under | DSOV still 1 (the runner also wants CRC `0x55` and a full privilege mask) | dip too shallow, or at the wrong time |
| CRC moved | DSOV 1 and CRC `0x77` (closed) or `0x75` / `0x57` (adjacent) | the shot reached the fuse read's CRC; densify here (`docs/METHOD.md`, section 6). Read as four 2-bit fields, `0x57` is block 0 failed, `0x75` block 2 failed, `0x77` both (`docs/SWEET_SPOT.md`) |
| stall | GFW boot progress not done after the shot; a read-only stall read logs FUSECTRL, DSOV, CRC, the mask and the sentinel | the glitch landed in the fuse read or the GPU's init; a stall with DSOV 0 is held, and by default a stall ends the boot |
| over | DSOV 0, CRC not `0x55` | too deep |
| hit | DSOV 0 and CRC `0x55`, another check fails (usually the privilege mask) | close, not burnable |
| goldilocks | DSOV exactly 0, CRC `0x55`, privilege mask `0xFFFFFFFF`, FPF row readable (and the DSOV write-back, when `CLASSIFY_WRITE=1`) | the target state |
| lost | no link after the shot | the GPU crashed; the next park or shot resets it |
| nack | the voltage controller did not answer on I2C | seen only at crash-prone settings: a crashing GPU disturbs the shared I2C bus |
| poisoned | FUSECTRL or DSOV `0xBADFxxxx` | the dip disturbed the fuse read itself; nothing else is read. It stays poisoned until a power cycle, or until a 100 ms reset once GFW is ready with `POISON_RESET=1` ([`docs/RUNNER.md`](docs/RUNNER.md)); otherwise end the boot |
| fuse unit error | a `0xBAD0xxxx` read (seen at FUSECTRL) | the fuse unit did not answer; nothing else is read. On one card about 1 to 2 % of shots at large delays, never on an exact repeat |
| mistimed | the release was not 0 to 4 µs after t = 0 by the alarm, or a write crossed it | the shot is read but not scored; the runner stops |
| no dip | the reply shows `pwd=0` or `e1` other than `0xc2fa` | the controller dropped the dip writes; the shot did not run |
| controller off | STATUS_WORD `0x2042`, READ_VOUT about 41 mV | the MP2888B turned its output off; no core power until a power cycle |

A poisoned shot read with the stock classifier shows DSOV 0, CRC 0 and privilege mask 0 because nothing was read.
Count a real DSOV flip only when the privilege mask is nonzero. One card here gave about 600 "hit" shots with the
privilege mask stuck at `0xFFFFFEFE`; a sense on one of them poisoned the controller. Wait for the full mask.

## What moves the window

- **First shot versus back-to-back.** The campaign leaves the rail under PMBus control between shots (`revert=0`).
  The first shot after a park starts from the GPU's own PWM-VID control instead, and its trough measured about
  40 mV shallower (270 against 230 mV on the Pico ADC). The two behave like two different settings. One card's
  second goldilocks was the first shot of a cell, right after a park; on another card the lethal timing edge moved
  about 45 µs later in first-shot mode, and on a third, with push2 releasing both on time, 350 mV was under as the
  first shot and lost the link as the second. `--first-shot` (tools) and `PARK_EACH=1` (runner) park before every
  shot, which made later shots behave like first shots.
- **Timing is a continuous knob, with one trap.** `t_dip` sets when the pulse train starts relative to the PEX_RST
  release (tool default -60 µs) and moves in 1 µs steps; depth moves in 6.25 mV controller codes (354 and 356 mV are
  the same code). One card's DSOV flip had a 4 µs wall (-66 µs never flipped, -62 µs did). Another hit after the
  standard 3 x 198 µs train was slid 60 µs later. The trap: the firmware cannot release `PEX_RST` while a voltage
  write is running, so a shot whose write overlaps t = 0 releases late (up to about 60 µs), and a timing map across
  that region moves the release along with `t_dip`. The default train at -60 µs releases on time. Table in
  `docs/MEASUREMENTS.md`. Pulse widths below 36 µs are sent as 36 µs.
- **Temperature.** Let the card settle at its normal idle temperature and hold it there with a fan. Cooling moved
  one card's edge up one code, 43.7 C moved it down, and at 47-49 C every shot was lost. The hits here came at about
  36 to 40 C, read from the controller's own sensor (READ_TEMP1, taken as 0.1 C per bit; the scale is not
  confirmed, so watch the trend, not the number).
- **Shots per boot.** The lab kept to about 200-450 shots between host reboots, in line with community reports
  that nothing hits after about 500 shots on one boot. Every tool that glitches counts shots and lost shots per
  host boot (`--max-shots-per-boot`, default 450; `--max-lost-per-boot`, default 150) in `--state-dir`, and stops at
  the cap. `vfi_edge.py` adds a per-run `--crash-budget` (default 60); the runner has `SHOTCAP`.
- **Pulse length, restore level and the controller-off latch.** On one card, 3 x 198 µs trains at 381 mV with
  restore 750 mV latched the controller off, while trains of 80-120 µs pulses at 388-356 mV did not, and with
  restore 588 mV the 3 x 198 µs train ran from 381 down to 331 mV with a single latch. Start a new card shallow and
  step down.
- **Delay.** `t_dip` and `delay` reach the firmware only as `t_dip - delay`, so delay is one more timing knob, and a
  write must never be in flight across the release (about 47 µs per write), which rules out some delays for each
  train. Hits reported by others sat at delays of 330 to 360 µs; the lab had used 117 µs throughout until
  2026-11-20 (`docs/METHOD.md`, section 5).
- **Recovery and the PCIe link.** On one card a gentler recovery after the dip (stock slew, or restore 625 mV
  instead of 750 mV) kept the link one VID step deeper; on another card a higher restore (800 to 825 mV) did, so try
  both directions. Below about 325 mV commanded the first card's GPU dropped off the bus in every form tried, a dip
  entirely before the release included.
- **Cards differ.** Commanded depth at the hit ranged from 300 to 356 mV across sessions and cards. One card never
  reached goldilocks in about 4,000 shots: it went from under straight to a crash at every depth and timing tried,
  with the fuse read and the lethal event inside the same few microseconds. Details on the results page.

- **One-step dither (`revert` 2).** The firmware can step a dip between two adjacent VID codes, 6.25 mV apart, to
  land between them: even pulses at `v_dip`, odd pulses one code shallower, no restore in between, each step at least
  one 47 µs write (patch `0008`, [`docs/RUNNER.md`](docs/RUNNER.md)). On card E it ran in the form push2 allows, the
  deep code first and the shallower one ending just before the release: every shot came back under. It moved no card
  off its ladder and finished none. What worked between codes was timing on card E (push3) and the ramp on card C
  (a slow ramp at the shallower code). push3 also makes a dither that holds the rail low across the release legal;
  the lab has not run one on a card.

## Safety behavior

- **Park before config reads.** A crashed GA100 under its own PWM-VID control asks for the ~0.3 V floor, and every
  PEX_RST then reboots it into a brown-out; a half-booted card can also answer config reads with CRS, which an
  Intel root complex retries forever (the lab's reading of three silent host freezes, each on a config read right
  after a handback). Park holds the rail at stock
  787.5 mV under PMBus and checks READ_VOUT before it pulses PEX_RST and reads config space. If the link does not
  come back while held, the rail stays held and config space is not read again; if the GPU asks for the floor
  after the handback, the rail is taken back. Every tool that glitches parks at the start, between cells and on
  exit (also on Ctrl-C or a safety stop), except when it holds a goldilocks.
- **Poison-safe reads.** FUSECTRL is read first after every shot and in the snapshot; on `0xBADFxxxx` or
  `0xBAD0xxxx` nothing else is read, and the same holds for a `0xBADF` DSOV (patch 0005). The runner and
  `passive_snapshot.py` (patch 0010) also stop at any `0xBAD0xxxx` read and at a FUSECTRL other than the idle
  `0xE0040000`. A poisoned controller stays poisoned until a power cycle, so a poisoned shot ends the run: the
  runner's boot ends, and `vfi_hunt.py`, `vfi_edge.py` and `vfi_trace.py` stop and park the card.
- **Rail check before config reads.** With `--port` (or `VFI_PORT`), `vfi_snap.py` reads the rail over I2C first and
  does not touch config space when READ_VOUT is below 500 mV, whoever owns the rail.
- **Stalls.** A GFW that is still booting after a shot gets one read-only stall read (FUSECTRL first) and, by
  default, ends the boot without another `g`, `r`/`j` or FLR, as upstream's rule 2 asks. `SHOOT_THROUGH_STALLS=1`
  breaks that rule on purpose and is off unless you turn it on.
- **Release timing.** push2 refuses any shot with a write in flight across the `PEX_RST` release, keeps the card in
  reset when a step fails, and the runner refuses to score a shot that was not released on time.
- **No EN_SW_OVERRIDE writes.** The stock classifier wrote `0x820040` (EN_SW_OVERRIDE) after every shot, and that
  bit survives PEX_RST. With patch 0005 the classifier only reads it, unless you set `CLASSIFY_WRITE=1`.
- **Check that the shot ran.** After every shot the reply must show `pwd=1` and `e1=0xc2fa`; a locked controller
  acknowledges the dip writes and discards them, and the shot would read "under".
- **Firmware and profile checks.** With the fast VRM profile, the tools refuse firmware without the profile
  save/restore patch (stock firmware writes its author's VRM table onto your card after every shot) and refuse to
  start when one of the six profile registers holds its fast value (an interrupted shot: power the card fully off).
- **Bounds.** The firmware has no voltage limits of its own. The tools accept dips of 280-400 mV, recovery of
  550-800 mV, 1-5 pulses of 36-400 µs and `t_dip` within ±1000 µs, and stop otherwise. The runner refuses dips below
  `FLOOR` or above 825 mV and recovery outside 575-825 mV, and the hunter's step check refuses the same; a bad step
  stops the runner before the first shot with a `STOP: step ...` line and exit 2.
- **No driver, no lockdown.** The tools stop if the card is bound to anything but `pci-stub` (or nothing), if the
  `nvidia` module is loaded while the card is not held by `pci-stub`, or if kernel lockdown is on. `bootrun.sh` also
  stops when `nvidia` or `nouveau` is loaded at all, checks from sysfs that a configured `bdf` is a `10de:20c2` card
  before any config access, and turns on only the memory-decode bit.
- **Reads only.** The snapshot is BAR0 reads only by default. `--rows` writes nothing but FUSEADDR and the READ
  command to FUSECTRL, behind an allowlist, never DEBUGCTRL, and restores FUSEADDR. Fuse dumps and the upstream
  campaign's goldilocks log identify the card: keep them private. `tools/diag/enswtest.py` writes EN_SW_OVERRIDE on
  purpose (that is what it tests) and says so.
- **Right card, by die ID.** With `DIE_DUMP` set for a card, the launcher reads fuse rows 8 to 15 (the die ID;
  READ command only, FUSEADDR restored) after the identity check and stops (exit 5) when they differ from that plan
  dump (one with `ff_rows`, or a `vfi_snap.py --rows` file; one whose two passes differed is refused); it prints row
  numbers, never the values. `vfi_snap.py --die-id DUMP` is the same check by hand.
- **The firmware's `u` command** writes the voltage controller's unlock and config-id, as upstream documents. The
  tools use it to take the rail under PMBus control for park and rescue; nothing else is written to the controller
  except through the firmware's own glitch command.

## Status

- **8 GB (`10de:20c2`) -> Native A100 80GB PCIe (`10de:20b5`):** Guarded OTP burner (`tools/burn/vfi_burn.py`, `./cimp burn`, `./cimp start` Stage 6) and all Green, Yellow, and Red native A100 conversion tiers (including single-pass 1-shot `[R]` -> `ALL`, `GPC 0`-safe `OPT_SYS_PIPE_DISABLE`, Stage 6 `[A]` all-tier BurnAll, and Stage 7 `[F]` VBIOS + InfoROM flash with live ECC auto-detection for both ECC and non-ECC cards) are silicon-verified end to end on converted CMP 170HX 8 GB cards running unmodified stock `nvidia-open` (`0x20B5`, `80 GiB` HBM2e with hardware ECC and Hardware Row Remapper, MIG, 5x NVDEC, NVJPG, OFA, and PCIe Gen4). Staged tool verification uses `rc 73` (SHA-256 mismatch), distinct from `rc 74` (Pico lock open failure) and `rc 75` (Pico lock busy).
- **10 GB (`10de:2082`) -> Native A100 40GB PCIe (`10de:20f1`):** Unified 6-stage Software AIO TUI (`./cimp start --mode 10g`) and CLI (`./cimp 10g`) support software RIR DSOV unlock, 40/48 GiB binning, interactive 8x8 GPC/TPC exclusion matrix, strict two-pass FF + column fuse burning with `/var/lib/cimp/` host-global safety gates, and HPE `92.00.90.00.08` VBIOS + InfoROM conversion (verified against real converted 40 GiB and 48 GiB fuse profiles, including 48-to-40 GiB rollback).
- **Post-conversion qualification (`./cimp diag`, `./cimp mem`, `./cimp media`):** Unified SM/BF16, VRAM+CE, driverless PRAMIN, per-model idle power leakage, PCIe AER, DRAM/SRAM ECC SBE + Hardware Row Remapper, and NVDEC/NVJPG/OFA verification work across both 8 GB (`0x20B5`) and 10 GB (`0x20F1`) cards.
- **Analytical trough hunter (`tools/hunter/trough_hunter.py`, `--mode trough`):** Bench-qualified on fresh and repeat silicon with 2-shot ADC trough calibration, shallow warm-up dwell, overlap escalation with per-pass shot caps, compact `slow_short`/`slow_mid` probes, and `NOCYCLE=auto` cold-boot skip.
- **Single-Pane Observer v2 (`./cimp observe`):** Read-only local browser dashboard (`127.0.0.1:8766`, zero external requests) covering the 7-stage bench pipeline, live hunt sparklines, fuse progress, Stage 7 Media/ECC PASS, 80 GiB HBM IFTTT + Row Remapper status, activity timeline, and boot-cycle inspector.
- **Pico 2 firmware (`firmware/0001..0013`) & after-the-burn CMP tools (`tools/pcie/`, `driver/`):** Prebuilt verified `lab-psr1-push3` UF2s (`./cimp pico flash`) plus `git am`-ready patches against `pico-ga100vfi` `e1ebd97` (including aligned 32-bit `Bar0.wr32`, `POISON_RESET`, and `push3` overlap writes). Legacy CMP-mode 80 GB driver patch (`driver/fb-geometry-80g.patch`) and boot-time PCIe Gen4 script (`tools/pcie/`) remain included for cards kept on CMP VBIOS.

Reports welcome.

## Tests

The tool tests need the ga100vfi host package from a pico-ga100vfi clone with the patches applied (it imports
pyserial):

```sh
GA100VFI_HOST=/path/to/pico-ga100vfi/host python3 -I tests/test_tools.py
GA100VFI_HOST=/path/to/pico-ga100vfi/host python3 -I tests/test_runner.py
python3 -I tests/test_launchers.py
python3 -I tests/test_hunter.py
python3 -I tests/test_cimp.py
python3 -I tests/test_cimp_ui.py
python3 -I tests/test_cimp_h12ssl_fixes.py
python3 -I tests/test_burn.py
python3 -I tests/test_snap_offline.py
python3 -I tests/test_adaptive.py
python3 -I tests/test_fuseplan.py
python3 -I tests/test_mem.py
python3 -I tests/test_mem_run_topo.py
python3 -I tests/test_next_wave.py
python3 -I tests/test_pico.py
python3 -I tests/test_red_a100.py
python3 -I tests/test_syspipe_gpc0.py
python3 -I tests/test_trough_hunter.py
python3 -I tests/test_media_test.py
python3 -I tests/test_observer.py
python3 -I tests/test_update.py
python3 -I tests/test_telemetry.py
python3 -I tests/test_diag.py
python3 -I tests/test_ten_gb.py
python3 -I tests/test_cimp_demo.py
python3 -I tests/test_cimp_setup.py
python3 -I tests/test_b128_demo_kit2.py
python3 -I tests/test_cimp_doctor.py
python3 -I tests/test_cimp_phase3_tui.py
python3 -I tests/burn_mutants.py                          # mutation check for tools/burn + vfi_snap
bash tools/fuseplan/tests/run_all.sh <path to cmp170hx-ffcalc>   # or FFCALC=<path>
python3 -I tests/test_pcie.py                             # tools/pcie/, no hardware, about 50 s
tools/hostsim/run.sh /path/to/pico-ga100vfi HEAD~2        # with 0001-0012 applied: push2 (0010) against push3
(cd tools/planner/tests && python3 -I -m unittest discover -s . -t .)
(cd /path/to/pico-ga100vfi/host && python3 -m unittest test_classify test_passive_snapshot test_serial_response)
```

## Upstream

The patches are meant for upstream; `docs/UPSTREAM_PR.md` has the pull request text. They are made against
pico-ga100vfi `e1ebd97`. Upstream has rewritten its history before; if `git am` fails on a newer checkout, the
changes are small enough to apply by hand.

## Credits

[kate-land](https://github.com/kate-land) for the GA100 voltage-glitch method and the original
[ga100vfi](https://github.com/kate-land/ga100vfi) tooling; [dalzyu](https://github.com/dalzyu) for
pico-ga100vfi, which these tools drive; [mellojello_](https://github.com/JosiahWhite) for proving the I2C and
PEX_RST path; [sayhellotojungle/esp32-ga100vfi](https://github.com/sayhellotojungle/esp32-ga100vfi) for the note
that a locked controller silently drops dip writes; the members of the cmpunlocker Discord whose reports are
credited on cmp.wiki.

The 10 GB CMP 170HX software RIR/48 GiB/A100-40GB engine (`tools/ten_gb/`) and native PRAMIN/VRAM/P2P diagnostic helpers (`tools/diag/`) are adapted from [`mattbelli/cmpctl`](https://github.com/mattbelli/cmpctl) by Matthew Belliveau under the MIT License (`tools/ten_gb/LICENSE-cmpctl`). The optional read-only BAR0 kernel module `tools/diag/gpcprobe/gpcprobe.c` is licensed separately under GPL-2.0, adapted from `matstatman/gpcprobe` (see `tools/diag/gpcprobe/README.md`).

## License

MIT, as upstream (see `LICENSE` and `tools/ten_gb/LICENSE-cmpctl`), except the standalone optional kernel module `tools/diag/gpcprobe/gpcprobe.c` which is GPL-2.0 (`SPDX-License-Identifier: GPL-2.0`).
