# Everything on one machine

This guide explains what works when you plug a monitor and keyboard directly into the Linux bench computer holding the CMP 170HX card, with no separate controller laptop, and what does not.

## Quick comparison: 10 GB vs 8 GB on one machine

| Task | 10 GB CMP 170HX (`0x2082` / `0x20F1`) | 8 GB CMP 170HX (`0x20C2` / `0x20B5`) |
|---|---|---|
| Local card detection & fuse intake | **Works natively** (`./cimp start --mode 10g` or `./cimp 10g intake --bdf 0000:01:00.0`) | **Works locally** via `tools/vfi_snap.py --rows` (CiMP TUI uses SSH) |
| Offline fuse planning & HBM topology | **Works natively** (`./cimp 10g plan --intake intake.json --pass 1`, `./cimp 10g tpc-matrix --intake intake.json`) | **Works locally** (`./cimp plan`, `./cimp mem topo cold.json`, `tools/fuseplan/fuseplan.html`) |
| Fresh Pico 2 firmware flash & host setup | Not needed for 10 GB | **Works locally** (`./cimp pico status --local`, `./cimp pico flash --local`, `./cimp pico setup-host --local`) |
| Unlocking DSOV | **Works natively** (`./cimp 10g rir burn --bdf 0000:01:00.0`, software PLM open + RIR row 0, no Pico) | **Does not run unattended on one machine** (multi-boot glitch hunting needs a separate controller) |
| Guarded OTP fuse burning | **Works natively** (`./cimp 10g burn --bdf 0000:01:00.0 --plan plan.json`) | **Requires a separate controller for full CiMP cycle/verify workflow** (see below) |
| Cold power cycle between steps | **Manual by design** (quit CiMP, `sudo poweroff`, wait >= 45 s, power back on, re-open CiMP) | **Cannot cold-cycle itself** (`cycle.sh` powers off the machine running it) |
| A100 VBIOS + InfoROM flash & qualification | **Works natively** (`./cimp 10g a100 preflight --bdf 0000:01:00.0 --rom a100-40g.rom`, `./cimp diag qualify`) | **Works locally** (`./cimp diag qualify`, `./cimp mem run --local`, `./cimp media test --local --groups all`) |

---

## 10 GB CMP 170HX: full conversion on one machine

The 10 GB workflow (`./cimp start --mode 10g` and the `cimp 10g` subcommands) is built to run directly on the Linux machine holding the GPU with zero SSH and no Pico.

### Recommended local 10 GB flow

1. Boot the machine into its driverless Linux boot entry (no `nvidia` or `nouveau` driver loaded) and launch:
   ```bash
   cd ~/cimp
   sudo ./cimp start --mode 10g
   ```
   **What you should see:** Stage 1 scans `/sys/bus/pci/devices` locally, detects the seated `0x2082` (or `0x20F1`) card, and opens the 6-stage 10 GB Software AIO TUI.
2. **Stage 1 `[I]` Intake:** Reads the 512+8 fuse rows locally, decodes RIR slots, and classifies 40/48 GiB topology.
3. **Stage 2 `[O]` Open PLM -> `[D]` DryRun -> `[B]` Burn RIR:** Opens BAR0 PLMs via `gpu_unlock.ko` and writes RIR row 0 (`0x00950015`).
4. **Cold power cycle (manual on one machine):** When you press Stage 2 `[C]` or Stage 4 `[C]` in local mode, `tools/cimp/cimp_10g_ui.py` explicitly refuses to reboot the local machine automatically and displays `LOCAL COLD POWER CYCLE INSTRUCTIONS`:
   1. Press `[Q]` to quit CiMP cleanly.
   2. Power off the machine completely:
      ```bash
      sudo poweroff
      ```
   3. Wait at least **45 seconds** so capacitors discharge (for full AC discharge, flip the PSU switch off or unplug AC power, then turn it back on).
   4. Boot back into the driverless boot entry and run `sudo ./cimp start --mode 10g` again.
   5. After an RIR burn or VBIOS flash, run **Stage 1 `[I]` Intake** so CiMP reads the new post-boot state. After an OTP fuse burn (Pass 1 or Pass 2), run **Stage 4 `[V]` VerifyCold** to verify the burned rows persisted and clear the workspace gate.
5. **Stages 3 to 6:** Plan Pass 1, burn Pass 1, manual cold cycle, Stage 4 `[V]` VerifyCold, Stage 5 A100-PCIE-40GB VBIOS flash, manual cold cycle, Stage 1 `[I]` Intake, InfoROM `IMG` (`EEN OFF`), Pass 2 column burn, manual cold cycle, Stage 4 `[V]` VerifyCold, InfoROM `EEN ON` (on ECC-capable dies), reboot into the NVIDIA driver boot entry, and run Stage 6 `[U]` Qualify (`./cimp diag qualify`).

See [TEN_GB.md](TEN_GB.md) for the complete 10 GB stage-by-stage walkthrough.

---

## 8 GB CMP 170HX: why a single machine cannot cold-cycle itself

On an 8 GB card, unlocking `DSOV` requires voltage glitching with a Pico 2 across multiple cold boots, and burning OTP fuses requires a verified cold power cycle before post-burn verification.

### What the code actually does during a cold power cycle

1. **In `tools/runner/cycle.sh` and `tools/runner/power.sh`:**
   - The controller sends `ssh <bench> 'sync; systemctl poweroff'`.
   - It waits until the bench stops answering ping, then waits `OFFWAIT + 15` seconds for soft-off discharge.
   - Next, it either sends Wake-on-LAN (`power=wol`), tells the BMC to power on (`power=ipmi`), or in `power=manual` prints `MANUAL POWER: press the bench power button now (waiting up to 600s)` and polls SSH until the bench returns.
   - Finally, `tools/cimp/cimp.py:cmd_cycle()` reads `/proc/sys/kernel/random/boot_id` over SSH, verifies it changed from the pre-cycle `boot_id`, and writes `cycled_boot_id` into `bench-burnstate.json` (`COLD CYCLE VERIFIED`).
2. **In `tools/cimp/cimp_plan.py:check_boot_not_consumed()`:**
   - When `cimp burn arm-check` or `cimp burn run` runs, CiMP records `armed_boot_id` in `bench-burnstate.json`.
   - On the next capture, hunt, or burn, `check_boot_not_consumed()` checks that `cycled_boot_id` was recorded by `cimp cycle` and differs from `armed_boot_id`. Simply running `sudo poweroff` by hand on the bench does not write `cycled_boot_id`, so `armed_boot_id` stays active and refuses the next step until `./cimp cycle` observes a boot transition.
3. **Why running `./cimp cycle` or `./cimp hunt` on the bench itself fails:**
   - If CiMP is running on the same computer that receives `systemctl poweroff`, shutting down the OS terminates `cycle.sh`, `bootrun.sh`, and CiMP itself. Nothing stays alive to wait for power-off, wake the bench, or write `cycled_boot_id` when the machine comes back up.

### What DOES work on one machine for 8 GB cards

You can still run all of these locally on the bench PC itself with a monitor and keyboard:

- **Fresh Pico setup and flashing:**
  ```bash
  ./cimp pico status --local
  ./cimp pico flash --local
  ./cimp pico setup-host --local
  ```
- **Offline fuse planning and analysis:**
  ```bash
  ./cimp plan cold.json --out plan.json --brief
  ./cimp mem topo cold.json
  ./cimp mem plan memtest.log
  ./cimp classify boot-01.log
  ```
- **Offline simulated walkthrough:**
  ```bash
  ./cimp demo
  ```
- **Post-conversion testing (after rebooting with the NVIDIA driver):**
  ```bash
  ./cimp diag qualify
  ./cimp media test --local --groups all
  ```

### Practical recommendation for 8 GB conversions

Use any lightweight second machine on the same LAN as the CiMP controller: a Windows laptop running WSL2 (see [WINDOWS.md](WINDOWS.md)), an old Linux laptop, or a small single-board computer.

- If your bench supports Wake-on-LAN or IPMI, the controller runs multi-boot glitch hunts and cold cycles unattended.
- If your bench does not have working Wake-on-LAN or IPMI, set `power=manual` on the controller (`./cimp setup` -> `manual`). The controller stays awake while the bench shuts down, tells you when to press the bench power button, watches the bench boot back up, verifies the new `boot_id`, and records `COLD CYCLE VERIFIED` cleanly.
