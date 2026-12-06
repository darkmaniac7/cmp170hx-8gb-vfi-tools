# Fresh Pico 2 Setup, Verification, and Flashing (`cimp pico`)

`cimp pico` takes a brand-new Raspberry Pi Pico 2, Pico 2 W, or Waveshare RP2350B-Plus-W straight from its
factory RP2350 BOOTSEL state to a live-verified `fw=lab-psr1-push3` bench controller in seconds, locally
(`--local`) or on your configured bench over SSH.

## Quick Start (Fresh Pico 2 to Campaign Ready in Seconds)

1. **Plug the fresh Pico 2 into your bench (or local Linux machine).**
   A brand-new Pico 2 boots directly into RP2350 BOOTSEL mode (`USB 2e8a:000f`, volume label `RP2350`).
   If the Pico already has other firmware on it, hold the white **BOOTSEL** button while plugging in USB, then
   release after 1 second (or pass `--auto-bootsel` when updating an already-running `push3` Pico with the
   card parked/off).
2. **Verify and flash `lab-psr1-push3` (`pwmvid`, normal 150 MHz) in one command:**
   ```sh
   ./cimp pico flash --board pico2_w --card-parked   # configured SSH bench (confirm card off/parked)
   ./cimp pico flash --board pico2_w --local  # attached directly to this machine
   ```
   Choose `--board pico2` for official Pico 2 (non-W), `--board pico2_w` for official Pico 2 W (RP2350A), or
   `--board rp2350b` for Waveshare RP2350B-Plus-W / QFN-80 RP2350B boards.
3. **Check live campaign readiness anytime (read-only):**
   ```sh
   ./cimp pico status --board pico2_w          # configured SSH bench
   ./cimp pico status --board pico2_w --local  # local USB
   ```
   In the interactive terminal UI (`./cimp start`), press **`[U]`** from Stage 1 or Stage 4 to open the
   **Pico Firmware Verify & Flash** overlay.

## What `cimp pico flash` Verifies Automatically

Every flash runs fail-closed checks before and after writing flash:

1. **Pre-flash UF2 verification (pure Python, before touching USB):**
   - Verifies every 512-byte UF2 block header/trailer (`0x0A324655`, `0x9E5D5157`, `0x0AB16F30`) and size bounds.
   - Requires RP2350 ARM-S family ID (`0xe48bff59`) and refuses RP2040 images (`0xe48bff56`).
   - Verifies the image is the **`pwmvid`** program (refuses `detect.uf2`), carries `fw=lab-psr1-push3`,
     matches the selected `board=` (`pico2-rp2350a`, `pico2_w-rp2350a`, or `rp2350b`), and embeds the expected
     `build=` ID (`p3-r1`).
   - Refuses 1.50 V `-DDEBUG=ON` images in auto-install (debug builds are intentionally excluded from
     `firmware/prebuilt/` and require explicit local compilation plus `--uf2 <path> --allow-debug`).
   - Verifies exact SHA-256 against `firmware/prebuilt/manifest.json` and `SHA256SUMS.txt` (or HTTPS release
     `SHA256SUMS.txt` when using `--release-url`).
2. **USB topology & safe BOOTSEL entry:**
   - Refuses RP2040 boards (`2e8a:0003` / `RPI-RP2`) because GA100 VFI requires RP2350.
   - Refuses ambiguous multi-BOOTSEL setups (more than one `2e8a:000f` attached).
   - By default (without `--auto-bootsel`), if the board is already running in serial mode, `cimp pico flash`
     prompts for a clean manual BOOTSEL button replug and waits automatically.
   - With `--auto-bootsel` (only when no hunt is running and the GPU is off or parked), `cimp pico flash`
     tries `picotool reboot -f -u`, falls back to a 1200-baud USB-CDC touch, and finally falls back to the
     manual BOOTSEL button prompt if USB does not respond. `--auto-bootsel` is automatically skipped on older
     `push1`/`push2` firmware (known USB hang trap documented in `docs/PUSH3.md`).
   - Pass `--if-needed` to skip flashing if the exact target `fw=`, `board=`, and `build=` are already running.
   - Flashes via `picotool load -v -x` (load, verify every block, reboot; with automatic `picotool reboot` if
     the button was still held), or falls back cleanly to mounting the `RP2350` USB volume (verifying
     `TRAN=usb`, `LABEL=RP2350`, and `INFO_UF2.TXT` before copying).
3. **Post-flash live serial verification:**
   - Waits for USB CDC serial (`/dev/ttyACM*`) re-enumeration.
   - Holds the canonical `/run/lock/vfi-burn.lock` and `/run/lock/vfi-pico.lock` locks exclusively across
     the entire pre-check, BOOTSEL reset, flash, and post-flash `v` banner verification (and requires any
     powered GA100 to be off or parked via `--card-parked` before rebooting/flashing).
   - Sends read-only `v` under the held lock, and verifies that the live Pico answers with the
     exact expected `fw=`, `board=`, and `build=` fields.
   - Checks that the bench `ga100vfi` Python host package has the required `0002`/`0005` poison-guard and
     `0012` aligned `Bar0.wr32` patches installed.

## Supported Boards & Pinouts

Run `./cimp pico list` to inspect the verified normal-only prebuilt catalog (`firmware/prebuilt/`):

| Board key | `board=` tag | Hardware | Chip family | I2C0 | PEX_RST | NVVDD ADC (debug only) |
|---|---|---|---|---|---|---|
| `pico2_w` | `pico2_w-rp2350a` | Official Raspberry Pi Pico 2 W | RP2350A | GP0 (SDA) / GP1 (SCL) | GP22 | GP26 (ADC0) |
| `pico2` | `pico2-rp2350a` | Official Raspberry Pi Pico 2 | RP2350A | GP0 (SDA) / GP1 (SCL) | GP22 | GP26 (ADC0) |
| `rp2350b` | `rp2350b` | Waveshare RP2350B-Plus-W / QFN-80 | RP2350B | GP0 (SDA) / GP1 (SCL) | GP22 | GP42 (ADC2) |

## Optional 1.50 V DEBUG Calibration Build (Manual Opt-In Only)

`-DDEBUG=ON` raises RP2350 DVDD to 1.50 V (above the 1.21 V datasheet max) for 400 MHz NVVDD ADC tracing.
Auto-install never flashes a DEBUG image. To build and flash one intentionally for short calibration runs:

```sh
./cimp pico build --board pico2_w --debug --out-dir ./fw-debug
./cimp pico flash --board pico2_w --uf2 ./fw-debug/pico2w-rp2350a-push3-debug.uf2 --allow-debug
```

## All Subcommands

```sh
./cimp pico list                                  # show board pinouts and verify firmware/prebuilt/ catalog
./cimp pico verify-uf2 <file.uf2>                 # offline UF2 block, RP2350 family, pwmvid/board/build, SHA-256 check
./cimp pico status [--board pico2_w] [--local] [--port /dev/ttyACM0] [--json]
./cimp pico flash --board pico2_w [--card-parked] [--auto-bootsel] [--if-needed] [--dry-run] [--local]
./cimp pico fetch --release-url https://... --board pico2_w
./cimp pico build --all [--pico-sdk /path/to/pico-sdk] [--upstream-dir /path/to/pico-ga100vfi]
./cimp pico setup-host [--local] [--upstream-dir /path/to/pico-ga100vfi]
```

## Using Custom Firmware

- In the TUI (`./cimp start`), open **`[U]PicoFW`** and press **`[C]CustomUF2`** to pick your own RP2350
  `.uf2` file (submit an empty path to switch back to the bundled normal 150 MHz prebuilt). Flashing an
  unverified custom build asks for typed `FLASH CUSTOM` (or `FLASH DEBUG` for a 1.50 V `-DDEBUG=ON` build).
- **Probe safety:** Power the card OFF or lift needles before flashing a fresh/unknown Pico or unplugging
  USB for manual BOOTSEL (an unpowered Pico drags the card's 1.8 V `PEX_RST_BUF*` / I2C lines through ESD diodes).

- CiMP never overwrites firmware already on your Pico unless you explicitly invoke `./cimp pico flash` (or
  `[U]PicoFW -> [F]Flash`). Note that the fast-profile/overlap glitch runner requires `fw=lab-psr1-push*`
  (`push3` for overlap) for VRM profile capture/restore (`0001`) and primed reset-alarm timing (`0009`/`0011`).
- To flash your own custom RP2350 `.uf2` through `./cimp pico flash` (retaining 512-byte RP2350 UF2 checks,
  canonical lock protection, and card-parked safety guards):
  ```sh
  ./cimp pico flash --board pico2_w --uf2 /path/to/custom.uf2 --allow-unverified [--allow-debug] [--card-parked]
  ```
