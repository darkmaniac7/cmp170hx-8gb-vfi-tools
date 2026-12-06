# Prebuilt `lab-psr1-push3` RP2350 Firmware Images (`pwmvid`)

Verified normal-clock (150 MHz, `-DDEBUG=OFF`) `pwmvid` UF2 images built directly from
`dalzyu/pico-ga100vfi@e1ebd97` plus `firmware/0001..0013` with `pico-sdk 2.3.1` and Arm GNU Toolchain 14.2.
Each board image is distinct, embeds its `fw=`, `board=`, and `build=` identifiers in the `v` status line, and
is SHA-256 pinned in `manifest.json` and `SHA256SUMS.txt`.

| File | Board | Chip | Program | `v` banner tags | Clock / DVDD |
|---|---|---|---|---|---|
| `pico2-rp2350a-push3.uf2` | Raspberry Pi Pico 2 | RP2350A | `pwmvid` | `fw=lab-psr1-push3 board=pico2-rp2350a build=p3-r1` | 150 MHz stock |
| `pico2w-rp2350a-push3.uf2` | Raspberry Pi Pico 2 W | RP2350A | `pwmvid` | `fw=lab-psr1-push3 board=pico2_w-rp2350a build=p3-r1` | 150 MHz stock |
| `rp2350b-push3.uf2` | Waveshare RP2350B-Plus-W / QFN-80 | RP2350B | `pwmvid` | `fw=lab-psr1-push3 board=rp2350b build=p3-r1` | 150 MHz stock |

## Why DEBUG builds are not shipped here

The `-DDEBUG=ON` firmware variant raises the RP2350 core voltage (DVDD) to 1.50 V (above the 1.21 V RP2350
datasheet maximum) to run at 400 MHz for short NVVDD ADC trough-calibration sessions. Because of that
overvoltage, `firmware/prebuilt/` ships normal 150 MHz builds only, and auto-install refuses DEBUG images.

If you intentionally need a DEBUG calibration build, compile it into a separate directory and flash explicitly:

```sh
./cimp pico build --board pico2_w --debug --out-dir ./fw-debug
./cimp pico flash --board pico2_w --uf2 ./fw-debug/pico2w-rp2350a-push3-debug.uf2 --allow-debug
```

## Verify or Rebuild

Verify every file against `manifest.json`, `SHA256SUMS.txt`, and `firmware/series`:

```sh
./cimp pico list
```

Rebuild all three normal `pwmvid` images reproducibly from source:

```sh
./cimp pico build --all
```

## Licensing

These UF2 binaries are built from `dalzyu/pico-ga100vfi` (MIT License) with `firmware/0001..0013` from this
repository (MIT License) and linked against Raspberry Pi `pico-sdk` (BSD-3-Clause License).
