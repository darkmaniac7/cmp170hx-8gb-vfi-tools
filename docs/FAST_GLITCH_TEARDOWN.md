# Fast-Glitch & Console Upstream Teardown

Source-level timing and feature comparison of:
- `dalzyu/pico-ga100vfi` (fast glitch loop, ~181 ms/shot, ~5.5 shots/s)
- `portz3r0/pico-ga100vfi-console` (console ergonomics, custom pinout, support bundle, HBM topology)
- CiMP (`tools/runner/adaptive_shots.py`, `tools/runner/bootrun.sh`, `tools/hunter/goldilocks_hunt.py`, `tools/cimp/`)

## 1. Per-Shot Timing Budget: `dalzyu/pico-ga100vfi` vs CiMP

| Phase | `dalzyu/pico-ga100vfi` (`cli.py` + `glitch.py` + `bar0.py`) | CiMP Default (`adaptive_shots.py`, safe mode) | CiMP `--fast-shot` (opt-in) |
|---|---|---|---|
| Firmware glitch + `glitch done` reply | ~35-42 ms (`revert=0`, `sleep_ms(30)` in `pwmvid.c:522`, `until="glitch done"`) | ~35-42 ms (`revert=0`, full newline wait via patch 0004) | ~35-42 ms (identical waveform + `release_at` check) |
| Post-shot VRM latch check (`st(card)`) | **0 ms** (omitted; relies only on `writes_failed == 0`) | **~650-690 ms** (`time.sleep(0.05)` + 2x `Card.read()` -> 2x 300 ms silence tail!) | **~2-5 ms** (newline-terminated `@r` via `fast_pmbus_read`; keeps full `0x79` + `0x8B` check) |
| PCIe link + BAR0 restore (`bar0.restore`) | ~140-150 ms (`settle_s=0.15` fixed sleep + 20 ms PCI cfg poll, `wait_s=0.25`) | ~150-170 ms (`settle_s=0.15` fixed sleep paid AFTER 650 ms `st(card)` delay!) | **~80-135 ms** (`settle_s=0.0`, 20 ms event-driven poll verifying link + BAR0 `PMC_BOOT_0 != 0xFFFFFFFF`) |
| BAR0 classify + GFW wait | ~1 ms (no `GFW` check; actively writes `DSOV_SET=1` on every shot) | ~1-5 ms (if GFW ready) or **150-4000 ms** (150 ms poll up to `GFW_WAIT=4.0 s`) | **~1-2 ms** on clean CLOSED (`DSOV=1, FUSECTRL=0xE0040000, CRC=0x55, PLM=0xFFFFFFFF, SENTINEL==base`); full `GFW_WAIT` fallback on `DSOV=0` / busy / disturbed / poison |
| **Total per closed shot** | **~181 ms (~5.5 shots/s)** | **~850-1000 ms (~1.0-1.2 shots/s)**, up to ~4.8 s on slow GFW | **~130-200 ms (~5.0-7.5 shots/s)** expected on healthy closed shots |

### Exact Root Causes Found in Source

1. **Hidden 600 ms serial framing stall in `Card.read()` (`host/ga100vfi/glitch.py`):**
   - `Card.read(addr, reg, n)` calls `self.cmd(f"@r {addr:02x} {reg:02x} {n:02x}")` using defaults `wait=0.3, until=None`.
   - Even though the RP2350 replies `I2C OK xx yy\n` in under 1 ms, `Card.cmd()` keeps polling `self.s.read(4096)` (20 ms timeout) until `0.3 s` of consecutive silence elapses.
   - CiMP calls `time.sleep(0.05)` followed by two `card.read()` calls in `st(card)` (`0x79` `STATUS_WORD` and `0x8B` `READ_VOUT`), burning **~650 ms of dead serial wait on every single shot**.
   - Replacing `st(card)` in `--fast-shot` with `fast_shot.fast_pmbus_read()` (`read_until(b"\n")` with bounded timeout fallback) cuts VRM verification from ~650 ms to ~2-5 ms without sacrificing controller latch protection.

2. **Redundant `settle_s=0.15` sleep in `bar0.restore()` (`host/ga100vfi/bar0.py`):**
   - `restore()` defaults to `settle_s=0.15` and unconditionally sleeps 150 ms before its first PCI config space read.
   - In CiMP default mode, that 150 ms sleep happens AFTER the 650 ms `st(card)` wait, so the link has already been trained for ~500 ms.
   - In `--fast-shot`, `fast_shot.fast_restore_bar0()` calls `restore(..., settle_s=0.0)` inside a tight 20 ms polling loop up to `RESTORE_WAIT` and verifies BAR0 is genuinely alive (`PMC_BOOT_0` at `0x000000` is non-zero and non-`0xFFFFFFFF`), returning the instant the link and BAR0 settle.

3. **Config-ID `0x1229` (`u` command) verification:**
   - In `dalzyu/pico-ga100vfi` (`firmware/pwmvid.c:unlock_cmd()`), `0x1229` is NOT a PCIe config-space write. It is a **PMBus register write (`pmbus_w16(0x46, 0x1229)`) to the MP2888B VRM at I2C `0x25`**, which prevents GA100 devinit from re-locking the VRM password across `PEX_RST`.
   - CiMP ALREADY includes and hardens this in `firmware/0007-firmware-unlock-always-writes-and-reads-back-reg-0x1.patch`: every `u` runs `unlock_config()`, writes `0x13=0x00` and `0x46=0x1229`, reads both back, and `adaptive_shots.py:unlock_checked()` requires `unlock MATCH wp=00 cfg=1229` before shot 0. No extra experimental PCIe write flag is needed.

4. **Early passive `FUSECTRL`/`DSOV` classification vs `GFW_WAIT=4.0`:**
   - Hardware fuse sensing completes within microseconds of `PEX_RST` release (`FUSECTRL == 0xE0040000`, `DSOV`, `CRC`, `PLM`, and `SENTINEL` settle well before GFW finishes `0x01 -> 0xFF`).
   - `dalzyu`'s `classify.py` achieves ~1 ms classify by skipping `GFW` checks and writing `DSOV_SET=1` (`0x820040`) on every shot. That introduces four risks:
     1. Mutating `EN_SW_OVERRIDE` (`0x820040`) on every shot, including poisoned or disturbed states.
     2. Firing the next `g` while `GFW & 0xFF == 0x01` (Rule 2 risk on cards where interrupting active FWSEC/devinit can wedge the sequencer).
     3. Missing hidden-poison alias failures (`SENTINEL 0x820410 == 0xBADF/0x0`).
     4. Missing mistimed shots where a PMBus write shifted `PEX_RST` release (fixed in CiMP `push2`/`push3` via `release_at=0..4 us`).
   - CiMP's opt-in `--fast-shot` (with `--early-classify` default ON, or `--no-early-classify` to disable) stays 100% passive read-only:
     - Always reads `FUSECTRL (0x820000)` first and halts immediately on `0xBADF`/`0xBAD0`.
     - Short-circuits ONLY when `FUSECTRL == 0xE0040000`, `DSOV == 1`, `CRC == 0x55`, `PLM == 0xFFFFFFFF`, and `SENTINEL` matches the boot baseline (unambiguously CLOSED).
     - Whenever `DSOV == 0` (potential hold), `FUSECTRL` is busy/anomalous, `CRC != 0x55` (compass/disturbed), `PLM != 0xFFFFFFFF`, `SENTINEL` is 0 or mismatched, or BAR0 is unstable, it ALWAYS falls back to full `GFW_WAIT` + full passive `look()`/`stall_read()` verification.

5. **3-Pulse Trains vs `push3` Overlap Edges on Hard Dies:**
   - `dalzyu`'s shallow 3-pulse train (`g 354 -60 750 -20 0 1 0 3 198 150 117 0`) works well on permissive dies, but hard dies (CRC `0x44` / narrow window cards) require a restore write in flight across `PEX_RST` release (`firmware/0009` RAM alarm + `firmware/0011` `push3` overlap).
   - CiMP's `--fast-shot` does NOT alter the glitch waveform or `release_check()` rules. Both 3-pulse trains and `push3` overlap edges run cleanly under `--fast-shot` with the same speed gain.

## 2. Evaluation of `portz3r0/pico-ga100vfi-console`

### Imported / Adapted in CiMP

1. **Custom `board.h` pin overrides (`cimp pico build --pin-sda/--pin-scl/--pin-pex-rst/--pin-adc`):**
   - Validates RP2350A (`GP0..29`, ADC `GP26..29`) and RP2350B (`GP0..47`, ADC `GP40..47`) bounds, RP2350 hardware I2C controller alignment (`GP % 4 == 0/1` for `i2c0`, `GP % 4 == 2/3` for `i2c1`), and zero pin collisions.
   - Generates a guarded `board.h` for custom builds while refusing to write custom-pin UF2s into `firmware/prebuilt/` (keeping the 3 prebuilt release UF2s untouched and pinned to default wiring).
2. **Redacted private (`0600`) support bundle (`cimp support-bundle`):**
   - Improved over `portz3r0`'s bundle (which includes raw board serials and hostnames): CiMP scrubs all non-loopback IPv4/IPv6 addresses, MAC addresses, board serials, hostnames, SSH keys, credentials, and private paths, writing an atomic `0600` `.tar.gz`.
3. **`cimp observe` auto-profile `--logs` + optional `--host`:**
   - `--logs` is optional when `--profile` (or a configured default profile) is available, resolving to the profile's `log_dir` while explicit `--logs` still overrides.
   - Keeps `127.0.0.1` loopback as the safe default, prints the `ssh -L` tunnel recipe for remote LAN browsers, and adds an opt-in `--host` flag with explicit unauthenticated-LAN warning.

### `hbmmon` / HBM Die Topology Evaluation (Follow-Up Candidate)

- `portz3r0`'s `host/ga100vfi/console/{hbmmap.py,hbmmon.py}` are vendored from `matstatman/hbmmon` under the **MIT license**, and `hbm_probe.py` implements pure read-only BAR0 inspection (`OFF_GPC_DIS/DEF`, `OFF_FBP_DIS/DEF`, `OFF_TPC_STATUS`, and per-FBPA unicast `CFG1`/`DATA` liveness + latched HBM stack temperatures mapped onto GA100 stacks A..F).
- **License & safety verdict:** Clean MIT and zero register writes on the `hbm_probe` read-only path.
- **Feasibility verdict:** Well-suited for a focused follow-up (`cimp mem topo`). When `nvidia` is bound, reading BAR0 directly requires an out-of-tree kernel module (`gpcprobe.ko`), which CiMP should NOT bundle; however, under CiMP's `pci-stub` surgery mode `/sys/.../resource0` mmap works directly with zero kernel modules, and offline rendering from an existing `vfi_snap.py` JSON dump already contains all FBP/GPC/TPC fuse shadows.
