# HBM bad-block triage and page retirement on CMP 170HX cards

HBM2e stacks sit on the GA100 interposer package and cannot be replaced like GDDR modules. When an unlocked
CMP 170HX card reports memory errors, software bad-block fencing (driver page retirement) can often save cards
that have isolated weak cells, while other fault classes cannot be fixed by static address blacklisting.

This guide explains how to tell those fault classes apart, how to map Vulkan/CUDA buffer offsets to exact
64 KiB physical HBM frames, how page granularity affects usable VRAM, what ECC and row remapping do on CMP
170HX and converted native A100 cards, why any 80 GB FBP fuse burn requires re-mapping, and how to run the
automated `memtest_vulkan` runner (`./cimp mem run`, [`tools/mem/mem_runner.py`](../tools/mem/mem_runner.py)),
stack topology decoder (`./cimp mem topo`, [`tools/mem/hbm_topo.py`](../tools/mem/hbm_topo.py)), and offline triage /
retirement kit workflow (`./cimp mem plan`, `./cimp mem compare`, `./cimp mem diag-snippet`,
[`tools/mem/badblk_plan.py`](../tools/mem/badblk_plan.py)).

## 1. Fault triage: what can and cannot be fenced

Run both `memtest_vulkan` (standard 5-minute pass plus extended test) and `cuda_memtest` (for example test 6,
moving inversions 32-bit), followed by a tensor/GEMM check (`gpu-burn -tc` or a real inference workload).

| Fault class | What the logs look like | Can page retirement fix it? |
|---|---|---|
| **Fixed single-bit weak cell(s)** (`FIXED_SINGLE_BIT`) | One or a few repeating addresses, 1 bit toggled (`INITIAL_READ` or `NEXT_RE_READ`), no hard lock, no random scatter across runs | **Yes (best case).** Retiring 1 to 4 physical 64 KiB pages costs 64 KiB to 8 MiB depending on small-page fallback. |
| **Localized bad frames** (`FIXED_CLUSTERED`) | Tens to hundreds of failing 64 KiB frames in a fixed set of 2 MiB regions, same addresses repeat across runs | **Often yes.** Needs a per-card physical frame blacklist; a driver small-page fallback avoids losing whole 2 MiB hugepages per frame. |
| **Reserved top-of-VRAM Xid 31** | Crashes or errors only near the top ~141 MiB to 1536 MiB of unlocked VRAM | **Not bad HBM.** Upgrade to a driver build with the late-PMA / reserved-tail fix (cmpunlocker v0.3 or later). |
| **Scattered / random addresses** (`WIDESPREAD_OR_SCATTERED`) | Errors jump across many GiB, accumulate with load or heat, or lock up the card | **No.** Check HBM temperature (errors reported above ~75 C), core/HBM clocks, power limit, or HBMVDD rail (a failed strap resistor causing 1.4 to 1.52 V with GSP crashes and InfoROM errors). |
| **Bad bank column** | Errors recur across an entire bank column, exhausting all 8 spare rows per bank; interleaved across memory | **No static range fix.** Because GA100 interleaves memory across FBPs, a bad column requires disabling the FBP pair via fuses (losing 2 FBPs = 16 GiB on an 8 GB card, or 8 GiB on a 10 GB card). |
| **Incomplete capture** (`INSUFFICIENT_EVIDENCE`) | Log has neither a confirmed `Standard 5-minute test PASSed!` banner nor parsed error events | **Re-run capture.** Refuses `--export-dir` and maps to IFTTT `ITERATE_CAPTURE`; run a complete 5-minute `memtest_vulkan` pass. |

## 2. Buffer offsets are NOT physical HBM addresses

`memtest_vulkan` prints offsets inside its allocated Vulkan buffer, not raw physical HBM addresses. Reserving
memory beforehand (for example 8 GiB or 16 GiB) or hitting a physical discontinuity (`HBM_DIAG break`) shifts
the offset that `memtest_vulkan` prints.

For example, in a real GA100 64 GiB allocation where `logical=0x0` starts at physical `0x12900000` and jumps
at `logical=0xF0000` from `0x129F0000` to `0x12C00000`:

- Reported Vulkan buffer offset: `0xABA44677C..=0xABA44677F`
- Mapped physical HBM address: `0x12C00000 + (0xABA44677C - 0xF0000) = 0xACCF5677C..=0xACCF5677F`
- 64 KiB physical PMA page base: `0xACCF50000` (in-page offset `0x677C`)

Retiring the unmapped Vulkan offset `0xABA440000` would miss the real weak cell completely. `./cimp mem`
enforces this rule by refusing `--export-dir` until offsets are mapped via `--diag-log` (or explicitly marked
`--physical` from a physical-address test harness).

## 3. Page granularity and VRAM cost (64 KiB / 256 KiB / 2 MiB)

| Granularity | Role | Capacity cost |
|---|---|---|
| **64 KiB** (`0x10000`) | Minimum physical frame granularity for per-card open-kernel-module page retirement (`memmgrGetBlackListPages_GA100`) and `cmp-badblk` mapping. | 1 page = 64 KiB. Minimal loss when the driver supports small-page fallback. |
| **256 KiB** (`0x40000`) | Intermediate alignment window for coalescing adjacent or nearby frame defects. | 4 x 64 KiB frames per block. |
| **2 MiB** (`0x200000`) | Default CUDA hugepage allocation unit. | Without small-page fallback, fencing a single 64 KiB frame prevents 2 MiB allocations from using that entire 2 MiB region (for example, 4 isolated bad 64 KiB frames cost 8 MiB). With a small-page fallback patch, the driver retries a blocked 2 MiB allocation as 64 KiB pages around the retired frame, recovering up to 31 of 32 frames. |

## 4. ECC and Hardware Row Remapper (Stock CMP 170HX vs Native A100)

- **ECC has zero capacity cost on HBM2e:** ECC check bits are separate from data capacity, so enabling or
  disabling ECC does not change usable VRAM.
- **Stock CMP 170HX (`0x20C2`):** `OPT_ECC_EN` and `OPT_ROW_REMAPPER_EN` are fused off, and hardware row remapping is
  inactive under the stock CMP VBIOS. Patched drivers (such as cmpunlocker v0.5+ ECC patches) can report ECC mode bits
  and convert silent corruption into Xid traps, but reports on software-only single-bit correction are mixed. On cards
  staying on CMP 170HX, software 64 KiB page retirement (`./cimp mem plan --export-dir`) is the primary remedy for
  isolated weak cells.
- **Native A100 80GB conversion (`0x20B5` + `col_ecc` + `col_row_remap` + signed A100 VBIOS + InfoROM `EEN`/`ECC`/`RRL`):**
  hardware SEC-DED ECC corrects single-bit errors live and the GA100 **Hardware Row Remapper** records repeated weak
  rows (`Xid 63`, `Pending: Yes`) into the InfoROM RRL table. After one GPU reset or cold boot
  (`RESET_TO_ACTIVATE_HW_REMAP`), the GPU swaps in on-die physical spare rows (up to 8 spare rows per bank across 640
  banks), preserving the full 80 GiB capacity with zero driver patches and zero FBP fuse loss.
- **Mandatory native A100 ordering (`col_ecc` + `col_row_remap`):** Once you burn `col_ecc` and `col_row_remap`,
  finish burning `a100_devid` (`0x20B5`) plus flashing the signed A100 VBIOS and patching InfoROM (`IMG` `0x20C2 ->
  0x20B5` + `EEN`/`ECC`/`RRL` via Stage 7 `[F]` or `./cimp a100`) and cold-boot **before** loading `nvidia.ko` for
  Media/ECC tests (`./cimp media test` / Stage 7 `[T]`). Stock `0x20C2` CMP VBIOS/InfoROM does not carry the A100
  ECC/RRL structures expected when hardware ECC fuses are enabled.
- **Limits:** Even with Hardware Row Remapper active, 8 spare rows per bank cannot repair a full bad bank column
  (`remap_failure=Yes` or `Xid 64` maps to `FBP_FUSE_LAST_RESORT`).

## 5. Mandatory order with an 80 GB FBP fuse burn

**Do not finalize physical bad-block retirement before an 80 GB memory fuse burn.**

Burning the 80 GB memory unlock changes `OPT_FBP_DISABLE` (and `FBIO`/`FBPA`/`ROP_L2`) from 8 active FBPs
(64 GiB) to 10 active FBPs (80 GiB). That changes HUBMMU crossbar interleaving across all partitions:

1. **Every physical bad-block address moves** after the 80 GB burn.
2. **The 2 newly unmasked FBPs have never been memory-tested** while the card ran at 64 GiB.

Recommended order:

1. Triage the card as-received (64 GiB) with `memtest_vulkan` and `cuda_memtest` to verify it has only mild,
   localized faults (not a bad rail, dead stack, or unstable core).
2. Plan, glitch, burn, and cold-verify the 80 GB unlock first (`./cimp plan`, `./cimp hunt`, `./cimp burn`).
3. Boot under the 80 GiB driver (`driver/fb-geometry-80g.patch`) and run extended `memtest_vulkan` and
   `cuda_memtest` across the full 80 GiB.
4. Run the mapping and retirement workflow below on the 80 GiB geometry (`--vram-gib 80`), apply per-card
   driver fencing (plus optional ECC), and re-verify with extended memtest and real inference loads.

## 6. Rookie Step-by-Step Workflow (End to End)

`./cimp mem` never modifies GPUs, drivers, or kernel modules itself. Every step below either analyzes log
files or generates local files you inspect and apply manually with a verified rollback copy.

### Step 1: Triage your failure log

Run `memtest_vulkan` twice to confirm the same offsets repeat, then triage the log:

```sh
./cimp mem plan memtest.log
```

Check the `verdict:` line:
- `FIXED_SINGLE_BIT` or `FIXED_CLUSTERED`: good candidate for per-card page retirement. Continue to Step 2.
- `WIDESPREAD_OR_SCATTERED`: stop here and investigate cooling (< 75 C), clocks, power limit, or HBMVDD rail.
- `OUT_OF_VRAM_BOUNDS`: one or more physical addresses exceed `--vram-gib` VRAM capacity; verify `--vram-gib`
  (for example `80` on an 80 GB burned card) and confirm the physical address source. Export is refused.
- `WARN: ... top 1536 MiB`: confirm your driver includes the late-PMA / reserved-tail fix before retiring pages.

### Step 2: Print the temporary read-only `HBM_DIAG` trace snippet

```sh
./cimp mem diag-snippet
```

Follow the printed steps in order:
1. Back up your currently working `nvidia.ko` into `~/cmp170-rollback/nvidia.ko` and record `sha256sum`.
2. Insert the temporary `HBM_DIAG` trace block into `memdescFillPages()` in
   `src/nvidia/src/kernel/gpu/mem_mgr/mem_desc.c`.
3. Build, verify `modinfo` (`vermagic`) and `strings kernel-open/nvidia.ko | grep HBM_DIAG`, install, run
   `sudo depmod -a && sudo update-initramfs -u -k "$(uname -r)"`, and reboot.
4. Capture `memtest_vulkan` and `dmesg | grep HBM_DIAG` during the **same run**:
   ```sh
   sudo dmesg -C
   ./memtest_vulkan 2>&1 | tee memtest.log
   dmesg | grep HBM_DIAG > hbm_diag.log
   ```

### Step 3: Map buffer offsets to physical 64 KiB HBM pages

```sh
./cimp mem plan memtest.log --diag-log hbm_diag.log
```

Verify that:
- `address space:` reports `physical_mapped`.
- `Physical address mapping (HBM_DIAG):` shows `breaks=X/X` (no missing breaks) and prints exact physical
  addresses and 64 KiB page bases.
- Zero `UNMAPPED` or `ERROR` lines appear. If any offset falls outside the mapped allocation, `./cimp mem`
  refuses to extrapolate and exits non-zero.

### Step 4: Export your private per-card retirement kit

First grab the card's hardware UUID (`nvidia-smi --query-gpu=uuid,pci.bus_id --format=csv`), then export:

```sh
./cimp mem plan memtest.log --diag-log hbm_diag.log \
    --export-dir ./card-retirement-kit \
    --gpu-uuid GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
    --card-label card3-64g
```

Passing `--gpu-uuid` binds the retirement snippet to the physical GPU silicon so the mask still applies if you
move the card from a test bench to a multi-GPU chassis (and never retires pages on a different card placed in the
old slot). `--bdf 0000:41:00.0` remains supported for slot-bound matching (with an explicit slot-bound warning in
the kit) or alongside `--gpu-uuid` as informational metadata.

For an 80 GiB burned card, add `--vram-gib 80`.

The `--export-dir` target must be a new path that does not already exist, and its parent directory must already
exist (existing directories are refused without modifying permissions or overwriting earlier kits). The exporter
enforces fail-closed safety gates (writing nothing if any gate fails) and creates a new `0700` directory containing
three `0600` files:

- `blacklist-ga100-uuid-<prefix>.c` (or `blacklist-ga100-<bdf>.c` for BDF-only exports): C block for
  `memmgrGetBlackListPages_GA100()` in `src/nvidia/src/kernel/gpu/mem_mgr/arch/ampere/mem_mgr_ga100.c`, guarded by
  hardware GPU UUID (`pGpu->gpuUuid` / `gpuGetGidInfo()`, or PCI `gpuGetDomain`/`gpuGetBus`/`gpuGetDevice` when
  using `--bdf` only), a compile-time `NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES` (512) `#error` check,
  `NV_ERR_BUFFER_TOO_SMALL`, `NV2080_CTRL_FB_OFFLINED_PAGES_SOURCE_DPR_DBE`, and an `HBM_BLACKLIST` boot log line.
- `retirement-manifest.json`: private per-card JSON record of the card identity (GPU UUID and/or BDF), VRAM geometry, retired 64 KiB pages,
  logical-to-physical map, capacity cost with/without small-page fallback, and safety warnings.
- `INSTALL_AND_ROLLBACK.md`: step-by-step build, initramfs update, `dmesg | grep HBM_BLACKLIST` verification,
  `memtest_vulkan` acceptance test, and exact rollback commands.

### Step 5: Remove `HBM_DIAG`, apply the kit, verify, or roll back

Follow `INSTALL_AND_ROLLBACK.md` inside `./card-retirement-kit`:
1. Remove the temporary `HBM_DIAG` snippet from `mem_desc.c`.
2. Patch `mem_mgr_ga100.c`, build, check `strings kernel-open/nvidia.ko | grep HBM_BLACKLIST`, install,
   rebuild initramfs, and reboot.
3. Confirm `dmesg | grep HBM_BLACKLIST` reports the exact BDF and page count.
4. Run `memtest_vulkan` (standard 5-minute test must PASS with 0 errors) plus extended testing.
5. If anything goes wrong, restore `~/cmp170-rollback/nvidia.ko`, verify `sha256sum`, rebuild initramfs, and
   reboot.

## 7. Advanced Usage and Automation

### Repeatable `--diag-log`, descriptor selection (`--md`), and JSON output

When `dmesg` contains multiple allocations (or both 64 KiB and 4 KiB `memdescFillPages()` traces), `./cimp mem`
prefers 64 KiB (`page=0x10000`) descriptors over 4 KiB duplicates and selects the largest 64 KiB allocation
automatically. You can combine multiple log files and pin a specific descriptor pointer:

```sh
./cimp mem plan run1.log run2.log \
    --diag-log dmesg_part1.log --diag-log dmesg_part2.log \
    --md 0xffff888123456000 \
    --vram-gib 80 \
    --json
```

### Already-mapped physical addresses (`--physical`)

If your addresses come directly from a physical-address test harness (not Vulkan buffer offsets), pass
`--physical` (cannot be combined with `--diag-log`):

```sh
./cimp mem plan mapped_phys.txt --physical --vram-gib 80 \
    --export-dir ./kit-80g --bdf 0000:41:00.0
```

Explicit `--addr` and `--range` arguments always parse hexadecimal, with or without a `0x` prefix (for example
`--addr 40010000` and `--addr 0x40010000` both parse as `0x40010000`). `--vram-gib` must be finite and within
`0 < vram_gib <= 1024`; any physical address exceeding VRAM capacity produces verdict `OUT_OF_VRAM_BOUNDS` and
refuses export.

### GA100 512-page driver limit and soft safety cap (`--allow-large-blacklist`)

On GA100 the open kernel module allocates a fixed 512-entry blacklist buffer
(`kmemsysGetMaximumBlacklistPages_GA100()` returns `NV2080_CTRL_FB_DYNAMIC_BLACKLIST_MAX_PAGES = 512`).
Returning 513 or more pages triggers `NV_ERR_BUFFER_TOO_SMALL`, which causes the caller
(`memmgrGetBlackListPagesForHeap_GM107()`) to silently drop the entire blacklist with zero pages retired.

- **Hard cap (512 pages / 32 MiB):** `--export-dir` unconditionally refuses more than 512 retired 64 KiB pages,
  even when `--allow-large-blacklist` is set, and embeds a compile-time `#error` guard in the generated C snippet.
- **Soft cap (256 pages / 16 MiB):** by default `--export-dir` refuses 257..512 retired pages because large
  failing lists usually point to thermal, voltage rail, or bank-column faults. Pass `--allow-large-blacklist` only
  for independently confirmed, stable localized defects within the 512-page GA100 limit.

### Fail-closed refusal rules

`--export-dir` refuses and writes nothing (without creating the target directory) if any of these hold:

- Addresses are unmapped Vulkan/CUDA buffer offsets (`vulkan_buffer_offset`) or mapping failed (`mapping_failed`).
- Verdict is not fenceable (`WIDESPREAD_OR_SCATTERED`, `CLEAN`, `INSUFFICIENT_EVIDENCE`, `NO_ADDRESSES_PARSED`, or
  `OUT_OF_VRAM_BOUNDS`, produced whenever any physical address exceeds the `--vram-gib` VRAM capacity).
- Neither `--gpu-uuid` nor `--bdf` is provided, or either fails strict validation.
- Retired 64 KiB page count exceeds 512 (hard GA100 driver cap), or exceeds 256 without `--allow-large-blacklist`.
- `--export-dir` already exists, is a symlink, or its parent directory does not exist (existing directories are
  refused without modifying permissions or overwriting earlier kits; any write error cleans up partial files and
  removes the newly created directory).

### Python embedding API

`tools/mem/badblk_plan.py` exposes pure standard-library helpers for direct reuse (including TUI panes):

- `parse_hbm_diag_lines(lines)` and `map_logical_to_physical(events, diag, md=None)`
- `run_triage(log_files=None, diag_files=None, addrs=None, ranges=None, vram_gib=64.0, is_physical=False, md=None)`
- `format_report_lines(rep, gran_filter="all")`
- `render_diag_snippet()`
- `export_retirement_kit(rep, export_dir, bdf="", card_label=None, allow_large_blacklist=False, gpu_uuid=None)`

## 8. Automated `memtest_vulkan` Runner, Topology Decoder, Receipt Compare & IFTTT Loop

### Automated `memtest_vulkan` runner (`./cimp mem run`)

`./cimp mem run` (`tools/mem/mem_runner.py`) automates HBM testing, runtime telemetry capture (`nvidia-smi -q` ECC and
Hardware Row Remapper counters plus target-attributed kernel `dmesg` Xids), card-bound `0600` receipt saving, and
structured IFTTT next-step guidance.

**Pinned `memtest_vulkan` v0.5.0 SHA-256 verification:**

| Artifact | Size | SHA-256 |
|---|---|---|
| Linux x86-64 ELF (`memtest_vulkan`) | `846,136` bytes | `eb9d518170e43700e97abc5df4f14d3bfc31c79366ea0c311fd5581192664760` |
| Release archive (`memtest_vulkan-v0.5.0-linux-x86_64.tar.gz`) | `272,336` bytes | `0e058c28b9d0d6eb04f5edeebce73e8106f88c4ea307d46e98c715da61117d52` |

Pass `--fetch` to download and verify the pinned v0.5.0 release into `~/.cache/cimp/memtest_vulkan/` (or pass
`--memtest-bin PATH`; unpinned binaries are refused unless `--allow-unpinned` is explicitly set).

**Execution modes:**

```sh
# 1. Guarded cold-boot bench mode (DSOV=1, EN_SW=0): temporarily loads nvidia/nvidia-uvm and restores pci-stub on exit
./cimp mem run --temp-driver --card <label> --snapshot cold.json --save-receipt hbm-64g.json

# 2. Local GPU host or remote SSH GPU host
./cimp mem run --local --bdf 0000:41:00.0 --save-receipt hbm-80g.json
./cimp mem run --host user@gpu-host --bdf 0000:41:00.0 --save-receipt hbm-80g.json

# 3. Deterministic offline replay (no hardware required)
./cimp mem run --mock-log memtest.log --mock-nsmi nsmi.txt --mock-dmesg dmesg.log --json
```

Across all live execution modes (`--local`, `--host`, and `--temp-driver`), `./cimp mem run` acquires canonical
`/run/lock/vfi-burn.lock` then `/run/lock/vfi-pico.lock` (`O_NOFOLLOW | O_CLOEXEC`, `0600`) and verifies the pinned
binary digest before launch:

- **Live streaming & clean `Ctrl+C` restore:** stderr streams unbuffered with a 30-second soak notice before the first
  iteration line appears, and recognizes the `memtest_vulkan` v0.5.0 pass banner (`Standard 5-minute test PASSed!`, exit
  `72`). Pressing `Ctrl+C` cleanly cancels the remote `memtest_vulkan` worker, drains open `/dev/nvidia*` handles before
  unbinding, wakes PCI runtime PM as needed, and restores `pci-stub`.
- **Guarded `--temp-driver` mode & post-driver cold-cycle guard:** enforces cold-boot `DSOV=1` / `EN_SW=0`,
  authenticates the live die ID against `--snapshot`, auto-builds a private headless Vulkan ICD (`vk_egl_icd.json`) when
  `--vk-dir` is present, and fails closed (`RESTORE_FAILED`, preserving `.failed-restore-evidence.json`) if `pci-stub`
  restoration fails. Because loading `nvidia.ko` leaves GA100 `RECONFIG_OVERRIDE[0..7]` dirty, `--temp-driver` stamps
  `/run/cimp-temp-driver-tainted.boot_id` so `bootrun.sh` (`NOCYCLE=auto`) and Stage 1 `[R]`/`[E]` require a cold power
  cycle (`[7]` -> `[C]`) before the next cold snapshot or glitch hunt.
- **Stock `0x20C2` vs Native `0x20B5` telemetry:** stock `0x20C2` CMP 170HX cards report `N/A` for A100 Remapped Rows,
  so `cimp mem run` accepts complete post-test volatile ECC counters + `dmesg` Xid coverage to emit
  `UNLOCK_READY_RETEST_80GB`. Native `0x20B5` A100 cards require full Hardware Row Remapper telemetry (`Pending=No`,
  `Failure=No`) alongside 80 GiB verification to emit `VERIFIED_CLEAN_80GB`.

![Stage 2 memtest_vulkan v0.5.0 Live Pass and VERIFIED_CLEAN_80GB IFTTT](walkthrough/img/10-v22-features/10-v22-features-05-stage2-mem-run.png)

### Physical 6-stack topology decoder (`./cimp mem topo`) & receipt comparison (`./cimp mem compare`)

```sh
# Decode GA100 6-stack HBM2e physical layout (Site 0..5, 2 FBPs = 16 GiB per stack) from a snapshot or explicit masks
./cimp mem topo cold.json
./cimp mem topo --fbp-disable 0x852 --fbp-defective 0x840 --json

# Compare two saved card-bound receipts side by side (refuses cross-card pairing)
./cimp mem compare before.json after.json
```

![Stage 2 GA100 6-Stack HBM2e Physical Topology](walkthrough/img/10-v22-features/10-v22-features-04-stage2-hbm-topo.png)

### Stage 2 / Stage 7 `[M]` TUI HBM Overlay

Inside `./cimp start` Stage 2 or Stage 7, press `[M]` to open the HBM overlay without leaving the console:
`[R]` RunMemtest (streams `cimp mem run` and displays the IFTTT banner; live 80 GiB `nvidia-smi` overrides a stale
pre-burn 64 GiB snapshot automatically), `[T]` Topo (6-stack physical layout, showing `VRAM:64->80GiB` on unlockable
stock snapshots), `[L]` Log, `[A]` Addr, `[D]` Diag, `[O]` Open, `[W]` Save, `[B]` Base (before/after compare), `[S]`
Snip, `[G]` 64/80G, `[P]` Phys, `[E]` Export, `[C]` Clear, and `[Esc]` close.

### IFTTT Next-Step Verdict Codes (`mem_runner.py`)

| Code | Severity | Meaning and next action |
|---|---|---|
| `VERIFIED_CLEAN_80GB` | Green | Clean 80 GiB pass with 0 errors, confirmed pass banner, healthy `nvidia-smi -q` telemetry, and confirmed kernel `dmesg` Xid coverage; card cleared for production. |
| `VERIFIED_CLEAN` | Green | Clean verified pass on a non-80 GiB geometry where the 64->80 GiB CMP unlock does not apply (for example 40 GiB A100, 48 GiB 10 GB CMP, or a 64 GiB card at its FBP ceiling). |
| `UNLOCK_READY_RETEST_80GB` | Green | Clean verified 64 GiB CMP 170HX baseline with healthy telemetry; proceed to 80 GiB / native A100 unlock and re-run `cimp mem run` on 80 GiB. |
| `RESET_TO_ACTIVATE_HW_REMAP` | Yellow / Red | Clean pass with GA100 Hardware Row Remapper `Pending: Yes` (correctable or uncorrectable) or target `Xid 63`; reset or cold-boot once to activate the on-die spare row, then re-test to confirm `Pending: No`. |
| `RETIRE_64K_PAGES` | Yellow | Localized HBM fault (`<= 512` x 64 KiB pages); retire 64 KiB pages in software (CMP 170HX) or self-heal via native A100 HW ECC + Hardware Row Remapper. |
| `ITERATE_CAPTURE` | Cyan / Red | Capture is incomplete (`INSUFFICIENT_EVIDENCE`), missing pass banner, or missing/mismatched `HBM_DIAG` physical map; run a full 5-minute pass or attach matching `HBM_DIAG`. |
| `CAPACITY_UNVERIFIED` | Yellow | Application output passed with 0 errors, but active VRAM capacity could not be verified from telemetry, workload header, snapshot, or `--vram-gib`; clearance withheld. |
| `HEALTH_EVIDENCE_INCOMPLETE` | Yellow | Application output passed with 0 errors, but post-test `nvidia-smi -q` telemetry or unbroken kernel `dmesg` Xid coverage was missing/incomplete; clearance withheld. |
| `DEVICE_HEALTH_FAULT` | Red | Serious GPU fault recorded during the run (fatal target Xid such as Xid 79/48/94/95, or volatile uncorrectable ECC > 0); card NOT cleared even if application output passed. |
| `FBP_FUSE_LAST_RESORT` | Red | Fault exceeds the 512-page GA100 limit, is scattered across HBM, or Hardware Row Remapper failed (`remap_failure=Yes` / `Xid 64`); inspect `cimp mem topo` before considering an FBP-disable fuse. |
| `RESTORE_FAILED` | Red | `--temp-driver` driver restoration to `pci-stub` failed or could not be confirmed; bench is NOT safe to glitch until restored or cold-booted. |
| `WORKER_FAILED` | Red | `memtest_vulkan` exited non-zero without a confirmed pass; diagnostic evidence preserved without writing a verified receipt. |
