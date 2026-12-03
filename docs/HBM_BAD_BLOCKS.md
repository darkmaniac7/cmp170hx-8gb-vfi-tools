# HBM bad-block triage and page retirement on CMP 170HX cards

HBM2e stacks sit on the GA100 interposer package and cannot be replaced like GDDR modules. When an unlocked
CMP 170HX card reports memory errors, software bad-block fencing (driver page retirement) can often save cards
that have isolated weak cells, while other fault classes cannot be fixed by static address blacklisting.

This guide explains how to tell those fault classes apart, how to map Vulkan/CUDA buffer offsets to exact
64 KiB physical HBM frames, how page granularity affects usable VRAM, what ECC and row remapping do on CMP
170HX cards, why any 80 GB FBP fuse burn requires re-mapping, and how to run the complete read-only workflow
with [`tools/mem/badblk_plan.py`](../tools/mem/badblk_plan.py) (`./cimp mem`).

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

## 4. ECC and hardware row remapping on CMP 170HX

- **ECC has zero capacity cost on HBM2e:** ECC check bits are separate from data capacity, so enabling or
  disabling ECC does not change usable VRAM.
- **Software-enabled ECC correction is contested:** Patched drivers (such as cmpunlocker v0.5+ ECC patches and
  the Morrowmake `p2p-ecc` branch) are proven to set the ECC mode bits, report ECC enabled, and convert silent
  corruption into clean Xid 48/172 traps. However, real-world reports on whether software-enabled ECC corrects
  VRAM single-bit bit-flips are mixed (some cards dropped from thousands of errors to near zero; others saw no
  reduction on bad frames). Treat ECC as defense-in-depth, not a guaranteed fix for a known weak cell.
- **Hardware row remapping is locked on stock CMP VBIOS:** GA100 hardware keeps 8 spare rows per HBM bank,
  used automatically on A100 cards. On stock CMP 170HX cards row remapping is disabled; community driver and
  InfoROM patches are still experimental and not published for general use. Even when active, 8 spare rows per
  bank cannot repair a bad bank column.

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

Find the card's exact PCI BDF with `lspci -Dnn | grep -i nvidia` (for example `0000:41:00.0`), then export:

```sh
./cimp mem plan memtest.log --diag-log hbm_diag.log \
    --export-dir ./card-retirement-kit \
    --bdf 0000:41:00.0 \
    --card-label slot3-64g
```

For an 80 GiB burned card, add `--vram-gib 80`.

The `--export-dir` target must be a new path that does not already exist, and its parent directory must already
exist (existing directories are refused without modifying permissions or overwriting earlier kits). The exporter
enforces fail-closed safety gates (writing nothing if any gate fails) and creates a new `0700` directory containing
three `0600` files:

- `blacklist-ga100-<bdf>.c`: C block for `memmgrGetBlackListPages_GA100()` in
  `src/nvidia/src/kernel/gpu/mem_mgr/arch/ampere/mem_mgr_ga100.c`, guarded by full PCI identity
  (`gpuGetDomain`, `gpuGetBus`, `gpuGetDevice`), `NV_ERR_BUFFER_TOO_SMALL`, `NV2080_CTRL_FB_OFFLINED_PAGES_SOURCE_DPR_DBE`,
  and an `HBM_BLACKLIST` boot verification log line.
- `retirement-manifest.json`: private per-card JSON record of the BDF, VRAM geometry, retired 64 KiB pages,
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

### Large-blacklist safety cap (`--allow-large-blacklist`)

By default `--export-dir` refuses to export more than 1024 retired 64 KiB pages (64 MiB), because large
failing page lists usually indicate thermal, voltage rail, or bank-column faults rather than isolated weak
cells. If you have independently verified a stable, localized defect above 1024 pages, pass
`--allow-large-blacklist` explicitly.

### Fail-closed refusal rules

`--export-dir` refuses and writes nothing (without creating the target directory) if any of these hold:

- Addresses are unmapped Vulkan/CUDA buffer offsets (`vulkan_buffer_offset`) or mapping failed (`mapping_failed`).
- Verdict is not fenceable (`WIDESPREAD_OR_SCATTERED`, `CLEAN`, `NO_ADDRESSES_PARSED`, or `OUT_OF_VRAM_BOUNDS`,
  produced whenever any physical address exceeds the `--vram-gib` VRAM capacity).
- `--bdf` is missing or fails strict `DDDD:BB:DD.F` / `BB:DD.F` validation (device `0x00..0x1f`, function `0..7`).
- Retired 64 KiB page count exceeds 1024 without `--allow-large-blacklist`.
- `--export-dir` already exists, is a symlink, or its parent directory does not exist (existing directories are
  refused without modifying permissions or overwriting earlier kits; any write error cleans up partial files and
  removes the newly created directory).

### Python embedding API

`tools/mem/badblk_plan.py` exposes pure standard-library helpers for direct reuse (including TUI panes):

- `parse_hbm_diag_lines(lines)` and `map_logical_to_physical(events, diag, md=None)`
- `run_triage(log_files=None, diag_files=None, addrs=None, ranges=None, vram_gib=64.0, is_physical=False, md=None)`
- `format_report_lines(rep, gran_filter="all")`
- `render_diag_snippet()`
- `export_retirement_kit(rep, export_dir, bdf, card_label=None, allow_large_blacklist=False)`
