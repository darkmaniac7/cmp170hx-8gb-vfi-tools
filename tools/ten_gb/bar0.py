"""Safe BAR0 access layer for GA100 GPUs.

Provides two cleanly separated hardware backends:
  1. FuseBank (driverless): direct BAR0 mmap via sysfs resource0 with exclusive
     host lock, driverless guard, poison (0xBADF / 0xBAD0 / 0xFFFFFFFF)
     detection, deferred signals during irreversible CMD_WRITE, and strict
     DEBUGCTRL.RWL checks.
  2. GpcProbeBank (read-only, driver-loaded): uses /dev/gpcprobe (ioctl
     GP_IOC_INFO / GP_IOC_READ32) so fuses, HBM config, and InfoROM black-box
     objects can be inspected live without unloading nvidia.ko.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import mmap
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import time

from . import constants as C

# Allow 4-to-8 hex digit PCI domains (standard 0000..ffff and VMD 8-digit domains like 00010000)
BDF_RE = re.compile(r"^[0-9a-f]{4,8}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]$")
SHARED_CARD_LOCK_PATH = Path("/run/lock/vfi-burn.lock")


# In-process test-only hook (never read from production environment variables).
_TEST_LOCK_PATH_OVERRIDE: Path | None = None


def _default_lock_path() -> Path:
    """Host-global hardware lock shared with the 8 GB core (tools/cardlock.py: /run/lock/vfi-burn.lock).

    Production ignores environment variables (CIMP_10G_LOCK_PATH / CMPCTL_LOCK_PATH).
    Only active simulator sessions or in-process unit test hooks may redirect.
    """
    if _TEST_LOCK_PATH_OVERRIDE is not None:
        return Path(_TEST_LOCK_PATH_OVERRIDE)
    return SHARED_CARD_LOCK_PATH


HOST_LOCK_PATH = _default_lock_path()

# /dev/gpcprobe ioctl ABI (matches native/gpcprobe/gpcprobe.c)
GP_IOC_MAGIC = ord("G")
GP_MAX_CARDS = 32
GP_IOC_INFO = (0 << 30) | (0 << 16) | (GP_IOC_MAGIC << 8) | 1
GP_IOC_READ32 = (3 << 30) | (12 << 16) | (GP_IOC_MAGIC << 8) | 2


class HardwareError(RuntimeError):
    """Raised on BAR0 poison, controller fault, timeout, or unsafe state."""


class PartialBurnError(HardwareError):
    """Raised when CMD_WRITE leaves a row partially written.

    Caller MUST NOT cold-boot automatically - a cold boot would apply the
    corrupted partial record! Preserve the journal and require owner action.
    """


def normalize_bdf(bdf: str) -> str:
    s = bdf.strip().lower()
    if re.fullmatch(r"[0-9a-f]{2}:[01][0-9a-f]\.[0-7]", s):
        s = "0000:" + s
    m = re.fullmatch(r"([0-9a-f]{1,8}):([0-9a-f]{2}):([01][0-9a-f])\.([0-7])", s)
    if m:
        dom_int = int(m.group(1), 16)
        dom_s = f"{dom_int:04x}" if dom_int <= 0xFFFF else f"{dom_int:08x}"
        s = f"{dom_s}:{m.group(2)}:{m.group(3)}.{m.group(4)}"
    if not BDF_RE.fullmatch(s):
        raise ValueError(f"Invalid PCI BDF {bdf!r} (expected e.g. 0000:1a:00.0)")
    return s


_PCI_SYSFS_DEVICES_ROOT = "/sys/bus/pci/devices"


def sysfs_pci_device_dir(bdf: str, sysfs_root: Path | None = None) -> Path:
    """Resolve sysfs PCI device directory, handling Linux VMD unpadded domain names (e.g. 10000:01:00.0)."""
    if sysfs_root is None:
        sysfs_root = Path(_PCI_SYSFS_DEVICES_ROOT)
    norm = normalize_bdf(bdf)
    direct = sysfs_root / norm
    if direct.exists():
        return direct
    dom_s, rest = norm.split(":", 1)
    dom_int = int(dom_s, 16)
    if dom_int > 0xFFFF:
        alt = sysfs_root / f"{dom_int:x}:{rest}"
        if alt.exists():
            return alt
    return direct


def is_poisoned(val: int) -> bool:
    if val in (0xFFFFFFFF,):
        return True
    hi = val & 0xFFFF0000
    return hi in (0xBADF0000, 0xBAD00000)


def decode_ecid(words: dict[str, int]) -> tuple[str, str]:
    """Return (human_serial, canonical_hex24) from the 7 ECID registers."""
    raw = [
        words["vendor"],
        words["fab"],
        words["lot0"],
        words["lot1"],
        words["wafer"],
        words["x"],
        words["y"],
    ]
    if not any(raw) or any(is_poisoned(w) for w in raw):
        raise HardwareError(f"Invalid ECID register words: {[hex(w) for w in raw]}")
    lot = (words["lot1"] << 32) | words["lot0"]
    human = f"L{lot:X}-W{words['wafer']}-X{words['x']}-Y{words['y']}"
    low = (
        (raw[0] & 0xF)
        | ((raw[1] & 0x3F) << 4)
        | (raw[2] << 10)
        | ((raw[3] & 0x3FFFFF) << 42)
    )
    high = (
        ((raw[3] >> 22) & 0x3F)
        | ((raw[4] & 0x3F) << 6)
        | ((raw[5] & 0x1FF) << 12)
        | ((raw[6] & 0x1FF) << 21)
    )
    hex24 = f"0x{high:08X}{low:016X}"
    return human, hex24


def read_ecid(bank) -> tuple[str, str, dict[str, int]]:
    """Read ECID twice and confirm both reads agree."""
    a = {k: bank.rd(addr) for k, addr in C.ECID_REGS.items()}
    b = {k: bank.rd(addr) for k, addr in C.ECID_REGS.items()}
    if a != b:
        raise HardwareError("Two consecutive ECID reads disagreed; refusing to identify card")
    human, hex24 = decode_ecid(a)
    return human, hex24, a


def loaded_gpu_modules(proc_modules: Path = Path("/proc/modules")) -> list[str]:
    from .sim import active_sim

    sim = active_sim()
    if sim is not None:
        return list(sim.host["loaded_gpu_modules"])
    if not proc_modules.exists():
        return []
    mods = {ln.split()[0] for ln in proc_modules.read_text().splitlines() if ln.strip()}
    return sorted(
        m for m in mods if m in ("nvidia", "nouveau", "nova_core", "gpu_unlock") or m.startswith("nvidia_")
    )


def require_driverless(bdf: str, *, allow_bound_for_read: bool = False) -> None:
    """Refuse unsafe BAR0 access while GPU driver modules are loaded or bound."""
    from .sim import active_sim

    bdf = normalize_bdf(bdf)
    sim = active_sim()
    if sim is not None:
        if not allow_bound_for_read and not sim.host["driverless"]:
            raise HardwareError(
                f"[SIM] GPU driver modules loaded ({', '.join(sim.host['loaded_gpu_modules'])}). "
                "Boot clean and driverless before fuse operations."
            )
        return
    if not allow_bound_for_read:
        bad = loaded_gpu_modules()
        if bad:
            raise HardwareError(
                f"GPU driver modules loaded ({', '.join(bad)}). "
                "Boot clean and driverless before fuse operations."
            )
    dev_dir = sysfs_pci_device_dir(bdf)
    drv = dev_dir / "driver"
    if drv.is_symlink():
        name = drv.resolve().name
        if not (allow_bound_for_read and name in ("nvidia", "pci-stub", "vfio-pci")):
            raise HardwareError(f"{bdf} is bound to driver {name!r}; unbind the GPU driver or boot driverless first")
    if not allow_bound_for_read:
        ov = dev_dir / "driver_override"
        if ov.is_file():
            try:
                ov_val = ov.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                ov_val = ""
            if ov_val and ov_val not in ("(null)", "pci-stub", "vfio-pci"):
                raise HardwareError(
                    f"{bdf} has active driver_override={ov_val!r}; clear driver_override and unbind the GPU driver first"
                )


def discover_pci_ga100(sysfs: Path | None = None) -> list[dict[str, object]]:
    """OS-only PCI sysfs scan (zero BAR0 touches)."""
    from .sim import active_sim

    default_sysfs = Path(_PCI_SYSFS_DEVICES_ROOT)
    eff_sysfs = default_sysfs if sysfs is None else sysfs
    sim = active_sim()
    if sim is not None and (sysfs is None or eff_sysfs == default_sysfs):
        return sim.discover_pci_ga100()
    sysfs = eff_sysfs
    found: list[dict[str, object]] = []
    if not sysfs.exists():
        return found
    for d in sorted(sysfs.iterdir()):
        try:
            ven = int((d / "vendor").read_text().strip(), 16)
            dev = int((d / "device").read_text().strip(), 16)
        except (OSError, ValueError):
            continue
        if ven != C.NVIDIA_VENDOR_ID or dev not in C.SUPPORTED_GA100_DEVICES:
            continue
        try:
            sub_ven = int((d / "subsystem_vendor").read_text().strip(), 16)
            sub_dev = int((d / "subsystem_device").read_text().strip(), 16)
        except (OSError, ValueError):
            sub_ven, sub_dev = 0, 0
        drv = d / "driver"
        driver = drv.resolve().name if drv.is_symlink() else None
        power_state = (d / "power_state").read_text().strip() if (d / "power_state").exists() else "unknown"
        numa = -1
        if (d / "numa_node").exists():
            try:
                numa = int((d / "numa_node").read_text().strip())
            except ValueError:
                numa = -1
        speed = (d / "current_link_speed").read_text().strip() if (d / "current_link_speed").exists() else ""
        width = (d / "current_link_width").read_text().strip() if (d / "current_link_width").exists() else ""
        found.append({
            "bdf": d.name,
            "vendor": ven,
            "device": dev,
            "subsys_vendor": sub_ven,
            "subsys_device": sub_dev,
            "sku": C.SKU_INFO[dev]["name"],
            "driver": driver,
            "power_state": power_state,
            "numa_node": numa,
            "link_speed": speed,
            "link_width": width,
            "physical_path": str(d.resolve()),
        })
    return found


def wake_pci_device(bdf: str) -> None:
    bdf = normalize_bdf(bdf)
    dev_dir = sysfs_pci_device_dir(bdf)
    ctrl = dev_dir / "power" / "control"
    if ctrl.exists():
        try:
            ctrl.write_text("on\n")
        except OSError:
            pass
    en = dev_dir / "enable"
    if en.exists():
        try:
            if en.read_text().strip() == "0":
                en.write_text("1\n")
        except OSError:
            pass
    subprocess.run(
        ["setpci", "-s", bdf, "COMMAND=0x0006"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def detect_live_sw_iff(bank) -> list[str]:
    """Inspect live BAR0 registers for active volatile SW-IFF overrides (independent of taint files)."""
    reasons: list[str] = []
    en_sw = bank.rd(C.REG_EN_SW_OVERRIDE)
    if (en_sw & 1) != 0:
        reasons.append(f"EN_SW_OVERRIDE (0x{C.REG_EN_SW_OVERRIDE:06X})=0x{en_sw:08X} != 0")
    iff_sw = bank.rd(C.REG_IFF_SW_FUSING)
    if (iff_sw & 1) != 0:
        reasons.append(f"IFF_SW_FUSING (0x{C.REG_IFF_SW_FUSING:06X})=0x{iff_sw:08X} != 0")
    iff_rec = bank.rd(C.REG_IFF_RECORD)
    if iff_rec != C.IFF_RECORD_FACTORY:
        iff_lo = iff_rec & 0x1FF
        iff_hi = (iff_rec >> 16) & 0x1FF
        reasons.append(
            f"IFF_RECORD (0x{C.REG_IFF_RECORD:06X})=0x{iff_rec:08X} "
            f"!= factory 0x{C.IFF_RECORD_FACTORY:08X} (lo=0x{iff_lo:03X}, hi=0x{iff_hi:03X})"
        )
    return reasons


@contextmanager
def hardware_lock(lock_path: Path | None = None):
    """Host-global exclusive hardware lock shared with the 8 GB core (/run/lock/vfi-burn.lock).

    Never follows symlinks on the lock directory or lock file, never chmods through a symlink,
    and verifies ownership of both directory and regular lock file before taking flock().
    """
    from .sim import active_sim

    sim = active_sim()
    if lock_path is not None:
        p = Path(lock_path)
    elif sim is not None:
        p = sim.root / "sim_hardware.lock"
    else:
        p = _default_lock_path()

    parent = p.parent
    if parent.is_symlink():
        raise HardwareError(f"Refusing symlinked lock directory {parent}")
    if not parent.exists():
        missing: list[Path] = []
        cur = parent
        while not cur.exists() and not cur.is_symlink():
            missing.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        if cur.is_symlink():
            raise HardwareError(f"Refusing symlinked lock parent component {cur}")
        for d in reversed(missing):
            try:
                os.mkdir(str(d), 0o700)
            except FileExistsError:
                pass

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        dfd = os.open(str(parent), dir_flags)
    except OSError as exc:
        raise HardwareError(f"Cannot safely open lock directory {parent}: {exc}") from exc
    try:
        dst = os.fstat(dfd)
        if not stat.S_ISDIR(dst.st_mode):
            raise HardwareError(f"Lock parent {parent} is not a directory")
        uid = os.geteuid()
        is_system_dir = str(parent) in ("/run/lock", "/var/lock", "/tmp", "/var/tmp") or bool(dst.st_mode & stat.S_ISVTX)
        if is_system_dir:
            if dst.st_uid != 0:
                raise HardwareError(f"System lock dir {parent} is owned by uid {dst.st_uid}, expected root (0)")
        else:
            if dst.st_uid != uid:
                raise HardwareError(f"Lock directory {parent} is owned by uid {dst.st_uid}, expected {uid}")
        # Never chmod parent directories (avoids ever altering /tmp or /run/lock permissions).
    finally:
        os.close(dfd)

    oflags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        fd = os.open(str(p), oflags, 0o600)
    except OSError as exc:
        raise HardwareError(f"Cannot safely open hardware lock {p}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise HardwareError(f"Hardware lock {p} is not a regular file owned by uid {os.geteuid()}")
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise HardwareError(f"Another hardware operation holds {p}") from None
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextmanager
def defer_signals():
    """Hold SIGINT/SIGTERM/SIGHUP until an irreversible CMD_WRITE finishes readback."""
    caught: list[int] = []

    def _handler(signum, _frame):
        caught.append(signum)

    sigs = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    prev = {}
    for s in sigs:
        try:
            prev[s] = signal.signal(s, _handler)
        except (OSError, ValueError):
            pass
    try:
        yield caught
    finally:
        for s, h in prev.items():
            try:
                signal.signal(s, h)
            except (OSError, ValueError):
                pass


def rir_two_layout_safe(word: int) -> tuple[bool, str]:
    """Check whether `word` could be dangerous if mistakenly routed to RIR (RWL=1).

    Under GA100 linear RIR layout ([15:2]=abs_bit, [1]=data, [0]=en) AND under
    legacy high-bit RIR layouts (bit 14=en / bit 15=dis), refuse any payload
    whose 16-bit half is an enabled record targeting hard control rows 0..7.
    """
    # Check legacy high-bit dis/en flags (matches burn_column_fuses.py)
    for shift, label in ((0, "lo"), (16, "hi")):
        half = (word >> shift) & 0xFFFF
        if ((half >> 15) & 1) or ((half >> 14) & 1):
            ab = half & 0x1FFF
            return False, f"{label}=0x{half:04X} sets bit14/15 (legacy RIR row {ab // 32}:{ab % 32})"
        # Also check GA100 linear layout targeting hard control rows 0..7
        if half & 1:
            ab_lin = (half >> 2) & 0x3FFF
            row_lin = ab_lin // 32
            if row_lin <= 7:
                return False, f"{label}=0x{half:04X} linear-RIR en=1 targets critical row {row_lin}:{ab_lin % 32}"
    return True, "ok (safe under both layouts)"


class FuseBank:
    """Direct BAR0 access to a driverless GA100 fuse controller."""

    def __init__(self, bdf: str, *, allow_writes: bool = False):
        self.bdf = normalize_bdf(bdf)
        self.allow_writes = allow_writes
        require_driverless(self.bdf, allow_bound_for_read=False)
        wake_pci_device(self.bdf)
        p = sysfs_pci_device_dir(self.bdf) / "resource0"
        if not p.exists():
            raise HardwareError(f"Missing BAR0 resource {p}")
        flags = (os.O_RDWR if allow_writes else os.O_RDWR) | os.O_SYNC
        # Note: even read_all_rows writes FUSEADDR/FUSECTRL/DEBUGCTRL, so O_RDWR is required
        self.fd = os.open(str(p), flags)
        span = min(os.fstat(self.fd).st_size, C.BAR0_SPAN)
        if span < 0x830000:
            os.close(self.fd)
            raise HardwareError(f"BAR0 span 0x{span:X} too small on {self.bdf}")
        self.mm = mmap.mmap(
            self.fd,
            span,
            mmap.MAP_SHARED,
            mmap.PROT_READ | mmap.PROT_WRITE,
        )
        b0 = self.rd(C.REG_PMC_BOOT_0)
        if b0 == 0 or is_poisoned(b0):
            self.close()
            raise HardwareError(f"PMC_BOOT_0=0x{b0:08X} on {self.bdf}: BAR0 asleep or poisoned")
        if (b0 & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
            self.close()
            raise HardwareError(f"PMC_BOOT_0=0x{b0:08X} on {self.bdf}: not a GA100 GPU")

    def rd(self, off: int) -> int:
        val = struct.unpack_from("<I", self.mm, off)[0]
        return val

    def rd_checked(self, off: int) -> int:
        val = self.rd(off)
        if is_poisoned(val):
            raise HardwareError(f"Poisoned read at BAR0+0x{off:06X}: 0x{val:08X} on {self.bdf}")
        return val

    def wr(self, off: int, val: int) -> None:
        struct.pack_into("<I", self.mm, off, val & 0xFFFFFFFF)

    def idle(self) -> bool:
        c = self.rd(C.REG_FUSECTRL)
        if is_poisoned(c):
            return False
        return ((c >> 16) & 0x1F) == C.STATE_IDLE and (c & 3) == 0

    def wait_idle(self, timeout_s: float = 2.0) -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            c = self.rd(C.REG_FUSECTRL)
            if is_poisoned(c):
                raise HardwareError(f"FUSECTRL poisoned (0x{c:08X}) on {self.bdf}")
            if ((c >> 16) & 0x1F) == C.STATE_IDLE and (c & 3) == 0:
                return
            if time.monotonic() > deadline:
                raise HardwareError(f"FUSECTRL timeout (0x{c:08X}) on {self.bdf}")
            time.sleep(0.0005)

    def read_row(self, row: int) -> int:
        if not (0 <= row < C.ROW_COUNT):
            raise ValueError(f"Main row out of range: {row}")
        self.wait_idle()
        dc = self.rd(C.REG_DEBUGCTRL)
        if dc != 0:
            raise HardwareError(f"DEBUGCTRL=0x{dc:08X} != 0 before main CMD_READ")
        orig = self.rd(C.REG_FUSEADDR)
        try:
            self.wr(C.REG_FUSEADDR, row)
            self.wr(C.REG_FUSECTRL, C.CMD_READ)
            self.wait_idle()
            return self.rd(C.REG_FUSERDATA)
        finally:
            if self.idle():
                self.wr(C.REG_FUSEADDR, orig)

    def read_all_rows(self) -> dict[int, int]:
        """Read all 512 main fuse rows (RWL=0), restoring FUSEADDR."""
        self.wait_idle()
        dc = self.rd(C.REG_DEBUGCTRL)
        if dc != 0:
            raise HardwareError(f"DEBUGCTRL=0x{dc:08X} != 0 before full main dump")
        orig = self.rd(C.REG_FUSEADDR)
        rows: dict[int, int] = {}
        try:
            for r in range(C.ROW_COUNT):
                self.wr(C.REG_FUSEADDR, r)
                self.wr(C.REG_FUSECTRL, C.CMD_READ)
                self.wait_idle()
                rows[r] = self.rd(C.REG_FUSERDATA)
        finally:
            if self.idle():
                self.wr(C.REG_FUSEADDR, orig)
        return rows

    def read_rir_rows(self) -> list[int]:
        """Read all 8 RIR rows under DEBUGCTRL.RWL=1, always restoring DEBUGCTRL & FUSEADDR."""
        self.wait_idle()
        orig_dc = self.rd(C.REG_DEBUGCTRL)
        orig_addr = self.rd(C.REG_FUSEADDR)
        if orig_dc & C.DEBUGCTRL_RWL_BIT:
            raise HardwareError(f"DEBUGCTRL already has RWL set (0x{orig_dc:08X}) before RIR read")
        rows: list[int] = []
        try:
            self.wr(C.REG_DEBUGCTRL, orig_dc | C.DEBUGCTRL_RWL_BIT)
            dc_check = self.rd(C.REG_DEBUGCTRL)
            if not (dc_check & C.DEBUGCTRL_RWL_BIT):
                raise HardwareError(f"DEBUGCTRL.RWL did not latch (0x{dc_check:08X}) on {self.bdf}")
            for r in range(C.RIR_ROW_COUNT):
                self.wr(C.REG_FUSEADDR, r)
                self.wr(C.REG_FUSECTRL, C.CMD_READ)
                self.wait_idle()
                rows.append(self.rd(C.REG_FUSERDATA))
        finally:
            self.wr(C.REG_DEBUGCTRL, orig_dc & ~C.DEBUGCTRL_RWL_BIT)
            if self.idle():
                self.wr(C.REG_FUSEADDR, orig_addr)
            after_dc = self.rd(C.REG_DEBUGCTRL)
            if after_dc != orig_dc:
                raise HardwareError(f"DEBUGCTRL failed to restore after RIR read: 0x{after_dc:08X}")
        return rows

    def read_all_rows_two_pass(self) -> tuple[dict[int, int], list[int]]:
        """Two-pass forward/reverse compare of 512 main + 8 RIR rows (cmpctl fuse_read pattern)."""
        shadow_before = (
            self.rd(C.REG_DSOV),
            self.rd(C.REG_EN_SW_OVERRIDE),
            self.rd(C.REG_CRC_STATUS),
            self.rd(C.REG_IFF_RECORD),
        )
        fwd = self.read_all_rows()
        # Reverse pass on main rows
        self.wait_idle()
        orig = self.rd(C.REG_FUSEADDR)
        rev: dict[int, int] = {}
        try:
            for r in range(C.ROW_COUNT - 1, -1, -1):
                self.wr(C.REG_FUSEADDR, r)
                self.wr(C.REG_FUSECTRL, C.CMD_READ)
                self.wait_idle()
                rev[r] = self.rd(C.REG_FUSERDATA)
        finally:
            if self.idle():
                self.wr(C.REG_FUSEADDR, orig)
        if fwd != rev:
            diffs = [r for r in range(C.ROW_COUNT) if fwd[r] != rev[r]]
            raise HardwareError(f"Two-pass main fuse read mismatch on {self.bdf}: rows {diffs[:10]}")

        # DEBUGCTRL.RWL (0x820060 bit 1) is level-3 write-protected (DEBUGCTRL_PLM=0xFFFFFF8F)
        # on cold-booted production GA100s until a PLM opener unlocks it. Skip RIR reads
        # cleanly when level-0 write access (bit 4) is gated - all 512 main rows still verify.
        dc_plm = self.rd(C.REG_DEBUGCTRL_PLM)
        if (dc_plm & 0x10) != 0:
            rir_a = self.read_rir_rows()
            rir_b = self.read_rir_rows()
            if rir_a != rir_b:
                raise HardwareError(f"Two-pass RIR read mismatch on {self.bdf}")
        else:
            rir_a = []

        shadow_after = (
            self.rd(C.REG_DSOV),
            self.rd(C.REG_EN_SW_OVERRIDE),
            self.rd(C.REG_CRC_STATUS),
            self.rd(C.REG_IFF_RECORD),
        )
        if shadow_after != shadow_before:
            raise HardwareError(f"Shadow registers drifted during read-only fuse dump on {self.bdf}")
        return fwd, rir_a

    def read_prom(self, offset: int, length: int) -> bytes:
        """Read bytes from BAR0 NV_PROM (0x300000 aperture)."""
        if offset < 0 or offset + length > 0x100000:
            raise ValueError("PROM read out of 1 MiB aperture")
        a = offset & ~3
        end = (offset + length + 3) & ~3
        out = bytearray()
        for off in range(a, end, 4):
            out += struct.pack("<I", self.rd(C.REG_PROM_BASE + off))
        return bytes(out[offset - a : offset - a + length])

    def burn_ff_row(self, row: int, word: int, *, iff_lo: int = C.IFF_WINDOW_LO_DEFAULT) -> int:
        """Burn a single blank FF row (RWL=0) with full pre-write & post-write guards."""
        if not self.allow_writes:
            raise HardwareError("FuseBank opened read-only; refusing burn_ff_row")
        if not (C.FF_FIRST_RECORD_ROW <= row < iff_lo):
            raise HardwareError(f"Row 0x{row:03X} outside safe FF window 0x{C.FF_FIRST_RECORD_ROW:03X}..0x{iff_lo - 1:03X}")
        if (word >> 5) & 1:
            raise HardwareError(f"Refusing to burn FF word with IFF bit 5 set: 0x{word:08X}")
        if word in (0, 0xFFFFFFFF):
            raise HardwareError(f"Refusing to burn degenerate FF word 0x{word:08X}")
        self.wait_idle()
        b0_pre = self.rd(C.REG_PMC_BOOT_0)
        if (b0_pre & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
            raise HardwareError(f"Pre-write PMC_BOOT_0=0x{b0_pre:08X} is not GA100 at row 0x{row:03X}")
        for name, reg, exp in C.BURN_PREFLIGHT:
            val = self.rd(reg)
            if val != exp:
                raise HardwareError(
                    f"Pre-write guard failed at row 0x{row:03X}: {name} (0x{reg:06X})=0x{val:08X} != 0x{exp:08X}"
                )
        live = self.read_row(row)
        if live != 0:
            raise HardwareError(f"Row 0x{row:03X} not blank at burn time (0x{live:08X}) - ABORT")
        if self.rd(C.REG_DEBUGCTRL) != 0:
            raise HardwareError(f"DEBUGCTRL != 0 immediately before CMD_WRITE")

        with defer_signals() as caught:
            self.wr(C.REG_FUSEADDR, row)
            if self.rd(C.REG_FUSEADDR) != row:
                raise HardwareError(f"FUSEADDR did not latch row 0x{row:03X} before FF CMD_WRITE - ABORT")
            self.wr(C.REG_FUSEWDATA, word)
            self.wr(C.REG_FUSECTRL, C.CMD_WRITE)  # IRREVERSIBLE OTP BURN
            self.wait_idle(timeout_s=C.PROGRAM_TIMEOUT_S)
            if self.rd(C.REG_DEBUGCTRL) != 0:
                raise HardwareError("DEBUGCTRL != 0 after FF CMD_WRITE")
            got = self.read_row(row)
            b0_post = self.rd(C.REG_PMC_BOOT_0)
            if (b0_post & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
                raise HardwareError(f"Post-write PMC_BOOT_0=0x{b0_post:08X} invalid after row 0x{row:03X}")
            for name, reg, exp in C.BURN_PREFLIGHT:
                val = self.rd(reg)
                if val != exp:
                    raise HardwareError(
                        f"Post-write status check failed after row 0x{row:03X}: {name} (0x{reg:06X})=0x{val:08X} != 0x{exp:08X}"
                    )

        if got != word:
            if got != 0 and (got & ~word) == 0:
                raise PartialBurnError(
                    f"PARTIAL BURN on row 0x{row:03X}: wrote 0x{word:08X}, read back 0x{got:08X}. "
                    "DO NOT COLD-BOOT - a cold boot would apply this partial FF record! "
                    "Preserve journal and stop for owner decision."
                )
            raise HardwareError(
                f"Readback mismatch on row 0x{row:03X}: expected 0x{word:08X}, got 0x{got:08X}"
            )
        if caught:
            raise KeyboardInterrupt(f"Signal {caught[0]} received after row 0x{row:03X} completed cleanly")
        return got

    def burn_column_delta(self, row: int, expected_current: int, delta: int) -> int:
        """Burn delta (wanted & ~current) into an OTP column row (RWL=0)."""
        if not self.allow_writes:
            raise HardwareError("FuseBank opened read-only; refusing burn_column_delta")
        if row in C.DENY_COLUMN_ROWS:
            raise HardwareError(f"Refusing to burn hard-denied row {row}")
        for r, b in C.DENY_COLUMN_ROW_BITS:
            if row == r and ((delta >> b) & 1):
                raise HardwareError(f"Refusing to burn hard-denied bit row {r} bit {b}")
        if delta == 0:
            raise ValueError("Refusing to burn zero delta")
        if delta & (delta - 1):
            raise HardwareError(
                f"Refusing multi-bit column write on row {row} (delta=0x{delta:08X}); "
                "burn one bit per CMD_WRITE matching ffmacro discipline"
            )
        set_bit = delta.bit_length() - 1
        if (row, set_bit) not in C.ALLOWED_COLUMN_ROW_BITS:
            raise HardwareError(
                f"Refusing non-allowlisted column write (row {row}, bit {set_bit}); "
                "only static allow-listed GA100 column targets are permitted"
            )
        safe, msg = rir_two_layout_safe(delta)
        if not safe:
            raise HardwareError(f"RIR two-layout guard rejected delta 0x{delta:08X}: {msg}")
        self.wait_idle()
        b0_pre = self.rd(C.REG_PMC_BOOT_0)
        if (b0_pre & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
            raise HardwareError(f"Pre-write PMC_BOOT_0=0x{b0_pre:08X} is not GA100 at row 0x{row:03X}")
        for name, reg, exp in C.BURN_PREFLIGHT:
            val = self.rd(reg)
            if val != exp:
                raise HardwareError(
                    f"Pre-write guard failed for column row {row}: {name} (0x{reg:06X})=0x{val:08X} != 0x{exp:08X}"
                )
        live = self.read_row(row)
        if live != expected_current:
            raise HardwareError(
                f"Column row {row} changed before write: live=0x{live:08X} != planned=0x{expected_current:08X}"
            )
        if live & delta:
            raise HardwareError(
                f"Refusing to re-pulse already-set bits on row {row}: live=0x{live:08X} delta=0x{delta:08X}"
            )
        if self.rd(C.REG_DEBUGCTRL) != 0:
            raise HardwareError("DEBUGCTRL != 0 immediately before column CMD_WRITE")

        with defer_signals() as caught:
            self.wr(C.REG_FUSEADDR, row)
            if self.rd(C.REG_FUSEADDR) != row:
                raise HardwareError(f"FUSEADDR did not latch column row {row} before CMD_WRITE - ABORT")
            self.wr(C.REG_FUSEWDATA, delta)
            self.wr(C.REG_FUSECTRL, C.CMD_WRITE)  # IRREVERSIBLE OTP BURN
            self.wait_idle(timeout_s=C.PROGRAM_TIMEOUT_S)
            if self.rd(C.REG_DEBUGCTRL) != 0:
                raise HardwareError("DEBUGCTRL != 0 after column CMD_WRITE")
            got = self.read_row(row)
            b0_post = self.rd(C.REG_PMC_BOOT_0)
            if (b0_post & C.GA100_BOOT0_MASK) != C.GA100_BOOT0_ARCH:
                raise HardwareError(f"Post-write PMC_BOOT_0=0x{b0_post:08X} invalid after row 0x{row:03X}")
            for name, reg, exp in C.BURN_PREFLIGHT:
                val = self.rd(reg)
                if val != exp:
                    raise HardwareError(
                        f"Post-write status check failed after column row {row}: {name} (0x{reg:06X})=0x{val:08X} != 0x{exp:08X}"
                    )

        expected_after = expected_current | delta
        if got != expected_after:
            if (got & delta) != 0 and (got & ~expected_after) == 0:
                raise PartialBurnError(
                    f"PARTIAL BURN on column row {row}: expected 0x{expected_after:08X}, got 0x{got:08X}. "
                    "DO NOT COLD-BOOT automatically - preserve journal and inspect."
                )
            raise HardwareError(
                f"Column row {row} readback mismatch: expected 0x{expected_after:08X}, got 0x{got:08X}"
            )
        if caught:
            raise KeyboardInterrupt(f"Signal {caught[0]} received after column row {row} completed cleanly")
        return got

    def burn_rir_row(self, rir_row: int, alias_fuseaddr: int, expected_current: int, delta: int) -> int:
        """Burn delta into an RIR row under DEBUGCTRL.RWL=1 using the lab-proven ga100_rir.c direct write.

        Requires FUSEADDR == rir_row (0..7), matching ga100_rir.c (never writes unproven high-row
        aliases into the FF pool). Reads main row `rir_row` before and after CMD_WRITE so any
        freak RWL drop is detected immediately and engages a persisted partial-burn hold.
        """
        if not self.allow_writes:
            raise HardwareError("FuseBank opened read-only; refusing burn_rir_row")
        if isinstance(rir_row, bool) or not isinstance(rir_row, int) or not (0 <= rir_row < C.RIR_ROW_COUNT):
            raise ValueError(f"RIR row out of range: {rir_row}")
        if rir_row != 0:
            raise HardwareError(
                f"Refusing non-zero RIR row {rir_row}; only RIR row 0 (ga100_rir.c direct write) is silicon-proven"
            )
        if alias_fuseaddr != rir_row:
            raise HardwareError(
                f"Refusing non-direct RIR FUSEADDR {alias_fuseaddr} for RIR row {rir_row}; "
                "lab-proven ga100_rir.c protocol requires direct FUSEADDR == rir_row (0..7)"
            )
        if delta == 0:
            raise ValueError("Refusing zero RIR delta")
        self.wait_idle()
        dc_plm = self.rd(C.REG_DEBUGCTRL_PLM)
        wd_plm = self.rd(C.REG_FUSEWDATA_PLM)
        if (dc_plm & 0x10) == 0:
            raise HardwareError(
                f"DEBUGCTRL_PLM (0x8200E0)=0x{dc_plm:08X} is write-gated before RIR burn "
                "(run Stage 2 PLM opener first)"
            )
        if (wd_plm & 0x10) == 0:
            raise HardwareError(
                f"FUSEWDATA_PLM (0x8200F4)=0x{wd_plm:08X} is write-gated before RIR burn "
                "(run Stage 2 PLM opener first)"
            )
        if self.rd(C.REG_CRC_STATUS) != 0x55:
            raise HardwareError(f"CRC_STATUS=0x{self.rd(C.REG_CRC_STATUS):X} != 0x55 before RIR burn")
        if self.rd(C.REG_DIS_PROGRAM) != 0:
            raise HardwareError("DIS_PROGRAM != 0 before RIR burn")
        if self.rd(C.REG_EN_PROGRAM) != 1:
            raise HardwareError("EN_PROGRAM != 1 before RIR burn")

        live_rir = self.read_rir_rows()
        if live_rir[rir_row] != expected_current:
            raise HardwareError(
                f"RIR row {rir_row} changed before write: live=0x{live_rir[rir_row]:08X} != 0x{expected_current:08X}"
            )
        if live_rir[rir_row] & delta:
            raise HardwareError(
                f"Refusing to re-pulse RIR bits on row {rir_row}: live=0x{live_rir[rir_row]:08X} delta=0x{delta:08X}"
            )

        main_before = self.read_row(rir_row)
        orig_dc = self.rd(C.REG_DEBUGCTRL)
        if orig_dc != 0:
            raise HardwareError(f"DEBUGCTRL=0x{orig_dc:08X} != 0 before RIR burn")

        with defer_signals() as caught:
            try:
                self.wr(C.REG_FUSECTRL, C.CMD_IDLE)
                self.wr(C.REG_DEBUGCTRL, orig_dc | C.DEBUGCTRL_RWL_BIT)
                dc_check = self.rd(C.REG_DEBUGCTRL)
                if not (dc_check & C.DEBUGCTRL_RWL_BIT):
                    raise HardwareError(f"DEBUGCTRL.RWL failed to latch (0x{dc_check:08X}) - ABORT")
                self.wait_idle(timeout_s=2.0)
                self.wr(C.REG_FUSEADDR, rir_row)
                if self.rd(C.REG_FUSEADDR) != rir_row:
                    raise HardwareError(f"FUSEADDR did not latch RIR row {rir_row} before RIR burn - ABORT")
                self.wr(C.REG_FUSEWDATA, delta)
                if self.rd(C.REG_DEBUGCTRL) != (orig_dc | C.DEBUGCTRL_RWL_BIT) or self.rd(C.REG_FUSEADDR) != rir_row:
                    raise HardwareError("DEBUGCTRL/FUSEADDR drifted immediately before RIR CMD_WRITE - ABORT")
                if not self.idle():
                    raise HardwareError("FUSECTRL left idle immediately before RIR CMD_WRITE - ABORT")
                self.wr(C.REG_FUSECTRL, C.CMD_WRITE)  # IRREVERSIBLE RIR BURN (ga100_rir.c direct write)
                self.wait_idle(timeout_s=C.PROGRAM_TIMEOUT_S)
            finally:
                self.wr(C.REG_DEBUGCTRL, orig_dc & ~C.DEBUGCTRL_RWL_BIT)

        after_dc = self.rd(C.REG_DEBUGCTRL)
        if after_dc != 0:
            raise PartialBurnError(f"DEBUGCTRL did not return to 0 after RIR burn (0x{after_dc:08X}) - HOLD")
        main_after = self.read_row(rir_row)
        if main_after != main_before:
            raise PartialBurnError(
                f"STRAY MAIN-ARRAY WRITE during RIR burn! Main row {rir_row} changed "
                f"0x{main_before:08X} -> 0x{main_after:08X} (possible RWL drop). "
                "HOLDING CARD - DO NOT RETRY OR COLD-BOOT WITHOUT OWNER REVIEW."
            )
        crc_after = self.rd(C.REG_CRC_STATUS)
        if crc_after != 0x55:
            raise PartialBurnError(f"CRC_STATUS=0x{crc_after:X} != 0x55 after RIR burn - HOLD")
        verify = self.read_rir_rows()
        expected_after = expected_current | delta
        if verify[rir_row] != expected_after:
            if (verify[rir_row] & delta) != 0 and (verify[rir_row] & ~expected_after) == 0:
                raise PartialBurnError(
                    f"PARTIAL BURN on RIR row {rir_row}: expected 0x{expected_after:08X}, got 0x{verify[rir_row]:08X}. "
                    "DO NOT COLD-BOOT automatically - preserve journal and inspect."
                )
            raise HardwareError(
                f"RIR row {rir_row} readback mismatch: expected 0x{expected_after:08X}, got 0x{verify[rir_row]:08X}"
            )
        if caught:
            raise KeyboardInterrupt(f"Signal {caught[0]} received after RIR row {rir_row} completed cleanly")
        return verify[rir_row]

    def close(self) -> None:
        try:
            self.mm.close()
        finally:
            os.close(self.fd)


class GpcProbeBank:
    """Strictly read-only BAR0 reader via /dev/gpcprobe (works with nvidia.ko loaded!)."""

    def __init__(self, bdf: str, device_path: str = "/dev/gpcprobe"):
        self.bdf = normalize_bdf(bdf)
        dom_s = self.bdf.split(":", 1)[0]
        if int(dom_s, 16) != 0:
            raise HardwareError(
                f"REFUSED /dev/gpcprobe on non-zero PCI domain {self.bdf}: kernel ioctl ABI carries only bus/dev/fn"
            )
        if not os.path.exists(device_path):
            raise HardwareError(
                f"{device_path} not present; build and load tools/diag/gpcprobe/gpcprobe.ko first (make -C tools/diag/gpcprobe && sudo insmod tools/diag/gpcprobe/gpcprobe.ko; see tools/diag/gpcprobe/README.md)"
            )
        self.fd = os.open(device_path, os.O_RDWR)
        info = bytearray(4 + GP_MAX_CARDS * 4)
        fcntl.ioctl(self.fd, GP_IOC_INFO, info, True)
        count, *bdfs = struct.unpack(f"<{1 + GP_MAX_CARDS}I", info)
        self._cards = [b for b in bdfs[:count] if b]
        target_code = _bdf_to_gp_code(self.bdf)
        if target_code not in self._cards:
            os.close(self.fd)
            vis = ", ".join(f"{b:04x}" for b in self._cards)
            raise HardwareError(f"{self.bdf} (0x{target_code:04x}) not in /dev/gpcprobe [{vis}]")
        self.idx = self._cards.index(target_code)

    @classmethod
    def list_bdfs(cls, device_path: str = "/dev/gpcprobe") -> list[str]:
        if not os.path.exists(device_path):
            return []
        fd = os.open(device_path, os.O_RDWR)
        try:
            info = bytearray(4 + GP_MAX_CARDS * 4)
            fcntl.ioctl(fd, GP_IOC_INFO, info, True)
            count, *bdfs = struct.unpack(f"<{1 + GP_MAX_CARDS}I", info)
            out = []
            for code in bdfs[:count]:
                if code:
                    bus = (code >> 8) & 0xFF
                    dev = (code >> 3) & 0x1F
                    fn = code & 0x7
                    out.append(f"0000:{bus:02x}:{dev:02x}.{fn}")
            return out
        finally:
            os.close(fd)

    def rd(self, off: int) -> int:
        buf = bytearray(struct.pack("<III", self.idx, off, 0))
        fcntl.ioctl(self.fd, GP_IOC_READ32, buf, True)
        return struct.unpack_from("<I", buf, 8)[0]

    def read_prom(self, offset: int, length: int) -> bytes:
        if offset < 0 or offset + length > 0x100000:
            raise ValueError("PROM read out of 1 MiB aperture")
        a = offset & ~3
        end = (offset + length + 3) & ~3
        out = bytearray()
        for off in range(a, end, 4):
            out += struct.pack("<I", self.rd(C.REG_PROM_BASE + off))
        return bytes(out[offset - a : offset - a + length])

    def close(self) -> None:
        os.close(self.fd)


def _bdf_to_gp_code(bdf: str) -> int:
    s = normalize_bdf(bdf)
    _, bus_s, df = s.split(":")
    dev_s, fn_s = df.split(".")
    return (int(bus_s, 16) << 8) | (int(dev_s, 16) << 3) | int(fn_s, 16)


def trigger_gpu_flr(bdf: str, *, poll_gfw_timeout_s: float = 8.0) -> dict[str, object]:
    """Trigger a GPU-only PCIe FLR via sysfs so volatile SW-IFF overrides take effect on silicon."""
    from .sim import active_sim

    bdf = normalize_bdf(bdf)
    sim = active_sim()
    if sim is not None:
        sc = sim.get_card(bdf)
        gfw = int((sc.get("latched_regs") or {}).get(f"0x{C.REG_GFW_BOOT:06X}", 0x000003FF))
        return {"bdf": bdf, "flr_triggered": True, "gfw_ready": True, "gfw_boot": f"0x{gfw:08X}", "simulated": True}
    dev_dir = sysfs_pci_device_dir(bdf)
    reset_path = dev_dir / "reset"
    method_path = dev_dir / "reset_method"
    if not reset_path.exists():
        raise HardwareError(f"Sysfs PCIe reset not available at {reset_path}")
    if not method_path.exists():
        raise HardwareError(f"Sysfs reset_method missing at {method_path}; refusing non-FLR bus reset on {bdf}")
    try:
        orig_method_raw = method_path.read_text(encoding="utf-8")
        avail = orig_method_raw.strip().split()
    except OSError as exc:
        raise HardwareError(f"Cannot read {method_path} on {bdf}: {exc}") from exc
    if "flr" not in avail:
        raise HardwareError(
            f"GPU-only FLR ('flr') not supported on {bdf} (available reset methods: {avail}); "
            "refusing fallback to bus/SBR reset"
        )
    try:
        method_path.write_text("flr\n", encoding="utf-8")
    except OSError as exc:
        raise HardwareError(f"Failed setting reset_method=flr on {bdf}: {exc}") from exc
    try:
        try:
            reset_path.write_text("1\n", encoding="utf-8")
        except OSError as exc:
            raise HardwareError(f"PCIe FLR trigger failed on {bdf}: {exc}") from exc
    finally:
        try:
            if orig_method_raw.strip():
                method_path.write_text(" ".join(avail) + "\n", encoding="utf-8")
        except OSError:
            pass

    time.sleep(0.5)
    deadline = time.monotonic() + max(1.0, float(poll_gfw_timeout_s))
    last_gfw = 0
    while time.monotonic() < deadline:
        try:
            wake_pci_device(bdf)
            bank = FuseBank(bdf, allow_writes=False)
            try:
                last_gfw = bank.rd(C.REG_GFW_BOOT)
                if (last_gfw & 0xFF) == 0xFF:
                    return {
                        "bdf": bdf,
                        "flr_triggered": True,
                        "gfw_boot": last_gfw,
                        "gfw_boot_hex": f"0x{last_gfw:08X}",
                        "status_opt_fbp": bank.rd(C.REG_STATUS_OPT_FBP) & 0xFFF,
                        "fbpa_num_active": bank.rd(C.REG_FBPA_NUM_ACTIVE) & 0xFF,
                        "active_ltcs": bank.rd(C.REG_ACTIVE_LTCS) & 0xFF,
                    }
            finally:
                bank.close()
        except Exception:
            pass
        time.sleep(0.25)
    return {
        "bdf": bdf,
        "flr_triggered": True,
        "gfw_boot": last_gfw,
        "gfw_boot_hex": f"0x{last_gfw:08X}",
        "status_opt_fbp": None,
        "fbpa_num_active": None,
        "active_ltcs": None,
        "timed_out": True,
    }
