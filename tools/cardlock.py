"""Exclusive non-blocking locks for the card fuse controller (vfi_snap, vfi_burn) and Pico serial port.

Taken before the first device access and held until the card is unmapped. Non-blocking: a second tool refuses
instead of waiting. No truncation, no symlinks, a regular file owned by the caller (root) only.
"""
import errno
import fcntl
import os
import stat
import time

LOCK_PATH = "/run/lock/vfi-burn.lock"
PICO_LOCK_PATH = "/run/lock/vfi-pico.lock"


def take(path=LOCK_PATH) -> int:
    """The locked fd, or OSError. Call only as root."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise OSError("%s is not a regular file owned by this user" % path)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise
    return fd


def take_wait(path=PICO_LOCK_PATH, wait_s: float = 0.0, poll_s: float = 0.05) -> int:
    """Acquire path non-blocking, retrying EAGAIN/EWOULDBLOCK up to wait_s seconds (0 = try once)."""
    deadline = time.monotonic() + max(0.0, float(wait_s))
    while True:
        try:
            return take(path)
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.EWOULDBLOCK) or time.monotonic() >= deadline:
                raise
            time.sleep(min(poll_s, max(0.005, deadline - time.monotonic())))
