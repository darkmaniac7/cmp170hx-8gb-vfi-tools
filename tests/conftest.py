"""Global pytest isolation so tests never touch operator config, runtime dirs, hardware sysfs, GPUs, or host locks."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import pytest

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

import _hw_guard  # noqa: E402

_GUARD_ACTIVE = False
_GUARD_INSTALLED = False


def _ensure_hw_audit_hook() -> None:
    global _GUARD_INSTALLED
    _hw_guard.install()
    _GUARD_INSTALLED = True


def pytest_configure(config) -> None:
    _ensure_hw_audit_hook()
    extra_rw: list[str] = []
    basetemp = getattr(config.option, "basetemp", None)
    if basetemp:
        os.makedirs(str(basetemp), exist_ok=True)
        extra_rw.append(str(basetemp))
    for opt_name in ("xmlpath", "htmlpath"):
        val = getattr(config.option, opt_name, None)
        if isinstance(val, str) and val.strip():
            pdir = os.path.dirname(os.path.abspath(os.path.expanduser(val)))
            if pdir and os.path.isdir(pdir) and _hw_guard._is_safe_rw_landlock_dir(pdir):
                extra_rw.append(pdir)
    cov_file = os.environ.get("COVERAGE_FILE", "").strip()
    if cov_file:
        cdir = os.path.dirname(os.path.abspath(os.path.expanduser(cov_file)))
        if cdir and os.path.isdir(cdir) and _hw_guard._is_safe_rw_landlock_dir(cdir):
            extra_rw.append(cdir)
    _hw_guard.install_tool_stubs()
    _hw_guard.enable_landlock(repo_root=os.path.dirname(_TESTS_DIR), extra_rw=extra_rw)


@pytest.fixture(autouse=True)
def _isolate_cimp_user_env(tmp_path, monkeypatch):
    global _GUARD_ACTIVE
    _ensure_hw_audit_hook()
    fake_home = tmp_path / "home"
    fake_home.mkdir(mode=0o700, exist_ok=True)
    fake_xdg = tmp_path / "xdg"
    fake_xdg.mkdir(mode=0o700, exist_ok=True)
    fake_cache = tmp_path / "cache"
    fake_cache.mkdir(mode=0o700, exist_ok=True)
    site_dir = _hw_guard.ensure_child_sitecustomize(str(tmp_path / "_guard_site"))
    # Keep XDG_RUNTIME_DIR short so <XDG_RUNTIME_DIR>/cimp-<uid> stays under cimp._CONTROL_DIR_MAX (33 chars).
    fake_run = tempfile.mkdtemp(prefix="cr-", dir="/tmp")
    os.chmod(fake_run, 0o700)
    prev_guard = _hw_guard.enable()
    _GUARD_ACTIVE = True
    _hw_guard.clear_violations()
    try:
        for key in list(os.environ):
            if key.startswith(("CIMP_", "CMPCTL_")) or key in ("CUDA_VISIBLE_DEVICES", "CUDA_DEVICE_ORDER"):
                monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_xdg))
        monkeypatch.setenv("XDG_RUNTIME_DIR", fake_run)
        monkeypatch.setenv("XDG_CACHE_HOME", str(fake_cache))
        monkeypatch.setenv("CIMP_TEST_GUARD_TMP_ROOTS", str(tmp_path))
        monkeypatch.setenv("CIMP_DISABLE_LAN_SWEEP", "1")
        cur_pp = os.environ.get("PYTHONPATH", "")
        new_pp = site_dir if not cur_pp else (site_dir + os.pathsep + cur_pp)
        monkeypatch.setenv("PYTHONPATH", new_pp)
        yield
    finally:
        violations = _hw_guard.drain_violations()
        _hw_guard.set_active(prev_guard)
        _GUARD_ACTIVE = prev_guard
        shutil.rmtree(fake_run, ignore_errors=True)
        if violations:
            pytest.fail(
                "TEST GUARD caught blocked host/hardware access during test (including swallowed errors):\n  "
                + "\n  ".join(violations[:12])
            )
