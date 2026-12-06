"""Unified path resolution for both source checkouts and PyInstaller bundles.

- bundle_root(): read-only packaged assets (templates/, static/).
- executable_dir(): directory containing NodeScope.exe (or repo root in source mode).
- runtime_root(): writable directory next to the executable (falling back to
  %LOCALAPPDATA%/NodeScope when installed under a protected directory such as
  Program Files) or repo root in source mode.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile

_SOURCE_ROOT = Path(__file__).resolve().parents[1]


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def bundle_root() -> Path:
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS")).resolve()
    return _SOURCE_ROOT


def executable_dir() -> Path:
    if is_frozen() or getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return _SOURCE_ROOT


def _is_dir_writable(directory: Path) -> bool:
    try:
        if not directory.is_dir():
            return False
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".nodescope-probe-", delete=True):
            return True
    except OSError:
        return False


def runtime_root() -> Path:
    if is_frozen() or getattr(sys, "frozen", False):
        exe_dir = executable_dir()
        if _is_dir_writable(exe_dir):
            return exe_dir
        local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_appdata) if local_appdata else Path(tempfile.gettempdir())
        fallback = (base / "NodeScope").resolve()
        try:
            fallback.mkdir(parents=True, exist_ok=True)
            if _is_dir_writable(fallback):
                return fallback
        except OSError:
            pass
        temp_fallback = (Path(tempfile.gettempdir()) / "NodeScope").resolve()
        try:
            temp_fallback.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        return temp_fallback
    return _SOURCE_ROOT
