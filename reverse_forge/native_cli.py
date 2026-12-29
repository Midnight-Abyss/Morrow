"""Locate Morrow's own native command-line program, if this host can run it."""
from __future__ import annotations

import os
import platform
import struct
import sys
from typing import Iterable, Optional

_MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf",
}
_ELF_MACHINES = {"x86_64": 62, "amd64": 62, "aarch64": 183, "arm64": 183}


def is_runnable_on_host(path: str) -> bool:
    """Compare the executable header with this host.

    A bundled Linux build is present on every platform, and Windows reports every
    file as executable, so existence and X_OK do not show that a program can run.
    """
    try:
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            return False
        with open(path, "rb") as handle:
            header = handle.read(20)
    except OSError:
        return False
    if sys.platform == "win32":
        return header[:2] == b"MZ"
    if sys.platform == "darwin":
        return header[:4] in _MACHO_MAGICS
    if header[:4] != b"\x7fELF" or len(header) < 20:
        return False
    expected = _ELF_MACHINES.get(platform.machine().lower())
    machine = struct.unpack_from(">H" if header[5] == 2 else "<H", header, 18)[0]
    return expected is None or machine == expected


def find_native_cli(candidates: Optional[Iterable[str]] = None) -> Optional[str]:
    """Return the first native CLI build this host can run, or None."""
    if candidates is None:
        rust_core = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rust_core")
        candidates = (
            os.path.join(rust_core, "target", "release", "morrow-rs"),
            os.path.join(rust_core, "bin", "morrow-native"),
        )
    suffixes = (".exe", "") if sys.platform == "win32" else ("",)
    for candidate in candidates:
        for suffix in suffixes:
            if is_runnable_on_host(candidate + suffix):
                return candidate + suffix
    return None
