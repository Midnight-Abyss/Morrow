import struct

import pytest

from reverse_forge import native_cli
from reverse_forge.archive_container_triage_engine import ArchiveContainerTriageEngine


def _elf(machine):
    return b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, machine)


HEADERS = {"elf-x64": _elf(62), "elf-arm64": _elf(183), "pe": b"MZ" + b"\0" * 30, "macho": b"\xcf\xfa\xed\xfe" + b"\0" * 28}


@pytest.mark.parametrize("host, machine, runnable", [
    ("linux", "x86_64", {"elf-x64"}),
    ("linux", "aarch64", {"elf-arm64"}),
    ("win32", "AMD64", {"pe"}),
    ("darwin", "arm64", {"macho"}),
])
def test_only_programs_built_for_the_host_are_runnable(tmp_path, monkeypatch, host, machine, runnable):
    monkeypatch.setattr(native_cli.sys, "platform", host)
    monkeypatch.setattr(native_cli.platform, "machine", lambda: machine)
    found = set()
    for name, header in HEADERS.items():
        path = tmp_path / name
        path.write_bytes(header)
        path.chmod(0o755)
        if native_cli.is_runnable_on_host(str(path)):
            found.add(name)
    assert found == runnable


def test_missing_empty_and_truncated_files_are_not_runnable(tmp_path):
    assert not native_cli.is_runnable_on_host(str(tmp_path / "absent"))
    for content in (b"", b"\x7fELF"):
        path = tmp_path / "short"
        path.write_bytes(content)
        path.chmod(0o755)
        assert not native_cli.is_runnable_on_host(str(path))


def test_windows_build_is_found_by_exe_suffix(tmp_path, monkeypatch):
    monkeypatch.setattr(native_cli.sys, "platform", "win32")
    for name, header in (("tool", "elf-x64"), ("tool.exe", "pe")):
        (tmp_path / name).write_bytes(HEADERS[header])
        (tmp_path / name).chmod(0o755)
    assert native_cli.find_native_cli([str(tmp_path / "tool")]) == str(tmp_path / "tool.exe")


def test_unavailable_cli_is_not_reported_as_an_invalid_manifest(monkeypatch):
    """A check that never ran must not become evidence about the target."""
    monkeypatch.setattr(native_cli, "is_runnable_on_host", lambda path: False)
    manifest = ArchiveContainerTriageEngine._decode_android_manifest_native(b"\x03\x00\x08\x00")
    resources = ArchiveContainerTriageEngine._analyze_android_resources_native(b"PK\x03\x04")
    assert manifest == {"available": False, "reason": "native_axml_cli_unavailable"}
    assert resources == {"available": False, "reason": "native_apk_security_cli_unavailable"}
