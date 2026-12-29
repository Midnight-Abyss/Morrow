"""System directories must stay write-protected on every platform."""
import os

import pytest

from reverse_forge import provenance
from reverse_forge.provenance import ActionPermission, ScopeLedger

WRITE_ACTIONS = (
    ActionPermission.EXPORT_REPORT, ActionPermission.MODIFY_ARTIFACT, ActionPermission.DESTRUCTIVE_OP,
)


def _ledger():
    return ScopeLedger(allowed_patterns=["*"], default_actions=[*WRITE_ACTIONS, ActionPermission.READ_HASH])


@pytest.mark.parametrize("path", [
    r"C:\Windows",
    r"C:\Windows\System32\drivers\etc\hosts",
    r"c:\WINDOWS\win.ini",
    r"D:\Windows\win.ini",
    "C:/Windows/win.ini",
    r"C:\Program Files\App\app.exe",
    r"C:\Program Files (x86)\App\app.exe",
    r"C:\ProgramData\App\config.json",
    r"\\?\C:\Windows\win.ini",
    r"\\.\C:\Windows\win.ini",
    r"\\localhost\C$\Windows\win.ini",
    r"\\?\UNC\localhost\C$\Windows\win.ini",
    r"C:\Windows.\win.ini",
    r"C:\Windows \win.ini",
    r"C:\Windows::$INDEX_ALLOCATION\win.ini",
    r"C:\Users\..\Windows\win.ini",
])
def test_windows_system_paths_are_recognised(path):
    assert provenance._is_windows_system_path(path)


@pytest.mark.parametrize("path", [
    r"C:\Users\analyst\report.json",
    r"C:\Users\analyst\Windows\report.json",
    r"C:\WindowsBackup\report.json",
    r"C:\work\Program Files\report.json",
    r"\\server\share\Windows\report.json",
    "C:\\",
    "",
])
def test_ordinary_windows_paths_are_not_blocked(path):
    assert not provenance._is_windows_system_path(path)


def test_relocated_windows_directories_are_recognised(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"E:\OS\WinNT")
    assert provenance._is_windows_system_path(r"e:\os\winnt\system32\config")
    assert not provenance._is_windows_system_path(r"E:\OS\other")


@pytest.mark.parametrize("path", ["/etc/shadow", "//etc/shadow", "/etc", "/usr/./bin/python3", "/proc/self/mem"])
@pytest.mark.parametrize("action", WRITE_ACTIONS)
def test_posix_system_paths_are_denied_on_every_platform(path, action):
    assert not _ledger().is_authorized(path, action)


def test_link_target_of_a_system_root_is_protected(monkeypatch):
    """macOS resolves /etc to /private/etc, which must not escape the check."""
    monkeypatch.setattr(provenance.os, "name", "posix")
    monkeypatch.setattr(provenance.os.path, "realpath", lambda p: "/private" + p if p == "/etc" else p)
    assert provenance._is_posix_system_path("/private/etc/hosts")
    assert not provenance._is_posix_system_path("/private/var/folders/x/report.json")


@pytest.mark.parametrize("action", WRITE_ACTIONS)
def test_ordinary_output_path_remains_authorized(tmp_path, action):
    assert _ledger().is_authorized(str(tmp_path / "report.json"), action)


@pytest.mark.skipif(os.name != "nt", reason="exercises live Windows path resolution")
@pytest.mark.parametrize("action", WRITE_ACTIONS)
def test_live_windows_system_paths_are_denied(action):
    root = os.environ["SystemRoot"]
    for path in (os.path.join(root, "win.ini"), root.lower() + r"\new-file.txt", "\\\\?\\" + root + r"\win.ini"):
        assert not _ledger().is_authorized(path, action), path
    assert _ledger().is_authorized(os.path.join(root, "win.ini"), ActionPermission.READ_HASH)
