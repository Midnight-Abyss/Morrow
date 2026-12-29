"""Archive member names must be reported as stored, on every platform."""
import io
import zipfile

from reverse_forge.archive_container_triage_engine import ArchiveContainerTriageEngine
from reverse_forge.jar_engine import JARAnalyzer


def _archive(*names):
    """Write names verbatim, since ZipInfo() alters some of them."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for index, name in enumerate(names):
            info = zipfile.ZipInfo("placeholder")
            info.filename = name
            archive.writestr(info, b"content %d" % index)
    return buffer.getvalue()


def test_triage_reports_the_part_of_a_name_hidden_behind_a_nul():
    report = ArchiveContainerTriageEngine().triage_container(_archive("payload.exe\0.txt"))
    member = report.members[0]
    assert member.member_path == "payload.exe\0.txt"
    assert "control_character_in_path" in member.triage_notes
    assert member.is_executable_or_bytecode


def test_triage_treats_names_that_extract_to_one_path_as_duplicates():
    report = ArchiveContainerTriageEngine().triage_container(_archive("a.txt", "a.txt\0b"))
    assert all("duplicate_member_path" in member.triage_notes for member in report.members)


def test_jar_reports_backslash_traversal_and_nul_names():
    anomalies = JARAnalyzer.analyze(_archive("..\\escape.class", "ok.txt\0hidden")).path_anomalies
    assert "unsafe archive path: ..\\escape.class" in anomalies
    assert any("NUL byte" in item and "hidden" in item for item in anomalies)


def test_backslash_name_is_not_a_jar_manifest():
    """The JAR format requires forward slashes, so the host must not repair this."""
    assert JARAnalyzer.sniff(_archive("META-INF\\MANIFEST.MF")) == "ZIP Archive"
