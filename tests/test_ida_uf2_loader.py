import struct

import pytest

from reverse_forge.domain_data_engine import DomainFormatError
from reverse_forge.ida_universal_loader import IDAUniversalLoader

RP2040, RP2350 = 0xE48BFF56, 0xE48BFF59


def _block(no, total, addr, payload, family=RP2040):
    block = bytearray(512)
    struct.pack_into("<8I", block, 0, 0x0A324655, 0x9E5D5157, 0x2000, addr, len(payload), no, total, family)
    block[32:32 + len(payload)] = payload
    struct.pack_into("<I", block, 508, 0x0AB16F30)
    return bytes(block)


def test_gap_becomes_separate_sections_with_true_addresses():
    raw = _block(0, 3, 0x10000000, b"AB") + _block(1, 3, 0x10000002, b"CD") + _block(2, 3, 0x10001000, b"EF")
    image = IDAUniversalLoader.inspect_and_load(raw, "fw.uf2")
    assert [(s["vaddr"], s["vsize"], s["file_offset"]) for s in image.sections] == [
        ("0x10000000", 4, 0), ("0x10001000", 2, 4)]
    assert image.normalized_bytes == b"ABCDEF"
    assert image.base_va == 0x10000000
    assert image.entry_va is None


@pytest.mark.parametrize("family,label", [(RP2040, "RP2040"), (RP2350, "RP2350"),
                                          (0xC47E5767, "ESP32-S3"), (0x12345678, "unknown")])
def test_architecture_comes_from_family_id(family, label):
    image = IDAUniversalLoader.inspect_and_load(_block(0, 1, 0x1000, b"A", family), "fw.uf2")
    assert label in image.architecture


def test_e10_marker_is_not_loaded_as_firmware():
    raw = _block(0, 2, 0x10FFFF00, b"\xef" * 256, 0xE48BFF57) + _block(0, 1, 0x10000000, b"AB", RP2350)
    image = IDAUniversalLoader.inspect_and_load(raw, "fw.uf2")
    assert image.normalized_bytes == b"AB"


@pytest.mark.parametrize("raw", [
    _block(0, 2, 0x1000, b"A"),
    _block(0, 1, 0x1000, b"A")[:-4] + b"\0\0\0\0",
    _block(0, 1, 0x1000, b"A", RP2040) + _block(0, 1, 0x2000, b"B", RP2350),
])
def test_incomplete_malformed_and_multi_family_files_are_rejected(raw):
    with pytest.raises(DomainFormatError):
        IDAUniversalLoader.inspect_and_load(raw, "fw.uf2")
