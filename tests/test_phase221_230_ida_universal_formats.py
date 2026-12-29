import unittest
import struct
from reverse_forge.ida_universal_loader import IDAUniversalLoader, IDA_SUPPORTED_FORMATS_CATALOG
from reverse_forge.correlation_engine import CorrelationEngine
from reverse_forge.gui_server import HTML_TEMPLATE


def _make_uf2_block(target, payload, block_no, total, family_id, flags=0x2000):
    block = bytearray(512)
    struct.pack_into("<7I", block, 0, 0x0A324655, 0x9E5D5157, flags,
                     target, len(payload), block_no, total)
    struct.pack_into("<I", block, 28, family_id)
    block[32:32 + len(payload)] = payload
    struct.pack_into("<I", block, 508, 0x0AB16F30)
    return bytes(block)


class TestIDAUniversalFormatsV30(unittest.TestCase):
    def test_catalog_has_all_26_ida_format_families(self):
        catalog = IDAUniversalLoader.list_supported_formats()
        self.assertGreaterEqual(len(catalog), 26)
        ids = {c["id"] for c in catalog}
        for expected in (
            "elf64", "pe64", "macho64", "coff_ar", "dotnet_cil", "dex",
            "jvm_class", "wasm", "ebpf", "evm", "pyc", "luac", "llvm_bc",
            "ihex", "srec", "ti_txt", "uf2", "uboot", "android_boot",
            "uefi_te", "esp32", "dos_mz_ne_le", "console_rom", "minidump_pdb",
            "idb_flirt", "raw_multiarch"
        ):
            self.assertIn(expected, ids)

    def test_intel_hex_and_motorola_srec_and_uf2_decoders(self):
        ihex = b":10010000214601360121470136007EFE09D2190140\n:00000001FF\n"
        img_hex = IDAUniversalLoader.inspect_and_load(ihex, "fw.hex")
        self.assertEqual(img_hex.format_name, "Intel HEX Firmware")
        self.assertEqual(img_hex.base_va, 0x100)
        self.assertEqual(len(img_hex.normalized_bytes), 16)

        srec = b"S00F000068656C6C6F202020202000003C\nS113004048656C6C6F2C20576F726C64210A00003B\nS9030040BC\n"
        img_srec = IDAUniversalLoader.inspect_and_load(srec, "ecu.srec")
        self.assertEqual(img_srec.format_name, "Motorola S-Record Firmware")
        self.assertEqual(img_srec.base_va, 0x40)
        self.assertTrue(img_srec.normalized_bytes.startswith(b"Hello, World!"))

        uf2_blk = _make_uf2_block(
            0x10000100, b"\x10\xb5\x04\x48\x19\x21\x10\xbd",
            0, 1, 0xE48BFF56,
        )
        img_uf2 = IDAUniversalLoader.inspect_and_load(uf2_blk, "blink.uf2")
        self.assertEqual(img_uf2.format_name, "UF2 Microcontroller Flash Image")
        self.assertEqual(img_uf2.architecture, "ARM Cortex-M0+ (RP2040)")
        self.assertEqual(img_uf2.base_va, 0x10000100)
        self.assertEqual(img_uf2.entry_va, 0)
        self.assertEqual(img_uf2.normalized_bytes, b"\x10\xb5\x04\x48\x19\x21\x10\xbd")


    def test_uf2_sparse_ranges_keep_original_virtual_addresses(self):
        first = _make_uf2_block(0x10000000, b"ABCD", 0, 2, 0xE48BFF59)
        second = _make_uf2_block(0x10000200, b"WXYZ", 1, 2, 0xE48BFF59)
        image = IDAUniversalLoader.inspect_and_load(first + second, "pico2.uf2")
        self.assertEqual(image.architecture, "ARM Cortex-M33 (RP2350 secure)")
        self.assertEqual(image.normalized_bytes, b"ABCDWXYZ")
        self.assertEqual(image.base_va, 0x10000000)
        self.assertEqual(
            image.sections,
            [
                {"name": ".uf2_flash_0", "vaddr": "0x10000000", "offset": 0, "vsize": 4, "perms": "R-X"},
                {"name": ".uf2_flash_1", "vaddr": "0x10000200", "offset": 4, "vsize": 4, "perms": "R-X"},
            ],
        )
        with self.assertRaises(ValueError):
            IDAUniversalLoader.decode_uf2(first + second)


    def test_uf2_rp2350_secure_nonsecure_and_riscv_family_ids(self):
        secure = _make_uf2_block(0x10000000, b"SECU", 0, 1, 0xE48BFF59)
        riscv = _make_uf2_block(0x10000000, b"RISV", 0, 1, 0xE48BFF5A)
        nonsecure = _make_uf2_block(0x10000000, b"NONs", 0, 1, 0xE48BFF5B)
        secure_image = IDAUniversalLoader.inspect_and_load(secure, "rp2350-secure.uf2")
        riscv_image = IDAUniversalLoader.inspect_and_load(riscv, "rp2350-riscv.uf2")
        nonsecure_image = IDAUniversalLoader.inspect_and_load(nonsecure, "rp2350-nonsecure.uf2")
        self.assertEqual(secure_image.architecture, "ARM Cortex-M33 (RP2350 secure)")
        self.assertEqual(riscv_image.architecture, "RISC-V (RP2350)")
        self.assertEqual(nonsecure_image.architecture, "ARM Cortex-M33 (RP2350 non-secure)")
        self.assertEqual(riscv_image.bitness, 32)
        self.assertEqual(nonsecure_image.endianness, "little")

    def test_uf2_rp2_data_partition_is_not_mislabelled_as_executable(self):
        block = _make_uf2_block(0x10000000, b"DATA", 0, 1, 0xE48BFF58)
        image = IDAUniversalLoader.inspect_and_load(block, "rp2-data.uf2")
        self.assertEqual(image.architecture, "RP2XXX data partition (non-executable)")
        self.assertEqual(image.bitness, 0)
        self.assertEqual(image.endianness, "unknown")
        self.assertEqual(image.sections[0]["perms"], "R--")


    def test_uf2_esp32_architecture_comes_from_family_id(self):
        esp32s2 = _make_uf2_block(0x3F000000, b"S2FW", 0, 1, 0xBFDD4EEE)
        esp32s3 = _make_uf2_block(0x3F000000, b"S3FW", 0, 1, 0xC47E5767)
        image_s2 = IDAUniversalLoader.inspect_and_load(esp32s2, "esp32s2.uf2")
        image_s3 = IDAUniversalLoader.inspect_and_load(esp32s3, "esp32s3.uf2")
        self.assertEqual(image_s2.architecture, "Xtensa LX7 (ESP32-S2)")
        self.assertEqual(image_s3.architecture, "Xtensa LX7 (ESP32-S3)")
        self.assertEqual(image_s2.bitness, 32)
        self.assertEqual(image_s3.endianness, "little")

    def test_uf2_without_family_id_remains_architecture_unknown(self):
        block = _make_uf2_block(0x20000000, b"DATA", 0, 1, 0, flags=0)
        image = IDAUniversalLoader.inspect_and_load(block, "generic.uf2")
        self.assertEqual(image.architecture, "Unknown UF2 family (no family ID)")
        self.assertEqual(image.bitness, 0)
        self.assertEqual(image.endianness, "unknown")

    def test_uf2_architecture_is_not_guessed_for_unknown_family(self):
        block = _make_uf2_block(0x20000000, b"DATA", 0, 1, 0x12345678)
        image = IDAUniversalLoader.inspect_and_load(block, "unknown.uf2")
        self.assertEqual(image.architecture, "Unknown UF2 family ID 0x12345678")
        self.assertEqual(image.bitness, 0)
        self.assertEqual(image.endianness, "unknown")
        self.assertEqual(image.sections[0]["perms"], "R--")

    def test_uf2_rp2350_e10_marker_is_not_mapped_as_flash(self):
        marker = bytearray(_make_uf2_block(
            0x00000000, b"\xef" * 256, 0, 2, 0xE48BFF57, flags=0xA000
        ))
        marker[288:292] = b"\x04\xe3\x57\x99"
        firmware = _make_uf2_block(0x10000000, b"CODE", 0, 1, 0xE48BFF59)
        image = IDAUniversalLoader.inspect_and_load(bytes(marker) + firmware, "pico2-e10.uf2")
        self.assertEqual(image.architecture, "ARM Cortex-M33 (RP2350 secure)")
        self.assertEqual(image.normalized_bytes, b"CODE")
        self.assertEqual(len(image.sections), 1)
        self.assertTrue(any("E10 marker excluded" in note for note in image.loader_notes))

    def test_uf2_single_image_loader_rejects_multiple_families(self):
        rp2040 = _make_uf2_block(0x10000000, b"RP20", 0, 1, 0xE48BFF56)
        esp32 = _make_uf2_block(0x3F000000, b"ESP2", 0, 1, 0xBFDD4EEE)
        with self.assertRaises(ValueError):
            IDAUniversalLoader.inspect_and_load(rp2040 + esp32, "multi-family.uf2")

    def test_uf2_malformed_block_is_rejected(self):
        block = bytearray(_make_uf2_block(0x10000000, b"DATA", 0, 1, 0xE48BFF56))
        block[508:512] = b"BAD!"
        with self.assertRaises(ValueError):
            IDAUniversalLoader.inspect_and_load(bytes(block), "malformed.uf2")

    def test_correlation_engine_identifies_all_ida_formats(self):
        ce = CorrelationEngine()
        self.assertEqual(ce.identify_format(b":1001000021460136"), "Intel HEX Firmware")
        self.assertEqual(ce.identify_format(b"S315800040009100"), "Motorola S-Record Firmware")
        self.assertEqual(ce.identify_format(b"UF2\n\x00\x00\x00\x00"), "UF2 Firmware")
        self.assertEqual(ce.identify_format(b"ANDROID!\x00\x10"), "Android Boot Image")
        self.assertEqual(ce.identify_format(b"MDMP\x93\xa7\x00\x00"), "Windows Minidump (MDMP)")
        self.assertEqual(ce.identify_format(b"Microsoft C/C++ MSF 7.00\r\n"), "Microsoft PDB")
        self.assertEqual(ce.identify_format(b"!<arch>\n/       "), "AR Static Archive (.a/.lib)")
        self.assertEqual(ce.identify_format(b"NSO0\x00\x00\x00\x00"), "Nintendo Switch NSO0")
        self.assertEqual(ce.identify_format(b"XBEH\x00\x00\x00\x00"), "Xbox XBE")
        self.assertEqual(ce.identify_format(b"XEX2\x00\x00\x00\x00"), "Xbox 360 XEX2")
        self.assertEqual(ce.identify_format(b"\x1bLuaT\x00\x19\x93"), "Lua Bytecode (.luac)")
        self.assertEqual(ce.identify_format(b"BC\xc0\xde\x35\x14\x00\x00"), "LLVM Bitcode (.bc)")
        self.assertEqual(ce.identify_format(b"\x27\x05\x19\x56\x00\x00\x00\x00"), "U-Boot uImage")
        self.assertEqual(ce.identify_format(b"\xd0\x0d\xfe\xed\x00\x00\x10\x00"), "Flattened Device Tree (DTB/FIT)")

    def test_html_template_has_all_24_bundles_and_ida_presets(self):
        self.assertEqual(HTML_TEMPLATE.count("<!DOCTYPE html>"), 1)
        self.assertNotIn("if (je(", HTML_TEMPLATE)
        self.assertIn("IDA_FORMAT_PRESETS", HTML_TEMPLATE)
        self.assertIn("loadIdaFormatPreset", HTML_TEMPLATE)
        self.assertIn("openIdaFormatsCatalogModal", HTML_TEMPLATE)
        self.assertIn('"0x86e0":', HTML_TEMPLATE)


if __name__ == "__main__":
    unittest.main()
