"""Focused tests for the standalone CO-RE differential-oracle walker.

These tests validate the oracle's BTF-dump parser and supported structural
semantics without requiring kernel BTF, bpftool, clang, or loading a BPF
program. They do not establish libbpf or kernel-verifier equivalence.
"""
import importlib.util
from pathlib import Path


def _load_core_diff():
    path = Path(__file__).resolve().parents[1] / "scripts" / "core_oracle" / "core_diff.py"
    spec = importlib.util.spec_from_file_location("morrow_core_diff", path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


core_diff = _load_core_diff()


def test_parse_dump_preserves_integer_struct_and_enum_metadata(tmp_path):
    dump = tmp_path / "sample.btf.raw.txt"
    dump.write_text(
        "[1] INT 'u32' size=4 bits_offset=0 nr_bits=32 encoding=(signed)\n"
        "[2] STRUCT 'sample' size=8 vlen=1\n"
        "\t'value' type_id=1 bits_offset=32\n"
        "[3] ENUM 'mode' size=4 vlen=2\n"
        "\t'OFF' val=0\n"
        "\t'ON' val=1\n",
        encoding="utf-8",
    )

    types = core_diff.parse_dump(dump)

    assert types[1]["kind"] == "INT"
    assert types[1]["size"] == 4
    assert types[1]["signed"] is True
    assert types[2]["members"] == [{
        "name": "value",
        "type_id": 1,
        "bit_offset": 32,
        "bitfield_size": 0,
    }]
    assert types[3]["values"] == [
        {"name": "OFF", "value": 0},
        {"name": "ON", "value": 1},
    ]


def test_wrapper_resolution_terminates_on_recursive_type_cycle():
    types = {
        1: {"id": 1, "kind": "TYPEDEF", "ref": 2},
        2: {"id": 2, "kind": "CONST", "ref": 1},
    }
    assert core_diff.skip_mods(types, 1) == 1


def test_array_size_and_pointer_size_are_explicitly_bounded():
    types = {
        1: {"id": 1, "kind": "INT", "size": 4, "ref": None},
        2: {"id": 2, "kind": "ARRAY", "size": 0, "ref": 1, "elems": 3},
        3: {"id": 3, "kind": "PTR", "size": 0, "ref": 1},
    }
    assert core_diff.resolve_size(types, 2) == 12
    assert core_diff.resolve_size(types, 3) == core_diff.POINTER_SIZE


def test_field_spec_matches_by_name_and_uses_target_bit_offset():
    local = {
        1: {"id": 1, "kind": "INT", "name": "u32", "size": 4, "signed": True,
            "ref": None, "members": [], "values": []},
        2: {"id": 2, "kind": "STRUCT", "name": "sample", "size": 8,
            "signed": False, "ref": None, "members": [
                {"name": "value", "type_id": 1, "bit_offset": 32, "bitfield_size": 0}
            ], "values": []},
    }
    target = {
        10: {"id": 10, "kind": "STRUCT", "name": "sample", "size": 16,
             "signed": False, "ref": None, "members": [
                 {"name": "padding", "type_id": 11, "bit_offset": 0, "bitfield_size": 0},
                 {"name": "value", "type_id": 11, "bit_offset": 64, "bitfield_size": 0},
             ], "values": []},
        11: {"id": 11, "kind": "INT", "name": "u32", "size": 4,
             "signed": True, "ref": None, "members": [], "values": []},
    }

    local_spec = core_diff.parse_spec(local, 2, "0:0")
    target_spec = core_diff.spec_match(local, local_spec, target, 10)

    assert target_spec is not None
    assert target_spec["bit_offset"] == 64
    assert core_diff.calc_field(target, target_spec, "FIELD_BYTE_OFFSET") == 8
    assert core_diff.calc_field(target, target_spec, "FIELD_BYTE_SIZE") == 4
    assert core_diff.calc_field(target, target_spec, "FIELD_SIGNED") is True


def test_array_access_uses_target_element_stride():
    local = {
        1: {"id": 1, "kind": "INT", "name": "u32", "size": 4,
            "signed": False, "ref": None, "members": [], "values": []},
        2: {"id": 2, "kind": "ARRAY", "name": "", "size": 0,
            "signed": False, "ref": 1, "elems": 4, "members": [], "values": []},
    }
    target = {
        10: {"id": 10, "kind": "ARRAY", "name": "", "size": 0,
             "signed": False, "ref": 11, "elems": 4, "members": [], "values": []},
        11: {"id": 11, "kind": "INT", "name": "u64", "size": 8,
             "signed": False, "ref": None, "members": [], "values": []},
    }

    local_spec = core_diff.parse_spec(local, 2, "0:2")
    target_spec = core_diff.spec_match(local, local_spec, target, 10)

    assert target_spec is not None
    assert target_spec["bit_offset"] == 128
    assert core_diff.calc_field(target, target_spec, "FIELD_BYTE_OFFSET") == 16


def test_malformed_or_negative_access_strings_fail_closed():
    types = {
        1: {"id": 1, "kind": "INT", "name": "u32", "size": 4,
            "signed": False, "ref": None, "members": [], "values": []},
    }
    assert core_diff.parse_spec(types, 1, "") is None
    assert core_diff.parse_spec(types, 1, "0:-1") is None
    assert core_diff.parse_spec(types, 1, "0:not-a-number") is None
