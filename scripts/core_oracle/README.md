# Core Oracle Harness

Optional differential-validation harness for the CO-RE resolver in
`reverse_forge/ebpf_engine.py`. It compares Morrow's
`EBPFAnalyzer.resolve_core_relocations()` output against an independent walker
that re-implements libbpf's documented CO-RE relocation semantics
(libbpf `src/relo_core.c`) over `bpftool` raw BTF dumps. `bpftool` is the only
type-table reader used by the oracle; Morrow's parser feeds only the system
under test.

Nothing is executed: fixtures are compiled with clang and every input is
parsed as inert data. No BPF program is loaded into a kernel.

## Requirements

- Linux with `clang` (BPF target), `llvm-objcopy`, `bpftool` (v7.x), and
  kernel BTF at `/sys/kernel/btf/vmlinux`
- A Morrow environment (`pip install -e ".[all]"` plus pytest dependencies)
- Scratch space at `/tmp/core` (the scripts default to that layout; the
  comparison entry point accepts an alternate directory as its first argument)

## Files

| File | Purpose |
| --- | --- |
| `fixture.c` | Hand-written CO-RE fixture: local layouts deliberately disagree with the kernel so resolution must follow names, including a non-byte-aligned bitfield, enum, array, and type relocations. |
| `run.sh` | Compiles the fixture, builds a minimal target BTF with `bpftool gen min_core_btf`, dumps raw BTF, runs the recon and the comparison. Runs in `/tmp/core`. |
| `core_diff.py` | Differential oracle: per-relocation agreement table between Morrow and the libbpf-semantics walker. Exit 0 only when every compared relocation agrees. |
| `campaign.py` | Auto-generated campaign: samples real kernel structs/enums from the vmlinux dump, generates `OBJECTS_PER_TYPE` fixtures per campaign type (default 100), compiles each, and aggregates agreements/mismatches. |

## Usage

```bash
mkdir -p /tmp/core && cp scripts/core_oracle/* /tmp/core/
cd /tmp/core && bash run.sh

# Larger auto-generated campaign
/home/user/Morrow/.venv/bin/python campaign.py
```

## Boundaries

- This is libbpf-semantics differential validation, not kernel verifier
  equivalence; no program is loaded.
- The oracle covers field-based, type-based and enum-value relocations; it
  does not model load-time instruction patching.
- A green run is evidence about the resolver's structural matching, not a
  guarantee about any specific kernel.


## Current comparison coverage and limitations

The current walker compares these relocation families:

- Field: `FIELD_EXISTS`, `FIELD_BYTE_OFFSET`, `FIELD_BYTE_SIZE`,
  `FIELD_SIGNED`, `FIELD_LSHIFT_U64`, and `FIELD_RSHIFT_U64`.
- Type: `TYPE_ID_LOCAL`, `TYPE_EXISTS`, `TYPE_SIZE`, and
  `TYPE_ID_TARGET`.
- Enum: `ENUMVAL_EXISTS`, `ENUMVAL_VALUE`, `ENUMVAL64_EXISTS`, and
  `ENUMVAL64_VALUE`.

`TYPE_MATCHES` and unknown relocation kinds are currently skipped, not
compared. The present campaign assumes a 64-bit little-endian target
(`POINTER_SIZE = 8`, `target_byteorder="little"`). Do not use its results to
claim 32-bit, big-endian, complete libbpf, or kernel-verifier equivalence.
Every campaign report must retain the compared-relocation count; zero
mismatches with zero compared relocations is not a successful qualification.

The oracle parser/matcher has fast unit coverage in
`tests/test_core_oracle.py`. Those tests validate the oracle implementation
itself; they are not an independent libbpf oracle run. A real differential
qualification still requires pinned tool versions, a recorded kernel BTF
snapshot/hash, campaign parameters/seed, non-zero comparison count, and
retained per-object outputs.
