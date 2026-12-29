# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-30  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Main:** `e26345e545ca1c4211e78e36a371c3ebe2249864`  
**Merged:** PR #100 (UF2 provenance), #102 (IDA UF2 mapping), #103 (UF2 semantics hardening)  
**Readiness:** 7/45; UF2 remains a licensing shortfall.

> Refresh refs, checks, reviews and manifests before every session. This is a checkpoint, not a live status API.

## Merged work

### PR #100 — UF2 provenance and parser correction
- Corrects source-family lineage, per-release pins, architecture labels, RP2350-E10 marker handling and full address/byte digest comparison.
- 23 images remain provenance-tracked candidates. Project LICENSE files verified at pinned commits; bundled third-party component coverage unaudited. Overall artifact `license.status=unknown`.

### PR #102 — NQ-040 IDA UF2 address mapping
- Reuses bounded `BinaryDomainEngine.parse_uf2`.
- Preserves sparse address ranges as separate sections with explicit `vaddr` and compact-buffer `offset`.
- Handles RP2040, RP2350 secure Arm/RISC-V/non-secure Arm, RP2 data partition, ESP32-S2/S3; unknown IDs remain unknown.
- UF2 does not encode an entrypoint; `entry_va=0` sentinel.

### PR #103 — post-merge semantics hardening
- Pins `microsoft/uf2/utils/uf2families.json` to commit `70fdee51cf15a487526e88ada2d52346596f80af`.
- Unknown-family and RP2 data-partition sections are `R--`, not `R-X`.
- RP2 data-partition family ID `0xE48BFF58` is excluded from executable firmware corpus acquisition.
- Corrects the UF2 licensing test assertion wording.

## Validation — main commit `e26345e5`

- Hardened CI run `52604340181`: success.
- Python 3.10/3.11/3.12 each **2,106 passed, 19 skipped, 129 subtests**.
- Rust/C native verification, Linux/Windows/macOS builds, real PE/ELF/Mach-O qualification, Windows containment and release evidence: passed.
- iOS device and Simulator ARM64 run `52604340316`: success.
- Ground-truth corpus run `52604339976`: success.
- Scope evidence audit run `52602769698`: `ok: true`, no errors, 7 ready / 38 pending.
- All Morrow branches have been cleaned up; only `main` remains.

## Next actions

1. Audit bundled components for each UF2 artifact; record component, exact revision, SPDX licence, source URL and licence-text hash. Promote only fully covered artifacts and rerun scope audit.
2. NQ-041: Intel HEX corpus with Nordic SoftDevice-aware exclusions.
3. NQ-042: WASM unknown-opcode/immediate decoding, nested `end` and section validation.
4. DTB/SREC only with independent oracles and approved non-billable resources.

## Evidence and safety

- Unknown-license candidates are excluded from readiness and training.
- Keep upstream binaries, compiled artifacts, fixtures and environment samples separate.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets or flash firmware.
- No formal TRL/fine-tuning claim without acceptance evidence.
- No deployment, destructive operation or billable cloud resource without explicit authorization.
