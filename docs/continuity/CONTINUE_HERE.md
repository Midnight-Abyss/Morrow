# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-30  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Main:** `899b455490cbab51d6c7c746f895862b464bf461`  
**Merged:** PR #100 (UF2 lineage/provenance), PR #102 (IDA UF2 address-map fix)  
**Active:** [PR #103](https://github.com/Midnight-Abyss/Morrow/pull/103) — post-merge UF2 metadata/eligibility hardening  
**Readiness:** 7/45; UF2 remains a licensing shortfall.

> Refresh refs, checks, reviews and manifests before every session. This is a checkpoint, not a live status API.

## Merged work

### PR #100
- Corrects UF2 source-family lineage, per-release pins, architecture labels, RP2350-E10 marker handling and full address/byte digest comparison.
- 23 images retained as provenance-tracked candidates. Project LICENSE files verified at pinned commits; bundled third-party component coverage unaudited. Overall artifact `license.status=unknown`.
- Latest scope audit run `52601598010` passed with 7 ready / 38 pending. UF2 remains `shortfall`.

### PR #102 — NQ-040
- Reuses bounded `BinaryDomainEngine.parse_uf2`.
- Preserves sparse address ranges as separate sections with explicit `vaddr` and compact-buffer `offset`.
- Handles RP2040, RP2350 secure Arm/RISC-V/non-secure Arm, RP2 data partition, ESP32-S2/S3; unknown IDs remain unknown.
- UF2 does not encode an entrypoint; `entry_va=0` sentinel.
- Rejects malformed/multi-family layouts that the single-image API cannot represent.

## PR #103 — post-merge review correction

The merged loader correctly set bitness to 0 for unknown and RP2 data-partition family IDs, but section metadata still used `R-X` for every image. The acquisition helper also accepted the RP2 data partition as executable firmware.

This PR:
- Pins the family registry source to Microsoft UF2 commit `70fdee51cf15a487526e88ada2d52346596f80af`.
- Uses `R-X` only when architecture metadata establishes an executable target; unknown and data-partition sections use `R--`.
- Rejects family ID `0xE48BFF58` in the executable firmware corpus acquisition path.
- Adds regression tests for section permissions and data-partition exclusion.

Validation: PR #103 requires full CI on its current head. Main CI `52603031126` and iOS `52603031544` were in progress at last refresh; main ground-truth run `52603031302` passed.

## Next actions

1. Validate and merge PR #103 only after all required checks pass.
2. Re-run/confirm NQ-040 qualification on main after PR #103 merges.
3. Audit bundled components for each UF2 artifact; record component, exact revision, SPDX licence, source URL and licence-text hash. Promote only fully covered artifacts.
4. NQ-041 Intel HEX with Nordic SoftDevice-aware exclusions.
5. NQ-042 WASM unknown-opcode/immediate decoding, nested `end` and section validation.
6. DTB/SREC only with independent oracles and approved non-billable resources.

## Evidence and safety

- Unknown-license candidates are excluded from readiness and training.
- Keep upstream binaries, compiled artifacts, fixtures and environment samples separate.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets or flash firmware.
- No formal TRL/fine-tuning claim without acceptance evidence.
- No deployment, destructive operation or billable cloud resource without explicit authorization.
