# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-30  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Main:** `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`  
**PR #100:** UF2 lineage/provenance and RP2350 parsing correction  
**PR #102:** [NQ-040 IDA UF2 address-map fix](https://github.com/Midnight-Abyss/Morrow/pull/102), stacked on PR #100  
**Readiness:** 7/45; UF2 remains a licensing shortfall.

> Refresh refs, checks, reviews and manifests before every session. This is a checkpoint, not a live status API.

## PR #100 — UF2 candidate correction and licensing gate

- Corrects source-family lineage, release pins, architecture labels, RP2350-E10 marker handling and per-address-byte oracle comparison.
- The 23 images are provenance-tracked candidates. Project LICENSE files are verified at pinned commits, but bundled third-party component coverage is unaudited; overall `license.status=unknown`.
- The scope auditor excludes those rows. Latest scope audit run `52601598010` passed with 7 ready / 38 pending; UF2 remains `shortfall`.
- Latest-head full CI and iOS validation were in progress at last refresh; merge only after all required checks complete successfully.

## PR #102 — NQ-040 implementation

- Reuses `BinaryDomainEngine.parse_uf2` for format validation and multi-family rejection.
- Reconstructs compact normalized bytes but represents each contiguous memory range as a separate section, preserving `vaddr` and `offset` so gaps are not collapsed.
- Uses canonical family-ID metadata for RP2040, RP2350 secure Arm/RISC-V/non-secure Arm, RP2 data partition, ESP32-S2 and ESP32-S3.
- Unknown or absent family IDs stay unknown; RP2 data partition is explicitly non-executable (bitness 0).
- UF2 contains no entrypoint field. `entry_va=0` is an unavailable sentinel; the loader does not invent an entrypoint from `base_va`.
- `decode_uf2` retains its tuple API for contiguous images and rejects sparse images; `inspect_and_load` carries sparse section metadata.
- Regression tests cover valid blocks, sparse ranges, E10 marker, architecture variants, unknown/untagged families, multi-family and malformed files.
- PR #102 is stacked on PR #100. It has no independent main-target CI yet. After PR #100 merges, retarget PR #102 to `main` and validate its exact head.

## Next actions

1. Complete PR #100 hardened CI and iOS checks; merge only after green.
2. Retarget PR #102 to main; run tests, Clippy/format, packaging/native build and all required checks; inspect logs; merge only after green.
3. Audit bundled component licences for every UF2 artifact; record component, exact version/revision, SPDX identifier, source URL and licence-text hash. Promote only complete artifacts.
4. NQ-041: Intel HEX with Nordic SoftDevice-aware exclusions.
5. NQ-042: WASM section/opcode validation and nested `end` semantics.
6. DTB/SREC only with approved non-billable resources and independent tools.

## Safety and evidence

- Static parsing only; no firmware flashing/loading/execution.
- Unknown-license candidates are excluded from readiness/training.
- Keep source binaries, compiled artifacts, fixtures and environment samples separate.
- Parser agreement is not vulnerability ground truth.
- No formal TRL, fine-tuning, deployment or billable cloud spend without explicit acceptance/authorization.
