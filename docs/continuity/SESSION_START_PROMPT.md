# Fresh Session Start Prompt — Morrow

Continue engineering in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Live verified checkpoint — 2026-12-30
- Main: `e26345e545ca1c4211e78e36a371c3ebe2249864`.
- PR #100, #102 and #103 merged; only `main` remains.
- UF2 provenance, RP2350-E10 parsing, sparse IDA address mapping, family-ID architecture and non-executable data-partition semantics are merged.
- 23 UF2 images remain provenance-tracked candidates. Project LICENSE files are pinned and verified; bundled third-party component coverage is unaudited, so overall artifact license status remains unknown and UF2 is excluded from readiness.
- Readiness is 7/45, 38 pending. Scope audit run `52602769698` passed with no errors.
- Hardened CI `52604340181`, iOS `52604340316` and ground-truth `52604339976` passed. Python 3.10/3.11/3.12 each 2,106 passed, 19 skipped, 129 subtests.
- No formal TRL; fine-tuning remains disabled.

## Continue
1. Read root `AGENTS.md`, `CONTINUE_HERE.md` and every file in `docs/continuity/`; refresh live refs and CI.
2. Audit bundled component licences for the 23 UF2 candidates. Record component, exact revision, SPDX identifier, source URL and licence hash. Promote only complete artifacts and rerun scope audit.
3. NQ-041 Intel HEX corpus with Nordic SoftDevice-aware exclusions and independent oracle.
4. NQ-042 WASM section/opcode/immediate validation and nested `end` handling.
5. Continue DTB/SREC only with independent oracles and approved non-billable resources.

## Constraints
- Never execute acquired binaries, flash firmware, load BPF, attach or test-run target code.
- Preserve provenance, hashes, licences and evidence-class separation.
- Project-license verification is not artifact-license coverage; unknown samples do not count toward readiness or training.
- Parser agreement is not vulnerability ground truth.
- No formal TRL/fine-tuning claim without acceptance evidence.
- No deploy, force-push, destructive action or billable cloud resource without explicit authorization.
