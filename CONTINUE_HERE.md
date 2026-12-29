# Morrow — Continue Here

**Mandatory entry point for every new ChatGPT/Codex/agent session.** Read this file before making changes.

## Canonical continuity records
1. [Current handoff and startup protocol](docs/continuity/CONTINUE_HERE.md)
2. [Machine-readable state snapshot](docs/continuity/STATE.json)
3. [Next-action queue](docs/continuity/NEXT_ACTIONS.md)
4. [Decision register](docs/continuity/DECISIONS.md)
5. [Append-only execution log](docs/continuity/EXECUTION_LOG.md)
6. [Fresh ChatGPT session prompt](docs/continuity/SESSION_START_PROMPT.md)

## Latest verified checkpoint — 2026-12-30

- Main: `899b455490cbab51d6c7c746f895862b464bf461`.
- PR #100 merged: UF2 source-family lineage, pinned project licenses, architecture labels, RP2350-E10 parsing and address/byte oracle correction.
- PR #102 merged: IDA UF2 sparse address sections, family-ID architecture detection and no inferred entrypoint.
- Latest scope audit run `52601598010` passed: **7 ready / 38 pending**. UF2 remains a shortfall because the 23 candidate images have verified project LICENSE files but unaudited bundled-component coverage; their overall license status is unknown.
- Post-merge main hardened CI run `52603031126` and iOS run `52603031544` were in progress at last refresh; ground-truth corpus run `52603031302` passed.
- Active follow-up: [PR #103](https://github.com/Midnight-Abyss/Morrow/pull/103), branch `fix/uf2-family-metadata-20261230`.

## PR #103 — post-merge UF2 semantics follow-up

- Pins the canonical family registry source to `microsoft/uf2/utils/uf2families.json` commit `70fdee51cf15a487526e88ada2d52346596f80af`.
- Sets section permissions to `R-X` only for known executable architectures; unknown and non-executable RP2 data-partition sections are `R--`.
- Excludes RP2 data-partition family ID `0xE48BFF58` from the executable firmware corpus acquisition path.
- Adds regression assertions for section permissions and data-partition exclusion.
- PR #103 requires fresh full CI before merge.

## Immediate next work

1. Validate PR #103 on its exact head; merge only after all required checks pass.
2. Finish NQ-040 post-merge qualification on main (sparse ranges, family IDs, unknown/data sections, E10 marker, malformed/multi-family rejection).
3. Audit bundled component licences for the 23 UF2 candidates. Promote only artifacts with complete component-level coverage; rerun scope audit before changing 7/45.
4. NQ-041 Intel HEX with Nordic SoftDevice-aware licensing.
5. NQ-042 WASM section/opcode hardening.
6. DTB/SREC only with independent parser oracles and approved non-billable resources.

## Mandatory operating rules

- Read root `AGENTS.md`, this file and every file in `docs/continuity/` before substantial work.
- Refresh live branches, PRs, reviews, workflows and artifacts; these records are snapshots.
- Project-license verification is not artifact-level component-license coverage.
- Unknown-license samples remain tracked candidates but do not count toward readiness or training.
- Preserve per-artifact revisions, hashes, lineage, parser provenance and evidence-class separation.
- Never execute acquired binaries, flash firmware, load BPF, attach or test-run target code.
- Never weaken tests to obtain green CI. Report exact counts, skips and limitations.
- No formal TRL or fine-tuning claim without acceptance evidence.
- No deployment, force-push, destructive data operation or billable infrastructure without explicit authorization.
- Update state, queue, both handoffs, session prompt and append-only execution log at every substantial checkpoint.
