# Morrow — Continue Here

**Mandatory entry point for every new ChatGPT/Codex/agent session.** Read this file before making changes.

## Canonical continuity records
1. [Current handoff and startup protocol](docs/continuity/CONTINUE_HERE.md)
2. [Machine-readable state snapshot](docs/continuity/STATE.json)
3. [Next-action queue](docs/continuity/NEXT_ACTIONS.md)
4. [Decision register](docs/continuity/DECISIONS.md)
5. [Append-only execution log](docs/continuity/EXECUTION_LOG.md)
6. [Fresh ChatGPT session prompt](docs/continuity/SESSION_START_PROMPT.md)

## Latest checkpoint — 2026-12-30

- Main remains `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`; PR #99 is merged.
- PR #100 is the UF2 lineage/provenance and RP2350 parser correction. Latest scope audit run `52601598010` passed: `ok: true`, **7 ready / 38 pending**. UF2 candidate rows have overall `license.status=unknown` until bundled third-party components are audited.
- PR #100 hardened CI/iOS validation on the latest head was still running at the last refresh; do not merge until all required latest-head checks pass.
- Active stacked work: [PR #102](https://github.com/Midnight-Abyss/Morrow/pull/102), branch `fix/ida-uf2-address-map-20261230`, based on PR #100. It implements NQ-040 in `IDAUniversalLoader`; it is not yet independently CI-qualified because its base is another feature branch.

## NQ-040 implementation checkpoint

- Reuses `BinaryDomainEngine.parse_uf2` for bounded validation rather than parsing block headers permissively a second time.
- Preserves sparse address ranges as separate sections with compact normalized bytes, explicit section offsets and original virtual addresses.
- Uses a canonical family-ID map: RP2040; RP2350 secure Arm, RISC-V and non-secure Arm; RP2 data partition; ESP32-S2/S3.
- Unknown or absent family IDs remain unknown; data-partition family ID is non-executable with bitness 0.
- UF2 does not encode an entrypoint; `entry_va=0` is the unavailable sentinel, not the lowest flash address.
- Legacy `decode_uf2` tuple API remains for contiguous images and fails closed on sparse layouts; `inspect_and_load` preserves sparse sections.
- Tests cover sparse ranges, E10 marker exclusion, RP2040/RP2350/ESP32/unknown/untagged IDs, multi-family and malformed inputs.

## Immediate next work

1. Finish PR #100 latest-head hardened CI and iOS checks. If green, merge PR #100.
2. Retarget PR #102 from PR #100's branch to `main`; run all required CI, review logs and merge only when green.
3. Audit bundled components for the 23 UF2 candidates. Promote only fully covered artifacts to license-verified and rerun the scope audit.
4. Continue NQ-041 Intel HEX with Nordic SoftDevice-aware licensing and NQ-042 WASM decoder hardening.
5. Keep DTB/SREC and owner-gated sources blocked until their provenance, independent-oracle and licensing requirements are met.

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
