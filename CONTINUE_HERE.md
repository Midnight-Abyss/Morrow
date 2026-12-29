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

- **Main:** `e26345e545ca1c4211e78e36a371c3ebe2249864`.
- **PRs #100, #102 and #103 are merged.** Only `main` remains; no open PRs.
- PR #100 corrected UF2 lineage, pinned project-license provenance, family labels and RP2350-E10 handling.
- PR #102 fixed IDA UF2 address mapping: sparse ranges are separate sections; architecture comes from family IDs; no entrypoint is inferred.
- PR #103 pinned the family registry source, marked unknown/non-executable data sections `R--`, excluded RP2 data partitions from executable firmware acquisition, and corrected a test assertion.
- **Validation is green on main:** hardened pipeline run `52604340181`, iOS run `52604340316`, ground-truth run `52604339976`; all checks on main commit `e26345e5` completed successfully.
- Python 3.10/3.11/3.12 each: **2,106 passed, 19 skipped, 129 subtests**. Native builds, Rust/C, real-binary qualification, Windows containment, release evidence and iOS qualification passed.
- Scope evidence audit run `52602769698`: `ok: true`, errors empty, **7 ready / 38 pending**.
- The 23 UF2 images remain provenance-tracked candidates, not qualified evidence: project LICENSE files are verified at pinned commits, but bundled third-party component coverage is unaudited. Overall artifact license status remains `unknown`; UF2 is not readiness-eligible.
- No formal TRL; fine-tuning remains disabled.

## Next work

1. **UF2 component-license audit:** inventory every bundled component for each of the 23 pinned artifacts, with exact revision, SPDX identifier, source URL and licence-text hash. Promote only complete artifacts to `verified`, then rerun the scope audit.
2. **NQ-041:** Intel HEX corpus, excluding images bundling Nordic SoftDevice unless its separate licence is verified.
3. **NQ-042:** harden WASM section/opcode decoding, immediate bounds and nested `end` handling.
4. Continue DTB/SREC only with independent parser oracles and approved non-billable resources.
5. Preserve the owner-gated exclusions: Gaia DR3 CC BY-NC, ATNF PSRCAT without a licence, Kalshi API terms, XEX without lawful public source, and pic_shellcode without an analyzer engine.

## Mandatory operating rules

- Read root `AGENTS.md`, this file and every file in `docs/continuity/` before substantial work.
- Refresh live branches, PRs, reviews, workflows and artifacts; these records are snapshots.
- Project-license verification is not artifact-level component-license coverage.
- Unknown-license samples remain tracked candidates but do not count toward readiness or training.
- Preserve per-artifact revisions, hashes, lineage, parser provenance and evidence-class separation.
- Never execute acquired binaries, flash firmware, load BPF, attach or test-run target code.
- Never weaken tests to obtain green CI. Report exact test counts, skips and limitations.
- No formal TRL or fine-tuning claim without acceptance evidence.
- No deployment, force-push, destructive data operation or billable infrastructure without explicit authorization.
- Update state, queue, both handoffs, session prompt and append-only execution log at every substantial checkpoint.
