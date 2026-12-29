# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-30  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Verified main SHA:** `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`  
**Latest merged engineering PR:** #99  
**Active PR:** [#100](https://github.com/Midnight-Abyss/Morrow/pull/100) — UF2 lineage, provenance and RP2350 parsing correction  
**Readiness:** early integrated prototype; not production-ready; no formal TRL assigned.

> This is a dated handoff, not a live status API. Refresh main, open PRs, Actions, reviews and artifacts before every session.

## Mandatory startup
1. Confirm repository identity: `Midnight-Abyss/Morrow`; do not confuse it with Reverse Forge.
2. Read root `AGENTS.md`, root `CONTINUE_HERE.md`, and every file in `docs/continuity/`.
3. Refresh main SHA, open PRs, workflow runs, reviews, artifacts and changed files.
4. Recompute evidence counts from the typed evidence ledger and 45×10 manifest; do not infer qualification from unit totals.
5. Continue the highest-priority unblocked task. Never claim a workflow result without its actual completed run and logs.
6. At each substantial checkpoint update state, queue, both handoffs and append the execution log.

## PR #100 — implementation and current qualification state

PR #100 corrects the UF2 corpus and parser work merged earlier under PR #99:

- Corrects lineage: CircuitPython and Pimoroni derivatives share MicroPython's root source family.
- Pins each image to its own release commit and reads the project LICENSE at that exact commit.
- Derives architecture from the UF2 family ID; excludes known Pico W images with separately licensed radio firmware.
- Adds 23 candidate images from five root source families and improves the independent comparison to hash every reconstructed address/byte pair.
- Handles the RP2350-E10 absolute marker only under the constrained picotool-compatible condition, excludes it from firmware memory, and reports its address.
- Groups concatenated/multi-family UF2 blocks by family and rejects ambiguous untagged blocks.

### Licensing eligibility correction

Codex review found that `license.status = verified` was being used by the readiness audit even though only the upstream project's LICENSE had been checked. Bundled third-party component coverage had not been audited. That is not sufficient to label the complete firmware artifact license-eligible.

The PR now retains the 23 images as provenance-tracked candidates, records the project-license hash and pinned revision, but sets overall artifact `license.status = unknown` until component coverage is reviewed. The audit excludes these rows from real-world readiness. UF2 therefore remains a shortfall, and readiness is **7/45**, not 8/45. This correction is deliberate and must not be undone merely to restore the previous count.

### Validation

Before the licensing correction, PR #100 passed:
- Hardened CI: Python 3.10/3.11/3.12 each 2,094 passed, 19 skipped, 129 subtests; Rust/C, clean packaging, Linux/Windows/macOS native builds, PE/ELF/Mach-O qualification and Windows containment.
- Ground-truth corpus, scope-evidence integrity, reanalysis workflows and iOS device/Simulator ARM64.
- Release Evidence & Provenance was skipped for the pull-request event.

Those results are tied to the pre-correction head `87ebb2ec`. The latest licensing correction commits are newer. **Do not merge until CI and the scope audit pass on the latest PR head**, showing 7/45 ready and UF2 excluded.

## Next actions

1. Validate the latest PR #100 head on all required workflows; inspect failures and exact logs. Merge only after the current head is green.
2. NQ-040: repair `IDAUniversalLoader.decode_uf2` to preserve sparse address ranges, derive architecture from family ID, reject unsupported/multi-family layouts in its single-image interface, and not infer an entrypoint from the minimum address.
3. Audit bundled components for each UF2 image; record component names, exact versions/revisions, licences, source URLs and hashes. Promote an artifact to verified only when coverage is complete.
4. NQ-041: Intel HEX corpus with SoftDevice-aware licence exclusions.
5. NQ-042: harden WASM section/opcode decoding before qualification.
6. Continue DTB/SREC and other licensed domains only with independent parser oracles and approved non-billable resources.

## Evidence and safety rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples distinct.
- Project LICENSE verification is not equivalent to complete artifact license coverage.
- Unknown-license samples do not count as real-world qualification or training eligibility.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets, flash firmware, or load/attach/test-run BPF.
- Never weaken tests to obtain green CI.
- No formal TRL or fine-tuning claim without the stated evidence.
- No merge, deploy, force-push, destructive data operation or billable cloud resource without explicit authorization.
