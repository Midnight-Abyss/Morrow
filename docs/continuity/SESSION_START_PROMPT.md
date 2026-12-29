# Fresh Session Start Prompt — Morrow

Continue engineering in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Live checkpoint — 2026-12-30
- Main: `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`; PR #99 merged.
- PR #100 corrects UF2 lineage, release pins, architecture labels, RP2350-E10 parsing and provenance. Its latest scope audit `52601598010` passed with 7 ready / 38 pending; UF2 is excluded because bundled component licensing is unaudited.
- PR #102 is a stacked NQ-040 fix on PR #100. It reuses the bounded UF2 parser, preserves sparse address ranges as sections, derives architecture from family IDs, leaves unknown IDs unknown and does not infer an entrypoint.
- PR #102 is not independently CI-qualified until PR #100 merges and it is retargeted to main.

## Current implementation
- Bounded BTF graph/location metadata, canonical aliases, static BTF map extraction and conservative CO-RE resolver.
- UF2 parser handles family-separated blocks and RP2350-E10 marker.
- IDA loader NQ-040 now uses that parser, preserves sparse sections, handles RP2040/RP2350/ESP32 family IDs and rejects unsupported single-image cases.
- UF2 candidate artifacts remain license unknown until bundled components are audited; no UF2 readiness claim.
- No formal TRL; fine-tuning remains disabled.

## Continue
1. Refresh repository refs, PRs, CI, reviews and artifacts; read root `AGENTS.md`, `CONTINUE_HERE.md` and every file in `docs/continuity/`.
2. Finish PR #100 latest-head CI and merge only when all required checks pass.
3. Retarget PR #102 to main; run full regression/native/iOS checks and merge only when green.
4. Audit bundled UF2 component licences; keep unknown until complete.
5. Continue NQ-041 Intel HEX and NQ-042 WASM parser hardening.

## Non-negotiable constraints
- Never execute acquired binaries, flash firmware, load BPF programs, attach, test-run or invoke target-controlled code.
- Preserve provenance, hashes, per-file licences and evidence-class separation.
- Project-license verification is not artifact-license coverage; unknown samples do not count toward readiness or training.
- Parser agreement is not vulnerability ground truth.
- No formal TRL/fine-tuning claim without acceptance evidence.
- No merge, deploy, force-push, destructive action or billable cloud resource without explicit authorization.
