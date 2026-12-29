# Fresh Session Start Prompt — Morrow

Continue engineering in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Live checkpoint — 2026-12-30
- Main: `899b455490cbab51d6c7c746f895862b464bf461`.
- PR #100 and PR #102 are merged. PR #100 corrected UF2 provenance and RP2350 parsing; PR #102 repaired IDA sparse-address mapping and family-ID architecture handling.
- UF2 has 23 provenance-tracked candidates, but project LICENSE verification does not establish bundled-component coverage. Their overall artifact license status is unknown; readiness is 7/45, 38 pending.
- PR #103 fixes post-merge metadata: unknown/data partition sections become `R--`, RP2 data partition is excluded from executable firmware corpus acquisition, and family registry provenance is pinned.
- Main hardened CI `52603031126` and iOS `52603031544` were in progress; ground-truth run `52603031302` passed. PR #103 requires its own CI.

## Continue
1. Read root `AGENTS.md`, `CONTINUE_HERE.md` and every file in `docs/continuity/`; refresh current refs and CI.
2. Validate PR #103 on its exact head; merge only when all required checks pass.
3. Audit bundled component licences for the 23 UF2 candidates; do not promote until complete.
4. Continue NQ-041 Intel HEX and NQ-042 WASM parser hardening.
5. Keep DTB/SREC and owner-gated sources blocked pending lawful provenance and independent oracles.

## Constraints
- Never execute acquired binaries, flash firmware, load BPF, attach or test-run target code.
- Preserve provenance, hashes, licences and evidence-class separation.
- Project-license verification is not artifact-license coverage; unknown samples do not count toward readiness or training.
- Parser agreement is not vulnerability ground truth.
- No formal TRL/fine-tuning claim without acceptance evidence.
- No deploy, force-push, destructive action or billable cloud resource without explicit authorization.
