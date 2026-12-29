# Fresh Session Start Prompt — Morrow

Continue engineering in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Live checkpoint — 2026-12-30
- Main: `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`; PR #99 merged.
- PR #100 corrects UF2 lineage, release pins, architecture labels, RP2350-E10 parsing and reconstructed-memory oracle coverage.
- Codex review found that project LICENSE verification was incorrectly treated as complete artifact-license eligibility. The 23 UF2 rows are now retained as candidates with overall `license.status=unknown` until bundled component coverage is audited.
- UF2 is therefore not readiness-eligible; current expected readiness is 7/45, 38 pending. Confirm with the latest scope audit before reporting.
- Updated PR-head CI is pending after the license-scope correction. Prior successful CI was for the earlier PR head and does not qualify the latest commits.

## Current implementation and limitations
- Bounded BTF graph/location metadata, canonical aliases, static BTF map extraction and conservative target-BTF CO-RE resolver.
- UF2 parser supports family-separated blocks and the RP2350-E10 marker; its differential oracle hashes reconstructed address/byte pairs.
- The UF2 corpus contains 23 provenance-pinned candidates from five root source families. Project licenses are verified at pinned commits; bundled component coverage remains unaudited, so overall artifact license status stays unknown.
- No formal TRL; fine-tuning remains disabled.

## Continue
1. Refresh repository refs, PRs, CI, reviews and artifacts; read root `AGENTS.md`, `CONTINUE_HERE.md` and every file in `docs/continuity/`.
2. Validate latest PR #100 head; inspect all logs and confirm the audit reports 7/45 with UF2 not ready.
3. Merge PR #100 only after latest-head checks pass.
4. Continue NQ-040: repair `IDAUniversalLoader.decode_uf2` to preserve sparse address ranges, derive architecture from family IDs, reject unsupported/multi-family layouts in the single-image API, and avoid inventing entrypoints.
5. Audit bundled component licenses for the 23 UF2 images; promote only fully covered artifacts.
6. Continue NQ-041 Intel HEX and NQ-042 WASM only after their provenance and parser-oracle gates.

## Non-negotiable constraints
- Never execute acquired binaries, flash firmware, load BPF programs, attach, test-run or invoke target-controlled code.
- Preserve provenance, hashes, per-file licenses and evidence-class separation.
- Project-license verification is not artifact-license coverage. Unknown-license candidates do not count as real-world qualification or training.
- Parser agreement is not vulnerability ground truth.
- No formal TRL or fine-tuning claim without acceptance evidence.
- No merge, deploy, force-push, destructive action or billable cloud resource without explicit authorization.
