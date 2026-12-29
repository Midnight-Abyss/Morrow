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

- Main: `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`; PR #99 is merged.
- Active PR: [#100](https://github.com/Midnight-Abyss/Morrow/pull/100), branch `fix/uf2-corpus-provenance-20261230`.
- PR #100 corrects UF2 source-family lineage, per-release commit/license pins, image-derived architecture labels, RP2350-E10 marker parsing, multi-family block numbering and full reconstructed-memory digest comparison.
- The 23 UF2 images are now retained as provenance-tracked **candidates**, not qualified real-world evidence. Project LICENSE files are verified at pinned commits, but bundled third-party component coverage is not audited. Their overall `license.status` is therefore `unknown`, and the audit excludes them from readiness.
- Readiness is consequently **7/45**, with 38 pending: `pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf` remain ready; UF2 is a licensing shortfall. The previous 8/45 audit predates this correction and is superseded.
- Before the licensing correction, PR #100's CI had passed the hardened pipeline (2,094 passed, 19 skipped, 129 subtests for Python 3.10/3.11/3.12), native builds, Rust/C, ground-truth, scope audit and iOS ARM64. Those results do not validate the latest licensing-scope commit; updated PR-head CI is required.
- No formal TRL; fine-tuning remains disabled.

## Immediate next work

1. Validate the latest PR #100 head: Python matrix, hardened CI, iOS, ground-truth and scope-evidence audit. Confirm the audit reports 7/45 and UF2 is not ready. Merge only when the updated head passes.
2. **NQ-040:** fix `IDAUniversalLoader.decode_uf2`: preserve address gaps, reject malformed/multi-family inputs that its single-image API cannot represent, derive architecture from family ID, and never infer an entrypoint from the lowest flash address.
3. **UF2 licensing follow-up:** audit bundled components for each pinned artifact and record a reproducible component-license inventory. Only promote individual rows to `verified` when artifact-level coverage is established; then re-run the scope audit.
4. **NQ-041:** Intel HEX corpus; exclude images bundling a Nordic SoftDevice unless its separate licence is verified.
5. **NQ-042:** harden `analyze_wasm` before qualifying WASM.
6. DTB (`dtc`) and SREC (`objcopy`) need an approved sandbox; AWS credentials were previously reported expired. Do not incur cloud spend without explicit approval.
7. Keep owner-gated sources excluded: Gaia DR3 CC BY-NC, ATNF PSRCAT without a licence, Kalshi API terms, XEX without lawful public source, and pic_shellcode without an analyzer engine.

## Mandatory operating rules

- Read root `AGENTS.md`, this file and every file in `docs/continuity/` before substantial work.
- Refresh live branches, PRs, reviews, workflows and artifacts; these records are snapshots.
- Keep project-license verification distinct from artifact-level component-license coverage.
- Unknown-license samples remain tracked candidates but do not count toward readiness or training eligibility.
- Preserve per-artifact source revisions, SHA-256, lineage, parser provenance and evidence-class separation.
- Never execute acquired binaries, flash firmware, load BPF, attach or test-run target code.
- Never weaken tests to obtain green CI. Report exact test counts, skips and limitations.
- No formal TRL or fine-tuning claim without its stated acceptance evidence.
- No deployment, force-push, destructive data operation or billable infrastructure without explicit authorization.
- Update state, queue, both handoffs, session prompt and append-only execution log at every substantial checkpoint.
