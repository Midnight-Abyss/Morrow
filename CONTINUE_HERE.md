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

- Repository: `Midnight-Abyss/Morrow`.
- Main: `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`.
- PR #99 was merged on 2026-12-18 as `b7edb690`; do not treat it as open.
- PR #99 added the licensed eBPF corpus and repaired ELF pin/reanalysis. The follow-on UF2 import also completed: **8/45 qualified**.
- Current typed evidence ledger: **251 rows across 45 domains** — 174 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample.
- Main scope-evidence audit run `50256604128` passed: `ok: true`, 8 ready, 37 pending, errors `[]`. Main CI run `50256604099` passed for `b7edb690`.
- Current work: [PR #101](https://github.com/Midnight-Abyss/Morrow/pull/101), branch `research/core-oracle-qualification-20261230`. It adds focused tests for the standalone CO-RE oracle and documents its exact coverage. CI runs `52600179696` and `52600197893` were in progress/pending at the last refresh. Do not merge until the latest PR-head checks complete successfully.
- No formal TRL; fine-tuning remains disabled.

## Immediate next work

1. Finish PR #101 validation on its exact head; inspect failures and fix only demonstrated issues. Merge only after checks pass.
2. Continue NQ-037: extend the differential oracle to currently skipped relocation kinds (especially `TYPE_MATCHES`) and test ambiguity, truncation, FWD-to-STRUCT/UNION, anonymous members, typedef cycles, nested arrays, pointer width/endianness, and enum/bitfield edge cases.
3. Run a real pinned Linux kernel-BTF differential campaign only in an approved, non-billable lab; record kernel BTF hash, clang/bpftool/libbpf versions, campaign seed, non-zero relocation comparison count, per-object output, and disagreements. Static only: never load or execute BPF targets.
4. Resume licensed corpus expansion with DTB (`dtc` oracle), Intel HEX and SREC (`objcopy` oracle), then other domains according to provenance and licensing gates.
5. Keep owner-gated sources excluded: Gaia DR3 CC BY-NC, ATNF without an acceptable licence, Kalshi terms, XEX without a lawful public source, and pic_shellcode without an analyzer engine.

## Mandatory operating rules

- Read root `AGENTS.md`, this file, and every file in `docs/continuity/` before substantial work.
- Refresh live branch, PR, workflow, review, and artifact state; these records are dated snapshots.
- Preserve evidence-class separation, per-file licensing, immutable source revisions, hashes, and analyzer provenance.
- Never execute acquired targets, load BPF programs, attach, test-run, or invoke target-controlled code.
- Never weaken tests to obtain green CI. Report exact commands, counts, skips, and limitations.
- No formal TRL or fine-tuning claim without the stated acceptance evidence.
- No deployment, force-push, destructive data operation, or billable infrastructure without explicit authorization.
- Update state, queue, both handoffs, session prompt, and append-only execution log at every substantial checkpoint.
