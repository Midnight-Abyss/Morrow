# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-30  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Verified main SHA:** `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`  
**Latest merged engineering PR:** #99 — eBPF license detection, licensed eBPF corpus, ELF dataset pin/reanalysis  
**Latest corpus qualification:** UF2 import completed after PR #99; 8/45 ready  
**Active PR:** [#101](https://github.com/Midnight-Abyss/Morrow/pull/101) — standalone CO-RE oracle tests and coverage documentation  
**Readiness:** early integrated prototype; not production-ready; no formal TRL assigned.

> This is a dated handoff, not a live status API. Refresh main, open PRs, Actions, reviews and artifacts before every session.

## Mandatory startup

1. Confirm repository identity: `Midnight-Abyss/Morrow`; do not confuse it with Reverse Forge.
2. Read root `AGENTS.md`, root `CONTINUE_HERE.md`, and every file in `docs/continuity/`.
3. Refresh main SHA, open PRs, workflow runs, reviews, artifacts and changed files.
4. Recompute evidence counts from the typed evidence ledger and 45×10 manifest; do not infer qualification from unit totals.
5. Continue the highest-priority unblocked task. Never claim a workflow result without its actual completed run and logs.
6. At each substantial checkpoint update state, queue, both handoffs, session prompt and append the execution log.

## Verified engineering state

- PR #99 merged as `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`.
- The eBPF analyzer accepts both `license` and `.license`; 15 licensed reproducible-build EM_BPF objects across three source families were imported and qualified.
- Assemblage ELF pin was repaired to `0d6f0c57891f09ca21c4840f420ec450959ff7e0`; 10/10 objects were reanalyzed and independently checked with `file(1)` and `readelf -h`.
- Follow-on UF2 work added a third source organisation and imported audited records. UF2 is qualified.
- Main ledger: 45 domains, 251 rows — 174 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample.
- Scope audit run `50256604128`: success, 8 ready, 37 pending, errors `[]`.
- Main CI run `50256604099`: success on main SHA `b7edb690`.
- No formal TRL; fine-tuning remains disabled.

## Current engineering batch — NQ-037 preparation

PR #101 adds `tests/test_core_oracle.py` and clarifies `scripts/core_oracle/README.md`.

The new tests cover:
- bpftool raw BTF dump parsing for integer, struct member and enum metadata;
- wrapper-cycle termination;
- array and pointer size resolution;
- field matching by member name and target-side bit offset;
- target array-element stride;
- malformed and negative access strings failing closed.

The README now lists the exact compared relocation kinds and states that `TYPE_MATCHES` and unknown kinds are skipped. It also records the current 64-bit little-endian assumption and makes clear that oracle self-tests are not a live differential run.

**Validation status:** PR-head CI runs `52600179696` and `52600197893` were in progress/pending at the last refresh. No pass is claimed for PR #101. Wait for the current PR head checks, inspect logs, and fix any demonstrated failures.

## Next actions

1. Complete PR #101 validation; merge only after all required checks pass.
2. Extend the oracle to `TYPE_MATCHES` and additional ambiguous/truncated/recursive/anonymous/nested-array/pointer-width/endianness/enum/bitfield cases.
3. Run a reproducible, pinned kernel-BTF campaign in an approved non-billable Linux lab. Record kernel BTF hash, compiler/tool versions, seed, compared relocation count, per-object outputs and mismatches. Never load or execute a target.
4. Expand licensed evidence: DTB with `dtc`, Intel HEX and SREC with `objcopy`, then other domains.
5. Keep owner-gated or unlawful sources excluded; do not relax licence or provenance gates.

## Evidence and safety rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples distinct.
- Unknown-license samples do not count as eligible real-world qualification or training.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets or load them as modules; static parsing and bounded analysis only.
- Never weaken tests to obtain green CI.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI alone.
- No merge, deploy, force-push, delete data or billable cloud resource without explicit authorization.
