# Fresh Session Start Prompt — Morrow

Continue engineering in `Midnight-Abyss/Morrow`. The user expects implementation, verification and durable continuation records—not status-only planning.

## Live checkpoint — 2026-12-30
- Main: `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`.
- PR #99 merged; licensed eBPF and ELF work landed. UF2 corpus import followed and raised readiness to 8/45.
- Ledger: 45 domains, 251 rows; 174 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample.
- Scope audit run `50256604128` passed: 8 ready, 37 pending, errors `[]`.
- Main CI run `50256604099` passed.
- PR #101 adds `tests/test_core_oracle.py` and documents actual CO-RE oracle coverage. Its latest workflow runs `52600179696` and `52600197893` were in progress/pending at the last refresh. Do not claim success or merge until the current PR head is green.

## Current implementation and limitations
- Bounded BTF graph/location metadata, canonical aliases, BTF map extraction and conservative target-BTF CO-RE resolver.
- Resolver is a structural subset, not libbpf or kernel-verifier equivalence.
- Standalone oracle compares field, selected type and enum relocation families. `TYPE_MATCHES` is skipped; the campaign currently assumes 64-bit little-endian.
- PR #101 adds unit coverage for oracle BTF parsing, wrapper cycles, field matching, target array stride, size handling and malformed access strings.

## Continue
1. Refresh repository refs, PRs, CI, reviews and artifacts; read root `AGENTS.md`, `CONTINUE_HERE.md` and every file in `docs/continuity/`.
2. Validate PR #101 on its exact head; inspect all logs and fix only demonstrated issues.
3. Continue NQ-037: `TYPE_MATCHES`, ambiguity/truncation, FWD-to-STRUCT/UNION, anonymous members, typedef cycles, nested arrays, pointer width/endianness, enum and bitfield cases.
4. Run a pinned, reproducible kernel-BTF differential campaign only in an approved non-billable Linux lab; static only, never load or execute BPF targets.
5. Continue licensed corpus expansion with DTB, Intel HEX and SREC after provenance/licensing and independent-oracle checks.

## Non-negotiable constraints
- Never execute acquired binaries, load BPF programs, attach, test-run or invoke target-controlled code.
- Preserve provenance, hashes, per-file licences and evidence-class separation.
- Unknown-license and generated-fixture samples do not qualify as real-world corpus.
- Parser agreement is not vulnerability ground truth; no formal TRL is assigned; fine-tuning remains disabled.
- No merge, deploy, force-push, destructive action or billable cloud resource without explicit authorization.
