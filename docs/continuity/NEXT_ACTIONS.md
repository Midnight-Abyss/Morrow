## Latest verified checkpoint — 2026-12-30, Morrow PR #100/#102/#103 merged

- Main: `e26345e545ca1c4211e78e36a371c3ebe2249864`; only branch is `main`.
- PRs #100, #102 and #103 merged; no open PRs.
- Hardened CI run `52604340181`: success. Python 3.10/3.11/3.12 each 2,106 passed, 19 skipped, 129 subtests. Native builds, Rust/C, real-binary qualification, Windows containment and release evidence passed.
- iOS run `52604340316`: success. Ground-truth run `52604339976`: success.
- Scope audit run `52602769698`: `ok: true`, 7 ready / 38 pending, no errors.
- UF2 remains shortfall: 23 candidate images have verified project LICENSE files but bundled component coverage is unaudited; overall license status remains unknown.

## P1 — UF2 component-license audit
- Review all bundled components for each of the 23 pinned firmware images.
- Record component, exact revision, SPDX identifier, source URL and licence-text hash.
- Keep artifact `license.status=unknown` until coverage is complete.
- Promote only fully audited artifacts and rerun the scope audit before changing 7/45.

## P2 — NQ-041 Intel HEX
- Acquire provenance-pinned Intel HEX images from independent source families.
- Exclude images bundling Nordic SoftDevice unless separately licensed and verified.
- Add an independent parser oracle and malformed-input tests.

## P2 — NQ-042 WASM
- Harden section bounds, unknown opcode/immediate decoding and nested `end` handling.
- Keep unknown opcodes explicit; no guessed control flow.

## P3 — DTB / SREC
- Continue only with independent parser oracles and approved non-billable resources.
- Do not create paid cloud infrastructure without explicit approval.

# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-30, PR #100/#102 merged; PR #103 post-merge hardening

- Main: `899b455490cbab51d6c7c746f895862b464bf461`.
- PR #100 and PR #102 merged. UF2 provenance and IDA address mapping fixes are on main.
- Scope audit run `52601598010`: 7 ready / 38 pending. UF2 remains shortfall because bundled-component license coverage is unknown.
- PR #103 pins family registry provenance, sets unknown/data partition sections `R--`, and excludes RP2 data partitions from executable firmware acquisition. CI pending.
- Main hardened CI `52603031126` and iOS `52603031544` were in progress; ground-truth `52603031302` passed.

## P0 — Validate PR #103
- Run full Python matrix, packaging/native builds, regression, ground-truth, iOS and scope audit on current PR head.
- Confirm unknown/data partition sections are `R--`; executable families remain `R-X`; data partition is rejected by acquisition.
- Merge only after all required checks pass.

## P1 — UF2 component-license audit
- Review each included third-party component at each pinned firmware revision.
- Record component, exact revision, SPDX identifier, source URL and licence-text hash.
- Keep artifact `license.status=unknown` until complete coverage; rerun scope audit before changing 7/45.

## P2 — NQ-041 / NQ-042
- NQ-041: Intel HEX corpus; exclude Nordic SoftDevice images unless separately licensed and verified.
- NQ-042: harden WASM unknown-opcode/immediate decoding, nested `end` handling and malformed section rejection.

# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-30, PR #100 license gate and NQ-040 stacked implementation

- **Main:** `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`; PR #99 merged.
- **PR #100:** UF2 lineage/provenance and RP2350 parser correction. Project LICENSEs verified, but bundled component coverage unknown; 23 candidate rows remain `license.status=unknown`.
- **Scope audit:** run `52601598010` passed, `ok: true`, 7 ready / 38 pending. UF2 is `shortfall`, not readiness eligible.
- **PR #102:** stacked on PR #100; implements NQ-040 sparse address sections, family-ID architecture, unknown-family handling and no inferred entrypoint. No independent main-target CI until retargeted after PR #100 merge.

## P0 — Merge PR #100 only after latest-head checks pass
- Latest head `234b65ef`; scope audit passed. Hardened CI and iOS were still running at last refresh.
- Inspect all check runs and logs; do not use pre-correction CI as proof for the latest commit.

## P1 — NQ-040 / PR #102
- After PR #100 merges, retarget PR #102 to main.
- Verify the full Python matrix and existing IDA format regression tests.
- Confirm sparse UF2 sections preserve original virtual addresses and compact-buffer offsets.
- Confirm RP2040, RP2350 secure/RISC-V/non-secure, ESP32-S2/S3, unknown/untagged and RP2 data partition metadata.
- Confirm E10 marker excluded; multi-family/malformed files rejected; entrypoint remains unavailable.
- Merge only after required CI is green.

## P1 — UF2 component-license audit
- Review every component included in each of the 23 pinned firmware artifacts.
- Record component source/revision, licence identifier, source URL and licence hash.
- Keep artifact `license.status=unknown` until complete coverage; then rerun scope audit.

## P2 — NQ-041 / NQ-042
- NQ-041: Intel HEX corpus; exclude firmware bundling a Nordic SoftDevice unless separately licensed and verified.
- NQ-042: harden WASM unknown-opcode/immediate decoding, nested `end` handling and malformed section rejection.

# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-30, UF2 lineage/parser correction with artifact-license gate

- **Main:** `b7edb6905f17b3a787f3c84ed49fd4b926acac1f`; PR #99 merged.
- **PR #100:** open on `fix/uf2-corpus-provenance-20261230`. It corrects UF2 lineage, per-release pins, architecture labels, RP2350-E10 marker parsing and full memory-digest comparison.
- **Codex review finding:** project LICENSE verification was incorrectly treated as complete artifact license eligibility. Bundled third-party component coverage is not audited.
- **Correction committed:** 23 UF2 evidence rows remain in the typed ledger as candidates, but `license.status=unknown`; the scope auditor excludes them. `scope_45x10.json` marks UF2 `shortfall`, with an explicit component-license audit next action.
- **Readiness:** 7/45 ready, 38 pending. Ready: `pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`. UF2 is not qualified.
- **Prior validation baseline:** before the licensing correction, PR #100's hardened CI passed Python 3.10/3.11/3.12 (2,094 passed, 19 skipped, 129 subtests each), native builds, Rust/C, ground-truth, scope audit and iOS ARM64. Those results do not validate the latest commits; updated PR-head CI is pending.

## P0 — Validate PR #100's latest head

- Verify Python matrix, hardened CI, packaging, native builds, iOS, ground-truth and scope-evidence integrity.
- Confirm audit reports 7/45 ready and UF2 not ready; unknown-license candidate rows must not count toward the real-world floor.
- Inspect all job logs and the latest Codex review comments. Merge only after the latest head passes.

## P1 — NQ-040: repair IDAUniversalLoader UF2 reconstruction

- Preserve sparse address ranges as distinct sections rather than concatenating payload chunks and shifting addresses.
- Derive architecture from the UF2 family ID; unknown family IDs must remain unknown, not default to RP2040.
- Reuse the bounded UF2 parser for validation; reject malformed or multi-family layouts if the loader's single-image API cannot represent them.
- Do not infer an entrypoint from the lowest programmed address; UF2 does not encode an entrypoint.
- Add regression tests for gaps, RP2040/RP2350/ESP32 family IDs, E10 marker, malformed blocks, and multi-family files.

## P1 — UF2 component-license audit

- Review each of the 23 image builds at its pinned source commit.
- Record included third-party components, exact source/revision, licence identifier and licence-text hash.
- Keep an image `unknown` until every bundled component is covered or excluded.
- Promote only fully audited artifacts to `verified`; rerun the scope audit before changing UF2 readiness.

## P2 — NQ-041 / NQ-042

- NQ-041: Intel HEX corpus; exclude images bundling a Nordic SoftDevice unless separately licensed and verified.
- NQ-042: harden WASM unknown-opcode/immediate decoding, nested `end` handling and section validation before qualification.

# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-30, UF2 evidence correction

- Main SHA: `b7edb69` (PR #99 merged 2026-12-18; all post-merge workflows passed).
- Active branch: `fix/uf2-corpus-provenance-20261230`. Corrects the UF2 evidence merged in PR #99 and fixes RP2350 UF2 parsing.
- Typed ledger on this branch: 45 domains, 260 rows (183 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample).
- Qualification: **8/45 ready**: `pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`, `uf2`; 37 pending.
- `uf2` correction: PR #99 counted CircuitPython (a GitHub fork of MicroPython) and Pimoroni's MicroPython builds as independent families, so its real diversity was 2, below the minimum of 3. It also pinned three MicroPython images to the wrong release and labelled ESP32 images as RP2040. Rebuilt as 23 images from 5 independent codebases, analysed at `b9f7911a`.
- No formal TRL; fine-tuning remains disabled.

### Queue
1. Review and merge the UF2 correction branch (user's call); refresh its CI state first.
2. **NQ-040:** fix `IDAUniversalLoader.decode_uf2`. It joins payload chunks without preserving address gaps, so on RP2350 images the marker block is appended to flash, and it labels every UF2 as RP2040.
3. **NQ-041:** `intel_hex` corpus. Exclude images bundling a Nordic SoftDevice (separate licence): this rules out the Adafruit nRF52 `*_s140_*`/`*_s132_*` hex files and probably micro:bit V2 MicroPython.
4. **NQ-042:** harden `analyze_wasm` before qualifying `wasm`. It decodes unknown opcodes without immediates, stops at the first nested `end`, and does not reject malformed sections.
5. DTB (`dtc`) and SREC (`objcopy`) need the sandbox; AWS credentials have expired, so the user must run `aws login`.
6. Owner-gated or blocked: Gaia DR3 (CC BY-NC), ATNF PSRCAT (no licence), Kalshi API terms, `xex` (no lawful public source), `pic_shellcode` (no analyzer engine).

## Checkpoint — 2026-12-18, licensed eBPF corpus + ELF pin fix (PR #99)

- **Main:** `d794dcc` (PR #98 merged). PR #96, #97, #98 merged.
- **PR #99:** open; branch `feat/ebpf-licensed-corpus-20261218`, head `abe8bcea0c771d330a27df43e48e14a7d3eb718d`. CI in progress; merge is the user's call.
- **Fixed real analyzer bug:** `EBPFAnalyzer` only checked `.license`; real BPF objects emit `license`. Both accepted; regression tests added.
- **NQ-031 closed:** 15 licensed EM_BPF objects across 3 source families (MIT / BSD-3-Clause / Apache-2.0), deterministic double build, `readelf`/`llvm-objdump`/`bpftool` agree; imported; `ebpf` ready.
- **NQ-006 closed:** Assemblage HF revision repinned to `0d6f0c57...` (index SHA-256 `2107bc85...`); 10/10 re-analyzed at `a5a30bf` with `file(1)` + `readelf -h` agree; imported; `elf` ready.
- **Ledger:** 45 domains, 237 rows; **7/45 qualified** (`pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`); 38 pending. Audit `ok: true`, errors `[]`, jsonschema 0 errors.

## 2026-12-16 — CO-RE ambiguity/truncation hardening

- **Main:** `5232a162f86456e881eaee1afa8097498ddddb64`. PR #93 (pointer TYPE_SIZE test expectation correction) merged as `e4d362b243ce72d2402638c47ec4a0e51d7a58b7`.
- **Post-merge hardened CI:** run `49856111341` passed. Python 3.10/3.11/3.12 each reported 2,048 passed, 19 skipped and 129 subtests. Rust/C, clean packaging, Linux/Windows/macOS native builds, PE/ELF/Mach-O qualification, Windows worker containment and Release Evidence & Provenance passed.
- **Ground truth:** runs `49856111390` and `49857324488` passed Linux ELF, macOS Mach-O and Windows PE. iOS native qualification run `49857324403` passed device and Simulator ARM64.
- **PR #95:** open; head `91e7cd4fba5879f5e360d3ef6d67d5bd1590fd19`. Fixes a resolver correctness issue: ambiguous target types and incomplete target type-node indexes must remain unresolved, not become a definitive false for TYPE_EXISTS/TYPE_MATCHES. Three regression tests cover ambiguity, truncation and definitive absence. CI run `49860447364`, ground-truth `49860447187` and iOS `49860447157` are in progress. Do not merge without explicit authorization.
- **Evidence/readiness unchanged:** 222 typed rows, 45 domains, 5/45 qualified. eBPF remains unqualified: six unknown-license candidates from one source family; zero eligible real-world samples and zero compiled-upstream samples. No formal TRL. Fine-tuning remains disabled.

## P0 — Validate PR #95
- Inspect all Python-version test logs and complete CI, ground-truth and iOS workflows.
- Review diff for fail-closed semantics and ensure detail-only truncation does not falsely imply node-index truncation.
- If checks pass, update evidence and continuity; do not merge without explicit user authorization.

# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.


## Historical checkpoint — PR #93 pointer-size regression correction (closed)

### NQ-036 — Correct CO-RE pointer-size regression expectation
- **Status:** closed. PR #93 merged as `e4d362b243ce72d2402638c47ec4a0e51d7a58b7`. Post-merge hardened CI `49856111341` passed all three Python versions (2,048 passed, 19 skipped, 129 subtests each), Rust/C, packaging, native builds, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance. Ground-truth `49857324488` and iOS `49857324403` passed.
- **Acceptance:** satisfied. Resolver behavior retained the explicit `target_pointer_size_required` result; only the incorrect test expectation was corrected.

## P1 — CO-RE correctness and independent oracle

### NQ-037 — Differential CO-RE validation against bpftool/libbpf
- **Status:** pending. Current resolver is a conservative structural subset.
- **Actions:** pin Linux UAPI and bpftool/libbpf versions; build minimal BTF pairs and .BTF.ext relocation fixtures; compare every supported relocation kind and explicit unsupported state. Include target BTF truncation, duplicate/ambiguous names, FWD-to-STRUCT/UNION, typedef cycles, anonymous members, nested arrays, pointer-size/endianness, signed and unsigned enum values, and bitfields across endianness.
- **Acceptance:** exact oracle agreement for supported cases; explicit unresolved/unsupported for ambiguous or incomplete cases; independent fixture provenance and reproducible pinned toolchain. Never infer kernel verifier equivalence.

### NQ-038 — BPF instruction semantic and abstract-state analysis
- **Status:** pending. Current decoder provides instruction decoding, helper/kfunc/BPF-to-BPF call summaries, stack access bounds, CFG edges and reachability, but no complete verifier-like abstract interpretation.
- **Actions:** add a bounded abstract state for register classes, scalar constants/ranges, pointer provenance, stack initialization, packet/context/map-value bounds and helper-call clobbers. Use a worklist over CFG basic blocks with join/widening and explicit unknown states. Treat subprogram calls, loops, tail calls and unsupported opcodes conservatively.
- **Acceptance:** synthetic fixtures for safe/unsafe stack reads, uninitialized register use, out-of-bounds packet/map access, pointer arithmetic, helper clobbers, branch joins, loops, unreachable blocks and call boundaries. Differential checks against verifier logs only in isolated, explicitly authorized test kernels; never load arbitrary acquired targets. The static result must say it is an approximation, not kernel verifier equivalence.

### NQ-039 — ELF symbol resolution and BPF-to-BPF call graph
- **Status:** pending.
- **Actions:** resolve section symbols, function boundaries, relocations and pseudo-call targets; link call sites to subprogram symbols; preserve unresolved/ambiguous relocation diagnostics and bounded recursion.
- **Acceptance:** compare against readelf/llvm-objdump and compiler-produced objects from pinned licensed sources; no target execution.

## P1 — Licensed eBPF evidence acquisition

### NQ-031 — Acquire licensed upstream eBPF binaries
- **Status:** closed (2026-12-18, PR #99). 15 `reproducible_build` EM_BPF objects from `cilium/ebpf` (MIT), `libbpf/libbpf-bootstrap` (BSD-3-Clause) and `aya-rs/aya` (Apache-2.0); deterministic double build; `readelf`/`llvm-objdump`/`bpftool` agree on all 15; imported into `scope_evidence_v2.json` and `scope_45x10.json`; `ebpf` ready. Six legacy radare2 rows remain excluded as unknown licence.
- **Actions:** select explicit MIT/BSD/GPL-eligible source files from cilium/ebpf, libbpf-bootstrap, Linux BPF selftests and Aya; pin immutable revisions, per-file SPDX and source hashes; compile at least ten distinct EM_BPF objects across three source families; compare Morrow against readelf, llvm-objdump and bpftool BTF dumps. Never load, attach, test-run or execute targets.

## P1 — Other qualification blockers

### NQ-006 — Resolve Assemblage ELF access
- **Status:** closed (2026-12-18, PR #99). Prior dataset revision `75927b9d...` returned HTTP 404; dataset was force-updated to `0d6f0c57891f09ca21c4840f420ec450959ff7e0` (index SHA-256 `2107bc85ba56a479435523cbb09be80094c48565117f3660d4b36efcced10f3c`). All 10 target repos/commits/licences remain present; 10/10 re-analyzed and imported; `elf` ready.

### NQ-026 — Symmetry-normalized alloy structure identity
- **Status:** pending. Current provider-specific fingerprints are exact-representation hashes, not crystallographic identity.
- **Actions:** implement spglib-backed canonicalization and cross-source structural matching; retain provenance, coordinate convention and license. Live preview remains unimported.

## P2 — Performance and broader evidence

### NQ-010 — Reproducible worker performance baseline
- **Status:** no benchmark has been measured.
- **Scope:** clean authoritative checkout; worker concurrency 1/2/4; cold/warm runs; p50/p95 latency, throughput, peak RSS, CPU time, queue wait, failures, timeouts and completeness; identical corpus hashes/configuration; at least three repetitions.
- **Cost:** do not restart/provision billable EC2 without explicit need and cost review. Historical EC2 `i-022093c0306a1e251` was last observed stopping, not confirmed stopped.

### NQ-011 — Expand upstream evidence across remaining domains
- **Status:** pending. Prioritize a.out, NE, LE/LX, Intel HEX, kernel modules, core dumps and other fixture-heavy domains. Require immutable source revision, per-file license, SHA-256, independent oracle and evidence-class separation.

### NQ-012 — Learning/evaluation readiness
- **Status:** blocked. Define adjudicated positive/negative vulnerability labels, independent oracles, negative controls, leakage-resistant lineage splits, frozen holdout and non-fine-tuned baseline before fine-tuning.

## Non-negotiable operating rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples distinct.
- Unknown-license records do not count as eligible real-world qualification or training data.
- Parser agreement is not vulnerability ground truth.
- Do not execute acquired targets or load them as modules; static parsing and bounded analysis only.
- Never weaken tests to get green CI.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI.
- Do not merge, deploy, force-push, delete data or start billable cloud resources without explicit authorization.
- At every substantial checkpoint update STATE.json, NEXT_ACTIONS.md, both continuation handoffs and append EXECUTION_LOG.md.
