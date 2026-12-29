# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-30  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Verified main SHA:** `b7edb69` (PR #99 merged)  
**Latest merged engineering PR:** #99 — licensed eBPF and UF2 corpora, Assemblage ELF pin fix  
**Active branch:** `fix/uf2-corpus-provenance-20261230` — UF2 evidence correction and RP2350 UF2 parsing  
**Readiness:** early integrated prototype; not production-ready; no formal TRL assigned.

> This is a dated handoff, not a live status API. Refresh main, open PRs, Actions, reviews and artifacts before every session.

## Mandatory startup
1. Confirm repository identity: `Midnight-Abyss/Morrow`; do not confuse it with Reverse Forge.
2. Read root `AGENTS.md`, root `CONTINUE_HERE.md`, and every file in `docs/continuity/`.
3. Refresh main SHA, open PRs, workflow runs, reviews, artifacts and changed files.
4. Recompute evidence counts from the typed evidence ledger and 45×10 manifest; do not infer qualification from unit totals.
5. Continue the highest-priority unblocked task. Never claim a workflow result without its actual completed run and logs.
6. At each substantial checkpoint update state, queue, both handoffs and append the execution log.

## Verified engineering state
- Main SHA: `b7edb69` (PR #99 merged 2026-12-18; all post-merge workflows passed).
- Active branch: `fix/uf2-corpus-provenance-20261230`. Corrects the UF2 evidence merged in PR #99 and fixes RP2350 UF2 parsing.
- Typed ledger on this branch: 45 domains, 260 rows (183 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample).
- Qualification: **8/45 ready**: `pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`, `uf2`; 37 pending.
- `uf2` correction: PR #99 counted CircuitPython (a GitHub fork of MicroPython) and Pimoroni's MicroPython builds as independent families, so its real diversity was 2, below the minimum of 3. It also pinned three MicroPython images to the wrong release and labelled ESP32 images as RP2040. Rebuilt as 23 images from 5 independent codebases, analysed at `b9f7911a`.
- No formal TRL; fine-tuning remains disabled.

## Next actions
1. Review and merge the UF2 correction branch (user's call); refresh its CI state first.
2. **NQ-040:** fix `IDAUniversalLoader.decode_uf2`. It joins payload chunks without preserving address gaps, so on RP2350 images the marker block is appended to flash, and it labels every UF2 as RP2040.
3. **NQ-041:** `intel_hex` corpus. Exclude images bundling a Nordic SoftDevice (separate licence): this rules out the Adafruit nRF52 `*_s140_*`/`*_s132_*` hex files and probably micro:bit V2 MicroPython.
4. **NQ-042:** harden `analyze_wasm` before qualifying `wasm`. It decodes unknown opcodes without immediates, stops at the first nested `end`, and does not reject malformed sections.
5. DTB (`dtc`) and SREC (`objcopy`) need the sandbox; AWS credentials have expired, so the user must run `aws login`.
6. Owner-gated or blocked: Gaia DR3 (CC BY-NC), ATNF PSRCAT (no licence), Kalshi API terms, `xex` (no lawful public source), `pic_shellcode` (no analyzer engine).

## Evidence and safety rules
- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples distinct.
- Unknown-license samples do not count as eligible real-world qualification or training.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets or load them as modules; static parsing and bounded analysis only.
- Never weaken tests to obtain green CI.
- Never merge, deploy, force-push, delete data or start billable infrastructure without explicit authorization.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI alone.
