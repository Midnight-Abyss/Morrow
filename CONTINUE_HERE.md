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
- Main SHA: `b7edb69` (PR #99 merged 2026-12-18; all post-merge workflows passed).
- Active branch: `fix/uf2-corpus-provenance-20261230`. Corrects the UF2 evidence merged in PR #99 and fixes RP2350 UF2 parsing.
- Typed ledger on this branch: 45 domains, 260 rows (183 upstream_binary, 49 generated_fixture, 15 reproducible_build, 10 compiled_upstream_source, 3 environment_sample).
- Qualification: **8/45 ready**: `pe`, `elf`, `macho`, `jvm_class`, `jvm_jar`, `dotnet`, `ebpf`, `uf2`; 37 pending.
- `uf2` correction: PR #99 counted CircuitPython (a GitHub fork of MicroPython) and Pimoroni's MicroPython builds as independent families, so its real diversity was 2, below the minimum of 3. It also pinned three MicroPython images to the wrong release and labelled ESP32 images as RP2040. Rebuilt as 23 images from 5 independent codebases, analysed at `b9f7911a`.
- No formal TRL; fine-tuning remains disabled.

## Immediate next work
1. Review and merge the UF2 correction branch (user's call); refresh its CI state first.
2. **NQ-040:** fix `IDAUniversalLoader.decode_uf2`. It joins payload chunks without preserving address gaps, so on RP2350 images the marker block is appended to flash, and it labels every UF2 as RP2040.
3. **NQ-041:** `intel_hex` corpus. Exclude images bundling a Nordic SoftDevice (separate licence): this rules out the Adafruit nRF52 `*_s140_*`/`*_s132_*` hex files and probably micro:bit V2 MicroPython.
4. **NQ-042:** harden `analyze_wasm` before qualifying `wasm`. It decodes unknown opcodes without immediates, stops at the first nested `end`, and does not reject malformed sections.
5. DTB (`dtc`) and SREC (`objcopy`) need the sandbox; AWS credentials have expired, so the user must run `aws login`.
6. Owner-gated or blocked: Gaia DR3 (CC BY-NC), ATNF PSRCAT (no licence), Kalshi API terms, `xex` (no lawful public source), `pic_shellcode` (no analyzer engine).

Read every file in `docs/continuity/` before further work. Preserve static-only target handling, evidence-class separation, licensing and provenance. Do not claim tests or qualification without their actual output.
