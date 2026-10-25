"""
R3V3R53//F0RG3  Interactive REPL — Cross-Platform TUI
=====================================================
A polished, Claude-Code/Codex-style interactive shell wrapping all 46+
subcommands of the reverse_forge CLI.

Zero extra dependencies — pure stdlib (readline + shlex + textwrap + os).
Runs on Windows (pyreadline3/pyreadline fallback), Linux, macOS.
"""

from __future__ import annotations

import os
import sys
import shlex
import shutil
import textwrap
import time
import json
import threading
import io
from contextlib import redirect_stdout, redirect_stderr
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# ANSI colour helpers (auto-disabled on dumb terminals)
# ---------------------------------------------------------------------------
_FORCE_COLOR = os.environ.get("FORCE_COLOR", "")
_NO_COLOR = os.environ.get("NO_COLOR", "")


def _supports_ansi() -> bool:
    if _NO_COLOR:
        return False
    if _FORCE_COLOR:
        return True
    if sys.platform == "win32":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = k32.GetStdHandle(-11)
            mode = ctypes.c_ulong()
            k32.GetConsoleMode(handle, ctypes.byref(mode))
            # Enable VIRTUAL_TERMINAL_PROCESSING
            k32.SetConsoleMode(handle, mode.value | 0x0004)
            return True
        except Exception:
            return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


_ANSI = _supports_ansi()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _ANSI else text


# Colour shortcuts
def _bold(t: str) -> str: return _c("1", t)
def _dim(t: str) -> str: return _c("2", t)
def _italic(t: str) -> str: return _c("3", t)
def _red(t: str) -> str: return _c("91", t)
def _green(t: str) -> str: return _c("92", t)
def _yellow(t: str) -> str: return _c("93", t)
def _blue(t: str) -> str: return _c("94", t)
def _magenta(t: str) -> str: return _c("95", t)
def _cyan(t: str) -> str: return _c("96", t)
def _white(t: str) -> str: return _c("97", t)
def _bg_red(t: str) -> str: return _c("41", t)
def _bg_green(t: str) -> str: return _c("42", t)
def _bg_blue(t: str) -> str: return _c("44", t)
def _bg_cyan(t: str) -> str: return _c("46", t)
def _bg_magenta(t: str) -> str: return _c("45", t)
def _gray(t: str) -> str: return _c("90", t)


# ---------------------------------------------------------------------------
# Terminal dimensions
# ---------------------------------------------------------------------------
def _term_width() -> int:
    try:
        return shutil.get_terminal_size().columns
    except Exception:
        return 80


# ---------------------------------------------------------------------------
# Readline / tab-completion bootstrap
# ---------------------------------------------------------------------------
def _init_readline(completer_fn) -> None:
    """Try to wire up readline + tab completion on all OSes."""
    rl = None
    try:
        import readline as rl  # type: ignore[no-redef]
    except ImportError:
        try:
            import pyreadline3 as rl  # type: ignore[no-redef]
        except ImportError:
            try:
                import pyreadline as rl  # type: ignore[no-redef]
            except ImportError:
                pass
    if rl is not None:
        rl.set_completer(completer_fn)
        rl.parse_and_bind("tab: complete")
        hist_path = os.path.join(os.path.expanduser("~"), ".rf_repl_history")
        try:
            rl.read_history_file(hist_path)
        except Exception:
            pass
        import atexit
        atexit.register(lambda: rl.write_history_file(hist_path))


# ---------------------------------------------------------------------------
# Command registry — grouped into categories
# ---------------------------------------------------------------------------
COMMAND_GROUPS: Dict[str, List[Tuple[str, str]]] = {
    "🔍  Triage & Discovery": [
        ("triage",          "Cross-platform format triage (PE/ELF/Mach-O/JVM)"),
        ("streaming-triage","Zero-copy memory-mapped streaming PE triage"),
        ("strings",         "Extract & categorize embedded strings"),
        ("detect-tools",    "Discover local reverse-engineering toolchain"),
        ("bootstrap",       "Auto-download and install analysis tools"),
        ("doctor",          "Full system & engine readiness check"),
    ],
    "🛡️  Security Audit": [
        ("win-checksec",    "Windows PE security mitigations (ASLR/DEP/CFG)"),
        ("win-iat",         "Windows Import Address Table analysis"),
        ("win-audit",       "Full Windows PE vulnerability audit"),
        ("elf-audit",       "Linux ELF mitigation & symbol audit"),
        ("macho-audit",     "Apple Mach-O dylib/signing audit"),
        ("crypto-audit",    "Cryptographic primitives & hardcoded secrets"),
    ],
    "⚙️  Deep Analysis": [
        ("correlate",       "Multi-engine correlation analysis"),
        ("dataflow",        "Source-to-sink taint reachability analysis"),
        ("decompile",       "Pure-Python SSA-to-C micro-decompiler"),
        ("alias-trace",     "Heap lifecycle analysis (UAF/double-free)"),
        ("uil-lift",        "Cross-arch Unified IL lifter"),
        ("taint-trace",     "Register & memory instruction taint tracker"),
        ("sig-scan",        "FLIRT/YARA-style byte signature scanner"),
        ("unpack",          "Container / .NET / JAR layer extractor"),
    ],
    "🧬  Advanced Engines": [
        ("ssa-optimize",    "Cytron SSA lifter + algebraic optimizer"),
        ("structure-cfg",   "Region-based goto-free C recovery"),
        ("vsa-analyze",     "Datalog fixed-point & Value-Set Analysis"),
        ("deobfuscate-mba", "MBA expression simplifier"),
        ("cpp-rtti",        "C++ RTTI / VTable class hierarchy recovery"),
        ("firmware-base",   "Bare-metal firmware base-address scanner"),
        ("eh-frame",        "DWARF .eh_frame unwind & function recovery"),
        ("trace-diff",      "Differential execution trace aligner"),
    ],
    "🎯  Vulnerability Research": [
        ("zeroday-scan",    "Heuristic zero-day anomaly clustering"),
        ("symbolic-verify", "SSA symbolic interval bounds verification"),
        ("smt-solve",       "SMT constraint & guard completeness check"),
        ("semantic-recover","Stripped function name & struct field recovery"),
        ("remediate",       "Defensive patch & regression test synthesiser"),
        ("patch-verify",    "Patch resilience & C/Python harness verifier"),
    ],
    "🔬  Dynamic & Sandbox": [
        ("behavioral-correlate", "Runtime telemetry ↔ static correlation"),
        ("win-sandbox",     "Windows Sandbox .wsb detonation profile"),
        ("posix-trace",     "strace/gdb log converter & bwrap runner"),
        ("frida-gen",       "Frida DBI telemetry script generator"),
    ],
    "📊  Reporting & Corpus": [
        ("gui",              "Launch IDA Pro-beating interactive GUI workbench"),
        ("pipeline",        "Full 12-stage autonomous pipeline"),
        ("ab-bench",        "Empirical A/B statistical hypothesis testing"),
        ("dashboard",       "Interactive HTML5/SVG workbench generator"),
        ("sbom",            "CycloneDX v1.5 SBOM + SARIF v2.1.0 export"),
        ("batch-scan",      "Recursive directory corpus scanner + SQLite"),
        ("db-query",        "Query indexed findings from SQLite KB"),
        ("corpus-cluster",  "Multi-threaded binary family clustering"),
    ],
    "🔗  External Tool Integration": [
        ("ghidra-audit",    "Headless Ghidra decompilation & xref export"),
        ("ida-audit",       "Headless IDA Pro + Hex-Rays batch analysis"),
        ("bindiff",         "Structural binary & patch diffing"),
    ],
}

# Flat lookup
ALL_COMMANDS: Dict[str, str] = {}
for _cmds in COMMAND_GROUPS.values():
    for name, desc in _cmds:
        ALL_COMMANDS[name] = desc

# REPL meta-commands
META_COMMANDS: Dict[str, str] = {
    "help":     "Show this command reference",
    "commands": "List all commands (compact)",
    "groups":   "Show grouped command panels",
    "clear":    "Clear the terminal",
    "history":  "Show command history this session",
    "status":   "Show session state & last result",
    "version":  "Show engine version",
    "exit":     "Exit the REPL",
    "quit":     "Exit the REPL",
    "q":        "Exit the REPL",
}

ALL_WORDS = sorted(set(list(ALL_COMMANDS.keys()) + list(META_COMMANDS.keys())))


# ---------------------------------------------------------------------------
# Spinner / progress animation
# ---------------------------------------------------------------------------
class Spinner:
    """Minimal terminal spinner for long-running commands."""
    _FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

    def __init__(self, label: str = "Processing"):
        self._label = label
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()

    def stop(self, ok: bool = True) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        icon = _green("✔") if ok else _red("✖")
        sys.stdout.write(f"\r{icon} {self._label}  \n")
        sys.stdout.flush()

    def _spin(self) -> None:
        i = 0
        while not self._stop.is_set():
            frame = _cyan(self._FRAMES[i % len(self._FRAMES)])
            sys.stdout.write(f"\r{frame} {_dim(self._label)}  ")
            sys.stdout.flush()
            i += 1
            time.sleep(0.08)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
BANNER = r"""
 ╔══════════════════════════════════════════════════════════════════════╗
 ║                                                                      ║
 ║   ██████╗ ██████╗ ██╗   ██╗██████╗ ██████╗ ██████╗ ██████╗           ║
 ║   ██╔══██╗╚════██╗██║   ██║╚════██╗██╔══██╗╚════██╗╚════██╗          ║
 ║   ██████╔╝ █████╔╝██║   ██║ █████╔╝██████╔╝ █████╔╝ █████╔╝          ║
 ║   ██╔══██╗ ╚═══██╗╚██╗ ██╔╝██╔══╝ ██╔══██╗╚═══██╗ ╚═══██╗            ║
 ║   ██║  ██║██████╔╝ ╚████╔╝ ███████╗██║  ██║██████╔╝██████╔╝          ║
 ║   ╚═╝  ╚═╝╚═════╝   ╚═══╝  ╚══════╝╚═╝  ╚═╝╚═════╝ ╚═════╝           ║
 ║            ╔═╗╔═╗╦═╗╔═╗╔═╗  //  F0RG3                                ║
 ║            ╠╣ ║ ║╠╦╝║ ╦║╣                                            ║
 ║            ╚  ╚═╝╩╚═╚═╝╚═╝  v6.0.0-quantum                           ║
 ║                                                                      ║
 ║   Autonomous Cross-Platform Binary Reverse Engineering Engine        ║
 ║   45 internal engines · 48 commands · pure Python core               ║
 ║                                                                      ║
 ╚══════════════════════════════════════════════════════════════════════╝
"""


def _print_banner() -> None:
    for line in BANNER.strip().splitlines():
        if "v6.0.0" in line:
            line = line.replace("v6.0.0-quantum", _yellow("v6.0.0-quantum"))
        if "╔" in line or "╚" in line or "║" in line:
            line = _magenta(line) if ("██" in line or "═╗" in line or "═╝" in line) else _blue(line)
        print(line)
    print()
    print(f"  {_dim('Type')} {_cyan('help')} {_dim('for commands ·')} {_cyan('groups')} {_dim('for categorized panels ·')} {_cyan('exit')} {_dim('to quit')}")
    print(f"  {_dim('Tab completion · Arrow-key history · Shell pipe support')}")
    print()


# ---------------------------------------------------------------------------
# Help / reference renderers
# ---------------------------------------------------------------------------
def _print_groups() -> None:
    tw = _term_width()
    for group_name, cmds in COMMAND_GROUPS.items():
        header = f"  {_bold(group_name)}"
        print(header)
        print(f"  {_dim('─' * min(60, tw - 4))}")
        for name, desc in cmds:
            pad = 24 - len(name)
            print(f"    {_cyan(name)}{' ' * max(pad, 2)}{_dim(desc)}")
        print()


def _print_compact_commands() -> None:
    tw = _term_width()
    col_w = 22
    cols = max(1, (tw - 4) // col_w)
    names = list(ALL_COMMANDS.keys())
    rows = (len(names) + cols - 1) // cols
    print(f"\n  {_bold('All Commands')} ({len(names)} total):\n")
    for r in range(rows):
        line_parts = []
        for c in range(cols):
            idx = r + c * rows
            if idx < len(names):
                padded = _cyan(names[idx].ljust(20))
                line_parts.append(f"  {padded}")
        print("".join(line_parts))
    print()


def _print_help() -> None:
    print(f"\n  {_bold(_yellow('R3V3R53//F0RG3 Interactive Shell'))}\n")
    print(f"  {_bold('Usage:')}")
    print(f"    {_cyan('<command>')} {_dim('[--arg1 val1 --arg2 val2 ...]')}")
    print(f"    Run any engine subcommand with its arguments.\n")
    print(f"  {_bold('Examples:')}")
    print(f"    {_green('triage -i sample.exe')}")
    print(f"    {_green('pipeline -i malware.dll --autonomy 3 --output-md report.md')}")
    print(f"    {_green('deobfuscate-mba --expr \"(x ^ y) + 2 * (x & y)\"')}")
    print(f"    {_green('doctor')}")
    print()
    print(f"  {_bold('Shell Commands:')}")
    for name, desc in META_COMMANDS.items():
        if name in ("quit", "q"):
            continue
        pad = 14 - len(name)
        print(f"    {_yellow(name)}{' ' * max(pad, 2)}{_dim(desc)}")
    print()
    print(f"  {_dim('Use')} {_cyan('groups')} {_dim('to see all 46 commands organized by category.')}")
    print()


def _print_cmd_help(cmd: str) -> None:
    """Show help for a specific subcommand by running it with --help."""
    desc = ALL_COMMANDS.get(cmd, "Unknown command")
    print(f"\n  {_bold(_cyan(cmd))} — {desc}\n")
    print(f"  {_dim('Run with')} {_cyan(f'{cmd} --help')} {_dim('(passed to argparse)')}")
    print()


# ---------------------------------------------------------------------------
# Command execution bridge
# ---------------------------------------------------------------------------
def _run_engine_command(raw_args: List[str]) -> bool:
    """Execute a reverse_forge CLI subcommand. Returns True on success."""
    from reverse_forge.cli import main as cli_main

    old_argv = sys.argv
    sys.argv = ["reverse-forge"] + raw_args

    spinner = Spinner(label=f"Running: {raw_args[0]}")
    spinner.start()
    ok = True
    try:
        cli_main()
    except SystemExit as e:
        if e.code and e.code != 0:
            ok = False
    except Exception as exc:
        ok = False
        print(f"\n  {_red('Error:')} {exc}")
    finally:
        spinner.stop(ok)
        sys.argv = old_argv
    return ok


# ---------------------------------------------------------------------------
# Tab-completion function
# ---------------------------------------------------------------------------
def _completer(text: str, state: int) -> Optional[str]:
    matches = [w for w in ALL_WORDS if w.startswith(text)]
    # Also complete file paths if text looks like a path
    if os.sep in text or text.startswith(".") or text.startswith("~"):
        dir_part = os.path.dirname(text) or "."
        base_part = os.path.basename(text)
        try:
            entries = os.listdir(os.path.expanduser(dir_part))
            for e in entries:
                if e.lower().startswith(base_part.lower()):
                    full = os.path.join(dir_part, e)
                    if os.path.isdir(full):
                        full += os.sep
                    matches.append(full)
        except OSError:
            pass
    matches = sorted(set(matches))
    return matches[state] if state < len(matches) else None


# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
class Session:
    """Tracks REPL session state."""
    def __init__(self):
        self.start_time = time.time()
        self.command_count = 0
        self.history: List[str] = []
        self.last_command: Optional[str] = None
        self.last_ok: Optional[bool] = None
        self.cwd = os.getcwd()

    def elapsed(self) -> str:
        s = int(time.time() - self.start_time)
        m, s = divmod(s, 60)
        h, m = divmod(m, 60)
        if h:
            return f"{h}h {m}m {s}s"
        if m:
            return f"{m}m {s}s"
        return f"{s}s"

    def status_line(self) -> str:
        last = "—"
        if self.last_command:
            icon = _green("✔") if self.last_ok else _red("✖")
            last = f"{icon} {self.last_command}"
        return (
            f"  {_bold('Session Status')}\n"
            f"  {_dim('Uptime:')}       {self.elapsed()}\n"
            f"  {_dim('Commands run:')} {self.command_count}\n"
            f"  {_dim('Last result:')} {last}\n"
            f"  {_dim('Working dir:')} {self.cwd}\n"
        )


# ---------------------------------------------------------------------------
# Prompt
# ---------------------------------------------------------------------------
def _prompt(session: Session) -> str:
    cwd_short = os.path.basename(session.cwd) or session.cwd
    return f"{_magenta('r3v3rs3')} {_dim('·')} {_blue(cwd_short)} {_yellow('❯')} "


# ---------------------------------------------------------------------------
# Main REPL loop
# ---------------------------------------------------------------------------
def repl_main() -> None:
    """Entry point for the interactive REPL."""
    _init_readline(_completer)
    _print_banner()

    session = Session()

    while True:
        try:
            raw = input(_prompt(session)).strip()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{_dim('Goodbye.')}")
            break

        if not raw:
            continue

        session.history.append(raw)

        # Parse tokens
        try:
            tokens = shlex.split(raw)
        except ValueError as e:
            print(f"  {_red('Parse error:')} {e}")
            continue

        cmd = tokens[0].lower()
        rest = tokens[1:]

        # --- Meta-commands ---
        if cmd in ("exit", "quit", "q"):
            print(f"\n  {_dim('Session ended after')} {_bold(session.elapsed())} · {session.command_count} {_dim('commands')}")
            print(f"  {_magenta('// F0RG3 out.')}\n")
            break

        elif cmd == "help":
            if rest and rest[0] in ALL_COMMANDS:
                _print_cmd_help(rest[0])
            else:
                _print_help()
            continue

        elif cmd == "commands":
            _print_compact_commands()
            continue

        elif cmd == "groups":
            _print_groups()
            continue

        elif cmd == "clear":
            os.system("cls" if sys.platform == "win32" else "clear")
            _print_banner()
            continue

        elif cmd == "history":
            print(f"\n  {_bold('Session History')} ({len(session.history)} entries):\n")
            for i, h in enumerate(session.history, 1):
                print(f"  {_dim(f'{i:3d}')}  {h}")
            print()
            continue

        elif cmd == "status":
            print(f"\n{session.status_line()}")
            continue

        elif cmd == "version":
            print(f"\n  {_bold('R3V3R53//F0RG3')} {_yellow('v6.0.0-quantum')}")
            print(f"  {_dim('45 internal engines · 48 subcommands · pure Python core')}\n")
            continue

        # --- Engine commands ---
        if cmd in ALL_COMMANDS:
            session.command_count += 1
            session.last_command = raw
            ok = _run_engine_command(tokens)
            session.last_ok = ok
        elif cmd == "--help" or cmd == "-h":
            _print_help()
        else:
            # Fuzzy suggest
            close = [c for c in ALL_COMMANDS if c.startswith(cmd[:3])]
            msg = f"  {_red('Unknown command:')} {_bold(cmd)}"
            if close:
                msg += f"  {_dim('Did you mean:')} {_cyan(', '.join(close[:3]))}?"
            print(msg)
            continue


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------
def main() -> None:
    """CLI entry point — can be run directly or via python -m reverse_forge.repl."""
    repl_main()


if __name__ == "__main__":
    main()
