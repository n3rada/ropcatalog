# ropcatalog/interface/terminal.py

from __future__ import annotations

# Built-in imports
import os
import re
import sys
from collections.abc import Callable, Iterator
from typing import Any, Protocol

# Third party library imports
from prompt_toolkit import PromptSession
from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
from prompt_toolkit.history import ThreadedHistory, InMemoryHistory
from prompt_toolkit.cursor_shapes import CursorShape
from prompt_toolkit.completion import WordCompleter

# Local library imports
from ..core import gadgets
from ..core import registers
from . import formatters
from . import mips_commands


class GadgetCatalog(Protocol):
    """Catalog operations consumed by the interactive interface."""

    _unique_mode: bool

    def __iter__(self) -> Iterator[gadgets.Gadget]:
        """Iterate over active gadgets.

        Returns:
            Iterator over the active gadget view.
        """
        ...

    def __len__(self) -> int:
        """Return the active gadget count.

        Returns:
            Number of active gadgets.
        """
        ...

    def set_uniqueness(self, enabled: bool) -> None:
        """Configure gadget deduplication.

        Args:
            enabled: Whether per-module gadget uniqueness is enabled.
        """
        ...

    def use_full_catalog(self, enabled: bool) -> None:
        """Select the full or filtered catalog view.

        Args:
            enabled: Whether unstable gadgets are included.
        """
        ...


def requires_arg(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator that marks a command as requiring at least one argument.

    Args:
        func: Command callable to mark.

    Returns:
        The same callable with its argument requirement marker set.
    """
    setattr(func, "_requires_arg", True)
    return func


class Terminal:
    """
    Manages console commands and dispatches them.
    """

    SUPPORTED_QUERY_COMMANDS = frozenset({
        ".", "/", "?", "add", "addmem", "call", "copy", "copyto", "dec",
        "decmem", "deref", "funcnop", "inc", "incmem", "jump", "list",
        "loadcr", "memoff", "mov", "neg", "nop", "not", "pivot", "pop",
        "popad", "ppr", "push", "pushad", "read", "ret", "save", "saveto",
        "stackaddr", "sub", "submem", "swap", "syscall", "transition",
        "writereg", "writebyte", "writeimm", "writeptr", "zero",
    })

    # Commands that operate on instruction text alone and behave identically on every architecture.
    ARCH_NEUTRAL_COMMANDS = frozenset({
        ".", "/", "?", "clear", "exit", "help", "list", "offset", "style", "uniq",
    })

    # ──────────────────────────────────────────────────────────────────
    #  Core: Initialization, dispatch, and REPL loop
    # ──────────────────────────────────────────────────────────────────

    def __init__(self,
        full_catalog: GadgetCatalog,
        formatter: "formatters.GadgetFormatter | None" = None,
        with_base_address: bool = False,
    ) -> None:
        """Bind a gadget catalog to interactive and non-interactive commands.

        Args:
            full_catalog: Loaded gadget catalog shared by terminal commands.
            formatter: Formatter used to render gadgets in output records.
            with_base_address: Whether formatted addresses use module base expressions.
        """
        self._gadgets = full_catalog
        self._formatter: formatters.GadgetFormatter = formatter or formatters.PlainFormatter()
        self._with_base_address = with_base_address
        self._mips = mips_commands.MipsCommands()

        self._commands = {
            "exit": self.exit_command,
            "clear": self.clear_command,
            "list": self.list_gadgets,
            "uniq": self.toggle_uniqueness,
            "style": self.change_style,
            "help": self.show_help,
            "?": self.exact_search,
            "/": self.partial_search,
            "copy": self.copy_register,
            "copyto": self.copy_to_register,
            "mov": self.copy_to_register,       # Alias for copyto (mov dest, src)
            "save": self.save_register,
            "saveto": self.save_to_register,
            "add": self.add_to_register,
            "sub": self.sub_from_register,
            "inc": self.increment_register,
            "dec": self.decrement_register,
            "addmem": self.add_to_memory,
            "submem": self.sub_from_memory,
            "incmem": self.increment_memory,
            "decmem": self.decrement_memory,
            "read": self.dereference_register,  # Alias for deref
            "deref": self.dereference_register,
            "writereg": self.write_register_to_memory,     # writereg rcx → mov [rax], rcx
            "writeptr": self.write_to_register,   # writeptr rax → mov [rax], rcx
            "writeimm": self.write_immediate_to_memory,
            "memoff": self.memory_offset_search,
            ".": self.regex_search,
            "swap": self.swap_register,
            "offset": self.toggle_offset,
            "zero": self.zero,
            "neg": self.negate_register,
            "not": self.invert_register,
            "ppr": self.find_ppr,
            "jump": self.find_jump_gadgets,
            "transition": self.find_ktouser,
            "call": self.indirect_call,
            "ret": self.find_return,
            "push": self.push_register,
            "pop": self.pop_to_register,
            "pushad": self.push_all,
            "popad": self.pop_all,
            "pivot": self.stack_pivot,
            "stackaddr": self.find_stack_address,
            "writebyte": self.write_byte,
            "nop": self.find_nop,
            "funcnop": self.find_functional_nop,
            "syscall": self.find_syscall,
            "loadcr": self.load_cr,
        }

    @property
    def command_names(self) -> set[str]:
        """Return every supported interactive command name.

        Returns:
            All registered terminal command names.
        """
        return set(self._commands)

    @property
    def query_command_names(self) -> set[str]:
        """Return commands that retrieve gadgets without mutating REPL state.

        Returns:
            Registered commands that retrieve gadgets without changing REPL state.
        """
        return set(self._commands) - {"clear", "exit", "help", "offset", "style", "uniq"}

    @property
    def gadgets(self) -> list[gadgets.Gadget]:
        """Return the currently active gadget list.

        Returns:
            Active gadget view.
        """
        return list(self._gadgets)

    def execute(self, command_input: str) -> list[gadgets.Gadget]:
        """Dispatch one normalized command and return gadget results.

        Args:
            command_input: Command string executed without interactive prompting.

        Returns:
            Gadgets selected by the command.

        Raises:
            SystemExit: If the command requests termination.
            re.error: If a command contains an invalid regular expression.
        """
        command_parts = command_input.split(maxsplit=1)
        cmd = command_parts[0].lower()
        args = command_parts[1].strip().lower() if len(command_parts) > 1 else None

        if cmd not in self._commands:
            print(f"[!] Unrecognized command '{cmd}'. Type 'help' for available commands.")
            return []

        handler = self._commands[cmd]
        if getattr(handler, '_requires_arg', False) and args is None:
            print(f"[!] '{cmd}' requires an argument. Type 'help' for usage.")
            return []

        modifiers = set()
        if args is not None:
            parts = args.split()
            while parts and parts[-1] in {"/n", "/v"}:
                modifiers.add(parts.pop())
            args = " ".join(parts) or None

        # Check for /n flag (disable bad op filtering)
        use_full_catalog = "/n" in modifiers
        if use_full_catalog:
            print("[i] Using full catalog (including bad gadgets)")

        # Check for /v flag (volatile registers only)
        volatile_only = "/v" in modifiers
        if volatile_only:
            print("[i] Filtering for volatile registers only (caller-saved)")

        # Temporarily swap to full catalog if /n flag present
        if use_full_catalog:
            self._gadgets.use_full_catalog(True)

        # Execute the command
        try:
            results = self._dispatch(cmd, args) or []
        finally:
            if use_full_catalog:
                self._gadgets.use_full_catalog(False)

        # Filter for volatile registers if /v flag
        if volatile_only and isinstance(results, list):
            results = [g for g in results if g.uses_only_volatile_regs()]

        # Exit handling
        if cmd == "exit" and results is True:
            raise SystemExit(0)

        return results if isinstance(results, list) else []

    def _dispatch(self, cmd: str, args: str | None) -> Any:
        """Run a command with the implementation matching each gadget's architecture.

        MIPS gadgets go to the MIPS command set; every other gadget goes to the
        x86/x64 implementation. Text-only commands run once over the whole catalog.

        Args:
            cmd: Lowercase command name.
            args: Command argument text after modifiers are removed.

        Returns:
            The handler result: a gadget list for retrieval commands.
        """
        handler = self._commands[cmd]
        if cmd in self.ARCH_NEUTRAL_COMMANDS:
            return handler(args)
        mips_gadgets = [gadget for gadget in self._gadgets if mips_commands.is_mips_gadget(gadget)]
        if not mips_gadgets:
            return handler(args)
        results = self._mips.run(cmd, args, mips_gadgets)
        if len(mips_gadgets) < len(self._gadgets):
            other = handler(args) or []
            results = [gadget for gadget in other if not mips_commands.is_mips_gadget(gadget)] + results
        return results

    def start(self) -> int:
        """Run the interactive REPL until exit or repeated interruption.

        Returns:
            REPL exit status.
        """
        session = PromptSession(
            cursor=CursorShape.BLINKING_BEAM,
            multiline=False,
            enable_history_search=True,
            wrap_lines=True,
            auto_suggest=AutoSuggestFromHistory(),
            history=ThreadedHistory(InMemoryHistory()),
            complete_while_typing=True,
            completer=WordCompleter(list(self._commands.keys()), ignore_case=True),
        )

        ctrl_c_count = 0

        while True:
            try:
                command = session.prompt(f"[ropcatalog:{len(self._gadgets)}]# ").strip() or "help"

                results = self.execute(command)

                if results:
                    results = sorted(results, key=gadgets.sort_key)
                    for gadget in results:
                        print(self._formatter.format(gadget, self._with_base_address))

                    print(f"---- {len(results)} gadget(s)")

                ctrl_c_count = 0
            except KeyboardInterrupt:
                # Control-C pressed - check if buffer has text first
                if session.app.current_buffer.text:
                    ctrl_c_count = 0
                    continue

                ctrl_c_count += 1
                if ctrl_c_count >= 2:
                    print("[+] Exiting on double Ctrl+C.")
                    return 130
                else:
                    print("[i] Press Ctrl+C again to exit, or type 'exit'.")
                    continue
            except EOFError:
                print("[+] End of input.")
                return 0
            except SystemExit as error:
                # Exit command was called
                return error.code if isinstance(error.code, int) else 1
            except re.error:
                print("[!] Wrongly typed command")

    def run_command(self, command: str) -> int:
        """Execute a single command and print results to stdout, then exit.

        Args:
            command: Command string read by the REPL.

        Returns:
            Zero on success, one for no results or invalid input, and 130 when interrupted.
        """
        real_stdout = sys.stdout
        try:
            # Redirect stdout to stderr during execution so info messages
            # (e.g., "[*] Finding...") don't pollute piped output
            sys.stdout = sys.stderr
            results = self.execute(command)
            sys.stdout = real_stdout
        except SystemExit as error:
            return error.code if isinstance(error.code, int) else 1
        except KeyboardInterrupt:
            print("[!] Interrupted.", file=sys.stderr)
            return 130
        except re.error:
            print("[!] Invalid regex in command", file=sys.stderr)
            return 1
        finally:
            sys.stdout = real_stdout

        if results:
            results = sorted(results, key=gadgets.sort_key)
            for gadget in results:
                print(self._formatter.format(gadget, self._with_base_address))
            print(f"---- {len(results)} gadget(s)", file=sys.stderr)

        return 0 if results else 1

    # ──────────────────────────────────────────────────────────────────
    #  General: Help, exit, clear, list, toggles, style
    # ──────────────────────────────────────────────────────────────────

    def show_help(self, fake_arg: str | None = None) -> None:
        """Show available commands.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.
        """

        # Group commands by category
        categories = {
            "General": {
                "help": "Show this help message",
                "exit": "Exit ropcatalog",
                "clear": "Clear the terminal screen",
                "list": "List all gadgets",
                "offset": "Toggle base address display (offset on/off)",
                "uniq": "Toggle uniqueness filtering (uniq on/off)",
                "style": "Change output format (style python/cpp/js/plain)"
            },
            "Search": {
                "?": "Exact search (e.g., ? pop eax ; ret)",
                "/": "Partial search (e.g., / pop)",
                ".": "Regex search (e.g., . mov.*rax)",
                "memoff": "Memory offset search (e.g., memoff rbx+0x20)",
            },
            "Register Operations": {
                "copy": "Copy register to another (e.g., copy rax)",
                "copyto": "Copy into register (e.g., copyto r9)",
                "save": "Save register without modification (e.g., save rbx)",
                "saveto": "Save into register without modification (e.g., saveto rcx)",
                "swap": "Swap registers (e.g., swap eax)",
                "zero": "Zero a register (e.g., zero rax)",
                "neg": "Negate a register (e.g., neg eax)",
                "not": "Invert a register (e.g., not eax)",
                "inc": "Increment register (e.g., inc eax)",
                "dec": "Decrement register (e.g., dec edx)",
                "add": "Add register-to-register",
                "sub": "Subtract from register",
            },
            "Memory Operations": {
                "read": "Read from memory (e.g., read rbx finds mov rax, [rbx])",
                "deref": "Alias for 'read'",
                "writereg": "Write register to memory (e.g., writereg rcx finds mov [<any>], rcx)",
                "writeptr": "Write to memory pointer (e.g., writeptr rax finds mov [rax], <any>)",
                "writeimm": "Write an immediate to memory (e.g., writeimm rax 0x00)",
                "writebyte": "Write byte to pointer (e.g., writebyte rax finds mov byte [rax], <any>)",
                "addmem": "Add to memory value (e.g., addmem rax rcx OR addmem rax)",
                "submem": "Subtract from memory (e.g., submem rax rcx OR submem rax)",
                "incmem": "Increment memory (e.g., incmem rax finds inc [rax])",
                "decmem": "Decrement memory (e.g., decmem rax finds dec [rax])",
            },
            "Stack Operations": {
                "push": "Push register to stack (e.g., push rax)",
                "pop": "Pop from stack to register (e.g., pop rbx)",
                "pushad": "Find PUSHAD/PUSHAL gadgets",
                "popad": "Find POPAD/POPAL gadgets",
                "ppr": "Find pop-pop-ret sequences",
                "pivot": "Stack pivot gadgets (pivot all/reg/imm)",
                "stackaddr": "Stack address into a register (e.g., stackaddr rcx, stackaddr a0)",
            },
            "Control Flow": {
                "jump": "Jump gadgets (e.g., jump esp)",
                "call": "Indirect call gadgets (e.g., call rax)",
                "ret": "Pure RET/RETN stack alignment gadgets",
                "transition": "Kernel->user transition (swapgs ; iretq)",
                "syscall": "Syscall/sysenter gadgets",
                "loadcr": "Load control register (e.g., loadcr rcx finds mov cr4, rcx)",
                "nop": "NOP sequences for padding/alignment",
                "funcnop": "Functional NOP sequences for padding/alignment",
            },
        }

        for category, commands in categories.items():
            print(f"\n{category}:")
            print("-" * 70)
            for cmd, desc in commands.items():
                print(f"  {cmd:<10} {desc}")

        print("\nMIPS (registers with or without $, e.g., pop ra or pop $ra):")
        print("-" * 70)
        for cmd, desc in mips_commands.HELP.items():
            print(f"  {cmd:<10} {desc}")
        print(f"  No MIPS equivalent: {', '.join(sorted(mips_commands.UNSUPPORTED))}")


        print("\n" + "="*70)
        print("Modifiers:")
        print("  /n           Disable bad operation filtering (show all gadgets)")
        print("               Example: copyto rax /n")
        print()
        print("  /v           Filter for volatile registers only (caller-saved)")
        print("               Volatile (x64): RAX, RCX, RDX, R8, R9, R10, R11")
        print("               Non-volatile (x64): RBX, RBP, RSI, RDI, R12-R15")
        print("               Example: copy rax /v  (only gadgets using volatile regs)")
        print()
        print("  Combined:    copy rax /v /n  (volatile only, including bad ops)")
        print("="*70 + "\n")

    def exit_command(self, fake_arg: str | None = None) -> bool:
        """Exit.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            False, signaling the REPL to stop.
        """
        return True

    def clear_command(self, fake_arg: str | None = None) -> None:
        """Clear the terminal.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.
        """
        os.system("cls" if os.name == "nt" else "clear")

    def list_gadgets(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """List all gadgets.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Current active gadget view after printing it.
        """
        return list(self._gadgets)

    def toggle_offset(self, mode: str | None = None) -> None:
        """Toggle base address offset display (offset on/off).

        Args:
            mode: Command selector controlling the named mode.
        """
        if not mode:
            # When called without arguments, toggle the current state
            self._with_base_address = not self._with_base_address
            print(f"[+] Base address offset toggled to: {'on' if self._with_base_address else 'off'}")
            return

        if mode.lower() == "on":
            self._with_base_address = True
            print("[+] Base address offset enabled")
        elif mode.lower() == "off":
            self._with_base_address = False
            print("[+] Base address offset disabled")
        else:
            print("[!] Usage: offset [on|off]")
            print("\tNo argument toggles current state")

    def toggle_uniqueness(self, mode: str | None = None) -> None:
        """Toggle uniqueness filtering (uniq on/off).

        Args:
            mode: Command selector controlling the named mode.
        """
        if not mode:
            # When called without arguments, toggle the current state
            new_state = not self._gadgets._unique_mode
            self._gadgets.set_uniqueness(new_state)
            print(f"[+] Uniqueness mode toggled to: {'on' if new_state else 'off'}")
            return

        if mode.lower() == "on":
            self._gadgets.set_uniqueness(True)
        elif mode.lower() == "off":
            self._gadgets.set_uniqueness(False)
        else:
            print("[!] Usage: uniq [on|off]")
            print("\tNo argument toggles current state")

    def change_style(self, style_name: str | None = None) -> None:
        """Change output format style (e.g., style python, style cpp).

        Args:
            style_name: Output style name.
        """

        from . import formatters

        style_map = {
            "plain": formatters.PlainFormatter,
            "python": formatters.PythonFormatter,
            "cpp": formatters.CppFormatter,
            "js": formatters.JavaScriptFormatter,
        }

        if not style_name:
            # Show current style
            current = type(self._formatter).__name__.replace('Formatter', '').lower()
            print(f"[i] Current style: {current}")
            print(f"[i] Available styles: {', '.join(style_map.keys())}")
            return

        style_name = style_name.lower()

        if style_name not in style_map:
            print(f"[!] Unknown style '{style_name}'")
            print(f"[i] Available styles: {', '.join(style_map.keys())}")
            return

        self._formatter = style_map[style_name]()
        print(f"[+] Output style changed to: {style_name}")

    # ──────────────────────────────────────────────────────────────────
    #  Search: Exact, partial, regex, memory offset
    # ──────────────────────────────────────────────────────────────────

    @requires_arg
    def exact_search(self, instructions: str) -> list[gadgets.Gadget]:
        """Exact search for gadgets (e.g., ? pop eax ; ret).

        Args:
            instructions: Normalized machine instructions in execution order.

        Returns:
            Matching gadgets in active catalog order.
        """
        print(f"[*] Exact search of '{instructions}'")
        return [g for g in self._gadgets if g.exact_match(instructions)]

    @requires_arg
    def partial_search(self, instructions: str) -> list[gadgets.Gadget]:
        """Partial search for gadgets (e.g., / pop).

        Args:
            instructions: Normalized machine instructions in execution order.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Partial search of '{instructions}'")
        return [g for g in self._gadgets if g.partial_match(instructions)]

    @requires_arg
    def regex_search(self, pattern: str) -> list[gadgets.Gadget]:
        """Search for gadgets using a regular expression pattern (e.g., re mov eax, .*).

        Args:
            pattern: Regular expression applied to normalized gadget text.

        Returns:
            Matching gadgets in active catalog order.

        Raises:
            re.error: If ``pattern`` is invalid.
        """
        print(f"[*] Searching with regex '{pattern}'")

        return [g for g in self._gadgets if re.search(pattern, g.raw, re.IGNORECASE)]

    @requires_arg
    def memory_offset_search(self, arg: str) -> list[gadgets.Gadget]:
        """Search for dereferences with register+offset (e.g., memoff rbx+0x20, or just memoff rbx to match any offset).

        Args:
            arg: Raw command argument to parse.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not arg:
            print("[!] Usage: memoff <reg> [+/- offset (optional)]")
            return []

        reg = arg.strip()
        pattern = None

        if '+' in reg or '-' in reg:
            sep = '+' if '+' in reg else '-'
            try:
                base_reg, offset = reg.split(sep, maxsplit=1)
                base_reg = base_reg.strip()
                offset = offset.strip()
                pattern = rf"\[\s*{base_reg}\s*{re.escape(sep)}\s*{offset}\s*\]"
            except ValueError:
                print("[!] Failed to parse register and offset. Use format: reg+offset or reg-offset")
                return []
        else:
            # Match any offset off that register: [reg + ...] or [reg - ...]
            pattern = rf"\[\s*{reg}\s*[\+\-]\s*.*?\]"

        return [g for g in self._gadgets if re.search(pattern, g.raw, re.IGNORECASE)]

    # ──────────────────────────────────────────────────────────────────
    #  Register Operations: copy, save, swap, zero, inc, dec, add, sub
    # ──────────────────────────────────────────────────────────────────

    @requires_arg
    def copy_register(self, reg: str) -> list[gadgets.Gadget]:
        """This method finds gadgets that copy the value of a register (e.g., eax) to another register with modification of copied register allowed.

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        results = []

        print(f"[*] Finding gadgets that copy {reg} register into another one.")

        patterns = [
            rf"mov (\w+), {reg}",  # mov <reg>, reg
            rf"lea (\w+), \[\s*{reg}\s*\]",
        ]

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)
                    matched_reg = match.group(1)

                    if not registers.is_register(reg, gadget.arch) or not registers.is_register(matched_reg, gadget.arch):
                        continue
                    if registers.canonical_register(matched_reg, gadget.arch) == registers.canonical_register(reg, gadget.arch):
                        continue

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    if (
                        not gadget.is_register_modified(reg, preceding_instructions)
                        and not gadget.is_register_modified(matched_reg, remaining_instructions)
                    ):
                        results.append(gadget)

            # Check for neg ; sbb ; and pattern
            # Pattern: neg <dest> ; sbb <dest>, <dest> ; and <dest>, <source_reg>
            # This effectively does: dest = source_reg
            neg_sbb_and_pattern = rf"neg (\w+)\s*;\s*sbb \1, \1\s*;\s*and \1, {reg}"
            match = re.search(neg_sbb_and_pattern, gadget.raw, re.IGNORECASE)
            if match:
                dest_reg = match.group(1)

                # Find the 'and' instruction
                and_instr = f"and {dest_reg}, {reg}"
                if and_instr in gadget.instructions:
                    and_index = gadget.instructions.index(and_instr)
                    remaining_instructions = gadget.instructions[and_index + 1:]

                    # Check destination not modified after
                    if not gadget.is_register_modified(dest_reg, remaining_instructions):
                        results.append(gadget)

            # Now, handle the 'push <reg>' case
            if f"push {reg}" in gadget.raw and gadget.verify_push_coherence(reg):
                results.append(gadget)

        return results

    @requires_arg
    def copy_to_register(self, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets that copy into the given register (e.g., r9).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        results = []

        print(f"[*] Finding gadgets that copy into {reg}")

        patterns = [
            rf"mov {reg}, (\w+)",
            rf"lea {reg}, \[\s*(\w+)\s*\]",
        ]

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)
                    source = match.group(1)

                    if not registers.is_register(reg, gadget.arch) or not registers.is_register(source, gadget.arch):
                        continue
                    if registers.canonical_register(source, gadget.arch) == registers.canonical_register(reg, gadget.arch):
                        continue

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    if (
                        not gadget.is_register_modified(source, preceding_instructions)
                        and not gadget.is_register_modified(reg, remaining_instructions)
                    ):
                        results.append(gadget)

            if self._stack_copy_to(gadget, reg) and gadget not in results:
                results.append(gadget)

        return results

    @requires_arg
    def save_register(self, reg: str) -> list[gadgets.Gadget]:
        """This method finds gadgets that copy the value of a register (e.g., eax) to another register without modifying either register afterward.

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        results = []

        print(
            f"[*] Finding gadgets that save {reg} register into another without modifications"
        )

        patterns = [
            rf"mov (\w+), {reg}",
            rf"lea (\w+), \[\s*{reg}\s*\]",
        ]

        for gadget in self._gadgets:

            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    matched_reg = match.group(1)

                    # Ensure the matched_reg is a register
                    if not registers.is_register(reg, gadget.arch) or not registers.is_register(matched_reg, arch=gadget.arch):
                        continue
                    if registers.canonical_register(matched_reg, gadget.arch) == registers.canonical_register(reg, gadget.arch):
                        continue

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1 :]

                    if not gadget.is_register_modified(
                        matched_reg, remaining_instructions
                    ) and not gadget.is_register_modified(
                        reg, preceding_instructions + remaining_instructions
                    ):
                        results.append(gadget)

            # Now, handle the 'push <reg>' case
            if f"push {reg}" in gadget.raw and gadget.verify_push_coherence(reg):
                matched_index = gadget.instructions.index(f"push {reg}")
                remaining_instructions = gadget.instructions[matched_index + 1 :]
                if not gadget.is_register_modified(reg, remaining_instructions):
                    results.append(gadget)

        return results

    @requires_arg
    def save_to_register(self, args: str) -> list[gadgets.Gadget]:
        """Find gadgets that save into the given register without modifying afterward (saveto eax [reg|imm]).

        Args:
            args: Destination register and optional allowed source.

        Returns:
            Matching gadgets in active catalog order.
        """

        parts = args.split()
        reg = parts[0].strip()
        mode = parts[1].strip() if len(parts) > 1 else "all"

        if mode not in ["all", "reg", "imm"]:
            print("[!] Usage: saveto <register> [all|reg|imm]")
            print("\tall - Find all (default)")
            print("\treg - Register sources only (mov eax, ecx)")
            print("\timm - Immediate sources only (mov eax, 0x00000001)")
            return []

        results = []

        print(f"[*] Finding gadgets that save into {reg} without later modification (mode: {mode})")

        patterns = [
            rf"mov {reg}, (\w+)",
            rf"lea {reg}, \[\s*(\w+)\s*\]",
        ]

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)
                    source = match.group(1)

                    if not registers.is_register(reg, gadget.arch):
                        continue

                    is_reg = registers.is_register(source, arch=gadget.arch)
                    if is_reg and registers.canonical_register(source, gadget.arch) == registers.canonical_register(reg, gadget.arch):
                        continue

                    # Filter by mode
                    if mode == "reg" and not is_reg:
                        continue
                    if mode == "imm" and is_reg:
                        continue

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    # Destination must not be clobbered after
                    if gadget.is_register_modified(reg, remaining_instructions):
                        continue

                    if is_reg and gadget.is_register_modified(source, preceding_instructions + remaining_instructions):
                        continue

                    results.append(gadget)

            if mode != "imm" and self._stack_copy_to(gadget, reg) and gadget not in results:
                results.append(gadget)

        return results

    @staticmethod
    def _stack_copy_to(gadget: gadgets.Gadget, reg: str) -> bool:
        """Recognize a push/pop register copy from instruction order.

        Args:
            gadget: Gadget to inspect, rank, format, or apply.
            reg: Register name, optionally followed by a query constraint.

        Returns:
            True when a prior pushed register supplies the target pop.
        """
        target = registers.canonical_register(reg, gadget.arch)
        pushed = []
        for index, instruction in enumerate(gadget.instructions):
            mnemonic, _, operand = instruction.partition(" ")
            if mnemonic == "push" and registers.is_register(operand, gadget.arch):
                source = registers.canonical_register(operand, gadget.arch)
                pushed.append((source, index))
            elif mnemonic == "pop" and registers.is_register(operand, gadget.arch):
                if not pushed:
                    continue
                source, push_index = pushed.pop()
                if (
                    registers.canonical_register(operand, gadget.arch) == target
                    and source != target
                    and not gadget.is_register_modified(
                        source, gadget.instructions[push_index + 1:index]
                    )
                ):
                    return True
        return False

    @requires_arg
    def swap_register(self, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets that swap given register with any other register (e.g., xchg eax, <reg>).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding gadgets that swap {reg} with any other register")

        results = []

        patterns = [rf"xchg (\w+), {reg}", rf"xchg {reg}, (\w+)"]

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)
                    matched_reg = match.group(1)

                    if not registers.is_register(reg, gadget.arch) or not registers.is_register(matched_reg, gadget.arch):
                        continue

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    # Take only the instructions AFTER the matched one
                    remaining_instructions = gadget.instructions[matched_index + 1 :]

                    # Check if BOTH registers are preserved after the xchg
                    if not gadget.is_register_modified(
                        matched_reg, remaining_instructions
                    ) and not gadget.is_register_modified(
                        reg, remaining_instructions
                    ):
                        results.append(gadget)
        return results

    @requires_arg
    def zero(self, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets that zero the given register.

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding gadgets that zero {reg}")

        patterns = [
            rf"xor {reg}, {reg}",
            rf"sub {reg}, {reg}",
            rf"mov {reg}, 0x0+\b",  # mov rax, 0
            rf"and {reg}, 0x0+\b",  # and rax, 0
        ]

        results = []

        for gadget in self._gadgets:
            for pattern in patterns:
                if matches := gadget.pattern_match([pattern]):
                    for match in matches:
                        matched_instruction = match.group(0)

                        if matched_instruction not in gadget.instructions:
                            continue

                        matched_index = gadget.instructions.index(matched_instruction)

                        preceding_instructions = gadget.instructions[:matched_index]
                        remaining_instructions = gadget.instructions[matched_index + 1:]

                        modified_before = gadget.is_register_modified(reg, preceding_instructions)
                        modified_after = gadget.is_register_modified(reg, remaining_instructions)

                        if not modified_before and not modified_after:
                            results.append(gadget)
                            break

        return results

    @requires_arg
    def negate_register(self, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets that negate a register.

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """
        return self._find_unary_transform("neg", reg)

    @requires_arg
    def invert_register(self, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets that invert a register.

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """
        return self._find_unary_transform("not", reg)

    def _find_unary_transform(self, operation: str, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets containing an exact unary register operation.

        Args:
            operation: Unary operation mnemonic to find.
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """
        print(f"[*] Finding gadgets that {operation} {reg}")
        results = []
        pattern = rf"{operation} {re.escape(reg)}"
        for gadget in self._gadgets:
            if not registers.is_register(reg, gadget.arch):
                continue
            for match in gadget.pattern_match(pattern):
                if match.group(0) in gadget.instructions:
                    results.append(gadget)
                    break
        return results

    @requires_arg
    def increment_register(self, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets that increment a register (e.g., inc rax OR add rax, <non-zero>).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding gadgets that increment {reg}")

        patterns = [
            rf"inc {reg}",
            rf"add {reg}, (0x[0-9a-fA-F]+)",  # Capture hex value
            rf"add {reg}, ([1-9][0-9]*)",      # Capture non-zero decimal
            rf"sub {reg}, (-0x[0-9a-fA-F]+)",  # Negative hex (rarely used)
            rf"lea {reg}, \[{reg}\+(0x[0-9a-fA-F]+)\]",  # Capture offset
        ]

        results = []

        for gadget in self._gadgets:
            for pattern in patterns:
                if matches := gadget.pattern_match([pattern]):
                    for match in matches:
                        matched_instruction = match.group(0)

                        if matched_instruction not in gadget.instructions:
                            continue

                        # Check if there's a captured immediate value
                        if len(match.groups()) > 0 and match.group(1):
                            imm_str = match.group(1)

                            # Parse the immediate value
                            if imm_str.startswith("0x"):
                                imm_value = int(imm_str, 16)
                            elif imm_str.startswith("-0x"):
                                imm_value = int(imm_str, 16)  # Will be negative
                            else:
                                imm_value = int(imm_str, 10)

                            # Skip if immediate is zero (no-op)
                            if imm_value == 0:
                                continue

                        matched_index = gadget.instructions.index(matched_instruction)

                        preceding_instructions = gadget.instructions[:matched_index]
                        remaining_instructions = gadget.instructions[matched_index + 1:]

                        modified_before = gadget.is_register_modified(reg, preceding_instructions)
                        modified_after = gadget.is_register_modified(reg, remaining_instructions)

                        if not modified_before and not modified_after:
                            results.append(gadget)
                            break

        return results

    @requires_arg
    def decrement_register(self, reg: str) -> list[gadgets.Gadget]:
        """Find gadgets that decrement a register (e.g., dec rax OR sub rax, <non-zero>).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding gadgets that decrement {reg}")

        patterns = [
            rf"dec {reg}",
            rf"sub {reg}, (0x[0-9a-fA-F]+)",    # Capture hex value
            rf"sub {reg}, ([1-9][0-9]*)",        # Capture non-zero decimal
            rf"add {reg}, (-0x[0-9a-fA-F]+)",    # Negative hex
            rf"lea {reg}, \[{reg}\-(0x[0-9a-fA-F]+)\]",  # Capture offset
        ]

        results = []

        for gadget in self._gadgets:
            for pattern in patterns:
                if matches := gadget.pattern_match([pattern]):
                    for match in matches:
                        matched_instruction = match.group(0)

                        if matched_instruction not in gadget.instructions:
                            continue

                        # Check if there's a captured immediate value
                        if len(match.groups()) > 0 and match.group(1):
                            imm_str = match.group(1)

                            # Parse the immediate value
                            if imm_str.startswith("0x"):
                                imm_value = int(imm_str, 16)
                            elif imm_str.startswith("-0x"):
                                imm_value = int(imm_str, 16)
                            else:
                                imm_value = int(imm_str, 10)

                            # Skip if immediate is zero (no-op)
                            if imm_value == 0:
                                continue

                        matched_index = gadget.instructions.index(matched_instruction)

                        preceding_instructions = gadget.instructions[:matched_index]
                        remaining_instructions = gadget.instructions[matched_index + 1:]

                        modified_before = gadget.is_register_modified(reg, preceding_instructions)
                        modified_after = gadget.is_register_modified(reg, remaining_instructions)

                        if not modified_before and not modified_after:
                            results.append(gadget)
                            break

        return results

    @requires_arg
    def add_to_register(self, args: str | None = None) -> list[gadgets.Gadget]:
        """Add register to another register (e.g., add rax rsi OR add rax for any).

        Args:
            args: Destination register and optional register or immediate source.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not args:
            print("[!] Usage: add <register> [other_register]")
            print("\tExample: add rax rsi  (finds add rax, rsi AND add rsi, rax)")
            print("\tExample: add rax      (finds any add with rax)")
            print("\tNote: For immediates, use 'inc' command")
            return []

        parts = args.split()
        reg = parts[0].strip()
        other_reg = parts[1].strip() if len(parts) > 1 else None

        if other_reg:
            # Validate other is a register, not an immediate
            if other_reg.startswith("0x") or other_reg.isdigit():
                print(f"[!] Source '{other_reg}' is an immediate value")
                print("[i] Use 'inc' for adding immediates (e.g., inc rax)")
                return []

            # Find both directions: add rax, rsi AND add rsi, rax
            print(f"[*] Finding gadgets that add {reg} and {other_reg}")
            patterns = [
                rf"add {reg}, {other_reg}",      # add rax, rsi
                rf"add {other_reg}, {reg}",      # add rsi, rax
            ]
        else:
            # Any register with reg (either as dest or source)
            print(f"[*] Finding gadgets that add any register with {reg}")
            patterns = [
                rf"add {reg}, (\w+)",      # add rax, <any>
                rf"add (\w+), {reg}",      # add <any>, rax
            ]

        results = []
        seen = set()  # Avoid duplicates

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    if matched_instruction not in gadget.instructions:
                        continue

                    # Avoid duplicates
                    gadget_key = (gadget.address, gadget.module)
                    if gadget_key in seen:
                        continue

                    # If no specific other_reg, validate it's a register (not immediate)
                    if not other_reg and len(match.groups()) > 0:
                        candidate = match.group(1)
                        # Skip if it's an immediate value
                        if candidate.startswith("0x") or candidate.isdigit():
                            continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    # Parse the add instruction: add dest, source
                    parts = matched_instruction.split(',')
                    dest_register = parts[0].strip().split()[-1].strip()  # Register before comma
                    source_register = parts[1].strip() if len(parts) > 1 else None  # Register after comma

                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    # Check destination register (modified by add)
                    dest_modified_before = gadget.is_register_modified(dest_register, preceding_instructions)
                    dest_modified_after = gadget.is_register_modified(dest_register, remaining_instructions)

                    # Check if source register is modified BEFORE the add
                    source_modified_before = False
                    if source_register and registers.is_register(source_register, arch=gadget.arch):
                        source_modified_before = gadget.is_register_modified(source_register, preceding_instructions)

                    # Accept only if:
                    # - Destination NOT modified before or after
                    # - Source NOT modified before the add
                    if not dest_modified_before and not dest_modified_after and not source_modified_before:
                        results.append(gadget)
                        seen.add(gadget_key)
                        break

        return results

    @requires_arg
    def sub_from_register(self, args: str | None = None) -> list[gadgets.Gadget]:
        """Subtract register from another register (e.g., sub rax rsi OR sub rax for any).

        Args:
            args: Destination register and optional register or immediate source.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not args:
            print("[!] Usage: sub <register> [other_register]")
            print("\tExample: sub rax rsi  (finds sub rax, rsi AND sub rsi, rax)")
            print("\tExample: sub rax      (finds any sub with rax)")
            print("\tNote: For immediates, use 'dec' command")
            return []

        parts = args.split()
        reg = parts[0].strip()
        other_reg = parts[1].strip() if len(parts) > 1 else None

        if other_reg:
            # Validate other is a register, not an immediate
            if other_reg.startswith("0x") or other_reg.isdigit():
                print(f"[!] Source '{other_reg}' is an immediate value")
                print("[i] Use 'dec' for subtracting immediates (e.g., dec rax)")
                return []

            # Find both directions: sub rax, rsi AND sub rsi, rax
            print(f"[*] Finding gadgets that subtract {reg} and {other_reg}")
            patterns = [
                rf"sub {reg}, {other_reg}",      # sub rax, rsi
                rf"sub {other_reg}, {reg}",      # sub rsi, rax
            ]
        else:
            # Any register with reg (either as dest or source)
            print(f"[*] Finding gadgets that subtract any register with {reg}")
            patterns = [
                rf"sub {reg}, (\w+)",      # sub rax, <any>
                rf"sub (\w+), {reg}",      # sub <any>, rax
            ]

        results = []
        seen = set()  # Avoid duplicates

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    if matched_instruction not in gadget.instructions:
                        continue

                    # Avoid duplicates
                    gadget_key = (gadget.address, gadget.module)
                    if gadget_key in seen:
                        continue

                    # If no specific other_reg, validate it's a register (not immediate)
                    if not other_reg and len(match.groups()) > 0:
                        candidate = match.group(1)
                        # Skip if it's an immediate value
                        if candidate.startswith("0x") or candidate.isdigit():
                            continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    # Parse the sub instruction: sub dest, source
                    parts = matched_instruction.split(',')
                    dest_register = parts[0].strip().split()[-1].strip()  # Register before comma
                    source_register = parts[1].strip() if len(parts) > 1 else None  # Register after comma

                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    # Check BOTH registers
                    dest_modified_before = gadget.is_register_modified(dest_register, preceding_instructions)
                    dest_modified_after = gadget.is_register_modified(dest_register, remaining_instructions)

                    # Check if source register is modified BEFORE the sub
                    source_modified_before = False
                    if source_register and registers.is_register(source_register, arch=gadget.arch):
                        source_modified_before = gadget.is_register_modified(source_register, preceding_instructions)

                    # Accept only if:
                    # - Destination NOT modified before or after
                    # - Source NOT modified before the sub
                    if not dest_modified_before and not dest_modified_after and not source_modified_before:
                        results.append(gadget)
                        seen.add(gadget_key)
                        break

        return results

    # ──────────────────────────────────────────────────────────────────
    #  Memory Operations: read, write, writebyte, add/sub/inc/dec mem
    # ──────────────────────────────────────────────────────────────────

    @requires_arg
    def dereference_register(self, reg: str) -> list[gadgets.Gadget]:
        """Read from memory (e.g., read rbx finds mov rax, [rbx]).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding gadgets that read from memory pointed by {reg}")

        results = []

        address = rf"\[\s*{re.escape(reg)}(?:\s*[+\-]\s*(?:0x[0-9a-f]+|\d+))?\s*\]"
        patterns = [
            rf"(?:mov|movsx|movsxd|movzx|xchg) (\w+), (?:\w+ )?(?:ptr )?{address}",
            rf"xchg (?:\w+ )?(?:ptr )?{address}, (\w+)",
        ]

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)
                    matched_reg = match.group(1)

                    if not registers.is_register(reg, gadget.arch) or not registers.is_register(matched_reg, gadget.arch):
                        continue

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1 :]

                    if (
                        not gadget.is_register_modified(reg, preceding_instructions)
                        and not gadget.is_register_modified(matched_reg, remaining_instructions)
                    ):
                        results.append(gadget)

        return results

    @requires_arg
    def write_register_to_memory(self, reg: str | None = None) -> list[gadgets.Gadget]:
        """Write register to memory (e.g., write rcx finds mov [<any>], rcx).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not reg:
            print("[!] Usage: write <source_register>")
            print("    Example: write rcx  (finds mov [rax], rcx)")
            return []

        print(f"[*] Finding gadgets that write {reg} to memory")

        results = []

        # Matches: mov [reg], rcx / mov qword [reg], rcx / mov qword ptr [reg], rcx
        # Also matches with offsets: mov [reg+0x10], rcx
        pattern = rf"mov\s+(?:\w+\s+)?(?:ptr\s+)?\[(\w+)(?:\s*[+\-]\s*0x[0-9a-fA-F]+)?\],\s*{reg}"

        for gadget in self._gadgets:
            if matches := gadget.pattern_match([pattern]):
                for match in matches:
                    matched_instruction = match.group(0)
                    ptr_reg = match.group(1)  # The pointer register (rax, rbx, etc.)

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    if (
                        registers.is_register(ptr_reg, gadget.arch)
                        and registers.is_register(reg, gadget.arch)
                        and not gadget.is_register_modified(ptr_reg, preceding_instructions)
                        and not gadget.is_register_modified(reg, preceding_instructions)
                        and not gadget.is_register_modified(ptr_reg, remaining_instructions)
                    ):
                        results.append(gadget)
                        break

        return results

    @requires_arg
    def write_to_register(self, reg: str | None = None) -> list[gadgets.Gadget]:
        """Write to memory pointed by register (e.g., writeto rax finds mov [rax], <any>).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not reg:
            print("[!] Usage: writeptr <pointer_register>")
            print("    Example: writeptr rax  (finds mov [rax], rcx)")
            return []

        print(f"[*] Finding gadgets that write to memory pointed by {reg}")

        results = []

        # Matches: mov [rax], <any> / mov qword [rax], <any> / mov [rax+0x10], <any>
        patterns = [
            rf"mov\s+(?:\w+\s+)?(?:ptr\s+)?\[{reg}\],\s*(\w+)",                    # mov [rax], rcx
            rf"mov\s+(?:\w+\s+)?(?:ptr\s+)?\[{reg}\s*[+\-]\s*0x[0-9a-fA-F]+\],\s*(\w+)"  # mov [rax+0x10], rcx
        ]

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)
                    source_reg = match.group(1)  # The source register being written

                    # Validate it's actually a register (not an immediate like 0x0)
                    if not registers.is_register(source_reg, arch=gadget.arch):
                        continue

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    if (
                        not gadget.is_register_modified(reg, preceding_instructions)
                        and not gadget.is_register_modified(reg, remaining_instructions)
                    ):
                        results.append(gadget)
                        break

        return results

    @requires_arg
    def write_byte(self, args: str | None = None) -> list[gadgets.Gadget]:
        """Write byte to memory pointer (e.g., writebyte rax finds mov byte [rax], <any>).

        Args:
            args: Pointer register and optional byte source.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not args:
            print("[!] Usage: writebyte <pointer_register>")
            print("\tExample: writebyte rax  (finds mov byte [rax], cl)")
            return []

        reg = args.strip()
        print(f"[*] Finding gadgets that write a byte to [{reg}]")

        # Matches: mov byte [rax], cl / mov byte ptr [rax], 0x00 / mov byte [rax], al
        pattern = rf"mov\s+byte\s+(?:ptr\s+)?\[{reg}\],\s*(\w+)"

        results = []
        for gadget in self._gadgets:
            if matches := gadget.pattern_match([pattern]):
                for match in matches:
                    matched_instruction = match.group(0)
                    source = match.group(1)  # Could be register (cl) or immediate (0x00)

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)
                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    if (
                        not gadget.is_register_modified(reg, preceding_instructions)
                        and not gadget.is_register_modified(reg, remaining_instructions)
                    ):
                        results.append(gadget)
                        break

        return results

    @requires_arg
    def write_immediate_to_memory(self, args: str) -> list[gadgets.Gadget]:
        """Write an immediate value to memory through a register.

        Args:
            args: Pointer register and optional immediate value.

        Returns:
            Matching gadgets in active catalog order.
        """
        parts = args.split(maxsplit=1)
        ptr_reg = parts[0]
        expected = parts[1] if len(parts) > 1 else None
        if expected is not None:
            try:
                expected_value = int(expected, 0)
            except ValueError:
                print("[!] Usage: writeimm <pointer_register> [immediate]")
                return []
        else:
            expected_value = None

        print(f"[*] Finding immediate writes through {ptr_reg}")
        address = rf"\[\s*{re.escape(ptr_reg)}(?:\s*[+\-]\s*(?:0x[0-9a-f]+|\d+))?\s*\]"
        pattern = rf"mov\s+(?:\w+\s+)?(?:ptr\s+)?{address},\s*(-?0x[0-9a-f]+|-?\d+)"
        results = []
        for gadget in self._gadgets:
            if not registers.is_register(ptr_reg, gadget.arch):
                continue
            for match in gadget.pattern_match(pattern):
                if match.group(0) not in gadget.instructions:
                    continue
                if expected_value is not None and int(match.group(1), 0) != expected_value:
                    continue
                index = gadget.instructions.index(match.group(0))
                if (
                    not gadget.is_register_modified(ptr_reg, gadget.instructions[:index])
                    and not gadget.is_register_modified(ptr_reg, gadget.instructions[index + 1:])
                ):
                    results.append(gadget)
                    break
        return results

    @requires_arg
    def add_to_memory(self, args: str | None = None) -> list[gadgets.Gadget]:
        """Add to value in memory (e.g., addmem rax rcx OR addmem rax for any register).

        Args:
            args: Pointer register and optional source constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not args:
            print("[!] Usage: addmem <pointer_register> [source_register]")
            print("\tExample: addmem rax rcx  (finds add [rax], rcx)")
            print("\tExample: addmem rax      (finds any add [rax], <reg>)")
            print("\tNote: For increment by constant, use 'incmem' command")
            return []

        parts = args.split()
        ptr_reg = parts[0].strip()
        source_reg = parts[1].strip() if len(parts) > 1 else None

        if source_reg:
            # Validate source is a register, not an immediate
            if source_reg.startswith("0x") or source_reg.isdigit():
                print(f"[!] Source '{source_reg}' is an immediate value")
                print("[i] Use 'incmem' for adding constants (e.g., incmem rax)")
                return []

            print(f"[*] Finding gadgets that add {source_reg} to [{ptr_reg}]")
            patterns = [
                rf"add\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
                rf"add\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
                rf"add\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
                rf"add\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
            ]
        else:
            # Any REGISTER source (NOT immediates)
            print(f"[*] Finding gadgets that add any register to [{ptr_reg}]")
            patterns = [
                rf"add\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
                rf"add\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
                rf"add\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
                rf"add\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
            ]

        results = []
        seen = set()

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    if matched_instruction not in gadget.instructions:
                        continue

                    gadget_key = (gadget.address, gadget.module)
                    if gadget_key in seen:
                        continue

                    # If no specific source_reg, validate captured source is a REGISTER
                    if not source_reg and len(match.groups()) > 0:
                        candidate = match.group(1)

                        # Skip if it's an immediate value (0x02, 123, etc.)
                        if candidate.startswith("0x") or candidate.isdigit():
                            continue

                        # Verify it's actually a valid register
                        if not registers.is_register(candidate, arch=gadget.arch):
                            continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    # Check pointer register not modified before or after
                    ptr_modified_before = gadget.is_register_modified(ptr_reg, preceding_instructions)
                    ptr_modified_after = gadget.is_register_modified(ptr_reg, remaining_instructions)

                    if not ptr_modified_before and not ptr_modified_after:
                        results.append(gadget)
                        seen.add(gadget_key)
                        break

        return results

    @requires_arg
    def sub_from_memory(self, args: str | None = None) -> list[gadgets.Gadget]:
        """Subtract from value in memory (e.g., submem rax rcx OR submem rax for any register).

        Args:
            args: Pointer register and optional source constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not args:
            print("[!] Usage: submem <pointer_register> [source_register]")
            print("\tExample: submem rax rcx  (finds sub [rax], rcx)")
            print("\tExample: submem rax      (finds any sub [rax], <reg>)")
            print("\tNote: For decrement by constant, use 'decmem' command")
            return []

        parts = args.split()
        ptr_reg = parts[0].strip()
        source_reg = parts[1].strip() if len(parts) > 1 else None

        if source_reg:
            # Validate source is a register, not an immediate
            if source_reg.startswith("0x") or source_reg.isdigit():
                print(f"[!] Source '{source_reg}' is an immediate value")
                print("[i] Use 'decmem' for subtracting constants (e.g., decmem rax)")
                return []

            print(f"[*] Finding gadgets that subtract {source_reg} from [{ptr_reg}]")
            patterns = [
                rf"sub\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
                rf"sub\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
                rf"sub\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
                rf"sub\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*{source_reg}",
            ]
        else:
            # Any REGISTER source (NOT immediates)
            print(f"[*] Finding gadgets that subtract any register from [{ptr_reg}]")
            patterns = [
                rf"sub\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
                rf"sub\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
                rf"sub\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
                rf"sub\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(\w+)",
            ]

        results = []
        seen = set()

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    if matched_instruction not in gadget.instructions:
                        continue

                    gadget_key = (gadget.address, gadget.module)
                    if gadget_key in seen:
                        continue

                    # If no specific source_reg, validate captured source is a REGISTER
                    if not source_reg and len(match.groups()) > 0:
                        candidate = match.group(1)

                        # Skip if it's an immediate value
                        if candidate.startswith("0x") or candidate.isdigit():
                            continue

                        # Verify it's actually a valid register
                        if not registers.is_register(candidate, arch=gadget.arch):
                            continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    ptr_modified_before = gadget.is_register_modified(ptr_reg, preceding_instructions)
                    ptr_modified_after = gadget.is_register_modified(ptr_reg, remaining_instructions)

                    if not ptr_modified_before and not ptr_modified_after:
                        results.append(gadget)
                        seen.add(gadget_key)
                        break

        return results

    @requires_arg
    def increment_memory(self, ptr_reg: str) -> list[gadgets.Gadget]:
        """Increment value in memory (e.g., incmem rax finds inc [rax] OR add [rax], <non-zero>).

        Args:
            ptr_reg: Register that must address modified memory.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding gadgets that increment [{ptr_reg}]")

        patterns = [
            # inc instruction
            rf"inc\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\]",
            rf"inc\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\]",
            rf"inc\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\]",
            rf"inc\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\]",

            # add with immediate (hex) - captures the value
            rf"add\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",
            rf"add\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",
            rf"add\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",
            rf"add\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",

            # add with immediate (decimal) - captures the value
            rf"add\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
            rf"add\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
            rf"add\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
            rf"add\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
        ]

        results = []
        seen = set()

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    if matched_instruction not in gadget.instructions:
                        continue

                    gadget_key = (gadget.address, gadget.module)
                    if gadget_key in seen:
                        continue

                    # Check if there's a captured immediate value
                    if len(match.groups()) > 0 and match.group(1):
                        imm_str = match.group(1)

                        # Parse the immediate value
                        if imm_str.startswith("0x"):
                            imm_value = int(imm_str, 16)
                        else:
                            imm_value = int(imm_str, 10)

                        # Skip if immediate is zero (no-op)
                        if imm_value == 0:
                            continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    ptr_modified_before = gadget.is_register_modified(ptr_reg, preceding_instructions)
                    ptr_modified_after = gadget.is_register_modified(ptr_reg, remaining_instructions)

                    if not ptr_modified_before and not ptr_modified_after:
                        results.append(gadget)
                        seen.add(gadget_key)
                        break

        return results

    @requires_arg
    def decrement_memory(self, ptr_reg: str) -> list[gadgets.Gadget]:
        """Decrement value in memory (e.g., decmem rax finds dec [rax] OR sub [rax], <non-zero>).

        Args:
            ptr_reg: Register that must address modified memory.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding gadgets that decrement [{ptr_reg}]")

        patterns = [
            # dec instruction
            rf"dec\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\]",
            rf"dec\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\]",
            rf"dec\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\]",
            rf"dec\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\]",

            # sub with immediate (hex) - captures the value
            rf"sub\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",
            rf"sub\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",
            rf"sub\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",
            rf"sub\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*(0x[0-9a-fA-F]+)",

            # sub with immediate (decimal) - captures the value
            rf"sub\s+(?:qword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
            rf"sub\s+(?:dword\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
            rf"sub\s+(?:word\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
            rf"sub\s+(?:byte\s+)?(?:ptr\s+)?\[{ptr_reg}\],\s*([0-9]+)",
        ]

        results = []
        seen = set()

        for gadget in self._gadgets:
            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    if matched_instruction not in gadget.instructions:
                        continue

                    gadget_key = (gadget.address, gadget.module)
                    if gadget_key in seen:
                        continue

                    # Check if there's a captured immediate value
                    if len(match.groups()) > 0 and match.group(1):
                        imm_str = match.group(1)

                        # Parse the immediate value
                        if imm_str.startswith("0x"):
                            imm_value = int(imm_str, 16)
                        else:
                            imm_value = int(imm_str, 10)

                        # Skip if immediate is zero (no-op)
                        if imm_value == 0:
                            continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    preceding_instructions = gadget.instructions[:matched_index]
                    remaining_instructions = gadget.instructions[matched_index + 1:]

                    ptr_modified_before = gadget.is_register_modified(ptr_reg, preceding_instructions)
                    ptr_modified_after = gadget.is_register_modified(ptr_reg, remaining_instructions)

                    if not ptr_modified_before and not ptr_modified_after:
                        results.append(gadget)
                        seen.add(gadget_key)
                        break

        return results

    # ──────────────────────────────────────────────────────────────────
    #  Stack Operations: push, pop, ppr, pivot
    # ──────────────────────────────────────────────────────────────────

    @requires_arg
    def push_register(self, reg: str) -> list[gadgets.Gadget]:
        """This method finds gadgets that push a register onto the stack without any other pop following.

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        results = []

        print(f"[*] Finding gadgets that push {reg} onto the stack")

        patterns = [rf"push ({reg})"]

        for gadget in self._gadgets:

            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    # Take only the instructions AFTER the matched one
                    remaining_instructions = gadget.instructions[matched_index + 1 :]

                    if "pop" not in " ; ".join(remaining_instructions):
                        results.append(gadget)

        return results

    @requires_arg
    def pop_to_register(self, reg: str) -> list[gadgets.Gadget]:
        """This method finds gadgets that load a value from the stack into a specified register, typically through the pop instruction.

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        results = []

        print(f"[*] Finding gadgets that pop onto {reg}")

        patterns = [rf"pop ({reg})", rf"mov ({reg}), \[(?:esp|rsp)\]"]

        for gadget in self._gadgets:

            if matches := gadget.pattern_match(patterns):
                for match in matches:
                    matched_instruction = match.group(0)
                    matched_reg = match.group(1)  # Destination register from the regex

                    if matched_instruction not in gadget.instructions:
                        continue

                    matched_index = gadget.instructions.index(matched_instruction)

                    # Take only the instructions AFTER the matched one
                    remaining_instructions = gadget.instructions[matched_index + 1 :]

                    # Check if the register is modified in the remaining instructions
                    if not gadget.is_register_modified(
                        matched_reg, remaining_instructions
                    ):
                        results.append(gadget)

        return results

    def push_all(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find PUSHAD/PUSHAL gadgets.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding PUSHAD/PUSHAL gadgets")
        return [
            gadget for gadget in self._gadgets
            if any(instruction in {"pushad", "pushal"} for instruction in gadget.instructions)
        ]

    def pop_all(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find POPAD/POPAL gadgets.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding POPAD/POPAL gadgets")
        return [
            gadget for gadget in self._gadgets
            if any(instruction in {"popad", "popal"} for instruction in gadget.instructions)
        ]

    def find_ppr(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find gadgets with pop-pop-ret sequences (e.g., pop eax ; pop ebx ; ret).

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding gadgets with pop-pop-ret sequences")

        # Define the pattern for pop-pop-ret gadgets
        pattern = r"pop \w+ ; pop \w+ ; ret"

        # Filter gadgets based on the regex pattern
        return [g for g in self._gadgets if re.search(pattern, g.raw, re.IGNORECASE)]

    def stack_pivot(self, args: str | None = None) -> list[gadgets.Gadget]:
        """Find stack pivot gadgets (e.g., 'pivot' for all, 'pivot reg' for register-based, 'pivot imm' for immediate values).

        Args:
            args: Optional ``reg``, ``imm``, or specific register pivot selector.

        Returns:
            Matching gadgets in active catalog order.
        """

        results = []
        mode = args.strip().lower() if args else "all"

        if mode not in ["all", "reg", "imm"]:
            print("[!] Usage: pivot [all|reg|imm]")
            print("\tall - Find all stack pivot gadgets (default)")
            print("\treg - Find register-based pivots (mov esp, <reg>, leave)")
            print("\timm - Find immediate value pivots (mov esp, 0x########)")
            return []

        print(f"[*] Finding stack pivot gadgets (mode: {mode})")

        for gadget in self._gadgets:
            arch = gadget.arch

            # Clean split - strip whitespace AND trailing semicolons
            instructions = [i.strip().rstrip(';').strip() for i in gadget.raw.split(" ; ") if i.strip()]

            # Only accept gadgets ending in ret/retn/iretq
            last_instr = instructions[-1].strip().lower()
            if not (last_instr == 'ret' or last_instr.startswith('retn') or last_instr == 'iretq'):
                continue

            # Register-based pivots (including leave)
            if mode in ["all", "reg"]:
                stack_regs = ["rsp", "esp"] if arch == 'x64' else ["esp"]

                # Check for leave instruction (equivalent to mov esp, ebp ; pop ebp)
                if "leave" in [i.strip().lower() for i in instructions[:-1]]:
                    results.append(gadget)
                    continue

                # Check for mov/xchg register-based pivots
                found = False
                for stack_reg in stack_regs:
                    if found:
                        break

                    reg_patterns = [
                        rf"mov {stack_reg}, (\w+)",
                        rf"xchg {stack_reg}, (\w+)",
                        rf"xchg (\w+), {stack_reg}",
                        rf"lea {stack_reg}, \[(\w+)",
                    ]

                    for i, instr in enumerate(instructions[:-1]):
                        if found:
                            break
                        for pattern in reg_patterns:
                            if match := re.search(pattern, instr.strip(), re.IGNORECASE):
                                source_reg = match.group(1)

                                if (
                                    registers.is_register(source_reg, arch=arch)
                                    and registers.canonical_register(source_reg, arch)
                                    != registers.canonical_register(stack_reg, arch)
                                    and not gadget.is_register_modified(source_reg, instructions[:i])
                                ):
                                    remaining = instructions[i+1:-1]

                                    clobbered = any(
                                        re.search(rf"mov (?:rsp|esp),", rem, re.IGNORECASE) or
                                        re.search(rf"xchg (?:rsp|esp),", rem, re.IGNORECASE) or
                                        re.search(rf"lea (?:rsp|esp),", rem, re.IGNORECASE)
                                        for rem in remaining
                                    )

                                    if not clobbered:
                                        results.append(gadget)
                                        found = True
                                        break

            # Immediate value pivots (absolute mov and relative add/sub)
            if mode in ["all", "imm"]:
                imm_patterns = []
                if arch == 'x64':
                    imm_patterns = [
                        rf"mov rsp, (0x[0-9a-fA-F]+)",
                        rf"mov esp, (0x[0-9a-fA-F]+)",
                        rf"add rsp, (0x[0-9a-fA-F]+)",
                        rf"add esp, (0x[0-9a-fA-F]+)",
                        rf"sub rsp, (0x[0-9a-fA-F]+)",
                        rf"sub esp, (0x[0-9a-fA-F]+)",
                    ]
                else:
                    imm_patterns = [
                        rf"mov esp, (0x[0-9a-fA-F]+)",
                        rf"add esp, (0x[0-9a-fA-F]+)",
                        rf"sub esp, (0x[0-9a-fA-F]+)",
                    ]

                for i, instr in enumerate(instructions[:-1]):
                    for pattern in imm_patterns:
                        if match := re.search(pattern, instr.strip(), re.IGNORECASE):
                            imm_str = match.group(1)
                            imm_value = int(imm_str, 16)

                            # Determine if it's a relative pivot (add/sub) or absolute (mov)
                            is_relative = "add " in instr.lower() or "sub " in instr.lower()

                            is_reasonable = False
                            if is_relative:
                                # add/sub esp: filter trivial stack cleanups, keep real pivots
                                is_reasonable = (imm_value >= 0x100)
                            elif arch == 'x64':
                                is_reasonable = (imm_value <= 0xFFFFFFFF)
                            else:
                                is_reasonable = (imm_value >= 0x00010000)

                            if is_reasonable:
                                remaining = instructions[i+1:-1]

                                clobbered = any(
                                    re.search(rf"mov (?:rsp|esp),", rem, re.IGNORECASE) or
                                    re.search(rf"xchg (?:rsp|esp),", rem, re.IGNORECASE) or
                                    re.search(rf"lea (?:rsp|esp),", rem, re.IGNORECASE)
                                    for rem in remaining
                                )

                                if not clobbered:
                                    results.append(gadget)
                                    break

        return results

    def find_stack_address(self, reg: str | None = None) -> list[gadgets.Gadget]:
        """Find gadgets that leave a stack address in a register (e.g., lea rcx, [rsp+0x20]).

        Args:
            reg: Optional destination register.

        Returns:
            Matching gadgets in active catalog order.
        """
        print(f"[*] Finding gadgets that put a stack address into {reg or 'any register'}")
        patterns = [
            r"lea (\w+), (?:\w+ )?(?:ptr )?\[(?:rsp|esp)(?:\s*[+\-]\s*(?:0x[0-9a-f]+|\d+))?\]",
            r"mov (\w+), (?:rsp|esp)",
        ]
        results = []
        for gadget in self._gadgets:
            arch = gadget.arch
            if reg and not registers.is_register(reg, arch):
                continue
            stack = {registers.canonical_register("esp", arch), registers.canonical_register("rsp", arch)}
            for index, instruction in enumerate(gadget.instructions):
                destination = None
                for pattern in patterns:
                    if match := re.fullmatch(pattern, instruction):
                        destination = match.group(1)
                if instruction in {"push esp", "push rsp"}:
                    following = gadget.instructions[index + 1:]
                    popped = next(
                        (item for item in following if item.startswith(("pop ", "push "))),
                        "",
                    )
                    if popped.startswith("pop "):
                        destination = popped.split(maxsplit=1)[1]
                        index = gadget.instructions.index(popped, index + 1)
                if (
                    destination is None
                    or not registers.is_register(destination, arch)
                    or registers.canonical_register(destination, arch) in stack
                    or (reg and registers.canonical_register(reg, arch) != registers.canonical_register(destination, arch))
                    or gadget.is_register_modified(destination, gadget.instructions[index + 1:])
                ):
                    continue
                results.append(gadget)
                break
        return results

    # ──────────────────────────────────────────────────────────────────
    #  Control Flow: jump, call, transition, syscall, loadcr, nop
    # ──────────────────────────────────────────────────────────────────

    @requires_arg
    def find_jump_gadgets(self, reg: str) -> list[gadgets.Gadget]:
        """Find jump-related gadgets (e.g., jmp esp, call esp, jmp [esp+0x10], etc.).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """
        print(f"[*] Finding jump-related gadgets to {reg}")
        return self._find_indirect_transfers(reg, {"call", "jmp"})

    @requires_arg
    def indirect_call(self, reg: str) -> list[gadgets.Gadget]:
        """Indirect call gadgets (e.g., call rax, call [rbx+0x10]).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        print(f"[*] Finding indirect call gadgets for {reg}")
        return self._find_indirect_transfers(reg, {"call"})

    def _find_indirect_transfers(self, reg: str, operations: set[str]) -> list[gadgets.Gadget]:
        """Find indirect transfers whose target register survives to dispatch.

        Args:
            reg: Register name, optionally followed by a query constraint.
            operations: Permitted indirect-control-transfer mnemonics.

        Returns:
            Matching indirect-transfer gadgets whose target survives dispatch.
        """
        results = []
        for gadget in self._gadgets:
            if not registers.is_register(reg, gadget.arch):
                continue
            target = registers.canonical_register(reg, gadget.arch)
            for index, instruction in enumerate(gadget.instructions):
                mnemonic, _, operand = instruction.partition(" ")
                if mnemonic not in operations:
                    continue
                target_registers = {
                    registers.canonical_register(candidate, gadget.arch)
                    for candidate in re.findall(r"\b[a-z][a-z0-9]*\b", operand)
                    if registers.is_register(candidate, gadget.arch)
                }
                if target in target_registers and not gadget.is_register_modified(reg, gadget.instructions[:index]):
                    results.append(gadget)
                    break
        return results

    def find_return(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find pure RET/RETN gadgets.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding pure RET/RETN gadgets")
        return [
            gadget for gadget in self._gadgets
            if len(gadget.instructions) == 1
            and re.fullmatch(r"retn?(?:\s+0x[0-9a-f]+)?", gadget.instructions[0])
        ]

    # https://www.felixcloutier.com/x86/iret:iretd:iretq
    def find_ktouser(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find kernel->user transition gadgets (swapgs ; iretq).

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding kernel->user transition gadgets (swapgs ; iretq)")

        patterns = [
            r"swapgs\s*;\s*iretq",
            r"swapgs\s*;\s*iret",
        ]

        return [g for g in self._gadgets if any(re.search(p, g.raw, re.IGNORECASE) for p in patterns)]

    def find_syscall(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find syscall/sysenter gadgets for usermode transitions.

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding syscall/sysenter gadgets")

        # Match syscall and sysenter instructions
        # syscall is x64, sysenter is x86
        patterns = [
            r"\bsyscall\b",     # syscall ; ret (x64)
            r"\bsysenter\b",    # sysenter ; ret (x86)
            r"\bsysret\b",      # sysret (return from syscall)
            r"\bsysexit\b",     # sysexit (return from sysenter)
        ]

        return [g for g in self._gadgets if any(re.search(p, g.raw, re.IGNORECASE) for p in patterns)]

    def load_cr(self, reg: str | None = None) -> list[gadgets.Gadget]:
        """Find gadgets that load control registers (e.g., loadcr rcx finds mov cr4, rcx).

        Args:
            reg: Register name, optionally followed by a query constraint.

        Returns:
            Matching gadgets in active catalog order.
        """

        if not reg:
            print("[!] Usage: loadcr <source_register>")
            print("\tExample: loadcr rcx  (finds mov cr4, rcx)")
            print("\tUse: SMEP/SMAP bypass, write protection disable")
            return []

        print(f"[*] Finding gadgets that load control registers from {reg}")

        # x64 uses full register names (rcx), x86 uses 32-bit (ecx)
        # CR registers are the same across architectures
        patterns = [
            rf"mov cr0, {reg}",
            rf"mov cr2, {reg}",
            rf"mov cr3, {reg}",
            rf"mov cr4, {reg}",
            rf"mov cr8, {reg}",   # x64 only, but pattern still safe for x86
        ]

        results = []
        for gadget in self._gadgets:
            if not registers.is_register(reg, gadget.arch):
                continue
            for pattern in patterns:
                for match in gadget.pattern_match(pattern):
                    if match.group(0) not in gadget.instructions:
                        continue
                    index = gadget.instructions.index(match.group(0))
                    if not gadget.is_register_modified(reg, gadget.instructions[:index]):
                        results.append(gadget)
                        break
                else:
                    continue
                break

        return results

    def find_nop(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find TRUE NOP sequences (single-byte NOPs only, no stack manipulation).

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding true NOP sequences")

        results = []

        for gadget in self._gadgets:
            # Clean split
            instructions = [i.strip() for i in gadget.raw.split(";") if i.strip()]

            # Must end with ret
            if not instructions or instructions[-1].strip() != "ret":
                continue

            # All instructions before ret must be simple "nop"
            all_simple_nops = True
            for instr in instructions[:-1]:
                if instr.strip() != "nop":
                    all_simple_nops = False
                    break

            # Need at least one nop
            if all_simple_nops and len(instructions) >= 2:
                results.append(gadget)

        return results

    def find_functional_nop(self, fake_arg: str | None = None) -> list[gadgets.Gadget]:
        """Find functional NOP sequences (add rax, 0; mov rax, rax; etc.).

        Args:
            fake_arg: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in active catalog order.
        """
        print("[*] Finding functional NOP sequences")

        functional_nop_patterns = [
            r"^add\s+\w+,\s*0x0+$",
            r"^add\s+\w+,\s*0$",
            r"^sub\s+\w+,\s*0x0+$",
            r"^sub\s+\w+,\s*0$",
            r"^mov\s+(\w+),\s*\1$",
            r"^lea\s+(\w+),\s*\[\1\]$",
            r"^xchg\s+(\w+),\s*\1$",  # xchg rax, rax (rare but valid NOP)
        ]

        results = []

        for gadget in self._gadgets:
            instructions = [i.strip() for i in gadget.raw.split(";") if i.strip()]

            if not instructions or instructions[-1].strip() != "ret":
                continue

            all_functional_nops = True
            for instr in instructions[:-1]:
                is_nop = False
                if re.search(r"\b(?:rsp|esp|sp)\b", instr, re.IGNORECASE):
                    all_functional_nops = False
                    break
                for pattern in functional_nop_patterns:
                    if re.match(pattern, instr.strip(), re.IGNORECASE):
                        is_nop = True
                        break

                if not is_nop:
                    all_functional_nops = False
                    break

            if all_functional_nops and len(instructions) >= 2:
                results.append(gadget)

        return results
