# ropcatalog/interface/mips_commands.py

"""MIPS implementations of the terminal's named retrieval commands.

Each command keeps its x86 name and intent but matches MIPS idioms: ``pop``
finds ``lw $reg, off($sp)``, ``copy`` finds ``move`` and its equivalents, and
``call`` follows ``move $t9, $sX`` into ``jalr $t9``. Like the x86 commands,
these are targeted instruction-order checks and not a complete execution model.
"""

# Built-in imports
from collections.abc import Callable

# Local library imports
from ..core import mips
from ..core import registers
from ..core.gadgets import Gadget

Matcher = Callable[[Gadget, int, str], bool]
Handler = Callable[[list[Gadget], str | None], list[Gadget]]

# Commands with no MIPS counterpart; MIPS has no xchg, pushad/popad,
# x86 privilege transitions, control registers, or memory-operand arithmetic.
UNSUPPORTED = frozenset({
    "swap", "pushad", "popad", "ppr", "transition", "loadcr", "funcnop",
    "addmem", "submem", "incmem", "decmem",
})

HELP = {
    "pop": "Load from the stack (pop ra finds lw $ra, off($sp))",
    "push": "Store to the stack (push s0 finds sw $s0, off($sp))",
    "copy/mov": "Register copies (move, addu/or with $zero, addiu with 0)",
    "call/jump": "jalr/jr targets, following move $t9, $sX (call s0; PIC callees need $t9)",
    "stackaddr": "Stack address into a register (stackaddr a0 finds addiu $a0, $sp, off)",
    "read": "Word load through a pointer (read a1 finds lw $X, off($a1))",
    "writeptr": "Word store through a pointer (writeptr a1 finds sw $X, off($a1))",
    "pivot": "$sp from a register or load (reg), or addiu $sp, $sp, >=0x100 (imm)",
    "ret/nop": "jr $ra with nop or a stack adjustment in the delay slot",
}


def _before(gadget: Gadget, index: int) -> list[str]:
    """Return the instructions that run before a matched instruction.

    Args:
        gadget: Gadget containing the matched instruction.
        index: Position of the matched instruction.

    Returns:
        Instructions preceding the match.
    """
    return gadget.instructions[:index]


def _after(gadget: Gadget, index: int) -> list[str]:
    """Return the instructions that run after a matched instruction.

    Args:
        gadget: Gadget containing the matched instruction.
        index: Position of the matched instruction.

    Returns:
        Instructions following the match, including any delay slot.
    """
    return gadget.instructions[index + 1:]


def _collect(gadgets: list[Gadget], matcher: Matcher) -> list[Gadget]:
    """Return gadgets in which any instruction satisfies a matcher.

    Args:
        gadgets: MIPS gadgets to search.
        matcher: Predicate receiving the gadget, instruction index, and instruction.

    Returns:
        Matching gadgets in catalog order.
    """
    return [
        gadget for gadget in gadgets
        if any(matcher(gadget, index, instruction) for index, instruction in enumerate(gadget.instructions))
    ]


def _register(value: str | None) -> str | None:
    """Validate and canonicalize a user-supplied MIPS register.

    Args:
        value: Register as typed, with or without ``$``.

    Returns:
        Canonical register name, or ``None`` after printing an error.
    """
    if not value:
        print("[!] A MIPS register is required (e.g., a0 or $a0)")
        return None
    register = mips.canonical(value)
    if not mips.is_gpr(register):
        print(f"[!] '{value}' is not a MIPS general-purpose register")
        return None
    return register


def _stack_pointer_stable(instructions: list[str]) -> bool:
    """Return whether ``$sp`` is only adjusted by immediates in a slice.

    Args:
        instructions: Instruction slice in execution order.

    Returns:
        True when no instruction replaces ``$sp``; otherwise ``False``.
    """
    return not any(
        mips.STACK_POINTER in mips.written_registers(instruction)
        and not mips.is_stack_adjustment(instruction)
        for instruction in instructions
    )


class MipsCommands:
    """MIPS handlers for the terminal's named retrieval commands."""

    def __init__(self) -> None:
        """Register the MIPS handler for each supported command name."""
        self._handlers: dict[str, Handler] = {
            "copy": self.copy_register,
            "copyto": self.copy_to_register,
            "mov": self.copy_to_register,
            "save": self.save_register,
            "saveto": self.save_to_register,
            "zero": self.zero,
            "neg": self.negate,
            "not": self.invert,
            "inc": self.increment,
            "dec": self.decrement,
            "add": self.add,
            "sub": self.subtract,
            "read": self.read_memory,
            "deref": self.read_memory,
            "writereg": self.write_register,
            "writeptr": self.write_pointer,
            "writebyte": self.write_byte,
            "writeimm": self.write_immediate,
            "memoff": self.memory_offset,
            "push": self.push,
            "pop": self.pop,
            "pivot": self.pivot,
            "jump": self.jump,
            "call": self.call,
            "ret": self.ret,
            "syscall": self.syscall,
            "nop": self.nop,
            "stackaddr": self.stack_address,
        }

    def run(self, command: str, args: str | None, gadgets: list[Gadget]) -> list[Gadget]:
        """Run one named command over MIPS gadgets.

        Args:
            command: Lowercase command name.
            args: Command argument text, or ``None``.
            gadgets: MIPS gadgets from the active catalog view.

        Returns:
            Matching gadgets, or an empty list when the command has no MIPS meaning.
        """
        handler = self._handlers.get(command)
        if handler is None:
            print(f"[i] '{command}' has no MIPS equivalent; skipped {len(gadgets)} MIPS gadget(s)")
            return []
        return handler(gadgets, args)

    # ──────────────────────────────────────────────────────────────────
    #  Register operations
    # ──────────────────────────────────────────────────────────────────

    def copy_register(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find copies out of a register whose destination survives.

        Args:
            gadgets: MIPS gadgets to search.
            args: Source register.

        Returns:
            Matching gadgets in catalog order.
        """
        source = _register(args)
        if source is None:
            return []
        print(f"[*] Finding MIPS gadgets that copy {source} into another register")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a copy from the source register.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the instruction copies the intact source to a surviving destination.
            """
            copied = mips.copy(instruction)
            return (
                copied is not None
                and copied[1] == source
                and not mips.modifies(_before(gadget, index), source)
                and not mips.modified_after(gadget.instructions, index, copied[0])
            )

        return _collect(gadgets, matcher)

    def copy_to_register(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find copies into a register that survive to the end of the gadget.

        Args:
            gadgets: MIPS gadgets to search.
            args: Destination register.

        Returns:
            Matching gadgets in catalog order.
        """
        destination = _register(args)
        if destination is None:
            return []
        print(f"[*] Finding MIPS gadgets that copy into {destination}")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a copy into the destination register.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when an intact source is copied into a surviving destination.
            """
            copied = mips.copy(instruction)
            return (
                copied is not None
                and copied[0] == destination
                and not mips.modifies(_before(gadget, index), copied[1])
                and not mips.modified_after(gadget.instructions, index, destination)
            )

        return _collect(gadgets, matcher)

    def save_register(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find copies out of a register that leave both registers unchanged.

        Args:
            gadgets: MIPS gadgets to search.
            args: Source register.

        Returns:
            Matching gadgets in catalog order.
        """
        source = _register(args)
        if source is None:
            return []
        print(f"[*] Finding MIPS gadgets that save {source} without modifying it")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a copy that preserves the source throughout.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the source is never modified and the destination survives.
            """
            copied = mips.copy(instruction)
            return (
                copied is not None
                and copied[1] == source
                and not mips.modifies(_before(gadget, index) + _after(gadget, index), source)
                and not mips.modified_after(gadget.instructions, index, copied[0])
            )

        return _collect(gadgets, matcher)

    def save_to_register(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find register or constant loads into a register that survive.

        Args:
            gadgets: MIPS gadgets to search.
            args: Destination register and optional ``all``, ``reg``, or ``imm`` mode.

        Returns:
            Matching gadgets in catalog order.
        """
        parts = (args or "").split()
        mode = parts[1] if len(parts) > 1 else "all"
        if mode not in {"all", "reg", "imm"}:
            print("[!] Usage: saveto <register> [all|reg|imm]")
            return []
        destination = _register(parts[0] if parts else None)
        if destination is None:
            return []
        print(f"[*] Finding MIPS gadgets that save into {destination} (mode: {mode})")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a surviving register copy or constant load.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the destination receives a preserved source or constant.
            """
            if mips.modified_after(gadget.instructions, index, destination):
                return False
            copied = mips.copy(instruction)
            if mode != "imm" and copied is not None and copied[0] == destination:
                return not mips.modifies(_before(gadget, index) + _after(gadget, index), copied[1])
            loaded = mips.immediate_load(instruction)
            return mode != "reg" and loaded is not None and loaded[0] == destination

        return _collect(gadgets, matcher)

    def zero(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find gadgets that leave a register zero.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register to zero.

        Returns:
            Matching gadgets in catalog order.
        """
        register = _register(args)
        if register is None:
            return []
        print(f"[*] Finding MIPS gadgets that zero {register}")
        return _collect(
            gadgets,
            lambda gadget, index, instruction: (
                mips.zeroed_register(instruction) == register
                and not mips.modified_after(gadget.instructions, index, register)
            ),
        )

    def negate(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find two's-complement negations into a register.

        Args:
            gadgets: MIPS gadgets to search.
            args: Destination register.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._unary(gadgets, args, mips.negation, "negate")

    def invert(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find bitwise inversions into a register.

        Args:
            gadgets: MIPS gadgets to search.
            args: Destination register.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._unary(gadgets, args, mips.inversion, "invert")

    def _unary(
        self,
        gadgets: list[Gadget],
        args: str | None,
        recognizer: Callable[[str], tuple[str, str] | None],
        verb: str,
    ) -> list[Gadget]:
        """Find a unary register operation whose result survives.

        Args:
            gadgets: MIPS gadgets to search.
            args: Destination register.
            recognizer: Function returning destination and source for the operation.
            verb: Operation name used in diagnostics.

        Returns:
            Matching gadgets in catalog order.
        """
        register = _register(args)
        if register is None:
            return []
        print(f"[*] Finding MIPS gadgets that {verb} into {register}")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match the unary operation into the register.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the operation result survives and its source is intact.
            """
            operation = recognizer(instruction)
            return (
                operation is not None
                and operation[0] == register
                and not mips.modifies(_before(gadget, index), operation[1])
                and not mips.modified_after(gadget.instructions, index, register)
            )

        return _collect(gadgets, matcher)

    def increment(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find positive in-place immediate additions (``addiu $r, $r, imm``).

        Args:
            gadgets: MIPS gadgets to search.
            args: Register to increment.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._adjust(gadgets, args, positive=True)

    def decrement(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find negative in-place immediate additions (``addiu $r, $r, -imm``).

        Args:
            gadgets: MIPS gadgets to search.
            args: Register to decrement.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._adjust(gadgets, args, positive=False)

    def _adjust(self, gadgets: list[Gadget], args: str | None, positive: bool) -> list[Gadget]:
        """Find in-place immediate adjustments in one direction.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register to adjust.
            positive: Whether to match increments rather than decrements.

        Returns:
            Matching gadgets in catalog order.
        """
        register = _register(args)
        if register is None:
            return []
        print(f"[*] Finding MIPS gadgets that {'increment' if positive else 'decrement'} {register}")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a one-directional in-place adjustment.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the adjustment applies to an otherwise untouched register.
            """
            adjustment = mips.increment(instruction)
            return (
                adjustment is not None
                and adjustment[0] == register
                and (adjustment[1] > 0 if positive else adjustment[1] < 0)
                and not mips.modifies(_before(gadget, index), register)
                and not mips.modified_after(gadget.instructions, index, register)
            )

        return _collect(gadgets, matcher)

    def add(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find three-register additions involving one or two registers.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register and optional second register.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._arithmetic(gadgets, args, mips.ADDITIONS, "add")

    def subtract(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find three-register subtractions involving one or two registers.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register and optional second register.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._arithmetic(gadgets, args, mips.SUBTRACTIONS, "subtract")

    def _arithmetic(
        self,
        gadgets: list[Gadget],
        args: str | None,
        mnemonics: frozenset[str],
        verb: str,
    ) -> list[Gadget]:
        """Find three-register arithmetic with surviving results and intact sources.

        With one register, it may be the destination or a source. With two, one
        must be the destination and the other a source.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register and optional second register.
            mnemonics: Accepted arithmetic mnemonics.
            verb: Operation name used in diagnostics.

        Returns:
            Matching gadgets in catalog order.
        """
        parts = (args or "").split()
        register = _register(parts[0] if parts else None)
        other = _register(parts[1]) if len(parts) > 1 else None
        if register is None or (len(parts) > 1 and other is None):
            return []
        print(f"[*] Finding MIPS gadgets that {verb} {register}{f' and {other}' if other else ''}")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match the requested arithmetic instruction.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the operands match and the data flow is intact.
            """
            operation = mips.arithmetic(instruction, mnemonics)
            if operation is None:
                return False
            destination, first, second = operation
            if other is None:
                wanted = register in operation
            else:
                wanted = (destination == register and other in (first, second)) or (
                    destination == other and register in (first, second)
                )
            before = _before(gadget, index)
            return (
                wanted
                and not mips.modified_after(gadget.instructions, index, destination)
                and not mips.modifies(before, first)
                and not mips.modifies(before, second)
            )

        return _collect(gadgets, matcher)

    # ──────────────────────────────────────────────────────────────────
    #  Memory operations
    # ──────────────────────────────────────────────────────────────────

    def read_memory(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find word loads through a pointer register (``lw $X, off($ptr)``).

        Args:
            gadgets: MIPS gadgets to search.
            args: Pointer register.

        Returns:
            Matching gadgets in catalog order.
        """
        pointer = _register(args)
        if pointer is None:
            return []
        print(f"[*] Finding MIPS gadgets that read memory through {pointer}")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a load through the pointer whose result survives.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the intact pointer is dereferenced into a surviving register.
            """
            access = mips.memory_access(instruction, frozenset({"lw"}))
            return (
                access is not None
                and access[2] == pointer
                and access[0] != mips.ZERO
                and not mips.modifies(_before(gadget, index), pointer)
                and not mips.modified_after(gadget.instructions, index, access[0])
            )

        return _collect(gadgets, matcher)

    def write_register(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find word stores of a register through any pointer.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register whose value is stored.

        Returns:
            Matching gadgets in catalog order.
        """
        source = _register(args)
        if source is None:
            return []
        print(f"[*] Finding MIPS gadgets that write {source} to memory")
        return self._stores(gadgets, frozenset({"sw"}), lambda access: access[0] == source)

    def write_pointer(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find word stores through a pointer register.

        Args:
            gadgets: MIPS gadgets to search.
            args: Pointer register.

        Returns:
            Matching gadgets in catalog order.
        """
        pointer = _register(args)
        if pointer is None:
            return []
        print(f"[*] Finding MIPS gadgets that write to memory pointed by {pointer}")
        return self._stores(gadgets, frozenset({"sw"}), lambda access: access[2] == pointer)

    def write_byte(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find byte stores through a pointer register.

        Args:
            gadgets: MIPS gadgets to search.
            args: Pointer register.

        Returns:
            Matching gadgets in catalog order.
        """
        pointer = _register(args.split()[0] if args else None)
        if pointer is None:
            return []
        print(f"[*] Finding MIPS gadgets that write a byte through {pointer}")
        return self._stores(gadgets, frozenset({"sb"}), lambda access: access[2] == pointer)

    def write_immediate(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find zero stores through a pointer, the only MIPS store of a constant.

        Args:
            gadgets: MIPS gadgets to search.
            args: Pointer register and optional immediate, which must be zero.

        Returns:
            Matching gadgets in catalog order.
        """
        parts = (args or "").split()
        if len(parts) > 1 and mips.parse_immediate(parts[1]) is None:
            print("[!] Usage: writeimm <pointer_register> [immediate]")
            return []
        if len(parts) > 1 and mips.parse_immediate(parts[1]) != 0:
            print("[i] MIPS stores have no immediate form; only zero ($zero) can be searched")
            return []
        pointer = _register(parts[0] if parts else None)
        if pointer is None:
            return []
        print(f"[*] Finding MIPS gadgets that store $zero through {pointer}")
        return self._stores(
            gadgets,
            frozenset({"sw", "sh", "sb"}),
            lambda access: access[2] == pointer and access[0] == mips.ZERO,
        )

    def _stores(
        self,
        gadgets: list[Gadget],
        mnemonics: frozenset[str],
        accept: Callable[[tuple[str, int, str]], bool],
    ) -> list[Gadget]:
        """Find stores whose data and pointer registers are intact at the store.

        Args:
            gadgets: MIPS gadgets to search.
            mnemonics: Accepted store mnemonics.
            accept: Predicate over data register, displacement, and base register.

        Returns:
            Matching gadgets in catalog order.
        """

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match an accepted store with intact operands.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the store is accepted and neither register was modified before it.
            """
            access = mips.memory_access(instruction, mnemonics)
            before = _before(gadget, index)
            return (
                access is not None
                and accept(access)
                and not mips.modifies(before, access[0])
                and not mips.modifies(before, access[2])
            )

        return _collect(gadgets, matcher)

    def memory_offset(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find memory operands with a base register and optional displacement.

        Args:
            gadgets: MIPS gadgets to search.
            args: ``reg``, ``reg+off``, or ``reg-off``.

        Returns:
            Matching gadgets in catalog order.
        """
        text = (args or "").replace(" ", "")
        offset = None
        for separator in "+-":
            if separator in text:
                text, _, offset_text = text.partition(separator)
                offset = mips.parse_immediate(f"{'-' if separator == '-' else ''}{offset_text}")
                if offset is None:
                    print("[!] Usage: memoff <reg>[+/-offset]")
                    return []
                break
        base = _register(text)
        if base is None:
            return []
        print(f"[*] Finding MIPS memory operands based on {base}")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a memory operand with the requested base and displacement.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when any operand addresses memory as requested.
            """
            for operand in mips.parse(instruction)[1]:
                memory = mips.memory_operand(operand)
                if memory and memory[1] == base and offset in (None, memory[0]):
                    return True
            return False

        return _collect(gadgets, matcher)

    # ──────────────────────────────────────────────────────────────────
    #  Stack operations
    # ──────────────────────────────────────────────────────────────────

    def push(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find stores of a register to the stack (``sw $reg, off($sp)``).

        Args:
            gadgets: MIPS gadgets to search.
            args: Register to store.

        Returns:
            Matching gadgets in catalog order.
        """
        source = _register(args)
        if source is None:
            return []
        print(f"[*] Finding MIPS gadgets that store {source} on the stack")
        return self._stores(
            gadgets,
            frozenset({"sw"}),
            lambda access: access[0] == source and access[2] == mips.STACK_POINTER,
        )

    def pop(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find stack loads into a register (``lw $reg, off($sp)``) that survive.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register to load.

        Returns:
            Matching gadgets in catalog order.
        """
        register = _register(args)
        if register is None:
            return []
        print(f"[*] Finding MIPS gadgets that load {register} from the stack")
        return _collect(
            gadgets,
            lambda gadget, index, instruction: (
                (access := mips.memory_access(instruction, frozenset({"lw"}))) is not None
                and access[0] == register
                and access[2] == mips.STACK_POINTER
                and not mips.modified_after(gadget.instructions, index, register)
            ),
        )

    def pivot(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find stack pivots from registers, loads, or large immediate adjustments.

        Args:
            gadgets: MIPS gadgets to search.
            args: Optional ``all``, ``reg``, or ``imm`` mode.

        Returns:
            Matching gadgets in catalog order.
        """
        mode = (args or "all").strip()
        if mode not in {"all", "reg", "imm"}:
            print("[!] Usage: pivot [all|reg|imm]")
            print("\treg - $sp from a register or memory (move $sp, $a0 ; lw $sp, off($a0))")
            print("\timm - large immediate adjustments (addiu $sp, $sp, >= 0x100)")
            return []
        print(f"[*] Finding MIPS stack pivot gadgets (mode: {mode})")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match a pivot that is not undone later in the gadget.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when the instruction pivots ``$sp`` in the requested mode.
            """
            if mips.STACK_POINTER not in mips.written_registers(instruction):
                return False
            if not _stack_pointer_stable(_after(gadget, index)):
                return False
            if mips.is_stack_adjustment(instruction):
                adjustment = mips.increment(instruction)
                return mode != "reg" and adjustment is not None and abs(adjustment[1]) >= 0x100
            if mode == "imm":
                return False
            before = _before(gadget, index)
            access = mips.memory_access(instruction, frozenset({"lw"}))
            if access is not None:
                # lw $sp, off($sp) is the MIPS equivalent of pop esp.
                return access[2] == mips.STACK_POINTER or not mips.modifies(before, access[2])
            copied = mips.copy(instruction)
            operation = mips.arithmetic(instruction, mips.ADDITIONS | mips.SUBTRACTIONS)
            if copied is not None:
                sources = [copied[1]]
            elif operation is not None:
                sources = [operation[1], operation[2]]
            else:
                return False
            return all(
                source != mips.STACK_POINTER and not mips.modifies(before, source)
                for source in sources
            )

        return _collect(gadgets, matcher)

    def stack_address(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find gadgets that leave a stack address in a register.

        This is the MIPS "stack finder" used to pass a pointer into the
        overflowed buffer, for example as the argument of ``system``.

        Args:
            gadgets: MIPS gadgets to search.
            args: Optional destination register.

        Returns:
            Matching gadgets in catalog order.
        """
        wanted = _register(args) if args else None
        if args and wanted is None:
            return []
        print(f"[*] Finding MIPS gadgets that put a stack address into {wanted or 'any register'}")

        def matcher(gadget: Gadget, index: int, instruction: str) -> bool:
            """Match ``addiu $X, $sp, off`` or a copy of ``$sp``.

            Args:
                gadget: Gadget being inspected.
                index: Instruction position.
                instruction: Instruction text.

            Returns:
                True when a stack address lands in a surviving register.
            """
            mnemonic, operands = mips.parse(instruction)
            destination = None
            copied = mips.copy(instruction)
            if copied is not None and copied[1] == mips.STACK_POINTER:
                destination = copied[0]
            elif (
                mnemonic in {"addiu", "addi"}
                and len(operands) == 3
                and mips.is_gpr(operands[0])
                and mips.is_gpr(operands[1])
                and mips.canonical(operands[1]) == mips.STACK_POINTER
                and mips.parse_immediate(operands[2]) is not None
            ):
                destination = mips.canonical(operands[0])
            return (
                destination is not None
                and destination not in {mips.STACK_POINTER, mips.ZERO}
                and wanted in (None, destination)
                and not mips.modified_after(gadget.instructions, index, destination)
            )

        return _collect(gadgets, matcher)

    # ──────────────────────────────────────────────────────────────────
    #  Control flow
    # ──────────────────────────────────────────────────────────────────

    def jump(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find ``jr`` or ``jalr`` transfers controlled by a register's entry value.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register controlling the target.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._transfers(gadgets, args, mips.REGISTER_JUMPS | mips.REGISTER_CALLS, "jump")

    def call(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find ``jalr`` calls controlled by a register's entry value.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register controlling the target.

        Returns:
            Matching gadgets in catalog order.
        """
        return self._transfers(gadgets, args, mips.REGISTER_CALLS, "call")

    def _transfers(
        self,
        gadgets: list[Gadget],
        args: str | None,
        mnemonics: frozenset[str],
        verb: str,
    ) -> list[Gadget]:
        """Find indirect transfers whose target comes from a register at entry.

        Args:
            gadgets: MIPS gadgets to search.
            args: Register controlling the target.
            mnemonics: Accepted transfer mnemonics.
            verb: Transfer kind used in diagnostics.

        Returns:
            Matching gadgets in catalog order.
        """
        register = _register(args)
        if register is None:
            return []
        print(f"[*] Finding MIPS {verb} gadgets controlled by {register}")
        return _collect(
            gadgets,
            lambda gadget, index, instruction: (
                mips.parse(instruction)[0] in mnemonics
                and mips.transfer_source(gadget.instructions, index) == register
            ),
        )

    def ret(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find pure returns: ``jr $ra`` with a nop or stack adjustment in the delay slot.

        Args:
            gadgets: MIPS gadgets to search.
            args: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in catalog order.
        """
        print("[*] Finding pure MIPS return gadgets (jr $ra ; nop|addiu $sp, $sp, imm)")
        return [
            gadget for gadget in gadgets
            if len(gadget.instructions) == 2
            and mips.parse(gadget.instructions[0])[0] in mips.REGISTER_JUMPS
            and mips.transfer_target(gadget.instructions[0]) == mips.RETURN_ADDRESS
            and (gadget.instructions[1] == "nop" or mips.is_stack_adjustment(gadget.instructions[1]))
        ]

    def nop(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find gadgets that only execute ``nop`` around ``jr $ra``.

        Args:
            gadgets: MIPS gadgets to search.
            args: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in catalog order.
        """
        print("[*] Finding MIPS NOP gadgets (nop ... ; jr $ra ; nop)")
        results = []
        for gadget in gadgets:
            transfers = [
                instruction for instruction in gadget.instructions
                if mips.is_transfer(mips.parse(instruction)[0])
            ]
            if (
                len(gadget.instructions) >= 2
                and len(transfers) == 1
                and mips.parse(transfers[0])[0] in mips.REGISTER_JUMPS
                and mips.transfer_target(transfers[0]) == mips.RETURN_ADDRESS
                and all(
                    instruction == "nop"
                    for instruction in gadget.instructions
                    if instruction != transfers[0]
                )
            ):
                results.append(gadget)
        return results

    def syscall(self, gadgets: list[Gadget], args: str | None) -> list[Gadget]:
        """Find gadgets containing ``syscall``.

        Args:
            gadgets: MIPS gadgets to search.
            args: Unused argument accepted for uniform command dispatch.

        Returns:
            Matching gadgets in catalog order.
        """
        print("[*] Finding MIPS syscall gadgets")
        return [
            gadget for gadget in gadgets
            if any(mips.parse(instruction)[0] == "syscall" for instruction in gadget.instructions)
        ]


def is_mips_gadget(gadget: Gadget) -> bool:
    """Return whether a gadget belongs to a MIPS source.

    Args:
        gadget: Gadget to classify.

    Returns:
        True for ``mips`` and ``mipsel`` gadgets; otherwise ``False``.
    """
    return registers.is_mips(gadget.arch)
