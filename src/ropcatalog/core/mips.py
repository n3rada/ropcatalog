# ropcatalog/core/mips.py

"""MIPS32 instruction semantics used for gadget filtering and targeted search.

The model covers what the targeted commands need: operands, general-purpose
register writes, register-controlled transfers, linking calls, and branch
delay slots. It is not an emulator. Unknown mnemonics are treated
conservatively as writing their first register operand.
"""

# Built-in imports
from functools import lru_cache
import re

# Local library imports
from . import registers

_IMMEDIATE = re.compile(r"^-?(?:0x[0-9a-f]+|\d+)$")
_MEMORY_OPERAND = re.compile(r"^(-?(?:0x[0-9a-f]+|\d+))?\((\$\w+)\)$")
_REGISTER_TOKEN = re.compile(r"\$\w+")
_MSA_BRANCH = re.compile(r"^bn?z\.[bhwdv]$")
_MSA_MEMORY = re.compile(r"^(?:ld|st)\.[bhwd]$")

ZERO = "$zero"
STACK_POINTER = "$sp"
RETURN_ADDRESS = "$ra"

BRANCHES = frozenset({
    "b", "bal", "balc", "bc", "beq", "beql", "bne", "bnel", "beqz", "bnez",
    "beqzl", "bnezl", "beqzc", "bnezc", "beqc", "bnec", "bgez", "bgezl",
    "bgezal", "bgezall", "bgtz", "bgtzl", "blez", "blezl", "bltz", "bltzl",
    "bltzal", "bltzall", "bgezc", "bgtzc", "blezc", "bltzc", "bgec", "bltc",
    "bgeuc", "bltuc", "bovc", "bnvc", "bposge32", "bc1f", "bc1t", "bc1fl",
    "bc1tl", "bc2f", "bc2t", "bc2fl", "bc2tl", "bc1eqz", "bc1nez", "bc2eqz",
    "bc2nez",
})
IMMEDIATE_JUMPS = frozenset({"j", "jal", "jalx"})
REGISTER_JUMPS = frozenset({"jr", "jr.hb", "jrc"})
REGISTER_CALLS = frozenset({"jalr", "jalr.hb", "jalrc"})
LINKING = frozenset({
    "jal", "jalx", "bal", "balc", "bgezal", "bltzal", "bgezall", "bltzall",
}) | REGISTER_CALLS
# Compact (MIPS32r6 and microMIPS) transfers have no delay slot.
COMPACT_TRANSFERS = frozenset({"jrc", "jalrc", "balc", "bc"})
GLOBAL_POINTER = "$gp"

# Traps, privileged or debug instructions, ISA-mode switches, and coprocessor-2
# accesses that raise exceptions on common cores. Data decoded as code often
# produces these.
UNSTABLE = frozenset({
    "break", "sdbbp", "sigrie", "teq", "tne", "tge", "tgeu", "tlt", "tltu",
    "teqi", "tnei", "tgei", "tgeiu", "tlti", "tltiu", "eret", "eretnc",
    "deret", "dret", "wait", "tlbp", "tlbr", "tlbwi", "tlbwr", "tlbinv",
    "tlbinvf", "mfc0", "mtc0", "mfhc0", "mthc0", "cache", "di", "ei",
    "rdpgpr", "wrpgpr", "jalx", "lwc2", "swc2", "ldc2", "sdc2", "mfc2",
    "mtc2", "mfhc2", "mthc2", "cfc2", "ctc2", "cop2",
})

STORES = frozenset({
    "sb", "sh", "sw", "swl", "swr", "sd", "sdl", "sdr", "swc1", "sdc1",
    "swxc1", "sdxc1", "suxc1",
})

# Instructions whose first operand is read, or which write no general-purpose register.
_NO_GPR_WRITE = STORES | REGISTER_JUMPS | {
    "j", "nop", "ssnop", "ehb", "sync", "synci", "pref", "syscall", "pause",
    "mult", "multu", "div", "divu", "madd", "maddu", "msub", "msubu",
    "mthi", "mtlo", "mtc1", "mthc1", "ctc1",
} | (UNSTABLE - {"mfc0", "mfhc0", "mfc2", "mfhc2", "cfc2", "rdpgpr", "jalx"})

_COPY_THREE_OPERAND = frozenset({"addu", "add", "or", "xor"})
ADDITIONS = frozenset({"addu", "add"})
SUBTRACTIONS = frozenset({"subu", "sub"})
_ZERO_IMMEDIATE_COPIES = frozenset({"addiu", "addi", "ori", "xori"})


@lru_cache(maxsize=None)
def parse(instruction: str) -> tuple[str, tuple[str, ...]]:
    """Split a normalized instruction into its mnemonic and operands.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Mnemonic and comma-separated operands with surrounding whitespace removed.
    """
    mnemonic, _, rest = instruction.strip().partition(" ")
    operands = tuple(operand.strip() for operand in rest.split(",") if operand.strip())
    return mnemonic, operands


def canonical(token: str) -> str:
    """Resolve a register spelling to its canonical MIPS name.

    Args:
        token: Register token, with or without the ``$`` sigil.

    Returns:
        Canonical register name such as ``$fp`` for ``$s8``.
    """
    return registers.canonical_register(registers.normalize_register(token, "mips"), "mips")


def is_gpr(token: str) -> bool:
    """Return whether an operand is a MIPS general-purpose register.

    Args:
        token: Operand text from a parsed instruction.

    Returns:
        True when the operand names a general-purpose register; otherwise ``False``.
    """
    return token.startswith("$") and canonical(token) in registers.SUB_REGISTERS_MIPS


def parse_immediate(token: str) -> int | None:
    """Parse a decimal or hexadecimal immediate operand.

    Args:
        token: Operand text from a parsed instruction.

    Returns:
        Signed integer value, or ``None`` when the operand is not an immediate.
    """
    token = token.strip().lower()
    if not _IMMEDIATE.match(token):
        return None
    return int(token, 0)


def memory_operand(token: str) -> tuple[int, str] | None:
    """Parse a base-plus-displacement memory operand such as ``0x1c($sp)``.

    Args:
        token: Operand text from a parsed instruction.

    Returns:
        Displacement and canonical base register, or ``None`` for other operands.
    """
    match = _MEMORY_OPERAND.match(token.strip())
    if not match or not is_gpr(match.group(2)):
        return None
    offset = int(match.group(1), 0) if match.group(1) else 0
    return offset, canonical(match.group(2))


def is_branch(mnemonic: str) -> bool:
    """Return whether a mnemonic is a PC-relative branch.

    Args:
        mnemonic: Instruction mnemonic.

    Returns:
        True for conditional or unconditional PC-relative branches; otherwise ``False``.
    """
    return mnemonic in BRANCHES or bool(_MSA_BRANCH.match(mnemonic))


def is_transfer(mnemonic: str) -> bool:
    """Return whether a mnemonic changes control flow.

    Args:
        mnemonic: Instruction mnemonic.

    Returns:
        True for branches and jumps; otherwise ``False``.
    """
    return (
        is_branch(mnemonic)
        or mnemonic in IMMEDIATE_JUMPS
        or mnemonic in REGISTER_JUMPS
        or mnemonic in REGISTER_CALLS
    )


@lru_cache(maxsize=None)
def written_registers(instruction: str) -> frozenset[str]:
    """Return the general-purpose registers an instruction writes.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Canonical names of written registers, excluding ``$zero``.
    """
    mnemonic, operands = parse(instruction)
    if mnemonic in REGISTER_CALLS:
        if len(operands) >= 2 and is_gpr(operands[0]):
            written = canonical(operands[0])
            return frozenset() if written == ZERO else frozenset({written})
        return frozenset({RETURN_ADDRESS})
    if mnemonic in LINKING:
        return frozenset({RETURN_ADDRESS})
    if mnemonic in _NO_GPR_WRITE or is_branch(mnemonic) or not operands:
        return frozenset()
    if is_gpr(operands[0]) and canonical(operands[0]) != ZERO:
        return frozenset({canonical(operands[0])})
    return frozenset()


def transfer_target(instruction: str) -> str | None:
    """Return the register that supplies an indirect jump or call target.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Canonical target register for ``jr`` or ``jalr``, otherwise ``None``.
    """
    mnemonic, operands = parse(instruction)
    if (mnemonic in REGISTER_JUMPS or mnemonic in REGISTER_CALLS) and operands:
        if is_gpr(operands[-1]):
            return canonical(operands[-1])
    return None


def delay_slots(mnemonic: str) -> int:
    """Return how many delay-slot instructions follow a transfer.

    Args:
        mnemonic: Transfer mnemonic.

    Returns:
        Zero for compact transfers, otherwise one.
    """
    return 0 if mnemonic in COMPACT_TRANSFERS else 1


def is_unstable(instructions: list[str]) -> bool:
    """Return whether a gadget cannot be trusted to run as listed.

    A gadget is unstable when it contains a branch, a jump to a fixed target, a
    transfer in a delay slot, a non-linking ``jr`` before the final transfer
    (the instructions listed after its delay slot never run), a call through a
    target loaded from the global offset table (a fixed imported function, like
    x86 ``call [iat]``), or a trapping, privileged, or coprocessor-2 instruction.

    Args:
        instructions: Normalized instructions in source order.

    Returns:
        True when the gadget is unstable; otherwise ``False``.
    """
    parsed = [parse(instruction)[0] for instruction in instructions]
    final = len(parsed) - 1
    for index, mnemonic in enumerate(parsed):
        if (
            mnemonic in UNSTABLE
            or _MSA_MEMORY.match(mnemonic)
            or is_branch(mnemonic)
            or mnemonic in IMMEDIATE_JUMPS
        ):
            return True
        if not is_transfer(mnemonic):
            continue
        slots = delay_slots(mnemonic)
        if slots and index < final and is_transfer(parsed[index + 1]):
            return True
        if mnemonic in REGISTER_JUMPS and index < final - slots:
            return True
        if is_global_offset_table_call(instructions, index):
            return True
    return False


def _returns_into_slice(mnemonic: str, index: int, length: int) -> bool:
    """Return whether a call at ``index`` returns to a later instruction of a slice.

    Args:
        mnemonic: Instruction mnemonic at ``index``.
        index: Position of the instruction in the slice.
        length: Slice length.

    Returns:
        True for a linking transfer followed by more than its delay slot; otherwise ``False``.
    """
    return mnemonic in LINKING and index + delay_slots(mnemonic) + 1 < length


def _caller_saved(register: str) -> bool:
    """Return whether a callee may clobber a register under the o32 ABI.

    Args:
        register: Canonical register name.

    Returns:
        True for caller-saved registers and ``$ra``; otherwise ``False``.
    """
    return register in registers.VOLATILE_MIPS or register == RETURN_ADDRESS


def modifies(instructions: list[str], reg: str) -> bool:
    """Return whether a register may change across an instruction slice.

    A linking call whose delay slot is followed by further instructions in the
    slice returns before those instructions run, so the callee may have
    clobbered any caller-saved register.

    Args:
        instructions: Instruction slice in execution order.
        reg: Register name, with or without the ``$`` sigil.

    Returns:
        True when the register is written or possibly clobbered; otherwise ``False``.
    """
    target = canonical(reg)
    if target == ZERO:
        return False
    caller_saved = _caller_saved(target)
    for index, instruction in enumerate(instructions):
        if target in written_registers(instruction):
            return True
        if caller_saved and _returns_into_slice(parse(instruction)[0], index, len(instructions)):
            return True
    return False


def modified_after(instructions: list[str], index: int, reg: str) -> bool:
    """Return whether a register may change after the instruction at ``index``.

    Besides later writes, this covers an instruction in the delay slot of a call
    that returns into the gadget: the slot runs before the callee, which may then
    clobber the caller-saved register it wrote.

    Args:
        instructions: Normalized instructions of the whole gadget.
        index: Position of the instruction whose result must survive.
        reg: Register name, with or without the ``$`` sigil.

    Returns:
        True when the register is written or possibly clobbered later; otherwise ``False``.
    """
    target = canonical(reg)
    if target == ZERO:
        return False
    if index > 0 and _caller_saved(target):
        previous = parse(instructions[index - 1])[0]
        if delay_slots(previous) and _returns_into_slice(previous, index - 1, len(instructions)):
            return True
    return modifies(instructions[index + 1:], target)


def copy(instruction: str) -> tuple[str, str] | None:
    """Recognize a register-to-register copy and its idiomatic spellings.

    Recognized forms are ``move``, ``addu``/``or``/``xor`` with ``$zero``,
    ``subu d, s, $zero``, and ``addiu``/``ori``/``xori`` with a zero immediate.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Destination and source registers, or ``None`` when not a copy.
    """
    mnemonic, operands = parse(instruction)
    pair = None
    if mnemonic == "move" and len(operands) == 2:
        pair = operands[0], operands[1]
    elif len(operands) == 3 and all(is_gpr(operand) for operand in operands):
        first, second = canonical(operands[1]), canonical(operands[2])
        if mnemonic in _COPY_THREE_OPERAND | SUBTRACTIONS and second == ZERO:
            pair = operands[0], operands[1]
        elif mnemonic in _COPY_THREE_OPERAND and first == ZERO:
            pair = operands[0], operands[2]
    elif (
        mnemonic in _ZERO_IMMEDIATE_COPIES
        and len(operands) == 3
        and parse_immediate(operands[2]) == 0
    ):
        pair = operands[0], operands[1]
    if pair is None or not all(is_gpr(operand) for operand in pair):
        return None
    destination, source = canonical(pair[0]), canonical(pair[1])
    if ZERO in {destination, source} or destination == source:
        return None
    return destination, source


def zeroed_register(instruction: str) -> str | None:
    """Return the register an instruction sets to zero.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Canonical zeroed register, or ``None`` when the instruction is not a zeroing idiom.
    """
    mnemonic, operands = parse(instruction)
    if not operands or not is_gpr(operands[0]) or canonical(operands[0]) == ZERO:
        return None
    destination = canonical(operands[0])
    if mnemonic == "move" and len(operands) == 2 and is_gpr(operands[1]):
        return destination if canonical(operands[1]) == ZERO else None
    if mnemonic in {"li", "lui"} and len(operands) == 2:
        return destination if parse_immediate(operands[1]) == 0 else None
    if len(operands) != 3:
        return None
    if all(is_gpr(operand) for operand in operands[1:]):
        first, second = canonical(operands[1]), canonical(operands[2])
        if mnemonic in _COPY_THREE_OPERAND | SUBTRACTIONS and first == second == ZERO:
            return destination
        if mnemonic in {"xor", "subu", "sub"} and first == second:
            return destination
        if mnemonic == "and" and ZERO in {first, second}:
            return destination
        return None
    immediate = parse_immediate(operands[2])
    if mnemonic == "andi" and immediate == 0:
        return destination
    if (
        mnemonic in _ZERO_IMMEDIATE_COPIES
        and is_gpr(operands[1])
        and canonical(operands[1]) == ZERO
        and immediate == 0
    ):
        return destination
    return None


def immediate_load(instruction: str) -> tuple[str, int] | None:
    """Recognize an instruction that loads a constant into a register.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Destination register and loaded value, or ``None`` when not a constant load.
    """
    zeroed = zeroed_register(instruction)
    if zeroed is not None:
        return zeroed, 0
    mnemonic, operands = parse(instruction)
    if not operands or not is_gpr(operands[0]) or canonical(operands[0]) == ZERO:
        return None
    destination = canonical(operands[0])
    if mnemonic in {"li", "lui"} and len(operands) == 2:
        value = parse_immediate(operands[1])
        if value is None:
            return None
        return destination, value << 16 if mnemonic == "lui" else value
    if (
        mnemonic in _ZERO_IMMEDIATE_COPIES
        and len(operands) == 3
        and is_gpr(operands[1])
        and canonical(operands[1]) == ZERO
    ):
        value = parse_immediate(operands[2])
        return None if value is None else (destination, value)
    return None


def arithmetic(instruction: str, mnemonics: frozenset[str]) -> tuple[str, str, str] | None:
    """Recognize a three-register arithmetic instruction with no ``$zero`` operand.

    Args:
        instruction: Normalized lowercase MIPS instruction.
        mnemonics: Accepted mnemonics, such as additions or subtractions.

    Returns:
        Destination and both source registers, or ``None`` when not matched.
    """
    mnemonic, operands = parse(instruction)
    if mnemonic not in mnemonics or len(operands) != 3:
        return None
    if not all(is_gpr(operand) for operand in operands):
        return None
    destination, first, second = (canonical(operand) for operand in operands)
    if ZERO in {destination, first, second}:
        return None
    return destination, first, second


def increment(instruction: str) -> tuple[str, int] | None:
    """Recognize an in-place add-immediate such as ``addiu $a0, $a0, 4``.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Register and signed adjustment, or ``None`` when not an in-place adjustment.
    """
    mnemonic, operands = parse(instruction)
    if mnemonic not in {"addiu", "addi"} or len(operands) != 3:
        return None
    if not is_gpr(operands[0]) or not is_gpr(operands[1]):
        return None
    destination = canonical(operands[0])
    if destination != canonical(operands[1]) or destination == ZERO:
        return None
    value = parse_immediate(operands[2])
    return None if value is None else (destination, value)


def negation(instruction: str) -> tuple[str, str] | None:
    """Recognize two's-complement negation (``negu`` or ``subu d, $zero, s``).

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Destination and negated source register, or ``None`` when not a negation.
    """
    mnemonic, operands = parse(instruction)
    if not operands or not all(is_gpr(operand) for operand in operands):
        return None
    registers_used = [canonical(operand) for operand in operands]
    if mnemonic in {"negu", "neg"} and len(registers_used) == 2:
        pair = registers_used[0], registers_used[1]
    elif mnemonic in SUBTRACTIONS and len(registers_used) == 3 and registers_used[1] == ZERO:
        pair = registers_used[0], registers_used[2]
    else:
        return None
    return None if ZERO in pair else pair


def inversion(instruction: str) -> tuple[str, str] | None:
    """Recognize bitwise inversion (``not`` or ``nor`` with ``$zero``).

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        Destination and inverted source register, or ``None`` when not an inversion.
    """
    mnemonic, operands = parse(instruction)
    if not operands or not all(is_gpr(operand) for operand in operands):
        return None
    registers_used = [canonical(operand) for operand in operands]
    if mnemonic == "not" and len(registers_used) == 2:
        pair = registers_used[0], registers_used[1]
    elif mnemonic == "nor" and len(registers_used) == 3 and ZERO in registers_used[1:]:
        source = registers_used[2] if registers_used[1] == ZERO else registers_used[1]
        pair = registers_used[0], source
    else:
        return None
    return None if ZERO in pair else pair


def memory_access(instruction: str, mnemonics: frozenset[str]) -> tuple[str, int, str] | None:
    """Recognize a load or store and its register and memory operands.

    Args:
        instruction: Normalized lowercase MIPS instruction.
        mnemonics: Accepted load or store mnemonics.

    Returns:
        Data register, displacement, and base register, or ``None`` when not matched.
    """
    mnemonic, operands = parse(instruction)
    if mnemonic not in mnemonics or len(operands) != 2 or not is_gpr(operands[0]):
        return None
    memory = memory_operand(operands[1])
    if memory is None:
        return None
    return canonical(operands[0]), memory[0], memory[1]


def is_stack_adjustment(instruction: str) -> bool:
    """Return whether an instruction adjusts ``$sp`` by an immediate.

    Args:
        instruction: Normalized lowercase MIPS instruction.

    Returns:
        True for ``addiu $sp, $sp, imm`` and ``addi``; otherwise ``False``.
    """
    adjustment = increment(instruction)
    return adjustment is not None and adjustment[0] == STACK_POINTER


def transfer_source(instructions: list[str], index: int) -> str | None:
    """Return the register whose gadget-entry value becomes a transfer target.

    The target register is followed backwards through register copies, so the
    source of ``move $t9, $s0 ; jalr $t9`` is ``$s0``. Any other write, or a
    call that may clobber the value, means no entry register controls the target.

    Args:
        instructions: Normalized instructions in source order.
        index: Position of the ``jr`` or ``jalr`` instruction.

    Returns:
        Canonical controlling register, or ``None`` when the target is computed in the gadget.
    """
    origin = _trace_target(instructions, index)
    return origin[1] if origin and origin[0] is None else None


def _trace_target(instructions: list[str], index: int) -> tuple[int | None, str] | None:
    """Follow an indirect transfer target back to its origin within the gadget.

    Args:
        instructions: Normalized instructions in source order.
        index: Position of the ``jr`` or ``jalr`` instruction.

    Returns:
        ``(None, register)`` when the register's entry value is the target,
        ``(position, register)`` when the instruction at ``position`` last
        computed it (other than by a copy), or ``None`` when a call may have
        clobbered it.
    """
    current = transfer_target(instructions[index])
    end = index
    while current is not None:
        writer = next(
            (
                position
                for position in range(end - 1, -1, -1)
                if current in written_registers(instructions[position])
            ),
            None,
        )
        start = 0 if writer is None else writer + 1
        if modifies(instructions[start:end], current):
            return None
        if writer is None:
            return None, current
        copied = copy(instructions[writer])
        if copied is None:
            return writer, current
        current = copied[1]
        end = writer
    return None


def is_global_offset_table_call(instructions: list[str], index: int) -> bool:
    """Return whether a transfer target is loaded from the global offset table.

    ``lw $t9, -0x7f00($gp) ; jalr $t9`` calls a fixed imported function, and
    control then continues past the listed gadget. A ``$gp`` written earlier
    in the gadget (for example, restored from the stack) is not treated as fixed.

    Args:
        instructions: Normalized instructions in source order.
        index: Position of the ``jr`` or ``jalr`` instruction.

    Returns:
        True when the target comes from a ``$gp``-relative load of the original ``$gp``.
    """
    if transfer_target(instructions[index]) is None:
        return False
    origin = _trace_target(instructions, index)
    if origin is None or origin[0] is None:
        return False
    position = origin[0]
    load = memory_access(instructions[position], frozenset({"lw"}))
    return (
        load is not None
        and load[2] == GLOBAL_POINTER
        and not modifies(instructions[:position], GLOBAL_POINTER)
    )


def uses_only_volatile(instructions: list[str]) -> bool:
    """Return whether a gadget avoids callee-saved registers.

    ``$sp`` may be used as a base register, read, or adjusted by an immediate,
    like implicit stack use on x86; any other write to ``$sp`` disqualifies the gadget.

    Args:
        instructions: Normalized instructions in source order.

    Returns:
        True when no callee-saved register is touched; otherwise ``False``.
    """
    nonvolatile = registers.NONVOLATILE_MIPS - {STACK_POINTER}
    for instruction in instructions:
        for token in _REGISTER_TOKEN.findall(instruction):
            if canonical(token) in nonvolatile:
                return False
        if STACK_POINTER in written_registers(instruction) and not is_stack_adjustment(instruction):
            return False
    return True
