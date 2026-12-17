# tests/test_mips.py

"""Tests for MIPS parsing, stability filtering, and named retrieval commands."""

import io
import json

import pytest

from ropcatalog import cli
from ropcatalog.core import mips, registers
from ropcatalog.core.gadgets import Gadget, Gadgets
from ropcatalog.core.utils import detect_arch_from_text
from ropcatalog.interface.formatters import PythonFormatter
from ropcatalog.interface.output import interface_contract
from ropcatalog.interface.terminal import Terminal


ROPGADGET_MIPS = """Gadgets information
============================================================
0x00400100 : lw $ra, 0x1c($sp) ; jr $ra ; addiu $sp, $sp, 0x20
0x00400110 : lw $ra, 0x24($sp) ; lw $s0, 0x20($sp) ; jr $ra ; addiu $sp, $sp, 0x28
0x00400120 : move $t9, $s0 ; jalr $t9 ; nop
0x00400130 : move $t9, $s1 ; jr $t9 ; move $a0, $s2
0x00400140 : jalr $t9 ; addiu $a0, $sp, 0x18
0x00400150 : lw $t9, 0x10($sp) ; jalr $t9 ; nop
0x00400160 : jr $ra ; nop
0x00400170 : move $a0, $zero ; jr $ra ; nop
0x00400180 : lw $v0, 4($a1) ; jr $ra ; nop
0x00400190 : sw $v1, 8($a0) ; jr $ra ; nop
0x004001a0 : sb $a2, ($a0) ; jr $ra ; nop
0x004001b0 : move $sp, $a3 ; jr $ra ; nop
0x004001c0 : jr $ra ; addiu $sp, $sp, 0x200
0x004001d0 : addiu $a1, $a1, 4 ; jr $ra ; nop
0x004001e0 : addiu $a1, $a1, -4 ; jr $ra ; nop
0x004001f0 : addu $a0, $a0, $a1 ; jr $ra ; nop
0x00400200 : negu $v0, $a0 ; jr $ra ; nop
0x00400210 : nor $v1, $a0, $zero ; jr $ra ; nop
0x00400220 : sw $s3, 0x14($sp) ; jr $ra ; nop
0x00400230 : sw $zero, 0x10($a2) ; jr $ra ; nop
0x00400240 : nop ; jr $ra ; nop
0x00400250 : syscall ; jr $ra ; nop
0x00400260 : addiu $a0, $zero, 0x41 ; jr $ra ; nop
0x00400270 : move $a1, $a0 ; jalr $t9 ; nop
0x00400280 : beqz $v0, 0x400300 ; nop ; jr $ra ; nop
0x00400290 : addiu $a0, $sp, 0x18 ; j 0x400400 ; nop
0x004002a0 : jr $ra ; jalr $t9 ; nop
0x004002b0 : jr $t9 ; nop ; jr $ra ; nop
0x004002c0 : lwc2 $0, -0x222a($fp) ; jr $ra ; nop
0x004002d0 : jalx 0xdc9bdb8 ; nop
0x004002e0 : move $a0, $s0 ; jalr $t9 ; nop ; lw $ra, 0x1c($sp) ; jr $ra ; addiu $sp, $sp, 0x20
0x004002f0 : move $a0, $s0 ; jalr $t9 ; nop ; move $a1, $s1 ; jr $ra ; nop

Unique gadgets found: 32
"""

UNSTABLE_ADDRESSES = {"0x400280", "0x400290", "0x4002a0", "0x4002b0", "0x4002c0", "0x4002d0"}


@pytest.fixture
def catalog():
    return Gadgets([], input_stream=io.StringIO(ROPGADGET_MIPS), input_module="target")


@pytest.fixture
def term(catalog):
    return Terminal(catalog)


def addresses(results):
    return {gadget.address for gadget in results}


def mips_gadget(raw, arch="mips"):
    return Gadget(address="0x400000", raw_string=raw, module="target", arch=arch)


class TestRegisters:
    @pytest.mark.parametrize(("spelling", "canonical"), [
        ("a0", "$a0"), ("$A0", "$a0"), ("$s8", "$fp"), ("s8", "$fp"),
        ("$30", "$fp"), ("$31", "$ra"), ("$0", "$zero"),
    ])
    def test_canonical_spellings(self, spelling, canonical):
        assert mips.canonical(spelling) == canonical

    def test_mips_register_sets(self):
        assert registers.is_register("$t9", "mips")
        assert not registers.is_register("t9", "mips")
        assert not registers.is_register("eax", "mipsel")
        assert registers.is_volatile("$a0", "mips")
        assert registers.is_nonvolatile("$s0", "mips")

    def test_x86_spellings_unchanged(self):
        assert registers.normalize_register("EAX", "x86") == "eax"
        assert registers.canonical_register("al", "x86") == "eax"


class TestDetection:
    def test_ropgadget_mips_detected(self):
        assert detect_arch_from_text(ROPGADGET_MIPS) == "mips"

    def test_x86_still_detected(self):
        assert detect_arch_from_text("0x00401000 : pop eax ; ret\n") == "x86"
        assert detect_arch_from_text("0x0000000000401000 : pop rdi ; ret\n") == "x64"

    def test_catalog_marks_mips_and_reports_byte_order(self, capsys):
        loaded = Gadgets([], input_stream=io.StringIO(ROPGADGET_MIPS))
        assert {gadget.arch for gadget in loaded} == {"mips"}
        assert "assuming big-endian" in capsys.readouterr().out

    def test_arch_override(self):
        loaded = Gadgets([], input_stream=io.StringIO(ROPGADGET_MIPS), arch="mipsel")
        assert {gadget.arch for gadget in loaded} == {"mipsel"}

    def test_catalog_round_trip_keeps_arch(self, tmp_path):
        loaded = Gadgets([], input_stream=io.StringIO(ROPGADGET_MIPS), arch="mipsel")
        path = tmp_path / "target.ropcatalog"
        loaded.write_catalog(path)
        reloaded = Gadgets([path])
        assert {gadget.arch for gadget in reloaded} == {"mipsel"}
        assert reloaded.full_count == loaded.full_count


class TestStability:
    def test_filtered_gadgets(self, catalog):
        stable = addresses(catalog)
        assert UNSTABLE_ADDRESSES.isdisjoint(stable)
        assert catalog.full_count == 32
        assert len(stable) == 32 - len(UNSTABLE_ADDRESSES)

    @pytest.mark.parametrize("raw", [
        "jalr $t9 ; nop",
        "lw $ra, 0x1c($sp) ; jr $ra ; addiu $sp, $sp, 0x20",
        "move $a0, $s0 ; jalr $t9 ; nop ; lw $ra, 0x1c($sp) ; jr $ra ; nop",
        "jr $ra",
    ])
    def test_stable(self, raw):
        assert not mips_gadget(raw).has_unstable_op()

    def test_x86_substrings_do_not_apply(self):
        # "ja", "in ", "ins", and "out " would match these under the x86 rules.
        assert not mips_gadget("ins $a0, $a1, 0, 8 ; jalr $t9 ; nop").has_unstable_op()

    @pytest.mark.parametrize("raw", [
        "bnez $v0, 0x400010 ; nop ; jr $ra ; nop",
        "b 0x400010 ; nop",
        "j 0x400400 ; nop",
        "jal 0x400400 ; nop",
        "jr $ra ; jalr $t9 ; nop",
        "jr $t9 ; nop ; jr $ra ; nop",
        "break ; jr $ra ; nop",
        "mtc0 $a0, $12 ; jr $ra ; nop",
        "st.d $w0, 0($a0) ; jr $ra ; nop",
        "bz.w $w0, 0x400010 ; nop",
    ])
    def test_unstable(self, raw):
        assert mips_gadget(raw).has_unstable_op()

    def test_global_offset_table_call_is_uncontrolled(self):
        assert mips_gadget("addiu $a0, $sp, 0x20 ; lw $t9, -0x7f00($gp) ; jalr $t9 ; nop").has_unstable_op()
        assert mips_gadget("lw $t9, -0x7f00($gp) ; move $t8, $t9 ; jalr $t8 ; nop").has_unstable_op()
        # A $gp restored from the stack is attacker-influenced, not the module's GOT pointer.
        assert not mips_gadget("lw $gp, 0x10($sp) ; lw $t9, -0x7f00($gp) ; jalr $t9 ; nop").has_unstable_op()
        assert not mips_gadget("lw $t9, 0x10($sp) ; jalr $t9 ; nop").has_unstable_op()

    def test_compact_transfers_have_no_delay_slot(self):
        assert not mips_gadget("lw $ra, 0x1c($sp) ; jrc $ra").has_unstable_op()
        assert mips_gadget("jrc $t9 ; lw $ra, 0x1c($sp) ; jr $ra ; nop").has_unstable_op()
        # Without a delay slot, the next instruction already runs after the callee returns.
        assert mips.modifies(["jalrc $t9", "nop"], "a0")
        assert not mips.modifies(["jalr $t9", "nop"], "a0")
        assert not mips.modifies(["jalrc $t9", "nop"], "s1")


class TestSemantics:
    def test_written_registers(self):
        assert mips.written_registers("lw $ra, 0x1c($sp)") == {"$ra"}
        assert mips.written_registers("sw $ra, 0x1c($sp)") == frozenset()
        assert mips.written_registers("jalr $t9") == {"$ra"}
        assert mips.written_registers("jalr $s1, $t9") == {"$s1"}
        assert mips.written_registers("move $zero, $a0") == frozenset()
        assert mips.written_registers("mult $a0, $a1") == frozenset()

    def test_call_clobbers_only_caller_saved_registers_after_return(self):
        sequence = ["jalr $t9", "nop", "move $a1, $s1"]
        assert mips.modifies(sequence, "a0")
        assert mips.modifies(sequence, "ra")
        assert not mips.modifies(sequence, "s0")
        # A final call (only its delay slot follows) is the gadget's exit, not a clobber.
        assert not mips.modifies(["jalr $t9", "nop"], "a0")

    def test_memory_operand(self):
        assert mips.memory_operand("0x1c($sp)") == (0x1c, "$sp")
        assert mips.memory_operand("($a1)") == (0, "$a1")
        assert mips.memory_operand("-0x10($s8)") == (-0x10, "$fp")
        assert mips.memory_operand("$a1") is None

    @pytest.mark.parametrize(("instruction", "pair"), [
        ("move $a0, $s0", ("$a0", "$s0")),
        ("addu $a0, $s0, $zero", ("$a0", "$s0")),
        ("or $a0, $zero, $s0", ("$a0", "$s0")),
        ("addiu $a0, $s0, 0", ("$a0", "$s0")),
        ("move $a0, $zero", None),
        ("subu $a0, $zero, $s0", None),
        ("addiu $a0, $s0, 4", None),
    ])
    def test_copy(self, instruction, pair):
        assert mips.copy(instruction) == pair

    def test_transfer_source_follows_copies(self):
        assert mips.transfer_source(["move $t9, $s0", "jalr $t9", "nop"], 1) == "$s0"
        assert mips.transfer_source(["jalr $t9", "nop"], 0) == "$t9"
        assert mips.transfer_source(["lw $t9, 0x10($sp)", "jalr $t9", "nop"], 1) is None
        # The delay slot runs after the target is taken and cannot redirect it.
        assert mips.transfer_source(["jr $t9", "move $t9, $s0"], 0) == "$t9"

    def test_volatile_filter(self):
        assert mips_gadget("move $a1, $a0 ; jr $ra ; addiu $sp, $sp, 0x20").uses_only_volatile_regs()
        assert not mips_gadget("move $a1, $s0 ; jr $ra ; nop").uses_only_volatile_regs()
        assert not mips_gadget("move $sp, $a0 ; jr $ra ; nop").uses_only_volatile_regs()


class TestCommands:
    @pytest.mark.parametrize(("command", "expected"), [
        ("pop ra", {"0x400100", "0x400110", "0x4002e0"}),
        ("pop $s0", {"0x400110"}),
        ("call s0", {"0x400120"}),
        ("jump s1", {"0x400130"}),
        ("call t9", {"0x400140", "0x400270", "0x4002e0", "0x4002f0"}),
        ("stackaddr a0", {"0x400140"}),
        ("copyto a0", {"0x400130"}),
        ("copyto a1", {"0x400270", "0x4002f0"}),
        ("copy a0", {"0x400270"}),
        ("saveto a0 imm", {"0x400170", "0x400260"}),
        ("zero a0", {"0x400170"}),
        ("read a1", {"0x400180"}),
        ("writeptr a0", {"0x400190"}),
        ("writereg v1", {"0x400190"}),
        ("writebyte a0", {"0x4001a0"}),
        ("writeimm a2 0", {"0x400230"}),
        ("push s3", {"0x400220"}),
        ("pivot reg", {"0x4001b0"}),
        ("pivot imm", {"0x4001c0"}),
        ("inc a1", {"0x4001d0"}),
        ("dec a1", {"0x4001e0"}),
        ("add a0 a1", {"0x4001f0"}),
        ("add a1", {"0x4001f0"}),
        ("add a1 a0", {"0x4001f0"}),
        ("neg v0", {"0x400200"}),
        ("not v1", {"0x400210"}),
        ("memoff sp+0x1c", {"0x400100", "0x4002e0"}),
        ("memoff a0", {"0x400190", "0x4001a0"}),
        ("ret", {"0x400160", "0x4001c0"}),
        ("nop", {"0x400160", "0x400240"}),
        ("syscall", {"0x400250"}),
    ])
    def test_named_command(self, term, command, expected):
        assert addresses(term.execute(command)) == expected

    def test_returning_call_clobbers_caller_saved_registers(self, term):
        # 0x4002e0 and 0x4002f0 set $a0 before a call that returns into the gadget.
        assert {"0x4002e0", "0x4002f0"}.isdisjoint(addresses(term.execute("copyto a0")))
        # 0x4002f0 copies callee-saved $s1 after the call returns, so $a1 is reliable.
        assert "0x4002f0" in addresses(term.execute("copyto a1"))

    def test_delay_slot_of_returning_call_is_clobbered(self):
        source = (
            "0x00400100 : move $t9, $s1 ; jalr $t9 ; move $a0, $s0 ; lw $ra, 0x1c($sp) ; jr $ra ; addiu $sp, $sp, 0x20\n"
            "0x00400200 : move $t9, $s1 ; jalr $t9 ; move $a0, $s0\n"
        )
        term = Terminal(Gadgets([], input_stream=io.StringIO(source)))
        # The first call returns into the gadget after the callee may have changed $a0.
        assert addresses(term.execute("copyto a0")) == {"0x400200"}

    def test_volatile_modifier(self, term):
        assert addresses(term.execute("copy a0 /v")) == {"0x400270"}
        assert addresses(term.execute("copyto a1 /v")) == {"0x400270"}

    def test_full_catalog_modifier_includes_unstable(self, term):
        assert "0x400290" in addresses(term.execute("stackaddr a0 /n"))

    def test_unsupported_command_is_reported(self, term, capsys):
        assert term.execute("swap a0") == []
        assert "no MIPS equivalent" in capsys.readouterr().out

    def test_invalid_register_is_reported(self, term, capsys):
        assert term.execute("pop eax") == []
        assert "not a MIPS general-purpose register" in capsys.readouterr().out

    def test_text_search_unchanged(self, term):
        assert addresses(term.execute("? jr $ra ; nop")) == {"0x400160"}
        assert addresses(term.execute(". ^lw \\$ra")) == {"0x400100", "0x400110"}


class TestMixedCatalog:
    def test_each_architecture_uses_its_own_commands(self):
        catalog = Gadgets(
            [],
            input_stream=io.StringIO(ROPGADGET_MIPS),
            input_module="target",
        )
        catalog.add_gadget(Gadget(address="0x10001000", raw_string="pop eax ; ret", module="lib", arch="x86"))
        term = Terminal(catalog)

        assert addresses(term.execute("pop eax")) == {"0x10001000"}
        assert addresses(term.execute("pop ra")) == {"0x400100", "0x400110", "0x4002e0"}

    def test_x86_stack_address(self):
        catalog = Gadgets([], input_stream=io.StringIO("0x00401000 : push esp ; pop eax ; ret\n0x00401004 : lea ecx, [esp+0x10] ; ret\n"))
        term = Terminal(catalog)

        assert addresses(term.execute("stackaddr")) == {"0x401000", "0x401004"}
        assert addresses(term.execute("stackaddr ecx")) == {"0x401004"}


class TestOutput:
    def test_python_formatter_byte_order(self):
        assert 'pack(">L", 0x400000)' in PythonFormatter().format(mips_gadget("jr $ra ; nop"))
        assert 'pack("<L", 0x400000)' in PythonFormatter().format(mips_gadget("jr $ra ; nop", "mipsel"))

    def test_capabilities(self):
        contract = interface_contract()
        assert contract["architectures"] == ["x86", "x64", "mips", "mipsel"]
        assert "stackaddr" in contract["queries"]["command"]["commands"]

    def test_cli_arch_argument(self):
        assert cli.parse_arguments(["gadgets.txt", "--arch", "mipsel"]).arch == "mipsel"
        with pytest.raises(SystemExit):
            cli.parse_arguments(["--capabilities", "--arch", "mips"])

    def test_cli_jsonl_records_arch(self, tmp_path, monkeypatch, capsys):
        source = tmp_path / "target.txt"
        source.write_text(ROPGADGET_MIPS, encoding="utf-8")
        monkeypatch.setattr("sys.argv", ["ropcatalog", str(source), "--command", "pop ra", "--jsonl", "--fields", "address,arch"])

        assert cli.main() == 0
        record = json.loads(capsys.readouterr().out)
        assert record["count"] == 3
        assert {gadget["arch"] for gadget in record["gadgets"]} == {"mips"}
