from pathlib import Path

import pytest

from ropcatalog.core.gadgets import Gadgets
from ropcatalog.interface.terminal import Terminal


EXAMPLE = (
    Path(__file__).parents[1]
    / "examples"
    / "windows-11-enterprise-10.0.22631"
    / "version.dll.txt"
)

COMMAND_CASES = [
    ("list", "ret"),
    ("? mov eax, 0x00000200 ; ret", "mov eax, 0x00000200 ; ret"),
    ("/ mov eax, 0x00000200", "mov eax, 0x00000200 ; ret"),
    (". ^mov eax, 0x00000200 ; ret$", "mov eax, 0x00000200 ; ret"),
    ("memoff rbp+0x30", "mov eax, [rbp+0x30] ; add rsp, 0x20 ; pop rbp ; ret"),
    ("ret", "ret"),
]


@pytest.fixture(scope="module")
def real_windows_terminal():
    return Terminal(Gadgets([EXAMPLE], address_kind="rva"))


def test_real_windows_rp_example():
    catalog = Gadgets([EXAMPLE], address_kind="rva")
    catalog.use_full_catalog(True)
    parsed = list(catalog)

    assert catalog.full_count == 450
    assert {gadget.arch for gadget in parsed} == {"x64"}
    assert {gadget.module for gadget in parsed} == {"version.dll"}
    assert {gadget.address_kind for gadget in parsed} == {"rva"}
    assert {gadget.extractor for gadget in parsed} == {"rp++"}
    assert all(gadget.bytes_hex for gadget in parsed)
    assert any(gadget.raw == "ret" and gadget.bytes_hex == "c3" for gadget in parsed)


@pytest.mark.parametrize(("command", "expected_raw"), COMMAND_CASES)
def test_retrieval_command_against_real_example(
    real_windows_terminal, command, expected_raw
):
    results = real_windows_terminal.execute(command)

    assert any(gadget.raw == expected_raw for gadget in results)
