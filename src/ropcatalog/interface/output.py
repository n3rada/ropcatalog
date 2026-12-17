"""Machine-readable interface contracts and output transports."""

# Built-in imports
import json
from pathlib import Path
import re
from typing import Any, TextIO

# Local library imports
from ..core import registers
from . import terminal

def interface_contract() -> dict[str, Any]:
    """Return the machine-readable interface and schema capabilities.

    Returns:
        Machine-readable supported input, query, and output capabilities.
    """
    return {
        "schema": "ropcatalog.capabilities.v1",
        "inputs": ["rp++", "ROPgadget", "Ropper", "ropcatalog.catalog.v1"],
        "queries": {
            "exact": {"argument": "--query", "repeatable": True},
            "command": {
                "argument": "--command",
                "commands": sorted(terminal.Terminal.SUPPORTED_QUERY_COMMANDS),
                "modifiers": ["/n", "/v"],
            },
            "batch": {
                "argument": "--batch",
                "record_keys": ["id", "query|command|gadget_id"],
            },
            "serve": {"argument": "--serve", "transport": "JSONL standard input/output"},
        },
        "address_kinds": ["unknown", "rva", "va"],
        "architectures": list(registers.SUPPORTED_ARCHITECTURES),
        "gadget_fields": [
            "id", "source_id", "source_sha256", "extractor", "extractor_version", "module",
            "address", "address_kind", "arch", "bytes", "raw", "instructions", "formatted",
        ],
        "outputs": [
            "ropcatalog.query.v1", "ropcatalog.lookup.v1", "ropcatalog.catalog.v1",
        ],
    }


def write_jsonl(records: list[dict[str, Any]], stream: TextIO) -> None:
    """Write canonical one-object-per-line JSON records.

    Args:
        records: Machine-readable result records.
        stream: Text stream receiving JSONL output.
    """
    for record in records:
        print(json.dumps(record, separators=(",", ":"), sort_keys=True), file=stream)


def write_module_artifacts(records: list[dict[str, Any]], artifact_dir: Path, modules: set[str]) -> list[Path]:
    """Write query records to deterministic per-module artifact files.

    Args:
        records: Machine-readable result records.
        artifact_dir: Directory in which module-specific JSONL artifacts are written.
        modules: Modules represented in the output records.

    Returns:
        Artifact paths in deterministic module order.
    """
    artifact_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for module in sorted(modules):
        safe_module = re.sub(r"[^A-Za-z0-9_.-]", "_", module)
        path = artifact_dir / f"{safe_module}.ropcatalog.jsonl"
        module_records = []
        for record in records:
            module_record = dict(record)
            module_record["module"] = module
            module_record["gadgets"] = [
                gadget for gadget in record["gadgets"] if gadget["module"] == module
            ]
            module_record["count"] = len(module_record["gadgets"])
            module_records.append(module_record)
        with path.open("w", encoding="utf-8") as stream:
            write_jsonl(module_records, stream)
        paths.append(path)
    return paths


