"""Application workflows for deterministic gadget retrieval."""

# Built-in imports
from collections.abc import Sequence
import re
import sys
from typing import Any, TextIO

# Local library imports
from ..core import gadgets
from ..interface import formatters
from ..interface import terminal
from .requests import BatchRequest, GadgetLookup, Query


def gadget_to_record(
    gadget: gadgets.Gadget,
    formatter: formatters.GadgetFormatter,
    with_base_address: bool,
    fields: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Serialize one gadget for JSONL output.

    Args:
        gadget: Gadget to inspect, rank, format, or apply.
        formatter: Formatter used to render gadgets in output records.
        with_base_address: Whether formatted addresses use base expressions.
        fields: Optional JSONL gadget fields to retain.

    Returns:
        Machine-readable gadget record containing the selected fields.
    """
    record = {
        "id": gadget.identifier,
        "source_id": gadget.source_id,
        "source_sha256": gadget.source_sha256,
        "extractor": gadget.extractor,
        "extractor_version": gadget.extractor_version,
        "module": gadget.module,
        "address": gadget.address,
        "address_kind": gadget.address_kind,
        "arch": gadget.arch,
        "bytes": gadget.bytes_hex,
        "instructions": gadget.instructions,
        "raw": gadget.raw,
        "formatted": formatter.format(gadget, with_base_address),
    }
    if gadget.bytes_hex is None:
        record.pop("bytes")
    if gadget.extractor_version is None:
        record.pop("extractor_version")
    if fields:
        return {field: record.get(field) for field in fields}
    return record


def execute_queries(
    console: terminal.Terminal,
    queries: Sequence[BatchRequest],
    formatter: formatters.GadgetFormatter,
    with_base_address: bool,
    limit: int | None,
    diagnostics_stream: TextIO = sys.stderr,
    fields: tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """Execute validated requests against a loaded catalog.

    Args:
        console: Terminal instance bound to the loaded gadget catalog.
        queries: Validated retrieval or stable-ID lookup requests.
        formatter: Formatter used to render gadgets in output records.
        with_base_address: Whether formatted addresses use base expressions.
        limit: Maximum number of gadgets to emit per request.
        diagnostics_stream: Stream receiving non-result diagnostics.
        fields: Optional JSONL gadget fields to retain.

    Returns:
        One result record for every input request.
    """
    records = []
    for query in queries:
        if isinstance(query, GadgetLookup):
            records.append(
                _execute_lookup(console, query, formatter, with_base_address, fields)
            )
            continue
        candidates, error = _search_candidates(console, query, diagnostics_stream)
        records.append(
            _query_record(
                query, candidates, error, formatter, with_base_address, limit, fields
            )
        )
    return records


def _execute_lookup(
    console: terminal.Terminal,
    lookup: GadgetLookup,
    formatter: formatters.GadgetFormatter,
    with_base_address: bool,
    fields: tuple[str, ...] | None,
) -> dict[str, Any]:
    """Retrieve a gadget by stable identifier.

    Args:
        console: Terminal instance bound to the loaded gadget catalog.
        lookup: Stable gadget-ID lookup request.
        formatter: Formatter used to render gadgets in output records.
        with_base_address: Whether formatted addresses use base expressions.
        fields: Optional JSONL gadget fields to retain.

    Returns:
        Stable-ID lookup record.
    """
    matches = [
        gadget for gadget in console.gadgets if gadget.identifier == lookup.gadget_id
    ]
    record = {
        "schema": "ropcatalog.lookup.v1",
        "id": lookup.identifier,
        "gadget_id": lookup.gadget_id,
        "status": "ok" if matches else "no_match",
        "count": len(matches),
        "gadgets": [
            gadget_to_record(gadget, formatter, with_base_address, fields)
            for gadget in matches
        ],
    }
    if not matches:
        record["failure"] = "gadget_id_not_found"
    return record


def _search_candidates(
    console: terminal.Terminal, query: Query, diagnostics_stream: TextIO
) -> tuple[list[gadgets.Gadget], str | None]:
    """Run one retrieval request while isolating routine diagnostics.

    Args:
        console: Terminal instance bound to the loaded gadget catalog.
        query: Validated request to execute or serialize.
        diagnostics_stream: Stream receiving non-result diagnostics.

    Returns:
        Candidate gadgets and an optional command error.
    """
    console_input = query.command
    if query.raw_gadget and not query.command.startswith("?"):
        console_input = f"? {query.command}"
    command_name = console_input.split(maxsplit=1)[0].lower()
    if command_name not in console.query_command_names:
        return [], "unrecognized_command"
    real_stdout = sys.stdout
    try:
        sys.stdout = diagnostics_stream
        results = console.execute(console_input)
    except re.error:
        return [], "invalid_regex"
    except SystemExit:
        return [], "command_exited"
    finally:
        sys.stdout = real_stdout
    return sorted(results, key=gadgets.sort_key), None


def _query_record(
    query: Query,
    candidates: list[gadgets.Gadget],
    error: str | None,
    formatter: formatters.GadgetFormatter,
    with_base_address: bool,
    limit: int | None,
    fields: tuple[str, ...] | None,
) -> dict[str, Any]:
    """Build a bounded deterministic query result.

    Args:
        query: Validated request to execute or serialize.
        candidates: Candidate gadgets to serialize.
        error: Failure reported while executing the request.
        formatter: Formatter used to render gadgets in output records.
        with_base_address: Whether formatted addresses use base expressions.
        limit: Maximum number of gadgets to emit per request.
        fields: Optional JSONL gadget fields to retain.

    Returns:
        Bounded query result and explicit failure status.
    """
    total = len(candidates)
    results = candidates[:limit] if limit is not None else candidates
    record = {
        "schema": "ropcatalog.query.v1",
        "id": query.identifier,
        "query": query.command,
        "status": "error" if error else ("ok" if results else "no_match"),
        "count": len(results),
        "total": total,
        "truncated": len(results) < total,
        "gadgets": [
            gadget_to_record(gadget, formatter, with_base_address, fields)
            for gadget in results
        ],
        "ranking": "instruction-count-v1",
    }
    if error:
        record["failure"] = error
    elif not results:
        record["failure"] = "no_candidates"
    return record
