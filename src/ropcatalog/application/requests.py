"""Validated batch and JSONL retrieval request models."""

# Built-in imports
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys


@dataclass(frozen=True)
class Query:
    identifier: str
    command: str
    raw_gadget: bool = False


@dataclass(frozen=True)
class GadgetLookup:
    identifier: str
    gadget_id: str


BatchRequest = Query | GadgetLookup


def parse_batch_queries(path: str) -> list[BatchRequest]:
    """Read and validate plain or JSONL retrieval requests.

    Args:
        path: Batch request path, or ``-`` for standard input.

    Returns:
        Validated requests in input order.

    Raises:
        ValueError: If the path cannot be read or any request is invalid.
    """
    if path == "-":
        lines = sys.stdin
    else:
        try:
            lines = Path(path).read_text(encoding="utf-8").splitlines()
        except OSError as error:
            raise ValueError(f"cannot read batch file '{path}': {error}") from error

    queries = []
    for line_number, line in enumerate(lines, 1):
        query = _parse_batch_line(line, line_number)
        if query is not None:
            queries.append(query)
    return queries


def _parse_batch_line(line: str, line_number: int) -> BatchRequest | None:
    """Parse one batch input line into a typed retrieval request.

    Args:
        line: One batch-input line.
        line_number: One-based batch line number used in validation errors.

    Returns:
        Typed request, or ``None`` for blank and comment lines.

    Raises:
        ValueError: If the line is not a supported plain or JSON request.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if not line.startswith("{"):
        return Query(str(line_number), line, True)
    try:
        request = json.loads(line)
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON on batch line {line_number}: {error.msg}") from error
    if not isinstance(request, dict):
        raise ValueError(f"batch line {line_number} must be a JSON object")

    request_keys = {key for key in ("query", "command", "gadget_id") if key in request}
    if len(request_keys) != 1:
        raise ValueError(
            f"batch line {line_number} requires exactly one of 'query', 'command', or 'gadget_id'"
        )
    unexpected = sorted(set(request) - {"id", *request_keys})
    if unexpected:
        raise ValueError(
            f"batch line {line_number} has unsupported keys: {', '.join(unexpected)}"
        )

    identifier = str(request.get("id", line_number))
    if "gadget_id" in request:
        gadget_id = request["gadget_id"]
        if not isinstance(gadget_id, str) or not re.fullmatch(
            r"[0-9a-fA-F]{16}", gadget_id
        ):
            raise ValueError(
                f"batch line {line_number} gadget_id must be a 16-character hexadecimal ID"
            )
        return GadgetLookup(identifier, gadget_id.lower())

    command = request["query"] if "query" in request else request["command"]
    if not isinstance(command, str) or not command.strip():
        raise ValueError(f"batch line {line_number} requires a non-empty query or command")
    return Query(identifier, command.strip(), "query" in request)
