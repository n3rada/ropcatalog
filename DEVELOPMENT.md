# Development Guide

ROPcatalog is a deterministic post-extraction catalogue and retrieval layer. It reads existing extractor output, normalizes gadgets, filters unsuitable candidates, and exposes the same human search commands through the REPL, single-command, batch, JSONL, and serve interfaces. It does not scan binaries, model complete instruction effects, synthesize chains, or prove target behavior.

## Architecture

```mermaid
flowchart TD
  operator(("Operator or client"))
  extractors["rp++, ROPgadget,<br/>or Ropper output"]
  catalog["Reusable catalogue<br/>ropcatalog.catalog.v1"]
  cli["Input validation and dispatch<br/>cli.py"]
  gadgets["Parsing, provenance,<br/>filtering and deduplication<br/>gadgets.py"]
  requests["Typed retrieval requests<br/>requests.py"]
  workflows["Bounded result workflows<br/>workflows.py"]
  terminal["Shared search commands<br/>terminal.py"]
  human["REPL or formatted output"]
  machine["JSONL, artifacts,<br/>or served responses"]

  operator --> cli
  extractors --> cli
  catalog --> cli
  cli --> gadgets
  cli --> requests
  requests --> workflows
  workflows --> terminal
  terminal --> human
  workflows --> machine
```

## Core Contracts

- Support rp++, ROPgadget, Ropper, and `ropcatalog.catalog.v1` without becoming an extractor.
- Preserve source provenance, architecture, address kind, instruction order, opcode bytes, normalized raw instructions, and deterministic stable identifiers.
- Keep the REPL, command, batch, JSONL, and serve interfaces on the shared `Terminal` implementation.
- Bound machine output with `--limit`; keep standard output parseable and report failures honestly.
- Treat instruction-based search commands as targeted retrieval heuristics, not proof of complete gadget behavior.
- Keep Python 3.10 compatibility and deterministic offline tests.

## Source Map

| Path | Responsibility |
| --- | --- |
| `src/ropcatalog/cli.py` | Argument contracts, source collection, interface dispatch |
| `src/ropcatalog/core/gadgets.py` | Gadget normalization, extractor parsing, provenance, filtering, reusable catalog |
| `src/ropcatalog/core/registers.py` | Architecture-aware register aliases used by targeted commands |
| `src/ropcatalog/core/mips.py` | MIPS32 operand parsing, register writes, delay slots, and stability rules |
| `src/ropcatalog/interface/terminal.py` | REPL, shared search commands, and per-architecture command dispatch |
| `src/ropcatalog/interface/mips_commands.py` | MIPS implementations of the named retrieval commands |
| `src/ropcatalog/application/requests.py` | Typed query and stable-ID request validation |
| `src/ropcatalog/application/workflows.py` | Bounded query execution and record serialization |
| `src/ropcatalog/interface/output.py` | Capability contract, canonical JSONL, module artifacts |
| `src/ropcatalog/interface/serve.py` | Long-running line-oriented JSONL request loop |

## Loading and Identity

ANSI escapes are removed before parsing. Every gadget retains its module, source SHA-256, source identifier, address kind, architecture, optional extractor version, and opcode bytes. Per-module uniqueness uses source, module, and normalized instructions. Default iteration excludes unstable gadgets; `--all` disables duplicate removal, and `/n` explicitly includes normally filtered candidates for named commands.

Supported architectures are `x86`, `x64`, `mips` (big-endian), and `mipsel`. MIPS is detected from `$`-prefixed registers. Extractor text carries no byte order, so detection reports `mips` and announces the assumption; `--arch` overrides detection for extractor text only, never for catalog records.

Address meaning remains explicit: `rva` may be rebased, `va` is absolute, and `unknown` is not silently treated as either. Preserve `ropcatalog.catalog.v1` compatibility or introduce a new schema rather than mutating saved records.

## Machine Interfaces

Batch and serve requests accept exactly one of `query`, `command`, or `gadget_id`. Reject unsupported keys rather than guessing. Gadget records may include stable IDs, provenance, architecture, address kind, bytes, raw instructions, instruction arrays, and formatted output. They deliberately contain no inferred side effects or chain-validity claims.

JSONL and serve output emit one canonical object per response. Routine diagnostics stay on standard error or are suppressed in machine modes. `--fields` reduces gadget records, and `--artifact-dir` writes deterministic module filenames.

## Common Changes

When adding an extractor format, extend format detection and parsing in `gadgets.py` while preserving generic parsing and provenance. When adding a named retrieval command, keep execution in `terminal.py` and update the capability contract, README, and real-example command coverage. `Terminal` sends MIPS gadgets to `mips_commands.py` and all others to the x86/x64 handlers, so give a new command a MIPS handler or let it report that it has no MIPS equivalent. MIPS checks must read register effects from `core/mips.py`, which accounts for delay slots and for linking calls that return into the gadget, rather than matching instruction text. Prefer conservative targeted checks; return candidates for human or agent review rather than claiming modeled execution effects.

Run the affected tests, or the full suite with:

```shell
uv run pytest -v
```
