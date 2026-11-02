# Development Guide

This guide describes ROPcatalog's architecture, semantic model, interface contracts, and extension paths. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the human contribution workflow and commit conventions.

## Scope and Runtime

ROPcatalog is a post-processing layer. It reads gadget extractor text or a reusable ROPcatalog catalogue, assigns provenance, models instruction effects, filters and ranks candidates, and optionally builds a bounded chain plan. Binary discovery and full-target exploit validation remain outside this repository.

- Support Python 3.10 through the upper bound declared in [`pyproject.toml`](pyproject.toml).
- Use `uv` for the environment and dependency workflow.
- Keep the required dependency set small. Capstone re-disassembly and Unicorn emulation are optional capabilities loaded only when requested.
- Keep behaviour portable across Linux, Windows, and macOS. Windows is a target and operator use case, not a licence for platform-specific local paths or process assumptions.

## Architecture

```mermaid
flowchart TD
  node_operator(("Operator or client"))
  node_extractors["rp++, ROPgadget,<br/>or Ropper output"]
  node_catalog["Reusable catalogue<br/>ropcatalog.catalog.v1"]
  node_cli["CLI validation and dispatch<br/>cli.py"]
  node_gadgets["Parsing, provenance,<br/>filtering and deduplication<br/>gadgets.py"]
  node_terminal["Shared semantic command layer<br/>terminal.py"]
  node_requests["Typed batch requests<br/>requests.py"]
  node_workflows["Query and planning workflows<br/>workflows.py"]
  node_semantics["Instruction effects<br/>semantics.py"]
  node_synthesis["Bounded chain search<br/>synthesis.py"]
  node_verification["Optional Capstone and<br/>Unicorn evidence<br/>verification.py"]
  node_human["REPL or formatted output"]
  node_machine["JSONL, artefacts,<br/>or served responses"]

  node_operator --> node_cli
  node_extractors --> node_cli
  node_catalog --> node_cli
  node_cli --> node_gadgets
  node_gadgets --> node_semantics
  node_gadgets --> node_terminal
  node_cli --> node_requests
  node_requests --> node_workflows
  node_workflows --> node_terminal
  node_workflows --> node_synthesis
  node_synthesis --> node_semantics
  node_synthesis --> node_verification
  node_terminal --> node_human
  node_workflows --> node_machine
```

## Source Map

| Path | Responsibility |
| --- | --- |
| [`src/ropcatalog/cli.py`](src/ropcatalog/cli.py) | Argument contracts, input collection, catalogue loading, interface dispatch |
| [`src/ropcatalog/core/gadgets.py`](src/ropcatalog/core/gadgets.py) | Gadget object, extractor parsing, provenance, stability filtering, reusable catalogue format |
| [`src/ropcatalog/core/registers.py`](src/ropcatalog/core/registers.py) | Architecture-aware register aliases and canonicalisation |
| [`src/ropcatalog/core/semantics.py`](src/ropcatalog/core/semantics.py) | Instruction parsing, effects, unknowns, and base quality cost |
| [`src/ropcatalog/interface/terminal.py`](src/ropcatalog/interface/terminal.py) | REPL and shared exact/semantic command implementations |
| [`src/ropcatalog/application/requests.py`](src/ropcatalog/application/requests.py) | Typed validation for JSONL queries, plans, and synthesis requests |
| [`src/ropcatalog/application/workflows.py`](src/ropcatalog/application/workflows.py) | Constraints, contextual ranking, stable lookup, plans, and result schemas |
| [`src/ropcatalog/core/synthesis.py`](src/ropcatalog/core/synthesis.py) | Bounded semantic index, search state, chain layout, and emitters |
| [`src/ropcatalog/core/verification.py`](src/ropcatalog/core/verification.py) | Optional byte re-disassembly and bounded local emulation |
| [`src/ropcatalog/interface/output.py`](src/ropcatalog/interface/output.py) | Capability contract, canonical JSONL, field selection, module artefacts |
| [`src/ropcatalog/interface/serve.py`](src/ropcatalog/interface/serve.py) | Long-running line-oriented JSONL request loop |

## Loading and Gadget Identity

[`Gadgets`](src/ropcatalog/core/gadgets.py) accepts extractor files and standard-input content after the CLI resolves paths and directory members. ANSI escapes are removed, the architecture and extractor are detected, and every parsed gadget retains its source module, full source SHA-256, shortened source identifier, address kind, opcode bytes when available, and analysed semantics.

The gadget identifier must remain stable for the same source and gadget. Per-module uniqueness uses source, module, and instruction text rather than collapsing equal instructions from distinct sources. Default iteration excludes unstable gadgets; `--all` disables duplicate removal, not stability filtering. `/n` is the explicit semantic-query path for including normally rejected candidates.

Address meaning is explicit:

- `rva` may be resolved with a supplied module base or emitted as a base-relative expression.
- `va` is already absolute and must not be rebased.
- `unknown` remains unresolved rather than being silently treated as either kind.

Changes to catalogue records must preserve `ropcatalog.catalog.v1` compatibility or introduce an explicit new schema. Do not mutate stable identifiers merely to change presentation.

## Semantic Search and Modelling

[`Terminal`](src/ropcatalog/interface/terminal.py) is shared by interactive, command, batch, and serve workflows. Add or modify a semantic command there, then keep `SUPPORTED_QUERY_COMMANDS`, CLI help, the machine-readable capability contract, README documentation, and real-example command coverage consistent.

[`semantics.analyze()`](src/ropcatalog/core/semantics.py) models register reads and writes, clobbers, assignments, memory effects, stack changes, flags, terminators, and other control flow. Conservative modelling is a feature: record unsupported effects in `unknown`, retain unresolved expressions, and let query constraints or synthesis reject them. Do not infer that an unmodelled instruction is harmless.

Register names pass through architecture-specific canonicalisation. Partial registers, x86/x64 aliases, and memory operands need focused tests because mistakes affect search, constraints, and synthesis simultaneously.

## Request, Output, and Artefact Contracts

[`requests.py`](src/ropcatalog/application/requests.py) validates every machine request into a typed `Query`, `Plan`, `Synthesis`, or `GadgetLookup`. Reject unknown keys and conflicting modes rather than guessing caller intent.

[`workflows.py`](src/ropcatalog/application/workflows.py) is the application layer for filtering, contextual cost, stable-ID lookup, fixed plans, synthesis, and schema-shaped responses. Keep the REPL focused on user interaction and keep domain modelling out of serializers.

Machine-readable output has stricter rules than interactive output:

- `--jsonl` and `--serve` emit one canonical JSON object per response on standard output.
- Routine loading and diagnostic text stays on standard error or is suppressed unless `--verbose` requests it.
- `--limit` bounds emitted gadgets while retaining complete counts and rejection evidence.
- `--fields` reduces gadget records without silently altering request or result semantics.
- `--artifact-dir` writes deterministic, sanitised module filenames and must not mix status text into artefacts.
- `--serve` flushes every response and continues after a malformed request by returning an error record.

Do not rename output schemas, fields, statuses, failure values, stable IDs, or capability entries casually. Treat them as an interface used by pipelines and coding agents.

## Bounded Synthesis and Verification

Synthesis operates on the same semantic facts and constraints as retrieval. [`Synthesizer`](src/ropcatalog/core/synthesis.py) applies locked gadgets first, keeps immutable search state, indexes candidates by useful effect, enforces architecture compatibility, deduplicates states, and stops at the requested beam-width, depth, node, and per-effect limits. Ranking and alternatives must remain deterministic.

Chain construction must keep gadget words, padding, continuations, ABI shadow space, stack alignment, relocations, resolved values, and mitigation issues explicit. A result may contain unresolved assumptions. Never upgrade `unavailable` or `incomplete` evidence into a claim of validity.

Verification levels have distinct meanings:

- `syntactic` uses the conservative internal model.
- `bytes` optionally asks Capstone to compare extractor bytes with instruction text without executing them.
- `emulate` optionally runs a fully resolved bounded chain under Unicorn and validates the requested concrete register postconditions.

Unicorn executes bytes only in its local emulator. It does not execute against the target, model a complete process, prove writable-memory assumptions, or guarantee mitigation bypasses.

## Common Change Paths

### Add an extractor format

Extend detection and parsing in [`gadgets.py`](src/ropcatalog/core/gadgets.py). Preserve generic parsing for compatible lines, source hashing, architecture detection, and provenance. Add representative output to tests without requiring the extractor executable.

### Add instruction semantics

Extend [`semantics.py`](src/ropcatalog/core/semantics.py) and register canonicalisation only as needed. Cover exact effects, clobbers, stack delta, terminator, and unknown behaviour. Add synthesis tests when the new effect can satisfy a chain goal.

### Add a query or constraint

Keep interactive execution in [`terminal.py`](src/ropcatalog/interface/terminal.py), typed input validation in [`requests.py`](src/ropcatalog/application/requests.py), and filtering/ranking in [`workflows.py`](src/ropcatalog/application/workflows.py). Update capabilities, documentation, and real-example coverage.

### Change synthesis

Preserve explicit bounds and deterministic ordering. Test solved and exhausted searches, locked gadgets, architecture mixing, ABI framing, unresolved addresses, bad words, and verification fallbacks as applicable.

## Code and Test Requirements

- Group imports under the repository's existing built-in, external, and local headings.
- Use modern annotations supported by Python 3.10 and keep parameter and return types honest.
- Every production function is checked for a meaningful docstring, annotated parameters and return, documented arguments, and a documented non-`None` result.
- Prefer focused functions in the existing layer over new generic abstractions or changes to the large terminal dispatcher unrelated to the task.
- Keep deterministic tests offline. Use committed extractor examples and optional-dependency fallbacks rather than live target processes or network services.

Run `uv run pytest -v`. At minimum, run source-quality tests plus the closest parser, semantic, query, formatter, synthesis, or interface tests for the changed contract.
