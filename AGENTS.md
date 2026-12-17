# Repository instructions

## Project

ROPcatalog is a Python 3.10+ post-extraction x86, x64, and 32-bit MIPS ROP gadget catalogue, semantic search engine, and bounded chain synthesiser. It consumes output from existing extractors; it does not scan or disassemble binaries itself.

Read [`DEVELOPMENT.md`](DEVELOPMENT.md) when changing source parsing, gadget semantics, search commands, constraints, synthesis, verification, machine interfaces, formatting, or artefact handling. For focused changes, read only the relevant section and its linked files.

Before preparing a commit, pull the current branch with `git pull --rebase --autostash`; never commit against stale remote history. Then follow [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Core contracts

- Support rp++, ROPgadget, Ropper, and `ropcatalog.catalog.v1` inputs without turning the project into another extractor.
- Keep extractor provenance, address kind, architecture, instruction order, semantic effects, and stable identifiers deterministic.
- Model only supported instruction effects. Preserve `unknown` evidence rather than inventing safety or state.
- Keep the REPL, single-command, batch, JSONL, and serve interfaces on the shared `Terminal` and application workflows.
- Machine-readable modes must keep standard output parseable, bound results, and report rejection or verification limitations honestly.
- Keep synthesis deterministic and constrained by beam width, depth, node, per-effect, and chain-word limits.
- Treat Capstone and Unicorn verification as optional evidence; emulation is not proof that a chain works in the complete target process.
- Preserve Python 3.10 compatibility, complete callable typing/docstrings, and the existing import-section convention.

## Verification

Run the affected tests, or the full suite with:

```shell
uv run pytest -v
```
