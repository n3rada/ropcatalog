# Contributing

Thank you for improving ROPcatalog. Follow the architecture, semantic modelling, and interface contracts in [`DEVELOPMENT.md`](DEVELOPMENT.md).

## Workflow

1. Work on a focused branch.
2. Before committing, update it from its configured upstream with `git pull --rebase --autostash`.
3. Run the relevant tests, or the full suite with `uv run pytest -v`.
4. Submit a pull request that explains the behaviour changed, its modelling or interface implications, and how it was verified.

## Commit Conventions

- Submit one focused, signed commit for a completed change. Amend it during iteration instead of adding fixup commits.
- Use the [Conventional Commits 1.0.0 specification](https://www.conventionalcommits.org/en/v1.0.0/) with a short, one-line subject and no commit body: `type(scope): summary` or `type: summary`.
- Use `feat`, `fix`, `refactor`, `test`, `docs`, or `chore` as appropriate. Omit the scope rather than using empty parentheses.
- Commit with the human contributor's configured identity. Never add an AI or LLM as a co-author or include AI-generated attribution trailers.
- The human contributor is responsible for understanding, reviewing, signing, and owning every submitted change.
- Preserve another contributor's commits and authorship on shared pull requests unless a history rewrite is explicitly agreed.

Examples: `feat(synthesis): support locked pivots`, `fix(jsonl): preserve clean standard output`, `test(semantics): cover partial registers`, and `docs: explain address kinds`.

Avoid vague subjects such as `fix stuff`, empty scopes such as `feat(): add search`, multi-line messages, and AI `Co-authored-by` trailers.
