# Contributing

Read `AGENTS.md` and `PHASE.lock` first. Contributions outside the active phase will be closed without merge.

1. Create a focused branch.
2. Add deterministic tests before or with the implementation.
3. Preserve signed-refusal and fail-closed sandbox behaviour.
4. Run `ruff`, `mypy`, `pytest`, and `python -m build`.
5. Explain security-boundary changes in the pull request.

Repository hygiene checks can validate only the files and workflow definitions in this checkout. Branch protection, signing keys and secrets, signed release tags, PyPI trusted publishing, and GitHub release publication remain owner-only actions described in `docs/RELEASE.md`.

A change may not reduce parity thresholds, bypass a refusal, introduce handwritten unsafe Rust, log raw test cases by default, or make network isolation optional in CI.
