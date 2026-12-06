# Contributing

Read `AGENTS.md` and `PHASE.lock` first. Contributions outside the active phase will be closed without merge.

1. Create a focused branch.
2. Add deterministic tests before or with the implementation.
3. Preserve signed-refusal and fail-closed sandbox behaviour.
4. Run `ruff`, `mypy`, `pytest`, and `python -m build`.
5. Explain security-boundary changes in the pull request.

A change may not reduce parity thresholds, bypass a refusal, introduce handwritten unsafe Rust, log raw test cases by default, or make network isolation optional in CI.
