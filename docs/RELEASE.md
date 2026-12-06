# Release Runbook

## Purpose

This runbook releases the Phase 1 Python package and creates matching GitHub release evidence. A release is blocked unless the complete Python matrix, generated Rust end-to-end tests, required Linux network isolation, signed-tag checks, package build, provenance attestation, and trusted PyPI publishing all succeed.

## Roles

- **Release owner:** creates and signs the tag, watches the workflow, and makes the go/no-go decision.
- **Reviewer:** confirms CI, version, changelog, dependency, licence, and permission changes.
- **Security owner:** handles any secret or signing-key incident. For a solo-maintained repository, perform each role as a separate checklist pass.

## Pre-release checklist

- [ ] **[BLOCKER]** `PHASE.lock` still authorises every shipped capability.
- [ ] **[BLOCKER]** `main` contains the intended release commit and all required CI checks are green.
- [ ] **[BLOCKER]** `pyproject.toml` and `src/oxidelift/__init__.py` contain the same SemVer version.
- [ ] **[BLOCKER]** `CHANGELOG.md` describes the release and has no unknown claims.
- [ ] **[BLOCKER]** No open security incident or unresolved secret-scanning finding exists.
- [ ] **[BLOCKER]** Dependency review has no disallowed licence or moderate-or-higher vulnerability.
- [ ] **[BLOCKER]** The GitHub `pypi` environment requires reviewer approval.
- [ ] **[BLOCKER]** PyPI trusted publishing is configured for this repository, the `release.yml` workflow, and the `pypi` environment.
- [ ] **[IMPORTANT]** `main` protection requires the nine `test` checks, `rust-e2e`, `dependency-review`, and `secret-scan` for pull requests.
- [ ] **[IMPORTANT]** Force pushes and branch deletion are blocked on `main`.

## Gate 1: validate the release candidate

Run the Release workflow manually with the existing signed tag and `publish=false`. Do not publish if any job fails.

The workflow verifies that:

1. The tag is annotated, cryptographically signed, and reachable from `main`.
2. The tag exactly matches the package version.
3. Python 3.11, 3.12, and 3.13 pass on Linux, macOS, and Windows.
4. Ruff, strict mypy, coverage, package build, generated Rust checks, Clippy, 100% differential parity, the 40% CPU gate, and required network isolation pass.
5. Exactly one wheel and one source distribution are built.

## Gate 2: create the signed tag

From a clean local clone with a configured signing identity:

```bash
git switch main
git pull --ff-only
git status --short
git tag -s v0.1.0 -m "OxideLift v0.1.0"
git verify-tag v0.1.0
git push origin v0.1.0
```

Pushing the tag runs the complete release workflow and, after environment approval, publishes through PyPI trusted publishing. The workflow then creates the GitHub release and attaches the wheel and source distribution.

## Gate 3: post-publish verification

- [ ] **[BLOCKER]** The PyPI project version is visible and its files match the workflow artifacts.
- [ ] **[BLOCKER]** The GitHub release points to the same signed tag and contains both distributions.
- [ ] **[BLOCKER]** Build provenance is present for both distributions.
- [ ] **[BLOCKER]** Install into a clean Python 3.12 environment with `python -m pip install oxidelift==0.1.0`.
- [ ] **[BLOCKER]** Run `oxidelift doctor` and the five-minute local proof from `README.md`.
- [ ] **[IMPORTANT]** Record the release workflow URL and release commit in the operations log.
- [ ] **[IMPORTANT]** Monitor issues and security reports for 72 hours.

## Rollback and incident response

Published PyPI files are immutable and must not be replaced. If the release is faulty:

1. Stop promotion in consuming repositories.
2. Mark the PyPI version as yanked, with a precise reason.
3. Preserve the signed tag, workflow logs, provenance, receipts, and failing case digests.
4. Fix forward with a reviewed patch release such as `v0.1.1`; never move or recreate `v0.1.0`.
5. If credentials or signing material were exposed, revoke or rotate them before any new release.
6. Publish a GitHub security advisory when confidentiality or integrity may be affected.

A failed blocker means **no release**. There is no manual bypass for parity, CPU reduction, sandboxing, tag signature, secret scanning, or version consistency.
