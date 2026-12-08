# Release Runbook

## Purpose

This runbook releases the Phase 1 Python package and creates matching GitHub release evidence. A release is blocked unless the complete Python matrix, generated Rust end-to-end tests, supply-chain audits, required Linux network isolation, signed-tag checks, package build, provenance attestation, and trusted PyPI publishing all succeed.

## Roles

- **Release owner:** creates and signs the tag, watches validation, and makes the go/no-go decision.
- **Reviewer:** confirms CI, version, changelog, dependency, licence, and permission changes.
- **Security owner:** handles any secret, dependency, or signing-key incident. For a solo-maintained repository, perform each role as a separate checklist pass.

## Repository setup required once

- Protect `main`; require the nine `test` checks, `rust-e2e`, `supply-chain`, `secret-scan`, and at least one approval.
- Block force pushes and branch deletion on `main`.
- Protect `v*` tags against update or deletion.
- Create repository secret `RELEASE_SIGNING_PUBLIC_KEY` containing the ASCII-armoured public release key.
- Create repository variable `RELEASE_SIGNING_FINGERPRINT` containing its exact 40-hex-character primary fingerprint.
- Create the `pypi` environment and require reviewer approval.
- Configure PyPI trusted publishing for repository `Kartik24Hulmukh/Oxide-Lift-V4`, workflow `.github/workflows/release.yml`, environment `pypi`.

## Pre-release blockers

- [ ] `PHASE.lock` still authorises every shipped capability.
- [ ] The release commit is merged to protected `main` and every required check is green.
- [ ] `pyproject.toml` and `src/oxidelift/__init__.py` contain the same SemVer version.
- [ ] The release commit changes the matching `CHANGELOG.md` section from `Unreleased` to the release-day ISO date only after explicit approval; this readiness PR leaves `0.1.0` as `Unreleased`.
- [ ] No security incident or unresolved secret-scanning finding exists.
- [ ] The release-tag workflow's frozen shipped-Python dependency requirements and all generated Rust graphs, including the nested TypeScript napi-extension crate, pass vulnerability and licence audits.
- [ ] The wheel and sdist pass metadata and explicit content allow/deny checks, then install and pass the offline CLI smoke gate on Python 3.11 and 3.13.
- [ ] The release public key and exact fingerprint are configured.
- [ ] The protected `pypi` environment and PyPI trusted publisher are configured.

Run the distribution gate locally from the repository root before review:

```bash
python -m pip install ".[dev]"
python -m build
python -m twine check dist/*.whl dist/*.tar.gz
python scripts/smoke_test_distribution.py \
  --wheel dist/oxidelift-0.2.0-py3-none-any.whl \
  --sdist dist/oxidelift-0.2.0.tar.gz
```

The smoke script checks archive metadata and contents before creating isolated temporary environments. It installs each artifact with normal pip dependency resolution, changes to a temporary working directory, removes Python path overrides, and runs all CLI checks offline. It creates a temporary signing key and refusal receipt outside the repository; neither is included in the distributions.

## Release sequence

### 1. Merge the release commit

Merge the reviewed release PR into `main`. Confirm all branch-protection checks pass. Do not tag a branch or unmerged commit.

### 2. Create and push the signed annotated tag

From a clean local clone with the approved signing identity:

```bash
git switch main
git pull --ff-only
git status --short
git tag -s v0.1.0 -m "OxideLift v0.1.0"
git verify-tag v0.1.0
git push origin v0.1.0
```

Never move, recreate, or force-push a release tag.

### 3. Complete tag validation

The tag push runs validation only. It must not publish. The workflow's standalone `scripts/validate_release_metadata.py` checks strict vSemVer, matching tag/project/module versions, and one valid, non-future ISO release date for that exact changelog version. The workflow also verifies:

1. The tag is annotated and signed by the allowlisted public key.
2. The tagged commit is reachable from `main`.
3. The tag, package metadata, module version, and dated changelog section agree.
4. Python 3.11, 3.12, and 3.13 pass on Linux, macOS, and Windows.
5. The release-tag supply-chain job re-audits only shipped Python dependencies and all three generated Rust dependency graphs using the same pinned vulnerability and licence gates as CI, and retains audit evidence.
6. Ruff, strict mypy, coverage, generated Rust formatting/tests/Clippy, unsafe-code checks, 100% parity, the 40% CPU gate, and required network isolation pass.
7. Exactly one wheel and one source distribution are produced after the supply-chain job passes, pass `twine check` and archive-content validation, and pass clean-install smoke tests on Python 3.11 and 3.13.

### 4. Review release evidence

Download the distribution artifact and release supply-chain evidence from the successful tag workflow. Confirm the filenames, hashes, wheel metadata, source archive contents, audit evidence, and validation logs. Record the tag workflow URL and commit SHA.

### 5. Approve publication

Only after explicit release approval, manually run the Release workflow with:

- `tag`: `v0.1.0`
- `publish`: `true`

Approve the protected `pypi` environment when prompted. The workflow re-runs every validation gate, creates provenance attestations, publishes through PyPI trusted publishing, and creates the immutable GitHub release.

### 6. Verify publication

- [ ] PyPI shows `oxidelift==0.1.0` and exactly the expected wheel and source distribution.
- [ ] The GitHub release points to the same signed tag and has the same files.
- [ ] Build provenance exists for both distributions.
- [ ] A clean Python 3.12 environment installs with `python -m pip install oxidelift==0.1.0`.
- [ ] `oxidelift doctor` and the README five-minute proof pass.
- [ ] The release workflow URL and commit are recorded in the operations log.
- [ ] Issues and security reports are monitored for 72 hours.

## Rollback and incident response

Published PyPI files are immutable and must not be replaced. If the release is faulty:

1. Stop promotion in consuming repositories.
2. Yank the PyPI version with a precise reason.
3. Preserve the signed tag, workflow logs, provenance, receipts, and failing case digests.
4. Fix forward with a reviewed patch release such as `v0.1.1`; never move or recreate `v0.1.0`.
5. Revoke or rotate any exposed credential or signing material before another release.
6. Publish a GitHub security advisory when confidentiality or integrity may be affected.

A failed blocker means **no release**. There is no manual bypass for supply-chain checks, parity, CPU reduction, sandboxing, tag signature, secret scanning, or version consistency.

For a failed distribution smoke gate before publication, do not release or publish the artifacts. Revert the reviewed change with a new commit, rerun CI, and rebuild both artifacts; no production request path, generated output, or historical receipt is modified by this gate.
