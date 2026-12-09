# Release Runbook

## Purpose

This runbook releases the Phase 1 and founder-authorized Phase 2 Python package and creates matching GitHub release evidence. A release is blocked unless the complete Python matrix, generated Rust end-to-end tests, supply-chain audits, the Linux collector workspace audit, clean installation from both built distributions, required Linux network isolation, PostgreSQL stateful replay proof, benchmark parity and CPU-reduction evidence, signed-tag checks, package build, provenance attestation, and trusted PyPI publishing all succeed.

## Agent-actionable checks

An agent may inspect and change repository files, run local checks, and report missing prerequisites. CI's `repo-hygiene` job checks release-critical files, package/changelog versions, visible GitHub Actions pins, and production-document placeholders. The `Distribution smoke` workflow builds exactly one wheel and one source distribution, checks their metadata and archive safety, then installs and invokes both artifacts outside the source checkout on Python 3.11 and 3.13. The `Release readiness` workflow aggregates the release-critical dynamic evidence that is not covered by the static matrix: isolated shadow replay, PostgreSQL stateful replay cleanup, and the reviewed benchmark policy.

Run the full local validation with:

```bash
python scripts/check_repo_hygiene.py
python -m ruff check .
python -m mypy src/oxidelift
python -m pytest -q
python -m build
python -m twine check dist/*.whl dist/*.tar.gz
python scripts/smoke_test_distribution.py --wheel dist/oxidelift-0.2.0-py3-none-any.whl --sdist dist/oxidelift-0.2.0.tar.gz
bash scripts/run_shadow_e2e.sh
bash scripts/run_stateful_replay_e2e.sh
python scripts/run_benchmarks.py --report-out benchmark-report.json
```

These checkout checks do not prove that GitHub or PyPI settings exist, authorize a release, or perform any owner-only release action.

## Owner-only actions

Only a repository/release owner may configure branch and tag protection, create or sign a release tag, configure signing secrets and fingerprints, configure the protected PyPI environment and trusted publisher, approve publication, or publish a GitHub release. Agents must not change repository settings, create release tags, publish distributions/releases, or treat a green local/CI check as approval.

## Roles

- **Release owner:** creates and signs the tag, watches validation, and makes the go/no-go decision.
- **Reviewer:** confirms CI, version, changelog, dependency, licence, permission, and distribution-content changes.
- **Security owner:** handles any secret, dependency, or signing-key incident. For a solo-maintained repository, perform each role as a separate checklist pass.

## Owner-managed repository setup required once

- Protect `main`; require `test` (all nine OS/Python matrix variants), `repo-hygiene`, `rust-e2e`, `supply-chain`, `secret-scan`, `collector-checks`, `shadow-e2e`, `build-once-and-smoke`, `required-evidence`, `release-readiness`, and at least one approval.
- Do not require `postgres-replay` directly. Its standalone workflow is path-filtered and does not start on unrelated pull requests; requiring it would leave those pull requests waiting forever. `required-evidence` runs the same PostgreSQL proof on every pull request and is the required branch-protection check. The standalone job remains additional coverage for relevant stateful-replay changes.
- Block force pushes and branch deletion on `main`.
- Protect `v*` tags against update or deletion.
- Create repository secret `RELEASE_SIGNING_PUBLIC_KEY` containing the ASCII-armoured public release key.
- Create repository variable `RELEASE_SIGNING_FINGERPRINT` containing its exact 40-hex-character primary fingerprint.
- Create the `pypi` environment and require reviewer approval.
- Configure PyPI trusted publishing for repository `Kartik24Hulmukh/Oxide-Lift-V4`, workflow `.github/workflows/release.yml`, environment `pypi`.

## Pre-release blockers

- [ ] `PHASE.lock` still authorises every shipped capability.
- [ ] The release commit is merged to protected `main` and every required check is green.
- [ ] `python scripts/check_repo_hygiene.py` passes on the release commit.
- [ ] The wheel and source distribution pass the clean-install smoke on Python 3.11 and 3.13 outside the checkout.
- [ ] `shadow-e2e` proves required Linux network isolation for the shadow replay path.
- [ ] `required-evidence` proves PostgreSQL stateful replay cleanup with the digest-pinned local service on every pull request. The path-filtered `postgres-replay` job is additional coverage when relevant files change.
- [ ] `collector-checks` proves the Linux collector workspace still builds, lints, audits clean, keeps its metadata-only boundary, and claims no kernel attachment.
- [ ] `release-readiness` passes and includes accepted benchmark evidence for 100% observed parity and at least 40% median CPU reduction on the reviewed Python and TypeScript targets.
- [ ] `pyproject.toml` and `src/oxidelift/__init__.py` contain the same SemVer version.
- [ ] The release commit has a dated `CHANGELOG.md` section matching the package version and release tag.
- [ ] No security incident or unresolved secret-scanning finding exists.
- [ ] The release-tag workflow's frozen shipped-Python dependency requirements, all generated Rust graphs including the nested TypeScript napi-extension crate, and `collector/Cargo.lock` pass vulnerability and licence audits.
- [ ] The release public key and exact fingerprint are configured.
- [ ] The protected `pypi` environment and PyPI trusted publisher are configured.

## Release sequence

### 1. Merge the release commit

Merge the reviewed release PR into `main`. Confirm all branch-protection checks pass. Do not tag a branch or unmerged commit.

### 2. Create and push the signed annotated tag

From a clean local clone with the approved signing identity:

```bash
git switch main
git pull --ff-only
git status --short
git tag -s v0.2.0 -m "OxideLift v0.2.0"
git verify-tag v0.2.0
git push origin v0.2.0
```

Never move, recreate, or force-push a release tag.

### 3. Complete tag validation

The tag push runs validation only. It must not publish. The workflow's standalone `scripts/validate_release_metadata.py` checks strict vSemVer, matching tag/project/module versions, and one valid, non-future ISO release date for that exact changelog version. The workflow also verifies:

1. The tag is annotated and signed by the allowlisted public key.
2. The tagged commit is reachable from `main`.
3. The tag, package metadata, module version, and dated changelog section agree.
4. Python 3.11, 3.12, and 3.13 pass on Linux, macOS, and Windows.
5. The release-tag supply-chain job re-audits the shipped Python dependencies and all three generated Rust dependency graphs using the same pinned vulnerability and licence gates as CI, and retains audit evidence.
6. The release-tag collector job re-audits `collector/Cargo.lock`, re-runs the collector workspace checks, re-enforces the metadata-only boundary, and re-proves deterministic fixture ingestion that claims no kernel attachment.
7. The release-tag evidence job re-proves isolated shadow replay, PostgreSQL stateful replay cleanup, 100% observed parity, and the 40% median CPU-reduction floor on the tagged commit.
8. Ruff, strict mypy, coverage, generated Rust formatting/tests/Clippy, and unsafe-code checks pass.
9. Exactly one wheel and one source distribution are produced, pass metadata and archive-safety validation, and install and run outside the checkout on Python 3.11 and 3.13.

Every release-critical job checks out the requested tag directly or calls a reusable workflow with `checkout_ref` set to that tag, so each gate is proven against the exact released commit rather than against a moving branch.

### 4. Review release evidence

Download the distribution artifact, release supply-chain evidence, and release readiness evidence from the successful tag workflow. Confirm the filenames, hashes, wheel metadata, source archive contents, audit evidence, benchmark report, PostgreSQL cleanup proof, and validation logs. Record the tag workflow URL and commit SHA.

### 5. Approve publication

Only after explicit release approval, manually run the Release workflow with:

- `tag`: `v0.2.0`
- `publish`: `true`

Approve the protected `pypi` environment when prompted. The workflow re-runs every validation gate, creates provenance attestations, publishes through PyPI trusted publishing, and creates the immutable GitHub release.

### 6. Verify publication

- [ ] PyPI shows `oxidelift==0.2.0` and exactly the expected wheel and source distribution.
- [ ] The GitHub release points to the same signed tag and has the same files.
- [ ] Build provenance exists for both distributions.
- [ ] A clean Python 3.12 environment installs with `python -m pip install oxidelift==0.2.0`.
- [ ] `oxidelift doctor` and the README five-minute proof pass.
- [ ] The release workflow URL and commit are recorded in the operations log.
- [ ] Issues and security reports are monitored for 72 hours.

## Rollback and incident response

Published PyPI files are immutable and must not be replaced. If the release is faulty:

1. Stop promotion in consuming repositories.
2. Yank the PyPI version with a precise reason.
3. Preserve the signed tag, workflow logs, provenance, receipts, and failing case digests.
4. Fix forward with a reviewed patch release such as `v0.2.1`; never move or recreate `v0.2.0`.
5. Revoke or rotate any exposed credential or signing material before another release.
6. Publish a GitHub security advisory when confidentiality or integrity may be affected.

A failed blocker means **no release**. There is no manual bypass for supply-chain checks, parity, CPU reduction, sandboxing, PostgreSQL cleanup, collector boundary enforcement, clean installation, tag signature, secret scanning, or version consistency.
