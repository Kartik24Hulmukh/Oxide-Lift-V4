# Benchmark evidence

OxideLift benchmarks are a release-evidence stream, not a substitute for differential verification. A supported target passes only when every measured run preserves 100% observed parity and the median CPU reduction remains at least 40%.

## Corpus and execution

`benchmarks/targets.json` is the reviewed manifest. It contains the existing Python and TypeScript examples, a tiny deterministic numeric fixture and an explicitly unsupported fixture. Inputs are stored in the repository, and benchmark jobs must not fetch runtime data.

The nightly/manual runner uses two warmups and five measured runs. It records medians rather than a single wall-clock observation. Environmental noise may affect a comparison with a reviewed historical baseline, but it cannot lower either hard gate:

- parity must equal 100%;
- CPU reduction must be at least 40%.

A supported target becoming refused, unverifiable or absent is a failure. The unsupported fixture passes only when its refusal document has a valid signature and a non-empty refusal code.

## Running the corpus

`scripts/run_benchmarks.py` executes the manifest and applies the merged policy in one step:

```bash
python scripts/run_benchmarks.py --report-out benchmark-report.json
```

For each supported target the runner compiles the source, builds the release differential runner, then calls the same verifier used by `oxidelift verify` with `--sandbox required`. Warmup runs are discarded. The report records the worst observed parity across measured runs, never an average, together with the median and minimum CPU reduction.

For each expected refusal the runner attempts compilation. A refusal is proven only by creating an ephemeral private key in the temporary benchmark workspace, writing a signed refusal document and verifying that signature. Neither the key nor the refusal document is persisted in the report or uploaded artifact. A target that compiles when it was expected to refuse is reported as `unexpectedly-compiled`, which the policy treats as a failure.

The runner exits non-zero on any malformed manifest, baseline digest mismatch, policy violation or pipeline error, and prints each violation as a CI annotation. `--report-in` evaluates an existing report against the reviewed baseline without measuring.

## Baseline changes

`benchmarks/baseline.json` defines the expected target set and historical comparison values. Its canonical SHA-256 digest is stored separately in `benchmarks/baseline.sha256`. Change both files in the same reviewed pull request. The policy rejects a modified baseline whose digest was not updated, duplicate targets, missing targets, non-finite metrics and tolerances outside 0 to 20 percentage points.

A tolerance applies only to the historical comparison. It never reduces the hard 40% floor or the 100% parity requirement.

## Evidence boundary

The canonical report may contain target names, runtimes, toolchain versions, run counts, elapsed timing summaries, parity, CPU reduction, outcome and verified refusal codes. It must not contain input rows, generated private keys, environment variables, source contents, receipt payloads or credentials. The runner enforces this with an explicit allowlist of per-result fields and refuses to emit a report that carries any other field.

The nightly job (`.github/workflows/benchmarks.yml`) runs at 02:17 UTC and on manual dispatch. It has read-only repository permissions, a 60-minute timeout, no secrets and no publishing permission. Its report is retained as a CI artifact for 30 days. Ordinary pull-request CI tests manifest parsing, summarisation, ephemeral refusal signing, the evidence boundary and policy wiring deterministically without treating noisy wall-clock performance as a merge gate.
