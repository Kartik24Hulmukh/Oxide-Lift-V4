# OxideLift v4

OxideLift is a local-first Phase 1 and Phase 2 toolchain for finding expensive Python and TypeScript functions, translating a deliberately bounded subset to safe Rust extensions, and validating observed behavioural parity before generated code is accepted.

> Status: Phase 2 is authorized. The compiler is intentionally bounded. Unsupported or unverifiable targets produce signed refusal receipts instead of guessed code.

## What is implemented

- `oxidelift xray`: combines source analysis with cProfile, py-spy/speedscope, or JSON profile data; ranks hot paths; estimates compute savings; and applies an FFI-overhead gate.
- `oxidelift compile`: translates supported typed Python functions to PyO3 crates and supported typed TypeScript functions to napi-rs crates. Generated business logic forbids unsafe Rust.
- `oxidelift verify`: executes reference and candidate adapters over deterministic JSONL cases, compares values or exceptions exactly, and requires network isolation when configured.
- `oxidelift sync`: hashes source and configuration, compiles changed targets in an isolated workspace, runs differential checks, enforces the CPU gate, and atomically promotes only passing artifacts.
- `oxidelift refusal verify`: creates and verifies canonical Ed25519-signed refusal receipts.
- A composite GitHub Action and CI workflow for continuous dual-sync.
- Offline OpenTelemetry/HAR shadow ingestion, bounded shadow replay, signed inert canary plans, and the separately audited eBPF collector boundary.

The eBPF collector is disabled by default and currently has no attachable
kernel object; `doctor` and deterministic fixtures do not prove kernel
attachment. See [the collector security and operations guide](docs/EBPF_COLLECTOR.md).
Phase 3 C/C++ migration remains out of scope while `PHASE=2`.

## Install

Python 3.11+ and Rust stable are required for the full pipeline.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
oxidelift doctor
```

`doctor` checks Python and usable `cargo`/`rustc` by default. Use `--runtime typescript` to also require Node.js, and `--sandbox required`, `auto`, or `disabled` to select the sandbox readiness check; the default is `--runtime python --sandbox auto`. Required mode tests the actual network-isolation capability, not just whether bubblewrap is installed. For Python extension wheels, install `maturin`. For TypeScript extensions, install a supported Node.js LTS runtime. The generated Rust runner is sufficient for differential verification and does not import the extension into the host application.

## Five-minute local proof

```bash
oxidelift init
oxidelift xray . --profile examples/python_hotpath/profile.json --format table
oxidelift compile --runtime python --source examples/python_hotpath/hotpath.py \
  --symbol score_batch --output .oxidelift/generated/score_batch --build-runner
oxidelift verify --runtime python --source examples/python_hotpath/hotpath.py \
  --symbol score_batch \
  --candidate .oxidelift/generated/score_batch/target/release/oxidelift-runner \
  --inputs examples/python_hotpath/cases.jsonl --sandbox auto
```

`auto` and `disabled` may be used for diagnostics, but an unisolated result cannot produce a signed verification receipt. Receipt generation requires both `--receipt-out` and `--signing-key` and successful effective network isolation; `auto` can produce a receipt only when isolation actually succeeds. Configured Phase 1 `sync` targets must use `sandbox = "required"` and are refused otherwise.

## Receipt verification

An embedded Ed25519 public key makes a receipt self-consistent, but does not establish a trusted signer. Show the public key ID for an existing local signing key with `oxidelift key show`; this command never creates a key or displays private material. Consumers should pin approved key IDs and verify both signer and promoted output:

```bash
oxidelift key show
oxidelift receipt verify .oxidelift/receipts/score_batch.receipt.json \
  --trusted-key-id sha256:<64-lowercase-hex> \
  --require-trusted \
  --artifacts .oxidelift/generated/score_batch
```

Use repeatable `--trusted-key-id` options or `--trusted-keys FILE` (one key ID per line; blank lines and `#` comments are ignored). Without an allowlist, verification remains available for compatibility but explicitly reports `trusted: false`; `--require-trusted` makes that mode fail. Artifact verification rejects missing, modified, escaping, or unlisted files.

## Supported compiler subset

The first production boundary is explicit:

- scalar `int`, `float`, `bool`, and `str` arguments and returns
- homogeneous `list[int]`, `list[float]`, `list[bool]`, and `list[str]`
- local assignments, arithmetic, comparisons, boolean expressions, `if` statements, bounded `for ... in range(...)`, and returns
- selected pure built-ins: `abs`, `len`, `min`, `max`, `sum`, `round`, and primitive casts
- no I/O, imports inside targets, global mutation, async, generators, reflection, monkey-patching, dynamic evaluation, network access, or database access

Anything outside that boundary is refused with source location and reason code.

## Configuration

`oxidelift init` writes `oxidelift.toml`. Each `[[targets]]` entry identifies a source function, samples, thresholds, and generated directory. Paths are repository-relative and may not escape the repository root.

```toml
[project]
state_dir = ".oxidelift"
signing_key = ".oxidelift/signing-key.pem"

[[targets]]
name = "score_batch"
runtime = "python"
source = "examples/python_hotpath/hotpath.py"
symbol = "score_batch"
inputs = "examples/python_hotpath/cases.jsonl"
output = ".oxidelift/generated/score_batch"
minimum_cpu_reduction_pct = 40.0
sandbox = "required"
```

## Security model

- The tool does not need repository or cloud credentials for analysis, compilation, or verification.
- Candidate processes receive a minimal environment, fixed resource limits, a closed standard input after cases are sent, and a network namespace when sandboxing is required.
- Refusal signing keys are generated locally with mode `0600`, are ignored by Git, and never leave the machine.
- Outputs use canonical JSON. Receipt signatures can be checked offline.
- Promotion is fail-closed: incomplete temporary directories are removed and the previous passing artifact remains untouched.

See `SECURITY.md`, `docs/THREAT_MODEL.md`, and `docs/ACCEPTANCE.md`.

## Repository documents

The numbered files in the root are the original product, architecture, execution, risk, and operating plans. `AGENTS.md` and `PHASE.lock` convert their Phase 1 constraints into repository policy.

## Licence

Apache-2.0. See `LICENSE`.
