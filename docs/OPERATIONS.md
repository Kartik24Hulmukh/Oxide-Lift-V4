# Operations Runbook

## CI rollout

1. Add `oxidelift.toml` with one target.
2. Curate deterministic JSONL inputs from synthetic, redacted, and boundary cases. Never commit customer production payloads.
3. Run `oxidelift xray` and confirm the FFI gate.
4. Run `oxidelift sync` on a Linux runner with bubblewrap.
5. Pin the action to a release commit SHA in customer repositories.
6. Require the OxideLift check before merge only after a week of clean advisory runs.

## Refusal handling

- `UNSUPPORTED_SOURCE`: reduce the target to a pure typed leaf function; do not broaden the compiler during an incident.
- `SANDBOX_UNAVAILABLE`: repair the runner/kernel or move to an isolated VM. Do not switch production configuration to `auto`.
- `PARITY_BELOW_THRESHOLD`: reproduce using the counterexample index and local input corpus, repair translator/code generation, and add a regression case.
- `CPU_REDUCTION_BELOW_THRESHOLD`: keep the original function or choose a larger compute-bound boundary.
- `PIPELINE_ERROR`: inspect redacted local logs and preserve the last passing artifact.

## Key rotation

Record each public key ID with its receipts using `oxidelift key show --signing-key PATH`. Delete the local private key only after retaining the old public key ID with historical receipts. Generate a new key with `oxidelift init --force` in a clean state directory or through approved organisational key management. Never copy a private key into a repository. Receipt consumers must pin approved key IDs in `--trusted-key-id` or a trusted-keys file and update that allowlist during a planned rotation.

## Incident response

1. Disable promotion, not verification.
2. Preserve the signed receipt/refusal and exact tool commit.
3. Revoke exposed CI credentials and signing keys.
4. Re-run in an offline ephemeral VM.
5. Publish the affected target names and receipt IDs, not customer inputs.
6. Add a regression test before restoring promotion.
