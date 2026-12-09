# Signed local copy-on-write lifecycle

## Scope

The `local` provider is an offline filesystem test provider. It proves branch
creation, cross-process ownership verification, cleanup and failure behaviour.
It is not a database and is not production PostgreSQL capability.

The lifecycle commands are:

```console
oxidelift shadow cow create --root BRANCH_ROOT --source-root SOURCE_ROOT \
  --source database --ttl-seconds 900 --manifest CONTROL.json \
  --signing-key signing-key.pem

oxidelift shadow cow destroy --root BRANCH_ROOT --manifest CONTROL.json \
  --trusted-key-id sha256:...

oxidelift shadow cow verify-cleanup --root BRANCH_ROOT --manifest CONTROL.json \
  --trusted-key-id sha256:... --finalise
```

## Control-state boundary

`CONTROL.json` is short-lived local operational state, not replay evidence. It
contains the opaque branch identifier because a later process needs that value
to remove the branch. It must remain coordinator-only and be deleted with
`verify-cleanup --finalise` after absence is proven.

The signed manifest binds the exact provider, branch identifier, canonical
provider-root digest, source-label digest, TTL, creation/expiry timestamps,
ownership nonce digest and signer. It never contains:

- source files or database values;
- the branch endpoint or absolute branch path;
- credentials or private signing material; or
- candidate/replay environment values.

A destroy operation requires an explicitly trusted Ed25519 key ID. An unknown
field, changed root, malformed timestamp, bad signature, untrusted signer,
invalid TTL or invalid branch name fails before filesystem mutation.

Expiration stops ordinary use of the control manifest, but it never disables
its narrowly scoped cleanup authority. An expired manifest can still authorise
`destroy` and `verify-cleanup` only after its signature, trusted signer, exact
root binding, branch identifier, TTL relationship and timestamps validate. This
prevents TTL expiry from turning an orphan into an undeletable branch.

## Filesystem safety

- Provider root and source root must already exist as real directories and must
  not overlap.
- Source labels must be safe relative POSIX paths. Absolute paths, traversal,
  Windows drives and backslashes are refused.
- Symbolic links, Windows reparse points and special files in a source tree are
  refused rather than followed or copied.
- Branch names use `oxidelift-shadow-` plus 32 lowercase hexadecimal characters.
- Cleanup verifies the direct child path and file identity, atomically renames
  it to a branch-bound random quarantine name in the same root, and removes the
  quarantined directory.
- A repeated `destroy` first removes any quarantine bound to the signed branch,
  so a failure after rename remains recoverable across processes.
- Unattributed legacy quarantine directories block cleanup verification and
  finalisation. They require explicit operator investigation because the old
  random name cannot be safely associated with a signed branch manifest.
- A repeated `destroy` authenticates the same signed manifest and succeeds when
  the branch and its owned quarantine are already absent.
- The manifest is retained after `destroy` so a second process can authenticate
  a retry. `verify-cleanup --finalise` removes it only after proving that both
  the branch and every owned quarantine are absent.

## Failure handling

If branch creation fails after a directory is allocated, OxideLift attempts to
remove the partial branch. Failure to confirm that cleanup is a non-zero
`COW_CLEANUP_FAILED` result. A failed destroy never deletes the control manifest
and therefore remains retryable and auditable. `verify-cleanup` reports pending
quarantine state and refuses `--finalise` while any branch-bound or legacy
quarantine directory remains.
