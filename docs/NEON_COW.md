# Neon PostgreSQL copy-on-write provider

The optional `NeonCowProvider` creates a short-lived Neon branch for trusted
coordinator use. It uses Python's standard-library HTTPS client and requires no
provider SDK. It is not enabled by the local shadow replay flow.

## Least-privilege setup

1. Use a dedicated Neon project for replay data. Do not point replay at a
   production project or branch.
2. Create a **project-scoped** Neon API key for that project. Do not use an
   account-wide key unless Neon does not offer project-scoped keys for the
   account. Store the key in a secret manager or the coordinator's protected
   environment. Never pass it as a CLI value, source-code value, workflow
   input, or persisted configuration.
3. Configure the exact project ID and parent branch ID. The provider accepts
   only that parent as its `source`; it does not select a default branch.
4. Configure the intended database and role. Use a replay-specific role with
   only the database privileges required by the replay, and never reuse a
   production application role.
5. Configure `allowed_endpoint_hosts` for exact Neon endpoint hostnames where
   possible. Use `allowed_endpoint_suffixes` only when Neon hostnames rotate
   within a documented suffix; suffix matching is label-boundary aware.
   Wildcards, URLs, paths, and ports are not valid allowlist entries. At least
   one exact host or suffix is required.

The coordinator configuration requires:

- `api_base_url`: explicit HTTPS Neon API base, normally
  `https://console.neon.tech/api/v2`
- `project_id` and `parent_branch_id`
- `database` and `role`
- at least one of `allowed_endpoint_hosts` or `allowed_endpoint_suffixes`
- `credential_env_var`: the **name** of the environment variable containing
  the API key, not the key itself

Example construction in trusted coordinator code:

```python
provider = NeonCowProvider(
    api_base_url="https://console.neon.tech/api/v2",
    project_id=os.environ["OXIDELIFT_NEON_PROJECT_ID"],
    parent_branch_id=os.environ["OXIDELIFT_NEON_PARENT_BRANCH_ID"],
    database=os.environ["OXIDELIFT_NEON_DATABASE"],
    role=os.environ["OXIDELIFT_NEON_ROLE"],
    allowed_endpoint_hosts=tuple(
        os.environ["OXIDELIFT_NEON_ENDPOINT_HOSTS"].split(",")
    ),
    credential_env_var="OXIDELIFT_NEON_API_TOKEN",
)
```

The credential variable is read only when making a request. Construction does
not access the network or inspect credentials. Requests use bounded timeouts
and response sizes, refuse redirects, and do not retry mutations.

## Branch lifetime and cleanup

The provider accepts local TTLs from 30 through 3600 seconds. Branch names have
an `oxidelift-` prefix and a random suffix. Create requests set Neon
`expires_at` to the requested TTL as defense in depth; the local bound applies
regardless of provider expiration behavior. The coordinator must still destroy
the exact created branch ID on every exit path. Provider-side expiration is a
last-resort cleanup control, not a replacement for local cleanup.

The branch request binds the configured parent ID and asks Neon to create a
read/write compute endpoint. The provider obtains the connection URI through
Neon's connection-URI API and validates its host against the configured
allowlist. It does not follow arbitrary URLs supplied in API responses. Partial
creation failures trigger a best-effort deletion of the exact validated child
branch ID; failed cleanup is surfaced through the CoW lifecycle contract.
If cleanup after a partial create cannot be confirmed, the safe
`NEON_CLEANUP_FAILED` error includes only the created branch ID so an operator
can inspect and remove that child in the configured project.

## Credential boundary and privacy

The API key is sent only in the HTTPS Authorization header. The full database
connection URI, including its password, is kept only in the provider's
coordinator-owned in-memory connection handle and is removed after branch
cleanup. It must not be logged, serialized, persisted, or copied into replay
evidence. `CowBranch.endpoint` contains only the allowlisted host, configured
database, and a fixed TLS requirement; it contains no username, password, or
provider-returned query parameters.

Candidate replay remains network-isolated and never receives the Neon API key
or database password. Provider operations belong exclusively to the trusted
coordinator. The optional connector performs no import-time network or
credential access.

## Manual live integration test

The Neon integration test is skipped unless explicitly enabled. To run it
locally, set `OXIDELIFT_NEON_INTEGRATION=1`, configure the `OXIDELIFT_NEON_*`
values used by `tests/shadow/test_neon_integration.py`, and export the API key
as `OXIDELIFT_NEON_API_TOKEN`. It creates a branch with a five-minute expiry
and destroys it in `finally`.

The manually dispatched
`.github/workflows/neon-integration.yml` uses the GitHub environment named
`neon-integration`. Configure this environment with required reviewers and
store the API key as its `NEON_API_TOKEN` secret. Store the project, parent,
database, role, API URL, and endpoint allowlist as environment variables. The
workflow requires explicit confirmation, runs only the live test, and has
read-only repository permissions, accepts runs only from `main`, and has a
bounded timeout. No secret or protected environment is created by this
repository change.

## Incident response

If an API key or connection URI is exposed, revoke the project-scoped API key
and rotate the replay database role password immediately. Delete any surviving
OxideLift-prefixed child branches and review Neon project activity for
unexpected branch or endpoint operations. Treat logs and workflow output as
potentially sensitive until checked; report findings without copying secret
values into issues, receipts, or pull requests.

## Official Neon API references

- [Create a project branch](https://neon.com/docs/reference/api/branches/create-project-branch)
- [Delete a project branch](https://neon.com/docs/reference/api/branches/delete-project-branch)
- [Get a project connection URI](https://neon.com/docs/reference/api/projects/get-connection-uri)
- [Branch expiration guide](https://neon.com/docs/guides/branch-expiration)
