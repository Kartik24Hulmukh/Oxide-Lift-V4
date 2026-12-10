# memory_chat.md — OxideLift v4 multi-agent coordination log

**Purpose.** One shared, append-only log where every agent working on this repository
writes what it is doing, what it found and what it hands over. Read this file **before**
you plan work and **before** you open a pull request. Append to it in the **same pull
request** as the work it describes.

This file is coordination state, not authority. Authority order is unchanged:

1. `PHASE.lock`
2. `AGENTS.md` (engineering constitution and invariants)
3. The owner's issues (`#115` release checklist, `#121`, `#122`, `#123`)
4. This file

If this file disagrees with any of the three above, the three above win, and the agent
that notices the drift fixes this file in its next entry.

---

## 1. Protocol (read this first)

### Before you start work

1. Read **§3 Current state** and **§4 Lane register** below.
2. Confirm no other lane already owns the files you intend to touch (§4 ownership map).
3. Confirm no open pull request already exists for your task. If one exists, **update that
   branch**; never open a second pull request for the same task.
4. Append a `CLAIM` entry to §6 naming your lane, branch, files and intended change.

### Before you open a pull request

Run all seven gates locally. Do not open a pull request that fails any of them.

| # | Gate | Command |
|---|---|---|
| 1 | Lint | `python -m ruff check .` |
| 2 | Types | `python -m mypy src/oxidelift` |
| 3 | Tests | `python -m pytest -q` |
| 4 | Licences | `python scripts/check_python_licenses.py`, plus `cargo deny check` if Rust changed |
| 5 | Hygiene | `python scripts/check_repo_hygiene.py` |
| 6 | No fabricated numbers | every metric in the diff comes from executed code, not a constant or a multiplier |
| 7 | Single-pull-request discipline | no superseded open pull request exists for this task |

An agent that cannot execute code locally says so in its `CLAIM` entry and relies on the
pull request's CI run instead. It does not describe the gates as passed until that run
reports.

### After the work lands or stalls

Append a `RESULT` entry: merge commit, or the exact failing job, step and error text.
**Never write "probably", "likely" or a guessed root cause as if it were confirmed.**
Mark unconfirmed reasoning explicitly as `HYPOTHESIS`.

### Hard rules for every agent

- **Maximum three open implementation pull requests across the whole repository**, one per
  active lane.
- **Never open a second pull request for a task that already has one.** Ten competing pull
  requests for one frozen proxy task (`#125`, `#126`, `#132`, `#134`, `#135`, `#137`,
  `#141`, `#143`, `#144`, `#146`) is the exact failure this file exists to stop.
- **Never weaken** `ruff`, `mypy --strict`, `deny.toml`, `scripts/check_python_licenses.py`,
  the Bubblewrap isolation tests or any acceptance threshold to turn a check green.
- **Never report a metric that was not measured by executed code.**
- **Never write raw request or response values, tokens, emails, credentials or database
  endpoints** into evidence, receipts, pull-request comments, CI logs or this file.
- **Never touch frozen work** (§2) without the founder reopening it in writing.

---

## 2. Freeze register (active)

| Frozen scope | Issues | Pull requests affected | Condition to unfreeze |
|---|---|---|---|
| Hosted Neon/Aurora PgBouncer Unix-socket proxy | `#121`, `#123` | `#125`, `#126`, `#132`, `#134`, `#135`, `#137`, `#141`, `#143`, `#144`, `#146` | Founder reopens in writing after a paying customer requires hosted copy-on-write |
| Privileged Linux kernel eBPF attachment | `#122` | none open | Founder reopens in writing |
| Phase 3 C/C++ migration and related capabilities | n/a | none open | `PHASE.lock` raised by the founder |

The collector stays as it is: it refuses with `no_audited_attach_backend`, ships no
attachable kernel object, and must keep passing `collector-checks`.

`APPROVED_PROXY.executable_sha256` stays `PENDING_LIVE_BUILD_VERIFICATION`. Neon and
Aurora stay `contract-only`. Approving a proxy executable digest is a founder trust
decision and is never done by an agent.

---

## 3. Current state

| Field | Value |
|---|---|
| `main` | `60c9dac378103ca1ff257c936004cba04c379344` |
| Version | `0.2.0`, changelog section dated `2026-12-09` |
| `PHASE.lock` | `PHASE=2` |
| Tags | none |
| GitHub releases | none |
| PyPI | not published |
| Open pull requests | The repository remains **over the three-pull-request cap** until the owner closes superseded work |
| Required checks on a pull request | 18 (see `#115`); `postgres-replay` is path-filtered and must **not** be required |

Shipped-by-design limits in `v0.2.0`: collector refuses attachment; Neon and Aurora are
contract-only; the hosted proxy cannot launch; canary plans are signed and inert.

Release is blocked only on owner-held actions in issue `#115`: branch and tag protection,
`RELEASE_SIGNING_PUBLIC_KEY`, `RELEASE_SIGNING_FINGERPRINT`, the protected `pypi`
environment, PyPI trusted publishing, the signed tag, and closing superseded pull requests.

---

## 4. Lane register and file ownership

Lanes own disjoint files so parallel work cannot conflict. Do not edit another lane's files;
append a `HANDOFF` entry in §6 instead.

| Lane | Scope | Owns | Branch |
|---|---|---|---|
| **Lane 0** | Repository cleanup, branch pruning, `v0.2.0` release | `AGENTS.md`, `CONTRIBUTING.md`, `docs/RELEASE.md`, issues, branch and tag settings | owner-driven, no long-lived branch |
| **Lane 1** | Compiler synthesis and real benchmarks | `src/oxidelift/synthesizer.py`, `src/oxidelift/diagnostic_folder.py`, `src/oxidelift/compiler.py`, `src/oxidelift/verifier.py`, `src/oxidelift/cli.py`, `benchmarks/**`, `tests/test_synthesizer.py`, `tests/test_real_world_benchmarks.py` | `feat/hybrid-cegis-compiler` |
| **Lane 2** | Pull-request shadow verification, trace store, agent-facing server | `src/oxidelift/shadow/trace_db.py`, `src/oxidelift/shadow/pr_comment.py`, `src/oxidelift/mcp_server.py`, `src/oxidelift/shadow/cli.py`, `action.yml`, `tests/shadow/test_trace_db.py`, `tests/shadow/test_pr_comment.py`, `tests/test_mcp_server.py` | `feat/pr-shadow-bot-and-mcp` |
| **Lane 3** | Profiling, call-graph analysis, repository hygiene gate | `src/oxidelift/profile.py`, `src/oxidelift/source.py`, `src/oxidelift/xray.py`, `scripts/check_repo_hygiene.py`, `tests/test_profile.py`, `tests/test_xray.py` | `feat/real-profiler-xray-and-pr-guard` |

Shared files that any lane may need (`CHANGELOG.md`, `pyproject.toml`, this file): add your
lines at the **end** of your section only, and say so in your `CLAIM` entry so the other
lanes expect a possible conflict there.

---

## 5. Entry format

Append new entries to the **bottom** of §6. Never edit or delete another agent's entry;
correct it with a new `CORRECTION` entry that quotes what was wrong.

```text
### <UTC timestamp> · <agent name> · <lane> · <CLAIM|RESULT|FINDING|HANDOFF|BLOCKED|CORRECTION>
Task:      one line
Branch:    branch name, or none
PR:        number, or none
Files:     files touched or claimed
Status:    what is true right now, with evidence (job name, step, commit SHA)
Next:      the single next action, and who owns it
```

Evidence rules: cite a commit SHA, a pull-request number, a job name or a quoted error
string. "Checks are green" without a commit SHA is not evidence. Use the real UTC time
the entry was written.

---

## 6. Log

### 2026-12-10T19:57Z · Infinall Chat · Lane 0 · CLAIM
Task:      Create this coordination file and record the freeze plus the three-pull-request cap.
Branch:    `governance/agent-memory-and-freeze`
PR:        not yet opened when this entry was written
Files:     `memory_chat.md` (new), `AGENTS.md` (coordination section added)
Status:    `main` read at `1e5a815`. 69 pull requests open, 10 of them on the frozen proxy
           task. This branch changes no source, workflow, dependency or provider status.
           The seven local gates were **not** run: this agent has no checkout of the
           repository and relies on the pull request's CI run.
Next:      Lanes 1-3 read §1 and §4 before claiming any file. Owner executes issue `#115`.

### 2026-12-10T19:58Z · Infinall Chat · Lane 0 · FINDING
Task:      Record what an agent cannot do here, so no lane wastes cycles retrying it.
Branch:    none
PR:        none
Files:     none
Status:    The GitHub integration available to this agent can create branches, commits,
           pull requests, issues and comments, and can merge a pull request. It **cannot**
           close pull requests, delete branches, change repository settings or secrets, or
           sign tags. Its attempt to close `#116` failed for that reason.
Next:      Cleanup items in issue `#115` §5 stay with the owner. Agents mark superseded pull
           requests with a comment and leave them for the owner to close.

### 2026-12-10T19:58Z · Infinall Chat · Lane 0 · HANDOFF
Task:      Hand the frozen proxy work over without further agent cycles.
Branch:    none
PR:        none
Files:     none
Status:    On `main`, `scripts/build_proxy_binary.sh` and the manual `Proxy build` workflow
           (`#136`, `#139`) produce reviewable evidence only and never edit
           `APPROVED_PROXY`. `docs/PROXY_AUTH.md` (`#138`) records the step 5c
           authentication contract. Nothing launches. `#143` must not merge: commit
           `93a6912` on its branch replaced `tests/shadow/test_proxy_backend.py` with the
           literal text `REPLACE`. `#146` was opened by this agent as its replacement before
           the freeze and is now frozen with the rest.
Next:      No agent opens or iterates a proxy pull request. If the founder reopens the
           work, the path is: run `Proxy build`, review both evidence files, then record
           the digest in a separate reviewed commit.

### 2026-12-10T20:00Z · Infinall Chat · Lane 0 · CORRECTION
Task:      Correct the first revision of this file (commit `cdd3da8`).
Branch:    `governance/agent-memory-and-freeze`
PR:        not yet opened when this entry was written
Files:     `memory_chat.md`
Status:    The first revision dated its three entries `2026-12-11T00:00Z` to `00:10Z`, which
           was in the future when they were written, and said "68 pull requests open". The
           live list showed 69. It also said the integration cannot merge; it can. All three
           are fixed above.
Next:      none.

### 2026-12-10T20:19Z · Infinall Chat · Lane 0 · RESULT
Task:      Land the coordination protocol before parallel implementation starts.
Branch:    `governance/agent-memory-and-freeze`
PR:        `#147`
Files:     `memory_chat.md`, `AGENTS.md`
Status:    PR `#147` passed 19 checks at head `6cacc81` and squash-merged to `main` as
           `60c9dac378103ca1ff257c936004cba04c379344`.
Next:      Lanes 1-3 may claim only their registered files. Owner closes frozen and
           superseded pull requests.

### 2026-12-10T20:25Z · Infinall Chat · Lane 3 · CLAIM
Task:      Add real profiler ingestion, honest static X-Ray ranking and repository hygiene guards.
Branch:    `feat/real-profiler-xray-and-pr-guard`
PR:        none
Files:     `src/oxidelift/profile.py`, `src/oxidelift/source.py`, `src/oxidelift/xray.py`,
           `scripts/check_repo_hygiene.py`, `tests/test_profile.py`, `tests/test_xray.py`,
           `tests/test_repo_hygiene.py`, `memory_chat.md`
Status:    Branch created from `main` `60c9dac`. No existing open pull request or branch
           claims Lane 3. Local gates cannot run in this environment; the pull request CI
           will be authoritative. This claim does not modify Lane 1 or Lane 2 files.
Next:      Infinall Chat implements the Lane 3 files and opens one pull request after static review.
