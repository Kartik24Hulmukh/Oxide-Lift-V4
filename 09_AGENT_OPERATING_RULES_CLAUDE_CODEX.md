# 09 — `AGENTS.md` / `CLAUDE.md` Engineering Constitution (Drop Into Repo Root on Day 1)

*Copy this file directly into your new `oxidelift` repository as `AGENTS.md` (and symlink `CLAUDE.md -> AGENTS.md`) before running Claude Code, Codex, or any AI coding agent.*

---

## 1. Mission & Strict Phase Lock
You are building **`OxideLift v4`** — a self-hosted Continuous Verified Rust Compiler.
- **Current Phase Lock:** Check `PHASE.lock` in repo root.
  - While `PHASE=1` (Days 1–30): **ONLY** build `oxidelift xray`, `PyO3`/`napi-rs` CEGIS compiler, `arcbox --net=none` `ACToR`/`jittest` differential fuzzer, Signed Refusal Gate, and Continuous Dual-Sync GitHub Action. **DO NOT** write eBPF uprobes, CoW Postgres branching, or C/C++ `REA`/`R2C2` code until `PHASE=2` or `PHASE=3` is explicitly unlocked by the founder!

## 2. Non-Negotiable Engineering Invariants (ZERO EXCEPTIONS)
1. **Zero `unsafe` Inside Migrated Business Logic:** Every generated Rust module MUST include `#![forbid(unsafe_code)]` at the crate/module root (only thin, macro-generated `PyO3`/`napi-rs` or audited `extern "C"` boundary shims may cross FFI).
2. **Signed Refusal Over Silent Compromise (`jittest` Rule):** NEVER weaken a test assertion, skip a failing fuzz edge case, or emit a PR when parity `< 100%` (Phase 1 fuzzing) or `< 99.9%` (Phase 2 shadow) or CPU reduction `< 40%` (Phase 1) or P99 regresses `> 5%` (Phase 3). Always emit a signed JSON refusal manifest with the exact failing counterexample input.
3. **FFI-Overhead Gate:** `oxidelift xray` MUST automatically refuse functions where estimated Python/Node <-> Rust serialization/marshaling time exceeds compute time.
4. **Kernel-Enforced Zero Side Effects:** All differential fuzzing and shadow replay MUST execute inside `arcbox` with `--net=none` (`CLONE_NEWNET`). Never execute candidate Rust binaries with live internet or production DB credentials.
5. **Zero Raw Customer Source / PII Egress:** OxideLift control-plane APIs MUST reject raw source payloads or unredacted PII. Only structural schema fingerprints, license telemetry, and anonymized benchmark metrics may leave customer CI/VPC.
6. **Fail-Open Production Circuit Breaker (`AccessDoc` Rule):** Any Phase 2 eBPF collector MUST auto-drop shadow packets if collector CPU `> 2%`, RAM `> 256MB`, or live P99 latency rises `> 0.1ms`.

## 3. Permissive License Hygiene (Automated CI Check)
- **Allowed Dependencies:** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0` (file-level only).
- **STRICTLY FORBIDDEN (Fail CI Immediately):** Any `AGPL-3.0`, `GPL-3.0`, `SSPL`, or `NOASSERTION` / unlicensed crate or npm package (including quarantined repos: `maxun`, `skyvern`, `lago`, `lightpanda`, `chunkr`, `doop`, `EvoMap/evolver`, `paperless-ngx`, `roast-room`, `x64dbg`, `screenpipe`, `daytona`).

## 4. Model Routing & Token Cost Discipline
- Default CEGIS synthesis & routine Dual-Sync edits -> `Qwen4-Max` or `GPT-6.2 Sol`.
- Escalate ONLY on CEGIS iteration `>= 3` or borrow-checker/lifetime/IR failures -> `Claude Fable 5.2` / `GPT-6.2 Astra`.
- Always compress compiler/fuzzer traces through `headroom` before LLM dispatch.
- Every LLM client MUST support customer BYOK (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_BASE_URL` for Azure/Bedrock/vLLM).

## 5. Verification & Human-Approval Boundaries
- Every PR to the `oxidelift` repo itself MUST pass: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, license audit (`cargo deny`), and at least 1 end-to-end `--net=none` differential fuzz test.
- Agents MAY draft PRs, run nightly 30-repo benchmarks, and propose compiler-prompt improvements.
- Agents MUST NEVER publish releases to npm/PyPI/Docker, alter refusal thresholds, send external emails/DMs/posts, or trigger customer canary traffic shifts without explicit founder sign-off.
