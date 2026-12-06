# 05 — Early Prototyping (72-Hour Demo) & 30/60/90-Day Execution Playbook

**Date:** December 4, 2026  
**Rule:** Execute strictly in order AFTER Day-14 validation approval. Do NOT build Phase 2 (eBPF) or Phase 3 (EU CRA C/C++) before Phase 1 closes paying customers.

---

## 1. The 72-Hour Rapid Prototype (Days 1–3 — Before Any Paid Code or UI)
**Goal:** Produce ONE undeniable, reproducible public engineering proof that converts CTOs in 60 seconds and launches on Show HN / `r/rust` / `r/Python`.

### Hour-by-Hour Breakdown
- **Hours 1–8 (`oxidelift xray` CLI Prototype):**
  - Pick 2 famous, high-CPU open-source targets:
    1. A Python FastAPI / LLM-gateway SSE JSON/tokenization parser (`py-spy` / `cProfile` flamegraph).
    2. A Node/TypeScript schema-validation / markdown-or-log parser (`v8-profiler`).
  - Build a clean CLI command that ingests a CPU profile + repo AST (`zzet/gortex`), filters out tiny sub-millisecond FFI-trap functions, and prints a crisp terminal table: `Symbol | CPU % | Est. AWS Savings ($/mo & ₹/mo) | FFI Suitability`.
- **Hours 9–28 (`PyO3` / `napi-rs` CEGIS Compiler + `headroom`):**
  - Wire `os-factory/har` ephemeral git worktrees + `headroom` compiler-trace compression + routed BYOK models (`Qwen4-Max` / `GPT-6.2 Sol` -> `Claude Fable 5.2`).
  - Compile the #1 hot-path function into a zero-`unsafe` Rust `PyO3` (`maturin`, GIL-released `py.detach()`) or `napi-rs` module.
- **Hours 29–52 (`ACToR` + `jittest` Differential Fuzzing & Signed Refusal Gate):**
  - Port your `jittest` differential oracle + `AccessDoc` hostile fuzzer into an **`arcbox` `--net=none`** runner.
  - Generate `1,000,000` adversarial inputs (nested JSON, invalid UTF-8/emojis, NaN/Inf floats, huge payloads, boundary ints) -> assert 100% bit-for-bit output equivalence AND `≥50%` CPU reduction -> deliberately trigger 1 **Signed Refusal** on an unsafe `eval()` function to prove honesty.
- **Hours 53–72 (Public Proof Repo + 90-Second Terminal Recording):**
  - Publish reproducible benchmark repo + 90-second terminal screencast showing:
    - Original Python/TS benchmark vs. `oxidelift` output (`-68%` CPU, `-74%` RAM, `1,000,000 / 1,000,000` fuzz parity, `0` unsafe blocks, 1-file drop-in PR).
  - Prepare Show HN post + 40 targeted CTO outreach messages (`06_14_DAY_VALIDATION_AND_GTM_KIT.md`).

---

## 2. 30 / 60 / 90-Day Engineering Sprint Plan (Post-Approval)

### Month 1 (Days 1–30) — Stage 1 MVP: Zero-VPC `PyO3` / `napi-rs` Continuous Dual-Sync
- **Week 1:** Finalize `oxidelift xray` CLI (Python `cProfile`/`py-spy` + Node `v8` profiles + automatic FFI-overhead refusal gate). Ship free npm/PyPI installer (`npx oxidelift xray` / `uvx oxidelift xray`).
- **Week 2:** Productionize `oxidelift compile` (`PyO3` + `napi-rs`) with `headroom` compression, `Qwen4-Max`/`GPT-6.2 Sol` -> `Claude Fable 5.2` routing, and BYOK config.
- **Week 3:** Productionize `oxidelift verify` inside `arcbox --net=none` with `ACToR` adversarial discriminator + `jittest` Signed Refusal manifest + P99 benchmark gate.
- **Week 4:** Ship **`oxidelift sync` Continuous Dual-Sync GitHub Action** (`maturin-action` + `@napi-rs/cli` multi-platform wheel/addon builds on every PR) + Stripe Billing + Fly.io/Neon control plane (`<$30/mo`). **Exit Gate:** 2–3 paying Pro teams (`$2,500/mo`) running live in CI.

### Month 2 (Days 31–60) — Stage 2: Passive eBPF (`0.000ms`) + CoW-DB Full-Service Shadow Compiler
- **Week 5:** Ship open-auditable passive eBPF traffic collector (`cilium`/`L3AF` `XDP`/`TC` + TLS `uprobes` ring buffer) with `AccessDoc` fail-open circuit breaker (`<0.1ms` live impact) + OTel/HAR fallback.
- **Week 6:** Ship in-VPC **Privacy-Preserving Structural Fingerprinter** (zero PII leaving VPC) + deterministic normalizer (UUID/timestamp/float masking).
- **Week 7:** Ship **`arcbox --net=none` full-service replay** + **Neon / Aurora Postgres Copy-on-Write Branching** for stateful CRUD service verification (exact row-level diffing).
- **Week 8:** Ship closed-loop shadow auto-repair (`25% → 99.9%+` live parity dashboard using `opentelemetry-js` + optional `facebook/astryx` UI) + human-gated canary shift (`1% → 10% → 100%`). **Exit Gate:** 4+ Pro teams (`$10k+ MRR` / `₹9.3L+`).

### Month 3 (Days 61–90) — Stage 3: EU CRA Dec 2027 C99/C11 → Zero-`unsafe` Rust Enterprise Wedge
- **Week 9:** Integrate `anthropics/oss-scanner` + `zzet/gortex` C99/C11 leaf attack-surface slicer + **`morluto/rea` (`MIT`)** local binary ABI extractor for stripped `.so`/`.dll`/`.a` dependencies.
- **Week 10:** Ship lockstep dual-binary ASan/UBSan/LibFuzzer verification harness + `BorrowSanitizer` FFI shim audit + `#![forbid(unsafe_code)]` core enforcement.
- **Week 11:** Integrate **`R2C2` (`arXiv:2611.18036`)** bounded LLVM-IR/`Kani`/Rocq refinement check + **`arXiv:2611.33490`** cross-layer perf diagnosis (`≤5%` P99 tolerance).
- **Week 12:** Ship `CMake`/`Meson`/`Bazel`/`Cargo` drop-in PR generator + Enterprise air-gapped Ed25519 licensing (`$10,000/mo` tier). **Exit Gate:** 5–7 Pro teams + first 1–2 Enterprise EU CRA pilots (`$12.5k–$17.5k+ MRR`).

---

## 3. Autonomous Iteration Loop & Strict Human-Approval Guardrails
- **Core North-Star Metrics:**
  1. `Activation`: `%` of `oxidelift xray` CLI installs that generate ≥1 verified PR within 48 hours (target `≥25%`).
  2. `Retention / NDR`: `%` of Pro teams keeping Continuous Dual-Sync active at Day 90 + net expansion across services (target `145%+` NDR).
  3. `Paid Conversion`: `%` of activated teams converting to `$2,500/mo` Pro within 14 days (target `≥15%`).
  4. `Verification Integrity`: False-positive PR rate (broken PR passing verification) MUST remain **`0.00%`**.
- **Nightly Automated Benchmark Harness (30 Real Repos):**
  - Runs `oxidelift` nightly against 15 Python, 10 Node/TS, and 5 C99 open-source modules.
  - Tracks compilation pass rate, `ACToR` fuzz convergence iterations, CPU reduction %, token cost/module, and refusal accuracy.
- **What Agents Automate vs. What Strictly Requires Founder Approval:**
  - *Automated:* Nightly benchmark runs, compiler-prompt/CEGIS-pass PR drafts, regression bisection, dependency CVE checks.
  - *Mandatory Human Approval (Hard Guardrail):* Merging any release to npm/PyPI/Docker, changing Signed Refusal thresholds, sending **any** outbound sales email/DM/HN post, or triggering customer canary traffic shifts.
