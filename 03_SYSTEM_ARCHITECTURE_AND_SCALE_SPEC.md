# 03 — System Architecture, Security & 100× Scale Specification

**Date:** December 4, 2026  
**Design Principle:** *Simplest stack that wins Day-30 revenue (`<$30/mo` infra), cleanly decoupled from a 100× scale architecture so zero rewrite is needed at `$10M+ ARR`.*

---

## 1. End-to-End Architecture Diagrams

### A. Phase 1 — Zero-VPC Local/CI `PyO3` / `napi-rs` Dual-Sync Pipeline (Days 1–30)
```text
[Dev Git Push / Local CLI]
         │
         ▼
┌────────────────────────────────────────────────────────────────┐
│ Customer CI Runner / Local Machine (ZERO VPC Access Needed)    │
│                                                                │
│  1. oxidelift xray (CPU profile + gortex AST call-graph)       │
│     ├─ FFI Overhead Gate -> [Signed Refusal if FFI > Compute]  │
│     └─ Ranked Hot-Path Symbols + USD/INR Savings Estimate      │
│                                                                │
│  2. CEGIS Rust Compiler (os-factory/har isolated git worktree) │
│     ├─ Trace Compressor: headroom (60–95% token reduction)     │
│     ├─ Routed BYOK LLM (70% Qwen4-Max/Sol | 30% Fable 5.2)     │
│     └─ Output: #![forbid(unsafe_code)] PyO3 / napi-rs crate    │
│                                                                │
│  3. Hermetic Differential Verifier (arcbox --net=none microVM) │
│     ├─ ACToR Adversarial Discriminator + jittest Diff Oracle   │
│     ├─ 1M+ Dual-Run Inputs (Python/TS Original vs. Rust Twin)  │
│     ├─ Perf Benchmark Gate (Must beat original CPU by >=40%)   │
│     └─ PASS -> Open PR + Multi-OS Wheel | FAIL -> Signed Refusal│
└────────────────────────────────────────────────────────────────┘
         │ (Metadata & License Heartbeat ONLY — Zero Source/PII)
         ▼
[OxideLift Control Plane (Fly.io + Neon Postgres + Stripe)]
```

### B. Phase 2 — Passive eBPF (`0.000ms`) + CoW-DB Shadow Service Compiler (Days 31–60)
```text
Live Client ──► [Prod Python/TS Service] ──► Prod Postgres (100% Untouched)
                      │
      (Passive Out-of-Band eBPF XDP/TC + TLS uprobe Ring Buffer — 0.000ms Impact)
                      │
                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Customer VPC — OxideLift Shadow & Repair Plane (Open-Auditable Binary)  │
│                                                                         │
│  [AccessDoc Circuit Breaker] -> Drops shadow packet if CPU>2% / P99+1ms │
│             │                                                           │
│  [In-VPC PII Scrubber] -> Strips secrets/PII before disk/fingerprint    │
│             │                                                           │
│  [arcbox --net=none Replay Sandbox]                                     │
│     ├─ Stateless calls: Recorded downstream stubs (ZERO live Stripe/API)│
│     ├─ Stateful DB writes: Instant CoW Postgres Branch (Neon / Aurora)  │
│     └─ Dual Exec: Prod Response vs. Candidate Rust Service + DB Row Diff│
│             │                                                           │
│  [jittest Structural Fingerprinter]                                     │
│     └─ Collapses 100k diffs -> 1 Anonymized Structural Fingerprint      │
│             │                                                           │
│  [CEGIS Auto-Repair Loop (BYOK LLM + headroom)] -> Parity 25% -> 99.9%+ │
└─────────────────────────────────────────────────────────────────────────┘
```

### C. Phase 3 — EU CRA Dec 2027 C99/C11 → Zero-`unsafe` Rust Pipeline (Days 61–90)
```text
Legacy C/C++ Repo + Stripped .so/.dll/.a Deps
  ├─► [oss-scanner + gortex] -> Rank highest-CVE leaf parsers/codecs
  ├─► [morluto/rea (Local MIT)] -> Extract exact C-ABI structs & calling conventions
  ├─► [CEGIS Synthesis] -> Safe Rust core + thin extern "C" shim (BorrowSanitizer)
  └─► [Triple Gate in arcbox --net=none]:
        (1) 1M+ Lockstep ASan/UBSan/LibFuzzer runs (jittest)
        (2) Bounded LLVM-IR/Rocq refinement check (R2C2, arXiv:2611.18036)
        (3) Cross-layer perf diagnosis (arXiv:2611.33490, <=5% P99 delta)
        ==> PASS: CMake/Meson/Bazel/Cargo Drop-In PR | FAIL: Signed Refusal
```

---

## 2. Simplest Validation Stack vs. 100× Scale Path
| Layer | Days 1–60 Validation Stack (`<$30/mo`) | 100× Scale Path (`10M+ req/s`, `50k CI runs/day`) |
|---|---|---|
| **Control Plane API** | Single Rust (`axum`) or Node/TS (`Fastify` + `zod`) service on Fly.io (`$10/mo`) | Multi-region stateless K8s API behind `caddy` / Cloudflare WAF with per-tenant token-bucket rate limits |
| **Database** | Neon Serverless Postgres Free/Launch (`$0–$19/mo`) | Partitioned Postgres (control metadata) + ClickHouse (high-volume parity & CPU-savings time-series) |
| **Queues / Async** | In-process worker queue (`AccessDoc` bounded concurrency) | NATS JetStream / Kafka streams partitioned by `tenant_id` with dead-letter queues |
| **Execution / Fuzzing** | Customer GitHub Runner / local Docker + `arcbox` (`$0` compute to OxideLift) | Customer-local K8s HPA autoscaled `arcbox` (`--net=none`) worker pools + automated CoW-DB branch pools |
| **Caching** | Local disk cache for `gortex` AST + `maturin`/Cargo incremental builds | Distributed remote build cache (`sccache` / S3) + AST/fingerprint Redis cache |
| **Billing & Auth** | Stripe Billing + GitHub App OIDC + scoped API keys | Stripe Enterprise + SAML/SSO + air-gapped offline license keys (Ed25519 signed) |

---

## 3. Model Routing & Cost Control Strategy
- **Tier 1 — Fast Workhorse (`70%` of calls):** **`Qwen4-Max` (`$1.45/$4.35` per 1M tokens)** or **`GPT-6.2 Sol` (`$2/$10`)** for initial Rust module scaffolding, `PyO3`/`napi-rs` boilerplate, routine Dual-Sync edits, and discriminator fuzz-seed generation.
- **Tier 2 — Deep Reasoning Escalation (`30%` of calls):** **`Claude Fable 5.2` (`$8/$40`)** or **`GPT-6.2 Astra` (`$8/$40`)** triggered ONLY on CEGIS iteration `>=3`, complex lifetime/borrow-checker errors, streaming/async concurrency discrepancies, or `R2C2` LLVM-IR refinement proofs.
- **Trace Compression:** **`headroomlabs-ai/headroom` (`Apache-2.0`)** strips redundant compiler/fuzzer/backtrace boilerplate by **60–95%** before every LLM call.
- **Vendor Risk & Air-Gap:** Day-1 **BYOK** (Anthropic, OpenAI, Azure OpenAI, AWS Bedrock, Google Vertex, or local vLLM / `Nemotron 4` open-weights) — zero single-provider lock-in.

---

## 4. Real-Time Events, Webhooks & Idempotency
Every compilation, fuzzing, and shadow-parity job emits signed HMAC-SHA256 webhooks & SSE streams:
- **Event Types:** `xray.completed`, `compilation.started`, `cegis.iteration`, `fuzz.passed`, `shadow.fingerprint_detected`, `parity.threshold_met`, `pr.opened`, `refusal.signed`.
- **Idempotency Key:** `sha256(tenant_id + repo_id + commit_sha + target_symbol + toolchain_version)`. Retries are strictly idempotent; failed webhook deliveries follow exponential backoff (`10s, 60s, 5m, 30m`) into a queryable DLQ.

---

## 5. Public OpenAPI 3.1 Contract (Third-Party & CI Integrations)
- `POST /v1/xray` — Submit anonymized profile/AST summary -> returns ranked USD/INR savings & FFI-suitability manifest.
- `POST /v1/compilations` — Register compilation/sync run (`Idempotency-Key` header required).
- `GET /v1/compilations/{id}` — Status, parity %, CPU delta %, unsafe count (`0`), PR URL or signed refusal receipt.
- `POST /v1/fingerprints` — Ingest anonymized structural shadow-traffic discrepancy fingerprints (zero PII).
- `POST /v1/webhooks` — Register signed webhook endpoints (`zod`-validated schemas).

---

## 6. Security, Privacy & Observability Baseline
- **Kernel-Level Side-Effect Impossibility:** Every replay/fuzz container launches with `--net=none` (`CLONE_NEWNET`) inside `arcbox`; only explicit localhost CoW-DB sockets are mounted for stateful branch verification.
- **Zero-PII Guarantee:** eBPF/shadow collector redacts emails, tokens, auth headers, IPs, and free-text values into typed structural tokens (`<STR:len=14,utf8=emoji>`, `<INT:range=i64>`) *before* persistence or BYOK LLM transmission.
- **Open-Auditable Capture Agent:** The VPC eBPF/collector binary is open-source / source-available for 15-minute CISO code audits.
- **Observability:** `opentelemetry-js` / Rust `tracing` exports P50/P99 latency, fuzz execs/sec, parity convergence curve, refusal reasons, and token burn per PR.
