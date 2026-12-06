# 02 — Product Requirements Document (PRD): `OxideLift v4`

**Version:** 4.0 (Pre-Development Lock)  
**Date:** December 4, 2026  
**Owner:** Solo Founder / Chief Architect  

---

## 1. Product Vision & Positioning
**Problem:** Software teams face two massive 2027 crises:
1. **The Python/TypeScript Compute Tax:** High-growth AI/SaaS/fintech APIs burn `$15k–$500k/mo` on Python/Node CPU & RAM overhead. Anthropic proved migrating Python → Rust cuts **CPU `~70%` and RAM `>80%`**, and GitHub rewrote Copilot's TS runtime into Rust — **yet Anthropic's 1-week AI rewrite passed 98% of unit tests while breaking 75% of live traffic**, requiring months of custom shadow-traffic verification.
2. **The Dec 11, 2027 EU Cyber Resilience Act (CRA) Memory-Safety Cliff:** Legacy C/C++ causes ~70% of critical CVEs, facing **`€15M` (`₹149Cr`) / `2.5%` global turnover fines** and CE-mark market bans on December 11, 2027. Hiring Rust teams costs `$1M+/yr`, SAST scanners only report bugs, `Fil-C` incurs `2–4×` CPU / `4×` RAM overhead and breaks C-ABI on binary-only `.so`/`.dll` libs, and 11/11 standalone LLM C-to-Rust tools failed in 2026 benchmarks.

**Solution (`OxideLift v4`):** A self-hosted **Continuous Verified Rust Compiler** that lets engineering teams keep writing business logic in Python/TypeScript (or maintain legacy C/C++) while automatically compiling, verifying, and syncing production-grade, zero-`unsafe` Rust binaries and extensions directly inside their CI/CD and VPC.

**Explicit Non-Goals (Hard NO Compliance):**
- NOT an "audit room", "agent proof", or compliance-PDF generator.
- NOT a cloud-hosted SaaS that ingests proprietary customer source code or raw PII.
- NOT a manual Rust consulting shop.

---

## 2. Target User Personas & Buying Triggers
| Persona | Company Profile | Primary Pain Metric | Buying Trigger | Tier |
|---|---|---|---|---|
| **P1: AI/SaaS CTO / VP Infra** (Days 1–60 Primary) | 15–200 eng; Python (FastAPI/Django) or Node/TS spending `$15k–$250k/mo` on AWS/GCP compute | Monthly compute bill (`$/mo`), P99 latency (`ms`), pod count | Runs free `oxidelift xray`, sees `$18k/mo` wasted in 3 hot endpoints, merges 1 `PyO3`/`napi-rs` PR cutting CPU 60% in 48h | **Pro (`$2,500/mo`)** |
| **P2: Staff Platform Engineer** (Days 31–90 Expansion) | Mid-market/Enterprise running stateful HTTP/gRPC microservices | Zero-downtime migration risk ("98%-vs-25% paradox") | Needs passive `0.000ms` eBPF shadow verification + CoW Postgres state diff before full-service Rust cutover | **Enterprise (`$10,000/mo`)** |
| **P3: Embedded / Security Eng Director** (Months 3–6 Expansion) | EU/US IoT, networking, database, automotive, security OEMs shipping C/C++ | EU CRA Dec 11, 2027 compliance, critical CVEs, Rust hiring scarcity | Needs incremental C99/C11 leaf parser → zero-`unsafe` C-ABI Rust PRs linking cleanly with binary `.so`/`.dll` libs | **Enterprise (`$10k/mo`) / Global OEM (`$30k/mo`)** |

---

## 3. Core Product Capabilities (Strictly Phased)

### Phase 1 (Days 1–30 — Zero-VPC PLG & Continuous Dual-Sync MVP)
1. **`oxidelift xray` (60-Second Local Profiler & ROI Estimator)**
   - Inputs: Local git repo (Python 3.10+ / Node 20+ TS) + optional `py-spy`/`cProfile`/`v8-profiler`/OpenTelemetry CPU flamegraph + monthly AWS/GCP compute spend input.
   - Outputs: Ranked table of top 10 CPU-bound leaf functions with estimated **monthly USD/INR savings**, **FFI-suitability score**, and automatic **FFI-Overhead Refusal** if marshaling cost exceeds compute savings (blocks wasted compilations on sub-millisecond glue functions).
   - Acceptance Criteria: Runs in `<60s` on a 100k-LOC repo with zero network calls or VPC credentials.
2. **`oxidelift compile` (`PyO3` / `napi-rs` Zero-`unsafe` Compiler)**
   - Slices target function + minimal dependency closure via `zzet/gortex`.
   - Generates idiomatic Rust crate (`#![forbid(unsafe_code)]`) with `PyO3` (`maturin`, GIL-released via `py.detach()`) or `napi-rs` (auto `.d.ts` bindings) inside an isolated `os-factory/har` git worktree.
   - Runs CEGIS repair loop (max 6 iterations) with `headroom` trace compression and routed models (`70% Qwen4-Max/GPT-6.2 Sol`, `30% Claude Fable 5.2`, BYOK supported).
3. **`oxidelift verify` (`ACToR` + `jittest` Differential Fuzzing & Benchmark Gate)**
   - Spins up an **`arcbox` `--net=none` microVM** (kernel-enforced zero outbound network).
   - Runs **adversarial differential fuzzing** (inspired by `ACToR`, `arXiv:2510.03879`): discriminator agent generates edge-case inputs (malformed UTF-8/emojis, NaN/Inf floats, empty/max buffers, nested JSON, boundary integers) and executes Python/TS original vs. compiled Rust side-by-side (`≥100k` inputs in fast CI, `≥1M` inputs in full gate).
   - Enforces **Performance Gate**: rejects PR if compiled Rust does not achieve `≥40%` CPU reduction or regresses P99 latency.
4. **Signed Refusal Gate (`jittest` Core)**
   - If equivalence fails, FFI overhead dominates, unsupported dynamic reflection (`eval`/`exec`/monkey-patching) is detected, or `#![forbid(unsafe_code)]` cannot be satisfied, `OxideLift` emits a **cryptographically signed JSON refusal manifest** detailing exact failing counterexample input and line numbers — **NEVER opens a broken PR**.
5. **`oxidelift sync` (Continuous Dual-Sync GitHub Action)**
   - Installs a GitHub Action workflow: whenever a developer edits the source Python/TS function in a PR, `OxideLift` automatically updates the Rust implementation, re-runs `--net=none` differential fuzzing, builds multi-platform wheels/addons (`maturin-action` / `@napi-rs/cli`), and commits verified updates to the PR. Developers never touch Rust.

### Phase 2 (Days 31–60 — Full-Service Passive eBPF Shadow & CoW-DB Verification)
6. **Passive Out-of-Band eBPF Traffic Mirror (`oxidelift shadow`)**
   - Attaches read-only Linux eBPF `XDP`/`TC` + TLS `uprobes` ring buffer (`cilium`/`L3AF` architecture) inside customer VPC -> **`0.000ms` primary-path latency penalty** (`AccessDoc` bounded drop circuit breaker).
   - Strips PII locally in-VPC, producing **Anthropic-style Privacy-Preserving Structural Fingerprints** (`sha256` schema & mismatch class hashes — raw payloads never touch LLM APIs).
   - Fallback mode for older kernels/serverless: OpenTelemetry span / HAR offline replay.
7. **Hermetic Replay + Copy-on-Write Postgres Branching (Stateful Microservices)**
   - Stateless services replay inside `--net=none` `arcbox` microVMs with recorded downstream mock stubs.
   - Stateful Postgres services automatically spin up an instant **Copy-on-Write Postgres branch** (`Neon` / `Aurora PostgreSQL` API) -> replay mirrored writes against the branch -> assert exact row-level table diff parity -> destroy branch cleanly.
8. **Closed-Loop Autonomous Discrepancy Repair & Zero-Downtime Canary**
   - Clusters 100k live mismatches into unique root-cause fingerprints -> dispatches CEGIS repair agents using anonymized synthetic reproducers -> tracks live parity progression (`25% → 99.9%+`) -> triggers canary shift (`1% → 10% → 100%`) only upon human click + parity gate pass.

### Phase 3 (Days 61–90 — EU CRA Dec 2027 C/C++ → Safe-Rust Enterprise Compiler)
9. **Attack-Surface C99/C11 Slicing & `morluto/rea` Binary-ABI Extraction**
   - Uses `anthropics/oss-scanner` + `zzet/gortex` to rank externally reachable C99/C11 leaf parsers, codecs, and protocol handlers.
   - Runs **`morluto/rea` (`MIT`) locally** on compiled third-party `.so`/`.dll`/`.a` dependencies to extract exact C-ABI structs, alignments, and calling conventions without vendor source code (solving the binary-dependency wall where `Fil-C` fails).
10. **Triple Deterministic C→Rust Verification Gate**
    - (a) 1M+ lockstep dual-binary ASan/UBSan/LibFuzzer differential runs (`arcbox` `--net=none`),
    - (b) **`R2C2` (`arXiv:2611.18036`)** bounded LLVM-IR refinement check (`Kani`/Rocq),
    - (c) **`arXiv:2611.33490`** cross-layer perf diagnosis (`≤5%` P99 tolerance) + `#![forbid(unsafe_code)]` inside migrated logic (thin audited `extern "C"` boundary shim only, checked via `BorrowSanitizer`).
    - Automatic `CMake` / `Meson` / `Bazel` / `Cargo` drop-in PR generation.

---

## 4. Non-Functional Requirements (NFRs)
- **Zero Production Blast Radius:** Passive eBPF collector MUST fail-open (drop shadow packets instantly) if CPU >2% or memory >256MB; live P99 latency delta MUST remain `<0.1ms`.
- **Zero Outbound Side Effects:** All shadow & fuzz verification MUST run under Linux network namespace isolation (`CLONE_NEWNET` / `--net=none`) except explicit localhost CoW-DB test branch sockets.
- **Zero Customer Data Residency Violations:** Zero customer source code or raw PII stored on OxideLift servers (metadata, license keys, anonymized structural telemetry only). Full GDPR, India DPDP Act, and SOC2 compatibility.
- **Deterministic Reproducibility:** Every verified PR carries an immutable verification receipt (`commit_sha`, `fuzz_seed`, `corpus_count`, `parity_pct`, `cpu_delta_pct`, `unsafe_count=0`).

---

## 5. CLI & API Surface Summary
```bash
# Phase 1 (Zero-VPC PLG)
oxidelift xray ./repo --profile cpu.pprof --monthly-spend 45000
oxidelift compile ./repo --symbol app.parsers.parse_stream --target pyo3
oxidelift verify ./repo --symbol app.parsers.parse_stream --fuzz-runs 1000000
oxidelift sync init --ci github-actions

# Phase 2 (In-VPC Shadow Service Compiler)
oxidelift shadow attach --mode ebpf --target-port 8080 --cow-db-provider neon
oxidelift shadow status --watch   # Live parity % (25% -> 99.9%) + CPU/RAM savings

# Phase 3 (EU CRA C/C++ Compiler)
oxidelift c-triage ./c-repo --cra-mode
oxidelift c-lift ./c-repo --module src/http_parser.c --extract-abi ./vendor/libfoo.so
```
