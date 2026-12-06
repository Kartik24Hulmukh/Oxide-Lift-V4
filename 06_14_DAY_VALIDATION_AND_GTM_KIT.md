# 06 — 14-Day Validation & Zero-Paid-Ads Go-To-Market (GTM) Kit

**Budget:** `<$50` (`₹4,650`) — ZERO paid ads.  
**Objective:** Close ≥`3` paid `$2,500` (`₹2.33L`) Pro pilots (or signed paid LOIs) + ≥`10` qualified CTO calls + ≥`100` `oxidelift xray` CLI installs within 14 days.

---

## 1. Exact Target List & Sourcing Channels (40 High-Intent Leads)
**Ideal Customer Profile (Stage 1 Fast Cash):**
- Series A–C AI startups, LLM gateways/routers, API-heavy fintechs, analytics/ETL/scraping/observability SaaS, and high-throughput e-commerce/logistics APIs in US, EU, and India (Bengaluru/Mumbai/NCR).
- Running Python (`FastAPI`/`Django`/`Celery`) or Node/TypeScript (`Express`/`Fastify`/`Next.js` APIs) with **`$15k–$250k/mo` AWS/GCP compute bills** or P99 latency complaints.

**Exact Zero-Cost Sourcing Queries (Days 1–4):**
1. **GitHub:** Search orgs with active Python/TS backend repos (`stars:50..5000`, `FastAPI` / `pydantic` / `tiktoken` / `express` / `fastify` + recent commits mentioning `"CPU"`, `"memory leak"`, `"PyO3"`, `"napi-rs"`, `"Rust rewrite"`, `"OOM"`).
2. **Hacker News:** Pull CTOs/VPs from the last 6 months of *"Who Is Hiring?"* threads mentioning `"Python"`, `"TypeScript"`, `"high throughput"`, `"scale"`, `"Rust"`, or commenting on Anthropic's Nov 2026 Python→Rust thread.
3. **YC Company Directory:** Filter YC W23–F26 AI-infra, developer tools, fintech, and data-pipeline startups (high Python API compute spend, fast credit-card procurement, zero 9-month procurement walls).
4. **India + Global Founder Networks:** Mumbai/Bengaluru AI/SaaS CTO Slack/WhatsApp/Discord communities + LinkedIn Sales Nav free trial filtered by `Title: CTO OR VP Engineering` + `Headcount: 20–250`.

---

## 2. Copy-Paste Outreach Scripts (Human-Reviewed Before Every Send)

### A. Cold Email #1 (Primary — High-Burn Python/TS CTO)
> **Subject:** Cut [Company]'s Python/TS CPU bill 60% with 1 verified Rust PR (no Rust hires)
>
> Hi [Name],
>
> Saw [Company] runs high-throughput [Python/TypeScript] APIs for [specific product/endpoint].
>
> Anthropic (`-70%` CPU, `-80%` RAM) and GitHub (`830k LOC`) just proved Rust slashes compute costs, **but** Anthropic’s 1-week AI rewrite failed 75% of live traffic without months of custom verification — and nobody wants to hire a `$1M/yr` Rust team or maintain two languages.
>
> We built **OxideLift**: your engineers keep writing Python/TS, and our self-hosted CI compiler turns your costliest CPU hot-path into a drop-in, zero-`unsafe` **`PyO3` / `napi-rs`** Rust module proven bit-for-bit identical across **1M+ adversarial fuzz runs** — and automatically keeps it synced on every git push.
>
> Here’s a live 90-second proof on `[OSS Repo]` cutting CPU **68%** with 100% parity: `[GitHub Proof Link]`
>
> **Zero VPC access needed to start:** open to running our 60-second `oxidelift xray` profiler and letting us ship **1 verified Rust PR** for your #1 hot-path for a fixed **`$2,500` (`₹2.33L`) pilot** — **`$0` if it doesn’t prove ≥50% endpoint CPU reduction with 100% parity**?
>
> — Kartik

### B. Day-4 Follow-Up Email (Short & High-Signal)
> **Subject:** Re: Cut [Company]'s Python/TS CPU bill 60%
>
> Quick follow-up [Name] — you don't even need a call first. You can run `npx oxidelift xray` locally (100% offline, zero code uploaded) against a CPU profile to see which single Python/TS function is burning the most AWS spend.
>
> Happy to send the 3-line setup command or walk through it in 10 mins Thursday?

### C. Show HN / Reddit `r/rust` / `r/Python` Launch Post (Day 3)
> **Title:** *Show HN: OxideLift – Write Python/TS, continuously compile & fuzz-verify hot paths to PyO3/napi-rs Rust*
>
> **Body:** Anthropic’s late-Nov post showed Python→Rust cuts CPU ~70% and RAM >80%, but also exposed the real trap: AI wrote the Rust rewrite in 1 week and passed 98% of integration tests while matching only **25% of live traffic**.
>
> We built `oxidelift`, a self-hosted CLI/CI compiler (`Apache-2.0` CLI + Pro Continuous Dual-Sync):
> 1. `oxidelift xray` scans your repo + CPU profile offline, estimates your "Python/TS Tax" per function, and refuses sub-ms functions where FFI marshaling > compute savings.
> 2. Compiles hot paths to `#![forbid(unsafe_code)]` `PyO3` / `napi-rs` Rust in an isolated worktree.
> 3. Runs **1M+ adversarial differential fuzz inputs** inside a `--net=none` microVM (`arcbox`) — or emits a cryptographically signed refusal if equivalence can’t be proven.
> 4. Continuous Dual-Sync GitHub Action: devs keep writing Python/TS; CI recompiles and re-verifies the Rust wheels automatically on every PR.
>
> Reproducible benchmark on `[OSS Parser]` (`-68%` CPU, `1M/1M` fuzz parity, `0` unsafe): `[Link]`. Brutal technical critique welcome!

---

## 3. Landing Page Wireframe & Core Copy (1-Page Conversion Spec)
- **Hero:** *"Write Python & TypeScript. Ship Verified Rust Forever."*  
  Subhead: *"Cut AWS/GCP CPU & RAM bills 50–70% without hiring Rust engineers — verified across 1M+ kernel-isolated fuzz inputs & `0.000ms` passive eBPF shadow replay."*  
  CTA: `[Copy: npx oxidelift xray]` | `[Book 14-Day $2,500 Guarantee Pilot]`
- **Section 2 (The 98% vs. 25% Proof):** Side-by-side chart showing naive AI rewrite (`98%` unit tests pass, `25%` live traffic match) vs. `OxideLift` (`99.9%+` verified parity, `0` unsafe, signed refusals on unproven paths).
- **Section 3 (How It Works — 3 Zero-Risk Steps):** (1) 60s Offline X-Ray -> (2) Drop-in `PyO3`/`napi-rs` PR + Continuous Dual-Sync CI -> (3) Scale to Passive eBPF + CoW-DB Shadow Services & EU CRA C/C++ Modules.
- **Section 4 (Security & CISO Box):** Self-hosted VPC/CI runner | `--net=none` kernel-impossible side effects | Zero PII/source ever leaves your infra | Open-auditable collector binary | BYOK LLM keys.
- **Section 5 (Pricing & Risk-Reversal Guarantee):** Free X-Ray CLI (`$0`) | Pro (`$2,500/mo` / `₹2.33L`) | Enterprise (`$10,000/mo` / `₹9.30L`). *"Prove ≥50% CPU reduction at 100% parity in 14 days, or pay `$0`."*

---

## 4. Objection Handling Cheat Sheet
| Buyer Objection | Crisp Technical Counter |
|---|---|
| *"Our team doesn't know Rust — who maintains it?"* | Nobody has to. **Continuous Dual-Sync CI** treats your Python/TS as the source of truth and auto-recompiles & re-verifies the Rust wheels on every `git push`. |
| *"What if FFI overhead makes Python→Rust slower?"* | `oxidelift xray` runs an automatic **FFI-Overhead Gate** and emits a **Signed Refusal** whenever marshaling exceeds compute time — we only compile proven CPU hot-paths. |
| *"Our CISO won't allow uploading source or live PII."* | Everything runs inside your own CI/VPC with **BYOK** LLM keys; shadow traffic strips PII into structural schema fingerprints locally before anything touches an LLM; replay runs `--net=none`. |
| *"Why not just use `Fil-C` for our C/C++ EU CRA code?"* | `Fil-C` adds a concurrent GC (`2–4×` CPU slowdown, `4×` RAM) and breaks C-ABI with binary-only `.so`/`.dll` libs. `OxideLift` uses `morluto/rea` to link cleanly with binary deps at native Rust speed. |

---

## 5. Hard Day-14 Go / Pivot / Kill Decision Gate
- **GO (Proceed to Full Month-1 Build):** `≥3` paid `$2,500` pilots (or signed paid LOIs) **AND** `≥10` CTO calls **AND** `≥100` `xray` CLI installs.
- **PIVOT:** `≥10` CTO calls where buyers refuse Rust compilation but beg for standalone eBPF + CoW-DB shadow-traffic verification of their AI-written Python/TS refactors -> pivot into standalone **Shadow Parity Engine**.
- **KILL:** `<3` technical calls and `$0` paid commitments after 50 targeted outreaches + public Show HN proof -> halt cleanly and evaluate Runner-Up #1 (`FastWeight`).
