# 07 — Unit Economics, Financial Model & Path to `$100M+ ARR`

**Date:** December 4, 2026  
**FX Rate:** `1 USD = ₹93.00 INR` `[Verified Dec 2026]`  
**Pre-Revenue Cash Cap:** `<$300` (`₹27,900`) `[Assumption]`

---

## 1. Pricing Architecture (USD & INR)
| Tier | Monthly Price | Annual Contract (ACV) | Target Buyer & Included Scope |
|---|---:|---:|---|
| **Free OSS CLI** | `$0` (`₹0`) | `$0` | Unlimited offline `oxidelift xray` + single-function local verification (PLG acquisition wedge) |
| **Pro (Continuous Dual-Sync)** | **`$2,500/mo`** (`₹2.33L/mo`) | `$30,000/yr` (`₹27.90L/yr`) | AI/SaaS/Fintech teams: Continuous `PyO3`/`napi-rs` Dual-Sync CI across 3 hot-path services, 1M+ `--net=none` fuzzing, BYOK or hosted tokens |
| **Enterprise (Shadow + EU CRA)** | **`$10,000/mo`** (`₹9.30L/mo`) | `$120,000/yr` (`₹1.12Cr/yr`) | Mid-market/Enterprise: Passive eBPF `0.000ms` tap, CoW Postgres branching, EU CRA C99/C11 + `REA` binary ABI + `R2C2` LLVM-IR/Rocq proofs, 20 modules, air-gap/BYOK, SLA |
| **Global OEM / Hyperscale** | **`$30,000/mo`** (`₹27.90L/mo`) | `$360,000/yr` (`₹3.35Cr/yr`) | Automotive/IoT/Telecom/Hyperscale: Unlimited services & 1M+ LOC C/C++, ARM/RISC-V/QNX/RTOS targets, dedicated verification cluster |

---

## 2. Per-Module Unit Economics & Gross Margin Teardown
- **Inference COGS (per compiled/synced module, avg 4 CEGIS iterations):**
  - Routed `70% Qwen4-Max ($1.45/$4.35)` / `GPT-6.2 Sol ($2/$10)` + `30% Claude Fable 5.2 ($8/$40)`.
  - `headroom` (`Apache-2.0`) compresses compiler/fuzzer traces by **60–95%** -> ~1.0M input + 0.35M output tokens per full compile ≈ **`$12–$30`** (`₹1,116–₹2,790`) if hosted, or **`$0`** on Enterprise BYOK!
  - Incremental Continuous Dual-Sync PR updates cost **`~$1.50–$4.00`** (`₹140–₹372`) per PR.
- **Compute COGS:** Fuzzing (`arcbox`), `REA` binary extraction, and passive eBPF shadow replay execute on the **customer's own GitHub Runner / VPC** -> **`$0` heavy compute COGS to OxideLift**.
- **Control Plane & Support COGS:** Fly.io + Neon Postgres + Stripe fees (`2.9%`) + light support overhead ≈ **`4–7%`** of revenue.
- **Blended Gross Margin:** **`93%–96%`** (software-compiler economics, zero services drag).

---

## 3. Three 18-Month Revenue Scenarios & "Passive Income" Metric
*Definition of Passive Income: Recurring revenue scaling non-linearly relative to founder hours, tracked via **Founder Hours per `$1k` MRR at Month 6** (target `<0.50 hrs/$1k MRR`).*

| Scenario (Honest Prob.) | Day 60 MRR | Month 6 MRR | Month-6 Mix | Month-6 Founder Hrs / `$1k` MRR | Month 18 ARR |
|---|---:|---:|---|---:|---:|
| **Conservative (`20%`)** | `$5.0k` (`₹4.65L`) | `$20.0k` (`₹18.60L`) | 8 Pro | `1.25 hrs/$1k` (25 hrs/wk) | **`$1.80M`** (`₹16.74Cr`) |
| **Base (`35%`)** | `$10.0k` (`₹9.30L`) | **`$65.0k`** (`₹60.45L`) | 18 Pro + 2 Ent | **`0.34 hrs/$1k`** (22 hrs/wk — true non-linear SaaS!) | **`$5.40M`** (`₹50.22Cr`) |
| **Upside (`10%`)** | `$17.5k` (`₹16.28L`) | **`$135.0k`** (`₹1.26Cr`) | 34 Pro + 5 Ent | **`0.19 hrs/$1k`** (25 hrs/wk) | **`$14.40M`** (`₹133.92Cr`) |
| **Stall / Failure (`35%`)** | `<$2.5k` | `<$5.0k` | `<2` Pro | N/A | `<$50k` |

**Why Net Dollar Retention Hits `145%+`:** Because Continuous Dual-Sync CI compiles changed Python/TS functions on every `git push`, teams do NOT churn after their first migration — instead, they add 2nd, 3rd, and 10th hot-path endpoints and upgrade from Pro (`$2.5k/mo`) → Enterprise (`$10k/mo`) for eBPF shadow & EU CRA C/C++.

---

## 4. Bottom-Up Reachable Market & 5-Year Path to `$100M+ ARR` (`₹930Cr+`)
*Strictly bottom-up (countable buyer cohorts × realistic ACV — zero top-down TAM fluff):*
1. **Wedge 1 — High-Burn Python / Node / TS Cloud Orgs:** `40,000` global AI/SaaS/fintech companies spending `>$25k/mo` on compute × `$60k/yr` realistic blended ACV = **`$2.40B/yr`** (`₹22,320Cr/yr`).
2. **Wedge 2 — EU CRA Dec 2027 & Global C/C++ Orgs:** `18,000` EU CRA-covered connected/IoT/firmware/industrial OEMs (>50k LOC C/C++) × `$75k/yr` (`$1.35B/yr`) + `7,000` US/Global cloud/DB/telecom/security C/C++ orgs × `$120k/yr` (`$840M/yr`) = **`$2.19B/yr`** (`₹20,367Cr/yr`).
3. **Total Bottom-Up Reachable Market:** **`$4.59B/yr` (`₹42,687Cr/yr`)**.

### Concrete `$100.8M ARR` Customer Mix (Year 5 — Only `2.20%` Market Capture!)
| Tier | Year-5 Customers | Annual Price (USD) | Annual Revenue (USD) | Annual Revenue (INR) |
|---|---:|---:|---:|---:|
| **Pro** | `600` | `$30,000` | `$18.0M` | `₹167.4Cr` |
| **Enterprise** | `450` | `$120,000` | `$54.0M` | `₹502.2Cr` |
| **Global OEM** | `80` | `$360,000` | `$28.8M` | `₹267.8Cr` |
| **TOTAL** | **`1,130`** | — | **`$100.8M ARR`** | **`₹937.4Cr ARR`** |

### Capital & Team Roadmap (Assumptions That Must Hold)
- **Months 0–6 (Bootstrapped Solo, `<$300` pre-revenue cash):** Hit `$55k–$65k MRR` (`~$780k ARR`) with 100% ownership via PLG `xray` CLI + Dual-Sync Pro.
- **Month 7 (Optional Seed — `$3M–$5M` at `$25M–$40M` post):** Only raise AFTER traction proves `145%+` NDR. Hire 3 Rust/eBPF compiler engineers + 2 founding AEs (US + EU for Dec 2027 CRA push).
- **Month 18–24 (Series A — `$18M–$25M` at `$120M+` post):** Scale into `$5M → $25M → $100M ARR` across cloud FinOps + embedded/automotive C/C++ OEMs.
- **Honest 5-Year Unicorn Probability:** **`~6–9%`** (top-decile venture odds for a category-creating dev-infra platform — ~5× higher survival probability than crowded YC agent wrappers).
