# OxideLift v4 — Pre-Development Unicorn Startup Blueprint

**Date:** December 4, 2026  
**Status:** Pre-Development Complete — Ready for Day-1 Validation & 72-Hour Prototype  
**Final Score:** `59.75 / 60.0` (Honest 9-Gate Weighted Score; `6–0` Unanimous Council Verdict; Sole 2027 Survivor across 36 Candidates)  
**Tagline:** *"Write Python/TS at startup velocity. Ship mathematically verified Rust forever."*

---

## 1. What Is Inside This Package
| File | Purpose | When to Use |
|---|---|---|
| `01_DECISION_MEMO_OXIDELIFT_V4.md` | Executive verdict, Six-Titan Nov–Dec 2026 Launch Radar, 36-candidate scorecard, council result | Investor/advisor alignment & strategic North Star |
| `02_PRD_PRODUCT_REQUIREMENTS_DOCUMENT.md` | Full Product Requirements Document (CLI specs, Phase 1/2/3 features, Signed Refusal Contract, DoD) | Primary engineering spec before writing code |
| `03_SYSTEM_ARCHITECTURE_AND_SCALE_SPEC.md` | Diagrams, `<$30/mo` MVP stack vs. 100× scale, eBPF + `--net=none` + CoW-DB, OpenAPI 3.1, Model Routing | Systems design & security/CISO review |
| `04_REPOS_TECH_AND_ACCELERATORS_PLAYBOOK.md` | Exact `repos.md` + `morluto/rea` + `alphaxiv.org` reuse map, licenses, speed/accuracy multipliers, blacklist | Day-0 dependency selection & legal hygiene |
| `05_PROTOTYPING_AND_30_60_90_EXECUTION_PLAYBOOK.md` | 72-hour viral prototype guide, Week 1–12 sprint plan, 30-repo eval harness, autonomous iteration loop | Weekly execution & shipping cadence |
| `06_14_DAY_VALIDATION_AND_GTM_KIT.md` | 40-lead targeting, copy-paste cold emails/DMs, Show HN post, landing page copy, Go/Pivot/Kill gate | Days 1–14 customer discovery & first `$7.5k+` cash |
| `07_FINANCIAL_MODEL_AND_UNICORN_ROADMAP.md` | COGS teardown (`93–96%` GM), Conservative/Base/Upside (USD + INR `₹93/USD`), `$4.59B` bottom-up `$100M ARR` path | Pricing, burn control & Seed/Series A planning |
| `08_PREMORTEM_INVERSION_AND_RISK_REGISTER.md` | Dec 2027 8-cause premortem (`P × I`), inversion fixes, `v1 → v4` audit, 2027 threat monitors | Monthly founder risk review |
| `09_AGENT_OPERATING_RULES_CLAUDE_CODEX.md` | Drop-in `AGENTS.md` / `CLAUDE.md` constitution for your AI coding agents | Copy into repo root on Day 1 of coding |
| `appendices/appendix_a_input_digest.md` | Phase 0 intake, founder 4-repo audit, and core market shifts | Evidence archive |
| `appendices/appendix_b_repo_audit.md` | Full GitHub API audit of `repos.md`, `morluto/rea`, and council repos | License & repo audit trail |
| `appendices/appendix_c_candidate_longlist.md` | Complete 36-candidate longlist with 9-gate pass/fail verdicts | Competitive history |
| `appendices/appendix_d_source_log.md` | Primary dated links (Anthropic, GitHub, Google, NVIDIA, a16z, YC, `alphaxiv.org`, EU CRA) | Verification & citation archive |

---

## 2. Day-0 Quick Start Order (Strict Discipline)
1. **Do NOT build Phase 2 (eBPF) or Phase 3 (EU CRA C/C++) on Day 1.**
2. **Days 1–3:** Follow `05_PROTOTYPING_AND_30_60_90_EXECUTION_PLAYBOOK.md` to ship the 72-hour `oxidelift xray` + `PyO3`/`napi-rs` proof demo on 2 real open-source Python/TS servers.
3. **Days 4–14:** Execute `06_14_DAY_VALIDATION_AND_GTM_KIT.md` — post Show HN demo + contact 40 high-burn Python/TS CTOs. Hit the Day-14 GO gate (`≥3` paid `$2,500` pilots or signed paid LOIs + `≥100` CLI installs) before building billing/control-plane polish.
4. **Day 15+:** Drop `09_AGENT_OPERATING_RULES_CLAUDE_CODEX.md` into your new `oxidelift` git repo as `AGENTS.md` and execute Weeks 3–12 sequentially.
