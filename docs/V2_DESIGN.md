# Hunt v2 — Engineering Design Document
## Autonomous Expert Bug Bounty Research Assistant

Status: **Design (pre-implementation)** · Applies to: `hunt` v1.5/v4 codebase · Companion docs: `ARCHITECTURE.md`, `DESIGN_AND_ASSESSMENT.md`, `FINAL_AUDIT.md`

---

## 0. Executive Summary

v2 converts Hunt from a **linear recon pipeline** (`recon → dns → http → ... → triage`) into a **closed research loop** that reasons about its own findings, plans the next step, verifies before reporting, and learns from every outcome. The existing v1 subsystems (scope engine, inventory stages, hunting engines, verification, triage, reporting) remain the execution substrate with **unchanged safety contracts**. Five new layers sit on top:

1. **Target Valuation Engine** — decides *where* research time is spent (EV/hour per program and per asset).
2. **Research Planning Layer** — converts prioritized hypotheses into executable plan DAGs with per-step authorization requirements and operator approval gates.
3. **AI Reasoning Layer** — context-aware hypothesis generation and pattern/chain analysis. Hybrid: deterministic heuristics (always available, offline) + optional LLM (strictly structured, evidence-citing, audited).
4. **Verification & Validation Layer** — extends the existing conservative verification engine with multi-signal corroboration, business-impact assessment, and reproduction-pack readiness gating.
5. **Learning & Adaptation Layer** — feedback loops that recalibrate scoring priors, hypothesis generators, and portfolio allocation from real outcomes (triage verdicts, program responses, engine results).

**On the $1M/12-month business goal — a professional reframe.** No software can *guarantee* bounty revenue: bounties are a random variable driven by program payout tables, program responsiveness, researcher skill, and market competition. What the tool *can* do is maximize the **expected value per research hour** — the only part of that equation under our control. The design objective is therefore:

```
EV/hour = Σ (finding_rate × acceptance_rate × expected_payout) − (research_cost/hour)
```

Every layer below exists to move this single number: kill low-EV targets early (valuation), raise acceptance rate (verification + repro packs), raise finding rate per hour (planning + reasoning), and reduce waste (learning). Success metrics in §12 are stated in these terms.

---

## 1. Design Principles

| # | Principle | Enforcement |
|---|-----------|-------------|
| P1 | **Authorized-by-default** | Inherits v1: scope engine, `--allow-active` + `active_testing_authorized`, `hunting/guard.py` central gate, `scanning/gate.py`. New layers never bypass these. |
| P2 | **Evidence-bound reasoning** | Every claim the system makes is labeled `observed_fact` / `inference` / `recommendation` (existing `ai/triage.py` contract, extended to hypotheses and plans). LLM output cites graph node/evidence IDs or is rejected. |
| P3 | **Hypothesis first, execution second** | Active requests are only issued through an operator-approved plan step bound to a persisted hypothesis (`research_hypotheses`). No "scan everything." |
| P4 | **Human in the loop at gates, not in every step** | Two hard gates: (a) plan approval for any active step or any LLM-derived plan; (b) report-readiness gate (verification + impact + repro pack). Everything between gates is autonomous. |
| P5 | **Never fabricate** | LLM/heuristic outputs are proposals. Verification requires positive, self-consistent evidence (existing `verification/engine.py` rule). Learning signals can re-rank, never re-authorize, never auto-report. |
| P6 | **Auditable by construction** | Append-only event log (`events`), hashed LLM prompt/response audit (`llm_calls`), approval records. No secret material ever stored. |
| P7 | **Local-first, offline-capable** | All deterministic layers run without network. LLM is optional, hosted, provider-agnostic (OpenAI-compatible protocol; Ollama remains an optional drop-in). |
| P8 | **EV over volume** | Scarce research time is allocated top-down: program → hypothesis → plan step, all scored by the same expected-value model. |
| P9 | **Additive, resumable, idempotent** | New tables/columns are additive migrations; plans reuse checkpoint semantics from `core/pipeline.py`; re-running a partial plan is cheap and safe. |

---

## 2. Current-State Assessment (what v1 already gives v2)

v1.5/v4 already contains most of the *data* v2 needs. The gap is **orchestration, valuation, and feedback** — not collection.

### Already present (verified in code)

| Capability | Where | v2 role |
|---|---|---|
| Inventory (assets, subdomains, hosts, URLs, params, techs, DNS) | `recon/`, `dns/`, `httpintel/`, `crawling/`, `technology/` | Input to valuation + graph |
| Attack-surface graph (nodes/edges with confidence + provenance) | `intelligence/graph.py` | Shared context for reasoning layer |
| Typed research hypotheses with observation/inference boundaries | `ai/vulnerability_hypothesis.py` + `research_hypotheses` table | Core object of the loop |
| Explainable prioritization (likelihood×impact×confidence×exposure) | `ai/target_prioritizer.py` | Base scorer for valuation + planning |
| Per-asset tech → hypothesis generators | `ai/technology_reasoner.py` | Seed generators for reasoning layer |
| Graph-based authorization/GraphQL/cloud hypotheses | `ai/attack_surface_analyzer.py` | Seed generators |
| Operation model (endpoints, inputs, identities, resource bindings, access observations) | `endpoint_operations`, `endpoint_inputs`, `identity_profiles`, `resource_bindings`, `access_observations` | Input to authorization research + impact assessment |
| Workflow model + invariants (race/state/payment/coupon/quantity) | `workflows`, `workflow_steps`, `workflow_invariants` | Planning targets for business-logic research |
| Adaptive per-endpoint learning (FP/anomaly signals) | `learned` table + `hunting/priority.py` | Seed for learning layer |
| Research memory (attempts, outcomes, evidence links) | `knowledge/research_memory.py` | Seed for learning layer |
| Conservative verification engine | `verification/engine.py` | Base of VVL |
| Triage state machine + heuristic/LLM triage | `triage/engine.py`, `ai/triage.py` | Outcome source for learning |
| Safe HTTP client, rate limits, retries, checkpoints, manifests | `hunting/client.py`, `core/retry.py`, `core/pipeline.py`, `core/manifest.py` | Execution substrate |
| Config + CLI + reporting bundles | `config/`, `cli/main.py`, `reporting/` | Extension points |

### Gap analysis (what v2 must add)

| Gap | v2 layer |
|---|---|
| No model of *money* (payout tiers, program reputation, EV/hour) | Layer 1 · `valuation/` |
| Hypotheses exist but nothing turns them into ordered, authorized, resumable action plans | Layer 2 · `research/` |
| Reasoning is hard-coded heuristics only; no context assembly for richer pattern/chain analysis | Layer 3 · `ai/reasoning/` |
| Verification is binary per finding; no multi-signal corroboration, business-impact scoring, or report-readiness gate | Layer 4 · `verification/` |
| `learned` + research memory store signals but nothing recalibrates the *strategy* (weights, priors, portfolio) | Layer 5 · `learning/` |
| No audit trail linking why a plan ran / why a hypothesis died | `core/events.py` |

---

## 3. Target Operating Model: The Research Loop

The linear stage pipeline becomes one pass of a **persistent loop** per program. v1 stages still run (as the "Observe" phase), but the program is re-observed adaptively based on plan demand rather than on a fixed schedule.

```mermaid
flowchart TB
    subgraph EXEC["Execution substrate (v1, unchanged safety contracts)"]
        OBSERVE["Observe<br/>recon · dns · http · js · api · crawl · tech · scan"]
        ENGINES["Execute<br/>hunting engines + nuclei + ports"]
    end

    MODEL["Model<br/>intelligence graph · endpoint/workflow tables · research memory"]
    REASON["Reason<br/>Layer 3 — heuristic + LLM hypothesis generators"]
    PRIOR["Prioritize<br/>Layer 1 valuation + target_prioritizer scoring"]
    PLAN["Plan<br/>Layer 2 — hypothesis → plan DAG"]
    G1{"Gate A<br/>Approval<br/>(active step or LLM plan)"}
    VERIFY["Verify<br/>Layer 4 — evidence + corroboration + impact"]
    G2{"Gate B<br/>Report-readiness<br/>(repro pack + severity)"}
    REPORT["Report / submit"]
    LEARN["Learn<br/>Layer 5 — outcomes → recalibration"]
    PORTFOLIO["Portfolio allocator<br/>Layer 1/5 — EV/hour ranking"]

    OBSERVE --> MODEL
    MODEL --> REASON
    REASON --> PRIOR
    PRIOR --> PLAN
    PLAN --> G1
    G1 -- "denied → plan rejected, reason recorded" --> LEARN
    G1 -- "approved" --> ENGINES
    ENGINES --> VERIFY
    VERIFY --> G2
    G2 -- "not ready → back to REASON with new observations" --> REASON
    G2 -- "ready" --> REPORT
    REPORT --> LEARN
    LEARN -->|recalibrates priors, weights, portfolio| REASON
    LEARN -->|re-observation requests (new assets/paths to collect)| OBSERVE
    PORTFOLIO -->|selects next program to enter loop| OBSERVE
    REASON -->|insufficient data → evidence-gathering hypotheses| OBSERVE
```

**Decision points** (each is a persisted event, see §9):

| Point | Question | Decision maker | On "no" |
|---|---|---|---|
| Gate A | Is this plan step authorized (scope, program, operator approval)? | Scope engine + operator | Plan rejected → learned as `skipped/denied` |
| Gate B | Is this finding verified, impact-assessed, reproducible? | VVL (Layer 4) | Back to reasoning with new observations |
| Portfolio | Is this program still worth the next research hour? | EV/hour model | Program deprioritized; loop enters dormant state |
| Hypothesis review | Did this hypothesis produce evidence after N attempts? | Learning layer (cost budget) | Hypothesis closed as `inconclusive`, prior decayed |

---

## 4. Layer 1 — Target Valuation Engine (`valuation/`)

**Purpose.** Spend research time where the expected payout per hour is highest. Scores are *time-allocation signals*, never severity claims (consistent with `ai/target_prioritizer.py`'s "never severity assignment" docstring).

### 4.1 Program-level scoring

Inputs (all stored in `program_meta` + `program_scores`, see §9):

| Input | Source | Weight direction |
|---|---|---|
| Payout model (tier list: e.g. critical/high/medium tiers + duplicate policy) | Operator-entered from program page, or curated reference library | Core signal |
| Scope richness (unique hosts, API endpoints, GraphQL, tech diversity, authenticated surface) | Inventory + graph counts | Positive |
| Program reputation (response time, triage quality, N/A behavior) | Operator feedback per submission, tracked over time | Positive |
| Competition (findings volume, recent dupes) | Operator notes + our own acceptance history | Negative |
| Disclosure policy (coordinated public / private program) | Operator-entered | Context |

Scoring model:

```
program_ev_hour = p(find_finding|surface,history) × Σ_tier p(tier) × payout(tier) × accept(history)
                                                              − research_cost/hour
```

Every component is stored with its provenance so `hunt explain --program X` can show the math (existing explainability philosophy).

### 4.2 Asset-level scoring

Reuses `score_research_item` (`ai/target_prioritizer.py`) with valuation-weighted inputs:

- Tech stack → historical payout/impact mapping (CVE-class payout distribution per tech, curated, decayed).
- Auth surface (sensitivity = financial/admin/tenant_data/user_data from `endpoint_operations`) → impact weighting.
- API/GraphQL richness → finding-rate prior.
- Cloud/external resource indicators (graph `cloud` nodes) → scope-correlation attention.

### 4.3 Module layout

```
valuation/
  __init__.py
  payout_model.py    # tier parsing, decay, curated reference tables (no secrets)
  program_scorer.py  # program_ev_hour + confidence + explanation
  asset_scorer.py    # per-asset expected value from graph + inventory
  portfolio.py       # cross-program ranking + dormant/active policy
```

---

## 5. Layer 2 — Research Planning Layer (`research/`)

**Purpose.** Turn a prioritized hypothesis into a concrete, ordered, resumable plan of authorized steps — the system's equivalent of a senior researcher writing "here's what I'll test, in what order, and what each test proves."

### 5.1 Planner (`planner.py`)

Consumes `ResearchHypothesis` (already persisted in `research_hypotheses`) and emits a **plan DAG** (`plans` + `plan_steps`):

| Step kind | Example | Requires |
|---|---|---|
| `observe` | Re-run JS analysis for a new endpoint family | Passive |
| `probe` | Single benign engine probe (`hunting/engines/*`) | Gate A + scope |
| `access_matrix` | Cross-identity comparison for one operation (`access_observations`) | ≥2 identity profiles + resource bindings |
| `workflow_test` | State-machine invariant test (race, coupon, quantity) | Workflow model + approved identities |
| `chain_analysis` | Multi-hop reasoning task (SSRF → internal API → IDOR) | Reasoning layer artifacts |
| `collect` | Fetch one documented schema/endpoint definition | Passive |

Each step records `required_authorization` (string key, same vocabulary as `vulnerability_hypothesis.py`), `ordinal`, and expected evidence. The planner refuses to emit a plan when required authorization is unsatisfied — it emits a `coverage` hypothesis instead (pattern already used by `attack_surface_analyzer.py` for identity coverage).

### 5.2 Orchestrator (`orchestrator.py`)

- Reuses checkpoint semantics from `core/pipeline.py` (`checkpoints` table) per plan step; interrupted plans resume.
- Enforces Gate A via existing `hunting/guard.py` and `scanning/gate.py` — **no new request path exists**; all execution flows through v1 clients.
- Bounded concurrency via existing `client.max_workers` / `per_host_rps`.
- Records every step outcome into `events` and into research memory (`knowledge/research_memory.py`).

### 5.3 Approval (`approval.py`)

- Plan objects needing approval are surfaced by `hunt plan --pending` and acted on with `hunt approve <plan_id> [--reason ...]`.
- Default policy: **any step whose `required_authorization` implies active testing, and any plan generated with LLM involvement, requires approval.** Passive, purely evidence-gathering steps run automatically.
- Every decision (approve/deny/defer, operator, reason, timestamp) is appended to `approvals`.

### 5.4 Daily research brief (`brief.py`)

A human-consumable digest: today's ranked plan steps, EV/hour, expected evidence per step, open approvals, and closed hypotheses with outcomes. This is the primary human-facing surface of the "autonomous assistant" experience.

---

## 6. Layer 3 — AI Reasoning Layer (`ai/reasoning/`)

**Purpose.** Generate better hypotheses and recognize patterns the hard-coded generators miss — *within the existing evidence contract*. This is an extension of `ai/`; the current generators (`technology_reasoner.py`, `attack_surface_analyzer.py`) become the offline tier.

### 6.1 Architecture

```
ai/reasoning/
  __init__.py
  context_builder.py   # assembles evidence-grounded context from graph + tables
  contracts.py         # Pydantic-style JSON schemas for every LLM exchange (stdlib-only)
  llm_client.py        # provider-agnostic hosted LLM (OpenAI-compatible protocol), temperature 0
  generator.py         # hypothesis generation orchestration (heuristic fallback)
  pattern_engine.py    # deterministic graph motifs: tenant-switching params,
                       #   single-signin surfaces, sensitive ops without auth, etc.
  chain_analyzer.py    # multi-hop hypothesis proposals (SSRF → internal → IDOR)
  invariant_proposer.py# proposes workflow_invariants from workflow_steps
```

### 6.2 Contracts (non-negotiable)

- Every LLM exchange uses a versioned JSON schema (`contracts.py`); output validation failures are logged and discarded — the LLM is never a silent authority.
- Outputs must reference node/evidence/operation IDs from the graph; unsupported references are rejected.
- The existing `INSUFFICIENT_EVIDENCE` protocol (`ai/triage.py`) applies to every reasoning capability.
- Capabilities are allowed to produce: hypotheses, pattern observations, chain proposals, invariant proposals, explanation drafts. **Never allowed to produce**: requests to send, scope expansions, severity claims, fabricated evidence, or a bypass of Gate A.
- Audit: every call recorded in `llm_calls` (hashed prompt/response, tokens, latency, model, outcome). No API key or request bodies containing secrets are logged.

### 6.3 Provider decision & offline guarantee

**Decision (operator-confirmed): hosted public AI via an OpenAI-compatible protocol.** The v1 config already speaks this dialect (`ai.llm_endpoint` = OpenAI `chat/completions` shape + `api_key`), so the client is provider-agnostic by construction and any OpenAI-compatible vendor (OpenAI, DeepSeek, Groq, Mistral, OpenRouter, ...) plugs in via `reasoning.endpoint`/`reasoning.model`. Rationale:

- **Zero migration** — matches the existing `ai:` config contract already shipped in v1.
- **Structured-output support** — contract enforcement (§6.2) is the core of the layer; hosted OpenAI-compatible providers offer the strongest JSON-schema/JSON-mode guarantees for validation-first design.
- **Cost is trivial** — hypothesis generation is batch (not interactive), low-frequency, and token-bounded (default 4k out); even premium hosted models cost pennies per program run.
- **Privacy is handled by policy, not topology** — the no-secrets rule (§11.5) already guarantees no keys/credentials/response bodies are logged or sent; evidence metadata (paths, status codes, operation IDs) is the same class of data already sent by the existing optional `ai.triage` LLM mode.
- **Default model:** a mid-size chat model with reliable JSON output. **Budget fallbacks:** DeepSeek/Groq per-token economics. **Offline/air-gapped remains supported** by the heuristic generators, which are the fallback on any validation failure or network outage.

With `ai.mode=heuristic` (default, no config), the reasoning layer behaves exactly like today: deterministic generators only. LLM mode is strictly additive.

---

## 7. Layer 4 — Verification & Validation Layer (`verification/`)

**Purpose.** Raise acceptance rate — the strongest single lever on EV/hour — by making sure only *defensible, reproducible, correctly-impacted* findings reach the report gate. Extends the existing conservative `verification/engine.py`; its outcomes (`VERIFIED` / `NEEDS_MANUAL_VERIFICATION` / `FALSE_POSITIVE` / `NOT_VERIFIED`) are unchanged.

### 7.1 Multi-signal corroboration (`corroboration.py`)

A finding is *automatically* reportable only with ≥2 independent positive signals, e.g.:

- Engine verdict with evidence-anchored indicator **and** a second independent probe (different payload/canary) or an independent verifier (e.g., time-based + boolean-based for SQLi).
- Cross-reference against `access_observations` for authorization findings (two identities, same operation, differing outcome).
- Response/status-code consistency plus payload-specific marker in response.

Single-signal positives remain `NEEDS_MANUAL_VERIFICATION` — exactly today's rule, extended to multi-engine scenarios.

### 7.2 Impact assessment (`impact.py`)

Maps verified findings to business impact using existing metadata:

- `endpoint_operations.sensitivity` (financial/admin/tenant_data/user_data) and `side_effect` (financial/privilege/delete/...).
- Reach (how many identities/tenants are affected — from `identity_profiles`/`resource_bindings`/`access_observations`).
- Whether the operation is part of a money-movement workflow (`workflow_steps.side_effect`).
- Output: impact statement with citations + suggested CVSS-adjacent qualitative range (never a fabricated exact score; severity assignment stays a human decision at report time).

### 7.3 Reproduction pack + report readiness (`repro.py`)

Gate B passes only when a finding has: verified outcome, impact assessment, repro steps (request/response pairs from `probes`/`evidence`, payload, prerequisites incl. identity/tenant), and remediation hint. The pack is emitted as a structured artifact (JSON + Markdown) consumed by `hunt report`.

### 7.4 False-positive budget

Per engine, the `learned` table signal history caps how many repeated FP findings are promoted to `needs_review` before the engine's candidates are re-ranked downward (ties into `hunting/priority.py`).

---

## 8. Layer 5 — Learning & Adaptation Layer (`learning/`)

**Purpose.** Every engagement improves the next one. Three feedback loops with increasing scope:

### 8.1 Loop 1 — Endpoint-level (exists today, wired up)

`hunting/verify.py` → `learned` signals (verified/anomaly/false_positive) → `hunting/priority.py` re-ranking. No change except event logging.

### 8.2 Loop 2 — Hypothesis-level (extends `knowledge/research_memory.py`)

Outcomes of `research_attempts` (positive/negative/inconclusive) feed a **cost budget**: a hypothesis is closed after N attempts without positive evidence (N configurable per impact tier). Closed hypotheses decay priors so future generators don't re-propose them (dedup via existing `key()` fingerprints).

### 8.3 Loop 3 — Strategy-level (new, `learning/`)

| Signal | Used to update |
|---|---|
| Triage verdicts + program responses (accepted/duplicate/N/A) | Acceptance priors per program, per tech stack, per finding class |
| Engine hit rate per tech/param class | `_PARAM_CLASSES`-style priors and engine enablement |
| EV/hour realized vs predicted | Valuation model calibration + portfolio allocation |
| Hypothesis generator hit rate | Generator weighting (which generator earns research time) |

All updates are written to `strategy_state` as versioned, source-annotated records; a `hunt learn --explain` command shows every change and its evidence. **Guardrails**: exponential decay (no runaway), provenance required, rollback supported, and learning outputs are *advisory* — they can re-rank plans and priors but never re-authorize testing or auto-submit reports.

---

## 9. Data Model Additions

All additive and versioned via the existing `migrations` pattern. No existing table is altered.

```mermaid
erDiagram
    events ||--o{ plans : "records lifecycle"
    research_hypotheses ||--o{ plans : "planned for"
    plans ||--o{ plan_steps : "contains"
    plans ||--o{ approvals : "gated by"
    programs ||--o{ program_meta : "enriched by"
    program_meta ||--o{ program_scores : "scored as"
    programs ||--o{ events : "emits"
    strategy_state }o--|| programs : "scoped to"
    plans ||--o{ research_attempts : "produces"
```

| Table | Purpose | Key fields |
|---|---|---|
| `events` | Append-only audit log for the whole loop (why a plan ran, why a hypothesis died, every gate decision) | `seq`, `kind`, `ref_type/ref_id`, `actor`, `data_json` |
| `program_meta` | Operator-entered payout model + disclosure/reputation context per program | `payout_json`, `disclosure_policy`, `program_active` |
| `program_scores` | Versioned EV/hour snapshots with explanation | `ev_per_hour`, `confidence`, `score_json` |
| `plans` | Approved/executing/completed research plans | `hypothesis_id`, `status`, `priority`, `llm_generated` |
| `plan_steps` | Ordered, authorization-tagged plan steps | `ordinal`, `step_kind`, `required_auth`, `status`, `evidence_id` |
| `approvals` | Immutable human gate decisions | `plan_id`, `decision`, `operator`, `reason` |
| `llm_calls` | Audit of every LLM exchange (hashes only) | `prompt_hash`, `response_hash`, `tokens`, `model`, `ok` |
| `strategy_state` | Versioned, provenance-annotated learning state | `key`, `value_json`, `source`, `updated_at` |

**Migration strategy:** one additive migration per v2 phase (§12), each with a forward function + rollback path, registered in `migrations` exactly like v1.

---

## 10. CLI & Configuration Surface

### 10.1 New commands (`cli/main.py`)

| Command | Action |
|---|---|
| `hunt portfolio` | Rank programs by EV/hour; `--explain` shows the math |
| `hunt plan --program X` | Generate/reconcile plan DAGs from open hypotheses; `--pending` lists approval queue |
| `hunt approve <plan_id>` / `hunt deny <plan_id>` | Gate A decisions |
| `hunt brief` | Daily research brief (§5.4) |
| `hunt explain <hypothesis-id|plan-id|finding-id>` | Walk the evidence chain behind any object |
| `hunt learn --explain` | Show recalibration deltas with evidence |
| `hunt verify-findings --corroborate` | Run multi-signal corroboration over open findings |

### 10.2 Config (`configs/config.example.yaml` additions)

```yaml
valuation:
  enabled: true
  decay_weeks: 16            # payout-tier freshness decay
  min_program_ev_per_hour: 0 # programs below this go dormant
research:
  approval_policy: default   # default | always_approve_passive | require_operator_for_all
  max_attempts_per_hypothesis: 5
reasoning:
  mode: heuristic            # heuristic | llm   (extends existing ai: block)
  endpoint: ""               # OpenAI-compatible chat/completions URL (hosted public AI)
  api_key: ""                # leave empty to force heuristic mode
  model: ""                  # e.g. gpt-4o-mini | deepseek-chat | groq llama-3.1-8b
  max_context_nodes: 250
  max_tokens_out: 4000
  timeout_sec: 60
learning:
  enabled: true
  decay: 0.9                 # per-event decay for strategy signals
  rollback_window: 30
events:
  enabled: true
```

---

## 11. Cross-Cutting: Safety & Audit Invariants

1. **No new request path.** Every HTTP request still flows through `hunting/client.py` + `hunting/guard.py` (scope + `require_active`). Reasoners and planners never touch the network.
2. **Gate A is non-bypassable by design.** A plan step whose `required_authorization` implies active testing is *not executable* without an `approvals` row. This is checked in the orchestrator and again in the guard layer.
3. **Gate B is non-bypassable for reports.** Only findings with a valid repro pack and impact assessment enter the reporting bundle as "reportable."
4. **LLM never decides.** LLM output is proposals; the same invariants apply to LLM-planned and heuristic-planned execution.
5. **No secrets.** `llm_calls` stores hashes; `identity_profiles.credential_ref` remains a reference; logs stay redacted (existing logger).
6. **Everything is explainable.** `hunt explain` walks: observation → inference → hypothesis → plan → evidence → verdict → impact. This is the audit trail a bounty program's triage team and the operator both need.

---

## 12. Delivery Roadmap & Success Metrics (12 months)

### 12.1 Phases

| Phase | Window | Deliverables | Exit criteria |
|---|---|---|---|
| **A — Foundation** | Wk 1–4 | `core/events.py`, events + `program_meta`/`program_scores` tables, `valuation/` v0 (program scorer with manual payout input), `hunt portfolio` | Portfolio ranks 5 seeded programs plausibly; events log complete for one full pipeline run |
| **B — Planning** | Wk 5–8 | `research/` planner + orchestrator + approval, `plans`/`plan_steps`/`approvals` tables, `hunt plan/approve/brief`, planner maps all 6 step kinds | A real hypothesis flows: prioritize → plan → approve → execute → memory |
| **C — Reasoning** | Wk 9–16 | `ai/reasoning/` contracts + client + context builder; pattern engine (graph motifs); chain analyzer; `llm_calls` audit; `hunt explain` | LLM hypotheses cite real node IDs ≥95% of the time; heuristic mode unchanged behavior |
| **D — Verification depth** | Wk 17–24 | Corroboration, impact assessment, repro pack, Gate B, FP budget wiring | Acceptance-rate proxy (report-ready vs triaged) measurable and trending up |
| **E — Learning & portfolio** | Mo 6–12 | Strategy-level recalibration, decay, rollback, portfolio auto-allocation, cross-program transfer | Loop-3 recalibration explainable; portfolio reallocation consistent with EV model |

### 12.2 KPIs

| Metric | Target direction |
|---|---|
| Time from target registration → first confirmed finding | Down |
| Findings *submitted* vs findings triaged (Gate B quality) | Up |
| Program acceptance rate (accepted ÷ submitted) | Up, tracked per program |
| False-positive submissions | Down |
| Research hours per hypothesis closed as `inconclusive` | Down |
| EV/hour realized vs predicted (model calibration) | Converge |

### 12.3 Honest expectations

- Realistic bounty economics: a serious researcher submits ~5–20 quality reports/month; acceptance runs 30–60% on good programs; payout per accepted critical/high averages low-to-mid four figures on well-known programs, with a heavy tail. $1M in 12 months ≈ $83k/month ≈ **8–15 accepted critical/high findings per month**. That requires *both* tool leverage and a deliberate portfolio of high-payout programs with responsive triage.
- The tool's contract: cut wasted hours, raise acceptance, focus time on the right programs. It does **not** replace the researcher's judgment at Gate A, at severity assignment, or at submission writing — and by design never will (P4).
- External risk factors the tool cannot control: program shutdowns, payout rebalancing, competition, and (critically) **authorization scope**. v2 inherits v1's stance: authorized engagements only.

---

## 13. Dependency Graph & Risk Assessment

### 13.1 Module dependency graph

```mermaid
flowchart LR
    EV[valuation] --> PL[research/planner]
    PL --> OR[research/orchestrator]
    OR --> EVT[core/events]
    OR --> V1[verification/engine]
    OR --> HN[ai/reasoning]
    OR --> EG[hunting engines]
    RE[ai/reasoning] --> CTX[core/context + intelligence graph]
    RE --> V1
    V2[verification/corroboration+impact] --> V1
    V2 --> DB[inventory + operation tables]
    L1[learning/feedback] --> DB
    L1 --> V1
    L1 --> EV
    L1 --> RE
    EVT --> ALL["all layers (audit)"]
    DB --> EV
    DB --> RE
```

### 13.2 Per-module assessment

```yaml
Module: valuation
Purpose: Allocate research time to the highest expected-value programs and assets;
         produces EV/hour signals that drive the portfolio and plan prioritization.
Dependencies:
  Internal: database (inventory, program_meta, program_scores), intelligence graph,
            ai.target_prioritizer (scoring math), config (valuation section)
  External: none (operator-entered payout models; optional curated reference tables,
            shipped as static data, never fetched)
Dependents: research.planner (prioritization input), research.brief,
            learning.strategy (calibration target), cli (portfolio/explain)
Complexity: Medium
Risks:
  Technical:
    - Garbage-in/garbage-out: payout models are estimates and decay over time.
    - Score gaming: small sample sizes produce overconfident EV estimates.
  Business:
    - Time-to-value: manual payout entry is friction; if it feels like tax, operators
      skip it and the layer is dead weight.
    - Misplaced trust: EV rank could nudge operators away from programs with real
      upside (heavy tail) if modeled as pure mean.
Mitigation:
  - Every score ships with confidence + full provenance; low-confidence programs are
    never hard-dropped, only re-ranked with visible explanation.
  - Decay payout tiers (default 16 weeks) and require re-confirmation.
  - Portfolio command defaults to "explain" so decisions are auditable, not opaque.
  - Value model uses expected value, and surfaces the distribution (p90 upside),
    not just the mean, in the brief.
```

```yaml
Module: research (planner + orchestrator + approval + brief)
Purpose: Convert prioritized hypotheses into ordered, authorized, resumable plan DAGs;
         the automation core of "think like a senior researcher."
Dependencies:
  Internal: core.pipeline/checkpoints (resume), hunting.guard + scanning.gate
            (authorization), database (plans, plan_steps, approvals, events),
            ai.vulnerability_hypothesis (hypothesis objects), ai.reasoning
            (chain/invariant proposals), hunting.engines (step execution)
  External: none
Dependents: cli (plan/approve/brief), verification (evidence sink), learning (outcome source),
            reporting (submission trail)
Complexity: High (state machine over plans × approvals × resume)
Risks:
  Technical:
    - Plan DAG expansion: naive branching can explode step counts; concurrency and
      retry interactions with existing checkpoints must be carefully designed.
    - Stale plans: inventory changes (assets added/removed) can invalidate plan steps
      mid-execution.
  Business:
    - Operator friction: a heavy approval workflow kills the "autonomous" value prop;
      too light and trust/authorization discipline erodes.
    - Silent failure: an orchestrator that swallows step failures erodes confidence
      in findings downstream.
Mitigation:
  - Plans are DAGs with bounded width (configurable max parallel steps) and each step
    records its authorization requirement up front; revalidation runs before
    execution of any step touching the network.
  - Approval policy is configurable per operator (default is conservative for active
    steps); every step outcome is emitted as an event and surfaces in the brief.
  - Orchestrator reuses v1 manifest/checkpoint semantics; failures are never hidden
    (execution manifest precedent).
```

```yaml
Module: ai.reasoning (LLM client + contracts + context builder + pattern/chain engines)
Purpose: Generate evidence-grounded hypotheses and recognize cross-surface patterns
         that static generators miss; hybrid with offline heuristic fallback.
Dependencies:
  Internal: database (graph, endpoint/workflow tables), core.context,
            ai.vulnerability_hypothesis (output type), core.events + llm_calls (audit),
            config (reasoning/ai sections)
External: hosted public AI via OpenAI-compatible protocol (OpenAI, DeepSeek, Groq,
            OpenRouter, ... — any vendor speaking chat/completions); strict no-secrets
            rule for anything sent or logged; local Ollama remains an optional
            drop-in for air-gapped use (same protocol, different endpoint)
  Dependents: research.planner (hypothesis/chain/invariant inputs), cli (explain),
            learning.strategy (generator hit-rate calibration)
  Complexity: High (validation, contracts, context assembly, audit)
  Risks:
  Technical:
    - Hallucination / citation of non-existent nodes: must be rejected by contract
      validation and reference checking.
    - Cost/latency blowout: unbounded context or calls per plan.
    - Provider availability/outage: no LLM = degraded capability if heuristic fallback
      is not first-class.
    - Provider data policies: evidence metadata leaves the host; acceptable per the
      no-secrets rule, but must be documented in the operator config.
  Business:
    - Over-trust: operators may over-weight LLM suggestions; the system must keep
      evidence citations legible.
    - Ops burden: API keys, model drift, prompt versioning, per-vendor JSON-mode quirks.
  Mitigation:
  - Versioned JSON contracts, temperature 0, max tokens, reference-ID enforcement,
    and mandatory fallback to heuristic generators on any validation failure.
  - Every exchange hashed into llm_calls; the explain command renders the chain.
  - Context builder caps nodes (default 250) and prunes by relevance score from
    the graph's confidence/provenance fields.
  - One OpenAI-compatible client abstraction in front of all vendors; vendor-specific
    adapters only for JSON-mode/dialect differences. Default model: mid-size with
    reliable structured output; budget fallbacks: DeepSeek/Groq.
  - Heuristic generators are the offline floor and the fallback on outage or
    validation failure; LLM mode never becomes a hard dependency.
```

```yaml
Module: verification (corroboration + impact + repro)
Purpose: Raise acceptance rate by gating reports behind multi-signal evidence,
         business-impact assessment, and reproducible packs.
Dependencies:
  Internal: verification.engine (existing outcomes), database (evidence, probes,
            access_observations, endpoint_operations, identity_profiles,
            resource_bindings, workflow_steps), hunting.client (probe logs),
            triage.engine (status transitions)
  External: none
Dependents: reporting (reportable findings), cli (verify-findings --corroborate),
            learning.feedback (FP history)
Complexity: Medium
Risks:
  Technical:
    - Corroboration false confidence: two signals sharing the same root assumption
      can co-fail; signal independence must be defined per vuln class.
    - Impact assessment subjectivity: sensitivity metadata is operator/derived data
      and can be stale or wrong.
  Business:
    - Over-gating: requiring too many signals delays legit findings and costs money.
    - Under-gating: returns to scanner-noise submissions.
Mitigation:
  - Signal independence is defined explicitly per class (e.g., SQLi: boolean vs
    time vs error channel; IDOR: cross-identity access matrix).
  - Impact output is a cited, qualitative range with explicit uncertainty, never a
    fabricated exact CVSS; human finalizes severity at submission (P4).
  - Corroboration cost budget per finding class; single-signal findings stay
    NEEDS_MANUAL_VERIFICATION rather than being dropped.
```

```yaml
Module: learning (feedback + recalibration + strategy memory)
Purpose: Close the loop: triage/program/engine outcomes recalibrate priors, weights,
         generator weights, and portfolio allocation.
Dependencies:
  Internal: database (learned, research_attempts, strategy_state, triage/findings),
            knowledge.research_memory, valuation (calibration targets),
            ai.target_prioritizer (weight source), hunting.priority (param priors),
            core.events (outcome stream)
  External: none
Dependents: research.planner (prioritization), valuation (portfolio),
            ai.reasoning (generator weights), hunting.priority (endpoint re-ranking),
            cli (learn --explain)
Complexity: High (delayed feedback, attribution, decay, rollback)
Risks:
  Technical:
    - Feedback attribution: program responses arrive weeks later; correlating them to
      plans/hypotheses requires stable IDs and careful join semantics.
    - Runaway updates: aggressive learning amplifies small-sample noise.
  Business:
    - Opaque recalibration: operators must be able to see why priorities changed.
    - Gameable metrics: optimizing acceptance rate alone can bias toward submitting
      only trivial low-severity findings.
Mitigation:
  - All updates are versioned in strategy_state with source + evidence refs and a
    configurable decay; rollback window keeps changes reversible.
  - Attribution keys are persisted at outcome time (plan_id/hypothesis_id on the
    submission record) so late program responses resolve deterministically.
  - KPI set is multivariate (acceptance AND severity mix AND hours per hypothesis) to
    avoid single-metric gaming; learning is advisory, never auto-reporting (P5).
```

```yaml
Module: core.events (append-only audit bus)
Purpose: Single durable log of every loop decision: observations, hypotheses,
         plans, gates, executions, verifications, outcomes.
Dependencies:
  Internal: database (events table, migrations), core.context
  External: none
Dependents: ALL layers (emit + consume), cli (explain/brief), reporting (timeline)
Complexity: Low
Risks:
  Technical:
    - Growth: unbounded event volume over 12 months; needs retention/rollup policy.
    - Write amplification: hot loops emitting too many events.
  Business:
    - Negligible if other layers ship; it is the substrate for trust/audit.
Mitigation:
  - Append-only with seq + schema version; nightly rollup of low-value events with a
    configurable retention window (default 180 days) and size cap per program.
  - Emitters batch at step granularity (not per-request) to bound volume.
```

```yaml
Module: database/migrations (v2 schema additions)
Purpose: Add events, program_meta, program_scores, plans, plan_steps, approvals,
         llm_calls, strategy_state without breaking v1 tables.
Dependencies:
  Internal: database.connection, migration runner (existing migrations table)
  External: none
Dependents: every v2 module
Complexity: Low (additive only) / Medium (rollback semantics)
Risks:
  Technical:
    - Lock contention on long migrations against an active SQLite DB.
  Business:
    - None material; additive design keeps v1 usable while rolling out.
Mitigation:
  - Versioned forward/reverse migrations, run inside a transaction with the existing
    migration pattern; migration runs outside active pipelines (hunt doctor gate).
```

---

## 14. Open Questions for the Operator (decision required before Phase A)

1. **LLM provider:** ✅ **DECIDED — hosted public AI via OpenAI-compatible protocol** (see §6.3). Default recommendation: a mid-size OpenAI-compatible model with reliable JSON output; DeepSeek/Groq as budget fallbacks; Ollama remains an optional drop-in for air-gapped use. Heuristic mode stays the offline default.
2. **Program portfolio size:** how many active programs will the operator run concurrently? This sets `portfolio` policy (EV floor) and plan concurrency limits.
3. **Approval posture:** default (approve active steps) vs strict (approve every plan) — recommend default; strict can be enabled later.
4. **Payout data entry:** will the operator maintain payout tiers per program (recommended) or rely on coarse tiers (e.g., "premium program" / "standard")?

## 15. Definition of Done (v2)

- All five layers implemented with tests (unit + integration, extending the existing 55+ test suite incl. localhost safety tests).
- Zero new network request paths; guard/scope invariants covered by dedicated tests.
- `hunt explain` walks any hypothesis/plan/finding to its evidence.
- LLM mode off by default; heuristic mode byte-for-byte backward compatible.
- Additive migrations pass on an existing v1 database without data loss.
- KPIs in §12.2 instrumented via `events` and surfaced in the reporting bundle.
