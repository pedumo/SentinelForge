# ARCHITECTURE

## Layering

Dependencies point inward toward the stable core (`scope`, `database`, `config`,
`logs`). The CLI never talks to tools directly — it drives an orchestrator.

```
cli/               argparse subcommands -> Orchestrator
core/              Context, Pipeline, checkpoints, stages registry, normalize, dedup
  recon/ dns/ httpintel/ crawling/ classification/ technology/ scanning/ triage/
scope/             ScopeEngine (pure matching logic)
database/          schema.sql, connection, repository
config/            YAML config loading + validation
logs/              structured JSON logging + secret redaction
tools/             discovery + adapters + runner (arg arrays, no shell)
evidence/          per-finding evidence capture
reporting/         markdown + html report generation
migration/         legacy hunt_history.db import
```

> **Naming note.** Two directories were renamed from the originally-requested
> names to avoid shadowing Python's standard library: `http/` → `httpintel/`
> (stdlib `http` package) and `logging/` → `logs/` (stdlib `logging` module).
> This is a deliberate, demonstrable improvement over the literal structure.

## The three scope states

- `in_scope` — matches a non-excluded include rule.
- `out_of_scope` — matches an exclusion.
- `unknown` — matches no include rule (and no exclusion). **Refused for active
  testing.** A program with no include rules classifies everything as `unknown`.

Exclusion > include. Subdomain rules cascade to deeper subdomains so that
excluding `vpn.example.com` also excludes `x.vpn.example.com`.

## Passive vs active

- **Passive stages** (`recon`, `dns`, `http`, `urls`, `classify`, `params`,
  `tech`) only discover and fingerprint. Discovered assets are stored with
  `status='unknown'` and are **never** auto-promoted.
- **Active stages** (`ports`, `scan`) pass through `require_active()` which
  demands `--allow-active` **and** `program.active_testing_authorized=1` **and**
  an `in_scope` target. Anything else is refused and logged.

## Database model

Normalized SQLite (see `database/schema.sql`). Key relationships:

```
programs 1---n scope_rules
programs 1---n assets 1---n subdomains 1---n dns_records
programs 1---n hosts 1---n ports 1---n services
programs 1---n urls 1---n parameters
programs 1---n technologies
programs 1---n scans 1---n scan_runs
programs 1---n findings 1---n evidence
programs 1---n reports, checkpoints, errors, migrations
```

Foreign keys are enforced (`PRAGMA foreign_keys=ON`), with `ON DELETE CASCADE`
for owned children. Indexes cover the hot paths: scope rules by program, asset
uniqueness `(program, type, value)`, subdomain `(program, fqdn)`, finding
`(program, fingerprint)`, and checkpoint `(program, stage)`.

## Checkpointing & resume

- Each stage writes `{"status": "done"}` to `checkpoints(program, stage)` only on
  success.
- A stage whose checkpoint is `done` is skipped.
- On failure the checkpoint is left unset; `hunt resume` re-runs it.
- Because all repository writes are idempotent (upserts keyed on unique
  constraints), re-running a partially-completed stage is safe and cheap.
- This provides safe resume across interruption, reboot, network failure, and
  tool failure without repeating expensive completed stages.

## Tool discovery & command execution

- `tools/discovery.py` scans PATH (+ `path_prefix`) for each configured tool,
  probes its version flag, and records capability tags.
- Missing tools disable their stage (mapped to `None` in the stage registry).
- `tools/runner.py` executes **argument arrays** via `subprocess.run` — never
  `shell=True`. Known tool names are resolved to their discovered absolute path
  via the `Context` resolver.
- `tools/adapters.py` builds each tool's argv. **The exact flags there are
  UNVERIFIED** in the development sandbox (the real binaries are not present);
  they follow the documented ProjectDiscovery/Kali interfaces and are meant to be
  confirmed on the real host.

## Strong finding fingerprints

`SHA256(program | host | port | endpoint | parameter | template | finding_type)`
with normalization (host lowercase, endpoint path normalized, parameter derived
deterministically from the URL, case-insensitive). This is stable across runs and
specific enough to distinguish real findings, unlike the old `url+template` hash.

## Triage state machine

Scanner results land as `new` (never auto-verified). Transitions are enforced:
`new→duplicate/confirmed/false_positive/needs_review/accepted_risk/reported`,
`confirmed→reported/resolved`, `reported→resolved`, etc. Illegal transitions
(e.g. `new→resolved`) are rejected.

## Evidence

Per finding, `evidence` stores request/response metadata, status, headers,
matched content, scanner output, timestamps, and optional manual screenshot path
references. `evidence/engine.py` keeps capture logic in one place.

## Reporting

`reporting/report.py` builds Markdown and HTML from data actually in the
database: executive summary, program/scope, affected assets, findings by
severity, per-finding detail, evidence (or an explicit note when none is stored),
reproduction, remediation, references, and timeline. Nothing is fabricated.

## Logging & redaction

`logs/logger.py` writes structured JSON lines and scrubs values keyed by
`api_key|token|password|secret|auth|cookie|session|authorization|bearer|jwt` and
common token shapes before anything reaches disk or stderr.

## Verification

The automated suite covers: scope matching, wildcards, exclusions, normalization,
dedup, fingerprints, checkpoint recovery, config validation/overrides, DB
operations, tool discovery, the triage state machine, endpoint classification,
parameter intelligence, a full pipeline driven by stub tools, localhost safety
(refusal of out-of-scope/loopback assets), missing-tool handling, migration, and
reports. Run `python3 -m pytest tests/ -q`.

External-tool flag correctness is **UNVERIFIED** in this sandbox and is to be
confirmed on the target Kali host via `hunt verify` + `hunt <stage> --dry-run`
and any required adjustments to `tools/adapters.py`.

## v2 additions

- **`scope/loader.py`** — parses/validates `scope.yaml`; `engine.decide()` returns
  `(status, reason)` so accept/reject decisions are transparent and recorded.
- **`core/runs.py`** — target queue + batch runner: bounded `ThreadPoolExecutor`,
  run-id isolation under `runs/<run-id>/`, per-target scope validation, idempotency.
- **`core/manifest.py`** — per-run execution manifest (all stage outcomes).
- **`core/retry.py`** — exponential backoff with retryable-error classification.
- **`deps/manager.py`** — environment + dependency detection (REQUIRED/OPTIONAL/
  ENHANCEMENT), explicit-install-only.
- **`verification/engine.py`** — conservative verification; never auto-verifies
  without evidence-anchored positive indicators.
- **`ai/triage.py`** — heuristic + optional-LLM triage; observed/inferred/
  recommendation separation; INSUFFICIENT_EVIDENCE.
- **`reporting/bundle.py`** — summary.html + findings.json/csv + outcome dirs.

SQLite schema v2 adds `targets`, `runs`, `run_stages` (see schema.sql). The SQLite
connection uses `check_same_thread=False` with WAL + busy_timeout to support the
bounded worker pool safely.
