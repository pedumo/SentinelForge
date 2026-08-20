# AUDIT_REPORT — Hunt Framework

Phase 1 deliverable. This audit is grounded in the actual repository contents at
the time of writing (not assumptions). It describes what exists, how it flows, and
where the redesign must intervene.

## 1. Architecture (as-is)

Layered, dependency-inward design:

```
cli/main.py  ->  core/app.py (bootstrap) -> core.context.Context
              ->  core/pipeline.py (orchestrator w/ checkpoints)
stages: recon/ dns/ httpintel/ crawling/ classification/ technology/ scanning/
  triage/   each calls tools.adapters -> tools.runner (subprocess arg arrays)
scope/engine.py      pure matching (domain|wildcard|subdomain|ip|cidr|iprange|url)
database/            schema.sql + repository.py (SQLite, WAL, FKs)
config/settings.py   YAML config + env overrides + validation
logs/logger.py       structured JSON logging + secret redaction
reporting/report.py  markdown + html
migration/           legacy hunt_history.db import
```

No `shell=True` anywhere. All subprocesses use argument arrays via
`tools.runner.ToolRunner`.

## 2. Execution flow

`hunt run --program X [--allow-active]`
→ `build_app` (load config, open DB, apply schema, discover tools)
→ `build_stages` (maps stage names → implementations; missing-tool stages → `None`)
→ `Pipeline.run(ctx, names)` sequentially over `default_run_order()`.

Each stage: `run_stage()` checks a persistent checkpoint (`checkpoints` table);
if `{"status":"done"}` it is skipped; else it runs, records errors on exception,
and only writes `done` on success. Active stages (`ports`, `scan`) call
`scanning.gate.require_active()` which demands `--allow-active` AND
`program.active_testing_authorized=1` AND `in_scope` target.

## 3. Dependency graph (in-tree)

```
cli -> core.app -> config, database, logs, tools.discovery
core.app -> core.context -> config, database.repository, logs, scope, tools
core.pipeline -> core.context, logs
stages -> core.context, tools.adapters, tools.runner, core.normalize, core.util
tools.adapters -> (none in-tree; builds argv)
tools.runner -> logs
scope.engine -> database.repository
reporting -> core.context, triage.engine
migration -> core.dedup, database
```

External binaries (optional, capability-gated): subfaster, assetfinder, amass,
findomain, httpx, katana, gau, waybackurls, dnsx, naabu, nmap, nuclei, whatweb,
wafw00f (registry in `tools/discovery.py`).

## 4. Command graph (external tools invoked)

| Stage | Tool(s) | Build location |
|-------|---------|----------------|
| recon | subfaster, assetfinder, amass, findomain | tools/adapters.py |
| dns | dnsx | tools/adapters.py |
| http | httpx | tools/adapters.py |
| urls | gau, waybackurls, katana | tools/adapters.py |
| tech | whatweb, wafw00f | tools/adapters.py |
| ports | naabu (nmap fallback) | tools/adapters.py |
| scan | nuclei | tools/adapters.py |

All invoked via `subprocess.run(argv)` — **no shell**.

## 5. Data flow

Tool stdout/stderr → ToolRunner → stage parsing → Repository upserts →
SQLite tables (assets, subdomains, dns_records, hosts, ports, services, urls,
parameters, technologies, scans, scan_runs, findings, evidence, checkpoints,
errors). Reports read from DB.

## 6. Storage flow

- SQLite DB (WAL) at `~/.hunt/hunt.db` (configurable).
- JSON structured log at `~/.hunt/hunt.log`.
- Per-stage temp workspaces under `output_dir` (cleaned up).
- Reports to `output_dir/reports/`.

## 7. Failure points (existing)

1. **Checkpoints are stage-global, not per-run.** A resumed pipeline reuses the
   same `checkpoints` rows keyed by `(program, stage)` regardless of run. This
   works for single-target workflows but cannot isolate concurrent runs or
   `--new-run` semantics.
2. **No target queue.** Targets are implicit (program root / discovered
   subdomains). There is no DISCOVERED→…→REPORTED lifecycle persisted per target.
3. **No retry engine.** `ToolRunner` fails once; no exponential backoff.
4. **No verification engine.** Findings are stored with `status='new'` but there
   is no automated safe-verification step; a scanner match is never auto-verified
   (good), but also never promoted except by manual triage.
5. **No AI/heuristic triage classification** into confirmed/potential/false_pos.
6. **No explicit dependency manager** (only discovery); no REQUIRED/OPTIONAL/
   ENHANCEMENT classification; no install authorization flow.
7. **Reporting produces one markdown+html**, not the required
   summary/findings.json/csv + verified/manual-review/false-positives/ +
   execution/ + failures/ bundle.
8. **No execution manifest** persisted per run (failures are in `errors` table +
   log only).
9. **Concurrency is limited to per-tool `-threads`/`-c` flags**, not a framework
   worker pool over multiple targets. No `--workers` batch parallelism.
10. **No batch target mode / targets.txt / run-id isolation** at the framework level.

## 8. Hardcoded values / assumptions

- No hardcoded credentials, API keys, or private endpoints anywhere.
- Default config paths `~/.hunt/...` (expanduser) — portable, not hardcoded to
  Kali paths. Good.
- Tool `version_args` in `tools/discovery.py` are **assumed** (UNVERIFIED against
  real binaries in this sandbox). This is a portability/integration risk, not a
  security one.
- Stub test tools in `tests/stubs/dispatch.py` hardcode `example.com` — intentional
  test fixtures only.
- `configs/config.example.yaml` contains only defaults (no secrets).
- No hardcoded domains/IPs/endpoints in runtime code.

## 9. Portability problems

- External-tool flag correctness is UNVERIFIED here (real Kali binaries absent);
  must be validated via `hunt verify` + `--dry-run` on the target host.
- Python 3.10+ assumed (f-strings, `str | None`, dataclasses). Fine.
- No Go dependency baked in (tools discovered via PATH). Good.
- Works from any CWD because `bin/hunt` prepends the package dir to `sys.path`.

## 10. Security problems

- Scope is sound (exclusion > include > unknown) and active gating is enforced.
- No stealth/evasion code exists. Good.
- Logging redacts secrets. Good.
- Evidence stores scanner excerpts only; no credential harvesting path. Good.
- Gap: `verify` and `install-deps` must not accept arbitrary shell from config;
   tool argv builders must remain structured (they are).

## 11. Logic / correctness problems

- `_store_naabu`/`_store_nmap` and nuclei parsing are defensive but their field
  mappings are UNVERIFIED against real tool output schemas.
- Finding dedup fingerprint is strong but `occurrences`/`sources` are not tracked
  as counters (last_seen/raw refresh only).
- No differentiation of `POTENTIAL`/`NEEDS_MANUAL_VERIFICATION`/`VERIFIED` finding
  states beyond the triage status list.

## 12. Race / timeout / retry problems

- WAL + busy_timeout make concurrent writers serialize safely; no cross-process
  lock on `runs`. A `--workers` pool must be single-process or lock run rows.
- Timeouts are config-driven; no per-tool retry/backoff.
- SIGTERM/SIGKILL/broken pipe are caught as `RunResult.error`, but no resume hook
  writes a half-done target state.

## 13. Parsing / duplicate / resume problems

- Tool parsers normalize defensively. Duplicate URLs/subdomains dedupe via unique
  indexes. Finding dedup via fingerprint.
- Resume is per-stage via checkpoints; crash mid-stage re-runs the whole stage
  (safe, cheap due to idempotency) but not per-target granular.

## 14. Reporting problems

- Accurate (no fabricated "10 vulnerabilities") but missing the required
  machine-readable bundle and per-finding outcome directories.

## 15. Audit conclusion

The core (scope, DB, checkpointing, tool runner, no-shell discipline, redaction,
dedup) is solid and verified by 56 passing tests. The redesign must **add**:
scope.yaml loader, a per-target state queue, run-id isolation + batch + workers,
a dependency manager, a retry engine, a verification engine, an AI/heuristic
triage classifier, the reporting bundle, and an execution manifest — while
preserving all existing behavior.

See FINAL_AUDIT.md for the delta and validation.
