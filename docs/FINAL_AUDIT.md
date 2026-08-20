# FINAL_AUDIT — Hunt Framework v2

Phase 24 deliverable. This records what was changed, added, removed, how the system
works now, and — critically — the **real** results of the validation commands that
were actually executed, plus everything that remains UNVERIFIED.

## 1. What was changed / 2. Files changed

The v1 framework (56 tests) was extended rather than rewritten. Existing working
functionality was preserved. Files changed:

- `database/schema.sql` — added v2 tables: `targets`, `runs`, `run_stages`.
- `database/schema.py` — SCHEMA_VERSION 1 → 2 (additive; existing DBs migrate in place).
- `database/repository.py` — added run/target/run_stage methods; renamed a collision
  (`finish_run`→`complete_run` for the `runs` table) that the audit surfaced.
- `database/connection.py` — `check_same_thread=False` (safe with WAL + busy_timeout)
  to support the bounded worker pool.
- `scope/engine.py` — added `decide()` returning `(status, reason)`.
- `tools/runner.py` — fixed undefined `Callable`; imported from typing.
- `scanning/nuclei.py` — removed a leftover no-op `pass`.
- `cli/main.py` — added `--version`, `deps`, `batch`, `verify-findings`, `triage-ai`;
  `report` now also emits the reporting bundle; fixed `os` import and batch master-program
  handling.
- `config/settings.py` — added `ai` config block; env-override numeric coercion.
- `reporting/report.py` — cleaned unused imports / no-placeholder f-strings.

## 3. Files added

- `scope/loader.py` — strict `scope.yaml` loader (validation, root/subdomain, CIDR/IP/URL).
- `core/runs.py` — target queue + BatchRunner (bounded ThreadPoolExecutor, run isolation).
- `core/manifest.py` — ExecutionManifest (STARTED/COMPLETED/FAILED/SKIPPED/BLOCKED).
- `core/retry.py` — exponential backoff retry engine.
- `core/factory.py` — per-target context factory for batch mode.
- `deps/manager.py` — dependency manager (REQUIRED/OPTIONAL/ENHANCEMENT, detect, install).
- `verification/engine.py` — conservative verification engine.
- `ai/triage.py` — AI/heuristic triage layer.
- `reporting/bundle.py` — reporting bundle (summary.html, findings.json/csv, outcome dirs).
- `examples/scope.yaml`, `examples/targets.txt` — sample configs.
- Tests: `test_scope_loader.py`, `test_deps_manager.py`, `test_retry.py`,
  `test_verification_triage.py`, `test_batch_runs.py`, `test_reporting_bundle.py`.

## 4. Files removed

None. Existing modules were preserved.

## 5. Architecture

```
cli/main.py -> core/app.py -> Context
            -> deps/manager.py, batch (core/runs.py -> core/factory.py)
stages (recon,dns,httpintel,crawling,classification,technology,scanning,triage)
   -> tools/adapters + tools/runner (arg arrays, no shell)
scope/engine.py + scope/loader.py (scope.yaml)
verification/engine.py, ai/triage.py, reporting/bundle.py + report.py
core/manifest.py (execution manifest), core/retry.py
database/ (schema v2), config/, logs/, migration/
```

## 6. Dependency requirements

- Runtime: Python 3.10+, stdlib (`sqlite3`, `subprocess`, `argparse`, `concurrent`),
  PyYAML. All REQUIRED.
- OPTIONAL security tools: subfaster, assetfinder, amass, findomain, dnsx, httpx,
  katana, gau, waybackurls, naabu, nuclei.
- ENHANCEMENT tools: nmap, masscan, whatweb, wafw00f, ffuf, feroxbuster, gobuster,
  sqlmap, wpscan.
- Missing tools disable their stage; they are never treated as zero findings.

## 7. CLI usage

```
hunt --version
hunt init
hunt target add --program X --root X [--authorize]
hunt scope add/show/rm
hunt deps check | install
hunt batch --scope scope.yaml --targets-file targets.txt [--workers N] [--allow-active] [--dry-run] [--recheck]
hunt run/recon/dns/http/urls/tech/ports/scan/classify/params --program X [--allow-active]
hunt status/findings/resume --program X
hunt verify-findings --program X
hunt triage-ai --program X [--use-llm]
hunt report --program X
hunt migrate --legacy-db ...
```

## 8. Configuration format

`config.yaml` (framework) + `scope.yaml` (scope). See CONFIGURATION.md. Scope:
`targets`, `exclude`, `allowed_ports`, `authorized`. Env overrides via `HUNT_*`.

## 9. Data flow

scope.yaml → scope engine → target queue (SQLite `targets`) → per-target pipeline →
tool subprocesses → normalized upserts (assets/subdomains/hosts/urls/…) →
findings (strong fingerprints) → evidence → verification/triage → reporting bundle
+ markdown/html → runs/<run-id>/ isolation.

## 10. Database schema

v2: adds `targets` (queue states), `runs` (run id/key/mode/status),
`run_stages` (per-stage outcome). Existing 20 tables unchanged.

## 11. Failure recovery

- Checkpoints keyed `(program, stage)` — completed stages skipped on resume; failed
  stages re-run (idempotent upserts).
- Target queue persists state; restartable.
- Batch uses a fresh `run_key` each invocation → idempotent, no corruption.
- `--recheck` forces re-run. `hunt resume` re-runs pending stages.
- Retry engine applies exponential backoff to retryable failures only.

## 12. Scope enforcement

Strict. Active stages require `--allow-active` AND `program.active_testing_authorized=1`
AND the target classified `in_scope`. Passive discovery records assets as `unknown`;
they are never auto-promoted. `scope/loader.py` rejects malformed entries with reasons;
`engine.decide()` records why each asset was accepted or rejected.

## 13. Verification methodology

Scanner detections are stored `new`. `verify-findings` promotes to VERIFIED **only**
when evidence is present AND contains an unambiguous, template-attributable positive
indicator (e.g. an explicit CVE marker in the matched evidence). Informational/low are
never auto-verified. Otherwise: NEEDS_MANUAL_VERIFICATION / NOT_VERIFIED. No fabrication.

## 14. Test results (actually run)

`python3 -m pytest tests/ -q` → **90 passed**. Coverage includes scope validation,
wildcards, exclusions, URL normalization, dedup, DB init, checkpoint recovery,
failed subprocesses, missing binaries, timeout handling, malformed scanner output,
empty output, AI malformed JSON (falls back to heuristic), duplicate findings,
report generation, interrupted execution (resume test), and the new scope-loader,
deps, retry, verification, triage, batch, and reporting-bundle suites.

## 15. Static quality control (actually run)

- `python3 -m compileall -q .` → OK (no syntax errors).
- All 39 modules import successfully.
- `python3 -m pyflakes <all packages>` → no undefined names, redefinitions, or
  stdlib shadowing; remaining warnings are cosmetic unused imports.
- `bash -n bin/hunt` is N/A (it is a Python script with `#!/usr/bin/env python3`).

## 16. CLI validation (actually run, real output)

```
$ hunt --version
hunt 2.0.0

$ hunt deps check   (lab env)
REQUIRED yes python3 / sqlite3-module / yaml
OPTIONAL yes subfaster, assetfinder, dnsx, httpx, katana, gau, naabu, nuclei, amass, findomain, waybackurls
ENHANCEMENT yes nmap, whatweb, wafw00f

$ hunt batch --scope scope.yaml --targets-file targets.txt --workers 2 --dry-run
accepted in scope: 1  rejected/blocked: 1   (notinscope.org -> BLOCKED)
run_key: run-20260814-182613-4415e6

$ hunt batch ... --allow-active   (real)
example.com -> completed; stages: recon dns http urls classify params tech ports scan triage
manifest counts: {'BLOCKED': 1, 'STARTED': 1, 'COMPLETED': 11}

$ hunt verify-findings --program example.com
#2 [informational] -> NEEDS_MANUAL_VERIFICATION (no auto-verify of low severity)
#1 [high]          -> NEEDS_MANUAL_VERIFICATION (no unambiguous indicator)
verification summary: {'NEEDS_MANUAL_VERIFICATION': 2}

$ hunt report --program example.com
[+] bundle summary/json/csv generated
summary.html executive line:
"This run produced 2 scanner detections. 0 are confirmed/verified, 2 require
 manual verification, and 0 were classified as false positives."
```

## 17. Known limitations

- AI triage is heuristic by default; LLM backend is optional and requires explicit
  config (endpoint+key). Without LLM, classification is conservative and deterministic.
- Automated verification is intentionally narrow; most findings require human review.
- Batch workers share the SQLite DB; concurrency is safe for our short transactions
  but very large batch + heavy tool output is bounded only by `--workers` and disk.

## 18. Unverified integrations

- **External tool command-line flags** in `tools/adapters.py` are UNVERIFIED against
  the real ProjectDiscovery/Kali binaries (absent in this Debian sandbox). Confirm on
  the target host via `hunt deps check` + `hunt <stage> --dry-run`, and adjust
  `tools/adapters.py` for any version differences.
- **LLM triage endpoint/API**: not exercised (no credentials/endpoint configured); the
  code path returns `None` and falls back to heuristic if unconfigured.

## 19. Remaining risks

- Tool version drift may change output schemas; parsers are defensive but not proven
  against every version.
- No internet/real third-party scanning was performed (all integration tests use local
  stub tools / localhost), by design — this is a sandbox.
- Reporting bundle is generated from DB state; if a stage failed and produced no
  findings, that is reported as the true state, not hidden.
