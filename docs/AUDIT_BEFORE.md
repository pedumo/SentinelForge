# AUDIT_BEFORE.md — Pre-modification baseline

Generated before any modification in this final-upgrade pass. All statements below
were verified by actual inspection/execution in this workspace.

## Environment (actual)

- OS: Debian GNU/Linux 13 (trixie), x86_64, kernel 6.1.
- Python 3.13.14.
- Real security tools present: **NONE** except the Python `httpx` library
  (v0.28.1), whose CLI is NOT the ProjectDiscovery `httpx`. All of subfaster,
  assetfinder, amass, findomain, dnsx, katana, gau, waybackurls, naabu, nuclei,
  nmap, masscan, whatweb, wafw00f are **absent**.
- Baseline test run (actually executed): `python3 -m pytest tests/ -q` →
  **90 passed, 0 failed**.

## Repository inventory

- Python modules: 60 files, ~6,287 lines (excluding caches).
- Tests: 10 test modules, 90 test functions.
- Adapters/integrations: `tools/adapters.py`, `tools/discovery.py`, `tools/runner.py`.
- Database: `database/schema.sql` (schema v2), `database/connection.py`,
  `database/repository.py`, `database/schema.py`.
- Reporting: `reporting/report.py`, `reporting/bundle.py`.
- AI: `ai/triage.py`.
- Scope: `scope/engine.py`, `scope/loader.py`.
- Docs: ARCHITECTURE, CONFIGURATION, INSTALL, USAGE, TROUBLESHOOTING,
  DESIGN_AND_ASSESSMENT, AUDIT_REPORT, FINAL_AUDIT.

## Architecture

Layered: `cli/main.py → core/app.py → Context`; stages (`recon`,`dns`,`httpintel`,
`crawling`,`classification`,`technology`,`scanning`,`triage`) call
`tools/adapters → tools/runner` (arg arrays, no shell). Scope engine + loader.
Batch runner (`core/runs.py`), manifest (`core/manifest.py`), retry (`core/retry.py`),
verification (`verification/engine.py`), AI triage (`ai/triage.py`), bundle
(`reporting/bundle.py`).

## Execution graph

init → target/scope add → batch/run → per-target pipeline (recon→dns→http→urls→
classify→params→tech→[ports→scan]→triage) → verification → report/bundle.

## Data/persistence flow

scope.yaml → scope engine → `targets` queue (SQLite) → per-target context → tool
subprocesses → upserts (assets/subdomains/hosts/urls/…) → findings (fingerprints) →
evidence → verification/triage → reports + `runs/<run-id>/`.

## Subprocess flow

All via `subprocess.run(argv)` (no shell=True); tool names resolved to discovered
paths; timeouts config-driven; retry via `core/retry.py`.

## Gaps identified for this pass (from inspection)

1. Reporting bundle lacks machine-readable `execution.json`, `failures.json`,
   `manual-review.json` (spec §22).
2. No **report integrity check** comparing report claims against DB/manifest
   (spec §23).
3. No machine-readable `--check-deps`/`--json` preflight output (spec §26).
4. No explicit concurrency consistency test at 1/2/4 workers (spec §12).
5. No dedicated failure-injection test module (spec §31).
6. No repeatability test (spec §32).
7. No `SECURITY.md` (spec §33).
8. Real-tool version/flag verification impossible here → TOOL_COMPATIBILITY.md
   will be UNVERIFIED for all external tools.
9. The Python `httpx` CLI can be falsely detected as the PD `httpx` — a portability
   hazard to document (spec §6/§7).
