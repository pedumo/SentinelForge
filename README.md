# Hunt — Scope-Safe Bug-Bounty Recon & Vulnerability Management Framework

Hunt is a modular, production-oriented framework for **authorized** bug-bounty
reconnaissance and vulnerability management. It replaces a fragile linear script
with a normalized database, a real scope engine, persistent resumable checkpoints,
tool discovery, triage, evidence, and report generation.

> **Authorized use only.** Hunt is for assets you own or programs you are
> explicitly authorized to test. It actively enforces scope: unknown or
> out-of-scope assets are refused, active stages require explicit authorization,
> and it contains **no stealth, evasion, or WAF-bypass** features by design.

## Highlights

- **Scope engine** — exact domains, wildcards, subdomains, IP/CIDR/ranges, URL
  exclusions, per-program scope. Distinguishes `in_scope` / `out_of_scope` /
  `unknown`. Passive discovery never auto-authorizes active testing.
- **Normalized SQLite database** — 20+ related tables with foreign keys and
  indexes: programs, scope_rules, assets, subdomains, dns_records, hosts, ports,
  services, urls, parameters, technologies, scans, scan_runs, findings, evidence,
  reports, checkpoints, errors, migrations.
- **Persistent, resumable checkpoints** — safe across interruption, reboot,
  network failure, and tool failure. Completed stages are never repeated.
- **Tool discovery & versioning** — detects installed tools and their versions at
  startup; missing tools disable their stage gracefully. All subprocess calls use
  argument arrays (never `shell=True`).
- **Strong finding fingerprints** — deduplicate on
  `program|host|port|endpoint|parameter|template|finding-type`, not raw URL.
- **Triage state machine** — `new → duplicate/confirmed/false_positive/
  needs_review/accepted_risk/reported → resolved`. Scanner output is never
  auto-"verified".
- **Markdown + HTML reports** — executive summary, scope, findings by severity,
  evidence, reproduction, remediation, references, timeline.
- **Structured, secret-redacted logging** and a YAML configuration file.
- **Migration** from the legacy single-table `hunt_history.db` (non-destructive).
- **55+ unit + integration tests**, including localhost safety tests and a
  full-pipeline test driven by stub tools.

## Quick start

```bash
# 1. install dependencies (only Python stdlib + PyYAML)
pip install -r requirements.txt

# 2. initialize (writes config + creates the DB)
python3 bin/hunt init

# 3. register a program and mark active testing authorized
python3 bin/hunt target add --program example.com --root example.com --authorize

# 4. define scope explicitly
python3 bin/hunt scope add --program example.com --type domain example.com
python3 bin/hunt scope add --program example.com --type subdomain --exclude vpn.example.com

# 5. verify/bootstrap the required runtime + hunting tools
python3 bin/hunt doctor --fix

# 6. run the pipeline (passive by default)
python3 bin/hunt run --program example.com

# 6. run active stages (requires --allow-active AND program authorization)
python3 bin/hunt run --program example.com --allow-active

# 7. review and triage
python3 bin/hunt status --program example.com
python3 bin/hunt findings --program example.com
python3 bin/hunt triage --program example.com 1 --set-status needs_review

# 8. generate reports
python3 bin/hunt report --program example.com
```

## Documentation

- [INSTALL.md](docs/INSTALL.md) — install, dependencies, external tools
- [CONFIGURATION.md](docs/CONFIGURATION.md) — configuration reference & env vars
- [USAGE.md](docs/USAGE.md) — full CLI reference
- [ARCHITECTURE.md](docs/ARCHITECTURE.md) — design, data model, stages
- [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — common problems
- [DESIGN_AND_ASSESSMENT.md](docs/DESIGN_AND_ASSESSMENT.md) — the redesign rationale
- [AUDIT_REPORT.md](docs/AUDIT_REPORT.md) — Phase 1 repository audit
- [FINAL_AUDIT.md](docs/FINAL_AUDIT.md) — Phase 24 validation report

## Safety model

Active stages (`ports`, `scan`) require all of:
1. the operator passed `--allow-active`, **and**
2. the program record has `active_testing_authorized = 1`
   (`hunt target add --authorize` or `hunt target add` + DB update), **and**
3. every target asset is explicitly `in_scope` (never `unknown`/`out_of_scope`).

Discovered assets are stored as `status='unknown'` and are never automatically
promoted to active testing.

## Verification status

The framework logic, database, scope engine, checkpointing, dedup, triage,
reporting, and the full pipeline (via stub tools + localhost tests) are verified
by the test suite. **Command-line flags for the external ProjectDiscovery/Kali
tools are marked UNVERIFIED** because those binaries are not present in the
development sandbox. Run `python3 bin/hunt verify` on your Kali host to confirm
installation, and `python3 bin/hunt <stage> --dry-run` to inspect the exact
command-line arguments before running any stage. See
[ARCHITECTURE.md](docs/ARCHITECTURE.md) → *Verification* for details.

## v2 additions (scope.yaml, queue, deps, verification, AI triage, batch)

This version adds the engineering-grade subsystems described in AUDIT_REPORT.md:

- **Strict scope engine + `scope.yaml`** — explicit `targets` / `exclude` /
  `allowed_ports` / `authorized`; validates CIDRs/IPs/ranges/URLs, distinguishes
  root vs subdomain, rejects malformed entries, and records accept/reject reasons.
- **Target queue** — durable per-target state (DISCOVERED…REPORTED/FAILED/SKIPPED)
  persisted in SQLite; restartable.
- **Run isolation + batch mode** — `hunt batch --scope scope.yaml --targets-file
  targets.txt --workers N`; each target validated independently, isolated under
  `runs/<run-id>/`, bounded worker pool, idempotent (`--new-run`/`--recheck`).
- **Dependency/readiness manager** — `hunt doctor`, `hunt self-test`, and `hunt deps install`;
  enabled core tools are REQUIRED, installs are explicit, and every install is followed by a real
  version-probe verification. A missing/failed mandatory tool can never be reported READY.
- **Retry engine** — exponential backoff with retryable-error classification.
- **Verification engine** — `hunt verify-findings`; never auto-verifies a scanner
  match without evidence-anchored positive indicators.
- **AI/heuristic triage** — `hunt triage-ai`; classifies existing evidence, never
  fabricates; distinguishes observed fact / inference / recommendation.
- **Reporting bundle** — `hunt report` now also emits summary.html, findings.json,
  findings.csv, verified/, manual-review/, false-positives/, execution/, failures/.
- **Execution manifest** — every stage records STARTED/COMPLETED/FAILED/SKIPPED/
  BLOCKED with command/exit/error; failures are never hidden.
