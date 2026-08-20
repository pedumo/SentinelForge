# Hunt Framework — Architecture Assessment & Redesign Plan

_Author: Arena Agent. This document is part of a redesign of the existing single-file
`hunt.py` script into a production-grade, scope-safe bug-bounty reconnaissance and
vulnerability-management framework. Written for authorized programs only._

> Verification caveat: this sandbox is Debian 13, not Kali. Of the 20 target tools, only
> the Python `httpx` HTTP-client CLI (v0.28.1) is present, and it is **not** the
> ProjectDiscovery `httpx`. Therefore all tool-specific command-line flags described here
> are marked **UNVERIFIED** until confirmed against the real binaries on the user's Kali
> machine via the framework's `hunt verify` command. Framework logic, database, scope
> engine, and orchestration are verified in this workspace.

---

## 1. Architecture assessment of the current script

The current script is a linear, monolithic pipeline. It is a *script*, not a framework:

- Single file, single `main()`, three hardcoded phases (recon / scan / triage).
- Everything uses `shell=True` string interpolation — a correctness and injection hazard
  for target names with spaces or shell metacharacters, and it bypasses clean arg handling.
- `subprocess.run(...)` return codes are ignored except for the Nuclei stage, so tool
  failures are silently swallowed and the pipeline "succeeds" on partial/no data.
- Checkpoints are fake: `get_checkpoints()` returns `{"recon": False, ...}` every time, so
  `save_checkpoint()` is a no-op print. There is **no resumability whatsoever**. Any
  interruption restarts the entire pipeline from scratch.
- Scope validation is two hardcoded strings (`127.0.0.1`, `localhost`). No real scope
  model, no wildcards, no exclusions, no per-program scope, no passive/active boundary.
- The "database" is one table with three columns and a `url + template-id` hash. No
  normalization, no relations, no indexes beyond the PK.
- Deduplication fingerprint `sha256(url + template-id)` is weak and unstable (raw matched
  URL changes between runs; no normalization; no host/param/finding-type dimension).
- "Triage" just inserts Nuclei JSON rows and calls them "verified". Nothing is verified.
- No tool discovery/versioning — assumes every tool and every flag exists.
- No logging beyond `print()`. No redaction discipline.
- No configuration file — paths, rates, concurrency, ports all hardcoded.
- No evidence, no reports, no triage state machine, no migration path.
- No tests.

## 2. Weaknesses (categorized)

| # | Area | Weakness | Severity |
|---|------|----------|----------|
| 1 | Safety | Scope check is trivial; any non-local string is "in scope" | Critical |
| 2 | Safety | No passive/active boundary; discovered assets auto-authorized | Critical |
| 3 | Safety | No rate/concurrency control | High |
| 4 | Reliability | No real checkpoints / resume | Critical |
| 5 | Reliability | Return codes ignored; partial failures look like success | High |
| 6 | Reliability | `shell=True` string interpolation (injection / escaping) | High |
| 7 | Data | Non-normalized schema, weak dedup fingerprint | High |
| 8 | Data | No source attribution, no provenance | Medium |
| 9 | Trust | Scanner output auto-marked "verified" | High |
| 10 | Ops | No tool discovery/version detection | High |
| 11 | Ops | No structured logging / redaction | Medium |
| 12 | Ops | No config file | Medium |
| 13 | Reproducibility | No evidence store, no reports | High |
| 14 | Maintainability | Monolith, no modules, no tests | Medium |

## 3. Proposed architecture

Clean layering, dependency direction **inward toward core/scope/database**:

```
CLI  (cli/)          ->  parses commands, calls Orchestrator
Orchestrator (core/) ->  drives stage pipelines, checkpoints, parallelism
Stages (recon,dns,httpintel,crawling,classification,technology,scanning,triage)
   each stage -> Tool adapter (tools/) -> subprocess (no shell)
Scope (scope/)       -> classification of every asset before ANY active step
Database (database/) -> normalized schema, migrations, repository layer
Config (config/)     -> YAML config, validated, environment overrides
Logs (logs/)         -> structured JSON, secret redaction
Reporting/evidence   -> markdown + html, evidence capture
```

> Two directories are renamed from the originally-requested names to avoid
> shadowing the Python standard library: `http/` → `httpintel/` (stdlib `http`
> package) and `logging/` → `logs/` (stdlib `logging` module). This is a
> deliberate improvement and is documented in ARCHITECTURE.md.

Design decisions (reasoned, not cargo-culted):

- **Passive/active separation.** Passive stages (subfaster/assetfinder/amass/findomain,
  gau/waybackurls, DNS, HTTP fingerprinting) only *discover and record* assets with
  `status='unknown'` for active purposes. A discovered asset is **never** auto-authorized
  for active testing. The active boundary is: (a) the asset matches an explicit in-scope
  include rule, (b) the program has `active_testing_authorized=true`, and (c) the
  `--allow-active` flag is passed to the active command. Otherwise the stage refuses.
- **Checkpointing is stage-keyed and idempotent.** Each stage stores its completion state
  (as JSON) in the `checkpoints` table keyed by `(program, stage)`. A stage that reads a
  completed checkpoint is skipped. Within a stage, work is chunked and each unit is
  recorded, so a mid-stage crash resumes from the last committed unit rather than
  re-doing everything. This is safe across interruption, reboot, and network failure.
- **Strong fingerprints.** Finding fingerprint = normalized join of
  `program | asset-host | port | endpoint-path | parameter | template-id | finding-type`.
  Normalization lowercases the host, strips fragments, sorts query params, removes obvious
  per-run noise. This is *more* stable and *more* specific than `url+template`.
- **Triage is a state machine, not a boolean.** Statuses: `new, duplicate, confirmed,
  false_positive, needs_review, accepted_risk, reported, resolved`. Only an explicit human
  action marks `confirmed`/`resolved`; a scanner match is always `new` (or `duplicate`).
- **Tool adapters.** Every tool is a thin adapter with `exists()`, `version()`, and
  `command(...)` that builds a **subprocess argument array** (never `shell=True`). Tool
  discovery at startup records which tools exist, their versions, and capability booleans;
  missing tools simply disable their stage with a clear notice.
- **Rate/concurrency are configured and enforced**, and only increase throughput up to
  configured ceilings — never unbounded floods.

## 4. Database design (SQLite, normalized)

See `database/schema.sql`. Highlights:

- **programs** — programs under test; `active_testing_authorized` flag; status.
- **scope_rules** — per-program include/exclude rules typed as
  `domain | subdomain | wildcard | ip | cidr | iprange | url`, with `excluded` flag.
- **assets** — every discovered/in-scope object with `status` (`in_scope|out_of_scope|
  unknown`) and `source`.
- **subdomains, dns_records** — FQDN + resolved record types (A/AAAA/CNAME/MX/NS/TXT…).
- **hosts, ports, services** — hosts by IP, open ports, service banners.
- **urls, parameters** — URLs with source (`historical|crawl|discovered`) and extracted
  parameters, tagged `is_interesting`.
- **technologies** — name/version/confidence per host.
- **scans, scan_runs** — a `scans` row per pipeline stage invocation; `scan_runs` per
  tool invocation with command, exit code, timing, stdout/stderr summary.
- **findings** — normalized findings with the strong fingerprint, severity, status, source,
  references.
- **evidence** — reproducible request/response/headers/matched-content per finding.
- **reports** — generated reports (markdown/html) and per-finding report data.
- **checkpoints** — `(program, stage) -> state_json`.
- **errors** — structured error log per run.
- **migrations** — schema version tracking.

All child tables FK to their parents with `ON DELETE CASCADE` where appropriate; indexes on
the hot lookup columns (scope patterns, fingerprints, checkpoint keys, source).

## 5. Execution workflow

1. `hunt init` → create DB, apply migrations, write default config.
2. `hunt scope add --program P --type domain example.com` / `--exclude ...` → scope rules.
3. `hunt target add --program P --root example.com` → associate a target with a program.
4. `hunt recon --program P` → **passive** recon (subfaster, assetfinder, amass, findomain)
   → normalize + dedupe + source attribution → record assets/subdomains. No active testing.
5. `hunt dns --program P` → dnsx resolution of in-scope subdomains → dns_records.
6. `hunt http --program P` → httpx fingerprinting of in-scope hosts → urls/hosts/tech.
7. `hunt urls --program P` → gau + waybackurls (historical) and katana (crawl) →
   separated sources → classify endpoints → extract parameters.
8. `hunt ports --program P --allow-active` → naabu/nmap on in-scope hosts, scope-checked
   per host, respecting rate/concurrency/timeout config. **Refuses without --allow-active**
   and without active authorization.
9. `hunt scan --program P --allow-active` → nuclei on in-scope URLs → normalize → strong
   fingerprint → store findings as `new`.
10. `hunt triage ...` → review/set finding statuses.
11. `hunt report --program P` → generate Markdown + HTML reports from confirmed findings.
12. `hunt status / findings` → inspect state. `hunt resume` → continue interrupted stages.

`hunt run --program P --all` = the one-command workflow (passive recon → dns → http → urls →
classify → param → tech; active stages require explicit `--allow-active`).

Every active stage re-validates scope per unit right before execution and records an audit
line; unknown/out-of-scope/unauthorized units are skipped and logged.

## 6. Migration plan

- `hunt migrate --from legacy/hunt_history.db` reads the old `findings` table and imports
  rows into the new normalized schema:
  - old `target` → creates/links a `programs` row named after the target (or maps to an
    existing program if provided via `--program`).
  - old `url` → `assets`/`urls` rows with `source='legacy'`, `status='unknown'` (not
    auto-authorized).
  - old hash is retained in `findings.legacy_hash` for traceability and re-derived strong
    fingerprint is computed and stored.
- Original `hunt_history.db` is **copied, not deleted**; the migration reads the copy and
  writes `BACKUP` timestamped copies. Existing pipeline output files
  (`*_nuclei.json`, `all_urls.txt`, etc.) are left untouched and can be re-ingested with
  `hunt import --findings <file>` if desired.
- No destructive DDL on legacy files.

## 7. Verification (implemented)

- **55 automated tests pass** covering: scope matching, wildcards, exclusions,
  normalization, dedup, fingerprints, checkpoint recovery/skip, config validation +
  env overrides, DB operations + FK cascades, tool discovery (stub binaries),
  the triage state machine, endpoint classification, parameter intelligence, the
  full pipeline driven by stub tools, missing-tool handling, migration, reports,
  and localhost safety (refusal of out-of-scope/loopback assets).
- CLI verified end-to-end: init, target add, scope add, run (passive + active),
  active-stage refusal without `--allow-active`, verify, status, findings,
  triage, report, resume, migrate, and `--dry-run` argv inspection.
- External-tool command-line flags remain **UNVERIFIED** (real Kali binaries are
  not present in this sandbox) and are to be confirmed on the target host via
  `hunt verify` + `hunt <stage> --dry-run`.
