# USAGE

Run with `python3 bin/hunt <command>` (or `python3 main.py <command>`).

## One-command workflow

```bash
# passive pipeline (recon, dns, http, urls, classify, params, tech, triage)
hunt run --program example.com

# full pipeline including ACTIVE stages (ports + nuclei)
hunt run --program example.com --allow-active
```

Active stages additionally require the program to be authorized (see
`hunt target add --authorize`).

## Commands

### batch (VPS / multi-target mode)
```bash
hunt batch --scope scope.yaml --targets-file targets.txt \
     [--targets t1 t2] [--workers 4] [--allow-active] [--dry-run] [--recheck]
```
- Each target is validated against scope independently; out-of-scope/unknown
  targets are recorded as SKIPPED/BLOCKED with a reason and do not stop the batch.
- A bounded worker pool (`--workers`) processes targets concurrently with isolated
  results under `runs/<run-id>/<target>/`.
- `--dry-run` prints the scope/rejections and target outcomes without executing.
- `--recheck` ignores stage checkpoints (forces re-run).

### deps
```bash
hunt deps check              # detect OS/arch/python/go + verify tools (REQUIRED/OPTIONAL/ENHANCEMENT)
hunt deps check --json       # machine-readable preflight (spec §26)
hunt deps install            # explicit, authorized install of Python deps only
```
Go-based security tools are **never auto-installed**; `deps check` tells you they're
absent so their stages are disabled.

### verify-findings
```bash
hunt verify-findings --program example.com
```
Runs the conservative verification engine. Scanner matches are never auto-promoted
to VERIFIED without unambiguous, evidence-anchored positive indicators; otherwise
they stay NEEDS_MANUAL_VERIFICATION / NOT_VERIFIED.

### triage-ai
```bash
hunt triage-ai --program example.com [--use-llm]
```
AI/heuristic triage that classifies existing evidence into
confirmed/potential/false_positive/manual_review with confidence, observed-fact vs
inference vs recommendation separation. With insufficient evidence it says
INSUFFICIENT_EVIDENCE. LLM backend is used only if configured and requested.

### report
```bash
hunt report --program example.com [--outdir PATH]
```
Writes Markdown + HTML reports **and** the full reporting bundle:
`summary.html`, `findings.json`, `findings.csv`, `execution.json`,
`failures.json`, `manual-review.json`, `integrity.json`, and the per-finding
directories `verified/`, `manual-review/`, `false-positives/`, `execution/`,
`failures/`. The report integrity check compares claims against the DB and
exits 3 on `REPORT_INTEGRITY_FAILURE`.

### init
```bash
hunt init [--config PATH]
```
Writes the default config and initializes the database schema.

### target
```bash
hunt target add --program example.com --root example.com [--authorize] [--description "..."]
hunt target list
```
`--authorize` sets `active_testing_authorized=1`; required before any active stage.

### scope
```bash
hunt scope add --program example.com --type <type> PATTERN [--exclude] [--note "..."]
hunt scope show --program example.com
hunt scope rm  --program example.com --rule-id N
```
`--type` ∈ `domain|subdomain|wildcard|ip|cidr|iprange|url`.

### Stages
```bash
hunt recon  --program example.com          # passive subdomain discovery
hunt dns    --program example.com          # dnsx resolution
hunt http   --program example.com          # httpx fingerprinting
hunt urls   --program example.com          # gau + waybackurls + katana
hunt tech   --program example.com          # whatweb + wafw00f
hunt classify --program example.com        # endpoint classification
hunt params --program example.com          # parameter intelligence
hunt ports  --program example.com --allow-active   # ACTIVE port scan
hunt scan   --program example.com --allow-active   # ACTIVE nuclei scan
```
Each stage also accepts `--dry-run` to print the exact command-line arguments
without executing any tool.

### status / findings
```bash
hunt status --program example.com          # checkpoints + finding counts + tools
hunt findings --program example.com [--severity high] [--status new] [--limit 50]
```

### triage
```bash
hunt triage --program example.com 1 --set-status needs_review
hunt triage --list-statuses
```
Statuses: `new, duplicate, confirmed, false_positive, needs_review,
accepted_risk, reported, resolved`. Transitions are enforced by the state machine.

### report
```bash
hunt report --program example.com [--outdir PATH]
```
Writes `Markdown` and `HTML` reports to the output reports directory.

### resume
```bash
hunt resume --program example.com [--allow-active]
```
Re-runs only stages whose checkpoint is not `done`.

### verify
```bash
hunt verify
```
Reports installed tools, versions, and capabilities.

### --version
```bash
hunt --version
```
Shows the framework version.

### migrate
```bash
hunt migrate --legacy-db path/to/legacy/hunt_history.db [--map-program example.com]
```
Imports legacy findings into the new schema. The legacy DB is copied to a
timestamped backup and never modified.

## Practical workflow

1. `hunt init`
2. `hunt target add --program example.com --root example.com`
3. `hunt scope add --program example.com --type domain example.com`
4. `hunt run --program example.com`                      # passive recon + fingerprinting
5. Review assets: `hunt findings`, `hunt status`
6. `hunt target add --program example.com --authorize`   # explicitly authorize active
7. `hunt run --program example.com --allow-active`       # ports + nuclei
8. `hunt findings --program example.com --severity high`
9. `hunt triage --program example.com 3 --set-status needs_review`
10. `hunt report --program example.com`

## Common exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | error (config, missing program, denied, tool failure) |
| 2 | active stage requested but `--allow-active` was not passed |
| 130 | interrupted (Ctrl-C) |
