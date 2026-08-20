# EXECUTION_RESULTS.md

Real command output from the end-to-end validation against the local controlled
stub/lab environment (spec §29). All commands actually executed in this workspace.

Environment used: stub tool binaries (`tests/stubs/dispatch.py`) simulating the
ProjectDiscovery/Kali tools; `scope.yaml`; `targets.txt`; framework config under
`/tmp/final`. No real third-party systems touched.

## 1. `hunt --version`
```
hunt 2.0.0
```

## 2. `hunt deps check --json` (preflight, spec §26)
```
status: OK
output_writable: True
missing_required: []
tools: {'amass': True, 'assetfinder': True, 'dnsx': True, 'findomain': True, 'gau': True}
```
(REQUIRED tiers python3/sqlite3/yaml all present.)

## 3. `hunt batch --dry-run` (spec §25 — must not execute)
```
run_key: run-20260814-185300-2011fa
accepted in scope: 1  rejected/blocked: 2
manifest counts: {'BLOCKED': 2, 'STARTED': 1, 'COMPLETED': 1}
```
Only the in-scope `www.example.com` was considered; out-of-scope `vpn.example.com`
and unknown `evil.org` were BLOCKED. No scanner commands executed (dry-run).

## 4. `hunt batch --allow-active --workers 2` (spec §11/§12/§19)
```
accepted in scope: 1  rejected/blocked: 2
www.example.com  {'status': 'completed', 'stages': ['recon','dns','http','urls','classify','params','tech','ports','scan','triage']}
manifest counts: {'BLOCKED': 2, 'STARTED': 1, 'COMPLETED': 11}
```
The out-of-scope targets did not stop the batch; the in-scope target completed all
stages. Results isolated under `runs/<run-id>/`.

## 5. `hunt verify-findings` (spec §17 — conservative)
```
#2 [informational] -> NEEDS_MANUAL_VERIFICATION (1 evidence row; severity informational never auto-verified)
#1 [high]          -> NEEDS_MANUAL_VERIFICATION (2 evidence rows; no unambiguous positive indicator)
verification summary: {'NEEDS_MANUAL_VERIFICATION': 2}
```
No scanner match was auto-promoted to VERIFIED.

## 6. `hunt report` — report integrity (spec §22/§23)
```
report integrity: PASS (claimed=0 actual=0)
```
Bundle emits summary.html, findings.json, findings.csv, execution.json,
failures.json, manual-review.json, integrity.json.

## 7. Checkpoint resume (spec §5/§27)
```
hunt recon (1st) -> recon_complete:11
hunt recon (2nd) -> skipped        (checkpoint done)
hunt status      -> recon: done, dns: pending, http: pending
```

## Summary

- Dry-run never executes scanners (verified).
- Scope blocks out-of-scope/unknown targets without stopping the batch (verified).
- Bounded concurrency (workers=2) processes the in-scope target to completion with
  run isolation (verified; see also concurrency test at 1/2/4 workers).
- Verification engine refuses to auto-verify (verified).
- Report integrity gate passes when claims match DB (verified).
- Checkpoint resume skips completed stages (verified).

UNVERIFIED: real external tool invocation (no real binaries present) — see
TOOL_COMPATIBILITY.md.
