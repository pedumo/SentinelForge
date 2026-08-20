# SECURITY — Authorized use and safety model

Hunt is an **authorization-gated** security-research framework. It is for assets you
own or are explicitly authorized to assess. It contains **no** defender evasion,
stealth, WAF bypass, credential theft, destructive exploitation, unauthorized access,
persistence, or security-control-bypass features.

## Scope enforcement (non-negotiable)

- Every target passes through the centralized scope engine
  (`scope/engine.py` + `scope/loader.py`) before any stage. There is no bypass path:
  active stages require `--allow-active`, a program with `active_testing_authorized=1`,
  **and** a target classified `in_scope`.
- Passive discovery records assets as `unknown`; they are **never** auto-promoted to
  active testing.
- Out-of-scope and unknown targets are recorded as SKIPPED/BLOCKED with a reason and
  are never scanned.

## No credentials in source

- No API keys, tokens, passwords, or private keys are stored in source.
- AI/API credentials are supplied only via environment variables at runtime
  (e.g. `HUNT_AI_API_KEY`), never committed.
- The structured logger redacts secret-shaped values before writing to disk.

## Evidence safety

- Evidence stores only what is necessary for reproducibility (target, URL, check ID,
  headers, a short body excerpt, scanner/verification evidence).
- It is **not** a credential-harvesting mechanism; sensitive values are redacted.

## Honest reporting

- Scanner detections are never counted as verified vulnerabilities.
- A finding is only VERIFIED when the verification engine establishes the condition
  with evidence-anchored positive indicators. Otherwise it is MANUAL_REVIEW.
- Reports are checked against the database via a report-integrity gate
  (`REPORT_INTEGRITY_FAILURE` if claims exceed verified findings).

## Reporting a vulnerability

Do not report unverified scanner output as a confirmed vulnerability. Verify
manually in a safe, controlled environment, and only then report.

## Explicit authorization flow

1. Define `scope.yaml` with your authorized targets and exclusions.
2. Set `authorized: true` only when you have written authorization.
3. Run `hunt batch --scope scope.yaml --targets-file targets.txt`.
4. Use `--allow-active` only for stages explicitly covered by your authorization.
