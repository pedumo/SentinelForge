# TEST_RESULTS.md

Actual execution results. Not simulated.

## Full suite

Command:
```
python3 -m pytest tests/ -q -p no:cacheprovider
```

Result (run 3x for repeatability, identical each time):
```
111 passed in 13.42s   (run 1)
111 passed in 13.42s   (run 2)
111 passed in 13.84s   (run 3)
```

### Test modules (111 tests)

| Module | Focus |
|--------|-------|
| test_scope.py | domain/wildcard/subdomain/CIDR/iprange/url matching, exclusions, active gate |
| test_scope_loader.py | scope.yaml validation, rejections, root-vs-subdomain, allowed_ports |
| test_normalize_dedup.py | URL/domain normalization, finding fingerprints |
| test_config.py | config load/validate/env-override, invalid config rejected |
| test_database.py | schema idempotency, CRUD, FK cascade, dedup, checkpoints, evidence |
| test_tool_discovery.py | stub tool discovery, versions, disabled/missing tools |
| test_deps_manager.py | environment detection, REQUIRED/OPTIONAL tiers, install failure |
| test_retry.py | retry/backoff, retryable classification, max attempts |
| test_verification_triage.py | verification outcomes, AI triage, never-fabricate |
| test_pipeline.py | passive/active pipeline, checkpoints, resume, missing-tool disable |
| test_batch_runs.py | target queue, scope blocking, run isolation, manifest |
| test_concurrency.py | 1/2/4 worker consistency, per-target isolation |
| test_failure_injection.py | missing binary, exit 1, timeout, empty/malformed output, AI fail |
| test_dryrun_reportint.py | dry-run no-exec, report integrity pass/fail, bundle files |
| test_repeatability.py | identical asset/finding sets across two runs |
| test_localhost.py | loopback refused, subprocess runner sanity |
| test_reporting_bundle.py | bundle file creation, bucket mapping |
| test_triage_classifier.py | triage state machine, endpoint classifier, interesting params |

## Static analysis

- `python3 -m compileall -q .` → no syntax errors.
- 35 modules import successfully.
- `pyflakes` → no undefined names, no stdlib shadowing (only cosmetic unused imports).

## Coverage of required behaviors (spec §28)

scope, configuration, database, normalization, target queue, checkpoint recovery,
tool detection, tool failures, timeouts, retries, broken pipes (via runner
non-zero/timeout paths), batch processing, concurrency, deduplication, AI failure,
AI malformed JSON, report integrity, path portability (any-CWD via bin/hunt),
resume, interrupted execution — all covered by passing tests above.
