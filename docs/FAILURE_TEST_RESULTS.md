# FAILURE_TEST_RESULTS.md

Failure-injection results (spec §31). Each case was actually executed via the test
suite and/or direct runner calls.

| Injected failure | How | Result (actual) |
|------------------|-----|-----------------|
| missing binary | ToolRunner `/nonexistent/binary-xyz` | `ok=False`, error contains "not found"; no crash |
| tool exit code 1 | `python3 -c "sys.exit(1)"` | returncode=1, `ok=False` (never converted to success) |
| timeout | `python3 -c "time.sleep(5)"` timeout=1s | error "timed out", `ok=False` |
| empty scanner output | nuclei `_ingest("",...)` | 0 findings, 0 evidence (not a failure, not a fabricated result) |
| malformed JSON | nuclei `_ingest("not json...",...)` | 0 findings, 0 evidence, no crash |
| AI malformed JSON | `_parse_llm_response("not json")` | returns None → falls back to heuristic |
| AI failure (no config) | `llm_triage(_Ctx(),{})` | returns None → system continues heuristically |
| invalid target | `_classify_entry("!!bad!!")` | rejected with reason `malformed_domain` |
| bad configuration | rate set to "fast" | `load_config` raises ValueError (execution stops) |
| interrupted execution | manifest.record(...,"FAILED", KeyboardInterrupt) | manifest counts FAILED=1 (recorded, not hidden) |
| out-of-scope target | batch with `vpn.example.com` | BLOCKED/SKIPPED with reason; batch continues |
| unknown target | batch with `evil.org` | BLOCKED; not scanned |

## Concurrency failure that was found and fixed

Initial run of the concurrency test surfaced a real bug: worker threads used the
shared main-thread SQLite connection for target-state writes (produced intermittent
`FAILED` states / `DISCOVERED` at workers=4), and `ExecutionManifest` wrote a single
file from multiple threads without a lock. Fixes:
- `core/runs.py`: `_process_one` now uses the per-thread context repo for
  `set_target_state`/transitions.
- `core/manifest.py`: added a `threading.Lock` around all reads/writes.

After the fix, the concurrency test (1/2/4 workers) and the full suite pass 3/3 times.
