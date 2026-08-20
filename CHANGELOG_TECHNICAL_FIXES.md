# Technical fixes applied to this release

This release fixes concrete correctness gaps found during code audit.

- External tool registry is now centralized in `deps/registry.py`.
- Tool readiness requires a successful version probe (`exit code == 0` and non-empty output); a merely executable binary is not READY.
- Discovery also checks common Go install locations such as `~/go/bin`.
- Dependency tiers now treat enabled core pipeline tools as REQUIRED and enhancements as OPTIONAL.
- Explicit dependency bootstrap installs Python requirements plus supported Go/Apt tools, then rediscoveries and verifies every tool. Failed installation or failed verification cannot become READY.
- Added `hunt doctor` and `hunt self-test` commands. They return non-zero when mandatory capabilities are not verified.
- `hunt run --install-deps` can bootstrap missing required tools before the pipeline; `--install-optional` can include optional tools.
- Scanner prose/keywords can no longer auto-promote a finding to VERIFIED. Automated verification requires explicit structured verifier metadata with a real verification method (and, when supplied, an evidence-row reference). Otherwise findings remain manual review.
- Python packaging now includes `deps`, `verification`, and `ai` packages.
- Tests were updated to enforce the stricter readiness and verification rules.

## Verification performed in this build environment

- `python3 -m py_compile` / `compileall`: PASS.
- Targeted discovery/dependency tests: PASS (9 tests).
- Wheel build with `--no-build-isolation`: PASS; wheel contains `deps`, `verification`, and `ai` packages.
- `hunt self-test`: correctly returned NOT READY because the environment lacks the required external hunting binaries and contains a non-ProjectDiscovery `httpx` CLI. It did **not** falsely report production readiness.
- The complete test suite was not allowed to run to completion in this constrained execution environment, so this archive makes no claim that the complete suite passed here.

## Safety / authorization

The framework remains intended for assets the operator owns or is explicitly authorized to test. Active scanning remains gated by program authorization and the existing scope engine. No stealth, WAF-evasion, credential theft, or destructive exploitation logic was added.
