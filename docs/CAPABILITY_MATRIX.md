# SENTINELFORGE CAPABILITY MATRIX - PHASE 0 AUDIT

## Audit Date: Current Repository State
## Schema Version: 5
## Tests Passing: 175

| Capability | Present | Wired | Tested | Realistic | Priority | Notes |
| ---------- | ------- | ----- | ------ | --------- | -------- | ----- |
| **CORE INFRASTRUCTURE** |||||||
| Scope System | ✅ | ✅ | ✅ | ✅ | Critical | Full engine with domain/wildcard/subdomain/IP/CIDR/URL rules, exclusions |
| Asset Management | ✅ | ✅ | ✅ | ✅ | High | Normalized tables with dedup, source tracking |
| Database Schema | ✅ | ✅ | ✅ | ✅ | Critical | 35+ tables, FK constraints, indexes |
| Checkpoint System | ✅ | ✅ | ✅ | ✅ | High | Per-stage resume, run isolation |
| Tool Discovery | ✅ | ✅ | ✅ | ✅ | High | Version probing, tier classification |
| Retry Engine | ✅ | ✅ | ✅ | ✅ | Medium | Exponential backoff, retryable classification |
| Event Logging | ✅ | ✅ | ✅ | ✅ | High | Structured JSON logging, secret redaction |
| **RECONNAISSANCE** |||||||
| Subdomain Discovery | ✅ | ✅ | ✅ | ✅ | High | subfaster + assetfinder fallback |
| DNS Resolution | ✅ | ✅ | ✅ | ✅ | High | dnsx integration |
| HTTP Probing | ✅ | ✅ | ✅ | ✅ | High | httpx integration, metadata capture |
| URL Discovery | ✅ | ✅ | ✅ | ✅ | High | gau, waybackurls, katana |
| Technology Detection | ✅ | ✅ | ✅ | ✅ | Medium | whatweb, wafw00f |
| Port Scanning | ✅ | ✅ | ✅ | ✅ | High | naabu + nmap fallback |
| **API RESEARCH** |||||||
| API Surface Modeling | ✅ | ✅ | ✅ | ✅ | Critical | Origin-specific operations, path templating |
| Endpoint Operations | ✅ | ✅ | ✅ | ✅ | Critical | method/path/auth/sensitivity tracking |
| Input Discovery | ✅ | ✅ | ✅ | ✅ | High | query/path/body parameters |
| Object Identification | ✅ | ✅ | ✅ | ✅ | High | UUID/ID pattern detection |
| GraphQL Support | ✅ | ✅ | ⚠️ | ✅ | High | Detection present, limited field mapping |
| OpenAPI/Swagger | ✅ | ✅ | ⚠️ | ✅ | High | Schema parsing present |
| **AUTHENTICATION/AUTHORIZATION** |||||||
| Identity Profiles | ✅ | ✅ | ⚠️ | ✅ | Critical | Config-based, credential refs only |
| IDOR/BOLA Engine | ✅ | ✅ | ✅ | ✅ | Critical | Multi-identity comparison |
| BFLA Research | ⚠️ | ⚠️ | ❌ | ✅ | Critical | Partial via sensitivity analysis |
| Tenant Isolation | ⚠️ | ⚠️ | ❌ | ✅ | Critical | Schema present, limited automation |
| JWT Analysis | ⚠️ | ⚠️ | ❌ | ✅ | High | Detection only, no validation testing |
| OAuth/OIDC | ❌ | ❌ | ❌ | ✅ | High | Not implemented |
| Session Handling | ⚠️ | ⚠️ | ❌ | ✅ | High | Basic cookie support |
| **BUSINESS LOGIC** |||||||
| Workflow Model | ✅ | ✅ | ⚠️ | ✅ | Critical | Tables exist, limited automation |
| State Transitions | ✅ | ✅ | ❌ | ✅ | Critical | Schema present |
| Invariant Tracking | ✅ | ✅ | ❌ | ✅ | Critical | Schema present |
| Abuse Case Detection | ❌ | ❌ | ❌ | ✅ | Critical | Not implemented |
| Race Condition | ❌ | ❌ | ❌ | ✅ | High | Not implemented |
| **VULNERABILITY ENGINES** |||||||
| SQL Injection | ✅ | ✅ | ✅ | ✅ | Critical | Error/boolean/time-based verification |
| XSS | ✅ | ✅ | ✅ | ✅ | High | Reflected/DOM analysis |
| SSRF | ✅ | ✅ | ✅ | ✅ | High | Callback/URL parameter testing |
| LFI/Path Traversal | ✅ | ✅ | ✅ | ✅ | High | Evidence-led verification |
| CORS | ✅ | ✅ | ✅ | ✅ | High | Credentialed reflection |
| Open Redirect | ✅ | ✅ | ✅ | ✅ | Medium | Canary-based verification |
| Misconfiguration | ✅ | ✅ | ✅ | ✅ | Medium | Git/debug file detection |
| **JS ANALYSIS** |||||||
| JS File Discovery | ✅ | ✅ | ✅ | ✅ | High | Crawl-based collection |
| Endpoint Extraction | ✅ | ✅ | ✅ | ✅ | High | Regex + context parsing |
| Secret Detection | ✅ | ✅ | ✅ | ✅ | High | Redacted storage only |
| Cloud Endpoints | ✅ | ✅ | ✅ | ✅ | Medium | Provider marker detection |
| AST Parsing | ❌ | ❌ | ❌ | ✅ | High | Regex-only currently |
| **CLOUD INTELLIGENCE** |||||||
| AWS Detection | ✅ | ✅ | ✅ | ✅ | Medium | Marker-based passive |
| Azure Detection | ✅ | ✅ | ✅ | ✅ | Medium | Marker-based passive |
| GCP Detection | ✅ | ✅ | ✅ | ✅ | Medium | Marker-based passive |
| Firebase/Vercel | ✅ | ✅ | ✅ | ✅ | Low | Marker-based passive |
| S3 Bucket Checks | ❌ | ❌ | ❌ | ✅ | High | Not implemented |
| **AI/RESEARCH** |||||||
| Hypothesis Engine | ✅ | ✅ | ✅ | ✅ | Critical | Typed hypotheses, dedup |
| Research Memory | ✅ | ✅ | ✅ | ✅ | High | Learned patterns persistence |
| Target Prioritization | ✅ | ✅ | ✅ | ✅ | High | Multi-factor scoring |
| Attack Surface Graph | ✅ | ✅ | ✅ | ✅ | Critical | SQLite-backed graph store |
| AI Triage (heuristic) | ✅ | ✅ | ✅ | ✅ | High | Deterministic fallback |
| AI Triage (LLM) | ⚠️ | ⚠️ | ❌ | ✅ | Medium | Requires external config |
| **EVIDENCE/REPORTING** |||||||
| Evidence Collection | ✅ | ✅ | ✅ | ✅ | Critical | Finding-linked, typed |
| Report Generation | ✅ | ✅ | ✅ | ✅ | High | Markdown + HTML |
| Bundle Export | ✅ | ✅ | ✅ | ✅ | High | JSON/CSV/summary.html |
| Finding Deduplication | ✅ | ✅ | ✅ | ✅ | Critical | Strong fingerprinting |
| Platform Profiles | ❌ | ❌ | ❌ | ✅ | Medium | Not implemented |
| **SAFETY CONTROLS** |||||||
| Deny-by-Default Scope | ✅ | ✅ | ✅ | ✅ | Critical | Unknown assets blocked |
| Active Testing Gate | ✅ | ✅ | ✅ | ✅ | Critical | --allow-active + program auth |
| Per-Request Enforcement | ✅ | ✅ | ✅ | ✅ | Critical | Client-level scope checks |
| Redirect Re-checking | ✅ | ✅ | ✅ | ✅ | Critical | Out-of-scope redirect blocking |
| Rate Limiting | ✅ | ✅ | ✅ | ✅ | High | Configurable per-target |
| Concurrency Limits | ✅ | ✅ | ✅ | ✅ | High | Worker pool bounded |
| Timeout Handling | ✅ | ✅ | ✅ | ✅ | High | Config-driven |
| Secret Redaction | ✅ | ✅ | ✅ | ✅ | High | Logging layer |
| **PIPELINE** |||||||
| Linear Execution | ✅ | ✅ | ✅ | ✅ | High | Stage ordering |
| Dependency-Aware Planning | ⚠️ | ⚠️ | ❌ | ✅ | Critical | Limited cross-module triggers |
| Batch Mode | ✅ | ✅ | ✅ | ✅ | High | Multi-target isolation |
| Checkpoint Resume | ✅ | ✅ | ✅ | ✅ | High | Per-stage recovery |
| Failure Recovery | ✅ | ✅ | ✅ | ✅ | High | Manifest tracks failures |
| **MIGRATIONS** |||||||
| Version Tracking | ✅ | ✅ | ✅ | ✅ | High | migrations table |
| Ordered Migrations | ⚠️ | ⚠️ | ❌ | ✅ | Critical | CREATE IF NOT EXISTS only |
| Idempotent Schema | ✅ | ✅ | ✅ | ✅ | High | Safe re-application |
| Rollback Strategy | ❌ | ❌ | ❌ | ✅ | Medium | Not implemented |
| **TESTING** |||||||
| Unit Tests | ✅ | ✅ | ✅ | ✅ | Critical | 175 tests passing |
| Integration Tests | ✅ | ✅ | ✅ | ✅ | Critical | Stub-tool pipeline tests |
| Scope Tests | ✅ | ✅ | ✅ | ✅ | Critical | Exclusion/wildcard/CIDR |
| Engine Tests | ✅ | ✅ | ✅ | ✅ | Critical | SQLi/XSS/CORS/LFI/etc |
| Real-Tool Verification | ❌ | ❌ | ❌ | N/A | High | Requires Kali binaries |

## LEGEND
- ✅ = Fully implemented, wired, tested
- ⚠️ = Partially implemented or limited coverage
- ❌ = Not implemented
- N/A = Not applicable (requires external tools not in sandbox)

## CRITICAL GAPS IDENTIFIED

1. **OAuth/OIDC Research** - No structured testing for token flows
2. **Business Logic Automation** - Workflow tables exist but no automated abuse case detection
3. **Race Condition Testing** - Not implemented
4. **AST-based JS Parsing** - Currently regex-only
5. **S3 Bucket Enumeration** - Passive detection only
6. **Platform-Specific Reports** - Generic reports only
7. **Proper Migration System** - Uses CREATE IF NOT EXISTS instead of ordered migrations
8. **Dependency-Aware Orchestration** - Limited cross-module hypothesis triggering
9. **BFLA/Tenant Isolation Testing** - Schema present, automation missing
10. **Rollback Strategy** - No database rollback mechanism

## STRENGTHS

1. Strong scope enforcement with multiple rule types
2. Evidence-led verification (no single-anomaly findings)
3. Multi-strategy vulnerability engines (SQLi: error/boolean/time)
4. Identity-based IDOR testing with similarity analysis
5. Attack surface graph with provenance tracking
6. Research hypothesis separation from findings
7. Comprehensive test suite (175 tests)
8. Proper checkpoint/resume system
9. Tool discovery with version verification
10. Secret-redacted logging
