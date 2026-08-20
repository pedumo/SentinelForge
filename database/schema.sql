-- Hunt Framework - normalized SQLite schema
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS programs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    root_domain TEXT,
    active_testing_authorized INTEGER NOT NULL DEFAULT 0,  -- 0/1 explicit authorization
    status TEXT NOT NULL DEFAULT 'active',                 -- active|paused|archived
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scope_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    rule_type TEXT NOT NULL,               -- domain|subdomain|wildcard|ip|cidr|iprange|url
    pattern TEXT NOT NULL,
    excluded INTEGER NOT NULL DEFAULT 0,   -- 0=include, 1=exclude
    enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_scope_program ON scope_rules(program_id, enabled);
CREATE INDEX IF NOT EXISTS idx_scope_type ON scope_rules(rule_type);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    value TEXT NOT NULL,
    asset_type TEXT NOT NULL,              -- domain|subdomain|ip|cidr|url|host
    status TEXT NOT NULL DEFAULT 'unknown',-- in_scope|out_of_scope|unknown
    source TEXT NOT NULL DEFAULT 'manual', -- manual|subfinder|assetfinder|amass|findomain|dnsx|httpx|gau|waybackurls|katana|naabu|nmap|nuclei|legacy|other
    active_authorized INTEGER NOT NULL DEFAULT 0, -- 0/1 promoted for active testing
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_assets_program ON assets(program_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_unique ON assets(program_id, asset_type, value);

CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    fqdn TEXT NOT NULL,
    parent_domain TEXT,
    source TEXT NOT NULL,
    resolution_status TEXT,                -- resolved|nxdomain|error|null
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_subdomains_fqdn ON subdomains(program_id, fqdn);
CREATE INDEX IF NOT EXISTS idx_subdomains_asset ON subdomains(asset_id);

CREATE TABLE IF NOT EXISTS dns_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subdomain_id INTEGER NOT NULL REFERENCES subdomains(id) ON DELETE CASCADE,
    record_type TEXT NOT NULL,             -- A|AAAA|CNAME|MX|NS|TXT|SOA|PTR|SRV|CAA
    value TEXT NOT NULL,
    ttl INTEGER,
    source TEXT NOT NULL DEFAULT 'dnsx',
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_dns_subdomain ON dns_records(subdomain_id, record_type);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    hostname TEXT,
    ip TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hosts_unique ON hosts(program_id, hostname, ip);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    state TEXT NOT NULL DEFAULT 'open',
    service TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ports_unique ON ports(host_id, port, protocol);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id INTEGER NOT NULL REFERENCES ports(id) ON DELETE CASCADE,
    name TEXT,
    version TEXT,
    banner TEXT,
    source TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_services_port ON services(port_id);

CREATE TABLE IF NOT EXISTS urls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    host_id INTEGER REFERENCES hosts(id) ON DELETE SET NULL,
    url TEXT NOT NULL,
    method TEXT DEFAULT 'GET',
    status_code INTEGER,
    content_type TEXT,
    title TEXT,
    source TEXT NOT NULL,                  -- historical|crawl|discovered|httpx|manual
    is_interesting INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_urls_unique ON urls(program_id, url);
CREATE INDEX IF NOT EXISTS idx_urls_source ON urls(source);
CREATE INDEX IF NOT EXISTS idx_urls_interesting ON urls(is_interesting);

CREATE TABLE IF NOT EXISTS parameters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url_id INTEGER NOT NULL REFERENCES urls(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value TEXT,
    source TEXT NOT NULL DEFAULT 'manual',
    interesting INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_params_name ON parameters(name);
CREATE INDEX IF NOT EXISTS idx_params_url ON parameters(url_id);

CREATE TABLE IF NOT EXISTS technologies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    host_id INTEGER REFERENCES hosts(id) ON DELETE SET NULL,
    url_id INTEGER REFERENCES urls(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    version TEXT,
    source TEXT NOT NULL,                  -- whatweb|httpx|wafw00f|manual
    confidence REAL,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_tech_name ON technologies(program_id, name);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,                    -- recon|dns|http|urls|classify|params|tech|ports|scan|triage
    kind TEXT NOT NULL,                    -- passive|active
    config_json TEXT,
    status TEXT NOT NULL DEFAULT 'running',-- running|completed|failed|interrupted
    started_at TEXT,
    finished_at TEXT,
    message TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_program ON scans(program_id, name, status);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    command TEXT,
    status TEXT NOT NULL DEFAULT 'running',-- running|ok|failed|skipped
    start_time TEXT,
    end_time TEXT,
    duration_ms INTEGER,
    exit_code INTEGER,
    stdout_summary TEXT,
    stderr_summary TEXT,
    error TEXT,
    result_path TEXT,
    params_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_scan ON scan_runs(scan_id);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    template_id TEXT,
    template_name TEXT,
    severity TEXT,                          -- informational|low|medium|high|critical
    matched_url TEXT,
    host TEXT,
    endpoint TEXT,
    parameter TEXT,
    finding_type TEXT,
    fingerprint TEXT NOT NULL,
    raw_json TEXT,
    source TEXT NOT NULL DEFAULT 'nuclei',  -- nuclei|manual|other
    status TEXT NOT NULL DEFAULT 'new',     -- new|duplicate|confirmed|false_positive|needs_review|accepted_risk|reported|resolved
    references_json TEXT,
    legacy_hash TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_fp ON findings(program_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'scanner',   -- request|response|header|matched_content|screenshot|manual
    content TEXT,
    status_code INTEGER,
    headers_json TEXT,
    source TEXT,
    path TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    title TEXT,
    format TEXT NOT NULL DEFAULT 'markdown',-- markdown|html
    severity TEXT,
    impact TEXT,
    evidence_summary TEXT,
    reproduction TEXT,
    remediation TEXT,
    references_json TEXT,
    timeline TEXT,
    file_path TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_reports_program ON reports(program_id);

CREATE TABLE IF NOT EXISTS checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    state_json TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, stage)
);

CREATE TABLE IF NOT EXISTS errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER REFERENCES programs(id) ON DELETE CASCADE,
    scan_run_id INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL,
    stage TEXT,
    tool TEXT,
    message TEXT,
    traceback TEXT,
    occurred_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_errors_program ON errors(program_id);

CREATE TABLE IF NOT EXISTS migrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version INTEGER NOT NULL UNIQUE,
    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ===== v2 additions: target queue, runs, run_stages =====
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    run_id INTEGER REFERENCES runs(id) ON DELETE SET NULL,
    value TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'domain',      -- domain|subdomain|ip|cidr|url
    state TEXT NOT NULL DEFAULT 'DISCOVERED',        -- queue state
    scope_status TEXT NOT NULL DEFAULT 'unknown',    -- in_scope|out_of_scope|unknown
    scope_reason TEXT,
    meta_json TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_targets_program_state ON targets(program_id, state);
CREATE INDEX IF NOT EXISTS idx_targets_run ON targets(run_id);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    run_key TEXT NOT NULL UNIQUE,                    -- e.g. run-20260814-123456-a1b2
    mode TEXT NOT NULL DEFAULT 'batch',              -- single|batch|recon|scan
    status TEXT NOT NULL DEFAULT 'STARTED',          -- STARTED|COMPLETED|FAILED|INTERRUPTED
    targets_json TEXT,
    started_at TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_key ON runs(run_key);
CREATE INDEX IF NOT EXISTS idx_runs_program ON runs(program_id);

CREATE TABLE IF NOT EXISTS run_stages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    target_id INTEGER REFERENCES targets(id) ON DELETE SET NULL,
    stage TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'STARTED',          -- STARTED|COMPLETED|FAILED|SKIPPED|BLOCKED
    command TEXT,
    exit_code INTEGER,
    error TEXT,
    started_at TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_run_stages_run ON run_stages(run_id, stage);

-- ===== v3 additions: autonomous hunting (candidates, probes, JS, API, resume, learning) =====
CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    url_id INTEGER REFERENCES urls(id) ON DELETE SET NULL,
    target TEXT NOT NULL,
    endpoint TEXT,
    parameter TEXT,
    vuln_class TEXT NOT NULL,              -- sqli|xss|ssrf|lfi|open_redirect|cors|idor|misconfig|auth|api
    priority REAL NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0,
    reason TEXT,
    payload TEXT,
    status TEXT NOT NULL DEFAULT 'open',   -- open|testing|verified|false_positive|needs_review|low_value|skipped
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_candidates_unique
    ON candidates(program_id, target, endpoint, parameter, vuln_class);
CREATE INDEX IF NOT EXISTS idx_candidates_status ON candidates(program_id, status, priority);

CREATE TABLE IF NOT EXISTS probes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    candidate_id INTEGER REFERENCES candidates(id) ON DELETE SET NULL,
    url_id INTEGER REFERENCES urls(id) ON DELETE SET NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    url TEXT NOT NULL,
    parameter TEXT,
    payload TEXT,
    payload_category TEXT,
    baseline INTEGER NOT NULL DEFAULT 0,
    status_code INTEGER,
    length INTEGER,
    body_sha256 TEXT,
    body_excerpt TEXT,
    headers_json TEXT,
    elapsed_ms INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_probes_candidate ON probes(candidate_id);
CREATE INDEX IF NOT EXISTS idx_probes_url ON probes(url_id);

CREATE TABLE IF NOT EXISTS js_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    url_id INTEGER REFERENCES urls(id) ON DELETE SET NULL,
    url TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'crawl',
    status_code INTEGER,
    content_type TEXT,
    size INTEGER,
    body_sha256 TEXT,
    analyzed INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_js_files_unique ON js_files(program_id, url);

CREATE TABLE IF NOT EXISTS js_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    js_file_id INTEGER NOT NULL REFERENCES js_files(id) ON DELETE CASCADE,
    value TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'endpoint', -- endpoint|param|graphql|cloud|sourcemap|auth|websocket
    context TEXT,
    confidence REAL NOT NULL DEFAULT 0.5,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_js_endpoints_program ON js_endpoints(program_id);

CREATE TABLE IF NOT EXISTS js_secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    js_file_id INTEGER NOT NULL REFERENCES js_files(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    redacted TEXT NOT NULL,               -- always redacted; raw values never stored
    confidence REAL NOT NULL DEFAULT 0,
    evidence TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_js_secrets_program ON js_secrets(program_id);

CREATE TABLE IF NOT EXISTS api_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    url_id INTEGER REFERENCES urls(id) ON DELETE SET NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    path TEXT NOT NULL,
    params_json TEXT,
    content_type TEXT,
    auth_required INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'openapi', -- openapi|graphql|extracted|manual
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_api_endpoints_unique
    ON api_endpoints(program_id, method, path);

CREATE TABLE IF NOT EXISTS hunt_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    item_type TEXT NOT NULL,              -- js|wellknown|api|sqli|xss|ssrf|lfi|redirect|cors|idor|misconfig|host_probe
    item_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', -- pending|done|failed|skipped
    data_json TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, item_type, item_key)
);
CREATE INDEX IF NOT EXISTS idx_hunt_state_type ON hunt_state(program_id, item_type, status);

CREATE TABLE IF NOT EXISTS learned (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    key TEXT NOT NULL,                    -- fingerprint of endpoint + vuln class
    signal TEXT NOT NULL,                 -- false_positive|anomaly|confirmed|skip
    score REAL NOT NULL DEFAULT 0,
    count INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, key)
);
CREATE INDEX IF NOT EXISTS idx_learned_key ON learned(program_id, key);

-- ===== v4 additions: attack-surface intelligence and expert research planning =====
-- These tables are intentionally additive. They model observed relationships and
-- proposed research; they do not represent a vulnerability assertion.
CREATE TABLE IF NOT EXISTS intelligence_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    node_type TEXT NOT NULL,              -- program|asset|host|url|technology|endpoint|input|cloud|identity|workflow
    node_key TEXT NOT NULL,               -- stable canonical key within a program
    display_name TEXT,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    url_id INTEGER REFERENCES urls(id) ON DELETE SET NULL,
    data_json TEXT,
    confidence REAL NOT NULL DEFAULT 0.5,
    source TEXT NOT NULL DEFAULT 'derived',
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, node_type, node_key)
);
CREATE INDEX IF NOT EXISTS idx_intelligence_nodes_program_type
    ON intelligence_nodes(program_id, node_type);

CREATE TABLE IF NOT EXISTS intelligence_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    source_node_id INTEGER NOT NULL REFERENCES intelligence_nodes(id) ON DELETE CASCADE,
    target_node_id INTEGER NOT NULL REFERENCES intelligence_nodes(id) ON DELETE CASCADE,
    relation TEXT NOT NULL,               -- exposes|uses|resolves_to|has_input|documents|belongs_to|implements
    data_json TEXT,
    confidence REAL NOT NULL DEFAULT 0.5,
    source TEXT NOT NULL DEFAULT 'derived',
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, source_node_id, target_node_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_intelligence_edges_source
    ON intelligence_edges(program_id, source_node_id, relation);
CREATE INDEX IF NOT EXISTS idx_intelligence_edges_target
    ON intelligence_edges(program_id, target_node_id, relation);

CREATE TABLE IF NOT EXISTS endpoint_operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    url_id INTEGER REFERENCES urls(id) ON DELETE SET NULL,
    origin TEXT NOT NULL,                 -- scheme + host + optional port; never inferred across services
    method TEXT NOT NULL DEFAULT 'GET',
    path_template TEXT NOT NULL,
    operation_name TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'http', -- http|graphql|websocket|mobile
    auth_mode TEXT NOT NULL DEFAULT 'unknown', -- none|session|bearer|oauth|jwt|mTLS|unknown
    auth_required INTEGER NOT NULL DEFAULT 0,
    side_effect TEXT NOT NULL DEFAULT 'unknown', -- read|create|update|delete|auth|financial|privilege|unknown
    sensitivity TEXT NOT NULL DEFAULT 'unknown', -- public|user_data|tenant_data|admin|financial|unknown
    schema_json TEXT,
    source TEXT NOT NULL DEFAULT 'derived',
    confidence REAL NOT NULL DEFAULT 0.5,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, origin, method, path_template, operation_name)
);
CREATE INDEX IF NOT EXISTS idx_endpoint_operations_program_origin
    ON endpoint_operations(program_id, origin, auth_required);

CREATE TABLE IF NOT EXISTS endpoint_inputs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id INTEGER NOT NULL REFERENCES endpoint_operations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT 'query', -- query|path|header|cookie|json|form|graphql_variable|unknown
    data_type TEXT,
    required INTEGER NOT NULL DEFAULT 0,
    object_type TEXT,
    sensitivity TEXT NOT NULL DEFAULT 'unknown',
    constraints_json TEXT,
    source TEXT NOT NULL DEFAULT 'derived',
    confidence REAL NOT NULL DEFAULT 0.5,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(operation_id, name, location)
);
CREATE INDEX IF NOT EXISTS idx_endpoint_inputs_operation ON endpoint_inputs(operation_id);

CREATE TABLE IF NOT EXISTS identity_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'unknown',
    tenant TEXT,
    credential_ref TEXT,                  -- reference to operator-controlled secret source; never secret material
    allowed_actions_json TEXT,
    source TEXT NOT NULL DEFAULT 'config',
    active INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, name)
);
CREATE INDEX IF NOT EXISTS idx_identity_profiles_program ON identity_profiles(program_id, active);

CREATE TABLE IF NOT EXISTS resource_bindings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    identity_profile_id INTEGER REFERENCES identity_profiles(id) ON DELETE SET NULL,
    object_type TEXT NOT NULL,
    reference_key TEXT NOT NULL,          -- opaque operator-supplied reference, not a credential or response body
    ownership TEXT NOT NULL DEFAULT 'unknown', -- owner|peer|shared|tenant_admin|unknown
    source TEXT NOT NULL DEFAULT 'config',
    meta_json TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, identity_profile_id, object_type, reference_key)
);
CREATE INDEX IF NOT EXISTS idx_resource_bindings_program ON resource_bindings(program_id, object_type);

CREATE TABLE IF NOT EXISTS access_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    operation_id INTEGER REFERENCES endpoint_operations(id) ON DELETE SET NULL,
    subject_profile_id INTEGER REFERENCES identity_profiles(id) ON DELETE SET NULL,
    object_binding_id INTEGER REFERENCES resource_bindings(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,                -- allowed|denied|not_found|inconclusive|error
    response_signature TEXT,
    evidence_id INTEGER REFERENCES evidence(id) ON DELETE SET NULL,
    notes TEXT,
    observed_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_access_observations_operation ON access_observations(program_id, operation_id);

CREATE TABLE IF NOT EXISTS workflows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    service_origin TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    source TEXT NOT NULL DEFAULT 'derived',
    confidence REAL NOT NULL DEFAULT 0.5,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, service_origin, name)
);

CREATE TABLE IF NOT EXISTS workflow_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id INTEGER NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    operation_id INTEGER REFERENCES endpoint_operations(id) ON DELETE SET NULL,
    step_key TEXT NOT NULL,
    ordinal INTEGER NOT NULL DEFAULT 0,
    state_before TEXT,
    state_after TEXT,
    side_effect TEXT NOT NULL DEFAULT 'unknown',
    source TEXT NOT NULL DEFAULT 'derived',
    UNIQUE(workflow_id, step_key)
);
CREATE INDEX IF NOT EXISTS idx_workflow_steps_workflow ON workflow_steps(workflow_id, ordinal);

CREATE TABLE IF NOT EXISTS workflow_invariants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id INTEGER NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    invariant_key TEXT NOT NULL,
    description TEXT NOT NULL,
    risk_area TEXT NOT NULL,              -- race|state|payment|coupon|quantity|privilege
    confidence REAL NOT NULL DEFAULT 0.5,
    source TEXT NOT NULL DEFAULT 'derived',
    status TEXT NOT NULL DEFAULT 'proposed', -- proposed|approved|tested|invalid
    UNIQUE(workflow_id, invariant_key)
);

CREATE TABLE IF NOT EXISTS research_hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    node_id INTEGER REFERENCES intelligence_nodes(id) ON DELETE SET NULL,
    operation_id INTEGER REFERENCES endpoint_operations(id) ON DELETE SET NULL,
    workflow_id INTEGER REFERENCES workflows(id) ON DELETE SET NULL,
    category TEXT NOT NULL,               -- authorization|authentication|api|business_logic|injection|cloud|configuration
    title TEXT NOT NULL,
    observation TEXT NOT NULL,
    reasoning TEXT NOT NULL,
    risk_hypothesis TEXT NOT NULL,
    affected_assets_json TEXT,
    likelihood REAL NOT NULL DEFAULT 0,
    impact REAL NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0,
    priority REAL NOT NULL DEFAULT 0,
    recommended_direction TEXT NOT NULL,
    required_authorization TEXT NOT NULL DEFAULT 'scope_only',
    status TEXT NOT NULL DEFAULT 'open',  -- open|planned|testing|validated|rejected|deferred
    source TEXT NOT NULL DEFAULT 'heuristic',
    dedup_key TEXT NOT NULL,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(program_id, dedup_key)
);
CREATE INDEX IF NOT EXISTS idx_research_hypotheses_priority
    ON research_hypotheses(program_id, status, priority DESC);

CREATE TABLE IF NOT EXISTS research_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    hypothesis_id INTEGER REFERENCES research_hypotheses(id) ON DELETE SET NULL,
    candidate_id INTEGER REFERENCES candidates(id) ON DELETE SET NULL,
    operation_id INTEGER REFERENCES endpoint_operations(id) ON DELETE SET NULL,
    attempt_type TEXT NOT NULL,
    outcome TEXT NOT NULL,                -- planned|inconclusive|negative|positive|blocked|error
    notes TEXT,
    evidence_id INTEGER REFERENCES evidence(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_research_attempts_hypothesis ON research_attempts(hypothesis_id, created_at);

CREATE TABLE IF NOT EXISTS finding_candidate_links (
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
    PRIMARY KEY(finding_id, candidate_id)
);

CREATE TABLE IF NOT EXISTS finding_probe_links (
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    probe_id INTEGER NOT NULL REFERENCES probes(id) ON DELETE CASCADE,
    PRIMARY KEY(finding_id, probe_id)
);

CREATE TABLE IF NOT EXISTS finding_hypothesis_links (
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    hypothesis_id INTEGER NOT NULL REFERENCES research_hypotheses(id) ON DELETE CASCADE,
    PRIMARY KEY(finding_id, hypothesis_id)
);

CREATE TABLE IF NOT EXISTS report_drafts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    platform TEXT NOT NULL DEFAULT 'generic', -- generic|hackerone|bugcrowd
    title TEXT,
    description TEXT,
    impact TEXT,
    reproduction TEXT,
    remediation TEXT,
    evidence_summary TEXT,
    status TEXT NOT NULL DEFAULT 'draft',
    generated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(finding_id, platform)
);

-- ===== v5 additions: v2 audit bus + target valuation =====
-- The events table is the append-only audit log for the v2 research loop:
-- every hypothesis, gate decision, plan outcome, and recalibration is recorded
-- here with its provenance. Rows are never updated or deleted by the framework.
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seq INTEGER NOT NULL UNIQUE,          -- global monotonically increasing order
    occurred_at TEXT NOT NULL DEFAULT (datetime('now')),
    actor TEXT NOT NULL DEFAULT 'system', -- operator|system|planner|verifier|learner|engine
    kind TEXT NOT NULL,                   -- stage_start|plan_approved|payout_updated|portfolio_scored|...
    ref_type TEXT,                        -- hypothesis|plan|finding|program|asset|stage|...
    ref_id INTEGER,
    program_id INTEGER REFERENCES programs(id) ON DELETE CASCADE,
    data_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
CREATE INDEX IF NOT EXISTS idx_events_program ON events(program_id);

-- Operator-supplied program economics and reputation history. payout_json holds
-- a validated tier map like {"critical": 5000, "high": 2000, ...}; the counts
-- are updated from real submission outcomes. Never stores credentials.
CREATE TABLE IF NOT EXISTS program_meta (
    program_id INTEGER PRIMARY KEY REFERENCES programs(id) ON DELETE CASCADE,
    payout_json TEXT NOT NULL DEFAULT '{}',
    disclosure TEXT NOT NULL DEFAULT 'unknown', -- public|private|unknown
    program_notes TEXT,
    submitted_count INTEGER NOT NULL DEFAULT 0,
    accepted_count INTEGER NOT NULL DEFAULT 0,
    payout_synced_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Versioned snapshots of the per-program expected-value model. Each
-- `hunt portfolio` run appends a row; the latest row per program is the
-- current estimate and the history is the calibration audit trail.
CREATE TABLE IF NOT EXISTS program_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    scored_at TEXT NOT NULL DEFAULT (datetime('now')),
    ev_per_hour REAL NOT NULL,
    finding_rate REAL NOT NULL DEFAULT 0,
    acceptance_rate REAL NOT NULL DEFAULT 0,
    expected_payout REAL NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0,
    score_json TEXT,
    source TEXT NOT NULL DEFAULT 'heuristic'
);
CREATE INDEX IF NOT EXISTS idx_program_scores_program ON program_scores(program_id, scored_at);
