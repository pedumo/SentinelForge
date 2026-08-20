# CONFIGURATION

Configuration lives in YAML (default `~/.hunt/config.yaml`). Run
`hunt init` to generate it, or copy `configs/config.example.yaml`.

## Reference

```yaml
database:
  path: ~/.hunt/hunt.db          # SQLite database location

output_dir: ~/.hunt/out          # working files + reports

logging:
  level: INFO                    # DEBUG | INFO | WARNING | ERROR
  json_file: ~/.hunt/hunt.log    # structured JSON log
  redact_secrets: true           # scrub secrets from all logs

timeouts:
  subprocess: 600                # default tool subprocess timeout (s)
  http: 15
  dns: 10
  port_scan: 300

rate:                            # rate limits (safe, configurable ceilings)
  http_requests_per_second: 10
  port_scan_packets_per_second: 1000
  dns_queries_per_second: 20

concurrency:
  http_threads: 20
  dns_threads: 10
  port_scan_workers: 20

tools:
  enabled: [...]                 # which tools to discover/enable
  path_prefix: ""                # optional dir prefix for tool binaries

nuclei:
  severity: [low, medium, high, critical]
  include_templates: []
  exclude_templates: []
  tags: []
  rate_limit: 150
  bulk_size: 25
  concurrency: 50

ports:
  default_profile: top-1000
  profiles:                      # named port sets
    top-100: "..."
    top-1000: "..."
    all: "1-65535"

safety:
  max_scope_rules_per_program: 1000
  refuse_unknown_targets: true
```

## Environment overrides

Environment variables override config values (and are coerced to the correct type):

| Variable | Config key |
|----------|-----------|
| `HUNT_DB` | `database.path` |
| `HUNT_OUTPUT_DIR` | `output_dir` |
| `HUNT_LOG_LEVEL` | `logging.level` |
| `HUNT_LOG_FILE` | `logging.json_file` |
| `HUNT_HTTP_RPS` | `rate.http_requests_per_second` |
| `HUNT_PORT_RATE` | `rate.port_scan_packets_per_second` |
| `HUNT_HTTP_THREADS` | `concurrency.http_threads` |
| `HUNT_TOOL_PREFIX` | `tools.path_prefix` |

Example:

```bash
export HUNT_DB=/data/hunt/hunt.db
export HUNT_HTTP_THREADS=40
```

## Scope configuration

Scope is configured **per program** via the CLI (it is stored in the database,
not the YAML file):

```bash
hunt scope add --program example.com --type domain example.com
hunt scope add --program example.com --type subdomain --exclude vpn.example.com
hunt scope add --program example.com --type cidr 10.0.0.0/8
hunt scope show --program example.com
```

Rule types: `domain` (apex + all subdomains), `wildcard` (`*.example.com`,
subdomains only), `subdomain` (host + deeper subdomains), `ip`, `cidr`,
`iprange` (`a-b`), `url` (path-prefix match). `--exclude` marks a rule as an
exclusion; exclusions override inclusions and cascade to deeper subdomains.

> A value that matches **no** include rule is classified `unknown` (not
> authorized) even if it is not explicitly excluded. Active testing is refused for
> anything that is not explicitly in scope.
