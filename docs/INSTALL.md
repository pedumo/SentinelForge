# INSTALL

## Requirements

- **Python 3.10+** (developed and tested on 3.13)
- Python stdlib modules: `sqlite3`, `argparse`, `json`, `subprocess`, `concurrent` …
- Third-party: **PyYAML** (`pip install pyyaml`)

No other Python dependencies are required. External security tools are optional:
each is detected at runtime and its stage is disabled if missing.

## 1. Install the framework

```bash
cd hunt
pip install -r requirements.txt        # PyYAML
chmod +x bin/hunt
./bin/hunt --help
```

You can also place `bin/hunt` on your `PATH`, or run `python3 main.py ...`.

## 2. Initialize

```bash
python3 bin/hunt init
```

This writes `~/.hunt/config.yaml` and creates the SQLite database
`~/.hunt/hunt.db` (schema v1). Both paths are configurable via
[CONFIGURATION.md](CONFIGURATION.md).

## 3. External tools

Hunt uses whichever of these are installed. **Any tool that is not installed is
simply skipped** — you do not need all of them to get value.

| Stage | Tool(s) | Purpose |
|-------|---------|---------|
| recon | subfaster, assetfinder, amass, findomain | passive subdomain discovery |
| dns   | dnsx | DNS record resolution |
| http  | httpx (ProjectDiscovery) | HTTP fingerprinting / metadata |
| urls  | gau, waybackurls, katana | historical + crawl URL discovery |
| tech  | whatweb, wafw00f | technology / WAF detection |
| ports | naabu (or nmap) | port/service discovery (ACTIVE) |
| scan  | nuclei | vulnerability detection (ACTIVE) |

### Verify what you have

```bash
python3 bin/hunt verify
```

The verify command reports each tool, whether it was found, and its detected
version. Missing tools are listed and their stages disabled.

> **Flag verification.** The exact command-line flags for the external tools are
> not hard-verified in the development sandbox (those binaries are not present).
> Before relying on a stage on your Kali host:
> 1. run `python3 bin/hunt verify` to confirm installation, and
> 2. run `python3 bin/hunt <stage> --dry-run` to print the exact argv that would
>    be executed, and
> 3. adjust the builders in `tools/adapters.py` if your tool version differs.
>
> See ARCHITECTURE.md → Verification for the canonical procedure.

### Tool path prefix

If your tools live outside `PATH` (e.g. `~/go/bin`), set `tools.path_prefix` in
the config or `HUNT_TOOL_PREFIX` env var:

```bash
export HUNT_TOOL_PREFIX=$HOME/go/bin
```

## 4. Run tests (optional but recommended)

```bash
python3 -m pytest tests/ -q
```

The suite runs offline: it uses stub tool binaries (in `tests/stubs/`) and a
localhost HTTP server, so it never contacts the network or real targets.
