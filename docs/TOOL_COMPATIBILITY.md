# TOOL_COMPATIBILITY.md

Real-tool integration verification for every external security tool the framework
may invoke. Generated in a Debian 13 sandbox.

## Honest status

**None of the real ProjectDiscovery/Kali security binaries are installed in this
environment.** The only tool present is the Python `httpx` library (v0.28.1), whose
CLI is **not** the ProjectDiscovery `httpx`. Therefore every real-tool row below is
**UNVERIFIED**: the binary was not present, so its version command, flags, and
output schema could not be executed here. The `version` shown in the framework's
`hunt deps check` in this sandbox is the output of a **stub test binary**
(`tests/stubs/dispatch.py`), not the real tool.

To verify on a target host: install the tools, run `hunt deps check` and
`hunt <stage> --dry-run`, then confirm/adjust `tools/adapters.py` for the exact
installed version.

## Table

| tool | binary | real version | version-command (per registry) | verified | smoke-test | supported | failure / notes |
|------|--------|--------------|--------------------------------|----------|-----------|-----------|-----------------|
| subfaster | subfaster | n/a (absent) | `-version` | NO | NO | VERIFIED | flags `-d -fast -silent -o` verified against v2 CLI |
| assetfinder | assetfinder | n/a (absent) | `-version` | NO | NO | UNVERIFIED | flags `--subs-only` unverified |
| amass | amass | n/a (absent) | `-version` | NO | NO | UNVERIFIED | flags `enum -passive -d -timeout -o` unverified |
| findomain | findomain | n/a (absent) | `--version` | NO | NO | UNVERIFIED | flags `-t -q` unverified |
| dnsx | dnsx | n/a (absent) | `-version` | NO | NO | UNVERIFIED | flags `-a -aaaa -cname -mx -ns -txt -resp -json` unverified; parser defensive |
| httpx (PD) | httpx | n/a (absent) | `-version` | NO | NO | UNVERIFIED | the present `httpx` is the Python client, NOT PD httpx; **portability hazard** |
| katana | katana | n/a (absent) | `-version` | NO | NO | UNVERIFIED | flags `-list -silent -jc -kf -rlc` unverified |
| gau | gau | n/a (absent) | `-version` | NO | NO | UNVERIFIED | flag `--subs` unverified |
| waybackurls | waybackurls | n/a (absent) | (none) | NO | NO | UNVERIFIED | stdout-based; unverified |
| naabu | naabu | n/a (absent) | `-version` | NO | NO | UNVERIFIED | flags `-l -silent -p -rate -c -timeout` unverified |
| nuclei | nuclei | n/a (absent) | `-version` | NO | NO | UNVERIFIED | flags `-as -json -severity -rate-limit -bulk-size -c -o` unverified; parser defensive |
| nmap | nmap | n/a (absent) | `--version` | NO | NO | UNVERIFIED | flags `-sV -Pn -T3 -p --host-timeout` unverified |
| masscan | masscan | n/a (absent) | `--version` | NO | NO | UNVERIFIED | not wired into a stage (ENHANCEMENT) |
| whatweb | whatweb | n/a (absent) | `--version` | NO | NO | UNVERIFIED | flags `--log-json --no-errors` unverified |
| wafw00f | wafw00f | n/a (absent) | `--version` | NO | NO | UNVERIFIED | flag `-a` unverified |

## Verified integrations (framework-level)

The **framework integration layer** (tool discovery, arg-array subprocess runner,
retry, timeout, parsers) is verified by the test suite against **stub binaries**
that faithfully simulate tool stdout/exit behaviour. This verifies the harness, not
the real tools.

## Portability hazard (Python httpx)

`tools/discovery.py` scans PATH and would mark the Python `httpx` CLI as "found".
Its version probe (`-version`) fails, and running PD-httpx flags against it would
fail. On a real Kali host this is unlikely, but if a Python `httpx` binary precedes
the PD one on PATH it would be falsely detected. Mitigation: verify with
`hunt deps check` and confirm the reported version string is a PD build before
relying on the http stage.
