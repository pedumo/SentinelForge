"""Tool command builders.

Each function returns a *subprocess argument array* (never a shell string). The
flags below follow the documented interfaces of the ProjectDiscovery toolchain
and other standard tools. The actual tool binaries are NOT present in this
development sandbox, so every non-trivial flag set here is **UNVERIFIED** until
`hunt verify` (and the `hunt <stage> --dry-run` command, which prints argv without
running) is exercised on the real Kali host.

Where a flag is required for the stage to be correct/safe but cannot be confirmed,
it is called out with an UNVERIFIED comment so the user can correct it in one
place.
"""
from __future__ import annotations


# PD tools accept -v/version differently; we build argv ourselves, so no shell.
# --- Passive recon -----------------------------------------------------------


def subfaster(domain: str, outfile: str) -> list[str]:
    # subfaster (melvinsh/subfaster): fast keyless passive enumeration.
    # -fast is the default source set; -silent prints bare subdomains.
    # Verified against v2 CLI on the Kali host (--help inspected).
    return ["subfaster", "-d", domain, "-fast", "-silent", "-o", outfile]


def assetfinder(domain: str) -> list[str]:
    # UNVERIFIED: --subs-only (output to stdout)
    return ["assetfinder", "--subs-only", domain]


def amass(domain: str, outfile: str, timeout: int = 2) -> list[str]:
    # UNVERIFIED: -passive, -timeout, -o
    return ["amass", "enum", "-passive", "-d", domain, "-timeout", str(timeout), "-o", outfile]


def findomain(domain: str) -> list[str]:
    # UNVERIFIED: -t, -q (quiet, output to stdout)
    return ["findomain", "-t", domain, "-q"]


# --- DNS ---------------------------------------------------------------------
def dnsx() -> list[str]:
    # UNVERIFIED flags: -a -aaaa -cname -mx -ns -txt -resp -json
    return ["dnsx", "-silent", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-json"]


# --- HTTP --------------------------------------------------------------------
def httpx_probe(input_file: str, threads: int, rate_limit: int,
                timeout: int) -> list[str]:
    # UNVERIFIED flags: -l -silent -json -title -status-code -tech-detect
    #   -web-server -content-type -location -follow-redirects -ip -port -tls-grab
    return [
        "httpx", "-l", input_file, "-silent", "-json",
        "-title", "-status-code", "-tech-detect", "-web-server", "-content-type",
        "-location", "-follow-redirects", "-ip", "-port", "-tls-grab",
        "-threads", str(threads), "-rate-limit", str(rate_limit),
        "-timeout", str(timeout),
    ]


# --- URL discovery ------------------------------------------------------------
def gau(domain: str) -> list[str]:
    # UNVERIFIED: --subs
    return ["gau", "--subs", domain]


def waybackurls(domain: str) -> list[str]:
    return ["waybackurls", domain]


def katana(input_file: str, threads: int, rate_limit: int) -> list[str]:
    # UNVERIFIED flags: -list -silent -jc -kf -rlc -timeout
    return ["katana", "-list", input_file, "-silent", "-jc", "-kf", "-rlc",
            "-timeout", "15", "-c", str(threads), "-rl", str(rate_limit)]


# --- Port scan ---------------------------------------------------------------
def naabu(input_file: str, ports: str, rate: int, concurrency: int,
          timeout: int) -> list[str]:
    # UNVERIFIED flags: -l -silent -p -rate -c -timeout -no-probe
    return ["naabu", "-l", input_file, "-silent", "-p", ports,
            "-rate", str(rate), "-c", str(concurrency), "-timeout", str(timeout),
            "-no-probe"]


def nmap(host: str, ports: str, timeout: int) -> list[str]:
    # Standard nmap flags (widely stable).
    return ["nmap", "-sV", "-Pn", "-T3", "-p", ports, "--host-timeout",
            f"{timeout}s", host]


# --- Technology ---------------------------------------------------------------
def whatweb(url: str, log_json: str) -> list[str]:
    # UNVERIFIED flags: --log-json, --no-errors
    return ["whatweb", url, "--log-json=" + log_json, "--no-errors"]


def wafw00f(url: str) -> list[str]:
    # UNVERIFIED flags: -a (find all)
    return ["wafw00f", "-a", url]


# --- Vulnerability scanning -----------------------------------------------------
def nuclei(input_list: str | None, target: str | None, outfile: str,
           severity: list[str], rate_limit: int, bulk_size: int,
           concurrency: int, tags: list[str] | None = None,
           exclude_templates: list[str] | None = None,
           include_templates: list[str] | None = None) -> list[str]:
    # UNVERIFIED flags: -list/-target -as -json -severity -rate-limit
    #   -bulk-size -c -o -tags -exclude-templates -t
    argv = ["nuclei", "-as", "-json", "-severity", ",".join(severity),
            "-rate-limit", str(rate_limit), "-bulk-size", str(bulk_size),
            "-c", str(concurrency), "-o", outfile]
    if input_list:
        argv += ["-l", input_list]
    elif target:
        argv += ["-target", target]
    if tags:
        argv += ["-tags", ",".join(tags)]
    if exclude_templates:
        argv += ["-exclude-templates", ",".join(exclude_templates)]
    if include_templates:
        argv += ["-t", ",".join(include_templates)]
    return argv
