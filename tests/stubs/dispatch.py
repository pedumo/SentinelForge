#!/usr/bin/env python3
"""Stub dispatcher simulating ProjectDiscovery-style CLI tools for integration
tests. The framework invokes each tool by name (a symlink to this script); the
real tool name is read from argv[0]. Outputs are deterministic fixtures so the
pipeline logic (normalization, dedup, scope filtering, parsing) can be verified
without the real binaries installed.

This is TEST-ONLY infrastructure, never used against real targets.
"""
import json
import os
import sys

ROOT = "example.com"


def tool_name():
    return os.path.basename(sys.argv[0])


def emit_stubs(fh, *hosts):
    fh.write("\n".join(hosts))
    fh.write("\n")


def run():
    name = tool_name()
    args = sys.argv[1:]

    if name == "subfaster":
        out = args[args.index("-o") + 1] if "-o" in args else None
        hosts = ["www.example.com", "api.example.com", "admin.example.com",
                 "cdn.example.com", "vpn.example.com", "127.0.0.1",
                 "out-of-scope.example.org"]
        text = "\n".join(hosts) + "\n"
        if out:
            with open(out, "w") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0

    if name == "subfinder":
        out = args[args.index("-o") + 1] if "-o" in args else None
        hosts = ["www.example.com", "api.example.com", "admin.example.com",
                 "vpn.example.com", "127.0.0.1", "out-of-scope.example.org"]
        text = "\n".join(hosts) + "\n"
        if out:
            with open(out, "w") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0

    if name == "assetfinder":
        sys.stdout.write("www.example.com\ncdn.example.com\napi.example.com\n")
        return 0

    if name == "amass":
        out = args[args.index("-o") + 1]
        with open(out, "w") as f:
            f.write("old.example.com\napi.example.com\n")
        return 0

    if name == "findomain":
        sys.stdout.write("dev.example.com\napi.example.com\n")
        return 0

    if name == "dnsx":
        hosts = [l.strip() for l in sys.stdin if l.strip()]
        for h in hosts:
            rec = {"host": h, "a": ["93.184.216.34"], "type": "A"}
            sys.stdout.write(json.dumps(rec) + "\n")
            sys.stdout.write(json.dumps({"host": h, "txt": ["v=spf1 -all"], "type": "TXT"}) + "\n")
        return 0

    if name == "httpx":
        infile = args[args.index("-l") + 1] if "-l" in args else None
        hosts = open(infile).read().splitlines() if infile else [args[0]]
        for h in hosts:
            sys.stdout.write(json.dumps({
                "url": f"https://{h}/", "status-code": 200,
                "title": "Stub Title", "content-type": "text/html",
                "webserver": "nginx", "tech": ["React", "nginx"],
                "ip": "93.184.216.34", "port": 443,
            }) + "\n")
        return 0

    if name == "gau":
        sys.stdout.write(
            "https://example.com/api/login?token=abc\n"
            "https://api.example.com/v1/users?id=1\n"
            "https://example.com/download?file=report.pdf\n"
        )
        return 0

    if name == "waybackurls":
        sys.stdout.write("https://example.com/admin/config\nhttps://example.com/old.php\n")
        return 0

    if name == "katana":
        sys.stdout.write("https://api.example.com/graphql\nhttps://example.com/upload\n")
        return 0

    if name == "nuclei":
        out = args[args.index("-o") + 1] if "-o" in args else None
        findings = [
            {"template-id": "CVE-2024-0001", "matched-at": "https://api.example.com/v1/users?id=1",
             "host": "api.example.com", "type": "cve",
             "info": {"name": "SQL Injection Test", "severity": "high",
                      "reference": ["https://cve.mitre.org/"]},
             "response": "matched SQL error"},
            {"template-id": "CVE-2024-0001", "matched-at": "https://api.example.com/v1/users?id=1",
             "host": "api.example.com", "type": "cve",
             "info": {"name": "SQL Injection Test", "severity": "high",
                      "reference": ["https://cve.mitre.org/"]},
             "response": "matched SQL error"},  # duplicate on purpose
            {"template-id": "TECH-DETECT", "matched-at": "https://example.com/",
             "host": "example.com", "type": "http",
             "info": {"name": "Technology", "severity": "info"}},
            {"template-id": "X", "matched-at": "https://127.0.0.1/",
             "host": "127.0.0.1", "type": "http",
             "info": {"name": "Out of scope", "severity": "high"}},
        ]
        text = "\n".join(json.dumps(f) for f in findings) + "\n"
        if out:
            with open(out, "w") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0

    if name == "naabu":
        sys.stdout.write("api.example.com:443\napi.example.com:8443\n127.0.0.1:22\n")
        return 0

    if name == "whatweb":
        log = None
        for a in args:
            if a.startswith("--log-json="):
                log = a.split("=", 1)[1]
        payload = [{"target": "https://api.example.com/",
                    "plugins": {"nginx": {"version": ["1.18.0"], "confidence": 100}}}]
        text = json.dumps(payload)
        if log:
            with open(log, "w") as f:
                f.write(text + "\n")
        else:
            sys.stdout.write(text + "\n")
        return 0

    if name == "wafw00f":
        sys.stdout.write("The site example.com is behind a WAF: Cloudflare\n")
        return 0

    if name == "nmap":
        sys.stdout.write("PORT      STATE SERVICE\n443/tcp   open  https\n8443/tcp  open  https-alt\n")
        return 0

    # unknown / unhandled tool
    sys.stderr.write(f"stub tool {name} not implemented\n")
    return 2


if __name__ == "__main__":
    sys.exit(run())
