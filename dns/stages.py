"""DNS stage: resolve in-scope subdomains with dnsx and store records.

The dnsx JSON schema varies across versions, so parsing is defensive: we pull any
recognized record-type fields and skip gracefully if the format differs.
"""
from __future__ import annotations

import json

from core.context import Context
from tools import adapters

# Mapping of dnsx JSON keys -> record type. Values may be a string, list, or object.
_RECORD_FIELDS = {
    "a": "A", "aaaa": "AAAA", "cname": "CNAME", "mx": "MX", "ns": "NS",
    "txt": "TXT", "soa": "SOA", "ptr": "PTR", "srv": "SRV", "caa": "CAA",
}


def dns_stage(ctx: Context) -> str:
    if not ctx.has("dnsx"):
        raise RuntimeError("dnsx not installed; DNS stage disabled")
    engine = ctx.ensure_engine()
    subs = ctx.repo.list_subdomains(ctx.program_id)
    # only in-scope subdomains, and only those we can attribute to the program root
    targets = [s["fqdn"] for s in subs if engine.is_in_scope(s["fqdn"])]
    if not targets:
        ctx.logger.info("dns_no_targets", program=ctx.program_name)
        return "dns_no_targets"

    scan_id = ctx.repo.start_scan(ctx.program_id, "dns", "passive",
                                  {"records": ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]})
    argv = adapters.dnsx()
    if ctx.guard_dry_run("dns", argv):
        return "dry_run"
    run_id = ctx.repo.start_run(scan_id, "dnsx", " ".join(argv))
    res = ctx.runner.run(argv, input_text="\n".join(targets),
                         timeout=ctx.config.timeouts["dns"])
    parsed = _parse_dnsx(res.stdout)
    stored = 0
    for fqdn, records in parsed.items():
        sub = ctx.repo.upsert_subdomain(ctx.program_id, fqdn, "dnsx",
                                        resolution_status="resolved" if records else "nxdomain")
        for rtype, values in records.items():
            for v in values:
                ctx.repo.add_dns_record(sub, rtype, v, source="dnsx")
                stored += 1
    ctx.repo.finish_run(run_id, "ok" if res.ok else "failed", res.returncode,
                        res.duration_ms, res.stdout_summary(), res.stderr_summary(),
                        res.error)
    ctx.repo.finish_scan(scan_id, "completed" if res.ok else "failed",
                         f"stored {stored} records across {len(parsed)} hosts")
    if not res.ok:
        raise RuntimeError(f"dnsx failed (rc={res.returncode}): {res.stderr_summary()}")
    return f"dns_complete:{stored}"


def _parse_dnsx(stdout: str) -> dict[str, dict[str, list[str]]]:
    result: dict[str, dict[str, list[str]]] = {}
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            # Non-JSON fallback: "host [type] value" style
            _parse_text_line(line, result)
            continue
        host = obj.get("host") or obj.get("name") or obj.get("domain") or ""
        if not host:
            continue
        host = host.rstrip(".").lower()
        rec = result.setdefault(host, {})
        for key, rtype in _RECORD_FIELDS.items():
            val = obj.get(key)
            if val is None:
                continue
            vals = _extract_values(val)
            if vals:
                rec.setdefault(rtype, []).extend(vals)
    # dedupe within record type
    for host in result:
        for rtype in result[host]:
            result[host][rtype] = list(dict.fromkeys(result[host][rtype]))
    return result


def _extract_values(val) -> list[str]:
    if isinstance(val, str):
        return [val] if val else []
    if isinstance(val, list):
        out = []
        for v in val:
            if isinstance(v, dict):
                out.extend(_extract_values(v))
            elif isinstance(v, str):
                out.append(v)
        return out
    if isinstance(val, dict):
        out = []
        for k, v in val.items():
            if k in ("value", "host", "name", "record", "data") and isinstance(v, str):
                out.append(v)
            elif isinstance(v, (dict, list)):
                out.extend(_extract_values(v))
        return out
    return []


def _parse_text_line(line: str, result: dict):
    # e.g. "example.com [A] 1.2.3.4" or "example.com A 1.2.3.4"
    import re
    m = re.match(r"^([^\s\[\]]+)\s*\[?([A-Z]+)\]?\s+(.+)$", line)
    if not m:
        return
    host = m.group(1).rstrip(".").lower()
    rtype = m.group(2)
    if rtype in _RECORD_FIELDS.values():
        result.setdefault(host, {}).setdefault(rtype, []).append(m.group(3).strip())
