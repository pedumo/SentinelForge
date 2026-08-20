"""Thin repository over the SQLite schema.

Keeps SQL in one place. Methods are small and idempotent so they can be called
repeatedly (stages are resumable).
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from .connection import transact


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Repository:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    # ---------- programs ----------
    def get_or_create_program(self, name: str, root_domain: str | None = None,
                              description: str | None = None) -> int:
        row = self.conn.execute("SELECT id FROM programs WHERE name=?", (name,)).fetchone()
        if row:
            return row["id"]
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO programs(name, root_domain, description) VALUES (?,?,?)",
                (name, root_domain, description),
            )
            return cur.lastrowid

    def get_program(self, program_id: int | None = None, name: str | None = None):
        if program_id is not None:
            return self.conn.execute("SELECT * FROM programs WHERE id=?", (program_id,)).fetchone()
        if name:
            return self.conn.execute("SELECT * FROM programs WHERE name=?", (name,)).fetchone()
        return None

    def list_programs(self):
        return self.conn.execute("SELECT * FROM programs ORDER BY name").fetchall()

    def set_active_authorization(self, program_id: int, value: bool) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE programs SET active_testing_authorized=?, updated_at=? WHERE id=?",
                (1 if value else 0, _now(), program_id),
            )

    # ---------- scope ----------
    def add_scope_rule(self, program_id: int, rule_type: str, pattern: str,
                       excluded: bool = False, note: str | None = None) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO scope_rules(program_id, rule_type, pattern, excluded, note) "
                "VALUES (?,?,?,?,?)",
                (program_id, rule_type, pattern, 1 if excluded else 0, note),
            )
            return cur.lastrowid

    def list_scope_rules(self, program_id: int):
        return self.conn.execute(
            "SELECT * FROM scope_rules WHERE program_id=? AND enabled=1 ORDER BY excluded, id",
            (program_id,),
        ).fetchall()

    def delete_scope_rule(self, rule_id: int) -> None:
        with transact(self.conn):
            self.conn.execute("DELETE FROM scope_rules WHERE id=?", (rule_id,))

    # ---------- assets ----------
    def upsert_asset(self, program_id: int, value: str, asset_type: str,
                     source: str, status: str = "unknown") -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM assets WHERE program_id=? AND asset_type=? AND value=?",
                (program_id, asset_type, value),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE assets SET last_seen=?, source=? WHERE id=?",
                    (_now(), source, row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO assets(program_id, value, asset_type, status, source) "
                "VALUES (?,?,?,?,?)",
                (program_id, value, asset_type, status, source),
            )
            return cur.lastrowid

    def update_asset_status(self, asset_id: int, status: str) -> None:
        with transact(self.conn):
            self.conn.execute("UPDATE assets SET status=? WHERE id=?", (status, asset_id))

    def authorize_asset_active(self, asset_id: int) -> None:
        with transact(self.conn):
            self.conn.execute("UPDATE assets SET active_authorized=1 WHERE id=?", (asset_id,))

    def list_assets(self, program_id: int, asset_type: str | None = None,
                    status: str | None = None):
        q = "SELECT * FROM assets WHERE program_id=?"
        args = [program_id]
        if asset_type:
            q += " AND asset_type=?"
            args.append(asset_type)
        if status:
            q += " AND status=?"
            args.append(status)
        q += " ORDER BY value"
        return self.conn.execute(q, args).fetchall()

    # ---------- subdomains / dns ----------
    def upsert_subdomain(self, program_id: int, fqdn: str, source: str,
                         parent_domain: str | None = None,
                         resolution_status: str | None = None) -> int:
        asset_id = self.upsert_asset(program_id, fqdn, "subdomain", source,
                                     status="unknown")
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM subdomains WHERE program_id=? AND fqdn=?",
                (program_id, fqdn),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE subdomains SET last_seen=?, source=? WHERE id=?",
                    (_now(), source, row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO subdomains(asset_id, program_id, fqdn, parent_domain, source, resolution_status) "
                "VALUES (?,?,?,?,?,?)",
                (asset_id, program_id, fqdn, parent_domain, source, resolution_status),
            )
            return cur.lastrowid

    def list_subdomains(self, program_id: int):
        return self.conn.execute(
            "SELECT * FROM subdomains WHERE program_id=? ORDER BY fqdn", (program_id,)
        ).fetchall()

    def add_dns_record(self, subdomain_id: int, record_type: str, value: str,
                       ttl: int | None = None, source: str = "dnsx") -> None:
        with transact(self.conn):
            exists = self.conn.execute(
                "SELECT id FROM dns_records WHERE subdomain_id=? AND record_type=? AND value=?",
                (subdomain_id, record_type, value),
            ).fetchone()
            if not exists:
                self.conn.execute(
                    "INSERT INTO dns_records(subdomain_id, record_type, value, ttl, source) "
                    "VALUES (?,?,?,?,?)",
                    (subdomain_id, record_type, value, ttl, source),
                )

    # ---------- hosts / ports / services ----------
    def upsert_host(self, program_id: int, hostname: str | None, ip: str | None) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM hosts WHERE program_id=? AND hostname IS ? AND ip IS ?",
                (program_id, hostname, ip),
            ).fetchone()
            if row:
                self.conn.execute("UPDATE hosts SET last_seen=? WHERE id=?",
                                  (_now(), row["id"]))
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO hosts(program_id, hostname, ip) VALUES (?,?,?)",
                (program_id, hostname, ip),
            )
            return cur.lastrowid

    def upsert_port(self, host_id: int, port: int, protocol: str = "tcp",
                    state: str = "open", service: str | None = None) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM ports WHERE host_id=? AND port=? AND protocol=?",
                (host_id, port, protocol),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE ports SET state=?, service=?, last_seen=? WHERE id=?",
                    (state, service, _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO ports(host_id, port, protocol, state, service) VALUES (?,?,?,?,?)",
                (host_id, port, protocol, state, service),
            )
            return cur.lastrowid

    # ---------- urls / parameters ----------
    def upsert_url(self, program_id: int, url: str, source: str,
                   asset_id: int | None = None, host_id: int | None = None,
                   status_code: int | None = None, content_type: str | None = None,
                   title: str | None = None, method: str = "GET",
                   is_interesting: bool = False) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM urls WHERE program_id=? AND url=?", (program_id, url)
            ).fetchone()
            if row:
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO urls(program_id, asset_id, host_id, url, method, status_code, "
                "content_type, title, source, is_interesting) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (program_id, asset_id, host_id, url, method, status_code, content_type,
                 title, source, 1 if is_interesting else 0),
            )
            return cur.lastrowid

    def list_urls(self, program_id: int, source: str | None = None,
                  interesting_only: bool = False):
        q = "SELECT * FROM urls WHERE program_id=?"
        args = [program_id]
        if source:
            q += " AND source=?"
            args.append(source)
        if interesting_only:
            q += " AND is_interesting=1"
        q += " ORDER BY url"
        return self.conn.execute(q, args).fetchall()

    def mark_url_interesting(self, url_id: int) -> None:
        with transact(self.conn):
            self.conn.execute("UPDATE urls SET is_interesting=1 WHERE id=?", (url_id,))

    def add_parameter(self, url_id: int, name: str, value: str | None,
                      interesting: bool = False, source: str = "extracted") -> None:
        with transact(self.conn):
            exists = self.conn.execute(
                "SELECT id FROM parameters WHERE url_id=? AND name=? AND value IS ?",
                (url_id, name, value),
            ).fetchone()
            if not exists:
                self.conn.execute(
                    "INSERT INTO parameters(url_id, name, value, interesting, source) "
                    "VALUES (?,?,?,?,?)",
                    (url_id, name, value, 1 if interesting else 0, source),
                )

    def list_parameters(self, program_id: int):
        return self.conn.execute(
            "SELECT p.*, u.url FROM parameters p JOIN urls u ON u.id=p.url_id "
            "WHERE u.program_id=? ORDER BY p.name", (program_id,)
        ).fetchall()

    # ---------- technologies ----------
    def add_technology(self, program_id: int, name: str, version: str | None,
                       source: str, confidence: float | None = None,
                       host_id: int | None = None, url_id: int | None = None) -> None:
        with transact(self.conn):
            exists = self.conn.execute(
                "SELECT id FROM technologies WHERE program_id=? AND name=? AND version IS ? "
                "AND source=?",
                (program_id, name, version, source),
            ).fetchone()
            if not exists:
                self.conn.execute(
                    "INSERT INTO technologies(program_id, host_id, url_id, name, version, source, confidence) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (program_id, host_id, url_id, name, version, source, confidence),
                )

    # ---------- scans / runs ----------
    def start_scan(self, program_id: int, name: str, kind: str, config: dict | None = None) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO scans(program_id, name, kind, config_json, status, started_at) "
                "VALUES (?,?,?,?,?,?)",
                (program_id, name, kind, json.dumps(config or {}), "running", _now()),
            )
            return cur.lastrowid

    def finish_scan(self, scan_id: int, status: str, message: str | None = None) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE scans SET status=?, finished_at=?, message=? WHERE id=?",
                (status, _now(), message, scan_id),
            )

    def get_checkpoint(self, program_id: int, stage: str) -> dict | None:
        row = self.conn.execute(
            "SELECT state_json FROM checkpoints WHERE program_id=? AND stage=?",
            (program_id, stage),
        ).fetchone()
        if not row or not row["state_json"]:
            return None
        try:
            return json.loads(row["state_json"])
        except json.JSONDecodeError:
            return None

    def set_checkpoint(self, program_id: int, stage: str, state: dict) -> None:
        with transact(self.conn):
            self.conn.execute(
                "INSERT INTO checkpoints(program_id, stage, state_json, updated_at) "
                "VALUES (?,?,?,?) "
                "ON CONFLICT(program_id, stage) DO UPDATE SET state_json=excluded.state_json, updated_at=excluded.updated_at",
                (program_id, stage, json.dumps(state), _now()),
            )

    def clear_checkpoint(self, program_id: int, stage: str) -> None:
        with transact(self.conn):
            self.conn.execute(
                "DELETE FROM checkpoints WHERE program_id=? AND stage=?",
                (program_id, stage),
            )

    def start_run(self, scan_id: int, tool: str, command: str | None,
                  params: dict | None = None) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO scan_runs(scan_id, tool, command, status, start_time, params_json) "
                "VALUES (?,?,?,?,?,?)",
                (scan_id, tool, command, "running", _now(), json.dumps(params or {})),
            )
            return cur.lastrowid

    def finish_run(self, run_id: int, status: str, exit_code: int | None = None,
                   duration_ms: int | None = None, stdout_summary: str | None = None,
                   stderr_summary: str | None = None, error: str | None = None,
                   result_path: str | None = None) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE scan_runs SET status=?, end_time=?, exit_code=?, duration_ms=?, "
                "stdout_summary=?, stderr_summary=?, error=?, result_path=? WHERE id=?",
                (status, _now(), exit_code, duration_ms, stdout_summary, stderr_summary,
                 error, result_path, run_id),
            )

    # ---------- findings ----------
    def insert_finding(self, program_id: int, fingerprint: str, **fields) -> int:
        scan_id = fields.get("scan_id")
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id, status FROM findings WHERE program_id=? AND fingerprint=?",
                (program_id, fingerprint),
            ).fetchone()
            if row:
                # Duplicate: refresh last_seen and status stays as its existing triage state
                self.conn.execute(
                    "UPDATE findings SET last_seen=?, raw_json=? WHERE id=?",
                    (_now(), fields.get("raw_json"), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO findings(program_id, scan_id, template_id, template_name, severity, "
                "matched_url, host, endpoint, parameter, finding_type, fingerprint, raw_json, "
                "source, status, references_json, legacy_hash) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    program_id, scan_id, fields.get("template_id"),
                    fields.get("template_name"), fields.get("severity"),
                    fields.get("matched_url"), fields.get("host"),
                    fields.get("endpoint"), fields.get("parameter"),
                    fields.get("finding_type"), fingerprint,
                    fields.get("raw_json"), fields.get("source", "nuclei"),
                    fields.get("status", "new"), fields.get("references_json"),
                    fields.get("legacy_hash"),
                ),
            )
            return cur.lastrowid

    def set_finding_status(self, finding_id: int, status: str) -> None:
        with transact(self.conn):
            self.conn.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))

    def list_findings(self, program_id: int, severity: str | None = None,
                      status: str | None = None, limit: int | None = None):
        q = "SELECT * FROM findings WHERE program_id=?"
        args = [program_id]
        if severity:
            q += " AND severity=?"
            args.append(severity)
        if status:
            q += " AND status=?"
            args.append(status)
        q += " ORDER BY first_seen"
        if limit:
            q += " LIMIT ?"
            args.append(limit)
        return self.conn.execute(q, args).fetchall()

    def count_findings_by_status(self, program_id: int):
        rows = self.conn.execute(
            "SELECT status, COUNT(*) AS n FROM findings WHERE program_id=? GROUP BY status",
            (program_id,),
        ).fetchall()
        return {r["status"]: r["n"] for r in rows}

    # ---------- evidence ----------
    def add_evidence(self, finding_id: int, kind: str, content: str | None = None,
                     status_code: int | None = None, headers_json: str | None = None,
                     source: str | None = None, path: str | None = None) -> None:
        with transact(self.conn):
            self.conn.execute(
                "INSERT INTO evidence(finding_id, kind, content, status_code, headers_json, "
                "source, path) VALUES (?,?,?,?,?,?,?)",
                (finding_id, kind, content, status_code, headers_json, source, path),
            )

    def list_evidence(self, finding_id: int):
        return self.conn.execute(
            "SELECT * FROM evidence WHERE finding_id=? ORDER BY id", (finding_id,)
        ).fetchall()

    # ---------- reports ----------
    def insert_report(self, program_id: int, title: str, fmt: str, severity: str | None,
                      impact: str | None, evidence_summary: str | None,
                      reproduction: str | None, remediation: str | None,
                      references_json: str | None, timeline: str | None,
                      file_path: str | None) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO reports(program_id, title, format, severity, impact, "
                "evidence_summary, reproduction, remediation, references_json, timeline, file_path) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (program_id, title, fmt, severity, impact, evidence_summary, reproduction,
                 remediation, references_json, timeline, file_path),
            )
            return cur.lastrowid

    # ---------- errors ----------
    def log_error(self, program_id: int | None, stage: str | None, tool: str | None,
                  message: str, traceback: str | None = None,
                  scan_run_id: int | None = None) -> None:
        with transact(self.conn):
            self.conn.execute(
                "INSERT INTO errors(program_id, scan_run_id, stage, tool, message, traceback) "
                "VALUES (?,?,?,?,?,?)",
                (program_id, scan_run_id, stage, tool, message, traceback),
            )

    def list_errors(self, program_id: int, limit: int = 50):
        return self.conn.execute(
            "SELECT * FROM errors WHERE program_id=? ORDER BY id DESC LIMIT ?",
            (program_id, limit),
        ).fetchall()

    # ---------- runs ----------
    def create_run(self, program_id: int, run_key: str, mode: str,
                   targets: list[str]) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO runs(program_id, run_key, mode, targets_json, status) "
                "VALUES (?,?,?,?,?)",
                (program_id, run_key, mode, json.dumps(targets or []), "STARTED"),
            )
            return cur.lastrowid

    def complete_run(self, run_id: int, status: str) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE runs SET status=?, finished_at=? WHERE id=?",
                (status, _now(), run_id),
            )

    def get_run(self, run_id: int | None = None, run_key: str | None = None):
        if run_id is not None:
            return self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if run_key:
            return self.conn.execute("SELECT * FROM runs WHERE run_key=?", (run_key,)).fetchone()
        return None

    def latest_run(self, program_id: int):
        return self.conn.execute(
            "SELECT * FROM runs WHERE program_id=? ORDER BY id DESC LIMIT 1",
            (program_id,),
        ).fetchone()

    # ---------- target queue ----------
    def enqueue_target(self, program_id: int, value: str, target_type: str,
                       run_id: int | None = None, scope_status: str = "unknown",
                       scope_reason: str | None = None, meta: dict | None = None) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM targets WHERE program_id=? AND value=?",
                (program_id, value),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE targets SET last_seen=?, run_id=?, scope_status=?, "
                    "scope_reason=?, meta_json=? WHERE id=?",
                    (_now(), run_id, scope_status, scope_reason,
                     json.dumps(meta or {}), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO targets(program_id, run_id, value, target_type, state, "
                "scope_status, scope_reason, meta_json) VALUES (?,?,?,?,?,?,?,?)",
                (program_id, run_id, value, target_type, "DISCOVERED", scope_status,
                 scope_reason, json.dumps(meta or {})),
            )
            return cur.lastrowid

    def set_target_state(self, target_id: int, state: str) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE targets SET state=?, last_seen=? WHERE id=?",
                (state, _now(), target_id),
            )

    def set_target_scope(self, target_id: int, scope_status: str, reason: str | None) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE targets SET scope_status=?, scope_reason=? WHERE id=?",
                (scope_status, reason, target_id),
            )

    def list_targets(self, program_id: int, state: str | None = None):
        q = "SELECT * FROM targets WHERE program_id=?"
        args = [program_id]
        if state:
            q += " AND state=?"
            args.append(state)
        q += " ORDER BY value"
        return self.conn.execute(q, args).fetchall()

    def count_targets_by_state(self, program_id: int) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT state, COUNT(*) n FROM targets WHERE program_id=? GROUP BY state",
            (program_id,),
        ).fetchall()
        return {r["state"]: r["n"] for r in rows}

    # ---------- run_stages ----------
    def record_run_stage(self, run_id: int, target_id: int | None, stage: str,
                         status: str, command: str | None = None,
                         exit_code: int | None = None, error: str | None = None) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO run_stages(run_id, target_id, stage, status, command, "
                "exit_code, error, finished_at) VALUES (?,?,?,?,?,?,?,?)",
                (run_id, target_id, stage, status, command, exit_code, error, _now()),
            )
            return cur.lastrowid

    def list_run_stages(self, run_id: int):
        return self.conn.execute(
            "SELECT * FROM run_stages WHERE run_id=? ORDER BY id", (run_id,)
        ).fetchall()

    # ---------- candidates (v3) ----------
    def upsert_candidate(self, program_id: int, target: str, vuln_class: str,
                         priority: float, confidence: float, reason: str | None,
                         endpoint: str | None = None, parameter: str | None = None,
                         payload: str | None = None,
                         url_id: int | None = None) -> int:
        """Insert-or-refresh a candidate. Keeps the highest priority/confidence."""
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id, priority, confidence FROM candidates "
                "WHERE program_id=? AND target=? AND endpoint IS ? AND "
                "parameter IS ? AND vuln_class=?",
                (program_id, target, endpoint, parameter, vuln_class),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE candidates SET priority=MAX(priority,?), "
                    "confidence=MAX(confidence,?), reason=COALESCE(?, reason), "
                    "payload=COALESCE(?, payload), last_seen=?, status=status "
                    "WHERE id=?",
                    (priority, confidence, reason, payload, _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO candidates(program_id, url_id, target, endpoint, parameter, "
                "vuln_class, priority, confidence, reason, payload) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (program_id, url_id, target, endpoint, parameter, vuln_class,
                 priority, confidence, reason, payload),
            )
            return cur.lastrowid

    def set_candidate_status(self, candidate_id: int, status: str) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE candidates SET status=?, last_seen=? WHERE id=?",
                (status, _now(), candidate_id),
            )

    def list_candidates(self, program_id: int, vuln_class: str | None = None,
                        status: str | None = None, limit: int | None = None,
                        min_priority: float | None = None):
        q = "SELECT * FROM candidates WHERE program_id=?"
        args = [program_id]
        if vuln_class:
            q += " AND vuln_class=?"
            args.append(vuln_class)
        if status:
            q += " AND status=?"
            args.append(status)
        if min_priority is not None:
            q += " AND priority>=?"
            args.append(min_priority)
        q += " ORDER BY priority DESC, id"
        if limit:
            q += " LIMIT ?"
            args.append(limit)
        return self.conn.execute(q, args).fetchall()

    def count_candidates_by_status(self, program_id: int) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT status, COUNT(*) n FROM candidates WHERE program_id=? GROUP BY status",
            (program_id,),
        ).fetchall()
        return {r["status"]: r["n"] for r in rows}

    # ---------- probes (v3) ----------
    def add_probe(self, program_id: int, url: str, method: str = "GET",
                  candidate_id: int | None = None, url_id: int | None = None,
                  parameter: str | None = None, payload: str | None = None,
                  payload_category: str | None = None, baseline: bool = False,
                  status_code: int | None = None, length: int | None = None,
                  body_sha256: str | None = None, body_excerpt: str | None = None,
                  headers_json: str | None = None, elapsed_ms: int | None = None) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO probes(program_id, candidate_id, url_id, method, url, "
                "parameter, payload, payload_category, baseline, status_code, length, "
                "body_sha256, body_excerpt, headers_json, elapsed_ms) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (program_id, candidate_id, url_id, method, url, parameter, payload,
                 payload_category, 1 if baseline else 0, status_code, length,
                 body_sha256, body_excerpt, headers_json, elapsed_ms),
            )
            return cur.lastrowid

    def list_probes(self, candidate_id: int, baseline_only: bool = False):
        q = "SELECT * FROM probes WHERE candidate_id=?"
        args = [candidate_id]
        if baseline_only:
            q += " AND baseline=1"
        q += " ORDER BY id"
        return self.conn.execute(q, args).fetchall()

    # ---------- js intelligence (v3) ----------
    def upsert_js_file(self, program_id: int, url: str, source: str,
                       status_code: int | None = None, content_type: str | None = None,
                       size: int | None = None, body_sha256: str | None = None,
                       url_id: int | None = None) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM js_files WHERE program_id=? AND url=?",
                (program_id, url),
            ).fetchone()
            if row:
                if body_sha256:
                    self.conn.execute(
                        "UPDATE js_files SET status_code=COALESCE(?, status_code), "
                        "content_type=COALESCE(?, content_type), size=COALESCE(?, size), "
                        "body_sha256=COALESCE(?, body_sha256), analyzed=0 WHERE id=?",
                        (status_code, content_type, size, body_sha256, row["id"]),
                    )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO js_files(program_id, url_id, url, source, status_code, "
                "content_type, size, body_sha256) VALUES (?,?,?,?,?,?,?,?)",
                (program_id, url_id, url, source, status_code, content_type, size,
                 body_sha256),
            )
            return cur.lastrowid

    def list_js_files(self, program_id: int, unanalyzed_only: bool = False,
                      limit: int | None = None):
        q = "SELECT * FROM js_files WHERE program_id=?"
        args = [program_id]
        if unanalyzed_only:
            q += " AND analyzed=0"
        q += " ORDER BY id"
        if limit:
            q += " LIMIT ?"
            args.append(limit)
        return self.conn.execute(q, args).fetchall()

    def mark_js_analyzed(self, js_file_id: int) -> None:
        with transact(self.conn):
            self.conn.execute("UPDATE js_files SET analyzed=1 WHERE id=?", (js_file_id,))

    def add_js_endpoint(self, program_id: int, js_file_id: int, value: str,
                        kind: str = "endpoint", context: str | None = None,
                        confidence: float = 0.5) -> None:
        with transact(self.conn):
            exists = self.conn.execute(
                "SELECT id FROM js_endpoints WHERE js_file_id=? AND value=? AND kind=?",
                (js_file_id, value, kind),
            ).fetchone()
            if not exists:
                self.conn.execute(
                    "INSERT INTO js_endpoints(program_id, js_file_id, value, kind, "
                    "context, confidence) VALUES (?,?,?,?,?,?)",
                    (program_id, js_file_id, value, kind, context, confidence),
                )

    def add_js_secret(self, program_id: int, js_file_id: int, kind: str,
                      redacted: str, confidence: float, evidence: str | None = None) -> None:
        """Secrets are stored REDACTED only; raw values never touch the DB."""
        with transact(self.conn):
            exists = self.conn.execute(
                "SELECT id FROM js_secrets WHERE js_file_id=? AND kind=? AND redacted=?",
                (js_file_id, kind, redacted),
            ).fetchone()
            if not exists:
                self.conn.execute(
                    "INSERT INTO js_secrets(program_id, js_file_id, kind, redacted, "
                    "confidence, evidence) VALUES (?,?,?,?,?,?)",
                    (program_id, js_file_id, kind, redacted, confidence, evidence),
                )

    def list_js_secrets(self, program_id: int, min_confidence: float = 0.0,
                        limit: int | None = None):
        q = "SELECT * FROM js_secrets WHERE program_id=? AND confidence>=?"
        args = [program_id, min_confidence]
        q += " ORDER BY confidence DESC"
        if limit:
            q += " LIMIT ?"
            args.append(limit)
        return self.conn.execute(q, args).fetchall()

    # ---------- api endpoints (v3) ----------
    def upsert_api_endpoint(self, program_id: int, method: str, path: str,
                            source: str = "openapi", params: dict | None = None,
                            content_type: str | None = None,
                            auth_required: bool = False,
                            url_id: int | None = None) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM api_endpoints WHERE program_id=? AND method=? AND path=?",
                (program_id, method, path),
            ).fetchone()
            if row:
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO api_endpoints(program_id, url_id, method, path, params_json, "
                "content_type, auth_required, source) VALUES (?,?,?,?,?,?,?,?)",
                (program_id, url_id, method, path, json.dumps(params or {}),
                 content_type, 1 if auth_required else 0, source),
            )
            return cur.lastrowid

    def list_api_endpoints(self, program_id: int, auth_required: bool | None = None,
                           limit: int | None = None):
        q = "SELECT * FROM api_endpoints WHERE program_id=?"
        args = [program_id]
        if auth_required is not None:
            q += " AND auth_required=?"
            args.append(1 if auth_required else 0)
        q += " ORDER BY path"
        if limit:
            q += " LIMIT ?"
            args.append(limit)
        return self.conn.execute(q, args).fetchall()

    # ---------- hunt_state (v3, per-item resume) ----------
    def get_hunt_state(self, program_id: int, item_type: str, item_key: str):
        return self.conn.execute(
            "SELECT * FROM hunt_state WHERE program_id=? AND item_type=? AND item_key=?",
            (program_id, item_type, item_key),
        ).fetchone()

    def set_hunt_state(self, program_id: int, item_type: str, item_key: str,
                       status: str, data: dict | None = None) -> None:
        with transact(self.conn):
            self.conn.execute(
                "INSERT INTO hunt_state(program_id, item_type, item_key, status, data_json, updated_at) "
                "VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(program_id, item_type, item_key) DO UPDATE SET "
                "status=excluded.status, data_json=excluded.data_json, updated_at=excluded.updated_at",
                (program_id, item_type, item_key, status, json.dumps(data or {}), _now()),
            )

    # ---------- adaptive learning (v3) ----------
    def learn(self, program_id: int, key: str, signal: str, delta: float) -> None:
        """Accumulate a per-endpoint signal score (used to skip repeated FPs
        or escalate repeated anomalies)."""
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id, score, count FROM learned WHERE program_id=? AND key=?",
                (program_id, key),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE learned SET score=?, count=count+1, signal=?, updated_at=? "
                    "WHERE id=?",
                    (row["score"] + delta, signal, _now(), row["id"]),
                )
            else:
                self.conn.execute(
                    "INSERT INTO learned(program_id, key, signal, score, count) "
                    "VALUES (?,?,?,?,1)",
                    (program_id, key, signal, delta),
                )

    def get_learned(self, program_id: int, key: str):
        return self.conn.execute(
            "SELECT * FROM learned WHERE program_id=? AND key=?", (program_id, key)
        ).fetchone()

    # ---------- attack-surface intelligence (v4) ----------
    def upsert_intelligence_node(
            self, program_id: int, node_type: str, node_key: str,
            display_name: str | None = None, *, asset_id: int | None = None,
            url_id: int | None = None, data: dict | None = None,
            confidence: float = 0.5, source: str = "derived") -> int:
        """Upsert an observed graph node without treating it as a finding."""
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM intelligence_nodes WHERE program_id=? AND node_type=? AND node_key=?",
                (program_id, node_type, node_key),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE intelligence_nodes SET display_name=COALESCE(?, display_name), "
                    "asset_id=COALESCE(?, asset_id), url_id=COALESCE(?, url_id), "
                    "data_json=?, confidence=?, source=?, last_seen=? WHERE id=?",
                    (display_name, asset_id, url_id, json.dumps(data or {}),
                     max(0.0, min(float(confidence), 1.0)), source, _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO intelligence_nodes(program_id,node_type,node_key,display_name,asset_id,url_id,"
                "data_json,confidence,source) VALUES (?,?,?,?,?,?,?,?,?)",
                (program_id, node_type, node_key, display_name, asset_id, url_id,
                 json.dumps(data or {}), max(0.0, min(float(confidence), 1.0)), source),
            )
            return cur.lastrowid

    def upsert_intelligence_edge(
            self, program_id: int, source_node_id: int, target_node_id: int,
            relation: str, *, data: dict | None = None, confidence: float = 0.5,
            source: str = "derived") -> int:
        """Upsert a provenance-bearing directed relationship in the asset graph."""
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM intelligence_edges WHERE program_id=? AND source_node_id=? "
                "AND target_node_id=? AND relation=?",
                (program_id, source_node_id, target_node_id, relation),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE intelligence_edges SET data_json=?, confidence=?, source=?, last_seen=? WHERE id=?",
                    (json.dumps(data or {}), max(0.0, min(float(confidence), 1.0)),
                     source, _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO intelligence_edges(program_id,source_node_id,target_node_id,relation,"
                "data_json,confidence,source) VALUES (?,?,?,?,?,?,?)",
                (program_id, source_node_id, target_node_id, relation,
                 json.dumps(data or {}), max(0.0, min(float(confidence), 1.0)), source),
            )
            return cur.lastrowid

    def list_intelligence_nodes(self, program_id: int, node_type: str | None = None):
        q = "SELECT * FROM intelligence_nodes WHERE program_id=?"
        args: list[object] = [program_id]
        if node_type:
            q += " AND node_type=?"
            args.append(node_type)
        return self.conn.execute(q + " ORDER BY node_type, node_key", args).fetchall()

    def list_intelligence_edges(self, program_id: int, node_id: int | None = None):
        q = "SELECT * FROM intelligence_edges WHERE program_id=?"
        args: list[object] = [program_id]
        if node_id is not None:
            q += " AND (source_node_id=? OR target_node_id=?)"
            args.extend([node_id, node_id])
        return self.conn.execute(q + " ORDER BY id", args).fetchall()

    # ---------- normalized API operations and input model (v4) ----------
    def upsert_endpoint_operation(
            self, program_id: int, origin: str, method: str, path_template: str,
            *, operation_name: str = "", asset_id: int | None = None,
            url_id: int | None = None, protocol: str = "http",
            auth_mode: str = "unknown", auth_required: bool = False,
            side_effect: str = "unknown", sensitivity: str = "unknown",
            schema: dict | None = None, source: str = "derived",
            confidence: float = 0.5) -> int:
        """Persist an operation keyed by origin so similarly named APIs never collide."""
        key = (program_id, origin, method.upper(), path_template, operation_name or "")
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM endpoint_operations WHERE program_id=? AND origin=? AND method=? "
                "AND path_template=? AND operation_name=?", key,
            ).fetchone()
            values = (asset_id, url_id, protocol, auth_mode, 1 if auth_required else 0,
                      side_effect, sensitivity, json.dumps(schema or {}), source,
                      max(0.0, min(float(confidence), 1.0)))
            if row:
                self.conn.execute(
                    "UPDATE endpoint_operations SET asset_id=COALESCE(?, asset_id), "
                    "url_id=COALESCE(?, url_id), protocol=?, auth_mode=?, auth_required=?, "
                    "side_effect=?, sensitivity=?, schema_json=?, source=?, confidence=?, last_seen=? "
                    "WHERE id=?",
                    (*values, _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO endpoint_operations(program_id,asset_id,url_id,origin,method,path_template,"
                "operation_name,protocol,auth_mode,auth_required,side_effect,sensitivity,schema_json,source,confidence) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (program_id, asset_id, url_id, origin, method.upper(), path_template,
                 operation_name or "", protocol, auth_mode,
                 1 if auth_required else 0, side_effect, sensitivity,
                 json.dumps(schema or {}), source,
                 max(0.0, min(float(confidence), 1.0))),
            )
            return cur.lastrowid

    def add_endpoint_input(
            self, operation_id: int, name: str, location: str = "query", *,
            data_type: str | None = None, required: bool = False,
            object_type: str | None = None, sensitivity: str = "unknown",
            constraints: dict | None = None, source: str = "derived",
            confidence: float = 0.5) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM endpoint_inputs WHERE operation_id=? AND name=? AND location=?",
                (operation_id, name, location),
            ).fetchone()
            values = (data_type, 1 if required else 0, object_type, sensitivity,
                      json.dumps(constraints or {}), source,
                      max(0.0, min(float(confidence), 1.0)))
            if row:
                self.conn.execute(
                    "UPDATE endpoint_inputs SET data_type=?, required=?, object_type=?, sensitivity=?, "
                    "constraints_json=?, source=?, confidence=? WHERE id=?", (*values, row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO endpoint_inputs(operation_id,name,location,data_type,required,object_type,"
                "sensitivity,constraints_json,source,confidence) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (operation_id, name, location, *values),
            )
            return cur.lastrowid

    def list_endpoint_operations(self, program_id: int, auth_required: bool | None = None):
        q = "SELECT * FROM endpoint_operations WHERE program_id=?"
        args: list[object] = [program_id]
        if auth_required is not None:
            q += " AND auth_required=?"
            args.append(1 if auth_required else 0)
        return self.conn.execute(q + " ORDER BY origin, path_template, method", args).fetchall()

    def list_endpoint_inputs(self, operation_id: int):
        return self.conn.execute(
            "SELECT * FROM endpoint_inputs WHERE operation_id=? ORDER BY location, name",
            (operation_id,),
        ).fetchall()

    # ---------- identity and authorization planning (v4) ----------
    def upsert_identity_profile(
            self, program_id: int, name: str, *, role: str = "unknown",
            tenant: str | None = None, credential_ref: str | None = None,
            allowed_actions: list[str] | None = None, source: str = "config",
            active: bool = True) -> int:
        """Store only identity metadata. Credentials remain outside the database."""
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM identity_profiles WHERE program_id=? AND name=?", (program_id, name)
            ).fetchone()
            values = (role or "unknown", tenant, credential_ref,
                      json.dumps(allowed_actions or []), source, 1 if active else 0)
            if row:
                self.conn.execute(
                    "UPDATE identity_profiles SET role=?, tenant=?, credential_ref=?, allowed_actions_json=?, "
                    "source=?, active=?, last_seen=? WHERE id=?", (*values, _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO identity_profiles(program_id,name,role,tenant,credential_ref,allowed_actions_json,source,active) "
                "VALUES (?,?,?,?,?,?,?,?)", (program_id, name, *values),
            )
            return cur.lastrowid

    def list_identity_profiles(self, program_id: int, active_only: bool = True):
        q = "SELECT * FROM identity_profiles WHERE program_id=?"
        args: list[object] = [program_id]
        if active_only:
            q += " AND active=1"
        return self.conn.execute(q + " ORDER BY name", args).fetchall()

    def upsert_resource_binding(
            self, program_id: int, object_type: str, reference_key: str, *,
            identity_profile_id: int | None = None, ownership: str = "unknown",
            source: str = "config", meta: dict | None = None) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM resource_bindings WHERE program_id=? AND identity_profile_id IS ? "
                "AND object_type=? AND reference_key=?",
                (program_id, identity_profile_id, object_type, reference_key),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE resource_bindings SET ownership=?, source=?, meta_json=? WHERE id=?",
                    (ownership, source, json.dumps(meta or {}), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO resource_bindings(program_id,identity_profile_id,object_type,reference_key,ownership,source,meta_json) "
                "VALUES (?,?,?,?,?,?,?)",
                (program_id, identity_profile_id, object_type, reference_key,
                 ownership, source, json.dumps(meta or {})),
            )
            return cur.lastrowid

    # ---------- business workflow model (v4) ----------
    def upsert_workflow(self, program_id: int, service_origin: str, name: str, *,
                        description: str | None = None, source: str = "derived",
                        confidence: float = 0.5) -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM workflows WHERE program_id=? AND service_origin=? AND name=?",
                (program_id, service_origin, name),
            ).fetchone()
            if row:
                self.conn.execute(
                    "UPDATE workflows SET description=?, source=?, confidence=?, last_seen=? WHERE id=?",
                    (description, source, max(0.0, min(float(confidence), 1.0)), _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO workflows(program_id,service_origin,name,description,source,confidence) VALUES (?,?,?,?,?,?)",
                (program_id, service_origin, name, description, source,
                 max(0.0, min(float(confidence), 1.0))),
            )
            return cur.lastrowid

    def upsert_workflow_step(
            self, workflow_id: int, step_key: str, *, operation_id: int | None = None,
            ordinal: int = 0, state_before: str | None = None,
            state_after: str | None = None, side_effect: str = "unknown",
            source: str = "derived") -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM workflow_steps WHERE workflow_id=? AND step_key=?", (workflow_id, step_key)
            ).fetchone()
            values = (operation_id, ordinal, state_before, state_after, side_effect, source)
            if row:
                self.conn.execute(
                    "UPDATE workflow_steps SET operation_id=?, ordinal=?, state_before=?, state_after=?, "
                    "side_effect=?, source=? WHERE id=?", (*values, row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO workflow_steps(workflow_id,operation_id,step_key,ordinal,state_before,state_after,side_effect,source) "
                "VALUES (?,?,?,?,?,?,?,?)", (workflow_id, operation_id, step_key, ordinal,
                                                state_before, state_after, side_effect, source),
            )
            return cur.lastrowid

    def upsert_workflow_invariant(
            self, workflow_id: int, invariant_key: str, description: str, risk_area: str,
            *, confidence: float = 0.5, source: str = "derived", status: str = "proposed") -> int:
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM workflow_invariants WHERE workflow_id=? AND invariant_key=?",
                (workflow_id, invariant_key),
            ).fetchone()
            values = (description, risk_area, max(0.0, min(float(confidence), 1.0)), source, status)
            if row:
                self.conn.execute(
                    "UPDATE workflow_invariants SET description=?, risk_area=?, confidence=?, source=?, status=? WHERE id=?",
                    (*values, row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO workflow_invariants(workflow_id,invariant_key,description,risk_area,confidence,source,status) "
                "VALUES (?,?,?,?,?,?,?)", (workflow_id, invariant_key, *values),
            )
            return cur.lastrowid

    def list_workflows(self, program_id: int):
        return self.conn.execute(
            "SELECT * FROM workflows WHERE program_id=? ORDER BY service_origin, name", (program_id,)
        ).fetchall()

    def list_workflow_invariants(self, workflow_id: int):
        return self.conn.execute(
            "SELECT * FROM workflow_invariants WHERE workflow_id=? ORDER BY id", (workflow_id,)
        ).fetchall()

    # ---------- research hypotheses and durable research memory (v4) ----------
    def upsert_research_hypothesis(
            self, program_id: int, category: str, title: str, observation: str,
            reasoning: str, risk_hypothesis: str, recommended_direction: str,
            *, dedup_key: str, node_id: int | None = None, operation_id: int | None = None,
            workflow_id: int | None = None, affected_assets: list[str] | None = None,
            likelihood: float = 0.0, impact: float = 0.0, confidence: float = 0.0,
            priority: float = 0.0, required_authorization: str = "scope_only",
            source: str = "heuristic") -> int:
        scores = tuple(max(0.0, min(float(v), 1.0))
                       for v in (likelihood, impact, confidence, priority))
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT id FROM research_hypotheses WHERE program_id=? AND dedup_key=?",
                (program_id, dedup_key),
            ).fetchone()
            values = (node_id, operation_id, workflow_id, category, title, observation,
                      reasoning, risk_hypothesis, json.dumps(affected_assets or []), *scores,
                      recommended_direction, required_authorization, source)
            if row:
                self.conn.execute(
                    "UPDATE research_hypotheses SET node_id=COALESCE(?, node_id), "
                    "operation_id=COALESCE(?, operation_id), workflow_id=COALESCE(?, workflow_id), "
                    "category=?, title=?, observation=?, reasoning=?, risk_hypothesis=?, "
                    "affected_assets_json=?, likelihood=?, impact=?, confidence=?, priority=?, "
                    "recommended_direction=?, required_authorization=?, source=?, last_seen=? WHERE id=?",
                    (*values, _now(), row["id"]),
                )
                return row["id"]
            cur = self.conn.execute(
                "INSERT INTO research_hypotheses(program_id,node_id,operation_id,workflow_id,category,title,"
                "observation,reasoning,risk_hypothesis,affected_assets_json,likelihood,impact,confidence,"
                "priority,recommended_direction,required_authorization,source,dedup_key) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (program_id, *values, dedup_key),
            )
            return cur.lastrowid

    def list_research_hypotheses(self, program_id: int, status: str | None = None,
                                 limit: int | None = None):
        q = "SELECT * FROM research_hypotheses WHERE program_id=?"
        args: list[object] = [program_id]
        if status:
            q += " AND status=?"
            args.append(status)
        q += " ORDER BY priority DESC, id"
        if limit:
            q += " LIMIT ?"
            args.append(limit)
        return self.conn.execute(q, args).fetchall()

    def set_hypothesis_status(self, hypothesis_id: int, status: str) -> None:
        with transact(self.conn):
            self.conn.execute(
                "UPDATE research_hypotheses SET status=?, last_seen=? WHERE id=?",
                (status, _now(), hypothesis_id),
            )

    def add_research_attempt(
            self, program_id: int, attempt_type: str, outcome: str, *,
            hypothesis_id: int | None = None, candidate_id: int | None = None,
            operation_id: int | None = None, notes: str | None = None,
            evidence_id: int | None = None) -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO research_attempts(program_id,hypothesis_id,candidate_id,operation_id,attempt_type,"
                "outcome,notes,evidence_id) VALUES (?,?,?,?,?,?,?,?)",
                (program_id, hypothesis_id, candidate_id, operation_id,
                 attempt_type, outcome, notes, evidence_id),
            )
            return cur.lastrowid

    def list_research_attempts(self, hypothesis_id: int):
        return self.conn.execute(
            "SELECT * FROM research_attempts WHERE hypothesis_id=? ORDER BY id", (hypothesis_id,)
        ).fetchall()

    def record_candidate_for_hypothesis(self, program_id: int, hypothesis_id: int,
                                        candidate_id: int) -> None:
        row = self.conn.execute(
            "SELECT id FROM research_attempts WHERE hypothesis_id=? AND candidate_id=? "
            "AND attempt_type='candidate_generated'", (hypothesis_id, candidate_id)
        ).fetchone()
        if not row:
            self.add_research_attempt(program_id, "candidate_generated", "planned",
                                      hypothesis_id=hypothesis_id, candidate_id=candidate_id)

    # ---------- evidence/report lineage (v4) ----------
    def link_finding_candidate(self, finding_id: int, candidate_id: int) -> None:
        with transact(self.conn):
            self.conn.execute(
                "INSERT OR IGNORE INTO finding_candidate_links(finding_id,candidate_id) VALUES (?,?)",
                (finding_id, candidate_id),
            )

    def link_finding_probe(self, finding_id: int, probe_id: int) -> None:
        with transact(self.conn):
            self.conn.execute(
                "INSERT OR IGNORE INTO finding_probe_links(finding_id,probe_id) VALUES (?,?)",
                (finding_id, probe_id),
            )

    def link_finding_hypothesis(self, finding_id: int, hypothesis_id: int) -> None:
        with transact(self.conn):
            self.conn.execute(
                "INSERT OR IGNORE INTO finding_hypothesis_links(finding_id,hypothesis_id) VALUES (?,?)",
                (finding_id, hypothesis_id),
            )

    def list_probes_for_finding(self, finding_id: int):
        return self.conn.execute(
            "SELECT p.* FROM probes p JOIN finding_probe_links l ON l.probe_id=p.id "
            "WHERE l.finding_id=? ORDER BY p.id", (finding_id,)
        ).fetchall()

    def list_hypotheses_for_candidate(self, candidate_id: int):
        return self.conn.execute(
            "SELECT DISTINCT h.* FROM research_hypotheses h JOIN research_attempts a "
            "ON a.hypothesis_id=h.id WHERE a.candidate_id=? ORDER BY h.priority DESC",
            (candidate_id,),
        ).fetchall()

    def upsert_report_draft(self, finding_id: int, platform: str, *, title: str | None,
                            description: str | None, impact: str | None,
                            reproduction: str | None, remediation: str | None,
                            evidence_summary: str | None) -> int:
        with transact(self.conn):
            self.conn.execute(
                "INSERT INTO report_drafts(finding_id,platform,title,description,impact,reproduction,remediation,evidence_summary) "
                "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(finding_id,platform) DO UPDATE SET "
                "title=excluded.title,description=excluded.description,impact=excluded.impact,"
                "reproduction=excluded.reproduction,remediation=excluded.remediation,"
                "evidence_summary=excluded.evidence_summary,generated_at=datetime('now')",
                (finding_id, platform, title, description, impact, reproduction,
                 remediation, evidence_summary),
            )
            row = self.conn.execute(
                "SELECT id FROM report_drafts WHERE finding_id=? AND platform=?", (finding_id, platform)
            ).fetchone()
            return row["id"]

    # ---------- v2 audit bus + target valuation ----------
    def append_event(self, kind: str, *, actor: str = "system",
                     ref_type: str | None = None, ref_id: int | None = None,
                     program_id: int | None = None,
                     data: dict | None = None) -> int:
        """Append an immutable audit event. Rows are never updated or deleted."""
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM events"
            ).fetchone()
            seq = row["next_seq"]
            cur = self.conn.execute(
                "INSERT INTO events(seq, actor, kind, ref_type, ref_id, program_id, data_json) "
                "VALUES (?,?,?,?,?,?,?)",
                (seq, actor, kind, ref_type, ref_id, program_id,
                 json.dumps(data or {})),
            )
            return cur.lastrowid

    def list_events(self, *, kind: str | None = None, program_id: int | None = None,
                    ref_type: str | None = None, limit: int = 100):
        clauses, params = [], []
        if kind:
            clauses.append("kind=?"); params.append(kind)
        if program_id is not None:
            clauses.append("program_id=?"); params.append(program_id)
        if ref_type:
            clauses.append("ref_type=?"); params.append(ref_type)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        return self.conn.execute(
            f"SELECT * FROM events{where} ORDER BY seq DESC LIMIT ?", params
        ).fetchall()

    def get_program_meta(self, program_id: int):
        return self.conn.execute(
            "SELECT * FROM program_meta WHERE program_id=?", (program_id,)
        ).fetchone()

    def upsert_program_meta(self, program_id: int, *, payout_json: str | None = None,
                            disclosure: str | None = None, program_notes: str | None = None,
                            accepted_count: int | None = None,
                            submitted_count: int | None = None,
                            payout_synced_at: str | None = None) -> None:
        """Upsert operator economics; re-syncs payout freshness when tiers change."""
        with transact(self.conn):
            row = self.conn.execute(
                "SELECT payout_json, payout_synced_at FROM program_meta WHERE program_id=?",
                (program_id,),
            ).fetchone()
            synced = payout_synced_at
            if row and payout_json is not None and payout_json != row["payout_json"]:
                synced = _now()
            if row:
                self.conn.execute(
                    "UPDATE program_meta SET payout_json=COALESCE(?,payout_json), "
                    "disclosure=COALESCE(?,disclosure), program_notes=COALESCE(?,program_notes), "
                    "accepted_count=COALESCE(?,accepted_count), "
                    "submitted_count=COALESCE(?,submitted_count), "
                    "payout_synced_at=COALESCE(?,payout_synced_at), updated_at=? WHERE program_id=?",
                    (payout_json, disclosure, program_notes, accepted_count, submitted_count,
                     synced, _now(), program_id),
                )
            else:
                if payout_json and synced is None:
                    synced = _now()
                self.conn.execute(
                    "INSERT INTO program_meta(program_id,payout_json,disclosure,program_notes,"
                    "accepted_count,submitted_count,payout_synced_at) VALUES (?,?,?,?,?,?,?)",
                    (program_id, payout_json or "{}", disclosure or "unknown",
                     program_notes,
                     accepted_count if accepted_count is not None else 0,
                     submitted_count if submitted_count is not None else 0,
                     synced),
                )

    def insert_program_score(self, program_id: int, *, ev_per_hour: float,
                             finding_rate: float, acceptance_rate: float,
                             expected_payout: float, confidence: float,
                             score_json: dict | None = None,
                             source: str = "heuristic") -> int:
        with transact(self.conn):
            cur = self.conn.execute(
                "INSERT INTO program_scores(program_id,ev_per_hour,finding_rate,"
                "acceptance_rate,expected_payout,confidence,score_json,source) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (program_id, ev_per_hour, finding_rate, acceptance_rate,
                 expected_payout, confidence, json.dumps(score_json or {}), source),
            )
            return cur.lastrowid

    def latest_program_score(self, program_id: int):
        return self.conn.execute(
            "SELECT * FROM program_scores WHERE program_id=? "
            "ORDER BY scored_at DESC, id DESC LIMIT 1", (program_id,)
        ).fetchone()
