"""Shared engine infrastructure.

Every engine:
  - operates on a single candidate (parameter + vuln class)
  - sends requests ONLY through the scope-enforcing client
  - records every request in the probes table (auditable evidence)
  - returns a Verdict with structured reasons; verified verdicts carry the
    probe evidence that the conservative verification engine accepts.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from core.context import Context
from hunting.client import HuntHTTP, HTTPResponse
from hunting.compare import body_sha256
from hunting.guard import ScopeDenied

VERIFIED = "verified"
FALSE_POSITIVE = "false_positive"
NEEDS_REVIEW = "needs_review"
SKIPPED = "skipped"


@dataclass
class Verdict:
    outcome: str
    confidence: float
    reasons: list = field(default_factory=list)
    probes: list = field(default_factory=list)   # probe rows to persist
    evidence_id: int | None = None               # first probe id (verification anchor)
    severity: str = "medium"
    title: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    references: list = field(default_factory=list)

    @property
    def verified(self) -> bool:
        return self.outcome == VERIFIED


class BaseEngine:
    name = "base"
    severity = "medium"

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.client = HuntHTTP(ctx, require_active=True)
        self.repo = ctx.repo
        self.program_id = ctx.program_id

    def candidates(self) -> list:
        return self.repo.list_candidates(self.program_id, vuln_class=self.name,
                                         status="open")

    def state_done(self, candidate) -> bool:
        row = self.repo.get_hunt_state(self.program_id, self.name,
                                       self._state_key(candidate))
        return bool(row and row["status"] == "done")

    def mark_state(self, candidate, status: str, data=None) -> None:
        self.repo.set_hunt_state(self.program_id, self.name,
                                 self._state_key(candidate), status, data)

    def _state_key(self, candidate) -> str:
        return f"{candidate['target']}|{candidate['endpoint'] or ''}|{candidate['parameter'] or ''}"

    def learn_key(self, candidate) -> str:
        from hunting.priority import _learned_key
        url_row = {"url": candidate["target"]}
        return _learned_key(url_row, candidate["parameter"] or "",
                            candidate["vuln_class"])

    def _evidence(self, candidate) -> int | None:
        """ID of the most recent probe recorded for this candidate (the
        evidence anchor the verification engine checks). Candidate workers are
        unique per candidate, so this is race-free."""
        row = self.repo.conn.execute(
            "SELECT id FROM probes WHERE candidate_id=? ORDER BY id DESC LIMIT 1",
            (candidate["id"],)).fetchone()
        return row["id"] if row else None

    def learn(self, candidate, signal: str, delta: float) -> None:
        self.repo.learn(self.program_id, self.learn_key(candidate), signal, delta)

    # ---------- request helpers ----------
    def send(self, method: str, url: str, *, params: dict | None = None,
             data: dict | None = None, raw_body: bytes | None = None,
             headers: dict | None = None, candidate=None,
             payload: str | None = None, category: str | None = None,
             baseline: bool = False,
             follow_redirects: bool = True) -> HTTPResponse:
        """Send a scope-checked request and record it as a probe."""
        try:
            resp = self.client.request(method, url, params=params, data=data,
                                       raw_body=raw_body, headers=headers,
                                       follow_redirects=follow_redirects)
        except ScopeDenied:
            resp = HTTPResponse(error="scope_denied")
        probe_id = None
        if candidate is not None:
            probe_id = self.repo.add_probe(
                self.program_id, resp.final_url or url, method=method,
                candidate_id=candidate["id"], url_id=candidate.get("url_id"),
                parameter=candidate.get("parameter"), payload=payload,
                payload_category=category, baseline=baseline,
                status_code=resp.status_code, length=resp.body_bytes,
                body_sha256=body_sha256(resp.body), body_excerpt=resp.excerpt(1600),
                headers_json=_headers_json(resp), elapsed_ms=resp.elapsed_ms)
        return resp

    def target_url(self, candidate) -> str:
        """Full URL for a candidate: url_id row (or target host) + endpoint."""
        from urllib.parse import urlsplit
        base = candidate["target"] or ""
        if candidate.get("url_id"):
            row = self.repo.conn.execute(
                "SELECT url FROM urls WHERE id=?", (candidate["url_id"],)).fetchone()
            if row and row["url"]:
                base = row["url"]
        endpoint = candidate.get("endpoint") or ""
        if endpoint and endpoint not in ("/", ""):
            try:
                path = urlsplit(base).path
            except ValueError:
                path = ""
            if path != endpoint and not base.endswith(endpoint):
                base = base + endpoint
        if "://" not in base:
            base = "https://" + base
        return base


def _headers_json(resp: HTTPResponse) -> str | None:
    import json
    try:
        return json.dumps({k: v for k, v in resp.headers.items()})
    except Exception:  # noqa: BLE001
        return None


def verdict_evidence(verdict: Verdict, probe_id: int | None) -> None:
    if probe_id is not None:
        verdict.evidence_id = probe_id