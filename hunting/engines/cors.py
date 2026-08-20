"""CORS misconfiguration verification.

A finding requires the target to *reflect* the Origin header into
Access-Control-Allow-Origin AND, critically, to send Access-Control-Allow-
Credentials: true — the combination that enables credential-exfiltrating
cross-origin requests.

  - ACAO: * alone -> informational (never a vulnerability).
  - Reflected ACAO with credentials -> verified.
  - Reflected ACAO without credentials -> needs_review (lower impact).
  - Null origin reflected -> needs_review (frame/window.name contexts).
"""
from __future__ import annotations

from hunting.engines.base import BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE, \
    NEEDS_REVIEW, SKIPPED

_TEST_ORIGIN = "https://hunt-test.invalid"

_CORS_PARAMS = ()  # CORS operates on headers, not parameters


class CORSEngine(BaseEngine):
    name = "cors"
    severity = "medium"

    def run(self, candidate) -> Verdict:
        url = self.target_url(candidate)
        resp = self.send("GET", url, candidate=candidate,
                         headers={"Origin": _TEST_ORIGIN}, category="cors_origin")
        if resp.error or resp.status_code == 0:
            return Verdict(SKIPPED, 0.0, ["request failed"])

        acao = resp.header("Access-Control-Allow-Origin")
        acac = resp.header("Access-Control-Allow-Credentials")
        if not acao:
            return Verdict(FALSE_POSITIVE, 0.1,
                           ["no Access-Control-Allow-Origin header"])

        reflected = _TEST_ORIGIN in acao
        creds = (acac or "").strip().lower() == "true"
        null_origin = acao.strip().lower() == "null"

        if reflected and creds:
            verdict = Verdict(
                VERIFIED, 0.9,
                ["Origin header reflected into ACAO with credentials allowed"],
                severity="high",
                title="CORS Misconfiguration (credentialed reflection)",
                description=(f"{url} reflects arbitrary Origin headers into "
                             f"Access-Control-Allow-Origin and sends "
                             f"Access-Control-Allow-Credentials: true."),
                impact="Malicious sites can read responses to credentialed cross-"
                       "origin requests.",
                remediation="Allowlist trusted origins server-side; do not reflect "
                            "arbitrary Origin values with credentials.",
                references=["https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict
        if reflected:
            return Verdict(NEEDS_REVIEW, 0.5,
                           ["Origin reflected into ACAO; credentials not enabled",
                            "impact limited but requires manual assessment"])
        if null_origin:
            return Verdict(NEEDS_REVIEW, 0.4,
                           ["ACAO: null reflected; exploitable only via sandboxed "
                            "iframes/window.name"])
        return Verdict(FALSE_POSITIVE, 0.15,
                       ["ACAO present but not reflective of attacker origin"])

    def candidates(self):
        """CORS is evaluated per-endpoint (every in-scope endpoint), not per param."""
        rows = self.repo.conn.execute(
            "SELECT id, target, endpoint, parameter, url_id, status, vuln_class "
            "FROM candidates WHERE program_id=? AND vuln_class='cors' AND status='open'",
            (self.program_id,)).fetchall()
        return [dict(r) for r in rows]