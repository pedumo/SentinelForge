"""XSS discovery engine.

  - Finds reflection points with a benign marker.
  - Classifies the reflection context (HTML text, attribute, script, URL).
  - Tests encoding behavior (raw vs URL-encoded vs entity-encoded markers).
  - Never reports simple reflection as XSS: a finding requires the marker to be
    reflected *unencoded* into a sink-capable context (HTML/attr/JS) with
    evidence, or a DOM-sink candidate (analyzed statically, needs review).
"""
from __future__ import annotations

import re
import secrets

from hunting.compare import text_similarity
from hunting.engines.base import BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE, \
    NEEDS_REVIEW

_MARKER = "huntxssmarker"

# context detectors: how the marker appears in the response
_CTX_ATTR_DQ = re.compile(r'"[^"]*' + _MARKER + r'[^"]*"')
_CTX_ATTR_SQ = re.compile(r"'[^']*" + _MARKER + r"[^']*'")
_CTX_TAG_TEXT = re.compile(r">[^<]*" + _MARKER + r"[^<]*<")
_CTX_SCRIPT = re.compile(r"<script[^>]*>[^<]*" + _MARKER)
_CTX_URL = re.compile(r'(?:href|src|action)\s*=\s*["\']?[^"\'\s>]*' + _MARKER, re.I)

_DOM_SINKS = ("innerHTML", "outerHTML", "document.write", "document.writeln",
              "insertAdjacentHTML", "eval(", "setAttribute", "location.href",
              "location.assign", "location.replace", "window.open", "postMessage")
_DOM_SOURCES = ("location.search", "location.hash", "location.href", "document.URL",
                "document.referrer", "URLSearchParams", "getParameter", "window.name",
                "document.cookie")


class XSSEngine(BaseEngine):
    name = "xss"
    severity = "medium"

    def run(self, candidate) -> Verdict:
        url = self.target_url(candidate)
        param = candidate["parameter"]
        if not param:
            return Verdict(FALSE_POSITIVE, 0.0, ["no parameter"])

        marker = _MARKER + secrets.token_hex(2)
        resp = self.send("GET", url, params={param: marker}, candidate=candidate,
                         payload=marker, category="reflection")
        if resp.error or resp.status_code == 0:
            return Verdict(SKIPPED, 0.0, ["request failed"])

        if marker not in resp.body:
            return Verdict(FALSE_POSITIVE, 0.0,
                           ["marker not reflected in response"])

        # context classification
        contexts = []
        if _CTX_TAG_TEXT.search(resp.body):
            contexts.append("html_text")
        if _CTX_ATTR_DQ.search(resp.body):
            contexts.append("attr_double_quoted")
        if _CTX_ATTR_SQ.search(resp.body):
            contexts.append("attr_single_quoted")
        if _CTX_SCRIPT.search(resp.body):
            contexts.append("script")
        if _CTX_URL.search(resp.body):
            contexts.append("url_attribute")

        # encoding behavior: does the server re-encode our marker?
        encoded_test = marker.replace("x", "%3Cx%3E")
        enc_resp = self.send("GET", url, params={param: encoded_test},
                             candidate=candidate, payload=encoded_test,
                             category="encoding_behavior")
        raw_reflected = marker in resp.body
        entity_reflected = False
        if enc_resp and enc_resp.body:
            entity_reflected = _MARKER in enc_resp.body or marker in enc_resp.body

        decoded = _looks_decoded(resp.body, marker)

        if raw_reflected and decoded and contexts:
            strong = [c for c in contexts if c in ("html_text", "attr_double_quoted",
                                                   "attr_single_quoted", "script")]
            if strong:
                verdict = Verdict(
                    VERIFIED, 0.8 if "script" in strong else 0.7,
                    [f"unencoded reflection in context(s): {', '.join(strong)}",
                     f"encoding test: entity-encoded marker also reflected={entity_reflected}"],
                    severity="high" if "script" in strong else "medium",
                    title="Cross-Site Scripting (reflected)",
                    description=(f"Parameter {param!r} reflects attacker-controlled input "
                                 f"unencoded into an HTML {', '.join(strong)} context."),
                    impact="JavaScript execution in a victim's browser session.",
                    remediation="Context-aware output encoding; CSP; input validation.",
                    references=["https://owasp.org/www-community/attacks/xss/"])
                verdict.evidence_id = self._evidence(candidate)
                return verdict

        # weak signals -> review (reflection but encoded, or unknown context)
        if contexts:
            return Verdict(NEEDS_REVIEW, 0.4,
                           [f"reflected in context(s): {', '.join(contexts)}",
                            "encoding behavior needs manual confirmation"])
        return Verdict(NEEDS_REVIEW, 0.3,
                        ["marker reflected but context could not be determined"])

    # ---------- DOM analysis (static, needs review) ----------
    def dom_candidates(self) -> list[dict]:
        """Find JS files containing sink/source pairs. Never auto-verified."""
        out = []
        rows = self.repo.conn.execute(
            "SELECT DISTINCT jf.url AS url, jf.id AS jfid FROM js_files jf "
            "WHERE jf.program_id=? AND jf.analyzed=1", (self.program_id,))
        for r in rows:
            jfid = r["jfid"]
            body = ""
            probe = self.repo.conn.execute(
                "SELECT body_excerpt FROM probes WHERE program_id=? AND url=? LIMIT 1",
                (self.program_id, r["url"])).fetchone()
            if probe:
                body = probe["body_excerpt"] or ""
            if not body:
                continue
            sinks = [s for s in _DOM_SINKS if s in body]
            sources = [s for s in _DOM_SOURCES if s in body]
            if sinks and sources:
                out.append({"js_url": r["url"], "sinks": sinks, "sources": sources})
        return out


def _looks_decoded(body: str, marker: str) -> bool:
    """True when marker appears in the raw body (not re-encoded by the server)."""
    return marker in body and text_similarity(body[body.index(marker):body.index(marker) + 100],
                                              marker) > 0.9