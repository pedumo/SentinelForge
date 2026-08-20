"""IDOR / broken object-level authorization verification.

Requires operator-supplied identity profiles (config.auth.profiles). Each
profile carries authentication (Bearer/cookie/basic) for one real user
account. The engine:

  1. requests the target resource as identity A (owner),
  2. requests the same resource as identity B (non-owner, or anonymous),
  3. if B receives the same owner-level content/status that A received,
     the resource is verified as unauthorized-access.

Profiles are labeled with privilege level. With only a single profile the
engine produces needs_review candidates and never verifies.
"""
from __future__ import annotations

from hunting.compare import text_similarity
from hunting.engines.base import BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE, \
    NEEDS_REVIEW, SKIPPED

_IDOR_PARAMS = ("id", "user_id", "uid", "account", "account_id", "profile_id",
                "customer_id", "order", "order_id", "invoice", "invoice_id",
                "document_id", "file_id", "attachment_id", "message_id", "item_id",
                "resource_id", "reference", "reference_id", "object_id", "uuid",
                "slug", "token", "key", "guid")


class IDOREngine(BaseEngine):
    name = "idor"
    severity = "high"

    def __init__(self, ctx):
        super().__init__(ctx)
        profiles = ctx.config.auth.get("profiles") or []
        self.profiles = [p for p in profiles
                         if isinstance(p, dict) and p.get("name")]
        self.min_confidence = 0.75

    def run(self, candidate) -> Verdict:
        if len(self.profiles) < 2:
            return Verdict(NEEDS_REVIEW, 0.2,
                           ["IDOR verification requires >=2 identity profiles "
                            "(config.auth.profiles); candidates listed only"])

        url = self.target_url(candidate)
        param = candidate["parameter"]
        if not param:
            return Verdict(FALSE_POSITIVE, 0.0, ["no parameter"])
        if param.lower() not in _IDOR_PARAMS and not candidate.get("endpoint"):
            return Verdict(SKIPPED, 0.0,
                           [f"param {param!r} not an object-id surface"])

        owner = self.profiles[0]
        other = self.profiles[1]

        # Phase 1: owner-level access (identity A with resource id R)
        a = self._request_as(owner, candidate, url, param, category="idor_owner")
        if a.error or a.status_code in (401, 403) or a.status_code == 0:
            return Verdict(FALSE_POSITIVE, 0.1,
                           [f"owner request failed (HTTP {a.status_code})"])

        # Phase 2: same resource as a different identity
        b = self._request_as(other, candidate, url, param, category="idor_other")
        if b.error:
            return Verdict(NEEDS_REVIEW, 0.3, ["second identity request failed"])
        if b.status_code in (401, 403):
            return Verdict(FALSE_POSITIVE, 0.6,
                           [f"other identity denied access (HTTP {b.status_code})"])
        if b.status_code == 404:
            return Verdict(FALSE_POSITIVE, 0.5, ["resource not accessible to other "
                                                 "identity (404)"])

        sim = text_similarity(a.body, b.body)
        same_shape = (a.status_code == b.status_code and
                      abs(a.body_bytes - b.body_bytes) < 0.2 * max(a.body_bytes, 1))
        if sim >= self.min_confidence and same_shape:
            verdict = Verdict(
                VERIFIED, 0.85,
                [f"identity {other['name']!r} received owner-level response "
                 f"(similarity {sim:.2f})"],
                severity="high",
                title="Insecure Direct Object Reference",
                description=(f"Resource accessed via parameter {param!r} by "
                             f"identity {other['name']!r} returned the same "
                             f"content as the owner's request."),
                impact="Unauthorized read (and possibly write) of another user's "
                       "objects.",
                remediation="Authorize every object access server-side against the "
                            "session principal; never trust client-supplied ids.",
                references=["https://owasp.org/www-community/vulnerabilities/Insecure_Direct_Object_References"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict
        if sim >= 0.4 or same_shape:
            return Verdict(NEEDS_REVIEW, 0.45,
                           [f"partial overlap between identities (similarity {sim:.2f})"])
        return Verdict(FALSE_POSITIVE, 0.5,
                       [f"other identity received different content "
                        f"(similarity {sim:.2f})"])

    def _request_as(self, profile, candidate, url, param, category):
        headers = {}
        token = profile.get("token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if profile.get("cookie"):
            headers["Cookie"] = profile["cookie"]
        if profile.get("basic"):
            import base64
            b64 = base64.b64encode(profile["basic"].encode()).decode()
            headers["Authorization"] = f"Basic {b64}"
        return self.send("GET", url, params={param: candidate.get("payload") or "1"},
                         headers=headers, candidate=candidate,
                         payload=candidate.get("payload") or "1",
                         category=category)

    def candidates(self):
        rows = super().candidates()
        return [c for c in rows if (c["parameter"] or "").lower() in _IDOR_PARAMS]