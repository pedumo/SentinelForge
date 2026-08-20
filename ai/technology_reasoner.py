"""Per-asset technology observations translated into research directions."""
from __future__ import annotations

from urllib.parse import urlsplit

from ai.vulnerability_hypothesis import ResearchHypothesis


def technology_hypotheses(ctx) -> list[ResearchHypothesis]:
    """Generate conservative technology-specific leads from observed facts only."""
    rows = ctx.repo.conn.execute(
        "SELECT t.*, u.url, h.hostname FROM technologies t "
        "LEFT JOIN urls u ON u.id=t.url_id LEFT JOIN hosts h ON h.id=t.host_id "
        "WHERE t.program_id=? ORDER BY t.id", (ctx.program_id,)
    ).fetchall()
    out: list[ResearchHypothesis] = []
    for row in rows:
        name = (row["name"] or "").lower()
        asset = _asset_name(row)
        if not name:
            continue
        if "graphql" in name:
            out.append(_hypothesis(
                "authorization", "GraphQL authorization surface requires operation-level review",
                f"Technology observation: {row['name']} on {asset}.",
                "GraphQL schemas commonly expose related object queries and mutations; access controls "
                "must be evaluated per resolver and role.",
                "Object-level or function-level authorization may differ across GraphQL resolvers.",
                "Map schema operations, then compare approved role access to owned and peer objects.",
                "active_scope+approved_identity_pairs+owned_resource_bindings", asset,
                likelihood=0.62, impact=0.9, confidence=_confidence(row),
            ))
        if any(token in name for token in ("jwt", "oauth", "openid", "oidc", "auth0", "keycloak")):
            out.append(_hypothesis(
                "authentication", "Observed token identity technology merits protocol review",
                f"Technology observation: {row['name']} on {asset}.",
                "Token and delegated-authorization deployments require issuer, audience, redirect, session, "
                "and privilege-boundary review; the technology observation alone is not proof of a weakness.",
                "Token validation or authorization-code/session binding may be inconsistent across operations.",
                "Model the approved login/OAuth flow and inspect claims, redirect handling, and role enforcement.",
                "active_scope+approved_test_identity+program_auth_flow_authorization", asset,
                likelihood=0.45, impact=0.85, confidence=_confidence(row),
            ))
        if any(token in name for token in ("aws", "amazon", "s3", "cloudfront", "azure", "gcp", "firebase")):
            out.append(_hypothesis(
                "cloud", "Observed cloud technology should be correlated with authorized asset ownership",
                f"Technology observation: {row['name']} on {asset}.",
                "Cloud hostnames and storage references can represent intended public delivery, stale resources, "
                "or internal interfaces; ownership and scope must be established before testing.",
                "A documented cloud resource may expose an authorization or configuration boundary worth review.",
                "Correlate DNS, JS, API, and program rules; only test resources explicitly in scope.",
                "scope_confirmation+program_cloud_asset_authorization", asset,
                likelihood=0.35, impact=0.75, confidence=_confidence(row),
            ))
    return out


def _hypothesis(category: str, title: str, observation: str, reasoning: str,
                risk: str, direction: str, authorization: str, asset: str,
                *, likelihood: float, impact: float, confidence: float) -> ResearchHypothesis:
    return ResearchHypothesis(
        category=category, title=title, observation=observation, reasoning=reasoning,
        risk_hypothesis=risk, recommended_direction=direction,
        required_authorization=authorization, affected_assets=[asset] if asset else [],
        likelihood=likelihood, impact=impact, confidence=confidence, exposure=0.7,
        source="technology_reasoner", dedup_key=f"technology:{category}:{title}:{asset}",
    )


def _asset_name(row) -> str:
    if row["url"]:
        try:
            return urlsplit(row["url"]).netloc
        except ValueError:
            return row["url"]
    return row["hostname"] or ""


def _confidence(row) -> float:
    value = row["confidence"]
    return max(0.35, min(float(value) if value is not None else 0.55, 0.95))
