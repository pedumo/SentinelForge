"""Analyze the intelligence graph without generating network traffic."""
from __future__ import annotations

import json

from ai.vulnerability_hypothesis import ResearchHypothesis


def attack_surface_hypotheses(ctx) -> list[ResearchHypothesis]:
    """Create graph-backed hypotheses from meaningful topology, not signatures."""
    out: list[ResearchHypothesis] = []
    operations = ctx.repo.list_endpoint_operations(ctx.program_id)
    identities = ctx.repo.list_identity_profiles(ctx.program_id)

    for op in operations:
        asset = f"{op['origin']}{op['path_template']}"
        if op["auth_required"] and op["sensitivity"] in {"user_data", "tenant_data", "admin", "financial"}:
            out.append(ResearchHypothesis(
                category="authorization",
                title="Authenticated sensitive operation needs object and role-boundary research",
                observation=(f"{op['method']} {asset} is modeled as authenticated with "
                             f"sensitivity {op['sensitivity']} and side effect {op['side_effect']}"),
                reasoning="Authenticated API operations often have distinct object-level and function-level checks; "
                          "the operation model does not establish that those checks are correct.",
                risk_hypothesis="An approved peer identity or lower-privilege role may receive data or perform an action outside its authorization boundary.",
                recommended_direction="Use approved identities and owned test resources to construct a subject/action/object access matrix before any mutation.",
                required_authorization="active_scope+approved_identity_pairs+owned_resource_bindings",
                affected_assets=[asset], likelihood=0.63, impact=_impact(op), confidence=0.7,
                exposure=0.75, operation_id=op["id"], source="attack_surface_analyzer",
                dedup_key=f"surface:authz:{op['id']}",
            ))
        if op["protocol"] == "graphql":
            out.append(ResearchHypothesis(
                category="api", title="GraphQL operation schema requires resolver-level access review",
                observation=f"{asset} is modeled as a GraphQL operation.",
                reasoning="A single GraphQL endpoint can expose many object types and mutations behind one route.",
                risk_hypothesis="Resolver-specific authorization may differ from route-level authorization.",
                recommended_direction="Use documented schema/operation metadata to identify object queries and mutations, then plan role-bound comparisons.",
                required_authorization="active_scope+program_api_research_authorization",
                affected_assets=[asset], likelihood=0.58, impact=0.85, confidence=0.72,
                exposure=0.7, operation_id=op["id"], source="attack_surface_analyzer",
                dedup_key=f"surface:graphql:{op['id']}",
            ))

    cloud_nodes = ctx.repo.list_intelligence_nodes(ctx.program_id, "cloud")
    for cloud in cloud_nodes:
        try:
            data = json.loads(cloud["data_json"] or "{}")
        except json.JSONDecodeError:
            data = {}
        out.append(ResearchHypothesis(
            category="cloud", title="Observed cloud resource indicator needs scope-aware correlation",
            observation=f"Passive intelligence observed {cloud['display_name']} ({data.get('provider_indicator', 'cloud indicator')}).",
            reasoning="An external cloud hostname can be an intended public asset, a stale integration, or an out-of-scope provider resource.",
            risk_hypothesis="If the resource is explicitly authorized and linked to the program, its access policy or ownership boundary may warrant review.",
            recommended_direction="Confirm ownership and program scope before any request; correlate the reference with DNS, JS, and documented application flows.",
            required_authorization="scope_confirmation+program_cloud_asset_authorization",
            affected_assets=[cloud["display_name"] or ""], likelihood=0.28, impact=0.72,
            confidence=cloud["confidence"], exposure=0.55, node_id=cloud["id"],
            source="attack_surface_analyzer", dedup_key=f"surface:cloud:{cloud['id']}",
        ))

    if operations and len(identities) < 2:
        out.append(ResearchHypothesis(
            category="authorization", title="Identity coverage is insufficient for authorization comparison",
            observation=f"{len(operations)} modeled API operation(s) exist, but only {len(identities)} active identity profile(s) are registered.",
            reasoning="BOLA, tenant isolation, and privilege-boundary testing require controlled comparisons between at least two approved subjects.",
            risk_hypothesis="Authorization risks cannot be evaluated reliably until ownership and role contrasts are available.",
            recommended_direction="Register approved peer and privilege-differentiated identities plus owned resource bindings; do not infer authorization from one account.",
            required_authorization="operator_supplied_identity_profiles",
            likelihood=0.0, impact=0.9, confidence=0.95, exposure=0.0,
            source="attack_surface_analyzer", dedup_key="surface:identity-coverage",
        ))
    return out


def _impact(operation) -> float:
    return {
        "financial": 0.98, "admin": 0.95, "tenant_data": 0.92,
        "user_data": 0.82,
    }.get(operation["sensitivity"], 0.72)
