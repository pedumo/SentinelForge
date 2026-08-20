"""Build a typed, evidence-provenance attack-surface graph from inventory.

The graph is deliberately derived from existing data only: it does not issue
requests, expand scope, or assert that a relationship is vulnerable. SQLite is
used as the graph store because its indexed node/edge model is sufficient for
per-program research views while preserving the framework's simple deployment.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from core.context import Context

_CLOUD_MARKERS = (
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "blob.core.windows.net",
    "storage.googleapis.com", "firebaseio.com", "firebaseapp.com", "vercel.app",
    "herokuapp.com", "digitaloceanspaces.com",
)


@dataclass(frozen=True)
class GraphBuildResult:
    nodes: int
    edges: int
    truncated: bool = False


def build_attack_surface_graph(ctx: Context) -> GraphBuildResult:
    """Materialize observed program relationships as idempotent graph records."""
    if not ctx.config.intelligence.get("enabled", True):
        return GraphBuildResult(0, 0)

    limit = max(100, int(ctx.config.intelligence.get("max_graph_nodes", 50_000)))
    nodes = 0
    edges = 0
    truncated = False

    def node(node_type: str, key: str, label: str, **kwargs) -> int | None:
        nonlocal nodes, truncated
        if nodes >= limit:
            truncated = True
            return None
        nodes += 1
        return ctx.repo.upsert_intelligence_node(
            ctx.program_id, node_type, key, label, **kwargs)

    def edge(source: int | None, target: int | None, relation: str, **kwargs) -> None:
        nonlocal edges
        if source is None or target is None:
            return
        ctx.repo.upsert_intelligence_edge(ctx.program_id, source, target, relation, **kwargs)
        edges += 1

    program = node("program", f"program:{ctx.program_id}", ctx.program_name,
                   data={"program": ctx.program_name}, confidence=1.0, source="program")
    asset_nodes: dict[int, int] = {}
    host_nodes: dict[int, int] = {}
    url_nodes: dict[int, int] = {}

    for asset in ctx.repo.list_assets(ctx.program_id):
        aid = asset["id"]
        asset_node = node(
            "asset", f"asset:{aid}", asset["value"], asset_id=aid,
            data={"asset_type": asset["asset_type"], "status": asset["status"],
                  "discovery_source": asset["source"], "active_authorized": bool(asset["active_authorized"])},
            confidence=1.0, source=asset["source"],
        )
        if asset_node is not None:
            asset_nodes[aid] = asset_node
        edge(program, asset_node, "owns", confidence=1.0, source="inventory")
        _maybe_add_cloud(asset["value"], asset_node, node, edge)

    for subdomain in ctx.repo.list_subdomains(ctx.program_id):
        child = asset_nodes.get(subdomain["asset_id"])
        parent = _asset_for_value(ctx, asset_nodes, subdomain["parent_domain"])
        edge(parent, child, "contains", data={"kind": "subdomain"},
             confidence=0.95, source=subdomain["source"])

    for row in ctx.repo.conn.execute(
            "SELECT d.record_type, d.value, d.source, s.asset_id, s.fqdn "
            "FROM dns_records d JOIN subdomains s ON s.id=d.subdomain_id "
            "WHERE s.program_id=?", (ctx.program_id,)):
        source = asset_nodes.get(row["asset_id"])
        record = node("dns_record", f"dns:{row['record_type']}:{row['value'].lower()}",
                      row["value"], data={"record_type": row["record_type"]},
                      confidence=0.9, source=row["source"])
        edge(source, record, "resolves_to", data={"fqdn": row["fqdn"]},
             confidence=0.9, source=row["source"])
        _maybe_add_cloud(row["value"], record, node, edge)

    for host in ctx.repo.conn.execute(
            "SELECT * FROM hosts WHERE program_id=? ORDER BY id", (ctx.program_id,)):
        value = host["hostname"] or host["ip"] or f"host-{host['id']}"
        host_node = node("host", f"host:{host['id']}", value, asset_id=host["asset_id"],
                         data={"hostname": host["hostname"], "ip": host["ip"]},
                         confidence=0.95, source="host_inventory")
        if host_node is not None:
            host_nodes[host["id"]] = host_node
        edge(asset_nodes.get(host["asset_id"]), host_node, "resolves_to",
             confidence=0.9, source="host_inventory")

    for url in ctx.repo.list_urls(ctx.program_id):
        origin = _origin(url["url"])
        url_node = node(
            "url", f"url:{url['id']}", url["url"], asset_id=url["asset_id"], url_id=url["id"],
            data={"origin": origin, "method": url["method"], "status_code": url["status_code"],
                  "content_type": url["content_type"], "source": url["source"]},
            confidence=0.9, source=url["source"],
        )
        if url_node is not None:
            url_nodes[url["id"]] = url_node
        parent = asset_nodes.get(url["asset_id"]) or host_nodes.get(url["host_id"])
        edge(parent or program, url_node, "exposes", confidence=0.9, source=url["source"])
        _maybe_add_cloud(origin, url_node, node, edge)

    for param in ctx.repo.list_parameters(ctx.program_id):
        parent = url_nodes.get(param["url_id"])
        input_node = node(
            "input", f"url-input:{param['url_id']}:{param['name']}", param["name"],
            data={"location": "query", "interesting": bool(param["interesting"]),
                  "source": param["source"]}, confidence=0.7, source=param["source"],
        )
        edge(parent, input_node, "has_input", confidence=0.8, source=param["source"])

    for tech in ctx.repo.conn.execute(
            "SELECT * FROM technologies WHERE program_id=? ORDER BY id", (ctx.program_id,)):
        label = tech["name"] + (f" {tech['version']}" if tech["version"] else "")
        tech_node = node(
            "technology", f"technology:{(tech['name'] or '').lower()}:{tech['version'] or ''}", label,
            data={"name": tech["name"], "version": tech["version"]},
            confidence=tech["confidence"] if tech["confidence"] is not None else 0.6,
            source=tech["source"],
        )
        parent = host_nodes.get(tech["host_id"]) or url_nodes.get(tech["url_id"]) or program
        edge(parent, tech_node, "uses", confidence=tech["confidence"] or 0.6, source=tech["source"])
        _maybe_add_cloud(tech["name"] or "", tech_node, node, edge)

    for row in ctx.repo.conn.execute(
            "SELECT je.value, je.kind, je.confidence, je.context, jf.id AS js_file_id, jf.url "
            "FROM js_endpoints je JOIN js_files jf ON jf.id=je.js_file_id "
            "WHERE je.program_id=? ORDER BY je.id", (ctx.program_id,)):
        js_node = node("javascript", f"js:{row['js_file_id']}", row["url"],
                       data={"url": row["url"]}, confidence=0.8, source="js")
        discovered = node(row["kind"] if row["kind"] in {"cloud", "websocket"} else "discovery",
                          f"js:{row['kind']}:{row['js_file_id']}:{row['value']}", row["value"],
                          data={"kind": row["kind"], "context": row["context"]},
                          confidence=row["confidence"], source="js")
        edge(js_node, discovered, "documents", confidence=row["confidence"], source="js")
        if row["kind"] == "cloud":
            _maybe_add_cloud(row["value"], discovered, node, edge)

    ctx.logger.info("intelligence_graph_built", program=ctx.program_name, nodes=nodes,
                    edges=edges, truncated=truncated)
    return GraphBuildResult(nodes=nodes, edges=edges, truncated=truncated)


def _asset_for_value(ctx: Context, asset_nodes: dict[int, int], value: str | None) -> int | None:
    if not value:
        return None
    row = ctx.repo.conn.execute(
        "SELECT id FROM assets WHERE program_id=? AND lower(value)=lower(?) LIMIT 1",
        (ctx.program_id, value),
    ).fetchone()
    return asset_nodes.get(row["id"]) if row else None


def _maybe_add_cloud(value: str, parent: int | None, node, edge) -> None:
    low = (value or "").lower()
    marker = next((m for m in _CLOUD_MARKERS if m in low), None)
    if not marker:
        return
    cloud = node("cloud", f"cloud:{marker}:{low}", value,
                 data={"provider_indicator": marker}, confidence=0.65,
                 source="passive_correlation")
    edge(parent, cloud, "uses_cloud_resource", confidence=0.65,
         source="passive_correlation")


def _origin(value: str) -> str:
    try:
        parts = urlsplit(value if "://" in value else "https://" + value)
        return f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""
    except ValueError:
        return ""
