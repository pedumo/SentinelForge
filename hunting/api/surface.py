"""Normalize discovered URLs and API documents into origin-specific operations."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from classification.classifier import classify_endpoint
from core.context import Context

_UUID_SEGMENT = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$", re.I)
_NUMBER_SEGMENT = re.compile(r"^\d{1,18}$")
_OBJECT_INPUT = re.compile(r"(?i)(?:^|_)(id|uuid|guid|user|account|tenant|org|order|invoice|document|file|resource)(?:_id)?$")


@dataclass(frozen=True)
class SurfaceModelResult:
    operations: int
    inputs: int


def model_api_surface(ctx: Context) -> SurfaceModelResult:
    """Build passive API operation/input records from current program inventory."""
    operations = 0
    inputs = 0
    urls = {row["id"]: row for row in ctx.repo.list_urls(ctx.program_id)}
    params_by_url: dict[int, list] = {}
    for param in ctx.repo.list_parameters(ctx.program_id):
        params_by_url.setdefault(param["url_id"], []).append(param)

    # First preserve high-confidence metadata from OpenAPI/GraphQL discovery.
    for row in ctx.repo.list_api_endpoints(ctx.program_id):
        url = urls.get(row["url_id"])
        candidates = [url] if url else _urls_matching_path(urls.values(), row["path"])
        if not candidates and str(row["path"]).startswith(("http://", "https://")):
            candidates = [{"url": row["path"], "id": None, "asset_id": None, "method": row["method"]}]
        for candidate in candidates:
            origin = _origin(candidate["url"])
            if not origin:
                continue
            path = _path(row["path"] or candidate["url"])
            protocol = "graphql" if row["source"] == "graphql" or "graphql" in path.lower() else "http"
            op_id = ctx.repo.upsert_endpoint_operation(
                ctx.program_id, origin, row["method"], _template(path),
                asset_id=candidate["asset_id"], url_id=candidate["id"], protocol=protocol,
                auth_mode="documented" if row["auth_required"] else "unknown",
                auth_required=bool(row["auth_required"]),
                side_effect=_side_effect(row["method"], path), sensitivity=_sensitivity(path),
                schema={"source": row["source"], "content_type": row["content_type"]},
                source=row["source"], confidence=0.85 if row["source"] == "openapi" else 0.65,
            )
            operations += 1
            inputs += _add_documented_inputs(ctx, op_id, row)
            inputs += _add_url_inputs(ctx, op_id, candidate, params_by_url)
            inputs += _add_path_inputs(ctx, op_id, path)

    # URL-only operations are useful, but never claim a method/schema not observed.
    for url in urls.values():
        classes = classify_endpoint(url["url"])
        if not _looks_like_api(url["url"], classes):
            continue
        origin = _origin(url["url"])
        path = _path(url["url"])
        protocol = "graphql" if "graphql" in classes else "http"
        op_id = ctx.repo.upsert_endpoint_operation(
            ctx.program_id, origin, url["method"] or "GET", _template(path),
            asset_id=url["asset_id"], url_id=url["id"], protocol=protocol,
            auth_mode=_auth_mode(path), auth_required=_auth_required(path),
            side_effect=_side_effect(url["method"], path), sensitivity=_sensitivity(path),
            schema={"classification": classes}, source=url["source"], confidence=0.6,
        )
        operations += 1
        inputs += _add_url_inputs(ctx, op_id, url, params_by_url)
        inputs += _add_path_inputs(ctx, op_id, path)

    _graph_operations(ctx)
    ctx.logger.info("api_surface_modeled", program=ctx.program_name,
                    operations=operations, inputs=inputs)
    return SurfaceModelResult(operations=operations, inputs=inputs)


def _add_documented_inputs(ctx: Context, operation_id: int, row) -> int:
    try:
        params = json.loads(row["params_json"] or "{}")
    except json.JSONDecodeError:
        params = {}
    if not isinstance(params, dict):
        return 0
    added = 0
    for name, location in params.items():
        loc = str(location or "unknown").lower()
        object_type = _object_type(str(name))
        ctx.repo.add_endpoint_input(
            operation_id, str(name), loc, object_type=object_type,
            sensitivity="identifier" if object_type else "unknown", source="openapi",
            confidence=0.85,
        )
        added += 1
    return added


def _add_url_inputs(ctx: Context, operation_id: int, url, params_by_url: dict[int, list]) -> int:
    added = 0
    for name, _value in parse_qsl(urlsplit(url["url"]).query, keep_blank_values=True):
        object_type = _object_type(name)
        ctx.repo.add_endpoint_input(
            operation_id, name, "query", object_type=object_type,
            sensitivity="identifier" if object_type else "unknown", source="url",
            confidence=0.65,
        )
        added += 1
    for param in params_by_url.get(url["id"], []):
        object_type = _object_type(param["name"])
        ctx.repo.add_endpoint_input(
            operation_id, param["name"], "query", object_type=object_type,
            sensitivity="identifier" if object_type else "unknown", source=param["source"],
            confidence=0.7,
        )
        added += 1
    return added


def _add_path_inputs(ctx: Context, operation_id: int, path: str) -> int:
    added = 0
    for name in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", path):
        object_type = _object_type(name) or name.rstrip("_id")
        ctx.repo.add_endpoint_input(
            operation_id, name, "path", required=True, object_type=object_type,
            sensitivity="identifier", source="path_template", confidence=0.8,
        )
        added += 1
    return added


def _graph_operations(ctx: Context) -> None:
    program = ctx.repo.upsert_intelligence_node(
        ctx.program_id, "program", f"program:{ctx.program_id}", ctx.program_name,
        data={"program": ctx.program_name}, confidence=1.0, source="program")
    for op in ctx.repo.list_endpoint_operations(ctx.program_id):
        key = f"operation:{op['id']}"
        label = f"{op['method']} {op['origin']}{op['path_template']}"
        node = ctx.repo.upsert_intelligence_node(
            ctx.program_id, "endpoint", key, label, asset_id=op["asset_id"], url_id=op["url_id"],
            data={"method": op["method"], "protocol": op["protocol"],
                  "auth_required": bool(op["auth_required"]), "side_effect": op["side_effect"],
                  "sensitivity": op["sensitivity"]}, confidence=op["confidence"], source=op["source"])
        ctx.repo.upsert_intelligence_edge(ctx.program_id, program, node, "exposes",
                                          confidence=op["confidence"], source="endpoint_model")
        for inp in ctx.repo.list_endpoint_inputs(op["id"]):
            input_node = ctx.repo.upsert_intelligence_node(
                ctx.program_id, "input", f"operation-input:{inp['id']}", inp["name"],
                data={"location": inp["location"], "object_type": inp["object_type"],
                      "sensitivity": inp["sensitivity"]}, confidence=inp["confidence"], source=inp["source"])
            ctx.repo.upsert_intelligence_edge(ctx.program_id, node, input_node, "has_input",
                                              confidence=inp["confidence"], source="endpoint_model")


def _urls_matching_path(urls, path: str):
    wanted = _path(path)
    return [u for u in urls if _path(u["url"]) == wanted]


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url if "://" in url else "https://" + url)
        return f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""
    except ValueError:
        return ""


def _path(url: str) -> str:
    try:
        return urlsplit(url if "://" in url else "https://" + url).path or "/"
    except ValueError:
        return "/"


def _template(path: str) -> str:
    out = []
    for segment in path.split("/"):
        if _NUMBER_SEGMENT.match(segment) or _UUID_SEGMENT.match(segment):
            out.append("{id}")
        else:
            out.append(segment)
    return "/".join(out) or "/"


def _looks_like_api(url: str, classes: list[str]) -> bool:
    return bool({"api", "graphql", "json"} & set(classes)) or "/api/" in url.lower()


def _auth_required(path: str) -> bool:
    lower = path.lower()
    return any(token in lower for token in ("/me", "/account", "/user", "/admin", "/order", "/invoice", "/tenant"))


def _auth_mode(path: str) -> str:
    lower = path.lower()
    if any(token in lower for token in ("oauth", "oidc", "authorize", "token")):
        return "oauth"
    if "jwt" in lower:
        return "jwt"
    if any(token in lower for token in ("login", "session", "signin")):
        return "session"
    return "unknown"


def _side_effect(method: str | None, path: str) -> str:
    lower = path.lower()
    if any(token in lower for token in ("payment", "checkout", "billing", "invoice", "refund")):
        return "financial"
    if any(token in lower for token in ("role", "permission", "admin", "invite")):
        return "privilege"
    method = (method or "GET").upper()
    return {"GET": "read", "HEAD": "read", "OPTIONS": "read", "POST": "create",
            "PUT": "update", "PATCH": "update", "DELETE": "delete"}.get(method, "unknown")


def _sensitivity(path: str) -> str:
    lower = path.lower()
    if any(token in lower for token in ("admin", "role", "permission", "staff")):
        return "admin"
    if any(token in lower for token in ("payment", "checkout", "billing", "invoice", "refund")):
        return "financial"
    if any(token in lower for token in ("tenant", "organization", "workspace", "team")):
        return "tenant_data"
    if any(token in lower for token in ("user", "account", "profile", "order", "document", "file")):
        return "user_data"
    return "public"


def _object_type(name: str) -> str | None:
    if not _OBJECT_INPUT.search(name):
        return None
    cleaned = re.sub(r"(?i)(?:_?id|uuid|guid)$", "", name).strip("_")
    return cleaned or "object"
