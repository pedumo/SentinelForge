"""Derive object references from normalized API operations without active testing."""
from __future__ import annotations

from dataclasses import dataclass

from hunting.api.schema_analyzer import classify_input


@dataclass(frozen=True)
class ObjectMapResult:
    references: int


def map_objects(ctx) -> ObjectMapResult:
    """Enrich operation inputs with conservative object-reference metadata."""
    references = 0
    for operation in ctx.repo.list_endpoint_operations(ctx.program_id):
        for item in ctx.repo.list_endpoint_inputs(operation["id"]):
            risk = classify_input(item["name"], item["location"])
            if not risk.object_reference:
                continue
            ctx.repo.add_endpoint_input(
                operation["id"], item["name"], item["location"], data_type=item["data_type"],
                required=bool(item["required"]), object_type=item["object_type"] or _type_from_path(operation["path_template"]),
                sensitivity="identifier", source="object_mapper", confidence=max(item["confidence"], 0.75),
            )
            references += 1
    ctx.logger.info("api_objects_mapped", program=ctx.program_name, references=references)
    return ObjectMapResult(references=references)


def _type_from_path(path: str) -> str:
    parts = [p for p in path.split("/") if p and not p.startswith("{")]
    return parts[-1].rstrip("s") if parts else "object"
