"""Schema helpers used by passive API modeling and research planning."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class InputRisk:
    name: str
    location: str
    object_reference: bool
    sensitive: bool


def classify_input(name: str, location: str) -> InputRisk:
    """Classify an input for planning; this makes no request and no claim."""
    lower = (name or "").lower()
    object_reference = lower == "id" or lower.endswith("_id") or any(
        token in lower for token in ("uuid", "guid", "account", "tenant", "user", "order", "invoice", "resource"))
    sensitive = object_reference or any(
        token in lower for token in ("role", "permission", "token", "email", "payment", "coupon", "quantity"))
    return InputRisk(name=name, location=location, object_reference=object_reference, sensitive=sensitive)
