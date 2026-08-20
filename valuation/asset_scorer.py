"""Per-asset expected-value scoring from the attack-surface model.

Signals (all derived from existing inventory — no requests are made):
  - modeled operation sensitivity (financial/admin/tenant_data/user_data)
    drives the impact weight,
  - surface exposure (API endpoints, URLs, technologies) drives likelihood,
  - cloud/external resource indicators add scope-correlation attention.

The result is a research-time ranking, not a vulnerability assertion.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

_SENSITIVITY_IMPACT = {
    "financial": 0.95, "admin": 0.90, "tenant_data": 0.85,
    "user_data": 0.75, "public": 0.30, "unknown": 0.45,
}


@dataclass(frozen=True)
class AssetScore:
    asset_id: int
    asset_value: str
    asset_type: str
    ev: float
    impact: float
    exposure: float
    attention: bool = False
    reason: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "asset_id": self.asset_id, "asset_value": self.asset_value,
            "asset_type": self.asset_type, "ev": round(self.ev, 4),
            "impact": round(self.impact, 3), "exposure": round(self.exposure, 3),
            "attention": self.attention, "reason": self.reason,
        }


def score_assets(repo, program_id: int,
                 valuation_cfg: dict[str, Any] | None = None,
                 limit: int = 100) -> list[AssetScore]:
    """Rank assets in one program by expected research value. Never writes."""
    valuation_cfg = valuation_cfg or {}
    assets = repo.list_assets(program_id)
    out: list[AssetScore] = []

    op_sensitivity = _sensitivity_map(repo, program_id)
    url_counts = _counts(repo, "SELECT asset_id, COUNT(*) FROM urls "
                                  "WHERE program_id=? GROUP BY asset_id", program_id)
    tech_counts = _counts(repo, "SELECT u.asset_id, COUNT(*) FROM technologies t "
                                "LEFT JOIN urls u ON u.id=t.url_id "
                                "WHERE t.program_id=? GROUP BY u.asset_id", program_id)
    api_counts = _counts(repo, "SELECT u.asset_id, COUNT(*) FROM api_endpoints a "
                               "LEFT JOIN urls u ON u.id=a.url_id "
                               "WHERE a.program_id=? GROUP BY u.asset_id", program_id)
    cloud_assets = set(_cloud_asset_ids(repo, program_id))

    for asset in assets:
        aid = asset["id"]
        sensitivity = op_sensitivity.get(aid, "unknown")
        impact = _SENSITIVITY_IMPACT.get(sensitivity, 0.45)
        exposure = _bounded(
            0.2
            + 0.25 * min(1.0, url_counts.get(aid, 0) / 50.0)
            + 0.25 * min(1.0, api_counts.get(aid, 0) / 20.0)
            + 0.15 * min(1.0, tech_counts.get(aid, 0) / 5.0)
        )
        attention = aid in cloud_assets
        ev = round(impact * (0.4 + 0.6 * exposure) + (0.05 if attention else 0.0), 4)
        reason = [
            f"sensitivity={sensitivity} (impact={impact:.2f})",
            f"exposure={exposure:.2f} (urls={url_counts.get(aid, 0)}, "
            f"api={api_counts.get(aid, 0)}, techs={tech_counts.get(aid, 0)})",
        ]
        if attention:
            reason.append("cloud/external resource indicator: correlate ownership "
                          "with program scope before testing")
        out.append(AssetScore(
            asset_id=aid, asset_value=asset["value"],
            asset_type=asset["asset_type"], ev=ev, impact=impact,
            exposure=exposure, attention=attention, reason=reason,
        ))

    out.sort(key=lambda s: s.ev, reverse=True)
    return out[:max(1, limit)]


def _sensitivity_map(repo, program_id: int) -> dict[int, str]:
    rows = repo.conn.execute(
        "SELECT asset_id, MAX(CASE sensitivity WHEN 'financial' THEN 4 "
        "WHEN 'admin' THEN 3 WHEN 'tenant_data' THEN 2 WHEN 'user_data' THEN 1 "
        "ELSE 0 END) AS rank FROM endpoint_operations "
        "WHERE program_id=? AND asset_id IS NOT NULL GROUP BY asset_id",
        (program_id,),
    ).fetchall()
    rank_to_sensitivity = {4: "financial", 3: "admin", 2: "tenant_data",
                           1: "user_data", 0: "public"}
    return {row["asset_id"]: rank_to_sensitivity[row["rank"]] for row in rows}


def _counts(repo, sql: str, program_id: int) -> dict[int, int]:
    rows = repo.conn.execute(sql, (program_id,)).fetchall()
    return {row[0]: int(row[1]) for row in rows}


def _cloud_asset_ids(repo, program_id: int) -> list[int]:
    rows = repo.conn.execute(
        "SELECT DISTINCT asset_id FROM intelligence_nodes "
        "WHERE program_id=? AND node_type='cloud' AND asset_id IS NOT NULL",
        (program_id,),
    ).fetchall()
    return [int(r["asset_id"]) for r in rows]


def _bounded(value: float) -> float:
    return max(0.0, min(float(value), 1.0))