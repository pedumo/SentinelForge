"""Per-program expected-value scoring (v2 Layer 1 core).

Model (deliberately transparent):

    ev_per_hour = finding_rate × acceptance_rate × expected_payout × decay

- finding_rate: heuristic prior from surface richness (assets, URLs, modeled
  API operations, technologies), in findings per research hour.
- acceptance_rate: realized ratio from program_meta when submissions exist,
  else a configurable default prior.
- expected_payout: weighted payout per finding from the tier model.
- decay: freshness multiplier for the payout table (stale tables are less
  trustworthy and scores are discounted toward the default tier).

Every component is emitted in the explanation so decisions stay auditable.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from valuation import payout_model


@dataclass(frozen=True)
class ProgramScore:
    program_id: int
    program_name: str
    ev_per_hour: float
    finding_rate: float
    acceptance_rate: float
    expected_payout: float
    confidence: float
    source: str = "heuristic"
    explanation: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "program_name": self.program_name,
            "ev_per_hour": round(self.ev_per_hour, 6),
            "finding_rate": round(self.finding_rate, 6),
            "acceptance_rate": round(self.acceptance_rate, 6),
            "expected_payout": round(self.expected_payout, 2),
            "confidence": round(self.confidence, 3),
            "source": self.source,
            "explanation": self.explanation,
        }


def score_program(repo, valuation_cfg: dict[str, Any],
                  program_id: int) -> ProgramScore:
    """Score one program from inventory + program_meta. Never writes."""
    program = repo.get_program(program_id=program_id)
    if not program:
        raise ValueError(f"no program id {program_id}")
    meta = repo.get_program_meta(program_id)

    richness, counts = _surface_richness(repo, program_id)
    decay_weeks = float(valuation_cfg.get("decay_weeks", 16))
    default_tier = str(valuation_cfg.get("default_payout_tier", "standard"))

    tiers = _effective_tiers(meta, default_tier)
    payout = payout_model.expected_payout(tiers)
    decay = payout_model.decay_multiplier(
        meta["payout_synced_at"] if meta else None, decay_weeks)

    finding_rate = 0.02 + 0.15 * richness
    acceptance = _acceptance_prior(meta)
    ev = round(finding_rate * acceptance * payout * decay, 6)

    confidence = _confidence(meta, richness, payout, decay)
    explanation = _explain(meta, richness, counts, finding_rate, acceptance,
                           payout, decay, tiers, default_tier, decay_weeks)
    return ProgramScore(
        program_id=program_id, program_name=program["name"],
        ev_per_hour=ev, finding_rate=round(finding_rate, 6),
        acceptance_rate=round(acceptance, 4), expected_payout=payout,
        confidence=round(confidence, 3), explanation=explanation,
    )


def _surface_richness(repo, program_id: int) -> tuple[float, dict]:
    def count(sql: str) -> int:
        row = repo.conn.execute(sql, (program_id,)).fetchone()
        return int(row[0]) if row else 0

    assets = count("SELECT COUNT(*) FROM assets WHERE program_id=?")
    urls = count("SELECT COUNT(*) FROM urls WHERE program_id=?")
    ops = count("SELECT COUNT(*) FROM endpoint_operations WHERE program_id=?")
    techs = count("SELECT COUNT(*) FROM technologies WHERE program_id=?")
    components = [
        min(1.0, assets / 200.0),
        min(1.0, urls / 500.0),
        min(1.0, ops / 50.0),
        min(1.0, techs / 20.0),
    ]
    richness = round(sum(components) / len(components), 4)
    counts = {"assets": assets, "urls": urls, "operations": ops, "technologies": techs}
    return richness, counts


def _effective_tiers(meta, default_tier: str) -> dict[str, float]:
    if meta:
        custom = payout_model.parse_payout_json(meta["payout_json"])
        if custom:
            return custom
    return payout_model.payout_tiers_for(default_tier)


def _acceptance_prior(meta) -> float:
    if not meta:
        return 0.45
    submitted = int(meta["submitted_count"] or 0)
    if submitted <= 0:
        return 0.45
    accepted = int(meta["accepted_count"] or 0)
    return round(max(0.05, min(0.95, accepted / submitted)), 4)


def _confidence(meta, richness: float, payout: float, decay: float) -> float:
    conf = 0.4 + 0.2 * richness
    if meta:
        if payout_model.parse_payout_json(meta["payout_json"]):
            conf += 0.2
        elif meta["payout_synced_at"]:
            conf += 0.1
        if int(meta["submitted_count"] or 0) > 0:
            conf += 0.1
        if meta["disclosure"] != "unknown":
            conf += 0.05
    conf += 0.1 * (decay - 0.5)
    return max(0.1, min(0.95, conf))


def _explain(meta, richness, counts, finding_rate, acceptance, payout, decay,
             tiers, default_tier, decay_weeks) -> list[str]:
    lines = [
        f"surface_richness={richness:.2f} "
        f"(assets={counts['assets']}, urls={counts['urls']}, "
        f"operations={counts['operations']}, technologies={counts['technologies']})",
        f"finding_rate_prior={finding_rate:.4f} findings/hour (0.02 + 0.15*richness)",
        f"acceptance_prior={acceptance:.3f}"
        + ("" if not meta or not int(meta["submitted_count"] or 0)
           else f" (submitted={meta['submitted_count']}, accepted={meta['accepted_count']})"),
        f"tier={_tier_label(meta, default_tier)} "
        f"payout_map={json.dumps(tiers)}",
        f"expected_payout_per_finding=${payout:.2f} "
        f"(priors={json.dumps(payout_model.DEFAULT_SEVERITY_PRIORS)})",
        f"payout_decay={decay:.2f} "
        f"(synced={meta['payout_synced_at'] if meta else None}, window={decay_weeks}w)",
    ]
    return lines


def _tier_label(meta, default_tier: str) -> str:
    if meta:
        custom = payout_model.parse_payout_json(meta["payout_json"])
        if custom:
            return "custom"
        if meta["payout_synced_at"]:
            return "coarse"
    return f"default:{default_tier}"