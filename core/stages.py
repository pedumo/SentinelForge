"""Stage registry: maps stage names to their implementations.

A stage whose required tool is not installed maps to None, so the pipeline skips
it gracefully instead of crashing. Stage order defines the canonical run order.
"""
from __future__ import annotations

from core.context import Context
from core.pipeline import Pipeline
from crawling.stages import urls_stage
from classification.stages import classify_stage, params_stage
from dns.stages import dns_stage
from httpintel.stages import http_stage
from hunting.api_discovery import api_stage
from hunting.candidates import candidates_stage
from hunting.js_analysis import js_stage
from hunting.verify import verify_stage
from hunting.wellknown import wellknown_stage
from recon.stages import recon_stage
from scanning.nuclei import scan_stage
from scanning.ports import ports_stage
from technology.stages import tech_stage
from triage.stages import triage_stage

# passive stages run automatically; active stages require --allow-active
PASSIVE_STAGES = ["recon", "dns", "http", "urls", "wellknown", "js", "api",
                  "classify", "params", "tech", "candidates"]
ACTIVE_STAGES = ["ports", "scan", "verify"]


def build_stages(ctx: Context) -> Pipeline:
    registry = {
        "recon": recon_stage,
        "dns": dns_stage if ctx.has("dnsx") else None,
        "http": http_stage,
        "urls": urls_stage,
        "wellknown": wellknown_stage,
        "js": js_stage,
        "api": api_stage,
        "classify": classify_stage,
        "params": params_stage,
        "tech": tech_stage,
        "candidates": candidates_stage,
        "ports": ports_stage,
        "scan": scan_stage if ctx.has("nuclei") else None,
        "verify": verify_stage,
        "triage": triage_stage,
    }
    return Pipeline(registry)


def default_run_order(active: bool) -> list[str]:
    order = PASSIVE_STAGES + ACTIVE_STAGES + ["triage"]
    return order if active else PASSIVE_STAGES + ["triage"]
