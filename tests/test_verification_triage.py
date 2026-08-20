"""Verification engine + AI triage tests. Must never fabricate verification."""
import pytest

from verification.engine import (verify_finding, VERIFIED,
                                 NEEDS_MANUAL_VERIFICATION, NOT_VERIFIED)
from ai.triage import heuristic_triage, AITriageResult


@pytest.fixture()
def seeded(tmp_path, tmp_config):
    from tests.helpers import build_context
    c, conn = build_context(tmp_path, tmp_config, allow_active=True)
    yield c
    conn.close()


def test_no_evidence_not_verified(seeded):
    fid = seeded.repo.insert_finding(
        seeded.program_id, "fp-noev", template_id="T", severity="high",
        matched_url="https://api.example.com/x", host="api.example.com",
        raw_json="{}")
    f = seeded.repo.list_findings(seeded.program_id)[0]
    vr = verify_finding(seeded, f)
    assert vr.outcome == NOT_VERIFIED


def test_evidence_but_no_positive_indicator_manual(seeded):
    fid = seeded.repo.insert_finding(
        seeded.program_id, "fp-m", template_id="T", severity="high",
        matched_url="https://api.example.com/x", host="api.example.com")
    seeded.repo.add_evidence(fid, "scanner", content="some non-indicative text",
                             source="nuclei")
    f = seeded.repo.list_findings(seeded.program_id)[0]
    vr = verify_finding(seeded, f)
    assert vr.outcome == NEEDS_MANUAL_VERIFICATION


def test_informational_never_auto_verified(seeded):
    fid = seeded.repo.insert_finding(
        seeded.program_id, "fp-info", template_id="T", severity="informational",
        matched_url="https://example.com/", host="example.com")
    seeded.repo.add_evidence(fid, "scanner", content="a banner string",
                             source="nuclei")
    f = seeded.repo.list_findings(seeded.program_id)[0]
    vr = verify_finding(seeded, f)
    assert vr.outcome == NEEDS_MANUAL_VERIFICATION


def test_scanner_marker_cannot_verify(seeded):
    fid = seeded.repo.insert_finding(
        seeded.program_id, "fp-sqli", template_id="CVE-2024-X",
        severity="high", matched_url="https://api.example.com/v1/users",
        host="api.example.com", raw_json="{}")
    seeded.repo.add_evidence(fid, "scanner",
                             content="CVE-2024-X https://api.example.com/v1/users "
                                     "SQL injection sql error in query",
                             source="nuclei")
    f = seeded.repo.list_findings(seeded.program_id)[0]
    vr = verify_finding(seeded, f)
    assert vr.outcome == NEEDS_MANUAL_VERIFICATION


def test_heuristic_triage_insufficient_evidence(seeded):
    fid = seeded.repo.insert_finding(
        seeded.program_id, "fp-ai", template_id="T", severity="high",
        matched_url="https://api.example.com/x", host="api.example.com")
    f = seeded.repo.list_findings(seeded.program_id)[0]
    res = heuristic_triage(seeded, f)
    assert res.classification == "manual_review"
    assert res.reason == "INSUFFICIENT_EVIDENCE"
    # never invents a severity beyond the scanner label
    assert res.severity == "high"


def test_heuristic_triage_never_invents_confirmation(seeded):
    fid = seeded.repo.insert_finding(
        seeded.program_id, "fp-ai2", template_id="T", severity="high",
        matched_url="https://api.example.com/x", host="api.example.com")
    seeded.repo.add_evidence(fid, "scanner", content="matched a header",
                             source="nuclei")
    f = seeded.repo.list_findings(seeded.program_id)[0]
    res = heuristic_triage(seeded, f)
    # ambiguous evidence -> potential / manual, never confirmed
    assert res.classification in ("potential", "manual_review")
    assert res.classification != "confirmed"


def test_triage_output_structure():
    r = AITriageResult(classification="potential", severity="medium",
                       confidence=0.4, reason="r", recommended_manual_check="c")
    d = r.to_dict()
    for key in ("classification", "severity", "confidence", "reason",
                "recommended_manual_check", "duplicate_of", "observed_fact",
                "inference", "recommendation"):
        assert key in d
