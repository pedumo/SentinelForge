"""Reporting bundle + accurate summary language tests."""
import json
import os

import pytest

from reporting.bundle import generate_bundle, _bucket_for


@pytest.fixture()
def seeded(tmp_path, tmp_config):
    from tests.helpers import build_context
    c, conn = build_context(tmp_path, tmp_config, allow_active=True)
    yield c
    conn.close()


def test_bundle_creates_all_files(seeded):
    base = "/tmp/bundle_test_" + seeded.program_name
    paths = generate_bundle(seeded, base)
    for p in ("summary", "json", "csv"):
        assert os.path.exists(paths[p])
    reports_dir = paths["reports_dir"]
    for sub in ("verified", "manual-review", "false-positives", "execution", "failures"):
        assert os.path.isdir(os.path.join(reports_dir, sub))


def test_bundle_json_accurate(seeded):
    # one informational finding (no evidence) -> manual-review bucket
    seeded.repo.insert_finding(
        seeded.program_id, "fp-bundle", template_id="T", severity="informational",
        matched_url="https://example.com/", host="example.com")
    base = "/tmp/bundle_test_json_" + seeded.program_name
    paths = generate_bundle(seeded, base)
    data = json.load(open(paths["json"]))
    assert data["program"] == seeded.program_name
    assert len(data["findings"]) == 1
    # the finding is NOT claimed as verified
    assert data["findings"][0]["classification"] != "confirmed"


def test_bucket_mapping():
    assert _bucket_for("confirmed") == "verified"
    assert _bucket_for("VERIFIED") == "verified"
    assert _bucket_for("potential") == "manual-review"
    assert _bucket_for("manual_review") == "manual-review"
    assert _bucket_for("false_positive") == "false-positives"
