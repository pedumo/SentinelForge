"""Database operation + migration tests."""
from database.schema import apply_schema, current_version


def test_schema_applies_idempotently(tmp_db):
    apply_schema(tmp_db["conn"])
    apply_schema(tmp_db["conn"])
    assert current_version(tmp_db["conn"]) >= 3


def test_program_and_scope_crud(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    pid2 = repo.get_or_create_program("example.com")
    assert pid == pid2
    repo.add_scope_rule(pid, "domain", "example.com", excluded=False)
    rules = repo.list_scope_rules(pid)
    assert len(rules) == 1 and rules[0]["pattern"] == "example.com"


def test_asset_dedup(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    a1 = repo.upsert_asset(pid, "www.example.com", "subdomain", "subfinder")
    a2 = repo.upsert_asset(pid, "www.example.com", "subdomain", "assetfinder")
    assert a1 == a2
    assets = repo.list_assets(pid, asset_type="subdomain")
    assert len(assets) == 1


def test_finding_dedup_by_fingerprint(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    fp = "abc123"
    f1 = repo.insert_finding(pid, fp, template_id="T", severity="high",
                             matched_url="https://x.com/a", host="x.com")
    f2 = repo.insert_finding(pid, fp, template_id="T", severity="high",
                             matched_url="https://x.com/a", host="x.com")
    assert f1 == f2  # same fingerprint collapses to one row
    assert len(repo.list_findings(pid)) == 1


def test_checkpoint_roundtrip(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    repo.set_checkpoint(pid, "recon", {"status": "done"})
    cp = repo.get_checkpoint(pid, "recon")
    assert cp == {"status": "done"}
    repo.clear_checkpoint(pid, "recon")
    assert repo.get_checkpoint(pid, "recon") is None


def test_evidence_and_errors(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    fp = "x"
    fid = repo.insert_finding(pid, fp, template_id="T", severity="low")
    repo.add_evidence(fid, "scanner", content="matched", status_code=200)
    assert len(repo.list_evidence(fid)) == 1
    repo.log_error(pid, "scan", "nuclei", "boom")
    assert len(repo.list_errors(pid)) == 1


def test_foreign_key_cascade(tmp_db):
    repo = tmp_db["repo"]
    pid = repo.get_or_create_program("example.com")
    repo.add_scope_rule(pid, "domain", "example.com")
    # deleting program cascades scope rules
    tmp_db["conn"].execute("DELETE FROM programs WHERE id=?", (pid,))
    tmp_db["conn"].commit()
    assert len(repo.list_scope_rules(pid)) == 0
