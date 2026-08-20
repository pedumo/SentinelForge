"""Migration from the legacy single-table `hunt_history.db`.

Never destroys legacy data: the source DB is copied to a timestamped backup and
the original is left untouched. Imports each legacy finding into the normalized
schema:
  - old `target`  -> a program (matched by --program if given, else created), and
                     an `assets` row (status='unknown', source='legacy').
  - old `url`     -> an `urls` row with source='legacy'.
  - old `hash`    -> preserved in findings.legacy_hash; a strong fingerprint is
                     computed and stored so dedup works with new findings.
"""
from __future__ import annotations

import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from core.dedup import finding_fingerprint
from database.connection import connect
from database.repository import Repository


def migrate_legacy(legacy_db: str, new_db_path: str, program: str | None = None,
                   map_to_program: str | None = None) -> dict:
    legacy_path = Path(legacy_db)
    if not legacy_path.exists():
        raise FileNotFoundError(f"legacy DB not found: {legacy_db}")

    # Backup copy (never mutate the original)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup = legacy_path.with_name(f"{legacy_path.stem}.backup_{stamp}{legacy_path.suffix}")
    shutil.copy2(legacy_path, backup)

    conn = connect(new_db_path)
    repo = Repository(conn)
    lconn = sqlite3.connect(str(legacy_path))
    lconn.row_factory = sqlite3.Row

    # ensure target -> program mapping
    targets = _legacy_targets(lconn)
    program_ids = {}
    imported = 0
    skipped = 0
    for t in targets:
        prog_name = map_to_program or t or "legacy"
        pid = repo.get_or_create_program(prog_name, root_domain=t or None,
                                         description="migrated from legacy hunt_history.db")
        program_ids[t] = pid
        # asset row for the target root
        if t:
            repo.upsert_asset(pid, t, "domain", "legacy", status="unknown")

    rows = lconn.execute("SELECT hash, url, target FROM findings").fetchall()
    for row in rows:
        url = row["url"] or ""
        target = row["target"] or ""
        if not url:
            skipped += 1
            continue
        pid = program_ids.get(target) or program_ids.get("") or \
            repo.get_or_create_program("legacy")
        asset_id = None
        if target:
            asset_id = repo.upsert_asset(pid, target, "domain", "legacy",
                                         status="unknown")
        # url row
        host = _host_of(url)
        if host:
            repo.upsert_asset(pid, host, "subdomain", "legacy", status="unknown")
        repo.upsert_url(pid, url, "legacy", asset_id=asset_id)
        fp = finding_fingerprint(program=prog_name_of(pid, repo), url=url)
        repo.insert_finding(
            pid, fp,
            matched_url=url,
            host=host,
            source="legacy",
            status="new",
            legacy_hash=row["hash"],
        )
        imported += 1
    conn.commit()
    lconn.close()
    conn.close()
    return {"imported": imported, "skipped": skipped, "backup": str(backup),
            "targets": list(program_ids.keys())}


def prog_name_of(pid, repo) -> str:
    p = repo.get_program(program_id=pid)
    return p["name"] if p else ""


def _legacy_targets(lconn) -> list[str]:
    try:
        rows = lconn.execute("SELECT DISTINCT target FROM findings").fetchall()
        return [r["target"] or "" for r in rows]
    except sqlite3.OperationalError:
        return [""]


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url if "://" in url else "https://" + url).netloc or "").lower()
    except ValueError:
        return ""
