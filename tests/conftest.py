import os
import sys
from pathlib import Path

# Make the hunt package importable from tests regardless of CWD.
_HUNT = Path(__file__).resolve().parent.parent
if str(_HUNT) not in sys.path:
    sys.path.insert(0, str(_HUNT))

# Hermetic mode: hunting network stages (wellknown/js/api/verify) skip when the
# pipeline is exercised with stub tools, so integration tests never leave the
# sandbox. The stages themselves are covered by fixture-server unit tests.
os.environ.setdefault("HUNT_HERMETIC", "1")

import pytest


@pytest.fixture()
def tmp_db(tmp_path):
    """Return a temp sqlite connection with schema applied + repository."""
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    db_path = tmp_path / "test.db"
    conn = connect(db_path)
    apply_schema(conn)
    return {"conn": conn, "repo": Repository(conn), "path": str(db_path)}


@pytest.fixture()
def tmp_config(tmp_path):
    from config.settings import Config, DEFAULT_CONFIG
    cfg = Config(
        raw=DEFAULT_CONFIG, db_path=str(tmp_path / "h.db"),
        output_dir=str(tmp_path / "out"),
        log_level="INFO", log_json_file=str(tmp_path / "h.log"),
        redact_secrets=True, timeouts=DEFAULT_CONFIG["timeouts"],
        rate=DEFAULT_CONFIG["rate"], concurrency=DEFAULT_CONFIG["concurrency"],
        tools_enabled=DEFAULT_CONFIG["tools"]["enabled"],
        tool_path_prefix="", nuclei=DEFAULT_CONFIG["nuclei"],
        ports=DEFAULT_CONFIG["ports"], safety=DEFAULT_CONFIG["safety"],
        client=DEFAULT_CONFIG["client"], engines=DEFAULT_CONFIG["engines"],
        candidates=DEFAULT_CONFIG["candidates"], js=DEFAULT_CONFIG["js"],
        api=DEFAULT_CONFIG["api"], wellknown=DEFAULT_CONFIG["wellknown"],
        auth=DEFAULT_CONFIG["auth"], intelligence=DEFAULT_CONFIG["intelligence"],
        research=DEFAULT_CONFIG["research"],
        business_logic=DEFAULT_CONFIG["business_logic"],
        valuation=DEFAULT_CONFIG["valuation"],
    )
    return cfg
