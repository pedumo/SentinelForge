"""Config loading/validation tests."""
import pytest

from config.settings import load_config, write_default_config, DEFAULT_CONFIG


def test_default_config_loads(tmp_path):
    cfg = load_config(None)
    assert cfg.db_path
    assert cfg.tools_enabled
    assert cfg.concurrency["http_threads"] > 0


def test_invalid_rate_raises(tmp_path):
    import yaml
    from copy import deepcopy
    bad = deepcopy(DEFAULT_CONFIG)  # deep copy: never mutate the global default
    bad["rate"]["http_requests_per_second"] = "fast"
    p = tmp_path / "bad.yaml"
    p.write_text(yaml.safe_dump(bad))
    with pytest.raises(ValueError):
        load_config(p)


def test_write_and_reload(tmp_path):
    p = tmp_path / "config.yaml"
    write_default_config(p)
    cfg = load_config(p)
    assert cfg.rate["http_requests_per_second"] == 10


def test_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNT_HTTP_THREADS", "99")
    cfg = load_config(None)
    assert cfg.concurrency["http_threads"] == 99
