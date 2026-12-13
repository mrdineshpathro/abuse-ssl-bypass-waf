from __future__ import annotations

import json
from pathlib import Path

import pytest

from tlswaf.config import AppConfig, app_config_from_dict, load_app_config
from tlswaf.errors import ConfigurationError


def test_load_app_config_defaults(tmp_path: Path) -> None:
    p = tmp_path / "config.json"
    p.write_text("{}", encoding="utf-8")
    cfg = load_app_config(p)
    assert isinstance(cfg, AppConfig)
    assert cfg.port == 443
    assert cfg.authorize is False


def test_load_app_config_valid(tmp_path: Path) -> None:
    p = tmp_path / "config.json"
    p.write_text(
        json.dumps(
            {
                "target": "https://localhost:8443",
                "authorize": True,
                "formats": ["json", "html"],
                "timeout_seconds": 10,
                "output_prefix": "my-report",
            }
        ),
        encoding="utf-8",
    )
    cfg = load_app_config(p)
    assert cfg.target == "localhost"
    assert cfg.port == 8443
    assert cfg.authorize is True
    assert cfg.formats == ["json", "html"]
    assert cfg.timeout_seconds == 10.0


def test_load_app_config_rejects_unknown_keys(tmp_path: Path) -> None:
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"nope": True}), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Unknown key"):
        load_app_config(p)


def test_load_app_config_rejects_bad_types() -> None:
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"timeout_seconds": "fast"})
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"formats": "json"})
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"authorize": "yes"})


def test_load_app_config_rejects_invalid_json(tmp_path: Path) -> None:
    p = tmp_path / "config.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="not valid JSON"):
        load_app_config(p)


def test_load_app_config_rejects_quiet_with_verbose() -> None:
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"quiet": True, "verbose": True})


def test_safe_dict_redacts() -> None:
    cfg = AppConfig()
    safe = cfg.to_safe_dict()
    assert "target" in safe
