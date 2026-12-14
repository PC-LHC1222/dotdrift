"""Tests for dotdrift.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from dotdrift.config import ConfigError, load_config


def test_load_default_when_no_config_present(tmp_path: Path) -> None:
    cfg = load_config(tmp_path)
    assert cfg.env_file == ".env"
    assert cfg.example_file == ".env.example"
    assert cfg.check_secrets is True
    assert cfg.strict_extra is False


def test_load_dotdrift_toml(tmp_path: Path) -> None:
    (tmp_path / ".dotdrift.toml").write_text(
        """
env_file = ".env.local"
example_file = ".env.template"
strict_extra = true
ignore_keys = ["LEGACY_FLAG"]
ignore_paths = ["migrations"]

[rules.PORT]
type = "port"
required = true
min = 1024
max = 65535

[rules.APP_ENV]
enum = ["dev", "prod"]
""",
        encoding="utf-8",
    )
    cfg = load_config(tmp_path)
    assert cfg.env_file == ".env.local"
    assert cfg.example_file == ".env.template"
    assert cfg.strict_extra is True
    assert cfg.ignore_keys == {"LEGACY_FLAG"}
    assert cfg.ignore_paths == ["migrations"]
    assert cfg.rules["PORT"].type == "port"
    assert cfg.rules["PORT"].min_value == 1024.0
    assert cfg.rules["APP_ENV"].enum == ("dev", "prod")


def test_load_pyproject_toml_section(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "demo"

[tool.dotdrift]
scan_code = true
allow_placeholders = ["custom-placeholder"]

[tool.dotdrift.rules.API_KEY]
required = true
secret = true
min_length = 16
""",
        encoding="utf-8",
    )
    cfg = load_config(tmp_path)
    assert cfg.scan_code is True
    assert "custom-placeholder" in cfg.allow_placeholders
    assert cfg.rules["API_KEY"].secret is True
    assert cfg.rules["API_KEY"].min_length == 16


def test_invalid_config_raises_config_error(tmp_path: Path) -> None:
    bad = tmp_path / ".dotdrift.toml"
    bad.write_text('[rules.PORT]\ntype = "bogus"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid type"):
        load_config(tmp_path)

    missing = tmp_path / "missing.toml"
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path, config_path=missing)
