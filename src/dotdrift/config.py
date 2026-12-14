"""Configuration loader for `.dotdrift.toml` and `pyproject.toml`."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from dotdrift.models import DriftConfig, RuleSpec
from dotdrift.parser import SUPPORTED_TYPES


class ConfigError(ValueError):
    """Raised when dotdrift configuration is invalid."""


def _expect_bool(data: dict[str, Any], key: str, default: bool) -> bool:
    if key not in data:
        return default
    val = data[key]
    if not isinstance(val, bool):
        raise ConfigError(f"Config option '{key}' must be a boolean, got {type(val).__name__}")
    return val


def _expect_str(data: dict[str, Any], key: str, default: str) -> str:
    if key not in data:
        return default
    val = data[key]
    if not isinstance(val, str):
        raise ConfigError(f"Config option '{key}' must be a string, got {type(val).__name__}")
    return val


def _expect_str_list(data: dict[str, Any], key: str) -> list[str]:
    if key not in data:
        return []
    val = data[key]
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise ConfigError(f"Config option '{key}' must be a list of strings")
    return list(val)


def _parse_rule_table(key_name: str, table: dict[str, Any]) -> RuleSpec:
    if not isinstance(table, dict):
        raise ConfigError(f"Rule for '{key_name}' must be a TOML table")

    allowed_fields = {
        "type",
        "required",
        "allow_empty",
        "secret",
        "default",
        "pattern",
        "enum",
        "min",
        "max",
        "min_value",
        "max_value",
        "min_length",
        "max_length",
        "description",
    }
    unknown = set(table.keys()) - allowed_fields
    if unknown:
        unknown_list = ", ".join(sorted(unknown))
        raise ConfigError(f"Unknown rule option(s) for '{key_name}': {unknown_list}")

    rule_type = _expect_str(table, "type", "str").lower()
    if rule_type not in SUPPORTED_TYPES:
        supported = ", ".join(sorted(SUPPORTED_TYPES))
        raise ConfigError(f"Invalid type '{rule_type}' for '{key_name}'. Choose from: {supported}")

    required = _expect_bool(table, "required", False)
    allow_empty = _expect_bool(table, "allow_empty", False)
    secret = _expect_bool(table, "secret", False)

    default_val: str | None = None
    if "default" in table:
        raw_default = table["default"]
        if not isinstance(raw_default, (str, int, float, bool)):
            raise ConfigError(f"Rule '{key_name}.default' must be a scalar value")
        default_val = str(raw_default)

    pattern: str | None = None
    if "pattern" in table:
        raw_pattern = table["pattern"]
        if not isinstance(raw_pattern, str):
            raise ConfigError(f"Rule '{key_name}.pattern' must be a string")
        try:
            re.compile(raw_pattern)
        except re.error as exc:
            raise ConfigError(f"Invalid regex in '{key_name}.pattern': {exc}") from exc
        pattern = raw_pattern

    enum_values: tuple[str, ...] = ()
    if "enum" in table:
        raw_enum = table["enum"]
        if not isinstance(raw_enum, list) or not raw_enum:
            raise ConfigError(f"Rule '{key_name}.enum' must be a non-empty list")
        enum_values = tuple(str(item) for item in raw_enum)

    min_value: float | None = None
    raw_min = table.get("min", table.get("min_value"))
    if raw_min is not None:
        if isinstance(raw_min, bool) or not isinstance(raw_min, (int, float)):
            raise ConfigError(f"Rule '{key_name}.min' must be a number")
        min_value = float(raw_min)

    max_value: float | None = None
    raw_max = table.get("max", table.get("max_value"))
    if raw_max is not None:
        if isinstance(raw_max, bool) or not isinstance(raw_max, (int, float)):
            raise ConfigError(f"Rule '{key_name}.max' must be a number")
        max_value = float(raw_max)

    min_length: int | None = None
    if "min_length" in table:
        raw_ml = table["min_length"]
        if isinstance(raw_ml, bool) or not isinstance(raw_ml, int) or raw_ml < 0:
            raise ConfigError(f"Rule '{key_name}.min_length' must be a non-negative integer")
        min_length = raw_ml

    max_length: int | None = None
    if "max_length" in table:
        raw_mxl = table["max_length"]
        if isinstance(raw_mxl, bool) or not isinstance(raw_mxl, int) or raw_mxl < 0:
            raise ConfigError(f"Rule '{key_name}.max_length' must be a non-negative integer")
        max_length = raw_mxl

    description: str | None = None
    if "description" in table:
        raw_desc = table["description"]
        if not isinstance(raw_desc, str):
            raise ConfigError(f"Rule '{key_name}.description' must be a string")
        description = raw_desc

    return RuleSpec(
        type=rule_type,
        required=required,
        allow_empty=allow_empty,
        secret=secret,
        default=default_val,
        pattern=pattern,
        enum=enum_values,
        min_value=min_value,
        max_value=max_value,
        min_length=min_length,
        max_length=max_length,
        description=description,
    )


def parse_config_dict(raw: dict[str, Any]) -> DriftConfig:
    """Parse a raw TOML section dictionary into a DriftConfig."""
    rules_raw = raw.get("rules", {})
    if not isinstance(rules_raw, dict):
        raise ConfigError("Config section 'rules' must be a TOML table")

    rules = {key: _parse_rule_table(key, val) for key, val in rules_raw.items()}

    return DriftConfig(
        env_file=_expect_str(raw, "env_file", ".env"),
        env_files=_expect_str_list(raw, "env_files"),
        example_file=_expect_str(raw, "example_file", ".env.example"),
        strict_extra=_expect_bool(raw, "strict_extra", False),
        check_secrets=_expect_bool(raw, "check_secrets", True),
        check_empty=_expect_bool(raw, "check_empty", True),
        scan_code=_expect_bool(raw, "scan_code", False),
        ignore_keys=set(_expect_str_list(raw, "ignore_keys")),
        ignore_paths=_expect_str_list(raw, "ignore_paths"),
        allow_placeholders=set(_expect_str_list(raw, "allow_placeholders")),
        rules=rules,
    )


def load_config(project_root: Path, config_path: Path | None = None) -> DriftConfig:
    """Load dotdrift configuration from an explicit file, `.dotdrift.toml`, or `pyproject.toml`."""
    if config_path is not None:
        if not config_path.exists():
            raise ConfigError(f"Config file not found: {config_path}")
        try:
            data = tomllib.loads(config_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Failed to parse TOML config '{config_path}': {exc}") from exc
        if config_path.name == "pyproject.toml":
            section = data.get("tool", {}).get("dotdrift", {})
            if not isinstance(section, dict):
                raise ConfigError("[tool.dotdrift] in pyproject.toml must be a table")
            return parse_config_dict(section)
        return parse_config_dict(data)

    dotdrift_toml = project_root / ".dotdrift.toml"
    if dotdrift_toml.is_file():
        try:
            data = tomllib.loads(dotdrift_toml.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Failed to parse '{dotdrift_toml}': {exc}") from exc
        return parse_config_dict(data)

    pyproject = project_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Failed to parse '{pyproject}': {exc}") from exc
        tool_section = data.get("tool", {})
        if isinstance(tool_section, dict) and "dotdrift" in tool_section:
            section = tool_section["dotdrift"]
            if not isinstance(section, dict):
                raise ConfigError("[tool.dotdrift] in pyproject.toml must be a table")
            return parse_config_dict(section)

    return DriftConfig()
