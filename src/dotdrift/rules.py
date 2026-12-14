"""Validation rules and contract checks for .env files."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections.abc import Sequence
from urllib.parse import urlparse

from dotdrift.models import DriftConfig, EnvEntry, EnvFile, Finding, RuleSpec, Severity
from dotdrift.secrets import is_placeholder_value, is_sensitive_key

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_BOOL_VALUES = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})


def _parse_numeric(value: str, expected_type: str) -> float | None:
    if expected_type in ("int", "port"):
        try:
            int_val = int(value, 10)
        except ValueError:
            return None
        if expected_type == "port" and not (1 <= int_val <= 65535):
            return None
        return float(int_val)
    if expected_type == "float":
        try:
            flt_val = float(value)
        except ValueError:
            return None
        if not math.isfinite(flt_val):
            return None
        return flt_val
    return None


def _validate_type(value: str, expected_type: str) -> tuple[bool, float | None, str]:
    """Validate a value string against a supported RuleSpec type."""
    if expected_type == "str":
        return True, None, ""
    if expected_type == "int":
        num = _parse_numeric(value, "int")
        if num is None:
            return False, None, f"expected integer, got {value!r}"
        return True, num, ""
    if expected_type == "port":
        num = _parse_numeric(value, "port")
        if num is None:
            return False, None, f"expected TCP/UDP port (1-65535), got {value!r}"
        return True, num, ""
    if expected_type == "float":
        num = _parse_numeric(value, "float")
        if num is None:
            return False, None, f"expected finite number, got {value!r}"
        return True, num, ""
    if expected_type == "bool":
        if value.lower() not in _BOOL_VALUES:
            return False, None, f"expected boolean (true/false/1/0/yes/no/on/off), got {value!r}"
        return True, None, ""
    if expected_type == "url":
        parsed = urlparse(value)
        if not parsed.scheme or not _SCHEME_RE.match(parsed.scheme):
            return False, None, f"expected valid URL with scheme, got {value!r}"
        if not parsed.netloc and not (parsed.scheme in ("sqlite", "file") and parsed.path):
            return False, None, f"expected valid URL with host/authority, got {value!r}"
        return True, None, ""
    if expected_type == "email":
        if not _EMAIL_RE.match(value):
            return False, None, f"expected valid email address, got {value!r}"
        return True, None, ""
    if expected_type == "json":
        try:
            json.loads(value)
        except json.JSONDecodeError as exc:
            return False, None, f"expected valid JSON ({exc.msg})"
        return True, None, ""
    if expected_type == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False, None, f"expected valid IPv4/IPv6 address, got {value!r}"
        return True, None, ""
    if expected_type == "host":
        try:
            ipaddress.ip_address(value)
            return True, None, ""
        except ValueError:
            pass
        if len(value) > 253 or not _HOSTNAME_RE.match(value):
            return False, None, f"expected valid hostname or IP, got {value!r}"
        return True, None, ""
    if expected_type == "path":
        if "\x00" in value or not value.strip():
            return False, None, f"expected valid filesystem path, got {value!r}"
        return True, None, ""
    return False, None, f"unsupported type {expected_type!r}"


def build_effective_rules(
    example_file: EnvFile | None,
    config: DriftConfig,
) -> dict[str, RuleSpec]:
    """Merge inline `@dotdrift` annotations from `.env.example` with TOML config rules."""
    merged: dict[str, RuleSpec] = {}
    if example_file is not None:
        for entry in example_file.entries:
            if entry.annotation is not None:
                merged[entry.key] = entry.annotation

    for key, cfg_rule in config.rules.items():
        if key in merged:
            merged[key] = merged[key].merged_with(cfg_rule)
        else:
            merged[key] = cfg_rule

    return merged


def validate_entry_against_rule(
    entry: EnvEntry,
    rule: RuleSpec,
    file_label: str,
) -> list[Finding]:
    """Validate a single EnvEntry against its effective RuleSpec."""
    findings: list[Finding] = []
    val = entry.value

    if val == "":
        if rule.required and not rule.allow_empty:
            findings.append(
                Finding(
                    code="DD203",
                    severity=Severity.ERROR,
                    key=entry.key,
                    file=file_label,
                    line=entry.line,
                    message=f"Required variable '{entry.key}' must not be empty",
                )
            )
        return findings

    valid, numeric_val, err_msg = _validate_type(val, rule.type)
    if not valid:
        findings.append(
            Finding(
                code="DD301",
                severity=Severity.ERROR,
                key=entry.key,
                file=file_label,
                line=entry.line,
                message=f"Invalid value for '{entry.key}': {err_msg}",
            )
        )
        return findings

    if rule.enum and val not in rule.enum:
        allowed = ", ".join(rule.enum)
        findings.append(
            Finding(
                code="DD302",
                severity=Severity.ERROR,
                key=entry.key,
                file=file_label,
                line=entry.line,
                message=f"Value {val!r} for '{entry.key}' is not one of: {allowed}",
            )
        )

    if rule.pattern is not None and not re.search(rule.pattern, val):
        findings.append(
            Finding(
                code="DD303",
                severity=Severity.ERROR,
                key=entry.key,
                file=file_label,
                line=entry.line,
                message=f"Value for '{entry.key}' does not match pattern /{rule.pattern}/",
            )
        )

    if numeric_val is not None:
        if rule.min_value is not None and numeric_val < rule.min_value:
            findings.append(
                Finding(
                    code="DD304",
                    severity=Severity.ERROR,
                    key=entry.key,
                    file=file_label,
                    line=entry.line,
                    message=f"Value {val} for '{entry.key}' is below minimum {rule.min_value:g}",
                )
            )
        if rule.max_value is not None and numeric_val > rule.max_value:
            findings.append(
                Finding(
                    code="DD304",
                    severity=Severity.ERROR,
                    key=entry.key,
                    file=file_label,
                    line=entry.line,
                    message=f"Value {val} for '{entry.key}' exceeds maximum {rule.max_value:g}",
                )
            )

    if rule.min_length is not None and len(val) < rule.min_length:
        findings.append(
            Finding(
                code="DD305",
                severity=Severity.ERROR,
                key=entry.key,
                file=file_label,
                line=entry.line,
                message=f"Value for '{entry.key}' is shorter than min_length={rule.min_length}",
            )
        )
    if rule.max_length is not None and len(val) > rule.max_length:
        findings.append(
            Finding(
                code="DD305",
                severity=Severity.ERROR,
                key=entry.key,
                file=file_label,
                line=entry.line,
                message=f"Value for '{entry.key}' exceeds max_length={rule.max_length}",
            )
        )

    return findings


def validate_env_files(
    env_file: EnvFile | None,
    example_file: EnvFile | None,
    config: DriftConfig,
    env_layers: Sequence[EnvFile] | None = None,
) -> tuple[list[Finding], int]:
    """Validate `.env` (or merged layers) and `.env.example` syntax, drift, duplicates, and rules."""
    findings: list[Finding] = []
    effective_rules = build_effective_rules(example_file, config)

    env_label = str(env_file.path) if env_file and env_file.path else config.env_file
    example_label = (
        str(example_file.path) if example_file and example_file.path else config.example_file
    )

    # 1. Parse issues
    if example_file is not None:
        for issue in example_file.issues:
            findings.append(
                Finding(
                    code="DD001",
                    severity=Severity.ERROR,
                    file=issue.source_file or example_label,
                    line=issue.line,
                    message=f"Syntax error ({issue.code}): {issue.message}",
                )
            )
        for key, dup_entries in example_file.duplicates().items():
            if key in config.ignore_keys:
                continue
            lines_str = ", ".join(str(e.line) for e in dup_entries)
            findings.append(
                Finding(
                    code="DD102",
                    severity=Severity.WARNING,
                    key=key,
                    file=example_label,
                    line=dup_entries[-1].line,
                    message=f"Duplicate key '{key}' in template (lines {lines_str})",
                )
            )

    if env_file is None:
        return findings, len(example_file.keys) if example_file else 0

    for issue in env_file.issues:
        findings.append(
            Finding(
                code="DD001",
                severity=Severity.ERROR,
                file=issue.source_file or env_label,
                line=issue.line,
                message=f"Syntax error ({issue.code}): {issue.message}",
            )
        )

    layers_for_dups = list(env_layers) if env_layers is not None else [env_file]
    for layer in layers_for_dups:
        layer_label = str(layer.path) if layer.path is not None else env_label
        for key, dup_entries in layer.duplicates().items():
            if key in config.ignore_keys:
                continue
            lines_str = ", ".join(str(e.line) for e in dup_entries)
            findings.append(
                Finding(
                    code="DD101",
                    severity=Severity.WARNING,
                    key=key,
                    file=layer_label,
                    line=dup_entries[-1].line,
                    message=f"Duplicate key '{key}' in env file (lines {lines_str})",
                )
            )

    env_map = env_file.as_dict()
    example_map = example_file.as_dict() if example_file is not None else {}

    # 2. Missing keys (declared in .env.example or required in config rules)
    expected_keys: list[str] = list(example_map.keys())
    for rule_key, cfg_rule in effective_rules.items():
        if cfg_rule.required and rule_key not in example_map:
            expected_keys.append(rule_key)

    for key in expected_keys:
        if key in config.ignore_keys:
            continue
        if key not in env_map:
            ex_entry = example_map.get(key)
            findings.append(
                Finding(
                    code="DD201",
                    severity=Severity.ERROR,
                    key=key,
                    file=env_label,
                    line=ex_entry.line if ex_entry else None,
                    message=f"Missing required variable '{key}' in {env_label}",
                    hint=(
                        f"Declared in {example_label}:{ex_entry.line}"
                        if ex_entry
                        else "Required by dotdrift rule configuration"
                    ),
                )
            )

    # 3. Extra keys in .env not documented in .env.example
    if example_file is not None:
        extra_severity = Severity.ERROR if config.strict_extra else Severity.WARNING
        for key, entry in env_map.items():
            if key in config.ignore_keys:
                continue
            if key not in example_map:
                entry_file = entry.source_file or env_label
                findings.append(
                    Finding(
                        code="DD202",
                        severity=extra_severity,
                        key=key,
                        file=entry_file,
                        line=entry.line,
                        message=(
                            f"Undocumented variable '{key}' exists in {entry_file} "
                            f"but is missing from {example_label}"
                        ),
                        hint="Run `dotdrift sync --diff` to update your template safely.",
                    )
                )

    # 4. Per-entry value validation
    checked_keys = 0
    for key, entry in env_map.items():
        if key in config.ignore_keys:
            continue
        checked_keys += 1
        entry_file = entry.source_file or env_label
        rule = effective_rules.get(key)

        # Unquoted leading/trailing whitespace warning (ignoring separator before inline `# comment`)
        if entry.quote is None and entry.raw_value != "":
            raw_val = entry.raw_value.rstrip("\r\n")
            comment_idx = next(
                (
                    i
                    for i, ch in enumerate(raw_val)
                    if ch == "#" and i > 0 and raw_val[i - 1].isspace()
                ),
                None,
            )
            has_leading_ws = bool(raw_val) and raw_val[0] in (" ", "\t")
            has_trailing_ws = comment_idx is None and bool(raw_val) and raw_val[-1] in (" ", "\t")
            if has_leading_ws or has_trailing_ws:
                findings.append(
                    Finding(
                        code="DD306",
                        severity=Severity.WARNING,
                        key=key,
                        file=entry_file,
                        line=entry.line,
                        message=f"Unquoted value for '{key}' has surrounding whitespace",
                        hint="Remove extra whitespace or quote the value explicitly.",
                    )
                )

        if rule is not None:
            findings.extend(validate_entry_against_rule(entry, rule, entry_file))
        elif entry.value == "" and config.check_empty:
            findings.append(
                Finding(
                    code="DD204",
                    severity=Severity.WARNING,
                    key=key,
                    file=entry_file,
                    line=entry.line,
                    message=f"Variable '{key}' has an empty value",
                    hint="Set a value or mark `# @dotdrift allow_empty=true` if intentional.",
                )
            )

        # Unchanged placeholder check (e.g., forgot to replace copied .env.example placeholder)
        ex_entry = example_map.get(key)
        is_important = bool(rule and (rule.secret or rule.required)) or is_sensitive_key(key)
        if (
            is_important
            and entry.value
            and ex_entry is not None
            and entry.value == ex_entry.value
            and is_placeholder_value(entry.value, config.allow_placeholders)
        ):
            findings.append(
                Finding(
                    code="DD307",
                    severity=Severity.WARNING,
                    key=key,
                    file=entry_file,
                    line=entry.line,
                    message=(
                        f"Variable '{key}' still uses the placeholder value from {example_label}"
                    ),
                    hint="Replace the placeholder with a real local/environment value.",
                )
            )

    return findings, checked_keys
