"""High-level orchestration for dotdrift commands and public Python API."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

from dotdrift.config import load_config
from dotdrift.models import (
    CheckReport,
    DiffItem,
    DiffReport,
    DriftConfig,
    EnvFile,
    Finding,
    ScanReport,
    Severity,
    SyncResult,
)
from dotdrift.parser import merge_env_files, parse_env_file
from dotdrift.rules import build_effective_rules, validate_env_files
from dotdrift.scanner import scan_directory
from dotdrift.secrets import audit_template_secrets, is_sensitive_key, mask_value
from dotdrift.sync import sync_example


def _resolve_path(root: Path, candidate: str | Path) -> Path:
    path = Path(candidate)
    return path if path.is_absolute() else root / path


def _normalize_env_file_arg(
    env_file: Path | str | Sequence[Path | str] | None,
    cfg: DriftConfig,
) -> list[str]:
    if env_file is None:
        return cfg.resolved_env_files()
    if isinstance(env_file, (str, Path)):
        return [str(env_file)]
    items = [str(item) for item in env_file]
    return items if items else cfg.resolved_env_files()


def scan_codebase(
    root: Path | str = ".",
    example_file: Path | str | None = None,
    config: DriftConfig | None = None,
    config_path: Path | None = None,
    include_system_vars: bool = False,
) -> ScanReport:
    """Scan source code for environment variable usage and compare against `.env.example`."""
    root_path = Path(root).resolve()
    cfg = config if config is not None else load_config(root_path, config_path)

    example_path = _resolve_path(
        root_path, example_file if example_file is not None else cfg.example_file
    )
    parsed_example: EnvFile | None = (
        parse_env_file(example_path) if example_path.is_file() else None
    )

    refs, scanned_files = scan_directory(
        root=root_path,
        ignore_paths=cfg.ignore_paths,
        ignore_keys=cfg.ignore_keys,
        include_system_vars=include_system_vars,
    )

    code_keys = sorted({ref.key for ref in refs})
    first_ref_by_key: dict[str, tuple[str, int]] = {}
    for ref in refs:
        first_ref_by_key.setdefault(ref.key, (ref.file, ref.line))

    undeclared: list[str] = []
    unused: list[str] = []
    findings: list[Finding] = []

    if parsed_example is not None:
        example_keys = {k for k in parsed_example.keys if k not in cfg.ignore_keys}
        example_map = parsed_example.as_dict()
        example_label = str(example_path)

        undeclared = [k for k in code_keys if k not in example_keys]
        unused = sorted(k for k in example_keys if k not in set(code_keys))

        for key in undeclared:
            ref_file, ref_line = first_ref_by_key[key]
            findings.append(
                Finding(
                    code="DD501",
                    severity=Severity.ERROR,
                    key=key,
                    file=ref_file,
                    line=ref_line,
                    message=(
                        f"Variable '{key}' is referenced in code ({ref_file}:{ref_line}) "
                        f"but missing from {example_label}"
                    ),
                    hint=f"Declare '{key}' in {cfg.example_file} or add it to ignore_keys.",
                )
            )

        for key in unused:
            entry = example_map[key]
            findings.append(
                Finding(
                    code="DD502",
                    severity=Severity.INFO,
                    key=key,
                    file=example_label,
                    line=entry.line,
                    message=(
                        f"Variable '{key}' is declared in {example_label} "
                        "but no static reference was found in scanned code"
                    ),
                )
            )

    return ScanReport(
        root=str(root_path),
        example_file=str(example_path) if parsed_example is not None else None,
        scanned_files=scanned_files,
        references=refs,
        undeclared=undeclared,
        unused=unused,
        findings=findings,
    )


def check_project(
    root: Path | str = ".",
    env_file: Path | str | Sequence[Path | str] | None = None,
    example_file: Path | str | None = None,
    config: DriftConfig | None = None,
    config_path: Path | None = None,
    example_only: bool = False,
    scan_code: bool | None = None,
    strict_extra: bool | None = None,
    check_secrets: bool | None = None,
) -> CheckReport:
    """Run full dotdrift audit on a project directory (supports layered env files)."""
    root_path = Path(root).resolve()
    cfg = config if config is not None else load_config(root_path, config_path)
    requested_env_files = _normalize_env_file_arg(env_file, cfg)

    effective_cfg = DriftConfig(
        env_file=requested_env_files[0],
        env_files=requested_env_files,
        example_file=str(example_file) if example_file is not None else cfg.example_file,
        strict_extra=cfg.strict_extra if strict_extra is None else strict_extra,
        check_secrets=cfg.check_secrets if check_secrets is None else check_secrets,
        check_empty=cfg.check_empty,
        scan_code=cfg.scan_code if scan_code is None else scan_code,
        ignore_keys=set(cfg.ignore_keys),
        ignore_paths=list(cfg.ignore_paths),
        allow_placeholders=set(cfg.allow_placeholders),
        rules=dict(cfg.rules),
    )

    env_paths = [_resolve_path(root_path, item) for item in requested_env_files]
    example_path = _resolve_path(root_path, effective_cfg.example_file)

    parsed_example: EnvFile | None = (
        parse_env_file(example_path) if example_path.is_file() else None
    )

    parsed_layers: list[EnvFile] = []
    missing_env_paths: list[Path] = []
    if not example_only:
        for path in env_paths:
            if path.is_file():
                parsed_layers.append(parse_env_file(path))
            else:
                missing_env_paths.append(path)

    parsed_env: EnvFile | None = (
        None
        if example_only or not parsed_layers
        else (parsed_layers[0] if len(parsed_layers) == 1 else merge_env_files(parsed_layers))
    )

    findings: list[Finding] = []
    if parsed_example is None and parsed_env is None:
        primary_missing = env_paths[0]
        raise FileNotFoundError(
            f"Neither '{primary_missing}' nor '{example_path}' exists. "
            "Specify --env / --example or run `dotdrift init`."
        )

    if not example_only:
        for missing_path in missing_env_paths:
            findings.append(
                Finding(
                    code="DD002",
                    severity=Severity.ERROR,
                    file=str(missing_path),
                    message=f"Environment file '{missing_path}' not found",
                    hint=(
                        f"Copy '{example_path.name}' to '{missing_path.name}', "
                        "or pass `--example-only` in CI environments."
                    ),
                )
            )

    val_findings, checked_keys = validate_env_files(
        parsed_env,
        parsed_example,
        effective_cfg,
        env_layers=parsed_layers if parsed_layers else None,
    )
    findings.extend(val_findings)

    if effective_cfg.check_secrets and parsed_example is not None:
        effective_rules = build_effective_rules(parsed_example, effective_cfg)
        findings.extend(
            audit_template_secrets(
                template=parsed_example,
                rules=effective_rules,
                allow_placeholders=effective_cfg.allow_placeholders,
                ignore_keys=effective_cfg.ignore_keys,
            )
        )

    scanned_files = 0
    if effective_cfg.scan_code:
        scan_report = scan_codebase(
            root=root_path,
            example_file=example_path,
            config=effective_cfg,
        )
        scanned_files = scan_report.scanned_files
        findings.extend(scan_report.findings)

    loaded_env_files = [str(layer.path) for layer in parsed_layers if layer.path is not None]
    return CheckReport(
        env_file=loaded_env_files[0] if loaded_env_files else None,
        env_files=loaded_env_files,
        example_file=str(example_path) if parsed_example is not None else None,
        findings=findings,
        checked_keys=checked_keys,
        scanned_files=scanned_files,
    )


def build_run_environment(
    root: Path | str = ".",
    env_file: Path | str | Sequence[Path | str] | None = None,
    config: DriftConfig | None = None,
    config_path: Path | None = None,
    override: bool = True,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a child process environment dict with merged `.env` layers injected."""
    root_path = Path(root).resolve()
    cfg = config if config is not None else load_config(root_path, config_path)
    requested_env_files = _normalize_env_file_arg(env_file, cfg)

    layers: list[EnvFile] = []
    for item in requested_env_files:
        path = _resolve_path(root_path, item)
        if not path.is_file():
            raise FileNotFoundError(f"Environment file not found: {path}")
        layers.append(parse_env_file(path))

    merged = layers[0] if len(layers) == 1 else merge_env_files(layers)
    child_env = dict(os.environ if base_env is None else base_env)
    for key, entry in merged.as_dict().items():
        if override or key not in child_env:
            child_env[key] = entry.value
    return child_env


def run_with_env(
    command: Sequence[str],
    root: Path | str = ".",
    env_file: Path | str | Sequence[Path | str] | None = None,
    example_file: Path | str | None = None,
    config_path: Path | None = None,
    override: bool = True,
    allow_drift: bool = False,
    fail_on_warning: bool = False,
) -> tuple[CheckReport, int]:
    """Validate `.env` layers against contract, then run `command` with injected env vars."""
    if not command:
        raise ValueError("No command specified to run.")

    report = check_project(
        root=root,
        env_file=env_file,
        example_file=example_file,
        config_path=config_path,
    )
    blocked = report.error_count > 0 or (fail_on_warning and report.warning_count > 0)
    if blocked and not allow_drift:
        return report, 1

    child_env = build_run_environment(
        root=root,
        env_file=env_file,
        config_path=config_path,
        override=override,
    )
    completed = subprocess.run(list(command), env=child_env, check=False)
    return report, completed.returncode


def diff_env_files(
    left_path: Path | str,
    right_path: Path | str,
    show_values: bool = False,
    include_same: bool = False,
    ignore_keys: set[str] | None = None,
) -> DiffReport:
    """Compare two .env files structurally, masking sensitive values by default."""
    left_file = Path(left_path)
    right_file = Path(right_path)
    if not left_file.is_file():
        raise FileNotFoundError(f"Left env file not found: {left_file}")
    if not right_file.is_file():
        raise FileNotFoundError(f"Right env file not found: {right_file}")

    left_parsed = parse_env_file(left_file)
    right_parsed = parse_env_file(right_file)
    left_map = left_parsed.as_dict()
    right_map = right_parsed.as_dict()
    excluded = ignore_keys or set()

    ordered_keys: list[str] = []
    seen: set[str] = set()
    for key in [*left_parsed.keys, *right_parsed.keys]:
        if key not in seen and key not in excluded:
            seen.add(key)
            ordered_keys.append(key)

    items: list[DiffItem] = []
    for key in ordered_keys:
        in_left = key in left_map
        in_right = key in right_map
        sensitive = not show_values and is_sensitive_key(key)

        if in_left and not in_right:
            entry = left_map[key]
            items.append(
                DiffItem(
                    key=key,
                    status="only_left",
                    left_value=mask_value(entry.value, sensitive=sensitive),
                    left_line=entry.line,
                    masked=sensitive,
                )
            )
        elif in_right and not in_left:
            entry = right_map[key]
            items.append(
                DiffItem(
                    key=key,
                    status="only_right",
                    right_value=mask_value(entry.value, sensitive=sensitive),
                    right_line=entry.line,
                    masked=sensitive,
                )
            )
        else:
            l_entry = left_map[key]
            r_entry = right_map[key]
            status = "same" if l_entry.value == r_entry.value else "changed"
            if status == "same" and not include_same:
                continue
            items.append(
                DiffItem(
                    key=key,
                    status=status,
                    left_value=mask_value(l_entry.value, sensitive=sensitive),
                    right_value=mask_value(r_entry.value, sensitive=sensitive),
                    left_line=l_entry.line,
                    right_line=r_entry.line,
                    masked=sensitive,
                )
            )

    return DiffReport(left_file=str(left_file), right_file=str(right_file), items=items)


def sync_example_file(
    root: Path | str = ".",
    env_file: Path | str | None = None,
    example_file: Path | str | None = None,
    config_path: Path | None = None,
    mask_all: bool = False,
    prune: bool = False,
    write: bool = False,
) -> SyncResult:
    """Sync `.env.example` safely from `.env`."""
    root_path = Path(root).resolve()
    cfg = load_config(root_path, config_path)
    source_path = _resolve_path(root_path, env_file if env_file is not None else cfg.env_file)
    target_path = _resolve_path(
        root_path, example_file if example_file is not None else cfg.example_file
    )
    if not source_path.is_file():
        raise FileNotFoundError(f"Source env file not found: {source_path}")

    existing_example = parse_env_file(target_path) if target_path.is_file() else None
    effective_rules = build_effective_rules(existing_example, cfg)

    return sync_example(
        source_path=source_path,
        target_path=target_path,
        rules=effective_rules,
        mask_all=mask_all,
        prune=prune,
        write=write,
    )


def _infer_rule_type(key: str, value: str) -> tuple[str, bool]:
    """Infer a sensible starter type and secret flag for `dotdrift init`."""
    secret = is_sensitive_key(key)
    upper = key.upper()
    val = value.strip()

    if "URL" in upper or "URI" in upper or "DSN" in upper or "://" in val:
        return "url", secret
    if upper.endswith("PORT") or upper == "PORT":
        return "port", False
    if "EMAIL" in upper:
        return "email", False
    if val.lower() in ("true", "false", "yes", "no"):
        return "bool", False
    if val.isdigit():
        return "int", False
    return "str", secret


def generate_init_toml(
    root: Path,
    env_file: str = ".env",
    example_file: str = ".env.example",
) -> str:
    """Generate a starter `.dotdrift.toml` based on an existing `.env.example` or `.env`."""
    source_path = _resolve_path(root, example_file)
    if not source_path.is_file():
        source_path = _resolve_path(root, env_file)

    lines: list[str] = [
        "# dotdrift configuration — https://github.com/dotdrift",
        f'env_file = "{env_file}"',
        f'example_file = "{example_file}"',
        "strict_extra = false",
        "check_secrets = true",
        "check_empty = true",
        "scan_code = false",
        "ignore_keys = []",
        'ignore_paths = ["tests", "docs"]',
        "allow_placeholders = []",
    ]

    if source_path.is_file():
        parsed = parse_env_file(source_path)
        for entry in parsed.entries:
            inferred_type, inferred_secret = _infer_rule_type(entry.key, entry.value)
            lines.append("")
            lines.append(f"[rules.{entry.key}]")
            lines.append(f'type = "{inferred_type}"')
            lines.append("required = true")
            if inferred_secret:
                lines.append("secret = true")
    else:
        lines.extend(
            [
                "",
                "# Example variable contract:",
                "# [rules.DATABASE_URL]",
                '# type = "url"',
                "# required = true",
                "# secret = true",
                "#",
                "# [rules.PORT]",
                '# type = "port"',
                '# default = "8000"',
            ]
        )

    return "\n".join(lines) + "\n"
