"""Output formatters: ANSI terminal, JSON, and GitHub Actions annotations."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from dotdrift.models import CheckReport, DiffReport, Finding, ScanReport, Severity, SyncResult

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_INFO_URI = "https://github.com/PC-LHC1222/dotdrift"

_RULE_METADATA: dict[str, tuple[str, str, list[str]]] = {
    "DD001": ("DotenvSyntaxError", "Invalid .env syntax or annotation directive.", ["correctness"]),
    "DD002": ("MissingEnvFile", "Target .env file was not found.", ["configuration"]),
    "DD101": ("DuplicateEnvKey", "Duplicate key defined in .env file.", ["maintainability"]),
    "DD102": (
        "DuplicateTemplateKey",
        "Duplicate key defined in .env.example.",
        ["maintainability"],
    ),
    "DD201": (
        "MissingRequiredVariable",
        "Required environment variable is missing.",
        ["correctness"],
    ),
    "DD202": ("UndocumentedVariable", "Variable exists in .env but not .env.example.", ["drift"]),
    "DD203": (
        "EmptyRequiredVariable",
        "Required environment variable has an empty value.",
        ["correctness"],
    ),
    "DD204": ("EmptyVariable", "Environment variable has an empty value.", ["correctness"]),
    "DD301": (
        "TypeConstraintViolation",
        "Environment variable violates declared type.",
        ["correctness"],
    ),
    "DD302": (
        "EnumConstraintViolation",
        "Environment variable is outside allowed enum values.",
        ["correctness"],
    ),
    "DD303": (
        "PatternConstraintViolation",
        "Environment variable does not match regex pattern.",
        ["correctness"],
    ),
    "DD304": (
        "RangeConstraintViolation",
        "Numeric environment variable is out of bounds.",
        ["correctness"],
    ),
    "DD305": (
        "LengthConstraintViolation",
        "Environment variable violates length constraint.",
        ["correctness"],
    ),
    "DD306": (
        "UnquotedWhitespace",
        "Unquoted environment variable has surrounding whitespace.",
        ["correctness"],
    ),
    "DD307": (
        "UnchangedPlaceholder",
        "Sensitive or required variable still uses template placeholder.",
        ["security", "configuration"],
    ),
    "DD401": (
        "LeakedProviderSecret",
        "Possible real provider API token committed in template.",
        ["security", "secrets"],
    ),
    "DD402": (
        "LeakedUrlPassword",
        "Possible real password embedded in template URL.",
        ["security", "secrets"],
    ),
    "DD403": (
        "HighEntropyTemplateSecret",
        "High-entropy secret suspected in committed template.",
        ["security", "secrets"],
    ),
    "DD501": (
        "UndeclaredCodeVariable",
        "Environment variable referenced in code is missing from .env.example.",
        ["drift"],
    ),
    "DD502": (
        "UnusedTemplateVariable",
        "Variable declared in .env.example has no static code reference.",
        ["drift"],
    ),
}


def should_use_color(no_color: bool = False) -> bool:
    """Return True if ANSI color output should be enabled."""
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def _supports_unicode() -> bool:
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        "✓⚠✗→•".encode(encoding)
        return True
    except (LookupError, UnicodeEncodeError):
        return False


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self.wrap("1", text)

    def dim(self, text: str) -> str:
        return self.wrap("2", text)

    def red(self, text: str) -> str:
        return self.wrap("31", text)

    def green(self, text: str) -> str:
        return self.wrap("32", text)

    def yellow(self, text: str) -> str:
        return self.wrap("33", text)

    def cyan(self, text: str) -> str:
        return self.wrap("36", text)


def _format_finding_terminal(finding: Finding, pal: _Palette, use_unicode: bool) -> list[str]:
    if finding.severity == Severity.ERROR:
        icon = pal.red("✗" if use_unicode else "ERR")
        badge = pal.red(f"[{finding.code}]")
    elif finding.severity == Severity.WARNING:
        icon = pal.yellow("⚠" if use_unicode else "WRN")
        badge = pal.yellow(f"[{finding.code}]")
    else:
        icon = pal.cyan("•" if use_unicode else "INF")
        badge = pal.cyan(f"[{finding.code}]")

    location = ""
    if finding.file:
        loc_text = f"{finding.file}:{finding.line}" if finding.line else finding.file
        location = f" {pal.dim(loc_text)}"

    lines = [f"  {icon} {badge} {finding.message}{location}"]
    if finding.hint:
        arrow = "↳" if use_unicode else "->"
        lines.append(f"      {pal.dim(f'{arrow} {finding.hint}')}")
    return lines


def format_findings_github(findings: list[Finding]) -> str:
    """Format findings as GitHub Actions workflow annotations."""
    lines: list[str] = []
    for finding in findings:
        level = (
            "error"
            if finding.severity == Severity.ERROR
            else ("warning" if finding.severity == Severity.WARNING else "notice")
        )
        props: list[str] = [f"title=dotdrift {finding.code}"]
        if finding.file:
            props.append(f"file={finding.file}")
        if finding.line is not None:
            props.append(f"line={finding.line}")
        msg = finding.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        lines.append(f"::{level} {','.join(props)}::{msg}")
    return "\n".join(lines)


def _sarif_level(severity: Severity) -> str:
    if severity == Severity.ERROR:
        return "error"
    if severity == Severity.WARNING:
        return "warning"
    return "note"


def _normalize_sarif_uri(file_path: str, base_dir: Path | None = None) -> str:
    p = Path(file_path)
    if base_dir is not None:
        try:
            rel = p.resolve().relative_to(base_dir.resolve())
            return rel.as_posix()
        except ValueError:
            pass
    return file_path.replace("\\", "/")


def format_findings_sarif(
    findings: list[Finding],
    tool_version: str = "1.1.0",
    base_dir: Path | None = None,
) -> str:
    """Format findings as an OASIS SARIF 2.1.0 JSON report (GitHub Code Scanning compatible)."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        if finding.code not in rules_map:
            name, short_desc, tags = _RULE_METADATA.get(
                finding.code,
                (f"DotdriftRule{finding.code}", f"dotdrift finding {finding.code}", ["dotenv"]),
            )
            rules_map[finding.code] = {
                "id": finding.code,
                "name": name,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
                "properties": {"tags": tags},
            }

        msg = f"{finding.message} ({finding.hint})" if finding.hint else finding.message
        result_obj: dict[str, Any] = {
            "ruleId": finding.code,
            "level": _sarif_level(finding.severity),
            "message": {"text": msg},
        }
        if finding.file:
            physical: dict[str, Any] = {
                "artifactLocation": {
                    "uri": _normalize_sarif_uri(finding.file, base_dir=base_dir),
                }
            }
            if finding.line is not None and finding.line > 0:
                physical["region"] = {"startLine": finding.line}
            result_obj["locations"] = [{"physicalLocation": physical}]
        results.append(result_obj)

    payload: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dotdrift",
                        "version": tool_version,
                        "informationUri": _SARIF_INFO_URI,
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_check_report(
    report: CheckReport,
    fmt: str = "terminal",
    no_color: bool = False,
    tool_version: str = "1.1.0",
    base_dir: Path | None = None,
) -> str:
    """Render a CheckReport in terminal, json, github, or sarif format."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if fmt == "github":
        return format_findings_github(report.findings)
    if fmt == "sarif":
        return format_findings_sarif(report.findings, tool_version=tool_version, base_dir=base_dir)

    pal = _Palette(should_use_color(no_color))
    use_unicode = _supports_unicode()
    lines: list[str] = []

    if not report.findings:
        ok_icon = "✓" if use_unicode else "OK"
        details = f"{report.checked_keys} key(s) checked"
        if report.scanned_files:
            details += f", {report.scanned_files} source file(s) scanned"
        lines.append(f"{pal.green(ok_icon)} {pal.bold('No drift detected')} ({details})")
        return "\n".join(lines)

    for finding in report.findings:
        lines.extend(_format_finding_terminal(finding, pal, use_unicode))

    lines.append("")
    summary_parts = [
        pal.red(f"{report.error_count} error(s)")
        if report.error_count
        else f"{report.error_count} error(s)",
        pal.yellow(f"{report.warning_count} warning(s)")
        if report.warning_count
        else f"{report.warning_count} warning(s)",
    ]
    if report.info_count:
        summary_parts.append(pal.cyan(f"{report.info_count} info"))
    lines.append(f"{pal.bold('Summary:')} {', '.join(summary_parts)}")
    return "\n".join(lines)


def format_diff_report(
    report: DiffReport,
    fmt: str = "terminal",
    no_color: bool = False,
) -> str:
    """Render a DiffReport in terminal or json format."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)

    pal = _Palette(should_use_color(no_color))
    use_unicode = _supports_unicode()
    arrow = "→" if use_unicode else "->"

    if not report.items:
        ok_icon = "✓" if use_unicode else "OK"
        return f"{pal.green(ok_icon)} No differences between {report.left_file} and {report.right_file}"

    lines = [
        f"{pal.bold('Diff:')} {report.left_file} {arrow} {report.right_file}",
    ]
    for item in report.items:
        if item.status == "only_left":
            lines.append(
                f"  {pal.red('-')} {pal.bold(item.key)} = {item.left_value} {pal.dim('(only in left)')}"
            )
        elif item.status == "only_right":
            lines.append(
                f"  {pal.green('+')} {pal.bold(item.key)} = {item.right_value} {pal.dim('(only in right)')}"
            )
        elif item.status == "changed":
            lines.append(
                f"  {pal.yellow('~')} {pal.bold(item.key)}: {item.left_value} {arrow} {item.right_value}"
            )
        else:
            lines.append(f"  {pal.dim('=')} {item.key} = {item.left_value}")
    return "\n".join(lines)


def format_scan_report(
    report: ScanReport,
    fmt: str = "terminal",
    no_color: bool = False,
    tool_version: str = "1.1.0",
    base_dir: Path | None = None,
) -> str:
    """Render a ScanReport in terminal, json, github, or sarif format."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if fmt == "github":
        return format_findings_github(report.findings)
    if fmt == "sarif":
        return format_findings_sarif(report.findings, tool_version=tool_version, base_dir=base_dir)

    pal = _Palette(should_use_color(no_color))
    use_unicode = _supports_unicode()
    unique_keys = sorted({ref.key for ref in report.references})

    lines = [
        f"{pal.bold('Scanned')} {report.scanned_files} file(s), "
        f"found {len(unique_keys)} unique env variable(s) ({len(report.references)} reference(s))."
    ]

    if report.example_file is None:
        lines.append(pal.dim("No .env.example found — listing discovered keys:"))
        for key in unique_keys:
            first = next(ref for ref in report.references if ref.key == key)
            lines.append(f"  • {pal.bold(key)} {pal.dim(f'({first.file}:{first.line})')}")
        return "\n".join(lines)

    if not report.findings:
        ok_icon = "✓" if use_unicode else "OK"
        lines.append(f"{pal.green(ok_icon)} Code references are in sync with {report.example_file}")
        return "\n".join(lines)

    for finding in report.findings:
        lines.extend(_format_finding_terminal(finding, pal, use_unicode))

    lines.append("")
    lines.append(
        f"{pal.bold('Summary:')} {len(report.undeclared)} undeclared, {len(report.unused)} unused"
    )
    return "\n".join(lines)


def format_sync_result(result: SyncResult, no_color: bool = False) -> str:
    """Render a SyncResult for terminal output."""
    pal = _Palette(should_use_color(no_color))
    use_unicode = _supports_unicode()
    ok_icon = "✓" if use_unicode else "OK"

    if not result.changed:
        return f"{pal.green(ok_icon)} {result.target_file} is already up to date."

    lines: list[str] = []
    if result.written:
        lines.append(f"{pal.green(ok_icon)} Updated {result.target_file}")
    else:
        lines.append(
            f"{pal.yellow('Preview:')} {result.target_file} would be updated "
            "(pass --write to apply)"
        )

    if result.added_keys:
        lines.append(f"  Added: {', '.join(result.added_keys)}")
    if result.removed_keys:
        lines.append(f"  Removed: {', '.join(result.removed_keys)}")

    if result.diff:
        lines.append("")
        for diff_line in result.diff.splitlines():
            if diff_line.startswith("+") and not diff_line.startswith("+++"):
                lines.append(pal.green(diff_line))
            elif diff_line.startswith("-") and not diff_line.startswith("---"):
                lines.append(pal.red(diff_line))
            elif diff_line.startswith("@@"):
                lines.append(pal.cyan(diff_line))
            else:
                lines.append(diff_line)

    return "\n".join(lines)
