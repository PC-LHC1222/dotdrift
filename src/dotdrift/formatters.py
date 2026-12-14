"""Output formatters: ANSI terminal, JSON, and GitHub Actions annotations."""

from __future__ import annotations

import json
import os
import sys

from dotdrift.models import CheckReport, DiffReport, Finding, ScanReport, Severity, SyncResult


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


def format_check_report(
    report: CheckReport,
    fmt: str = "terminal",
    no_color: bool = False,
) -> str:
    """Render a CheckReport in terminal, json, or github format."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if fmt == "github":
        return format_findings_github(report.findings)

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
) -> str:
    """Render a ScanReport in terminal, json, or github format."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if fmt == "github":
        return format_findings_github(report.findings)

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
