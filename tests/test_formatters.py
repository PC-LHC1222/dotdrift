"""Tests for dotdrift.formatters."""

from __future__ import annotations

import json
from pathlib import Path

from dotdrift.formatters import format_check_report, format_diff_report, format_scan_report
from dotdrift.models import (
    CheckReport,
    CodeReference,
    DiffItem,
    DiffReport,
    Finding,
    ScanReport,
    Severity,
)


def test_format_check_report_modes() -> None:
    report = CheckReport(
        env_file=".env",
        example_file=".env.example",
        checked_keys=3,
        findings=[
            Finding(
                code="DD201",
                severity=Severity.ERROR,
                key="API_KEY",
                file=".env",
                line=2,
                message="Missing required variable 'API_KEY'",
                hint="Add API_KEY to .env",
            ),
            Finding(
                code="DD202",
                severity=Severity.WARNING,
                key="EXTRA",
                file=".env",
                line=5,
                message="Undocumented variable 'EXTRA'",
            ),
        ],
    )

    term = format_check_report(report, fmt="terminal", no_color=True)
    assert "[DD201]" in term
    assert "1 error(s), 1 warning(s)" in term

    as_json = json.loads(format_check_report(report, fmt="json"))
    assert as_json["ok"] is False
    assert as_json["summary"]["errors"] == 1
    assert len(as_json["findings"]) == 2

    gh = format_check_report(report, fmt="github")
    assert (
        "::error title=dotdrift DD201,file=.env,line=2::Missing required variable 'API_KEY'" in gh
    )
    assert "::warning title=dotdrift DD202,file=.env,line=5::Undocumented variable 'EXTRA'" in gh


def test_format_diff_and_scan_json() -> None:
    diff_rep = DiffReport(
        left_file=".env.dev",
        right_file=".env.prod",
        items=[
            DiffItem(
                key="PORT", status="changed", left_value="8000", right_value="443", masked=False
            )
        ],
    )
    diff_out = format_diff_report(diff_rep, fmt="terminal", no_color=True)
    assert "PORT: 8000" in diff_out
    assert json.loads(format_diff_report(diff_rep, fmt="json"))["has_differences"] is True

    scan_rep = ScanReport(
        root=".",
        example_file=".env.example",
        scanned_files=2,
        references=[CodeReference(key="FOO", file="app.py", line=3, language="python")],
        undeclared=["FOO"],
        unused=[],
        findings=[
            Finding(
                code="DD501",
                severity=Severity.ERROR,
                key="FOO",
                file="app.py",
                line=3,
                message="Variable 'FOO' missing",
            )
        ],
    )
    scan_json = json.loads(format_scan_report(scan_rep, fmt="json"))
    assert scan_json["undeclared"] == ["FOO"]


def test_format_sarif_output(tmp_path: Path) -> None:
    example = tmp_path / ".env.example"
    report = CheckReport(
        env_file=None,
        example_file=str(example),
        findings=[
            Finding(
                code="DD401",
                severity=Severity.ERROR,
                key="OPENAI_API_KEY",
                file=str(example),
                line=4,
                message="Possible real OpenAI API key found in template",
                hint="Replace with placeholder",
            )
        ],
    )
    sarif = json.loads(
        format_check_report(report, fmt="sarif", tool_version="1.1.0", base_dir=tmp_path)
    )
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "dotdrift"
    assert run["tool"]["driver"]["version"] == "1.1.0"
    assert run["tool"]["driver"]["rules"][0]["id"] == "DD401"
    assert "security" in run["tool"]["driver"]["rules"][0]["properties"]["tags"]
    res = run["results"][0]
    assert res["ruleId"] == "DD401"
    assert res["level"] == "error"
    phys = res["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == ".env.example"
    assert phys["region"]["startLine"] == 4
