"""Tests for dotdrift.parser."""

from __future__ import annotations

from pathlib import Path

from dotdrift.parser import merge_env_files, parse_env_file, parse_env_text


def test_parse_basic_and_export_and_comments() -> None:
    text = (
        "\ufeff# Database config\n"
        "export DATABASE_URL=postgres://user:pass@localhost:5432/app\n"
        "PORT=8000 # app port\n"
        "COLOR=#ff00aa\n"
        "EMPTY=\n"
    )
    parsed = parse_env_text(text)
    assert parsed.issues == []
    mapping = parsed.as_dict()
    assert mapping["DATABASE_URL"].value == "postgres://user:pass@localhost:5432/app"
    assert mapping["DATABASE_URL"].exported is True
    assert mapping["PORT"].value == "8000"
    assert mapping["COLOR"].value == "#ff00aa"
    assert mapping["EMPTY"].value == ""


def test_parse_quotes_escapes_and_multiline() -> None:
    text = (
        'DOUBLE="hello\\nworld \\"quoted\\" \\\\slash"\n'
        "SINGLE='literal\\nvalue'\n"
        'MULTILINE="line1\n'
        "line2\n"
        'line3"\n'
        "BACKTICK=`foo\n"
        "bar`\n"
    )
    parsed = parse_env_text(text)
    assert parsed.issues == []
    m = parsed.as_dict()
    assert m["DOUBLE"].value == 'hello\nworld "quoted" \\slash'
    assert m["SINGLE"].value == "literal\\nvalue"
    assert m["MULTILINE"].value == "line1\nline2\nline3"
    assert m["MULTILINE"].line == 3
    assert m["MULTILINE"].end_line == 5
    assert m["BACKTICK"].value == "foo\nbar"


def test_parse_inline_annotations() -> None:
    text = (
        "# Application environment\n"
        "# @dotdrift enum=development,staging,production required=true\n"
        '# @dotdrift description="Runtime deployment tier"\n'
        "APP_ENV=development\n"
        "\n"
        "# @dotdrift type=port min=1024 max=65535\n"
        "PORT=8080\n"
    )
    parsed = parse_env_text(text)
    assert parsed.issues == []
    m = parsed.as_dict()

    app_ann = m["APP_ENV"].annotation
    assert app_ann is not None
    assert app_ann.enum == ("development", "staging", "production")
    assert app_ann.required is True
    assert app_ann.description == "Runtime deployment tier"

    port_ann = m["PORT"].annotation
    assert port_ann is not None
    assert port_ann.type == "port"
    assert port_ann.min_value == 1024.0
    assert port_ann.max_value == 65535.0


def test_parse_syntax_errors_and_duplicates() -> None:
    text = 'BROKEN_LINE_WITHOUT_EQUALS\n123INVALID=foo\nUNTERMINATED="hello\n'
    parsed = parse_env_text(text)
    codes = [issue.code for issue in parsed.issues]
    assert codes == ["E001", "E002", "E003"]

    dup = parse_env_text("A=1\nB=2\nA=3\n")
    assert list(dup.duplicates().keys()) == ["A"]
    assert dup.as_dict()["A"].value == "3"


def test_parse_invalid_annotation_records_issue() -> None:
    text = "# @dotdrift type=nonsense\nFOO=bar\n"
    parsed = parse_env_text(text)
    assert len(parsed.issues) == 1
    assert parsed.issues[0].code == "E004"


def test_parse_env_file_from_disk(tmp_path: Path) -> None:
    p = tmp_path / ".env"
    p.write_text("KEY=value\r\nOTHER=123\r\n", encoding="utf-8")
    parsed = parse_env_file(p)
    assert parsed.path == p
    assert parsed.as_dict()["KEY"].value == "value"
    assert parsed.as_dict()["OTHER"].value == "123"


def test_merge_env_files_preserves_override_order_and_sources(tmp_path: Path) -> None:
    base = tmp_path / ".env"
    local = tmp_path / ".env.local"
    base.write_text("PORT=8000\nAPI_KEY=placeholder\n", encoding="utf-8")
    local.write_text("API_KEY=real_local_key\nDEBUG=true\n", encoding="utf-8")

    merged = merge_env_files([parse_env_file(base), parse_env_file(local)])
    m = merged.as_dict()
    assert list(merged.keys) == ["PORT", "API_KEY", "DEBUG"]
    assert m["PORT"].value == "8000"
    assert m["PORT"].source_file == str(base)
    assert m["API_KEY"].value == "real_local_key"
    assert m["API_KEY"].source_file == str(local)
    assert m["DEBUG"].value == "true"
    assert m["DEBUG"].source_file == str(local)
