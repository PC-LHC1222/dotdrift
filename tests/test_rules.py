"""Tests for dotdrift.rules."""

from __future__ import annotations

from dotdrift.models import DriftConfig, RuleSpec, Severity
from dotdrift.parser import parse_env_text
from dotdrift.rules import validate_env_files


def test_validate_types_ranges_enum_and_regex() -> None:
    example = parse_env_text(
        """
# @dotdrift type=port required=true min=1024 max=65535
PORT=8000
# @dotdrift type=url required=true
DATABASE_URL=postgres://user:pass@localhost:5432/app
# @dotdrift type=bool
DEBUG=false
# @dotdrift type=email
ADMIN_EMAIL=admin@example.com
# @dotdrift type=json
FEATURE_FLAGS={"beta": true}
# @dotdrift type=ip
BIND_IP=127.0.0.1
# @dotdrift type=host
REDIS_HOST=redis.internal
# @dotdrift enum=dev,staging,prod
APP_ENV=dev
# @dotdrift pattern=^v[0-9]+$ min_length=2 max_length=5
API_VERSION=v1
"""
    )
    valid_env = parse_env_text(
        """
PORT=8080
DATABASE_URL=sqlite:///tmp/dev.db
DEBUG=yes
ADMIN_EMAIL=ops@acme.io
FEATURE_FLAGS={"beta": false}
BIND_IP=::1
REDIS_HOST=localhost
APP_ENV=prod
API_VERSION=v12
"""
    )
    findings, checked = validate_env_files(valid_env, example, DriftConfig())
    assert checked == 9
    assert findings == []


def test_validate_detects_missing_extra_type_and_placeholder_drift() -> None:
    example = parse_env_text(
        """
# @dotdrift type=port required=true
PORT=8000
# @dotdrift required=true secret=true
API_KEY=your-api-key-here
# @dotdrift enum=dev,prod
APP_ENV=dev
MISSING_VAR=1
"""
    )
    env = parse_env_text(
        "PORT=not-a-port\n"
        "API_KEY=your-api-key-here\n"
        "APP_ENV=qa\n"
        "EXTRA_VAR=hello\n"
        "WHITESPACE_TRAP= spaced \n"
    )
    cfg = DriftConfig(strict_extra=True)
    findings, _ = validate_env_files(env, example, cfg)
    codes = {f.code for f in findings}
    assert "DD201" in codes  # MISSING_VAR missing
    assert "DD202" in codes  # EXTRA_VAR undocumented
    assert "DD301" in codes  # PORT invalid type
    assert "DD302" in codes  # APP_ENV invalid enum
    assert "DD306" in codes  # WHITESPACE_TRAP unquoted whitespace
    assert "DD307" in codes  # API_KEY unchanged placeholder
    extra_finding = next(f for f in findings if f.code == "DD202" and f.key == "EXTRA_VAR")
    assert extra_finding.severity == Severity.ERROR


def test_inline_comment_does_not_trigger_whitespace_warning() -> None:
    example = parse_env_text("PORT=8000\n")
    env = parse_env_text("PORT=8080 # custom local port\n")
    findings, _ = validate_env_files(env, example, DriftConfig())
    assert not any(f.code == "DD306" for f in findings)


def test_config_rules_override_inline_annotations() -> None:
    example = parse_env_text("# @dotdrift type=int min=1\nWORKERS=2\n")
    env = parse_env_text("WORKERS=20\n")
    cfg = DriftConfig(rules={"WORKERS": RuleSpec(type="int", max_value=8)})
    findings, _ = validate_env_files(env, example, cfg)
    assert any(f.code == "DD304" and f.key == "WORKERS" for f in findings)


def test_validate_invalid_values_across_types() -> None:
    example = parse_env_text(
        "# @dotdrift type=int\nN=1\n"
        "# @dotdrift type=float\nRATE=0.5\n"
        "# @dotdrift type=bool\nFLAG=true\n"
        "# @dotdrift type=url\nENDPOINT=https://example.com\n"
        "# @dotdrift type=email\nMAIL=a@b.com\n"
        "# @dotdrift type=json\nCFG={}\n"
        "# @dotdrift type=ip\nADDR=127.0.0.1\n"
        "# @dotdrift type=host\nHOST=api.local\n"
        "# @dotdrift required=true\nREQ=ok\n"
        "# @dotdrift pattern=^abc min_length=5 max_length=8\nCODE=abcde\n"
    )
    bad_env = parse_env_text(
        "N=1.5\n"
        "RATE=nan\n"
        "FLAG=maybe\n"
        "ENDPOINT=not-a-url\n"
        "MAIL=bad-email\n"
        "CFG={broken\n"
        "ADDR=999.999.999.999\n"
        "HOST=invalid host!\n"
        "REQ=\n"
        "CODE=zzz\n"
    )
    findings, _ = validate_env_files(bad_env, example, DriftConfig())
    by_key = {f.key: {x.code for x in findings if x.key == f.key} for f in findings}
    assert "DD301" in by_key["N"]
    assert "DD301" in by_key["RATE"]
    assert "DD301" in by_key["FLAG"]
    assert "DD301" in by_key["ENDPOINT"]
    assert "DD301" in by_key["MAIL"]
    assert "DD301" in by_key["CFG"]
    assert "DD301" in by_key["ADDR"]
    assert "DD301" in by_key["HOST"]
    assert "DD203" in by_key["REQ"]
    assert {"DD303", "DD305"}.issubset(by_key["CODE"])
