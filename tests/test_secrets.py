"""Tests for dotdrift.secrets."""

from __future__ import annotations

from dotdrift.parser import parse_env_text
from dotdrift.secrets import audit_template_secrets, is_placeholder_value, mask_value


def test_detects_known_secret_signatures_in_template() -> None:
    # Construct synthetic tokens dynamically so static secret scanners don't flag test fixtures.
    fake_gh = "ghp_" + "9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hI"
    fake_aws = "AKIA" + "9Z8Y7X6W5V4U3T2S"
    fake_openai = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"

    template = parse_env_text(
        f"GITHUB_TOKEN={fake_gh}\nAWS_ACCESS_KEY_ID={fake_aws}\nOPENAI_API_KEY={fake_openai}\n"
    )
    findings = audit_template_secrets(template)
    codes = [(f.key, f.code) for f in findings]
    assert ("GITHUB_TOKEN", "DD401") in codes
    assert ("AWS_ACCESS_KEY_ID", "DD401") in codes
    assert ("OPENAI_API_KEY", "DD401") in codes


def test_detects_url_password_and_high_entropy_secrets() -> None:
    db_pass = "P9x!mQ7#vK2@rT8z"
    signing = "K9mP3xQ7vL2nR8wZ4bC6fH0jT5yD1gN9"
    template = parse_env_text(
        f"DATABASE_URL=postgres://app:{db_pass}@db.prod.internal:5432/main\n"
        f"SESSION_SECRET={signing}\n"
    )
    findings = audit_template_secrets(template)
    by_key = {f.key: f.code for f in findings}
    assert by_key["DATABASE_URL"] == "DD402"
    assert by_key["SESSION_SECRET"] == "DD403"


def test_allows_safe_placeholders_and_custom_allowlist() -> None:
    template = parse_env_text(
        "OPENAI_API_KEY=your-openai-api-key-here\n"
        "GITHUB_TOKEN=<github-token>\n"
        "DATABASE_URL=postgres://postgres:postgres@localhost:5432/app\n"
        "SESSION_SECRET=changeme\n"
        "CUSTOM_SECRET=Z8kP4mQ9vL1nR7wX3bC5fH2jT6yD\n"
    )
    findings = audit_template_secrets(
        template,
        allow_placeholders={"Z8kP4mQ9vL1nR7wX3bC5fH2jT6yD"},
    )
    assert findings == []


def test_placeholder_and_mask_helpers() -> None:
    assert is_placeholder_value("your-api-key")
    assert is_placeholder_value("<SECRET>")
    assert is_placeholder_value("changeme")
    assert not is_placeholder_value("s3cr3t-r3al-val")

    assert mask_value("supersecretvalue", sensitive=True) == "su************ue"
    assert mask_value("abc", sensitive=True) == "****"
    assert mask_value("8000", sensitive=False) == "8000"
