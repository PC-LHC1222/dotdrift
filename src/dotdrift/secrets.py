"""Secret leak detection for committed `.env.example` template files."""

from __future__ import annotations

import math
import re
from urllib.parse import urlparse

from dotdrift.models import EnvFile, Finding, RuleSpec, Severity

SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH_KEY",
    "CLIENT_SECRET",
    "SIGNING_KEY",
    "WEBHOOK_SECRET",
    "ENCRYPTION_KEY",
    "JWT",
    "BEARER",
    "DATABASE_URL",
    "REDIS_URL",
    "DSN",
)

COMMON_PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {
        "",
        "changeme",
        "change_me",
        "change-me",
        "replace_me",
        "replace-me",
        "replaceme",
        "todo",
        "tbd",
        "placeholder",
        "example",
        "sample",
        "dummy",
        "test",
        "testing",
        "dev",
        "development",
        "local",
        "localhost",
        "password",
        "pass",
        "passwd",
        "secret",
        "token",
        "postgres",
        "postgresql",
        "mysql",
        "root",
        "admin",
        "user",
        "username",
        "123456",
        "12345678",
        "none",
        "null",
    }
)

PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^<[^<>]+>$"),
    re.compile(r"^\{\{[^{}]+\}\}$"),
    re.compile(r"^\$\{[^{}]+\}$"),
    re.compile(r"^\[[^\[\]]+\]$"),
    re.compile(r"^(your|my|replace|change|enter|put|insert|example|dummy|fake|test)[-_ ].*$", re.I),
    re.compile(r"^.*(changeme|replace[-_]?me|placeholder|example[-_]?key|dummy[-_]?key).*$", re.I),
    re.compile(r"^x{4,}$", re.I),
    re.compile(r"^\*{4,}$"),
    re.compile(r"^\.{3,}$"),
)

# High-confidence provider / format patterns for real secrets
SECRET_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub personal access token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ("Telegram bot token", re.compile(r"^\d{8,10}:[A-Za-z0-9_-]{35}$")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "JSON Web Token (JWT)",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_DUMMY_PREFIX_RE = re.compile(
    r"(?:example|dummy|fake|test|sample|placeholder|changeme|xxxx|0000)", re.IGNORECASE
)
_URL_CRED_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^:/\s]+:([^\s]+)@[^/\s]+")


def _extract_url_password(value: str) -> str | None:
    parsed = urlparse(value)
    if parsed.password:
        return parsed.password
    match = _URL_CRED_RE.match(value)
    return match.group(1) if match else None


def is_sensitive_key(key: str) -> bool:
    """Return True if an environment variable name typically holds sensitive data."""
    upper = key.upper()
    return any(token in upper for token in SENSITIVE_KEY_TOKENS)


def is_placeholder_value(value: str, extra_placeholders: set[str] | None = None) -> bool:
    """Return True if a value looks like an intentional placeholder rather than a real value."""
    stripped = value.strip()
    if not stripped:
        return True

    lowered = stripped.lower()
    if lowered in COMMON_PLACEHOLDER_EXACT:
        return True
    if extra_placeholders and stripped in extra_placeholders:
        return True
    if extra_placeholders and lowered in {p.lower() for p in extra_placeholders}:
        return True

    return any(pattern.match(stripped) for pattern in PLACEHOLDER_PATTERNS)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _character_class_count(text: str) -> int:
    classes = 0
    if any(ch.islower() for ch in text):
        classes += 1
    if any(ch.isupper() for ch in text):
        classes += 1
    if any(ch.isdigit() for ch in text):
        classes += 1
    if any(not ch.isalnum() for ch in text):
        classes += 1
    return classes


def _is_high_entropy_secret(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 20 or " " in stripped:
        return False
    # Avoid flagging plain URLs without embedded credentials
    if "://" in stripped:
        return False
    # Avoid flagging filesystem paths
    if stripped.startswith(("/", "./", "../")) or re.match(r"^[A-Za-z]:\\", stripped):
        return False
    if _DUMMY_PREFIX_RE.search(stripped):
        return False
    return shannon_entropy(stripped) >= 3.8 and _character_class_count(stripped) >= 3


def mask_value(value: str, sensitive: bool = True) -> str:
    """Mask a value safely for terminal or JSON diff output."""
    if not value:
        return '""'
    if not sensitive:
        return value
    if len(value) <= 4:
        return "****"
    return f"{value[:2]}{'*' * min(len(value) - 4, 12)}{value[-2:]}"


def audit_template_secrets(
    template: EnvFile,
    rules: dict[str, RuleSpec] | None = None,
    allow_placeholders: set[str] | None = None,
    ignore_keys: set[str] | None = None,
) -> list[Finding]:
    """Audit a committed template file (e.g., `.env.example`) for leaked secrets."""
    findings: list[Finding] = []
    file_label = str(template.path) if template.path else ".env.example"
    rules = rules or {}
    allow_placeholders = allow_placeholders or set()
    ignore_keys = ignore_keys or set()

    for entry in template.entries:
        if entry.key in ignore_keys:
            continue

        value = entry.value.strip()
        if not value or is_placeholder_value(value, allow_placeholders):
            continue

        rule = rules.get(entry.key)
        if entry.annotation is not None:
            rule = entry.annotation if rule is None else entry.annotation.merged_with(rule)
        marked_secret = bool(rule and rule.secret)

        matched_sig = False
        for sig_name, sig_re in SECRET_SIGNATURES:
            if sig_re.search(value) and not _DUMMY_PREFIX_RE.search(value):
                findings.append(
                    Finding(
                        code="DD401",
                        severity=Severity.ERROR,
                        key=entry.key,
                        file=file_label,
                        line=entry.line,
                        message=(f"Possible real {sig_name} found in template for '{entry.key}'"),
                        hint="Replace with a non-sensitive placeholder (e.g., 'your-api-key-here').",
                    )
                )
                matched_sig = True
                break
        if matched_sig:
            continue

        # Check URLs with embedded credentials
        if "://" in value:
            url_password = _extract_url_password(value)
            if (
                url_password
                and not is_placeholder_value(url_password, allow_placeholders)
                and len(url_password) >= 8
                and (
                    shannon_entropy(url_password) >= 3.0
                    or _character_class_count(url_password) >= 3
                )
            ):
                findings.append(
                    Finding(
                        code="DD402",
                        severity=Severity.ERROR,
                        key=entry.key,
                        file=file_label,
                        line=entry.line,
                        message=(
                            f"URL in template '{entry.key}' appears to contain a real password"
                        ),
                        hint="Use a generic placeholder password like 'postgres' or 'changeme' in .env.example.",
                    )
                )
                continue

        # High-entropy check on sensitive keys
        if (marked_secret or is_sensitive_key(entry.key)) and _is_high_entropy_secret(value):
            findings.append(
                Finding(
                    code="DD403",
                    severity=Severity.WARNING,
                    key=entry.key,
                    file=file_label,
                    line=entry.line,
                    message=(
                        f"High-entropy value in template for sensitive key '{entry.key}' "
                        "may be a real secret"
                    ),
                    hint=(
                        "Replace with a clear placeholder, or add it to `allow_placeholders` "
                        "in .dotdrift.toml if intentional."
                    ),
                )
            )

    return findings
