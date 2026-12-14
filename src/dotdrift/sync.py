"""Safe `.env.example` generator and synchronizer."""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from dotdrift.models import EnvEntry, EnvFile, RuleSpec, SyncResult
from dotdrift.parser import parse_env_file
from dotdrift.secrets import is_placeholder_value, is_sensitive_key, shannon_entropy

_SAFE_SCALAR_RE = re.compile(
    r"^(?:true|false|yes|no|on|off|\d{1,5}|development|dev|local|staging|production|prod|debug|info|warn|warning|error|localhost|127\.0\.0\.1|0\.0\.0\.0)$",
    re.IGNORECASE,
)


def _sanitize_url_value(value: str) -> str:
    parsed = urlparse(value)
    if not parsed.scheme:
        return "https://example.com"
    if parsed.password:
        user = parsed.username or "user"
        host = parsed.hostname or "localhost"
        port = f":{parsed.port}" if parsed.port else ""
        netloc = f"{user}:changeme@{host}{port}"
        return urlunparse(parsed._replace(netloc=netloc))
    return value


def generate_safe_placeholder(
    entry: EnvEntry,
    rule: RuleSpec | None = None,
    mask_all: bool = False,
) -> str:
    """Return a non-sensitive placeholder string appropriate for `.env.example`."""
    if rule and rule.default is not None and not rule.secret:
        return rule.default

    val = entry.value.strip()
    if not val:
        return ""

    if is_placeholder_value(val):
        return val

    if "://" in val:
        return _sanitize_url_value(val)

    sensitive = bool(rule and rule.secret) or is_sensitive_key(entry.key)
    if sensitive or mask_all or (len(val) >= 20 and shannon_entropy(val) >= 3.5):
        slug = entry.key.lower().replace("_", "-")
        return f"your-{slug}-here"

    if _SAFE_SCALAR_RE.match(val):
        return val

    if rule and rule.type == "email":
        return "user@example.com"
    if rule and rule.type == "port":
        return val if val.isdigit() else "8000"
    if rule and rule.enum:
        return rule.enum[0]

    slug = entry.key.lower().replace("_", "-")
    return f"your-{slug}"


def _format_assignment(key: str, value: str, exported: bool = False) -> str:
    prefix = "export " if exported else ""
    if any(ch in value for ch in (" ", "\t", "#", "\n")) and not (
        len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"')
    ):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        return f'{prefix}{key}="{escaped}"'
    return f"{prefix}{key}={value}"


def build_synced_example_content(
    source_env: EnvFile,
    existing_example: EnvFile | None = None,
    rules: dict[str, RuleSpec] | None = None,
    mask_all: bool = False,
    prune: bool = False,
) -> tuple[str, list[str], list[str]]:
    """Build updated `.env.example` text from a local `.env` without leaking real secrets."""
    rules = rules or {}
    existing_map = existing_example.as_dict() if existing_example is not None else {}
    source_map = source_env.as_dict()

    added_keys: list[str] = []
    removed_keys: list[str] = []

    if existing_example is None:
        # Generate from scratch following source_env layout and comments
        out_lines: list[str] = []
        for idx, entry in enumerate(source_env.entries):
            if idx > 0 and entry.leading_comments:
                out_lines.append("")
            for comment in entry.leading_comments:
                out_lines.append(comment)
            rule = rules.get(entry.key) or entry.annotation
            placeholder = generate_safe_placeholder(entry, rule=rule, mask_all=mask_all)
            out_lines.append(_format_assignment(entry.key, placeholder, exported=entry.exported))
            added_keys.append(entry.key)
        content = "\n".join(out_lines) + ("\n" if out_lines else "")
        return content, added_keys, removed_keys

    # Start from existing example lines to preserve custom comments & annotations
    kept_lines: list[str] = []
    removed_set = set(existing_map.keys()) - set(source_map.keys()) if prune else set()
    if removed_set:
        removed_keys = [k for k in existing_example.keys if k in removed_set]

    skip_line_nos: set[int] = set()
    if removed_set:
        for entry in existing_example.entries:
            if entry.key in removed_set:
                end = entry.end_line if entry.end_line is not None else entry.line
                skip_line_nos.update(range(entry.line, end + 1))

    raw_lines = list(existing_example.raw_lines)
    # Remove trailing empty split artifact if file ended with newline
    if raw_lines and raw_lines[-1] == "":
        raw_lines = raw_lines[:-1]

    for line_no, raw_line in enumerate(raw_lines, start=1):
        if line_no in skip_line_nos:
            continue
        kept_lines.append(raw_line)

    # Append keys present in source_env that are missing from existing_example
    new_entries = [entry for entry in source_env.entries if entry.key not in existing_map]
    seen_new: set[str] = set()
    if new_entries:
        if kept_lines and kept_lines[-1].strip() != "":
            kept_lines.append("")
        for entry in new_entries:
            if entry.key in seen_new:
                continue
            seen_new.add(entry.key)
            for comment in entry.leading_comments:
                kept_lines.append(comment)
            rule = rules.get(entry.key) or entry.annotation
            placeholder = generate_safe_placeholder(entry, rule=rule, mask_all=mask_all)
            kept_lines.append(_format_assignment(entry.key, placeholder, exported=entry.exported))
            added_keys.append(entry.key)

    content = "\n".join(kept_lines) + ("\n" if kept_lines else "")
    return content, added_keys, removed_keys


def sync_example(
    source_path: Path,
    target_path: Path,
    rules: dict[str, RuleSpec] | None = None,
    mask_all: bool = False,
    prune: bool = False,
    write: bool = False,
) -> SyncResult:
    """Compute (and optionally write) a synced `.env.example` from a `.env` file."""
    source_env = parse_env_file(source_path)
    existing_example = parse_env_file(target_path) if target_path.exists() else None
    old_text = target_path.read_text(encoding="utf-8") if target_path.exists() else ""

    new_text, added_keys, removed_keys = build_synced_example_content(
        source_env=source_env,
        existing_example=existing_example,
        rules=rules,
        mask_all=mask_all,
        prune=prune,
    )

    old_norm = old_text.replace("\r\n", "\n")
    changed = old_norm != new_text
    diff_lines = list(
        difflib.unified_diff(
            old_norm.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=str(target_path),
            tofile=f"{target_path} (synced)",
        )
    )
    diff_text = "".join(diff_lines)

    written = False
    if write and changed:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(new_text, encoding="utf-8", newline="\n")
        written = True

    return SyncResult(
        source_file=str(source_path),
        target_file=str(target_path),
        content=new_text,
        diff=diff_text,
        added_keys=added_keys,
        removed_keys=removed_keys,
        changed=changed,
        written=written,
    )
