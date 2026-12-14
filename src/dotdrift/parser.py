"""Robust .env parser with inline `@dotdrift` contract annotation support."""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from dotdrift.models import EnvEntry, EnvFile, ParseIssue, RuleSpec

VALID_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
EXPORT_PREFIX_RE = re.compile(r"^export\s+")
ANNOTATION_PREFIX_RE = re.compile(r"^#\s*@dotdrift\b(.*)$", re.IGNORECASE)

SUPPORTED_TYPES: frozenset[str] = frozenset(
    {"str", "int", "float", "bool", "port", "url", "email", "json", "ip", "host", "path"}
)

_TRUE_WORDS = frozenset({"true", "1", "yes", "on"})
_FALSE_WORDS = frozenset({"false", "0", "no", "off"})

_DOUBLE_QUOTE_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "\\": "\\",
    "$": "$",
}


def _parse_bool_flag(raw: str, field_name: str) -> bool:
    lowered = raw.strip().lower()
    if lowered in _TRUE_WORDS:
        return True
    if lowered in _FALSE_WORDS:
        return False
    raise ValueError(f"Invalid boolean value '{raw}' for '{field_name}'")


def _parse_annotation_directive(directive_text: str) -> RuleSpec:
    """Parse a `# @dotdrift ...` directive into a RuleSpec."""
    tokens = shlex.split(directive_text)
    if not tokens:
        raise ValueError("Empty @dotdrift directive")

    kwargs: dict[str, object] = {}
    for token in tokens:
        if "=" in token:
            name, value = token.split("=", 1)
        else:
            name, value = token, "true"

        key = name.strip().lower().replace("-", "_")
        if key == "type":
            norm_type = value.strip().lower()
            if norm_type not in SUPPORTED_TYPES:
                supported = ", ".join(sorted(SUPPORTED_TYPES))
                raise ValueError(f"Unsupported type '{value}'. Choose from: {supported}")
            kwargs["type"] = norm_type
        elif key == "required":
            kwargs["required"] = _parse_bool_flag(value, "required")
        elif key == "allow_empty":
            kwargs["allow_empty"] = _parse_bool_flag(value, "allow_empty")
        elif key == "secret":
            kwargs["secret"] = _parse_bool_flag(value, "secret")
        elif key == "default":
            kwargs["default"] = value
        elif key == "pattern":
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"Invalid regex pattern '{value}': {exc}") from exc
            kwargs["pattern"] = value
        elif key == "enum":
            choices = tuple(item.strip() for item in value.split(",") if item.strip())
            if not choices:
                raise ValueError("Directive 'enum' requires at least one non-empty choice")
            kwargs["enum"] = choices
        elif key == "min":
            kwargs["min_value"] = float(value)
        elif key == "max":
            kwargs["max_value"] = float(value)
        elif key == "min_length":
            parsed = int(value)
            if parsed < 0:
                raise ValueError("'min_length' must be >= 0")
            kwargs["min_length"] = parsed
        elif key == "max_length":
            parsed = int(value)
            if parsed < 0:
                raise ValueError("'max_length' must be >= 0")
            kwargs["max_length"] = parsed
        elif key == "description":
            kwargs["description"] = value
        else:
            raise ValueError(f"Unknown @dotdrift option '{name}'")

    return RuleSpec(**kwargs)  # type: ignore[arg-type]


def _unescape_double_quoted(raw: str) -> str:
    out: list[str] = []
    i = 0
    length = len(raw)
    while i < length:
        ch = raw[i]
        if ch == "\\" and i + 1 < length:
            nxt = raw[i + 1]
            if nxt in _DOUBLE_QUOTE_ESCAPES:
                out.append(_DOUBLE_QUOTE_ESCAPES[nxt])
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_unquoted_inline_comment(raw: str) -> str:
    """Strip inline `# comment` only when `#` is preceded by whitespace."""
    for idx, ch in enumerate(raw):
        if ch == "#" and idx > 0 and raw[idx - 1].isspace():
            return raw[:idx].rstrip()
    return raw.rstrip()


def _parse_quoted_value(
    lines: list[str],
    start_index: int,
    rest: str,
    quote: str,
) -> tuple[str, str, int, bool]:
    """Parse a single-, double-, or backtick-quoted value spanning 1 or more lines.

    Returns (decoded_value, raw_value, next_line_index, terminated).
    """
    collected: list[str] = []
    raw_chunks: list[str] = [rest]
    segment = rest[1:]  # skip opening quote
    idx = start_index

    while True:
        pos = 0
        escaped = False
        while pos < len(segment):
            ch = segment[pos]
            if quote == '"' and escaped:
                escaped = False
                pos += 1
                continue
            if quote == '"' and ch == "\\":
                escaped = True
                pos += 1
                continue
            if ch == quote:
                collected.append(segment[:pos])
                full_inner = "\n".join(collected)
                decoded = _unescape_double_quoted(full_inner) if quote == '"' else full_inner
                return decoded, "\n".join(raw_chunks), idx + 1, True
            pos += 1

        collected.append(segment)
        idx += 1
        if idx >= len(lines):
            full_inner = "\n".join(collected)
            decoded = _unescape_double_quoted(full_inner) if quote == '"' else full_inner
            return decoded, "\n".join(raw_chunks), idx, False
        segment = lines[idx]
        raw_chunks.append(segment)


def parse_env_text(text: str, path: Path | None = None) -> EnvFile:
    """Parse .env file text into an EnvFile structure."""
    if text.startswith("\ufeff"):
        text = text[1:]

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    env_file = EnvFile(path=path, raw_lines=lines)
    source_label = str(path) if path is not None else None

    pending_comments: list[str] = []
    pending_annotation: RuleSpec | None = None

    idx = 0
    total = len(lines)
    while idx < total:
        line_no = idx + 1
        raw_line = lines[idx]
        stripped = raw_line.strip()

        if not stripped:
            pending_comments.clear()
            pending_annotation = None
            idx += 1
            continue

        if stripped.startswith("#"):
            pending_comments.append(raw_line)
            match = ANNOTATION_PREFIX_RE.match(stripped)
            if match:
                directive_body = match.group(1).strip()
                try:
                    spec = _parse_annotation_directive(directive_body)
                    if pending_annotation is None:
                        pending_annotation = spec
                    else:
                        pending_annotation = pending_annotation.merged_with(spec)
                except ValueError as exc:
                    env_file.issues.append(
                        ParseIssue(
                            line=line_no,
                            code="E004",
                            message=f"Invalid @dotdrift annotation: {exc}",
                            source_file=source_label,
                        )
                    )
            idx += 1
            continue

        body = raw_line.lstrip()
        exported = False
        export_match = EXPORT_PREFIX_RE.match(body)
        if export_match:
            exported = True
            body = body[export_match.end() :]

        if "=" not in body:
            env_file.issues.append(
                ParseIssue(
                    line=line_no,
                    code="E001",
                    message=f"Expected 'KEY=VALUE' assignment, got: {stripped!r}",
                    source_file=source_label,
                )
            )
            pending_comments.clear()
            pending_annotation = None
            idx += 1
            continue

        key_part, val_part = body.split("=", 1)
        key = key_part.strip()
        if not VALID_KEY_RE.match(key):
            env_file.issues.append(
                ParseIssue(
                    line=line_no,
                    code="E002",
                    message=f"Invalid environment variable name: {key!r}",
                    source_file=source_label,
                )
            )
            pending_comments.clear()
            pending_annotation = None
            idx += 1
            continue

        val_lstrip = val_part.lstrip(" \t")
        quote: str | None = None

        if val_lstrip and val_lstrip[0] in ("'", '"', "`"):
            quote = val_lstrip[0]
            value, raw_value, next_idx, terminated = _parse_quoted_value(
                lines, idx, val_lstrip, quote
            )
            if not terminated:
                env_file.issues.append(
                    ParseIssue(
                        line=line_no,
                        code="E003",
                        message=f"Unterminated {quote}-quoted value for '{key}'",
                        source_file=source_label,
                    )
                )
            end_line = next_idx
            idx = next_idx
        else:
            raw_value = val_part
            value = _strip_unquoted_inline_comment(val_part.lstrip(" \t"))
            end_line = line_no
            idx += 1

        env_file.entries.append(
            EnvEntry(
                key=key,
                value=value,
                line=line_no,
                end_line=end_line,
                raw_value=raw_value,
                source_file=source_label,
                quote=quote,
                exported=exported,
                annotation=pending_annotation,
                leading_comments=tuple(pending_comments),
            )
        )
        pending_comments.clear()
        pending_annotation = None

    return env_file


def parse_env_file(path: Path) -> EnvFile:
    """Read and parse a .env file from disk."""
    content = path.read_text(encoding="utf-8")
    return parse_env_text(content, path=path)


def merge_env_files(files: Sequence[EnvFile]) -> EnvFile:
    """Merge multiple .env layers in order (later layers override earlier ones).

    Each resulting EnvEntry preserves its originating `source_file` and `line`
    so diagnostics report the exact layer where a value was set.
    """
    if not files:
        return EnvFile(path=None)

    merged_map: dict[str, EnvEntry] = {}
    ordered_keys: list[str] = []
    all_issues: list[ParseIssue] = []

    for env_layer in files:
        layer_label = str(env_layer.path) if env_layer.path is not None else None
        for issue in env_layer.issues:
            all_issues.append(
                issue if issue.source_file is not None else replace(issue, source_file=layer_label)
            )
        for entry in env_layer.entries:
            tagged = (
                entry if entry.source_file is not None else replace(entry, source_file=layer_label)
            )
            if tagged.key not in merged_map:
                ordered_keys.append(tagged.key)
            merged_map[tagged.key] = tagged

    merged_entries = [merged_map[k] for k in ordered_keys]
    primary_path = files[0].path
    return EnvFile(path=primary_path, entries=merged_entries, issues=all_issues)
