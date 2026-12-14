"""Core data models for dotdrift."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class Severity(StrEnum):
    """Finding severity levels."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class RuleSpec:
    """Validation contract for a single environment variable."""

    type: str = "str"
    required: bool = False
    allow_empty: bool = False
    secret: bool = False
    default: str | None = None
    pattern: str | None = None
    enum: tuple[str, ...] = ()
    min_value: float | None = None
    max_value: float | None = None
    min_length: int | None = None
    max_length: int | None = None
    description: str | None = None

    def merged_with(self, override: RuleSpec) -> RuleSpec:
        """Return a new RuleSpec where non-default fields from `override` take precedence."""
        return RuleSpec(
            type=override.type if override.type != "str" else self.type,
            required=override.required or self.required,
            allow_empty=override.allow_empty or self.allow_empty,
            secret=override.secret or self.secret,
            default=override.default if override.default is not None else self.default,
            pattern=override.pattern if override.pattern is not None else self.pattern,
            enum=override.enum if override.enum else self.enum,
            min_value=override.min_value if override.min_value is not None else self.min_value,
            max_value=override.max_value if override.max_value is not None else self.max_value,
            min_length=override.min_length if override.min_length is not None else self.min_length,
            max_length=override.max_length if override.max_length is not None else self.max_length,
            description=(
                override.description if override.description is not None else self.description
            ),
        )


@dataclass(frozen=True)
class EnvEntry:
    """Single key-value definition parsed from a .env file."""

    key: str
    value: str
    line: int
    raw_value: str
    end_line: int | None = None
    source_file: str | None = None
    quote: str | None = None
    exported: bool = False
    annotation: RuleSpec | None = None
    leading_comments: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParseIssue:
    """Syntax issue encountered while parsing a .env file."""

    line: int
    code: str
    message: str
    source_file: str | None = None


@dataclass
class EnvFile:
    """Parsed representation of a .env or .env.example file."""

    path: Path | None
    entries: list[EnvEntry] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)

    @property
    def keys(self) -> list[str]:
        """Return unique keys in first-seen order."""
        seen: dict[str, None] = {}
        for entry in self.entries:
            seen.setdefault(entry.key, None)
        return list(seen.keys())

    def as_dict(self) -> dict[str, EnvEntry]:
        """Return last-definition mapping of key -> EnvEntry (standard dotenv semantics)."""
        return {entry.key: entry for entry in self.entries}

    def duplicates(self) -> dict[str, list[EnvEntry]]:
        """Return keys defined more than once along with all their entries."""
        grouped: dict[str, list[EnvEntry]] = {}
        for entry in self.entries:
            grouped.setdefault(entry.key, []).append(entry)
        return {k: v for k, v in grouped.items() if len(v) > 1}


@dataclass(frozen=True)
class Finding:
    """Single audit finding emitted by dotdrift."""

    code: str
    severity: Severity
    message: str
    key: str | None = None
    file: str | None = None
    line: int | None = None
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity.value,
            "message": self.message,
        }
        if self.key is not None:
            data["key"] = self.key
        if self.file is not None:
            data["file"] = self.file
        if self.line is not None:
            data["line"] = self.line
        if self.hint is not None:
            data["hint"] = self.hint
        return data


@dataclass(frozen=True)
class CodeReference:
    """Reference to an environment variable discovered in source code."""

    key: str
    file: str
    line: int
    language: str
    expression: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "file": self.file,
            "line": self.line,
            "language": self.language,
            "expression": self.expression,
        }


@dataclass
class DriftConfig:
    """Project-level configuration loaded from .dotdrift.toml or pyproject.toml."""

    env_file: str = ".env"
    env_files: list[str] = field(default_factory=list)
    example_file: str = ".env.example"
    strict_extra: bool = False
    check_secrets: bool = True
    check_empty: bool = True
    scan_code: bool = False
    ignore_keys: set[str] = field(default_factory=set)
    ignore_paths: list[str] = field(default_factory=list)
    allow_placeholders: set[str] = field(default_factory=set)
    rules: dict[str, RuleSpec] = field(default_factory=dict)

    def resolved_env_files(self) -> list[str]:
        """Return ordered list of env file paths to load and merge."""
        return list(self.env_files) if self.env_files else [self.env_file]


@dataclass
class CheckReport:
    """Aggregated result of `dotdrift check`."""

    env_file: str | None
    example_file: str | None
    env_files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    checked_keys: int = 0
    scanned_files: int = 0

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def ok(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "env_file": self.env_file,
            "env_files": self.env_files,
            "example_file": self.example_file,
            "checked_keys": self.checked_keys,
            "scanned_files": self.scanned_files,
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class DiffItem:
    """Single key difference between two .env files."""

    key: str
    status: str  # "only_left" | "only_right" | "changed" | "same"
    left_value: str | None = None
    right_value: str | None = None
    left_line: int | None = None
    right_line: int | None = None
    masked: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "status": self.status,
            "left_value": self.left_value,
            "right_value": self.right_value,
            "left_line": self.left_line,
            "right_line": self.right_line,
            "masked": self.masked,
        }


@dataclass
class DiffReport:
    """Result of `dotdrift diff`."""

    left_file: str
    right_file: str
    items: list[DiffItem] = field(default_factory=list)

    @property
    def has_differences(self) -> bool:
        return any(item.status != "same" for item in self.items)

    def to_dict(self) -> dict[str, Any]:
        return {
            "left_file": self.left_file,
            "right_file": self.right_file,
            "has_differences": self.has_differences,
            "items": [item.to_dict() for item in self.items],
        }


@dataclass
class ScanReport:
    """Result of `dotdrift scan`."""

    root: str
    example_file: str | None
    scanned_files: int
    references: list[CodeReference] = field(default_factory=list)
    undeclared: list[str] = field(default_factory=list)
    unused: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "example_file": self.example_file,
            "scanned_files": self.scanned_files,
            "unique_keys_in_code": sorted({ref.key for ref in self.references}),
            "undeclared": self.undeclared,
            "unused": self.unused,
            "references": [ref.to_dict() for ref in self.references],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class SyncResult:
    """Result of `dotdrift sync`."""

    source_file: str
    target_file: str
    content: str
    diff: str
    added_keys: list[str] = field(default_factory=list)
    removed_keys: list[str] = field(default_factory=list)
    changed: bool = False
    written: bool = False
