"""dotdrift: .env contract validator, code-drift detector, and secret-leak guard."""

from __future__ import annotations

from dotdrift.engine import check_project, diff_env_files, scan_codebase, sync_example_file
from dotdrift.models import (
    CheckReport,
    CodeReference,
    DiffItem,
    DiffReport,
    DriftConfig,
    EnvEntry,
    EnvFile,
    Finding,
    RuleSpec,
    ScanReport,
    Severity,
    SyncResult,
)
from dotdrift.parser import parse_env_file, parse_env_text

__version__ = "0.1.0"

__all__ = [
    "CheckReport",
    "CodeReference",
    "DiffItem",
    "DiffReport",
    "DriftConfig",
    "EnvEntry",
    "EnvFile",
    "Finding",
    "RuleSpec",
    "ScanReport",
    "Severity",
    "SyncResult",
    "__version__",
    "check_project",
    "diff_env_files",
    "parse_env_file",
    "parse_env_text",
    "scan_codebase",
    "sync_example_file",
]
