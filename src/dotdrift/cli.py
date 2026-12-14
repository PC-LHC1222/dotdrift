"""Command-line interface for dotdrift."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from dotdrift import __version__
from dotdrift.config import ConfigError
from dotdrift.engine import (
    check_project,
    diff_env_files,
    generate_init_toml,
    run_with_env,
    scan_codebase,
    sync_example_file,
)
from dotdrift.formatters import (
    format_check_report,
    format_diff_report,
    format_scan_report,
    format_sync_result,
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="dotdrift",
        description=(
            "Zero-dependency .env contract validator, code-drift detector, "
            "and secret-leak guard for local dev and CI."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    # --- check ---
    p_check = subparsers.add_parser(
        "check",
        help="Validate .env against .env.example, schema rules, secrets, and optionally code",
    )
    p_check.add_argument("path", nargs="?", default=".", help="Project root directory (default: .)")
    p_check.add_argument(
        "--env",
        dest="env_files",
        action="append",
        default=None,
        help="Path to .env file (repeatable; later files override earlier ones)",
    )
    p_check.add_argument(
        "--example", dest="example_file", default=None, help="Path to .env.example file"
    )
    p_check.add_argument("--config", type=Path, default=None, help="Explicit config TOML file")
    p_check.add_argument(
        "--example-only",
        action="store_true",
        help="Audit only .env.example (ideal for CI where .env is gitignored)",
    )
    p_check.add_argument(
        "--strict-extra",
        action="store_true",
        help="Treat undocumented keys in .env as errors instead of warnings",
    )
    p_check.add_argument(
        "--no-secrets",
        action="store_true",
        help="Disable secret-leak scanning on .env.example",
    )
    p_check.add_argument(
        "--scan",
        action="store_true",
        help="Also scan source code for undeclared/unused environment variables",
    )
    p_check.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Exit with code 1 if any warnings are reported",
    )
    p_check.add_argument(
        "--format",
        choices=("terminal", "json", "github", "sarif"),
        default="terminal",
        help="Output format (default: terminal)",
    )
    p_check.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write formatted report to a file (useful with --format sarif or json)",
    )
    p_check.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    # --- diff ---
    p_diff = subparsers.add_parser(
        "diff",
        help="Compare two .env files structurally (masks secrets by default)",
    )
    p_diff.add_argument("left", help="Left .env file")
    p_diff.add_argument("right", help="Right .env file")
    p_diff.add_argument(
        "--show-values",
        action="store_true",
        help="Reveal unmasked values for sensitive keys",
    )
    p_diff.add_argument(
        "--all",
        dest="include_same",
        action="store_true",
        help="Include unchanged keys in output",
    )
    p_diff.add_argument(
        "--format",
        choices=("terminal", "json"),
        default="terminal",
        help="Output format (default: terminal)",
    )
    p_diff.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    # --- scan ---
    p_scan = subparsers.add_parser(
        "scan",
        help="Scan source code for environment variable references and detect drift",
    )
    p_scan.add_argument("path", nargs="?", default=".", help="Directory to scan (default: .)")
    p_scan.add_argument(
        "--example", dest="example_file", default=None, help="Path to .env.example file"
    )
    p_scan.add_argument("--config", type=Path, default=None, help="Explicit config TOML file")
    p_scan.add_argument(
        "--include-system",
        action="store_true",
        help="Include common OS/CI system variables like PATH and HOME",
    )
    p_scan.add_argument(
        "--format",
        choices=("terminal", "json", "github", "sarif"),
        default="terminal",
        help="Output format (default: terminal)",
    )
    p_scan.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write formatted report to a file (useful with --format sarif or json)",
    )
    p_scan.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    # --- sync ---
    p_sync = subparsers.add_parser(
        "sync",
        help="Generate or update .env.example from .env safely without leaking secrets",
    )
    p_sync.add_argument("path", nargs="?", default=".", help="Project root directory (default: .)")
    p_sync.add_argument("--env", dest="env_file", default=None, help="Source .env file")
    p_sync.add_argument(
        "--example", dest="example_file", default=None, help="Target .env.example file"
    )
    p_sync.add_argument("--config", type=Path, default=None, help="Explicit config TOML file")
    p_sync.add_argument(
        "--write",
        action="store_true",
        help="Write synced changes to target file (default is dry-run preview)",
    )
    p_sync.add_argument(
        "--check",
        action="store_true",
        help="Exit with code 1 if target template is out of sync",
    )
    p_sync.add_argument(
        "--mask-all",
        action="store_true",
        help="Replace all newly added values with placeholders, not just secrets",
    )
    p_sync.add_argument(
        "--prune",
        action="store_true",
        help="Remove keys from .env.example that no longer exist in .env",
    )
    p_sync.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    # --- run ---
    p_run = subparsers.add_parser(
        "run",
        help="Validate .env layers, inject variables, and execute a command",
    )
    p_run.add_argument(
        "--path",
        default=".",
        help="Project root directory (default: .)",
    )
    p_run.add_argument(
        "--env",
        dest="env_files",
        action="append",
        default=None,
        help="Path to .env file (repeatable; later files override earlier ones)",
    )
    p_run.add_argument(
        "--example", dest="example_file", default=None, help="Path to .env.example file"
    )
    p_run.add_argument("--config", type=Path, default=None, help="Explicit config TOML file")
    p_run.add_argument(
        "--no-override",
        action="store_true",
        help="Do not overwrite variables already set in the host environment",
    )
    p_run.add_argument(
        "--allow-drift",
        action="store_true",
        help="Warn about contract issues but still execute the command",
    )
    p_run.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Block command execution if warnings are reported",
    )
    p_run.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p_run.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Command to execute (prefix with `--`, e.g. `dotdrift run -- pytest`)",
    )

    # --- init ---
    p_init = subparsers.add_parser(
        "init",
        help="Scaffold a starter .dotdrift.toml from existing .env.example or .env",
    )
    p_init.add_argument("path", nargs="?", default=".", help="Project root directory (default: .)")
    p_init.add_argument("--env", dest="env_file", default=".env", help="Env file path")
    p_init.add_argument(
        "--example", dest="example_file", default=".env.example", help="Example file path"
    )
    p_init.add_argument(
        "--output", default=".dotdrift.toml", help="Output config path (default: .dotdrift.toml)"
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    try:
        if args.command == "check":
            root_path = Path(args.path).resolve()
            report = check_project(
                root=root_path,
                env_file=args.env_files,
                example_file=args.example_file,
                config_path=args.config,
                example_only=args.example_only,
                scan_code=True if args.scan else None,
                strict_extra=True if args.strict_extra else None,
                check_secrets=False if args.no_secrets else None,
            )
            output = format_check_report(
                report,
                fmt=args.format,
                no_color=args.no_color,
                tool_version=__version__,
                base_dir=root_path,
            )
            if args.output is not None:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(output + ("\n" if output else ""), encoding="utf-8")
            elif output:
                print(output)
            if report.error_count > 0:
                return 1
            if args.fail_on_warning and report.warning_count > 0:
                return 1
            return 0

        if args.command == "diff":
            diff_rep = diff_env_files(
                left_path=args.left,
                right_path=args.right,
                show_values=args.show_values,
                include_same=args.include_same,
            )
            print(format_diff_report(diff_rep, fmt=args.format, no_color=args.no_color))
            return 1 if diff_rep.has_differences else 0

        if args.command == "scan":
            root_path = Path(args.path).resolve()
            scan_rep = scan_codebase(
                root=root_path,
                example_file=args.example_file,
                config_path=args.config,
                include_system_vars=args.include_system,
            )
            output = format_scan_report(
                scan_rep,
                fmt=args.format,
                no_color=args.no_color,
                tool_version=__version__,
                base_dir=root_path,
            )
            if args.output is not None:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(output + ("\n" if output else ""), encoding="utf-8")
            elif output:
                print(output)
            return 1 if scan_rep.undeclared else 0

        if args.command == "run":
            cmd_args = list(args.cmd)
            if cmd_args and cmd_args[0] == "--":
                cmd_args = cmd_args[1:]
            if not cmd_args:
                print(
                    "Error: No command specified. Usage: dotdrift run [options] -- <command>",
                    file=sys.stderr,
                )
                return 2
            try:
                run_report, exit_code = run_with_env(
                    command=cmd_args,
                    root=args.path,
                    env_file=args.env_files,
                    example_file=args.example_file,
                    config_path=args.config,
                    override=not args.no_override,
                    allow_drift=args.allow_drift,
                    fail_on_warning=args.fail_on_warning,
                )
            except FileNotFoundError as exc:
                if exc.filename == cmd_args[0]:
                    print(f"Error: Command not found: {cmd_args[0]}", file=sys.stderr)
                    return 127
                raise
            if run_report.findings:
                err_out = format_check_report(run_report, fmt="terminal", no_color=args.no_color)
                if err_out:
                    print(err_out, file=sys.stderr)
            return exit_code

        if args.command == "sync":
            result = sync_example_file(
                root=args.path,
                env_file=args.env_file,
                example_file=args.example_file,
                config_path=args.config,
                mask_all=args.mask_all,
                prune=args.prune,
                write=args.write,
            )
            print(format_sync_result(result, no_color=args.no_color))
            if args.check and result.changed:
                return 1
            return 0

        if args.command == "init":
            root_path = Path(args.path).resolve()
            out_path = Path(args.output)
            if not out_path.is_absolute():
                out_path = root_path / out_path
            if out_path.exists() and not args.force:
                print(
                    f"Error: '{out_path}' already exists. Pass --force to overwrite.",
                    file=sys.stderr,
                )
                return 2
            toml_text = generate_init_toml(
                root=root_path,
                env_file=args.env_file,
                example_file=args.example_file,
            )
            out_path.write_text(toml_text, encoding="utf-8", newline="\n")
            print(f"Created {out_path}")
            return 0

    except (ConfigError, FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    return 0
