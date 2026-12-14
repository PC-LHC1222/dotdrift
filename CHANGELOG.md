# Changelog

All notable changes to **dotdrift** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-14

### Added

- **Layered `.env` inheritance**: repeat `--env` (e.g. `dotdrift check --env .env --env .env.local`) or configure `env_files = [".env", ".env.local"]` in `.dotdrift.toml` / `pyproject.toml`; later layers override earlier ones while preserving exact per-layer file/line diagnostics and avoiding false cross-file duplicate warnings.
- **SARIF 2.1.0 output (`--format sarif`) & `--output`**: generate OASIS SARIF 2.1.0 reports from `dotdrift check` and `dotdrift scan` with security rule tags and relative POSIX paths for direct upload to GitHub Code Scanning.
- **Expanded static code scanners**: added Rust (`std::env::var`, `var_os`, `env!`, `option_env!`), Java (`System.getenv`), Dockerfile (`ARG`, `ENV`, `${VAR}`), and GitHub Actions workflow (`.github/workflows/*.yml` `${{ env.* }}` / `${{ secrets.* }}`) scanners.
- **Validated command runner (`dotdrift run`)**: validates `.env` contract layers before injecting merged environment variables into a child process (`dotdrift run -- <cmd>`), supporting `--no-override`, `--allow-drift`, and `--fail-on-warning`.
- Exported `merge_env_files` and `run_with_env` in the public Python API.

## [0.1.0] - 2026-12-14

### Added

- Core zero-dependency `.env` parser supporting comments, `export` prefixes, quoted/multi-line values, escape sequences, duplicate detection, and inline `# @dotdrift ...` contract annotations.
- `dotdrift check`: validates `.env` against `.env.example`, typed rules (`str`, `int`, `float`, `bool`, `port`, `url`, `email`, `json`, `ip`, `host`, `path`), ranges, lengths, enums, regex patterns, unchanged placeholders, and `--example-only` CI mode.
- Secret-leak auditing (`DD401`–`DD403`) on committed template files (`.env.example`) detecting known provider token signatures, embedded URL passwords, and high-entropy credentials.
- `dotdrift scan`: static source-code scanner using Python AST plus JavaScript/TypeScript, Go, and Docker Compose scanners to flag undeclared and unused environment variables.
- `dotdrift diff`: structural comparison between two `.env` files with automatic masking of sensitive values (`--show-values` opt-in).
- `dotdrift sync`: safely generates or updates `.env.example` from `.env` while preserving comments and annotations and never leaking real secrets.
- `dotdrift init`: scaffolds `.dotdrift.toml` with inferred variable types from existing env files.
- Output formatters for colored terminals (with `NO_COLOR` & Windows safe fallback), `--format json`, and `--format github` Actions annotations.
- `.pre-commit-hooks.yaml` definitions and GitHub Actions CI/Release workflows.
