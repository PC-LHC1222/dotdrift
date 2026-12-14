# Changelog

All notable changes to **dotdrift** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
