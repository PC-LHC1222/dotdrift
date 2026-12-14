# dotdrift

**Zero-dependency `.env` contract validator, code-drift detector, and secret-leak guard for local development and CI.**

[English](README.md) | [简体中文](README.zh-CN.md)

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#installation)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#why-dotdrift)

---

## Why dotdrift?

Environment files silently drift out of sync across teams, branches, and deployments:

- A teammate adds `STRIPE_WEBHOOK_SECRET` in code and `.env`, but forgets `.env.example`.
- Someone copies `.env.example` to `.env` and forgets to replace `your-api-key-here`, or sets `PORT=abc`.
- A real API token or database password accidentally gets committed into `.env.example`.
- Staging and production `.env` files diverge, and diffing them in a terminal exposes raw secrets.

**dotdrift** catches all of these in milliseconds using **pure Python standard library** (zero runtime dependencies, cross-platform on Linux, macOS, and Windows).

## Features

- **Typed `.env` Contracts & Layering**: Declare validation rules directly inside `.env.example` via inline `# @dotdrift ...` comments, or centrally in `.dotdrift.toml` / `pyproject.toml` (`[tool.dotdrift]`), with layered override chains (`--env .env --env .env.local` or `env_files = [...]`).
- **Rich Built-in Validators**: `str`, `int`, `float`, `bool`, `port`, `url`, `email`, `json`, `ip`, `host`, `path`, plus `required`, `enum`, `pattern`, `min`/`max`, `min_length`/`max_length`, and unchanged-placeholder detection.
- **Template Secret-Leak Guard**: Scans `.env.example` for real provider tokens (OpenAI, Anthropic, GitHub, AWS, Google, Stripe, Slack, SendGrid, JWT, PEM keys), embedded URL passwords, and high-entropy secrets—while respecting standard placeholders.
- **Multi-Language Code Drift Scanner**: Uses Python's **AST** (zero comment/string false positives) plus JavaScript/TypeScript, Go, Rust, Java, Dockerfile, Docker Compose, and GitHub Actions workflow scanners to detect environment variables referenced in code that are missing from `.env.example`.
- **Validated Runner (`dotdrift run`)**: Validates your `.env` layers against the contract before injecting them into a child command (`dotdrift run -- uvicorn app:app`).
- **Safe `.env.example` Sync**: Generates or updates `.env.example` from `.env`, preserving comments and `@dotdrift` annotations while automatically replacing real secrets with clean placeholders.
- **Secret-Safe Diff**: Compares two `.env` files (e.g. staging vs. production) with sensitive values masked by default.
- **CI, SARIF 2.1.0 & `pre-commit` Native**: Supports `--example-only`, `--format json`, `--format github` (inline PR annotations), `--format sarif --output dotdrift.sarif` (GitHub Code Scanning), and ready-to-use `.pre-commit-hooks.yaml`.

## Installation

Install from source or directly from GitHub:

```bash
# With pipx (recommended for CLIs)
pipx install .

# Or with pip
pip install .
```

Requires **Python 3.11+**. No third-party runtime packages are installed.

## Quick Start

### 1. Annotate your `.env.example` (optional, zero extra config needed)

```dotenv
# @dotdrift type=url required=true secret=true
DATABASE_URL=postgres://postgres:postgres@localhost:5432/app

# @dotdrift type=port min=1024 max=65535 default=8000
PORT=8000

# @dotdrift enum=development,staging,production required=true
APP_ENV=development

# @dotdrift type=bool
DEBUG=false

# @dotdrift required=true secret=true min_length=20
OPENAI_API_KEY=your-openai-api-key-here
```

### 2. Run `dotdrift check`

```bash
# Full local check (.env vs .env.example + schema rules + secret audit)
dotdrift check

# Layered env files (later files override earlier ones)
dotdrift check --env .env --env .env.local

# Include static source-code drift scanning
dotdrift check --scan

# CI mode (when .env is gitignored): audit .env.example + secrets + code drift
dotdrift check --example-only --scan --format github

# Export SARIF 2.1.0 for GitHub Code Scanning / Security tab
dotdrift check --example-only --scan --format sarif --output dotdrift.sarif
```

Example output:

```text
  ✗ [DD301] Invalid value for 'PORT': expected TCP/UDP port (1-65535), got 'abc' .env:2
  ⚠ [DD307] Variable 'OPENAI_API_KEY' still uses the placeholder value from .env.example .env:5
      ↳ Replace the placeholder with a real local/environment value.
  ✗ [DD501] Variable 'REDIS_URL' is referenced in code (src/cache.py:14) but missing from .env.example src/cache.py:14
      ↳ Declare 'REDIS_URL' in .env.example or add it to ignore_keys.

Summary: 2 error(s), 1 warning(s)
```

### 3. Other Commands

```bash
# Validate .env layers, inject variables, and run your dev command
dotdrift run -- uvicorn app.main:app --reload
dotdrift run --env .env --env .env.local -- pytest -q

# Scan source code against .env.example (Python AST, JS/TS, Go, Rust, Java, Docker, GitHub Actions)
dotdrift scan

# Compare two env files safely (sensitive values masked by default)
dotdrift diff .env.staging .env.production
dotdrift diff .env.staging .env.production --show-values

# Preview or write a safely sanitized .env.example from .env
dotdrift sync               # dry-run unified diff preview
dotdrift sync --write       # apply changes safely
dotdrift sync --check       # exit 1 if template is out of sync (great for CI)

# Scaffold a starter .dotdrift.toml from existing .env.example or .env
dotdrift init
```

## Configuration

`dotdrift` automatically discovers `.dotdrift.toml` or `[tool.dotdrift]` in `pyproject.toml`. Inline `# @dotdrift` annotations in `.env.example` and TOML config rules merge cleanly (TOML rules override inline defaults).

```toml
# .dotdrift.toml
env_files = [".env", ".env.local"]
example_file = ".env.example"
strict_extra = false
check_secrets = true
check_empty = true
scan_code = true
ignore_keys = ["LEGACY_DEBUG"]
ignore_paths = ["tests", "docs"]
allow_placeholders = ["local-dev-token"]

[rules.PORT]
type = "port"
required = true
min = 1024
max = 65535

[rules.APP_ENV]
enum = ["development", "staging", "production"]
required = true

[rules.API_KEY]
required = true
secret = true
min_length = 24
```

## Finding Codes

| Code | Severity | Meaning |
| ---- | -------- | ------- |
| `DD001` | Error | Syntax error in `.env` / `.env.example` (`E001`–`E004`) |
| `DD002` | Error | Target `.env` file not found (unless `--example-only`) |
| `DD101` / `DD102` | Warning | Duplicate key defined multiple times in `.env` / `.env.example` |
| `DD201` | Error | Missing key in `.env` that is declared in `.env.example` or marked `required` |
| `DD202` | Warning / Error | Extra undocumented key in `.env` (error when `--strict-extra`) |
| `DD203` / `DD204` | Error / Warning | Empty value for required key / unexpectedly empty value |
| `DD301`–`DD305` | Error | Value violates `type`, `enum`, `pattern`, `min`/`max`, or `min_length`/`max_length` |
| `DD306` | Warning | Unquoted value has leading/trailing whitespace |
| `DD307` | Warning | Sensitive/required key in `.env` still holds the placeholder from `.env.example` |
| `DD401`–`DD403` | Error / Warning | Possible real secret, URL password, or high-entropy token found in `.env.example` |
| `DD501` / `DD502` | Error / Info | Variable referenced in code missing from `.env.example` / unused template key |

## Exit Codes

- `0`: All checks passed
- `1`: Drift, validation errors, leaked secrets, or warnings (with `--fail-on-warning`) detected
- `2`: Usage error, invalid configuration, or missing required input file

## CI & `pre-commit` Integration

### GitHub Actions & Code Scanning (SARIF)

```yaml
- name: Audit .env contract & code drift
  run: dotdrift check --example-only --scan --format sarif --output dotdrift.sarif

- name: Upload SARIF to GitHub Security tab
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: dotdrift.sarif
```

### `pre-commit`

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/PC-LHC1222/dotdrift
    rev: v1.1.0
    hooks:
      - id: dotdrift-check
      - id: dotdrift-scan
```

## Python API

```python
from dotdrift import check_project, scan_codebase

report = check_project(".", scan_code=True)
if not report.ok:
    for finding in report.findings:
        print(finding.code, finding.message)
```

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

## License

MIT — see [LICENSE](LICENSE).
