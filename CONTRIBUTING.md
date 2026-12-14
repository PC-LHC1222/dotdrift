# Contributing to dotdrift

Thank you for considering contributing to **dotdrift**!

## Development Setup

Requirements: Python 3.11+

```bash
git clone <repository-url>
cd dotdrift
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

## Quality Checks

Before opening a pull request, please verify:

```bash
pytest --cov=dotdrift --cov-report=term-missing
ruff check src tests
ruff format --check src tests
mypy src
```

## Design Principles

- **Zero mandatory runtime dependencies**: keep `dotdrift` pure Python standard library so startup stays fast and installation is effortless across Windows, macOS, and Linux.
- **High signal, low noise**: prefer accurate AST/structural checks and sensible placeholder allowlists over noisy regexes.
- **CI & script friendly**: preserve stable exit codes (`0` clean, `1` drift/findings, `2` usage/config error) and deterministic JSON/GitHub Actions output.

## Pull Requests

1. Fork the repository and create a topic branch (`feat/...` or `fix/...`).
2. Add focused unit and/or CLI integration tests for your change.
3. Never commit real credentials or secrets—construct synthetic tokens dynamically in secret-detection tests.
4. Open a pull request referencing any related issue.
