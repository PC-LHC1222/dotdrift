"""Tests for dotdrift.scanner."""

from __future__ import annotations

from pathlib import Path

from dotdrift.scanner import scan_directory, scan_python_source


def test_python_ast_scanner_handles_aliases_and_ignores_comments() -> None:
    code = """
import os
from os import getenv as env_get, environ as env_map

# os.getenv("COMMENTED_OUT_VAR")
DOC = 'os.environ["IN_STRING_LITERAL"]'

A = os.getenv("DATABASE_URL")
B = os.environ["API_KEY"]
C = os.environ.get("REDIS_URL", "redis://localhost")
D = env_get("LOG_LEVEL")
E = env_map["APP_ENV"]
if "FEATURE_X" in os.environ:
    pass
"""
    refs = scan_python_source(code, "app.py")
    keys = {ref.key for ref in refs}
    assert keys == {"DATABASE_URL", "API_KEY", "REDIS_URL", "LOG_LEVEL", "APP_ENV", "FEATURE_X"}
    assert "COMMENTED_OUT_VAR" not in keys
    assert "IN_STRING_LITERAL" not in keys


def test_scan_directory_multi_language_and_ignores(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text(
        'import os\nX = os.getenv("PY_VAR")\nP = os.getenv("PATH")\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "web.ts").write_text(
        "// process.env.IGNORED_COMMENT\n"
        "const a = process.env.NEXT_PUBLIC_API;\n"
        'const b = import.meta.env["VITE_APP_TITLE"];\n'
        'const c = Deno.env.get("DENO_SECRET");\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "server.go").write_text(
        'package main\nimport "os"\nfunc f() { _ = os.Getenv("GO_PORT"); _, _ = os.LookupEnv("GO_HOST") }\n',
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  api:\n    image: app\n    environment:\n      - DB=${COMPOSE_DB:-local}\n",
        encoding="utf-8",
    )
    # Ignored directory
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text(
        "const z = process.env.SHOULD_BE_IGNORED;\n", encoding="utf-8"
    )
    # User ignored path
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "dev.py").write_text(
        'import os\nos.getenv("SCRIPT_ONLY")\n', encoding="utf-8"
    )

    refs, count = scan_directory(tmp_path, ignore_paths=["scripts"])
    assert count == 4
    keys = {r.key for r in refs}
    assert keys == {
        "PY_VAR",
        "NEXT_PUBLIC_API",
        "VITE_APP_TITLE",
        "DENO_SECRET",
        "GO_PORT",
        "GO_HOST",
        "COMPOSE_DB",
    }
    assert "PATH" not in keys
    assert "SHOULD_BE_IGNORED" not in keys
    assert "SCRIPT_ONLY" not in keys


def test_scan_rust_java_dockerfile_and_github_actions(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text(
        '// std::env::var("IGNORED_RUST")\n'
        'let a = std::env::var("RUST_DB_URL");\n'
        'let b = env::var_os("RUST_TOKEN");\n'
        'let c = option_env!("RUST_BUILD_TAG");\n'
        'let d = env!("RUST_REQUIRED");\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "App.java").write_text(
        '// System.getenv("IGNORED_JAVA")\nString k = System.getenv("JAVA_API_KEY");\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        "# ARG IGNORED_DOCKER\n"
        "FROM python:3.12-slim\n"
        "ARG BUILD_COMMIT\n"
        "ENV APP_PORT=8080 WORKER_COUNT=4\n"
        "ENV LEGACY_FLAG enabled\n"
        "RUN echo ${DEPLOY_REGION}\n",
        encoding="utf-8",
    )
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "deploy.yml").write_text(
        "name: Deploy\n"
        "jobs:\n"
        "  deploy:\n"
        "    steps:\n"
        "      - run: echo hi\n"
        "        env:\n"
        "          TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"
        "          KEY: ${{ secrets.DEPLOY_API_KEY }}\n"
        "          TIER: ${{ env.RELEASE_TIER }}\n",
        encoding="utf-8",
    )

    refs, count = scan_directory(tmp_path)
    assert count == 4
    keys = {ref.key for ref in refs}
    assert keys == {
        "RUST_DB_URL",
        "RUST_TOKEN",
        "RUST_BUILD_TAG",
        "RUST_REQUIRED",
        "JAVA_API_KEY",
        "BUILD_COMMIT",
        "APP_PORT",
        "WORKER_COUNT",
        "LEGACY_FLAG",
        "DEPLOY_REGION",
        "DEPLOY_API_KEY",
        "RELEASE_TIER",
    }
    assert "IGNORED_RUST" not in keys
    assert "IGNORED_JAVA" not in keys
    assert "IGNORED_DOCKER" not in keys
    assert "GITHUB_TOKEN" not in keys
