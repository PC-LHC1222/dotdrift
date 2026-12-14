"""Static source-code scanner for environment variable references."""

from __future__ import annotations

import ast
import fnmatch
import os
import re
from pathlib import Path

from dotdrift.models import CodeReference

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        ".env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "dist",
        "build",
        "target",
        "vendor",
        "coverage",
        ".next",
        ".nuxt",
        "out",
        ".eggs",
    }
)

BUILTIN_SYSTEM_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "USERNAME",
        "USERPROFILE",
        "SHELL",
        "PWD",
        "OLDPWD",
        "TMP",
        "TEMP",
        "TMPDIR",
        "TERM",
        "COLORTERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "NO_COLOR",
        "FORCE_COLOR",
        "CLICOLOR",
        "CLICOLOR_FORCE",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "PYTHONHOME",
        "HOMEPATH",
        "HOMEDRIVE",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "CI",
        "GITHUB_ACTIONS",
        "GITHUB_WORKSPACE",
        "GITHUB_TOKEN",
        "GITHUB_SHA",
        "GITHUB_REF",
        "GITHUB_REPOSITORY",
        "RUNNER_OS",
        "RUNNER_TEMP",
    }
)

_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_COMPOSE_NAME_RE = re.compile(r"^(?:docker-)?compose(?:\.[^.]+)?\.ya?ml$", re.IGNORECASE)
_DOCKERFILE_NAME_RE = re.compile(r"^(?:Dockerfile(?:\.[^.]+)?|[^.]+\.Dockerfile)$", re.IGNORECASE)
_GHA_WORKFLOW_RE = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)

# JavaScript / TypeScript regexes
_JS_DOT_RE = re.compile(r"\b(?:process\.env|import\.meta\.env|Bun\.env)\.([A-Z_][A-Z0-9_]*)\b")
_JS_BRACKET_RE = re.compile(
    r"\b(?:process\.env|import\.meta\.env|Bun\.env)\[\s*['\"]([A-Z_][A-Z0-9_]*)['\"]\s*\]"
)
_DENO_ENV_RE = re.compile(r"\bDeno\.env\.get\(\s*['\"]([A-Z_][A-Z0-9_]*)['\"]\s*\)")

# Go regexes
_GO_ENV_RE = re.compile(r'\bos\.(?:Getenv|LookupEnv)\(\s*"([A-Z_][A-Z0-9_]*)"\s*\)')

# Rust regexes
_RUST_VAR_RE = re.compile(r'\b(?:std::)?env::(?:var|var_os)\(\s*"([A-Z_][A-Z0-9_]*)"\s*\)')
_RUST_MACRO_RE = re.compile(r'\b(?:option_env|env)!\(\s*"([A-Z_][A-Z0-9_]*)"(?:\s*,[^)]*)?\s*\)')

# Java regexes
_JAVA_ENV_RE = re.compile(r'\bSystem\.getenv\(\s*"([A-Z_][A-Z0-9_]*)"\s*\)')

# Docker Compose / Dockerfile interpolation: ${VAR}, ${VAR:-default}, ${VAR:?err}
_COMPOSE_INTERP_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)(?:[:?+-][^}]*)?\}")
_DOCKER_ARG_RE = re.compile(r"^\s*ARG\s+([A-Z_][A-Z0-9_]*)\b", re.IGNORECASE)
_DOCKER_ENV_LINE_RE = re.compile(r"^\s*ENV\s+(.+)$", re.IGNORECASE)
_DOCKER_ENV_KV_RE = re.compile(r"\b([A-Z_][A-Z0-9_]*)=")
_DOCKER_ENV_SPACE_RE = re.compile(r"^([A-Z_][A-Z0-9_]*)\s+\S")

# GitHub Actions workflow expressions: ${{ env.FOO }} / ${{ secrets.BAR }}
_GHA_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}")
_GHA_REF_RE = re.compile(r"\b(?:env|secrets)\.([A-Z_][A-Z0-9_]*)\b")


def _str_constant(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        val = node.value
        if val and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", val):
            return val
    return None


class _PythonEnvVisitor(ast.NodeVisitor):
    """AST visitor detecting environment variable accesses in Python code."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.refs: list[CodeReference] = []
        self._os_aliases: set[str] = {"os"}
        self._environ_aliases: set[str] = set()
        self._getenv_aliases: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "os":
                self._os_aliases.add(alias.asname or "os")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "os":
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "environ":
                    self._environ_aliases.add(bound)
                elif alias.name == "getenv":
                    self._getenv_aliases.add(bound)
        self.generic_visit(node)

    def _is_environ_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name) and node.id in self._environ_aliases:
            return True
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "environ"
            and isinstance(node.value, ast.Name)
            and node.value.id in self._os_aliases
        )

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self._is_environ_expr(node.value):
            key = _str_constant(node.slice)
            if key:
                self.refs.append(
                    CodeReference(
                        key=key,
                        file=self.rel_path,
                        line=node.lineno,
                        language="python",
                        expression=f"os.environ[{key!r}]",
                    )
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        key: str | None = None
        expr = ""

        # os.getenv("KEY") or getenv("KEY")
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "getenv"
            and isinstance(func.value, ast.Name)
            and func.value.id in self._os_aliases
        ) or (isinstance(func, ast.Name) and func.id in self._getenv_aliases):
            if node.args:
                key = _str_constant(node.args[0])
                expr = f"os.getenv({key!r})" if key else ""

        # os.environ.get("KEY") / pop / setdefault
        elif (
            isinstance(func, ast.Attribute)
            and func.attr in ("get", "pop", "setdefault")
            and self._is_environ_expr(func.value)
            and node.args
        ):
            key = _str_constant(node.args[0])
            expr = f"os.environ.{func.attr}({key!r})" if key else ""

        if key:
            self.refs.append(
                CodeReference(
                    key=key,
                    file=self.rel_path,
                    line=node.lineno,
                    language="python",
                    expression=expr,
                )
            )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        # "KEY" in os.environ / "KEY" not in os.environ
        if (
            len(node.ops) == 1
            and isinstance(node.ops[0], (ast.In, ast.NotIn))
            and len(node.comparators) == 1
            and self._is_environ_expr(node.comparators[0])
        ):
            key = _str_constant(node.left)
            if key:
                self.refs.append(
                    CodeReference(
                        key=key,
                        file=self.rel_path,
                        line=node.lineno,
                        language="python",
                        expression=f"{key!r} in os.environ",
                    )
                )
        self.generic_visit(node)


def scan_python_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan Python source text via AST."""
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return []
    visitor = _PythonEnvVisitor(rel_path)
    visitor.visit(tree)
    return visitor.refs


def _strip_slash_comment(line: str) -> str:
    """Strip single-line `//` comments outside string literals (heuristic)."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "/"
            and not in_single
            and not in_double
            and idx + 1 < len(line)
            and line[idx + 1] == "/"
        ):
            return line[:idx]
    return line


def scan_js_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan JavaScript/TypeScript source text for env references."""
    refs: list[CodeReference] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        code = _strip_slash_comment(raw_line)
        for regex in (_JS_DOT_RE, _JS_BRACKET_RE, _DENO_ENV_RE):
            for match in regex.finditer(code):
                refs.append(
                    CodeReference(
                        key=match.group(1),
                        file=rel_path,
                        line=line_no,
                        language="javascript",
                        expression=match.group(0),
                    )
                )
    return refs


def scan_go_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan Go source text for os.Getenv / os.LookupEnv references."""
    refs: list[CodeReference] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        code = _strip_slash_comment(raw_line)
        for match in _GO_ENV_RE.finditer(code):
            refs.append(
                CodeReference(
                    key=match.group(1),
                    file=rel_path,
                    line=line_no,
                    language="go",
                    expression=match.group(0),
                )
            )
    return refs


def scan_compose_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan Docker Compose YAML for `${VAR}` environment interpolations."""
    refs: list[CodeReference] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if stripped.startswith("#"):
            continue
        for match in _COMPOSE_INTERP_RE.finditer(raw_line):
            refs.append(
                CodeReference(
                    key=match.group(1),
                    file=rel_path,
                    line=line_no,
                    language="docker-compose",
                    expression=match.group(0),
                )
            )
    return refs


def scan_rust_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan Rust source text for std::env::var, var_os, env!, and option_env! references."""
    refs: list[CodeReference] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        code = _strip_slash_comment(raw_line)
        for regex in (_RUST_VAR_RE, _RUST_MACRO_RE):
            for match in regex.finditer(code):
                refs.append(
                    CodeReference(
                        key=match.group(1),
                        file=rel_path,
                        line=line_no,
                        language="rust",
                        expression=match.group(0),
                    )
                )
    return refs


def scan_java_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan Java source text for System.getenv references."""
    refs: list[CodeReference] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        code = _strip_slash_comment(raw_line)
        for match in _JAVA_ENV_RE.finditer(code):
            refs.append(
                CodeReference(
                    key=match.group(1),
                    file=rel_path,
                    line=line_no,
                    language="java",
                    expression=match.group(0),
                )
            )
    return refs


def scan_dockerfile_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan Dockerfile for ARG, ENV, and `${VAR}` references."""
    refs: list[CodeReference] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        seen_on_line: set[str] = set()

        arg_match = _DOCKER_ARG_RE.match(raw_line)
        if arg_match:
            key = arg_match.group(1)
            seen_on_line.add(key)
            refs.append(
                CodeReference(
                    key=key,
                    file=rel_path,
                    line=line_no,
                    language="dockerfile",
                    expression=f"ARG {key}",
                )
            )

        env_match = _DOCKER_ENV_LINE_RE.match(raw_line)
        if env_match:
            rest = env_match.group(1).strip()
            kv_matches = list(_DOCKER_ENV_KV_RE.finditer(rest))
            if kv_matches:
                for m in kv_matches:
                    key = m.group(1)
                    if key not in seen_on_line:
                        seen_on_line.add(key)
                        refs.append(
                            CodeReference(
                                key=key,
                                file=rel_path,
                                line=line_no,
                                language="dockerfile",
                                expression=f"ENV {key}=...",
                            )
                        )
            else:
                sp = _DOCKER_ENV_SPACE_RE.match(rest)
                if sp:
                    key = sp.group(1)
                    if key not in seen_on_line:
                        seen_on_line.add(key)
                        refs.append(
                            CodeReference(
                                key=key,
                                file=rel_path,
                                line=line_no,
                                language="dockerfile",
                                expression=f"ENV {key}",
                            )
                        )

        for interp in _COMPOSE_INTERP_RE.finditer(raw_line):
            key = interp.group(1)
            if key not in seen_on_line:
                seen_on_line.add(key)
                refs.append(
                    CodeReference(
                        key=key,
                        file=rel_path,
                        line=line_no,
                        language="dockerfile",
                        expression=interp.group(0),
                    )
                )
    return refs


def scan_github_actions_source(text: str, rel_path: str) -> list[CodeReference]:
    """Scan GitHub Actions workflow YAML for `${{ env.* }}` and `${{ secrets.* }}` references."""
    refs: list[CodeReference] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if stripped.startswith("#"):
            continue
        for expr_match in _GHA_EXPR_RE.finditer(raw_line):
            expr_body = expr_match.group(1)
            for ref_match in _GHA_REF_RE.finditer(expr_body):
                refs.append(
                    CodeReference(
                        key=ref_match.group(1),
                        file=rel_path,
                        line=line_no,
                        language="github-actions",
                        expression=f"${{{{ {ref_match.group(0)} }}}}",
                    )
                )
    return refs


def _is_ignored_path(rel_posix: str, ignore_patterns: list[str]) -> bool:
    for pattern in ignore_patterns:
        norm = pattern.replace("\\", "/").strip("/")
        if not norm:
            continue
        if (
            fnmatch.fnmatch(rel_posix, norm)
            or fnmatch.fnmatch(rel_posix, f"*/{norm}")
            or fnmatch.fnmatch(rel_posix, f"{norm}/*")
            or rel_posix == norm
            or rel_posix.startswith(f"{norm}/")
        ):
            return True
    return False


def scan_directory(
    root: Path,
    ignore_paths: list[str] | None = None,
    ignore_keys: set[str] | None = None,
    include_system_vars: bool = False,
) -> tuple[list[CodeReference], int]:
    """Walk `root` and scan supported source files for environment variable references."""
    ignore_patterns = list(ignore_paths or [])
    excluded_keys = set(ignore_keys or set())
    if not include_system_vars:
        excluded_keys |= BUILTIN_SYSTEM_VARS

    all_refs: list[CodeReference] = []
    scanned_files = 0

    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()

        # Prune ignored directories in-place
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in DEFAULT_IGNORED_DIRS or dirname.endswith(".egg-info"):
                continue
            child_rel = dirname if rel_dir == "." else f"{rel_dir}/{dirname}"
            if _is_ignored_path(child_rel, ignore_patterns):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current / filename
            rel_posix = filename if rel_dir == "." else f"{rel_dir}/{filename}"
            if _is_ignored_path(rel_posix, ignore_patterns):
                continue

            suffix = file_path.suffix.lower()
            is_python = suffix == ".py"
            is_js = suffix in _JS_EXTS
            is_go = suffix == ".go"
            is_rust = suffix == ".rs"
            is_java = suffix == ".java"
            is_compose = bool(_COMPOSE_NAME_RE.match(filename))
            is_dockerfile = bool(_DOCKERFILE_NAME_RE.match(filename))
            is_gha = bool(_GHA_WORKFLOW_RE.match(rel_posix))

            if not (
                is_python
                or is_js
                or is_go
                or is_rust
                or is_java
                or is_compose
                or is_dockerfile
                or is_gha
            ):
                continue

            try:
                text = file_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            scanned_files += 1
            if is_python:
                refs = scan_python_source(text, rel_posix)
            elif is_js:
                refs = scan_js_source(text, rel_posix)
            elif is_go:
                refs = scan_go_source(text, rel_posix)
            elif is_rust:
                refs = scan_rust_source(text, rel_posix)
            elif is_java:
                refs = scan_java_source(text, rel_posix)
            elif is_compose:
                refs = scan_compose_source(text, rel_posix)
            elif is_dockerfile:
                refs = scan_dockerfile_source(text, rel_posix)
            else:
                refs = scan_github_actions_source(text, rel_posix)

            for ref in refs:
                if ref.key not in excluded_keys:
                    all_refs.append(ref)

    return all_refs, scanned_files
