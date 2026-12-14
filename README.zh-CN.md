# dotdrift

**零依赖的 `.env` 环境变量契约校验、代码漂移检测与敏感密钥防泄漏 CLI（适用于本地开发与 CI）。**

[English](README.md) | [简体中文](README.zh-CN.md)

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#安装)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#为什么需要-dotdrift)

---

## 为什么需要 dotdrift？

在团队协作和多环境部署中，`.env` 配置很容易悄无声息地发生“漂移”：

- 同事在代码和 `.env` 中新增了环境变量，却忘了同步更新 `.env.example`。
- 刚克隆仓库复制 `.env.example` 为 `.env`，忘了把 `your-api-key-here` 替换成真实值，或把 `PORT` 填错了类型。
- 真实的 API Key 或数据库密码不小心被写进 `.env.example` 提交到 Git。
- 对比测试环境与生产环境的 `.env` 差异时，直接 `diff` 容易在终端明文暴露密钥。

**dotdrift** 基于 **纯 Python 标准库** 构建（零第三方运行时依赖，跨平台支持 Windows / macOS / Linux），毫秒级发现上述问题。

## 核心特性

- **内联或集中式变量契约 + 多文件分层覆盖**：支持在 `.env.example` 中通过 `# @dotdrift ...` 声明规则，也支持 `.dotdrift.toml` / `pyproject.toml`，并支持 `--env .env --env .env.local` 或 `env_files = [...]` 覆盖链校验。
- **丰富的内置校验器**：支持 `str`、`int`、`float`、`bool`、`port`、`url`、`email`、`json`、`ip`、`host`、`path`，以及 `required`、`enum`、`pattern`、`min`/`max`、`min_length`/`max_length` 和未替换占位符告警。
- **模板防密钥泄漏审计**：检测 `.env.example` 中疑似真实密钥（OpenAI、Anthropic、GitHub、AWS、Google、Stripe、Slack、SendGrid、JWT、PEM 私钥）、URL 明文密码及高熵值字符串，同时智能放行常见占位符。
- **多语言源码漂移扫描**：对 Python 使用 **AST 抽象语法树** 扫描（避免注释与字符串误报），并支持 JavaScript/TypeScript、Go、Rust、Java、Dockerfile、Docker Compose 与 GitHub Actions 工作流。
- **校验后安全运行 (`dotdrift run`)**：在启动本地开发服务或测试命令前自动校验 `.env` 契约，通过后注入合并后的环境变量并执行子进程命令。
- **安全同步 `.env.example`**：从 `.env` 生成或增量更新 `.env.example`，保留原有注释和 `@dotdrift` 规则，自动将敏感值替换为安全占位符。
- **密钥脱敏 Diff**：结构化对比两份 `.env` 文件，默认对敏感键自动打码（需明文可显式加 `--show-values`）。
- **原生适配 CI、SARIF 2.1.0 与 `pre-commit`**：支持 `--example-only`、`--format json`、`--format github`（GitHub PR 行内标注）、`--format sarif --output dotdrift.sarif`（GitHub Code Scanning 安全面板）及开箱即用的 `.pre-commit-hooks.yaml`。

## 安装

需要 **Python 3.11+**，无第三方运行时依赖：

```bash
# 推荐使用 pipx 安装
pipx install .

# 或使用 pip 安装
pip install .
```

## 快速上手

### 1. 在 `.env.example` 中直接声明契约（无需额外配置文件）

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

### 2. 运行校验

```bash
# 本地完整检查（比对 .env 与 .env.example + 类型校验 + 模板密钥扫描）
dotdrift check

# 多环境分层覆盖校验（后文件覆盖前文件）
dotdrift check --env .env --env .env.local

# 同时扫描源码中的环境变量引用漂移
dotdrift check --scan

# CI 模式（仓库中不包含 .env）：仅审计 .env.example + 防密钥泄漏 + 代码漂移
dotdrift check --example-only --scan --format github

# 导出 SARIF 2.1.0 报告接入 GitHub Security / Code Scanning
dotdrift check --example-only --scan --format sarif --output dotdrift.sarif
```

### 3. 常用子命令

```bash
# 先校验 .env 契约，通过后自动注入环境变量并执行命令
dotdrift run -- uvicorn app.main:app --reload
dotdrift run --env .env --env .env.local -- pytest -q

# 扫描代码中的环境变量引用并与 .env.example 比对
dotdrift scan

# 安全对比两份 .env 文件（默认自动隐藏敏感值）
dotdrift diff .env.staging .env.production
dotdrift diff .env.staging .env.production --show-values

# 从 .env 安全预览或同步生成 .env.example
dotdrift sync               # 仅预览差异，不写入
dotdrift sync --write       # 写入更新
dotdrift sync --check       # 若不同步则返回退出码 1（适合 CI）

# 根据现有 .env.example 或 .env 生成初始 .dotdrift.toml
dotdrift init
```

## 退出码说明

- `0`：检查全部通过
- `1`：发现漂移、契约违规、疑似密钥泄漏或（开启 `--fail-on-warning` 时）存在告警
- `2`：参数错误、配置格式错误或目标文件不存在

## 参与贡献与开源协议

欢迎提交 Issue 与 Pull Request，开发流程与代码规范请查看 [CONTRIBUTING.md](CONTRIBUTING.md)。

本项目基于 [MIT License](LICENSE) 开源。
