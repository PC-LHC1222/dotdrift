"""End-to-end CLI tests for dotdrift."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dotdrift.cli import main


def test_cli_check_clean_and_failing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".env.example").write_text(
        "# @dotdrift type=port required=true\nPORT=8000\n# @dotdrift enum=dev,prod\nAPP_ENV=dev\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("PORT=8080\nAPP_ENV=prod\n", encoding="utf-8")

    rc = main(["check", str(tmp_path), "--no-color"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "No drift detected" in out

    # Break PORT
    (tmp_path / ".env").write_text("PORT=invalid\nAPP_ENV=prod\n", encoding="utf-8")
    rc = main(["check", str(tmp_path), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["ok"] is False
    assert payload["findings"][0]["code"] == "DD301"


def test_cli_check_example_only_with_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env.example").write_text("PORT=8000\n", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        'import os\nA = os.getenv("PORT")\nB = os.getenv("UNDECLARED_KEY")\n',
        encoding="utf-8",
    )

    rc = main(["check", str(tmp_path), "--example-only", "--scan", "--format", "github"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "::error title=dotdrift DD501" in out
    assert "UNDECLARED_KEY" in out


def test_cli_diff_masks_secrets_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    left = tmp_path / ".env.staging"
    right = tmp_path / ".env.prod"
    left.write_text("PORT=8000\nAPI_SECRET=staging_secret_value\n", encoding="utf-8")
    right.write_text("PORT=443\nAPI_SECRET=prod_secret_value_99\n", encoding="utf-8")

    rc = main(["diff", str(left), str(right), "--no-color"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "staging_secret_value" not in out
    assert "prod_secret_value_99" not in out
    assert "PORT: 8000" in out

    rc2 = main(["diff", str(left), str(right), "--show-values", "--no-color"])
    out2 = capsys.readouterr().out
    assert rc2 == 1
    assert "staging_secret_value" in out2


def test_cli_sync_and_init(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".env").write_text(
        "PORT=3000\nSECRET_KEY=TopSecretValue1234567890!\n", encoding="utf-8"
    )

    # Dry-run check fails because .env.example doesn't exist yet
    rc_check = main(["sync", str(tmp_path), "--check", "--no-color"])
    capsys.readouterr()
    assert rc_check == 1

    # Write template
    rc_write = main(["sync", str(tmp_path), "--write", "--no-color"])
    capsys.readouterr()
    assert rc_write == 0
    assert (tmp_path / ".env.example").is_file()

    # Re-check now passes
    rc_check2 = main(["sync", str(tmp_path), "--check", "--no-color"])
    capsys.readouterr()
    assert rc_check2 == 0

    # Init config
    rc_init = main(["init", str(tmp_path)])
    capsys.readouterr()
    assert rc_init == 0
    cfg_text = (tmp_path / ".dotdrift.toml").read_text(encoding="utf-8")
    assert "[rules.PORT]" in cfg_text
    assert 'type = "port"' in cfg_text
    assert "[rules.SECRET_KEY]" in cfg_text
    assert "secret = true" in cfg_text

    # Re-running init without --force returns exit code 2
    rc_init2 = main(["init", str(tmp_path)])
    capsys.readouterr()
    assert rc_init2 == 2


def test_cli_scan_and_fail_on_warning(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".env.example").write_text("PORT=8000\nUNUSED_KEY=1\n", encoding="utf-8")
    (tmp_path / ".env").write_text("PORT=8000\nUNUSED_KEY=1\nEXTRA_KEY=2\n", encoding="utf-8")
    (tmp_path / "app.py").write_text('import os\nP = os.getenv("PORT")\n', encoding="utf-8")

    # scan passes when all code keys are declared
    rc_scan = main(["scan", str(tmp_path), "--no-color"])
    out_scan = capsys.readouterr().out
    assert rc_scan == 0
    assert "UNUSED_KEY" in out_scan

    # check without --fail-on-warning passes despite EXTRA_KEY warning
    rc_warn_ok = main(["check", str(tmp_path), "--no-color"])
    capsys.readouterr()
    assert rc_warn_ok == 0

    # check with --fail-on-warning exits 1
    rc_warn_fail = main(["check", str(tmp_path), "--fail-on-warning", "--no-color"])
    capsys.readouterr()
    assert rc_warn_fail == 1
