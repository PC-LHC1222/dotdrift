"""Tests for dotdrift.sync."""

from __future__ import annotations

from pathlib import Path

from dotdrift.sync import sync_example


def test_sync_generates_safe_template_from_scratch(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    example_file = tmp_path / ".env.example"
    real_secret = "K9mP3xQ7vL2nR8wZ4bC6fH0jT5yD1gN9"
    env_file.write_text(
        f"# Core settings\n"
        f"PORT=8080\n"
        f"DEBUG=true\n"
        f"API_SECRET={real_secret}\n"
        f"DATABASE_URL=postgres://app:Sup3rS3cret!@db.internal:5432/prod\n",
        encoding="utf-8",
    )

    result = sync_example(env_file, example_file, write=True)
    assert result.changed is True
    assert result.written is True
    assert set(result.added_keys) == {"PORT", "DEBUG", "API_SECRET", "DATABASE_URL"}

    generated = example_file.read_text(encoding="utf-8")
    assert "PORT=8080" in generated
    assert "DEBUG=true" in generated
    assert real_secret not in generated
    assert "Sup3rS3cret!" not in generated
    assert "API_SECRET=your-api-secret-here" in generated
    assert "postgres://app:changeme@db.internal:5432/prod" in generated


def test_sync_preserves_annotations_and_supports_prune(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    example_file = tmp_path / ".env.example"

    example_file.write_text(
        "# @dotdrift type=port required=true\nPORT=8000\nOBSOLETE_KEY=old\n",
        encoding="utf-8",
    )
    env_file.write_text("PORT=9000\nNEW_TOKEN=supersecret1234567890\n", encoding="utf-8")

    preview = sync_example(env_file, example_file, prune=True, write=False)
    assert preview.changed is True
    assert preview.written is False
    assert preview.added_keys == ["NEW_TOKEN"]
    assert preview.removed_keys == ["OBSOLETE_KEY"]
    assert "# @dotdrift type=port required=true" in preview.content
    assert "PORT=8000" in preview.content
    assert "OBSOLETE_KEY" not in preview.content
    assert "NEW_TOKEN=your-new-token-here" in preview.content
