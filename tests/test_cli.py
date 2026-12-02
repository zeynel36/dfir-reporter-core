"""Tests for CLI helpers."""

from __future__ import annotations

from pathlib import Path

from dfir_reporter.cli import _collect_csv_files


def test_collect_csv_files_single_file(tmp_path: Path) -> None:
    f = tmp_path / "a.csv"
    f.write_text("x", encoding="utf-8")
    assert _collect_csv_files(f) == [f]


def test_collect_csv_files_case_insensitive(tmp_path: Path) -> None:
    (tmp_path / "a.csv").write_text("x", encoding="utf-8")
    (tmp_path / "b.CSV").write_text("x", encoding="utf-8")
    (tmp_path / "c.txt").write_text("x", encoding="utf-8")   # text log candidate
    (tmp_path / "d.docx").write_text("x", encoding="utf-8")  # never evidence input
    found = {p.name for p in _collect_csv_files(tmp_path)}
    # CSV extension matched case-insensitively; text logs / JSON exports are
    # collected too (content-sniffed later, skipped with a warning if unknown).
    assert found == {"a.csv", "b.CSV", "c.txt"}


def test_collect_csv_files_missing_path(tmp_path: Path) -> None:
    assert _collect_csv_files(tmp_path / "does-not-exist") == []
