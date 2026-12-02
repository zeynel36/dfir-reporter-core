"""Unit tests for the best-effort Word-COM field-update path (_update_fields_with_word).

The real COM call cannot run in CI (no Word), so subprocess.run is mocked. These
tests pin the platform gate, the return-code mapping, exception fallbacks, and —
importantly — that a path containing a single quote is escaped so it cannot break
out of the PowerShell string (command-injection guard, audit G4)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import dfir_reporter.cli as cli


class _Result:
    def __init__(self, returncode: int) -> None:
        self.returncode = returncode
        self.stdout = self.stderr = b""


def test_non_windows_returns_false(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert cli._update_fields_with_word(tmp_path / "r.docx") is False


def test_returncode_maps_to_bool(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Result(0))
    assert cli._update_fields_with_word(tmp_path / "r.docx") is True
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Result(1))
    assert cli._update_fields_with_word(tmp_path / "r.docx") is False


def test_timeout_and_exception_fall_back_to_false(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(sys, "platform", "win32")

    def _timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd="powershell", timeout=240)

    monkeypatch.setattr(subprocess, "run", _timeout)
    assert cli._update_fields_with_word(tmp_path / "r.docx") is False

    def _boom(*a, **k):
        raise OSError("powershell not found")

    monkeypatch.setattr(subprocess, "run", _boom)
    assert cli._update_fields_with_word(tmp_path / "r.docx") is False


def test_single_quote_in_path_is_escaped(monkeypatch, tmp_path: Path) -> None:
    """A path with an apostrophe must be doubled in the generated script so it
    stays inside the PowerShell single-quoted string (no injection)."""
    captured = {}

    def _capture(args, **kwargs):
        captured["script"] = args[-1]  # the -Command argument
        return _Result(0)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(subprocess, "run", _capture)

    weird = tmp_path / "O'Neil report.docx"
    cli._update_fields_with_word(weird)
    script = captured["script"]
    # The apostrophe appears doubled ('') and never as a lone quote adjacent to text.
    assert "O''Neil report.docx" in script
    # The Open('...') call is balanced: the doubled quote keeps the string closed.
    assert "Documents.Open('" in script
