"""Support bundle: logs + system info, profile path redacted, no evidence."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from click.testing import CliRunner

from dfir_reporter.cli import cli
from dfir_reporter.support import build_support_bundle


def test_bundle_holds_logs_and_system_info_with_the_profile_redacted(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    home = str(Path.home())
    (logs / "app.log").write_text(f"ERROR could not open {Path(home, 'Desktop', 'x.csv')}\n",
                                  encoding="utf-8")
    (logs / "app.log.1").write_text("INFO started\n", encoding="utf-8")
    bundle = build_support_bundle(tmp_path / "out", logs=logs)
    with zipfile.ZipFile(bundle) as zf:
        names = sorted(zf.namelist())
        assert names == ["BENI_OKU.txt", "logs/app.log", "logs/app.log.1", "sistem.json"]
        text = zf.read("logs/app.log").decode("utf-8")
        assert home not in text and "%USERPROFILE%" in text
        info = json.loads(zf.read("sistem.json"))
        assert info["dfir_reporter"] and "platform" in info


def test_cli_support_bundle(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    result = CliRunner().invoke(cli, ["support-bundle", "-o", str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    assert list((tmp_path / "out").glob("dfir-reporter-destek-*.zip"))
