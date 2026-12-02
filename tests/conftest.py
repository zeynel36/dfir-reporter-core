"""Test-wide isolation for optional desktop integrations."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _disable_service_word_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests must not launch a real desktop Word process."""
    monkeypatch.setattr(
        "dfir_reporter.service._refresh_report_fields",
        lambda _path: False,
    )


# --- open-core export: tests that need DFIR Reporter Pro (Word report) ---
_PRO_ONLY = {'tests/test_resources.py::test_service_from_foreign_cwd_loads_bundled_provenance', 'tests/test_collection.py::test_service_raw_collection_end_to_end', 'tests/test_resources.py::test_findings_identical_from_root_and_foreign_cwd', 'tests/test_ingest.py::test_import_kape_uses_bundled_defaults_without_overrides', 'tests/test_collection.py::test_cli_collection_end_to_end', 'tests/test_workflow.py::test_cli_and_gui_share_workflow', 'tests/test_parser_robustness.py::test_service_warns_about_dropped_records', 'tests/test_ingest.py::test_import_kape_produces_draft_report'}


def pytest_collection_modifyitems(config, items):
    keep = [i for i in items if i.nodeid.split("[")[0] not in _PRO_ONLY]
    if len(keep) != len(items):
        config.hook.pytest_deselected(items=[i for i in items if i not in keep])
        items[:] = keep
