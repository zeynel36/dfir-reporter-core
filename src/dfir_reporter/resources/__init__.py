"""Bundled, CWD-independent default resources (detection config + Sigma rules).

The detection thresholds (``detections.yaml``) and the shipped Sigma ruleset
(``sigma/``) live INSIDE the package so they resolve to the SAME files no matter
the process working directory — from an editable checkout, an installed wheel, or
a frozen (PyInstaller) build. This is a forensic-correctness requirement: when the
GUI (or CLI) runs from an arbitrary folder it must still load the real detection
config and Sigma rules, and pin their digest in the report's chain of custody —
never silently fall back to built-in defaults with an empty provenance.

Both the CLI and the GUI service resolve their defaults through this module. A
user-supplied ``--detections-config`` / ``--sigma-dir`` override is used verbatim
instead; only the *default* comes from here.

PyInstaller: bundle these with ``--collect-data dfir_reporter`` (or a
``collect_data_files('dfir_reporter')`` hook). ``importlib.resources.files`` then
resolves them under the unpacked ``_MEIPASS`` tree.
"""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path

__all__ = [
    "ResourceError",
    "resource_root",
    "default_detections_config",
    "default_sigma_dir",
    "default_app_icon",
]

_DETECTIONS_NAME = "detections.yaml"
_SIGMA_DIRNAME = "sigma"
_APP_ICON_NAME = "app_icon.ico"


class ResourceError(RuntimeError):
    """A required bundled resource is missing.

    Raised instead of silently degrading to built-in defaults, so a packaging
    mistake surfaces loudly (an empty provenance is worse than a hard error).
    """


def resource_root() -> Path:
    """Filesystem directory holding the bundled resources.

    ``importlib.resources.files`` returns a real filesystem path for a normal
    (unzipped) install, an editable checkout, and a PyInstaller build (data is
    unpacked to disk under ``_MEIPASS``) — the only distribution modes this tool
    ships in. A zipimport/zipapp is not supported.
    """
    return Path(str(files(__name__)))


def default_detections_config() -> Path:
    """Absolute path to the bundled ``detections.yaml`` (raises if absent)."""
    path = resource_root() / _DETECTIONS_NAME
    if not path.is_file():
        raise ResourceError(
            f"Bundled detection config not found at {path}. This is a packaging "
            "error — reinstall the package or check the wheel's package-data."
        )
    return path


def default_sigma_dir() -> Path:
    """Absolute path to the bundled ``sigma/`` rule directory (raises if absent)."""
    path = resource_root() / _SIGMA_DIRNAME
    if not path.is_dir():
        raise ResourceError(
            f"Bundled Sigma ruleset not found at {path}. This is a packaging "
            "error — reinstall the package or check the wheel's package-data."
        )
    return path


def default_app_icon() -> Path | None:
    """Absolute path to the bundled application icon (.ico), or ``None`` if
    absent. Returns ``None`` rather than raising — a missing icon should never
    prevent the GUI from starting (window/taskbar icon is cosmetic)."""
    path = resource_root() / _APP_ICON_NAME
    return path if path.is_file() else None
