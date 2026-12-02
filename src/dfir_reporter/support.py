"""Support bundle: what a pilot user sends when something goes wrong.

A zip with the desktop app's log files and a short description of the system
(versions, OS, memory) — never evidence, case files or reports. The logs can
name evidence files and folders, so the user's profile path is replaced with
``%USERPROFILE%`` and the user is told to read the bundle before sending it.
Nothing is uploaded: the zip is written locally and handed over by the user.
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__


def log_dir() -> Path:
    """Where the desktop app writes its rotating ``app.log``."""
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "DFIR Reporter" / "logs"


def _redact(text: str) -> str:
    home = str(Path.home())
    out = text.replace(home, "%USERPROFILE%").replace(home.replace("\\", "/"), "%USERPROFILE%")
    user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    if len(user) >= 3:
        out = re.sub(rf"(?i)([\\/]users[\\/]){re.escape(user)}(?=[\\/])", r"\1%USERNAME%", out)
    return out


def system_info() -> dict:
    info = {
        "dfir_reporter": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "frozen": bool(getattr(sys, "frozen", False)),
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    try:
        from .memcheck import available_memory
        available = available_memory()
        info["free_memory_gb"] = round(available / 2**30, 1) if available else None
    except Exception:  # noqa: BLE001 - diagnostics must never fail the bundle
        info["free_memory_gb"] = None
    for module in ("PySide6", "docx", "matplotlib", "PIL", "evtx", "pandas"):
        try:
            imported = __import__(module)
            info[module] = getattr(imported, "__version__", "?")
        except Exception:  # noqa: BLE001
            info[module] = None
    return info


def build_support_bundle(dest_dir: str | Path, logs: Path | None = None) -> Path:
    """Write ``dfir-reporter-destek-<time>.zip`` into ``dest_dir`` and return it."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    bundle = dest / f"dfir-reporter-destek-{stamp}.zip"
    source = logs or log_dir()
    with zipfile.ZipFile(bundle, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sistem.json", json.dumps(system_info(), indent=1, ensure_ascii=False))
        found = sorted(source.glob("app.log*")) if source.is_dir() else []
        for path in found:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            zf.writestr(f"logs/{path.name}", _redact(text))
        zf.writestr("BENI_OKU.txt", (
            "DFIR Reporter destek paketi\n\n"
            "Bu pakette uygulama günlükleri ve sistem bilgisi vardır; delil, vaka dosyası\n"
            "veya rapor YOKTUR. Günlükler incelenen dosya / klasör adlarını içerebilir:\n"
            "göndermeden önce açıp okuyun. Kullanıcı profil yolu %USERPROFILE% ile\n"
            f"değiştirildi. Günlük dosyası: {len(found)}.\n"))
    return bundle
