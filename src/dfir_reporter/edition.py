"""Free vs Pro edition switch.

The open-source (AGPL) core ships without the ``report`` and ``gui`` packages and
``hunt``; the Pro build contains them plus its own licence check. Callers ask
:func:`pro_status` before using a Pro feature and fall back (Markdown report) or
print :data:`PRO_HINT` otherwise.
"""
from __future__ import annotations

import importlib.util

PRO_HINT = ("Bu özellik DFIR Reporter Pro sürümündedir (Word/PDF rapor, KVKK taslağı, "
            "bilirkişi raporu, GUI, hunt): https://torpil.gumroad.com/l/dfir-reporter-pro")


def pro_installed() -> bool:
    """True when the Pro modules are present in this installation."""
    return importlib.util.find_spec("dfir_reporter.report") is not None


def pro_status() -> tuple[bool, str]:
    """``(usable, message)``: Pro installed AND licensed. ``message`` explains a ``False``."""
    if not pro_installed():
        return False, PRO_HINT
    from .report.license import check_license

    return check_license()


def activate(key: str) -> tuple[bool, str]:
    """Verify and store a Pro licence key (Pro build only)."""
    if not pro_installed():
        return False, PRO_HINT
    from .report.license import activate as _activate

    return _activate(key)
