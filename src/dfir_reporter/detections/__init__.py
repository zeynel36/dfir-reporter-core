"""Detection layer: the Windows Event ID catalog plus the rule engine that
correlates :class:`TimelineEvent` objects into :class:`Finding` objects.
"""

from __future__ import annotations

from .engine import DetectionConfig, run_all_detections
from .event_catalog import EVENT_CATALOG, LOGON_TYPES, EventInfo, lookup

__all__ = [
    "EVENT_CATALOG",
    "LOGON_TYPES",
    "EventInfo",
    "lookup",
    "DetectionConfig",
    "run_all_detections",
]
