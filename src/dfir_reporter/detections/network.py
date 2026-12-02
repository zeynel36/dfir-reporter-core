"""Firewall / VPN rules (FortiGate, Sophos, Palo Alto GlobalProtect).

SSL-VPN is one of the most common initial-access paths in Turkish incidents:
password guessing and spraying against the VPN portal, a successful VPN login
after failures, VPN logins of one account from two countries, and attacks on the
firewall's own admin interface (T1133 External Remote Services, T1110).
"""

from __future__ import annotations

from ..models import Finding, TimelineEvent
from ..parsers.firewall_parser import ADMIN_FAIL, ADMIN_OK, VPN_FAIL, VPN_OK
from .auth_patterns import country_hops, credential_attacks
from .engine import DetectionConfig, rule

ARTIFACTS = frozenset({"FortiGate", "Sophos", "PaloAlto", "CheckPoint", "CiscoASA"})
_NO_COUNTRY = {"", "reserved", "n/a", "-", "unknown"}


def _is(event_type: str):
    return lambda e: e.source_artifact in ARTIFACTS and e.event_type == event_type


def _country(event: TimelineEvent) -> str | None:
    value = (event.raw.get("Country") or "").strip()
    return None if value.lower() in _NO_COUNTRY else value


@rule
def detect_vpn_credential_attacks(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """VPN password guessing / spraying, escalated on a following success."""
    return credential_attacks(events, config, surface_key="surf_vpn", is_fail=_is(VPN_FAIL),
                              is_ok=_is(VPN_OK), techniques=["T1110", "T1133"])


@rule
def detect_firewall_admin_attacks(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """Password attacks against the firewall's own admin interface."""
    return credential_attacks(events, config, surface_key="surf_fw_admin",
                              is_fail=_is(ADMIN_FAIL), is_ok=_is(ADMIN_OK), techniques=["T1110"])


@rule
def detect_vpn_country_hop(events: list[TimelineEvent], config: DetectionConfig
                           ) -> list[Finding]:
    """Successful VPN logins of one account from two countries in a short time."""
    return country_hops(events, config, surface_key="surf_vpn", is_ok=_is(VPN_OK),
                        country=_country, techniques=["T1133"])
