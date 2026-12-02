"""Account-name classification — a single source of truth.

Off-hours detection, IOC extraction, benign classification, and anonymization all
need the same answer to one question: *is this a real human user, or a
system/service/machine/session pseudo-account?* Keeping that decision here (rather
than re-deriving it with ad-hoc string checks in each module) is what keeps the
tool internally consistent — e.g. so the off-hours rule never flags an account
that the benign section would clear, and the IOC table never lists a machine
account as an indicator.

All matching is case-insensitive via :meth:`str.lower`, which is locale-independent
in Python (unlike a shell's culture-aware casing), so the dotless/dotted-i pitfall
does not apply here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

#: Built-in / well-known non-human account names (lowercased). Locale variants are
#: included because Windows localizes some of these (e.g. Turkish "VarsayılanHesap"
#: for DefaultAccount). NOTE: "administrator" is deliberately NOT here — it is a
#: real, human-usable privileged account and a legitimate attack target/indicator.
_BUILTIN_SYSTEM_ACCOUNTS = {
    "system", "local system", "localsystem",
    "local service", "localservice",
    "network service", "networkservice",
    "anonymous logon", "anonymous",
    "guest",
    "defaultaccount", "defaultuser0", "wdagutilityaccount", "wdagutility",
    "varsayılanhesap",  # tr: DefaultAccount
    "iusr",
    # SYSTEM / LOCAL SERVICE / NETWORK SERVICE / ANONYMOUS LOGON as localised
    # Windows writes them (tr, fr, de, es / pt / it, ru).
    "sistem", "yerel hizmet", "ağ hizmeti", "anonim oturum açma",
    "système", "service local", "service réseau", "ouverture de session anonyme",
    "lokaler dienst", "netzwerkdienst", "anonymous-anmeldung",
    "sistema", "servicio local", "servicio de red", "inicio de sesión anónimo",
    "serviço local", "serviço de rede", "servizio locale", "servizio di rete",
    "система", "локальная служба", "сетевая служба",
}

#: Session/driver pseudo-accounts numbered per session (DWM-1, UMFD-0, ...).
_SESSION_ACCOUNT_RE = re.compile(r"^(dwm|umfd|font driver host)[-\s]?\d*$", re.IGNORECASE)

#: Placeholder values that are not real accounts at all.
_EMPTY_VALUES = {"", "-", "yok", "none", "n/a", "null"}


def is_machine_account(name: str | None) -> bool:
    """True for a Windows computer account, e.g. ``HR-WS01$`` (they end in ``$``)."""
    return bool(name) and name.strip().endswith("$")


def is_system_account(name: str | None, extra_names: Iterable[str] = ()) -> bool:
    """True if ``name`` is NOT a real human user.

    Covers empty/placeholder values, built-in system/service accounts, session
    pseudo-accounts (DWM-*/UMFD-*), and machine accounts (``...$``). ``extra_names``
    adds case-insensitive names to treat as system (e.g. the configured benign
    account list), so callers can share one policy.
    """
    if not name:
        return True
    # Case-fold the Turkish dotted capital first ("SİSTEM" -> "sistem", not
    # "si̇stem"), then drop a domain prefix: Sysmon writes "NT AUTHORITY\\SYSTEM",
    # a French install "AUTORITE NT\\Système".
    low = name.strip().replace("İ", "i").lower()
    if "\\" in low and not low.endswith("$"):
        low = low.rsplit("\\", 1)[-1]
    if low in _EMPTY_VALUES:
        return True
    if is_machine_account(low):
        return True
    if low in _BUILTIN_SYSTEM_ACCOUNTS:
        return True
    if _SESSION_ACCOUNT_RE.match(low):
        return True
    return any(low == extra.strip().lower() for extra in extra_names if extra)


def is_real_user(name: str | None, extra_names: Iterable[str] = ()) -> bool:
    """Convenience inverse of :func:`is_system_account` for a non-empty name."""
    return bool(name) and not is_system_account(name, extra_names)


#: Well-known PRIVILEGED group RIDs, matched on the SID's trailing RID so the
#: check is locale-independent (group *names* are localized, e.g. "Yöneticiler";
#: the SID is not). Builtin groups are ``S-1-5-32-<RID>``; domain admin groups
#: are ``S-1-5-21-<domain>-<RID>``. Deliberately EXCLUDES Users (545) and Guests
#: (546) — adding an account to Users is not a privileged change.
_PRIVILEGED_BUILTIN_RIDS = {
    544,  # Administrators
    548,  # Account Operators
    549,  # Server Operators
    550,  # Print Operators
    551,  # Backup Operators
    555,  # Remote Desktop Users
}
_PRIVILEGED_DOMAIN_RIDS = {
    512,  # Domain Admins
    518,  # Schema Admins
    519,  # Enterprise Admins
    520,  # Group Policy Creator Owners
    526,  # Key Admins
    527,  # Enterprise Key Admins
}
#: Well-known builtin groups that are DEFINITELY not privileged. Used so the SID
#: check can say a firm "no" for these (and never be overridden by a name typo),
#: while an UNRECOGNIZED builtin/domain RID stays "unknown" (None) to let the
#: configurable name fallback decide.
_NONPRIVILEGED_BUILTIN_RIDS = {
    545,  # Users
    546,  # Guests
}

#: Default privileged group NAMES (English + common Turkish localizations), used
#: only as a fallback when the group SID is absent. Extendable via config.
DEFAULT_PRIVILEGED_GROUP_NAMES = {
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "account operators", "server operators", "backup operators", "print operators",
    "remote desktop users", "group policy creator owners",
    # Custom-RID groups that can reach domain admin: DnsAdmins loads a DLL into the
    # DNS service on a DC, the Exchange groups hold WriteDACL on the domain (DCSync).
    "dnsadmins", "exchange trusted subsystem", "exchange windows permissions",
    "organization management", "exchange servers",
    "yöneticiler", "etki alanı yöneticileri", "yedekleme operatörleri",
    "sunucu operatörleri", "hesap operatörleri", "uzak masaüstü kullanıcıları",
}


def is_privileged_group_sid(sid: str | None) -> bool | None:
    """Is a group SID a well-known privileged group?

    Returns ``True`` for a well-known privileged group, ``False`` for a well-known
    NON-privileged builtin group (Users/Guests — so a name typo can never make
    them privileged), and ``None`` when the SID cannot be judged (an unrecognized
    builtin/domain RID, e.g. a CUSTOM privileged group). Returning ``None`` — not
    ``False`` — for an unknown RID is what lets the configurable name fallback
    (``config.privileged_groups``) still apply. Locale-independent.
    """
    if not sid:
        return None
    text = sid.strip().upper()
    parts = text.split("-")
    try:
        rid = int(parts[-1])
    except (ValueError, IndexError):
        return None
    if text.startswith("S-1-5-32-"):
        if rid in _PRIVILEGED_BUILTIN_RIDS:
            return True
        if rid in _NONPRIVILEGED_BUILTIN_RIDS:
            return False
        return None  # unknown builtin RID -> defer to the name / config fallback
    if text.startswith("S-1-5-21-"):
        if rid in _PRIVILEGED_DOMAIN_RIDS:
            return True
        return None  # a custom domain group -> defer to the name / config fallback
    return None


def is_privileged_group(
    name: str | None, sid: str | None, extra_names: Iterable[str] = ()
) -> bool:
    """True when a group is privileged. The SID is authoritative (locale-
    independent); the name (default list + ``extra_names`` from config) is only a
    fallback when the SID is absent/unrecognized. ``Users`` is never privileged."""
    by_sid = is_privileged_group_sid(sid)
    if by_sid is not None:
        return by_sid
    if not name:
        return False
    low = name.strip().lower()
    return low in DEFAULT_PRIVILEGED_GROUP_NAMES or any(
        low == extra.strip().lower() for extra in extra_names if extra
    )


def normalize_account(name: str | None) -> str | None:
    """Canonicalize an account name for comparison: strip a ``DOMAIN\\`` prefix or
    ``@domain`` suffix and lowercase. Returns ``None`` for empty/placeholder."""
    if not name:
        return None
    text = name.strip()
    if text.lower() in _EMPTY_VALUES:
        return None
    if "\\" in text:
        text = text.split("\\", 1)[1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.lower() or None


def same_account(
    sid_a: str | None, name_a: str | None, sid_b: str | None, name_b: str | None
) -> bool:
    """Are two account references the SAME account?

    The SID is authoritative: when BOTH sides carry a SID, only the SIDs are
    compared (so a different SID is a different account even if the names look
    alike, and an identical SID matches even if the names differ). Falls back to
    the normalized username only when a SID is missing on either side.
    """
    sa = sid_a.strip().upper() if sid_a and sid_a.strip() not in ("", "-") else None
    sb = sid_b.strip().upper() if sid_b and sid_b.strip() not in ("", "-") else None
    if sa and sb:
        return sa == sb
    na, nb = normalize_account(name_a), normalize_account(name_b)
    return bool(na and nb and na == nb)


def dedup_case_insensitive(values: Iterable[str]) -> list[str]:
    """De-duplicate account names case-insensitively (Windows accounts are
    case-insensitive: ``Administrator`` and ``administrator`` are one account),
    preferring a form that carries capitalization. Returns a sorted list.
    """
    best: dict[str, str] = {}
    for value in values:
        if not value:
            continue
        key = value.lower()
        current = best.get(key)
        if current is None or (value != value.lower() and current == current.lower()):
            best[key] = value
    return sorted(best.values())
