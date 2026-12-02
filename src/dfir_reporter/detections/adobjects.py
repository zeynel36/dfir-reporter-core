"""Active Directory and local-security-policy changes from the Security log.

Built from the account-manipulation / privilege-escalation gaps of the public
EVTX attack corpora (``benchmarks/attack_corpus_rate.py``). Each rule keys on an
exact flag, attribute or GUID and groups per host (for domain events the host
is the domain controller that logged them):

* **Account security flag weakened** (T1098; T1558.004 for pre-auth) — 4738 /
  4742 ``UserAccountControl`` turning on *password not required*, *Kerberos
  pre-authentication not required*, *reversible password encryption*, *DES only*,
  *trusted for delegation* / *trusted to authenticate for delegation*, or a new
  ``AllowedToDelegateTo`` list. MEDIUM; *password never expires* alone is LOW.
* **SID History added** (T1134.005) — 4765 / 4766, or a 4738 / 4742 whose
  ``SidHistory`` is filled. HIGH.
* **Delegation / SPN written in the directory** (T1098) — 5136 adds
  ``msDS-AllowedToActOnBehalfOfOtherIdentity`` (resource-based constrained
  delegation), ``msDS-AllowedToDelegateTo``, or a ``servicePrincipalName`` on a
  *user* object (makes the account Kerberoastable, T1558.003). MEDIUM.
* **Sensitive ACL changed** — 5136 ``nTSecurityDescriptor`` of ``AdminSDHolder``
  (T1098) or of the domain root (T1222.001; T1003.006 when the new ACL grants the
  replication rights DCSync needs). HIGH / MEDIUM.
* **Directory replication requested by an account** (T1003.006) — 4662 with the
  ``DS-Replication-Get-Changes(-All)`` rights by an account that is not a
  computer (DCs replicate as ``NAME$``); Azure AD Connect ``MSOL_`` accounts are
  skipped. HIGH.
* **Rogue domain controller registration** (T1207) — 4662 ``DS-Install-Replica``
  by a user account, 5137 creation of a ``server`` object under ``CN=Sites``, or a
  4742 that gives a computer the replication SPN (``E3514235-…``) when changed
  by a user account. MEDIUM.
* **Computer account renamed without ``$``** (T1098 / T1068, CVE-2021-42278). HIGH.
* **User account named like a computer** (T1136.002 / T1564.002) — 4720 with a
  name ending in ``$``. MEDIUM.
* **Guest account enabled** (T1078.001 / T1098) — 4722 for RID 501. MEDIUM.
* **Domain trust added** (T1484.002) — 4706 / 4865. MEDIUM.
* **Sensitive user right granted** (T1134) — 4704 granting e.g. ``SeDebug`` /
  ``SeTcb`` / ``SeCreateToken`` / ``SeLoadDriver`` / ``SeImpersonate`` to a
  domain or local account (built-in and service SIDs are skipped). MEDIUM.
* **Kernel debugging / test signing on at boot** (T1553.006) — 4826 with
  ``KernelDebug``, ``TestSigning`` or ``DisableIntegrityChecks`` = Yes. MEDIUM.
* **Ticket for HOST$ to an account named HOST** (T1558 / T1068, noPac) — 4769.
  HIGH.
* **Lower-case realm next to the upper-case one** (T1558.001, golden ticket) —
  4769. MEDIUM.
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..models import Finding, Severity, TimelineEvent
from .engine import DetectionConfig, rule
from .sysmon import _channel, _f, _findings, _ts

#: UserAccountControl change codes (message ids and their rendered text) that
#: switch a weakening flag ON.
_UAC_WEAK = {
    "%%2082": "don't require password' - enabled",
    "%%2091": "store password using reversible encryption' - enabled",
    "%%2093": "trusted for delegation' - enabled",
    "%%2095": "use des key only' - enabled",
    "%%2096": "don't require preauth' - enabled",
    "%%2098": "trusted to authenticate for delegation' - enabled",
}
#: Weakening, but also what administrators set on service accounts: LOW alone.
_UAC_LOW = {"%%2089": "don't expire password' - enabled"}
_EMPTY = {"", "-", "%%1793", "<value not set>"}
_REPLICATION = ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                "89e95b76-444d-4c62-991a-0facbeda640c")
_INSTALL_REPLICA = "9923a32a-3607-11d2-b9be-0000f87a36b2"
_DRS_SPN = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"
_SENSITIVE_RIGHTS = re.compile(
    r"se(createtoken|tcb|debug|loaddriver|backup|restore|takeownership|impersonate|"
    r"assignprimarytoken|enabledelegation|relabel|managevolume)privilege")
_YES = {"%%1842", "yes", "evet"}


def _security(event: TimelineEvent, *ids: int) -> bool:
    return event.event_id in ids and _channel(event) == "security"


def _actor(event: TimelineEvent) -> str:
    return _f(event, "SubjectUserName") or event.user or "?"


def _is_machine(name: str) -> bool:
    return name.strip().endswith("$")


def _uac_weak_codes(event: TimelineEvent, table: dict = _UAC_WEAK) -> list[str]:
    value = _f(event, "UserAccountControl").lower()
    return [code for code, text in table.items() if code in value or text in value]


@rule
def detect_account_flag_weakened(events: list[TimelineEvent], config: DetectionConfig
                                 ) -> list[Finding]:
    """4738 / 4742: a weakening UserAccountControl flag or a delegation list set."""
    hits: dict = defaultdict(list)
    techniques: dict = defaultdict(set)
    weak: set = set()
    for event in events:
        if not _security(event, 4738, 4742):
            continue
        if _actor(event).strip().lower() == "anonymous logon" or (
                _f(event, "SubjectUserSid").strip().upper() == "S-1-5-7"):
            continue  # AD installation setting the new DC's own account
        codes = _uac_weak_codes(event)
        delegate = _f(event, "AllowedToDelegateTo").strip().lower() not in _EMPTY
        # Windows setup marks its own accounts (WDAG, defaultuser0) never-expiring.
        low = (_uac_weak_codes(event, _UAC_LOW)
               and _f(event, "SubjectUserSid").strip().upper() != "S-1-5-18")
        if codes or delegate or low:
            hits[event.host].append(event)
            techniques[event.host].add("T1098")
            if codes or delegate:
                weak.add(event.host)
            if "%%2096" in codes:
                techniques[event.host].add("T1558.004")

    def describe(e: TimelineEvent) -> str:
        delegate = _f(e, "AllowedToDelegateTo").strip()
        extra = f" AllowedToDelegateTo={delegate[:80]}" if delegate.lower() not in _EMPTY else ""
        return (f"{_ts(e)} {_actor(e)} -> {_f(e, 'TargetUserName')}: "
                f"{_f(e, 'UserAccountControl').strip()}{extra}")

    out: list[Finding] = []
    for host, items in hits.items():
        out += _findings(config, "uacflag", sorted(techniques[host]),
                         Severity.MEDIUM if host in weak else Severity.LOW,
                         {host: items}, describe, prefix="ad")
    return out


@rule
def detect_sid_history(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """4765 / 4766, or a 4738 / 4742 with SidHistory filled."""
    hits: dict = defaultdict(list)
    for event in events:
        if _security(event, 4765, 4766) or (
                _security(event, 4738, 4742)
                and _f(event, "SidHistory").strip().lower() not in _EMPTY):
            hits[event.host].append(event)
    return _findings(config, "sidhist", ["T1134.005"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> {_f(e, 'TargetUserName')} "
                               f"({_f(e, 'SourceUserName') or _f(e, 'SidHistory')})",
                     prefix="ad")


@rule
def detect_ad_delegation_write(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """5136 value added: RBCD, constrained delegation, or an SPN on a user object."""
    delegation: dict = defaultdict(list)
    spn: dict = defaultdict(list)
    for event in events:
        if not _security(event, 5136) or "14674" not in _f(event, "OperationType"):
            continue
        attribute = _f(event, "AttributeLDAPDisplayName").lower()
        if attribute in ("msds-allowedtoactonbehalfofotheridentity", "msds-allowedtodelegateto"):
            delegation[event.host].append(event)
        elif attribute == "serviceprincipalname" and _f(event, "ObjectClass").lower() == "user":
            spn[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        return (f"{_ts(e)} {_actor(e)}: {_f(e, 'ObjectDN')} "
                f"{_f(e, 'AttributeLDAPDisplayName')} = {_f(e, 'AttributeValue')[:80]}")

    return (_findings(config, "deleg", ["T1098"], Severity.MEDIUM, delegation, describe,
                      prefix="ad")
            + _findings(config, "spnuser", ["T1098", "T1558.003"], Severity.MEDIUM, spn,
                        describe, prefix="ad"))


@rule
def detect_ad_acl_change(events: list[TimelineEvent], config: DetectionConfig
                         ) -> list[Finding]:
    """5136 ``nTSecurityDescriptor`` change on AdminSDHolder or the domain root."""
    adminsd: dict = defaultdict(list)
    dcsync: dict = defaultdict(list)
    root: dict = defaultdict(list)
    for event in events:
        if (not _security(event, 5136) or "14674" not in _f(event, "OperationType")
                or _f(event, "AttributeLDAPDisplayName").lower() != "ntsecuritydescriptor"):
            continue
        dn = _f(event, "ObjectDN").lower().replace(" ", "")
        value = _f(event, "AttributeValue").lower()
        if dn.startswith("cn=adminsdholder,cn=system,"):
            adminsd[event.host].append(event)
        elif dn.startswith("dc=") and _f(event, "ObjectClass").lower() in ("domaindns", ""):
            (dcsync if any(g in value for g in _REPLICATION) else root)[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        return f"{_ts(e)} {_actor(e)}: {_f(e, 'ObjectDN')}"

    return (_findings(config, "adminsd", ["T1098"], Severity.HIGH, adminsd, describe,
                      prefix="ad")
            + _findings(config, "rootacl", ["T1222.001", "T1003.006"], Severity.HIGH, dcsync,
                        describe, prefix="ad")
            + _findings(config, "rootacl", ["T1222.001"], Severity.MEDIUM, root, describe,
                        prefix="ad"))


@rule
def detect_dcsync_request(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """4662: replication rights exercised by a non-computer account."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _security(event, 4662):
            continue
        actor = _actor(event).lower()
        props = _f(event, "Properties").lower()
        if (any(g in props for g in _REPLICATION) and not _is_machine(actor)
                and not actor.startswith(("msol_", "aad_", "sync_"))):
            hits[event.host].append(event)
    return _findings(config, "dcsync", ["T1003.006"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} {_f(e, 'AccessMask')}", prefix="ad")


@rule
def detect_rogue_dc(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """4662 DS-Install-Replica by a user, 5137 server object under Sites, or a
    replication SPN given to a computer by a user account."""
    hits: dict = defaultdict(list)
    # A computer that itself issues Kerberos tickets (4768, logged only by domain
    # controllers) is a real DC: its replication SPN / server object is the
    # promotion, not a rogue registration (DCShadow registers a non-DC machine).
    dcs = {(e.host or "").split(".", 1)[0].lower() for e in events
           if e.event_id == 4768 and _channel(e) == "security" and e.host}
    for event in events:
        if not _security(event, 4662, 5137, 4742):
            continue
        actor = _actor(event)
        if _security(event, 4662):
            if _INSTALL_REPLICA in _f(event, "Properties").lower() and not _is_machine(actor):
                hits[event.host].append(event)
        elif _security(event, 5137):
            dn = _f(event, "ObjectDN").lower()
            server = dn.split(",", 1)[0].removeprefix("cn=")
            if (_f(event, "ObjectClass").lower() == "server" and ",cn=sites,cn=configuration," in dn
                    and server not in dcs):
                hits[event.host].append(event)
        elif _security(event, 4742):
            target = _f(event, "TargetUserName").strip().rstrip("$").lower()
            if (_DRS_SPN in _f(event, "ServicePrincipalNames").lower() and not _is_machine(actor)
                    and actor.lower() not in ("system", "-", "anonymous logon")
                    and target not in dcs):
                hits[event.host].append(event)
    return _findings(config, "roguedc", ["T1207"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} [{e.event_id}] "
                               f"{_f(e, 'ObjectDN') or _f(e, 'TargetUserName') or ''}".rstrip(),
                     prefix="ad")


@rule
def detect_account_rename_spoof(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """4781: a computer account renamed to a name without the trailing ``$``."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_security(event, 4781) and _is_machine(_f(event, "OldTargetUserName"))
                and not _is_machine(_f(event, "NewTargetUserName"))):
            hits[event.host].append(event)
    return _findings(config, "samspoof", ["T1098", "T1068"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_actor(e)}: {_f(e, 'OldTargetUserName')} -> "
                               f"{_f(e, 'NewTargetUserName')}", prefix="ad")


@rule
def detect_fake_computer_account(events: list[TimelineEvent], config: DetectionConfig
                                 ) -> list[Finding]:
    """4720: a *user* account created with a name ending in ``$``."""
    hits: dict = defaultdict(list)
    for event in events:
        if _security(event, 4720) and _is_machine(
                _f(event, "SamAccountName") or _f(event, "TargetUserName")):
            hits[event.host].append(event)
    return _findings(config, "fakepc", ["T1136.002", "T1564.002"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> "
                               f"{_f(e, 'SamAccountName') or _f(e, 'TargetUserName')}",
                     prefix="ad")


@rule
def detect_guest_enabled(events: list[TimelineEvent], config: DetectionConfig) -> list[Finding]:
    """4722: the built-in Guest account (RID 501) was enabled."""
    hits: dict = defaultdict(list)
    for event in events:
        if _security(event, 4722) and _f(event, "TargetSid").strip().endswith("-501"):
            hits[event.host].append(event)
    return _findings(config, "guest", ["T1078.001", "T1098"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> {_f(e, 'TargetUserName')}",
                     prefix="ad")


@rule
def detect_domain_trust_added(events: list[TimelineEvent], config: DetectionConfig
                              ) -> list[Finding]:
    """4706 new trust / 4865 forest trust information added."""
    hits: dict = defaultdict(list)
    for event in events:
        if _security(event, 4706, 4865):
            hits[event.host].append(event)
    return _findings(config, "trust", ["T1484.002"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} [{e.event_id}] "
                               f"{_f(e, 'DomainName') or _f(e, 'TopLevelName')}", prefix="ad")


@rule
def detect_sensitive_right_granted(events: list[TimelineEvent], config: DetectionConfig
                                   ) -> list[Finding]:
    """4704: a sensitive privilege assigned to a domain / local account SID."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_security(event, 4704) and _f(event, "TargetSid").upper().startswith("S-1-5-21-")
                and _SENSITIVE_RIGHTS.search(_f(event, "PrivilegeList").lower())):
            hits[event.host].append(event)
    return _findings(config, "right", ["T1134"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> {_f(e, 'TargetSid')}: "
                               f"{_f(e, 'PrivilegeList')}", prefix="ad")


@rule
def detect_remote_admin_group_enum(events: list[TimelineEvent], config: DetectionConfig
                                   ) -> list[Finding]:
    """4799: the local Administrators group read over the network (no calling
    process: the SAMR call BloodHound / SharpHound and net-session tools make)."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_security(event, 4799) and _f(event, "TargetSid").strip() == "S-1-5-32-544"
                and _f(event, "CallerProcessName").strip() in ("-", "")
                and not _is_machine(_actor(event))):
            hits[event.host].append(event)
    return _findings(config, "admenum", ["T1069"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> Administrators", prefix="ad")


#: A name that reads as an administrator's (adm, admin, administrator, root).
_ADMIN_LIKE = re.compile(r"adm(in)?(istrat)?|^root|root$", re.IGNORECASE)


@rule
def detect_quota_machine_account(events: list[TimelineEvent], config: DetectionConfig
                                 ) -> list[Finding]:
    """4741 made with SeMachineAccountPrivilege: an ordinary user created a
    computer account through the domain's machine-account quota (the first step
    of noPac / resource-based constrained delegation attacks). An administrator
    creating one does not need, and does not log, that privilege."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_security(event, 4741)
                and "semachineaccountprivilege" in _f(event, "PrivilegeList").lower()):
            hits[event.host].append(event)
    return _findings(config, "quotapc", ["T1136.002"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> {_f(e, 'TargetUserName')}",
                     prefix="ad")


@rule
def detect_user_set_computer_spn(events: list[TimelineEvent], config: DetectionConfig
                                 ) -> list[Finding]:
    """4742 setting servicePrincipalName on a computer account, made by a user:
    a computer registers its own SPNs (the subject is the machine account, or
    SYSTEM / ANONYMOUS while it joins). A user adding them prepares Kerberos
    relay or a ticket for a service that is not there."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _security(event, 4742) or _f(event, "ServicePrincipalNames").strip() in _EMPTY:
            continue
        sid = _f(event, "SubjectUserSid").strip()
        if not (_is_machine(_actor(event)) or sid in ("S-1-5-18", "S-1-5-7")):
            hits[event.host].append(event)
    return _findings(config, "userspn", ["T1098"], Severity.LOW, hits,
                     lambda e: (f"{_ts(e)} {_actor(e)} -> {_f(e, 'TargetUserName')}: "
                                f"{_f(e, 'ServicePrincipalNames')[:120]}"), prefix="ad")


@rule
def detect_admin_like_rename(events: list[TimelineEvent], config: DetectionConfig
                             ) -> list[Finding]:
    """4781: an account renamed so that it reads as an administrator's
    (``hacker42`` -> ``adminupn42``), a masquerade; a rename away from such a
    name (hardening the built-in Administrator) is not."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _security(event, 4781):
            continue  # the event ID first: reading fields parses the payload
        old, new = _f(event, "OldTargetUserName"), _f(event, "NewTargetUserName")
        if not _is_machine(new) and _ADMIN_LIKE.search(new) and not _ADMIN_LIKE.search(old):
            hits[event.host].append(event)
    return _findings(config, "adminname", ["T1098", "T1036"], Severity.MEDIUM, hits,
                     lambda e: (f"{_ts(e)} {_actor(e)}: {_f(e, 'OldTargetUserName')} -> "
                                f"{_f(e, 'NewTargetUserName')}"), prefix="ad")


_ACL_CLASSES = {"organizationalunit", "grouppolicycontainer", "user", "group", "computer",
                "domaindns", "container"}
_VALUE_ADDED = "%%14674"


def _owner(sddl: str) -> str:
    match = re.match(r"^O:([^:]+?)G:", sddl.strip(), re.IGNORECASE)
    return match.group(1).upper() if match else ""


@rule
def detect_ad_object_acl_change(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """5136 writing nTSecurityDescriptor of an OU, GPO, user, group or computer:
    who may control the object changed (T1222.001), the way attackers hide a
    right to reset passwords or edit a policy. MEDIUM when a computer account
    made the change or the object got a new owner; the DC's own SYSTEM is skipped."""
    findings_low: dict = defaultdict(list)
    findings_med: dict = defaultdict(list)
    previous: dict[tuple, str] = {}
    for event in sorted((e for e in events if _security(e, 5136)), key=lambda e: e.timestamp):
        if (_f(event, "AttributeLDAPDisplayName").strip().lower() != "ntsecuritydescriptor"
                or _f(event, "ObjectClass").strip().lower() not in _ACL_CLASSES
                or _f(event, "SubjectUserSid").strip() in ("S-1-5-18", "S-1-5-7")):
            continue
        dn = _f(event, "ObjectDN").lower()
        owner = _owner(_f(event, "AttributeValue"))
        if _f(event, "OperationType").strip() != _VALUE_ADDED:
            previous[(event.host, dn)] = owner     # the value removed: the old one
            continue
        old = previous.pop((event.host, dn), "")
        if _is_machine(_actor(event)) or (old and owner and old != owner):
            findings_med[event.host].append(event)
        else:
            findings_low[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        return f"{_ts(e)} {_actor(e)} -> {_f(e, 'ObjectClass')} {_f(e, 'ObjectDN')}"

    medium = {h: sorted(findings_med[h] + findings_low.get(h, []), key=lambda e: e.timestamp)
              for h in findings_med}
    low = {h: v for h, v in findings_low.items() if h not in medium}
    return (_findings(config, "aclchg", ["T1222.001"], Severity.MEDIUM, medium, describe,
                      prefix="ad")
            + _findings(config, "aclchg", ["T1222.001"], Severity.LOW, low, describe,
                        prefix="ad"))


@rule
def detect_extended_right_edit(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """5136 under CN=Extended-Rights,CN=Configuration: the definition of an AD
    right itself edited (hiding a backdoor right, e.g. through its
    localizationDisplayId). Schema-level objects that are not changed in use."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_security(event, 5136)
                and ",cn=extended-rights,cn=configuration," in _f(event, "ObjectDN").lower()
                and _f(event, "SubjectUserSid").strip() not in ("S-1-5-18", "S-1-5-7")):
            hits[event.host].append(event)
    return _findings(config, "extright", ["T1098"], Severity.MEDIUM, hits,
                     lambda e: (f"{_ts(e)} {_actor(e)} -> {_f(e, 'ObjectDN')} "
                                f"{_f(e, 'AttributeLDAPDisplayName')}"), prefix="ad")


_SAM_OBJECTS = {"sam_alias", "sam_group", "sam_user"}
#: Distinct SAM groups / aliases / users one account opens within the window.
_SAM_ENUM_MIN = 10
_SAM_ENUM_WINDOW = 120


@rule
def detect_samr_enumeration(events: list[TimelineEvent], config: DetectionConfig
                            ) -> list[Finding]:
    """4661 on many different SAM groups, aliases or users opened by one account
    within two minutes: walking the domain's accounts over SAMR (RID brute force,
    BloodHound / CME group and user enumeration). An administrator's console opens
    the few objects it shows; machine accounts and SYSTEM are not counted."""
    by_actor: dict = defaultdict(list)
    for event in events:
        if (_security(event, 4661) and _f(event, "ObjectType").strip().lower() in _SAM_OBJECTS
                and not _is_machine(_actor(event))
                and _f(event, "SubjectUserSid").strip() not in ("S-1-5-18", "S-1-5-7")):
            by_actor[(event.host, _actor(event).lower())].append(event)
    hits: dict = defaultdict(list)
    for (host, _actor_name), opened in by_actor.items():
        opened.sort(key=lambda e: e.timestamp)
        taken: set[int] = set()
        start = 0
        for end, event in enumerate(opened):
            while (event.timestamp - opened[start].timestamp).total_seconds() > _SAM_ENUM_WINDOW:
                start += 1
            window = opened[start:end + 1]
            if len({_f(e, "ObjectName").lower() for e in window}) >= _SAM_ENUM_MIN:
                for e in window:
                    if id(e) not in taken:
                        taken.add(id(e))
                        hits[host].append(e)
    return _findings(config, "samenum", ["T1087.002", "T1069"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> {_f(e, 'ObjectType')} "
                               f"{_f(e, 'ObjectName')}", prefix="ad")


@rule
def detect_insecure_boot_config(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """4826: kernel debugging, test signing or integrity checks off at boot."""
    hits: dict = defaultdict(list)
    names = ("KernelDebug", "TestSigning", "DisableIntegrityChecks")
    for event in events:
        if _security(event, 4826) and any(
                _f(event, n).strip().lower() in _YES for n in names):
            hits[event.host].append(event)

    def describe(e: TimelineEvent) -> str:
        on = [n for n in names if _f(e, n).strip().lower() in _YES]
        return f"{_ts(e)} {', '.join(on)}"

    return _findings(config, "bootcfg", ["T1553.006"], Severity.MEDIUM, hits, describe,
                     prefix="ad")


def _ticket_user(event: TimelineEvent) -> tuple[str, str]:
    """(account, realm) of a 4769: ``TargetUserName`` is ``name@REALM``."""
    name, _, realm = _f(event, "TargetUserName").strip().partition("@")
    return name, realm or _f(event, "TargetDomainName").strip()


@rule
def detect_kerberos_name_spoof(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """4769: a service ticket to ``HOST$`` asked by an account named ``HOST`` (no
    ``$``). The noPac chain (CVE-2021-42278 / 42287): a computer account renamed
    like the DC gets a TGT, then the KDC finds the DC's own account for the
    service ticket. A computer asking for itself always carries the ``$``.

    The name must be a domain controller's — the DC logging the ticket, or any
    host that logs 4768 / 4769 (only DCs do). Small offices name a laptop after
    its user (user ``ahmet`` on computer ``AHMET``): that user's ticket to
    ``AHMET$`` is an ordinary logon, not noPac."""
    dcs = {(e.host or "").split(".", 1)[0].lower() for e in events
           if e.event_id in (4768, 4769) and e.host and _channel(e) == "security"}
    hits: dict = defaultdict(list)
    for event in events:
        if not _security(event, 4769) or _f(event, "Status").strip().lower() not in ("", "0x0"):
            continue
        name, _realm = _ticket_user(event)
        service = _f(event, "ServiceName").strip()
        if (name and not _is_machine(name) and service.lower() == f"{name.lower()}$"
                and name.lower() in dcs):
            hits[event.host].append(event)
    return _findings(config, "krbspoof", ["T1558", "T1068"], Severity.HIGH, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'TargetUserName')} -> {_f(e, 'ServiceName')} "
                               f"{_f(e, 'IpAddress')}", prefix="ad")


@rule
def detect_forged_ticket_realm(events: list[TimelineEvent], config: DetectionConfig
                               ) -> list[Finding]:
    """4769 whose realm is written in lower case while the same DC logs that realm
    in upper case for other tickets. Windows clients always send the realm upper
    case; a ticket forged offline (golden ticket) carries the domain as typed."""
    realms: dict = defaultdict(set)
    tickets: list[tuple[TimelineEvent, str]] = []
    for event in events:
        if not _security(event, 4769) or _f(event, "Status").strip().lower() not in ("", "0x0"):
            continue
        _name, realm = _ticket_user(event)
        if "." in realm:
            realms[event.host].add(realm)
            tickets.append((event, realm))
    hits: dict = defaultdict(list)
    for event, realm in tickets:
        if (realm == realm.lower() and realm != realm.upper()
                and realm.upper() in realms[event.host]):
            hits[event.host].append(event)
    return _findings(config, "goldtkt", ["T1558.001"], Severity.MEDIUM, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'TargetUserName')} -> {_f(e, 'ServiceName')} "
                               f"{_f(e, 'IpAddress')}", prefix="ad")



#: Distinct computer accounts one account asks service tickets for, within the
#: window, that make a host sweep (BloodHound session collection, scanners).
_TGS_SWEEP_MIN = 15
_TGS_SWEEP_WINDOW = 600


def _sliding_distinct(items: list[TimelineEvent], key, minimum: int, window: int
                      ) -> list[TimelineEvent]:
    """Events inside any ``window``-second span holding ``minimum`` distinct keys."""
    items.sort(key=lambda e: e.timestamp)
    keys = [key(e) for e in items]
    seen: dict = defaultdict(int)
    out: list[TimelineEvent] = []
    start = 0
    marked = -1  # last index already copied to ``out``
    for end, event in enumerate(items):
        seen[keys[end]] += 1
        while (event.timestamp - items[start].timestamp).total_seconds() > window:
            seen[keys[start]] -= 1
            if not seen[keys[start]]:
                del seen[keys[start]]
            start += 1
        if len(seen) >= minimum:
            out += items[max(start, marked + 1):end + 1]
            marked = end
    return out


@rule
def detect_tgs_host_sweep(events: list[TimelineEvent], config: DetectionConfig
                          ) -> list[Finding]:
    """4769: one user account asked for service tickets to many different
    computers within ten minutes — BloodHound / SharpHound session collection
    or a scan that authenticates to every host. A person's session touches a
    handful of servers."""
    by_user: dict = defaultdict(list)
    for event in events:
        if not _security(event, 4769) or _f(event, "Status").strip().lower() not in ("", "0x0"):
            continue
        user, _realm = _ticket_user(event)
        service = _f(event, "ServiceName").strip()
        if user and not _is_machine(user) and _is_machine(service) and (
                service.lower() != "krbtgt"):
            by_user[(event.host, user.lower())].append(event)
    hits: dict = defaultdict(list)
    for (host, _user), items in by_user.items():
        hits[host] += _sliding_distinct(items, lambda e: _f(e, "ServiceName").lower(),
                                        _TGS_SWEEP_MIN, _TGS_SWEEP_WINDOW)
    hits = {h: v for h, v in hits.items() if v}
    return _findings(config, "tgssweep", ["T1018", "T1087.002"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_f(e, 'TargetUserName')} -> {_f(e, 'ServiceName')}",
                     prefix="ad")


@rule
def detect_password_policy_read(events: list[TimelineEvent], config: DetectionConfig
                                ) -> list[Finding]:
    """4661 on ``SAM_DOMAIN`` with *ReadPasswordParameters* (%%5392) by a user
    account: the domain password / lockout policy read over SAMR (``net
    accounts /domain``, CME ``--pass-pol``) — what a password sprayer checks
    first. LOW."""
    hits: dict = defaultdict(list)
    for event in events:
        if (_security(event, 4661) and _f(event, "ObjectType").strip().upper() == "SAM_DOMAIN"
                and "%%5392" in _f(event, "AccessList") and not _is_machine(_actor(event))
                and _f(event, "SubjectUserSid").strip() not in ("S-1-5-18", "S-1-5-7")):
            hits[event.host].append(event)
    return _findings(config, "pwpolicy", ["T1201"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> {_f(e, 'ObjectName')}", prefix="ad")


#: Distinct directory objects one account reads within the window (4662).
_DS_ENUM_MIN = 20
_DS_ENUM_WINDOW = 120


@rule
def detect_directory_object_sweep(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """4662: one user account read many different directory objects within two
    minutes — group / user enumeration over LDAP (CrackMapExec, BloodHound,
    PowerView). Only objects whose SACL audits reads log 4662, so a burst of
    them is a sweep, not an administrator's console. LOW."""
    by_actor: dict = defaultdict(list)
    for event in events:
        if (_security(event, 4662) and _f(event, "ObjectServer").strip().upper() == "DS"
                and not _is_machine(_actor(event))
                and _f(event, "SubjectUserSid").strip() not in ("S-1-5-18", "S-1-5-7")):
            by_actor[(event.host, _actor(event).lower())].append(event)
    hits: dict = defaultdict(list)
    for (host, _actor_name), items in by_actor.items():
        hits[host] += _sliding_distinct(items, lambda e: _f(e, "ObjectName").lower(),
                                        _DS_ENUM_MIN, _DS_ENUM_WINDOW)
    hits = {h: v for h, v in hits.items() if v}
    return _findings(config, "dsenum", ["T1087.002", "T1069.002"], Severity.LOW, hits,
                     lambda e: f"{_ts(e)} {_actor(e)} -> {_f(e, 'ObjectName')}", prefix="ad")


@rule
def detect_anonymous_domain_logon(events: list[TimelineEvent], config: DetectionConfig
                                  ) -> list[Finding]:
    """4624 network logon as ANONYMOUS LOGON whose domain is a real domain name
    instead of NT AUTHORITY: a null session opened by a tool that fills in the
    domain (DonPAPI, impacket-based scanners). Windows' own anonymous logons
    carry NT AUTHORITY. LOW."""
    hits: dict = defaultdict(list)
    for event in events:
        if not _security(event, 4624) or _f(event, "TargetUserSid").strip() != "S-1-5-7":
            continue
        domain = _f(event, "TargetDomainName").strip().lower()
        if domain and domain not in ("nt authority", "nt yetkilisi", "autorite nt", "-"):
            hits[event.host].append(event)
    return _findings(config, "anondomain", ["T1046", "T1087"], Severity.LOW, hits,
                     lambda e: (f"{_ts(e)} {_f(e, 'TargetDomainName')} "
                                f"{_f(e, 'IpAddress')} {_f(e, 'LmPackageName')}"), prefix="ad")
