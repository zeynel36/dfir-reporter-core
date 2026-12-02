"""Sigma-lite: a minimal, local evaluator for Sigma detection rules.

Sigma (https://github.com/SigmaHQ/sigma) is the industry-standard, vendor-neutral
YAML format for log detections. This module loads ``.yml`` rules from a directory
and evaluates them directly over the parsed timeline — fully locally, no
conversion step — so analysts can bring community or customer rules to the tool.

Supported subset (deliberate, documented scope):

* ``logsource``: ``product: windows`` with ``service`` (security / system /
  application / sysmon / powershell) or ``category`` (process_creation /
  ps_script). Non-Windows products never match.
* ``detection``: named selections as field maps (AND within a map), value lists
  (OR), keyword lists (substring match over the whole event), the ``contains`` /
  ``startswith`` / ``endswith`` / ``re`` / ``all`` modifiers, ``null`` checks, and
  ``*``/``?`` wildcards in plain values.
* ``condition``: ``and`` / ``or`` / ``not`` / parentheses, plus ``1 of x*`` /
  ``all of x*`` / ``1 of them`` / ``all of them``.
* ``level`` maps to severity; ``tags`` of the form ``attack.tXXXX(.YYY)`` map to
  MITRE technique IDs (feeding the ATT&CK section automatically).

**Not** supported (rules using these are skipped with a logged warning, never
silently mis-evaluated): aggregation conditions (``| count() ...``), ``near``
temporal correlation, and field-reference modifiers.
"""

from __future__ import annotations

import fnmatch
import functools
import hashlib
import logging
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ..models import Finding, Severity, TimelineEvent
from ..parsers._common import payload_fields, pget
from .messages import messages

logger = logging.getLogger(__name__)

#: Sigma ``level`` -> report severity.
_LEVEL_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
}

#: ``attack.t1059.001``-style tags -> technique IDs.
_ATTACK_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

#: ``logsource.category`` -> Windows Event IDs that carry that meaning.
_CATEGORY_EVENT_IDS = {
    "process_creation": {4688, 1},   # Security 4688 / Sysmon 1
    "ps_script": {4104},
    # Sysmon-only categories (the event must come from the Sysmon channel —
    # these low IDs are reused by unrelated providers).
    "network_connection": {3},
    "image_load": {7},
    "create_remote_thread": {8},
    "process_access": {10},
    "file_event": {11},
    "registry_add": {12},
    "registry_delete": {12},
    "registry_set": {13},
    "registry_event": {12, 13, 14},
    "pipe_created": {17, 18},
    "dns_query": {22},
    "file_delete": {23, 26},
}
_SYSMON_CATEGORIES = {"network_connection", "image_load", "create_remote_thread",
                      "process_access", "file_event", "registry_add", "registry_delete",
                      "registry_set", "registry_event", "pipe_created", "dns_query",
                      "file_delete"}
#: Sigma (Sysmon-style) field -> the Security 4688 field carrying the same value,
#: so ``process_creation`` rules also fire on 4688 (not only on Sysmon 1).
_FIELD_ALIASES = {
    "image": ("NewProcessName",),
    "parentimage": ("ParentProcessName",),
    "user": ("SubjectUserName", "TargetUserName"),
    "processid": ("NewProcessId",),
    "parentprocessid": ("ProcessId",),
    "integritylevel": ("MandatoryLabel",),
}

#: Value-transforming modifiers we understand.
_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}

#: A lone (single) backslash escaping a wildcard — ``\*`` / ``\?`` — which strict
#: Sigma escaping treats as a LITERAL ``*`` / ``?``. Matches only an ODD run of
#: backslashes before the wildcard (so ``\\*`` = literal-backslash + wildcard does
#: NOT warn). ``(?<![\\])`` + ``(?:\\\\)*`` anchors the run to an even prefix.
_LONE_ESCAPED_WILDCARD_RE = re.compile(r"(?<!\\)(?:\\\\)*\\([*?])")

#: Max supporting events attached to one Sigma finding (keeps the report compact).
_MAX_SUPPORT = 20


@dataclass(slots=True)
class SigmaRule:
    """One loaded Sigma rule (the supported subset of its fields)."""

    title: str
    rule_id: str | None
    description: str
    level: str
    tags: list[str]
    logsource: dict
    detection: dict
    condition: str
    falsepositives: list[str]
    source_file: str
    techniques: list[str] = field(default_factory=list)
    #: How many events this rule matched in the last evaluation (rule inventory).
    match_count: int = 0
    #: Optional Turkish title (custom ``title_tr`` attribute — Sigma permits custom
    #: fields). Used for the finding headline in a TR report; the English ``title``
    #: stays the rule's identity everywhere else (inventory, logs).
    title_tr: str | None = None

    @property
    def severity(self) -> Severity:
        return _LEVEL_MAP.get(self.level.lower(), Severity.MEDIUM)


@dataclass(slots=True)
class SigmaRuleset:
    """The result of loading a rule directory.

    Attributes:
        rules: Rules that passed schema validation and use only supported features.
        skipped: ``(rule_name, reason)`` pairs for every rule that was NOT
            evaluated — surfaced in the report so a skipped rule is never silent.
        sha256: Digest over the raw bytes of all rule files (sorted by name);
            identifies the exact rule set a report was produced with.
    """

    rules: list[SigmaRule] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    sha256: str = ""


class _RuleError(ValueError):
    """A rule failed schema validation or uses an unsupported feature."""


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def load_sigma_ruleset(directory: str | Path) -> SigmaRuleset:
    """Load all ``.yml``/``.yaml`` Sigma rules from ``directory`` (RECURSIVELY, so
    SigmaHQ-style ``rules/windows/...`` trees work) with provenance.

    Every rule either validates and lands in ``rules`` or is recorded in
    ``skipped`` with an explicit reason (schema violation or unsupported
    feature) — a bad rule never aborts the run and is never silently
    half-evaluated. The returned ``sha256`` identifies the rule-set contents;
    file identity uses the path RELATIVE to ``directory`` so same-named files in
    different subfolders do not collide.
    """
    result = SigmaRuleset()
    root = Path(directory)
    if not root.is_dir():
        return result
    digest = hashlib.sha256()
    paths = sorted(
        set(root.rglob("*.yml")) | set(root.rglob("*.yaml")),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    for path in paths:
        rel = path.relative_to(root).as_posix()
        try:
            raw = path.read_bytes()
            digest.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
            data = yaml.safe_load(raw.decode("utf-8-sig"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            reason = f"unreadable/invalid YAML: {exc}"
            logger.warning("Sigma rule %s: %s", rel, reason)
            result.skipped.append((rel, reason))
            continue
        try:
            result.rules.append(_build_rule(data, rel))
        except _RuleError as exc:
            name = rel
            if isinstance(data, dict) and data.get("title"):
                name = f"{rel} ({data['title']})"
            logger.warning("Sigma rule %s skipped: %s", name, exc)
            result.skipped.append((name, str(exc)))
    result.sha256 = digest.hexdigest()
    if result.rules or result.skipped:
        logger.info(
            "Sigma rule set: %d loaded, %d skipped (set sha256 %s)",
            len(result.rules), len(result.skipped), result.sha256[:16],
        )
    return result


def load_sigma_rules(directory: str | Path) -> list[SigmaRule]:
    """Back-compat helper: the valid rules of :func:`load_sigma_ruleset`."""
    return load_sigma_ruleset(directory).rules


def _iter_detection_fields(detection: dict):
    """Yield every ``(raw_field, value)`` pair across all named selection blocks of
    a detection (field maps, and maps inside value lists). Keyword-list selections
    (bare strings) and the ``condition`` key are skipped — they carry no field
    modifiers to validate."""
    for name, selection in detection.items():
        if name == "condition":
            continue
        blocks = selection if isinstance(selection, list) else [selection]
        for block in blocks:
            if isinstance(block, dict):
                yield from block.items()


def _build_rule(data: object, source_file: str) -> SigmaRule:
    """Validate one parsed YAML document and build a :class:`SigmaRule`.

    Raises:
        _RuleError: On any schema violation (missing/invalid required field) or
            unsupported feature — with a human-readable reason for the report.
    """
    if not isinstance(data, dict):
        raise _RuleError("not a YAML mapping")

    # Sigma v2 correlation rules carry a top-level ``correlation:`` block and no
    # ``detection`` — reject them with a clear reason (not a misleading "missing
    # detection" schema error) so the report says WHY they were skipped.
    if data.get("correlation") is not None:
        raise _RuleError("unsupported feature: Sigma correlation rule (v2)")

    # Required schema: id (UUID), title, level, logsource, detection+condition.
    missing = [key for key in ("id", "title", "level", "logsource", "detection")
               if not data.get(key)]
    if missing:
        raise _RuleError("missing required field(s): " + ", ".join(missing))
    try:
        uuid.UUID(str(data["id"]))
    except ValueError:
        raise _RuleError(f"id is not a valid UUID: {data['id']!r}") from None
    level = str(data["level"]).lower()
    if level not in _LEVEL_MAP:
        raise _RuleError(f"unknown level {data['level']!r}")
    if not isinstance(data["logsource"], dict):
        raise _RuleError("logsource must be a mapping")
    detection = data["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise _RuleError("detection must be a mapping with a condition")

    condition = str(detection.get("condition") or "")
    if "|" in condition:  # aggregation expressions: "... | count() > 5"
        raise _RuleError("unsupported feature: aggregation condition (count/min/max)")
    if re.search(r"\bnear\b", condition, re.IGNORECASE):
        raise _RuleError("unsupported feature: 'near' temporal correlation")

    # A ``timeframe:`` sibling of ``condition`` is a temporal constraint we do NOT
    # honor; evaluating the rule without it would be a silent wrong result, so we
    # reject it at load time rather than treat it as a bogus selection.
    if "timeframe" in detection:
        raise _RuleError("unsupported feature: timeframe temporal constraint")

    # Reject unsupported field modifiers (e.g. base64offset, cidr) AND pre-validate
    # every ``|re`` value AT LOAD TIME — so an unsupported/broken rule lands in the
    # skipped list (reported), never silently matching nothing at "Evaluated".
    # Also WARN (not reject) on the Windows-path footgun: a lone ``\`` before a
    # ``*``/``?`` is a LITERAL wildcard per strict Sigma escaping, which is almost
    # never what the author meant (they want a path separator + wildcard).
    for raw_field, value in _iter_detection_fields(detection):
        modifiers = [m.lower() for m in str(raw_field).split("|")[1:]]
        unsupported = [m for m in modifiers if m not in _SUPPORTED_MODIFIERS]
        if unsupported:
            raise _RuleError("unsupported modifier(s): " + ", ".join(unsupported))
        if "re" in modifiers:
            for pattern in (value if isinstance(value, list) else [value]):
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    raise _RuleError(f"invalid regex in '{raw_field}': {exc}") from None
        elif not ({"contains", "startswith", "endswith"} & set(modifiers)):
            # Only plain/`all`-modified values go through wildcard translation.
            for pattern in (value if isinstance(value, list) else [value]):
                if isinstance(pattern, str) and _LONE_ESCAPED_WILDCARD_RE.search(pattern):
                    logger.warning(
                        "Sigma rule %s: value %r has a lone '\\%s' — interpreted LITERALLY; "
                        "write '\\\\*' (doubled backslash) for a path separator + wildcard.",
                        source_file, pattern,
                        _LONE_ESCAPED_WILDCARD_RE.search(pattern).group(1),
                    )

    tags = [str(t) for t in data.get("tags") or []]
    techniques = sorted(
        {m.group(1).upper() for t in tags if (m := _ATTACK_TAG_RE.match(t.strip()))}
    )
    fps = data.get("falsepositives") or []
    return SigmaRule(
        title=str(data["title"]),
        rule_id=str(data["id"]),
        description=str(data.get("description") or "").strip(),
        level=level,
        tags=tags,
        logsource=data["logsource"],
        detection=detection,
        condition=condition,
        falsepositives=[str(f) for f in fps] if isinstance(fps, list) else [str(fps)],
        source_file=source_file,
        techniques=techniques,
        title_tr=str(data["title_tr"]).strip() if data.get("title_tr") else None,
    )


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #
def _logsource_allows(rule: SigmaRule, event: TimelineEvent) -> bool:
    """Cheap pre-filter from the rule's logsource onto our normalized events."""
    product = str(rule.logsource.get("product") or "").lower()
    if product and product != "windows":
        return False
    if rule.logsource.get("product") == "windows" and event.source_artifact != "EventLog":
        return False
    service = str(rule.logsource.get("service") or "").lower()
    if service:
        channel = str(event.raw.get("Channel") or "").lower()
        if service in ("security", "system", "application"):
            if channel != service:
                return False
        elif service not in channel:  # sysmon, powershell, ...
            return False
    category = str(rule.logsource.get("category") or "").lower()
    if category:
        wanted = _CATEGORY_EVENT_IDS.get(category)
        if wanted is None or event.event_id not in wanted:
            return False
        if (category in _SYSMON_CATEGORIES
                and "sysmon" not in str(event.raw.get("Channel") or "").lower()):
            return False
    return True


def _cached_payload_fields(event: TimelineEvent) -> dict[str, str]:
    """``payload_fields(event.raw)`` computed AT MOST ONCE per event (memoized on
    the event), so a rule with k fields does not re-parse the same payload JSON k
    times. The cache attribute is per-run scratch state; events are rebuilt each
    analysis."""
    cache = getattr(event, "_sigma_payload", None)
    if cache is None:
        cache = payload_fields(event.raw)
        try:
            event._sigma_payload = cache
        except (AttributeError, TypeError):  # e.g. a slotted stand-in
            pass
    return cache


def _field_value(event: TimelineEvent, name: str) -> str | None:
    """Resolve a Sigma field name against the event (special fields + payload)."""
    low = name.lower()
    if low == "eventid":
        return str(event.event_id) if event.event_id is not None else None
    for key, value in event.raw.items():
        if str(key).lower() == low and value is not None and str(value).strip():
            return str(value)
    fields = _cached_payload_fields(event)
    found = pget(fields, name)
    if found is None and low in _FIELD_ALIASES:
        found = pget(fields, *_FIELD_ALIASES[low])
    return found


@functools.lru_cache(maxsize=1024)
def _sigma_glob_to_regex(pattern: str) -> re.Pattern:
    """Compile a Sigma wildcard pattern to a case-insensitive, fully-anchored regex.

    Follows Sigma's escaping rules (NOT shell fnmatch, which mishandles ``\\*`` and
    silently activates ``[...]`` character classes):

    * ``\\*`` / ``\\?`` -> a LITERAL ``*`` / ``?``
    * ``\\\\`` -> a literal backslash; a lone ``\\`` not escaping a wildcard is also
      a literal backslash
    * unescaped ``*`` -> ``.*`` (any run), unescaped ``?`` -> ``.`` (exactly one)
    * every other character is ``re.escape``-d, so ``[`` ``.`` ``(`` etc. are literal

    Cached so each distinct pattern is scanned and compiled at most once.
    """
    out: list[str] = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt in ("*", "?", "\\"):
                out.append(re.escape(nxt))   # escaped wildcard/backslash -> literal
                i += 2
            else:
                out.append(re.escape("\\"))  # lone backslash -> literal backslash
                i += 1
        elif ch == "*":
            out.append(".*")
            i += 1
        elif ch == "?":
            out.append(".")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    # DOTALL so '*' spans newlines; fullmatch (via \A...\Z) anchors both ends.
    return re.compile(r"\A" + "".join(out) + r"\Z", re.IGNORECASE | re.DOTALL)


def _has_wildcard(pattern: str) -> bool:
    """True if the pattern contains a Sigma wildcard OR an escape sequence — i.e.
    it must go through :func:`_sigma_glob_to_regex` rather than exact comparison."""
    return "*" in pattern or "?" in pattern or "\\" in pattern


def _match_scalar(value: str | None, pattern: object, modifiers: list[str]) -> bool:
    """Match one candidate value against one pattern with the given modifiers."""
    if pattern is None:
        return value is None
    if value is None:
        return False
    text = value.lower()
    pat = str(pattern)
    if "re" in modifiers:
        try:
            return re.search(pat, value) is not None
        except re.error:
            return False
    pat_low = pat.lower()
    if "contains" in modifiers:
        return pat_low in text
    if "startswith" in modifiers:
        return text.startswith(pat_low)
    if "endswith" in modifiers:
        return text.endswith(pat_low)
    if _has_wildcard(pat):  # wildcard OR escape sequence -> Sigma glob semantics
        return _sigma_glob_to_regex(pat).fullmatch(value) is not None
    return text == pat_low


def _match_field(event: TimelineEvent, raw_field: str, expected: object) -> bool:
    """Evaluate one ``Field|modifiers: expected`` entry against the event."""
    parts = raw_field.split("|")
    name, modifiers = parts[0], [m.lower() for m in parts[1:]]
    unsupported = [m for m in modifiers if m not in _SUPPORTED_MODIFIERS]
    if unsupported:
        # Defence in depth: rules with unsupported modifiers are already rejected
        # at load time (_build_rule), so reaching here means a caller bypassed the
        # loader — warn (not debug) so it is not silent.
        logger.warning("Unsupported Sigma modifier(s) %s on %s", unsupported, raw_field)
        return False
    value = _field_value(event, name)
    patterns = expected if isinstance(expected, list) else [expected]
    if "all" in modifiers:
        return all(_match_scalar(value, p, modifiers) for p in patterns)
    return any(_match_scalar(value, p, modifiers) for p in patterns)


def _event_blob(event: TimelineEvent) -> str:
    return (
        (event.description or "") + " " + " ".join(str(v) for v in event.raw.values())
    ).lower()


def _match_selection(event: TimelineEvent, selection: object) -> bool:
    """Evaluate one named selection block against the event."""
    if isinstance(selection, dict):
        return all(_match_field(event, f, v) for f, v in selection.items())
    if isinstance(selection, list):
        if all(isinstance(item, dict) for item in selection):
            return any(_match_selection(event, item) for item in selection)  # OR of maps
        blob = _event_blob(event)  # keyword list: any string anywhere in the event
        return any(str(item).lower() in blob for item in selection)
    if selection is None:
        return False
    return str(selection).lower() in _event_blob(event)


# --- tiny recursive-descent parser for the condition grammar ---------------- #
def _tokenize(condition: str) -> list[str]:
    return re.findall(r"\(|\)|[^\s()]+", condition)


def _eval_condition(rule: SigmaRule, event: TimelineEvent) -> bool:
    names = [k for k in rule.detection if k != "condition"]
    results = {name: _match_selection(event, rule.detection[name]) for name in names}
    tokens = _tokenize(rule.condition)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        token = tokens[pos]
        pos += 1
        return token

    def parse_or() -> bool:
        result = parse_and()
        while peek() and peek().lower() == "or":
            take()
            rhs = parse_and()
            result = result or rhs
        return result

    def parse_and() -> bool:
        result = parse_not()
        while peek() and peek().lower() == "and":
            take()
            rhs = parse_not()
            result = result and rhs
        return result

    def parse_not() -> bool:
        if peek() and peek().lower() == "not":
            take()
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        token = take()
        if token == "(":
            value = parse_or()
            if peek() == ")":
                take()
            return value
        if token.lower() in ("1", "all") and peek() and peek().lower() == "of":
            quantifier = token.lower()
            take()  # "of"
            pattern = take()
            selected = (
                list(results)
                if pattern.lower() == "them"
                else [n for n in results if fnmatch.fnmatchcase(n, pattern)]
            )
            values = [results[n] for n in selected]
            return all(values) if quantifier == "all" else any(values)
        return results.get(token, False)

    try:
        return parse_or()
    except (IndexError, KeyError):
        logger.warning("Sigma rule %s: condition %r failed to parse", rule.source_file,
                       rule.condition)
        return False


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
def _turkish_gist(rule: SigmaRule) -> str | None:
    """One-sentence Turkish summary for a rule, derived from its MITRE technique
    (the rule title/description stay English — they are rule metadata)."""
    # Imported lazily: the technique catalog lives in the report layer.
    from ..attack_catalog import TECHNIQUES

    for tid in rule.techniques:
        entry = TECHNIQUES.get(tid)
        if entry:
            return entry[2].get("tr")
    return None


def _release_payload(event: TimelineEvent) -> None:
    """Drop the event's parsed-payload cache (it is only needed while one event
    is being evaluated)."""
    try:
        event._sigma_payload = None
    except (AttributeError, TypeError):
        pass


def _int_set(value) -> set[int] | None:
    values = value if isinstance(value, list) else [value]
    out = set()
    for item in values:
        try:
            out.add(int(str(item).strip()))
        except (TypeError, ValueError):
            return None
    return out


def rule_event_ids(rule: SigmaRule) -> set[int] | None:
    """The Windows Event IDs a rule CAN match, or ``None`` when unknown.

    Taken from the logsource category (process_creation -> 4688 / 1 …) and,
    when the condition is a plain conjunction (no ``or`` / ``of``), from
    ``EventID`` values in its positive selections. Used to evaluate each event
    only against the rules that can match it, and to judge whether a rule had
    any applicable event at all.
    """
    ids = _CATEGORY_EVENT_IDS.get(str(rule.logsource.get("category") or "").lower())
    candidates = set(ids) if ids else None
    tokens = rule.condition.replace("(", " ( ").replace(")", " ) ").split()
    if "or" in tokens or "of" in tokens:
        return candidates
    negated = {tokens[i + 1] for i, t in enumerate(tokens[:-1]) if t == "not"}
    for name in tokens:
        if name in ("and", "not", "(", ")") or name in negated:
            continue
        selection = rule.detection.get(name)
        if not isinstance(selection, dict) or "EventID" not in selection:
            continue
        found = _int_set(selection["EventID"])
        if found is None:
            continue
        candidates = found if candidates is None else candidates & found
    return candidates


def _rule_field_names(rule: SigmaRule) -> set[str]:
    names = {str(raw).split("|")[0] for raw, _ in _iter_detection_fields(rule.detection)}
    names.discard("EventID")
    return names


def _never_resolved_fields(rule: SigmaRule, events: list[TimelineEvent]) -> list[str]:
    """Field names referenced by the rule that resolved to a value in NONE of the
    events (a mistyped field name symptom). ``EventID`` and keyword-list selections
    are ignored (no field name to check)."""
    return _never_resolved_bulk([rule], events)[0]


def _never_resolved_bulk(rules: list[SigmaRule], events: list[TimelineEvent]) -> list[list[str]]:
    """:func:`_never_resolved_fields` for several rules, each checked only against
    the events its logsource applies to. A rule with NO applicable event (e.g. a
    Sysmon rule on a case without Sysmon) is not "inert" — nothing to warn about;
    the warning is for a field name that never resolves where it should."""
    out = []
    for rule in rules:
        names = _rule_field_names(rule)
        ids = rule_event_ids(rule)
        applicable = False
        for event in events:
            if not names:
                break
            if ids is not None and event.event_id not in ids:
                continue
            if not _logsource_allows(rule, event):
                continue
            applicable = True
            for name in list(names):
                if _field_value(event, name) is not None:
                    names.discard(name)
            _release_payload(event)
        out.append(sorted(names) if applicable else [])
    return out


def apply_sigma_rules(
    events: list[TimelineEvent], rules: list[SigmaRule], lang: str = "tr"
) -> list[Finding]:
    """Evaluate ``rules`` over ``events``; one grouped finding per matching rule.

    Each rule's ``match_count`` is updated (0 when it did not match) so the
    caller can render a rule inventory with per-rule hit counts.
    """
    m = messages(lang)
    findings: list[Finding] = []
    # Event-major: each event's payload is parsed once, checked against every
    # rule, then released, so memory does not grow with the timeline.
    hits: list[list[TimelineEvent]] = [[] for _ in rules]
    # Each event is only tried against the rules that can match its Event ID
    # (rules with no known ID set are tried against every event).
    generic: list[int] = []
    by_id: dict[int, list[int]] = {}
    for index, rule in enumerate(rules):
        ids = rule_event_ids(rule)
        if ids is None:
            generic.append(index)
        else:
            for event_id in ids:
                by_id.setdefault(event_id, []).append(index)
    for event in events:
        candidates = by_id.get(event.event_id)
        if not candidates and not generic:
            continue
        for index in (sorted(generic + candidates) if candidates else generic):
            rule = rules[index]
            if _logsource_allows(rule, event) and _eval_condition(rule, event):
                hits[index].append(event)
        _release_payload(event)
    for rule, matched in zip(rules, hits):
        rule.match_count = len(matched)
    # A 0-match rule may be a genuine no-hit OR a broken rule (mistyped field
    # name that never resolves). Warn ONCE per never-resolved field so a
    # silently-inert rule is not mistaken for "clean".
    idle = [rule for rule, matched in zip(rules, hits) if not matched]
    for rule, missing in zip(idle, _never_resolved_bulk(idle, events)):
        for field_name in missing:
            logger.warning(
                "Sigma rule '%s': field '%s' resolved in 0 event(s) — rule may be inert",
                rule.source_file, field_name,
            )
    for rule, matched in zip(rules, hits):
        if not matched:
            continue
        matched.sort()
        hosts = sorted({e.host for e in matched if e.host})
        description = m["sigma_desc"].format(
            desc=rule.description or rule.title, rule=rule.source_file, n=len(matched)
        )
        if lang == "tr" and (gist := _turkish_gist(rule)):
            description += m["sigma_gist"].format(gist=gist)
        if rule.falsepositives:
            description += m["sigma_fps"].format(fps="; ".join(rule.falsepositives[:3]))
        findings.append(
            Finding(
                title=m["sigma_title"].format(
                    title=(rule.title_tr if lang == "tr" and rule.title_tr else rule.title)
                ),
                severity=rule.severity,
                description=description,
                mitre_techniques=rule.techniques,
                affected_hosts=hosts,
                supporting_events=matched[:_MAX_SUPPORT],
                recommendation=m["sigma_reco"],
                status="unverified",  # automated match — pending analyst review
                source_engine="sigma",
            )
        )
        logger.info("Sigma rule '%s' matched %d event(s)", rule.title, len(matched))
    return findings
