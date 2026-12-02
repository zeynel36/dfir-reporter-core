# Evidence Model & Lineage

Every finding is traceable back to concrete evidence. The chain the tool can
attest to:

```
raw evidence file  (e.g. Security.evtx)  ── SHA-256 (chain of custody)
      │  Eric Zimmerman tool (EvtxECmd / MFTECmd / PECmd / AmcacheParser)
      ▼
derived CSV        ── SHA-256 (chain of custody, --input hashes)
      │  parsers/ → normalized TimelineEvent
      ▼
TimelineEvent      ── Channel, Provider, EventID, EventRecordID, timestamp (UTC)
      │  detections/ (built-in rules + Sigma + IOC)
      ▼
Finding            ── MITRE technique(s), supporting events, correlation detail
      │  triage.py (analyst verdict + audit trail)
      ▼
Analyst verdict    ── confirmed / likely / needs_review / false_positive / excluded
      │  report/docx_report.py
      ▼
Report             ── app version, detection-config SHA-256, report state
```

## What is surfaced where

**On each finding card ("Evidence Trail" / "Kanıt İzi"):**
source file(s), EventRecordID(s), channel — from `provenance.finding_provenance()`.
Correlation-heavy findings (brute-force, account+group) additionally show the
full correlation block (source IP/workstation, logon type, auth package, target
identity + SID, group + SID, match method, EventRecordIDs).

**In the chain of custody:**
case number, analyst, organization, review date, **report state**, evidence
source, analyzed period, **tool version**, **detection-config SHA-256**, plus a
SHA-256 hash of every input file and a collected/hashed/analyzed custody table.

**Provenance guarantees:**
- `provenance.is_traceable(finding)` is the minimum bar — ≥1 source file AND
  ≥1 EventRecordID. Every genuine finding from EVTX input satisfies it.
- Nothing is fabricated: a field with no evidence renders "—" / "Mevcut değil",
  never a guessed value.

## Fields available in `raw` (per event)

`EventRecordId`, `SourceFile`, `Channel`, `Provider`, `EventId`, `RecordNumber`,
plus the parsed payload (`payload_fields()`): `TargetUserName`, `TargetSid`,
`SubjectUserName`, `IpAddress`, `LogonType`, `AuthenticationPackageName`,
`WorkstationName`, `MemberSid`, `ScriptBlockText`, `Threat Name`, `Action Name`,
`Action Success`, etc.

## Known lineage gaps (see KNOWN_LIMITATIONS.md)

The following item-5 lineage fields are present in the source rows but not yet
promoted to structured, first-class report fields: parser/tool **version** per
event, source **CSV row index**, and per-rule **rule id / version / hash**. The
detection-config digest and the (via Sigma) rule-set SHA-256 are recorded; a
per-rule version registry is planned.
