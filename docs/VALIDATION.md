# Validation

This document tracks the validation evidence for DFIR Reporter. It is a **living
document**: some sections are complete, others are explicitly marked *pending* —
the tool is not claimed to be "court-ready" until the pending items are done.

## Supported data sources & parser status

| Source | Parser | Status | Tested against |
| --- | --- | --- | --- |
| Windows Event Logs | EvtxECmd CSV | supported | real EVTX-ATTACK-SAMPLES corpus |
| NTFS `$MFT` | MFTECmd CSV | supported | real 450k-row `$MFT` |
| Prefetch | PECmd CSV | supported | synthetic + demo |
| Amcache | AmcacheParser CSV | supported | synthetic + demo |
| Registry (RECmd), SRUM, KAPE modules | — | not yet | — |

- Reference converter: **EvtxECmd 1.5.2.0** (see `tests/corpus/SOURCES.md`).
- Tested OS event schema: Windows 10 / Server 2016-2019-class Security logs.

## Rule-level test scenarios

Each built-in rule has unit tests for true positives, false positives, and
negative/edge cases (`tests/test_detections.py`). Highlights:

- **Brute force:** remote success → HIGH; `::1`/loopback + UAC success → NOT
  compromise (LOW local-auth); unrelated success not merged; different source IPs
  not one cluster; different logon types not one attack; username case
  normalization; missing fields do not crash.
- **Account + group:** SID-verified create↔add; Users group ≠ privileged;
  different member not correlated; same-SID/different-name matches;
  different-SID/same-name does not; localized group name privileged via SID;
  missing SID → name fallback; time-close-but-unrelated not fused.
- **PowerShell / Defender:** enrichment fields; Defender not auto-mapped to T1204.
- **Confidence:** "Certain" only for analyst-`confirmed`.

## Golden-corpus regression (real EVTX)

16 real EVTX fixtures from two pinned public corpora run through the engine and
asserted against an **analyst-approved** `tests/corpus/expected.json`
(`pytest -m corpus`). Includes negative (false-positive-guard) and
graceful-failure fixtures, and a threshold-boundary sentinel. See
`tests/corpus/MAPPING.md` for the rule→sample rationale and the diagnosis of
every rule that does *not* fire on its sample (data gap vs rule behavior).

### Per-rule results on the golden corpus

Measured with `pytest -m corpus` (16 real EVTX fixtures, EvtxECmd 1.5.2.0). A
"false positive" here is any finding kind outside a fixture's analyst-approved
expectation — the corpus test asserts the EXACT set of kinds per fixture, so
every number below is enforced on every run.

| Rule | Positive samples | Detected | Missed | False positives (all 16 fixtures) |
| --- | ---: | ---: | ---: | ---: |
| log_clearing (T1070.001) | 2 | 2 | 0 | 0 |
| suspicious PowerShell (T1059.001) | 2 | 2 | 0 | 0 |
| scheduled_task (T1053.005) | 3 | 3 | 0 | 0 |
| service_install (T1543.003) | 2 | 2 | 0 | 0 |
| defender (1116/1117) | 1 | 1 | 0 | 0 |
| brute_force (T1110) | 2 | 2 | 0 | 0 |
| password_spray (T1110.003) | 0 | — | — | 0 |
| distributed brute force (T1110) | 0 | — | — | 0 |
| account_group (T1136/T1098) | 0 | — | — | 0 |
| privileged_group_add (T1098) | 1 | 1 | 0 | 0 |
| rdp_logon (T1021.001) | 0 | — | — | 0 |
| off_hours (T1078) | 0 | — | — | 0 |
| Sigma `win_security_user_created` | 2 | 2 | 0 | 0 |

**Read this honestly:** 1–3 positive samples per rule demonstrate that each rule
fires on real Windows data and stays silent on the negative fixtures; they are
**not** a statistically meaningful error rate. Rules with 0 positive samples
(including the new spray / distributed rules) are covered by unit tests only
(`tests/test_spray.py`, `tests/test_detections.py`). A published per-rule
TP/FP/FN rate needs a larger labelled corpus — still *pending*.

**Microsoft 365 rules** have no public real-data corpus here yet; they are
covered by unit tests over a synthetic BEC scenario (`tests/test_m365.py`,
`tests/data/sample_m365_ual.csv`): spray → login → MFA registration → inbox
rule → mailbox forwarding → OAuth consent, plus a benign sorting rule that must
stay silent.

**Firewall / Linux / web / AWS / Azure / Google Workspace / ransomware / EDR**
rules are unit-tested on synthetic samples built from the vendors' documented
formats (`tests/test_network.py`, `test_unix.py`, `test_cloud.py`,
`test_ransomware_edr.py`), including negatives (failed cloud operations, common
file extensions, private source addresses, informational EDR alerts). No real
customer data yet — the first pilot cases are their validation.

**Entra ID rules** are likewise unit-tested on a synthetic tenant morning
(`tests/test_entra.py`, `tests/data/sample_entra_signins.csv`), including a
normal MFA sign-in (three `50074` interrupts then success) that must stay
silent. **LNK / Jump List** parsing is unit-tested (`tests/test_lnk.py`),
including the routing guard that keeps JLECmd output away from the MFT parser.

**Hayabusa alerts** are imported as-is: their detection accuracy is Hayabusa's
own (see its rule set). DFIR Reporter's contribution — grouping per rule+host,
dropping informational alerts, provenance, and merging an alert into a built-in
finding on the same (host, EventRecordID, EventID) — is unit-tested in
`tests/test_hayabusa.py`.

## Corrupt / missing data behavior

- Partial/back-filled timestamps are rejected at parse (forensic-integrity guard).
- A malformed CSV row is logged and skipped; one bad file does not abort a run.
- A finding with no provenance renders "—", never a fabricated value.
- Triage lines that are malformed or match nothing produce warnings, not silent
  drops.

## Timezone & locale

- All timestamps normalized to UTC; working-hours offset configurable and tested
  (overnight window test). Structured `LogonType` read language-independently.
- TR/EN reports produced from the same case yield structurally identical findings
  (`tests/test_i18n.py`); severity uses one localized system per language;
  thousands grouping is locale-aware.

## Reproducibility

- Deterministic given the same inputs, version, and settings (IOC dedup sorts for
  a stable display form; scoring/counting is language-independent). Wall-clock
  timestamps (report `generated_at`, `reviewed_at`) are the only run-varying
  fields and are recorded explicitly.

## Pending (required before any "court-ready" claim)

- [ ] Published per-rule TP/FP/FN rates against a labeled ground-truth corpus.
- [ ] Error-rate characterization and documented failure modes per rule.
- [ ] Independent cross-tool corroboration (e.g. vs Hayabusa/Chainsaw) on a
      shared sample set.
- [ ] Per-rule id/version/hash registry surfaced into each finding's lineage.
- [ ] Formal test on additional Windows builds and localized event schemas.
- [ ] Chain-of-custody procedure review by a qualified examiner.
