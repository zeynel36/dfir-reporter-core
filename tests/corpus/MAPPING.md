# Rule → sample mapping (EVTX-based rules)

Each built-in EVTX rule is exercised by 1–3 real samples from the pinned corpus
(see `SOURCES.md`). MFT / Prefetch / Amcache rules are **out of scope for this
phase** — they need a different artifact corpus (see "Phase 2" below).

Selection was validated by running each candidate through the engine; the
diagnosis of every rule that did NOT fire as first expected is recorded below so
we never freeze a number that hides a real bug.

## Coverage

| Rule (built-in) | Event IDs | Fixture(s) | Status |
| --- | --- | --- | --- |
| log_clearing | 1102 / 104 | `log_clear_1102`, `log_clear_104` | ✅ fires |
| powershell (T1059.001) | 4104 | `ps_scriptblock_4104`, `ps_download_4104` | ✅ fires (+ shipped Sigma PS rule, merged as corroboration) |
| scheduled_task (T1053.005) | 4698 / 4699 | `schtask_4698_4699`, `schtask_temp`, `acct_fortinet_4720` | ✅ fires |
| service_install (T1543.003) | 7045 / 4697 | `svc_7045_tchopper`, `svc_remote_7045` | ✅ fires |
| defender (T1204) | 1116 / 1117 | `defender_atomic` | ✅ fires |
| brute_force (T1110) | 4625 (→4624) | `brute_local_4625` (8+8 fails), `brute_ssh_4625` | ✅ fires as `brute_attempt` (no matching 4624 success in samples) |
| file_share (T1021.002) | 5142 | `share_5142` (hidden `$` share by a user) | ✅ fires MEDIUM — was a negative until the share rule existed |
| account_group (T1136/T1098) | 4720 + 4728/4732/4756 | `acct_admin_4720`, `acct_fortinet_4720` (create only — Sigma user-created fires) | ⚠️ built-in correlation NOT exercised — see diagnosis (b) |
| rdp_logon (T1021.001) | 4624 type 10 | — (removed after diagnosis) | ⚠️ no suitable sample — see diagnosis (a); unit-tested only |
| off_hours (T1078) | 4624 interactive | — | NO fixture carries interactive (type 2/10/11) 4624 logons, so it cannot fire on this corpus; unit-tested. Timestamps are UTC (EvtxECmd); the rule evaluates UTC hours with the default `working_hours_tz_offset=0` |

Negatives / resilience: `acct_group_4732` (3× 4732 group-adds, no 4720 → 0
findings), `graceful_failure_empty` (unparseable EVTX → 0-row CSV → 0 events, no crash).

> **Threshold-boundary sentinel:** `brute_ssh_4625` fires with EXACTLY 5 failed
> logons against `brute_force_threshold=5` (a `>=` comparison, all within 0.5
> min). If the threshold value or the comparison direction ever changes, this is
> the FIRST fixture to break — check it before anything else to decide
> "regression vs intentional change". (Also noted in `expected.json`.)

Shipped Sigma rules exercised: `win_security_eventlog_cleared` (via log_clear_*),
`posh_susp_execution_flags` (via ps_*), `win_security_user_created` (via
`acct_admin_4720`, `acct_fortinet_4720`).

## Anomaly diagnoses (root cause BEFORE swapping fixtures)

### (a) rdp_logon does not fire on `rdp_4624` — DATA GAP, rule is correct
The sample (`EVTX_full_APT_attack_steps/ID5145-4624-DonPAPI full extraction`,
750 events) is an SMB-heavy attack: 5145×348, 5140×338, 4624×15. **All 15 of its
4624 logons are LogonType 3 (network); there are ZERO LogonType-10 (RDP interactive)
events.** `detect_rdp_logon` correctly requires type 10, so it does not fire — this
is a fixture-selection issue, not a rule bug. (Its one genuine finding is a log-clear
1102 by `hack1`, which is why the fixture appeared under `log_cleared`.) The rule's
design is also intentionally conservative: it only flags type-10 logons from a
**non-internal source** (`_is_unusual_rdp_source`), so lab samples showing RDP from
127.0.0.1 / RFC1918 do not trigger it either. A replacement needs 4624 type 10 from
an external source; if none exists in the corpus, rdp_logon stays unit-tested only.

> **Update 2026-10-29:** the "lone privileged group-add" gap noted at the end of
> this diagnosis is now covered by `detect_privileged_group_add`;
> `acct_group_4732` (2 privileged adds of an existing account) was re-classified
> from `_negative` to a positive sample and re-baselined (`account_group: 1`).

### (b) account_group built-in correlation does not fire — DATA GAP, rule is correct
`detect_account_creation_and_group_add` requires a 4720 (account created) FOLLOWED
BY a group-add (4728/4732/4756) within `account_change_window_minutes` on the same
host. The samples split the two halves:
- `acct_admin_4720`: exactly ONE event — a 4720 (`admin-kriss` created), **no
  group-add** → the built-in correlation correctly does not fire; only the shipped
  Sigma `win_security_user_created` rule (which keys on 4720 alone) matches.
- `acct_group_4732`: three 4732 group-adds (to Administrators / Users / Backup
  Operators by `admmig`), **no preceding 4720** → the built-in correctly does not
  fire (it needs the create first).
So neither is a rule bug — a single sample carrying BOTH a 4720 and a group-add
within the window is required. NOTE (separate design observation, out of scope): a
lone 4732 "member added to a privileged group" with no preceding 4720 is not
detected by any rule today — worth a future standalone rule.

### (c) three fixtures produce 0 events — TOOLCHAIN incompatibility, not our bug
`defender_1116_1117`, `neg_defender_health`, `neg_ssp_legit` (all from the newer
mdecrevoisier commit) fail to parse under **EvtxECmd 1.5.2.0**: every record errors
with "Index out of range / argument not in valid range" and 0 records are written to
the CSV. The downloaded `.evtx` are valid (magic `ElfFile`, correct sizes) — this is
an EvtxECmd version incompatibility with those specific BinXML templates, not a
defect in DFIR Reporter. One of them is deliberately KEPT as
`graceful_failure_empty` to prove the tool handles a 0-record CSV without crashing
(0 events, 0 findings). The others are replaced with EvtxECmd-compatible samples.

## Phase 2 — needs a different artifact corpus (NOT in this phase)
`mft` rules (timestomp T1070.006, suspicious-location, ADS T1564.004, masquerade
T1036.005, double-extension T1036.007) and the Prefetch/Amcache execution-evidence
correlation are file-system / execution artifacts, not Windows event logs. They
require an MFTECmd / PECmd / AmcacheParser corpus and are deferred.
