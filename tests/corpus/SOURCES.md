# Corpus sources & provenance

EVTX samples are downloaded (never vendored) from two public corpora, pinned to
exact commits. Licenses were checked via the GitHub license API on 2026-06-17:

| Key | Repository | Pinned commit | License | Redistribution decision |
| --- | --- | --- | --- | --- |
| `attack` | sbousseaden/EVTX-ATTACK-SAMPLES | `4ceed2f4706daf601c212a8f91c113dd85349a2c` | **GPL-3.0** | NOT vendored (copyleft); fetched on demand by `fetch_corpus.py` |
| `mitre` | mdecrevoisier/EVTX-to-MITRE-Attack | `474856008f037ccd42753f02a631b42690195829` | **CC0-1.0** | vendoring would be permitted, but the script path is used for consistency |

Derived CSV fixtures under `tests/corpus/fixtures/` are **gitignored** (derivative
of the sources above); regenerate them locally with the two scripts below. Only
engine-derived metadata (`expected.json`) is committed.

## Reproduction pipeline

```powershell
python tests/corpus/fetch_corpus.py --cache C:\test_ciktilar\corpus_cache
powershell -File tests\corpus\build_fixtures.ps1 -Cache C:\test_ciktilar\corpus_cache
python tests/corpus/_extract_counts.py   # review before touching expected.json
```

- Converter: **EvtxECmd 1.5.2.0** (Eric Zimmerman), no custom maps.
- Fixtures produced: **2026-07-06**.
- Per-file provenance (`fetched.json` is also written next to the cache):

| Fixture | Source | Repo path | Source EVTX SHA-256 | Size |
| --- | --- | --- | --- | ---: |
| `brute_local_4625` | mitre | `TA0006-Credential Access/T1110.xxx-Brut force/ID 4776,4625-AccountRestore local bruteforce.evtx` | `83cc548d47150f1420bb47448f7a91c348a6c6f6890c2bb30abcab021b1a611a` | 69632 |
| `brute_ssh_4625` | mitre | `TA0006-Credential Access/T1110.xxx-Brut force/ID4625-OpenSSH brutforce with valid users.evtx` | `a3ae0340b3ff332ae51f59b70bd6ee6db3d81bf054f9d9a7c77567f0346ac8d4` | 69632 |
| `log_clear_1102` | attack | `Defense Evasion/DE_1102_security_log_cleared.evtx` | `a0615707b547a2ac254688fd725c3c590f62440fc9b7947c2843dd40498a39e8` | 1118208 |
| `log_clear_104` | attack | `Defense Evasion/DE_104_system_log_cleared.evtx` | `5579cdca073ee4864ea82d656aa2d25400b5c1e85b8e688db5d85f6dc558c2af` | 69632 |
| `ps_scriptblock_4104` | attack | `Credential Access/phish_windows_credentials_powershell_scriptblockLog_4104.evtx` | `177db8fa70262b4e2eba4e2902c97e82e3c6943fd111bde2ee522d5f1d57e856` | 69632 |
| `ps_download_4104` | mitre | `TA0002-Execution/T1059.001-PowerShell/ID4103-4104-Payload download via PowerShell.evtx` | `76da739520ecfb51c0bc93a5856ff45c0cd5e038114826fee30790f92fce0fca` | 69632 |
| `schtask_4698_4699` | mitre | `TA0002-Execution/T1053.005-Scheduled Task/ID4698-4699-Fast created & deleted task by ATexec (susp. arg.).evtx` | `4a456435b53e23e3ca62afd0dfbfc0314fed63f9ebb508a5ba862b2268126b52` | 69632 |
| `schtask_temp` | attack | `Execution/temp_scheduled_task_4698_4699.evtx` | `a7decf0fbabc340e37de7e7c39fddd5398a7106a4f6acded0ea1d2ffa6bf8b70` | 69632 |
| `svc_7045_tchopper` | mitre | `TA0002-Execution/T1569.002-Service execution/ID7000,7009,7045-Payload deployed via service - Tchopper.evtx` | `54706872a684b9103368ec7aa50f0a89ff55e2bed21045b8b53500357c564997` | 1118208 |
| `svc_remote_7045` | attack | `Lateral Movement/LM_Remote_Service02_7045.evtx` | `af758eb492b6d5ab6665f7e4c44b31490f57be78c37dc0a8b1da714bb0d3d458` | 69632 |
| `acct_admin_4720` | mitre | `TA0003-Persistence/T1136-Create account/ID4720-Admin like user created.evtx` | `787b83e46aa60143f57122ea94732f43b5fd72fa859334d56c620346c1a8127d` | 69632 |
| `acct_fortinet_4720` | mitre | `EVTX_full_APT_attack_steps/ID4720,4698-Fortinet APT group abuse on Windows.evtx` | `ccf0e003e304a0bb110ea431fee63f2939ebeb636263a7853363cf161b63fbf7` | 69632 |
| `defender_atomic` | attack | `AutomatedTestingTools/WinDefender_Events_1117_1116_AtomicRedTeam.evtx` | `d7bebbe4a9bd6fdcfe53e019e7386a983f89c2fc7919fc51ecf249453ed60780` | 69632 |
| `acct_group_4732` | mitre | `TA0003-Persistence/T1098.xxx-Account manipulation/ID4732-User added to local admin groups.evtx` | `0d546fc62fb7fa69d9038c58ecff31eb65d3399dcfe955620cc42cb062e13f4a` | 69632 |
| `share_5142` | mitre | `TA0008-Lateral Movement/T1021.002-SMB Windows Admin Shares/ID5142- New file share created.evtx` | `2770a87629d535a6feb92930a1c5ff9b7685426b1d380c60574a936711570231` | 69632 |
| `graceful_failure_empty` | mitre | `Antivirus/ID1116-1117-Defender threat detected.evtx` | `6b1cce6cbb972596ec9361de93163fc6173c52e0e7c23c890bd99f9f42928862` | 69632 |

Note: `graceful_failure_empty` intentionally references an EVTX that EvtxECmd
1.5.2.0 cannot parse (every record errors; 0 rows in the CSV) — kept as a
resilience fixture. See MAPPING.md diagnosis (c).
