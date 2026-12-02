# Known Limitations

Stated plainly so the tool is used within its evidence. This is an
**analyst-ready forensic report draft** generator, not a certified forensic
suite.

## Not "court-ready" (yet)

The tool is deliberately positioned as *analyst-ready / evidence-traceable*, not
"court-ready". Reaching a defensible "court-ready" claim requires work that is
**not yet done** — see [VALIDATION.md](VALIDATION.md):
- formal tool testing against a curated ground-truth corpus with published
  true-positive / false-positive / false-negative rates per rule;
- error-rate characterization and documented failure modes;
- reproducibility attestation across tool versions and reference environments.

## Detection scope

- **Data sources:** Windows Event Logs (EvtxECmd), `$MFT` (MFTECmd), Prefetch
  (PECmd), Amcache (AmcacheParser), LNK (LECmd), Jump Lists (JLECmd), Hayabusa
  `csv-timeline` alerts, Microsoft 365 UAL and Entra ID sign-in exports, and
  RECmd batch output (registry), SrumECmd (network usage, app resource use),
  SBECmd (ShellBags) and browser-history CSV exports. Registry rules cover autoruns, IFEO / accessibility hijacks, Winlogon,
  AppInit, suspicious service paths, Defender switched off / excluded, UAC,
  WDigest, LocalAccountTokenFilterPolicy and RDP; they see only the keys the
  RECmd batch file extracts, and the time shown is the KEY's last-write time,
  not when the value was set. Run keys and services are reported only when the
  command points to a suspicious location or a script host / LOLBin. LNK / Jump
  List events feed the timeline and IOC matching but no dedicated rule yet.
- **Intrusion chain:** built from the findings' ATT&CK tactics and first
  timestamps per HOST. Hosts are joined into a CAMPAIGN only through remote
  logons (4624 type 3 / 10, by workstation name) and ShellBags admin-share
  paths — WMI / PsExec / RDP seen only in network logs, or a source given as an
  IP address that no host name maps to, do not link hosts. Findings without a
  host (Zeek, cloud) are not part of a chain. A chain is a summary, not new evidence: its steps
  are only as reliable as the step findings. Its verdict is derived from theirs
  unless the analyst sets one explicitly.
- **Tool inventory:** matched by FILE NAME (~40 known attacker, dual-use and
  remote-access tools); renamed binaries are missed — put hashes in an IOC
  file for those. Amcache counts as "present", not "executed". Remote-access
  tools the organisation uses must be listed in
  `tools_inventory.approved_remote_tools` or they are reported (MEDIUM when
  executed, LOW when only present).
- **Recycle Bin:** only files deleted through Explorer / the shell reach the
  Recycle Bin; `del`, Shift+Delete and wipers leave no `$I` record.
- **SRUM:** hourly per-application totals kept ~30-60 days; bytes are summed
  per (application, user) over the whole window, not per hour. The interface
  and destination are not recorded, so an upload rule says "this program sent
  N MB", not where. The timestamp is the END of the SRUM interval.
- **ShellBags:** show that a folder was OPENED in Explorer, not what was done
  in it; only the most recent position of a bag has an exact last-write time.
- **Browser history:** CSV exports only (BrowsingHistoryView, SQLECmd maps);
  visit times without an offset are read as UTC — export with GMT times.
  Downloads, cookies and cache are not read.
- **Process creation (4688 / Sysmon 1 / 10):** curated command-line rules —
  Office / PDF spawning a shell, credential dumping (Mimikatz keywords, LSASS
  dumps, `reg save` of SAM, `ntdsutil ifm`), LSASS reads from non-system
  processes, LOLBin downloads / proxy execution, encoded PowerShell, remote
  execution tooling and reconnaissance bursts. 4688 needs "Include command line
  in process creation events"; without it only the image name is visible and
  the command-line rules stay silent. Pattern lists are not exhaustive —
  renamed tools and obfuscated command lines evade them; add Sigma rules or
  Hayabusa output for broader coverage.
- **Sigma:** a documented subset (see the README "Sigma support scope"); rules
  using unsupported features are rejected at load and listed, never mis-run.
- **Defender findings are not auto-mapped to a MITRE technique.** A detection is
  not, on its own, evidence of a specific ATT&CK technique.

## Correlation caveats

- **Brute force:** a "candidate successful brute-force" (HIGH) is only raised for
  a genuine remote source over a remote-capable logon type; loopback / local-UAC
  / service successes become a LOW local-authentication observation. Correlation
  requires shared context (host, user, source, logon type). It cannot prove the
  success was the attacker's — that is an analyst verdict.
- **Password spraying / distributed brute force** are separate rules (the
  per-context brute-force rule deliberately does not aggregate across users or
  sources). Spraying = one remote source failing against >= `min_users` (5)
  distinct accounts on a host within 30 min; distributed = >= `min_sources` (5)
  distinct remote sources failing against one account within 30 min. Loopback /
  service / batch logons never count. Slow attacks spread over more than the
  window, and spraying that rotates BOTH source and account, are still missed —
  tune `password_spray` / `distributed_brute_force` in the detections YAML for
  the environment.
- **Account + group-add:** correlated only when the created account equals the
  added member (SID first, then normalized name). Privileged status is decided by
  well-known group SID/RID; a group with an unrecognized SID falls back to a
  configurable name list and may be mis-classified if both are absent.
- Findings assert **candidacy**, not conclusion. The report body only asserts a
  confirmed compromise for analyst-`confirmed` findings.

## Microsoft 365 (Unified Audit Log)

- **Input:** the Purview audit-search CSV export (or `Search-UnifiedAuditLog |
  Export-Csv`) in either column shape. Graph API JSON and Defender for Office
  logs are not parsed. Audit retention and licence
  tier (E3 vs E5 `MailItemsAccessed`) decide what exists to analyze.
- **"External" is a domain heuristic:** a forwarding target is "external" when
  its domain differs from the acting user's. Tenants with several accepted
  domains get false "external" marks — the finding says so.
- **Not detected yet:** mass download or deletion, transport (mail-flow)
  rules, and token theft replay.

## PowerShell history, auditd, journald, macOS unified log, Windows Timeline (0.12)

Tested on synthetic samples built from the documented formats only. PSReadLine
history has no time per command: every command carries the file's modified time
(stated) and these findings never enter a chain or campaign time window. From
journald and the macOS unified log only authentication records are kept (SSH,
sudo, account changes, Screen Sharing); auditd keeps executions, SSH logins, sudo
and account changes. Not read (yet): NTFS `$LogFile` (MFTECmd output; its
columns could not be checked against a real file), Sysmon for Linux, macOS
FSEvents / KnowledgeC.

## Firewall, Linux, web, AWS / Azure / Google Workspace, ransomware, EDR

All of these were added in 0.3.0 and are **tested only on synthetic samples
built from the vendors' documented formats** — no real customer log has been
through them yet. Expect field-name variants in the first real cases.

- **Firewall / VPN:** FortiGate, Sophos and Check Point (Log Exporter) syslog,
  Cisco ASA / FTD syslog, Palo Alto GlobalProtect / THREAT / SYSTEM CSV. VPN and
  admin logins and IPS / threat verdicts are interpreted; plain traffic and
  web-filter logs land on the timeline without rules. WatchGuard, Juniper and
  pfSense are not parsed; Palo Alto syslog (positional CSV) must be exported as
  CSV from the GUI first.
- **Linux auth log:** sshd, sudo, useradd and group-add lines. Classic BSD
  syslog lines carry no year or time zone — the year is taken from the file's
  modification time and the time is read as UTC, both recorded on each event
  (`TimestampAssumption`). Prefer `journalctl -o short-iso` exports. auditd,
  bash history and cron are not parsed.
- **Web access log:** URL / user-agent heuristics only — request bodies are not
  in an access log, so POST payloads are invisible. "Web shell" means a 2xx
  request to a script whose name, location or parameters look like one; confirm
  on disk. Apache / Nginx combined and IIS W3C logs are parsed.
- **AWS / Azure:** control-plane audit only (CloudTrail management events,
  Azure Activity Log). S3 data events, VPC flow logs, Azure sign-in logs (use
  the Entra export) and resource logs are not analyzed. GCP is not supported.
- **Google Workspace:** Reports API JSON (API / GAM `json`) exactly; the admin
  console's audit CSV downloads best effort — columns by alias, event wording
  mapped to Reports API names. Forwarding changes are matched by event name.
- **Database logs:** SQL Server `ERRORLOG` (UTF-16 handled; timestamps are
  server-local and read as UTC, flagged), PostgreSQL and MySQL error logs:
  login failures/successes and dangerous SQL Server options. SQL Server Audit
  (`.sqlaudit`), Oracle and query logs are not parsed; ERP / accounting
  applications have no generic log format and are not covered.
- **Proxy:** Squid native access log only. Egress rules key on the
  DESTINATION (file-sharing, paste, tunnelling services) because Squid does not
  record upload size for HTTPS; Zscaler / Blue Coat / Forcepoint exports are
  not parsed.
- **Zeek:** `conn`, `dns`, `notice`, `modbus` and `dnp3` logs, TSV or JSON
  (other Zeek logs are skipped); gzip-rotated files must be decompressed first.
  Outbound volume uses `orig_bytes` summed per (internal source, external
  destination) over the WHOLE case, not per time window. DNS tunnelling is a
  label-count / label-length heuristic (CDNs with long hashed sub-domains can
  trigger it; findings are MEDIUM for review). No Suricata / Snort EVE input yet.
- **OT / SCADA:** Modbus/TCP and DNP3 as decoded by Zeek's built-in analysers.
  S7comm, IEC 104, EtherNet/IP, BACnet and OPC UA need ICSNPP plugins and are
  not parsed; device logic / ladder changes and historian data are out of scope.
  Without `ot.engineering_hosts` every writing master is reported (MEDIUM);
  with it, writes from other addresses are HIGH. DNP3 restarts / application
  stops are always HIGH. Mapped to ATT&CK for ICS (T0855, T0836, T0816).
- **macOS:** text output of `log show --style syslog` (and similar ISO syslog
  lines) is read by the Linux auth parser; the binary unified log, FSEvents and
  KnowledgeC are not parsed.
- **Ransomware:** the $MFT rule needs `min_files` (100) same-extension files in
  `window_minutes` (15) across `min_dirs` (3) directories; slow or
  in-place-extension-preserving encryptors are missed. Recovery inhibition is
  found only in command lines that the evidence actually records (4688 with
  command-line auditing, Sysmon 1, 4104, Hayabusa, EDR).
- **EDR exports:** columns are matched through alias lists; an export whose
  time / title / severity / device columns use other names is not recognized.
- Host names are unified case-insensitively across all sources (the spelling
  with the most events wins), so `WS07` from Windows and `ws07` from an EDR are
  one host.

## Microsoft Entra ID sign-in logs

- **Input:** the admin-center CSV export (Sign-in logs → Download → CSV).
  Interactive sign-ins only as exported; the separate non-interactive /
  service-principal exports parse but are not specially handled.
- **Country hop ≠ impossible travel:** without a geo-IP database (local-first)
  the rule compares the export's own `Location` country between consecutive
  successful sign-ins within `entra.travel_window_hours` (4 h). VPN egress and
  mobile roaming cause false positives; distance/speed is not computed.
- **MFA fatigue** keys on error `500121` and a "denied/declined/fraud" MFA
  result. The routine `50074` / `50076` "MFA required" interrupts are
  deliberately ignored (every normal MFA login produces them).
- M365 events carry the fixed host label `Microsoft 365`, so `--host` / folder
  attribution never moves tenant activity onto a workstation.

## Scale

- Fully in-memory pipeline: ~1M events in ~4 min / ~1.6 GB on the reference
  machine (was 6.5 min / 3.5 GB); 5M events in ~27 min / 7.8 GB (previously did
  not complete). Memory still grows with the case (~1.5 GB per million events);
  true streaming (bounded memory regardless of size) is still a target.
  Measured again for 0.12 (200 000 synthetic EvtxECmd events): ~1.36 KB per
  event, of which the raw row (already compacted: empty columns dropped,
  repeated values shared) is ~60 %, the description ~15 % and the event object
  ~12 %. No further safe saving is left inside the in-memory design; bounded
  memory needs an on-disk timeline that the rules, the report and the GUI
  timeline all read — a redesign kept for after the pilot. The appendix full-event table is capped at 1 000
  severity-prioritized rows with a disclosure note. See
  [PERFORMANCE.md](../PERFORMANCE.md).
- **Multi-host cases:** `import-kape --host-from-folder` / `--host-map` attribute
  host-less artifacts per machine folder, and `analyze --collection` (repeated)
  attributes them per collection; `analyze --input` (flat folder) still takes a
  single `--host`. The GUI offers the folder-name attribution as a checkbox
  (no explicit `--host-map` there).

## KVKK draft and expert report

- **Cyber-incident notification:** a working draft for the institution's SOME,
  NOT the official form of USOM or of any regulator; fields, channels and
  deadlines differ per sector and change — compare before filing. Indicators
  are extracted automatically and may include legitimate addresses.
- **Drafts, not legal advice.** The KVKK draft follows the information a breach
  notification needs but is not the Board's official form; compare it with the
  current form before filing. Data categories, people/record counts, VERBİS
  number and contact details are never inferred.
- Breach nature and CIA impact are mapped from ATT&CK techniques of the
  findings — a heuristic suggestion for the controller, stated as such.
- The expert report never writes the expert's opinion; it lists which findings
  may support each question. Its structure follows common Turkish expert-report
  practice, not a statutory template.

## Reporting

- The Word-COM field refresh (TOC/figure numbers) needs Word; without it the
  document updates fields on first open (Ctrl+A → F9).
- Timezone: all timestamps are normalized to **UTC**; the working-hours rule uses
  a configurable offset. Local-time rendering is not applied.
- Clock-skew across artifacts is not yet detected or annotated.

## KAPE / Eric Zimmerman folder import (`import-kape`)

- **Output-only.** `import-kape` imports EZ/KAPE *output*; it never runs KAPE or
  the EZ tools and ships no binaries. Starting from raw collector output is
  `analyze --collection` (below).
- **Supported sources:** raw `.evtx` (read natively), EvtxECmd (CSV/JSON), MFTECmd (CSV of
  `$MFT` and of `$UsnJrnl:$J` — of the journal only created / deleted / renamed
  records are kept, one per file and operation), AppCompatCacheParser (ShimCache), PECmd (CSV),
  AmcacheParser (CSV), Hayabusa `csv-timeline` (CSV) and `json-timeline` (JSON,
  JSONL or concatenated objects), Chainsaw `hunt` (`--json` / `--jsonl` /
  `--csv`), LECmd / JLECmd, RECmd batch, SrumECmd, SBECmd and RBCmd output (CSV).
  Other EZ tools (WxTCmd, …) are listed as *unrecognized* and skipped.
- **`tool_version` is always `"unknown"`** — an EZ CSV/JSON does not embed the
  producing tool version, so it is never guessed.
- Timestamps are treated as **UTC**; a non-UTC local export without an explicit
  offset is not re-based. Whole-file JSON arrays are loaded in full (line-delimited
  JSON — EvtxECmd's normal `--json` output — is streamed).
- Full details and the manifest schema: [KAPE_IMPORT.md](KAPE_IMPORT.md).

## Raw collection input (`analyze --collection`)

- **Converted artifacts:** only EVTX (read natively, or EvtxECmd when installed), Prefetch (PECmd) and
  `Amcache.hve` (AmcacheParser). A `$MFT`, registry hives, SRUM, LNK/Jump Lists
  etc. inside a collection are **not** converted (MFTECmd/RECmd are not run) —
  convert them yourself and pass the CSVs with `--input`.
- **Layouts:** Velociraptor offline-collector `uploads/` trees and KAPE
  drive-letter target trees (plus up to two single-folder wrappers). Zip or
  folder only — 7z/tar archives and KAPE VHD/VHDX container output are refused
  with an explicit error.
- **EZ tools are not bundled.** The `.exe` tools must be supplied via
  `--ez-tools-dir`, `tools.ez_tools_dir` or the PATH, so the mode is effectively
  Windows-only. Converter versions come from the Windows file-version resource
  (`unknown` elsewhere); each tool run has a 1-hour timeout.
- **Host derivation is heuristic:** Velociraptor metadata JSON (first
  hostname-like key), then the `Collection-<HOST>-<timestamp>` archive name; for
  KAPE only a `%m` wrapper folder name. When nothing is derivable the host stays
  undetermined (never guessed) — pass `--host` for a single collection.
- **Disk:** a zip is fully extracted under the work dir before discovery (capped
  by `--max-collection-gb`, default 10 GiB uncompressed, and 200 000 members);
  the extracted tree and derived CSVs stay there after the run.
- **Integrity table naming:** artifact files from several collections often
  share names (`Security.evtx`); the integrity table lists file names only (no
  collection path), so same-named rows are told apart by size and SHA-256.
- **GUI:** one collection per investigation (folder or dropped `.zip`, "raw
  collection" checkbox + EZ tools folder); several collections in one case are
  CLI-only (`--collection` repeated). The GUI uses a fixed 10 GiB extraction cap.

## Roadmap (next development items)

- **Run-the-tools mode, continued** — `analyze --collection` now runs
  EvtxECmd/PECmd/AmcacheParser over raw collections; running KAPE itself and the
  remaining EZ tools (MFTECmd, RECmd, …) is still open.
- **More artifact parsers** — browser downloads / cookies databases read
  directly (only CSV exports today), Windows Timeline, Recycle Bin (RBCmd).
- Per-event parser version + source-CSV-row + per-rule id/version/hash lineage
  (see EVIDENCE_MODEL.md).
- Streaming/chunked processing for the 5M+ event class (see PERFORMANCE.md).
