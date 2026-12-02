# Changelog

## [Unreleased]

### Changed (open core)
- The detection engine is now open source under AGPL-3.0-or-later: parsers,
  all detection rules, Sigma-lite, Hayabusa/IOC import, triage, exports and a new
  Markdown findings report. The Word/PDF report, KVKK and court-expert documents,
  the desktop GUI and `hunt` are DFIR Reporter Pro (Gumroad licence key).
- Sample case and test fixtures use reserved example values (example.com,
  192.0.2.x) and a fictitious court instead of real-world names.

## [0.12.1] — 2026-11-05 — licence for pilots

The installer to send to pilot organisations: the program is proprietary and
the installer shows its licence page; a pilot evaluation permission to sign.
No change to detection or reports. Also: a type-check ratchet in CI and
reading notes in the per-rule error-rate table.

### Changed (licence)
- The project is proprietary (© 2026 Zeynel Abidin Tutar, all rights reserved):
  `LICENSE` (Turkish + English) replaces the `MIT` that `pyproject.toml` and the
  README stated without a licence file. The installer shows it on a licence page
  the user must accept and installs it as `LICENSE.txt`; the SBOM names it; the
  About box states it (and no longer calls the app a "visual skeleton").
- `docs/PILOT_DEGERLENDIRME_IZNI.md`: a one-page pilot evaluation permission
  (evaluation use on the pilot's own computers, no copying or redistribution,
  no evidence shared, no warranty, end of term) to sign with each pilot.

## [0.12.0] — 2026-11-05 — pilot readiness: new sources, measured rules, GUI

Highlights (details in the sections below):

- **New evidence**: PowerShell PSReadLine history, Linux auditd, journald JSON,
  the macOS unified log and Windows Timeline (WxTCmd), with 13 Linux / macOS
  signals (reverse shells, download-and-run, log wiping, cron / SSH-key
  persistence, Screen Sharing password attacks …). 160 rules.
- **Initial access and collection** signals, and **39 ATT&CK techniques** the
  rules already emitted added to the catalog (their findings had no tactic).
- **Per-rule error rates** on public data (`docs/KURAL_HATA_ORANLARI.md`);
  corpus right-tactic rate 56 %, clean-system false alarms unchanged at 11.
- **Desktop app**: Cancel, per-file / per-rule progress, the user guide built
  in, a support bundle for pilot problem reports.
- **Security**: Pillow 13 (the bundled 12.x had known CVEs) and a pip-audit CI job.

### Added (pilot readiness)
- **Support bundle**: Settings → Create support bundle… and
  `dfir-reporter support-bundle -o <folder>` write a zip with the app logs and
  system details (versions, OS, free memory) — never evidence, case files or
  reports; the user's profile path is replaced with `%USERPROFILE%`. Nothing is
  sent automatically.
- `docs/PILOT_KIT.md`: what to send a pilot (installer + SHA-256, sample
  outputs), the data rule, how to report problems, long analyses.
- `docs/KURAL_HATA_ORANLARI.md` + `benchmarks/rule_error_rates.py`: per rule,
  the attack recordings it fired on, how many of them it mapped to the
  recording's labelled tactic, and its false alarms on the clean systems.

### Added (desktop app)
- **Cancel** on the New Investigation page: the analysis stops at the next
  file (import) or rule (detection) and says it was cancelled; no report is
  written.
- Finer progress: the current file during import ("12/340 files — Security.evtx")
  and the current rule during detection, with the bar moving inside each stage.
- **User Guide** button on the Overview: the Turkish guide ships with the app as
  an offline HTML page with its screenshots (`dfir_reporter.guide`, rendered by
  the Windows build; from a source checkout it is rendered on first use).

### Added (initial access and collection)
- The two tactics the public attack corpora left at 0 % now have signals:
  a browser (Chrome, Edge, Firefox …) starting a shell or script host — a
  script opened from the download bar (T1189 / T1204.002; Chromium's native-
  messaging launches are skipped); a script, shortcut or program run straight
  from the Outlook attachment cache or an archive's temporary folder
  (T1566.001); risky file types downloaded with a browser — scripts, shortcuts,
  OneNote, HTA (MEDIUM), disk images (LOW) (T1566.002); password-protected
  archives, screen capture, clipboard reads, keyloggers (HIGH) and mailbox file
  copies (collection); searching files for passwords or key / vault files
  (T1552.001); one account authenticating over RDP to five or more systems
  within two minutes (RemoteConnectionManager 1149, T1078 / T1021.001).

### Fixed (ATT&CK catalog)
- 39 techniques the rules already emitted were missing from the ATT&CK
  catalog (e.g. Golden Ticket T1558.001, T1018, T1069.001, T1555.004): their
  findings had no tactic, so they were left out of intrusion chains and the
  tactic charts, and the report could not name them. All are in the catalog
  now, and a test fails if a rule emits a technique the catalog does not know.

### Added (new evidence sources)
- **PowerShell history** (PSReadLine `ConsoleHost_history.txt`): every typed
  command goes through the command, process, tool-inventory and ransomware
  rules (Defender switched off, Mimikatz, shadow copies deleted …). The file has
  no time per command: events carry its modified time, say so, and stay out of
  chain / campaign time windows and the discovery-burst rule. The owner is the
  LAST `\Users\<name>\AppData` of the path, not the analyst's own profile.
- **Linux auditd** (`audit.log`, raw or enriched): command lines of every
  `execve` (hex arguments decoded), SSH logins, sudo, users and group changes.
  New rule module `detections/linux_exec.py` — 12 narrow patterns: reverse
  shell, download-and-run, decode-and-run, history cleared, logs wiped / auditd
  stopped, cron and SSH-key persistence, start-up files, `ld.so.preload`,
  `/etc/shadow` read, SUID bit, crypto miners; also applied to sudo commands.
- **journald** (`journalctl -o json`) and the **macOS unified log** (`log show
  --style ndjson/json`): SSH, sudo and account records through the auth-log
  classifier; macOS Screen Sharing (VNC) password attacks as a new rule. Other
  records are counted as filtered. auditd / macOS logins are used only for hosts
  without an auth.log, so one login is never counted twice.
- **Windows Timeline** (WxTCmd `*_Activity.csv`): programs in use and when,
  execution evidence for the tool inventory.
- The report's scope list names `$UsnJrnl`, ShimCache and the new sources
  (they were missing from it).

### Security
- Pillow 12.2 (bundled in the Windows build up to 0.11.0) carried known
  image-decoder vulnerabilities; the floor is now `Pillow>=13.0`. A new CI job
  runs `pip-audit` over every installed dependency and fails on a known
  vulnerability.

## [0.11.0] — 2026-11-05 — detection rate, real-data checks, full code review

Highlights (details in the sections below):

- **156 detection rules** (65 in 0.10.0). On 571 recordings of two public EVTX
  attack corpora the share detected rose from 25 % to 81 % (right ATT&CK tactic
  9 % → 55 %), while false alarms on four clean Windows systems (3.2 M events)
  fell from 24 to 11, HIGH from 8 to 1 — `docs/TESPIT_ORANI.md`.
- **New evidence**: raw `.evtx` read without EvtxECmd, NTFS change journal
  ($UsnJrnl:$J), ShimCache, SRUM network / application usage.
- **Checked on real data**: real Windows 10 logs (DFIR Artifact Museum), a real
  intrusion (Stolen Szechuan Sauce), a real change journal and an eleven-host
  attack recording read end to end through the report.
- **Reports**: final, expert-witness and KVKK documents without draft wording;
  action steps for confirmed findings; evidence that was not (fully) read is
  listed in the Scope section; working hours judged in the machine's zone.
- **Word-by-word code review** of every module: EvtxECmd `RemoteHost`
  handling, partial conversions, M365 IPv6 addresses, incident-notification
  indicators, noPac and web-shell false positives, GUI messages in the chosen
  language, among others.

### Fixed (cloud parsers and legal drafts)
- M365 UAL: a bare IPv6 `ClientIP` (`2001:db8::5`) lost its last group when
  the port was stripped; only `[v6]:port` and `v4:port` carry a port now.
- CloudTrail: a record whose `sessionContext.sessionIssuer` is null no longer
  drops the record.
- The cyber-incident notification listed an account's own prior sign-in
  address (a country-hop finding's `not_indicators`) among the hostile IPs.
- The KVKK draft no longer asserts an "external" breach source; it says the
  origin (internal/external) is for the controller to confirm.
- The expert-report refusal is reported in the GUI language with the number
  of findings still awaiting a verdict.

### Fixed (rule review: Windows and web)
- noPac ticket rule (HIGH): a user's service ticket to a computer named like
  the user (user `ahmet`, laptop `AHMET`) was reported as the CVE-2021-42278
  chain. The spoofed name must now be a domain controller's (a host that logs
  4768 / 4769).
- Web shell rule (HIGH): `?c=category`, `?c=video_details` matched the shell
  parameter pattern because the value merely contained "cat" / "id" / "ls".
  The command must start the value (`?cmd=whoami`, `?c=cat /etc/passwd`).
- Autostart registry rule: one technique set was shared by every host's
  finding (a Run key on one host and an IFEO debugger on another gave both
  T1547.001 + T1546.012); techniques are now per host.
- DCOM remote-launch rule (10016) read only the English "Remote"; Turkish
  Windows writes "Uzak".
- Deleted archives in the Recycle Bin: one small zip was a MEDIUM finding.
  It is LOW context now; MEDIUM from three archives or 100 MB.

### Fixed (import notes and GlobalProtect)
- The evidence import notes told KAPE's own logs and the EZ tools' side tables
  (PECmd timeline copy, Amcache device/driver/program tables, SrumECmd's other
  tables, MFTECmd $Boot/$SDS/$I30, SBECmd messages) as "unrecognized" files.
  They are now a separate "companion output" note; the manifest reason and
  the CLI summary say so too. $LogFile stays an unread artifact.
- GlobalProtect `portal-prelogin` / `gateway-prelogin` and `-config` rows were
  counted as VPN logins (they succeed for anyone who reaches the portal).

### Fixed (GUI details)
- Timeline event counts follow the GUI locale (1,200 in English, 1.200 in
  Turkish) instead of always using the Turkish grouping.
- The Findings page's "needs review" filter no longer lists informational
  rows (automatically classified, no verdict pending).
- The SIEM export's default file name uses the sanitised case name like every
  other output.

### Added (evidence import notes)
- Files that were not (fully) read — unreadable, unrecognised, with damaged
  records dropped, or recognised but yielding no event — were only stored as
  English warnings in the case file; the GUI and the report never showed them.
  They are now written in the report language, shown on the New Investigation
  status line after the run (all of them in the tooltip) and listed in the
  report's Scope section under "Evidence Import Notes" (draft and final).

### Fixed (EvtxECmd logon sources)
- EvtxECmd renders `RemoteHost` as `WorkstationName (IpAddress)`; the parser
  kept that text as the event's source, so on real EvtxECmd output every logon
  source looked like a host name: the unusual-RDP rule never fired for public
  addresses, the legal documents' external-IP indicators missed them, and a
  console failure burst on the machine itself (`WS01 (-)`) was classed as a
  REMOTE brute-force candidate (HIGH) instead of a local observation (LOW).
  The source is now the structured address, else the address part of
  RemoteHost, else the workstation name; the RDP rule reads the structured
  fields first as the brute-force rules already did.

### Fixed (RDP source baseline)
- `rdp_logon: trusted_sources` compared the raw source text case-sensitively
  and, once any entry was given, reported placeholder sources too (`-`,
  `0.0.0.0`, loopback). Entries are now IPs, CIDR ranges or host names
  (case-insensitive, short name matches FQDN); placeholders are never
  reported; the bundled config and the user guide say what a baseline means
  (every source outside it, internal ones included, is reported).

### Changed (GUI error messages)
- A failed background job (analysis, final report, case load) now reports in
  the GUI's language: the final-gate and case-file errors were English or
  Turkish regardless of the chosen language. `CaseFileError` carries a key the
  GUI translates; `FinalGateNotMet` carries the pending count.

### Fixed (folder import)
- A raw `.evtx` next to an EvtxECmd conversion was skipped as a duplicate even
  when the conversion did not contain that log (a partial conversion). The
  conversion is read first and only the logs its `SourceFile` column names are
  skipped; a conversion without that column still covers every raw log.

### Fixed (working hours in the right time zone)
- The off-hours logon rule judged 08:00-18:00 in UTC (`timezone_offset: 0`),
  three hours off for a Turkish site. The bundled config now says `auto` (the
  analyst machine's zone; a number still overrides it), the finding text names
  the zone used ("08:00-18:00, UTC+03:00"), and the dashboard heat map and
  off-hours share use the same zone and hours instead of fixed UTC 08-18. The
  benchmarks pin the offset to 0 so published numbers stay comparable.
- README architecture box said 45 rules (there are 156).

### Changed (speed, charts, desktop app)
- Detection is faster than before the new rules despite 28 more of them (784k
  clean events: 42.5-43.1 s -> 32.9-38.3 s, same findings; attack corpus
  unchanged, recording by recording). A 4781 rule read fields before checking
  the event ID, the shadow-copy rule parsed every payload for a command line,
  and the new registry / hosts-file rules lacked the payload pre-check.
- Report charts count findings only, like the statistics table (the severity
  donut said "16 genuine findings" next to a table of 14; it now reads "14
  candidate findings", or "findings" in a final report). The attack-timeline
  chart groups findings closer together than a label is wide into one label
  (count, systems, time span) instead of stacking unreadable boxes, and starts
  at the suspicious event rather than a baseline sign-in.
- Expert-witness facts give the full time range of the events they list; the
  KVKK / incident drafts no longer end on a blank page.
- Desktop app: the findings table's MITRE column has a fixed width, so finding
  titles are no longer cut to ~20 characters.

### Fixed (final, expert-witness and KVKK documents)
- A confirmed Hayabusa / EDR alert or attack chain gets action steps (isolate,
  stop the process, reset the account; close the entry point) instead of its
  "verify the finding" recommendation; other verdicts keep the original.
- Final report: a finding the analyst CONFIRMED no longer says "analyst
  verification is required" in its description; the urgent action and the
  attack-flow narrative use confirmed wording when the initial-access finding is
  confirmed; a LIKELY finding's rationale says the analyst assessed it instead of
  "automatic rule match". The English draft narrative no longer states an
  unconfirmed brute force as fact (the Turkish one already hedged it).
- Expert-witness report: the internal "[derived from step verdicts]" mark is
  written in Turkish; each court question lists the findings on its topics
  (e-mail, unauthorised access, forwarding) instead of all of them; Prefetch /
  Amcache findings name their artifact and source id instead of a dash.
- KVKK and incident-notification drafts: the measures section lists the report's
  remediation measures instead of each finding's triage steps; the earliest
  suspicious time skips the baseline sign-in a country-hop finding compares with.
- Recommendations: a cloud-account measure (revoke sessions and tokens, remove
  attacker MFA methods / inbox rules / forwarding / OAuth consents, block legacy
  auth) when Microsoft 365 or Entra findings are present; the brute-force item no
  longer says "especially administrator".

### Fixed (report read-through of the sample case)
- The appendix severity table and the full chronological list now rate each
  event the same way (its own severity or that of the strongest finding it
  supports); before, one said 2 HIGH events and the other about 25.
- The statistics table's severity rows count findings only, so they add up to
  "included in the report"; chain summaries keep their own row.
- Channel coverage counts only event-log records; cloud, Prefetch and Amcache
  records were reported as "missing a channel".
- Indicator tables list every finding a value appears in (up to four, then a
  count), matching whole values only (203.0.113.7 is not 203.0.113.77).
- A milestone starts at the suspicious event, not at the baseline sign-in a
  country-hop finding compares it with.
- Chain figures name their system in the caption; long record-ID lists (M365 /
  Entra GUIDs) show four and the remaining count; no "(0 informational …)"
  note; the conclusion quotes the finding title.

### Added (discovery and vulnerable drivers)
- Local users / groups enumerated by a command-line tool (4798 / 4799 from net,
  PowerShell, WMIC; LOW).
- One account requesting service tickets for 15+ computers within 10 minutes
  (4769, BloodHound session collection; LOW).
- Domain password policy read over SAMR (4661 SAM_DOMAIN %%5392; LOW).
- 20+ directory objects read by one account within 2 minutes (4662; LOW).
- Anonymous logon carrying a real domain name (4624; LOW).
- Driver with a known kernel flaw loaded, or the innotek-signed VBoxDrv.sys that
  Turla Driver Loader uses (Sysmon 6; MEDIUM).
- Attack corpus 80% -> 81% detected, 54% -> 55% right tactic (7 more
  recordings, none lost; discovery 60% -> 78%); clean systems unchanged at 11.
  The corpus rate is no longer pushed further (see docs/TESPIT_ORANI.md).

### Added (remote access traces)
- RDP logon from the loopback address (4624 type 10 / 1149 from 127.0.0.1 or
  ::1): the session came through a tunnel (MEDIUM).
- Burst of RDP connections from one address, RdpCoreTS 131 (8 within 10 min,
  LOW).
- Remote DCOM launch refused (10016 'Remote'): MEDIUM for MMC20 / ShellWindows /
  ShellBrowserWindow / Office, LOW for any other object.
- WinRM 169: a user authenticated over WinRM (LOW).
- SQL Server 15281: a call to a disabled component such as xp_cmdshell refused
  (MEDIUM).
- Attack corpus 79% -> 80% detected, 53% -> 54% right tactic (7 more
  recordings, none lost; lateral movement 71% -> 77%); clean systems unchanged
  at 11.

### Added (code injection and credential-store access)
- Remote threads (Sysmon 8) from Windows shells, script hosts and proxy
  binaries (PowerShell, rundll32, w3wp, …) are reported (HIGH); clean systems
  show only csrss, winlogon and Defender doing this. A thread into a password
  manager (KeePass, Bitwarden, …) is HIGH with T1555.005.
- LSASS object access (4656 / 4663) by a Windows program that never reads it
  (script host, Task Manager's dump, rundll32) is no longer excused for living
  in System32.
- File-system transactions (4985) by a program outside Windows / Program Files:
  process doppelganging (MEDIUM).
- Tool inventory: KeeFarce / KeeThief, Frida; a tool seen only as the source of
  a Sysmon 10 / 8 event is named too.
- Attack corpus 77% -> 79% detected, 51% -> 53% right tactic (8 more
  recordings, none lost); clean systems unchanged at 11 (full re-run).

### Added (UAC bypass and privilege-escalation tools)
- Tool inventory: UACMe (Akagi / Fubuki), potato-style service-account
  escalation (RogueWinRM, JuicyPotato, PrintSpoofer, GodPotato, …), SharpRDP,
  Turla Driver Loader.
- Sysmon 1 process creations are also matched on the PE's original file name and
  publisher (UACMe, Mimikatz, Turla Driver Loader), so a renamed copy is named.
- Auto-elevating Windows tools fed a file from a temp folder: `wusa /extract`,
  `wusa` with a temp `.msu`, `pkgmgr /n:`, `dism /apply-unattend:`, `mmc` with a
  temp `.msc`, `makecab` of an `.exe.manifest`, `schtasks /create /xml` from temp
  (MEDIUM; an Inno Setup installer's own task is skipped).
- Attack corpus 75% -> 77% detected, 49% -> 51% right tactic (12 more
  recordings, none lost; privilege escalation 68% -> 80%); clean systems
  unchanged at 11.

### Added (persistence, DNS and account signals the corpus missed)
- A security package loaded into LSA that is not Windows' own or comes from
  outside System32, 4622 (custom SSP, MEDIUM).
- DNS server: wildcard record created (515, MEDIUM), zone transfer refused (6004,
  LOW), logging / DNSSEC setting changed (541, LOW); a ServerLevelPluginDll
  setting write joins the plugin-DLL finding (HIGH).
- Shim that loads or redirects code, or any shim on an accessibility program
  (MEDIUM); Winsock LSP installed (LOW); IEAK PendingGPOs entry (MEDIUM).
- Defender service or driver set to disabled, Sysmon 13 Start = 4 (MEDIUM).
- Proxy server set (5600), hosts file written, BitLocker encryption started,
  RDP refused despite a valid password (4825), special-group logon / table
  change (4964 / 4908), domain policy changed by a user (4739): LOW context;
  Credential Manager backed up (5376, MEDIUM).
- Attack corpus 73% -> 75% detected, 48% -> 49% right tactic (14 more
  recordings, none lost); clean systems unchanged at 11.

### Added (Windows events the corpus missed)
- Suspicious BITS jobs: created by bitsadmin, PowerShell (`BITS Transfer`), a
  script host or a program that never uses BITS, or copying a local file (MEDIUM).
- Firewall rule added by a user through PowerShell / netsh (LOW); an installer's
  allow rule for its own program under Program Files is skipped.
- DNS server plugin DLL loaded or failed to load, 770 / 150 (HIGH).
- Event log service crashed, stopped outside a shutdown, or disabled (MEDIUM).
- File share created (5142, Sysmon 13) or given write access (5143): LOW; MEDIUM
  for a hidden `$` share or write access for Everyone / Users.
- OpenSSH server installed / started / listening and WSL enabled (LOW).
- SQL Server started in single-user or minimal mode (MEDIUM).
- Kerberos: a ticket for `HOST$` issued to an account named `HOST` (noPac, HIGH);
  a lower-case realm next to the upper-case one on the same DC (golden ticket,
  MEDIUM).
- DnsAdmins, the Exchange permission groups and Key Admins count as privileged
  groups; *password never expires* is reported as LOW context.
- Attack corpus 68% -> 73% detected, 45% -> 48% right tactic (26 more
  recordings detected, none lost); clean systems 10 -> 11 false alarms (a share
  really created on the clean domain controller, LOW).

### Changed
- Corpus fixture `neg_share` is now the positive `share_5142`.
- Second `detect_ad_acl_change` renamed `detect_ad_object_acl_change` (both
  rules always ran; only the name clashed).

### Added (Active Directory changes the corpus missed)
- A computer account created with `SeMachineAccountPrivilege`: an ordinary user
  using the machine-account quota, the first step of noPac / RBCD (MEDIUM).
- An SPN set on a computer account by a user rather than the computer (LOW).
- An account renamed to an admin-like name its old name did not have (MEDIUM).
- Many different SAM groups / users opened by one account within two minutes:
  RID brute force, BloodHound / CME enumeration (LOW; 10 objects, machine
  accounts and SYSTEM not counted).
- An OU, GPO, user, group or computer's permissions rewritten (5136
  nTSecurityDescriptor): LOW; MEDIUM when a computer account made the change
  or the object got a new owner. The DC's own SYSTEM is skipped.
- A right definition under CN=Extended-Rights edited (MEDIUM).
- Attack corpus 67% -> 68% detected, 43% -> 45% right tactic (9 more
  recordings detected, none lost); clean systems unchanged at 10.

### Fixed (SAM initialisation on a domain controller)
On the clean Windows Server 2022 DC, lsass created the whole SAM tree, root
key `HKLM\SAM\SAM` first, in one millisecond, and wrote the Administrators
entry with it. That raised "Local Administrators membership changed". An
lsass write to that entry within a second of lsass creating the SAM root key
is the database being initialised. Times are compared on Sysmon's `UtcTime`
(when it happened), not the logged time, which can be seconds later. A later
write by lsass, a write by any other program, or one with no root-key creation
still raises it.

Looked at and kept, because nothing in the event tells them apart from an
attack:
- Spotify, installed in AppData, writing a Run key that points to itself (how
  malware persists);
- `rundll32` as SYSTEM connecting to an internet address on 443 (a beacon's
  shape).

Clean systems 11 -> 10 false alarms; both servers now at 0. Attack corpus
unchanged.

### Fixed (service installs on clean systems)
- Security 4697 events name the service binary `ServiceFileName`; it was never
  read, so every 4697 service had no path. The timeline, the routine check
  and the IOC list read it now.
- Windows' per-user service copies made at each logon (`CDPUserSvc_340dbd` …:
  type flag 0x80, `<template>_<hex>`, run by `svchost -k <group>` or the
  template's own System32 binary) are routine. Defender's on-the-fly driver
  (`MpKsl…`) was already routine once its path could be read.
- A user folder given to a Program Files service as an *argument* (Zoom's
  `-user_path "C:\Users\…\AppData\Roaming\Zoom"`) is data, not a reason to
  report it. A program or script under a user or temp folder (as the binary or
  as an argument) still is.
- Kept as a finding: a third-party binary placed in System32 (Dropbox's
  `DbxSvc.exe`), the same shape as a real intrusion's `coreupdater.exe`.
- Clean systems 12 -> 11 false alarms (Windows Server 2022: 0); attack
  corpus unchanged.

### Fixed (the first user of a fresh Windows install)
The clean Windows 10 and 11 installs in evtx-baseline reported "New account
added to a privileged group" (HIGH) for the machine's first user (the same
finding appeared on the DFIR Artifact Museum sets). Windows setup (OOBE) does this: SYSTEM creates the
temporary `defaultuser0`, then the first user with the very next RID, and adds
it to Administrators. When every account of the finding is that setup user (or
`defaultuser0`), it is informational and says why. These stay HIGH:
- an account a person created (subject not SYSTEM);
- a later SYSTEM-made admin (not the RID right after `defaultuser0`);
- no `defaultuser0` on the host;
- a SID from another machine's domain;
- a second admin created next to setup's.

The bundled Sigma "user created" rule skips Windows' own `WDAGUtilityAccount`
(created by SYSTEM with the reserved RID 504). On the clean baseline, HIGH
false alarms went from 3 to 1; the one left is a real log clear by the person
who built the baseline.

### Fixed (checked on real Windows 10 logs: DFIR Artifact Museum)
Three Windows 10 event-log sets from the DFIR Artifact Museum (one ordinary
system, one insider case, one APT case) went through the tool. Three false
alarms from the first two are fixed:
- an RDP logon whose source address is 0.0.0.0, `::`, loopback or link-local
  (Windows recorded no source) is not "RDP from an unusual source";
- Windows' own print services (`svchost.exe -k print`) are routine service
  installs; other svchost groups (`-k netsvcs`) still are not;
- the Chocolatey package manager's install bootstrap, `install.ps1` and its
  helper scripts are an informational finding with the reason given. This needs
  only the keywords those scripts carry, every web address on chocolatey.org (or
  a link in their comments), and a Chocolatey download or a script from
  Chocolatey's helper folder. The same one-liner from another site, a lookalike
  host, an added download or another keyword stays HIGH.
- A Sigma finding whose events a built-in rule has entirely explained as
  legitimate is folded into that informational finding instead of raising the
  same events again at HIGH.

### Fixed (checked on a real intrusion: Stolen Szechuan Sauce)
The event logs of the compromised domain controller of the public "Stolen
Szechuan Sauce" case (DFIR Artifact Museum, MIT) went through the whole pipeline
and report. The attack is found: the RDP brute force (95 failures in 21 s from a
workstation named `kali`, then Administrator logs on), Meterpreter's `getsystem`
(`cmd /c echo … > \.\pipe\…` services), the malware service
`C:\Windows\System32\coreupdater.exe`, RDP from 194.61.24.102. The same logs also
hold the server's promotion to domain controller, which raised four false
findings, now fixed:
- changes made by ANONYMOUS LOGON (S-1-5-7) — AD installation seeding the
  built-in groups and the new DC's own account flags — are not privileged-group
  or weakened-account findings; the Sigma "user created" rule skips them too
  (`krbtgt` no longer appears as a user indicator);
- the replication SPN / server object of a computer that itself issues Kerberos
  tickets (4768, logged only by DCs) is the promotion, not DCShadow;
- Windows' own role services (ismserv, DFSR, ntfrs, DNS, ADWS …) are routine
  service installs.
- Indicators: non-routine service installs feed the IOC list again (it now
  carries `coreupdater.exe`); routine ones are informational and never do.
- Found while doing this: a helper placed under the `@rule` decorator displaced
  the privileged-group rule from the registry (caught by the attack-corpus
  measurement, not by the unit tests); a test now checks every registered rule.

### Fixed (checked on a real change journal)
- A real `$J` (DFIR Artifact Museum "Stolen Szechuan Sauce" DC, MFTECmd, MIT) went
  through the tool: 82,113 rows -> 15,976 events in 0.9 s, nothing lost — and two
  HIGH "mass file encryption" findings that were Windows itself: 371 .NET
  native-image sidecars (`*.ni.dll.aux`) and PowerShell module files (`*.cdxml`)
  written during updates / a role install. Windows component extensions are now
  "common", and files under Windows, Program Files and `ProgramData\Microsoft`
  (which ransomware skips so the system still boots) do not count. An excerpt is a
  regression test (`tests/data/usnjrnl`).
- That MFTECmd version writes no `ParentPath` column for `$J`; paths fall back to
  the parent entry number (documented).

### Added (ShimCache; routing audit)
- **ShimCache / AppCompatCache** (AppCompatCacheParser `--csv`,
  `parsers/shimcache_parser.py`): every entry says that its time is the file's
  last modification, not when it ran, and that on Windows 10 / 11 it shows
  presence, not execution (executed only where the Win 7 / 8 flag says so).
  Feeds the attack-tool inventory and the suspicious-location presence finding
  (with its own wording, not Amcache's).
- Routing audit against the CSV column classes in the Eric Zimmerman tools'
  source: MFTECmd's `$LogFile` output was, like `$J`, sent to the `$MFT` parser
  and produced nothing without a word — it is now reported as unrecognised.
  `$I30`, `$Boot`, `$SDS`, WxTCmd and the older Amcache tables were already
  reported as unrecognised.
- Safety net: a recognised file whose every row is skipped is named in the
  warnings (desktop app) and the `import-kape` summary — "recognised as X, but
  none of its N rows produced an event".

### Added (NTFS change journal)
- **`$UsnJrnl:$J`** (MFTECmd `--csv` of a `$J` file, `parsers/usn_parser.py`). Such a
  CSV used to be routed to the `$MFT` parser (it also has `EntryNumber`), which
  found none of its timestamp columns and returned **no events without an
  error**. Now one event per file and operation — created, deleted, renamed —
  is kept; data writes and the repeated records of one operation are counted as
  `rows_filtered`, not as lost rows. Columns checked against MFTECmd's
  `JEntryOut`.
- The ransomware rule also reads the journal: many files renamed to one uncommon
  extension (the in-place encryption pattern) are caught even without the $MFT.
- New rule (T1070.004): a burst of deleted Prefetch files (20 in 10 minutes) or
  an event-log file deleted from `winevt\Logs`.
- Evidence coverage counts the journal as the file-system timeline
  ("$MFT / $UsnJrnl").

### Added (raw event logs without EvtxECmd)
- **`.evtx` files are read directly** (`parsers/evtx_native.py`, the `evtx`
  library — Rust core, MIT / Apache-2.0, offline; now a dependency). Drop the
  logs from `winevt\Logs` into a folder and analyse it: no Eric Zimmerman tool
  needed. Each record goes through the same row mapping as an EvtxECmd CSV, so
  the rules see the same events (the 571-recording attack measurement was taken
  this way).
- Damage is reported, not silent: the library drops a chunk it cannot read and
  returns nothing for a file cut off mid-chunk without an error, so the header
  and size are checked and every unreadable record / incomplete chunk is
  counted as `malformed_lines` and named in the warnings and the manifest.
- Folder import (`import-kape`, GUI): a raw log that sits next to its EvtxECmd
  conversion is recorded as a duplicate of it, not read twice.
- Raw collections (Velociraptor / KAPE): without EvtxECmd the event logs are
  read natively instead of failing the run; the report's tool list says so.
  PECmd / AmcacheParser are still needed for Prefetch / Amcache.
- `docs/KULLANIM_KILAVUZU.md` brought up to date: direct `.evtx` reading, the
  overview cards (briefing, heat map, evidence coverage, memory warning), the
  attack map, blind spots, IOC rules, informational service installs, the
  measured detection / false-alarm rates and new troubleshooting rows (damaged
  files, report quarantined by antivirus). A broken `E:\rapor` path in the
  `hunt` example is fixed.

### Added (SRUM)
- SRUM (`SrumECmd` `*_NetworkUsages_Output.csv` / `*_AppResourceUseInfo_Output.csv`):
  event descriptions now show readable sizes (sent / received, disk read /
  written), the user name **with its SID** and the interface type.
- `detections/srum.py` replaces the old SRUM upload rule, which summed every
  application (browsers included) over the whole 30-60 day SRUM window. Now:
  a program **outside Windows / Program Files** that sent at least
  `srum.exfil_min_mb` (default 500) within any 24 hours (T1048; HIGH from
  Temp / Downloads / Public …); browsers, OneDrive, Teams, Zoom, Outlook and
  similar AppData installs, service names and Store apps never fire. Known
  transfer tools (rclone, MEGAsync, WinSCP …) fire anywhere from a tenth of the
  threshold, HIGH (cloud sync T1567.002, SFTP / FTP T1048).
- SRUM is on the evidence-coverage checklist: a Windows case without it gets a
  "Kör Noktalar" line (which program sent how much data cannot be seen), and the
  report's evidence-source line names it when imported.

### Added (more behaviour signals)
- rundll32 loading a DLL / Control Panel item from a user-writable folder
  (ProgramData, Temp, Downloads, Public, profiles, 8.3 names such as
  `c:\\progra~3`); a program in a temp / user folder started by PowerShell, a
  script host or Office (DISM's own `Temp\\<GUID>\\dismhost.exe` excluded);
  `wscript` / `cscript` running an encoded script (`/e:jscript.encode`).
  Attack corpora **67 % detected / 43 % right tactic**; execution 77 → 81 %.
- Native event-log reading measured: 212 MB Sysmon log in 6.6 s (~26,000
  events/s) against 39.7 s for EvtxECmd conversion + CSV parsing
  (`PERFORMANCE.md`). README / known limitations updated for `.evtx` input.

### Fixed (bundled Sigma rules on clean systems)
- "Run Key Set to a Script Host or User-Writable Path" skips RunOnce entries
  that only remove an installer's leftovers (`cmd.exe /q /c rmdir|del …`, e.g.
  OneDrive's "Uninstall <version>"), like the built-in autostart rule already did.
- "System Audit Policy Changed" (4719) skips changes made by the computer
  account (Group Policy, DC promotion: 18 events on the clean domain
  controller). A person changing the policy is still reported, and
  `auditpol /clear` / `/set … disable` stay covered on the command line; a change
  made directly as SYSTEM by an intruder is no longer reported through 4719.
- Clean systems 18 → 15 false alarms (HIGH 3); attack corpora unchanged.

### Fixed (account findings on a fresh install)
- Windows' temporary set-up account (`defaultuser0`, and the rest of the
  `benign_account_names` list) being added to Administrators no longer makes an
  account-creation finding "privileged" by itself; the first real user's own
  admin membership still does.

### Added (behaviour and discovery signals)
- `detections/behavior.py`, from the 216 recordings the attack corpora still
  missed: access from unbacked memory (Sysmon 10 call trace starting in
  `UNKNOWN(`; JIT runtimes whose trace starts in ntdll do not count), a program
  run from a shadow copy, `cmstp` with an INF / INI, a process started by the
  auto-elevating CMSTPLUA / ColorDataProxy COM classes, RDP to a loopback
  address (tunnel), a script host on a reverse / bind shell port, WMI
  subscriptions in Sysmon 19-21, the `svcctl` / `atsvc` pipe opened from another
  machine, bulk access to `C$` / `ADMIN$` (`share_bulk_min_files`, 200 paths in
  10 minutes). Each has a firing case and a look-alike in the tests.
- Discovery as LOW context, never an alarm on its own: single `net user|group
  /domain`, `net accounts`, `net view|share`, `whoami /all`, firewall / audit
  policy queries, and the local Administrators group read over the network
  (4799 without a calling process — SharpHound style). Discovery 45 → 52 %
  detected, right tactic 12 → 32 %.
- Attack corpora: **65 % detected / 42 % right tactic** (was 62 % / 39 %); clean
  systems: 22 → 18 false alarms (HIGH 6 → 3), see the fixes below.

### Added (measured detection rate)
- `benchmarks/attack_corpus_rate.py` + `docs/TESPIT_ORANI.md`: detection rate on
  571 recordings of two public EVTX attack corpora, per ATT&CK tactic (read in
  memory, no text copies). Baseline 25 % detected / 9 % right tactic.
- `detections/sysmon.py`: 8 rules for the gaps it showed — LSASS dump file
  (Sysmon 11), LSASS read-access request (4656/4663), WDigest clear-text
  enabled, LSA package change, DSRM password change (4794), remote thread
  (Sysmon 8), autostart value pointing at a script host / user folder, Defender
  switched off in the registry. Now 27 % / 11 % (credential access 31 → 40 %).
- 36 further narrow rules (about 80 signatures) for the remaining gaps — `detections/privesc.py`
  (UAC bypass, shell from a system / server process, named-pipe impersonation,
  DLL side-loading, accessibility binary replaced, printer driver folder),
  `adobjects.py` (weakened account flags, SID History, delegation, AdminSDHolder /
  domain-root ACL, DCSync, DCShadow, `$` user accounts, Guest, trusts, sensitive
  rights, insecure boot), `commands.py` (tooling switched off, service created,
  WMI subscription, obfuscated PowerShell, Kerberoasting, SQL Server abuse,
  signed-binary proxy execution, Kerberos / SSH / SQL guessing bursts, AS-REP
  roasting), `winevents.py` (LSASS SilentProcessExit, NTDS.dit copy, time
  change, firewall, Defender exclusion, Sysmon unloaded, ADCS) and more Sysmon
  registry rules (COM hijack, SAM tampering, weakened settings, service path,
  LSASS extensions). Positive and look-alike tests for each
  (`tests/test_attack_gap_rules.py`). Attack corpora now **62 % detected / 39 %
  right tactic** (was 25 % / 9 %).
- `benchmarks/benign_baseline_rate.py`: **false alarms** on 4 clean Windows
  systems (NextronSystems/evtx-baseline, 3.2 M events, Sysmon included). The new
  rules first raised 22 extra false alarms there; each was narrowed (Store-app
  firewall rules, Windows' own Defender sensor switch, driver staging folder,
  Office log channels, DC promotion, MRT, installer RunOnce / `sc create`,
  service arguments) without losing a single attack detection. Clean systems:
  24 → 24 false alarms (HIGH 8 → 6) while detection rose 25 → 62 %. Documented in `docs/TESPIT_ORANI.md`.

### Fixed (detections)
- Localised Windows: SYSTEM, LOCAL SERVICE, NETWORK SERVICE and ANONYMOUS
  LOGON in Turkish, French, German, Spanish / Portuguese / Italian and Russian
  (`SİSTEM`, `YEREL HİZMET`, `Système` …), and the `DOMAIN\name` form Sysmon
  writes (`NT AUTHORITY\SYSTEM`), are recognised as system accounts — they no
  longer reach the IOC user list. The msiexec revocation filter of the LOLBin
  Sigma rule matches the localised SYSTEM names too (the clean Windows 11
  baseline is a French install).
- Google's Omaha update client (Dropbox / Google / Brave updaters in
  `Temp\GUMxxxx.tmp\…Update.exe`) opening LSASS with query rights while
  installing is an informational observation with its reason, not a HIGH
  credential-dumping finding; any other program there, or more access rights,
  stays HIGH.
- The desktop app's texts say that event logs are read directly and that the EZ
  tools are only needed for Prefetch / Amcache.
- "Suspicious PowerShell" (HIGH) matched the `-enc` keyword inside `-Encoding`
  (an Office script's `Out-File … -Encoding`): a keyword that ends in a letter
  now has to end there; `-encodedcommand` is listed on its own.
- The bundled Sigma rule "Signed Windows Binary Opened a Network Connection"
  skips the Windows Installer service (SYSTEM) checking signature revocation
  over HTTP port 80 — every clean install does it.
- An updater run by Sysmon itself (`C:\Windows\Sysmon64.exe`) reading LSASS, and a
  remote thread from an already-exited ("<unknown process>") source, no longer
  raise HIGH LSASS findings on a clean domain controller.
- The bundled Sigma rule "Run Key Set to a Script Host or User-Writable Path"
  skips WiX installers resuming from their package cache.
- Registry rules pre-check the raw payload text before parsing it, and reuse
  one parse for several fields of an event: the new rules add no measurable
  detection time (242 k events: 13.5 s before, 14.6 s with the 36 new rules).
- Service installs: routine ones (a program under Program Files, a driver under
  `System32\drivers`, Defender / Sysmon at their own paths, a service on the
  `benign_service_patterns` list in an expected folder — and no shell, script
  host, UNC / user / temp path) go to one informational finding instead of
  keeping every install on the host a MEDIUM finding (a clean Windows 10
  client: 24 → 4 service events left; clean systems 24 → 22 false alarms).

### Fixed (report, from an end-to-end run on a multi-host attack set)
The 11 "full APT attack steps" recordings of EVTX-to-MITRE-Attack (4 hosts:
PsExec / WMIexec / ATexec, DCShadow, sAMAccountName spoofing, DonPAPI,
PrintNightmare) were taken through the whole pipeline and the report read line
by line (in memory: attack text on disk is quarantined by antivirus).
- A chain / campaign summary is no longer classified by its steps' techniques:
  a CRITICAL chain containing a MEDIUM service install made the milestone table
  show a "Critical" service install and the attack flow narrate it twice.
- "Account created and added to a group" (narrative, incident type, confidence
  rationale) now needs a group-add event; a computer-account rename (T1098),
  SID-history write or bare account creation was narrated as one.
- Findings outside the classic rule families (remote execution, directory
  attacks, credential theft …) are named by their attack stage in the incident
  type, the attack flow, the milestone table (was one "Other significant event"
  row for 9 findings) and the timeline labels, and get stage-specific
  recommendations (lateral movement, privilege escalation, credential access,
  defense evasion); urgent recommendations come first.
- The raw remote-logon context sentence ("not verified as lateral movement") is
  left out when the report does hold a lateral-movement finding.
- IOCs: XML namespace URLs of event payloads
  (`http://manifests.microsoft.com/win/2004/08/windows/eventlog`) and Windows'
  own programs in their own folder (`C:\Windows\System32\cmd.exe` …) are no
  longer listed as indicators.
- The appendix chronological list includes the evidence of every genuine
  finding at the finding's severity (an Impacket 4688 was missing: process
  creation alone is LOW).
- 23 more Security event IDs (directory, share, Kerberos, rename, DSRM, ADCS …)
  and the Sysmon events (only inside the Sysmon channel) have names instead of
  "Other".

### Fixed (damaged and unusual input files)
New `tests/test_parser_robustness.py` feeds every supported source (41
fixtures: EZ tools, Hayabusa/Chainsaw, M365/Entra, CloudTrail/Azure/Google
Workspace, EDR, firewalls, proxy, IIS/SQL, syslog, Zeek) through truncated,
empty, re-encoded, re-delimited, quoted, huge and binary variants. 275 of its
741 cases failed before these fixes, and 2 hung:
- **UTF-16 files** (PowerShell `Out-File`, Excel "Unicode text", with or without
  a BOM) were read as cp1252 with NULs: 0 events, or "unrecognized", for every
  CSV and EvtxECmd JSON source. UTF-16 is now detected.
- **Turkish cp1254 exports** were decoded as cp1252, so "Ş İ ğ ş ı" became
  "Þ Ý ð þ ý" in user names and paths. cp1254 is now tried before cp1252. The
  direct `analyze` path also failed to route such a CSV: its header reader was
  fixed to UTF-8.
- A UTF-8 letter split by the 64 KiB encoding-sniff window demoted the whole
  file to a legacy code page. Sniffing is now incremental.
- One byte that is not valid in the detected encoding, after the sniffed
  window, aborted the whole CSV (UnicodeDecodeError). It is now replaced with
  U+FFFD and a warning is logged.
- **Semicolon / TAB / pipe CSVs**: every row landed in one column and was
  skipped (TAB and pipe even through the import pipeline). The separator is
  now sniffed from the header in `parse_csv`, `dispatch` and `ingest`.
- **A stray quote** in one CSV field swallowed the rest of the file into one
  field, and those records were not even counted. The lenient re-read now drops
  only the damaged line and recovers every record after it.
- **Truncated JSON documents** (an interrupted CloudTrail `{"Records": [...`,
  an EvtxECmd / Hayabusa / Azure JSON array cut mid-record) gave 0 records
  (CloudTrail even became "unrecognized"). Every complete record before the
  cut is now kept.
- **Broken JSON Lines lines** were dropped without being counted. JSON parsers
  (incl. EvtxECmd JSON and Zeek JSON) now report them as `malformed_lines`.
- FortiGate / Sophos: a long line without `=` (corruption, binary data) took
  quadratic time in the key=value regex; a 1 MB line stalled the analysis for
  about an hour.
- Zeek: a cut-off `#separator \x` header raised out of the parser.
- IIS: the `#Software`/`#Fields` directive lines were counted as skipped rows,
  so every healthy IIS log reported data loss.
- The csv module's 128 KiB field limit stopped the record scan (and with it the
  dropped-line accounting) at the first long PowerShell / AuditData field.
- The GUI/service run and `import-kape` now name each imported file that lost
  malformed records. Previously only errored and unrecognized files were shown.

### Fixed (report review)
- A CSV cut off inside a quoted field (an interrupted EvtxECmd run, a truncated
  copy) no longer loses the whole file: it is re-read leniently, every complete
  record is kept and only the cut-off final one is dropped (logged).
- The narrative's "initial access" is now the EARLIEST detectable access in
  time (it picked whichever brute-force finding sorted first, contradicting the
  milestones table).
- Chain / campaign summaries no longer feed the IOC tables or the ATT&CK
  mapping: they carried the events and techniques of a step the analyst had
  rejected as a false positive (its IP, account and T1021.001 leaked in). A
  chain card now names any rejected step. The ATT&CK table also follows the
  report body (a FINAL leaves unreviewed findings out).
- Mailboxes and cloud application names ("Microsoft Teams") are no longer
  listed as file indicators.
- Country-hop findings (Entra ID, VPN) no longer put the account's own prior
  sign-in address on the IOC list — it would have blocked the employee. The
  address stays in the evidence as context (new `Finding.not_indicators`,
  saved in case files); another finding can still list it.
- Hayabusa channel abbreviations ("Sec") are shown as full channel names.
- The internal "[derived from step verdicts]" marker is shown as a localized
  note; the conclusion counts findings like the statistics table (no chain
  summaries); the risk methodology states the CRITICAL base / band; "Olayla
  İlgili" heading typo.

### Added
- **Activity heatmap on the Overview dashboard**: events by weekday × hour (UTC) as an
  animated heat grid. Working hours (Mon–Fri 08–18) are framed, hours holding finding
  evidence get a red ring, hovering a cell shows its count, and a caption gives the
  share of finding evidence that falls off-hours.
- **Attack map on the Attack Story page**: public IPs and domains from the
  findings (left) are wired to the systems they were seen with (right), and
  remote-logon / admin-share moves between systems arc as directed arrows.
  Lines draw themselves, then sparks keep running along them; hovering names a
  node. Only the 10 most severe outside indicators are drawn, and for findings
  with very many events the first 1,000 are scanned (the caption says so).
- **Executive briefing on the Overview page**: the report's "at a glance" facts
  appear as tiles one after another (the overall risk tinted with its
  severity), then the executive narrative types itself out — the same words
  the report prints, with the draft qualifier while findings are unreviewed.
- **Evidence coverage card on the Overview page**: ten key Windows sources
  (Security, System, Sysmon, PowerShell, Defender logs; Prefetch, Amcache,
  $MFT, Registry, user-activity artifacts) are checked; a scan beam sweeps the
  grid and each source lights up with its event / system counts, or — when
  missing — the blind spot it leaves ("logons cannot be seen"), so "nothing
  found" is not mistaken for "did not happen". Other sources are listed with
  their counts. The report's scope section gains the same **Blind Spots** list
  (shared wording in `coverage.py`).
- **Large-case memory warning** in the desktop app: before an analysis starts,
  the evidence size is multiplied by the measured peak factor (~2.5×) and
  compared with the free RAM; when it would not fit, the analyst can cancel or
  start anyway. Memory images, swap, disk images and archives are not counted.
- **"Search earlier cases" in the desktop app** (Reports page): this case's
  public IPs, file hashes and domains — or an IOC file — are searched across
  the recent cases or a chosen folder on the worker thread; a radar sweeps
  while scanning and shows one blip per case (cases with hits glow red), with
  a results table and CSV / JSON export.

## [0.10.0] — 2026-10-31 — timeline explorer, PDF, cross-case hunt, speed

### Changed
- **CSV parsing ~30% faster** (EvtxECmd 100k rows: ~10 s → ~7 s), byte-identical
  events: rows are built from column lists instead of pandas' per-cell boxing,
  payload field names are normalized once, bare EventData pairs skip the
  generic walk.
- **Sigma ~11× faster:** each event is tried only against the rules that can
  match its Event ID (from the logsource category and the EventID of a
  conjunctive condition) — 100k events: 23 s → 2 s, identical findings.
- The "rule may be inert" warning only fires when the rule had applicable
  events (right Event ID) and a field still never resolved.

### Added
- **Cross-case IOC hunt** (`dfir-reporter hunt --ioc FILE --cases DIR [--out
  hits.csv|.json]`): searches every saved `.dfircase` for indicators (plain
  list, STIX, MISP) — hit count, systems and first / last seen per case;
  unreadable case files are listed, never skipped silently.
- **PDF copy of the report** (`--pdf`, GUI "Save as PDF"): Microsoft Word renders
  it after the field refresh, so it matches the DOCX exactly; the copy is in the
  audit log. Without Word the DOCX is kept and the reason is shown.
- **Timeline explorer page:** every event of the case in a virtualised table
  (smooth at a million rows) with debounced search, system / source filters and
  "finding evidence only"; an activity strip of the filtered events with the
  evidence slices highlighted; tinted evidence rows open their finding on
  double-click.
- **Animated theme and language switches:** the window cross-fades from the
  old look to the new one instead of snapping.
- **Hayabusa `json-timeline`** (JSON array, `-L` JSONL, or the default
  concatenated pretty-printed objects) and **Chainsaw `hunt`** output
  (`--json` / `--jsonl` with the matched EVTX document, or `--csv`). Chainsaw
  alerts become findings like Hayabusa's (engine `chainsaw`) and fold into a
  built-in finding on the same event record.
- JSON reader accepts concatenated JSON objects.

## [0.9.0] — 2026-10-31 — Sigma pack, splash, report consistency

### Added
- **Sigma rule pack:** 15 new original rules (18 bundled) — Kerberoasting,
  DCSync, ADMIN$ service writes, audit-policy change, explicit-credential
  logons, Defender tampering, AMSI bypass, Mimikatz script blocks, wevtutil
  clear, net user /add, Startup / Run-key persistence, LOLBin connections,
  tunnel DNS queries, RMM services; each tested positive and negative.
- **Sigma engine:** Sysmon categories (network_connection, file_event,
  registry_*, dns_query, process_access …) and Sysmon-name aliases so
  `process_creation` rules also match Security 4688 — before, rules using
  `Image` / `ParentImage` silently never matched 4688 events.
- **Findings table:** click a column header to sort (again to reverse);
  intrusion-chain / campaign summaries are marked ◆ and set in italics.
- **Animated start-up splash:** the shield logo draws itself over a drifting
  network while the app warms up, then cross-fades into the main window
  (`DFIR_NO_SPLASH=1` skips it).
- **Report finding cards:** a severity-coloured spine down each card and a
  tinted summary line; the text and its order are unchanged.

### Fixed
- Report counts no longer treat intrusion-chain / campaign summaries as
  findings (cover, at-a-glance box and statistics now agree; summaries get
  their own row), and the executive summary no longer calls remote logons
  "not a verified finding" right before naming the campaign they form.

## [0.8.0] — 2026-10-31 — dashboard, finding review, report cover

### Added
- **Report cover:** a hero banner — case name, report type, DRAFT / FINAL pill,
  an overall-risk gauge (automatic; labelled as needing analyst review in a
  draft) and the key figures. The case name and title stay as text below it.

### Fixed
- The analyst-statement box no longer splits across a page break.
- **Finding review dialog:** an animated evidence timeline (supporting events
  on a time axis, coloured by source, hover for details), a table of the first
  events, ATT&CK technique chips with names, and the intrusion-chain step the
  finding belongs to. The evidence scrolls; the verdict controls stay in view
  (fits 768-pixel screens).
- **Animated case dashboard** on the Overview page: counting stat tiles, a
  severity donut that sweeps open, event activity over the case span with the
  slices holding finding evidence highlighted, and the ATT&CK stages seen. The
  supported-sources card now lists all ~25 source families.

## [0.7.0] — 2026-10-31 — attack story, campaign, incident notification

### Added
- **Attack Story** (visual): the report's executive summary draws the campaign
  as a line of systems with hop arrows and each intrusion chain as a "metro
  map" (tactic lanes, time order, severity-coloured numbered stations). The
  desktop app gets an animated **Attack Story** page — the chain draws itself
  station by station, hops spark along the campaign line, a station opens the
  finding for triage.
- **Gamified triage:** the Findings page shows an animated progress ring and
  milestone badges (first verdict, halfway, criticals reviewed, story verified,
  ready for final). Chain / campaign summaries no longer count as findings to
  review (their verdict is derived).
- **Cross-host campaign:** hosts with genuine findings that are linked by remote
  logons (4624 type 3 / 10) or ShellBags admin-share access become one finding
  listing the systems in order of first activity ("WS07 -> FS01 -> DC01") and
  the hops; HIGH, CRITICAL from three systems. Verdict derived like a chain.
- **Cyber-incident notification draft** (`--incident-notification`, GUI button):
  Turkish working draft for the institution's SOME to notify USOM / the sectoral
  SOME / regulator — incident type, timeline, affected systems, chain /
  campaign, indicators (external IPs, domains, hashes, tools, accounts), ATT&CK
  techniques, measures; institution-only facts left as `[DOLDURULACAK]`.
- The **executive summary** now names the campaign (or the most severe chain)
  in one sentence.

## [0.6.0] — 2026-10-30 — intrusion chain, tool inventory, 5M events

### Added
- **Multi-stage intrusion chain:** after all rules, the genuine findings of each
  host are laid on the ATT&CK kill chain; when at least 3 distinct tactics fall
  inside 72 h (configurable, `intrusion_chain`) one storyline finding lists the
  steps in order — HIGH, CRITICAL with 4+ tactics or exfiltration / impact. The
  step findings stay as they are; the chain takes its verdict from theirs
  (all confirmed -> confirmed, two or more still final -> likely), so it needs
  no separate review and never blocks a FINAL on its own.
- **Attack-tool inventory across artifacts:** ~40 tools ransomware crews reuse —
  credential theft (Mimikatz, Rubeus, LaZagne, nanodump), AD reconnaissance
  (AdFind, SharpHound), scanners (Advanced IP Scanner, SoftPerfect), exfiltration
  (rclone, MEGAsync, WinSCP) and remote-access software (AnyDesk, ScreenConnect,
  RustDesk, Atera, NetSupport …, T1219) — found in Prefetch, SRUM, process
  creation (executed) or Amcache, $MFT, downloads, Recycle Bin (present).
  Severity depends on tool class and on executed vs present; sanctioned RMM via
  `tools_inventory.approved_remote_tools`.
- **Recycle Bin (RBCmd):** mass deletion in a short window (T1070.004) and
  deleted archives / backups / dumps (T1560.001).
- **Browser downloads** CSV (BrowserDownloadsView, SQLECmd): downloaded files on
  the timeline, feeding the tool inventory, the bare-IP download rule and the
  file-sharing egress rule. 65 rules in total.

## [0.5.0] — 2026-10-30 — registry, process creation, user activity

### Added
- **Registry (RECmd batch CSV):** suspicious Run / RunOnce entries and service
  paths (T1547.001 / T1543.003), IFEO debuggers and accessibility-binary hijack
  (T1546.012 / T1546.008), AppInit_DLLs (T1546.010), non-default Winlogon
  Shell / Userinit (T1547.004), Defender switched off or excluded (T1562.001),
  UAC disabled (T1548.002), WDigest clear-text credentials (T1112 + T1003.001),
  LocalAccountTokenFilterPolicy (T1021.002), RDP enabled (LOW). The user of an
  NTUSER.DAT / UsrClass.dat hive is taken from its path.
- **Process creation rules** (4688 / Sysmon 1 / Sysmon 10): Office / PDF child
  shells, credential dumping and LSASS access, LOLBin abuse and encoded
  PowerShell, remote execution tooling, reconnaissance bursts
  (`process_creation.discovery_*` in the detection config).
- **SRUM** (SrumECmd): upload volume per application and user (T1048;
  rclone / MEGAsync / WinSCP and other transfer tools from a tenth of the
  threshold, T1567.002); app resource use on the timeline.
- **ShellBags** (SBECmd): other hosts' `C$` / `ADMIN$` shares browsed (T1021.002).
- **Browser history** CSV (BrowsingHistoryView, SQLECmd): file-sharing / tunnel
  sites through the egress rule, executables downloaded from bare IP addresses
  (T1105, also for proxy logs). 63 rules in total.

### Fixed
- GUI: the background worker thread is released on the UI thread after it has
  finished instead of through `deleteLater` (intermittent crash on Linux).

## [0.4.0] — 2026-10-30 — enterprise coverage

### Added
- **Zeek** network-monitoring logs (TSV or JSON): `conn` (large outbound
  transfers, T1048), `dns` (DNS tunnelling, T1071.004), `notice` (IDS verdicts
  such as port scans and SSH password guessing).
- **OT / SCADA:** Zeek `modbus` / `dnp3` logs — control commands and set-point
  writes from masters outside `ot.engineering_hosts` (T0855 / T0836), device
  restarts and application stops (T0816); ATT&CK for ICS columns in the matrix
  only for OT cases.
- **Run audit log** (`dfir_audit_log.jsonl`, hash-chained) for every analysis
  and final report, and `dfir-reporter verify-audit [--check-files]`.
- **SBOM** (CycloneDX 1.5) and `SHA256SUMS` written by the Windows build;
  offline / air-gapped and Pardus installation guide (`docs/OFFLINE_INSTALL.md`).

### Changed
- **Scale:** events are slotted with compacted provenance rows, Sigma parses
  each event payload once and releases it, ISO timestamps skip dateutil, and
  JSON Lines / text logs are streamed instead of read whole. 200k events:
  84 s / 712 MB -> 35 s / 396 MB (see PERFORMANCE.md).
- **Check Point** (Log Exporter syslog), **Cisco ASA / FTD** (syslog) and **Palo
  Alto THREAT / SYSTEM** CSV: VPN and admin login attacks feed the existing
  VPN / firewall-admin rules; IPS / threat verdicts become findings per
  (signature, device), keeping the vendor severity only when the traffic was
  NOT blocked (T1190).
- **IIS W3C** logs feed the web attack / web shell / scanner rules.
- **Database logs** (SQL Server ERRORLOG incl. UTF-16, PostgreSQL, MySQL):
  password guessing / spraying, dangerous SQL Server options switched on
  (`xp_cmdshell`, OLE Automation, CLR, external scripts — T1505.001).
- **Squid proxy** logs: traffic to file-sharing / paste services (T1567.002) and
  tunnelling services (T1572).
- **Google Workspace admin-console CSV** downloads (best effort, alias columns).
- macOS `log show --style syslog` text is read by the Linux auth parser.
- **Enterprise integration:** `--export-findings` / GUI "Export to SIEM" writes
  findings as JSON Lines, CEF (ArcSight) or LEEF 2.0 (QRadar) with verdicts and
  evidence references; `--ioc-file` reads STIX 2.1 bundles and MISP exports.
- 53 rules in total.

## [0.3.0] — 2026-10-29

### Added (perimeter, server, cloud, ransomware, EDR)
- **Firewall / VPN:** FortiGate and Sophos `key=value` logs, Palo Alto
  GlobalProtect CSV; SSL-VPN password guessing/spraying (HIGH when a login
  follows), VPN country hops, firewall admin login attacks (T1110, T1133).
- **Linux auth logs** (ISO and BSD syslog; BSD year/time-zone assumption
  recorded per event): SSH password attacks, root SSH from outside, accounts
  added to sudo/wheel/admin/root.
- **Web access logs** (Apache/Nginx combined): injection/traversal/exploit
  attempts (T1190), candidate web shells (T1505.003), scanner user agents (T1595).
- **AWS CloudTrail, Azure Activity Log (JSON / CSV), Google Workspace Reports
  API:** console/login password attacks, logging tampering (T1562.008),
  privilege changes (T1098.001/.003), internet-open security groups (T1562.007),
  root use, VM run command (T1651), suspicious-login warnings, OAuth grants.
- **Ransomware impact:** recovery inhibition commands (T1490) from 4688 /
  Sysmon / 4104 / Hayabusa / EDR command lines; mass same-extension writes and
  ransom notes in `$MFT` (T1486). Thresholds under `ransomware:`.
- **EDR alert exports:** Defender for Endpoint and CrowdStrike CSV (alias-based
  columns) grouped into findings like Hayabusa alerts.
- Text and JSON evidence is recognized by content (`.log`/`.txt`, rotated
  `auth.log.1`, `.json`/`.jsonl`) in `analyze` and `import-kape`.
- Host names are unified case-insensitively across sources.

Pilot release. Adds cloud identity / email coverage (Microsoft 365, Entra ID),
broad rule coverage via Hayabusa, raw Velociraptor/KAPE collections, multi-host
cases, the Turkish regulatory documents (KVKK breach-notification draft,
bilirkişi report) and a synthetic sample case; the GUI reaches CLI parity for
these inputs.

### Added
- `docs/KULLANIM_KILAVUZU.md`: Turkish user guide (evidence preparation per
  source, GUI walkthrough with screenshots, triage, final/KVKK/expert documents,
  CLI equivalents, troubleshooting).
- **KVKK breach-notification draft** (`--kvkk-draft`, `--breach-detected-at`;
  GUI Reports page): 72-hour deadline, breach nature and CIA impact from the
  findings, affected systems and measures; controller-only facts left as
  `[DOLDURULACAK]`.
- **Court-expert (bilirkişi) report** (`--expert-report`, `--court`,
  `--court-file-no`, `--expert-questions`; GUI Reports page): refused until
  every genuine finding is triaged; findings and evaluation kept separate; the
  opinion per question is left to the expert.
- M365 UAL and Entra ID events record their export file name as `SourceFile`
  (traceable evidence trail in reports).
- `examples/ornek_vaka/`: a synthetic end-to-end sample case (Windows + M365 +
  Entra ID + Hayabusa) with triage, questions and the four generated documents
  as DOCX + PDF, regenerated by `olustur.ps1`.
- `site/index.html`: Turkish product landing page draft.
- **Microsoft Entra ID sign-in logs** (admin-center CSV export) and four
  identity rules: country hop within 4 h (T1078.004), successful legacy-auth
  sign-in, MFA fatigue / push bombing (T1621) and password spraying. Thresholds
  under `entra:` in the detections YAML.
- **LECmd (LNK) and JLECmd (Jump List)** parsers: file-open evidence on the
  timeline (USB / network-share targets marked), usable by IOC matching and
  folder host attribution. JLECmd output is routed before the MFT check (it
  also carries an `EntryNumber` column).
- **Microsoft 365 Unified Audit Log** parser (both Purview export shapes) and
  five BEC rules: suspicious inbox rules (forward / hide), mailbox forwarding,
  OAuth app consent, MFA / security-info changes, tenant password spraying.
- **Privileged group-add rule** (T1098): an existing account added to a
  privileged group (by well-known SID). Corpus: `acct_group_4732` re-classified
  from negative to positive and re-baselined to `account_group: 1` (intentional
  — it was a documented detection gap).
- **GUI parity:** "attribute hosts from folder names" and "raw collection"
  options (with an EZ tools folder field) on the New Investigation page; a
  dropped `.zip` is treated as a raw collection. The collection table persists in
  `.dfircase` files so a FINAL regenerated later keeps it.
- `docs/PILOT_KIT.md`: pilot protocol, per-case time measurement sheet, closing
  interview and go/no-go table (Turkish).
- **Hayabusa import**: `csv-timeline` output (any profile) is auto-detected by
  `analyze` and `import-kape`; alerts of level low+ become one finding per
  (rule, host) with RecordID/EVTX-file provenance and ATT&CK tags. An alert on
  the same (host, EventRecordID, EventID) as a built-in finding is merged into
  it as corroboration instead of double-counting.
- **Password-spraying rule** (T1110.003) and **distributed / IP-rotating
  brute-force rule** (T1110), configurable under `password_spray` /
  `distributed_brute_force` in the detections YAML. Neither fires on the
  golden corpus (no drift in `expected.json`).
- **Multi-host import**: `import-kape --host-from-folder` and repeatable
  `--host-map SUBFOLDER=HOST` attribute host-less artifacts per machine folder.
- **Turkish Sigma titles**: optional `title_tr:` rule attribute, set on all
  bundled rules, used for the finding headline in Turkish reports.
- **Optional code signing**: `build_windows.ps1 -CertThumbprint` signs and
  verifies both executables; `installer.iss` signs installer + uninstaller when
  compiled with `/DSignTool=…`. Unsigned remains the default.
- **CI** workflow (`.github/workflows/ci.yml`): unit suite + ruff on Windows and
  Linux, golden-corpus job, perf-harness smoke.
- `PERFORMANCE.md` and the `benchmarks/` harness restored from the unmerged
  `growth/commercial-sprint-1` branch (the docs already referenced them).
- **Collection input** (`analyze --collection <zip|folder>`, ported from the
  unmerged `growth/commercial-sprint-1` branch): end-to-end analysis straight
  from raw collector output. Auto-detects Velociraptor offline-collector
  (`uploads/...`) and KAPE target (drive-letter tree) layouts; discovers
  EVTX/Prefetch/Amcache artifacts; converts them with the Eric Zimmerman tools
  (`--ez-tools-dir`, the `tools.ez_tools_dir` key in the detections YAML, or
  PATH — all missing executables reported in one explicit error). Multiple
  collections map to multiple hosts with per-collection host attribution
  (metadata → archive name → `%m` folder name → `--host` override), and the
  chain of custody gains a "Collection Sources" table (layout, host + how it
  was determined, collector/converter versions, artifact counts) plus SHA-256
  hashes of the original archive and every discovered artifact. Security
  guards: zip-slip and Windows reserved-device-name refusal, uncompressed-size
  (`--max-collection-gb`) and member-count caps, and nothing inside a
  collection is ever executed (converters resolving into the collection are
  refused). Unrecognized layouts fail with an explicit error listing the
  supported structures. Can be combined with `--input`.

### Fixed
- The appendix full-event table is now actually capped at 1 000
  severity-prioritized rows with a disclosure note (KNOWN_LIMITATIONS described
  the cap, but it only existed on the unmerged branch).
- README project layout pointed at `config/sigma/` and `config/detections.yaml`;
  the bundled defaults live in `src/dfir_reporter/resources/`.
- GUI Findings table: severity/verdict pills no longer stretch to the row
  height and rows stay one line high (titles are elided, full text as tooltip),
  so a dozen findings fit on one screen.
- The PyInstaller spec lists the new rule/parser modules as required imports.
- **Security:** the timeline CSV export neutralizes spreadsheet formula
  injection — evidence-controlled cells starting with `=`, `+`, `-`, `@`, tab or
  CR are prefixed with `'` (signed numbers and the `-` placeholder untouched;
  JSONL unchanged).
- **Logon account attribution with current EvtxECmd:** recent EvtxECmd maps
  put the SUBJECT (caller, e.g. `WIN\Admin`) in the `UserName` column of
  4624/4625; the parser preferred that column, so a brute force was attributed
  to the caller and attacks on different accounts merged into one finding (seen
  in CI with EvtxECmd 2026.10.2: 8+8 failures against Admin/Administrator became
  one finding). Logon/auth events (4624/4625/4634/4647/4648/4740/4768/4769/4771/
  4776) now take the account from `TargetUserName` first.
- **Triage:** a needle that matches several findings is no longer applied
  silently to all of them (a short needle like `WS01` could confirm every
  finding on a host); it is skipped with a warning listing the matches. An exact
  title match wins; prefix `*` to apply one verdict to several findings on purpose.
- GUI: the KVKK draft and the expert report are written on the worker thread
  (the expert report re-hashes all evidence and could freeze the window); the
  expert report is refused before any prompt when findings are untriaged.

## 0.2.1 — 2026-07-28

- Fixed DOCX pagination that could clip findings, headers, footers, and wrapped
  tables by removing oversized keep-with-next chains and pinning A4 page geometry.
- GUI-generated DRAFT and FINAL reports now refresh Word fields before their
  SHA-256 is calculated, so the table of contents is populated on delivery when
  Microsoft Word is available.
- Preserved the stale-FINAL warning and recorded final metadata across Turkish /
  English UI rebuilds and case persistence.

All notable changes to DFIR Reporter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased] — forensic-correctness hardening

Branch `hardening/analyst-verdict-provenance`. Turns the tool from a report
generator into an analyst-verifiable, evidence-traceable platform.

### Added
- **Analyst verdict model** (`triage.py`, `Finding.analyst_verdict` ∈
  confirmed/likely/needs_review/false_positive/excluded) with an audit trail,
  and **draft vs final report states**: a draft is watermarked
  ("TASLAK — ANALİST İNCELEMESİ GEREKLİDİR") and includes every genuine finding;
  `--final` produces an analyst-reviewed report (only confirmed/likely) and is
  refused while any genuine finding is unreviewed. Executive summary now
  separates rule matches → candidates → confirmed / pending / false positive.
- **Evidence traceability** (`provenance.py`): a per-finding "Evidence Trail"
  (source file, EventRecordID, channel); chain of custody gains report state +
  a detection-config SHA-256 digest.
- **Confidence rationale** on every finding card; "Certain" is now reserved for
  an analyst-`confirmed` verdict (a detected event ≠ a certain attack).
- PowerShell finding enrichment (script excerpt / Path / ScriptBlockId) and
  Defender enrichment (1116 vs 1117, action + success, category).
- `docs/`: REPORT_STATES, TRIAGE_WORKFLOW, EVIDENCE_MODEL, KNOWN_LIMITATIONS,
  VALIDATION.

### Changed
- **Brute-force correlation** is context-aware (host + user + source origin +
  logon type); a loopback/local-UAC success is no longer reported as remote
  compromise. Titles softened to "candidate ... (review required)".
- **Account+group correlation** requires the created account to equal the added
  member (SID-first); privilege decided by well-known group SID/RID — the Users
  group is not privileged.
- **Defender findings are no longer auto-mapped to MITRE T1204.**
- IOC file paths de-duplicated by case/slash; severity uses one localized system
  per language (no HIGH/Yüksek mixing); locale-aware thousands grouping.
- DOCX metadata scrubbed (no python-docx template date, no personal name).
- **"court-ready" wording removed** from the README/demo in favor of
  "analyst-ready / evidence-traceable" (see docs/KNOWN_LIMITATIONS.md).

## [0.2.0] — 2026-06-17

Security-audit remediation (9-section read-only audit → 5 phases) plus the start
of a golden-corpus regression harness.

### Added
- **Analyst triage** (`--triage-file`): mark findings `confirmed` /
  `false_positive`; false positives are disclosed in a dedicated table but
  excluded from all counts, the overall risk level, charts, the IOC table and the
  ATT&CK mapping.
- **Load-time honesty for Sigma**: rules using `timeframe`, unsupported field
  modifiers (e.g. `base64offset`), Sigma v2 `correlation`, or an invalid `|re`
  pattern are now rejected at load and listed in the report's "Rules Not
  Evaluated" section (never silently mis-evaluated).
- Load-time **warning** for the Windows-path wildcard footgun (a lone `\*`/`\?`
  is a literal wildcard; use `\\*`).
- **Tool version** (`v0.2.0`) recorded in the chain-of-custody case details.
- **Golden-corpus regression harness** (`tests/corpus/`, `corpus` pytest marker):
  16 real EVTX fixtures from two pinned public corpora run through the engine and
  asserted against an analyst-approved `expected.json`; samples are fetched (not
  vendored) via `fetch_corpus.py` + `build_fixtures.ps1`, with provenance in
  `SOURCES.md` and rule→sample rationale + anomaly diagnoses in `MAPPING.md`.
  Includes negative (FP-guard) and graceful-failure fixtures, and a
  threshold-boundary sentinel (`brute_ssh_4625`).

### Changed
- Sigma wildcard matching replaced `fnmatch` with a **strict Sigma-escaping
  translator** (`\*`/`\?` literal, `[...]` never a character class), compiled and
  cached.
- IOC IP extraction excludes CGNAT, broadcast and multicast in addition to
  RFC1918 / loopback / link-local; IP indicators are field-based only.
- Single source of truth for "genuine findings" (`_is_real`), finding ordering,
  and finding numbers; IOC provenance is severity-ordered and identity-keyed.
- `--host` attributes host-less artifacts (Prefetch/Amcache/MFT); unattributed
  findings are labeled explicitly and get an "Unattributed" chart bar.

### Fixed
- False positives no longer inflate counts/risk/charts/IOCs/ATT&CK (were
  cosmetic-only).
- PowerShell field-update path escapes single quotes (command-injection guard)
  and handles `TimeoutExpired`; the F9 hint is deleted by an ASCII bookmark, not
  fragile text matching.
- `payload_fields` is parsed at most once per event during Sigma evaluation.
- Sigma rule loading is recursive (`rglob`) with a relative-path integrity digest.

## [0.1.0] — 2026-06-16

Initial functional release.

### Added
- Parsers for EvtxECmd, MFTECmd, PECmd (Prefetch) and AmcacheParser with
  header-based auto-detection and a unified UTC timeline.
- Rule-based detection engine (brute force, RDP, off-hours, service install,
  scheduled task, log clearing, account/group changes, suspicious PowerShell,
  Defender, five MFT anti-forensics rules) plus cross-artifact execution-evidence
  correlation and benign-indicator classification.
- Sigma-lite engine (`--sigma-dir`) and local IOC matching (`--ioc-file`).
- Bilingual (Turkish/English) DOCX report: cover, chain of custody with SHA-256
  evidence hashing, executive summary, risk scoring, MITRE ATT&CK table + matrix,
  evidence cards, lateral-movement graph, IOCs, recommendations, appendix.
- Timeline export (`--export-timeline`) and optional account anonymization
  (`--anonymize`).

[0.2.0]: #020--2026-06-17
[0.1.0]: #010--2026-06-16
