# KAPE / Eric Zimmerman folder import (`import-kape`)

`import-kape` is a discovery + routing layer in front of the existing per-file
parsers. Point it at a folder that already contains EZ/KAPE **output** and it
recursively finds the supported files, classifies each by its schema, routes it
to the correct parser, de-duplicates identical files, isolates per-file errors,
and writes a deterministic `case_manifest.json` alongside the incident report.

> **This version never runs KAPE, EvtxECmd, MFTECmd, PECmd or AmcacheParser and
> ships none of their binaries. It only imports output those tools produced
> earlier.** Running the collection/parsing tools is out of scope for this
> release (see *Known limitations*).

## Command

```bash
dfir-reporter import-kape <folder> --case-id CASE-001 --output <output-folder> [options]
```

Key options (the analysis/report options mirror `analyze`):

| Option | Meaning |
| --- | --- |
| `--case-id` | Case identifier recorded in the manifest and report (**required**). |
| `--output`, `-o` | Output **folder** for `case_manifest.json` and the report. |
| `--evidence-root` | Root the manifest's relative paths are computed against (defaults to `<folder>`); only its folder **name** is stored. |
| `--host` | Attribute host-less artifacts (Prefetch/Amcache/MFT) to this machine. |
| `--triage-file` / `--final` | Analyst triage + FINAL report (final is refused until every genuine finding is triaged). |
| `--lang`, `--sample`, `--anonymize`, `--sigma-dir`, `--ioc-file`, `--detections-config` | As in `analyze`. |

The report is written to `<output>/<case-id>_draft.docx` (or `_final.docx`).

## Supported output types

Recognized by CSV header columns / JSON keys (**case-insensitively**), not by file
name:

| Source | Tool | Format | Detection columns/keys |
| --- | --- | --- | --- |
| Windows Event Logs | EvtxECmd | CSV **and** JSON | `TimeCreated` + `EventId` |
| $MFT | MFTECmd | CSV | `EntryNumber`, or `FileName` + `ParentPath` |
| Prefetch | PECmd | CSV | `ExecutableName` + `RunCount` + `LastRun` |
| Amcache | AmcacheParser | CSV | `FullPath` + `SHA1` + `FileKeyLastWriteTimestamp` |
| Alerts over EVTX | Hayabusa `csv-timeline` | CSV | `Timestamp` + `RuleTitle` + `Level` + `Computer` |
| LNK shortcuts | LECmd | CSV | `SourceFile` + `SourceCreated` + `SourceModified` + `TargetCreated` |
| Jump Lists | JLECmd | CSV | `SourceFile` + `AppId` + `AppIdDescription` (checked before MFT: JLECmd also has `EntryNumber`) |
| Registry | RECmd (batch file) | CSV | `HivePath` + `KeyPath` + `ValueName` + `LastWriteTimestamp` |
| SRUM | SrumECmd | CSV | `ExeInfo` + `BytesSent` + `BytesReceived` (network) / `ForegroundBytesWritten` (app use) |
| ShellBags | SBECmd | CSV | `BagPath` + `AbsolutePath` + `ShellType` |
| Recycle Bin | RBCmd | CSV | `SourceName` + `FileType` + `FileName` + `FileSize` + `DeletedOn` |
| Browser downloads | BrowserDownloadsView, SQLECmd | CSV | a URL column + a target-path column + a start-time column + a size / browser column |
| Browser history | BrowsingHistoryView, SQLECmd | CSV | a URL column + a visit-time column + a title / browser column |
| Microsoft 365 audit | Purview UAL export | CSV | `CreationDate` + `AuditData` + `Operation(s)` |
| Entra ID sign-ins | Entra admin center export | CSV | `Date (UTC)` + `Request ID` + `IP address` + `Status` + `Username`/`User` |
| Palo Alto GlobalProtect | PAN-OS log export | CSV | `Source User` + `Public IP` + `Status` + `Event ID`/`Stage`/`Receive Time` |
| Azure Activity (Log Analytics) | `AzureActivity` table export | CSV | `TimeGenerated` + `OperationNameValue` + `Caller` |
| EDR alerts | Defender for Endpoint / CrowdStrike export | CSV | time + title + severity + device columns (alias lists) |
| FortiGate / Sophos | firewall log export | text (`.log`/`.txt`) | `key=value` lines with `devname=` / `log_component=` |
| Linux auth | `auth.log`, `secure`, journal ISO export | text | syslog lines (ISO or BSD timestamps) |
| Web access | Apache / Nginx | text | combined / common log format |
| AWS CloudTrail | S3 objects / export | JSON / JSONL | `eventTime` + `eventSource` + `eventName` |
| Azure Activity Log | portal / REST export | JSON | `operationName` + `eventTimestamp` + `caller` |
| Google Workspace | Reports API / GAM | JSON / JSONL | `id.applicationName` + `events` |
| Google Workspace (console) | admin console audit download | CSV | event + actor + date + IP address columns |
| Check Point | Log Exporter syslog | text | `[key:"value"; …]` with `product:` |
| Cisco ASA / FTD | syslog | text | `%ASA-<level>-<id>:` messages |
| Palo Alto threat / system | PAN-OS log export | CSV | `Threat/Content Name` + `Source address` + `Action` / `Event ID` + `Description` + `Severity` |
| IIS | W3C extended | text | `#Fields:` directive |
| Databases | SQL Server ERRORLOG, PostgreSQL, MySQL | text (UTF-16 handled) | engine-specific line shapes |
| Squid proxy | native access log | text | epoch + elapsed + client + code/status lines |
| Zeek | conn / dns / notice / modbus / dnp3 | TSV or JSON Lines | `#separator` + `#fields` header, or `uid` + `id.orig_h` keys |

`EventRecordID` and `Channel` are only meaningful for EVTX records; MFT, Prefetch
and Amcache events keep the tool's honest "carries no channel/record" provenance
note rather than inventing one. A Hayabusa row keeps its own `RecordID` / `EvtxFile`
provenance.

### Several machines in one folder

Prefetch, Amcache and `$MFT` output carry no hostname. When one evidence folder
holds several machines (`WS01/…`, `WS02/…`), `--host-from-folder` attributes
each file's host-less events to its top-level sub-folder, and
`--host-map SUBFOLDER=HOST` (repeatable, longest match wins) names folders
explicitly. A folder name that matches a host already present in the evidence
case-insensitively adopts the evidence's spelling (`ws01` → `WS01`). `--host`
still applies to whatever remains unattributed.

## Example folder layout

Nested folders are scanned recursively, so a KAPE `--mdest` tree works as-is:

```
ws01_kape_out/
├── EventLogs/
│   └── Security.evtx.csv        (EvtxECmd)
├── FileSystem/
│   └── $MFT_Output.csv          (MFTECmd)
├── Prefetch/
│   └── prefetch.csv             (PECmd)
└── ProgramExecution/
    └── Amcache_FileEntries.csv  (AmcacheParser)
```

## Behavior on non-ideal input

- **Duplicates** — files with the same SHA-256 are imported exactly once; every
  later copy is reported (`status: duplicate`, `duplicate_of: <first path>`) and
  not re-parsed.
- **Unrecognized files** — kept and listed (`status: unrecognized`); never
  deleted and never counted as an error.
- **Corrupt / erroring files** — the file and the error reason are recorded
  (`status: error`) and the case continues with the remaining sources. Malformed
  *rows* inside an otherwise-valid file are skipped and counted, not fatal.
- **Encodings / delimiters** — UTF-8, UTF-8-BOM, and common Windows encodings
  (cp1252, latin-1 fallback) are auto-detected; comma and semicolon delimiters
  are both handled.
- **Large files** — CSVs are read in bounded-memory chunks; JSON is read line by
  line. Timestamps are normalized to **UTC** (EZ output is UTC).

## Privacy / path normalization

- Only **evidence-root-relative** paths (POSIX-separated) are stored. No absolute
  local path (e.g. `C:\Users\<name>\...`) ever reaches the manifest or the
  report.
- The manifest stores only the evidence root's folder **name** (`evidence_root_name`),
  not its full path. Choose a neutral folder name if even that is sensitive.
- `--anonymize` replaces human account names with placeholders before analysis,
  as in `analyze`.

## `case_manifest.json`

Deterministic: for the same files and settings, re-running produces byte-identical
output apart from `created_at`. Sources are ordered by relative path.

```json
{
  "schema_version": "1.0",
  "case_id": "CASE-001",
  "created_at": "2026-07-25T12:00:00+00:00",
  "application_name": "DFIR Reporter",
  "application_version": "0.2.0",
  "evidence_root_name": "ws01_kape_out",
  "timezone": "UTC",
  "summary": {
    "files_scanned": 6,
    "sources_recognized": 4,
    "duplicates": 1,
    "unrecognized": 1,
    "errors": 0,
    "skipped_or_error_rows": 0,
    "normalized_records": 14,
    "by_type": {
      "evtx": {"files": 1, "total_rows": 11, "ok_rows": 11, "skipped_rows": 0, "normalized_records": 11}
    }
  },
  "sources": [
    {
      "relative_path": "EventLogs/evtx.csv",
      "filename": "evtx.csv",
      "sha256": "…64 hex…",
      "size_bytes": 2560,
      "status": "imported",
      "source_type": "evtx",
      "tool": "EvtxECmd",
      "tool_version": "unknown",
      "format": "csv",
      "timezone": "UTC",
      "importer": "parse_evtxecmd_csv",
      "importer_version": "0.2.0",
      "total_rows": 11,
      "ok_rows": 11,
      "skipped_rows": 0,
      "malformed_lines": 0,
      "normalized_records": 11,
      "error_reasons": [],
      "duplicate": false,
      "duplicate_of": null
    }
  ]
}
```

**`tool_version` is always `"unknown"`** — an EZ CSV/JSON does not embed the
producing tool's version, so it is reported honestly rather than guessed.

## Known limitations (this release)

- Does **not** run KAPE or any EZ tool and ships no binaries — output-only import.
- Supported sources are EvtxECmd (CSV/JSON), MFTECmd (CSV), PECmd (CSV),
  AmcacheParser (CSV), LECmd (CSV), JLECmd (CSV), RECmd batch (CSV), SrumECmd (CSV), SBECmd (CSV), browser history (CSV), Hayabusa `csv-timeline` (CSV) / `json-timeline` (JSON / JSONL), Chainsaw `hunt` (JSON / CSV),
  Microsoft 365 UAL and Entra ID sign-in exports (CSV), and the firewall,
  Linux, web, cloud and EDR sources in the table above (text / JSON / CSV,
  recognized by content, never by file name). Other EZ tools
  (RBCmd, WxTCmd, …) are listed as *unrecognized* and
  skipped, not imported.
- `tool_version` is never inferred (always `"unknown"`).
- Timestamps are treated as UTC; a source in a non-UTC local time without an
  explicit offset is not re-based.
- Whole-file JSON **arrays** are loaded in full (line-delimited JSON is streamed);
  EvtxECmd's normal `--json` output is line-delimited and streams fine.
