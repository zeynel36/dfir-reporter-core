# Offline / air-gapped installation, integrity and audit

DFIR Reporter never needs a network connection: no licence server, no telemetry,
no update check, no cloud API. This page is for environments where that has to
be *shown*, not just stated — banks, public-sector bodies (kamu), defence and
OT / SCADA sites.

## 1. Windows (installer or portable folder)

1. On a connected machine, download the release: the installer
   `DFIR-Reporter-Setup-<version>.exe` **or** the portable `DFIR Reporter\`
   folder, together with its `SHA256SUMS` and `sbom.cdx.json`.
2. Move them to the isolated network through your normal transfer process
   (approved removable media, data diode, file-transfer gateway).
3. Verify integrity on the isolated side before running anything:

   ```powershell
   Get-FileHash -Algorithm SHA256 .\DFIR-Reporter-Setup-0.12.1.exe
   ```

   Compare with the line in `SHA256SUMS`. For the portable folder, every
   `.exe`, `.dll` and `.pyd` is listed with its path relative to the folder.
4. Install per user (no administrator rights) or run the portable folder.

Nothing else is required: Python, Qt, the report templates, Sigma rules and
the detection configuration are inside the distribution.

## 2. Linux / Pardus (Debian-based) from a wheelhouse

On a connected machine with the **same** Python minor version and CPU
architecture as the target:

```bash
python3 -m venv build-venv
build-venv/bin/pip download --dest wheelhouse "dfir-reporter[gui]" -f dist/
```

(`dist/` holds the `dfir_reporter-<version>-py3-none-any.whl` built with
`python -m build`.) Copy `wheelhouse/` to the target, then:

```bash
python3 -m venv /opt/dfir-reporter
/opt/dfir-reporter/bin/pip install --no-index --find-links wheelhouse "dfir-reporter[gui]"
/opt/dfir-reporter/bin/dfir-reporter --help
```

Notes for Linux:

- The desktop GUI needs the Qt platform libraries; on Pardus / Debian 12
  `sudo apt install libxcb-cursor0 libegl1` is usually enough (install from the
  local package mirror).
- Word is not available, so the table of contents / figure numbers are
  refreshed when the report is first opened (LibreOffice and Word both ask).
- Eric Zimmerman's tools (EvtxECmd, MFTECmd …) are .NET programs; run them on
  Linux with the .NET runtime from your mirror, or convert on a Windows
  collection host and import the CSV output. Linux, firewall, web, database,
  proxy, cloud and Zeek logs need no converter at all.

## 3. What to give procurement / security review

| Question | Answer / evidence |
| --- | --- |
| Does it send data anywhere? | No network code paths. Verify with an egress firewall rule or by running it on an isolated VM. SIEM export writes a **file**; nothing is transmitted. |
| What third-party code is inside? | `sbom.cdx.json` (CycloneDX 1.5): every bundled Python package with version, licence and PURL. Feed it to Dependency-Track or your SCA tool for CVE matching. |
| Is the binary the one you shipped? | `SHA256SUMS`; Authenticode signature when the build was signed (see WINDOWS_INSTALL.md, "Signing status"). |
| Who ran which analysis on which evidence? | `dfir_audit_log.jsonl` in every output folder (below). |
| Where are personal data? | Only in the evidence and in the outputs the analyst creates; reports can be pseudonymised (`--anonymize`), and document metadata is scrubbed of the author name. |

## 4. Run audit log (chain of custody)

Every analysis and every final report appends one line to
`dfir_audit_log.jsonl` in the output folder:

- time (UTC), action, tool version, detection-config SHA-256;
- operator (OS account) and machine name;
- SHA-256 of every input file and every file produced (report, manifest, KVKK
  draft, expert report, SIEM export);
- `prev_sha256` / `entry_sha256`: each entry is chained to the previous one.

Check it at any time:

```bash
dfir-reporter verify-audit output/dfir_audit_log.jsonl
dfir-reporter verify-audit output/dfir_audit_log.jsonl --check-files
```

The first form detects an edited, deleted or reordered entry; `--check-files`
also re-hashes the recorded outputs that still exist, so a report edited after
the run is reported (re-running an analysis into the same folder legitimately
overwrites an older report — compare against the newest entry).

The chain is tamper-**evident**, not tamper-proof: someone with write access
to the folder could rebuild it from scratch. For legal hold, store the log, or
at least its last `entry_sha256`, on write-once media or in the case
management system.
