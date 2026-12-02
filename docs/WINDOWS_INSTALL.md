# DFIR Reporter — Windows Desktop Packaging

DFIR Reporter can be installed and run on Windows without the analyst ever
installing Python, a terminal, or a development environment. Two distributables
are produced from the same source tree:

- **Installer** — `DFIR-Reporter-Setup-<version>.exe` (Inno Setup). Installs
  per-user under `%LocalAppData%\Programs\DFIR Reporter`, adds a Start Menu
  shortcut, offers an optional desktop shortcut, and registers a normal
  uninstaller in "Apps & Features". **No administrator rights are required.**
- **Portable** — a `DFIR Reporter\` folder (PyInstaller "onedir") that runs
  as-is from any location — a USB stick, a network share, an analyst's
  Downloads folder — with no installation step at all.

Both contain the same two executables:

| Executable | Type | Behavior |
| --- | --- | --- |
| `DFIR-Reporter.exe` | Windowed (no console) | The desktop GUI |
| `dfir-reporter-cli.exe` | Console | Same behavior as the `dfir-reporter` console script |

## Building

Requires Windows x64, Python 3.11+, and the project's `packaging` extra:

```powershell
python -m venv .venv
.venv\Scripts\pip install -e ".[gui,packaging]"
```

### 1. Portable build (PyInstaller)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
```

Runs correctly from the repo root or any other working directory (it resolves
paths from its own location). It cleans only its own known build folders under
`packaging\build` / `packaging\dist`, builds deterministically from
`packaging\dfir_reporter.spec`, and publishes the result to
`release\portable\DFIR Reporter\`. It prints each executable's size and
SHA-256 hash, and exits non-zero on any failure.

### 2. Installer (Inno Setup, optional)

Requires [Inno Setup 6](https://jrsoftware.org/isinfo.php) — **not installed
automatically**; if it is not present on your machine, install it yourself
(or ask whoever owns the release process to run this step). The build script
never installs other software on your behalf.

```powershell
iscc /DMyAppVersion=0.12.1 packaging\installer.iss
```

Replace `0.12.1` with the current value of `dfir_reporter.__version__`
(`src\dfir_reporter\__init__.py`) — pass it explicitly so the installer's
version always matches the build; do not hand-copy it from memory. Omitting
`/D` compiles with a `0.0.0` placeholder version, which makes a stale build
obvious rather than silently wrong. Output:
`release\installer\DFIR-Reporter-Setup-<version>.exe`.

### 3. Verifying the build

```powershell
powershell -ExecutionPolicy Bypass -File scripts\smoke_test_release.ps1
```

Copies the portable build to a temporary folder **outside the repository** and
exercises it for real: GUI launch (no console window, main window renders),
CLI import → draft-report pipeline against a small fixture, `.dfircase`
save/reload, and a scan of the distribution contents for anything that should
never ship (tests, demo data, evidence, absolute developer paths). See that
script's own output for the exact pass/fail list.

## What's bundled (and what never is)

Resource resolution is CWD-independent both packaged and unpackaged — see
`src/dfir_reporter/resources/__init__.py`. The frozen build bundles:

- The app's own `detections.yaml` and Sigma ruleset (`dfir_reporter.resources`)
- The application icon (`app_icon.ico`)
- matplotlib's data directory (fonts, style library — report charts)
- python-docx's own built-in `default.docx` template (`Document()` loads this
  internally; nothing project-specific — DFIR Reporter has no separate DOCX
  template of its own)
- PySide6's Qt platform/image-format plugins (via the project's PyInstaller
  hooks — required for the GUI to start at all)

**Never bundled:** `tests/`, `output/`, demo cases or screenshots, `.git`,
`.venv`, caches, any user evidence/manifests/`.dfircase` files, KAPE/Eric
Zimmerman tool binaries, or any developer's local absolute paths. None of
these are reachable from the two entry scripts
(`packaging/entry_gui.py`, `packaging/entry_cli.py`) or listed in the spec's
`datas`, so PyInstaller's dependency analysis never pulls them in — see
`packaging/dfir_reporter.spec` for the exact, auditable list of what is added.

## Runtime error handling

A packaged, windowed build has no console attached — an unhandled startup
exception would otherwise leave only a window that silently vanished. When
running frozen (never in a source/dev run), DFIR Reporter:

- Writes a rotating log to `%LocalAppData%\DFIR Reporter\logs\app.log`.
- Installs a global exception hook that logs the full traceback there and
  shows a clean error dialog (never a raw traceback) pointing at the log file.

The log records normal lifecycle messages and exception tracebacks — it does
not deliberately log evidence content or the analyst's local file paths beyond
what a Python traceback naturally includes.

## User data and uninstalling

Case files, generated reports, and the recent-cases index all live **outside**
the install directory:

- `.dfircase` files and generated `.docx` reports go wherever the analyst
  chose as the output folder for that case — never inside the app's
  install folder.
- The recent-cases index lives at `%USERPROFILE%\.dfir_reporter\recent_cases.json`.

Uninstalling (via "Apps & Features", or the Start Menu shortcut) removes only
what the installer placed under
`%LocalAppData%\Programs\DFIR Reporter` — none of the above. Re-running the
installer for the same version safely reinstalls in place.

## Signing status

**Release builds are NOT code-signed yet** — the project does not hold a
code-signing certificate. Windows SmartScreen will very likely show an
"unrecognized app" warning the first time a user runs the installer or the GUI
("Windows protected your PC" → "More info" → "Run anyway"). This is expected
for an unsigned Win32 binary and is not evidence of a build defect.

The build is **ready for signing** once a certificate (OV/EV Authenticode) is
available:

```powershell
# 1) Sign both executables during the portable build (thumbprint of a cert in
#    the Windows certificate store; or set DFIR_SIGN_CERT_THUMBPRINT).
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 -CertThumbprint <THUMBPRINT>

# 2) Sign the installer + uninstaller with a named Inno Setup sign tool.
iscc /DMyAppVersion=0.12.1 /DSignTool=dfirsign `
  "/Sdfirsign=signtool.exe sign /sha1 <THUMBPRINT> /fd sha256 /tr http://timestamp.digicert.com /td sha256 `$f" `
  packaging\installer.iss
```

Without a thumbprint / `/DSignTool` the build behaves exactly as before
(unsigned).
