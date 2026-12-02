"""Collection input — turn a raw collector output (Velociraptor / KAPE) into CSVs.

This module implements the ``--collection`` CLI mode: it takes the *unprocessed*
output of a forensic collector (a ``.zip`` archive or an already-extracted
folder), recognizes the layout, discovers the supported artifacts inside it
(``winevt`` EVTX logs, Prefetch ``.pf`` files, ``Amcache.hve``), runs the Eric
Zimmerman tools to convert them to CSV, and hands the CSVs to the existing
parsing pipeline.

Supported layouts (auto-detected):

* **Velociraptor offline collector** — an ``uploads/<accessor>/...`` tree with
  optional metadata JSON files next to it (``collection_context.json``,
  ``uploads.json``). The hostname is derived from the metadata or from the
  standard ``Collection-<HOST>-<timestamp>`` archive name.
* **KAPE target output** — a drive-letter tree (``C/Windows/...``), optionally
  wrapped in a single machine-named folder (the ``%m`` tdest convention).

Security guarantees (deliberate, tested):

* Zip extraction refuses path traversal (zip-slip) and absolute/drive-letter
  member names.
* Extraction enforces an uncompressed-size upper bound (zip-bomb guard) that is
  checked against the archive directory *and* re-enforced while streaming.
* **Nothing inside a collection is ever executed.** Only the Eric Zimmerman
  tools from an analyst-supplied directory (or the PATH) are run, and a tool
  that resolves to a path inside the collection is rejected.

Everything unsupported or missing is reported with an explicit error — a
collection is evidence, and silent partial processing would be a lie in the
report.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .parsers._common import normalize_host

logger = logging.getLogger(__name__)

#: Default uncompressed-size cap for zip extraction (zip-bomb / disk guard).
DEFAULT_MAX_EXTRACT_BYTES = 10 * 1024**3  # 10 GiB

#: Zip member-count cap: a byte cap alone does not stop an archive with millions
#: of zero-byte entries from exhausting the filesystem (inodes/MFT records).
MAX_ZIP_MEMBERS = 200_000

#: Tool executable needed per artifact kind (only the needed ones are required).
_TOOL_FOR_ARTIFACT = {
    "evtx": "EvtxECmd.exe",
    "prefetch": "PECmd.exe",
    "amcache": "AmcacheParser.exe",
}

#: Per-tool subprocess timeout — large EVTX sets legitimately take minutes.
_TOOL_TIMEOUT_S = 3600

#: Metadata files a Velociraptor offline collection may carry (checked in order).
_VELO_METADATA_FILES = (
    "collection_context.json",
    "client_info.json",
    "collection_metadata.json",
    "uploads.json",
)

#: JSON keys (lowercased) that carry the collected machine's name.
_HOST_KEYS = {"hostname", "fqdn", "computername", "client_name", "netbios_name"}

#: JSON keys (lowercased) that carry the collector tool version.
_VERSION_KEYS = {"version", "client_version", "velociraptor_version", "build_version"}

#: ``Collection-<HOST>-<timestamp>`` — the Velociraptor offline collector's
#: default archive name; HOST may itself contain dashes, so cut at the first
#: date-like token.
_VELO_NAME_RE = re.compile(r"^Collection[-_](?P<host>.+?)[-_]\d{4}[-_.]?\d{2}", re.IGNORECASE)

#: A KAPE drive-letter directory: ``C``, ``D``... (target output tree root).
_DRIVE_DIR_RE = re.compile(r"^[A-Za-z]$")

_SUPPORTED_LAYOUTS_TEXT = (
    "supported layouts:\n"
    "  1) Velociraptor offline collector output — an 'uploads/<accessor>/...' tree\n"
    "     (zip or folder; e.g. Collection-HOSTNAME-2026-07-06T10_00_00Z.zip)\n"
    "  2) KAPE target output — a drive-letter tree like 'C/Windows/...'\n"
    "     (zip or folder, optionally wrapped in one machine-named folder)"
)


class CollectionError(Exception):
    """A user-facing collection-processing failure with an actionable message."""


@dataclass(kw_only=True)
class Collection:
    """A recognized, extracted collection and its discovered artifacts."""

    source: Path                    #: the zip/folder the analyst passed in
    layout: str                     #: "velociraptor" | "kape"
    root: Path                      #: directory the artifacts live under
    extract_base: Path              #: whole collection tree (root's wrapper levels
                                    #: included) — the never-execute guard anchor
    label: str                      #: filesystem-safe short name for outputs
    host: str | None = None         #: machine the collection came from
    host_origin: str = "none"       #: metadata | archive-name | folder-name | cli | none
    source_sha256: str | None = None  #: SHA-256 of the original archive (zips only)
    tool_info: str | None = None    #: collector tool/version from metadata, if any
    evtx: list[Path] = field(default_factory=list)
    prefetch: list[Path] = field(default_factory=list)
    amcache: list[Path] = field(default_factory=list)

    @property
    def artifact_paths(self) -> list[Path]:
        """Every discovered artifact file (for evidence hashing)."""
        return [*self.evtx, *self.prefetch, *self.amcache]


def sha256_file(path: Path) -> str:
    """SHA-256 hex digest of ``path`` (chunked read)."""
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------- #
# Safe zip extraction
# --------------------------------------------------------------------------- #
def _safe_member_target(dest: Path, member_name: str) -> Path:
    """Resolve a zip member name under ``dest``, refusing traversal/absolute names."""
    # Windows drive letters ("C:\evil"), UNC ("\\srv\share") and rooted names are
    # all rejected outright — a collection member must be a relative path.
    normalized = member_name.replace("\\", "/")
    pure = Path(normalized)
    if pure.is_absolute() or (len(normalized) >= 2 and normalized[1] == ":"):
        raise CollectionError(
            f"zip member has an absolute path (refused, zip-slip guard): {member_name!r}"
        )
    # Windows reserved device names: open("...\\NUL", "wb") writes to the null
    # DEVICE, so a member named NUL would "extract" successfully while its bytes
    # silently vanish (COM1/LPT1 can hang on real hardware). Refuse them all,
    # extension forms included (older Windows maps NUL.evtx too).
    for part in pure.parts:
        stem = part.split(".", 1)[0].rstrip(" .").upper()
        if stem in {"CON", "PRN", "AUX", "NUL"} or (
            len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3].isdigit()
        ):
            raise CollectionError(
                f"zip member uses a Windows reserved device name (refused, device "
                f"guard): {member_name!r}"
            )
    target = (dest / normalized).resolve()
    dest_resolved = dest.resolve()
    if target != dest_resolved and dest_resolved not in target.parents:
        raise CollectionError(
            f"zip member escapes the extraction directory (refused, zip-slip guard): "
            f"{member_name!r}"
        )
    return target


def safe_extract_zip(zip_path: Path, dest: Path, *, max_bytes: int) -> None:
    """Extract ``zip_path`` under ``dest`` with zip-slip and size-cap guards.

    The declared uncompressed total is checked up front, and the cap is
    re-enforced while streaming so a lying central directory cannot bypass it.
    Member files are written as plain files — nothing is executed, no symlinks
    are recreated.
    """
    dest.mkdir(parents=True, exist_ok=True)
    try:
        archive = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as exc:
        raise CollectionError(f"{zip_path.name} is not a valid zip archive: {exc}") from exc
    with archive:
        members = archive.infolist()
        if len(members) > MAX_ZIP_MEMBERS:
            raise CollectionError(
                f"{zip_path.name}: archive contains {len(members)} members, more than "
                f"the {MAX_ZIP_MEMBERS} limit (filesystem-exhaustion guard)"
            )
        declared = sum(info.file_size for info in members)
        if declared > max_bytes:
            raise CollectionError(
                f"{zip_path.name}: declared uncompressed size "
                f"{declared / 1024**3:.1f} GiB exceeds the "
                f"{max_bytes / 1024**3:.1f} GiB limit (raise it with --max-collection-gb "
                f"if this collection is legitimately that large)"
            )
        written = 0
        for info in members:
            target = _safe_member_target(dest, info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise CollectionError(
                            f"{zip_path.name}: extraction exceeded the "
                            f"{max_bytes / 1024**3:.1f} GiB limit while streaming "
                            f"(zip-bomb guard; raise it with --max-collection-gb)"
                        )
                    out.write(chunk)
    logger.info("Extracted %s (%.1f MB uncompressed) to %s", zip_path.name,
                written / 1024**2, dest)


# --------------------------------------------------------------------------- #
# Layout detection + artifact discovery
# --------------------------------------------------------------------------- #
def detect_layout(root: Path) -> tuple[str, Path]:
    """Detect the collection layout under ``root``.

    Returns ``(layout, effective_root)`` where ``effective_root`` is the
    directory the layout actually starts at (zips often wrap everything in a
    single top-level folder — up to two wrapper levels are descended).

    Raises:
        CollectionError: layout not recognized (message lists supported layouts).
    """
    current = root
    for _ in range(3):  # the level itself + up to two single-folder wrappers
        entries = [p for p in current.iterdir() if not p.name.startswith("__MACOSX")]
        dirs = [p for p in entries if p.is_dir()]
        if any(d.name.lower() == "uploads" for d in dirs):
            return "velociraptor", current
        if any(_DRIVE_DIR_RE.match(d.name) for d in dirs):
            return "kape", current
        if len(dirs) == 1:  # a single wrapper folder (zips often add one) — descend
            current = dirs[0]
            continue
        break
    raise CollectionError(
        f"collection layout not recognized under {root} — {_SUPPORTED_LAYOUTS_TEXT}"
    )


def discover_artifacts(root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """Find EVTX / Prefetch / Amcache files anywhere under ``root``.

    Discovery is by name (case-insensitive) rather than by canonical location,
    so both Velociraptor's URL-encoded accessor paths (``C%3A``) and KAPE's
    drive-letter tree match.
    """
    evtx: list[Path] = []
    prefetch: list[Path] = []
    amcache: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix == ".evtx":
            evtx.append(path)
        elif suffix == ".pf":
            prefetch.append(path)
        elif path.name.lower() == "amcache.hve":
            amcache.append(path)
    return evtx, prefetch, amcache


# --------------------------------------------------------------------------- #
# Hostname + collector-tool metadata
# --------------------------------------------------------------------------- #
def _scan_json_for_keys(node: object, keys: set[str]) -> str | None:
    """Depth-first search for the first non-empty string value under a key in
    ``keys`` (key match is case-insensitive)."""
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).lower() in keys and isinstance(value, str) and value.strip():
                return value.strip()
        for value in node.values():
            found = _scan_json_for_keys(value, keys)
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _scan_json_for_keys(item, keys)
            if found:
                return found
    return None


def _load_metadata_documents(root: Path) -> list[object]:
    """Best-effort parse of known Velociraptor metadata files (JSON or JSONL)."""
    documents: list[object] = []
    for name in _VELO_METADATA_FILES:
        path = root / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            logger.warning("Could not read collection metadata %s: %s", path, exc)
            continue
        try:
            documents.append(json.loads(text))
            continue
        except json.JSONDecodeError:
            pass
        for line in text.splitlines():  # JSONL fallback (uploads.json)
            line = line.strip()
            if not line:
                continue
            try:
                documents.append(json.loads(line))
            except json.JSONDecodeError:
                break
    return documents


def _derive_velociraptor_identity(source: Path, root: Path) -> tuple[str | None, str, str | None]:
    """Hostname + origin + collector info for a Velociraptor collection.

    Preference order: metadata JSON, then the standard archive/folder name.
    """
    documents = _load_metadata_documents(root)
    tool_info: str | None = None
    if documents:
        version = _scan_json_for_keys(documents, _VERSION_KEYS)
        tool_info = f"Velociraptor {version}" if version else "Velociraptor"
    host = _scan_json_for_keys(documents, _HOST_KEYS)
    if host:
        return normalize_host(host), "metadata", tool_info
    match = _VELO_NAME_RE.match(source.stem if source.suffix else source.name)
    if match:
        return normalize_host(match.group("host")), "archive-name", tool_info
    return None, "none", tool_info


def _derive_kape_identity(root: Path, effective_root: Path) -> tuple[str | None, str]:
    """Hostname + origin for a KAPE collection.

    KAPE target output carries no machine metadata; the only derivable signal is
    the ``%m`` tdest convention — a single machine-named wrapper folder around
    the drive-letter tree.
    """
    if effective_root != root and not _DRIVE_DIR_RE.match(effective_root.name):
        return normalize_host(effective_root.name), "folder-name"
    return None, "none"


def _sanitize_label(value: str) -> str:
    """Filesystem-safe label for derived output names."""
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "collection"


# --------------------------------------------------------------------------- #
# Preparing a collection (extract + detect + discover + identify)
# --------------------------------------------------------------------------- #
def prepare_collection(
    source: Path,
    *,
    work_dir: Path,
    host_override: str | None = None,
    max_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
    used_labels: set[str] | None = None,
) -> Collection:
    """Extract (if zipped), recognize, and inventory one collection.

    Args:
        source: The collector output — a ``.zip`` file or a folder.
        work_dir: Case working directory; zips are extracted under
            ``work_dir/<label>/extracted``.
        host_override: Analyst-supplied host label (``--host``); overrides any
            derived name.
        max_bytes: Uncompressed-size cap for zip extraction.
        used_labels: Labels already taken by other collections in this run;
            same-basename sources get a numeric suffix instead of silently
            sharing (and clobbering) one working directory. The chosen label is
            added to the set.

    Raises:
        CollectionError: unreadable archive, unrecognized layout, no supported
            artifacts, or a violated security guard.
    """
    source = Path(source)
    label = _sanitize_label(source.stem if source.is_file() else source.name)
    if used_labels is not None:
        base_label, counter = label, 1
        while label in used_labels:
            counter += 1
            label = f"{base_label}_{counter}"
        used_labels.add(label)
    source_sha256: str | None = None

    if source.is_file():
        if source.suffix.lower() != ".zip":
            raise CollectionError(
                f"{source.name}: only .zip archives or folders are supported as "
                f"collections — {_SUPPORTED_LAYOUTS_TEXT}"
            )
        source_sha256 = sha256_file(source)
        extract_root = Path(work_dir) / label / "extracted"
        if extract_root.exists():
            # A previous run's leftovers must never mix into this run's evidence.
            logger.info("Removing stale extraction directory %s", extract_root)
            shutil.rmtree(extract_root)
        safe_extract_zip(source, extract_root, max_bytes=max_bytes)
    elif source.is_dir():
        extract_root = source
        work_resolved = Path(work_dir).resolve()
        source_resolved = source.resolve()
        if work_resolved == source_resolved or source_resolved in work_resolved.parents:
            raise CollectionError(
                f"the case working directory ({work_dir}) lies INSIDE the collection "
                f"folder {source} — derived files would contaminate the evidence "
                f"tree. Pass a --work-dir outside every collection."
            )
    else:
        raise CollectionError(f"collection path does not exist: {source}")

    layout, effective_root = detect_layout(extract_root)
    evtx, prefetch, amcache = discover_artifacts(effective_root)
    if not (evtx or prefetch or amcache):
        raise CollectionError(
            f"{source.name}: layout '{layout}' recognized but no supported artifacts "
            f"were found (looked for winevt *.evtx, prefetch *.pf, Amcache.hve)"
        )

    tool_info: str | None = None
    if layout == "velociraptor":
        host, host_origin, tool_info = _derive_velociraptor_identity(source, effective_root)
    else:
        host, host_origin = _derive_kape_identity(extract_root, effective_root)
    if host_override:
        host, host_origin = host_override, "cli"
    if not host:
        logger.warning(
            "Collection %s: hostname could not be derived (layout %s); host-less "
            "artifacts will be labeled 'undetermined' in the report — pass --host "
            "to attribute them.",
            source.name, layout,
        )

    collection = Collection(
        source=source, layout=layout, root=effective_root, extract_base=extract_root,
        label=label, host=host, host_origin=host_origin, source_sha256=source_sha256,
        tool_info=tool_info, evtx=evtx, prefetch=prefetch, amcache=amcache,
    )
    logger.info(
        "Collection %s: layout=%s host=%s (%s) — %d evtx, %d prefetch, %d amcache",
        source.name, layout, host or "?", host_origin,
        len(evtx), len(prefetch), len(amcache),
    )
    return collection


# --------------------------------------------------------------------------- #
# Eric Zimmerman tool invocation (evtx/pf/hve -> CSV)
# --------------------------------------------------------------------------- #
def _tool_version(exe: Path) -> str | None:
    """File version of a tool executable (Windows version resource; best effort)."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes

        version_dll = ctypes.windll.version  # type: ignore[attr-defined]
        path = str(exe)
        size = version_dll.GetFileVersionInfoSizeW(path, None)
        if not size:
            return None
        buffer = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(path, 0, size, buffer):
            return None
        value = ctypes.c_void_p()
        length = ctypes.c_uint()
        if not version_dll.VerQueryValueW(
            buffer, "\\", ctypes.byref(value), ctypes.byref(length)
        ):
            return None
        info = ctypes.cast(value, ctypes.POINTER(ctypes.c_uint32 * 13)).contents
        # VS_FIXEDFILEINFO: dwFileVersionMS at index 2, dwFileVersionLS at index 3.
        ms, ls = info[2], info[3]
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except Exception:  # noqa: BLE001 - provenance nicety, never fatal
        return None


def find_ez_tools(
    ez_tools_dir: Path | None, needed: set[str], *, forbidden_roots: list[Path] | None = None
) -> dict[str, Path]:
    """Resolve the needed Eric Zimmerman executables, or fail with ONE clear error.

    Resolution order: the explicit ``ez_tools_dir`` (CLI ``--ez-tools-dir`` or
    the ``tools.ez_tools_dir`` config key), then the PATH. All missing tools are
    reported together so the analyst fixes the setup once, not once per tool.

    ``forbidden_roots`` (the collection extraction roots) is a security guard:
    a tool that resolves to a path inside a collection is refused — nothing
    from evidence is ever executed.
    """
    resolved: dict[str, Path] = {}
    missing: list[str] = []
    for exe_name in sorted(needed):
        candidate: Path | None = None
        if ez_tools_dir is not None:
            direct = Path(ez_tools_dir) / exe_name
            if direct.is_file():
                candidate = direct
        if candidate is None:
            which = shutil.which(exe_name)
            if which:
                candidate = Path(which)
        if candidate is None:
            missing.append(exe_name)
            continue
        candidate = candidate.resolve()
        for root in forbidden_roots or []:
            root_resolved = Path(root).resolve()
            if candidate == root_resolved or root_resolved in candidate.parents:
                raise CollectionError(
                    f"{exe_name} resolves to a path INSIDE a collection "
                    f"({candidate}) — executables from evidence are never run. "
                    f"Point --ez-tools-dir at a trusted tools directory."
                )
        resolved[exe_name] = candidate
    if missing:
        where = (
            f"searched --ez-tools-dir ({ez_tools_dir}) and the PATH"
            if ez_tools_dir is not None
            else "searched the PATH (no --ez-tools-dir given)"
        )
        raise CollectionError(
            "missing Eric Zimmerman tool(s): " + ", ".join(missing) + f" — {where}. "
            "Download them from https://ericzimmerman.github.io/ and pass "
            "--ez-tools-dir <dir> (or set tools.ez_tools_dir in the --detections-config YAML)."
        )
    return resolved


def _run_tool(argv: list[str], tool_name: str) -> None:
    """Run one converter tool, surfacing failures explicitly.

    The child's stdout/stderr are deliberately NOT redirected: EvtxECmd probes
    the console width and crashes when its output is captured (observed with
    1.5.2.0 while building the golden corpus), and streaming the tool output to
    the analyst's terminal is honest about what runs on the evidence.
    """
    logger.info("Running %s: %s", tool_name, " ".join(argv))
    try:
        result = subprocess.run(argv, timeout=_TOOL_TIMEOUT_S)
    except FileNotFoundError as exc:
        raise CollectionError(f"{tool_name} could not be started: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise CollectionError(
            f"{tool_name} timed out after {_TOOL_TIMEOUT_S} s on this collection"
        ) from exc
    if result.returncode != 0:
        raise CollectionError(
            f"{tool_name} exited with code {result.returncode} — the collection was "
            f"NOT fully converted; see the tool output above for the reason"
        )


def convert_collection(
    collection: Collection, *, ez_tools_dir: Path | None, out_dir: Path
) -> tuple[list[Path], dict[str, str]]:
    """Convert the collection's artifacts to CSV with the Eric Zimmerman tools.

    Returns ``(csv_paths, tool_versions)`` where ``csv_paths`` is every CSV the
    tools produced under ``out_dir`` — plus the raw ``.evtx`` files themselves
    when EvtxECmd is not available (they are then read natively) — and
    ``tool_versions`` maps the executable name to its file version (provenance
    for the chain of custody).

    Raises:
        CollectionError: a needed tool is missing or a conversion failed.
    """
    guard = [collection.extract_base, collection.root]
    # Event logs need no external tool: without EvtxECmd they are read natively
    # (parsers.evtx_native) and handed back as .evtx paths instead of CSVs.
    native_evtx = False
    if collection.evtx:
        try:
            find_ez_tools(ez_tools_dir, {"EvtxECmd.exe"}, forbidden_roots=guard)
        except CollectionError as exc:
            if "INSIDE a collection" in str(exc):
                raise
            native_evtx = True
            logger.info("EvtxECmd not found: the %d event log(s) are read natively",
                        len(collection.evtx))
    needed = {
        _TOOL_FOR_ARTIFACT[kind]
        for kind, present in (
            ("evtx", collection.evtx and not native_evtx),
            ("prefetch", collection.prefetch),
            ("amcache", collection.amcache),
        )
        if present
    }
    # Guard anchors: the WHOLE collection tree (extract_base covers wrapper levels
    # above the effective root, where a planted "tool" would otherwise escape).
    tools = find_ez_tools(ez_tools_dir, needed, forbidden_roots=guard)
    if out_dir.exists():
        # Stale CSVs from a previous run would be globbed together with (or
        # instead of) this run's output — remove them first.
        logger.info("Removing stale conversion directory %s", out_dir)
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    label = collection.label

    if collection.evtx and not native_evtx:
        exe = tools["EvtxECmd.exe"]
        _run_tool(
            [str(exe), "-d", str(collection.root), "--csv", str(out_dir),
             "--csvf", f"{label}_evtx.csv"],
            "EvtxECmd",
        )
    if collection.prefetch:
        exe = tools["PECmd.exe"]
        _run_tool(
            [str(exe), "-d", str(collection.root), "--csv", str(out_dir),
             "--csvf", f"{label}_prefetch.csv"],
            "PECmd",
        )
    for index, hve in enumerate(collection.amcache):
        exe = tools["AmcacheParser.exe"]
        suffix = "" if len(collection.amcache) == 1 else f"_{index + 1}"
        _run_tool(
            [str(exe), "-f", str(hve), "--csv", str(out_dir),
             "--csvf", f"{label}_amcache{suffix}.csv"],
            "AmcacheParser",
        )

    csv_paths = sorted(p for p in out_dir.glob("*.csv") if p.is_file())
    if native_evtx:
        csv_paths += list(collection.evtx)
    if not csv_paths:
        raise CollectionError(
            f"{collection.source.name}: the converter tools ran but produced no CSV "
            f"output under {out_dir} — nothing to analyze"
        )
    versions = {name: _tool_version(path) or "unknown" for name, path in tools.items()}
    if native_evtx:
        versions[NATIVE_EVTX_READER] = _native_evtx_version()
    return csv_paths, versions


#: The converter name recorded when event logs were read without EvtxECmd.
NATIVE_EVTX_READER = "evtx (Python, built in)"


def _native_evtx_version() -> str:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("evtx")
    except PackageNotFoundError:
        return "unknown"
