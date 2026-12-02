"""Collection-input (``--collection``) tests.

Everything runs on SYNTHETIC mini-collections built inside the test (no real
evidence, nothing committed) and the Eric Zimmerman converters are mocked at the
``subprocess.run`` boundary — the fake "tools" copy the smoke fixtures into the
output directory, so the downstream parse→detect→report pipeline is exercised
for real.
"""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from dfir_reporter import collection as collection_mod
from dfir_reporter.collection import (
    CollectionError,
    convert_collection,
    detect_layout,
    find_ez_tools,
    prepare_collection,
    safe_extract_zip,
    sha256_file,
)

SMOKE = Path(__file__).parent / "data" / "smoke"


# --------------------------------------------------------------------------- #
# Synthetic collection builders (created per test in tmp_path)
# --------------------------------------------------------------------------- #
def _build_velo_tree(base: Path, *, metadata: bool = True) -> Path:
    """Velociraptor offline-collector layout: uploads/<accessor>/... tree."""
    device = base / "uploads" / "auto" / "C%3A" / "Windows"
    logs = device / "System32" / "winevt" / "Logs"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile\x00synthetic-security")
    (logs / "System.evtx").write_bytes(b"ElfFile\x00synthetic-system")
    prefetch = device / "prefetch"
    prefetch.mkdir(parents=True)
    (prefetch / "EVIL.EXE-AABBCCDD.pf").write_bytes(b"MAM\x04synthetic-pf")
    amcache = device / "appcompat" / "Programs"
    amcache.mkdir(parents=True)
    (amcache / "Amcache.hve").write_bytes(b"regf synthetic-amcache")
    if metadata:
        (base / "collection_context.json").write_text(
            json.dumps({"session": {"Hostname": "WS01.corp.local", "version": "0.72.4"}}),
            encoding="utf-8",
        )
    return base

def _build_kape_tree(base: Path, *, wrapper: str | None = None) -> Path:
    """KAPE target-output layout: a drive-letter tree, optionally %m-wrapped."""
    root = base / wrapper if wrapper else base
    logs = root / "C" / "Windows" / "System32" / "winevt" / "Logs"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile\x00synthetic-kape")
    return base

def _zip_tree(tree: Path, zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w") as archive:
        for path in sorted(tree.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(tree).as_posix())
    return zip_path

def _fake_ez_dir(base: Path, *names: str) -> Path:
    """A tools dir holding placeholder EZ executables (never actually run)."""
    tools = base / "eztools"
    tools.mkdir()
    for name in names or ("EvtxECmd.exe", "PECmd.exe", "AmcacheParser.exe"):
        (tools / name).write_bytes(b"MZ fake tool")
    return tools


class _FakeCompleted:
    def __init__(self, returncode: int = 0) -> None:
        self.returncode = returncode


def _fake_converters(monkeypatch, *, returncode: int = 0, calls: list | None = None):
    """Mock ``subprocess.run`` inside the collection module: record the argv and
    behave like the real converters by dropping smoke-fixture CSVs into --csv."""

    def fake_run(argv, timeout=None, **kwargs):  # noqa: ARG001 - subprocess-compatible
        if calls is not None:
            calls.append(list(argv))
        if returncode == 0:
            out_dir = Path(argv[argv.index("--csv") + 1])
            csvf = argv[argv.index("--csvf") + 1]
            exe = Path(argv[0]).name.lower()
            if "evtxecmd" in exe:
                shutil.copy(SMOKE / "smoke_evtx.csv", out_dir / csvf)
            elif "pecmd" in exe:
                shutil.copy(SMOKE / "smoke_prefetch.csv", out_dir / csvf)
                # PECmd really writes a second, differently-shaped timeline CSV;
                # the dispatcher must skip it with a warning, not crash.
                (out_dir / f"{Path(csvf).stem}_Timeline.csv").write_text(
                    "RunTime,ExecutableName\n2026-01-10 21:12:00,EVIL.EXE\n", encoding="utf-8"
                )
            elif "amcacheparser" in exe:
                shutil.copy(SMOKE / "smoke_amcache.csv", out_dir / csvf)
        return _FakeCompleted(returncode)

    monkeypatch.setattr(collection_mod.subprocess, "run", fake_run)


# --------------------------------------------------------------------------- #
# Layout detection
# --------------------------------------------------------------------------- #
def test_detect_layout_velociraptor(tmp_path: Path) -> None:
    tree = _build_velo_tree(tmp_path / "col")
    layout, root = detect_layout(tree)
    assert layout == "velociraptor"
    assert root == tree

def test_detect_layout_kape_and_wrapped(tmp_path: Path) -> None:
    plain = _build_kape_tree(tmp_path / "plain")
    assert detect_layout(plain) == ("kape", plain)
    wrapped = _build_kape_tree(tmp_path / "wrapped", wrapper="WS02")
    layout, root = detect_layout(wrapped)
    assert layout == "kape"
    assert root.name == "WS02"  # descended into the %m wrapper folder

def test_detect_layout_unknown_lists_supported(tmp_path: Path) -> None:
    (tmp_path / "random").mkdir()
    (tmp_path / "random" / "notes.txt").write_text("x", encoding="utf-8")
    with pytest.raises(CollectionError) as excinfo:
        detect_layout(tmp_path)
    message = str(excinfo.value)
    assert "Velociraptor" in message and "KAPE" in message  # supported layouts listed


# --------------------------------------------------------------------------- #
# Zip safety: zip-slip + size caps
# --------------------------------------------------------------------------- #
def test_zip_slip_traversal_refused(tmp_path: Path) -> None:
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as archive:
        archive.writestr("../escaped.txt", "pwned")
    with pytest.raises(CollectionError, match="zip-slip"):
        safe_extract_zip(evil, tmp_path / "work" / "extracted", max_bytes=1 << 20)
    assert not (tmp_path / "escaped.txt").exists()
    assert not (tmp_path / "work" / "escaped.txt").exists()

def test_zip_absolute_member_refused(tmp_path: Path) -> None:
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as archive:
        archive.writestr("C:/evil.txt", "pwned")
    with pytest.raises(CollectionError, match="absolute"):
        safe_extract_zip(evil, tmp_path / "out", max_bytes=1 << 20)

def test_zip_size_cap_enforced(tmp_path: Path) -> None:
    big = tmp_path / "big.zip"
    with zipfile.ZipFile(big, "w") as archive:
        archive.writestr("uploads/blob.bin", b"A" * 4096)
    with pytest.raises(CollectionError, match="limit"):
        safe_extract_zip(big, tmp_path / "out", max_bytes=1024)

def test_zip_reserved_device_names_refused(tmp_path: Path) -> None:
    """NUL/COM1/... members would 'extract' into Windows DEVICES (bytes silently
    vanish, or the extraction hangs on real hardware) — refused up front."""
    for member in ("NUL", "uploads/auto/winevt/Logs/NUL", "COM1", "NUL.evtx", "lpt1 "):
        evil = tmp_path / f"evil_{member.replace('/', '_').strip()}.zip"
        with zipfile.ZipFile(evil, "w") as archive:
            archive.writestr(member, "gone")
        with pytest.raises(CollectionError, match="device"):
            safe_extract_zip(evil, tmp_path / "out", max_bytes=1 << 20)


def test_zip_backslash_members(tmp_path: Path) -> None:
    """Windows-built archivers emit backslash separators: traversal must still be
    refused and legit members must extract into nested directories."""
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as archive:
        archive.writestr("..\\escaped.txt", "pwned")
    with pytest.raises(CollectionError, match="zip-slip"):
        safe_extract_zip(evil, tmp_path / "work" / "extracted", max_bytes=1 << 20)
    assert not (tmp_path / "escaped.txt").exists()
    good = tmp_path / "good.zip"
    with zipfile.ZipFile(good, "w") as archive:
        archive.writestr("uploads\\auto\\Security.evtx", "ElfFile")
    dest = tmp_path / "out"
    safe_extract_zip(good, dest, max_bytes=1 << 20)
    assert (dest / "uploads" / "auto" / "Security.evtx").is_file()


def test_zip_member_count_cap(tmp_path: Path, monkeypatch) -> None:
    """A byte cap alone does not stop millions of zero-byte entries (inode/MFT
    exhaustion); the member-count cap must refuse such archives."""
    monkeypatch.setattr(collection_mod, "MAX_ZIP_MEMBERS", 5)
    bomb = tmp_path / "members.zip"
    with zipfile.ZipFile(bomb, "w") as archive:
        for index in range(6):
            archive.writestr(f"uploads/empty_{index}", "")
    with pytest.raises(CollectionError, match="member"):
        safe_extract_zip(bomb, tmp_path / "out", max_bytes=1 << 20)


def test_zip_extraction_preserves_content(tmp_path: Path) -> None:
    tree = _build_velo_tree(tmp_path / "src")
    archive = _zip_tree(tree, tmp_path / "Collection-WS01-2026-07-01.zip")
    dest = tmp_path / "out"
    safe_extract_zip(archive, dest, max_bytes=1 << 20)
    extracted = dest / "uploads" / "auto" / "C%3A" / "Windows" / "System32" / (
        "winevt") / "Logs" / "Security.evtx"
    assert extracted.read_bytes() == b"ElfFile\x00synthetic-security"


# --------------------------------------------------------------------------- #
# prepare_collection: identity (host + origin + tool) and inventory
# --------------------------------------------------------------------------- #
def test_prepare_velo_zip_metadata_host_and_hash(tmp_path: Path) -> None:
    tree = _build_velo_tree(tmp_path / "src", metadata=True)
    archive = _zip_tree(tree, tmp_path / "Collection-IGNORED-2026-07-01T10_00_00Z.zip")
    col = prepare_collection(archive, work_dir=tmp_path / "work")
    assert col.layout == "velociraptor"
    assert col.host == "WS01"                 # metadata FQDN, domain stripped
    assert col.host_origin == "metadata"      # metadata wins over the archive name
    assert col.tool_info == "Velociraptor 0.72.4"
    assert col.source_sha256 == sha256_file(archive)
    assert len(col.evtx) == 2 and len(col.prefetch) == 1 and len(col.amcache) == 1

def test_prepare_velo_archive_name_fallback(tmp_path: Path) -> None:
    tree = _build_velo_tree(tmp_path / "src", metadata=False)
    archive = _zip_tree(tree, tmp_path / "Collection-WIN-DC01-2026-07-01T10_00_00Z.zip")
    col = prepare_collection(archive, work_dir=tmp_path / "work")
    assert col.host == "WIN-DC01"             # dashes inside the hostname survive
    assert col.host_origin == "archive-name"
    assert col.tool_info is None

def test_prepare_velo_uploads_jsonl_metadata(tmp_path: Path) -> None:
    """Real offline-collector output ships uploads.json as JSONL; the per-line
    fallback and the 'uploads.json' filename must both keep working."""
    tree = _build_velo_tree(tmp_path / "randomfolder", metadata=False)
    (tree / "uploads.json").write_text(
        json.dumps({"vfs_path": "C%3A/Windows/foo", "file_size": 1}) + "\n"
        + json.dumps({"Hostname": "WS09.corp.local", "version": "0.72.4"}) + "\n",
        encoding="utf-8",
    )
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    assert (col.host, col.host_origin) == ("WS09", "metadata")
    assert col.tool_info == "Velociraptor 0.72.4"


def test_prepare_same_basename_labels_deduped(tmp_path: Path) -> None:
    """Two collections with the same archive basename must NOT share (and
    clobber) one working directory."""
    used: set[str] = set()
    cols = []
    for sub in ("a", "b"):
        tree = _build_velo_tree(tmp_path / sub / "src", metadata=False)
        archive = _zip_tree(tree, tmp_path / sub / "Collection-WS01-2026-07-01.zip")
        cols.append(prepare_collection(archive, work_dir=tmp_path / "work", used_labels=used))
    assert cols[0].label != cols[1].label
    assert cols[0].extract_base != cols[1].extract_base
    assert all(col.evtx for col in cols)  # both collections' evidence survived


def test_prepare_cleans_stale_extraction(tmp_path: Path) -> None:
    """Leftovers from a previous run must never mix into this run's evidence."""
    tree = _build_velo_tree(tmp_path / "src", metadata=False)
    archive = _zip_tree(tree, tmp_path / "Collection-WS01-2026-07-01.zip")
    col = prepare_collection(archive, work_dir=tmp_path / "work")
    stale = col.extract_base / "uploads" / "auto" / "STALE-OLD-RUN.evtx"
    stale.write_bytes(b"ElfFile\x00stale")
    col2 = prepare_collection(archive, work_dir=tmp_path / "work")
    assert not stale.exists()
    assert len(col2.evtx) == len(col.evtx)


def test_prepare_work_dir_inside_folder_collection_refused(tmp_path: Path) -> None:
    tree = _build_velo_tree(tmp_path / "col")
    with pytest.raises(CollectionError, match="INSIDE"):
        prepare_collection(tree, work_dir=tree / "work")


def test_prepare_kape_folder_wrapper_host(tmp_path: Path) -> None:
    tree = _build_kape_tree(tmp_path / "kape_out", wrapper="WS02")
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    assert (col.layout, col.host, col.host_origin) == ("kape", "WS02", "folder-name")
    assert col.source_sha256 is None          # folder input: no archive to hash

def test_prepare_kape_underivable_host_is_explicit_not_fatal(tmp_path: Path) -> None:
    tree = _build_kape_tree(tmp_path / "kape_out")
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    assert col.host is None and col.host_origin == "none"

def test_prepare_host_override_wins(tmp_path: Path) -> None:
    tree = _build_velo_tree(tmp_path / "src", metadata=True)
    col = prepare_collection(tree, work_dir=tmp_path / "work", host_override="MANUAL-01")
    assert (col.host, col.host_origin) == ("MANUAL-01", "cli")

def test_prepare_no_artifacts_is_explicit_error(tmp_path: Path) -> None:
    (tmp_path / "col" / "uploads").mkdir(parents=True)
    (tmp_path / "col" / "uploads" / "readme.txt").write_text("empty", encoding="utf-8")
    with pytest.raises(CollectionError, match="no supported artifacts"):
        prepare_collection(tmp_path / "col", work_dir=tmp_path / "work")

def test_prepare_non_zip_file_refused(tmp_path: Path) -> None:
    weird = tmp_path / "collection.7z"
    weird.write_bytes(b"7z")
    with pytest.raises(CollectionError, match="zip"):
        prepare_collection(weird, work_dir=tmp_path / "work")


# --------------------------------------------------------------------------- #
# EZ tool resolution + the never-execute-evidence guard
# --------------------------------------------------------------------------- #
def test_find_ez_tools_reports_all_missing_at_once(tmp_path: Path, monkeypatch) -> None:
    tools = _fake_ez_dir(tmp_path, "EvtxECmd.exe")  # PECmd/AmcacheParser absent
    # A dev machine may genuinely have the EZ tools on PATH; neutralize it so
    # the missing-tools branch is deterministic everywhere.
    monkeypatch.setattr(collection_mod.shutil, "which", lambda name: None)
    with pytest.raises(CollectionError) as excinfo:
        find_ez_tools(tools, {"EvtxECmd.exe", "PECmd.exe", "AmcacheParser.exe"})
    message = str(excinfo.value)
    missing_part = message.split("—")[0]
    assert "PECmd.exe" in missing_part and "AmcacheParser.exe" in missing_part
    assert "EvtxECmd.exe" not in missing_part  # the found tool is not listed as missing
    assert "--ez-tools-dir" in message

def test_find_ez_tools_resolves_from_dir(tmp_path: Path) -> None:
    tools = _fake_ez_dir(tmp_path)
    resolved = find_ez_tools(tools, {"EvtxECmd.exe"})
    assert resolved["EvtxECmd.exe"].name == "EvtxECmd.exe"

def test_tool_inside_collection_is_never_executed(tmp_path: Path) -> None:
    tree = _build_velo_tree(tmp_path / "col")
    planted = tree / "uploads" / "EvtxECmd.exe"   # attacker plants a "tool" in evidence
    planted.write_bytes(b"MZ evil")
    with pytest.raises(CollectionError, match="never run"):
        find_ez_tools(tree / "uploads", {"EvtxECmd.exe"}, forbidden_roots=[tree])


# --------------------------------------------------------------------------- #
# convert_collection: argv contract + failure surfacing
# --------------------------------------------------------------------------- #
def test_convert_invokes_expected_tools(tmp_path: Path, monkeypatch) -> None:
    tree = _build_velo_tree(tmp_path / "src", metadata=True)
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    tools = _fake_ez_dir(tmp_path)
    calls: list[list[str]] = []
    _fake_converters(monkeypatch, calls=calls)
    csvs, versions = convert_collection(col, ez_tools_dir=tools, out_dir=tmp_path / "csv")
    invoked = {Path(argv[0]).name for argv in calls}
    assert invoked == {"EvtxECmd.exe", "PECmd.exe", "AmcacheParser.exe"}
    for argv in calls:  # tools write into the work dir and NEVER run from evidence
        assert str(tmp_path / "csv") in argv
        assert not str(argv[0]).startswith(str(col.root))
    evtx_argv = next(a for a in calls if "EvtxECmd" in a[0])
    assert evtx_argv[evtx_argv.index("-d") + 1] == str(col.root)
    amcache_argv = next(a for a in calls if "AmcacheParser" in a[0])
    assert amcache_argv[amcache_argv.index("-f") + 1] == str(col.amcache[0])
    assert len(csvs) == 4  # evtx + prefetch + prefetch-timeline + amcache
    assert set(versions) == {"EvtxECmd.exe", "PECmd.exe", "AmcacheParser.exe"}

def test_convert_evtx_only_requires_only_evtxecmd(tmp_path: Path, monkeypatch) -> None:
    """Only the tools for artifact kinds actually present are required — an
    EVTX-only collection must not demand PECmd/AmcacheParser."""
    tree = _build_kape_tree(tmp_path / "kape_out")  # evtx only, no .pf / Amcache.hve
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    tools = _fake_ez_dir(tmp_path, "EvtxECmd.exe")  # the other tools deliberately absent
    monkeypatch.setattr(collection_mod.shutil, "which", lambda name: None)
    calls: list[list[str]] = []
    _fake_converters(monkeypatch, calls=calls)
    csvs, versions = convert_collection(col, ez_tools_dir=tools, out_dir=tmp_path / "csv")
    assert {Path(argv[0]).name for argv in calls} == {"EvtxECmd.exe"}
    assert set(versions) == {"EvtxECmd.exe"}
    assert csvs



def test_convert_without_evtxecmd_reads_event_logs_natively(tmp_path: Path, monkeypatch) -> None:
    """No EvtxECmd: the event logs are handed back as .evtx paths (read by the
    native reader) instead of failing the collection; nothing is executed."""
    from dfir_reporter.collection import NATIVE_EVTX_READER

    tree = _build_kape_tree(tmp_path / "kape_out")  # evtx only
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    monkeypatch.setattr(collection_mod.shutil, "which", lambda name: None)
    calls: list[list[str]] = []
    _fake_converters(monkeypatch, calls=calls)
    files, versions = convert_collection(col, ez_tools_dir=None, out_dir=tmp_path / "csv")
    assert calls == []
    assert files == list(col.evtx) and all(p.suffix.lower() == ".evtx" for p in files)
    assert set(versions) == {NATIVE_EVTX_READER}

def test_convert_cleans_stale_csv_dir(tmp_path: Path, monkeypatch) -> None:
    tree = _build_velo_tree(tmp_path / "src")
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    out_dir = tmp_path / "csv"
    out_dir.mkdir()
    (out_dir / "stale_old_run.csv").write_text("old,run\n", encoding="utf-8")
    _fake_converters(monkeypatch)
    csvs, _versions = convert_collection(
        col, ez_tools_dir=_fake_ez_dir(tmp_path), out_dir=out_dir
    )
    assert not any(p.name == "stale_old_run.csv" for p in csvs)


def test_planted_tool_at_wrapper_level_refused(tmp_path: Path, monkeypatch) -> None:
    """A 'tool' planted at a zip wrapper level sits OUTSIDE the effective layout
    root but still inside the collection — the never-execute guard must anchor
    on the whole extracted tree."""
    src = _build_kape_tree(tmp_path / "src", wrapper="WS02")
    (src / "EvtxECmd.exe").write_bytes(b"MZ planted")  # wrapper level, outside WS02/
    archive = _zip_tree(src, tmp_path / "kape_ws02.zip")
    col = prepare_collection(archive, work_dir=tmp_path / "work")
    assert col.root.name == "WS02" and col.extract_base != col.root
    monkeypatch.setattr(collection_mod.shutil, "which", lambda name: None)
    with pytest.raises(CollectionError, match="never run"):
        convert_collection(
            col, ez_tools_dir=col.extract_base, out_dir=tmp_path / "csv"
        )


def test_convert_tool_failure_is_explicit(tmp_path: Path, monkeypatch) -> None:
    tree = _build_velo_tree(tmp_path / "src")
    col = prepare_collection(tree, work_dir=tmp_path / "work")
    tools = _fake_ez_dir(tmp_path)
    _fake_converters(monkeypatch, returncode=2)
    with pytest.raises(CollectionError, match="EvtxECmd.*code 2"):
        convert_collection(col, ez_tools_dir=tools, out_dir=tmp_path / "csv")


# --------------------------------------------------------------------------- #
# Config plumbing: tools.ez_tools_dir in detections.yaml
# --------------------------------------------------------------------------- #
def test_detection_config_reads_ez_tools_dir(tmp_path: Path) -> None:
    from dfir_reporter.detections.engine import DetectionConfig

    yaml_path = tmp_path / "detections.yaml"
    yaml_path.write_text('tools:\n  ez_tools_dir: "C:\\\\Tools\\\\EZ"\n', encoding="utf-8")
    assert DetectionConfig.from_yaml(yaml_path).ez_tools_dir == "C:\\Tools\\EZ"
    assert DetectionConfig().ez_tools_dir is None
    assert DetectionConfig.from_mapping({"tools": {"ez_tools_dir": 42}}).ez_tools_dir is None


# --------------------------------------------------------------------------- #
# End to end: collector zip -> report, via the CLI (converters mocked)
# --------------------------------------------------------------------------- #
def test_cli_collection_end_to_end(tmp_path: Path, monkeypatch) -> None:
    from dfir_reporter.cli import cli

    tree = _build_velo_tree(tmp_path / "src", metadata=False)
    archive = _zip_tree(tree, tmp_path / "Collection-WS01-2026-07-01T10_00_00Z.zip")
    tools = _fake_ez_dir(tmp_path)
    _fake_converters(monkeypatch)
    # Word-COM field refresh is out of scope here (slow, environment-dependent).
    monkeypatch.setattr("dfir_reporter.cli._update_fields_with_word", lambda path: False)

    out_docx = tmp_path / "out" / "report.docx"
    timeline = tmp_path / "out" / "timeline.csv"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["analyze", "--collection", str(archive), "--output", str(out_docx),
         "--ez-tools-dir", str(tools), "--work-dir", str(tmp_path / "work"),
         "--export-timeline", str(timeline), "--lang", "en"],
    )
    assert result.exit_code == 0, result.output
    assert out_docx.is_file()
    text = timeline.read_text(encoding="utf-8-sig")
    # Host-less Prefetch/Amcache rows were attributed to the collection's host
    # (derived from the archive name), and EVTX rows kept their own Computer.
    prefetch_rows = [line for line in text.splitlines() if "Prefetch" in line]
    assert prefetch_rows and all(",WS01," in row for row in prefetch_rows)

def test_cli_two_collections_end_to_end(tmp_path: Path, monkeypatch) -> None:
    """Two collections = two hosts: each collection's host-less artifacts must be
    attributed to ITS OWN host, and neither collection's data may be lost —
    including when the archives share a basename (label dedup)."""
    from dfir_reporter.cli import cli

    archives = []
    for sub, host in (("a", "HOSTA"), ("b", "HOSTB")):
        tree = _build_velo_tree(tmp_path / sub / "src", metadata=False)
        (tree / "collection_context.json").write_text(
            json.dumps({"Hostname": f"{host}.corp.local"}), encoding="utf-8"
        )
        # Same basename on purpose: the labels must be deduped, not clobbered.
        archives.append(_zip_tree(tree, tmp_path / sub / "Collection-X-2026-07-01.zip"))
    tools = _fake_ez_dir(tmp_path)
    _fake_converters(monkeypatch)
    monkeypatch.setattr("dfir_reporter.cli._update_fields_with_word", lambda path: False)

    timeline = tmp_path / "out" / "timeline.csv"
    result = CliRunner().invoke(
        cli,
        ["analyze", "--collection", str(archives[0]), "--collection", str(archives[1]),
         "--output", str(tmp_path / "out" / "r.docx"), "--ez-tools-dir", str(tools),
         "--work-dir", str(tmp_path / "work"), "--export-timeline", str(timeline),
         "--lang", "en"],
    )
    assert result.exit_code == 0, result.output
    prefetch_rows = [
        line for line in timeline.read_text(encoding="utf-8-sig").splitlines()
        if "Prefetch" in line
    ]
    hosta_rows = [row for row in prefetch_rows if ",HOSTA," in row]
    hostb_rows = [row for row in prefetch_rows if ",HOSTB," in row]
    assert hosta_rows and hostb_rows           # both collections' evidence survived
    assert len(hosta_rows) == len(hostb_rows)  # identical inputs -> identical rows
    assert len(prefetch_rows) == len(hosta_rows) + len(hostb_rows)  # no unattributed


def test_cli_input_plus_collection_combined(tmp_path: Path, monkeypatch) -> None:
    """--input events must NOT inherit the collection's host; the collection's
    host-less events must."""
    from dfir_reporter.cli import cli

    tree = _build_velo_tree(tmp_path / "src", metadata=False)
    archive = _zip_tree(tree, tmp_path / "Collection-WS01-2026-07-01T10_00_00Z.zip")
    input_csv = tmp_path / "input_prefetch.csv"
    input_csv.write_text(
        (SMOKE / "smoke_prefetch.csv").read_text(encoding="utf-8")
        .replace("EVIL.EXE", "INPUTONLY.EXE"),
        encoding="utf-8",
    )
    tools = _fake_ez_dir(tmp_path)
    _fake_converters(monkeypatch)
    monkeypatch.setattr("dfir_reporter.cli._update_fields_with_word", lambda path: False)

    timeline = tmp_path / "out" / "timeline.csv"
    result = CliRunner().invoke(
        cli,
        ["analyze", "--input", str(input_csv), "--collection", str(archive),
         "--output", str(tmp_path / "out" / "r.docx"), "--ez-tools-dir", str(tools),
         "--work-dir", str(tmp_path / "work"), "--export-timeline", str(timeline),
         "--lang", "en"],
    )
    assert result.exit_code == 0, result.output
    rows = timeline.read_text(encoding="utf-8-sig").splitlines()
    input_rows = [row for row in rows if "INPUTONLY" in row]
    collection_rows = [row for row in rows if "EVIL.EXE" in row]
    assert input_rows and not any(",WS01," in row for row in input_rows)
    assert collection_rows and all(",WS01," in row for row in collection_rows)


def test_cli_requires_input_or_collection(tmp_path: Path) -> None:
    from dfir_reporter.cli import cli

    result = CliRunner().invoke(cli, ["analyze", "--output", str(tmp_path / "r.docx")])
    assert result.exit_code == 1
    assert "--collection" in result.output

def test_cli_multi_collection_host_is_ambiguous(tmp_path: Path) -> None:
    from dfir_reporter.cli import cli

    first = _zip_tree(_build_velo_tree(tmp_path / "a"), tmp_path / "Collection-A-2026-07-01.zip")
    second = _zip_tree(_build_velo_tree(tmp_path / "b"), tmp_path / "Collection-B-2026-07-01.zip")
    result = CliRunner().invoke(
        cli,
        ["analyze", "--collection", str(first), "--collection", str(second),
         "--host", "MANUAL", "--output", str(tmp_path / "r.docx")],
    )
    assert result.exit_code == 1
    assert "--host" in result.output


# --------------------------------------------------------------------------- #
# GUI service parity: raw collection through run_draft_analysis
# --------------------------------------------------------------------------- #
def test_service_raw_collection_end_to_end(tmp_path: Path, monkeypatch) -> None:
    from dfir_reporter.casefile import load_case, save_case
    from dfir_reporter.service import AnalysisRequest, run_draft_analysis

    tree = _build_velo_tree(tmp_path / "src", metadata=False)
    archive = _zip_tree(tree, tmp_path / "Collection-WS07-2026-07-01T10_00_00Z.zip")
    tools = _fake_ez_dir(tmp_path)
    _fake_converters(monkeypatch)
    empty_sigma = tmp_path / "sigma"
    empty_sigma.mkdir()
    out = tmp_path / "out"

    result = run_draft_analysis(
        AnalysisRequest(evidence_folder=str(archive), case_id="GUI-COL", output_folder=str(out),
                        raw_collection=True, ez_tools_dir=str(tools), language="en"),
        sigma_dir=empty_sigma)

    prefetch_hosts = {e.host for e in result.case.events if e.source_artifact == "Prefetch"}
    assert prefetch_hosts == {"WS07"}  # derived from the archive name
    assert result.collections and result.collections[0]["layout"] == "velociraptor"
    assert archive in result.input_paths  # the original zip is hashed, not only CSVs
    assert result.report_path.is_file()
    # The collection table survives a save/load round-trip (for a later FINAL).
    case_path = save_case(out / "GUI-COL.dfircase", result=result, update_recent=False)
    assert load_case(case_path).result.collections == result.collections


def test_service_raw_collection_missing_tools_fails_clearly(tmp_path: Path, monkeypatch) -> None:
    from dfir_reporter.service import AnalysisRequest, run_draft_analysis

    tree = _build_velo_tree(tmp_path / "src", metadata=False)
    monkeypatch.setattr(collection_mod.shutil, "which", lambda name: None)
    with pytest.raises(CollectionError, match="missing Eric Zimmerman tool"):
        run_draft_analysis(AnalysisRequest(
            evidence_folder=str(tree), case_id="C", output_folder=str(tmp_path / "out"),
            raw_collection=True))
