"""Append-only, hash-chained run log for chain of custody.

Every analysis / final report run appends ONE JSON line to
``dfir_audit_log.jsonl`` in the output folder: when, by whom (OS account and
machine), which tool version and detection-config digest, the SHA-256 of every
input and of every file produced. Each entry carries the SHA-256 of the previous
entry (``prev_sha256``) and of itself (``entry_sha256``), so deleting, editing
or reordering a line is detectable with ``dfir-reporter verify-audit``.

This is tamper-EVIDENT, not tamper-proof: someone who can write the folder can
rebuild the whole chain. For legal hold, copy the log (or its last
``entry_sha256``) to write-once storage or into the case record.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import logging
import platform
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

AUDIT_NAME = "dfir_audit_log.jsonl"
_GENESIS = "0" * 64


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _file_entry(item, known: dict[str, str]) -> dict | None:
    path = Path(item)
    entry = {"file": str(path)}
    if str(path) in known:
        entry["sha256"] = known[str(path)]
    elif path.is_file():
        try:
            entry["sha256"] = _sha256(path)
            entry["size"] = path.stat().st_size
        except OSError as exc:
            entry["error"] = type(exc).__name__
    else:
        return None
    return entry


def _last_entry(log: Path) -> dict | None:
    if not log.is_file():
        return None
    last = None
    with open(log, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                last = line
    try:
        return json.loads(last) if last else None
    except json.JSONDecodeError:
        return None


def _operator() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name (service account, container)
        return "unknown"


def record_run(
    out_dir: str | Path, action: str, *, case_name: str = "", case_number: str = "",
    inputs: Iterable = (), outputs: Iterable = (), config_digest: str | None = None,
    known_hashes: dict[str, str] | None = None, extra: dict | None = None,
) -> Path | None:
    """Append one run entry to ``out_dir/dfir_audit_log.jsonl``.

    ``known_hashes`` maps a path to an already computed SHA-256 (evidence the
    import step hashed) so large inputs are not read twice. Failures are logged,
    never raised: the audit log must not abort a finished analysis.
    """
    from . import __version__

    log = Path(out_dir) / AUDIT_NAME
    known = {str(Path(k)): v for k, v in (known_hashes or {}).items()}
    try:
        previous = _last_entry(log)
        entry = {
            "seq": (previous or {}).get("seq", 0) + 1,
            "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "action": action,
            "tool": "DFIR Reporter",
            "version": __version__,
            "operator": _operator(),
            "machine": platform.node() or "unknown",
            "case": case_name,
            "case_number": case_number,
            "config_sha256": config_digest,
            "inputs": [e for e in (_file_entry(p, known) for p in inputs) if e],
            "outputs": [e for e in (_file_entry(p, known) for p in outputs) if e],
            "prev_sha256": (previous or {}).get("entry_sha256", _GENESIS),
        }
        if extra:
            entry["extra"] = extra
        entry["entry_sha256"] = hashlib.sha256(_canonical(entry)).hexdigest()
        log.parent.mkdir(parents=True, exist_ok=True)
        with open(log, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return log
    except OSError as exc:
        logger.warning("Audit log could not be written (%s): %s", log, exc)
        return None


def verify_audit_log(path: str | Path, *, check_files: bool = False) -> tuple[int, list[str]]:
    """Check the chain. Returns ``(entries, problems)``; no problems = intact.

    With ``check_files`` the recorded outputs that still exist are re-hashed, so
    a report edited after the run is reported too.
    """
    problems: list[str] = []
    prev, count = _GENESIS, 0
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            count += 1
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                problems.append(f"line {number}: not valid JSON")
                prev = None
                continue
            claimed = entry.pop("entry_sha256", None)
            if hashlib.sha256(_canonical(entry)).hexdigest() != claimed:
                problems.append(f"line {number}: entry was modified (hash mismatch)")
            if prev is not None and entry.get("prev_sha256") != prev:
                problems.append(f"line {number}: chain broken (an earlier entry was removed, "
                                f"edited or reordered)")
            if check_files:
                for out in entry.get("outputs", []):
                    target = Path(out.get("file", ""))
                    if out.get("sha256") and target.is_file() and _sha256(target) != out["sha256"]:
                        problems.append(f"line {number}: {target.name} changed since the run")
            prev = claimed
    return count, problems
