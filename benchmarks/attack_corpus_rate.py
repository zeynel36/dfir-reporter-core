"""Detection rate on the full public EVTX attack corpora.

Every recording in sbousseaden/EVTX-ATTACK-SAMPLES and
mdecrevoisier/EVTX-to-MITRE-Attack is a labelled attack: its folder names the
ATT&CK tactic (e.g. ``Credential Access`` / ``TA0006-Credential Access``). This
script runs the full engine (built-in rules + bundled Sigma) on each recording
on its own and reports, per tactic:

* **detected** — at least one genuine (non-benign) finding;
* **tactic hit** — a finding mapped to the recording's own tactic.

It measures recall on known-bad data only; false positives need benign data
and are not measured here. The corpora are not vendored (one is GPL-3.0):
download and convert them first (see ``tests/corpus/SOURCES.md``), then::

    python benchmarks/attack_corpus_rate.py <folder of extracted .evtx> [--out results.json]

The EVTX files are read IN MEMORY by the tool's native reader
(``parsers.evtx_native``) — no text copy is written: the recordings hold
attacker command lines, and antivirus quarantines such text files (EvtxECmd
also aborts on corpus paths longer than 260 characters).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

#: Folder names -> ATT&CK tactic keys (as used by detections.chain._ORDER).
_TACTICS = {
    "initial access": "initial_access", "execution": "execution",
    "persistence": "persistence", "privilege escalation": "privilege_escalation",
    "defense evasion": "defense_evasion", "credential access": "credential_access",
    "discovery": "discovery", "lateral movement": "lateral_movement",
    "collection": "collection", "command and control": "command_and_control",
    "exfiltration": "exfiltration", "impact": "impact",
}


def label(source_file: str) -> tuple[str, str]:
    """``(tactic key or "other", recording name)`` from a SourceFile path."""
    parts = re.split(r"[\\/]", source_file)
    for part in parts:
        name = re.sub(r"^TA\d{4}-", "", part).strip().lower()
        if name in _TACTICS:
            return _TACTICS[name], parts[-1]
    return "other", parts[-1]


def read_evtx(path: Path) -> list:
    """Events of one ``.evtx`` file, read in memory by the product's own native
    reader (``parsers.evtx_native``) — the same path a raw log takes in the tool."""
    return list(iter_evtx(path))


def iter_evtx(path: Path):
    """Like :func:`read_evtx`, one event at a time (for logs too big for RAM)."""
    from dfir_reporter.parsers.evtx_native import iter_evtx as native

    errors: list[str] = []
    try:
        yield from native(path, "en", errors)
    except Exception as exc:  # noqa: BLE001 - one unreadable recording must not stop the run
        errors.append(str(exc))
    if errors:
        print(f"  unreadable: {path.name}: {errors[0]}", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("folder", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    from dfir_reporter.detections.chain import _tactic_catalog, _tactics
    from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
    from dfir_reporter.detections.sigma import load_sigma_ruleset
    from dfir_reporter.workflow import resolve_detections_config, resolve_sigma_dir

    groups: dict[str, list] = {}
    for path in sorted(args.folder.rglob("*")):
        if path.suffix.lower() == ".evtx":
            groups[str(path.relative_to(args.folder))] = read_evtx(path)
    config = DetectionConfig.from_yaml(resolve_detections_config(None))
    # Pinned: the bundled config takes the machine's zone (`auto`); the
    # published numbers must not depend on where they were measured.
    config.working_hours_tz_offset = 0
    ruleset = load_sigma_ruleset(resolve_sigma_dir(None))
    catalog = _tactic_catalog()

    rows = []
    for source, evs in sorted(groups.items()):
        tactic, name = label(source)
        findings = [f for f in run_all_detections(evs, config, lang="en", sigma_ruleset=ruleset)
                    if not f.benign_reason and f.source_engine != "correlation"]
        tactics = set().union(*(_tactics(f, catalog) for f in findings)) if findings else set()
        rows.append({"file": source, "name": name, "tactic": tactic, "events": len(evs),
                     "findings": [f.title for f in findings],
                     "detected": bool(findings), "tactic_hit": tactic in tactics})

    by_tactic: dict[str, Counter] = defaultdict(Counter)
    for row in rows:
        c = by_tactic[row["tactic"]]
        c["n"] += 1
        c["detected"] += row["detected"]
        c["tactic_hit"] += row["tactic_hit"]
    total = Counter()
    print(f"{'tactic':22s} {'n':>4s} {'detected':>9s} {'tactic hit':>11s}")
    for tactic, c in sorted(by_tactic.items(), key=lambda kv: -kv[1]["n"]):
        total.update(c)
        print(f"{tactic:22s} {c['n']:4d} {c['detected'] / c['n']:9.0%} "
              f"{c['tactic_hit'] / c['n']:11.0%}")
    print(f"{'ALL':22s} {total['n']:4d} {total['detected'] / total['n']:9.0%} "
          f"{total['tactic_hit'] / total['n']:11.0%}")
    if args.out:
        args.out.write_text(json.dumps({"rows": rows}, indent=1, ensure_ascii=False),
                            encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
