"""False alarms on clean Windows systems (NextronSystems/evtx-baseline).

The baseline recordings are full event logs of freshly installed Windows
clients and servers (Sysmon included) on which only ordinary software was
installed and used — no attack. Every genuine (non-benign) finding the engine
reports on them is therefore a false alarm. Each system (top-level folder) is
analysed as one case, the way an analyst would load it, and the findings are
listed with the rule module that produced them::

    python benchmarks/benign_baseline_rate.py <folder of extracted systems> [--out fp.json]

Download the ``*.tgz`` release assets of
https://github.com/NextronSystems/evtx-baseline (Apache-2.0) and extract each
into its own subfolder first. The EVTX files are read in memory, exactly as in
``attack_corpus_rate.py``.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from attack_corpus_rate import iter_evtx, read_evtx  # noqa: E402


def _tag_rules() -> dict[int, str]:
    """Wrap every registered rule so each finding remembers its rule's module."""
    from dfir_reporter.detections import engine

    engine.run_all_detections([], engine.DetectionConfig())   # import every rule module
    origin: dict[int, str] = {}

    def wrap(func):
        def tagged(events, config):
            found = func(events, config)
            for finding in found:
                origin[id(finding)] = f"{func.__module__.rsplit('.', 1)[-1]}.{func.__name__}"
            return found
        tagged.__name__ = func.__name__
        tagged.__module__ = func.__module__
        return tagged

    engine.RULES[:] = [wrap(f) for f in engine.RULES]
    return origin


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("folder", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--chunk", type=int, default=200_000,
                    help="events per slice of a big log")
    ap.add_argument("--big-mb", type=int, default=50,
                    help="logs at least this big are read in slices")
    args = ap.parse_args()

    from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
    from dfir_reporter.detections.sigma import load_sigma_ruleset
    from dfir_reporter.workflow import resolve_detections_config, resolve_sigma_dir

    origin = _tag_rules()
    config = DetectionConfig.from_yaml(resolve_detections_config(None))
    # Pinned: the bundled config takes the machine's zone (`auto`); the
    # published numbers must not depend on where they were measured.
    config.working_hours_tz_offset = 0
    ruleset = load_sigma_ruleset(resolve_sigma_dir(None))

    def analyse(events: list, found: dict) -> None:
        for f in run_all_detections(events, config, lang="en", sigma_ruleset=ruleset):
            if f.benign_reason or f.source_engine == "correlation":
                continue
            rule = origin.get(id(f)) or f"{f.source_engine or 'builtin'}"
            row = found.setdefault((rule, f.title), {"severity": str(f.severity), "rule": rule,
                                                     "title": f.title, "events": 0,
                                                     "evidence": f.description[:600]})
            row["events"] += len(f.supporting_events)

    report = []
    total = Counter()
    for system in sorted(p for p in args.folder.iterdir() if p.is_dir()):
        found: dict = {}
        small, n_events = [], 0
        for path in sorted(system.rglob("*")):
            if path.suffix.lower() != ".evtx":
                continue
            if path.stat().st_size < args.big_mb * 2**20:
                small += read_evtx(path)
                continue
            # A log too big for RAM is analysed in consecutive slices: single-event
            # rules are unaffected; a burst split across two slices may be missed.
            chunk = []
            for event in iter_evtx(path):
                chunk.append(event)
                if len(chunk) >= args.chunk:
                    n_events += len(chunk)
                    analyse(chunk, found)
                    chunk = []
            n_events += len(chunk)
            analyse(chunk, found)
        n_events += len(small)
        analyse(small, found)
        rows = sorted(found.values(), key=lambda r: (r["severity"], r["rule"]))
        sev = Counter(r["severity"] for r in rows)
        total.update(sev)
        print(f"\n== {system.name}: {n_events} events, {len(rows)} false alarm(s) {dict(sev)}")
        for r in rows:
            print(f"  [{r['severity']}] {r['rule']}: {r['title'][:110]} ({r['events']} ev)")
        report.append({"system": system.name, "events": n_events, "findings": rows})
        sys.stdout.flush()
    print(f"\nALL: {sum(total.values())} false alarm(s) {dict(total)}")
    if args.out:
        args.out.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
