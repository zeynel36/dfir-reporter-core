"""Download the golden-corpus EVTX samples from their PINNED commits.

The samples are NOT vendored (see SOURCES.md for licenses — one source is
GPL-3.0). This script pulls each manifest entry from the exact commit recorded in
``corpus_manifest.json`` into a local cache directory, records provenance
(source SHA-256, repo, commit, URL), and writes ``fetched.json`` next to the
cache. Convert the cached ``.evtx`` to fixtures with ``build_fixtures.ps1``.

Usage:
    python tests/corpus/fetch_corpus.py [--cache DIR]

Default cache: %LOCALAPPDATA%/dfir_reporter_corpus (outside the repo, so binary
samples are never committed).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "corpus_manifest.json"


def _default_cache() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("TMPDIR") or "/tmp"
    return Path(base) / "dfir_reporter_corpus"


def fetch(cache: Path) -> list[dict]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    sources = manifest["sources"]
    cache.mkdir(parents=True, exist_ok=True)
    provenance = []
    for entry in manifest["fixtures"]:
        src = sources[entry["source"]]
        url = src["raw_base"] + urllib.parse.quote(entry["path"])
        dest = cache / f"{entry['id']}.evtx"
        print(f"  {entry['id']:22s} <- {entry['source']}:{entry['path']}")
        req = urllib.request.Request(url, headers={"User-Agent": "dfir-reporter-corpus"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
        except Exception as exc:  # noqa: BLE001 - report per-file failures, keep going
            print(f"    FAILED: {exc}", file=sys.stderr)
            provenance.append({**entry, "error": str(exc), "url": url})
            continue
        dest.write_bytes(data)
        provenance.append({
            "id": entry["id"], "rule": entry["rule"], "source": entry["source"],
            "repo": src["repo"], "commit": src["commit"], "license": src["license"],
            "path": entry["path"], "url": url,
            "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
        })
    (cache / "fetched.json").write_text(
        json.dumps({"fetched_at": datetime.now(timezone.utc).isoformat(),
                    "cache": str(cache), "files": provenance}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    ok = sum(1 for p in provenance if "sha256" in p)
    print(f"\nFetched {ok}/{len(provenance)} file(s) into {cache}")
    return provenance


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=_default_cache())
    args = parser.parse_args()
    fetch(args.cache)


if __name__ == "__main__":
    main()
