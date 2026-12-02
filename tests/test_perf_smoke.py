"""Perf-harness smoke test (``perf`` marker — excluded from the default run).

This does NOT benchmark anything meaningful by itself; it proves the Module D
harness works end to end at a small size: the synthetic generator produces a
parseable EvtxECmd-shaped CSV, the benchmark runner executes the real
parse→detect pipeline on it, reports sane numbers, and the RAM probe returns a
non-zero peak. The real numbers live in PERFORMANCE.md (100k/1M/5M runs).

Run explicitly with:  pytest -m perf
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.perf

REPO = Path(__file__).resolve().parents[1]
_SMOKE_EVENTS = 20_000


def test_generator_and_benchmark_smoke(tmp_path: Path) -> None:
    csv_path = tmp_path / "bench_smoke.csv"
    generate = subprocess.run(
        [sys.executable, str(REPO / "benchmarks" / "generate_load.py"),
         "--events", str(_SMOKE_EVENTS), "--hosts", "5", "--out", str(csv_path)],
        capture_output=True, text=True, timeout=300,
    )
    assert generate.returncode == 0, generate.stderr
    assert csv_path.stat().st_size > 1024**2  # realistic payloads, not stub rows

    bench = subprocess.run(
        [sys.executable, str(REPO / "benchmarks" / "run_benchmarks.py"),
         "--csv", str(csv_path), "--label", "smoke", "--skip-report"],
        capture_output=True, text=True, timeout=600,
    )
    assert bench.returncode == 0, bench.stderr
    result = json.loads(bench.stdout.splitlines()[0])
    assert result["events"] == _SMOKE_EVENTS
    # 5 hosts x (brute burst + suspicious PS + log clear) must be detected — the
    # load is realistic noise PLUS seeded attack patterns, not pure noise.
    assert result["findings"] >= 10
    assert result["parse_s"] > 0 and result["detect_s"] > 0
    assert result["peak_mb"] > 50  # the RAM probe actually measured something
    # Generous pathological-regression ceiling only; real budgets: PERFORMANCE.md.
    assert result["parse_s"] + result["detect_s"] < 120


def test_generator_is_deterministic(tmp_path: Path) -> None:
    outputs = []
    for name in ("a.csv", "b.csv"):
        path = tmp_path / name
        subprocess.run(
            [sys.executable, str(REPO / "benchmarks" / "generate_load.py"),
             "--events", "2000", "--hosts", "3", "--seed", "7", "--out", str(path)],
            capture_output=True, text=True, timeout=120, check=True,
        )
        outputs.append(path.read_bytes())
    assert outputs[0] == outputs[1]
