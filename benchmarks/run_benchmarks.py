"""Scale benchmark: parse -> detect -> report timings + peak RAM per corpus size.

Runs the REAL pipeline (parse_artifact, run_all_detections with the shipped
Sigma rules, generate_report) over a synthetic CSV produced by
``generate_load.py`` and prints one JSON result block plus a Markdown table row
for PERFORMANCE.md. Peak RSS is read from the OS (psapi PeakWorkingSetSize on
Windows, ``resource`` elsewhere) — no extra dependencies.

Usage (one size per process, so peak-RAM figures do not contaminate each other):
    python benchmarks/run_benchmarks.py --csv C:/test_ciktilar/perf/evtx_100k.csv \
        --label 100k [--docx C:/test_ciktilar/perf/bench_100k.docx] [--skip-report]

Peak-RAM attribution note: the OS reports a single monotonic peak per process;
the per-phase values are "peak observed so far after this phase", so a later
phase showing the same number as an earlier one added no new peak.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))


def _peak_rss_mb() -> float:
    """Process peak working set / max RSS in MiB (best effort, stdlib only)."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class _Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _Counters()
        counters.cb = ctypes.sizeof(_Counters)
        # Explicit HANDLE typing: the default c_int restype truncates the 64-bit
        # pseudo-handle (-1) and the call silently fails with rc 0.
        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_Counters), wintypes.DWORD,
        ]
        if psapi.GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        ):
            return counters.PeakWorkingSetSize / 1024**2
        return 0.0
    import resource

    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return usage / 1024 if sys.platform == "linux" else usage / 1024**2


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--csv", required=True, help="synthetic EvtxECmd CSV to benchmark")
    parser.add_argument("--label", required=True, help="row label, e.g. 100k / 1M / 5M")
    parser.add_argument("--docx", default=None, help="report output path (temp default)")
    parser.add_argument("--lang", default="tr", choices=["tr", "en"])
    parser.add_argument("--skip-report", action="store_true",
                        help="measure parse+detect only")
    args = parser.parse_args()

    csv_path = Path(args.csv)
    result: dict = {"label": args.label, "csv": csv_path.name,
                    "csv_mb": round(csv_path.stat().st_size / 1024**2, 1)}

    from dfir_reporter.detections.engine import DetectionConfig, run_all_detections
    from dfir_reporter.models import Case
    from dfir_reporter.parsers import parse_artifact

    t0 = time.perf_counter()
    events = parse_artifact(csv_path, lang=args.lang)
    result["parse_s"] = round(time.perf_counter() - t0, 1)
    result["events"] = len(events)
    result["peak_after_parse_mb"] = round(_peak_rss_mb(), 0)

    from dfir_reporter.resources import default_detections_config, default_sigma_dir

    # The bundled defaults the CLI/GUI use (config/ no longer holds them).
    config = DetectionConfig.from_yaml(default_detections_config())
    t0 = time.perf_counter()
    findings = run_all_detections(events, config, lang=args.lang, sigma_dir=default_sigma_dir())
    result["detect_s"] = round(time.perf_counter() - t0, 1)
    result["findings"] = len(findings)
    result["peak_after_detect_mb"] = round(_peak_rss_mb(), 0)

    if not args.skip_report:
        from dfir_reporter.report.docx_report import generate_report

        case = Case(case_name=f"BENCH-{args.label}", analyst="Benchmark",
                    organization="Benchmark")
        for event in events:
            case.add_event(event)
        for finding in findings:
            case.add_finding(finding)
        case.sort_events()
        case.compute_date_range()
        docx = Path(args.docx) if args.docx else csv_path.with_suffix(".bench.docx")
        t0 = time.perf_counter()
        generate_report(case, docx, language=args.lang, input_paths=[csv_path])
        result["report_s"] = round(time.perf_counter() - t0, 1)
        result["docx_mb"] = round(docx.stat().st_size / 1024**2, 1)
        result["peak_after_report_mb"] = round(_peak_rss_mb(), 0)

    result["peak_mb"] = round(_peak_rss_mb(), 0)
    total = result["parse_s"] + result["detect_s"] + result.get("report_s", 0.0)
    result["total_s"] = round(total, 1)

    print(json.dumps(result, ensure_ascii=False))
    print(
        f"| {result['label']} | {result['events']:,} | {result['csv_mb']} MB "
        f"| {result['parse_s']} s | {result['detect_s']} s "
        f"| {result.get('report_s', '—')} s | {result['total_s']} s "
        f"| {result['peak_mb']:.0f} MB |".replace(",", " ")
    )


if __name__ == "__main__":
    main()
