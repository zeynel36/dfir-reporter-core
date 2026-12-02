# Performance

Measured scale characteristics of the full pipeline (parse → detect → DOCX
report) on synthetic-but-realistic EVTX data, plus the performance budget the
project commits to. Reproduce with the scripts in `benchmarks/`:

```bash
python benchmarks/generate_load.py --events 1000000 --hosts 20 --out <dir>/evtx_1m.csv
python benchmarks/run_benchmarks.py --csv <dir>/evtx_1m.csv --label 1M
```

The load is a SOC-like mix (logon/logoff/process noise across N hosts, ~3%
failed logons, 2% PowerShell script blocks) **plus a small seeded attack set
per host** (brute-force burst, suspicious script block, log clear), so the
detection phase does representative work. Generation is deterministic
(`--seed`).

## Reference machine

| | |
| --- | --- |
| CPU | Intel Core Ultra 9 185H (16C / 22T) |
| RAM | 32 GB |
| Disk | NVMe SSD |
| OS | Windows 11 Home 10.0.26200 |
| Python | 3.12.10 (venv) |
| Tool version | DFIR Reporter 0.3.0-dev (development branch, 2026-07-06) |

Timings are single-run `time.perf_counter` values (same-machine, ±10%
run-to-run variance observed); peak RAM is the OS-reported process peak
working set. Report timings exclude the optional Word-COM field refresh.

## Measurements

### Detection phase on real clean logs (2026-11-04)

NextronSystems/evtx-baseline `win10-client` (784,156 events, Sysmon included),
parsed once, detection phase only (rules + bundled Sigma), runs interleaved:

| Version | Rules | Detect |
| --- | ---: | ---: |
| Before the latest attack-corpus rule rounds (commit 2375221) | 128 | 42.5 – 43.1 s |
| Now | 156 | 32.9 – 38.3 s |

Both versions report the same 10 findings. The new rules first made detection
slower; per-rule timing found three causes, all fixed: a 4781 rule that read
payload fields before checking the event ID (6.4 s), the shadow-copy rule
parsing every event-log payload for a command line (6.9 s; only process and
PowerShell events carry one), and registry rules parsing every Sysmon 13
without the substring pre-check the older rules use. Rules total 42.2 s ->
25.4 s on these events.

### Reading raw event logs (2026-11-02)

One 212 MB Sysmon log (171,018 events, NextronSystems/evtx-baseline
`win2022-evtx`) on the reference machine:

| Path | Time | Events / s |
| --- | ---: | ---: |
| Native `.evtx` reading (`parsers/evtx_native.py`) | 6.6 s | ~26,000 |
| EvtxECmd 1.5.2 conversion to CSV | 31.4 s | — |
| + parsing that CSV (`parse_evtxecmd_csv`) | 8.3 s | — |
| EvtxECmd path, total | 39.7 s | ~4,300 |

Reading the logs directly is about 6x faster than converting them first, and
needs no external tool. Memory per kept event is unchanged (~1.3 KB, most of it
the provenance row).

### Current (scale work, 2026-10-30)

Same reference machine, same generator (`--events 1000000 --hosts 20`), same
bundled detection config and Sigma rules, full pipeline including the report
(capped appendix):

| Load | Events | CSV size | Parse | Detect | Report | Total | Peak RAM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1M × 20 hosts | 1 000 000 | 633 MB | 95.6 s | 127.4 s | 24.3 s | **247.3 s** | **1 577 MB** |
| 5M × 50 hosts | 5 000 000 | 3 174 MB | 522.9 s | 958.0 s | 142.9 s | **1 623.8 s** | **7 768 MB** |

The findings are identical to the previous code on the same input (checked
finding by finding on a 100k load). What changed:

- events are slotted objects whose provenance row drops empty cells and shares
  repeated short values through a bounded table (~1.4 KB per event instead of
  ~3.5 KB);
- Sigma evaluates event-major — each payload is parsed once, checked against
  every rule and released — instead of caching a parsed payload per event;
- complete ISO 8601 timestamps skip `dateutil` (parse time ÷ 3.5);
- JSON Lines and text logs are streamed instead of read whole;
- the report computes the lateral-movement edges once instead of twice.

**5M now completes:** 27 min end to end and a 7.8 GB peak on the 32 GB
reference machine (the earlier pipeline was stopped at 15.5 GB without
finishing). The 5M run shared the CPU with a concurrent test suite, so its
times are an upper bound; peak RAM is not affected by that. A 16 GB analyst
laptop handles 5M; beyond ~10M events split the case per host or time window
until bounded-memory streaming lands.

### Earlier (0.3.0-dev, 2026-07-06)

| Load | Events | CSV size | Parse | Detect | Report | Total | Peak RAM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100k × 20 hosts | 100 000 | 63 MB | 15.9 s | 8.2 s | 18.5 s | 42.6 s | 486 MB |
| 1M × 20 hosts (uncapped appendix) | 1 000 000 | 633 MB | 175.3 s | 73.1 s | 142.9 s | 391.3 s | 3 549 MB |
| 5M × 50 hosts | 5 000 000 | 3 174 MB | **not completed** — see below | | | | ≥ 15 500 MB |

Scaling 100k → 1M is essentially linear in parse/detect (~11× / ~9× for 10×
the events) with no superlinear blowup; peak RAM is dominated by the in-memory
timeline (~3 GB per million events, all-in).

**5M did not complete on the reference machine.** After 17 minutes the process
had reached a **15.5 GB working set** while still in the parse/detect phase,
leaving 3.6 GB free system-wide (32 GB machine) with the detect + report phases
still ahead; the run was stopped before it pushed the machine into swap. The
honest conclusion: the current fully-in-memory pipeline handles **1M events
comfortably** (3.5 GB peak) but **5M is out of reach on a 32 GB analyst
workstation**. Streaming/chunked event processing is the **v0.4 target** for
the 5M class; until then the practical guidance is to analyze very large cases
per host / per time window (multiple `analyze` / `import-kape` runs).

## Budget (1M events)

Declared **before** the 1M run (measure first, optimize only what exceeds):

- **End-to-end ≤ 10 minutes** (parse + detect + report) — **met: 6.5 min.**
- **Peak RAM ≤ 8 GB** — **met: 3.5 GB.**

The compute budget was met, so no pipeline optimization was performed. The one
thing that DID fail at 1M was not compute but the **deliverable itself** — see
below.

## Known scale behaviors

- **Appendix "full event list" at 1M events (verified, then fixed).** Uncapped,
  the appendix reference table reached **58 103 rows**, inflating the report to
  **2 212 pages / 35 MB**, and Word needed **116 s just to open** the file
  (208 s to repaginate) — measured with Word COM on the reference machine. Fix:
  the table is now capped at 1 000 severity-prioritized rows (a HIGH group can
  never fall out) with an **explicit disclosure note** stating how many groups
  were omitted and pointing to `--export-timeline` for the complete
  machine-readable list. All report counts/statistics are computed over the
  complete event set; the cap affects only this reference table. Never silent.
  The 1M report timing in the table above was measured with the UNCAPPED
  appendix and is therefore an upper bound for the shipped (capped) default.
- **Findings scale with hosts, not events.** The synthetic load seeds ~4
  attack findings per host (249 findings / 254 evidence-card images at 20
  hosts). Report time grows accordingly; this is detection behavior, not a
  pipeline bottleneck.
- **Earlier table predates** the password-spray / distributed brute-force
  rules and Hayabusa import; the "Current" table includes them.
- **Peak-RAM attribution is monotonic:** per-phase values are "peak so far";
  at 1M the peak grew parse 2 986 → detect 3 133 → report 3 549 MB.
