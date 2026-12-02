# Report States: Draft vs Final

DFIR Reporter never presents an automated detection as a verified conclusion.
A report therefore has an explicit **state**, and only an analyst-reviewed report
can be produced as *final*.

## The two states

| State | How produced | Watermark | Report body | Counts |
| --- | --- | --- | --- | --- |
| **Draft** (default) | `analyze ...` (no `--final`) | "TASLAK — ANALİST İNCELEMESİ GEREKLİDİR" on the cover | **every genuine finding**, reviewed or not | full breakdown |
| **Final** | `analyze ... --final` (all genuine findings reviewed) | none | only `confirmed` / `likely` findings | full breakdown |

A **draft** additionally carries a "preliminary assessment — automated detections,
analyst verification required" note above the executive narrative, and each
finding card shows its verification status (unverified until triaged).

## The gate

`--final` is **refused** (exit code 2) while any genuine finding is still
unreviewed. The analyst must record a verdict for every genuine finding (via
`--triage-file`) before a final report can be produced. This is enforced by
`triage.resolve_report_state()` / `triage.unreviewed_genuine()`:

```
$ dfir-reporter analyze -i case/ -o report.docx --final
--final reddedildi: 7 bulgu henüz analist incelemesinden geçmedi. ...
```

`false_positive` and `excluded` count as *reviewed* and do not block a final
report; they simply do not appear in the final body.

## Verdict → inclusion

| Verdict (TR) | Draft body | Final body | Counted as threat |
| --- | --- | --- | --- |
| `confirmed` / Doğrulandı | ✓ | ✓ | ✓ |
| `likely` / Muhtemel | ✓ | ✓ | ✓ |
| `needs_review` / İncelenmeli | ✓ | ✗ | ✓ (candidate) |
| *(unreviewed)* | ✓ | ✗ (blocks `--final`) | ✓ (candidate) |
| `false_positive` / Yanlış Pozitif | disclosed in FP table | disclosed in FP table | ✗ |
| `excluded` / Hariç Tutuldu | ✗ | ✗ | ✗ |

The executive summary always separates **rule matches → candidate findings →
confirmed / pending review / false positive**, so event severity and finding
verdict are never conflated.

See [TRIAGE_WORKFLOW.md](TRIAGE_WORKFLOW.md) for the end-to-end flow.
