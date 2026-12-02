# Analyst Triage Workflow

The tool distinguishes three things that are often conflated:

1. **Detection confidence** — how reliably a rule matched (technical).
2. **Evidence confidence** — how strongly the shown events support the claim
   (rendered on each finding card as *Confidence* + a *Confidence rationale*).
3. **Analyst verdict** — the analyst's final decision (authoritative).

An automated match attests that an **event occurred**, not that it was malicious
or that an attack succeeded. So "Certain" confidence is reserved for an analyst
`confirmed` verdict; the strongest automated evidence is "High".

## The five verdicts

| Verdict | Turkish | Meaning |
| --- | --- | --- |
| `confirmed` | Doğrulandı | Verified true positive |
| `likely` | Muhtemel | Probable, strong evidence, not fully confirmed |
| `needs_review` | İncelenmeli | Requires more analyst work |
| `false_positive` | Yanlış Pozitif | Rejected; excluded from counts, disclosed separately |
| `excluded` | Hariç Tutuldu | Removed from the report entirely |

## End-to-end flow

```
1. ingest / analyze     dfir-reporter analyze -i case/ -o report_draft.docx
                        -> a DRAFT report (watermarked); review the findings

2. triage export        (use the draft's finding titles; write a triage file)

3. analyst review       triage.txt:
                          # verdict,<title substring>[,comment]
                          confirmed,brute-force,Verified from firewall logs
                          false_positive,off-hours,Maintenance window
                          excluded,scheduled task

4. final report         dfir-reporter analyze -i case/ -o report_final.docx \
                          --triage-file triage.txt --analyst "Z. Tutar" --final
```

- Verdict spellings are flexible: `fp`/`false_positive`, `tp`/`confirmed`,
  `review`/`needs_review`, `exclude`/`excluded`, `likely`/`probable`.
- Each applied verdict records an **audit-trail** entry
  (`reviewed_at`, `analyst`, `verdict`, `finding`, `comment`) on the case.
- Per finding, triage preserves the pre-triage severity in `original_severity`
  and can carry `analyst_comment`, `false_positive_reason`, `remediation_status`.
- Matching is by case-insensitive **title substring**; a needle that matches
  nothing is reported as a warning (nothing is silently dropped).

## What a verdict changes

- `confirmed`/`likely` → counted, appear in draft AND final, may reach "Certain"
  confidence, appear in charts / IOC table / ATT&CK mapping.
- `false_positive` → removed from every count/chart/IOC/ATT&CK, disclosed in the
  "Analyst-Rejected False Positives" table.
- `excluded` → removed entirely.
- `needs_review` / unreviewed → appear only in a draft; block `--final`.

See [REPORT_STATES.md](REPORT_STATES.md) for how state gating works.
