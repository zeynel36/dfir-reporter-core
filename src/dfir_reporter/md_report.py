"""Free-edition findings report in Markdown (no python-docx / matplotlib).

The Pro edition writes the full Word/PDF incident-response report; the free
edition still gives the analyst a readable, shareable result: summary, findings,
ATT&CK techniques and IOC lists.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .attack_catalog import TECHNIQUES, _tactic_name
from .iocs import _is_real, extract_iocs
from .models import Case, Finding, Severity

PRO_URL = "https://torpil.gumroad.com/l/dfir-reporter-pro"

_T = {
    "tr": {
        "title": "Olay Müdahale Bulgu Raporu", "case": "Vaka", "analyst": "Analist",
        "org": "Kurum", "range": "Zaman aralığı", "generated": "Oluşturulma",
        "state": "Durum", "draft": "TASLAK (analist incelemesi gerekli)", "final": "FİNAL",
        "summary": "Özet", "events": "İncelenen olay", "findings": "Bulgular",
        "none": "Gerçek bulgu yok.", "sev": "Önem", "hosts": "Etkilenen hostlar",
        "first": "İlk olay", "last": "Son olay", "evidence": "Destekleyen olay",
        "reco": "Öneri", "attack": "MITRE ATT&CK teknikleri", "tactic": "Taktik",
        "technique": "Teknik", "iocs": "IOC listesi", "benign": "Olağan/zararsız işaretlenenler",
        "pro": ("Kapaklı Word/PDF rapor, grafikler, zaman çizelgesi, KVKK ihlal bildirimi "
                "taslağı ve bilirkişi raporu DFIR Reporter Pro sürümündedir"),
    },
    "en": {
        "title": "Incident Response Findings Report", "case": "Case", "analyst": "Analyst",
        "org": "Organization", "range": "Time range", "generated": "Generated",
        "state": "State", "draft": "DRAFT (analyst review required)", "final": "FINAL",
        "summary": "Summary", "events": "Events examined", "findings": "Findings",
        "none": "No genuine findings.", "sev": "Severity", "hosts": "Affected hosts",
        "first": "First event", "last": "Last event", "evidence": "Supporting events",
        "reco": "Recommendation", "attack": "MITRE ATT&CK techniques", "tactic": "Tactic",
        "technique": "Technique", "iocs": "IOC list", "benign": "Marked benign",
        "pro": ("The Word/PDF report with cover, charts and timeline, the KVKK breach "
                "notification draft and the court-expert report are in DFIR Reporter Pro"),
    },
}


def _cell(text: object) -> str:
    """One Markdown table cell: no pipes or line breaks inside."""
    return str(text if text is not None else "-").replace("|", "\\|").replace("\n", " ").strip()


def _sev(f: Finding) -> Severity:
    return f.final_severity if f.final_severity is not None else f.severity


def _ts(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "-"


def generate_markdown_report(case: Case, output_path: Path, *, language: str = "tr",
                             state: str = "draft") -> Path:
    """Write the Markdown findings report and return its path (``.md`` suffix)."""
    t = _T.get(language, _T["tr"])
    out = Path(output_path).with_suffix(".md")
    real = sorted((f for f in case.findings if _is_real(f)), key=_sev, reverse=True)
    benign = [f for f in case.findings if not _is_real(f)]

    lines = [f"# {t['title']}", ""]
    rng = case.date_range
    meta = [
        (t["case"], case.case_name), (t["analyst"], case.analyst), (t["org"], case.organization),
        (t["range"], f"{_ts(rng[0])} – {_ts(rng[1])}" if rng else "-"),
        (t["generated"], datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
        (t["state"], t["final"] if state == "final" else t["draft"]),
    ]
    lines += [f"- **{k}:** {_cell(v)}" for k, v in meta] + [""]

    counts = Counter(_sev(f).name for f in real)
    lines += [f"## {t['summary']}", "", f"- {t['events']}: {len(case.events)}",
              f"- {t['findings']}: {len(real)}"]
    lines += [f"  - {name}: {counts[name]}" for name in
              ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if counts.get(name)]
    lines.append("")

    lines += [f"## {t['findings']}", ""]
    if not real:
        lines += [t["none"], ""]
    for i, f in enumerate(real, 1):
        times = [e.timestamp for e in f.supporting_events if e.timestamp]
        lines += [f"### {i}. {f.title}", "",
                  f"- **{t['sev']}:** {_sev(f).name}",
                  f"- **{t['hosts']}:** {_cell(', '.join(f.affected_hosts) or '-')}",
                  f"- **{t['first']}:** {_ts(min(times) if times else None)}",
                  f"- **{t['last']}:** {_ts(max(times) if times else None)}",
                  f"- **{t['evidence']}:** {len(f.supporting_events)}"]
        if f.mitre_techniques:
            lines.append(f"- **MITRE:** {', '.join(f.mitre_techniques)}")
        lines += ["", f.description.strip(), "", f"**{t['reco']}:** {f.recommendation.strip()}", ""]

    used = sorted({tid.strip().upper() for f in real for tid in f.mitre_techniques})
    if used:
        lines += [f"## {t['attack']}", "", f"| ID | {t['technique']} | {t['tactic']} |",
                  "|---|---|---|"]
        for tid in used:
            tactic, name, _desc = TECHNIQUES.get(tid, ("", tid, {}))
            lines.append(f"| {tid} | {_cell(name)} | {_cell(_tactic_name(tactic, language) if tactic else '-')} |")
        lines.append("")

    iocs = {k: v for k, v in extract_iocs(case.findings).items() if v}
    if iocs:
        lines += [f"## {t['iocs']}", ""]
        for kind, values in iocs.items():
            lines += [f"**{kind}**", "", "```", *values, "```", ""]

    if benign:
        lines += [f"## {t['benign']}", ""] + [f"- {_cell(f.title)}" for f in benign] + [""]

    lines += ["---", "", f"DFIR Reporter {__version__} (free edition). {t['pro']}: {PRO_URL}", ""]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    return out
