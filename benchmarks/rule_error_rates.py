"""Per-rule error rates on public data: the attack corpora and the clean baseline.

For every rule (built-in rule function, or bundled Sigma rule by title) this
reports, from the same two public data sets as ``attack_corpus_rate.py`` and
``benign_baseline_rate.py``:

* **attack recordings** — how many labelled attack recordings it fired on;
* **label agreement** — of those, how many it mapped to the recording's own
  ATT&CK tactic (the corpus labels one tactic per recording; a rule that names
  another tactic may still be right about a different step of the same
  recording, so this is a lower bound on precision, not precision);
* **clean false alarms** — findings on the four clean Windows systems, where
  every finding is a false alarm by construction.

Rules that fired on neither set are listed apart: these data do not test them.
Both folders are read IN MEMORY (``parsers.evtx_native``), as in the other two
scripts::

    python benchmarks/rule_error_rates.py --attack <corpora folder> --clean <baseline folder>
        [--out-json rates.json] [--out-md docs/KURAL_HATA_ORANLARI.md]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from attack_corpus_rate import iter_evtx, label, read_evtx  # noqa: E402
from benign_baseline_rate import _tag_rules  # noqa: E402


def _rule_of(finding, origin: dict[int, str]) -> str:
    if id(finding) in origin:
        return origin[id(finding)]
    if finding.source_engine == "sigma":
        return f"sigma: {finding.title.split(' — ')[0][:80]}"
    return finding.source_engine or "builtin"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", type=Path)
    ap.add_argument("--clean", type=Path)
    ap.add_argument("--out-json", type=Path)
    ap.add_argument("--out-md", type=Path)
    ap.add_argument("--from-json", type=Path,
                    help="re-render the Markdown from an earlier --out-json (no data needed)")
    ap.add_argument("--chunk", type=int, default=200_000)
    ap.add_argument("--big-mb", type=int, default=50)
    args = ap.parse_args()
    if args.from_json:
        result = json.loads(args.from_json.read_text("utf-8"))
        (args.out_md or Path("docs/KURAL_HATA_ORANLARI.md")).write_text(_markdown(result),
                                                                        encoding="utf-8")
        return 0
    if not (args.attack and args.clean):
        ap.error("--attack and --clean are required (or --from-json)")

    from dfir_reporter.detections import engine
    from dfir_reporter.detections.chain import _tactic_catalog, _tactics
    from dfir_reporter.detections.sigma import load_sigma_ruleset
    from dfir_reporter.workflow import resolve_detections_config, resolve_sigma_dir

    origin = _tag_rules()
    config = engine.DetectionConfig.from_yaml(resolve_detections_config(None))
    config.working_hours_tz_offset = 0           # results must not depend on the machine
    ruleset = load_sigma_ruleset(resolve_sigma_dir(None))
    catalog = _tactic_catalog()
    stats: dict[str, dict] = defaultdict(lambda: {"attack": set(), "agree": set(),
                                                  "clean": set(), "clean_systems": set(),
                                                  "severity": "INFO"})

    def findings(events):
        for f in engine.run_all_detections(events, config, lang="en", sigma_ruleset=ruleset):
            if not f.benign_reason and f.source_engine != "correlation":
                yield f

    recordings = sorted(p for p in args.attack.rglob("*") if p.suffix.lower() == ".evtx")
    for number, path in enumerate(recordings, 1):
        source = str(path.relative_to(args.attack))
        tactic, _name = label(source)
        for f in findings(read_evtx(path)):
            row = stats[_rule_of(f, origin)]
            row["attack"].add(source)
            if tactic in _tactics(f, catalog):
                row["agree"].add(source)
            row["severity"] = max(row["severity"], str(f.severity), key=_rank)
        if number % 50 == 0:
            print(f"  attack {number}/{len(recordings)}", file=sys.stderr)

    for system in sorted(p for p in args.clean.iterdir() if p.is_dir()):
        small: list = []

        def clean(events, name=system.name) -> None:
            for f in findings(events):
                row = stats[_rule_of(f, origin)]
                # One alarm per (system, title): a big log analysed in slices
                # repeats the same finding once per slice.
                row["clean"].add((name, f.title))
                row["clean_systems"].add(name)
                row["severity"] = max(row["severity"], str(f.severity), key=_rank)

        for path in sorted(system.rglob("*")):
            if path.suffix.lower() != ".evtx":
                continue
            if path.stat().st_size < args.big_mb * 2**20:
                small += read_evtx(path)
                continue
            chunk: list = []
            for event in iter_evtx(path):
                chunk.append(event)
                if len(chunk) >= args.chunk:
                    clean(chunk)
                    chunk = []
            clean(chunk)
        clean(small)
        print(f"  clean {system.name} done", file=sys.stderr)

    builtin = sorted(f"{f.__module__.rsplit('.', 1)[-1]}.{f.__name__}" for f in engine.RULES)
    rows = [{"rule": rule, "severity": row["severity"], "attack": len(row["attack"]),
             "agree": len(row["agree"]), "clean_findings": len(row["clean"]),
             "clean_systems": len(row["clean_systems"])}
            for rule, row in stats.items()]
    rows.sort(key=lambda r: (-r["attack"], r["clean_findings"], r["rule"]))
    untested = [r for r in builtin if r not in stats]
    result = {"recordings": len(recordings), "rows": rows, "untested": untested}
    if args.out_json:
        args.out_json.write_text(json.dumps(result, indent=1, ensure_ascii=False), "utf-8")
    if args.out_md:
        args.out_md.write_text(_markdown(result), encoding="utf-8")
    for r in rows:
        print(f"{r['rule'][:60]:60s} {r['attack']:4d} {r['agree']:4d} {r['clean_findings']:4d}")
    print(f"untested: {len(untested)}")
    return 0


_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _rank(severity: str) -> int:
    return _ORDER.index(severity) if severity in _ORDER else 0


def _markdown(result: dict) -> str:
    rows = result["rows"]
    lines = [
        "# Kural bazında hata oranları — herkese açık veriler",
        "",
        "`benchmarks/rule_error_rates.py` çıktısıdır; yeniden üretmek için oradaki komutu "
        "çalıştırın. Veriler [TESPIT_ORANI.md](TESPIT_ORANI.md) ile aynıdır: "
        f"{result['recordings']} etiketli saldırı kaydı (iki herkese açık EVTX korpusu) ve dört "
        "temiz Windows sistemi (NextronSystems evtx-baseline, 3,2 milyon olay).",
        "",
        "Sütunlar:",
        "",
        "- **Saldırı kaydı**: kuralın bulgu ürettiği saldırı kaydı sayısı.",
        "- **Etiketle uyum**: bunlardan kuralın, kaydın etiketlendiği ATT&CK taktiğini "
        "verdiği kayıtlar. Korpus her kayda tek taktik yazar; kural aynı kayıttaki başka bir "
        "adımı doğru yakalayıp başka taktik verebilir. Bu yüzden bu oran kesinliğin "
        "(precision) **alt sınırıdır**, kendisi değildir.",
        "- **Temiz sistemde yanlış alarm**: dört temiz sistemde üretilen bulgu sayısı (ve "
        "kaç sistemde). Burada saldırı olmadığı için her bulgu kesin yanlış alarmdır.",
        "",
        "| Kural | En yüksek önem | Saldırı kaydı | Etiketle uyum | Temiz sistemde yanlış alarm |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for r in rows:
        agree = f"{r['agree']} (%{round(100 * r['agree'] / r['attack'])})" if r["attack"] else "—"
        clean = f"{r['clean_findings']} ({r['clean_systems']} sistem)" if r["clean_findings"] else "0"
        lines.append(f"| `{r['rule']}` | {r['severity']} | {r['attack']} | {agree} | {clean} |")
    lines += [
        "",
        "## Okuma notları",
        "",
        "- `rules.detect_log_clearing` düşük uyum oranıyla (%15) en çok tetiklenen "
        "kurallardan biridir: korpus yazarları birçok kaydı almadan önce günlükleri "
        "temizlemiş, bu yüzden 1102 / 104 olayı başka taktiklerin kayıtlarında da "
        "bulunuyor. Kural bu olayları doğru yakalıyor; etiket başka taktiği gösteriyor.",
        "- `commands.detect_command_patterns`, `tools.detect_attack_tools` ve "
        "`privesc.detect_unusual_parent_shell` birçok kayıtta tetiklenir çünkü aynı "
        "komut satırı birden fazla tekniğin kanıtıdır; uyum oranları buna göre okunmalı.",
        "- Temiz sistemlerdeki 11 yanlış alarmdan tek YÜKSEK olan, sistemi hazırlayan "
        "kişinin gerçekten temizlediği bir olay günlüğüdür (1102). Diğerleri bilinçli "
        "olarak LOW / MEDIUM bağlam bulgularıdır (mesai dışı oturum, servis kurulumu, "
        "yeni paylaşım, dual-use araç).",
        "- Bir kuralın burada hiç tetiklenmemesi onun çalışmadığı anlamına gelmez: "
        "korpuslar yalnızca Windows olay günlüğü içerir. $MFT, Prefetch, bulut, güvenlik "
        "duvarı, Linux ve macOS kuralları kendi birim testleriyle sınanır.",
        "",
        f"**Bu verilerle sınanmamış kurallar ({len(result['untested'])})** — iki veri "
        "kümesinde de hiç bulgu üretmediler. Çoğu bu verilerde bulunmayan kaynakları okur "
        "(bulut, güvenlik duvarı, Linux, $MFT, Prefetch …) ve kendi birim testleriyle "
        "sınanır; buradaki sayılar onlar için bir şey söylemez:",
        "",
        ", ".join(f"`{r}`" for r in result["untested"]),
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
