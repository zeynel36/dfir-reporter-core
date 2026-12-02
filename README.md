# DFIR Reporter (open-source core)

A **local-first** DFIR triage tool. It reads Windows event logs (`.evtx`) directly
and the CSV output of the [Eric Zimmerman tools](https://ericzimmerman.github.io/)
and [KAPE](https://www.kroll.com/kape), merges everything into one **unified
timeline**, runs a rule-based detection engine (built-in rules + **Sigma** rules +
local IOC lists) and writes a **Markdown findings report**: summary, findings with
severity and evidence, MITRE ATT&CK techniques and IOC lists.

> **Privacy by design:** all parsing and analysis run on your own machine.
> Forensic data never leaves the host.

> **Türkçe kullanım kılavuzu:** [docs/KULLANIM_KILAVUZU.md](docs/KULLANIM_KILAVUZU.md)

## Free and Pro

This repository is the free, open-source core (AGPL-3.0-or-later). DFIR Reporter
Pro is a separate, paid Windows build for people who deliver reports to clients,
management or courts.

| | Free (this repo) | Pro |
|---|:---:|:---:|
| EVTX, Eric Zimmerman / KAPE CSV, Velociraptor and KAPE collection import | ✅ | ✅ |
| Detection engine: built-in Windows, M365, Entra ID, perimeter and cloud rules | ✅ | ✅ |
| Sigma-lite rules, Hayabusa import, local IOC lists (incl. STIX 2.1 / MISP) | ✅ | ✅ |
| Analyst triage (draft / final gate), anonymization, hash-chained audit log | ✅ | ✅ |
| Timeline export (CSV / JSONL), findings export for SIEM (JSONL / CEF / LEEF) | ✅ | ✅ |
| Markdown findings report | ✅ | ✅ |
| Word (DOCX) / PDF incident-response report: cover, chain of custody, executive summary, charts, attack timeline, lateral-movement graph | | ✅ |
| KVKK personal-data-breach notification draft, incident notification, court-expert (bilirkişi) report | | ✅ |
| Desktop GUI | | ✅ |
| `hunt`: search earlier cases for indicators | | ✅ |

Pro: https://torpil.gumroad.com/l/dfir-reporter-pro

## Install

Python 3.11+:

```
python -m pip install -e ".[dev]"
```

## Usage

```
dfir-reporter analyze --input path\to\csv_folder --output out\report
```

Writes `out\report.md` and appends the run to `out\dfir_audit_log.jsonl`.
Raw collector output (Velociraptor / KAPE, `.evtx` included) goes in with
`--collection`. Run `dfir-reporter --help` and `dfir-reporter analyze --help` for all options
(collections, Sigma rules, IOC files, triage file, `--final`, exports).

## Development

```
ruff check src tests
python -m pytest -q
```

The golden-corpus tests (`-m corpus`) need the real EVTX corpus described in
`tests/corpus/SOURCES.md`.

## Responsible use

Analyze only systems and evidence you are authorized to examine. Findings are
leads for an analyst, not verdicts; read [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## License

Copyright (c) 2026 Zeynel Abidin Tutar.

This program is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. See [LICENSE](LICENSE). For a commercial licence (embedding the core in
a closed product), contact Torpil Studio: https://torpilstudio.com
