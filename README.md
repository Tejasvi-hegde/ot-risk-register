# Industrial Asset Risk Register (OT Risk Register)

Experiential Learning project for **CS374TFB Cyber Security for Industry 4.0**, problem statement 4:
an automated risk-assessment system for PLCs, RTUs, HMIs, IEDs, servers, sensors and network devices,
prioritised by likelihood and impact.

The app scores every asset–vulnerability pair in a simulated automotive plant (**AutoParts Ltd**, 39 assets
across Purdue levels 0–5). It uses **real public data**: CISA ICS advisories (CSAF), the CISA KEV catalog,
FIRST EPSS and NVD. It then shows why a CVSS-only ranking misleads, and how security controls reduce risk.

## Quick start (Windows)

1. Install **Python 3.11 or newer** from python.org (tick "Add Python to PATH").
2. Double-click **`setup.bat`** (one time). This creates `.venv` and installs the packages.
3. Optional but recommended: copy `.env.example` to `.env` and paste a free
   [NVD API key](https://nvd.nist.gov/developers/request-an-api-key).
4. Double-click **`refresh_data.bat`** (needs internet). This downloads the latest advisories, KEV, **EPSS** and NVD data and rescores the register.
5. Double-click **`run_app.bat`**. The dashboard opens at http://localhost:8501.

The repo already ships a database snapshot (`data/register.db`), so step 5 works even before step 4.
That snapshot was built **without EPSS scores**, because the EPSS API wasn't reachable when it was made.
Run step 4 once so EPSS feeds into the Threat factor.

Manual commands (any OS):

```bash
python -m venv .venv && .venv\Scripts\activate      # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m src.ingest_all            # refresh data + score   (--offline to use cached files only)
python -m src.report_results        # write reports/results_summary.md for the report
python -m pytest -q                 # 43 unit tests
streamlit run app/Home.py           # dashboard
```

## Dashboard pages

| Page | What it shows |
| --- | --- |
| Overview | KPIs, 5×5 heat map, risks by zone, top 10 |
| Risk Register | Filterable register; edit status, owner, due date and notes; export to CSV and Excel |
| Asset Detail | Asset profile, all its risks, and a "why this score" breakdown with vendor remediation |
| Plant Map | Assets on Purdue levels, coloured by highest band, outlines for internet and IT exposure |
| CVSS vs Context | Top-N overlap, Spearman correlation, scatter, "same CVSS, different risk" |
| What-if | Toggle controls by plant, zone or asset; before/after; saved and cumulative scenarios |
| Framework Mapping | Weakness categories mapped to NIST CSF 2.0, CIS v8.1, IEC 62443, ISO 27001:2022 |
| Settings | Live weight and credit sliders, sensitivity test, data refresh |

## Scoring model

```
L_raw = 0.45·T + 0.35·E + 0.20·X        L = clamp(round_half_up(L_raw − C), 1, 5)
I     = clamp(max(S, P, D) − redundancy − lowCIA, 1, 5)
Risk  = L × I     Critical 16–25 · High 10–15 · Medium 5–9 · Low 1–4
```

* **T threat**: 5 if in CISA KEV; otherwise from the EPSS percentile (≥0.95→4, ≥0.80→3, ≥0.50→2, else 1).
* **E exposure**: internet 5; reachable from IT or vendor remote access 4; Purdue 3/3.5 → 3; Purdue 2 → 2; Purdue 0–1 → 1.
* **X exploitability** from the CVSS vector: AV:N with no privileges and no user interaction 5; AV:N otherwise 4; AV:A 3; AV:L 2; AV:P 1.
* **C control credit**: IPS, allowlisting, MFA and IDS 0.5 each, capped at 2.0. Segmentation and data diodes change E instead.
* **Configuration findings** (default passwords, flat network, etc.) live in `data/findings.csv` with analyst-assigned T and X.

All weights live in `src/config.py`.

## Project layout

```
data/assets.csv        simulated plant inventory (edit this to change the plant)
data/findings.csv      planted configuration weaknesses
data/control_map.csv   weakness → CSF / CIS / IEC 62443 / ISO 27001 + what-if toggle
data/register.db       SQLite database (rebuilt by ingest_all)
data/raw/              cached API responses (KEV, EPSS, NVD, parsed CSAF)
src/ingest/            csaf.py, kev.py, epss.py, nvd.py, match.py
src/scoring/           model.py (risk model), whatif.py (scenarios)
src/ingest_all.py      one-command pipeline
src/report_results.py  numbers and tables for the report
app/                   Streamlit dashboard (Home.py + pages/)
tests/                 pytest suite, including the worked example from the plan
reports/               auto-generated results_summary.md and CSVs
```

## Data sources and fallbacks

| Source | Used for | Fallback when blocked |
| --- | --- | --- |
| CISA CSAF ICS advisories (github.com/cisagov/CSAF) | OT product CVEs, CVSS, vendor remediation | cached files |
| CISA KEV (cisa.gov) | "exploited in the wild" flag; IT-asset matches | CISA's GitHub mirror `cisagov/kev-data` |
| FIRST EPSS (api.first.org) | exploitation probability → Threat | cached scores (missing = T 1) |
| NVD CVE API 2.0 | CVSS for CVEs that CSAF/KEV didn't score | community mirror `fkie-cad/nvd-json-data-feeds` |

## Known limitations (put these in the report)

* **The plant is simulated.** Asset names, levels and impacts are realistic but invented.
* **Version numbers are not compared.** Advisory version ranges are free text, so every match is
  "product-level, version unverified". Real tools would compare the installed firmware.
* **CSAF advisories cover 2023 onward** (set in `CSAF_MIN_YEAR`), and **KEV matching for IT products** uses entries added in 2023 or later.
* **Many risks tie at a score of 20.** Ties are ordered by KEV status, then CVSS.
* **Configuration-finding T/X values are analyst judgement.** They are documented in `data/findings.csv`.
* **Never scan real OT devices.** Active scans can crash PLCs.
