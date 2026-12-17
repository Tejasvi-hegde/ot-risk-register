# Attack-Path-Aware Risk Assessment and Remediation Planning System for Industrial Assets

Experiential Learning project for **CS374TFB Cyber Security for Industry 4.0** (extends problem statement 4).

**Problem statement.** Design an automated risk assessment and remediation planning system for industrial
assets (PLCs, RTUs, HMIs, IEDs, servers, sensors and network devices). The system scores risks by likelihood
and impact, traces attack paths from entry points to safety-critical assets, and recommends which actions to
carry out within a limited maintenance window and budget to reduce the most risk.

**Sustainable Development Goal:** SDG 9, Industry, Innovation and Infrastructure (targets 9.1 and 9.4).

The app scores every asset-vulnerability pair in a simulated automotive plant (**AutoParts Ltd**, 39 assets
across Purdue levels 0-5) using **real public data**: CISA ICS advisories (CSAF), the CISA KEV catalog,
FIRST EPSS and NVD. It then shows how an attacker could move from the internet to the critical controllers,
and what to fix first when shutdown time is limited.

## Quick start (Windows)

1. Install **Python 3.11 or newer** from python.org (tick "Add Python to PATH").
2. Double-click **`setup.bat`** (one time). This creates `.venv` and installs the packages.
3. Optional but recommended: copy `.env.example` to `.env` and paste a free
   [NVD API key](https://nvd.nist.gov/developers/request-an-api-key).
4. Double-click **`refresh_data.bat`** (needs internet). This downloads the latest advisories, KEV, **EPSS** and NVD data and rescores the register.
5. Double-click **`run_app.bat`**. The dashboard opens at http://localhost:8501.

The repo already ships a database snapshot (`data/register.db`), so step 5 works even before step 4.

Manual commands (any OS):

```bash
python -m venv .venv && .venv\Scripts\activate      # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m src.ingest_all            # refresh data + score   (--offline to use cached files only)
python -m src.report_results        # write reports/results_summary.md for the report
python -m pytest -q                 # 53 tests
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
| Attack Paths | Network drawing, most likely routes to each critical asset, choke points |
| Maintenance Planner | Work plan for your shutdown hours and budget, compared with CVSS order and risk-score order |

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

## Attack paths and planner

* **Connection map** (`data/conduits.csv`): a directed link `A -> B` means an attacker in control of A can talk
  to B. `closed_by` names the control that removes the link. Internet entry points come from the
  `internet_exposed` column of `assets.csv`.
* **Targets:** process equipment (Purdue 0-2) with safety or production impact 5.
* **Hop probability:** `(wT*T + wX*X) / (wT+wX) - C` of an asset's worst risk, mapped from 1-5 to
  0.05-0.85, never below 0.10. Exposure (E) is left out because the map itself models depth.
* **Exposure:** expected number of targets compromised, from 4000 Monte Carlo samples with a fixed seed
  (all routes count, not only the shortest).
* **Planner:** an action is one control on one asset, with assumed hours and cost from
  `data/action_costs.csv`. It is a greedy heuristic (it tries two ranking rules and keeps the better plan),
  so the plan is good but not proven optimal.
* **Comparison:** same hours and budget for CVSS order, risk-score order and the planner. Numbers and a test
  under other probability assumptions are in `reports/results_summary.md`.

## Project layout

```
data/assets.csv        simulated plant inventory (edit this to change the plant)
data/findings.csv      planted configuration weaknesses
data/control_map.csv   weakness → CSF / CIS / IEC 62443 / ISO 27001 + what-if toggle
data/conduits.csv      who can talk to whom (simulated)
data/action_costs.csv  assumed shutdown hours and cost of each action
data/register.db       SQLite database (rebuilt by ingest_all)
data/raw/              cached API responses (KEV, EPSS, NVD, parsed CSAF)
src/ingest/            csaf.py, kev.py, epss.py, nvd.py, match.py
src/scoring/           model.py (risk model), whatif.py (scenarios)
src/paths.py           attack graph, Monte Carlo reachability, most likely routes
src/planner.py         maintenance-window planner and strategy comparison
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
* **The connection map, hop probabilities and action costs are assumptions.** Results depend on them,
  above all on the map. Exposure percentages compare options; they are not real-world probabilities.
* **The planner optimises the exposure measure it is compared on**, so read its lead together with the
  register risk points column.
* **Patching is assumed to succeed** for every CVE on an asset that has a vendor fix.
* **Version numbers are not compared.** Advisory version ranges are free text, so every match is
  "product-level, version unverified". Real tools would compare the installed firmware.
* **CSAF advisories cover 2023 onward** (set in `CSAF_MIN_YEAR`), and **KEV matching for IT products** uses entries added in 2023 or later.
* **Many risks tie at a score of 20.** Ties are ordered by KEV status, then CVSS.
* **Configuration-finding T/X values are analyst judgement.** They are documented in `data/findings.csv`.
* **Never scan real OT devices.** Active scans can crash PLCs.
