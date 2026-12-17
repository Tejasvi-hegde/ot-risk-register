"""Central configuration: paths, scoring weights, bands and API settings.

Change weights here (or live on the Settings page) - every score is recomputed from them.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RAW = DATA / "raw"
CSAF_DIR = RAW / "csaf"
DB_PATH = DATA / "register.db"
ASSETS_CSV = DATA / "assets.csv"
FINDINGS_CSV = DATA / "findings.csv"
CONTROL_MAP_CSV = DATA / "control_map.csv"


def _load_dotenv() -> None:
    """Tiny .env reader so we don't need python-dotenv. Lines like KEY=value."""
    env = ROOT / ".env"
    if not env.exists():
        return
    for line in env.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

# ---------------------------------------------------------------- data sources
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_SLEEP = 1.0 if NVD_API_KEY else 6.0  # NVD asks for ~6 s between calls without a key

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # official CISA mirror on GitHub, used when cisa.gov is unreachable
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH = 100

CSAF_BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white"
CSAF_MIN_YEAR = 2023          # advisories from this year onward are downloaded
KEV_MIN_YEAR = 2023           # KEV entries matched directly to IT assets from this year onward

HTTP_TIMEOUT = 30

# ---------------------------------------------------------------- scoring model
# Likelihood: L_raw = wT*T + wE*E + wX*X ; L = clamp(round(L_raw - C), 1, 5)
WEIGHTS = {"T": 0.45, "E": 0.35, "X": 0.20}

# Control credit (C) per control present on an asset, capped at CONTROL_CAP.
# Segmentation and data diodes are NOT here: they change exposure (E) instead.
CONTROL_CREDITS = {"ips": 0.5, "allowlisting": 0.5, "mfa": 0.5, "ids": 0.5}
CONTROL_CAP = 2.0

# EPSS percentile thresholds -> Threat score (KEV membership always gives 5)
EPSS_BANDS = [(0.95, 4), (0.80, 3), (0.50, 2)]

# Risk bands on the 1-25 scale (inclusive lower bounds)
BANDS = [(16, "Critical"), (10, "High"), (5, "Medium"), (1, "Low")]
BAND_ORDER = ["Critical", "High", "Medium", "Low"]
BAND_COLORS = {"Critical": "#d03b3b", "High": "#ec835a", "Medium": "#fab219", "Low": "#0ca30c"}  # status palette; always shown with a text label
RESPONSE_TARGET = {
    "Critical": "Compensating control within 7 days; patch in next maintenance window",
    "High": "Fix within 30 days or next planned outage",
    "Medium": "Fix within 90 days",
    "Low": "Accept and monitor; review quarterly",
}
RESPONSE_DAYS = {"Critical": 7, "High": 30, "Medium": 90, "Low": 180}

# ---------------------------------------------------------------- attack paths and maintenance planner
CONDUITS_CSV = DATA / "conduits.csv"
ACTION_COSTS_CSV = DATA / "action_costs.csv"

# Chance that an attacker who can already talk to an asset takes control of it, by hop likelihood (1-5).
# These are modelling assumptions, not measurements. src/report_results.py tests other values.
HOP_PROB = {1: 0.05, 2: 0.15, 3: 0.35, 4: 0.60, 5: 0.85}
BASE_HOP_PROB = 0.10          # floor: abuse of legitimate access when no listed weakness is left
CRITICAL_IMPACT = 5           # targets: safety or production impact >= this ...
TARGET_MAX_PURDUE = 2         # ... and the asset is process equipment (Purdue 0-2), not IT or a boundary device
SIM_SAMPLES = 4000            # Monte Carlo samples (fixed seed, so results repeat exactly)
SIM_SEED = 42
MIN_GAIN = 0.005              # planner ignores exposure cuts smaller than this share of the baseline
DEFAULT_WINDOW_HOURS = 8      # one maintenance shift
DEFAULT_BUDGET = 20           # cost points
