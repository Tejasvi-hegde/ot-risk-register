"""Shared helpers for every dashboard page: data loading, cached scoring, sidebar, colours."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from src import config  # noqa: E402
from src.planner import Plant  # noqa: E402
from src.data import load_inputs  # noqa: E402
from src.scoring import model, whatif  # noqa: E402

BAND_COLORS = config.BAND_COLORS
BAND_ORDER = config.BAND_ORDER


def setup(title: str, icon: str = "🛡️") -> None:
    st.set_page_config(page_title=f"{title} · OT Risk Register", page_icon=icon, layout="wide")
    if not config.DB_PATH.exists():
        st.error("No database found. Run `python -m src.ingest_all` first (see README).")
        st.stop()
    _init_settings()
    sidebar()


def _init_settings() -> None:
    ss = st.session_state
    ss.setdefault("weights", dict(config.WEIGHTS))
    ss.setdefault("credits", dict(config.CONTROL_CREDITS))
    ss.setdefault("cap", config.CONTROL_CAP)


@st.cache_data(ttl=30, show_spinner=False)
def inputs() -> dict[str, pd.DataFrame]:
    return load_inputs()


@st.cache_data(show_spinner=False)
def _score(weights_json: str, credits_json: str, cap: float, toggles_json: str, _version: int) -> pd.DataFrame:
    inp = inputs()
    toggles = json.loads(toggles_json)
    a, p, f = whatif.apply(inp["assets"], inp["pairs"], inp["findings"], toggles)
    return model.score_all(a, p, f, json.loads(weights_json), json.loads(credits_json), cap)


def scored(toggles: dict | None = None) -> pd.DataFrame:
    """Score the plant with the current Settings-page weights, optionally under a what-if scenario."""
    ss = st.session_state
    version = st.session_state.get("data_version", 0)
    return _score(json.dumps(ss["weights"], sort_keys=True), json.dumps(ss["credits"], sort_keys=True),
                  float(ss["cap"]), json.dumps(toggles or {}, sort_keys=True), version).copy()


@st.cache_resource(ttl=60, show_spinner="Building the attack graph ...")
def _plant(weights_json: str, credits_json: str, cap: float, _version: int) -> Plant:
    return Plant(inputs(), weights=json.loads(weights_json), credits=json.loads(credits_json), cap=cap)


def plant() -> Plant:
    """Attack graph and planner built with the current Settings-page weights."""
    ss = st.session_state
    return _plant(json.dumps(ss["weights"], sort_keys=True), json.dumps(ss["credits"], sort_keys=True),
                  float(ss["cap"]), ss.get("data_version", 0))


def sidebar() -> None:
    inp = inputs()
    src = inp["sources"].set_index("source") if len(inp["sources"]) else pd.DataFrame()
    with st.sidebar:
        st.markdown("### AutoParts Ltd · OT Risk Register")
        st.caption("Attack-Path-Aware Risk Assessment and Remediation Planning System for Industrial Assets. "
                   "Simulated automotive plant, Purdue levels 0-5.")
        if len(src):
            st.markdown("**Data as of**")
            for name in ["CISA KEV", "CISA CSAF ICS advisories", "FIRST EPSS", "NVD CVSS fill-in"]:
                if name in src.index:
                    r = src.loc[name]
                    st.caption(f"{name}: {r['fetched_at']} · {r['note']}")
        w = st.session_state.get("weights", config.WEIGHTS)
        if w != config.WEIGHTS:
            st.warning(f"Custom weights in use: T {w['T']:.2f} · E {w['E']:.2f} · X {w['X']:.2f}")


def band_style(df: pd.DataFrame, col: str = "band"):
    def color(v):
        c = BAND_COLORS.get(v)
        return f"background-color: {c}; color: {'black' if v == 'Medium' else 'white'}; font-weight: 600" if c else ""
    return df.style.map(color, subset=[col])


def fmt_pct(v) -> str:
    return "-" if pd.isna(v) else f"{float(v):.2f}"


def risk_label(row) -> str:
    return f"{row['asset_id']} · {row['ref']}"
