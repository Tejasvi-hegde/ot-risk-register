"""Page 8 - Settings and sensitivity: tune weights live, test ranking stability, refresh data."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from common import ROOT, inputs, setup  # noqa: E402
from src import config  # noqa: E402
from src.scoring import model  # noqa: E402

setup("Settings")
st.title("Settings and sensitivity")
ss = st.session_state

st.subheader("Likelihood weights")
st.caption("Weights are renormalised to sum to 1. Every page uses these values until you reset.")
c = st.columns(3)
wT = c[0].slider("T threat (KEV / EPSS)", 0.0, 1.0, float(ss["weights"]["T"]), 0.05)
wE = c[1].slider("E exposure", 0.0, 1.0, float(ss["weights"]["E"]), 0.05)
wX = c[2].slider("X exploitability (CVSS vector)", 0.0, 1.0, float(ss["weights"]["X"]), 0.05)
tot = wT + wE + wX or 1
st.subheader("Control credits")
c = st.columns(5)
credits = {k: c[i].slider(k, 0.0, 1.5, float(ss["credits"][k]), 0.25) for i, k in enumerate(config.CONTROL_CREDITS)}
cap = c[4].slider("cap", 0.5, 3.0, float(ss["cap"]), 0.25)
b1, b2, _ = st.columns([1, 1, 4])
if b1.button("Apply", type="primary"):
    ss["weights"] = {"T": round(wT / tot, 3), "E": round(wE / tot, 3), "X": round(wX / tot, 3)}
    ss["credits"], ss["cap"] = credits, cap
    st.rerun()
if b2.button("Reset to defaults"):
    ss["weights"], ss["credits"], ss["cap"] = dict(config.WEIGHTS), dict(config.CONTROL_CREDITS), config.CONTROL_CAP
    st.rerun()
st.info(f"Active: T {ss['weights']['T']:.2f} · E {ss['weights']['E']:.2f} · X {ss['weights']['X']:.2f} · "
        f"credits {ss['credits']} · cap {ss['cap']}")

# ---------------------------------------------------------------- sensitivity test
st.subheader("Weight sensitivity test")
st.caption("Shifts each weight by ±0.10 (others rescaled so they still sum to 1) and checks how many of the "
           "top-10 risks stay in the top-10. High overlap means the ranking does not hinge on our exact guesses.")
if st.button("Run sensitivity test"):
    inp = inputs()
    base_w = dict(config.WEIGHTS)
    base = model.score_all(inp["assets"], inp["pairs"], inp["findings"], base_w)
    top = set(base.head(10)["risk_id"])
    rows = []
    for k in base_w:
        for d in (-0.10, 0.10):
            w = dict(base_w)
            w[k] = max(0.0, w[k] + d)
            others = [o for o in w if o != k]
            rest = 1 - w[k]
            scale = rest / sum(base_w[o] for o in others)
            for o in others:
                w[o] = base_w[o] * scale
            s = model.score_all(inp["assets"], inp["pairs"], inp["findings"], w)
            t = set(s.head(10)["risk_id"])
            rows.append({"Changed": f"{k} {d:+.2f}", "T": round(w["T"], 2), "E": round(w["E"], 2),
                         "X": round(w["X"], 2), "Top-10 kept": f"{len(top & t)}/10",
                         "Jaccard": round(len(top & t) / len(top | t), 2),
                         "Critical": int((s["band"] == "Critical").sum())})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")

# ---------------------------------------------------------------- data
st.subheader("Data sources")
st.dataframe(inputs()["sources"], hide_index=True, width="stretch")
st.caption("Refreshing downloads the latest CISA advisories, KEV catalog, EPSS scores and NVD CVSS, then rescores. "
           "It needs internet access and takes a minute or two (longer for NVD without an API key).")
if st.button("Refresh data now"):
    with st.spinner("Running python -m src.ingest_all ..."):
        res = subprocess.run([sys.executable, "-m", "src.ingest_all"], cwd=ROOT, capture_output=True, text=True)
    st.code(res.stdout[-4000:] + res.stderr[-2000:])
    st.cache_data.clear()
    ss["data_version"] = ss.get("data_version", 0) + 1
