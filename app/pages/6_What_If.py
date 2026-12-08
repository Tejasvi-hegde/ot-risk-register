"""Page 6 - What-if simulator: switch on security controls and watch risk fall."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import pandas as pd  # noqa: E402
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from common import BAND_COLORS, BAND_ORDER, inputs, scored, setup  # noqa: E402
from src import db  # noqa: E402
from src.scoring import model, whatif  # noqa: E402

setup("What-if")
st.title("What-if simulator")
inp = inputs()
assets = inp["assets"]
saved = db.load_scenarios()
presets = {**whatif.PRESETS, **{k: v for k, v in saved.items() if k not in whatif.PRESETS}}

left, right = st.columns([1, 2])
with left:
    start = st.selectbox("Start from a scenario", list(presets), index=0)
    base_toggles = presets[start]
    chosen = st.multiselect("Controls to switch on", list(whatif.TOGGLES), default=list(base_toggles),
                            format_func=whatif.TOGGLES.get, key=f"toggles_{start}")
    scope_kind = st.radio("Apply to", ["Whole plant", "Selected zones", "Selected assets"], horizontal=True)
    if scope_kind == "Selected zones":
        zones = st.multiselect("Zones", sorted(assets["zone"].unique()), default=["Z2"])
        scope = sorted(assets.loc[assets["zone"].isin(zones), "asset_id"])
    elif scope_kind == "Selected assets":
        scope = st.multiselect("Assets", list(assets["asset_id"]), default=["HMI-02", "EWS-01", "GW-01"])
    else:
        scope = "all"
    toggles = {k: (base_toggles.get(k, scope) if scope == "all" else scope) for k in chosen}
    name = st.text_input("Save as scenario", placeholder="e.g. Budget option A")
    if st.button("Save scenario") and name:
        db.save_scenario(name, toggles)
        st.success(f"Saved '{name}'.")

base = scored()
after = scored(toggles)
b, a = model.summarize(base), model.summarize(after)
with right:
    c = st.columns(4)
    delta = lambda x, y: (f"{x - y:+d}" if x != y else None)  # noqa: E731
    c[0].metric("Total risk points", a["points"], delta(a["points"], b["points"]), delta_color="inverse")
    c[1].metric("Reduction", f"{(1 - a['points'] / b['points']):.0%}" if b["points"] else "-")
    c[2].metric("Critical", a["Critical"], delta(a["Critical"], b["Critical"]), delta_color="inverse")
    c[3].metric("High", a["High"], delta(a["High"], b["High"]), delta_color="inverse")
    fig = go.Figure()
    for band in BAND_ORDER:
        fig.add_bar(x=["Baseline", "This scenario"], y=[b[band], a[band]], name=band,
                    marker=dict(color=BAND_COLORS[band], line=dict(color="white", width=2)),
                    hovertemplate="%{x}<br>" + band + ": %{y}<extra></extra>")
    fig.update_layout(barmode="stack", height=330, margin=dict(l=10, r=10, t=10, b=10), plot_bgcolor="white",
                      yaxis=dict(title="Number of risks", gridcolor="#e1e0d9"), legend=dict(orientation="h", y=1.1, traceorder="normal"))
    st.plotly_chart(fig, width="stretch")

# ---------------------------------------------------------------- assets that changed
st.subheader("Assets whose highest band changed")
rb = model.asset_rollup(base, assets)[["asset_id", "name", "zone", "max_score", "band"]]
ra = model.asset_rollup(after, assets)[["asset_id", "max_score", "band"]]
diff = rb.merge(ra, on="asset_id", suffixes=(" before", " after"))
diff = diff[(diff["max_score before"] != diff["max_score after"])].sort_values("max_score before", ascending=False)
if diff.empty:
    st.info("No asset changed band. Try more controls or a wider scope.")
else:
    st.dataframe(diff, hide_index=True, width="stretch")

# ---------------------------------------------------------------- compare every scenario
st.subheader("Scenario comparison")
rows = []
for nm, t in presets.items():
    sm = model.summarize(scored(t))
    rows.append({"Scenario": nm, "Controls": ", ".join(t) or "none", "Risk points": sm["points"],
                 "Reduction": f"{1 - sm['points'] / b['points']:.0%}" if b["points"] else "-",
                 **{k: sm[k] for k in BAND_ORDER}})
comp = pd.DataFrame(rows)
st.dataframe(comp, hide_index=True, width="stretch")
fig = go.Figure(go.Bar(x=comp["Scenario"], y=comp["Risk points"], marker_color="#2a78d6",
                       text=comp["Reduction"], textposition="outside",
                       hovertemplate="%{x}<br>%{y} risk points<extra></extra>"))
fig.update_layout(height=320, margin=dict(l=10, r=10, t=30, b=10), plot_bgcolor="white",
                  yaxis=dict(title="Total risk points", gridcolor="#e1e0d9"))
st.plotly_chart(fig, width="stretch")
st.caption("Scenarios are cumulative from left to right. Patching closes most CVE pairs but needs maintenance "
           "windows; the controls before it cut risk with no production downtime.")
