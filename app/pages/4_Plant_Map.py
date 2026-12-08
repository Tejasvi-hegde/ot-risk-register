"""Page 4 - Plant map: every asset placed on its Purdue level, coloured by its highest risk band."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from common import BAND_COLORS, BAND_ORDER, inputs, scored, setup  # noqa: E402
from src.scoring import model  # noqa: E402

setup("Plant Map")
st.title("Plant map (Purdue model)")
st.caption("Each dot is an asset on its Purdue level, coloured by its highest risk band. Dot size = number of "
           "open risks. A red outline marks internet exposure; an orange outline marks reachability from IT.")
inp = inputs()
roll = model.asset_rollup(scored(), inp["assets"])

LEVELS = [(5, "L5 Cloud"), (4, "L4 Enterprise"), (3.5, "L3.5 Industrial DMZ"), (3, "L3 Site operations"),
          (2, "L2 Supervisory"), (1, "L1 Basic control"), (0, "L0 Field")]
Y = {lvl: k for k, (lvl, _) in enumerate(reversed(LEVELS))}  # 0 at the bottom
colors = {**BAND_COLORS, "None": "#c3c2b7"}

fig = go.Figure()
for lvl, label in LEVELS:
    y = Y[lvl]
    fig.add_shape(type="rect", x0=-0.8, x1=10.8, y0=y - 0.45, y1=y + 0.45, line_width=0,
                  fillcolor="#f4f3ef" if y % 2 else "#fbfaf7", layer="below")
    fig.add_annotation(x=-0.75, y=y, text=f"<b>{label}</b>", showarrow=False, xanchor="left",
                       font=dict(size=12, color="#52514a"))
roll = roll.sort_values(["purdue_level", "zone", "asset_id"])
roll["x"] = roll.groupby("purdue_level").cumcount() * 1.15 + 2.2
roll["y"] = roll["purdue_level"].map(Y)
for b in BAND_ORDER + ["None"]:
    d = roll[roll["band"] == b]
    if d.empty:
        continue
    outline = ["#d03b3b" if r.internet_exposed else "#ec835a" if r.reachable_from_it else "white"
               for r in d.itertuples()]
    fig.add_scatter(
        x=d["x"], y=d["y"], mode="markers+text", name=b if b != "None" else "No known risks",
        text=d["asset_id"], textposition="bottom center", textfont=dict(size=10, color="#0b0b0b"),
        marker=dict(size=14 + d["open_risks"].clip(upper=60) ** 0.5 * 3, color=colors[b],
                    line=dict(color=outline, width=3)),
        customdata=d[["name", "type", "zone", "max_score", "open_risks", "kev_hits"]].values,
        hovertemplate="<b>%{text}</b> %{customdata[0]}<br>%{customdata[1]} · zone %{customdata[2]}"
                      "<br>Highest score %{customdata[3]} · %{customdata[4]} risks · %{customdata[5]} KEV<extra></extra>",
    )
fig.update_layout(height=640, margin=dict(l=10, r=10, t=30, b=10), plot_bgcolor="white",
                  xaxis=dict(visible=False, range=[-0.8, 10.8]), yaxis=dict(visible=False, range=[-0.6, 6.6]),
                  legend=dict(orientation="h", y=1.04, title="Highest band"))
st.plotly_chart(fig, width="stretch")

st.subheader("Zones")
zones = roll.groupby("zone").agg(assets=("asset_id", "count"), risks=("open_risks", "sum"),
                                 highest_score=("max_score", "max"), kev_hits=("kev_hits", "sum")).reset_index()
zones["highest_band"] = zones["highest_score"].apply(lambda v: model.band(v) if v else "None")
zones["target SL (IEC 62443)"] = zones["zone"].map({"Z1": "SL3", "Z2": "SL2", "Z3": "SL2", "Z4": "SL1",
                                                     "Z5": "SL1", "Z6": "SL1"})
zones["zone"] = zones["zone"].map({"Z1": "Z1 Safety", "Z2": "Z2 Cell/area", "Z3": "Z3 Site operations",
                                   "Z4": "Z4 Industrial DMZ", "Z5": "Z5 Enterprise", "Z6": "Z6 Cloud/edge"})
st.dataframe(zones, hide_index=True, width="stretch")
