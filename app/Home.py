"""Page 1 - Overview: KPIs, 5x5 heat map, band and zone breakdowns, top-10 risks."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402,F401  (sets sys.path for src/)
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from common import BAND_COLORS, BAND_ORDER, band_style, inputs, scored, setup  # noqa: E402
from src.scoring import model  # noqa: E402

setup("Overview")
inp = inputs()
s = scored()
summ = model.summarize(s)

st.title("Plant risk overview")
st.caption("Risk = Likelihood x Impact (1-25). Likelihood combines exploitation evidence (CISA KEV, EPSS), "
           "exposure (Purdue level, IT reachability) and exploitability (CVSS vector), minus credit for controls.")

c = st.columns(6)
c[0].metric("Assets", len(inp["assets"]))
c[1].metric("Assets with risks", summ["assets_at_risk"])
c[2].metric("Open risks", summ["risks"])
c[3].metric("KEV-listed CVE pairs", int(s["in_kev"].sum()))
c[4].metric("Critical", summ["Critical"])
c[5].metric("High", summ["High"])

left, right = st.columns([1.05, 1])

# ---------------------------------------------------------------- 5x5 heat map
with left:
    st.subheader("Risk heat map")
    counts = s.groupby(["I", "L"]).size()
    z, text, colors = [], [], []
    for i in range(1, 6):
        row_t = []
        for l_ in range(1, 6):
            n = int(counts.get((i, l_), 0))
            row_t.append(str(n) if n else "")
        text.append(row_t)
    # colour each cell by its band (status colours), shade by whether it holds risks
    band_idx = {b: k for k, b in enumerate(reversed(BAND_ORDER))}  # Low 0 .. Critical 3
    z = [[band_idx[model.band(i * l_)] for l_ in range(1, 6)] for i in range(1, 6)]
    scale = [[0.0, BAND_COLORS["Low"]], [0.25, BAND_COLORS["Low"]], [0.25, BAND_COLORS["Medium"]],
             [0.5, BAND_COLORS["Medium"]], [0.5, BAND_COLORS["High"]], [0.75, BAND_COLORS["High"]],
             [0.75, BAND_COLORS["Critical"]], [1.0, BAND_COLORS["Critical"]]]
    hover = [[f"Likelihood {l_} x Impact {i} = {i * l_} ({model.band(i * l_)})<br>{text[i - 1][l_ - 1] or 0} risks"
              for l_ in range(1, 6)] for i in range(1, 6)]
    fig = go.Figure(go.Heatmap(z=z, x=[1, 2, 3, 4, 5], y=[1, 2, 3, 4, 5], colorscale=scale, zmin=0, zmax=3,
                               showscale=False, text=text, texttemplate="<b>%{text}</b>",
                               textfont={"size": 18, "color": "#0b0b0b"}, hovertext=hover,
                               hoverinfo="text", xgap=2, ygap=2, opacity=0.85))
    fig.update_layout(height=420, margin=dict(l=10, r=10, t=10, b=10), plot_bgcolor="white",
                      xaxis=dict(title="Likelihood", dtick=1), yaxis=dict(title="Impact", dtick=1))
    st.plotly_chart(fig, width="stretch")
    st.caption("Numbers = count of risks in each cell. Cell colour = band: "
               + " · ".join(f"{b} {'16-25' if b == 'Critical' else '10-15' if b == 'High' else '5-9' if b == 'Medium' else '1-4'}"
                            for b in BAND_ORDER))

# ---------------------------------------------------------------- by zone
with right:
    st.subheader("Risks by zone and band")
    zones = {"Z1": "Z1 Safety", "Z2": "Z2 Cell/area", "Z3": "Z3 Site ops", "Z4": "Z4 IDMZ",
             "Z5": "Z5 Enterprise", "Z6": "Z6 Cloud/edge"}
    zc = s.groupby(["zone", "band"]).size().unstack(fill_value=0)
    fig = go.Figure()
    for b in BAND_ORDER:
        if b in zc.columns:
            fig.add_bar(y=[zones.get(z_, z_) for z_ in zc.index], x=zc[b], name=b, orientation="h",
                        marker=dict(color=BAND_COLORS[b], line=dict(color="white", width=2)),
                        hovertemplate="%{y}<br>" + b + ": %{x}<extra></extra>")
    fig.update_layout(barmode="stack", height=420, margin=dict(l=10, r=10, t=10, b=10), plot_bgcolor="white",
                      legend=dict(orientation="h", y=1.08, traceorder="normal"), xaxis=dict(title="Number of risks", gridcolor="#e1e0d9"),
                      yaxis=dict(autorange="reversed"))
    st.plotly_chart(fig, width="stretch")

# ---------------------------------------------------------------- top 10
st.subheader("Top 10 risks")
top = s.head(10)[["rank", "asset_id", "asset_name", "zone", "kind", "ref", "title", "in_kev", "cvss_score",
                  "L", "I", "score", "band"]].rename(columns={"in_kev": "KEV", "cvss_score": "CVSS", "ref": "CVE / finding"})
top["KEV"] = top["KEV"].map({1: "Yes", 0: ""})
st.dataframe(band_style(top), hide_index=True, width="stretch")
st.caption("Open **Risk Register** to filter, assign owners and update status, or **Asset Detail** to see why a "
           "risk scored the way it did.")
