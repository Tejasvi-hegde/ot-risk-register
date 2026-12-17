"""Page 9 - Attack paths: how an attacker gets from the internet to the critical assets."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import pandas as pd  # noqa: E402
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from common import plant, setup  # noqa: E402
from src import paths  # noqa: E402

setup("Attack Paths")
st.title("Attack paths")
st.caption("Starts an attacker on the internet and follows the connection map (data/conduits.csv). "
           "Percentages are model scores for comparing options, not real-world probabilities.")
pl = plant()

c = st.columns(3)
c[0].metric("Critical assets (targets)", len(pl.targets))
c[1].metric("Expected number compromised", f"{pl.base['exposure']:.2f}")
c[2].metric("Internet entry points", int(sum(e[0] == paths.INTERNET for e in pl.state({})[1])))

# ---------------------------------------------------------------- network drawing
target = st.selectbox("Show routes to", pl.targets, format_func=lambda t: f"{t} · {pl.assets.loc[t, 'name']}")
probs, edges, _ = pl.state({})
routes = paths.top_paths(target, probs, edges, k=3)
on_route = {(a, b) for _, p in routes for a, b in zip(p, p[1:])}

pos = {paths.INTERNET: (0.5, 6.2)}
levels = pl.assets.groupby("purdue_level")
for level, group in levels:
    ids = sorted(group["asset_id"])
    for n, i in enumerate(ids):
        pos[i] = ((n + 0.5) / len(ids), float(level) + (0.18 if n % 2 else -0.18) * (len(ids) > 8))


def lines(pairs, color, width, bow=0.0):
    """Edges as one trace. A bow curves them, so a highlighted route does not appear to stop at a node it passes."""
    x, y = [], []
    for a, b in pairs:
        for n in range(21):
            t = n / 20
            x.append(pos[a][0] + (pos[b][0] - pos[a][0]) * t)
            y.append(pos[a][1] + (pos[b][1] - pos[a][1]) * t - bow * 4 * t * (1 - t))
        x.append(None)
        y.append(None)
    return go.Scatter(x=x, y=y, mode="lines", line=dict(color=color, width=width), hoverinfo="skip")


reach = pl.base["reach"]
fig = go.Figure([lines([e for e in edges if e not in on_route], "#d9d8d2", 1), lines(on_route, "#d03b3b", 3, bow=0.3)])
ids = [i for i in pl.ids]
fig.add_scatter(
    x=[pos[i][0] for i in ids], y=[pos[i][1] for i in ids], mode="markers+text", text=ids, textposition="top center",
    marker=dict(size=[22 if i in pl.targets else 13 for i in ids],
                symbol=["diamond" if i in pl.targets else "circle" for i in ids],
                color=[reach[i] for i in ids], cmin=0, cmax=1, colorscale="YlOrRd", line=dict(color="#0b0b0b", width=1),
                colorbar=dict(title="Chance")),
    hovertext=[f"{i} · {pl.assets.loc[i, 'name']}<br>reached in {reach[i]:.0%} of simulations" for i in ids],
    hoverinfo="text")
fig.add_scatter(x=[pos[paths.INTERNET][0]], y=[pos[paths.INTERNET][1]], mode="markers+text", text=["INTERNET"],
                textposition="top center", marker=dict(size=20, symbol="square", color="#2a78d6"), hoverinfo="skip")
fig.update_layout(height=620, showlegend=False, margin=dict(l=10, r=10, t=10, b=10), plot_bgcolor="white",
                  xaxis=dict(visible=False), yaxis=dict(title="Purdue level", dtick=1, showgrid=False, zeroline=False))
st.plotly_chart(fig, width="stretch")
st.caption("Diamonds are critical assets. Red curves are the three most likely routes to the selected one.")
if routes:
    st.dataframe(pd.DataFrame([{"Route": n, "Chance": f"{p:.0%}", "Path": " -> ".join(r)}
                               for n, (p, r) in enumerate(routes, 1)]), hide_index=True, width="stretch")
else:
    st.info("No route from the internet reaches this asset.")

# ---------------------------------------------------------------- targets and choke points
left, right = st.columns(2)
with left:
    st.subheader("Critical assets")
    st.dataframe(pd.DataFrame([{"Asset": t, "Name": pl.assets.loc[t, "name"], "Chance": f"{v:.0%}"}
                               for t, v in sorted(pl.base["targets"].items(), key=lambda kv: -kv[1])]),
                 hide_index=True, width="stretch")
with right:
    st.subheader("Choke points")
    ch = pl.choke_points()
    ch["share"] = ch["share"].map("{:.0%}".format)
    st.dataframe(ch.rename(columns={"asset_id": "Asset", "asset_name": "Name", "exposure_removed": "Exposure removed",
                                    "share": "Share"}), hide_index=True, width="stretch")
    st.caption("How much exposure disappears if that one asset could not be broken into.")
