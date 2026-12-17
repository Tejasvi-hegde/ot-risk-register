"""Page 10 - Maintenance-window planner: what to fix first with limited shutdown hours and budget."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import pandas as pd  # noqa: E402
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from common import inputs, plant, scored, setup  # noqa: E402
from src import config  # noqa: E402
from src.scoring import whatif  # noqa: E402

setup("Maintenance Planner")
st.title("Maintenance-window planner")
st.caption("Enter the shutdown time and budget. The planner picks the actions that cut the most attack exposure, "
           "and compares them with two other ways of choosing.")

c = st.columns(2)
hours = c[0].slider("Shutdown hours (one crew, work done one after another)", 0, 40, config.DEFAULT_WINDOW_HOURS)
budget = c[1].slider("Budget (cost points)", 0, 100, config.DEFAULT_BUDGET)
pl = plant()
results = pl.compare(scored(), inputs()["control_map"], hours, budget)
best = results["Attack-path planner"]

c = st.columns(4)
c[0].metric("Attack exposure cut", f"{best['exposure_cut']:.0%}")
c[1].metric("Register risk points cut", f"{best['points_cut']:.0%}")
c[2].metric("Hours used", f"{best['hours']:g} of {hours}")
c[3].metric("Cost used", f"{best['cost']:g} of {budget}")

st.subheader("Work plan")
if best["steps"].empty:
    st.info("Nothing useful fits. Increase the hours or the budget.")
else:
    steps = best["steps"].copy()
    steps["actions"] = steps["actions"].map(lambda s: "; ".join(whatif.TOGGLES[t] for t in s.split(", ")))
    st.dataframe(steps, hide_index=True, width="stretch")
    st.download_button("Download work plan (CSV)", steps.to_csv(index=False), "work_plan.csv", "text/csv")

st.subheader("Comparison with the same hours and budget")
table = pd.DataFrame([{"Strategy": n, "Exposure cut": r["exposure_cut"], "Risk points cut": r["points_cut"],
                       "Hours": r["hours"], "Cost": r["cost"]} for n, r in results.items()])
fig = go.Figure()
for col, color in (("Exposure cut", "#2a78d6"), ("Risk points cut", "#a9a79d")):
    fig.add_bar(x=table["Strategy"], y=table[col], name=col, marker_color=color,
                text=table[col].map("{:.0%}".format), textposition="outside")
fig.update_layout(barmode="group", height=360, margin=dict(l=10, r=10, t=30, b=10), plot_bgcolor="white",
                  yaxis=dict(tickformat=".0%", range=[0, 1.15], gridcolor="#e1e0d9"), legend=dict(orientation="h", y=1.12))
st.plotly_chart(fig, width="stretch")
for col in ("Exposure cut", "Risk points cut"):
    table[col] = table[col].map("{:.0%}".format)
st.dataframe(table, hide_index=True, width="stretch")

with st.expander("How to read this, and what is assumed"):
    st.markdown(
        "- **CVSS order** patches from the highest CVSS score down. It never touches configuration weaknesses, "
        "because they have no CVSS score.\n"
        "- **Risk-score order** works down this register from the top.\n"
        "- **Attack-path planner** is a greedy heuristic: a good plan, not a proven optimum. It optimises exposure "
        "cut, so it is expected to lead on that measure. Once no action cuts exposure noticeably, it spends the "
        "remaining time and money on register risk points.\n"
        "- Hours and cost per action are assumed values in `data/action_costs.csv`. IT and cloud assets "
        "(Purdue 4-5) use no plant shutdown hours.\n"
        "- A patch is assumed to remove every CVE on that asset that has a vendor fix.")
