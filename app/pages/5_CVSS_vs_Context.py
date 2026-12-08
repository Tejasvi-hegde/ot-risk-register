"""Page 5 - Why CVSS alone misleads: compare a CVSS-only ranking with the context-aware ranking."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import numpy as np  # noqa: E402
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402
from scipy.stats import spearmanr  # noqa: E402

from common import BAND_COLORS, BAND_ORDER, scored, setup  # noqa: E402

setup("CVSS vs Context")
st.title("CVSS-only vs context-aware ranking")
s = scored()
cve = s[(s["kind"] == "CVE") & s["cvss_score"].notna()].copy()

n = st.slider("Compare the top N", 5, 50, 10)
ctx_top = cve.sort_values(["score", "in_kev", "cvss_score"], ascending=False).head(n)
cvss_top = cve.sort_values(["cvss_score", "score"], ascending=False).head(n)
overlap = len(set(ctx_top["risk_id"]) & set(cvss_top["risk_id"]))
rho = spearmanr(cve["cvss_score"], cve["score"]).correlation

c = st.columns(4)
c[0].metric("CVE risks compared", len(cve))
c[1].metric("Rated High/Critical by CVSS (>= 7.0)", f"{(cve['cvss_score'] >= 7).mean():.0%}")
c[2].metric(f"Top-{n} overlap", f"{overlap} of {n}")
c[3].metric("Spearman rank correlation", f"{rho:.2f}")
st.markdown(
    f"CVSS rates **{(cve['cvss_score'] >= 7).mean():.0%}** of these pairs High or Critical, so it can't tell you what "
    f"to fix first. Only **{overlap} of the top {n}** risks are the same under both rankings. Our model moves "
    "actively exploited (KEV) vulnerabilities on exposed assets up, and moves well-isolated Purdue level 0-1 assets down.")

# ---------------------------------------------------------------- scatter
rng = np.random.default_rng(7)
fig = go.Figure()
for b in BAND_ORDER:
    d = cve[cve["band"] == b]
    if d.empty:
        continue
    fig.add_scatter(x=d["cvss_score"] + rng.uniform(-0.12, 0.12, len(d)), y=d["score"] + rng.uniform(-0.3, 0.3, len(d)),
                    mode="markers", name=b, marker=dict(size=8, color=BAND_COLORS[b], line=dict(color="white", width=1)),
                    customdata=d[["asset_id", "ref", "zone", "in_kev"]].values,
                    hovertemplate="%{customdata[0]} · %{customdata[1]}<br>zone %{customdata[2]} · KEV %{customdata[3]}"
                                  "<br>CVSS %{x:.1f} · our score %{y:.0f}<extra></extra>")
fig.update_layout(height=430, margin=dict(l=10, r=10, t=30, b=10), plot_bgcolor="white",
                  xaxis=dict(title="CVSS base score", gridcolor="#e1e0d9", range=[0, 10.5]),
                  yaxis=dict(title="Context-aware risk score (1-25)", gridcolor="#e1e0d9", range=[0, 26]),
                  legend=dict(orientation="h", y=1.07, title="Our band"))
st.plotly_chart(fig, width="stretch")
st.caption("Each dot is one asset-CVE pair (slightly jittered so overlapping dots show). Points in the same vertical "
           "column share a CVSS score but land at very different real risk.")

# ---------------------------------------------------------------- side-by-side lists
cols = ["asset_id", "ref", "zone", "in_kev", "cvss_score", "score", "band"]
l, r = st.columns(2)
l.subheader(f"Top {n} by CVSS only")
l.dataframe(cvss_top[cols].rename(columns={"ref": "CVE", "in_kev": "KEV", "cvss_score": "CVSS"}),
            hide_index=True, width="stretch")
r.subheader(f"Top {n} by context-aware score")
r.dataframe(ctx_top[cols].rename(columns={"ref": "CVE", "in_kev": "KEV", "cvss_score": "CVSS"}),
            hide_index=True, width="stretch")

# ---------------------------------------------------------------- same CVSS, different risk (real example)
st.subheader("Same CVSS, different real risk")
hi = cve[cve["cvss_score"] >= 9.0]
if len(hi) >= 2:
    best = hi.sort_values("score", ascending=False).iloc[0]
    same = hi[hi["cvss_score"] == best["cvss_score"]].sort_values("score")
    worst = same.iloc[0] if len(same) > 1 else hi.sort_values("score").iloc[0]
    rows = []
    for lab, x in (("Highest", best), ("Lowest", worst)):
        rows.append({"": lab, "Asset": f"{x['asset_id']} ({x['asset_name']})", "CVE": x["ref"],
                     "CVSS": x["cvss_score"], "KEV": "Yes" if x["in_kev"] else "No",
                     "Purdue": f"{x['purdue_level']:g}", "T, E, X": f"{x['T']}, {x['E']}, {x['X']}",
                     "L x I": f"{x['L']} x {x['I']}", "Score": f"{x['score']} ({x['band']})"})
    st.table(rows)
    st.caption("Both carry a CVSS of 9.0 or more. Exploitation evidence and exposure split them apart.")
