"""Page 3 - Asset detail: profile, every risk on the asset, and a 'why this score' breakdown."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from common import BAND_COLORS, band_style, inputs, scored, setup  # noqa: E402
from src.scoring import model  # noqa: E402

setup("Asset Detail")
st.title("Asset detail")
inp = inputs()
assets = inp["assets"]
s = scored()
roll = model.asset_rollup(s, assets).sort_values("max_score", ascending=False)

labels = {r.asset_id: f"{r.asset_id} · {r.name} ({r.band}, {r.open_risks} risks)" for r in roll.itertuples()}
default = st.session_state.get("asset_pick", roll.iloc[0]["asset_id"])
pick = st.selectbox("Asset", list(labels), index=list(labels).index(default) if default in labels else 0,
                    format_func=labels.get)
st.session_state["asset_pick"] = pick
a = assets.set_index("asset_id").loc[pick]
rs = s[s["asset_id"] == pick]

c = st.columns(4)
c[0].markdown(f"**{a['name']}**  \n{a['type']} · {a['vendor']} {a['product']} {a['version']}")
c[1].markdown(f"**Purdue level** {a['purdue_level']:g} · **Zone** {a['zone']}  \n**Protocols** {a['protocols']}")
yn = lambda v: "yes" if int(v) else "no"  # noqa: E731
c[2].markdown(f"**Internet-exposed** {yn(a['internet_exposed'])} · **Reachable from IT** {yn(a['reachable_from_it'])}"
              f"  \n**Vendor remote access** {yn(a['remote_access'])} · **Redundant** {yn(a['redundancy'])}")
c[3].markdown(f"**Impact** safety {a['safety_impact']} · production {a['production_impact']} · data {a['data_impact']}"
              f"  \n**Controls** {a['controls'] or 'none'} · **Owner** {a['owner']}")

if rs.empty:
    st.info("No known CVEs or configuration findings for this asset. That doesn't mean it's safe: it may be "
            "generic hardware with no public advisories, or its product isn't covered by the data sources.")
    st.stop()

st.subheader(f"{len(rs)} risks on this asset")
tab = rs[["rank", "band", "score", "L", "I", "kind", "ref", "title", "in_kev", "epss_percentile", "cvss_score",
          "has_vendor_fix"]].rename(columns={"ref": "CVE / finding", "in_kev": "KEV", "cvss_score": "CVSS",
                                             "has_vendor_fix": "Vendor fix", "epss_percentile": "EPSS pct"})
tab["KEV"] = tab["KEV"].map({1: "Yes", 0: ""})
tab["Vendor fix"] = tab["Vendor fix"].map({1: "Yes", 0: ""})
st.dataframe(band_style(tab), hide_index=True, width="stretch", height=min(400, 40 + 35 * len(tab)))

# ---------------------------------------------------------------- why this score
st.subheader("Why this score?")
opts = {r.risk_id: f"{r.ref} · score {r.score} ({r.band})" for r in rs.itertuples()}
rid = st.selectbox("Risk", list(opts), format_func=opts.get)
r = rs.set_index("risk_id").loc[rid]
w = st.session_state["weights"]

left, right = st.columns([1, 1])
with left:
    parts = [("T threat", r["T"], w["T"]), ("E exposure", r["E"], w["E"]), ("X exploitability", r["X"], w["X"])]
    fig = go.Figure()
    fig.add_bar(y=[p[0] for p in parts], x=[p[1] for p in parts], orientation="h", name="Factor score (1-5)",
                marker_color="#2a78d6", text=[f"{p[1]} x {p[2]:.2f} = {p[1] * p[2]:.2f}" for p in parts],
                textposition="outside", hovertemplate="%{y}: %{x}<extra></extra>")
    fig.update_layout(height=230, margin=dict(l=10, r=40, t=10, b=10), plot_bgcolor="white",
                      xaxis=dict(range=[0, 6.5], dtick=1, gridcolor="#e1e0d9", title="Factor score (1-5)"),
                      yaxis=dict(autorange="reversed"), showlegend=False)
    st.plotly_chart(fig, width="stretch")
with right:
    st.markdown(
        f"""
| Step | Value |
|---|---|
| L_raw = {w['T']:.2f}·T + {w['E']:.2f}·E + {w['X']:.2f}·X | **{r['L_raw']:.2f}** |
| minus control credit C | {r['C']:.1f} |
| Likelihood L (rounded, 1-5) | **{r['L']}** |
| Impact I = max(S {r['S']}, P {r['P']}, D {r['D']}) − redundancy − low-CIA | **{r['I']}** |
| **Risk = L × I** | **{r['score']} ({r['band']})** |
"""
    )
why = []
why.append("listed in CISA KEV (exploited in the wild)" if r["T"] == 5 else
           f"EPSS percentile {r['epss_percentile']:.2f}" if r["epss_percentile"] == r["epss_percentile"] and r["epss_percentile"] is not None
           else "no exploitation evidence (not in KEV, no EPSS score yet)")
why.append({5: "internet-exposed", 4: "reachable from IT or via vendor remote access", 3: "Purdue level 3 / IDMZ",
            2: "Purdue level 2", 1: "Purdue level 0-1 behind a firewall"}[int(r["E"])])
if r["cvss_vector"]:
    why.append(f"CVSS {r['cvss_score']} vector `{r['cvss_vector']}`")
st.markdown("**Drivers:** " + "; ".join(why) + ".")
if r["kind"] == "CVE":
    v = inp["vulns"].set_index("cve_id").loc[r["ref"]]
    st.markdown(f"**{r['ref']}** · {v['advisory_title'] or ''}  \n{v['description'] or ''}")
    if v["advisory_url"]:
        st.markdown(f"[Advisory]({v['advisory_url']})  ·  [NVD entry](https://nvd.nist.gov/vuln/detail/{r['ref']})")
    if v["remediation"]:
        st.info(f"**Vendor remediation:** {v['remediation']}")
else:
    f = inp["findings"].set_index("finding_id").loc[r["ref"]]
    st.markdown(f"**{f['title']}**  \n{f['description']}")

cm = inp["control_map"].set_index("category")
if r["category"] in cm.index:
    m = cm.loc[r["category"]]
    st.markdown(f"**Mitigation mapping ({m['label']})** · NIST CSF 2.0 {m['csf']} · CIS v8.1 {m['cis']} · "
                f"IEC 62443 {m['iec62443']} · ISO 27001:2022 {m['iso27001']}  \nWhat-if toggle: *{m['toggle_effect']}*")
