"""Page 7 - Framework mapping: each weakness category tied to NIST CSF 2.0, CIS v8.1, IEC 62443 and ISO 27001."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import streamlit as st  # noqa: E402

from common import inputs, scored, setup  # noqa: E402

setup("Framework Mapping")
st.title("Framework mapping")
st.caption("Every risk carries a weakness category. Each category maps to controls in four frameworks and to one "
           "what-if toggle. Verify control IDs against the official documents before submission.")
inp = inputs()
s = scored()
counts = s.groupby("category").agg(risks=("risk_id", "count"), critical=("band", lambda b: (b == "Critical").sum()),
                                   high=("band", lambda b: (b == "High").sum())).reset_index()
cm = inp["control_map"].merge(counts, on="category", how="left").fillna({"risks": 0, "critical": 0, "high": 0})
cm[["risks", "critical", "high"]] = cm[["risks", "critical", "high"]].astype(int)
st.dataframe(
    cm[["label", "risks", "critical", "high", "csf", "cis", "iec62443", "iso27001", "toggle_effect"]].rename(columns={
        "label": "Weakness category", "risks": "Risks", "critical": "Critical", "high": "High",
        "csf": "NIST CSF 2.0", "cis": "CIS Controls v8.1", "iec62443": "IEC 62443", "iso27001": "ISO 27001:2022 Annex A",
        "toggle_effect": "What-if toggle"}),
    hide_index=True, width="stretch")

st.subheader("How the register maps to NIST CSF 2.0")
st.markdown("""
| CSF 2.0 function | Where it shows up in this tool |
|---|---|
| **Govern (GV)** | Owners, response targets per band, saved scenarios as investment options |
| **Identify (ID.AM, ID.RA)** | Asset inventory (`data/assets.csv`), CVE matching, Likelihood x Impact scoring |
| **Protect (PR.AA, PR.IR, PR.PS)** | Credentials, segmentation, allowlisting and patching toggles |
| **Detect (DE.CM)** | OT IDS toggle and the monitoring finding |
| **Respond / Recover (RS, RC)** | Register status workflow (Open, In progress, Mitigated, Accepted) and due dates |
""")
