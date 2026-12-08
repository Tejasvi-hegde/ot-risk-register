"""Page 2 - Risk register: filter, edit status/owner/due date, export."""
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402,F401
import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from common import BAND_ORDER, inputs, scored, setup  # noqa: E402
from src import config, db  # noqa: E402

setup("Risk Register")
st.title("Risk register")
inp = inputs()
s = scored()
status = inp["status"].drop(columns=["updated_at"], errors="ignore")
reg = s.merge(status, on="risk_id", how="left", suffixes=("", "_reg"))
reg["status"] = reg["status"].fillna("Open")
reg["owner"] = reg["owner_reg"].fillna(reg["owner"])
reg["due_date"] = reg["due_date"].fillna("")
reg["notes"] = reg["notes"].fillna("")
reg["response_target"] = reg["band"].map(config.RESPONSE_TARGET)

# ---------------------------------------------------------------- filters (one row)
f = st.columns([2, 2, 1.2])
bands = f[0].multiselect("Band", BAND_ORDER, default=BAND_ORDER)
zones = f[1].multiselect("Zone", sorted(reg["zone"].unique()), default=sorted(reg["zone"].unique()))
kinds = f[2].multiselect("Type", ["CVE", "Config"], default=["CVE", "Config"])
g = st.columns([2, 0.8, 2.4])
statuses = g[0].multiselect("Status", ["Open", "In progress", "Mitigated", "Accepted"],
                            default=["Open", "In progress", "Mitigated", "Accepted"])
kev_only = g[1].checkbox("KEV only")
query = g[2].text_input("Search asset, CVE, title")

view = reg[reg["band"].isin(bands) & reg["zone"].isin(zones) & reg["kind"].isin(kinds) & reg["status"].isin(statuses)]
if kev_only:
    view = view[view["in_kev"] == 1]
if query:
    q = query.lower()
    view = view[view.apply(lambda r: q in f"{r.asset_id} {r.asset_name} {r.ref} {r.title}".lower(), axis=1)]

st.caption(f"Showing {len(view)} of {len(reg)} risks. Edit **Status**, **Owner**, **Due date** or **Notes**, "
           "then press **Save changes**.")

cols = ["risk_id", "rank", "band", "score", "L", "I", "asset_id", "asset_name", "zone", "kind", "ref", "title",
        "in_kev", "epss_percentile", "cvss_score", "status", "owner", "due_date", "notes", "response_target"]
edit = view[cols].copy()
edit["in_kev"] = edit["in_kev"].astype(bool)
edited = st.data_editor(
    edit, hide_index=True, width="stretch", height=560, key="register_editor",
    disabled=[c for c in cols if c not in ("status", "owner", "due_date", "notes")],
    column_config={
        "risk_id": None,
        "rank": st.column_config.NumberColumn("Rank", width="small"),
        "band": st.column_config.TextColumn("Band", width="small"),
        "score": st.column_config.ProgressColumn("Score", min_value=0, max_value=25, format="%d"),
        "ref": "CVE / finding", "in_kev": st.column_config.CheckboxColumn("KEV"),
        "epss_percentile": st.column_config.NumberColumn("EPSS pct", format="%.2f"),
        "cvss_score": st.column_config.NumberColumn("CVSS", format="%.1f"),
        "status": st.column_config.SelectboxColumn("Status", options=["Open", "In progress", "Mitigated", "Accepted"]),
        "due_date": st.column_config.TextColumn("Due date (YYYY-MM-DD)"),
        "title": st.column_config.TextColumn("Title", width="large"),
        "response_target": st.column_config.TextColumn("Response target", width="medium"),
    },
)

b1, b2, b3, _ = st.columns([1, 1, 1, 3])
if b1.button("Save changes", type="primary"):
    changed = edited[["risk_id", "status", "owner", "due_date", "notes"]]
    db.upsert_status(changed)
    st.cache_data.clear()
    st.success(f"Saved {len(changed)} rows to the register.")

export = view.drop(columns=["band_rank"], errors="ignore").replace(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", regex=True)
b2.download_button("Download CSV", export.to_csv(index=False).encode("utf-8"), "risk_register.csv", "text/csv")
buf = io.BytesIO()
with pd.ExcelWriter(buf, engine="openpyxl") as xw:
    export.to_excel(xw, sheet_name="Risk register", index=False)
    inp["control_map"].to_excel(xw, sheet_name="Control map", index=False)
b3.download_button("Download Excel", buf.getvalue(), "risk_register.xlsx",
                   "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
