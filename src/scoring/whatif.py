"""What-if engine: apply security-control toggles to a copy of the plant and rescore.

A scenario is a dict {toggle_key: scope}, where scope is "all" or a list of asset_ids.
Nothing here touches the database; the baseline data is never modified.
"""
from __future__ import annotations

import pandas as pd

TOGGLES = {
    "unique_creds": "Unique credentials (remove default/shared passwords)",
    "jump_mfa": "Remote access via IDMZ jump host + MFA",
    "segment": "Segment zones (IT can no longer reach Purdue 0-3.5)",
    "data_diode": "Data diode between historian and enterprise",
    "allowlisting": "Application allowlisting on Windows hosts",
    "ids": "Passive OT network monitoring (IDS)",
    "ips": "IPS virtual patching on conduits",
    "patch": "Patch CVEs that have a vendor fix (next maintenance window)",
}

PRESETS = {
    "Baseline": {},
    "Quick wins": {"unique_creds": "all", "jump_mfa": "all"},
    "Quick wins + Segmentation": {"unique_creds": "all", "jump_mfa": "all", "segment": "all", "data_diode": "all"},
    "+ Monitoring and hardening": {"unique_creds": "all", "jump_mfa": "all", "segment": "all", "data_diode": "all",
                                   "allowlisting": "all", "ids": "all", "ips": "all"},
    "Full programme (incl. patching)": {k: "all" for k in TOGGLES},
}


def _add_control(controls: str, item: str) -> str:
    items = {c.strip() for c in str(controls or "").replace(",", ";").split(";") if c.strip()}
    items.add(item)
    return ";".join(sorted(items))


def apply(assets: pd.DataFrame, pairs: pd.DataFrame, findings: pd.DataFrame,
          toggles: dict) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    a, p, f = assets.copy(), pairs.copy(), findings.copy()
    for key, scope in (toggles or {}).items():
        ids = set(a["asset_id"]) if scope == "all" else set(scope)
        sel = a["asset_id"].isin(ids)
        ot = a["purdue_level"] <= 3.5
        fsel = f["asset_id"].isin(ids)

        if key == "segment":
            a.loc[sel & ot, "reachable_from_it"] = 0
            f = f[~(fsel & (f["category"] == "flat_network"))]
        elif key == "data_diode":
            a.loc[sel & a["zone"].isin(["Z1", "Z2", "Z3"]), "reachable_from_it"] = 0
            f = f[~(fsel & (f["category"] == "no_data_diode"))]
        elif key == "jump_mfa":
            is_vpn = a["type"].str.contains("VPN", case=False)
            # a VPN gateway must stay internet-facing; everything else in OT is pulled behind the jump host
            a.loc[sel & ot & ~is_vpn, "internet_exposed"] = 0
            mfa_rows = sel & ((a["remote_access"] == 1) | is_vpn)
            a.loc[mfa_rows, "controls"] = a.loc[mfa_rows, "controls"].apply(lambda c: _add_control(c, "mfa"))
            f = f[~(fsel & (f["category"] == "internet_exposure"))]
        elif key == "unique_creds":
            f = f[~(fsel & (f["category"] == "default_credentials"))]
        elif key == "allowlisting":
            win = sel & a["os"].str.contains("Windows", case=False, na=False)
            a.loc[win, "controls"] = a.loc[win, "controls"].apply(lambda c: _add_control(c, "allowlisting"))
            f = f[~(fsel & (f["category"] == "legacy_os"))]
        elif key == "ids":
            rows = sel & (a["purdue_level"] <= 3)
            a.loc[rows, "controls"] = a.loc[rows, "controls"].apply(lambda c: _add_control(c, "ids"))
            f = f[~(fsel & (f["category"] == "no_monitoring"))]
        elif key == "ips":
            rows = sel & ot
            a.loc[rows, "controls"] = a.loc[rows, "controls"].apply(lambda c: _add_control(c, "ips"))
        elif key == "patch":
            p = p[~(p["asset_id"].isin(ids) & (p["has_vendor_fix"].fillna(0).astype(int) == 1))]
    return a, p, f
