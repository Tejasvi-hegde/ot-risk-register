"""Load everything the scoring engine needs from the database in one call."""
from __future__ import annotations

import pandas as pd

from src import db


def load_inputs() -> dict[str, pd.DataFrame]:
    con = db.connect()
    try:
        assets = db.read("assets", con)
        vulns = db.read("vulnerabilities", con)
        av = db.read("asset_vulns", con)
        findings = db.read("findings", con)
        control_map = db.read("control_map", con)
        sources = db.read("data_sources", con)
        status = db.read("register_status", con)
    finally:
        con.close()
    for col in ("internet_exposed", "reachable_from_it", "remote_access", "redundancy",
                "safety_impact", "production_impact", "data_impact"):
        assets[col] = assets[col].astype(int)
    assets["controls"] = assets["controls"].fillna("")
    assets["os"] = assets["os"].fillna("")
    pairs = av.merge(vulns, on="cve_id", how="left", suffixes=("", "_v"))
    return {"assets": assets, "vulns": vulns, "pairs": pairs, "findings": findings,
            "control_map": control_map, "sources": sources, "status": status}
