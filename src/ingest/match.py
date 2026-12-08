"""Match assets to vulnerabilities.

* OT assets  -> CSAF advisories, by product name (asset.match_terms, minus asset.exclude_terms) and vendor.
* IT assets  -> CISA KEV entries, by "Vendor|Product" in asset.kev_match (KEV only lists exploited CVEs).

Version numbers are NOT compared (advisory version ranges are free text), so every match is flagged
version_verified = 0. That is a stated limitation of the project.
"""
from __future__ import annotations

import pandas as pd

from src import config


def _terms(cell) -> list[str]:
    if cell is None or (isinstance(cell, float) and pd.isna(cell)):
        return []
    return [t.strip().lower() for t in str(cell).split(";") if t.strip()]


def match_csaf(assets: pd.DataFrame, records: list[dict]) -> tuple[list[dict], dict[str, dict]]:
    """Return (asset_vuln rows, cve -> best vulnerability info)."""
    rows, vulns = [], {}
    for _, a in assets.iterrows():
        include = _terms(a.get("match_terms"))
        if not include:
            continue
        exclude = _terms(a.get("exclude_terms"))
        vendor = str(a["vendor"]).lower().split()[0]  # "schneider", "rockwell", "siemens", ...
        for rec in records:
            hit = None
            for prod in rec["products"]:
                p = prod.lower()
                if vendor not in p and not (vendor == "mitsubishi" and "iconics" in p):
                    continue
                if any(t in p for t in include) and not any(x in p for x in exclude):
                    hit = prod
                    break
            if not hit:
                continue
            rows.append({"asset_id": a["asset_id"], "cve_id": rec["cve_id"], "source": "CSAF",
                         "advisory_id": rec["advisory_id"], "matched_product": hit[:200],
                         "version_verified": 0})
            cur = vulns.get(rec["cve_id"])
            if cur is None or (rec["published"] or "") > (cur["published"] or ""):
                vulns[rec["cve_id"]] = {k: rec[k] for k in (
                    "cve_id", "advisory_id", "advisory_title", "advisory_url", "published", "cvss_score",
                    "cvss_vector", "cvss_version", "cwe", "description", "has_vendor_fix", "remediation")}
    # one row per asset/CVE (a CVE can appear in several advisories)
    dedup = {(r["asset_id"], r["cve_id"]): r for r in rows}
    return list(dedup.values()), vulns


def match_kev(assets: pd.DataFrame, kev_entries: list[dict]) -> tuple[list[dict], dict[str, dict]]:
    rows, vulns = [], {}
    for _, a in assets.iterrows():
        km = a.get("kev_match")
        if not isinstance(km, str) or "|" not in km:
            continue
        vend, prod = [s.strip().lower() for s in km.split("|", 1)]
        for e in kev_entries:
            if (e.get("dateAdded") or "0000")[:4] < str(config.KEV_MIN_YEAR):
                continue
            if vend in e.get("vendorProject", "").lower() and prod in e.get("product", "").lower():
                rows.append({"asset_id": a["asset_id"], "cve_id": e["cveID"], "source": "KEV",
                             "advisory_id": "", "matched_product": f"{e['vendorProject']} {e['product']}",
                             "version_verified": 0})
                vulns.setdefault(e["cveID"], {
                    "cve_id": e["cveID"], "advisory_id": "", "advisory_title": e.get("vulnerabilityName", ""),
                    "advisory_url": f"https://nvd.nist.gov/vuln/detail/{e['cveID']}",
                    "published": e.get("dateAdded", ""), "cvss_score": None, "cvss_vector": None,
                    "cvss_version": None, "cwe": ", ".join(e.get("cwes", []) or []),
                    "description": (e.get("shortDescription") or "")[:600], "has_vendor_fix": 1,
                    "remediation": (e.get("requiredAction") or "")[:600]})
    return rows, vulns
