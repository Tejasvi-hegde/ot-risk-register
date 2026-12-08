"""One command to rebuild the whole risk register.

    python -m src.ingest_all              # download/refresh everything, then score
    python -m src.ingest_all --offline    # rebuild from cached files only (no internet)
    python -m src.ingest_all --skip-nvd   # skip the slow NVD CVSS look-ups

Steps: load inventory -> CSAF advisories -> KEV -> match CVEs to assets -> EPSS -> NVD (fill gaps)
       -> write SQLite -> score baseline -> save register.
"""
from __future__ import annotations

import argparse
import sys
import time

import pandas as pd

from src import config, db
from src.data import load_inputs
from src.ingest import csaf, epss, kev, match, nvd
from src.scoring import model
from src.scoring.whatif import PRESETS


def run(offline: bool = False, skip_nvd: bool = False, nvd_limit: int = 150) -> dict:
    t0 = time.time()
    log = lambda msg: print(f"[{time.time() - t0:5.1f}s] {msg}", flush=True)  # noqa: E731
    con = db.connect()

    # 1. inventory --------------------------------------------------------------
    assets = db.load_assets_csv()
    problems = db.validate_assets(assets)
    if problems:
        for p in problems:
            log(f"ASSETS ERROR: {p}")
        sys.exit(1)
    db.replace_table(con, "assets", assets)
    findings = pd.read_csv(config.FINDINGS_CSV, dtype=str).fillna("")
    findings["cia_low"] = findings["cia_low"].str.lower().isin(db.YES).astype(int)
    db.replace_table(con, "findings", findings)
    db.replace_table(con, "control_map", pd.read_csv(config.CONTROL_MAP_CSV, dtype=str).fillna(""))
    log(f"Inventory: {len(assets)} assets, {len(findings)} configuration findings")

    # 2. CSAF ICS advisories -----------------------------------------------------
    if not offline:
        try:
            csaf.download(log=log)
        except Exception as exc:
            log(f"CSAF: download failed ({type(exc).__name__}); using cached advisories")
    records = csaf.parse_all(log=log)

    # 3. KEV ---------------------------------------------------------------------
    kev_data = kev.fetch(offline=offline, log=log)
    kev_idx = kev.index(kev_data)

    # 4. match -------------------------------------------------------------------
    c_rows, c_vulns = match.match_csaf(assets, records)
    k_rows, k_vulns = match.match_kev(assets, kev_data.get("vulnerabilities", []))
    vulns = {**k_vulns, **c_vulns}
    av = pd.DataFrame(c_rows + k_rows).drop_duplicates(["asset_id", "cve_id"])
    log(f"Matching: {len(av)} asset-CVE pairs, {len(vulns)} unique CVEs, "
        f"{av['asset_id'].nunique()} of {len(assets)} assets have at least one CVE")

    # 5. EPSS --------------------------------------------------------------------
    cves = sorted(vulns)
    epss_cache = epss.fetch(cves, offline=offline, log=log)
    scores = epss_cache.get("scores", {})

    # 6. NVD: fill CVSS where CSAF/KEV had none -----------------------------------
    missing = [c for c, v in vulns.items() if v.get("cvss_score") in (None, "")]
    nvd_cache = nvd.enrich(missing, offline=offline or skip_nvd, limit=nvd_limit, log=log)

    stamp = db.now()
    vrows = []
    for c, v in vulns.items():
        v = dict(v)
        if v.get("cvss_score") in (None, "") and nvd_cache.get(c):
            n = nvd_cache[c]
            v.update({k: n.get(k) or v.get(k) for k in ("cvss_score", "cvss_vector", "cvss_version")})
            if not v.get("description"):
                v["description"] = n.get("description", "")
        k = kev_idx.get(c)
        e = scores.get(c, {})
        v.update({"in_kev": int(k is not None), "kev_date_added": k.get("dateAdded") if k else None,
                  "kev_ransomware": k.get("knownRansomwareCampaignUse") if k else None,
                  "epss": e.get("epss"), "epss_percentile": e.get("percentile"), "fetched_at": stamp})
        vrows.append(v)
    vdf = pd.DataFrame(vrows)
    db.replace_table(con, "vulnerabilities", vdf)
    db.replace_table(con, "asset_vulns", av)

    db.set_source(con, "CISA CSAF ICS advisories", len(records),
                  f"advisories since {config.CSAF_MIN_YEAR}; github.com/cisagov/CSAF")
    db.set_source(con, "CISA KEV", len(kev_idx), f"catalog {kev_data.get('catalogVersion')}")
    db.set_source(con, "FIRST EPSS", sum(1 for c in cves if c in scores),
                  f"score date {epss_cache.get('date') or 'n/a'}; {len(cves) - sum(1 for c in cves if c in scores)}"
                  " CVEs without a score")
    db.set_source(con, "NVD CVSS fill-in", sum(1 for c in missing if nvd_cache.get(c)),
                  f"{len(missing)} CVEs lacked CVSS from CSAF/KEV")
    db.set_source(con, "Asset inventory", len(assets), "data/assets.csv (simulated plant AutoParts Ltd)")

    # 7. score baseline and save -------------------------------------------------
    con.close()
    inp = load_inputs()
    scored = model.score_all(inp["assets"], inp["pairs"], inp["findings"])
    con = db.connect()
    keep = ["risk_id", "asset_id", "ref", "kind", "category", "T", "E", "X", "C", "L", "I", "score", "band",
            "cvss_score"]
    out = scored[keep].copy()
    out["computed_at"] = stamp
    db.replace_table(con, "risks", out)
    # seed register status for new risks only (keeps edits made in the app)
    existing = set(db.read("register_status", con)["risk_id"])
    seed = scored[~scored["risk_id"].isin(existing)]
    due = pd.Timestamp.today().normalize()
    con.executemany(
        "INSERT INTO register_status (risk_id,status,owner,due_date,notes,updated_at) VALUES (?,?,?,?,?,?)",
        [(r.risk_id, "Open", r.owner,
          (due + pd.Timedelta(days=config.RESPONSE_DAYS[r.band])).strftime("%Y-%m-%d"), "", stamp)
         for r in seed.itertuples()])
    con.commit()
    for name, toggles in PRESETS.items():
        con.execute("INSERT OR IGNORE INTO scenarios (name, toggles_json, created_at) VALUES (?,?,?)",
                    (name, __import__("json").dumps(toggles), stamp))
    con.commit()
    con.close()
    s = model.summarize(scored)
    log(f"Scored {s['risks']} risks: {s['Critical']} Critical, {s['High']} High, {s['Medium']} Medium, "
        f"{s['Low']} Low. Database: {config.DB_PATH}")
    return s


def main() -> None:
    ap = argparse.ArgumentParser(description="Rebuild the OT risk register")
    ap.add_argument("--offline", action="store_true", help="use cached data only")
    ap.add_argument("--skip-nvd", action="store_true", help="skip NVD CVSS look-ups")
    ap.add_argument("--nvd-limit", type=int, default=150, help="max NVD look-ups per run")
    args = ap.parse_args()
    run(offline=args.offline, skip_nvd=args.skip_nvd, nvd_limit=args.nvd_limit)


if __name__ == "__main__":
    main()
