"""Context-aware OT risk model.

    Likelihood  L_raw = wT*T + wE*E + wX*X          L = clamp(round_half_up(L_raw - C), 1, 5)
    Impact      I     = clamp(max(S, P, D) - r - v, 1, 5)
    Risk              = L * I    (1-25, banded Critical / High / Medium / Low)

T  threat          5 if in CISA KEV, else from the EPSS percentile
E  exposure        internet 5, reachable from IT / remote access 4, Purdue 3-3.5 -> 3, Purdue 2 -> 2, Purdue 0-1 -> 1
X  exploitability  from the CVSS vector (AV / PR / UI)
C  control credit  sum of controls present on the asset, capped
S/P/D              safety / production / data impact of the asset (1-5)
r  redundancy      1 if the asset is redundant
v  low CIA         1 if the CVE's confidentiality, integrity and availability impacts are all Low/None
"""
from __future__ import annotations

import math

import pandas as pd

from src import config


# ---------------------------------------------------------------- helpers
def round_half_up(x: float) -> int:
    """Python's round() is banker's rounding (2.5 -> 2); risk scoring needs 2.5 -> 3."""
    return int(math.floor(x + 0.5))


def clamp(v: float, lo: int = 1, hi: int = 5) -> int:
    return int(max(lo, min(hi, v)))


def _isnan(v) -> bool:
    return v is None or (isinstance(v, float) and math.isnan(v))


def parse_vector(vector: str | None) -> dict[str, str]:
    if not vector or _isnan(vector):
        return {}
    parts = {}
    for chunk in str(vector).split("/"):
        if ":" in chunk:
            k, v = chunk.split(":", 1)
            parts[k] = v
    return parts


# ---------------------------------------------------------------- factor scores
def threat_score(in_kev, epss_percentile) -> int:
    if in_kev and not _isnan(in_kev) and int(in_kev) == 1:
        return 5
    if _isnan(epss_percentile):
        return 1
    for threshold, score in config.EPSS_BANDS:
        if float(epss_percentile) >= threshold:
            return score
    return 1


def exposure_score(internet_exposed, reachable_from_it, remote_access, purdue_level) -> int:
    if int(internet_exposed):
        return 5
    if int(reachable_from_it) or int(remote_access):
        return 4
    lvl = float(purdue_level)
    if lvl >= 3:
        return 3
    if lvl >= 2:
        return 2
    return 1


def exploitability_score(vector: str | None) -> int:
    m = parse_vector(vector)
    av = m.get("AV")
    if av is None:
        return 3  # unknown vector: assume middle of the scale
    if av == "N":
        no_priv = m.get("PR", "N") == "N"
        no_user = m.get("UI", "N") == "N"
        return 5 if (no_priv and no_user) else 4
    return {"A": 3, "L": 2, "P": 1}.get(av, 3)


def cia_all_low(vector: str | None) -> bool:
    m = parse_vector(vector)
    keys = ("C", "I", "A") if "C" in m else ("VC", "VI", "VA")
    if not all(k in m for k in keys):
        return False
    return all(m[k] in ("N", "L") for k in keys)


def control_credit(controls, credits: dict | None = None, cap: float | None = None) -> float:
    credits = credits or config.CONTROL_CREDITS
    cap = config.CONTROL_CAP if cap is None else cap
    if isinstance(controls, str):
        items = {c.strip().lower() for c in controls.replace(",", ";").split(";") if c.strip()}
    else:
        items = {str(c).lower() for c in (controls or [])}
    return min(cap, sum(credits.get(c, 0.0) for c in items))


def likelihood(T: int, E: int, X: int, C: float, weights: dict | None = None) -> tuple[float, int]:
    w = weights or config.WEIGHTS
    raw = w["T"] * T + w["E"] * E + w["X"] * X
    return raw, clamp(round_half_up(raw - C))


def impact(S: int, P: int, D: int, redundancy, low_cia: bool) -> int:
    return clamp(max(int(S), int(P), int(D)) - int(bool(int(redundancy))) - int(bool(low_cia)))


def band(score: int) -> str:
    for lower, name in config.BANDS:
        if score >= lower:
            return name
    return "Low"


# ---------------------------------------------------------------- scoring whole tables
ASSET_COLS = ["asset_id", "name", "type", "vendor", "product", "zone", "purdue_level", "owner",
              "internet_exposed", "reachable_from_it", "remote_access", "safety_impact",
              "production_impact", "data_impact", "redundancy", "controls"]


def score_all(assets: pd.DataFrame, pairs: pd.DataFrame, findings: pd.DataFrame,
              weights: dict | None = None, credits: dict | None = None, cap: float | None = None) -> pd.DataFrame:
    """Score every CVE pair and every configuration finding. Returns one row per risk.

    pairs    columns: asset_id, cve_id, in_kev, epss, epss_percentile, cvss_score, cvss_vector,
                      advisory_title, has_vendor_fix, remediation, source
    findings columns: finding_id, asset_id, category, title, threat_score, exploitability_score, cia_low
    """
    a = assets[ASSET_COLS].set_index("asset_id")
    rows = []

    def base(asset_id: str) -> dict:
        r = a.loc[asset_id]
        E = exposure_score(r.internet_exposed, r.reachable_from_it, r.remote_access, r.purdue_level)
        C = control_credit(r.controls, credits, cap)
        return {"asset_id": asset_id, "asset_name": r["name"], "asset_type": r["type"], "zone": r.zone,
                "purdue_level": r.purdue_level, "owner": r.owner, "E": E, "C": C,
                "S": r.safety_impact, "P": r.production_impact, "D": r.data_impact, "redundancy": r.redundancy}

    for p in pairs.itertuples(index=False):
        if p.asset_id not in a.index:
            continue
        b = base(p.asset_id)
        T = threat_score(p.in_kev, p.epss_percentile)
        X = exploitability_score(p.cvss_vector)
        raw, L = likelihood(T, b["E"], X, b["C"], weights)
        I = impact(b["S"], b["P"], b["D"], b["redundancy"], cia_all_low(p.cvss_vector))
        rows.append({**b, "risk_id": f"{p.asset_id}:{p.cve_id}", "kind": "CVE", "ref": p.cve_id,
                     "category": "unpatched_cve", "title": p.advisory_title,
                     "T": T, "X": X, "L_raw": round(raw, 2), "L": L, "I": I,
                     "cvss_score": p.cvss_score, "cvss_vector": p.cvss_vector,
                     "in_kev": int(p.in_kev or 0), "epss": p.epss, "epss_percentile": p.epss_percentile,
                     "has_vendor_fix": int(p.has_vendor_fix or 0), "remediation": p.remediation,
                     "source": p.source})

    for f in findings.itertuples(index=False):
        if f.asset_id not in a.index:
            continue
        b = base(f.asset_id)
        T, X = int(f.threat_score), int(f.exploitability_score)
        raw, L = likelihood(T, b["E"], X, b["C"], weights)
        I = impact(b["S"], b["P"], b["D"], b["redundancy"], str(f.cia_low).lower() in ("1", "yes", "true"))
        rows.append({**b, "risk_id": f"{f.asset_id}:{f.finding_id}", "kind": "Config", "ref": f.finding_id,
                     "category": f.category, "title": f.title, "T": T, "X": X, "L_raw": round(raw, 2),
                     "L": L, "I": I, "cvss_score": None, "cvss_vector": None, "in_kev": 0, "epss": None,
                     "epss_percentile": None, "has_vendor_fix": 0, "remediation": "", "source": "Finding"})

    out = pd.DataFrame(rows)
    if out.empty:
        return out
    out["score"] = out["L"] * out["I"]
    out["band"] = out["score"].apply(band)
    out["band_rank"] = out["band"].map({b: i for i, b in enumerate(config.BAND_ORDER)})
    out = out.sort_values(["score", "in_kev", "cvss_score"], ascending=[False, False, False],
                          na_position="last").reset_index(drop=True)
    out["rank"] = range(1, len(out) + 1)
    return out


def summarize(scored: pd.DataFrame) -> dict:
    counts = scored["band"].value_counts() if len(scored) else pd.Series(dtype=int)
    return {
        "risks": int(len(scored)),
        "points": int(scored["score"].sum()) if len(scored) else 0,
        **{b: int(counts.get(b, 0)) for b in config.BAND_ORDER},
        "assets_at_risk": int(scored["asset_id"].nunique()) if len(scored) else 0,
    }


def asset_rollup(scored: pd.DataFrame, assets: pd.DataFrame) -> pd.DataFrame:
    """Asset risk = its highest risk score, plus counts."""
    if scored.empty:
        g = pd.DataFrame(columns=["asset_id", "max_score", "open_risks", "kev_hits"])
    else:
        g = scored.groupby("asset_id").agg(max_score=("score", "max"), open_risks=("risk_id", "count"),
                                           kev_hits=("in_kev", "sum")).reset_index()
    out = assets.merge(g, on="asset_id", how="left")
    out[["max_score", "open_risks", "kev_hits"]] = out[["max_score", "open_risks", "kev_hits"]].fillna(0).astype(int)
    out["band"] = out["max_score"].apply(lambda s: band(s) if s > 0 else "None")
    return out
