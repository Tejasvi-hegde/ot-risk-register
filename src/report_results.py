"""Export the numbers for the report's Results and Validation chapters.

    python -m src.report_results

Writes reports/results_summary.md plus CSV tables (top risks, CVSS comparison, scenarios, sensitivity).
"""
from __future__ import annotations

import pandas as pd
from scipy.stats import spearmanr

from src import config, db, report_attack
from src.data import load_inputs
from src.scoring import model, whatif

OUT = config.ROOT / "reports"


def sensitivity(inp: dict, base: pd.DataFrame) -> pd.DataFrame:
    top = set(base.head(10)["risk_id"])
    rows = []
    for k in config.WEIGHTS:
        for d in (-0.10, 0.10):
            w = dict(config.WEIGHTS)
            w[k] = max(0.0, w[k] + d)
            others = [o for o in w if o != k]
            scale = (1 - w[k]) / sum(config.WEIGHTS[o] for o in others)
            for o in others:
                w[o] = config.WEIGHTS[o] * scale
            s = model.score_all(inp["assets"], inp["pairs"], inp["findings"], w)
            t = set(s.head(10)["risk_id"])
            rows.append({"changed": f"{k} {d:+.2f}", "wT": round(w["T"], 3), "wE": round(w["E"], 3),
                         "wX": round(w["X"], 3), "top10_kept": len(top & t),
                         "jaccard": round(len(top & t) / len(top | t), 2),
                         "critical": int((s["band"] == "Critical").sum()), "high": int((s["band"] == "High").sum())})
    return pd.DataFrame(rows)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    inp = load_inputs()
    base = model.score_all(inp["assets"], inp["pairs"], inp["findings"])
    summ = model.summarize(base)

    cve = base[(base["kind"] == "CVE") & base["cvss_score"].notna()]
    ctx10 = cve.sort_values(["score", "in_kev", "cvss_score"], ascending=False).head(10)
    cvss10 = cve.sort_values(["cvss_score", "score"], ascending=False).head(10)
    overlap = len(set(ctx10["risk_id"]) & set(cvss10["risk_id"]))
    rho = spearmanr(cve["cvss_score"], cve["score"]).correlation

    scen = []
    for name, t in whatif.PRESETS.items():
        a, p, f = whatif.apply(inp["assets"], inp["pairs"], inp["findings"], t)
        s = model.summarize(model.score_all(a, p, f))
        scen.append({"scenario": name, "controls": ", ".join(t) or "none", "risk_points": s["points"],
                     "reduction_pct": round(100 * (1 - s["points"] / summ["points"]), 1),
                     **{b: s[b] for b in config.BAND_ORDER}})
    scen = pd.DataFrame(scen)
    sens = sensitivity(inp, base)

    cols = ["rank", "asset_id", "asset_name", "zone", "kind", "ref", "title", "in_kev", "cvss_score",
            "T", "E", "X", "C", "L", "I", "score", "band"]
    base[cols].head(25).to_csv(OUT / "top25_risks.csv", index=False)
    pd.concat([cvss10.assign(list="CVSS top 10"), ctx10.assign(list="Context top 10")])[
        ["list", "asset_id", "ref", "zone", "in_kev", "cvss_score", "score", "band"]].to_csv(
        OUT / "cvss_vs_context_top10.csv", index=False)
    scen.to_csv(OUT / "scenarios.csv", index=False)
    sens.to_csv(OUT / "sensitivity.csv", index=False)

    src = db.read("data_sources")
    lines = [
        "# Results summary (auto-generated)", "",
        f"Generated {db.now()} by `python -m src.report_results`.", "",
        "## Data", "",
        src.to_markdown(index=False), "",
        "## Baseline register", "",
        f"- {len(inp['assets'])} assets, {summ['assets_at_risk']} with at least one risk",
        f"- {summ['risks']} risks: {summ['Critical']} Critical, {summ['High']} High, {summ['Medium']} Medium, "
        f"{summ['Low']} Low",
        f"- {int(base['in_kev'].sum())} asset-CVE pairs are listed in CISA KEV", "",
        "## CVSS-only vs context-aware ranking", "",
        f"- CVE pairs compared: {len(cve)}; rated High/Critical by CVSS (>= 7.0): {(cve['cvss_score'] >= 7).mean():.0%}",
        f"- Top-10 overlap: {overlap} of 10",
        f"- Spearman rank correlation (CVSS vs our score): {rho:.2f}", "",
        "## What-if scenarios (cumulative)", "", scen.to_markdown(index=False), "",
        "## Weight sensitivity (each weight shifted by ±0.10)", "", sens.to_markdown(index=False), "",
        "## Top 10 risks", "", base[cols].head(10).to_markdown(index=False), "",
    ]
    lines += report_attack.sections(inp, base, OUT)
    (OUT / "results_summary.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT / 'results_summary.md'} and the CSV tables")


if __name__ == "__main__":
    main()
