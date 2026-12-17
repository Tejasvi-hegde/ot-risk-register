"""Report tables for attack paths and the maintenance-window planner (used by src.report_results)."""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from src.planner import Plant

WINDOWS = [(2, 8), (4, 12), (8, 20), (16, 40)]  # (shutdown hours, cost points)
ASSUMPTIONS = {
    "default": {},
    "flatter hop probabilities": {"hop_table": {1: .2, 2: .3, 3: .4, 4: .5, 5: .6}},
    "steeper hop probabilities": {"hop_table": {1: .02, 2: .08, 3: .25, 4: .6, 5: .95}},
    "floor 0.02": {"base_prob": .02},
    "floor 0.30": {"base_prob": .30},
}


def _compare_rows(plant: Plant, scored: pd.DataFrame, control_map: pd.DataFrame, windows) -> list[dict]:
    rows = []
    for hours, budget in windows:
        for name, r in plant.compare(scored, control_map, hours, budget).items():
            rows.append({"hours": hours, "budget": budget, "strategy": name,
                         "exposure_cut_pct": round(100 * r["exposure_cut"], 1),
                         "risk_points_cut_pct": round(100 * r["points_cut"], 1),
                         "hours_used": r["hours"], "cost_used": r["cost"]})
    return rows


def sections(inp: dict, scored: pd.DataFrame, out: Path) -> list[str]:
    """Write the CSV files and return the markdown lines for results_summary.md."""
    plant = Plant(inp)
    chances = pd.DataFrame([{"target": t, "asset": plant.assets.loc[t, "name"], "model_chance": round(v, 3)}
                            for t, v in plant.base["targets"].items()]).sort_values("model_chance", ascending=False)
    routes = plant.paths_to_targets(k=3)
    chokes = plant.choke_points()
    comparison = pd.DataFrame(_compare_rows(plant, scored, inp["control_map"], WINDOWS))
    plan = plant.plan(WINDOWS[2][0], WINDOWS[2][1])

    robust = []
    for label, kwargs in ASSUMPTIONS.items():
        p = plant if not kwargs else Plant(inp, **kwargs)
        for row in _compare_rows(p, scored, inp["control_map"], [WINDOWS[0], WINDOWS[2]]):
            robust.append({"assumption": label, "hours": row["hours"], "strategy": row["strategy"],
                           "exposure_cut_pct": row["exposure_cut_pct"]})
    robust = pd.DataFrame(robust).pivot_table(index=["assumption", "hours"], columns="strategy",
                                              values="exposure_cut_pct", sort=False).reset_index()

    routes.to_csv(out / "attack_paths.csv", index=False)
    chokes.to_csv(out / "choke_points.csv", index=False)
    comparison.to_csv(out / "strategy_comparison.csv", index=False)
    plan["steps"].to_csv(out / "planner_steps.csv", index=False)
    robust.to_csv(out / "planner_robustness.csv", index=False)

    return [
        "## Attack paths", "",
        f"Expected number of critical assets compromised at baseline: {plant.base['exposure']:.2f} "
        f"of {len(plant.targets)}. These are model scores, not measured probabilities.", "",
        chances.to_markdown(index=False), "",
        "### Most likely route to each target", "",
        routes[routes["route"] == 1][["target", "route_chance", "path"]].to_markdown(index=False), "",
        "### Choke points (exposure removed if this one asset could not be broken into)", "",
        chokes.to_markdown(index=False), "",
        "## Maintenance-window comparison", "",
        "Exposure cut is what the planner optimises, so it is expected to lead on that column. Risk points are "
        "the register's own measure and are shown as an independent check.", "",
        comparison.to_markdown(index=False), "",
        f"### Planner steps for {WINDOWS[2][0]} h and {WINDOWS[2][1]} cost points", "",
        plan["steps"].to_markdown(index=False), "",
        "### Robustness: exposure cut (%) under other probability assumptions", "",
        robust.to_markdown(index=False), "",
    ]
