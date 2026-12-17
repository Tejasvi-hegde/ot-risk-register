"""Maintenance-window planner: which actions cut the most attack exposure within limited hours and budget.

An "action" is one security control (a what-if toggle) applied to one asset. Exposure is the expected number
of safety- or production-critical assets an attacker starting on the internet ends up controlling.
"""
from __future__ import annotations

from itertools import combinations

import pandas as pd

from src import config, paths
from src.scoring import model, whatif

CONTROLLER_TYPES = {"PLC", "Safety PLC", "RTU", "IED", "Drive", "Robot controller", "Comms module"}
EPS = 1e-9


def load_costs() -> pd.DataFrame:
    return pd.read_csv(config.ACTION_COSTS_CSV)


class Plant:
    """Pre-computes what every combination of actions does to every asset, then plans over those results."""

    def __init__(self, inp: dict, conduits: pd.DataFrame | None = None, costs: pd.DataFrame | None = None,
                 weights: dict | None = None, credits: dict | None = None, cap: float | None = None,
                 hop_table: dict | None = None, base_prob: float | None = None,
                 critical_impact: int | None = None, samples: int | None = None):
        self.assets = inp["assets"].set_index("asset_id", drop=False)
        self.ids = list(self.assets.index)
        self.conduits = paths.load_conduits() if conduits is None else conduits
        problems = paths.validate_conduits(self.conduits, self.ids)
        if problems:
            raise ValueError("; ".join(problems))
        self.costs = (load_costs() if costs is None else costs).set_index("toggle")
        self.weights = weights or config.WEIGHTS
        self.credits, self.cap = credits, cap
        self.hop_table, self.base_prob = hop_table, base_prob
        limit = config.CRITICAL_IMPACT if critical_impact is None else critical_impact
        self.targets = [i for i, r in self.assets.iterrows()
                        if max(r.safety_impact, r.production_impact) >= limit
                        and r.purdue_level <= config.TARGET_MAX_PURDUE]
        self.sim = paths.Simulator(self.ids, samples)
        self._pairs, self._findings = self._prepare(inp["pairs"], inp["findings"])
        self._single_rows = {i: inp["assets"][inp["assets"]["asset_id"] == i] for i in self.ids}
        self._reach_cache: dict = {}
        self.effects = {i: self._asset_effects(i) for i in self.ids}
        self.base = self.evaluate({})

    # ---------------------------------------------------------- per-asset effects
    def _prepare(self, pairs: pd.DataFrame, findings: pd.DataFrame):
        """Attach T, X and impact to every weakness once; no action changes them."""
        p, f = pairs.copy(), findings.copy()
        p["_T"] = [model.threat_score(r.in_kev, r.epss_percentile) for r in p.itertuples()]
        p["_X"] = [model.exploitability_score(v) for v in p["cvss_vector"]]
        p["_low"] = [model.cia_all_low(v) for v in p["cvss_vector"]]
        f["_T"] = f["threat_score"].astype(int)
        f["_X"] = f["exploitability_score"].astype(int)
        f["_low"] = f["cia_low"].astype(str).str.lower().isin(("1", "yes", "true"))
        for frame in (p, f):
            frame["_I"] = [self._impact(a, low) for a, low in zip(frame["asset_id"], frame["_low"])]
        return p, f

    def _impact(self, asset_id: str, low_cia: bool) -> int:
        if asset_id not in self.assets.index:
            return 1
        r = self.assets.loc[asset_id]
        return model.impact(r.safety_impact, r.production_impact, r.data_impact, r.redundancy, low_cia)

    def _effect(self, asset_id: str, actions: frozenset, pairs: pd.DataFrame, findings: pd.DataFrame) -> dict:
        a, p, f = whatif.apply(self._single_rows[asset_id], pairs, findings,
                               {t: [asset_id] for t in sorted(actions)})
        r = a.iloc[0]
        E = model.exposure_score(r.internet_exposed, r.reachable_from_it, r.remote_access, r.purdue_level)
        C = model.control_credit(r.controls, self.credits, self.cap)
        base = config.BASE_HOP_PROB if self.base_prob is None else self.base_prob
        prob, points = base, 0
        for frame in (p, f):
            for T, X, I in zip(frame["_T"], frame["_X"], frame["_I"]):
                points += model.likelihood(T, E, X, C, self.weights)[1] * I
                prob = max(prob, paths.hop_probability(T, X, C, self.weights, self.hop_table, base))
        closed = frozenset(s for s, t, by in zip(self.conduits["source"], self.conduits["target"],
                                                  self.conduits["closed_by"])
                           if t == asset_id and by in actions)
        return {"prob": prob, "points": points, "internet": bool(r.internet_exposed), "closed": closed}

    def _asset_effects(self, asset_id: str) -> dict[frozenset, dict]:
        pairs = self._pairs[self._pairs["asset_id"] == asset_id]
        findings = self._findings[self._findings["asset_id"] == asset_id]
        none = self._effect(asset_id, frozenset(), pairs, findings)
        out = {frozenset(): none}
        useful = []
        for t in whatif.TOGGLES:
            one = self._effect(asset_id, frozenset([t]), pairs, findings)
            if one != none:
                useful.append(t)
                out[frozenset([t])] = one
        for size in range(2, len(useful) + 1):
            for combo in combinations(useful, size):
                out[frozenset(combo)] = self._effect(asset_id, frozenset(combo), pairs, findings)
        return out

    # ---------------------------------------------------------- whole-plant evaluation
    def price(self, asset_id: str, actions) -> tuple[float, float]:
        """(shutdown hours, cost points). IT and cloud assets need no plant shutdown."""
        r = self.assets.loc[asset_id]
        col = "hours_controller" if r["type"] in CONTROLLER_TYPES else "hours_other"
        in_plant = r["purdue_level"] <= 3.5
        hours = sum(float(self.costs.loc[t, col]) for t in actions) if in_plant else 0.0
        return hours, sum(float(self.costs.loc[t, "cost_points"]) for t in actions)

    def state(self, chosen: dict) -> tuple[dict, list, int]:
        """(hop probability per asset, open edges, total register risk points) after the chosen actions."""
        probs, points, edges, closed = {}, 0, [], set()
        for i in self.ids:
            e = self.effects[i][chosen.get(i, frozenset())]
            probs[i] = e["prob"]
            points += e["points"]
            if e["internet"]:
                edges.append((paths.INTERNET, i))
            closed.update((s, i) for s in e["closed"])
        edges += [(s, t) for s, t in zip(self.conduits["source"], self.conduits["target"]) if (s, t) not in closed]
        return probs, edges, points

    def evaluate(self, chosen: dict) -> dict:
        probs, edges, points = self.state(chosen)
        key = (tuple(probs.values()), tuple(edges))
        if key not in self._reach_cache:
            self._reach_cache[key] = self.sim.reach(probs, edges)
        reach = self._reach_cache[key]
        targets = {t: reach[t] for t in self.targets}
        return {"exposure": sum(targets.values()), "targets": targets, "reach": reach, "points": points}

    # ---------------------------------------------------------- planning
    def _greedy(self, hours: float, budget: float, per_resource: bool) -> list[tuple[str, frozenset]]:
        chosen: dict[str, frozenset] = {}
        steps = []
        left_h, left_c = hours, budget
        now = self.base
        # first cut attack exposure; once nothing affordable does so noticeably, spend the rest on register risk points
        floor = {"exposure": config.MIN_GAIN * self.base["exposure"] + EPS, "points": EPS}
        for goal in ("exposure", "points"):
            while True:
                best = None
                for asset_id, options in self.effects.items():
                    have = chosen.get(asset_id, frozenset())
                    h0, c0 = self.price(asset_id, have)
                    for actions in options:
                        if not actions > have:
                            continue
                        h1, c1 = self.price(asset_id, actions)
                        dh, dc = h1 - h0, c1 - c0
                        if dh > left_h + EPS or dc > left_c + EPS:
                            continue
                        after = self.evaluate({**chosen, asset_id: actions})
                        gain = now[goal] - after[goal]
                        if gain <= floor[goal]:
                            continue
                        used = dh / max(hours, 1) + dc / max(budget, 1) + 1e-3
                        rank = (gain / used if per_resource else gain, -used, asset_id)
                        if best is None or rank > best[0]:
                            best = (rank, asset_id, actions, actions - have, dh, dc, after)
                if best is None:
                    break
                _, asset_id, actions, added, dh, dc, now = best
                chosen[asset_id] = actions
                left_h, left_c = left_h - dh, left_c - dc
                steps.append((asset_id, added))
        return steps

    def _result(self, steps: list[tuple[str, frozenset]]) -> dict:
        chosen: dict[str, frozenset] = {}
        rows, hours, cost = [], 0.0, 0.0
        for n, (asset_id, added) in enumerate(steps, 1):
            h, c = self.price(asset_id, added)
            chosen[asset_id] = chosen.get(asset_id, frozenset()) | added
            hours, cost = hours + h, cost + c
            after = self.evaluate(chosen)
            rows.append({"step": n, "asset_id": asset_id, "asset_name": self.assets.loc[asset_id, "name"],
                         "actions": ", ".join(t for t in whatif.TOGGLES if t in added), "hours": h, "cost": c,
                         "exposure_after": round(after["exposure"], 3), "points_after": after["points"]})
        final = self.evaluate(chosen)
        cut = 1 - final["exposure"] / self.base["exposure"] if self.base["exposure"] else 0.0
        return {"steps": pd.DataFrame(rows, columns=["step", "asset_id", "asset_name", "actions", "hours", "cost",
                                                     "exposure_after", "points_after"]),
                "chosen": chosen, "hours": hours, "cost": cost, "exposure_cut": cut,
                "points_cut": 1 - final["points"] / self.base["points"] if self.base["points"] else 0.0,
                **final}

    def plan(self, hours: float, budget: float) -> dict:
        """Heuristic (greedy) plan: try both ranking rules and keep the better result."""
        results = [self._result(self._greedy(hours, budget, flag)) for flag in (True, False)]
        return min(results, key=lambda r: (round(r["exposure"], 2), r["points"], r["hours"], r["cost"]))

    def _in_order(self, wanted, hours: float, budget: float) -> dict:
        """Walk a ranked to-do list and do each item that still fits."""
        chosen: dict[str, frozenset] = {}
        steps = []
        for asset_id, toggle in wanted:
            have = chosen.get(asset_id, frozenset())
            actions = have | {toggle}
            if toggle in have or actions not in self.effects.get(asset_id, {}):
                continue
            dh, dc = self.price(asset_id, {toggle})
            if dh > hours + EPS or dc > budget + EPS:
                continue
            chosen[asset_id] = actions
            steps.append((asset_id, frozenset([toggle])))
            hours, budget = hours - dh, budget - dc
        return self._result(steps)

    def cvss_order(self, scored: pd.DataFrame, hours: float, budget: float) -> dict:
        """Traditional practice: patch from the highest CVSS score down."""
        s = scored[scored["kind"] == "CVE"].dropna(subset=["cvss_score"])
        s = s.sort_values(["cvss_score", "asset_id", "ref"], ascending=[False, True, True])
        return self._in_order(((a, "patch") for a in s["asset_id"]), hours, budget)

    def score_order(self, scored: pd.DataFrame, control_map: pd.DataFrame, hours: float, budget: float) -> dict:
        """Work down the context-aware register: patch the CVE, or apply the fix for that finding."""
        fix = dict(zip(control_map["category"], control_map["toggle"]))
        wanted = ((r.asset_id, "patch" if r.kind == "CVE" else fix.get(r.category, ""))
                  for r in scored.itertuples())
        return self._in_order(((a, t) for a, t in wanted if t), hours, budget)

    def compare(self, scored: pd.DataFrame, control_map: pd.DataFrame, hours: float, budget: float) -> dict:
        return {"CVSS order": self.cvss_order(scored, hours, budget),
                "Risk-score order": self.score_order(scored, control_map, hours, budget),
                "Attack-path planner": self.plan(hours, budget)}

    # ---------------------------------------------------------- analysis
    def paths_to_targets(self, chosen: dict | None = None, k: int = 3) -> pd.DataFrame:
        probs, edges, _ = self.state(chosen or {})
        reach = self.evaluate(chosen or {})["targets"]
        rows = []
        for t in sorted(self.targets, key=lambda t: -reach[t]):
            for n, (p, path) in enumerate(paths.top_paths(t, probs, edges, k), 1):
                rows.append({"target": t, "target_chance": round(reach[t], 3), "route": n,
                             "route_chance": round(p, 4), "path": " -> ".join(path)})
        return pd.DataFrame(rows, columns=["target", "target_chance", "route", "route_chance", "path"])

    def choke_points(self, top: int = 10) -> pd.DataFrame:
        """Exposure removed if one (non-target) asset could no longer be broken into."""
        probs, edges, _ = self.state({})
        rows = []
        for i in self.ids:
            if i in self.targets:
                continue
            after = self.sim.reach({**probs, i: 0.0}, edges)
            drop = self.base["exposure"] - sum(after[t] for t in self.targets)
            if drop > EPS:
                rows.append({"asset_id": i, "asset_name": self.assets.loc[i, "name"],
                             "exposure_removed": round(drop, 3),
                             "share": round(drop / self.base["exposure"], 3)})
        out = pd.DataFrame(rows, columns=["asset_id", "asset_name", "exposure_removed", "share"])
        return out.sort_values("exposure_removed", ascending=False).head(top).reset_index(drop=True)
