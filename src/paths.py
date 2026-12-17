"""Attack graph over the plant: who can talk to whom, and how far an attacker can get.

Nodes are assets plus one pseudo node, INTERNET. A directed edge A -> B means an attacker in control of A
can talk to B. Each asset is independently "breakable" with a hop probability; a target is compromised in a
simulated world if a chain of breakable assets links the internet to it. Using every route at once (not just
the shortest) means closing one of several routes still counts.

The random draws are fixed per asset, so making any asset harder to break, or removing any edge, can never
make the result worse, and the same inputs always give the same numbers.
"""
from __future__ import annotations

import heapq

import numpy as np
import pandas as pd

from src import config

INTERNET = "INTERNET"


def load_conduits() -> pd.DataFrame:
    return pd.read_csv(config.CONDUITS_CSV, dtype=str).fillna("")


def validate_conduits(conduits: pd.DataFrame, asset_ids) -> list[str]:
    """Return a list of problems (empty = valid)."""
    known = set(asset_ids)
    unknown = sorted((set(conduits["source"]) | set(conduits["target"])) - known)
    return [f"conduits.csv refers to unknown assets: {unknown}"] if unknown else []


def hop_probability(T: float, X: float, C: float, weights: dict | None = None,
                    table: dict | None = None, base: float | None = None) -> float:
    """Chance of taking an adjacent asset through one weakness.

    Exposure (E) is left out on purpose: the graph itself models how deep the asset sits.
    """
    w = weights or config.WEIGHTS
    table = table or config.HOP_PROB
    base = config.BASE_HOP_PROB if base is None else base
    total = w["T"] + w["X"]
    value = (w["T"] * T + w["X"] * X) / total if total else 3.0
    levels = sorted(table)
    return max(base, float(np.interp(value - C, levels, [table[k] for k in levels])))


class Simulator:
    """Monte Carlo reachability. Each sample is one bit of a Python int, so a whole run is a few bit operations."""

    def __init__(self, asset_ids, samples: int | None = None, seed: int | None = None):
        self.samples = samples or config.SIM_SAMPLES
        rng = np.random.default_rng(config.SIM_SEED if seed is None else seed)
        self._draws = {a: rng.random(self.samples) for a in sorted(asset_ids)}
        self._masks: dict[tuple[str, float], int] = {}

    def _mask(self, asset_id: str, p: float) -> int:
        key = (asset_id, p)
        if key not in self._masks:
            bits = np.packbits(self._draws[asset_id] < p, bitorder="little")
            self._masks[key] = int.from_bytes(bits.tobytes(), "little")
        return self._masks[key]

    def reach(self, probs: dict[str, float], edges: list[tuple[str, str]]) -> dict[str, float]:
        """Fraction of samples in which each asset is compromised, starting from the internet."""
        succ: dict[str, list[str]] = {}
        for a, b in edges:
            succ.setdefault(a, []).append(b)
        breakable = {a: self._mask(a, p) for a, p in probs.items()}
        owned = dict.fromkeys(probs, 0)
        queue = []
        for b in succ.get(INTERNET, []):
            owned[b] = breakable[b]
            queue.append(b)
        while queue:
            a = queue.pop()
            for b in succ.get(a, []):
                new = owned[a] & breakable[b] & ~owned[b]
                if new:
                    owned[b] |= new
                    queue.append(b)
        return {a: mask.bit_count() / self.samples for a, mask in owned.items()}


def top_paths(target: str, probs: dict[str, float], edges: list[tuple[str, str]], k: int = 3,
              max_expansions: int = 50000) -> list[tuple[float, list[str]]]:
    """The k most likely simple routes from the internet to the target (best first)."""
    succ: dict[str, list[str]] = {}
    for a, b in edges:
        succ.setdefault(a, []).append(b)
    heap = [(-1.0, [INTERNET])]
    found: list[tuple[float, list[str]]] = []
    expansions = 0
    while heap and len(found) < k and expansions < max_expansions:
        neg, path = heapq.heappop(heap)
        expansions += 1
        if path[-1] == target:
            found.append((-neg, path))
            continue
        for b in succ.get(path[-1], []):
            if b not in path:
                heapq.heappush(heap, (neg * probs[b], path + [b]))
    return found
