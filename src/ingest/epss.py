"""FIRST EPSS: probability that a CVE is exploited in the next 30 days, plus its percentile.

API docs: https://api.first.org/epss  - batches of up to 100 CVEs, no key required.
Results are cached in data/raw/epss.json so later runs (and the demo) work offline.
"""
from __future__ import annotations

import json

import requests

from src import config

CACHE = config.RAW / "epss.json"


def load_cache() -> dict:
    if CACHE.exists():
        return json.loads(CACHE.read_text(encoding="utf-8"))
    return {"scores": {}, "date": None}


def fetch(cves: list[str], offline: bool = False, log=print) -> dict:
    cache = load_cache()
    scores: dict = cache.get("scores", {})
    if offline:
        log(f"EPSS: offline, using {len(scores)} cached scores (date {cache.get('date')})")
        return cache
    todo = sorted(set(cves))
    got = 0
    for i in range(0, len(todo), config.EPSS_BATCH):
        batch = todo[i:i + config.EPSS_BATCH]
        try:
            r = requests.get(config.EPSS_URL, params={"cve": ",".join(batch)}, timeout=config.HTTP_TIMEOUT)
            r.raise_for_status()
            for row in r.json().get("data", []):
                scores[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]),
                                      "date": row.get("date")}
                cache["date"] = row.get("date") or cache.get("date")
                got += 1
        except Exception as exc:
            log(f"EPSS: request failed ({type(exc).__name__}); keeping {len(scores)} cached scores")
            break
    cache["scores"] = scores
    CACHE.write_text(json.dumps(cache), encoding="utf-8")
    log(f"EPSS: {got} scores fetched, {len(scores)} in cache (date {cache.get('date')})")
    return cache
