"""CISA Known Exploited Vulnerabilities (KEV) catalog.

Tries the official cisa.gov feed first, then CISA's own GitHub mirror. Always caches to data/raw/kev.json.
"""
from __future__ import annotations

import json

import requests

from src import config

CACHE = config.RAW / "kev.json"


def fetch(offline: bool = False, log=print) -> dict:
    if not offline:
        for url in config.KEV_URLS:
            try:
                r = requests.get(url, timeout=config.HTTP_TIMEOUT)
                r.raise_for_status()
                data = r.json()
                CACHE.write_text(json.dumps(data), encoding="utf-8")
                log(f"KEV: {len(data.get('vulnerabilities', []))} entries from {url} "
                    f"(catalog {data.get('catalogVersion')})")
                return data
            except Exception as exc:
                log(f"KEV: {url} failed ({type(exc).__name__}); trying next source")
    if CACHE.exists():
        data = json.loads(CACHE.read_text(encoding="utf-8"))
        log(f"KEV: using cached catalog {data.get('catalogVersion')}")
        return data
    log("KEV: no data available (offline and no cache)")
    return {"vulnerabilities": []}


def index(data: dict) -> dict[str, dict]:
    """cveID -> KEV entry."""
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}
