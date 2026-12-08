"""NVD CVE API 2.0: fills in CVSS data for CVEs that CSAF/KEV did not score.

Docs: https://nvd.nist.gov/developers/start-here
Limits: 5 requests / rolling 30 s without a key, 50 with a free key; NVD recommends sleeping ~6 s between calls.
Put your key in a .env file as NVD_API_KEY=... (never commit it).
"""
from __future__ import annotations

import json
import time

import requests

from src import config

CACHE = config.RAW / "nvd_cvss.json"


def load_cache() -> dict:
    if CACHE.exists():
        return json.loads(CACHE.read_text(encoding="utf-8"))
    return {}


MIRROR = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main"


def _mirror_url(cve_id: str) -> str:
    """Community mirror of NVD JSON (github.com/fkie-cad/nvd-json-data-feeds), one file per CVE."""
    _, year, num = cve_id.split("-")
    return f"{MIRROR}/CVE-{year}/CVE-{year}-{num[:-2]}xx/{cve_id}.json"


def _extract(item: dict) -> dict:
    cve = item.get("cve", item)  # API wraps records in {"cve": ...}; the mirror does not
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        if metrics.get(key):
            m = metrics[key][0]["cvssData"]
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            return {"cvss_score": m.get("baseScore"), "cvss_vector": m.get("vectorString"),
                    "cvss_version": m.get("version"), "description": desc[:600],
                    "published": (cve.get("published") or "")[:10]}
    return {}


def enrich(cves: list[str], offline: bool = False, limit: int = 150, log=print) -> dict:
    """Look up CVSS for each CVE not already cached. Stops at `limit` calls to keep runs short."""
    cache = load_cache()
    todo = [c for c in sorted(set(cves)) if c not in cache]
    if offline or not todo:
        log(f"NVD: {len(cache)} cached CVSS records, {len(todo)} not looked up"
            + (" (offline)" if offline else ""))
        return cache
    headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}
    done, use_mirror = 0, False
    for cve in todo[:limit]:
        if not use_mirror:
            try:
                r = requests.get(config.NVD_CVE_URL, params={"cveId": cve}, headers=headers,
                                 timeout=config.HTTP_TIMEOUT)
                r.raise_for_status()
                vulns = r.json().get("vulnerabilities", [])
                cache[cve] = _extract(vulns[0]) if vulns else {}
                done += 1
                time.sleep(config.NVD_SLEEP)
                continue
            except Exception as exc:
                log(f"NVD API unavailable ({type(exc).__name__}); switching to the GitHub NVD mirror")
                use_mirror = True
        try:
            r = requests.get(_mirror_url(cve), timeout=config.HTTP_TIMEOUT)
            if r.ok:
                cache[cve] = _extract(r.json())
                done += 1
        except Exception as exc:
            log(f"NVD mirror: stopped after {done} lookups ({type(exc).__name__})")
            break
    CACHE.write_text(json.dumps(cache), encoding="utf-8")
    log(f"NVD: {done} CVEs looked up{' (mirror)' if use_mirror else ''}, {len(cache)} cached"
        + ("" if config.NVD_API_KEY or use_mirror else " - add NVD_API_KEY to .env for 10x faster lookups"))
    return cache
