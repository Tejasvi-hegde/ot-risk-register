"""CISA CSAF ICS advisories: download and parse into one row per (advisory, CVE).

Source: https://github.com/cisagov/CSAF  (machine-readable ICS advisories, 2017 onward).
Each parsed record keeps the affected product names so assets can be matched by name.
"""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

from src import config


def download(min_year: int = config.CSAF_MIN_YEAR, workers: int = 16, log=print) -> int:
    """Download index.txt and every ICS advisory (icsa-*) from min_year onward. Cached files are skipped."""
    config.CSAF_DIR.mkdir(parents=True, exist_ok=True)
    idx = requests.get(f"{config.CSAF_BASE}/index.txt", timeout=config.HTTP_TIMEOUT)
    idx.raise_for_status()
    (config.RAW / "csaf_index.txt").write_text(idx.text, encoding="utf-8")
    wanted = [
        line.strip() for line in idx.text.splitlines()
        if "/icsa-" in line and line[:4].isdigit() and int(line[:4]) >= min_year
    ]

    def fetch(rel: str) -> bool:
        target = config.CSAF_DIR / rel.replace("/", "_")
        if target.exists() and target.stat().st_size > 0:
            return False
        r = requests.get(f"{config.CSAF_BASE}/{rel}", timeout=config.HTTP_TIMEOUT)
        if r.ok:
            target.write_bytes(r.content)
            return True
        return False

    with ThreadPoolExecutor(max_workers=workers) as pool:
        new = sum(pool.map(fetch, wanted))
    log(f"CSAF: {len(wanted)} advisories listed since {min_year}, {new} newly downloaded")
    return len(wanted)


def _product_names(doc: dict) -> dict[str, str]:
    """Map CSAF product_id -> full product name, walking branches and relationships."""
    names: dict[str, str] = {}

    def walk(branch: dict, vendor: str) -> None:
        if branch.get("category") == "vendor":
            vendor = (branch.get("name") or "").strip()
        prod = branch.get("product")
        if prod and "product_id" in prod:
            name = (prod.get("name") or "").strip()
            # some advisories omit the vendor from the product name; add it so vendor matching works
            if vendor and vendor.lower().split()[0] not in name.lower():
                name = f"{vendor} {name}"
            names[prod["product_id"]] = name
        for child in branch.get("branches", []) or []:
            walk(child, vendor)

    tree = doc.get("product_tree", {}) or {}
    for b in tree.get("branches", []) or []:
        walk(b, "")
    for p in tree.get("full_product_names", []) or []:
        names[p["product_id"]] = p.get("name", "")
    for rel in tree.get("relationships", []) or []:
        fp = rel.get("full_product_name") or {}
        if "product_id" in fp:
            names[fp["product_id"]] = fp.get("name", "")
    return names


def _best_score(vuln: dict) -> tuple[float | None, str | None, str | None]:
    """Prefer CVSS v3.x (what most tools still compare against), else v4."""
    v3 = v4 = None
    for s in vuln.get("scores", []) or []:
        if "cvss_v3" in s and v3 is None:
            v3 = s["cvss_v3"]
        if "cvss_v4" in s and v4 is None:
            v4 = s["cvss_v4"]
    if v3:
        return v3.get("baseScore"), v3.get("vectorString"), v3.get("version", "3.1")
    if v4:
        return v4.get("baseScore"), v4.get("vectorString"), "4.0"
    return None, None, None


def _clean(text: str, limit: int = 600) -> str:
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text or "")  # control chars break Excel export
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def parse_file(path: Path) -> list[dict]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    meta = doc.get("document", {})
    tracking = meta.get("tracking", {})
    adv_id = tracking.get("id") or path.stem
    title = meta.get("title", "")
    published = (tracking.get("initial_release_date") or "")[:10]
    url = ""
    for ref in meta.get("references", []) or []:
        if "cisa.gov" in ref.get("url", "") and "ics-advisories" in ref.get("url", ""):
            url = ref["url"]
            break
    names = _product_names(doc)
    out = []
    for v in doc.get("vulnerabilities", []) or []:
        cve = v.get("cve")
        if not cve:
            continue
        status = v.get("product_status", {}) or {}
        pids = set(status.get("known_affected", []) or []) | set(status.get("first_affected", []) or []) \
            | set(status.get("last_affected", []) or [])
        products = sorted({names.get(p, "") for p in pids if names.get(p)})
        if not products:
            continue
        score, vector, version = _best_score(v)
        rems = v.get("remediations", []) or []
        fix = next((r for r in rems if r.get("category") == "vendor_fix"), None)
        mit = next((r for r in rems if r.get("category") in ("mitigation", "workaround")), None)
        chosen = fix or mit
        cwe = v.get("cwe") or {}
        out.append({
            "cve_id": cve,
            "advisory_id": adv_id,
            "advisory_title": title,
            "advisory_url": url,
            "published": published,
            "products": products,
            "cvss_score": score,
            "cvss_vector": vector,
            "cvss_version": version,
            "cwe": f"{cwe.get('id', '')} {cwe.get('name', '')}".strip(),
            "description": _clean(next((n.get("text", "") for n in v.get("notes", []) or []
                                        if n.get("category") == "description"), v.get("title", ""))),
            "has_vendor_fix": int(fix is not None),
            "remediation": _clean(chosen.get("details", "")) if chosen else "",
        })
    return out


PARSED_CACHE = config.RAW / "csaf_parsed.json.gz"


def parse_all(log=print) -> list[dict]:
    """Parse every downloaded advisory. With no raw files, fall back to the compact parsed cache."""
    import gzip

    files = sorted(config.CSAF_DIR.glob("*.json")) if config.CSAF_DIR.exists() else []
    if not files and PARSED_CACHE.exists():
        records = json.loads(gzip.decompress(PARSED_CACHE.read_bytes()).decode("utf-8"))
        log(f"CSAF: no raw advisories; loaded {len(records)} records from {PARSED_CACHE.name}")
        return records
    records: list[dict] = []
    for f in files:
        try:
            records.extend(parse_file(f))
        except Exception as exc:  # a malformed advisory should never stop the pipeline
            log(f"CSAF: skipped {f.name}: {exc}")
    if records:
        PARSED_CACHE.write_bytes(gzip.compress(json.dumps(records).encode("utf-8")))
    log(f"CSAF: parsed {len(files)} advisories into {len(records)} advisory-CVE records")
    return records
