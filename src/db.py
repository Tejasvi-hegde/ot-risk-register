"""SQLite storage: schema plus small read/write helpers used by ingestion and the dashboard."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

import pandas as pd

from src import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY, name TEXT, type TEXT, vendor TEXT, product TEXT, version TEXT,
    match_terms TEXT, exclude_terms TEXT, kev_match TEXT, nvd_keyword TEXT,
    purdue_level REAL, zone TEXT, protocols TEXT, os TEXT,
    internet_exposed INTEGER, reachable_from_it INTEGER, remote_access INTEGER,
    safety_impact INTEGER, production_impact INTEGER, data_impact INTEGER, redundancy INTEGER,
    controls TEXT, owner TEXT
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY, advisory_id TEXT, advisory_title TEXT, advisory_url TEXT, published TEXT,
    cvss_score REAL, cvss_vector TEXT, cvss_version TEXT, cwe TEXT, description TEXT,
    has_vendor_fix INTEGER, remediation TEXT,
    in_kev INTEGER, kev_date_added TEXT, kev_ransomware TEXT,
    epss REAL, epss_percentile REAL, fetched_at TEXT
);
CREATE TABLE IF NOT EXISTS asset_vulns (
    asset_id TEXT, cve_id TEXT, source TEXT, advisory_id TEXT, matched_product TEXT,
    version_verified INTEGER, PRIMARY KEY (asset_id, cve_id)
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY, asset_id TEXT, category TEXT, title TEXT, description TEXT,
    threat_score INTEGER, exploitability_score INTEGER, cia_low INTEGER
);
CREATE TABLE IF NOT EXISTS control_map (
    category TEXT PRIMARY KEY, label TEXT, csf TEXT, cis TEXT, iec62443 TEXT, iso27001 TEXT,
    toggle TEXT, toggle_effect TEXT
);
CREATE TABLE IF NOT EXISTS risks (
    risk_id TEXT PRIMARY KEY, asset_id TEXT, ref TEXT, kind TEXT, category TEXT,
    T INTEGER, E INTEGER, X INTEGER, C REAL, L INTEGER, I INTEGER, score INTEGER, band TEXT,
    cvss_score REAL, computed_at TEXT
);
CREATE TABLE IF NOT EXISTS register_status (
    risk_id TEXT PRIMARY KEY, status TEXT, owner TEXT, due_date TEXT, notes TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS scenarios (
    scenario_id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, toggles_json TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS data_sources (
    source TEXT PRIMARY KEY, fetched_at TEXT, records INTEGER, note TEXT
);
"""

YES = {"yes", "y", "true", "1"}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def connect() -> sqlite3.Connection:
    config.DATA.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(config.DB_PATH)
    con.executescript(SCHEMA)
    return con


def load_assets_csv() -> pd.DataFrame:
    df = pd.read_csv(config.ASSETS_CSV, dtype=str).fillna("")
    for col in ("internet_exposed", "reachable_from_it", "remote_access", "redundancy"):
        df[col] = df[col].str.strip().str.lower().isin(YES).astype(int)
    for col in ("safety_impact", "production_impact", "data_impact"):
        df[col] = df[col].astype(int)
    df["purdue_level"] = df["purdue_level"].astype(float)
    return df


def validate_assets(df: pd.DataFrame) -> list[str]:
    """Return a list of problems (empty = valid)."""
    problems = []
    if df["asset_id"].duplicated().any():
        problems.append(f"duplicate asset_id: {sorted(df.loc[df.asset_id.duplicated(), 'asset_id'])}")
    for col in ("safety_impact", "production_impact", "data_impact"):
        bad = df[(df[col] < 1) | (df[col] > 5)]
        if len(bad):
            problems.append(f"{col} outside 1-5 for {list(bad.asset_id)}")
    bad = df[~df["purdue_level"].isin([0, 1, 2, 3, 3.5, 4, 5])]
    if len(bad):
        problems.append(f"purdue_level must be 0,1,2,3,3.5,4,5 for {list(bad.asset_id)}")
    return problems


def replace_table(con: sqlite3.Connection, name: str, df: pd.DataFrame) -> None:
    con.execute(f"DELETE FROM {name}")
    if len(df):
        cols = [c for c in df.columns]
        con.executemany(
            f"INSERT INTO {name} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
            df[cols].astype(object).where(pd.notna(df[cols]), None).values.tolist(),
        )
    con.commit()


def read(name: str, con: sqlite3.Connection | None = None) -> pd.DataFrame:
    own = con is None
    con = con or connect()
    try:
        return pd.read_sql(f"SELECT * FROM {name}", con)
    finally:
        if own:
            con.close()


def set_source(con, source: str, records: int, note: str = "") -> None:
    con.execute("INSERT OR REPLACE INTO data_sources VALUES (?,?,?,?)", (source, now(), records, note))
    con.commit()


# ---------------------------------------------------------------- register status (editable in the app)
def upsert_status(rows: pd.DataFrame) -> None:
    con = connect()
    stamp = now()
    con.executemany(
        "INSERT OR REPLACE INTO register_status (risk_id,status,owner,due_date,notes,updated_at) "
        "VALUES (?,?,?,?,?,?)",
        [(r.risk_id, r.status, r.owner, r.due_date, r.notes, stamp) for r in rows.itertuples()],
    )
    con.commit()
    con.close()


# ---------------------------------------------------------------- saved what-if scenarios
def save_scenario(name: str, toggles: dict) -> None:
    con = connect()
    con.execute("INSERT OR REPLACE INTO scenarios (name, toggles_json, created_at) VALUES (?,?,?)",
                (name, json.dumps(toggles), now()))
    con.commit()
    con.close()


def load_scenarios() -> dict[str, dict]:
    df = read("scenarios")
    return {r.name: json.loads(r.toggles_json) for r in df.itertuples()}
