"""Unit tests for the scoring model and what-if engine.  Run:  python -m pytest -q"""
import pandas as pd
import pytest

from src.scoring import model, whatif

V_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


# ---------------------------------------------------------------- factor scores
@pytest.mark.parametrize("kev,pct,expected", [
    (1, None, 5), (1, 0.1, 5), (0, 0.95, 4), (0, 0.949, 3), (0, 0.80, 3), (0, 0.79, 2),
    (0, 0.50, 2), (0, 0.49, 1), (0, None, 1), (0, float("nan"), 1),
])
def test_threat_bands(kev, pct, expected):
    assert model.threat_score(kev, pct) == expected


@pytest.mark.parametrize("inet,it,remote,lvl,expected", [
    (1, 0, 0, 1, 5), (0, 1, 0, 2, 4), (0, 0, 1, 1, 4), (0, 0, 0, 3, 3), (0, 0, 0, 3.5, 3),
    (0, 0, 0, 2, 2), (0, 0, 0, 1, 1), (0, 0, 0, 0, 1),
])
def test_exposure(inet, it, remote, lvl, expected):
    assert model.exposure_score(inet, it, remote, lvl) == expected


@pytest.mark.parametrize("vector,expected", [
    (V_CRIT, 5),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 4),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 4),
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 3),
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 2),
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 1),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 5),
    (None, 3),
])
def test_exploitability(vector, expected):
    assert model.exploitability_score(vector) == expected


def test_cia_low():
    assert model.cia_all_low("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L")
    assert not model.cia_all_low(V_CRIT)
    assert not model.cia_all_low(None)


def test_control_credit_cap():
    assert model.control_credit("ips;mfa") == 1.0
    assert model.control_credit("ips;mfa;ids;allowlisting;unknown") == 2.0
    assert model.control_credit("ips;mfa;ids;allowlisting", cap=1.5) == 1.5
    assert model.control_credit("") == 0


def test_round_half_up():
    assert model.round_half_up(2.5) == 3 and model.round_half_up(3.45) == 3 and model.round_half_up(3.95) == 4


def test_bounds():
    for t in range(1, 6):
        for e in range(1, 6):
            for x in range(1, 6):
                _, L = model.likelihood(t, e, x, 2.0)
                assert 1 <= L <= 5
    assert model.impact(1, 1, 1, 1, True) == 1
    assert model.impact(5, 5, 5, 0, False) == 5


@pytest.mark.parametrize("score,band", [(25, "Critical"), (16, "Critical"), (15, "High"), (10, "High"),
                                        (9, "Medium"), (5, "Medium"), (4, "Low"), (1, "Low")])
def test_bands(score, band):
    assert model.band(score) == band


# ---------------------------------------------------------------- worked example from the plan
def _assets():
    return pd.DataFrame([
        dict(asset_id="HMI-02", name="Press HMI", type="HMI", vendor="Siemens", product="WinCC", zone="Z2",
             purdue_level=2.0, owner="Prod", internet_exposed=0, reachable_from_it=1, remote_access=0,
             safety_impact=2, production_impact=4, data_impact=2, redundancy=0, controls="", os="Windows 10"),
        dict(asset_id="PLC-04", name="Assembly PLC", type="PLC", vendor="Schneider", product="M580", zone="Z2",
             purdue_level=1.0, owner="Prod", internet_exposed=0, reachable_from_it=0, remote_access=0,
             safety_impact=5, production_impact=5, data_impact=1, redundancy=0, controls="", os=""),
    ])


def _pairs():
    base = dict(cvss_score=9.8, cvss_vector=V_CRIT, advisory_title="t", has_vendor_fix=1, remediation="", source="x",
                epss=None)
    return pd.DataFrame([
        dict(asset_id="HMI-02", cve_id="CVE-A", in_kev=1, epss_percentile=None, **base),
        dict(asset_id="PLC-04", cve_id="CVE-B", in_kev=0, epss_percentile=0.40, **base),
    ])


EMPTY_FINDINGS = pd.DataFrame(columns=["finding_id", "asset_id", "category", "title", "threat_score",
                                       "exploitability_score", "cia_low"])


def test_worked_example():
    s = model.score_all(_assets(), _pairs(), EMPTY_FINDINGS).set_index("asset_id")
    assert (s.loc["HMI-02", "L_raw"], s.loc["HMI-02", "L"], s.loc["HMI-02", "I"]) == (4.65, 5, 4)
    assert (s.loc["HMI-02", "score"], s.loc["HMI-02", "band"]) == (20, "Critical")
    assert (s.loc["PLC-04", "L_raw"], s.loc["PLC-04", "L"], s.loc["PLC-04", "I"]) == (1.8, 2, 5)
    assert (s.loc["PLC-04", "score"], s.loc["PLC-04", "band"]) == (10, "High")


def test_worked_example_whatif_steps():
    a, p, f = whatif.apply(_assets(), _pairs(), EMPTY_FINDINGS, {"segment": "all"})
    s = model.score_all(a, p, f).set_index("asset_id")
    assert s.loc["HMI-02", "score"] == 16          # E 4 -> 2, L_raw 3.95 -> L 4
    a, p, f = whatif.apply(_assets(), _pairs(), EMPTY_FINDINGS, {"segment": "all", "ips": "all"})
    s = model.score_all(a, p, f).set_index("asset_id")
    assert s.loc["HMI-02", "score"] == 12          # C 0.5 -> L_raw - C 3.45 -> L 3


def test_patch_closes_fixable_pairs():
    a, p, f = whatif.apply(_assets(), _pairs(), EMPTY_FINDINGS, {"patch": ["HMI-02"]})
    assert list(p["asset_id"]) == ["PLC-04"]


def test_findings_removed_by_toggle():
    findings = pd.DataFrame([dict(finding_id="F1", asset_id="PLC-04", category="default_credentials", title="x",
                                  threat_score=4, exploitability_score=5, cia_low=0)])
    s = model.score_all(_assets(), _pairs().iloc[0:0], findings)
    assert len(s) == 1 and s.iloc[0]["kind"] == "Config"
    a, p, f = whatif.apply(_assets(), _pairs(), findings, {"unique_creds": "all"})
    assert f.empty


def test_baseline_never_modified():
    a0 = _assets()
    whatif.apply(a0, _pairs(), EMPTY_FINDINGS, {k: "all" for k in whatif.TOGGLES})
    assert a0.loc[0, "reachable_from_it"] == 1 and a0.loc[0, "controls"] == ""
