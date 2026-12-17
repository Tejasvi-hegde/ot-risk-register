"""Tests for the attack graph and the maintenance-window planner."""
import pandas as pd
import pytest

from src import config, db, paths
from src.data import load_inputs
from src.planner import Plant, load_costs
from src.scoring import model, whatif

I = paths.INTERNET


def test_chain_probability_multiplies():
    sim = paths.Simulator(["a", "b"], samples=40000)
    reach = sim.reach({"a": 0.5, "b": 0.4}, [(I, "a"), ("a", "b")])
    assert reach["a"] == pytest.approx(0.5, abs=0.02)
    assert reach["b"] == pytest.approx(0.2, abs=0.02)


def test_second_route_raises_risk_and_no_route_means_zero():
    sim = paths.Simulator(["a", "b", "t", "lonely"])
    probs = {"a": 0.5, "b": 0.5, "t": 0.8, "lonely": 0.9}
    one = sim.reach(probs, [(I, "a"), ("a", "t")])
    two = sim.reach(probs, [(I, "a"), ("a", "t"), (I, "b"), ("b", "t")])
    assert two["t"] > one["t"]
    assert two["lonely"] == 0


def test_cycles_terminate():
    sim = paths.Simulator(["a", "b"])
    assert sim.reach({"a": 1.0, "b": 1.0}, [(I, "a"), ("a", "b"), ("b", "a")]) == {"a": 1.0, "b": 1.0}


def test_top_paths_are_best_first():
    probs = {"a": 0.9, "b": 0.2, "t": 0.5}
    found = paths.top_paths("t", probs, [(I, "a"), (I, "b"), ("a", "t"), ("b", "t")])
    assert [p for _, p in found] == [[I, "a", "t"], [I, "b", "t"]]
    assert found[0][0] == pytest.approx(0.45)


def test_hop_probability_floor_and_controls():
    assert paths.hop_probability(1, 1, 2.0) == config.BASE_HOP_PROB
    assert paths.hop_probability(5, 5, 0) == config.HOP_PROB[5]
    assert paths.hop_probability(5, 5, 0.5) < paths.hop_probability(5, 5, 0)


def test_data_files_are_consistent():
    assets = db.load_assets_csv()
    conduits = paths.load_conduits()
    assert paths.validate_conduits(conduits, assets["asset_id"]) == []
    assert not conduits.duplicated(["source", "target"]).any()
    assert set(conduits["closed_by"]) - {""} <= set(whatif.TOGGLES)
    assert set(load_costs()["toggle"]) == set(whatif.TOGGLES)


def test_validate_conduits_reports_unknown_asset():
    bad = pd.DataFrame([{"source": "a", "target": "zzz"}])
    assert "zzz" in paths.validate_conduits(bad, ["a"])[0]


# ---------------------------------------------------------------- planner on a three-asset plant
def _toy():
    def asset(i, level, internet, safety, kind):
        return dict(asset_id=i, name=i, type=kind, vendor="v", product="p", zone="Z2", purdue_level=level,
                    owner="o", internet_exposed=internet, reachable_from_it=0, remote_access=0,
                    safety_impact=safety, production_impact=2, data_impact=1, redundancy=0, controls="", os="")
    assets = pd.DataFrame([asset("GW", 2.0, 1, 1, "Router"), asset("SW", 2.0, 0, 1, "Network switch"),
                           asset("PLC", 1.0, 0, 5, "PLC")])
    pairs = pd.DataFrame([dict(asset_id="SW", cve_id="CVE-X", in_kev=1, epss=None, epss_percentile=None,
                               cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                               advisory_title="t", has_vendor_fix=1, remediation="", source="x")])
    findings = pd.DataFrame([dict(finding_id="F1", asset_id="GW", category="internet_exposure", title="x",
                                  threat_score=4, exploitability_score=5, cia_low=0)])
    conduits = pd.DataFrame([dict(source="GW", target="SW", service="", closed_by=""),
                             dict(source="SW", target="PLC", service="", closed_by="")])
    control_map = pd.DataFrame([dict(category="internet_exposure", toggle="jump_mfa")])
    return {"assets": assets, "pairs": pairs, "findings": findings}, conduits, control_map


def test_planner_respects_limits_and_never_increases_exposure():
    inp, conduits, _ = _toy()
    pl = Plant(inp, conduits=conduits)
    assert pl.targets == ["PLC"]
    for hours, budget in [(0, 0), (1, 3), (8, 20)]:
        r = pl.plan(hours, budget)
        assert r["hours"] <= hours and r["cost"] <= budget
        series = [pl.base["exposure"], *r["steps"]["exposure_after"]]
        assert all(b <= a + 1e-9 for a, b in zip(series, series[1:]))
    assert pl.plan(0, 0)["steps"].empty


def test_planner_closes_the_entry_point_that_cvss_order_cannot_see():
    inp, conduits, control_map = _toy()
    pl = Plant(inp, conduits=conduits)
    scored = model.score_all(inp["assets"], inp["pairs"], inp["findings"])
    result = pl.compare(scored, control_map, hours=2, budget=4)
    assert result["Attack-path planner"]["exposure"] == 0      # internet entry removed
    assert result["CVSS order"]["exposure"] > 0


@pytest.mark.skipif(not config.DB_PATH.exists(), reason="no database")
def test_planner_agrees_with_register_on_real_data():
    inp = load_inputs()
    pl = Plant(inp, samples=500)
    for toggles in ({}, {"patch": "all", "ips": "all"}, {k: "all" for k in whatif.TOGGLES}):
        chosen = {i: max((a for a in pl.effects[i] if a <= set(toggles)), key=len) for i in pl.ids}
        a, p, f = whatif.apply(inp["assets"], inp["pairs"], inp["findings"], toggles)
        assert pl.evaluate(chosen)["points"] == model.summarize(model.score_all(a, p, f))["points"]
