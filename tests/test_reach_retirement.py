"""Offline retirement checks for the saved Reach report routes."""
import json
from types import SimpleNamespace

import pytest

from app import main
from app.database import connect_database
from app.evidence_retirement_sources import (
    ARKIME_SESSIONS_IMPORT, ARKIME_SUMMARY_IMPORT, DEVICE_COLLECTION,
    HOSTNAME_EVIDENCE_UPLOAD, NMAP_IMPORT, NMAP_SCAN_RUN,
)
from app.exposure_reports import get_exposure_report, init_exposure_report_storage
from test_network_evidence_cache import _init_descriptor_database, _simple_retire


@pytest.fixture
def saved(tmp_path, monkeypatch):
    db = tmp_path / "reach.db"
    _init_descriptor_database(db)
    init_exposure_report_storage(db)
    target = dict(saved_network_id="target", name="Workshop", cidr="192.0.2.0/24", scope_id="blue")
    hosts = [
        dict(ip=ip, host_key=ip, scope_id="blue", source_refs=[dict(run_id=run)])
        for ip, run in [("192.0.2.10", "a"*32), ("198.51.100.2", "b"*32)]
    ]
    evidence = {
        "hosts": hosts,
        "findings": [dict(host, protocol="tcp", state="open", port=443) for host in hosts],
        "source": {"scope_summaries": [{"run_ids": ["a"*32]}, {"run_ids": ["b"*32]}]},
        "_reach_sources": {"192.0.2.10": [[NMAP_IMPORT, "c"*32], [DEVICE_COLLECTION, "d"*32]]},
    }
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "_report_networks_with_scope", lambda _: [target])
    monkeypatch.setattr(main, "list_saved_networks", lambda _: [target])
    monkeypatch.setattr(main, "_latest_network_evidence", lambda **kw: evidence)
    monkeypatch.setattr(main, "_latest_device_reachability_evidence", lambda: [{"run_id": "e"*32}])
    monkeypatch.setattr(main, "enrich_hunting_with_searchsploit", lambda _: {})
    return db, target, evidence


def generate():
    return main.generate_retained_exposure_report("target", SimpleNamespace(state=SimpleNamespace(analyst=None)))


def check(db, original, active):
    assert get_exposure_report(db, "target")["report"] == original
    summary = main.list_retained_exposure_reports()["reports"][0]
    assert summary["has_report"] is active
    if active:
        assert main.get_retained_exposure_report("target")["report"] == original
    else:
        with pytest.raises(main.HTTPException) as exc:
            main.get_retained_exposure_report("target")
        assert exc.value.status_code == 404


@pytest.mark.parametrize("family,run", [
    (NMAP_SCAN_RUN, "b"), (DEVICE_COLLECTION, "a"), (NMAP_IMPORT, "a"),
    (ARKIME_SESSIONS_IMPORT, "a"), (HOSTNAME_EVIDENCE_UPLOAD, "a"),
    (ARKIME_SUMMARY_IMPORT, "a"),
])
def test_unrelated_retirement_keeps_catalog_detail_dates_and_audit(saved, family, run):
    db, _, _ = saved
    original = generate()["report"]
    before = get_exposure_report(db, "target")
    _simple_retire(db, family, run*32)
    check(db, original, True)
    assert get_exposure_report(db, "target") == before


@pytest.mark.parametrize("family,run", [
    (NMAP_SCAN_RUN, "a"), (NMAP_IMPORT, "c"), (DEVICE_COLLECTION, "d"), (DEVICE_COLLECTION, "e"),
])
def test_required_retirement_including_indirect_sources(saved, family, run):
    db, _, _ = saved
    _simple_retire(db, ARKIME_SUMMARY_IMPORT, "f"*32)
    original = generate()["report"]
    _simple_retire(db, NMAP_SCAN_RUN, "b"*32)
    check(db, original, True)
    _simple_retire(db, family, run*32)
    check(db, original, False)


@pytest.mark.parametrize("field,value", [("cidr", "203.0.113.0/24"), ("scope_id", "green")])
def test_reassigned_target_never_inherits_a_report(saved, field, value):
    db, target, _ = saved
    original = generate()["report"]
    target[field] = value
    check(db, original, False)


@pytest.mark.parametrize("operation", ["list", "open", "generate"])
def test_even_indirect_change_in_flight_requires_retry(saved, monkeypatch, operation):
    db, _, _ = saved
    generate()
    func = dict(list="list_exposure_report_summaries", open="get_exposure_report",
                generate="save_exposure_report")[operation]
    real = getattr(main, func)

    def during(*args, **kwargs):
        result = real(*args, **kwargs)
        _simple_retire(db, HOSTNAME_EVIDENCE_UPLOAD, "1"*32)
        return result

    monkeypatch.setattr(main, func, during)
    with pytest.raises(main.HTTPException) as exc:
        {"list": main.list_retained_exposure_reports, "open": lambda: main.get_retained_exposure_report("target"),
         "generate": generate}[operation]()
    assert exc.value.status_code == 409


@pytest.mark.parametrize("damage", ["missing", "partial", "lineage", "digest", "revision", "unknown"])
def test_uncertain_origin_is_withheld(saved, damage):
    db, _, _ = saved
    _simple_retire(db, NMAP_SCAN_RUN, "f"*32)
    original = generate()["report"]
    with connect_database(db) as conn:
        row = json.loads(conn.execute("SELECT report_json FROM reach_exposure_reports").fetchone()[0])
        if damage == "missing":
            row.pop("source_dependencies")
        elif damage == "partial":
            row["source_dependencies"].pop()
        elif damage != "unknown":
            row["contract"] = "nct-reach-exposure-report-v2"
            field = {"lineage":"lineage_id", "digest":"event_digest", "revision":"revision"}[damage]
            row["retirement_authority"][field] = 3 if damage == "revision" else "wrong"
        conn.execute("UPDATE reach_exposure_reports SET report_json=?", (json.dumps(row),))
    _simple_retire(db, "future_source" if damage == "unknown" else ARKIME_SUMMARY_IMPORT, "2"*32)
    check(db, original, False)


def test_legacy_report_avoids_claiming_unknown_dependencies(saved):
    db, _, evidence = saved
    evidence.pop("_reach_sources")
    original = generate()["report"]
    _simple_retire(db, ARKIME_SUMMARY_IMPORT, "f"*32)
    check(db, original, True)
    _simple_retire(db, NMAP_IMPORT, "b"*32)
    check(db, original, False)


def test_report_source_links_include_aliases_and_exact_selected_import():
    sources = main.topology_sources({"nodes": [
        {"ip":"192.0.2.1", "addresses":["192.0.2.2"], "sources":[
            {"url":"/api/scan-runs/one/artifacts/xml"}, {"url":"/api/imports/content"}]},
        {"ip":"192.0.2.2", "mac_observations":[{"source_url":"/api/device-configs/two/files/stdout.txt"}]},
    ]}, {"content":"active"})
    assert set(sources["192.0.2.2"]) == {
        (NMAP_SCAN_RUN, "one"), (NMAP_IMPORT, "active"), (DEVICE_COLLECTION, "two")}
    assert (DEVICE_COLLECTION, "two") not in sources["192.0.2.1"]


def test_overlapping_sources_and_translated_addresses_are_required(saved):
    _, _, evidence = saved
    second = evidence["hosts"][1]
    evidence["hosts"].append(dict(second, scope_id="green", source_refs=[{"run_id":"f"*32}]))
    evidence["source"]["scope_summaries"].append({"run_ids":["f"*32]})
    evidence["_reach_sources"]["203.0.113.9"] = [(DEVICE_COLLECTION, "g"*32)]
    report = generate()["report"]
    report["sources"].append({"cidr":"198.51.100.0/24", "results":[
        {"query":{"effective_destination":"203.0.113.9"}}]})
    deps, complete = main.report_dependencies(evidence, [], report, [])
    assert complete
    assert {d["encounter_id"] for d in deps} >= {"g"*32, "f"*32, "b"*32}


def test_original_decision_required_after_retirement(saved, monkeypatch):
    from app import scoped_hostnames
    db, _, evidence = saved
    evidence["hosts"][0]["analyst_hostname"] = dict(hostname="workshop", decision_id="first")
    with connect_database(db) as conn:
        conn.execute("CREATE TABLE scoped_hostname_decisions(decision_id,scope_id,ip,action,revision)")
        conn.executemany("INSERT INTO scoped_hostname_decisions VALUES (?,'blue','192.0.2.10','approved',?)",
                         [("first",1), ("later",0)])
    seen = []
    suspended = False

    def decision(conn, path, row):
        seen.append(row["decision_id"])
        return dict(status="suspended" if suspended and row["decision_id"] == "first" else "approved", hostname="workshop")

    monkeypatch.setattr(scoped_hostnames, "current_hostname_selection", decision)
    original = generate()["report"]
    assert seen and set(seen) == {"first"}
    seen.clear()
    suspended = True
    _simple_retire(db, HOSTNAME_EVIDENCE_UPLOAD, "1"*32)
    check(db, original, False)
    assert seen == ["first", "first"]


def test_snapshot_only_port_is_a_dependency(saved):
    db, _, evidence = saved
    evidence["findings"][0]["port"] = 0
    original = generate()["report"]
    assert not original["services"]
    assert get_exposure_report(db, "target")["port_snapshot"]
    _simple_retire(db, NMAP_SCAN_RUN, "a"*32)
    check(db, original, False)


@pytest.mark.parametrize("step", ["list", "detail", "save"])
def test_target_changes_during_request(saved, monkeypatch, step):
    from app.saved_networks import create_saved_network, SavedNetworkCreate
    from app.saved_network_scope_associations import init_saved_network_scope_storage

    db, target, _ = saved
    init_saved_network_scope_storage(db)
    create_saved_network(SavedNetworkCreate(
        name="Old", cidr=target["cidr"], created_by="operator"), db)
    with connect_database(db) as conn:
        conn.execute("UPDATE saved_networks SET saved_network_id='target'")
    target.update(network_scope_association=None, scope_id=None)
    original = generate()["report"]
    method = dict(list="list_exposure_report_summaries", detail="get_exposure_report",
                  save="save_exposure_report")[step]
    actual = getattr(main, method)

    def change(*args, **kwargs):
        with connect_database(db) as conn:
            conn.execute("UPDATE saved_networks SET cidr='203.0.113.0/24'")
        return actual(*args, **kwargs)

    monkeypatch.setattr(main, method, change)
    with pytest.raises(main.HTTPException) as exc:
        {"list":main.list_retained_exposure_reports, "detail":lambda:main.get_retained_exposure_report("target"),
         "save":generate}[step]()
    assert exc.value.status_code == 409
    assert get_exposure_report(db, "target")["report"] == original


def test_global_lookup_unavailable_is_not_scan_evidence(saved, monkeypatch):
    db, _, _ = saved
    monkeypatch.setattr(main, "enrich_hunting_with_searchsploit", lambda _: {
        "status":"searchsploit_unavailable", "warnings":["Provider unavailable"]})
    original = generate()["report"]
    _simple_retire(db, NMAP_SCAN_RUN, "b"*32)
    check(db, original, True)


def test_map_approval_requires_matching_decision(saved):
    _, _, evidence = saved
    original = generate()["report"]
    service = original["services"][0]
    name = dict(decision_id="first", review_url="/hostnames?decision=first#scopedHostnameReview")
    evidence["_reach_sources"] = main.topology_sources({"nodes":[dict(
        ip=service["ip"], analyst_hostname=name, sources=[
            dict(kind="analyst_host_identity", ip=service["ip"], url=name["review_url"])])]}, {})
    assert not main.report_dependencies(evidence, [], original, [])[1]
    service["analyst_hostname"] = name
    assert main.report_dependencies(evidence, [], original, [])[1]


def test_only_negative_coverage_does_not_become_a_device_only_baseline(saved):
    db, _, evidence = saved
    evidence["findings"].clear()
    evidence["hosts"][0]["scan_coverages"] = [{"observed_at":"2026-12-01T01:00:00Z"}]
    original = generate()["report"]
    assert original["evaluated_path_count"] == 0
    _simple_retire(db, NMAP_SCAN_RUN, "b"*32)
    check(db, original, True)
    _simple_retire(db, NMAP_SCAN_RUN, "a"*32)
    check(db, original, False)
