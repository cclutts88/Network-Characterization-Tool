from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from app import main, schema_compatibility as schema, scoped_hostnames
from app.database import connect_database
from app.device_collection_authority import tombstone_device_collection
from app.evidence_scope_assignments import correct_artifact_scope
from app.foundation_evidence import FoundationEvidenceConflict
from app.host_identities import apply_analysis_host_identities
from app.artifacts import artifact_root_for, canonical_artifact_path
from app.scoped_hostname_inventory import page_scoped_hostnames
from app.scoped_hostnames import (
    ScopedHostnameConflict, approved_scoped_names, record_manual_hostname,
    review_manual_hostname, scoped_hostname_history,
)
from test_arkime_evidence import export_bytes, ingest, session_row
from test_collected_device_summary_authority import CONFIG
from test_device_observations import _assign_and_process, _complete_summary
from test_evidence_retirement import _source_v8
from test_foundation_evidence import assign, lifecycle_xml, observation, process, scope


IP = "192.0.2.42"


def page(db, scope_id, **overrides):
    return page_scoped_hostnames(db, scope_id, **({"limit": 25, "offset": 0, "search": "", "filter": "all"} | overrides))


def add_name(db, scope_id, token, **overrides):
    args = {
        "scope_id": scope_id, "ip": IP, "hostname": "manual.range.test", "actor": "analyst",
        "review_token": token, "request_id": uuid4().hex,
    } | overrides
    return record_manual_hostname(db, **args)


@pytest.fixture
def saved_scans(tmp_path):
    db = _source_v8(tmp_path).rename(tmp_path / "analyzer.db")
    for version in (9, 10, 11):
        attempt = schema.begin_schema_migration(db)
        assert attempt.target_schema_version == version
        schema.complete_schema_migration(db, attempt)

    left, right = scope(db, "Range"), scope(db, "Training")
    xml = lifecycle_xml([22], [("tcp", 22, "open")], address=IP)
    unnamed = observation(db, "upload:old-unnamed", content=xml)
    assignment = assign(db, unnamed, left)
    process(db, assignment)
    named = xml.replace(b"</ports>", b'</ports><hostnames><hostname name="training.test" type="PTR"/></hostnames>')
    process(db, assign(db, observation(db, "upload:old-named", content=named), right))
    ingest(db, left, content=export_bytes([session_row(source="192.0.2.91", destination=IP)], filtered=1))
    attempt = schema.begin_schema_migration(db)
    assert attempt.target_schema_version == 12
    schema.complete_schema_migration(db, attempt)
    return db, left["scope_id"], right["scope_id"], unnamed, assignment


def test_old_scan_unnamed_and_arkime_observed_ips_remain_in_scope(saved_scans):
    db, left, right, unnamed, _ = saved_scans
    left_page = page(db, left, limit=1)
    assert left_page["total"] == 2 and left_page["has_more"]
    assert left_page["items"][0]["ip"] == IP
    assert left_page["items"][0]["name_count"] == 0
    next_page = page(db, left, offset=1, limit=1, expected_revision=left_page["revision"])
    assert [item["ip"] for item in next_page["items"]] == ["192.0.2.91"]
    assert page(db, right, search="training.test")["items"][0]["ip"] == IP
    assert page(db, left, search="training.test")["total"] == 0
    assert page(db, left, filter="unnamed")["total"] == 2
    review = review_manual_hostname(db, left, IP)
    assert set(source["kind"] for source in review["sources"]) == {"nmap", "arkime"}
    assert review["anchor"]["source_url"] == f"/api/nmap-observations/{unnamed['observation_id']}/raw"
    assert review_manual_hostname(db, left, "192.0.2.91")["anchor"]["kind"] == "arkime"
    with pytest.raises(KeyError):
        review_manual_hostname(db, right, "192.0.2.91")


def test_manual_names_are_scope_bound_and_retries_preserve_history(saved_scans):
    db, left, right, _, _ = saved_scans
    version = page(db, left)["revision"]
    review = review_manual_hostname(db, left, IP)
    request_id = uuid4().hex
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda _: add_name(db, left, review["review_token"], request_id=request_id), range(2)))
    assert results[0] == results[1]
    with pytest.raises(ScopedHostnameConflict, match="changed"):
        add_name(db, right, review["review_token"])
    with pytest.raises(FoundationEvidenceConflict, match="changed"):
        page(db, left, expected_revision=version)
    new_review = review_manual_hostname(db, left, IP)
    with pytest.raises(ScopedHostnameConflict, match="Confirm replacing"):
        add_name(db, left, new_review["review_token"], hostname="new.range.test")
    add_name(db, left, new_review["review_token"], hostname="new.range.test", replace=True)
    assert approved_scoped_names(db)[left, IP]["hostname"] == "new.range.test"
    assert (right, IP) not in approved_scoped_names(db)
    assert page(db, left, filter="unnamed")["total"] == 1
    assert page(db, left, search="new.range.test")["items"][0]["selection"]["source"] == "manual"
    history = scoped_hostname_history(db, ip=IP)["items"]
    assert {(item["hostname"], item["status"], item["source"], item["actor"]) for item in history} == {
        ("manual.range.test", "superseded", "manual", "analyst"),
        ("new.range.test", "approved", "manual", "analyst"),
    }
    hosts = apply_analysis_host_identities({"hosts": [
        {"ip": IP, "scope_id": left}, {"ip": IP, "scope_id": right, "hostname": "training.test"},
    ]}, db)["hosts"]
    assert [host.get("hostname") for host in hosts] == ["new.range.test", "training.test"]
    assert hosts[0]["analyst_hostname"]["source"] == "manual"


def test_reassignment_suspends_manual_selection_without_reusing_other_scope(saved_scans):
    db, left, right, _, assignment = saved_scans
    original = review_manual_hostname(db, left, IP)
    # Use the scan as the manual anchor so an unrelated Arkime receipt cannot
    # silently replace a retired or reassigned scan.
    assert original["anchor"]["kind"] == "nmap"
    add_name(db, left, original["review_token"])
    correct_artifact_scope(
        db, expected_assignment_id=assignment["assignment_id"], destination_scope_id=right,
        actor="analyst", reason="Review correction", whole_artifact_confirmed=True,
    )
    selection = page(db, left, search=IP)["items"][0]["selection"]
    assert selection["status"] == "suspended"
    assert {item["ip"] for item in page(db, left, filter="unnamed")["items"]} == {IP, "192.0.2.91"}
    assert page(db, left, search="manual.range.test")["total"] == 0
    assert (left, IP) not in approved_scoped_names(db)
    assert scoped_hostname_history(db, ip=IP)["items"][0]["status"] == "suspended"
    assert review_manual_hostname(db, left, IP)["anchor"]["kind"] == "arkime"


def test_device_authority_change_invalidates_scoped_pages(saved_scans, tmp_path, monkeypatch):
    db, left, _, _, _ = saved_scans
    collection_db, run_id = _complete_summary(tmp_path, monkeypatch, CONFIG, address="10.88.0.1")
    assert collection_db == db
    _assign_and_process(db, tmp_path, run_id, {"scope_id": left})
    before = page(db, left, limit=1)
    assert before["total"] == 3 and before["has_more"]
    assert page(db, left, search="10.88.0.1")["items"][0]["ip"] == "10.88.0.1"
    tombstone_device_collection(db, run_id)
    with pytest.raises(FoundationEvidenceConflict, match="changed"):
        page(db, left, limit=1, offset=1, expected_revision=before["revision"])
    assert page(db, left)["total"] == 2


def test_manual_save_rechecks_authorization_and_source_bytes(saved_scans, monkeypatch):
    db, left, _, unnamed, _ = saved_scans
    review = review_manual_hostname(db, left, IP)
    token = review["review_token"]
    with monkeypatch.context() as policy:
        policy.setattr(scoped_hostnames, "auth_enabled", lambda: True)
        policy.setattr(scoped_hostnames, "session_identity", lambda *args, **kwargs: None)
        with pytest.raises(scoped_hostnames.ScopedHostnamePermissionError):
            add_name(db, left, token, session_token="revoked")
    add_name(db, left, token)
    canonical = canonical_artifact_path(artifact_root_for(db), unnamed["sha256"])
    canonical.write_bytes(b"Changed after review")
    assert (left, IP) not in approved_scoped_names(db)
    assert scoped_hostname_history(db, ip=IP)["items"][0]["status"] == "suspended"
    with pytest.raises(ScopedHostnameConflict, match="changed"):
        add_name(db, left, token, hostname="another.range.test", replace=True)


def test_api_keeps_legacy_download_and_scoped_manual_save_separate(saved_scans, monkeypatch):
    db, left, right, _, _ = saved_scans
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setenv("NCT_AUTH_MODE", "disabled")
    client = TestClient(main.app)
    options = client.get("/api/hostnames/inventory")
    assert options.status_code == 200, options.text
    assert {item["scope_id"] for item in options.json()["scopes"]} == {left, right}
    endpoint = f"/api/hostnames/inventory/{IP}"
    review = client.get(endpoint, params={"scope_id": left})
    assert review.status_code == 200, review.text
    source = next(item for item in review.json()["sources"] if item["kind"] == "nmap")
    assert client.get(source["source_url"]).status_code == 200
    response = client.post(endpoint, json={
        "scope_id": left, "hostname": "manual.test", "review_token": review.json()["review_token"], "request_id": uuid4().hex,
    })
    assert response.status_code == 200, response.text
    reopened = TestClient(main.app).get("/api/hostnames/inventory", params={"scope_id": left})
    assert reopened.status_code == 200, reopened.text
    assert reopened.json()["items"][0]["selection"]["hostname"] == "manual.test"
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM analyst_host_identities").fetchone()[0] == 0


def test_version_12_manual_context_migration_resumes_after_interruption(saved_scans):
    db, *_ = saved_scans
    with connect_database(db) as connection:
        connection.execute("DELETE FROM nct_schema_migrations WHERE migration_id=?", (schema.MANUAL_HOSTNAMES_MIGRATION_ID,))
        connection.execute(
            "UPDATE nct_schema_state SET schema_version=11,schema_contract_version=11,migration_plan_digest=?",
            (schema.migration_plan_digest(schema.MIGRATION_PLAN[:11]),),
        )
    attempt = schema.begin_schema_migration(db)
    schema.fail_schema_migration(db, attempt, RuntimeError("fixture interruption"))
    assert schema.schema_state(db)["schema_version"] == 11
    retry = schema.begin_schema_migration(db)
    assert retry.target_schema_version == 12
    assert retry.attempt == 2
    schema.complete_schema_migration(db, retry)
    assert schema.schema_state(db)["schema_version"] == 12


def reach_scan(db, *, dated=True):
    from test_automated_nmap_foundation import scoped_run
    from test_foundation_evidence import mac_lifecycle_xml
    from app.main import _comparison_evidence

    from app.poc import merge_nmap_xml

    content = mac_lifecycle_xml(address=IP, mac=FIRST_MAC, start=250)
    if dated:
        phase, aggregate = db.parent / "phase.xml", db.parent / "combined.xml"
        phase.write_bytes(content)
        merge_nmap_xml([phase], aggregate)
        content = aggregate.read_bytes()
    _, run, destination, _ = scoped_run(db.parent, db_path=db, content=content)
    ref = _comparison_evidence([run], {"run_ids": [run["run_id"]]})["sources"][0]
    return destination["scope_id"], ref


def reach_report(db, scope_id, ref):
    name = approved_scoped_names(db)[scope_id, IP]
    return {"generated_at": "2026-12-30T11:55:00-06:00",
            "target": {"saved_network_id": "sample", "scope_id": scope_id, "cidr": "192.0.2.0/24"},
            "services": [{"ip": IP, "scope_id": scope_id, "analyst_hostname": name,
                          "hostname": name["hostname"], "protocol": "tcp", "port": 22, "source_refs": [ref]}]}


def store_reach(db, report, runs, complete=True):
    from app.evidence_retirement import retirement_authority_token
    from app.evidence_retirement_sources import NMAP_SCAN_RUN
    from app.exposure_reports import save_exposure_report

    with connect_database(db, read_only=True) as conn:
        token = retirement_authority_token(conn)
    save_exposure_report(
        db, saved_network=report["target"], generated_by="tester", port_snapshot=[], report=report,
        source_dependencies=[{"source_family": NMAP_SCAN_RUN, "encounter_id": run} for run in runs],
        complete=complete, authority_token=token,
    )


@pytest.fixture
def reviewed_service(saved_scans):
    from app.automated_nmap_foundation import process_automated_scan_foundation

    db = saved_scans[0]
    scope_id, ref = reach_scan(db)
    process_automated_scan_foundation(db, ref["run_id"], "tester")
    add_name(db, scope_id, review_manual_hostname(db, scope_id, IP)["review_token"], hostname="alpha.test")
    return db, scope_id, ref, reach_report(db, scope_id, ref)


def test_saved_reach_rechecks_original_manual_name_after_retirement(saved_scans):
    from app.automated_nmap_foundation import process_automated_scan_foundation
    from app.exposure_reports import get_exposure_report
    from app.evidence_retirement_sources import ARKIME_SUMMARY_IMPORT, NMAP_IMPORT
    from test_network_evidence_cache import _simple_retire

    db = saved_scans[0]
    left, ref = reach_scan(db)
    anchor = add_identity_scan(db, left, "alpha.test", FIRST_MAC, 200)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"])
    process_automated_scan_foundation(db, ref["run_id"], "tester")
    report = reach_report(db, left, ref)
    store_reach(db, report, [ref["run_id"]])
    _simple_retire(db, ARKIME_SUMMARY_IMPORT, "b"*32)
    assert get_exposure_report(db, "sample", active_only=True)["report"] == report
    from app.evidence_retirement import retire_evidence
    from app.evidence_retirement_sources import nmap_import_adapter
    retire_evidence(db, source_family=NMAP_IMPORT, encounter_id=anchor["observation_id"],
                    actor="tester", reason="withdraw the original", adapter=nmap_import_adapter())
    assert (left, IP) not in approved_scoped_names(db)
    assert get_exposure_report(db, "sample", active_only=True) is None
    assert get_exposure_report(db, "sample")["report"] == report


def add_identity_scan(db, scope_id, name, mac, start, *, undated=False):
    from test_foundation_evidence import mac_lifecycle_xml
    xml = mac_lifecycle_xml(address=IP, mac=mac, start=start)
    xml = xml.replace(b"</ports>", f'</ports><hostnames><hostname name="{name}" type="PTR"/></hostnames>'.encode())
    if undated:
        xml = xml.replace(f' endtime="{start+9}"'.encode(), b"")
    item = observation(db, "upload:" + uuid4().hex, content=xml)
    process(db, assign(db, item, {"scope_id": scope_id}))
    return item


def approval_rows(db):
    with connect_database(db, read_only=True) as conn:
        return conn.execute("SELECT * FROM scoped_hostname_decisions ORDER BY decision_id").fetchall()


FIRST_MAC = "02:00:00:00:00:01"
NEXT_MAC = "02:00:00:00:00:02"


@pytest.mark.parametrize("name,mac,start,undated,issue", [
    ("beta.test", NEXT_MAC, 300, False, "Possible address reuse"),
    ("alpha.test", NEXT_MAC, 300, False, "Check new MAC"),
    ("beta.test", FIRST_MAC, 300, False, "Conflicting names"),
    ("beta.test", NEXT_MAC, 200, False, "Overlapping observations"),
    ("beta.test", NEXT_MAC, 205, False, "Overlapping observations"),
    ("beta.test", NEXT_MAC, 300, True, "Order unknown"),
    ("ALPHA.TEST.", FIRST_MAC, 300, False, None),
    ("beta.test", NEXT_MAC, 150, False, None),
])
def test_identity_intervals_preserve_source_and_scope(saved_scans, name, mac, start, undated, issue):
    db, left, right, _, _ = saved_scans
    first = add_identity_scan(db, left, "alpha.test", FIRST_MAC, 200)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="alpha.test")
    add_name(db, right, review_manual_hostname(db, right, IP)["review_token"], hostname="training.test")
    original = approval_rows(db)
    stale = review_manual_hostname(db, left, IP)["review_token"]
    later = add_identity_scan(db, left, name, mac, start, undated=undated)
    paths = [canonical_artifact_path(artifact_root_for(db), item["sha256"]) for item in (first, later)]
    def snapshot():
        return [(p.read_bytes(), p.stat().st_mtime_ns) for p in paths]
    before = snapshot()
    review = review_manual_hostname(db, left, IP)
    assert review["assessment"] == issue
    observed = {row["source_id"]: row for row in review["sources"]}
    assert observed[first["observation_id"]]["reviewed_source"]
    assert observed[later["observation_id"]]["macs"] == [mac]
    if undated:
        assert observed[later["observation_id"]]["observed_at"] is None
    assert all("training.test" not in row["names"] for row in review["sources"])
    with pytest.raises(ScopedHostnameConflict, match="changed"):
        add_name(db, left, stale, hostname="alpha.test")
    current = page(db, left, search=IP)["items"][0]["selection"]
    assert current["assessment"] == issue
    assert bool(page(db, left, filter="conflict")["total"]) == bool(issue)
    expected = "needs_review" if issue else "approved"
    assert current["status"] == expected
    saved = approved_scoped_names(db)
    assert ((left, IP) in saved) == (not issue)
    assert saved[right, IP]["hostname"] == "training.test"
    statuses = {row["scope_id"]: row["status"] for row in scoped_hostname_history(db, ip=IP)["items"]}
    assert statuses == {left: expected, right: "approved"}
    host = {"ip": IP, "scope_id": left, "hostname": name, "mac": mac}
    apply_analysis_host_identities({"hosts": [host]}, db)
    if issue or start < 200:
        assert host["hostname"] == name and "analyst_hostname" not in host
    assert original == approval_rows(db)
    assert snapshot() == before


def test_identity_all_pages_and_new_approval(saved_scans):
    db, left, _, _, _ = saved_scans
    add_identity_scan(db, left, "alpha.test", FIRST_MAC, 200)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="alpha.test")
    for i in range(25):
        add_identity_scan(db, left, "alpha.test", FIRST_MAC, 300 + i * 20)
    add_identity_scan(db, left, "beta.test", NEXT_MAC, 900)
    review = review_manual_hostname(db, left, IP)
    assert review["has_more"] and review["assessment"] == "Possible address reuse"
    assert review["approval_source"]["names"] == ["beta.test"]
    assert all("beta.test" not in item["names"] for item in review["sources"])
    tail = review_manual_hostname(db, left, IP, offset=25)
    assert tail["identity_revision"] == review["identity_revision"]
    assert any("beta.test" in item["names"] for item in tail["sources"])
    add_name(db, left, review["review_token"], hostname="beta.test", replace=True)
    assert approved_scoped_names(db)[left, IP]["hostname"] == "beta.test"
    assert {r["hostname"]: r["status"] for r in scoped_hostname_history(db, ip=IP)["items"]} == {
        "alpha.test": "superseded", "beta.test": "approved",
    }


def test_old_untimed_or_incomplete_identity_never_proves_order(saved_scans):
    from test_foundation_evidence import mac_lifecycle_xml
    db, left, _, _, _ = saved_scans
    add_identity_scan(db, left, "alpha.test", FIRST_MAC, 300)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="alpha.test")
    for options in ({"successful": False}, {"host_end": 201}):
        xml = mac_lifecycle_xml(address=IP, mac=NEXT_MAC, start=200, **options)
        source = observation(db, "upload:" + uuid4().hex, content=xml)
        process(db, assign(db, source, {"scope_id": left}))
        review = review_manual_hostname(db, left, IP)
        assert review["assessment"] == "Order unknown"
        assert next(s for s in review["sources"] if s["source_id"] == source["observation_id"])["observed_at"] is None


def test_hunt_does_not_fill_historical_device_name_from_different_mac():
    from app.hunting import correlate_hunting_identity
    host = dict(ip=IP, scope_id="one", mac=FIRST_MAC, host_key="host")
    node = dict(ip=IP, scope_id="one", hostname="beta.test", mac=NEXT_MAC,
                analyst_hostname={"hostname": "beta.test", "reviewed_macs": [NEXT_MAC]})
    result = correlate_hunting_identity({"hosts": [host]}, {"nodes": [node]})
    assert result["hosts"][0]["mac_conflict"] and not result["hosts"][0].get("hostname")


@pytest.mark.parametrize("complete", [True, False])
def test_reach_name_checked_on_conflict_and_replacement_without_retirement(reviewed_service, complete):
    from app.exposure_reports import get_exposure_report

    db, left, ref, report = reviewed_service
    store_reach(db, report, [ref["run_id"]], complete)
    assert get_exposure_report(db, "sample", active_only=True)["report"] == report
    add_identity_scan(db, left, "beta.test", NEXT_MAC, 400)
    assert get_exposure_report(db, "sample", active_only=True) is None
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="beta.test", replace=True)
    assert get_exposure_report(db, "sample", active_only=True) is None
    assert get_exposure_report(db, "sample")["report"] == report

@pytest.mark.parametrize("complete", [True, False])
@pytest.mark.parametrize("case", ["missing", "other_port", "wrong_url", "wrong_scope", "wrong_name", "unbound", "wrong_port"])
def test_saved_reach_rechecks_every_named_service(reviewed_service, monkeypatch, complete, case):
    from copy import deepcopy
    from app import exposure_reports as reports
    from app.evidence_retirement import RetiredEvidenceDependency

    db, left, ref, report = reviewed_service
    runs = [ref["run_id"], "f" * 32]
    store_reach(db, report, runs, complete)
    before = reports.get_exposure_report(db, "sample", active_only=True)
    assert before["report"] == report
    older = deepcopy(report)
    second = deepcopy(report["services"][0])
    if case == "wrong_port":
        second["port"] = 443
    elif case == "other_port":
        second["port"] = 22
    older["services"].append(second)
    if case == "missing":
        second.pop("source_refs")
    elif case == "other_port":
        second["source_refs"] = [{"run_id": runs[1], "url": f"/api/scan-runs/{runs[1]}/artifacts/xml"}]
    elif case == "wrong_url":
        second["source_refs"][0]["url"] = "/other.xml"
    elif case == "wrong_scope":
        second["scope_id"] = "elsewhere"
    elif case == "wrong_name":
        second["hostname"] = "other.test"
    elif case == "unbound":
        runs = runs[1:]
    approvals = approval_rows(db)
    with pytest.raises(RetiredEvidenceDependency):
        store_reach(db, older, runs, complete)
    assert reports.get_exposure_report(db, "sample", active_only=True) == before
    # Seed the exact old storage format, including a valid binding for v3.
    with monkeypatch.context() as old:
        old.setattr(reports, "require_supported_names", lambda *args: None)
        store_reach(db, older, runs, complete)
    assert reports.get_exposure_report(db, "sample", active_only=True) is None
    assert reports.get_exposure_report(db, "sample")["report"] == older
    assert approval_rows(db) == approvals


@pytest.mark.parametrize("complete", [True, False])
@pytest.mark.parametrize("start,dated", [(300, True), (245, True), (200, False)])
def test_saved_reach_requires_reviewed_or_corroborated_later_scan(saved_scans, monkeypatch, complete, start, dated):
    from app import exposure_reports as reports
    from app.automated_nmap_foundation import process_automated_scan_foundation

    db = saved_scans[0]
    left, ref = reach_scan(db, dated=dated)
    add_identity_scan(db, left, "alpha.test", FIRST_MAC, start)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="alias.test")
    process_automated_scan_foundation(db, ref["run_id"], "tester")
    # IP, scope, MAC and approval all match. Only the capture interval disqualifies it.
    report = reach_report(db, left, ref)
    before = approval_rows(db)
    with monkeypatch.context() as old:
        old.setattr(reports, "require_supported_names", lambda *args: None)
        store_reach(db, report, [ref["run_id"]], complete)
    assert reports.get_exposure_report(db, "sample", active_only=True) is None
    assert reports.get_exposure_report(db, "sample")["report"] == report
    assert before == approval_rows(db)


def test_saved_reach_split_scan_keeps_coverage_without_misattributing_services(reviewed_service):
    from app import main
    from app.hunting import build_hunting_analysis
    from app.exposure_reports import get_exposure_report

    db, left, ref, report = reviewed_service
    sibling = "b" * 32
    runs = [ref["run_id"], sibling]
    service = report["services"][0]
    host = dict(service, state="up",
                ports=[dict(protocol="tcp", port=22, state="open", service="ssh")])
    refs = [ref, {"run_id": sibling, "url": f"/api/scan-runs/{sibling}/artifacts/xml"}]
    other = dict(host, ip="192.0.2.99", ports=[], hostname=None, analyst_hostname=None)
    evidence = build_hunting_analysis({"hosts": [host, other], "_scan_parts": [(runs[0], [host]), (sibling, [other])]},
                                      evidence={"evidence": {"sources": refs}})
    assert evidence["findings"] and all(f["source_refs"] == [ref] for f in evidence["findings"])
    assert evidence["hosts"][0]["source_refs"] == refs
    evidence["source"] = {"scope_summaries": [{"run_ids": runs}]}
    evidence["_reach_sources"] = {}
    built = main.build_source_exposure_report(hunting=evidence, saved_networks=[report["target"]],
                                               device_analyses=[], searchsploit={}, target_network=report["target"])
    assert built["services"][0]["analyst_hostname"] == service["analyst_hostname"]
    deps, complete = main.report_dependencies(evidence, [], built, [])
    assert {entry["encounter_id"] for entry in deps} == set(runs)
    store_reach(db, built, runs, complete)
    assert get_exposure_report(db, "sample", active_only=True)["report"] == built
    from test_network_evidence_cache import _simple_retire
    from app.evidence_retirement_sources import NMAP_SCAN_RUN
    _simple_retire(db, NMAP_SCAN_RUN, sibling)
    assert get_exposure_report(db, "sample", active_only=True) is None
    assert get_exposure_report(db, "sample")["report"] == built


@pytest.mark.parametrize("first_port", [None, 22, 53])
def test_split_scan_host_summary_keeps_disputed_identity_off_services(first_port):
    from app.hunting import build_hunting_analysis, correlate_hunting_identity

    refs = [{"run_id": run, "url": "/" + run, "timestamp": f"2026-12-30T0{i}:00:00Z"}
            for i, run in enumerate(("a", "b"))]
    dns = dict(protocol="udp", port=53, state="open", service="domain")
    ssh = dict(protocol="tcp", port=22, state="open", service="ssh")
    first = dict(ip=IP, scope_id="left", state="up", mac="02:00:00:00:00:01", hostname="old.test",
                 ports=([ssh] if first_port == 22 else [dns] if first_port else []))
    second = dict(first, mac="02:00:00:00:00:02", hostname="new.test", ports=[dns])
    result = build_hunting_analysis({"hosts": [first], "_scan_parts": [("a", [first]), ("b", [second])]},
                                    evidence={"evidence": {"sources": refs}})
    assert result["hosts_with_findings_count"] == 1
    result = correlate_hunting_identity(result, {"nodes": [first]})
    host, = result["hosts"]
    assert not host["hostname"] and not host["mac"] and not host["hostname_aliases"]
    assert host["last_observed"] == refs[1]["timestamp"]
    assert host["protocols"] == (["tcp", "udp"] if first_port == 22 else ["udp"])
    assert set(host["categories"]) == {item["category"] for item in result["findings"]}
    assert host["capability_states"] and host["finding_count"] == len(result["findings"])
    for item in result["findings"]:
        if first_port == 53:
            assert not item["hostname"] and not item["mac"] and item["source_refs"] == refs
        else:
            index = int(item["port"] == 53)
            assert item["hostname"] == (first, second)[index]["hostname"]
            assert item["source_refs"] == [refs[index]]


@pytest.mark.parametrize("step", ["list", "detail", "generate"])
def test_saved_reach_rechecks_approval_at_handoff(reviewed_service, monkeypatch, step):
    from types import SimpleNamespace
    from app import main
    from app.exposure_reports import get_exposure_report

    db, left, ref, report = reviewed_service
    store_reach(db, report, [ref["run_id"]])
    target = report["target"]
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "list_saved_networks", lambda _: [target])
    monkeypatch.setattr(main, "_report_networks_with_scope", lambda networks: networks)
    monkeypatch.setattr(main, "_latest_network_evidence", lambda **kwargs: {})
    monkeypatch.setattr(main, "_latest_device_reachability_evidence", lambda: [])
    monkeypatch.setattr(main, "build_source_exposure_report", lambda **kwargs: report)
    monkeypatch.setattr(main, "enrich_hunting_with_searchsploit", lambda _: {})
    deps = get_exposure_report(db, "sample")["source_dependencies"]
    monkeypatch.setattr(main, "report_dependencies", lambda *args: (deps, True))
    method = "list_exposure_report_summaries" if step == "list" else "get_exposure_report"
    read = getattr(main, method)

    def during(*args, **kwargs):
        result = read(*args, **kwargs)
        add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="new.test", replace=True)
        return result

    monkeypatch.setattr(main, method, during)
    request = SimpleNamespace(state=SimpleNamespace(analyst=None))
    with pytest.raises(main.HTTPException) as exc:
        {"list": main.list_retained_exposure_reports, "detail": lambda: main.get_retained_exposure_report("sample"),
         "generate": lambda: main.generate_retained_exposure_report("sample", request)}[step]()
    assert exc.value.status_code == 409
    assert get_exposure_report(db, "sample", active_only=True) is None
    assert get_exposure_report(db, "sample")["report"] == report


def test_time_bound_scan_names_keep_source_scope_and_approval_history(saved_scans):
    from app.evidence_retirement import retire_evidence
    from app.evidence_retirement_sources import NMAP_IMPORT, nmap_import_adapter
    from app.hunting import correlate_hunting_identity
    from app.main import parse_xml

    db, left, right, unnamed, _ = saved_scans

    def display(item, scope_id=left):
        path = canonical_artifact_path(artifact_root_for(db), item["sha256"])
        analysis = parse_xml(path.read_bytes())
        host = analysis["hosts"][0]
        host.update(scope_id=scope_id, host_key="test")
        apply_analysis_host_identities(analysis, db, import_sha256=item["sha256"])
        assert "_scan_sources" not in host.get("analyst_hostname", {})
        return host

    earlier = add_identity_scan(db, left, "original.test", FIRST_MAC, 150)
    source = add_identity_scan(db, left, "original.test", FIRST_MAC, 200)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="alias.test")
    later = add_identity_scan(db, left, "original.test", FIRST_MAC, 300)
    overlap = add_identity_scan(db, left, "original.test", FIRST_MAC, 205)
    undated = add_identity_scan(db, left, "original.test", FIRST_MAC, 500, undated=True)
    original = approval_rows(db)
    assert display(source)["hostname"] == display(later)["hostname"] == "alias.test"
    assert display(source, right)["hostname"] == "original.test"
    for item in earlier, overlap, undated:
        assert display(item)["hostname"] == "original.test"
    old_host = display(unnamed)
    assert not old_host["hostname"]
    node = display(source)
    for topology_host in (node, dict(node, analyst_hostname=None)):
        hunt = correlate_hunting_identity({"hosts": [old_host]}, {"nodes": [topology_host]})
        assert not hunt["hosts"][0]["hostname"]
    assert original == approval_rows(db)
    replacement = add_identity_scan(db, left, "changed.test", NEXT_MAC, 600)
    # An undated conflicting record keeps the new approval under review.
    retire_evidence(db, source_family=NMAP_IMPORT, encounter_id=undated["observation_id"],
                    actor="tester", reason="Withdraw unknown time", adapter=nmap_import_adapter())
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="replacement.test", replace=True)
    assert display(replacement)["hostname"] == "replacement.test"
    assert display(source)["hostname"] == "original.test"
    assert not display(unnamed)["hostname"]
    history = approval_rows(db)
    assert len(history) == 2 and original[0] in history
    retire_evidence(db, source_family=NMAP_IMPORT, encounter_id=replacement["observation_id"],
                    actor="tester", reason="Withdraw current decision source", adapter=nmap_import_adapter())
    assert display(source)["hostname"] == "original.test"
    assert approval_rows(db) == history


@pytest.mark.parametrize("mac", ["", FIRST_MAC])
def test_unnamed_saved_scan_cannot_inherit_later_approval(saved_scans, monkeypatch, mac):
    from app import derived_jobs, main, network_map, poc
    import test_historical_phase_coverage as history
    from test_network_evidence_cache import _init_descriptor_database
    from test_retained_scan_analysis import prepare

    db, left, _, _, _ = saved_scans
    _init_descriptor_database(db)
    for module in main, network_map, poc:
        monkeypatch.setattr(module, "DB_PATH", db)
        monkeypatch.setattr(module, "DATA_DIR", db.parent)
    for module in main, network_map:
        monkeypatch.setattr(module, "CONFIG_DIR", db.parent / "device-configs")
    monkeypatch.setattr(main, "run_directory", lambda rid: db.parent / "scan-runs" / rid)
    monkeypatch.setattr(derived_jobs, "start_derived_job_worker", lambda *a, **kw: None)
    main._NETWORK_EVIDENCE_CACHE.clear()
    network_map._MAP_TOPOLOGY_CACHE.clear()
    xml = history.XML.replace(b"192.0.2.10", IP.encode())
    if mac:
        xml = xml.replace(b"<ports>", f'<address addr="{mac}" addrtype="mac"/><ports>'.encode())
    monkeypatch.setattr(history, "XML", xml)
    saved, path = history.historical(db, db.parent, "a", "clean",
                                     scope={"scope_id": left, "label": "Range", "version": 1})
    run_id = saved["run_id"]
    prepare(db, run_id, path, "prepare-first")
    add_identity_scan(db, left, "new.test", FIRST_MAC, 300)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="alias.test")
    before, files = history.originals(db, db.parent)
    decisions = approval_rows(db)
    client = TestClient(main.app, base_url="https://testserver")
    retained = client.get(f"/api/scan-runs/{run_id}/analysis").json()
    assert not retained["analysis"]["hosts"][0]["hostname"]
    assert retained["current_annotations"][0]["analyst_hostname"]["hostname"] == "alias.test"
    monkeypatch.setattr(main, "_hunting_group", lambda rid: [saved] if rid == run_id else [])
    focused, ids = main._focused_hunting_base(run_id)
    assert ids == [run_id] and focused["hosts"]
    for row in focused["hosts"] + focused["findings"]:
        assert not row.get("hostname") and (row.get("mac") or "") == (mac or "")
    for suffix in ("", "/page", "/page?reviews=true"):
        result = client.get("/api/analysis/network" + suffix).json()
        host = next(h for h in result["hosts"] if h["ip"] == IP)
        assert host["scope_id"] == left and not host["hostname"] and not host.get("analyst_hostname")
    assert not client.get("/api/analysis/network/page?search=alias.test").json()["hosts"]
    after, originals = history.originals(db, db.parent)
    assert before[:3] == after[:3] and files == originals and decisions == approval_rows(db)


@pytest.mark.parametrize("old_name,old_mac", [("old.test", FIRST_MAC), ("", NEXT_MAC), ("", "")])
def test_historical_service_keeps_its_own_identity(old_name, old_mac):
    from app.hunting import build_hunting_analysis, correlate_hunting_identity, merge_hunting_analyses
    from app.reachability import _exposure_report_services

    def sample(port, service, name, mac, decision):
        host = dict(ip=IP, scope_id="range", hostname=name, mac=mac, analyst_hostname=decision,
                    os="Linux" if decision else ("Windows" if name else None),
                    ports=[dict(port=port, protocol="tcp", service=service, state="open")])
        return build_hunting_analysis({"hosts": [host]}, evidence={
            "evidence": {"sources": [{"url": f"/original/{port}"}]},
        })

    approved = {"hostname": "new.test", "decision_id": "new"}
    new = sample(443, "https", "new.test", NEXT_MAC, approved)
    old = sample(22, "ssh", old_name, old_mac, None)
    for pair in ([new, old], [old, new]):
        result = correlate_hunting_identity(merge_hunting_analyses(pair), {"nodes": []})
        for rows in (result["findings"], _exposure_report_services(result, {})):
            assert {r["port"] for r in rows} == {22, 443}
            for row in rows:
                assert row["source_refs"] == [{"url": f"/original/{row['port']}"}]
                expected = (old_name, old_mac, None) if row["port"] == 22 else ("new.test", NEXT_MAC, approved)
                assert (row["hostname"], row["mac"], row["analyst_hostname"]) == expected
                assert row["os"] == ("Linux" if row["port"] == 443 else ("Windows" if old_name else None))


@pytest.mark.parametrize("previous", ["ssh", "http"])
def test_historical_service_with_reused_port_keeps_links_without_mixed_identity(previous):
    from app.hunting import build_hunting_analysis, correlate_hunting_identity, merge_hunting_analyses
    from app.reachability import _exposure_report_services

    def sample(service, current):
        host = dict(ip=IP, scope_id="range", hostname="new.test" if current else "",
                    analyst_hostname={"hostname": "new.test", "decision_id": "current"} if current else None,
                    mac=NEXT_MAC if current else FIRST_MAC, os="Linux" if current else "Windows",
                    ports=[dict(port=18443, protocol="tcp", service=service, state="open")])
        return build_hunting_analysis({"hosts": [host]}, evidence={
            "evidence": {"sources": [{"url": "/new" if current else "/old"}]},
        })

    old, new = sample(previous, False), sample("http", True)
    for pair in ([old, new], [new, old]):
        hunt = correlate_hunting_identity(merge_hunting_analyses(pair), {"nodes": []})
        services = _exposure_report_services(hunt, {})
        assert len(services) == 1
        result = services[0]
        assert {s["url"] for s in result["source_refs"]} == {"/old", "/new"}
        assert result["mixed_identity"]
        assert not any(result[k] for k in ("hostname", "mac", "os", "analyst_hostname"))
        if previous == "ssh":
            assert not result["service"] and result["mixed_service"]
        else:
            assert result["service"] == "http"
            assert all(r["mixed_identity"] and not r["os"] for r in hunt["findings"])


@pytest.mark.parametrize("export", [main.export_import_host_summary, main.export_import_ports])
def test_import_identity_recheck_after_approval_replacement(saved_scans, monkeypatch, export):
    from fastapi import HTTPException
    from app.main import parse_xml

    db, left, _, item, _ = saved_scans
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "apply_analysis_os_overrides", lambda value, path: value)
    content = canonical_artifact_path(artifact_root_for(db), item["sha256"]).read_bytes()
    monkeypatch.setattr(main, "get_import_history_item", lambda *args: {
        "filename": "active.xml", "analysis": parse_xml(content),
    })
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="first.test")
    assert main._import_for_export(item["sha256"])["analysis"]["hosts"][0]["hostname"] == "first.test"
    encode = main.rows_to_csv

    def change_during_export(rows, fields):
        output = encode(rows, fields)
        add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="next.test", replace=True)
        return output

    monkeypatch.setattr(main, "rows_to_csv", change_during_export)
    with pytest.raises(HTTPException) as error:
        export(item["sha256"])
    assert error.value.status_code == 409
