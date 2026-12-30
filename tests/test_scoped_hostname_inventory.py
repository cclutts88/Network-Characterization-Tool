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


def test_saved_reach_rechecks_original_manual_name_after_retirement(saved_scans):
    from app.exposure_reports import get_exposure_report, init_exposure_report_storage, save_exposure_report
    from app.evidence_retirement import retirement_authority_token
    from app.evidence_retirement_sources import ARKIME_SUMMARY_IMPORT, NMAP_SCAN_RUN, NMAP_IMPORT
    from test_network_evidence_cache import _simple_retire

    db, left, _, anchor, _ = saved_scans
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"])
    name = approved_scoped_names(db)[left, IP]
    init_exposure_report_storage(db)
    with connect_database(db, read_only=True) as conn:
        token = retirement_authority_token(conn)
    report = {"generated_at":"2026-12-30T11:55:00-06:00",
              "services":[{"ip":IP, "scope_id":left, "analyst_hostname":name}]}
    save_exposure_report(
        db, saved_network={"saved_network_id":"sample", "cidr":"192.0.2.0/24"},
        generated_by="tester", port_snapshot=[], report=report, complete=True,
        source_dependencies=[{"source_family":NMAP_SCAN_RUN, "encounter_id":"a"*32}],
        authority_token=token,
    )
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
def test_reach_name_checked_on_conflict_and_replacement_without_retirement(saved_scans, complete):
    from app.exposure_reports import get_exposure_report, init_exposure_report_storage, save_exposure_report
    from app.evidence_retirement import retirement_authority_token
    from app.evidence_retirement_sources import NMAP_SCAN_RUN

    db, left, _, _, _ = saved_scans
    add_identity_scan(db, left, "alpha.test", FIRST_MAC, 200)
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="alpha.test")
    name = approved_scoped_names(db)[left, IP]
    init_exposure_report_storage(db)
    with connect_database(db, read_only=True) as conn:
        token = retirement_authority_token(conn)
    report = {"generated_at":"2026-12-30T11:55:00-06:00",
              "services":[{"ip":IP, "scope_id":left, "analyst_hostname":name}]}
    save_exposure_report(
        db, saved_network={"saved_network_id":"sample", "cidr":"192.0.2.0/24"},
        generated_by="tester", port_snapshot=[], report=report, complete=complete,
        source_dependencies=[{"source_family":NMAP_SCAN_RUN, "encounter_id":"a"*32}],
        authority_token=token,
    )
    assert get_exposure_report(db, "sample", active_only=True)["report"] == report
    add_identity_scan(db, left, "beta.test", NEXT_MAC, 400)
    assert get_exposure_report(db, "sample", active_only=True) is None
    add_name(db, left, review_manual_hostname(db, left, IP)["review_token"], hostname="beta.test", replace=True)
    assert get_exposure_report(db, "sample", active_only=True) is None
    assert get_exposure_report(db, "sample")["report"] == report
