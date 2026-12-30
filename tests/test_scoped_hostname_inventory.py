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
