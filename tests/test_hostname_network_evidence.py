from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
import csv
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from hashlib import sha256
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import arkime_dns, hostname_network_evidence, main, schema_compatibility as schema
from app.database import connect_database
from app.entities import init_entity_storage
from app.evidence_library import _hostname_catalog
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import HOSTNAME_EVIDENCE_UPLOAD, adapter_for_source
from app.hostname_imports import hostname_evidence_file, store_hostname_evidence
from app.hostname_network_evidence import EXPORT_COLUMNS, create_hostname_network_schema, retain_network_export
from app.map_capture_evidence import create_map_capture_schema
from app.poc import SavedNetworkContextSave, save_saved_network_with_context
from app.saved_network_scope_associations import change_saved_network_scope_association
from app.scoped_hostnames import (
    ScopedHostnameConflict, approved_scoped_names, create_scoped_hostname_schema,
    review_scoped_hostname, save_scope_rule, scoped_hostname_history,
)
from test_arkime_dns_pull import NODE, SESSION, selected
from test_evidence_retirement import _source_v8
from test_foundation_evidence import assign, lifecycle_xml, observation, process, scope
from test_scoped_hostnames import ADDRESS, decide


@pytest.fixture
def review_fixture(selected, monkeypatch, request):
    db, evidence, data, parent_id, receipt, original_scope, first = selected
    init_entity_storage(db)
    with connect_database(db) as connection:
        create_scoped_hostname_schema(connection)
        create_map_capture_schema(connection)
        create_hostname_network_schema(connection)
    networks = []
    names = ("build.dev.test", "desktop.users.mil")
    for label, suffix in (("Development", "test"), ("User", "mil")):
        destination = scope(db, label)
        save_scope_rule(db, suffix=suffix, scope_id=destination["scope_id"], expected_revision=0, actor="admin")
        networks.append(save_saved_network_with_context(
            SavedNetworkContextSave(name=label, cidr="192.0.2.0/24", scope_id=destination["scope_id"]),
            actor="admin", db_path=db,
        ))
    payload = {
        "id": SESSION, "node": NODE, "firstPacket": first,
        "dns": [{"answers": [
            {"class": "IN", "type": "A", "name": name, "ip": ADDRESS, "ttl": 300}
            for name in names
        ]}],
    }
    if getattr(request, "param", None) == 30000:
        payload["dns"][0]["answers"] = payload["dns"][0]["answers"][:1]
    if hasattr(request, "param"):
        payload["lastPacket"] = first + request.param if isinstance(request.param, int) else request.param
    monkeypatch.setattr(arkime_dns, "_fetch_sessions", lambda *args, **kwargs: json.dumps(payload).encode())
    saved = arkime_dns.pull_session_dns(db, evidence, data, parent_id, receipt, actor="analyst")
    first_time = datetime.fromisoformat(review_scoped_hostname(db, saved["evidence_id"], 0)["answer"]["observed_at"])
    return db, evidence, saved["evidence_id"], original_scope, networks, first_time


def csv_export(timestamp, **changes):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, EXPORT_COLUMNS)
    writer.writeheader()
    writer.writerow({
        "source": "dhcp", "authority": "dhcp-development", "segment": "dev-vlan17",
        "ip": ADDRESS, "hostname": "build.dev.test", "mac": "00:12:22:33:44:aa",
        "valid_from": (timestamp - timedelta(hours=1)).isoformat(),
        "valid_until": (timestamp + timedelta(hours=2)).isoformat(),
        "clock_basis": "source-utc", "state": "active",
    } | changes)
    return stream.getvalue().encode()


def retain(db, network, content, **changes):
    return retain_network_export(db, content, **({
        "filename": "retained.csv", "saved_network_id": network["saved_network_id"],
        "expected_association_id": network["network_scope_association"]["association_id"],
        "expected_cidr": network["cidr"], "actor": "admin",
    } | changes))


@pytest.mark.parametrize("review_fixture", [20000, -1, "invalid"], indirect=True)
def test_dns_window_must_fit_lease_and_scan(review_fixture):
    from test_short_hostname_review import named_observation

    db, _, evidence_id, _, (dev, _), time = review_fixture
    scope = dev["network_scope_association"]["scope_id"]
    retain(db, dev, csv_export(time, valid_until=(time + timedelta(seconds=2)).isoformat()))
    named_observation(db, {"scope_id": scope}, "build.dev.test", time)
    review = review_scoped_hostname(db, evidence_id, 0)
    assert not review["approve_ready"]
    assert not review["network_evidence"]["supporting"] and not review["supporting"]
    assert review["network_evidence"]["uncertain"]
    assert review["answer"]["parent_session_url"] and review["answer"]["evidence_url"]
    with pytest.raises(ScopedHostnameConflict):
        decide(db, evidence_id, 0, review)


def test_dns_window_excludes_partial_scan_and_honors_session_end(review_fixture):
    from test_short_hostname_review import named_observation

    db, _, evidence_id, _, (dev, _), time = review_fixture
    scope = dev["network_scope_association"]["scope_id"]
    named_observation(db, {"scope_id": scope}, "build.dev.test", time, host_end=int(time.timestamp()))
    review = review_scoped_hostname(db, evidence_id, 0)
    assert not review["approve_ready"]
    assert datetime.fromisoformat(review["answer"]["verified_observation_end"]) == time + timedelta(milliseconds=500)


@pytest.mark.parametrize("changed", [False, True])
@pytest.mark.parametrize("scan_support", [False, True])
def test_dns_lease_mac_anchors_later_observations(review_fixture, changed, scan_support):
    from test_foundation_evidence import mac_lifecycle_xml

    db, _, evidence_id, _, (dev, _), time = review_fixture
    scope = dev["network_scope_association"]["scope_id"]
    retain(db, dev, csv_export(time))
    if scan_support:
        from test_short_hostname_review import named_observation
        named_observation(db, {"scope_id": scope}, "build.dev.test", time)
    decision = decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    assert approved_scoped_names(db)
    mac = "00:12:22:33:44:bb" if changed else "00:12:22:33:44:aa"
    xml = mac_lifecycle_xml(address=ADDRESS, start=int(time.timestamp()) + 10, mac=mac)
    process(db, assign(db, observation(db, "upload:later", content=xml), {"scope_id": scope}))
    approved = approved_scoped_names(db, for_scans=True)
    history = scoped_hostname_history(db, decision_id=decision["decision_id"])["items"][0]
    if changed:
        assert not approved and history["status"] == "needs_review"
    else:
        assert approved[scope, ADDRESS]["reviewed_macs"] == [mac.upper()]
        assert history["status"] == "approved"


@pytest.mark.parametrize("review_fixture", [30000], indirect=True)
def test_manual_dns_name_does_not_project_inside_capture(review_fixture):
    from app.scoped_hostnames import review_manual_hostname
    from test_scoped_hostname_inventory import add_name

    db, _, _, capture, _, time = review_fixture
    scope_id = capture["scope_id"]
    from app.device_observations import init_device_observation_storage
    from app.device_collection_authority import init_device_collection_authority_storage
    from app.evidence_scope_assignments import init_evidence_scope_assignment_storage
    init_evidence_scope_assignment_storage(db)
    init_device_collection_authority_storage(db)
    init_device_observation_storage(db)
    before = review_manual_hostname(db, scope_id, ADDRESS)
    assert before["anchor"]["kind"] == "dns"
    assert datetime.fromisoformat(before["sources"][0]["observed_at"]) == time + timedelta(seconds=30)
    add_name(db, scope_id, before["review_token"], hostname="alias.test")
    for seconds in (6, 45):
        start = int(time.timestamp()) + seconds
        xml = lifecycle_xml([22], [("tcp", 22, "open")], address=ADDRESS, start=start)
        xml = xml.replace(b"</ports>", b'</ports><hostnames><hostname name="build.dev.test" type="PTR"/></hostnames>')
        process(db, assign(db, observation(db, f"upload:{seconds}", content=xml), capture))
        result = approved_scoped_names(db, scope_id, for_scans=True)[scope_id, ADDRESS]
        assert len(result["_scan_sources"]) == int(seconds == 45)

    from app.scoped_hostnames import ScopedHostnameConflict
    previous = scoped_hostname_history(db)
    assert previous["items"][0]["status"] == "approved"
    raw = json.dumps({"id": SESSION, "node": NODE, "firstPacket": int(time.timestamp() + 90) * 1000,
                      "dns": [{"answers": [{"type": "A", "class": "IN", "name": "other.dev.test",
                                             "ip": ADDRESS, "ttl": 300}]}]}).encode()
    store_hostname_evidence(db.parent / "hostname-evidence", raw, filename="standalone.json",
                            imported_by="tester", arkime_scope=capture)
    with pytest.raises(ScopedHostnameConflict):
        scoped_hostname_history(db, offset=25, expected_revision=previous["revision"])
    assert scoped_hostname_history(db)["items"][0]["status"] == "needs_review"


@pytest.mark.parametrize("lease_first", [False, True])
def test_dns_scan_and_lease_mac_conflict_blocks_review_and_reuse(review_fixture, lease_first):
    from app.evidence_retirement_sources import NMAP_IMPORT
    from app.short_hostname_review import create_short_hostname_review_schema
    from test_foundation_evidence import mac_lifecycle_xml

    db, _, evidence_id, _, (dev, _), time = review_fixture
    with connect_database(db) as connection:
        create_short_hostname_review_schema(connection, db)
    scope_id = dev["network_scope_association"]["scope_id"]
    xml = mac_lifecycle_xml(address=ADDRESS, start=int(time.timestamp()) - 3, mac="00:12:22:33:44:bb")
    xml = xml.replace(b"</ports>", b'</ports><hostnames><hostname name="build.dev.test" type="PTR"/></hostnames>')
    for step in range(2):
        if lease_first == (step == 0):
            lease = retain(db, dev, csv_export(time))
        else:
            scan = observation(db, "upload:scan", content=xml)
            process(db, assign(db, scan, {"scope_id": scope_id}))
        review = review_scoped_hostname(db, evidence_id, 0)
        if step == 0:
            assert review["approve_ready"]
            decide(db, evidence_id, 0, review)
            assert approved_scoped_names(db)
    assert not review["approve_ready"] and review["network_evidence"]["conflicting"]
    assert not approved_scoped_names(db)
    history = scoped_hostname_history(db)["items"][0]
    assert history["status"] == "suspended"
    family, encounter = ((NMAP_IMPORT, scan["observation_id"]) if lease_first
                         else (HOSTNAME_EVIDENCE_UPLOAD, lease["evidence_id"]))
    retire_evidence(db, source_family=family, encounter_id=encounter, actor="admin", reason="Fixture retirement",
                    adapter=adapter_for_source(family, hostname_evidence_dir=db.parent / "hostname-evidence"))
    assert review_scoped_hostname(db, evidence_id, 0)["approve_ready"]
    assert not approved_scoped_names(db)
    saved = scoped_hostname_history(db)["items"][0]
    assert saved["status"] == "suspended" and saved["decision_id"] == history["decision_id"]
    assert encounter in history["network_suspension"]["source_url"]
    assert saved["network_suspension"]["source_url"] is None
    replacement = decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    assert approved_scoped_names(db)[scope_id, ADDRESS]["decision_id"] == replacement["decision_id"]
    old = scoped_hostname_history(db, decision_id=history["decision_id"])["items"][0]
    assert old["status"] == "superseded" and old["network_suspension"] == saved["network_suspension"]


@pytest.mark.parametrize("cause", ["lease", "rule", "association", "archive"])
def test_filtered_inventory_and_decision_pages_restart_on_change(review_fixture, cause, monkeypatch):
    from app.device_collection_authority import init_device_collection_authority_storage
    from app.device_observations import init_device_observation_storage
    from app.evidence_scope_assignments import init_evidence_scope_assignment_storage
    from app.foundation_evidence import FoundationEvidenceConflict
    from test_scoped_hostname_inventory import page

    db, _, evidence, capture, (dev, users), time = review_fixture
    init_evidence_scope_assignment_storage(db)
    init_device_collection_authority_storage(db)
    init_device_observation_storage(db)
    monkeypatch.setattr(main, "DB_PATH", db)
    browser = TestClient(main.app)
    path = "/api/hostnames/scoped-decisions"
    binding = dev["network_scope_association"]
    sid = binding["scope_id"]
    xml = lifecycle_xml([22], [("tcp", 22, "open")], address=ADDRESS, start=int(time.timestamp()) - 3)
    if cause in ("lease", "rule"):
        xml = xml.replace(b"</ports>", b'</ports><hostnames><hostname name="build.dev.test" type="PTR"/></hostnames>')
    else:
        retain(db, dev, csv_export(time))
    process(db, assign(db, observation(db, "upload:saved", content=xml), binding))
    decide(db, evidence, 0, review_scoped_hostname(db, evidence, 0))
    before = page(db, sid, filter="conflict", limit=1)
    assert not before["items"]
    history = browser.get(path).json()
    assert history["items"][0]["status"] == "approved"
    more = {"offset": 25, "revision": history["revision"]}
    assert browser.get(path, params=more).status_code == 200
    if cause == "lease":
        retain(db, dev, csv_export(time, hostname="other.dev.test"))
    elif cause == "rule":
        save_scope_rule(db, suffix="test", scope_id=users["network_scope_association"]["scope_id"],
                        expected_revision=1, actor="admin")
    elif cause == "association":
        change_saved_network_scope_association(
            db, saved_network_id=dev["saved_network_id"], scope_id=capture["scope_id"], actor="admin",
            reason="Change the reviewed network", expected_revision=binding["revision"],
            expected_association_id=binding["association_id"],
        )
    else:
        with connect_database(db) as connection:
            connection.execute("UPDATE saved_networks SET active=0 WHERE saved_network_id=?", (dev["saved_network_id"],))
    with pytest.raises(FoundationEvidenceConflict, match="changed"):
        page(db, sid, filter="conflict", limit=1, offset=1, expected_revision=before["revision"])
    assert page(db, sid, filter="conflict")["items"][0]["selection"]["status"] == "suspended"
    assert browser.get(path, params=more).status_code == 409
    assert browser.get(path).json()["items"][0]["status"] == "suspended"


def test_unnamed_hardware_checks_the_lease_without_proving_a_name(review_fixture):
    from app.evidence_retirement_sources import NMAP_IMPORT
    from app.short_hostname_review import create_short_hostname_review_schema
    from test_foundation_evidence import mac_lifecycle_xml

    db, _, evidence_id, _, (dev, users), time = review_fixture
    with connect_database(db) as connection:
        create_short_hostname_review_schema(connection, db)

    def scan(network, last):
        xml = mac_lifecycle_xml(address=ADDRESS, start=int(time.timestamp()) - 3, mac=f"00:12:22:33:44:{last}")
        item = observation(db, "upload:" + uuid4().hex, content=xml)
        process(db, assign(db, item, network["network_scope_association"]))
        return item["observation_id"]

    scan(dev, "aa")
    scan(users, "cc")
    assert not review_scoped_hostname(db, evidence_id, 0)["approve_ready"]
    retain(db, dev, csv_export(time))
    initial = review_scoped_hostname(db, evidence_id, 0)
    assert initial["approve_ready"] and not initial["supporting"] and initial["required_lease"]
    decide(db, evidence_id, 0, initial)
    conflict = scan(dev, "bb")
    review = review_scoped_hostname(db, evidence_id, 0)
    assert not review["approve_ready"] and not approved_scoped_names(db)
    assert [item["source"]["observation_id"] for item in review["conflicting"]] == [conflict]
    retire_evidence(db, source_family=NMAP_IMPORT, encounter_id=conflict, actor="admin",
                    reason="Fixture retirement", adapter=adapter_for_source(NMAP_IMPORT))
    assert review_scoped_hostname(db, evidence_id, 0)["approve_ready"]
    assert not approved_scoped_names(db)


@pytest.mark.parametrize("hardware_first", [True, False])
def test_separate_scan_hardware_prevents_revival_after_lease_retirement(review_fixture, hardware_first):
    from app.short_hostname_review import create_short_hostname_review_schema
    from test_foundation_evidence import mac_lifecycle_xml

    db, _, evidence_id, _, (dev, _), time = review_fixture
    with connect_database(db) as connection:
        create_short_hostname_review_schema(connection, db)
    start = int(time.timestamp()) - 3
    xml = lifecycle_xml([22], [("tcp", 22, "open")], address=ADDRESS, start=start)
    xml = xml.replace(b"</ports>", b'</ports><hostnames><hostname name="build.dev.test" type="PTR"/></hostnames>')
    process(db, assign(db, observation(db, "upload:named", content=xml), dev["network_scope_association"]))
    for step in range(2):
        if hardware_first == (step == 0):
            xml = mac_lifecycle_xml(address=ADDRESS, start=start, mac="00:12:22:33:44:bb")
            process(db, assign(db, observation(db, "upload:hardware", content=xml), dev["network_scope_association"]))
        else:
            decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    assert approved_scoped_names(db)
    lease = retain(db, dev, csv_export(time))
    assert not approved_scoped_names(db)
    retire_evidence(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=lease["evidence_id"], actor="admin",
                    reason="Fixture retirement", adapter=adapter_for_source(
                        HOSTNAME_EVIDENCE_UPLOAD, hostname_evidence_dir=db.parent / "hostname-evidence"))
    assert review_scoped_hostname(db, evidence_id, 0)["approve_ready"]
    assert not approved_scoped_names(db)
    assert scoped_hostname_history(db)["items"][0]["network_suspension"]["source_url"] is None


def test_shared_ip_can_receive_separate_dhcp_approvals(review_fixture, monkeypatch):
    db, evidence, evidence_id, original_scope, (dev, users), time = review_fixture
    content = csv_export(time)
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "HOSTNAME_EVIDENCE_DIR", evidence)
    browser = TestClient(main.app)
    response = browser.post("/api/hostnames/network-evidence", files={"file": ("retained.csv", content)}, data={
        "saved_network_id": dev["saved_network_id"], "association_id": dev["network_scope_association"]["association_id"],
        "cidr": dev["cidr"], "reviewed": "true",
    })
    assert response.status_code == 201, response.text
    assert browser.get(response.json()["evidence_url"]).content == content
    assert response.json()["evidence_id"] == retain(db, dev, content)["evidence_id"]
    retain(db, users, csv_export(time, authority="dhcp-users", segment="users-vlan42", hostname="desktop.users.mil",
                                 mac="00:45:22:33:44:bb"))
    for index in (0, 1):
        review = review_scoped_hostname(db, evidence_id, index)
        assert review["answer"]["capture_scope"]["scope_id"] == original_scope["scope_id"]
        assert review["answer"]["parent_session_url"]
        assert review["approve_ready"] and not review["supporting"]
        assert review["required_lease"]["ordinal"] == 2
        decide(db, evidence_id, index, review)
    assert {name["hostname"] for name in approved_scoped_names(db).values()} == {"build.dev.test", "desktop.users.mil"}
    assert all(item["network_evidence"]["supporting"] for item in scoped_hostname_history(db)["items"])


@pytest.mark.parametrize("row", [
    {"valid_from": ""}, {"valid_from": "2020-01-01T00:00:00"}, {"hostname": "build"},
    {"state": "expired"}, {"clock_basis": "unknown"}, {"mac": "00:00:00:00:00:00"},
    {"mac": "01:02:03:04:05:06"}, {"mac": "00:busted"},
    {"source": "arp", "hostname": "", "state": "local"},
])
def test_uncertain_rows_never_supply_required_lease(review_fixture, row):
    db, _, evidence_id, _, (dev, _), time = review_fixture
    retain(db, dev, csv_export(time, **row))
    result = review_scoped_hostname(db, evidence_id, 0)
    assert not result["approve_ready"]
    assert result["network_evidence"]["uncertain"]


def test_later_arp_conflict_suspends_and_retiring_optional_arp_restores(review_fixture):
    db, evidence, evidence_id, _, (dev, _), time = review_fixture
    dhcp = retain(db, dev, csv_export(time))
    arp_args = {"source": "arp", "authority": "switch-dev-vlan17", "hostname": ""}
    retain(db, dev, csv_export(time, **arp_args, state="proxy", mac="00:aa:bb:cc:dd:ee"))
    agreeing = retain(db, dev, csv_export(time, **arp_args, state="local"))
    review = review_scoped_hostname(db, evidence_id, 0)
    assert review["approve_ready"] and review["network_evidence"]["corroborating"]
    request_id = uuid4().hex
    with ThreadPoolExecutor() as pool:
        decisions = list(pool.map(lambda _: decide(db, evidence_id, 0, review, request_id=request_id), range(2)))
    assert decisions[0] == decisions[1]

    def retire(item):
        adapter = adapter_for_source(HOSTNAME_EVIDENCE_UPLOAD, hostname_evidence_dir=evidence)
        retire_evidence(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=item["evidence_id"],
                        actor="admin", reason="Reviewed retirement", adapter=adapter)

    retire(agreeing)
    assert approved_scoped_names(db)
    retain(db, dev, csv_export(time, **arp_args, segment="different-local-segment", state="local",
                                mac="00:aa:bb:cc:dd:ee"))
    assert approved_scoped_names(db)
    conflicting = retain(db, dev, csv_export(time, **arp_args, state="local", mac="00:aa:bb:cc:dd:ee"))
    assert not approved_scoped_names(db)
    assert scoped_hostname_history(db)["items"][0]["status"] == "suspended"
    assert not review_scoped_hostname(db, evidence_id, 0)["approve_ready"]
    with pytest.raises(ScopedHostnameConflict, match="review changed"):
        decide(db, evidence_id, 0, review)
    retire(conflicting)
    assert not approved_scoped_names(db)
    suspended = scoped_hostname_history(db)["items"][0]
    assert suspended["network_suspension"]["reason"] and suspended["network_suspension"]["source_url"] is None
    decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    assert approved_scoped_names(db)
    retire(dhcp)
    assert not approved_scoped_names(db)
    assert hostname_evidence_file(evidence, dhcp["evidence_id"], db_path=db) is None
    history = scoped_hostname_history(db, decision_id=decisions[0]["decision_id"])["items"][0]
    assert history["network_evidence"]["supporting"][0]["source_url"] is None
    assert history["network_evidence"]["corroborating"][0]["source_url"] is None
    unavailable = review_scoped_hostname(db, evidence_id, 0)["network_evidence"]["uncertain"]
    for export in (dhcp, agreeing, conflicting):
        row = next(item for item in unavailable if item["evidence_id"] == export["evidence_id"])
        assert not row["source_url"] and not row.get("source_line_url")


def test_sequential_reuse_is_visible_and_overlapping_lease_holds_review(review_fixture):
    db, _, evidence_id, _, (dev, users), time = review_fixture
    content = csv_export(time)
    retain(db, dev, content)
    with pytest.raises(ScopedHostnameConflict, match="different reviewed"):
        retain(db, users, content)
    with pytest.raises(ScopedHostnameConflict, match="different reviewed"):
        retain(db, users, csv_export(time, authority="DHCP-Development", segment="DEV-VLAN17"))
    with pytest.raises(ScopedHostnameConflict, match="changed"):
        retain(db, dev, content, expected_association_id="stale")
    past = {"valid_from": (time - timedelta(days=1)).isoformat(), "valid_until": time.isoformat()}
    retain(db, dev, csv_export(time, hostname="previous.dev.test", **past))
    review = review_scoped_hostname(db, evidence_id, 0)
    assert review["approve_ready"] and review["network_evidence"]["uncertain"]
    retain(db, dev, csv_export(time, hostname="previous.dev.test"))
    assert not review_scoped_hostname(db, evidence_id, 0)["approve_ready"]


def test_leased_approval_suspends_when_original_changes(review_fixture):
    db, evidence, evidence_id, _, (dev, _), time = review_fixture
    upload = retain(db, dev, csv_export(time))
    decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    file, _ = hostname_evidence_file(evidence, upload["evidence_id"], db_path=db)
    raw = file.read_bytes()
    file.write_bytes(raw.replace(b"00:12", b"00:42"))
    assert not approved_scoped_names(db)
    assert scoped_hostname_history(db)["items"][0]["status"] == "suspended"
    manifest_path = file.parent / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["network_evidence"]["source_sha256"] = sha256(file.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest))
    assert hostname_evidence_file(evidence, upload["evidence_id"], db_path=db) is None


def test_history_limit_never_blocks_clean_lease(review_fixture):
    db, _, evidence_id, _, (dev, _), time = review_fixture
    retain(db, dev, csv_export(time))
    decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    header, row = csv_export(time, valid_from=(time - timedelta(days=1)).isoformat(),
                             valid_until=time.isoformat()).splitlines(keepends=True)
    retain(db, dev, header + row * 102)
    review = review_scoped_hostname(db, evidence_id, 0)
    assert review["approve_ready"] and not review["network_evidence"]["overflow"]
    assert review["network_evidence"]["context_more"] and approved_scoped_names(db)


def test_confirming_dhcp_can_reveal_conflict_in_earlier_arp(review_fixture):
    db, evidence, evidence_id, _, (dev, _), time = review_fixture
    destination = dev["network_scope_association"]["scope"]
    xml = lifecycle_xml([22], [("tcp", 22, "open")], address=ADDRESS, start=int(time.timestamp()) - 3)
    xml = xml.replace(b"</ports>", b'</ports><hostnames><hostname name="build.dev.test" type="PTR"/></hostnames>')
    process(db, assign(db, observation(db, "upload:same-scoped-name", content=xml), destination))
    arp = retain(db, dev, csv_export(time, source="arp", authority="switch", hostname="",
                                     state="local", mac="00:aa:bb:cc:dd:ee"))
    decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    assert approved_scoped_names(db)
    retain(db, dev, csv_export(time))
    history = scoped_hostname_history(db)["items"][0]
    assert history["status"] == "suspended"
    assert history["network_suspension"]["source_url"] == arp["evidence_url"]
    retire_evidence(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=arp["evidence_id"], actor="admin",
                    reason="Corrected ARP source",
                    adapter=adapter_for_source(HOSTNAME_EVIDENCE_UPLOAD, hostname_evidence_dir=evidence))
    assert review_scoped_hostname(db, evidence_id, 0)["approve_ready"]
    assert not approved_scoped_names(db)


def test_required_lease_suspends_on_saved_network_reassignment(review_fixture):
    db, _, evidence_id, _, (dev, _), time = review_fixture
    retain(db, dev, csv_export(time))
    decide(db, evidence_id, 0, review_scoped_hostname(db, evidence_id, 0))
    association = dev["network_scope_association"]
    change_saved_network_scope_association(
        db, dev["saved_network_id"], scope_id=scope(db, "Other reviewed scope")["scope_id"],
        expected_association_id=association["association_id"], expected_revision=association["revision"],
        actor="admin", reason="Reviewed segment moved",
    )
    review = review_scoped_hostname(db, evidence_id, 0)
    assert not review["approve_ready"]
    assert any("no longer current" in row["issue"] for row in review["network_evidence"]["uncertain"])
    assert not approved_scoped_names(db)


def test_import_error_rolls_back_original_and_index(review_fixture, monkeypatch):
    db, evidence, _, _, (dev, _), time = review_fixture
    before = set(evidence.iterdir())

    def interrupted(*args):
        raise RuntimeError("Interrupt after writing the original")

    with monkeypatch.context() as patch:
        patch.setattr(hostname_network_evidence, "_record_conflict_suspensions", interrupted)
        with pytest.raises(RuntimeError, match="Interrupt after writing the original"):
            retain(db, dev, csv_export(time))
    assert set(evidence.iterdir()) == before
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM hostname_network_exports").fetchone()[0] == 0
    retained = retain(db, dev, csv_export(time))
    assert hostname_evidence_file(evidence, retained["evidence_id"], db_path=db)
    orphan = store_hostname_evidence(evidence, csv_export(time), filename="orphan.csv", imported_by="admin",
                                     network_evidence={"source": "dhcp"})
    with connect_database(db, read_only=True) as connection:
        rows = {row[0]: row for row in _hostname_catalog(evidence, connection)}
    assert orphan["evidence_id"] not in rows
    _, _, _, _, scope_id, label, file_keys = rows[retained["evidence_id"]]
    assert scope_id == dev["network_scope_association"]["scope"]["scope_id"]
    assert label == "Reviewed DHCP export"
    assert json.loads(file_keys) == ["csv"]
    manifest_path = evidence / retained["evidence_id"] / "manifest.json"
    edited = json.loads(manifest_path.read_bytes())
    del edited["network_evidence"]
    manifest_path.write_text(json.dumps(edited))
    with connect_database(db, read_only=True) as connection:
        assert retained["evidence_id"] not in {row[0] for row in _hostname_catalog(evidence, connection)}


def test_version_13_additive_migration_restarts_without_data_loss(tmp_path, monkeypatch):
    db = _source_v8(tmp_path)
    for version in (9, 10, 11, 12):
        attempt = schema.begin_schema_migration(db)
        assert attempt.target_schema_version == version
        schema.complete_schema_migration(db, attempt)
    scope(db, "Pre-existing scope")
    attempt = schema.begin_schema_migration(db)
    assert attempt.target_schema_version == 13

    def interrupt(connection):
        create_hostname_network_schema(connection)
        raise RuntimeError("Interrupted")

    with monkeypatch.context() as patch:
        patch.setattr("app.hostname_network_evidence.create_hostname_network_schema", interrupt)
        with pytest.raises(RuntimeError, match="Interrupted") as failure:
            schema.complete_schema_migration(db, attempt)
    schema.fail_schema_migration(db, attempt, failure.value)
    retry = schema.begin_schema_migration(db)
    assert retry.attempt == 2
    schema.complete_schema_migration(db, retry)
    successor = schema.begin_schema_migration(db)
    assert successor.target_schema_version == 14
    schema.complete_schema_migration(db, successor)
    successor = schema.begin_schema_migration(db)
    assert successor.target_schema_version == 15
    schema.complete_schema_migration(db, successor)
    snapshot_migration = schema.begin_schema_migration(db)
    assert snapshot_migration.target_schema_version == 16
    schema.complete_schema_migration(db, snapshot_migration)
    access_migration = schema.begin_schema_migration(db)
    assert access_migration.target_schema_version == 17
    schema.complete_schema_migration(db, access_migration)
    roles = schema.begin_schema_migration(db)
    assert roles.target_schema_version == 18
    schema.complete_schema_migration(db, roles)
    limits = schema.begin_schema_migration(db)
    assert limits.target_schema_version == 19
    schema.complete_schema_migration(db, limits)
    assert schema.begin_schema_migration(db) is None
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT label FROM network_scopes").fetchone()[0] == "Pre-existing scope"


@pytest.mark.parametrize("starting_version", [9, 11, 13])
def test_real_startup_finishes_staged_schema_upgrades(tmp_path, starting_version):
    legacy = _source_v8(tmp_path)
    for version in range(9, starting_version + 1):
        step = schema.begin_schema_migration(legacy)
        assert step.target_schema_version == version
        schema.complete_schema_migration(legacy, step)
    retained = scope(legacy, "Retained historical scope")["scope_id"]
    with sqlite3.connect(legacy) as source, sqlite3.connect(tmp_path / "analyzer.db") as target:
        source.backup(target)

    startup_check = """
import sqlite3
import sys
from fastapi.testclient import TestClient
from app.main import DB_PATH, app
from app.schema_compatibility import WRITABLE_SCHEMA_VERSION

with TestClient(app) as client, sqlite3.connect(DB_PATH) as db:
    assert client.get('/health/readiness').json()['healthy']
    version = db.execute('SELECT schema_version FROM nct_schema_state').fetchone()[0]
    assert version == WRITABLE_SCHEMA_VERSION, (version, WRITABLE_SCHEMA_VERSION)
    assert db.execute('SELECT label FROM network_scopes WHERE scope_id=?', (sys.argv[1],)).fetchone()[0] == 'Retained historical scope'
"""
    env = os.environ | {
        "ANALYZER_DATA_DIR": str(tmp_path), "NCT_AUTH_MODE": "disabled",
        "NCT_ACTIVE_COLLECTION_MODE": "disabled", "NCT_ARKIME_API_ENABLED": "0",
        "NCT_RETIREMENT_GUARD_MODE": "disabled",
    }
    for _ in range(2):
        result = subprocess.run(
            [sys.executable, "-c", startup_check, retained],
            cwd=Path(__file__).resolve().parents[1], env=env, capture_output=True, text=True, timeout=45,
        )
        assert result.returncode == 0, result.stderr
