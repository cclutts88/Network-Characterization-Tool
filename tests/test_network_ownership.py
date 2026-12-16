"""Ownership uses current scope context without rewriting retained evidence."""
import json
import sqlite3

from fastapi.testclient import TestClient
import pytest

from app.database import connect_database
from app.mission_environment import (
    get_mission_environment, init_mission_environment_storage, network_ownership_history,
    record_network_ownership,
)
from app.network_ownership import Ownership, annotate_map_ownership, review_network
from app.network_scopes import create_network_scope


@pytest.fixture
def lab(tmp_path):
    db = tmp_path / "review.db"
    init_mission_environment_storage(db)
    scope, other = [create_network_scope(db, label=name, created_by="admin")["scope_id"]
                    for name in ("Lab", "Other")]
    return db, scope, other


@pytest.mark.parametrize("bad", ["192.0.2.5", "10.1.0.4/8", "0.0.0.0/0", "::/0", "fe80::%eth0/64", "foo"])
def test_cidr_must_be_an_explicit_specific_network(bad):
    with pytest.raises(ValueError):
        review_network(bad)


def test_review_routes_and_history(lab, monkeypatch):
    import app.main as main

    db, scope, other = lab
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    api = "/api/mission-environment/network-ownership"
    key = dict(scope_id=scope, network="2001:0DB8::/64")
    body = dict(**key, reason="Confirmed by partner", expected_version=0, classification="internal")
    with TestClient(main.app) as client:
        before = client.get("/api/mission-environment").json()
        for bad in [dict(classification="likely_internal"), dict(classification="automatic"),
                    dict(reason="   "), dict(expected_version=True), dict(actor="spoofed"),
                    dict(reason="password=example")]:
            assert client.post(api, json={**body, **bad}).status_code == 422
        result = client.post(api, json=body).json()
        assert result["network"] == "2001:db8::/64" and result["version"] == 1 and result["actor"]
        assert client.post(api, json=body).status_code == 409
        assert client.post(api, json={**body, "classification": "external", "expected_version": 1}).status_code == 200
        assert client.get(api, params={**key, "scope_id": other}).json() == []
        assert [r["version"] for r in client.get(api, params=key).json()] == [2, 1]
        after = client.get("/api/mission-environment").json()
        assert after["scopes"] == before["scopes"]
        assert after["ownership_reviews"][0]["classification"] == "external"
        with connect_database(db) as conn:
            conn.execute("UPDATE network_scopes SET active=0 WHERE scope_id=?", (scope,))
        assert client.post(api, json={**body, "expected_version": 2}).status_code == 409


def test_subnet_exceptions_and_map_addresses(lab):
    from app.saved_networks import SavedNetworkCreate, create_saved_network
    from app.saved_network_scope_associations import change_saved_network_scope_association

    db, scope, other = lab
    net = create_saved_network(SavedNetworkCreate(name="Local", cidr="10.0.0.0/24", created_by="admin"), db)
    change_saved_network_scope_association(db, net["saved_network_id"], scope_id=scope, expected_revision=None,
                                          expected_association_id=None, actor="admin", reason="Example")
    assert get_mission_environment(db)["observed_networks"][0]["ownership"]["classification"] == "unknown"
    def review(network, classification, version=0):
        record_network_ownership(db, scope_id=scope, network=network, classification=classification,
                                 expected_version=version, actor="admin", reason="Private review")

    review("10.0.0.0/8", "internal")
    review("10.0.0.0/25", "external")
    review("10.0.0.1/32", "unknown")
    row, = get_mission_environment(db)["observed_networks"]
    assert row["ownership"] == dict(classification="internal", basis="reviewed", network="10.0.0.0/8", exceptions=True)
    def graph():
        return annotate_map_ownership(db, {"nodes": [
            dict(scope_id=scope, network="10.0.0.0/24"),
            dict(scope_id=scope, addresses=["10.0.0.1", "10.0.0.2/25", "10.0.0.180"]),
            dict(scope_id=other, ip="10.0.0.2"),
            dict(scope_id=scope, ip="10.0.0.2", capture_scope_ids=[other]),
        ]})["nodes"]

    subnet, device, outside, ambiguous = graph()
    assert "Private review" not in json.dumps(graph())
    assert subnet["ownership"] == row["ownership"]
    assert "ownership" not in device and "ownership" not in ambiguous
    assert [v["classification"] for v in device["address_ownership"].values()] == ["unknown", "external", "internal"]
    assert outside["ownership"]["classification"] == "unknown"
    review("10.0.0.1/32", "automatic", 1)
    assert graph()[1]["address_ownership"]["10.0.0.1"]["classification"] == "external"
    assert len(network_ownership_history(db, scope, "10.0.0.1/32")) == 2


def test_configuration_hints_require_current_supported_private_interfaces():
    with sqlite3.connect(":memory:") as db:
        db.row_factory = sqlite3.Row
        db.executescript("""
        CREATE TABLE device_interface_assessments(assessment_id,assignment_id,scope_id,run_id,authority_revision,
                                                  recorded_at,configuration_filename);
        INSERT INTO device_interface_assessments VALUES (1,1,'lab','run',1,'today','device.txt');
        CREATE TABLE device_interface_receipts(assessment_id,interface_name,address,prefix_length,source_line_number,
                                              receipt_id,routing_context,routing_context_status);
        INSERT INTO device_interface_receipts VALUES (1,'lan','10.0.0.1',24,1,1,NULL,'default'),
            (1,'WAN','10.0.1.1',24,2,2,NULL,'default'),(1,'lan','192.0.2.1',24,3,3,NULL,'default'),
            (1,'lan','fd01::1',64,4,4,NULL,'default'),(1,'lan','10.0.2.1',24,5,5,NULL,'unresolved');
        CREATE TABLE device_scope_assignments(assignment_id,scope_id,run_id,authority_revision,supersedes_assignment_id);
        INSERT INTO device_scope_assignments VALUES(1,'lab','run',1,NULL);
        CREATE TABLE device_collection_authority(run_id,revision,state);
        INSERT INTO device_collection_authority VALUES('run',1,'active');
        CREATE TABLE evidence_retirement_events(source_family,encounter_id,sealed);
        """)
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master")}
        index = Ownership(db, "lab", tables)
        for ip in ("10.0.0.4", "fd01::4"):
            assert index.resolve(ip)["classification"] == "likely_internal"
        for ip in ("10.0.1.4", "10.0.2.4", "10.0.3.4", "192.0.2.1"):
            assert index.resolve(ip)["classification"] == "unknown"
        assert Ownership(db, "other", tables).resolve("10.0.0.4")["classification"] == "unknown"
        db.execute("INSERT INTO device_interface_receipts VALUES (1,'outside','10.0.0.128',25,6,6,NULL,'default')")
        assert Ownership(db, "lab", tables).resolve("10.0.0.4")["classification"] == "unknown"
        db.execute("INSERT INTO device_scope_assignments VALUES(2,'other','run',1,1)")
        assert Ownership(db, "lab", tables).resolve("fd01::4")["classification"] == "unknown"
