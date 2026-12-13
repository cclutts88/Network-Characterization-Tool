import json

from fastapi.testclient import TestClient
import pytest

from app.arkime_evidence import (
    ArkimeEvidenceConflict, ArkimeEvidenceError, get_arkime_import, import_arkime_sessions_json,
)
from app.database import connect_database
from app.evidence_retirement import init_evidence_retirement_storage, retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, adapter_for_source
from app.network_scopes import create_network_scope
from app.passive_inventory import passive_inventory


def _window(db, scope, sensor, pairs):
    rows = [{
        "id": "repeated-id", "node": sensor,
        "firstPacket": 1893456000 + index, "lastPacket": 1893456030 + index,
        "source.ip": src, "destination.ip": dst,
    } for index, (src, dst) in enumerate(pairs)]
    return import_arkime_sessions_json(
        db, content=json.dumps({"data": rows}).encode(),
        original_filename="example.json", media_type="application/json",
        scope_id=scope, operator_sensor=sensor, actor="analyst",
        query_start="2030-01-01T00:00:00Z", query_end="2030-01-01T02:00:00Z",
        capture_coverage="unknown", operator_export_assessment="partial",
        bounding_mode="both", query_expression="",
    )


@pytest.fixture
def saved(tmp_path):
    db = tmp_path / "passive.db"
    init_evidence_retirement_storage(db)
    lab, other = [create_network_scope(db, label=label, created_by="admin")["scope_id"]
                  for label in ("Lab", "Other")]
    a, b = "192.0.2.1", "2001:db8::1"
    first = _window(db, lab, "A", [(a, b), (a, a)])
    _window(db, lab, "B", [(b, a)])
    _window(db, other, "C", [(a, "192.0.2.10")])
    return db, lab, other, first["import_id"]


def test_combined_addresses_and_window_evidence(saved):
    db, lab, other, first = saved
    assert [s["windows"] for s in passive_inventory(db)["scopes"]] == [2, 1]
    result = passive_inventory(db, scope_id=lab, limit=1)
    assert result["pagination"] == {"total": 2, "offset": 0, "limit": 1, "has_more": True}
    assert (result["window_count"], result["sensor_count"], result["record_count"]) == (2, 2, 3)
    item, = result["items"]
    assert item["address"] == "192.0.2.1" and item["windows"] == 2
    args = dict(scope_id=lab, revision=result["revision"])
    assert passive_inventory(db, **args, limit=1, offset=1)["items"][0]["address"] == "2001:db8::1"
    assert passive_inventory(db, **args, search="=2001:0DB8::1")["pagination"]["total"] == 1
    assert passive_inventory(db, **args, search="192.0.2.10")["items"] == []
    with pytest.raises(ArkimeEvidenceConflict):
        passive_inventory(db, scope_id=other, revision=result["revision"])
    detail = passive_inventory(db, **args, address=item["address"], limit=1)
    assert detail["pagination"]["total"] == 2
    window, = detail["items"]
    assert window["import_id"] == first and window["records"] == 2
    assert window["operator_sensor"] == "A" and window["capture_coverage"] == "unknown"
    sessions = get_arkime_import(db, first)["sessions"]
    assert window["first_receipt"] == sessions[0]["receipt_id"]
    assert window["last_receipt"] == sessions[1]["receipt_id"]
    next_page = passive_inventory(db, **args, address=item["address"], limit=1, offset=1)
    assert next_page["items"][0]["operator_sensor"] == "B"
    assert "services" not in item and "host_key" not in item


def test_retirement_and_new_import_invalidate_only_the_affected_scope(saved):
    db, lab, other, first = saved
    rev = passive_inventory(db, scope_id=lab)["revision"]
    _window(db, other, "D", [])
    assert passive_inventory(db, scope_id=lab, revision=rev)["revision"] == rev
    retire_evidence(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=first, actor="admin",
                    reason="Training", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
    with pytest.raises(ArkimeEvidenceConflict):
        passive_inventory(db, scope_id=lab, address="192.0.2.1", revision=rev)
    page = passive_inventory(db, scope_id=lab)
    assert page["record_count"] == 1 and page["window_count"] == 1
    _window(db, lab, "New sensor", [])
    with pytest.raises(ArkimeEvidenceConflict):
        passive_inventory(db, scope_id=lab, revision=page["revision"], offset=1)


def test_limits_never_return_a_partial_scope(saved, monkeypatch):
    db, lab, _, _ = saved
    with pytest.raises(ArkimeEvidenceError, match="page"):
        passive_inventory(db, scope_id=lab, offset=10**30)
    monkeypatch.setattr("app.passive_inventory.MAX_SCOPE_CHOICES", 1)
    with pytest.raises(ArkimeEvidenceError, match="scopes"):
        passive_inventory(db)
    monkeypatch.setattr("app.passive_inventory.MAX_HISTORY_RECEIPTS", 2)
    with pytest.raises(ArkimeEvidenceError, match="limit"):
        passive_inventory(db, scope_id=lab)


def test_api_never_builds_active_inventory_or_writes_rows(saved, monkeypatch):
    import app.main as main
    db, lab, _, _ = saved
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "_latest_network_evidence", lambda: pytest.fail("active inventory"))
    url = "/api/analysis/passive-inventory"
    with TestClient(main.app) as client, connect_database(db, read_only=True) as reader:
        version = reader.execute("PRAGMA data_version").fetchone()[0]
        assert client.get(url).json()["read_only"]
        result = client.get(url, params={"scope_id": lab}).json()
        assert result["pagination"]["total"] == 2
        assert client.get(url, params={"scope_id": lab, "offset": 1}).status_code == 409
        assert client.get(url, params={"scope_id": lab, "search": "=bad"}).status_code == 422
        assert client.get(url, params={"scope_id": "missing"}).status_code == 404
        assert reader.execute("PRAGMA data_version").fetchone()[0] == version
