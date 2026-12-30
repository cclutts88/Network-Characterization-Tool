"""One analysis selection can never act as a collection decision."""

from app.network_inventory import page_network_inventory, filtered_network_inventory_endpoints
from app.collection_safety_setup import require_collection_safety_ready, CollectionSafetySetupIncomplete
from app.how_nct_works_ui import how_nct_works_page
import pytest


def test_scope_navigation_never_changes_setup(tmp_path, monkeypatch):
    from test_collection_safety_setup import client_for, reviewed_setup
    import app.main as main

    with client_for(tmp_path, monkeypatch) as client:
        scope = reviewed_setup(client, label="Range")
        other = client.post("/api/network-scopes", json={"label": "Development"}).json()
        changed = client.post("/api/safety/no-strike", json={
            "entries": ["192.0.2.20"], "changed_by": "analyst.one"
        }).json()
        assert client.post("/api/collection-safety-setup/reviews", json={
            "scope_id": scope["scope_id"], "expected_scope_version": scope["version"],
            "expected_no_strike_revision": changed["revision"], "empty_no_strike_reviewed": False,
            "reason": "Protected management address",
        }).status_code == 201
        before = client.get("/api/collection-safety-setup").json()
        for path, key in (("analysis","inventoryScope"), ("network-map","mapScope"),
                          ("hunting","huntScope"), ("arkime","filterScope")):
            response = client.get("/"+path, params={key: other["scope_id"]})
            assert response.status_code == 200
            assert "globalThis.NCTViewing=" in response.text
            assert '"active": "'+scope["scope_id"]+'"' in response.text
            assert "Protected management address" not in response.text
            assert "192.0.2.20" not in response.text
            assert "no-store" in response.headers["cache-control"]
        assert client.get("/api/collection-safety-setup").json() == before
        with pytest.raises(CollectionSafetySetupIncomplete):
            require_collection_safety_ready(main.DB_PATH, expected_scope_id=other["scope_id"])


def test_overlapping_inventory_and_unassigned():
    from test_network_inventory import _model
    model = _model(3)
    for n, scope in enumerate(("lab", "dev", None)):
        model["hosts"][n].update(ip="192.0.2.1", scope_id=scope,scope_label=scope)
    for n, scope in enumerate(("lab", "dev", "unresolved")):
        page = page_network_inventory(model, scope=scope, limit=25)
        assert page["unassigned_host_count"] == 1
        assert page["hosts"] == [model["hosts"][n]]
        assert page["findings"] == [model["findings"][n]]
    assert len(filtered_network_inventory_endpoints(model)) == 3


def test_viewing_scope_guide():
    html = how_nct_works_page().body.decode()
    for phrase in ("Viewing scope selector", "Separate tabs", "Unassigned",
                   "Global No-Strike", "repeated IP", "Full Hunt JSON",
                   "Upload scope.", "grants no collection rights"):
        assert phrase in html
