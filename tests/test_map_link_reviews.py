from copy import deepcopy

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def links(tmp_path, monkeypatch):
    from app import main, network_map, poc, map_link_reviews

    path = tmp_path / "map.db"
    for mod in (main, network_map, poc):
        monkeypatch.setattr(mod, "DB_PATH", path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(map_link_reviews, "auth_enabled", lambda: False)
    graph = {"nodes": [], "edges": [], "warnings": []}
    monkeypatch.setattr(network_map, "build_topology", lambda: deepcopy(graph))
    with TestClient(main.app) as client:
        for label in ("Range", "Other"):
            scope = client.post("/api/network-scopes", json={"label": label}).json()["scope_id"]
            edge = dict(relation="transit_segment", network="192.0.2.0/30", confidence="inferred")
            for i, side in enumerate(("source", "target"), 1):
                device = f"{label}-{i}"
                port = f"port-{device}"
                graph["nodes"].extend([
                    dict(id=device, scope_id=scope, kind="device", label=device),
                    dict(id=port, scope_id=scope, collection_scope_id=scope,
                         kind="interface", device_id=device, interface=f"eth{i}"),
                ])
                edge[side] = device
                edge[side+"_interface_id"] = port
                edge[side+"_interface_address"] = f"192.0.2.{i}"
            graph["edges"].append(edge)
        yield client, graph


URL = "/api/network-map/link-reviews"


def get_map(client):
    response = client.get("/api/network-map")
    assert response.status_code == 200, response.text
    return response.json()["edges"]


def payload(review):
    return {k: review[k] for k in ("link_key", "fingerprint", "revision")} | {
        "decision": "confirmed", "medium": "virtual", "basis": "Partner record", "notes": "Private detail"
    }


def test_link_lifecycle_preserves_evidence_and_history(links):
    client, graph = links
    data = payload(get_map(client)[0]["link_review"])
    history = lambda: client.get(URL, params={"link_key": data["link_key"]}).json()
    submit = lambda **options: client.post(URL, json=data | options)
    assert submit(preview=True).json()["preview"] is True
    assert history() == []
    assert submit(actor="admin").status_code == 422
    assert submit(basis="  ").status_code == 422
    assert submit(medium=None).status_code == 422
    assert submit(decision="revoked", medium=None).status_code == 409
    assert client.post(URL, json=data, headers={"origin": "https://other.invalid"}).status_code == 403
    assert submit().status_code == 200
    assert submit().status_code == 409
    graph["edges"][0]["id"] = "renumbered"
    one, other = get_map(client)
    assert one["confidence"] == "inferred"
    assert one["link_review"]["state"] == "confirmed"
    assert one["link_review"]["medium"] == "virtual"
    assert other["link_review"]["state"] == "inferred"
    assert "Private detail" not in str(one) and "Partner record" not in str(one)
    assert submit(revision=1, decision="disputed", medium=None).status_code == 200
    assert get_map(client)[0]["link_review"]["state"] == "disputed"
    assert submit(revision=2, decision="revoked", medium=None).status_code == 200
    assert get_map(client)[0]["link_review"]["state"] == "inferred"
    assert [h["decision"] for h in history()] == ["revoked", "disputed", "confirmed"]
    assert all(h["actor"] == "local-operator" and h["recorded_at"] and len(h["ends"]) == 2 for h in history())


def test_changed_interface_or_neighbor_suspends_and_stale_form_is_rejected(links):
    client, graph = links
    data = payload(get_map(client)[0]["link_review"])
    assert client.post(URL, json=dict(data, medium="physical")).status_code == 200
    changed = graph["nodes"][1]
    changed["interface"] = "different"
    result = get_map(client)[0]["link_review"]
    assert result["state"] == "needs_review"
    assert client.post(URL, json=dict(data, revision=1)).status_code == 409
    assert client.post(URL, json=payload(result)).status_code == 200
    graph["edges"].append(dict(source=changed["id"], target="other", relation="topology_neighbor",
                                connection_observations=[{"source_interface": "different"}]))
    assert get_map(client)[0]["link_review"]["state"] == "needs_review"
    changed["collection_scope_id"] = "another"
    assert "link_review" not in get_map(client)[0]
    assert client.post(URL, json=payload(result)).status_code == 409


def test_intervening_commit_rejects_stale_transit_review(links, monkeypatch):
    from app import main, network_map
    from app.database import connect_database

    client, graph = links
    data = payload(get_map(client)[0]["link_review"])

    def build_during_change():
        old = deepcopy(graph)
        with connect_database(main.DB_PATH) as db:
            db.execute("UPDATE network_scopes SET version=version+1")
            db.commit()
        return old

    monkeypatch.setattr(network_map, "build_topology", build_during_change)
    assert client.post(URL, json=data).status_code == 409
    assert client.get(URL, params={"link_key": data["link_key"]}).json() == []


def test_link_auth_and_ambiguous_targets(links, monkeypatch):
    from app import map_link_reviews as reviews

    client, graph = links
    data = payload(get_map(client)[0]["link_review"])
    monkeypatch.setattr(reviews, "auth_enabled", lambda: True)
    for user in [None, {"username": "local-operator", "role": "viewer"}, {"username": "other", "role": "admin"}]:
        monkeypatch.setattr(reviews, "session_identity", lambda *args, **kwargs: user)
        assert client.post(URL, json=data).status_code == 403
    graph["edges"].append(deepcopy(graph["edges"][0]))
    assert "link_review" not in get_map(client)[0]
    assert client.post(URL, json=data).status_code == 409
