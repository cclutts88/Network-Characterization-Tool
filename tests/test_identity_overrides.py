from __future__ import annotations

from fastapi.testclient import TestClient

from app.identity_overrides import (
    apply_analysis_os_overrides,
    delete_os_override,
    inference_review_history,
    list_os_overrides,
    os_override_history,
    set_os_override,
    set_inference_review,
)
from app.main import app
from app.os_inference import authoritative_os, infer_os_identity


def test_override_preserves_scanner_os_and_becomes_authoritative(tmp_path):
    db_path = tmp_path / "analyzer.db"
    saved = set_os_override(
        db_path,
        ip="10.0.0.20",
        mac="00-11-22-33-44-55",
        os_name="Windows Server 2022",
        analyst="Casey",
        reason="Confirmed in the virtualization console",
        scanner_os="Linux 5.x",
    )
    analysis = {
        "hosts": [{
            "ip": "10.0.0.20",
            "mac": "00:11:22:33:44:55",
            "os": "Linux 5.x",
            "ports": [{"port": 445, "protocol": "tcp", "service": "microsoft-ds"}],
        }]
    }

    apply_analysis_os_overrides(analysis, db_path)
    host = analysis["hosts"][0]

    assert saved["identity_key"] == "mac:00:11:22:33:44:55"
    assert host["scanner_os"] == "Linux 5.x"
    assert host["effective_os"] == "Windows Server 2022"
    assert host["os"] == "Linux 5.x"
    assert host["os_disagreement"] is True
    assert authoritative_os(host) == "Windows Server 2022"
    assert infer_os_identity(host) is None


def test_override_can_follow_an_ip_when_no_mac_is_known(tmp_path):
    db_path = tmp_path / "analyzer.db"
    set_os_override(
        db_path,
        ip="10.0.0.21",
        os_name="Ubuntu 24.04",
        analyst="Jordan",
        reason="Authenticated console observation",
    )
    analysis = {"hosts": [{"ip": "10.0.0.21", "os": "", "ports": []}]}

    apply_analysis_os_overrides(analysis, db_path)

    assert analysis["hosts"][0]["effective_os"] == "Ubuntu 24.04"
    assert analysis["hosts"][0]["os_disagreement"] is False


def test_update_and_delete_are_retained_in_audit_history(tmp_path):
    db_path = tmp_path / "analyzer.db"
    first = set_os_override(
        db_path,
        ip="10.0.0.22",
        os_name="Windows 10",
        analyst="Morgan",
        reason="Operator confirmed",
    )
    latest = set_os_override(
        db_path,
        ip="10.0.0.22",
        expected_revision=first["revision"],
        os_name="Windows 11",
        analyst="Morgan",
        reason="Corrected after local login",
    )
    delete_os_override(
        db_path,
        first["identity_key"],
        ip=latest["ip"], expected_revision=latest["revision"],
        analyst="Morgan",
        reason="Host was reimaged",
    )

    assert list_os_overrides(db_path) == []
    history = os_override_history(db_path, first["identity_key"])
    assert [item["action"] for item in history] == ["delete", "set", "set"]
    assert history[0]["reason"] == "Host was reimaged"


def test_os_override_api_validates_and_audits(monkeypatch, tmp_path):
    db_path = tmp_path / "analyzer.db"
    monkeypatch.setattr("app.main.DB_PATH", db_path)

    with TestClient(app) as client:
        response = client.post("/api/os-overrides", json={
            "ip": "10.0.0.23",
            "os_name": "Rocky Linux 9",
            "analyst": "Taylor",
            "reason": "Console banner",
            "scanner_os": "Linux",
        })
        assert response.status_code == 200
        key = response.json()["identity_key"]
        assert client.get("/api/os-overrides").json()[0]["os_name"] == "Rocky Linux 9"
        assert len(client.get(
            "/api/os-overrides/history", params={"identity_key": key}
        ).json()) == 1
        deleted = client.request("DELETE", f"/api/os-overrides/{key}", json={
            "analyst": "Taylor", "reason": "Correction no longer applies",
            "ip": "10.0.0.23", "expected_revision": response.json()["revision"],
        })
        assert deleted.status_code == 200
        assert client.get("/api/os-overrides").json() == []


def test_inference_review_tracks_exact_evidence_and_stales_on_change(tmp_path):
    db_path = tmp_path / "analyzer.db"
    inference = {
        "family": "Windows",
        "display": "Windows (inferred)",
        "confidence": "medium",
        "evidence": ["445/tcp · microsoft-ds"],
        "source": "service_and_device_evidence",
    }
    review = set_inference_review(
        db_path,
        ip="10.0.0.30",
        inference=inference,
        status="investigate",
        analyst="Riley",
        reason="Need console confirmation",
    )
    analysis = {"hosts": [{
        "ip": "10.0.0.30", "os": "", "os_inference": inference, "ports": [],
    }]}

    apply_analysis_os_overrides(analysis, db_path)
    assert analysis["hosts"][0]["os_inference_review"]["current"] is True
    assert review["status"] == "investigate"

    analysis["hosts"][0]["os_inference"] = {
        **inference, "evidence": ["445/tcp · microsoft-ds", "135/tcp · msrpc"],
    }
    apply_analysis_os_overrides(analysis, db_path)
    assert analysis["hosts"][0]["os_inference_review"]["current"] is False
    assert len(inference_review_history(db_path, review["identity_key"])) == 1


def test_inference_review_api_retains_decision(monkeypatch, tmp_path):
    db_path = tmp_path / "analyzer.db"
    monkeypatch.setattr("app.main.DB_PATH", db_path)
    payload = {
        "ip": "10.0.0.31",
        "inference": {
            "family": "Linux / Unix-like", "confidence": "high",
            "evidence": ["Linux fingerprint: 22/tcp OpenSSH"],
        },
        "status": "confirmed",
        "analyst": "Avery",
        "reason": "Banner agrees with managed host inventory",
    }

    with TestClient(app) as client:
        response = client.post("/api/os-inference-reviews", json=payload)
        assert response.status_code == 200
        key = response.json()["identity_key"]
        history = client.get(
            "/api/os-inference-reviews/history", params={"identity_key": key}
        )
        assert history.status_code == 200
        assert history.json()[0]["status"] == "confirmed"


def test_same_second_changes_and_shared_addresses_cannot_replace_review(monkeypatch, tmp_path):
    db = tmp_path / "analyzer.db"
    monkeypatch.setattr("app.main.DB_PATH", db)
    monkeypatch.setattr("app.identity_overrides.utc_now", lambda: "2026-01-01T00:00:00+00:00")
    base = dict(ip="192.0.2.1", mac="02:00:00:00:00:01", analyst="Reviewer", reason="Console")
    with TestClient(app) as client:
        for endpoint, fields, history in (
            ("os-overrides", {"os_name": "Linux"}, os_override_history),
            ("os-inference-reviews", {"status": "confirmed", "inference": {"family": "Linux"}},
             inference_review_history),
        ):
            route = "/api/" + endpoint
            first = client.post(route, json=base | fields)
            assert first.status_code == 200, first.text
            key = first.json()["identity_key"]
            revision = first.json()["revision"]
            edit = base | fields | {"expected_revision": revision, "reason": "Rechecked"}
            assert client.post(route, json=edit | {"ip": "192.0.2.2"}).status_code == 409
            assert client.post(route, json=edit | {"scope_id": "different"}).status_code == 409
            second = client.post(route, json=edit)
            assert second.status_code == 200 and second.json()["revision"] > revision
            previous = history(db, key)
            assert len(previous) == 2
            assert client.post(route, json=edit).status_code == 409
            assert client.post(route, json=base | fields).status_code == 409
            if endpoint == "os-overrides":
                remove = base | {"expected_revision": revision}
                assert client.request("DELETE", route + "/" + key, json=remove).status_code == 409
                assert list_os_overrides(db)[0]["revision"] == second.json()["revision"]
            assert history(db, key) == previous


def test_filtered_views_alone_do_not_assign_a_scope_or_resolve_hardware(tmp_path):
    db = tmp_path / "analyzer.db"
    ip = "192.0.2.22"
    set_os_override(db, ip=ip, os_name="Linux", analyst="Reviewer", reason="Console")
    for scope in ("left", "right"):
        host = dict(ip=ip, scope_id=scope, os="Unknown")
        apply_analysis_os_overrides({"hosts": [host]}, db)
        assert not host.get("analyst_os_override")
    records = [dict(ip=ip, mac=value) for value in (None, "02:00:00:00:00:01", "02:00:00:00:00:02")]
    apply_analysis_os_overrides({"hosts": records}, db)
    assert not any(host.get("analyst_os_override") for host in records)


def test_malformed_hardware_never_downgrades_a_save_edit_or_removal(monkeypatch, tmp_path):
    db = tmp_path / "analyzer.db"
    monkeypatch.setattr("app.main.DB_PATH", db)
    original = dict(ip="192.0.2.207", analyst="Reviewer", reason="Console")
    with TestClient(app) as client:
        for route, details, history in (
            ("/api/os-overrides", {"os_name": "Linux"}, os_override_history),
            ("/api/os-inference-reviews", {"status": "confirmed", "inference": {"family": "Linux"}},
             inference_review_history),
        ):
            invalid = original | details | {"mac": "invalid"}
            assert client.post(route, json=invalid).status_code == 422
            result = client.post(route, json=original | details).json()
            key = result["identity_key"]
            invalid.update(expected_revision=result["revision"])
            assert client.post(route, json=invalid).status_code == 422
            if route == "/api/os-overrides":
                assert client.request("DELETE", route + "/" + key, json=invalid).status_code == 422
                assert list_os_overrides(db)[0]["identity_key"] == key
            assert len(history(db, key)) == 1
