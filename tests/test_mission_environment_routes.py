import pytest
from fastapi.testclient import TestClient


def local_client(tmp_path, monkeypatch):
    import app.main as main
    import app.poc as poc

    db_path = tmp_path / "analyzer.db"
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(poc, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    return TestClient(main.app)


def test_local_operator_can_review_and_update_mission_environment(tmp_path, monkeypatch):
    with local_client(tmp_path, monkeypatch) as client:
        page = client.get("/settings/mission-environment")
        assert page.status_code == 200
        assert "Exact-scope collection gate active" in page.text
        assert "Every new Nmap or live device collection retains the reviewed active scope" in page.text
        assert "Historical evidence can remain Unknown or unscoped" in page.text
        scope = client.post("/api/network-scopes", json={"label": "Range"}).json()
        initial = client.get("/api/mission-environment?limit=25").json()
        assert initial["can_edit"] is True
        assert initial["declaration_only"] is False
        assert initial["collection_gate"] == "exact_saved_network_review"
        assert initial["scopes"][0]["nmap_authorization"] == "unknown"
        tools = {item["tool_key"]: item for item in initial["tools"]}
        assert tools["nmap"]["runtime_managed"] is True
        assert tools["device_config"]["runtime_managed"] is True
        assert tools["device_config"]["availability"] == "available"
        assert tools["device_config"]["version_text"]

        tool = client.patch("/api/mission-environment/tools/nmap", json={
            "expected_version": 0, "availability": "available",
            "version_text": "7.95", "access_method": "Local analyzer container",
            "notes": "Installation does not imply permission", "reason": "Inventory tool",
        })
        assert tool.status_code == 200
        context = client.patch(
            f"/api/mission-environment/scopes/{scope['scope_id']}", json={
                "expected_version": 0, "nmap_coverage": "available",
                "arkime_coverage": "unavailable", "kibana_coverage": "unknown",
                "config_coverage": "partial", "nmap_authorization": "prohibited",
                "device_evidence": "command_output_only",
                "blind_spots": ["no_passive_coverage"], "notes": "Reviewed",
                "reason": "Record range rules",
            },
        )
        assert context.status_code == 200
        assert "active_scan_prohibited" in context.json()["blind_spots"]
        history = client.get(
            f"/api/mission-environment/scope/{scope['scope_id']}/history?limit=10"
        )
        assert history.status_code == 200
        assert history.json()["total"] == 1

        roles = client.post("/api/mission-environment/special-roles", json={
            "scope_id": scope["scope_id"],
            "addresses": ["10.50.15.10", "10.50.15.11"],
            "role_key": "dns_server", "custom_role": "",
            "device_label": "Primary and backup DNS",
            "declared_ports": ["53/tcp", "53/udp"],
            "declared_services": ["domain"],
            "reason": "Mission partner identified both DNS servers",
        })
        assert roles.status_code == 200
        assert roles.json()["created"] == 2
        refreshed = client.get("/api/mission-environment?limit=25").json()
        assert [item["address"] for item in refreshed["special_device_roles"]] == [
            "10.50.15.10", "10.50.15.11"
        ]
        assert refreshed["special_device_roles"][0]["declared_ports"] == [
            "53/tcp", "53/udp"
        ]
        first = refreshed["special_device_roles"][0]
        edited = client.patch(
            f"/api/mission-environment/special-roles/{first['role_id']}", json={
                "expected_version": first["version"], "scope_id": scope["scope_id"],
                "address": first["address"], "role_key": "dns_server",
                "custom_role": "", "device_label": "Primary DNS",
                "declared_ports": ["53/udp"], "declared_services": ["domain"],
                "reason": "Clarify primary member",
            },
        )
        assert edited.status_code == 200
        retired = client.request(
            "DELETE", f"/api/mission-environment/special-roles/{first['role_id']}",
            json={"expected_version": 2, "reason": "Remove retired server"},
        )
        assert retired.status_code == 200
        assert retired.json()["active"] is False


def test_multiple_mission_partner_functions_are_independently_editable(tmp_path, monkeypatch):
    from app.network_map import annotate_mission_partner_roles

    with local_client(tmp_path, monkeypatch) as client:
        scope_id = client.post("/api/network-scopes", json={"label": "Range"}).json()["scope_id"]
        url = "/api/mission-environment/special-roles"
        fields = dict(scope_id=scope_id, role_key="other", reason="Partner list")
        for fn, address, label, port in (
            ("Logistics", "192.0.2.41", "Stock A", "8443/tcp"),
            ("Scheduling", "192.0.2.42", "Calendar B", "9443/tcp"),
        ):
            result = client.post(url, json=dict(
                fields, custom_role=fn, addresses=[address], device_label=label,
                declared_ports=[port], declared_port_names={port: fn + " portal"},
            ))
            assert result.status_code == 200
        saved = client.get("/api/mission-environment").json()["special_device_roles"]
        first, second = sorted(saved, key=lambda item: item["address"])
        assert first["role_id"] != second["role_id"]
        updated = client.patch(f"{url}/{first['role_id']}", json=dict(
            fields, expected_version=1, address=first["address"], custom_role="Logistics",
            device_label="Inventory A", declared_ports=["8443/tcp"],
            declared_port_names={"8443/tcp": "Inventory portal"},
        ))
        assert updated.status_code == 200
        nodes = {}
        annotate_mission_partner_roles(nodes, tmp_path / "analyzer.db")
        assert {(r["address"], r["role_label"], r["version"], r["device_label"],
                 tuple(r["declared_port_names"].items()))
                for node in nodes.values() for r in node.get("mission_special_roles", [])} == {
            ("192.0.2.41", "Logistics", 2, "Inventory A", (("8443/tcp", "Inventory portal"),)),
            ("192.0.2.42", "Scheduling", 1, "Calendar B", (("9443/tcp", "Scheduling portal"),)),
        }


def test_custom_roles_reject_duplicate_functions_on_create_and_edit(tmp_path, monkeypatch):
    with local_client(tmp_path, monkeypatch) as client:
        scope_id = client.post("/api/network-scopes", json={"label": "Range"}).json()["scope_id"]
        url = "/api/mission-environment/special-roles"
        fields = dict(scope_id=scope_id, role_key="other", reason="Partner list")
        address = "192.0.2.41"
        def create(name):
            return client.post(url, json=dict(fields, custom_role=name, addresses=[address]))

        assert create("Logistics").status_code == 200
        assert create("LOGISTICS").status_code == 409
        other = create("Scheduling").json()["records"][0]
        assert client.patch(f"{url}/{other['role_id']}", json=dict(
            fields, expected_version=1, address=address, custom_role="logistics",
        )).status_code == 409
        saved = client.get("/api/mission-environment").json()["special_device_roles"]
        assert {row["custom_role"] for row in saved} == {"Logistics", "Scheduling"}


def test_role_port_names_keep_exact_transport_and_legacy_names(tmp_path, monkeypatch):
    from app.network_map import annotate_mission_partner_roles

    with local_client(tmp_path, monkeypatch) as client:
        scope_id = client.post("/api/network-scopes", json={"label": "Range"}).json()["scope_id"]
        url = "/api/mission-environment/special-roles"
        ip = "192.0.2.20"
        names = {"53/tcp": "Transfer", "53/udp": "Resolver"}
        fields = dict(scope_id=scope_id, role_key="other", custom_role="Portal",
                      declared_ports=["53/tcp", "53/udp", "8443/tcp"],
                      declared_services=["Unpaired legacy name"], reason="Partner inventory")
        for invalid in [{"53/sctp": "Unknown"}, {"53/tcp": "  "}, {"53/tcp": "a" * 81}]:
            assert client.post(url, json=dict(
                fields, addresses=[ip], declared_port_names=invalid,
            )).status_code == 422
        created = client.post(url, json=dict(
            fields, addresses=[ip, "192.0.2.21"], declared_port_names=names,
        )).json()["records"]
        assert len(created) == 2
        assert all(record["declared_port_names"] == names for record in created)
        nodes = {}
        annotate_mission_partner_roles(nodes, tmp_path / "analyzer.db")
        assert all(node["mission_special_roles"][0]["declared_port_names"] == names
                   for node in nodes.values() if node.get("mission_special_roles"))
        assert any(node.get("mission_special_roles") for node in nodes.values())
        target = url + "/" + created[0]["role_id"]
        # Older callers may omit the new field on a label-only update.
        update = dict(fields, expected_version=1, address=ip, device_label="Portal A")
        assert client.patch(target, json=update).json()["declared_port_names"] == names
        renamed = {"53/udp": "Internal resolver"}
        assert client.patch(target, json=dict(
            update, expected_version=2, declared_port_names=renamed,
        )).status_code == 200
        saved = client.get("/api/mission-environment").json()["special_device_roles"]
        assert {row["address"]: row["declared_port_names"] for row in saved} == {
            ip: renamed, "192.0.2.21": names,
        }
        assert all(row["declared_services"] == ["Unpaired legacy name"] for row in saved)


def test_catalog_roles_can_be_confirmed_and_edited_on_map(tmp_path, monkeypatch):
    from app.network_map import annotate_mission_partner_roles, ensure_ip_node

    with local_client(tmp_path, monkeypatch) as client:
        scope_id = client.post("/api/network-scopes", json={"label": "Range"}).json()["scope_id"]
        definitions = client.get("/api/mission-environment").json()["special_role_definitions"]
        url = "/api/mission-environment/special-roles"
        address = "192.0.2.8"
        payload = dict(scope_id=scope_id, addresses=[address], reason="Partner verified inventory")
        assert client.post(url, json=dict(payload, role_key="invalid")).status_code == 422
        records = {}
        for role in definitions:
            key = role["role_key"]
            result = client.post(url, json=dict(
                payload, role_key=key, custom_role="Archive" if key == "other" else "",
            ))
            assert result.status_code == 200, (key, result.text)
            records[key] = result.json()["records"][0]
        web = records["web_application_server"]
        assert web["declared_ports"] == web["declared_services"] == []
        assert client.post(url, json=dict(payload, role_key=web["role_key"])).status_code == 409
        edited = client.patch(f"{url}/{web['role_id']}", json={
            "expected_version": 1, "address": address, "scope_id": scope_id,
            "role_key": web["role_key"], "device_label": "Portal", "reason": "Add label",
        })
        assert edited.status_code == 200
        saved = client.get("/api/mission-environment").json()["special_device_roles"]
        assert {item["role_key"] for item in saved} == set(records)
        nodes = {}
        node = ensure_ip_node(nodes, address)
        node.update(scope_id=scope_id, scope_ids=[scope_id])
        annotate_mission_partner_roles(nodes, tmp_path / "analyzer.db")
        assert {item["role_key"] for item in node["mission_special_roles"]} == set(records)


def test_page_keeps_headers_before_rows_and_has_contextual_guidance(tmp_path, monkeypatch):
    from app.shell_ui import SHELL_SCRIPT

    with local_client(tmp_path, monkeypatch) as client:
        html = client.get("/settings/mission-environment").text
    assert html.index("<thead><tr>") < html.index('id="scopeRows"')
    assert "Network Scope</th><th>Nmap evidence</th><th>Nmap authorization" in html
    assert "body.nct-guide-open .tool-grid" in html
    assert "button.dataset.missionTool" in html
    assert "button.dataset.missionScope" in html
    assert 'id="saveTool"' in html
    assert 'id="saveScope"' in html
    assert 'id="specialDeviceRolesPanel"' in html
    assert 'id="roleAddresses"' in html
    assert "Mission Partner Identified" in html
    assert "Possible matches shown by evidence" in html
    assert "Observed ports and services" in html
    assert "automatic evidence summary in Networks, Devices and Visibility" in html
    assert "title:'Mission Environment',icon:'mission'" in SHELL_SCRIPT
    assert "#missionScopePanel" in SHELL_SCRIPT
    assert 'href="/help/how-nct-works">How NCT Works</a></main>' not in html
    assert "location.pathname==='/settings/mission-environment'" in SHELL_SCRIPT
    assert "Review Network Scope coverage" in SHELL_SCRIPT
    assert "No-Strike controls remain separately authoritative" in SHELL_SCRIPT


@pytest.mark.parametrize(
    "role,page_status,can_edit,write_status",
    [(None, 303, None, 401), ("viewer", 200, False, 403),
     ("analyst", 200, False, 403), ("admin", 200, True, 200)],
)
def test_roles_can_read_but_only_admin_can_change(
    tmp_path, monkeypatch, role, page_status, can_edit, write_status,
):
    import app.main as main

    monkeypatch.setattr(main, "DB_PATH", tmp_path / "analyzer.db")
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(
        main, "session_identity",
        lambda *_args: ({"username": "test", "display_name": "Test", "role": role}
                        if role else None),
    )
    with TestClient(main.app, follow_redirects=False) as client:
        assert client.get("/settings/mission-environment").status_code == page_status
        status = client.get("/api/mission-environment")
        if role is None:
            assert status.status_code == 401
        else:
            assert status.status_code == 200
            assert status.json()["can_edit"] is can_edit
        changed = client.patch("/api/mission-environment/tools/nmap", json={
            "expected_version": 0, "availability": "available",
            "version_text": "7.95", "access_method": "Local binary", "notes": "",
            "reason": "Test role enforcement",
        })
        assert changed.status_code == write_status
        if not can_edit:
            assert client.post("/api/mission-environment/network-ownership", json={
                "scope_id": "lab", "network": "192.0.2.0/24", "expected_version": 0,
                "classification": "external", "reason": "Attempt review",
            }).status_code == write_status
            denied = client.post("/api/mission-environment/special-roles", json={
                "scope_id": "lab", "addresses": ["192.0.2.8"],
                "role_key": "web_application_server", "reason": "Attempt confirmation",
            })
            assert denied.status_code == write_status


def test_mission_environment_change_does_not_change_no_strike_or_create_scan(tmp_path, monkeypatch):
    with local_client(tmp_path, monkeypatch) as client:
        before = client.get("/api/safety/no-strike").json()
        scans_before = client.get("/api/scan-runs").json()
        response = client.patch("/api/mission-environment/tools/nmap", json={
            "expected_version": 0, "availability": "available",
            "version_text": "7.95", "access_method": "Local binary", "notes": "",
            "reason": "Record tool",
        })
        assert response.status_code == 200
        assert client.get("/api/safety/no-strike").json() == before
        assert client.get("/api/scan-runs").json() == scans_before


def test_route_rejects_cross_origin_change(tmp_path, monkeypatch):
    with local_client(tmp_path, monkeypatch) as client:
        response = client.patch(
            "/api/mission-environment/tools/nmap",
            headers={"Origin": "https://unrelated.example"},
            json={"expected_version": 0, "availability": "available",
                  "version_text": "", "access_method": "", "notes": "",
                  "reason": "Blocked"},
        )
        assert response.status_code == 403
