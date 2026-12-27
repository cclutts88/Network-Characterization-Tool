from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import CampaignSpec, TerrainSegment, app, build_scan_plan
from app.device_configs import DeviceConfigPlan, _interactive_master_args
from app.poc import NoStrikeUpdate, add_global_no_strike, insert_scan_run_manifest, run_directory


ROUTE_XML = b'''<nmaprun scanner="nmap" version="7.95" args="nmap -n -sS 192.0.2.10">
<scaninfo type="syn" protocol="tcp" numservices="1" services="443"/>
<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example"/>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port></ports></host>
<runstats><finished timestr="done"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'''


def test_package_uses_one_static_global_safety_snapshot(tmp_path, monkeypatch):
    import app.main as main

    db_path = tmp_path / "analyzer.db"
    monkeypatch.setattr(main, "DB_PATH", db_path)
    original_build_scan_plan = main.build_scan_plan

    def mutate_after_planning(spec, global_state=None):
        result = original_build_scan_plan(spec, global_state)
        add_global_no_strike(
            NoStrikeUpdate(entries=["198.51.100.1"], changed_by="analyst"), db_path
        )
        return result

    monkeypatch.setattr(main, "build_scan_plan", mutate_after_planning)
    spec = CampaignSpec(
        name="Static Safety Snapshot",
        profile="standard",
        terrain=[TerrainSegment(name="Test", targets=["198.51.100.0/30"])],
        no_strike_mode="none",
    )

    _, content = main.build_package(spec)
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        exclusions = archive.read("no-strike.txt").decode().splitlines()
        targets = archive.read("targets/001-Test.txt").decode().splitlines()

    assert manifest["global_no_strike"] == exclusions == []
    assert manifest["global_no_strike_revision"] == 0
    assert manifest["safety_snapshot"] == "static_at_generation"
    assert "198.51.100.1" in targets


def test_import_preserves_authenticated_actor_and_original_filename(monkeypatch):
    import app.main as main
    from app.artifacts import get_artifact
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(main, "session_identity", lambda *args: {"username": "upload-analyst", "role": "admin"})
    with TestClient(app) as client:
        response = client.post("/api/import", files={"file": ("Original scan name.xml", ROUTE_XML, "application/xml")})
    assert response.status_code == 200
    result = response.json()
    artifact = get_artifact(main.DB_PATH, result["sha256"])
    observation = next(o for o in artifact["observations"] if o["observation_id"] == result["artifact_observation_id"])
    assert observation["actor"] == "upload-analyst"
    assert observation["original_filename"] == "Original scan name.xml"


def test_primary_pages_and_profiles_are_available():
    with TestClient(app) as client:
        root_page = client.get("/", follow_redirects=False)
        device_page = client.get("/device-config")
        scan_page = client.get("/scans")
        analysis_page = client.get("/analysis")
        arkime_page = client.get("/arkime")
        reachability_page = client.get("/reachability")
        profiles = client.get("/api/scan-profiles")
        scan_references = client.get("/assets/nct-scan-references.js")
        arkime_owl = client.get("/assets/arkime-betrayed-owl.png")

    assert root_page.status_code == 303
    assert root_page.headers["location"] == "/settings/mission-environment"
    assert device_page.status_code == 200
    assert "Build a collection plan" in device_page.text
    assert scan_page.status_code == 200
    assert "Build scan" in scan_page.text
    assert analysis_page.status_code == 200
    assert arkime_page.status_code == 200
    assert "<h2>Read-only pulls</h2>" in arkime_page.text
    assert "Import Sessions JSON" in arkime_page.text
    assert "Observed activity upload" not in arkime_page.text
    assert scan_references.status_code == 200
    assert "window.NCTScanReference" in scan_references.text
    assert arkime_owl.status_code == 200
    assert arkime_owl.headers["content-type"] == "image/png"
    assert len(arkime_owl.content) > 100_000
    assert "Compare scans" in analysis_page.text
    assert "Previous scans" not in analysis_page.text
    assert reachability_page.status_code == 200
    assert "Reachability Analysis" in reachability_page.text
    assert "This page does not send network traffic" in reachability_page.text
    assert profiles.status_code == 200
    assert {item["profile_id"] for item in profiles.json()} >= {
        "builtin-standard",
        "builtin-comprehensive",
        "builtin-quick-discovery",
        "builtin-ics-safe",
    }


def test_reachability_api_is_conservative_without_retained_evidence():
    with TestClient(app) as client:
        response = client.post(
            "/api/reachability/evaluate",
            json={
                "source": "192.0.2.10",
                "destination": "198.51.100.20",
                "protocol": "tcp",
                "port": 443,
            },
        )

    assert response.status_code == 200
    result = response.json()
    assert result["outcome"] == "Unknown"
    assert result["confidence"] == "low"


def test_reachability_api_returns_json_for_explicit_external_address(monkeypatch):
    monkeypatch.setattr("app.main._latest_network_evidence", lambda: {"hosts": [], "findings": []})
    monkeypatch.setattr("app.main.list_saved_networks", lambda _path: [])
    monkeypatch.setattr("app.main._latest_device_reachability_evidence", lambda: [])

    with TestClient(app) as client:
        response = client.post(
            "/api/reachability/evaluate",
            json={
                "source": "0.0.0.0",
                "destination": "175.0.61.104",
                "protocol": "tcp",
                "port": 22,
                "flow_state": "new",
                "source_external": True,
            },
        )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["query"]["source_external"] is True


def test_reachability_api_dispatches_destination_cidr_to_evidence_backed_range(monkeypatch):
    devices = [{
        "run_id": "f" * 32,
        "device": {"name": "Edge", "address": "198.51.100.1", "type": "router"},
        "interfaces": [
            {"name": "outside", "network": "198.51.100.0/24", "role": "external"},
            {"name": "inside", "network": "10.20.0.0/16", "role": "internal"},
        ],
        "route_analysis": {"routes": [
            {"network": "10.20.0.0/16", "interface": "inside", "direct": True, "protocol": "connected"},
            {"network": "10.30.0.0/16", "via": "198.51.100.2", "protocol": "static"},
        ]},
        "policy": {"firewall_acl": []},
    }]
    monkeypatch.setattr("app.main._latest_network_evidence", lambda: {"hosts": [], "findings": []})
    monkeypatch.setattr("app.main.list_saved_networks", lambda _path: [])
    monkeypatch.setattr("app.main._latest_device_reachability_evidence", lambda: devices)

    with TestClient(app) as client:
        response = client.post(
            "/api/reachability/evaluate",
            json={
                "source": "Internet", "destination": "10.0.0.0/8",
                "protocol": "tcp", "port": 22,
            },
        )

    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "reachability_range_analysis_complete"
    assert result["grouping_prefix"] == 16
    assert [item["network"] for item in result["candidates"]] == ["10.20.0.0/16"]


def test_source_exposure_report_route_uses_retained_evidence(monkeypatch):
    hunting = {"hosts": [], "findings": []}
    saved = [{"saved_network_id": "one", "name": "One", "cidr": "10.0.0.0/24"}]
    devices = [{"run_id": "retained-device"}]
    enrichment = {"status": "searchsploit_complete", "matches": []}
    captured = {}

    monkeypatch.setattr("app.main._latest_network_evidence", lambda: hunting)
    monkeypatch.setattr("app.main.list_saved_networks", lambda _path: saved)
    monkeypatch.setattr("app.main._latest_device_reachability_evidence", lambda: devices)
    monkeypatch.setattr(
        "app.main.enrich_hunting_with_searchsploit", lambda value: enrichment
    )

    def fake_report(**values):
        captured.update(values)
        return {"status": "source_exposure_report_complete"}

    monkeypatch.setattr("app.main.build_source_exposure_report", fake_report)

    with TestClient(app) as client:
        response = client.post("/api/reachability/exposure-report")

    assert response.status_code == 200
    assert response.json()["status"] == "source_exposure_report_complete"
    assert captured == {
        "hunting": hunting,
        "saved_networks": saved,
        "device_analyses": devices,
        "searchsploit": enrichment,
    }


def test_ordinary_reach_routes_skip_hunt_only_searchsploit_enrichment(monkeypatch):
    evidence = {"hosts": [], "findings": [], "source": {"scope_summaries": []}}
    monkeypatch.setattr("app.main._latest_network_evidence", lambda: evidence)
    monkeypatch.setattr("app.main.list_saved_networks", lambda _path: [])
    monkeypatch.setattr("app.main._latest_device_reachability_evidence", lambda: [])

    def unexpected_searchsploit(*_args, **_kwargs):
        raise AssertionError("ordinary Reach must not load Hunt-only SearchSploit data")

    monkeypatch.setattr(
        "app.main.load_retained_searchsploit_candidates", unexpected_searchsploit
    )
    monkeypatch.setattr(
        "app.main.classify_searchsploit_exposure", unexpected_searchsploit
    )

    with TestClient(app) as client:
        context = client.get("/api/reachability/context")
        evaluation = client.post(
            "/api/reachability/evaluate",
            json={
                "source": "192.0.2.10",
                "destination": "198.51.100.20",
                "protocol": "tcp",
                "port": 443,
            },
        )
        catalog = client.get("/api/reachability/exposure-reports")

    assert context.status_code == 200
    assert evaluation.status_code == 200
    assert catalog.status_code == 200


def test_hunt_network_still_loads_retained_searchsploit_candidates(monkeypatch):
    evidence = {"hosts": [], "findings": [], "source": {"scope_summaries": []}}
    calls = []
    monkeypatch.setattr("app.main._latest_network_evidence", lambda: evidence)
    monkeypatch.setattr("app.main.list_saved_networks", lambda _path: [])
    monkeypatch.setattr("app.main._latest_device_reachability_evidence", lambda: [])
    monkeypatch.setattr(
        "app.main.load_retained_searchsploit_candidates",
        lambda _path, run_ids: calls.append(list(run_ids)) or [],
    )
    monkeypatch.setattr(
        "app.main.classify_searchsploit_exposure",
        lambda candidates, **_kwargs: {
            "status": "searchsploit_candidates_complete",
            "candidate_count": len(candidates),
        },
    )

    with TestClient(app) as client:
        response = client.get("/api/hunting/network")

    assert response.status_code == 200
    assert response.json()["searchsploit"]["status"] == "searchsploit_candidates_complete"
    assert calls == [[], []]
    assert "status" not in evidence


def test_preview_and_package_use_the_same_udp_settings_and_required_n():
    body = {
        "name": "UDP Baseline",
        "created_by": "analyst01",
        "profile": "Custom",
        "scan_options": {
            "protocol": "udp",
            "udp_scope": "custom",
            "udp_ports": "53,161,47808",
            "tcp_scope": "common",
            "timing": "conservative",
        },
        "terrain": [{"name": "ICS", "targets": ["192.0.2.0/30"]}],
        "no_strike_mode": "none",
        "no_strike": [],
        "chunk_size": 16,
    }
    with TestClient(app) as client:
        preview = client.post("/api/preview", json=body)
        package = client.post("/api/packages", json=body)

    assert preview.status_code == 200
    assert "sudo nmap -n -sU" in preview.json()["copy_text"]
    assert "53,161,47808" in preview.json()["copy_text"]
    assert package.status_code == 200
    assert "UDP_Baseline_" in package.headers["content-disposition"]


def test_combined_top_scopes_generate_independent_tcp_and_udp_phases():
    body = {
        "name": "Combined Top Ports",
        "created_by": "analyst01",
        "profile": "Custom",
        "scan_options": {
            "protocol": "tcp_udp",
            "tcp_scope": "top_1000",
            "udp_scope": "top_100",
            "discovery_mode": "nmap",
            "timing": "fast",
        },
        "terrain": [{"name": "Test", "targets": ["192.0.2.0/30"]}],
        "no_strike_mode": "none",
        "no_strike": [],
        "chunk_size": 16,
    }

    with TestClient(app) as client:
        preview = client.post("/api/preview", json=body)
        package = client.post("/api/packages", json=body)

    assert preview.status_code == 200
    preview_data = preview.json()
    assert preview_data["execution_mode"] == "split_protocol_phases"
    assert preview_data["command_count"] == 2
    assert [item["protocol"] for item in preview_data["nmap_phase_flags"]] == ["tcp", "udp"]
    tcp_flags, udp_flags = [item["flags"] for item in preview_data["nmap_phase_flags"]]
    assert "-sS" in tcp_flags
    assert tcp_flags[tcp_flags.index("--top-ports") + 1] == "1000"
    assert "-sU" in udp_flags
    assert udp_flags[udp_flags.index("--top-ports") + 1] == "100"
    assert package.status_code == 200
    with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
        linux_script = archive.read("run-linux.sh").decode()
        manifest = json.loads(archive.read("manifest.json"))
    assert "-sS" in linux_script and "--top-ports 1000" in linux_script
    assert "-sU" in linux_script and "--top-ports 100" in linux_script
    assert manifest["execution_mode"] == "split_protocol_phases"
    assert [item["protocol"] for item in manifest["nmap_phase_flags"]] == ["tcp", "udp"]
    assert manifest["chunks"][0]["output_files"] == [
        "results/001-Test-tcp.xml",
        "results/001-Test-udp.xml",
    ]


def test_unchunked_slash_16_builds_one_continuous_scan():
    spec = CampaignSpec(
        name="Unchunked Lab",
        profile="standard",
        terrain=[TerrainSegment(name="Target", targets=["198.18.0.0/16"])],
        no_strike_mode="none",
        chunking_enabled=False,
    )

    _, _, chunks = build_scan_plan(spec)

    assert len(chunks) == 1
    assert len(chunks[0]["addresses"]) == 65536


def test_chunking_must_be_explicitly_enabled_for_new_requests():
    spec = CampaignSpec(
        name="Chunked Lab",
        profile="standard",
        terrain=[TerrainSegment(name="Target", targets=["198.51.100.0/24"])],
        no_strike_mode="none",
        chunking_enabled=True,
        chunk_size=50,
    )

    _, _, chunks = build_scan_plan(spec)

    assert [len(chunk["addresses"]) for chunk in chunks] == [50, 50, 50, 50, 50, 6]


def test_global_no_strike_is_applied_to_packages_and_requires_confirmed_removal():
    body = {
        "name": "Protected Baseline",
        "created_by": "analyst01",
        "profile": "standard",
        "terrain": [{"name": "Protected", "targets": ["192.0.2.0/30"]}],
        "no_strike_mode": "none",
        "no_strike": [],
        "chunk_size": 16,
    }
    with TestClient(app) as client:
        added = client.post(
            "/api/safety/no-strike",
            json={"entries": ["192.0.2.1"], "changed_by": "safety-officer"},
        )
        package = client.post("/api/packages", json=body)

        assert added.status_code == 201
        assert added.json()["entries"] == ["192.0.2.1/32"]
        assert package.status_code == 200
        with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
            targets = archive.read("targets/001-Protected.txt").decode().splitlines()
            no_strike = archive.read("no-strike.txt").decode().splitlines()
        assert "192.0.2.1" not in targets
        assert no_strike == ["192.0.2.1"]

        challenge = client.post(
            "/api/safety/no-strike/remove-challenge", json=["192.0.2.1/32"]
        )
        rejected = client.post(
            "/api/safety/no-strike/remove",
            json={
                "entries": ["192.0.2.1/32"],
                "changed_by": "safety-officer",
                "confirmation": "WRONG",
            },
        )
        removed = client.post(
            "/api/safety/no-strike/remove",
            json={
                "entries": ["192.0.2.1/32"],
                "changed_by": "safety-officer",
                "confirmation": challenge.json()["challenge"],
            },
        )

    assert challenge.status_code == 200
    assert rejected.status_code == 403
    assert removed.status_code == 200
    assert removed.json()["entries"] == []


def test_combined_tcp_udp_package_supports_fping_and_traceroute():
    body = {
        "name": "ICS Combined",
        "created_by": "analyst01",
        "profile": "Custom",
        "scan_options": {
            "protocol": "tcp_udp",
            "tcp_scope": "common",
            "udp_scope": "ics",
            "discovery_mode": "fping",
            "traceroute": True,
            "timing": "conservative",
        },
        "terrain": [{"name": "ICS", "targets": ["192.0.2.0/30"]}],
        "no_strike_mode": "none",
        "no_strike": [],
        "chunk_size": 16,
    }
    with TestClient(app) as client:
        preview = client.post("/api/preview", json=body)
        package = client.post("/api/packages", json=body)

    assert preview.status_code == 200
    command = preview.json()["copy_text"]
    assert "-n -sS -sU" in command
    assert "--traceroute" in command
    assert "T:" in command and ",U:2222,47808" in command
    assert package.status_code == 200
    with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
        linux_script = archive.read("run-linux.sh").decode()
        manifest = archive.read("manifest.json").decode()
    assert "fping -a -f" in linux_script
    assert "-n -sS -sU" in linux_script
    assert '"discovery_mode": "fping"' in manifest
    assert '"traceroute": true' in manifest


def test_import_history_raw_xml_and_both_csv_exports():
    with TestClient(app) as client:
        imported = client.post(
            "/api/import", files={"file": ("baseline.xml", ROUTE_XML, "application/xml")}
        )
        digest = imported.json()["sha256"]
        history = client.get("/api/imports")
        detail = client.get(f"/api/imports/{digest}")
        raw = client.get(f"/api/imports/{digest}/raw")
        hosts = client.get(f"/api/imports/{digest}/exports/hosts.csv")
        ports = client.get(f"/api/imports/{digest}/exports/ports.csv")

    assert imported.status_code == 200
    assert history.status_code == 200
    assert history.json()[0]["summary"]["mac_count"] == 1
    assert detail.status_code == 200
    assert detail.json()["analysis"]["hosts"][0]["mac"] == "00:11:22:33:44:55"
    assert raw.content == ROUTE_XML
    assert "open_services" in hosts.text
    assert "protocol,port,port_state" in ports.text
    assert "192.0.2.10" in ports.text
    host_download = hosts.headers["content-disposition"].split('filename="', 1)[1].rstrip('"')
    port_download = ports.headers["content-disposition"].split('filename="', 1)[1].rstrip('"')
    assert host_download.startswith("NCT-") and host_download.endswith("-hosts.csv")
    assert port_download.startswith("NCT-") and port_download.endswith("-ports.csv")
    assert len(host_download) <= 64
    assert len(port_download) <= 64


def test_automatic_run_comparison_uses_latest_completed_same_scope(monkeypatch):
    def manifest(run_id: str, when: str, targets: list[str]) -> dict:
        return {
            "run_id": run_id,
            "name": run_id,
            "display_name": run_id,
            "created_at": when,
            "completed_at": when,
            "status": "completed",
            "operator": "analyst01",
            "reason": "Comparison route test",
            "originating_host": "test-host",
            "interface": "eth0",
            "profile": "Standard",
            "profile_id": "builtin-standard",
            "profile_version": 1,
            "targets": targets,
            "no_strike": [],
            "coverage": {
                "targets": targets,
                "no_strike": [],
                "protocols": ["TCP"],
                "tcp_scope": "common",
            },
        }

    baseline_id, unrelated_id, current_id = "7" * 32, "8" * 32, "9" * 32
    baseline = manifest(baseline_id, "2030-01-01T10:00:00+00:00", ["198.51.100.0/24"])
    unrelated = manifest(unrelated_id, "2030-01-01T11:00:00+00:00", ["203.0.113.0/24"])
    current = manifest(current_id, "2030-01-01T12:00:00+00:00", ["198.51.100.0/24"])
    def retained(item: dict, port_number: int, service: str) -> dict:
        description = {
            "group_id": f"run:{item['run_id']}",
            "run_ids": [item["run_id"]],
            "created_at": item["created_at"],
            "completed_at": item["completed_at"],
            "display_name": item["display_name"],
            "scope": {
                "fingerprint": "same-scope" if item is not unrelated else "other-scope",
                "targets": item["targets"],
            },
            "saved_networks": [],
        }
        return {
            "manifests": [item],
            "group": description,
            "analysis": {
                "coverage": item["coverage"],
                "hosts": [{
                    "ip": "192.0.2.10",
                    "observed_ports": [{
                        "protocol": "tcp", "port": port_number, "state": "open",
                        "service": service,
                    }],
                }],
            },
            "provenance": {"composition_version": "test", "children": []},
        }

    saved = {
        baseline_id: retained(baseline, 80, "http"),
        unrelated_id: retained(unrelated, 443, "https"),
        current_id: retained(current, 443, "https"),
    }
    monkeypatch.setattr(
        "app.main.load_prepared_scan_group",
        lambda db_path, data_dir, run_id: saved[run_id],
    )
    monkeypatch.setattr(
        "app.main.list_prepared_scan_groups",
        lambda db_path, data_dir, limit=25, offset=0: {
            "items": [saved[current_id], saved[unrelated_id], saved[baseline_id]][offset:offset + limit],
            "unavailable": [],
            "pagination": {"limit": limit, "offset": offset, "total": 3, "has_more": offset + limit < 3},
        },
    )
    monkeypatch.setattr(
        "app.main.list_prepared_scan_group_metadata",
        lambda db_path: [
            {
                "manifests": item["manifests"], "group": item["group"],
                "selection_run_id": item["group"]["run_ids"][-1],
            }
            for item in (saved[current_id], saved[unrelated_id], saved[baseline_id])
        ],
    )

    with TestClient(app) as client:
        response = client.get(f"/api/scan-runs/{current_id}/comparison")
        candidates = client.get("/api/scan-comparisons/candidates")
        selected = client.get(
            f"/api/scan-comparisons/compare?first={baseline_id}&second={current_id}"
        )

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "baseline_found"
    assert data["baseline"]["run_ids"] == [baseline_id]
    assert data["summary"]["ports_added"] == 0
    assert data["summary"]["ports_removed"] == 0
    assert data["summary"]["ports_not_assessed"] == 2
    assert candidates.status_code == 200
    candidate = next(
        item for item in candidates.json()["items"]
        if item["selection_run_id"] == current_id
    )
    assert "network_scope" in candidate
    assert candidate["scope"]["fingerprint"]
    assert "Standard v1" in candidate["comparison_name"]
    assert "198.51.100.0/24" in candidate["comparison_name"]
    assert selected.status_code == 200
    assert selected.json()["before"]["run_ids"] == [baseline_id]
    assert selected.json()["after"]["run_ids"] == [current_id]
    assert selected.json()["evidence"]["after"]["sources"][0]["url"].endswith(
        f"/{current_id}/artifacts/xml"
    )


def test_network_changes_pages_metadata_and_loads_only_selected_pairs(monkeypatch):
    metadata = []
    saved = {}
    for scope_index in range(100):
        for sequence in (1, 0):
            run_id = f"{scope_index * 2 + sequence + 1:032x}"
            when = f"2030-01-{scope_index % 28 + 1:02d}T00:00:0{sequence}+00:00"
            manifest = {
                "run_id": run_id, "status": "completed", "created_at": when,
                "completed_at": when, "targets": [f"10.{scope_index}.0.0/16"],
                "coverage": {"targets": [f"10.{scope_index}.0.0/16"], "protocols": ["TCP"]},
            }
            group = {
                "group_id": f"run:{run_id}", "run_ids": [run_id],
                "created_at": when, "completed_at": when,
                "display_name": f"Scope {scope_index}", "saved_networks": [],
                "scope": {"fingerprint": f"scope-{scope_index}", "targets": manifest["targets"]},
            }
            retained = {
                "manifests": [manifest], "group": group,
                "analysis": {"coverage": manifest["coverage"], "hosts": []},
                "provenance": {"composition_version": "test", "children": []},
            }
            saved[run_id] = retained
            metadata.append({
                "manifests": [manifest], "group": group, "selection_run_id": run_id,
            })
    metadata.sort(
        key=lambda item: (item["group"]["completed_at"], item["group"]["group_id"]),
        reverse=True,
    )
    opened = []
    monkeypatch.setattr("app.main.list_prepared_scan_group_metadata", lambda db_path: metadata)
    monkeypatch.setattr(
        "app.main.load_prepared_scan_group",
        lambda db_path, data_dir, run_id: opened.append(run_id) or saved[run_id],
    )

    with TestClient(app) as client:
        first = client.get("/api/analysis/network-changes?limit=3&offset=0")
        revision = first.json()["pagination"]["selection_revision"]
        assert len(opened) == 6
        opened.clear()
        response = client.get(
            f"/api/analysis/network-changes?limit=3&offset=6&revision={revision}"
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["pagination"]["limit"] == 3
    assert payload["pagination"]["offset"] == 6
    assert payload["pagination"]["total"] == 100
    assert payload["pagination"]["has_more"] is True
    assert len(payload["pagination"]["selection_revision"]) == 64
    assert len(payload["scopes"]) == 3
    assert len(opened) == 6


def test_network_changes_rejects_offset_page_without_selection_revision(monkeypatch):
    monkeypatch.setattr("app.main.list_prepared_scan_group_metadata", lambda db_path: [])
    with TestClient(app) as client:
        response = client.get("/api/analysis/network-changes?limit=5&offset=5")
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "selection_revision_required"


def test_network_changes_rejects_offset_page_when_history_revision_changes(monkeypatch):
    def item(run_id: str, scope: str, when: str) -> dict:
        manifest = {
            "run_id": run_id, "status": "completed", "created_at": when,
            "completed_at": when, "targets": [scope],
        }
        group = {
            "group_id": f"run:{run_id}", "run_ids": [run_id],
            "created_at": when, "completed_at": when, "display_name": run_id,
            "saved_networks": [], "scope": {"fingerprint": scope, "targets": [scope]},
        }
        return {"manifests": [manifest], "group": group, "selection_run_id": run_id}
    history = [
        item("1" * 32, "10.1.0.0/16", "2030-01-02T00:00:00+00:00"),
        item("2" * 32, "10.2.0.0/16", "2030-01-01T00:00:00+00:00"),
    ]
    monkeypatch.setattr("app.main.list_prepared_scan_group_metadata", lambda db_path: list(history))
    monkeypatch.setattr(
        "app.main.load_prepared_scan_group",
        lambda db_path, data_dir, run_id: {
            **next(value for value in history if value["selection_run_id"] == run_id),
            "analysis": {"hosts": []},
            "provenance": {"composition_version": "test", "children": []},
        },
    )
    with TestClient(app) as client:
        first = client.get("/api/analysis/network-changes?limit=1&offset=0")
        revision = first.json()["pagination"]["selection_revision"]
        history.insert(0, item("3" * 32, "10.3.0.0/16", "2030-01-03T00:00:00+00:00"))
        second = client.get(
            f"/api/analysis/network-changes?limit=1&offset=1&revision={revision}"
        )
    assert first.status_code == 200
    assert second.status_code == 409
    assert second.json()["detail"]["code"] == "selection_changed"


def test_selected_comparison_rejects_unbounded_interactive_detail(monkeypatch):
    first_id, second_id = "c1" * 16, "d1" * 16
    def retained(run_id: str, when: str) -> dict:
        manifest = {
            "run_id": run_id, "status": "completed", "created_at": when,
            "completed_at": when, "targets": ["192.0.2.0/24"],
            "coverage": {"targets": ["192.0.2.0/24"], "protocols": ["TCP"]},
        }
        return {
            "manifests": [manifest],
            "group": {
                "group_id": f"run:{run_id}", "run_ids": [run_id],
                "created_at": when, "completed_at": when, "display_name": run_id,
                "saved_networks": [],
                "scope": {"fingerprint": "same", "targets": ["192.0.2.0/24"]},
            },
            "analysis": {"hosts": []},
            "provenance": {"composition_version": "test", "children": []},
        }
    saved = {
        first_id: retained(first_id, "2030-01-01T00:00:00+00:00"),
        second_id: retained(second_id, "2030-01-02T00:00:00+00:00"),
    }
    monkeypatch.setattr(
        "app.main.load_prepared_scan_group",
        lambda db_path, data_dir, run_id: saved[run_id],
    )
    monkeypatch.setattr(
        "app.main.compare_analyses",
        lambda *args, **kwargs: {
            "summary": {}, "protocol_deltas": [], "hosts_removed": [],
            "hosts_changed": [], "hosts_added": [{}] * 2001, "evidence": {},
        },
    )
    with TestClient(app) as client:
        response = client.get(
            f"/api/scan-comparisons/compare?first={first_id}&second={second_id}"
        )
    assert response.status_code == 422
    assert "too large" in response.json()["detail"]


def test_selected_comparison_rejects_unbounded_path_assessment_detail(monkeypatch):
    first_id, second_id = "e1" * 16, "f1" * 16

    def retained(run_id: str, when: str) -> dict:
        manifest = {
            "run_id": run_id, "status": "completed", "created_at": when,
            "completed_at": when, "targets": ["10.0.0.0/8"],
            "coverage": {"targets": ["10.0.0.0/8"], "protocols": ["TCP"]},
        }
        return {
            "manifests": [manifest],
            "group": {
                "group_id": f"run:{run_id}", "run_ids": [run_id],
                "created_at": when, "completed_at": when, "display_name": run_id,
                "saved_networks": [],
                "scope": {"fingerprint": "same", "targets": ["10.0.0.0/8"]},
            },
            "analysis": {"hosts": []},
            "provenance": {"composition_version": "test", "children": []},
        }

    saved = {
        first_id: retained(first_id, "2030-01-01T00:00:00+00:00"),
        second_id: retained(second_id, "2030-01-02T00:00:00+00:00"),
    }
    monkeypatch.setattr(
        "app.main.load_prepared_scan_group",
        lambda db_path, data_dir, run_id: saved[run_id],
    )
    monkeypatch.setattr(
        "app.main.compare_analyses",
        lambda *args, **kwargs: {
            "summary": {}, "protocol_deltas": [], "hosts_removed": [],
            "hosts_changed": [], "hosts_added": [],
            "path_assessments_not_assessed": [
                {"key": f"10.0.{index // 256}.{index % 256}"}
                for index in range(2001)
            ],
            "evidence": {},
        },
    )

    with TestClient(app) as client:
        response = client.get(
            f"/api/scan-comparisons/compare?first={first_id}&second={second_id}"
        )

    assert response.status_code == 422
    assert "too large" in response.json()["detail"]


def device_password_plan() -> dict:
    return {
        "operator": "analyst01",
        "reason": "Authorized configuration baseline",
        "originating_host": "collector01",
        "vendor": "vyos",
        "device_type": "router",
        "device_address": "192.0.2.1",
        "username": "admin",
        "ssh_port": 22,
        "key_path": None,
        "authentication_mode": "password_prompt",
        "accountability_interface": "eth0",
    }


def test_device_collection_note_is_optional_and_trimmed():
    without_note = device_password_plan()
    without_note.pop("reason")
    blank_note = {**device_password_plan(), "reason": "   "}

    assert DeviceConfigPlan.model_validate(without_note).reason == ""
    assert DeviceConfigPlan.model_validate(blank_note).reason == ""


def test_device_preview_retains_scope_as_a_suggestion_without_assigning_evidence(tmp_path, monkeypatch):
    import app.device_configs as device_configs
    from app.network_scopes import create_network_scope

    monkeypatch.setattr(device_configs, "DB_PATH", tmp_path / "analyzer.db")
    scope = create_network_scope(device_configs.DB_PATH, label="Mission lab", created_by="analyst")
    body = {
        **device_password_plan(),
        "preferred_scope_id": scope["scope_id"],
        "additional_commands": ["show interfaces"],
    }
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    data = response.json()
    assert data["preferred_scope_id"] == scope["scope_id"]
    assert data["additional_commands"] == ["show interfaces"]
    assert "assignment" not in data

    invalid = DeviceConfigPlan.model_validate
    with pytest.raises(ValueError, match="valid Network Scope"):
        invalid({**body, "preferred_scope_id": "scope id with spaces"})


def test_interactive_device_preview_starts_with_plain_ssh_and_never_contains_a_password():
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=device_password_plan())

    assert response.status_code == 200
    data = response.json()
    assert data["ssh_command"].endswith("admin@192.0.2.1")
    assert "BatchMode=yes" not in data["ssh_command"]
    assert data["authentication_mode"] == "password_prompt"
    assert "password" not in data["ssh_command"].lower()
    capture = next(
        step for step in data["execution_steps"]
        if step["phase"] == "Start accountability capture"
    )
    assert "host 192.0.2.1 and tcp port 22" in capture["command"]
    assert "certified device SSH endpoint" in capture["detail"]


def test_device_name_labels_the_ip_without_changing_the_ssh_target():
    body = device_password_plan()
    body["device_name"] = "Core Router"
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    data = response.json()
    assert data["device_name"] == "Core Router"
    assert data["device_address"] == "192.0.2.1"
    assert data["ssh_command"].endswith("admin@192.0.2.1")
    assert data["local_output_name"].startswith("Core-Router-")


def test_device_preview_appends_auditable_operator_commands_and_describes_cleanup():
    body = device_password_plan()
    body["additional_commands"] = ["show arp", "show lldp neighbors | include edge"]
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    data = response.json()
    assert data["commands"][-2:] == body["additional_commands"]
    assert data["additional_commands"] == body["additional_commands"]
    assert "delete the remote file" in data["cleanup_plan"]


def test_vyos_password_preview_lists_the_real_temporary_file_workflow_in_order():
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=device_password_plan())

    assert response.status_code == 200
    data = response.json()
    phases = [step["phase"] for step in data["execution_steps"]]
    commands = "\n".join(step["command"] for step in data["execution_steps"])
    assert phases == [
        "Start accountability capture",
        "Open one-time SSH session",
        "Verify authenticated SSH session",
        "Capture command history",
        "Run read-only device collection",
        "Copy temporary output to NCT",
        "Normalize retained output",
        "Remove temporary device file",
        "Close one-time SSH session",
    ]
    assert data["transfer_method"] == "scp_control_session"
    assert data["remote_output_path"] in commands
    assert "vbash -s >" in commands
    assert "scp -q" in data["scp_command"]
    assert "rm -f --" in commands


def test_cisco_password_preview_collects_each_command_without_requiring_scp():
    body = device_password_plan()
    body["vendor"] = "cisco"
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    data = response.json()
    phases = [step["phase"] for step in data["execution_steps"]]
    commands = "\n".join(step["command"] for step in data["execution_steps"])
    assert data["transfer_method"] == "ssh_command_sequence"
    assert data["remote_output_path"] is None
    assert data["scp_command"] is None
    assert "Copy temporary output to NCT" not in phases
    assert "Remove temporary device file" not in phases
    assert "Retain streamed output" in phases
    assert "scp " not in commands
    assert "terminal length 0" in commands


def test_unifi_gateway_preview_uses_guarded_read_only_linux_collection_without_scp():
    body = device_password_plan()
    body.update({"vendor": "unifi", "username": "root"})
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    data = response.json()
    phases = [step["phase"] for step in data["execution_steps"]]
    collection = next(
        step["command"] for step in data["execution_steps"]
        if step["phase"] == "Run read-only device collection"
    )
    assert data["transfer_method"] == "ssh_stdout"
    assert data["remote_output_path"] is None
    assert data["scp_command"] is None
    assert "Retain streamed output" in phases
    assert "ubnt-device-info summary" in data["commands"]
    assert "ip -details address show" in data["commands"]
    assert "ip -4 neigh show" in data["commands"]
    assert "ip -6 neigh show" in data["commands"]
    assert "iptables-save" in data["commands"]
    assert "ipset save" in data["commands"]
    assert "nft list ruleset" in data["commands"]
    assert "lldpcli show neighbors details" in data["commands"]
    assert "sh -c" in collection
    assert "Command unavailable or returned a non-zero status" in collection


def test_router_and_firewall_profiles_can_be_combined_without_duplicate_commands():
    body = device_password_plan()
    body.update({
        "vendor": "unifi",
        "username": "root",
        "device_type": "firewall",
        "device_types": ["router", "firewall"],
    })
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    data = response.json()
    assert data["device_types"] == ["router", "firewall"]
    assert data["device_role_label"] == "Router + Firewall"
    assert len(data["template_commands"]) == len(set(data["template_commands"]))


def test_cisco_switch_preview_uses_switch_specific_read_only_evidence_commands():
    body = device_password_plan()
    body.update({"vendor": "cisco", "device_type": "switch"})

    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    commands = response.json()["commands"]
    assert "show interfaces switchport" in commands
    assert "show vlan brief" in commands
    assert "show mac address-table" in commands
    assert "show spanning-tree" in commands
    assert "show etherchannel summary" in commands
    assert "show power inline" in commands
    assert "show cdp neighbors detail" in commands


def test_juniper_and_unifi_switch_profiles_cover_switching_evidence():
    with TestClient(app) as client:
        juniper = client.post(
            "/api/device-configs/preview",
            json={**device_password_plan(), "vendor": "juniper", "device_type": "switch"},
        )
        unifi = client.post(
            "/api/device-configs/preview",
            json={**device_password_plan(), "vendor": "unifi", "device_type": "switch"},
        )

    assert juniper.status_code == 200
    assert "show ethernet-switching table" in juniper.json()["commands"]
    assert "show spanning-tree bridge" in juniper.json()["commands"]
    assert "show lacp interfaces" in juniper.json()["commands"]
    assert unifi.status_code == 200
    assert "bridge vlan show" in unifi.json()["commands"]
    assert "bridge fdb show" in unifi.json()["commands"]
    assert "mca-cli-op show" in unifi.json()["commands"]
    assert "swctrl mac show" in unifi.json()["commands"]
    assert unifi.json()["transfer_method"] == "ssh_stdout"


def test_switch_profile_rejects_vendors_without_a_switch_command_set():
    with TestClient(app) as client:
        rejected = client.post(
            "/api/device-configs/preview",
            json={**device_password_plan(), "vendor": "vyos", "device_type": "switch"},
        )
        capabilities = client.get("/api/device-configs/vendors")

    assert rejected.status_code == 422
    assert "does not provide a switch collection profile" in str(rejected.json())
    assert capabilities.status_code == 200
    assert capabilities.json()["device_types_by_vendor"]["vyos"] == ["router", "firewall"]
    assert capabilities.json()["device_types_by_vendor"]["cisco"] == [
        "router", "firewall", "switch"
    ]


def test_key_preview_never_claims_a_remote_temporary_file_workflow():
    body = device_password_plan()
    body.update({"authentication_mode": "key", "key_path": "/keys/operator-key"})
    with TestClient(app) as client:
        response = client.post("/api/device-configs/preview", json=body)

    assert response.status_code == 200
    data = response.json()
    phases = [step["phase"] for step in data["execution_steps"]]
    assert data["transfer_method"] == "ssh_stdout"
    assert data["remote_output_path"] is None
    assert data["scp_command"] is None
    assert phases == [
        "Validate local SSH key",
        "Start accountability capture",
        "Capture command history",
        "Run read-only device collection",
        "Retain streamed output",
    ]


def test_device_preview_rejects_configuration_and_shell_control_commands():
    for command in ("configure", "show version; reboot", "show version | sh"):
        body = device_password_plan()
        body["additional_commands"] = [command]
        with TestClient(app) as client:
            response = client.post("/api/device-configs/preview", json=body)

        assert response.status_code == 422


def test_interactive_password_workflow_requires_https_before_starting_ssh():
    with TestClient(app) as client:
        response = client.post("/api/device-configs/interactive/start", json=device_password_plan())

    assert response.status_code == 400
    assert "HTTPS" in response.json()["detail"]


def test_interactive_ssh_uses_the_pty_as_its_controlling_terminal():
    plan = DeviceConfigPlan.model_validate(device_password_plan())
    command = _interactive_master_args(plan, Path("/tmp/control.sock"))

    assert command[:3] == ["setsid", "--ctty", "ssh"]
    assert "PreferredAuthentications=keyboard-interactive,password" in command
    assert command[-1] == "admin@192.0.2.1"


def test_device_page_has_one_time_password_dialog_and_reusable_collection_settings():
    with TestClient(app) as client:
        response = client.get("/device-config")

    assert response.status_code == 200
    assert 'autocomplete="new-password"' in response.text
    assert "Start SSH and collect" in response.text
    assert "Copy collection settings" in response.text
    assert "Reusable collection profiles" in response.text
    assert "Additional read-only commands" in response.text
    assert "Cleanup status" in response.text
    assert "Device name (optional)" in response.text
    assert "Choose a device found by Nmap" in response.text
    assert "loadDiscoveredDevices" in response.text
    assert "credentials_stored" not in response.text
    assert "Secure password transport is mandatory" in response.text
    assert "loopback-only development address" in response.text
    assert 'data-guide-heading="Interrupted collections and copies"' in response.text
    assert "Collection describes device contact" in response.text
    assert "Saved analysis describes local work on retained files and never reconnects to the device" in response.text
    assert "will not restart that contact" in response.text
    assert "former SSH or capture process stopped" in response.text


def test_config_candidate_can_be_added_to_saved_networks_and_then_disappears(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("b" * 32)
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": "b" * 32,
                "status": "uploaded",
                "device_name": "Distribution Router",
                "device_address": "192.0.2.10",
                "vendor": "cisco",
            }
        )
    )
    (run_dir / "uploaded-running-config.txt").write_text(
        """interface GigabitEthernet0/2
description USERS
ip address 10.80.0.1 255.255.255.0
"""
    )
    monkeypatch.setattr("app.poc.DB_PATH", db_path)
    monkeypatch.setattr("app.network_map.DB_PATH", db_path)
    monkeypatch.setattr("app.network_map.CONFIG_DIR", config_dir)

    with TestClient(app) as client:
        pending = client.get("/api/device-configs/network-candidates")
        candidate = pending.json()["candidates"][0]
        saved = client.post(
            "/api/saved-networks",
            json={
                "name": candidate["suggested_name"],
                "cidr": candidate["cidr"],
                "description": candidate["description"],
                "category": candidate["category"],
                "tags": candidate["tags"],
                "created_by": "operator",
            },
        )
        remaining = client.get("/api/device-configs/network-candidates")
        saved_list = client.get("/api/saved-networks")

    assert pending.status_code == 200
    assert candidate["cidr"] == "10.80.0.0/24"
    assert saved.status_code == 201
    assert remaining.json()["candidates"] == []
    assert saved_list.json()[0]["cidr"] == "10.80.0.0/24"
