from __future__ import annotations

import json

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.hunting import (
    build_hunting_analysis,
    categorize_port,
    compare_hunting_results,
    correlate_hunting_identity,
    merge_hunting_analyses,
)
from app.main import _hunting_subnets, app
from app.database import connect_database
from app.evidence_retirement import (
    EvidenceRetirementAdapter,
    init_evidence_retirement_storage,
    retire_evidence,
)
from app.evidence_retirement_sources import DEVICE_COLLECTION, NMAP_IMPORT, NMAP_SCAN_RUN
from app.identity import enrich_analysis_macs
from app.poc import init_poc_storage


def host(ip: str, ports: list[dict]) -> dict:
    return {
        "ip": ip,
        "hostname": f"host-{ip.rsplit('.', 1)[-1]}",
        "state": "up",
        "os_group": "Linux server",
        "ports": ports,
    }


def port(number: int, service: str, product: str = "", version: str = "") -> dict:
    return {
        "protocol": "tcp",
        "port": number,
        "state": "open",
        "service": service,
        "product": product,
        "version": version,
    }


def test_direct_hunt_refuses_a_group_containing_retired_scan_evidence(
    tmp_path, monkeypatch,
):
    import app.main as main

    db_path = tmp_path / "analyzer.db"
    run_id = "retired-hunt-run"
    manifest = {
        "run_id": run_id,
        "created_at": "2026-11-05T12:00:00Z",
        "completed_at": "2026-11-05T12:01:00Z",
        "status": "completed",
        "chunk_count": 1,
        "chunk_number": 1,
        "targets": ["192.0.2.0/24"],
    }
    init_poc_storage(db_path)
    init_evidence_retirement_storage(db_path)
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    (run_dir / "scan.xml").write_text("<nmaprun/>", encoding="utf-8")
    retire_evidence(
        db_path,
        source_family=NMAP_SCAN_RUN,
        encounter_id=run_id,
        actor="hunt-retirement-test",
        reason="exclude incorrect Hunt source",
        adapter=EvidenceRetirementAdapter(
            lambda _db, value: {"encounter_id": value},
            lambda _db, _value: None,
        ),
    )
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "list_scan_run_plans", lambda limit=5000: [manifest])
    monkeypatch.setattr(main, "run_directory", lambda _run_id: run_dir)

    with pytest.raises(HTTPException) as error:
        main._hunting_group(run_id)

    assert error.value.status_code == 409
    assert "retired evidence" in str(error.value.detail)


def test_direct_hunt_withholds_result_when_scan_is_retired_during_analysis(
    tmp_path, monkeypatch,
):
    import app.main as main

    db_path = tmp_path / "analyzer.db"
    run_id = "hunt-analysis-retirement-race"
    manifest = {
        "run_id": run_id,
        "created_at": "2026-11-05T12:00:00Z",
        "completed_at": "2026-11-05T12:01:00Z",
        "status": "completed",
        "chunk_count": 1,
        "chunk_number": 1,
        "targets": ["192.0.2.0/24"],
    }
    init_poc_storage(db_path)
    init_evidence_retirement_storage(db_path)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "_hunting_group", lambda _run_id: [manifest])
    monkeypatch.setattr(main, "_run_group_analysis_with_overrides", lambda _group: {})

    def build_then_retire(*_args, **_kwargs):
        retire_evidence(
            db_path,
            source_family=NMAP_SCAN_RUN,
            encounter_id=run_id,
            actor="hunt-retirement-test",
            reason="retire while direct Hunt is calculating",
            adapter=EvidenceRetirementAdapter(
                lambda _db, value: {"encounter_id": value},
                lambda _db, _value: None,
            ),
        )
        return {"source": {}, "hosts": [], "findings": []}

    monkeypatch.setattr(main, "build_hunting_analysis", build_then_retire)
    monkeypatch.setattr(main, "correlate_hunting_identity", lambda result, *_a, **_k: result)
    monkeypatch.setattr("app.network_map.build_topology", lambda: {"nodes": []})
    monkeypatch.setattr(main, "load_retained_searchsploit_candidates", lambda *_a, **_k: [])
    monkeypatch.setattr(main, "classify_searchsploit_exposure", lambda *_a, **_k: {})
    monkeypatch.setattr(main, "list_saved_networks", lambda *_a, **_k: [])
    monkeypatch.setattr(main, "_latest_device_reachability_evidence", lambda: [])

    with pytest.raises(HTTPException) as error:
        main.analyze_hunting_scan(run_id)

    assert error.value.status_code == 409
    assert "retired evidence" in str(error.value.detail)


def test_hunt_comparison_withholds_result_when_scan_is_retired_during_compare(
    tmp_path, monkeypatch,
):
    import app.main as main

    db_path = tmp_path / "analyzer.db"
    before_id = "hunt-compare-before"
    after_id = "hunt-compare-after"
    init_poc_storage(db_path)
    init_evidence_retirement_storage(db_path)
    monkeypatch.setattr(main, "DB_PATH", db_path)

    def saved(run_id, completed_at):
        manifest = {
            "run_id": run_id,
            "created_at": completed_at,
            "completed_at": completed_at,
            "status": "completed",
            "chunk_count": 1,
            "chunk_number": 1,
            "targets": ["192.0.2.0/24"],
        }
        return {
            "manifests": [manifest],
            "group": {
                "group_id": f"run:{run_id}",
                "run_ids": [run_id],
                "created_at": completed_at,
                "completed_at": completed_at,
                "display_name": run_id,
                "scope": {"targets": ["192.0.2.0/24"]},
            },
            "analysis": {},
            "provenance": {"children": []},
        }

    retained = {
        before_id: saved(before_id, "2026-11-05T12:00:00Z"),
        after_id: saved(after_id, "2026-11-05T13:00:00Z"),
    }
    monkeypatch.setattr(
        main, "_prepared_scan_group_or_http", lambda run_id: retained[run_id],
    )
    monkeypatch.setattr(main, "build_hunting_analysis", lambda *_a, **_k: {})
    monkeypatch.setattr(main, "coverage_warnings", lambda *_a, **_k: [])

    def compare_then_retire(*_args, **_kwargs):
        retire_evidence(
            db_path,
            source_family=NMAP_SCAN_RUN,
            encounter_id=after_id,
            actor="hunt-retirement-test",
            reason="retire while Hunt comparison is calculating",
            adapter=EvidenceRetirementAdapter(
                lambda _db, value: {"encounter_id": value},
                lambda _db, _value: None,
            ),
        )
        return {"summary": {}}

    monkeypatch.setattr(main, "compare_hunting_results", compare_then_retire)

    with pytest.raises(HTTPException) as error:
        main.compare_hunting_scans(before_id, after_id)

    assert error.value.status_code == 409
    assert "retired evidence" in str(error.value.detail)


@pytest.mark.parametrize("source_family", [NMAP_IMPORT, DEVICE_COLLECTION])
def test_network_hunt_withholds_cross_source_retirement_during_enrichment(
    tmp_path, monkeypatch, source_family,
):
    import app.main as main

    db_path = tmp_path / "analyzer.db"
    encounter_id = f"{source_family}-hunt-race"
    init_poc_storage(db_path)
    init_evidence_retirement_storage(db_path)
    monkeypatch.setattr(main, "DB_PATH", db_path)

    def build_then_retire():
        retire_evidence(
            db_path,
            source_family=source_family,
            encounter_id=encounter_id,
            actor="hunt-retirement-test",
            reason="retire correlated evidence while Hunt is calculating",
            adapter=EvidenceRetirementAdapter(
                lambda _db, value: {"encounter_id": value},
                lambda _db, _value: None,
            ),
        )
        return {
            "hosts": [], "findings": [], "warnings": [],
            "source": {"scope_summaries": []},
        }

    monkeypatch.setattr(main, "_latest_network_evidence", build_then_retire)
    monkeypatch.setattr(main, "load_retained_searchsploit_candidates", lambda *_a: [])
    monkeypatch.setattr(main, "classify_searchsploit_exposure", lambda *_a, **_k: {})
    monkeypatch.setattr(main, "list_saved_networks", lambda *_a, **_k: [])
    monkeypatch.setattr(main, "_latest_device_reachability_evidence", lambda: [])

    with pytest.raises(HTTPException) as error:
        main.analyze_hunting_network()

    assert error.value.status_code == 409
    assert "changed while Hunt was calculating" in str(error.value.detail)


def test_current_hunt_skips_incomplete_multipart_groups(tmp_path, monkeypatch):
    import app.main as main

    run_id = "c" * 32
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    (run_dir / "scan.xml").write_text("<nmaprun/>", encoding="utf-8")
    monkeypatch.setattr(main, "run_directory", lambda _run_id: run_dir)
    manifests = [{
        "run_id": run_id,
        "created_at": "2026-11-05T12:00:00Z",
        "completed_at": "2026-11-05T12:01:00Z",
        "status": "completed",
        "schedule_batch_id": "missing-second-chunk",
        "chunk_count": 2,
        "chunk_number": 1,
        "_comparison_xml_available": True,
    }]

    assert main._latest_hunting_groups(manifests) == []


@pytest.mark.parametrize("state", [None, "", "open|filtered"])
def test_unclassified_service_does_not_claim_exposure(state):
    item = {**port(8022, "unknown"), "state": state}
    finding, = categorize_port(item)
    assert finding["match_basis"] == ["scan port observation"]
    assert "exposed" not in finding["category"].lower()


def test_missing_port_state_stays_unknown_in_hunt():
    service = port(22, "ssh")
    service.pop("state")
    result = build_hunting_analysis({"hosts": [host("192.0.2.8", [service])]})
    assert result["findings"]
    assert all(item["state"] is None for item in result["findings"])


def test_category_rules_support_nonstandard_ports_and_multiple_categories():
    ssh = categorize_port(port(2222, "ssh", "OpenSSH"))
    mixed = categorize_port(port(443, "ldap", "Directory gateway"))

    assert ssh[0]["category"] == "Remote Access & Administration"
    assert ssh[0]["capability_state"] == "observed"
    assert ssh[0]["nonstandard_port"] is True
    assert ssh[1]["category"] == "File Transfer"
    assert ssh[1]["capability_state"] == "inferred"
    assert ssh[1]["evidence_states"] == ["exposed", "inferred"]
    assert ssh[1]["match_basis"] == [
        "capability inference: SSH may provide SCP/SFTP file transfer"
    ]
    assert {item["category"] for item in mixed} == {
        "Web Applications & APIs", "Directory & Identity",
    }
    assert {item["capability_state"] for item in mixed} == {"inferred", "observed"}


def test_ssh_on_8022_is_nonstandard_but_unidentified_8022_is_not_guessed():
    ssh = categorize_port(port(8022, "ssh", "OpenSSH"))
    unknown = categorize_port(port(8022, "unknown", ""))

    remote = next(
        item for item in ssh
        if item["category"] == "Remote Access & Administration"
    )
    assert remote["capability_state"] == "observed"
    assert remote["nonstandard_port"] is True
    assert unknown == [{
        "category": "Unknown / Other Service",
        "capability_state": "exposed",
        "evidence_states": ["exposed"],
        "standard_port": False,
        "nonstandard_port": False,
        "match_basis": ["scan port observation"],
    }]


def test_host_service_summary_preserves_nonstandard_signal_across_capabilities():
    result = build_hunting_analysis({
        "hosts": [host("10.0.0.10", [port(443, "ldap", "Directory gateway")])]
    })

    services = result["hosts"][0]["services"]
    assert len(services) == 1
    assert services[0]["port"] == 443
    assert services[0]["nonstandard_port"] is True


def test_explicit_sftp_is_observed_file_transfer_evidence():
    findings = categorize_port(port(22, "sftp", "OpenSSH"))
    file_transfer = next(
        item for item in findings if item["category"] == "File Transfer"
    )

    assert file_transfer["capability_state"] == "observed"
    assert "observed" in file_transfer["evidence_states"]
    assert any(
        basis.startswith("fingerprint:") for basis in file_transfer["match_basis"]
    )


def test_dataset_catalog_supports_authentication_and_only_activates_matches():
    result = build_hunting_analysis({
        "hosts": [host("10.0.0.10", [port(88, "kerberos-sec")])]
    })

    assert {item["name"] for item in result["datasets"]} == {"Authentication"}
    assert result["categories"] == result["datasets"]
    catalog = {item["name"]: item for item in result["dataset_catalog"]}
    assert len(catalog) == 26
    assert catalog["Authentication"]["active"] is True
    assert catalog["Routing & Network Control Plane"]["active"] is False
    assert catalog["Firewall, NAT & Policy"]["source_types"] == ["network_device"]


def test_hunting_analysis_distinguishes_capability_evidence_and_keeps_unknown_services():
    result = build_hunting_analysis(
        {
            "hosts": [
                host(
                    "10.0.0.10",
                    [
                        port(22, "ssh", "OpenSSH", "9.2"),
                        port(2222, "ssh", "OpenSSH", "8.9"),
                        port(31337, "unknown"),
                    ],
                )
            ],
            "warnings": ["Limited UDP coverage"],
        },
        evidence={"display_name": "Authorized test scan"},
    )

    assert result["host_count"] == 1
    assert result["finding_count"] == 5
    assert result["nonstandard_finding_count"] == 1
    assert result["categories"] == [
        {"name": "Remote Access & Administration", "finding_count": 2},
        {"name": "File Transfer", "finding_count": 2},
        {"name": "Unknown / Other Service", "finding_count": 1},
    ]
    assert result["capability_states"]["correlated"] == 1
    assert result["capability_states"]["observed"] == 2
    assert result["capability_states"]["inferred"] == 3
    assert result["capability_states"]["exposed"] == 5
    assert result["warnings"] == ["Limited UDP coverage"]
    unknown = next(item for item in result["findings"] if item["port"] == 31337)
    assert unknown["capability_state"] == "exposed"
    transfers = [
        item for item in result["findings"] if item["category"] == "File Transfer"
    ]
    assert len(transfers) == 2
    assert {item["capability_state"] for item in transfers} == {"inferred"}


def test_hunting_inventory_keeps_hosts_without_findings_and_builds_filter_facets():
    result = build_hunting_analysis(
        {
            "hosts": [
                host("10.0.0.10", [port(443, "https")]),
                {**host("10.0.0.20", []), "os": "Windows 11", "device_type": "workstation"},
            ]
        },
        evidence={"completed_at": "2026-09-11T12:00:00+00:00"},
        subnets=["10.0.0.0/24"],
    )

    assert result["host_count"] == 2
    assert result["hosts_with_findings_count"] == 1
    assert result["hosts"][1]["finding_count"] == 0
    assert {item["name"] for item in result["facets"]["subnets"]} == {"10.0.0.0/24"}
    assert {item["name"] for item in result["facets"]["device_types"]} >= {
        "Server", "Workstation",
    }


def test_hunt_subnet_facets_keep_networks_but_not_host_sized_manual_targets():
    group = [{
        "saved_networks": [{"name": "Operations", "cidr": "10.20.0.0/24"}],
        "target_selection": {
            "manual_targets": ["10.30.0.25", "10.40.0.19/24", "10.50.0.1/32"]
        },
    }]

    assert _hunting_subnets(group) == ["10.20.0.0/24", "10.40.0.0/24"]


def test_hunting_replaces_weak_general_purpose_role_with_server_evidence():
    result = build_hunting_analysis({
        "hosts": [{
            **host("10.0.0.20", [port(445, "microsoft-ds")]),
            "os_group": "Microsoft Windows Server 2016",
            "device_type": "general purpose",
        }]
    })

    assert result["hosts"][0]["device_type"] == "Server"


def test_hunting_recognizes_firewall_appliance_even_if_scanner_says_server():
    result = build_hunting_analysis({
        "hosts": [{
            **host("10.0.0.1", [port(443, "https", "pfSense")]),
            "os_group": "FreeBSD server",
            "device_type": "server",
        }]
    })

    assert result["hosts"][0]["device_type"] == "Firewall"


def test_hunting_exposes_service_based_os_inference_without_overwriting_os():
    result = build_hunting_analysis({
        "hosts": [{
            "ip": "10.0.0.100",
            "hostname": "",
            "state": "up",
            "os": "",
            "os_group": "Unclassified",
            "ports": [
                port(135, "msrpc", "Microsoft Windows RPC"),
                port(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
                port(445, "microsoft-ds"),
            ],
        }]
    })

    host_item = result["hosts"][0]
    assert host_item["os"] == ""
    assert host_item["os_inference"]["family"] == "Windows"
    assert host_item["os_filter"] == "Windows (inferred)"
    assert result["facets"]["operating_systems"] == [{
        "name": "Windows (inferred)", "host_count": 1,
    }]
    assert all(
        finding["os_inference"]["family"] == "Windows"
        for finding in result["findings"]
    )


def test_topology_vendor_enrichment_recalculates_os_inference():
    result = build_hunting_analysis({
        "hosts": [{
            "ip": "10.0.0.2",
            "state": "up",
            "os_group": "Unclassified",
            "ports": [port(22, "ssh", "Dropbear sshd")],
        }]
    })
    assert result["hosts"][0]["os_inference"]["family"] == "Linux / Unix-like"

    correlated = correlate_hunting_identity(result, {"nodes": [{
        "ip": "10.0.0.2",
        "addresses": ["10.0.0.2"],
        "vendor": "Ubiquiti",
    }]})

    assert correlated["hosts"][0]["os_inference"]["family"] == "Network appliance"
    assert all(
        finding["os_inference"]["family"] == "Network appliance"
        for finding in correlated["findings"]
    )


def test_network_hunt_groups_same_service_without_claiming_a_disputed_version():
    newer = build_hunting_analysis(
        {"hosts": [host("10.0.0.10", [port(22, "ssh", "OpenSSH", "9.2")])]},
        evidence={"completed_at": "2026-09-11T12:00:00+00:00"},
        subnets=["10.0.0.0/24"],
    )
    older = build_hunting_analysis(
        {"hosts": [host("10.0.0.10", [port(22, "ssh", "OpenSSH", "8.9")])]},
        evidence={"completed_at": "2026-09-10T12:00:00+00:00"},
        subnets=["10.0.0.0/24"],
    )

    result = merge_hunting_analyses([newer, older])

    assert result["host_count"] == 1
    assert result["finding_count"] == 2
    assert {item["category"] for item in result["findings"]} == {
        "Remote Access & Administration", "File Transfer",
    }
    assert all(item["mixed_service"] and item["version"] is None for item in result["findings"])
    assert all(item["product"] == "OpenSSH" for item in result["findings"])
    assert newer["findings"][0]["version"] == "9.2"
    assert older["findings"][0]["version"] == "8.9"


def test_report_dates_preserve_source_offset_and_leave_missing_time_unknown():
    from copy import deepcopy
    from app.main import _comparison_evidence

    sources = [
        {"run_id": "reported", "completed_at": "2026-11-01T01:30:00.123-05:00"},
        {"run_id": "missing", "created_at": "2026-11-02T00:00:00+00:00"},
    ]
    original = deepcopy(sources)
    rows = _comparison_evidence(sources, {"run_ids": ["reported", "missing"]})["sources"]
    assert [item["timestamp"] for item in rows] == [original[0]["completed_at"], None]
    assert sources == original


def test_source_times_and_links_stay_with_the_original_reports():
    from app.main import _comparison_evidence

    def scan(run_id, when):
        manifest = {"run_id": run_id, "completed_at": when, "created_at": "2025-01-01"}
        refs = _comparison_evidence([manifest], {"run_ids": [run_id]})
        row = dict(host("192.0.2.5", [port(443, "https")]), mac="00:11:22:33:44:55")
        return build_hunting_analysis(
            {"hosts": [row], "coverage": {"source": "nmap_xml"}},
            evidence={**manifest, "evidence": refs},
        )

    newer = scan("newer", "2026-02-02")
    older = scan("older", "2026-01-01")
    unknown = scan("unknown", None)
    assert unknown["hosts"][0]["scan_coverages"][0]["observed_at"] is None
    merged = merge_hunting_analyses([newer, older, unknown])
    config = {"kind": "configuration_output", "timestamp": "2026-03-03", "url": "/config"}
    result = correlate_hunting_identity(merged, {"nodes": [{
        "id": "device", "kind": "device", "ip": "192.0.2.5",
        "addresses": ["192.0.2.5"], "sources": [config],
    }]}, include_configuration_devices=True)
    row = result["hosts"][0]
    assert [r["timestamp"] for r in row["source_refs"]] == [
        "2026-02-02", "2026-01-01", None, "2026-03-03",
    ]
    assert row["mac_provenance"]["source_url"] is None
    assert row["mac_provenance"]["timestamp"] is None
    assert len(newer["hosts"][0]["source_refs"]) == 1
    assert len(merged["hosts"][0]["source_refs"]) == 3
    assert all(len(c["source_refs"]) == 1 for c in row["scan_coverages"])
    assert result["findings"]
    assert all(config not in f["source_refs"] for f in result["findings"] if f.get("port"))


def test_hunting_retains_per_host_scan_coverage_across_network_merge():
    tcp = {
        "source": "nmap_xml",
        "scan_types": [{"type": "syn", "protocol": "TCP", "services": "22,80"}],
    }
    udp = {
        "source": "nmap_xml",
        "scan_types": [{"type": "udp", "protocol": "UDP", "services": "53"}],
    }
    newer = build_hunting_analysis(
        {"hosts": [{**host("10.0.0.10", []), "scan_coverages": [tcp]}]},
        evidence={"completed_at": "2026-09-12T12:00:00+00:00"},
    )
    older = build_hunting_analysis(
        {"hosts": [{**host("10.0.0.10", []), "scan_coverages": [udp]}]},
        evidence={"completed_at": "2026-09-11T12:00:00+00:00"},
    )

    result = merge_hunting_analyses([newer, older])

    coverages = result["hosts"][0]["scan_coverages"]
    assert len(coverages) == 2
    assert {item["scan_types"][0]["protocol"] for item in coverages} == {"TCP", "UDP"}
    assert {item["observed_at"] for item in coverages} == {
        "2026-09-12T12:00:00+00:00", "2026-09-11T12:00:00+00:00",
    }


def test_network_hunt_adds_configuration_devices_without_claiming_nmap_observation():
    result = build_hunting_analysis({
        "hosts": [host("10.0.0.10", [port(22, "ssh", "OpenSSH")])]
    })
    topology = {"nodes": [{
        "id": "ip:192.0.2.10",
        "kind": "device",
        "ip": "192.0.2.10",
        "addresses": ["192.0.2.10", "10.80.0.1"],
        "hostname": "Core router",
        "role": "router",
        "vendor": "cisco",
        "interfaces": [{"name": "Gi0/1", "address": "10.80.0.1/24"}],
        "routes": [],
        "sources": [{
            "kind": "device_configuration",
            "label": "cisco router configuration",
            "timestamp": "2026-09-11T12:00:00+00:00",
            "url": "/api/device-configs/config/files/manifest.json",
        }],
    }]}

    correlated = correlate_hunting_identity(
        result, topology, include_configuration_devices=True
    )

    assert correlated["host_count"] == 2
    assert correlated["nmap_host_count"] == 1
    assert correlated["configuration_device_count"] == 1
    assert correlated["configuration_only_device_count"] == 1
    device = next(item for item in correlated["hosts"] if item["device_type"] == "Router")
    assert device["evidence_origin"] == "configuration_only"
    assert device["subnet"] == "10.80.0.0/24"
    finding = next(
        item for item in correlated["findings"]
        if item["category"] == "Routing & Network Control Plane"
    )
    assert finding["port"] is None
    assert finding["evidence_states"] == ["configuration"]
    assert finding["evidence_kind"] == "device_configuration"


def test_network_hunt_correlates_matching_configuration_device_without_duplication():
    result = build_hunting_analysis({
        "hosts": [host("10.0.0.1", [port(443, "https")])]
    })
    topology = {"nodes": [{
        "id": "ip:10.0.0.1",
        "kind": "device",
        "ip": "10.0.0.1",
        "addresses": ["10.0.0.1"],
        "hostname": "Edge firewall",
        "role": "firewall",
        "vendor": "pfsense",
        "interfaces": [],
        "routes": [],
        "sources": [{
            "kind": "configuration_output",
            "label": "firewall config.xml",
            "timestamp": "2026-09-11T12:00:00+00:00",
            "url": "/api/device-configs/firewall/files/config.xml",
        }],
    }]}

    correlated = correlate_hunting_identity(
        result, topology, include_configuration_devices=True
    )

    assert correlated["host_count"] == 1
    assert correlated["nmap_host_count"] == 1
    assert correlated["configuration_device_count"] == 1
    assert correlated["configuration_only_device_count"] == 0
    assert correlated["hosts"][0]["evidence_origin"] == "nmap_and_configuration"
    assert correlated["hosts"][0]["device_type"] == "Firewall"
    assert {item["category"] for item in correlated["findings"]} == {
        "Web Applications & APIs", "Firewall, NAT & Policy",
    }


def test_analysis_mac_enrichment_prefers_router_neighbor_evidence_and_marks_provenance():
    analysis = {"hosts": [host("10.0.0.10", [])], "mac_count": 0}
    topology = {"nodes": [{
        "ip": "10.0.0.10",
        "addresses": ["10.0.0.10"],
        "mac_observations": [{
            "mac": "00:11:22:33:44:55",
            "vendor": "Example Vendor",
            "protocol": "arp",
            "interface": "lan0",
            "segment": "10.0.0.0/24",
            "source_kind": "arp_neighbor_table",
            "source_label": "Core firewall ARP table",
            "source_url": "/api/device-configs/abc/files/stdout.txt",
            "last_observed": "2026-09-11T12:00:00+00:00",
        }],
    }]}

    result = enrich_analysis_macs(analysis, topology)

    assert result["hosts"][0]["mac"] == "00:11:22:33:44:55"
    assert result["hosts"][0]["vendor"] == "Example Vendor"
    assert result["hosts"][0]["mac_provenance"]["indirect"] is True
    assert result["hosts"][0]["mac_provenance"]["origin"] == "Router/firewall neighbor table"
    assert result["correlated_mac_count"] == 1


def test_hunting_comparison_reports_added_removed_and_changed_capabilities():
    before = build_hunting_analysis(
        {"hosts": [host("10.0.0.10", [port(8080, "http", "nginx", "1.20")])]},
        evidence={"display_name": "Before"},
    )
    after = build_hunting_analysis(
        {
            "hosts": [
                host(
                    "10.0.0.10",
                    [
                        port(8080, "http", "nginx", "1.24"),
                        port(2222, "ssh", "OpenSSH", "9.2"),
                    ],
                )
            ]
        },
        evidence={"display_name": "After"},
    )

    missing = compare_hunting_results(before, after)
    assert missing["summary"]["findings_not_assessed"] == 2
    assert not missing["findings_added"] and not missing["host_category_changes"]
    from test_run_comparison import coverage
    before["hosts"][0]["observed_ports"] = [{"protocol": "tcp", "port": 2222, "state": "closed"}]
    before["hosts"][0]["scan_coverages"] = [coverage("tcp", "2222")]
    result = compare_hunting_results(before, after)

    assert result["summary"] == {
        "findings_not_assessed": 0,
        "findings_added": 2,
        "findings_removed": 0,
        "findings_changed": 1,
        "hosts_with_category_changes": 1,
        "hosts_not_assessed": 0,
    }
    assert {item["category"] for item in result["findings_added"]} == {
        "Remote Access & Administration", "File Transfer",
    }
    assert "version" in result["findings_changed"][0]["changes"]
    assert set(result["host_category_changes"][0]["categories_added"]) == {
        "Remote Access & Administration", "File Transfer",
    }


def test_hunting_api_uses_retained_scan_groups(tmp_path, monkeypatch):
    db_path = tmp_path / "analyzer.db"
    init_poc_storage(db_path)
    before_id, after_id = "a" * 32, "b" * 32
    manifests = [
        {
            "run_id": after_id,
            "display_name": "Current hunt",
            "created_at": "2026-09-11T12:00:00+00:00",
            "completed_at": "2026-09-11T12:05:00+00:00",
            "status": "completed",
            "targets": ["10.0.0.0/24"],
            "profile": "safe",
        },
        {
            "run_id": before_id,
            "display_name": "Baseline hunt",
            "created_at": "2026-09-10T12:00:00+00:00",
            "completed_at": "2026-09-10T12:05:00+00:00",
            "status": "completed",
            "targets": ["10.0.0.0/24"],
            "profile": "safe",
        },
    ]
    for manifest, ports in (
        (manifests[0], '<port protocol="tcp" portid="2222"><state state="open"/><service name="ssh" product="OpenSSH"/></port>'),
        (manifests[1], '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>'),
    ):
        run_dir = tmp_path / manifest["run_id"]
        run_dir.mkdir()
        (run_dir / "scan.xml").write_text(
            f'<nmaprun args="nmap 10.0.0.10"><host><status state="up"/><address addr="10.0.0.10" addrtype="ipv4"/><ports>{ports}</ports></host><host><status state="up" reason="user-set"/><address addr="10.0.0.11" addrtype="ipv4"/></host><runstats><hosts up="2" down="0" total="2"/></runstats></nmaprun>',
            encoding="utf-8",
        )
        with connect_database(db_path) as connection:
            connection.execute(
                "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    manifest["run_id"], manifest["created_at"], manifest["status"],
                    "analyst", "test", "host", "eth0", manifest["profile"],
                    json.dumps(manifest, sort_keys=True),
                ),
            )
    monkeypatch.setattr("app.main.DB_PATH", db_path)
    monkeypatch.setattr("app.main.list_scan_run_plans", lambda limit=5000: manifests)
    monkeypatch.setattr("app.main.run_directory", lambda run_id: tmp_path / run_id)
    monkeypatch.setattr("app.network_map.build_topology", lambda: {"nodes": []})
    def saved(manifest, analysis):
        return {
            "manifests": [manifest],
            "group": {
                "group_id": f"run:{manifest['run_id']}",
                "run_ids": [manifest["run_id"]],
                "created_at": manifest["created_at"],
                "completed_at": manifest["completed_at"],
                "display_name": manifest["display_name"],
                "scope": {"fingerprint": "10.0.0.0/24", "targets": manifest["targets"]},
                "saved_networks": [],
            },
            "analysis": analysis,
            "provenance": {"composition_version": "test", "children": []},
        }
    retained = {
        before_id: saved(manifests[1], {"hosts": [host("10.0.0.10", [port(80, "http", "nginx")])]}),
        after_id: saved(manifests[0], {"hosts": [host("10.0.0.10", [port(2222, "ssh", "OpenSSH")])]}),
    }
    monkeypatch.setattr(
        "app.main.load_prepared_scan_group",
        lambda db_path, data_dir, run_id: retained[run_id],
    )
    monkeypatch.setattr(
        "app.main.list_prepared_scan_groups",
        lambda db_path, data_dir, limit=25, offset=0: {
            "items": [retained[after_id], retained[before_id]][offset:offset + limit],
            "unavailable": [],
            "pagination": {"limit": limit, "offset": offset, "total": 2, "has_more": offset + limit < 2},
        },
    )
    monkeypatch.setattr(
        "app.main.list_prepared_scan_group_metadata",
        lambda db_path: [
            {
                "manifests": item["manifests"], "group": item["group"],
                "selection_run_id": item["group"]["run_ids"][-1],
            }
            for item in (retained[after_id], retained[before_id])
        ],
    )

    with TestClient(app) as client:
        analysis = client.get(f"/api/hunting/{after_id}")
        network = client.get("/api/hunting/network")
        current_evidence = client.get("/api/analysis/network")
        network_changes = client.get("/api/analysis/network-changes")
        comparison = client.get(
            f"/api/hunting/compare?before={before_id}&after={after_id}"
        )

    assert analysis.status_code == 200
    findings = analysis.json()["findings"]
    remote = next(
        item for item in findings
        if item["category"] == "Remote Access & Administration"
    )
    transfer = next(item for item in findings if item["category"] == "File Transfer")
    assert remote["nonstandard_port"] is True
    assert transfer["capability_state"] == "inferred"
    assert analysis.json()["source"]["evidence"]["sources"][0]["url"].endswith(
        f"/{after_id}/artifacts/xml"
    )
    assert comparison.status_code == 200
    assert comparison.json()["summary"]["findings_added"] == 0
    assert comparison.json()["summary"]["findings_removed"] == 0
    assert comparison.json()["summary"]["findings_not_assessed"] == 3
    assert not comparison.json()["coverage_compatible"]
    assert network.status_code == 200
    assert network.json()["status"] == "hunting_network_complete"
    assert network.json()["source"]["scan_count"] == 1
    assert network.json()["facets"]["subnets"][0]["name"] == "10.0.0.0/24"
    assert any(
        warning.startswith("Current hunt (10.0.0.0/24): Nmap -Pn assumed")
        for warning in network.json()["warnings"]
    )
    assert current_evidence.status_code == 200
    assert current_evidence.json()["status"] == "analysis_network_complete"
    assert current_evidence.json()["host_count"] == network.json()["host_count"]
    source = current_evidence.json()["hosts"][0]["source_refs"][0]
    assert source["analysis_url"] == f"/analysis?run={after_id}"
    assert source["run_id"] == after_id
    assert network_changes.status_code == 200
    assert network_changes.json()["status"] == "network_changes_complete"
    assert network_changes.json()["scope_count"] == 1
    assert network_changes.json()["compared_scope_count"] == 1
    assert source["timestamp"] == manifests[0]["completed_at"]
    assert network_changes.json()["summary"]["hosts_changed"] == 0
    assert network_changes.json()["summary"]["ports_added"] == 0
    assert network_changes.json()["summary"]["ports_removed"] == 0
    assert network_changes.json()["summary"]["ports_not_assessed"] == 2


def test_analyze_network_controls_keep_routes_separate_from_policy(monkeypatch):
    monkeypatch.setattr(
        "app.main._latest_device_reachability_evidence",
        lambda: [{
            "device": {"name": "Edge", "roles": ["router", "firewall"]},
            "route_analysis": {"routes": [{"network": "10.0.0.0/24"}]},
            "policy": {
                "firewall_acl": [{"raw": "deny tcp any any eq 22"}],
                "nat": [{"raw": "masquerade"}],
            },
        }],
    )

    with TestClient(app) as client:
        response = client.get("/api/analysis/network-controls")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "network_controls_complete"
    assert payload["device_count"] == 1
    assert payload["route_count"] == 1
    assert payload["policy_count"] == 1
    assert payload["nat_count"] == 1
    assert payload["devices"][0]["route_analysis"]["route_total"] == 1
    assert payload["devices"][0]["route_analysis"]["route_match_count"] == 1
    assert "possible forwarding path" in payload["disclaimer"]


def test_analyze_network_controls_bounds_large_route_payloads_and_defaults_local(monkeypatch):
    routes = [
        {"network": f"10.0.{index}.0/24", "protocol": "static"}
        for index in range(100)
    ]
    routes.append({
        "network": "192.0.2.0/24", "protocol": "connected", "direct": True,
    })
    monkeypatch.setattr(
        "app.main._latest_device_reachability_evidence",
        lambda: [{
            "run_id": "a" * 32,
            "device": {"name": "Core", "roles": ["router"]},
            "route_analysis": {
                "routes": routes,
                "next_hops": [{"address": "192.0.2.1", "networks": ["large"] * 100}],
            },
            "policy": {"firewall_acl": [], "nat": []},
        }],
    )

    with TestClient(app) as client:
        response = client.get("/api/analysis/network-controls")

    assert response.status_code == 200
    route_view = response.json()["devices"][0]["route_analysis"]
    assert route_view["route_total"] == 101
    assert route_view["route_match_count"] == 1
    assert route_view["route_scope"] == "local"
    assert route_view["routes"] == [routes[-1]]
    assert "next_hops" not in route_view


def test_analyze_network_control_route_search_filters_before_limiting(monkeypatch):
    routes = [
        {"network": f"172.16.{index}.0/24", "protocol": "static"}
        for index in range(75)
    ]
    routes.append({
        "network": "10.90.0.0/24", "via": "192.0.2.2", "protocol": "static",
    })
    monkeypatch.setattr(
        "app.main.analyze_device_collection",
        lambda run_id, **_kwargs: {"route_analysis": {"routes": routes}},
    )

    with TestClient(app) as client:
        response = client.get(
            f"/api/analysis/network-controls/{'b' * 32}/routes",
            params={"scope": "all", "search": "10.90.0.0"},
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["route_total"] == 76
    assert payload["route_match_count"] == 1
    assert payload["routes"][0]["network"] == "10.90.0.0/24"


@pytest.mark.parametrize("complete", [False, True])
def test_hunt_requires_coverage_of_whole_category_before_reporting_its_loss(complete):
    from app.main import parse_xml
    from test_foundation_evidence import lifecycle_xml

    def saved(ports, state):
        return build_hunting_analysis(parse_xml(lifecycle_xml(ports, [("tcp", p, state) for p in ports])))

    earlier = saved([80, 443], "open")
    later = saved([80, 443] if complete else [80], "closed")
    for a, b, key in [(earlier, later, "findings_removed"), (later, earlier, "findings_added")]:
        result = compare_hunting_results(a, b)
        assert {row["port"] for row in result[key]} == ({80, 443} if complete else {80})
        assert bool(result["host_category_changes"]) == complete
        assert {row["finding"]["port"] for row in result["findings_not_assessed"]} == (set() if complete else {443})


def test_hunt_gap_rows_share_the_comparison_limits(monkeypatch):
    from app import main

    monkeypatch.setattr(main, "MAX_COMPARISON_HOST_DETAILS", 1)
    monkeypatch.setattr(main, "MAX_COMPARISON_PORT_DETAILS", 1)
    result = {"findings_not_assessed": [{"finding": {"host_key": "A"}}]}
    main._enforce_comparison_bounds(result)
    for group, row in (("findings_added", {"host_key": "A"}),
                       ("findings_changed", {"finding": {"host_key": "A"}}),
                       ("host_category_changes", {"host_key": "B"})):
        with pytest.raises(HTTPException) as error:
            main._enforce_comparison_bounds({**result, group: [row]})
        assert error.value.status_code == 422
