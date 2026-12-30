from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.device_configs import TEMPLATES
from app.evidence_retirement import (
    EvidenceRetirementError,
    init_evidence_retirement_storage,
    retirement_record,
    retire_evidence,
)
from app.evidence_retirement_sources import (
    HOSTNAME_EVIDENCE_UPLOAD,
    hostname_evidence_upload_adapter,
)
from app.host_identities import list_host_identities, select_host_identity
from app.hostname_evidence import (
    build_hostname_workspace,
    parse_retained_hostname_evidence,
)
from app.hostname_imports import (
    hostname_accountability_file,
    hostname_evidence_file,
    list_hostname_evidence,
    parse_hostname_evidence_file,
    store_hostname_evidence,
)
from app.hostname_ui import hostname_page
from app.shell_ui import SHELL_SCRIPT
from app.main import app


def test_retained_hostname_parser_reads_dns_dhcp_and_config_sources():
    expiry = int((datetime.now(timezone.utc) + timedelta(hours=2)).timestamp())
    evidence = parse_retained_hostname_evidence(
        f"""
===== show hosts =====
core-dns.example          None  (perm, OK)  0   IP    10.20.30.5
===== show running-config =====
hostname edge-router
ip host app-static.example 10.20.30.10
===== cat /run/dnsmasq.leases =====
{expiry} aa:bb:cc:dd:ee:ff 10.20.30.20 workstation-20 01:aa:bb
""",
        device_ip="10.20.30.1",
    )

    by_source = {(item["source"], item["ip"]): item for item in evidence}
    assert by_source[("dns", "10.20.30.5")]["hostname"] == "core-dns.example"
    assert by_source[("dns", "10.20.30.10")]["hostname"] == "app-static.example"
    assert by_source[("dhcp", "10.20.30.20")]["hostname"] == "workstation-20"
    assert by_source[("dhcp", "10.20.30.20")]["lease_time_left_seconds"] > 0
    assert by_source[("config", "10.20.30.1")]["hostname"] == "edge-router"


def test_hostname_workspace_reuses_topology_device_output_and_operator_selection(tmp_path):
    db_path = tmp_path / "analyzer.db"
    init_evidence_retirement_storage(db_path)
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("a" * 32)
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "a" * 32,
        "vendor": "cisco", "operation": "configuration_pull", "status": "completed",
        "device_address": "10.20.30.1",
        "completed_at": "2026-09-24T20:00:00+00:00",
    }))
    (run_dir / "stdout.txt").write_text(
        "hostname edge-router\nip host dns-name.example 10.20.30.9\n"
    )
    topology = {"nodes": [
        {
            "kind": "host",
            "ip": "10.20.30.9",
            "addresses": ["10.20.30.9"],
            "hostname": "nmap-name.example",
            "sources": [{
                "kind": "automated_nmap",
                "timestamp": "2026-09-24T19:00:00+00:00",
                "url": "/evidence/nmap.xml",
            }],
        },
        {
            "kind": "device",
            "ip": "10.20.30.2",
            "addresses": ["10.20.30.2"],
            "hostname": "switch-from-lldp",
            "sources": [],
            "topology_observations": [{
                "protocol": "lldp",
                "management_ip": "10.20.30.2",
                "neighbor_name": "switch-from-lldp",
            }],
        },
    ]}
    select_host_identity(
        db_path,
        ip="10.20.30.9",
        hostname="approved-name.example",
        selection_source="operator_input",
        imported_by="analyst",
    )

    result = build_hostname_workspace(
        db_path, topology=topology, config_dir=config_dir
    )
    rows = {item["ip"]: item for item in result["rows"]}

    assert result["network_contacted"] is False
    assert rows["10.20.30.9"]["candidates"]["nmap"][0]["hostname"] == "nmap-name.example"
    assert rows["10.20.30.9"]["candidates"]["dns"][0]["hostname"] == "dns-name.example"
    assert rows["10.20.30.9"]["selected_hostname"] == "approved-name.example"
    assert rows["10.20.30.9"]["selection_persisted"] is True
    assert rows["10.20.30.2"]["candidates"]["lldp"][0]["hostname"] == "switch-from-lldp"
    assert rows["10.20.30.1"]["candidates"]["config"][0]["hostname"] == "edge-router"


def test_hostname_selection_keeps_source_and_version_history(tmp_path):
    db_path = tmp_path / "analyzer.db"
    first = select_host_identity(
        db_path,
        ip="10.10.10.1",
        hostname="dhcp-name",
        selection_source="dhcp",
        imported_by="analyst",
    )
    second = select_host_identity(
        db_path,
        ip="10.10.10.1",
        hostname="dns-name",
        selection_source="dns",
        imported_by="analyst",
    )

    retained = list_host_identities(db_path)[0]
    assert first["version"] == 1
    assert second["version"] == 2
    assert retained["hostname"] == "dns-name"
    assert retained["selection_source"] == "dns"


def test_hostname_page_moves_import_and_explains_zero_touch_refresh():
    html = hostname_page().body.decode()

    assert '<nav class="nav"' not in html
    assert 'aria-label="Primary"' not in html
    assert SHELL_SCRIPT.index("title:'Nmap scans'") < SHELL_SCRIPT.index("title:'Hostname evidence'") < SHELL_SCRIPT.index("title:'Current network'")
    assert "No network contact" in html
    assert "window.addEventListener('nct:taskchange',activateHostnameTask)" in html
    assert "Hostname Upload" in html
    assert 'id="identityFile"' in html
    assert "/api/hostnames/import" in html
    assert "/api/hostnames/select" in html
    assert "@media(max-width:1100px){.methods,.collector-grid{grid-template-columns:1fr 1fr}" in html
    assert "/api/hostnames/select-source" in html
    assert "DHCP / lease" in html
    assert "LLDP / CDP" in html
    assert "SNMP" not in html
    assert "Use source where available" in html
    assert "operator_input:'Operator'" in html
    assert "Collect from DHCP and DNS servers" in html
    assert "Windows Server 2012 and newer" in html
    assert '<summary data-guide-key="windowsModern">Windows Server 2012 and newer</summary>' in html
    assert 'data-copy-target="windowsModern" data-guide-key="windowsModern"' in html
    assert "every IPv4 DHCP scope and every forward DNS zone" in html
    assert "An unexpected zero is a warning" in html
    assert 'Import-Module DhcpServer -ErrorAction Stop' in html
    assert 'Import-Module DnsServer -ErrorAction Stop' in html
    assert 'Get-DhcpServerv4Scope -ComputerName $Server -ErrorAction Stop' in html
    assert 'Get-DnsServerZone -ComputerName $Server -ErrorAction Stop' in html
    assert 'if ($Completed.Count -eq 0) { throw "No hostname collector completed.' in html
    assert 'Write-Warning "Partial collection:' in html
    assert "Verify permissions and expected source coverage" in html
    assert "Inspect it before transfer and upload" in html
    assert 'if ($LASTEXITCODE -ne 0) { $Failures += "DHCP scope' in html
    assert 'if ($LASTEXITCODE -ne 0) { $Failures += "DNS zone' in html
    assert 'throw "Legacy hostname collection failed.' in html
    assert "Legacy Windows Server fallback" in html
    assert "Linux DHCP and DNS servers" in html
    assert "netsh dhcp server" in html
    assert "dnscmd $Server /enumrecords" in html
    assert "kea-leases4.csv" in html
    assert "tcpdump -i any -nn -s 0" in html
    assert "Collection outputs may be up to 50 MB" in html
    assert 'id="accountabilityFile"' in html
    assert "/api/hostnames/evidence/import" in html


def test_server_evidence_csv_preserves_dhcp_dns_and_lease_time():
    parsed = parse_hostname_evidence_file(
        b"source,ip,hostname,lease_expires_at,observed_at\n"
        b"dhcp,10.20.30.40,leased-host,2030-01-02T03:04:05Z,2026-09-24T20:00:00Z\n"
        b"dns,10.20.30.40,dns-host.example,,,\n",
        "nct-hostname-evidence-windows.csv",
    )

    assert parsed["valid_count"] == 2
    assert parsed["source_counts"] == {"dhcp": 1, "dns": 1}
    dhcp = next(item for item in parsed["records"] if item["source"] == "dhcp")
    assert dhcp["lease_expires_at"].startswith("2030-01-02T03:04:05")


def test_server_evidence_understands_legacy_windows_and_linux_formats():
    parsed = parse_hostname_evidence_file(
        b"""===== DHCP scope 10.30.0.0 =====
10.30.0.15 - 255.255.255.0 - aa-bb-cc-dd-ee-ff - active - legacy-client
===== DNS zone example.local =====
legacy-dns 3600 IN A 10.30.0.25
===== DHCP ISC leases =====
lease 10.30.0.35 {
  ends 3 2030/01/02 03:04:05;
  client-hostname \"linux-client\";
}
""",
        "nct-hostname-evidence-legacy.txt",
    )

    found = {(item["source"], item["ip"], item["hostname"]) for item in parsed["records"]}
    assert ("dhcp", "10.30.0.15", "legacy-client") in found
    assert ("dns", "10.30.0.25", "legacy-dns.example.local") in found
    assert ("dhcp", "10.30.0.35", "linux-client") in found


def test_server_evidence_accepts_kea_memfile_csv_directly():
    parsed = parse_hostname_evidence_file(
        b"address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname\n"
        b"10.31.0.15,aa:bb:cc:dd:ee:ff,,3600,1893553445,1,1,1,kea-client\n",
        "kea-leases4.csv",
    )

    assert parsed["source_counts"] == {"dhcp": 1, "dns": 0}
    assert parsed["records"][0]["hostname"] == "kea-client"
    assert parsed["records"][0]["lease_expires_at"].startswith("2030-01-02")


def test_server_evidence_is_retained_with_optional_accountability_pcap(tmp_path):
    evidence_dir = tmp_path / "hostname-evidence"
    result = store_hostname_evidence(
        evidence_dir,
        b"source,ip,hostname,lease_expires_at\n"
        b"dhcp,10.40.0.10,workstation-10,2030-01-02T03:04:05Z\n"
        b"dns,10.40.0.10,workstation-10.example,\n",
        filename="windows.csv",
        imported_by="analyst",
        accountability_pcap=b"pcap-bytes",
        accountability_filename="collection.pcap",
    )

    retained = list_hostname_evidence(evidence_dir)
    assert len(retained) == 2
    assert {item["source"] for item in retained} == {"dhcp", "dns"}
    assert all(item["accountability_url"] for item in retained)
    pcap = hostname_accountability_file(evidence_dir, result["evidence_id"])
    assert pcap is not None
    assert pcap[0].read_bytes() == b"pcap-bytes"

    db_path = tmp_path / "analyzer.db"
    init_evidence_retirement_storage(db_path)
    workspace = build_hostname_workspace(
        db_path,
        topology={"nodes": []},
        config_dir=tmp_path / "device-configs",
        evidence_dir=evidence_dir,
    )
    row = workspace["rows"][0]
    assert row["candidates"]["dhcp"][0]["hostname"] == "workstation-10"
    assert row["candidates"]["dns"][0]["hostname"] == "workstation-10.example"
    assert row["candidates"]["dhcp"][0]["accountability_url"].endswith("/accountability")


def test_retired_hostname_upload_is_hidden_but_identical_sibling_and_bytes_remain(tmp_path):
    db_path = tmp_path / "analyzer.db"
    evidence_dir = tmp_path / "hostname-evidence"
    init_evidence_retirement_storage(db_path)
    content = (
        b"source,ip,hostname,lease_expires_at\n"
        b"dns,10.40.0.20,dns-20.example,\n"
    )
    first = store_hostname_evidence(
        evidence_dir,
        content,
        filename="dns.csv",
        imported_by="analyst-one",
        accountability_pcap=b"first-accountability",
        accountability_filename="first.pcap",
    )
    sibling = store_hostname_evidence(
        evidence_dir,
        content,
        filename="dns.csv",
        imported_by="analyst-two",
        accountability_pcap=b"second-accountability",
        accountability_filename="second.pcap",
    )

    retire_evidence(
        db_path,
        source_family=HOSTNAME_EVIDENCE_UPLOAD,
        encounter_id=first["evidence_id"],
        actor="reviewer",
        reason="Incorrect source context",
        adapter=hostname_evidence_upload_adapter(evidence_dir),
    )

    retained = list_hostname_evidence(evidence_dir, db_path=db_path)
    assert {item["evidence_id"] for item in retained} == {sibling["evidence_id"]}
    assert hostname_evidence_file(
        evidence_dir, first["evidence_id"], db_path=db_path,
    ) is None
    assert hostname_accountability_file(
        evidence_dir, first["evidence_id"], db_path=db_path,
    ) is None
    assert hostname_evidence_file(
        evidence_dir, sibling["evidence_id"], db_path=db_path,
    ) is not None
    assert (evidence_dir / first["evidence_id"] / "uploaded-dns.csv").read_bytes() == content
    assert (evidence_dir / first["evidence_id"] / "accountability.pcap").read_bytes() == b"first-accountability"
    with sqlite3.connect(db_path) as db:
        record = retirement_record(
            db,
            source_family=HOSTNAME_EVIDENCE_UPLOAD,
            encounter_id=first["evidence_id"],
        )
    assert record is not None
    assert record["reason"] == "Incorrect source context"


def test_retiring_hostname_upload_keeps_existing_analyst_selection(tmp_path):
    db_path = tmp_path / "analyzer.db"
    evidence_dir = tmp_path / "hostname-evidence"
    init_evidence_retirement_storage(db_path)
    upload = store_hostname_evidence(
        evidence_dir,
        b"source,ip,hostname,lease_expires_at\n"
        b"dhcp,10.40.0.30,approved-before-retirement,\n",
        filename="dhcp.csv",
        imported_by="analyst",
    )
    select_host_identity(
        db_path,
        ip="10.40.0.30",
        hostname="approved-before-retirement",
        selection_source="dhcp",
        imported_by="analyst",
    )

    retire_evidence(
        db_path,
        source_family=HOSTNAME_EVIDENCE_UPLOAD,
        encounter_id=upload["evidence_id"],
        actor="reviewer",
        reason="Retire supporting upload without rewriting analyst decision",
        adapter=hostname_evidence_upload_adapter(evidence_dir),
    )

    workspace = build_hostname_workspace(
        db_path,
        topology={"nodes": []},
        config_dir=tmp_path / "device-configs",
        evidence_dir=evidence_dir,
    )
    assert workspace["row_count"] == 1
    row = workspace["rows"][0]
    assert row["selected_hostname"] == "approved-before-retirement"
    assert row["selection_persisted"] is True
    assert row["candidates"]["dhcp"] == []


def test_hostname_upload_reads_fail_closed_without_retirement_authority(tmp_path):
    db_path = tmp_path / "analyzer.db"
    db_path.touch()
    evidence_dir = tmp_path / "hostname-evidence"
    upload = store_hostname_evidence(
        evidence_dir,
        b"source,ip,hostname,lease_expires_at\n"
        b"dns,10.40.0.40,dns-40.example,\n",
        filename="dns.csv",
        imported_by="analyst",
    )

    with pytest.raises(EvidenceRetirementError):
        list_hostname_evidence(evidence_dir, db_path=db_path)
    with pytest.raises(EvidenceRetirementError):
        hostname_evidence_file(
            evidence_dir, upload["evidence_id"], db_path=db_path,
        )


@pytest.mark.parametrize("damage", ["events", "lineage"])
def test_hostname_upload_reads_fail_closed_for_partial_retirement_authority(
    tmp_path, damage,
):
    db_path = tmp_path / "analyzer.db"
    evidence_dir = tmp_path / "hostname-evidence"
    init_evidence_retirement_storage(db_path)
    upload = store_hostname_evidence(
        evidence_dir,
        b"source,ip,hostname,lease_expires_at\n"
        b"dns,10.40.0.41,dns-41.example,\n",
        filename="dns.csv",
        imported_by="analyst",
    )
    with sqlite3.connect(db_path) as db:
        if damage == "events":
            db.execute("DROP TABLE evidence_retirement_identities")
            db.execute("DROP TABLE evidence_retirement_events")
        else:
            db.execute("DROP TRIGGER evidence_retirement_lineage_no_delete")
            db.execute("DELETE FROM evidence_retirement_lineage")
        db.commit()

    with pytest.raises(EvidenceRetirementError):
        list_hostname_evidence(evidence_dir, db_path=db_path)
    with pytest.raises(EvidenceRetirementError):
        hostname_evidence_file(
            evidence_dir, upload["evidence_id"], db_path=db_path,
        )


def test_hostname_manifest_cannot_claim_another_upload_identity(tmp_path):
    db_path = tmp_path / "analyzer.db"
    evidence_dir = tmp_path / "hostname-evidence"
    init_evidence_retirement_storage(db_path)
    upload = store_hostname_evidence(
        evidence_dir,
        b"source,ip,hostname,lease_expires_at\n"
        b"dns,10.40.0.42,dns-42.example,\n",
        filename="dns.csv",
        imported_by="analyst",
        accountability_pcap=b"pcap",
        accountability_filename="dns.pcap",
    )
    manifest_path = evidence_dir / upload["evidence_id"] / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["evidence_id"] = "f" * 32
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    assert list_hostname_evidence(evidence_dir, db_path=db_path) == []
    assert hostname_evidence_file(
        evidence_dir, upload["evidence_id"], db_path=db_path,
    ) is None
    assert hostname_accountability_file(
        evidence_dir, upload["evidence_id"], db_path=db_path,
    ) is None


def test_server_evidence_upload_and_download_routes(tmp_path, monkeypatch):
    evidence_dir = tmp_path / "hostname-evidence"
    monkeypatch.setattr("app.main.HOSTNAME_EVIDENCE_DIR", evidence_dir)
    with TestClient(app) as client:
        response = client.post(
            "/api/hostnames/evidence/import",
            files={
                "file": (
                    "windows.csv",
                    b"source,ip,hostname,lease_expires_at\n"
                    b"dhcp,10.50.0.10,desktop-10,2030-01-02T03:04:05Z\n",
                    "text/csv",
                ),
                "accountability": (
                    "collection.pcap", b"pcap-route-bytes", "application/vnd.tcpdump.pcap"
                ),
            },
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["valid_count"] == 1
        assert payload["source_counts"] == {"dhcp": 1, "dns": 0}

        evidence = client.get(payload["evidence_url"])
        accountability = client.get(payload["accountability_url"])
        assert evidence.status_code == 200
        assert b"desktop-10" in evidence.content
        assert accountability.status_code == 200
        assert accountability.content == b"pcap-route-bytes"

        large_content = (
            b"source,ip,hostname,lease_expires_at\n"
            + (b"#" + (b"x" * 1022) + b"\n") * 5200
            + b"dns,10.50.0.20,beyond-five-megabytes.example,\n"
        )
        assert len(large_content) > 5 * 1024 * 1024
        large_response = client.post(
            "/api/hostnames/evidence/import",
            files={"file": ("large-dns.csv", large_content, "text/csv")},
        )
        assert large_response.status_code == 200
        assert large_response.json()["source_counts"] == {"dhcp": 0, "dns": 1}


def test_retired_hostname_upload_is_not_available_from_workspace_or_download_routes(
    tmp_path, monkeypatch,
):
    db_path = tmp_path / "analyzer.db"
    evidence_dir = tmp_path / "hostname-evidence"
    monkeypatch.setattr("app.main.DB_PATH", db_path)
    monkeypatch.setattr("app.main.HOSTNAME_EVIDENCE_DIR", evidence_dir)

    with TestClient(app) as client:
        upload = store_hostname_evidence(
            evidence_dir,
            b"source,ip,hostname,lease_expires_at\n"
            b"dns,10.50.0.30,retired-dns.example,\n",
            filename="retired.csv",
            imported_by="analyst",
            accountability_pcap=b"retired-pcap",
            accountability_filename="retired.pcap",
        )
        retire_evidence(
            db_path,
            source_family=HOSTNAME_EVIDENCE_UPLOAD,
            encounter_id=upload["evidence_id"],
            actor="reviewer",
            reason="Incorrect upload",
            adapter=hostname_evidence_upload_adapter(evidence_dir),
        )

        workspace = client.get("/api/hostnames")
        source = client.get(upload["evidence_url"])
        accountability = client.get(upload["accountability_url"])

        assert workspace.status_code == 200
        assert workspace.json()["row_count"] == 0
        assert source.status_code == 404
        assert accountability.status_code == 404
        assert (evidence_dir / upload["evidence_id"] / "manifest.json").is_file()
        assert (evidence_dir / upload["evidence_id"] / "accountability.pcap").is_file()


def test_normal_device_pulls_include_hostname_recovery_commands():
    assert "show ip dhcp binding" in TEMPLATES["cisco"]["router"]
    assert "show hosts" in TEMPLATES["cisco"]["router"]
    assert "show dhcp server leases" in TEMPLATES["vyos"]["router"]
    assert "cat /var/dhcpd/var/db/dhcpd.leases" in TEMPLATES["pfsense"]["firewall"]
    assert "cat /run/dnsmasq.leases" in TEMPLATES["unifi"]["router"]


def test_arkime_dns_keeps_same_answer_scope_and_exact_source(tmp_path, monkeypatch):
    from app.evidence_maintenance import evidence_maintenance
    from app.network_scopes import create_network_scope

    db_path = tmp_path / "analyzer.db"
    evidence_dir = tmp_path / "hostname-evidence"
    monkeypatch.setattr("app.main.DB_PATH", db_path)
    monkeypatch.setattr("app.main.HOSTNAME_EVIDENCE_DIR", evidence_dir)
    monkeypatch.setattr("app.hostname_evidence.HOSTNAME_EVIDENCE_DIR", evidence_dir)
    first = create_network_scope(db_path, label="First", created_by="analyst", reason="Fixture")
    other = create_network_scope(db_path, label="Other", created_by="analyst", reason="Fixture")
    content = json.dumps({
        "id": "session-1", "node": "sensor-blue", "firstPacket": 1700000000000,
        "dns": [{"queryHost": "queried.example", "answers": [
            {"type": "CNAME", "class": "IN", "name": "alias.example", "cname": "actual.example"},
            {"type": "A", "class": "IN", "name": "actual.example.", "ip": "192.0.2.42", "ttl": 360},
            {"type": "A", "class": "IN", "name": "unpaired.example", "ttl": 100},
            {"type": "AAAA", "class": "IN", "name": "v6.example", "ip": "2001:db8::1", "ttl": 20},
        ]}],
    }).encode()
    route = "/api/hostnames/arkime-dns"
    with TestClient(app) as client:
        with evidence_maintenance(db_path):
            held = client.post(route, data={"scope_id": first["scope_id"]}, files={
                "file": ("arkime-detail.json", content, "application/json"),
            })
        assert held.status_code == 409
        assert not list(evidence_dir.glob("*/manifest.json"))
        bad = client.post(route, data={"scope_id": first["scope_id"]}, files={
            "file": ("list.json", b'{"data":[{"dns.answers.name":["alias.example"],"dns.answers.ip":["192.0.2.42"]}]}'),
        })
        assert bad.status_code == 422
        response = client.post(route, data={"scope_id": first["scope_id"]}, files={
            "file": ("arkime-detail.json", content, "application/json"),
        })
        assert response.status_code == 201, response.text
        saved = response.json()
        first_rows = client.get(route, params={"scope_id": first["scope_id"]}).json()["records"]
        assert [(r["ip"], r["hostname"], r["sensor"], r["ttl_seconds"]) for r in first_rows] == [
            ("192.0.2.42", "actual.example", "sensor-blue", 360),
        ]
        assert first_rows[0]["observed_at"] == "2023-11-14T22:13:20+00:00"
        assert not client.get(route, params={"scope_id": other["scope_id"]}).json()["records"]
        assert not list_hostname_evidence(evidence_dir, db_path=db_path)
        assert client.get(saved["evidence_url"]).content == content
        library = client.get("/api/evidence-library", params={"kind": "hostname", "scope": first["scope_id"]}).json()
        assert library["total"] == 1
        assert library["items"][0]["analysis_url"] == f"/hostnames?scope={first['scope_id']}#arkimeDnsEvidence"
        retire_evidence(db_path, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=saved["evidence_id"],
                        actor="reviewer", reason="Incorrect scope", adapter=hostname_evidence_upload_adapter(evidence_dir))
        assert not client.get(route, params={"scope_id": first["scope_id"]}).json()["records"]
        assert client.get(saved["evidence_url"]).status_code == 404
        assert (evidence_dir / saved["evidence_id"] / "uploaded-arkime-detail.json").read_bytes() == content


def test_server_dates_separate_receipt_from_uncertain_source_times(tmp_path):
    root = tmp_path / "hostname-evidence"
    db = tmp_path / "db"
    init_evidence_retirement_storage(db)
    raw = (b"source,ip,hostname,observed_at,lease_expires_at,timestamp\n"
           b"dns,192.0.2.1,no-date,,,\n"
           b"dhcp,192.0.2.2,no-zone,2026-01-02 11:20:04,2030-01-01 10:00:00,\n"
           b"dns,192.0.2.3,bad,not-a-date,,\n"
           b"dns,192.0.2.4,conflict,2026-01-02T11:00:00Z,,2026-01-02T13:00:00Z\n"
           b"dns,192.0.2.5,precise,2026-01-02T12:00:00.1234567+01:00,,2026-01-02T11:00:00.1234567Z\n"
           b"dhcp,192.0.2.6,epoch,1700000000,1893553445,\n")
    before = datetime.now(timezone.utc).replace(microsecond=0)
    item = store_hostname_evidence(root, raw, filename="test.csv", imported_by="test")
    found = {row["hostname"]: row for row in list_hostname_evidence(root)}
    for name in ("no-date", "no-zone", "bad", "conflict"):
        assert found[name]["observed_at"] is None
        assert before <= datetime.fromisoformat(found[name]["imported_at"]) <= datetime.now(timezone.utc)
    assert found["no-zone"]["lease_expires_at"] is None
    assert found["precise"]["observed_at"] == "2026-01-02T12:00:00.1234567+01:00"
    assert found["epoch"]["observed_at"] == "2023-11-14T22:13:20+00:00"
    assert found["epoch"]["lease_expires_at"].startswith("2030-01-02")
    manifest = root / item["evidence_id"] / "manifest.json"
    # Recreate an older manifest whose naive fields were interpreted as UTC.
    old = json.loads(manifest.read_bytes())
    old.pop("server_time_version", None)
    for row in old["records"]:
        if row["hostname"] == "no-zone":
            row.update(observed_at="2026-01-02T11:20:04+00:00", lease_expires_at="2030-01-01T10:00:00+00:00")
        if row["hostname"] == "precise":
            row["observed_at"] = "2026-01-02T11:00:00.123456+00:00"
    manifest.write_text(json.dumps(old))
    snapshot = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in manifest.parent.iterdir()}
    for _ in range(2):
        assert {row["hostname"]: row for row in list_hostname_evidence(root, db_path=db)} == found
    assert all((p.read_bytes(), p.stat().st_mtime_ns) == original for p, original in snapshot.items())
    source = manifest.parent / old["stored_name"]
    assert source.read_bytes() == raw
    source.rename(tmp_path / "offline.csv")
    assert all(not row["observed_at"] and not row["lease_expires_at"] for row in list_hostname_evidence(root))


def test_legacy_candidates_keep_their_own_dates_and_links(tmp_path):
    db = tmp_path / "db"
    init_evidence_retirement_storage(db)
    ip = "192.0.2.1"
    select_host_identity(db, ip=ip, hostname="approved", selection_source="operator_input", imported_by="tester")
    approvals = list_host_identities(db)
    root = tmp_path / "hostname-evidence"
    raw = (b"source,ip,hostname,observed_at\n"
           b"dns,192.0.2.1,west,2026-01-01T01:00:00.0000002-05:00\n"
           b"dns,192.0.2.1,west,2026-01-01T01:00:00.0000001-05:00\n"
           b"dns,192.0.2.1,east,2026-01-01T07:00:00+02:00\n")
    saved = store_hostname_evidence(root, raw, filename="dns.csv", imported_by="tester")
    store_hostname_evidence(root, b"source,ip,hostname,observed_at\ndns,192.0.2.1,west,2026-01-01T06:00:00Z\n",
                            filename="older.csv", imported_by="tester")
    scan = dict(ip=ip, source_kind="nmap_import", source_url="/scan", hostname="from-scan",
                timestamp="2025-10-01T01:00:00-05:00", recorded_at="2026-01-02T00:00:00Z")
    device = dict(kind="device_configuration", url="/device", timestamp="2026-01-03T00:00:00Z")
    node = dict(ip=ip, hostname="from-device", addresses=[ip, "192.0.2.5"], scan_observations=[scan],
                sources=[device, dict(kind="nmap_import", url="/scan", timestamp=scan["timestamp"])])
    config = tmp_path / "devices"
    for run, stamp in (("old", "2026-01-01T07:00:00+02:00"), ("new", "2026-01-01T01:00:00-05:00")):
        folder = config / run
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text(json.dumps(dict(device_address="192.0.2.9", run_id=run, completed_at=stamp,
                                                                  operation="configuration_pull", status="completed")))
        (folder / "stdout.txt").write_text(f"hostname {run}\n")
    workspace = build_hostname_workspace(db, topology={"nodes": [node]}, config_dir=config, evidence_dir=root)
    row, other, router = workspace["rows"]
    candidates = row["candidates"]
    assert candidates["nmap"][0]["hostname"] == "from-scan"
    assert candidates["nmap"][0]["observed_at"] == scan["timestamp"]
    assert candidates["nmap"][0]["evidence_url"] == "/scan"
    assert not other["candidates"]["nmap"]
    assert not candidates["operator"][0]["observed_at"]
    assert candidates["operator"][0]["recorded_at"] == approvals[0]["imported_at"]
    assert row["selected_hostname"] == "approved" and list_host_identities(db) == approvals
    assert [r["hostname"] for r in candidates["dns"]] == ["west", "east"]
    assert candidates["dns"][0]["observed_at"].endswith(".0000002-05:00")
    assert candidates["dns"][0]["evidence_url"] == saved["evidence_url"]
    report = router["candidates"]["config"][0]
    assert report["hostname"] == "new" and not report["observed_at"]
    assert report["recorded_at"] == "2026-01-01T01:00:00-05:00"


def test_bulk_skips_unordered_names_and_honors_existing_decisions(tmp_path, monkeypatch):
    db = tmp_path / "analyzer.db"
    init_evidence_retirement_storage(db)
    root = tmp_path / "hostname-evidence"
    select_host_identity(db, ip="192.0.2.1", hostname="keep", selection_source="operator_input", imported_by="tester")
    before = list_host_identities(db)
    store_hostname_evidence(root, (
        b"source,ip,hostname,observed_at\n"
        b"dns,192.0.2.1,first,2026-01-01T10:00:00Z\n"
        b"dns,192.0.2.1,second,2026-01-01T10:00:00\n"
        b"dns,192.0.2.2,east,2026-01-01T12:00:00+02:00\n"
        b"dns,192.0.2.2,west,2026-01-01T10:00:00Z\n"
        b"dns,192.0.2.3,later,2026-01-01T09:00:00-02:00\n"
        b"dns,192.0.2.3,older,2026-01-01T10:00:00Z\n"
    ), filename="dns.csv", imported_by="tester")

    def workspace(path):
        return build_hostname_workspace(path, topology={}, config_dir=tmp_path / "empty", evidence_dir=root)

    monkeypatch.setattr("app.main.DB_PATH", db)
    monkeypatch.setattr("app.main.build_hostname_workspace", workspace)
    assert [r["selected_hostname"] for r in workspace(db)["rows"]] == ["keep", None, "later"]
    browser = TestClient(app)
    request = {"source": "dns", "revision": workspace(db)["source_revisions"]["dns"]}
    result = browser.post("/api/hostnames/select-source", json=request)
    assert result.status_code == 200, result.text
    assert result.json()["review_count"] == 2 and result.json()["updated_count"] == 1
    after = list_host_identities(db)
    assert before[0] in after and {item["hostname"] for item in after} == {"keep", "later"}
    response = browser.post("/api/hostnames/select", json={"source": "dns", "ip": "192.0.2.2", "hostname": "east"})
    assert response.status_code == 200
    assert workspace(db)["rows"][1]["selected_hostname"] == "east"
    request["revision"] = workspace(db)["source_revisions"]["dns"]
    store_hostname_evidence(root, b"source,ip,hostname\ndns,192.0.2.4,new\n",
                            filename="extra.csv", imported_by="tester")
    before = list_host_identities(db)
    assert browser.post("/api/hostnames/select-source", json=request).status_code == 409
    assert list_host_identities(db) == before


def test_unscoped_reports_respect_retirement_and_publication(tmp_path):
    from app.evidence_retirement_sources import DEVICE_COLLECTION, device_collection_adapter
    from test_device_analysis_cache import _ready_device
    from test_map_configuration_versions import collect, snapshot

    db, config, run, _ = _ready_device(tmp_path)
    collect(config, 1, "hostname scoped", scope="blue")
    collect(config, 2, "hostname running", scope=None, status="running")
    collect(config, 3, "hostname unapproved", scope=None, mass_publication={"review": "pending"})
    before = snapshot(config)

    def rows():
        return build_hostname_workspace(db, topology={}, config_dir=config, evidence_dir=tmp_path / "empty")["rows"]

    assert [row["selected_hostname"] for row in rows()] == ["cache-router"]
    retire_evidence(db, source_family=DEVICE_COLLECTION, encounter_id=run, actor="tester",
                    reason="Verify that retired device names stay out of unscoped review",
                    adapter=device_collection_adapter())
    assert not rows()
    assert snapshot(config) == before


@pytest.mark.parametrize("separate", [True, False])
def test_uncertain_duplicate_prevents_automatic_selection_and_conflicting_expiry(tmp_path, separate):
    db = tmp_path / "db"
    init_evidence_retirement_storage(db)
    root = tmp_path / "server"
    header = b"source,ip,hostname,observed_at,lease_expires_at\n"
    first = (b"dns,192.0.2.1,early,2026-01-02T10:00:00Z,\n"
             b"dns,192.0.2.1,later,2026-01-02T11:00:00Z,\n"
             b"dhcp,192.0.2.2,other,2026-01-02T11:00:00Z,1893553445\n")
    extra = (b"dns,192.0.2.1,early,,\n"
             b"dhcp,192.0.2.2,other,2026-01-02T10:00:00-01:00,1700000000\n")
    original = store_hostname_evidence(root, header + (first if separate else extra + first),
                                       filename="source.csv", imported_by="tester")
    if separate:
        store_hostname_evidence(root, header + extra, filename="second.csv", imported_by="tester")
    one, two = build_hostname_workspace(db, topology={}, config_dir=tmp_path / "none", evidence_dir=root)["rows"]
    early = one["candidates"]["dns"][1]
    assert early["also_undated"] and early["observed_at"] == "2026-01-02T10:00:00Z"
    assert early["evidence_url"] == original["evidence_url"]
    assert one["review_sources"] == ["dns"] and not one["selected_hostname"]
    other = two["candidates"]["dhcp"][0]
    assert other["observed_at"] and other["lease_expires_at"] is None and other["lease_time_left_seconds"] is None


@pytest.mark.parametrize("stamp", ["2026-01-01T01:30:00+01:30", "2026-01-01T01:30:00", None])
def test_report_ties_and_missing_times_keep_competing_names(tmp_path, stamp):
    from test_map_configuration_versions import collect
    db = tmp_path / "db"
    init_evidence_retirement_storage(db)
    root = tmp_path / "reports"
    collect(root, 1, "hostname west", scope=None, completed_at="2026-01-01T00:00:00Z")
    collect(root, 2, "hostname east", scope=None, completed_at=stamp)
    row, = build_hostname_workspace(db, topology={}, config_dir=root, evidence_dir=tmp_path / "none")["rows"]
    assert row["review_sources"] == ["config"] and not row["selected_hostname"]
    assert {item["hostname"] for item in row["candidates"]["config"]} == {"east", "west"}


def test_bulk_stale_selection_rolls_back_earlier_rows(tmp_path):
    from app.host_identities import HostnameSelectionConflict, select_host_identities
    db = tmp_path / "db"
    select_host_identity(db, ip="192.0.2.2", hostname="keep", selection_source="operator_input", imported_by="tester")
    before = list_host_identities(db)
    with pytest.raises(HostnameSelectionConflict):
        select_host_identities(db, [dict(ip=ip, hostname="new", source="dns", expected_version=None)
                                    for ip in ("192.0.2.1", "192.0.2.2")], imported_by="tester")
    assert list_host_identities(db) == before


@pytest.mark.parametrize("event", ["retire", "publish"])
def test_bulk_evidence_change_during_save_rejects_entire_batch(tmp_path, monkeypatch, event):
    from app import main

    db = tmp_path / "analyzer.db"
    init_evidence_retirement_storage(db)
    root = tmp_path / "hostname-evidence"
    saved = store_hostname_evidence(root, (
        b"source,ip,hostname,observed_at\n"
        b"dns,192.0.2.1,first,2026-01-01T10:00:00Z\n"
        b"dns,192.0.2.2,second,2026-01-01T10:00:00Z\n"
    ), filename="original.csv", imported_by="tester")

    def workspace(path):
        return build_hostname_workspace(path, topology={}, config_dir=tmp_path / "empty", evidence_dir=root)

    save = main.select_host_identities

    def interleave(*args, **kwargs):
        if event == "retire":
            retire_evidence(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=saved["evidence_id"],
                            actor="reviewer", reason="Incorrect scope", adapter=hostname_evidence_upload_adapter(root))
        else:
            store_hostname_evidence(root, b"source,ip,hostname\ndns,192.0.2.2,rival\n",
                                    filename="rival.csv", imported_by="tester")
        return save(*args, **kwargs)

    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "build_hostname_workspace", workspace)
    monkeypatch.setattr(main, "select_host_identities", interleave)
    request = {"source": "dns", "revision": workspace(db)["source_revisions"]["dns"]}
    assert TestClient(app).post("/api/hostnames/select-source", json=request).status_code == 409
    assert list_host_identities(db) == []


def test_bulk_revision_tracks_lease_expiry_without_countdown(tmp_path):
    db = tmp_path / "analyzer.db"
    init_evidence_retirement_storage(db)
    root = tmp_path / "hostname-evidence"

    def upload(expiry):
        store_hostname_evidence(root, (
            "source,ip,hostname,observed_at,expires\n"
            f"dhcp,192.0.2.1,router,2026-01-01T10:00:00Z,{expiry}\n"
        ).encode(), filename="leases.csv", imported_by="tester")
        return build_hostname_workspace(db, topology={}, config_dir=tmp_path / "empty", evidence_dir=root)

    initial = upload("2042-01-01T10:00:00Z")
    changed = upload("2024-01-01T10:00:00Z")
    assert initial["rows"][0]["candidates"]["dhcp"][0]["lease_expires_at"]
    assert not changed["rows"][0]["candidates"]["dhcp"][0]["lease_expires_at"]
    assert initial["source_revisions"]["dhcp"] != changed["source_revisions"]["dhcp"]
