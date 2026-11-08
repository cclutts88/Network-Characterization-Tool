from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import socket

import pytest

pytestmark = pytest.mark.usefixtures("bypass_collection_safety_gate")

import app.poc as poc
from app.poc import (
    NoStrikeUpdate,
    RunControl,
    ScanOptions,
    ScanRunRequest,
    ScanScheduleCreate,
    add_global_no_strike,
    create_scan_schedule,
    execute_scan_run,
    get_scan_run_plan,
    nmap_host_presence_counts,
    prepare_scan_run,
)

REAL_RUNTIME_ACCOUNTABILITY_LOCAL_SERVICES = (
    poc.runtime_accountability_local_services
)


DISCOVERY_XML = b'''<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/></host><runstats><finished time="1"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'''
TCP_XML = b'''<?xml version="1.0"?><nmaprun scanner="nmap"><scaninfo type="syn" protocol="tcp"/><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host><runstats><finished time="2"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'''
UDP_XML = b'''<?xml version="1.0"?><nmaprun scanner="nmap"><scaninfo type="udp" protocol="udp"/><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="udp" portid="53"><state state="open"/></port></ports></host><runstats><finished time="3"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'''


class FakeProcess:
    def __init__(self, code: int | None, after_start=None):
        self.code = code
        self.terminated = False
        self.after_start = after_start

    def poll(self):
        if self.after_start is not None:
            callback, self.after_start = self.after_start, None
            callback()
        return 0 if self.terminated else self.code

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.terminated = True

    def wait(self, timeout=None):
        self.terminated = True
        return 0


def test_queued_run_is_recertified_and_stops_before_contact(tmp_path):
    db_path = tmp_path / "nct.db"
    data_dir = tmp_path / "data"
    request = ScanRunRequest(
        operator="Tester",
        originating_host="test-host",
        interface="eth0",
        targets=["192.0.2.10/32"],
        capture=True,
    )
    manifest = prepare_scan_run(request, db_path, interfaces={"eth0"})
    add_global_no_strike(
        NoStrikeUpdate(entries=["192.0.2.10"], changed_by="safety-officer"),
        db_path,
    )
    launched = []

    execute_scan_run(
        manifest["run_id"],
        RunControl(),
        db_path=db_path,
        data_dir=data_dir,
        popen_factory=lambda *args, **kwargs: launched.append((args, kwargs)),
        sleep_fn=lambda _seconds: None,
    )

    completed = get_scan_run_plan(manifest["run_id"], db_path)
    assert launched == []
    assert completed["status"] == "stopped_no_targets"
    assert completed["no_strike"] == ["192.0.2.10/32"]
    assert completed["no_strike_certifications"][-1]["phase"] == "queue_start"
    assert completed["no_strike_certifications"][-1]["remaining_address_count"] == 0


def test_new_global_exclusion_is_rechecked_between_protocol_phases(tmp_path):
    db_path = tmp_path / "nct.db"
    data_dir = tmp_path / "data"
    request = ScanRunRequest(
        operator="Tester",
        originating_host="test-host",
        interface="eth0",
        profile="Custom",
        scan_options=ScanOptions(
            protocol="tcp_udp", tcp_scope="common", udp_scope="common",
            discovery_mode="nmap",
        ),
        targets=["192.0.2.10/32"],
        capture=True,
    )
    manifest = prepare_scan_run(request, db_path, interfaces={"eth0"})
    launched = []

    def fake_popen(argv, *, cwd: Path, **_kwargs):
        command = " ".join(str(item) for item in argv)
        launched.append(command)
        if command.startswith("tcpdump"):
            return FakeProcess(None)
        if "discovery.xml" in command:
            (cwd / "discovery.xml").write_bytes(DISCOVERY_XML)
        elif "tcp-scan.xml" in command:
            (cwd / "tcp-scan.xml").write_bytes(TCP_XML)
            return FakeProcess(
                0,
                after_start=lambda: add_global_no_strike(
                    NoStrikeUpdate(
                        entries=["192.0.2.10"], changed_by="safety-officer"
                    ),
                    db_path,
                ),
            )
        return FakeProcess(0)

    execute_scan_run(
        manifest["run_id"], RunControl(), db_path=db_path, data_dir=data_dir,
        popen_factory=fake_popen, sleep_fn=lambda _seconds: None,
    )

    completed = get_scan_run_plan(manifest["run_id"], db_path)
    assert any("tcp-scan.xml" in command for command in launched)
    assert not any("udp-scan.xml" in command for command in launched)
    assert completed["status"] == "stopped_no_targets"
    assert completed["no_strike_certifications"][-1]["phase"] == "udp_scan"


def test_scan_run_default_timeout_is_45_minutes():
    request = ScanRunRequest(
        operator="Tester",
        reason="Verify default timeout",
        originating_host="test-host",
        interface="eth0",
        targets=["192.0.2.10/32"],
        capture=True,
    )

    assert request.timeout_seconds == 45 * 60


def test_accountability_capture_is_target_scoped_and_excludes_local_control():
    command = poc.build_tcpdump_argv(
        "eth0",
        ["192.0.2.0/24"],
        ["192.0.2.0/25"],
        scanner_ipv4_addresses=["198.51.100.5", "198.51.100.6"],
        local_service_endpoints=[
            ("tcp", "198.51.100.5", 8080),
            ("udp", "198.51.100.6", 5353),
        ],
    )

    rendered = " ".join(command)
    assert "src host 198.51.100.5 and ( dst net 192.0.2.128/25 )" in rendered
    assert "dst host 198.51.100.5 and ( src net 192.0.2.128/25 )" in rendered
    assert "src host 198.51.100.6 and ( dst net 192.0.2.128/25 )" in rendered
    assert "net 192.0.2.128/25" in rendered
    assert "net 192.0.2.0/25" not in rendered
    assert "src host 198.51.100.5 and tcp src port 8080" in rendered
    assert "dst host 198.51.100.5 and tcp dst port 8080" in rendered
    assert "src host 198.51.100.6 and udp src port 5353" in rendered
    # A scan to an authorized remote service on the same port remains in scope.
    assert "dst port 8080" in rendered
    assert command[-1] == ")"


def test_runtime_accountability_services_include_all_addresses_and_custom_ports(
    tmp_path, monkeypatch,
):
    proc = tmp_path / "proc-net"
    proc.mkdir()
    header = "  sl  local_address rem_address   st\n"
    (proc / "tcp").write_text(
        header
        + "0: 00000000:1F90 00000000:0000 0A\n"
        + "1: 056433C6:20FB 00000000:0000 0A\n",
        encoding="ascii",
    )
    (proc / "udp").write_text(
        header + "0: 066433C6:14E9 00000000:0000 07\n",
        encoding="ascii",
    )
    (proc / "tcp6").write_text(header, encoding="ascii")
    (proc / "udp6").write_text(header, encoding="ascii")
    monkeypatch.setenv("NCT_HTTP_PORT", "8080")
    monkeypatch.setenv(
        "NCT_ACCOUNTABILITY_CONTROL_ENDPOINTS", "tcp@198.51.100.6:9443"
    )

    endpoints = REAL_RUNTIME_ACCOUNTABILITY_LOCAL_SERVICES(
        ["198.51.100.5", "198.51.100.6"], proc_root=proc
    )

    assert ("tcp", "198.51.100.5", 8080) in endpoints
    assert ("tcp", "198.51.100.6", 8080) in endpoints
    assert ("tcp", "198.51.100.5", 8443) in endpoints
    assert ("udp", "198.51.100.6", 5353) in endpoints
    assert ("tcp", "198.51.100.6", 9443) in endpoints


def test_runtime_accountability_services_fail_when_http_boundary_is_incomplete(
    tmp_path, monkeypatch,
):
    proc = tmp_path / "proc-net"
    proc.mkdir()
    header = "  sl  local_address rem_address   st\n"
    for filename in ("tcp", "udp", "tcp6", "udp6"):
        (proc / filename).write_text(header, encoding="ascii")
    monkeypatch.setenv("NCT_HTTP_PORT", "8080")

    with pytest.raises(ValueError, match="HTTP service boundary is incomplete"):
        REAL_RUNTIME_ACCOUNTABILITY_LOCAL_SERVICES(
            ["198.51.100.5"], proc_root=proc
        )


def test_runtime_accountability_services_reject_nonlocal_configured_endpoint(
    tmp_path, monkeypatch,
):
    proc = tmp_path / "proc-net"
    proc.mkdir()
    header = "  sl  local_address rem_address   st\n"
    (proc / "tcp").write_text(
        header + "0: 00000000:1F90 00000000:0000 0A\n", encoding="ascii"
    )
    for filename in ("udp", "tcp6", "udp6"):
        (proc / filename).write_text(header, encoding="ascii")
    monkeypatch.setenv("NCT_HTTP_PORT", "8080")
    monkeypatch.setenv(
        "NCT_ACCOUNTABILITY_CONTROL_ENDPOINTS", "tcp@198.51.100.99:9443"
    )

    with pytest.raises(ValueError, match="CONTROL_ENDPOINTS is invalid"):
        REAL_RUNTIME_ACCOUNTABILITY_LOCAL_SERVICES(
            ["198.51.100.5"], proc_root=proc
        )


def test_runtime_accountability_services_refuse_oversized_boundary(
    tmp_path, monkeypatch,
):
    proc = tmp_path / "proc-net"
    proc.mkdir()
    header = "  sl  local_address rem_address   st\n"
    (proc / "tcp").write_text(
        header + "0: 00000000:1F90 00000000:0000 0A\n", encoding="ascii"
    )
    (proc / "udp").write_text(
        header + "0: 00000000:14E9 00000000:0000 07\n", encoding="ascii"
    )
    for filename in ("tcp6", "udp6"):
        (proc / filename).write_text(header, encoding="ascii")
    monkeypatch.setenv("NCT_HTTP_PORT", "8080")
    monkeypatch.setattr(poc, "MAX_ACCOUNTABILITY_LOCAL_SERVICES", 1)

    with pytest.raises(ValueError, match="service boundary is too large"):
        REAL_RUNTIME_ACCOUNTABILITY_LOCAL_SERVICES(
            ["198.51.100.5"], proc_root=proc
        )


@pytest.mark.skipif(
    not Path("/proc/net/tcp6").exists(),
    reason="Linux socket-boundary regression",
)
def test_runtime_accountability_services_include_real_ipv4_mapped_listeners(
    monkeypatch,
):
    app_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mapped_tcp = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    mapped_udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    tcp_client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    accepted = None
    try:
        app_listener.bind(("127.0.0.1", 0))
        app_listener.listen()
        mapped_tcp.bind(("::ffff:127.0.0.1", 0))
        mapped_tcp.listen()
        mapped_udp.bind(("::ffff:127.0.0.1", 0))
        tcp_port = mapped_tcp.getsockname()[1]
        udp_port = mapped_udp.getsockname()[1]
        tcp_client.connect(("127.0.0.1", tcp_port))
        accepted, _peer = mapped_tcp.accept()
        udp_client.sendto(b"proof", ("127.0.0.1", udp_port))
        mapped_udp.settimeout(1)
        assert mapped_udp.recvfrom(64)[0] == b"proof"
        monkeypatch.setenv("NCT_HTTP_PORT", str(app_listener.getsockname()[1]))

        endpoints = REAL_RUNTIME_ACCOUNTABILITY_LOCAL_SERVICES(["127.0.0.1"])

        assert ("tcp", "127.0.0.1", tcp_port) in endpoints
        assert ("udp", "127.0.0.1", udp_port) in endpoints
    finally:
        for handle in (
            accepted, tcp_client, udp_client, mapped_tcp, mapped_udp, app_listener,
        ):
            if handle is not None:
                handle.close()


def test_accountability_capture_refuses_an_unsafe_fragmented_boundary(monkeypatch):
    monkeypatch.setattr(poc, "MAX_ACCOUNTABILITY_CAPTURE_NETWORKS", 1)

    with pytest.raises(ValueError, match="too fragmented"):
        poc.build_tcpdump_argv(
            "eth0", ["192.0.2.0/24"], ["192.0.2.64/26"]
        )


def test_capture_preview_is_non_executable_until_runtime_binding(tmp_path):
    manifest = prepare_scan_run(
        ScanRunRequest(
            operator="Tester",
            originating_host="test-host",
            interface="eth0",
            targets=["192.0.2.10/32"],
            capture=True,
        ),
        tmp_path / "nct.db",
        interfaces={"eth0"},
    )

    assert manifest["capture_boundary_status"] == "runtime_binding_required"
    assert manifest["capture_command_argv"] is None
    assert manifest["exact_capture_command"] is None


def test_capture_boundary_failure_is_terminal_then_queue_can_continue(
    tmp_path, monkeypatch,
):
    db_path = tmp_path / "nct.db"
    data_dir = tmp_path / "data"
    failed = prepare_scan_run(
        ScanRunRequest(
            operator="Tester", originating_host="test-host", interface="eth0",
            targets=["192.0.2.10/32"], capture=True,
        ),
        db_path,
        interfaces={"eth0"},
    )
    following = prepare_scan_run(
        ScanRunRequest(
            operator="Tester", originating_host="test-host", interface="eth0",
            targets=["192.0.2.11/32"], capture=True,
        ),
        db_path,
        interfaces={"eth0"},
    )
    launched = []
    monkeypatch.setattr(
        poc,
        "interface_ipv4_addresses",
        lambda _interface: (_ for _ in ()).throw(
            ValueError("Cannot establish a safe accountability boundary")
        ),
    )
    monkeypatch.setattr(
        poc.subprocess,
        "Popen",
        lambda *args, **kwargs: launched.append((args, kwargs)),
    )
    monkeypatch.setattr(poc, "dispatch_next_queued_run", lambda **_kwargs: None)

    first_claim = poc.claim_next_queued_scan(db_path)
    assert first_claim and first_claim["run_id"] == failed["run_id"]
    poc._scan_worker_entry(
        failed["run_id"], RunControl(), db_path=db_path, data_dir=data_dir
    )
    retried = get_scan_run_plan(failed["run_id"], db_path)
    assert retried["status"] == "queued"
    assert retried["precontact_start_failure_count"] == 1

    second_claim = poc.claim_next_queued_scan(db_path)
    assert second_claim and second_claim["run_id"] == failed["run_id"]
    poc._scan_worker_entry(
        failed["run_id"], RunControl(), db_path=db_path, data_dir=data_dir
    )
    terminal = get_scan_run_plan(failed["run_id"], db_path)
    assert terminal["status"] == "failed"
    assert "safe accountability boundary" in terminal["error"]
    assert launched == []
    with poc.connect_database(db_path) as db:
        lease = db.execute(
            "SELECT state FROM work_leases WHERE lease_key = ?",
            (poc.SCAN_CAPACITY_LEASE_KEY,),
        ).fetchone()
    assert lease is not None and lease[0] == "released"
    next_claim = poc.claim_next_queued_scan(db_path)
    assert next_claim and next_claim["run_id"] == following["run_id"]


def test_scan_run_does_not_require_an_operator_reason_note():
    request = ScanRunRequest(
        operator="Tester",
        originating_host="test-host",
        interface="eth0",
        targets=["192.0.2.10/32"],
        capture=True,
    )
    blank_request = request.model_copy(update={"reason": ""})

    assert request.reason == "NCT network characterization initiated through the operator workspace"
    assert ScanRunRequest.model_validate(blank_request.model_dump()).reason == request.reason


def test_scan_manifest_counts_pn_assumptions_separately_from_confirmed_hosts(tmp_path):
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(
        '''<?xml version="1.0"?><nmaprun scanner="nmap">
        <host><status state="up" reason="user-set"/><address addr="192.0.2.10" addrtype="ipv4"/></host>
        <host><status state="up" reason="user-set"/><address addr="192.0.2.11" addrtype="ipv4"/>
          <ports><port protocol="tcp" portid="22"><state state="closed" reason="reset"/></port></ports>
        </host>
        <runstats><finished time="2"/><hosts up="2" down="0" total="2"/></runstats></nmaprun>''',
        encoding="utf-8",
    )

    counts = nmap_host_presence_counts(xml_path)

    assert counts == {"reported_up": 2, "confirmed": 1, "assumed": 1}


def test_udp_failure_preserves_tcp_xml_as_analyzable_partial_result(tmp_path):
    db_path = tmp_path / "nct.db"
    data_dir = tmp_path / "data"
    request = ScanRunRequest(
        operator="Tester",
        name="Split protocol test",
        reason="Verify retained TCP evidence",
        originating_host="test-host",
        interface="eth0",
        profile="Custom",
        scan_options=ScanOptions(
            protocol="tcp_udp",
            tcp_scope="common",
            udp_scope="common",
            discovery_mode="nmap",
        ),
        targets=["192.0.2.10/32"],
        capture=True,
        timeout_seconds=30,
    )
    manifest = prepare_scan_run(request, db_path, interfaces={"eth0"})

    def fake_popen(argv, *, cwd: Path, **_kwargs):
        command = " ".join(str(item) for item in argv)
        if command.startswith("tcpdump"):
            return FakeProcess(None)
        if "discovery.xml" in command:
            (cwd / "discovery.xml").write_bytes(DISCOVERY_XML)
            return FakeProcess(0)
        if "tcp-scan.xml" in command:
            (cwd / "tcp-scan.xml").write_bytes(TCP_XML)
            return FakeProcess(0)
        if "udp-scan.xml" in command:
            return FakeProcess(2)
        raise AssertionError(command)

    execute_scan_run(
        manifest["run_id"],
        RunControl(),
        db_path=db_path,
        data_dir=data_dir,
        popen_factory=fake_popen,
        sleep_fn=lambda _seconds: None,
    )

    completed = get_scan_run_plan(manifest["run_id"], db_path)
    assert completed["status"] == "completed"
    assert completed["artifact_registry"]["status"] == "complete"
    assert any(item["filename"] == "scan.xml" for item in completed["artifact_registry"]["files"])
    assert completed["partial_results"] is True
    assert completed["success"] is True
    assert completed["coverage"]["actual_protocols"] == ["TCP"]
    assert completed["execution_phases"][0]["status"] == "completed"
    assert completed["execution_phases"][1]["status"] == "failed"
    assert "TCP results were preserved" in completed["execution_note"]
    canonical = data_dir / "scan-runs" / manifest["run_id"] / "scan.xml"
    assert canonical.is_file()
    assert 'protocol="tcp" portid="443"' in canonical.read_text(encoding="utf-8")


def test_combined_top_ports_success_retains_context_and_publishes_both_protocols(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "nct.db"
    data_dir = tmp_path / "data"
    schedule = create_scan_schedule(
        ScanScheduleCreate(
            name="Combined acceptance schedule",
            created_by="crew.lead",
            profile_id="builtin-standard",
            profile_version=1,
            targets=["192.0.2.10/32"],
            manual_targets=["192.0.2.10/32"],
            interface="eth0",
            cadence="once",
            first_run_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            enabled=True,
        ),
        db_path,
    )
    request = ScanRunRequest(
        operator="analyst.one",
        created_by="analyst.one",
        scheduled=True,
        scheduled_by="crew.lead",
        executed_by="scheduler",
        schedule_id=schedule["schedule_id"],
        schedule_batch_id="2" * 32,
        chunk_number=1,
        chunk_count=1,
        batch_hosts_total=1,
        name="Combined acceptance",
        reason="Verify the complete retained combined scan workflow",
        originating_host="test-host",
        interface="eth0",
        profile="Combined acceptance profile",
        scan_options=ScanOptions(
            protocol="tcp_udp",
            tcp_scope="top_1000",
            udp_scope="top_100",
            discovery_mode="nmap",
        ),
        targets=["192.0.2.10/32"],
        capture=True,
        timeout_seconds=30,
    )
    manifest = prepare_scan_run(request, db_path, interfaces={"eth0"})
    launched: list[str] = []
    phase_publications: list[dict] = []
    original_publish = poc.update_scan_progress_manifest

    def record_progress(current: dict, path: Path):
        phase_publications.append(dict(current["progress"]))
        return original_publish(current, path)

    monkeypatch.setattr(poc, "update_scan_progress_manifest", record_progress)
    monkeypatch.setattr(
        poc, "interface_ipv4_addresses", lambda _interface: ["198.51.100.5"]
    )
    monkeypatch.setattr(
        poc, "runtime_accountability_local_services",
        lambda _addresses: [("tcp", "198.51.100.5", 8080)],
    )
    with poc.connect_database(db_path) as db:
        retained = json.loads(
            db.execute(
                "SELECT manifest_json FROM scan_runs WHERE run_id = ?",
                (manifest["run_id"],),
            ).fetchone()[0]
        )
        retained["capture_command_argv"] = [
            "tcpdump", "-i", "eth0", "-w", "capture.pcap",
        ]
        retained["exact_capture_command"] = "tcpdump -i eth0 -w capture.pcap"
        db.execute(
            "UPDATE scan_runs SET manifest_json = ? WHERE run_id = ?",
            (json.dumps(retained, sort_keys=True), manifest["run_id"]),
        )

    def fake_popen(argv, *, cwd: Path, **_kwargs):
        command = " ".join(str(item) for item in argv)
        launched.append(command)
        if command.startswith("tcpdump"):
            return FakeProcess(None)
        if "discovery.xml" in command:
            (cwd / "discovery.xml").write_bytes(DISCOVERY_XML)
        elif "tcp-scan.xml" in command:
            (cwd / "tcp-scan.xml").write_bytes(TCP_XML)
        elif "udp-scan.xml" in command:
            (cwd / "udp-scan.xml").write_bytes(UDP_XML)
        else:
            raise AssertionError(command)
        return FakeProcess(0)

    execute_scan_run(
        manifest["run_id"], RunControl(), db_path=db_path, data_dir=data_dir,
        popen_factory=fake_popen, sleep_fn=lambda _seconds: None,
    )

    completed = get_scan_run_plan(manifest["run_id"], db_path)
    commands = {
        phase["name"]: phase["command_argv"]
        for phase in completed["execution_phases"]
    }
    assert commands["tcp"][commands["tcp"].index("--top-ports") + 1] == "1000"
    assert commands["udp"][commands["udp"].index("--top-ports") + 1] == "100"
    assert [phase["status"] for phase in completed["execution_phases"]] == [
        "completed", "completed"
    ]
    assert any("discovery.xml" in command for command in launched)
    assert any("tcp-scan.xml" in command for command in launched)
    assert any("udp-scan.xml" in command for command in launched)
    capture_command = next(
        command for command in launched if command.startswith("tcpdump")
    )
    assert "net 192.0.2.10/32" in capture_command
    assert "tcp src port 8080" in capture_command
    assert "tcp dst port 8080" in capture_command
    assert completed["status"] == "completed"
    assert completed["success"] is True
    assert completed.get("partial_results") is not True
    assert completed["coverage"]["actual_protocols"] == ["TCP", "UDP"]
    assert completed["coverage"]["partial_results"] is False
    assert completed["profile_id"] == "inline-custom"
    assert completed["profile_version"] == 1
    assert completed["created_by"] == "analyst.one"
    assert completed["scheduled_by"] == "crew.lead"
    assert completed["executed_by"] == "scheduler"
    assert completed["targets"] == ["192.0.2.10/32"]
    assert completed["schedule_id"] == schedule["schedule_id"]
    assert completed["schedule_batch_id"] == "2" * 32
    assert completed["capture_boundary"] == {
        "version": 1,
        "authorized_networks": ["192.0.2.10/32"],
        "scanner_ipv4_addresses": ["198.51.100.5"],
        "local_service_endpoints_excluded": [
            {"protocol": "tcp", "address": "198.51.100.5", "port": 8080}
        ],
        "coverage_note": (
            "The accountability capture retains only traffic involving reviewed "
            "targets after No-Strike exclusions. Traffic where the scanner address "
            "is the local NCT, proxy, recovery, or management service endpoint is "
            "omitted, even when that address is inside a reviewed target network."
        ),
    }
    assert any(
        item["phase"] == "udp"
        and item["remaining_seconds"] is None
        and item["phase_percent"] is None
        for item in phase_publications
    )
    run_dir = data_dir / "scan-runs" / manifest["run_id"]
    assert (run_dir / "tcp-scan.xml").is_file()
    assert (run_dir / "udp-scan.xml").is_file()
    merged = (run_dir / "scan.xml").read_text(encoding="utf-8")
    assert 'protocol="tcp" portid="443"' in merged
    assert 'protocol="udp" portid="53"' in merged
    registered = {item["filename"] for item in completed["artifact_registry"]["files"]}
    assert {"tcp-scan.xml", "udp-scan.xml", "scan.xml"}.issubset(registered)


def test_combined_top_ports_fping_fallback_previews_and_runs_both_protocols(tmp_path):
    db_path = tmp_path / "nct.db"
    data_dir = tmp_path / "data"
    request = ScanRunRequest(
        operator="Tester",
        name="Combined FPING fallback",
        reason="Verify split fallback approval and execution",
        originating_host="test-host",
        interface="eth0",
        profile="Custom",
        scan_options=ScanOptions(
            protocol="tcp_udp",
            tcp_scope="top_1000",
            udp_scope="top_100",
            discovery_mode="fping",
            traceroute=True,
        ),
        targets=["192.0.2.10/32"],
        capture=True,
        timeout_seconds=30,
    )
    manifest = prepare_scan_run(request, db_path, interfaces={"eth0"})
    control = RunControl()
    approval_states: list[dict] = []
    launched: list[str] = []

    def fake_popen(argv, *, cwd: Path, **_kwargs):
        command = " ".join(str(item) for item in argv)
        launched.append(command)
        if command.startswith("tcpdump"):
            return FakeProcess(None)
        if command.startswith("fping"):
            return FakeProcess(1)
        if "tcp-scan.xml" in command:
            (cwd / "tcp-scan.xml").write_bytes(TCP_XML)
            return FakeProcess(0)
        if "udp-scan.xml" in command:
            (cwd / "udp-scan.xml").write_bytes(UDP_XML)
            return FakeProcess(0)
        raise AssertionError(command)

    def approve_full_target_fallback(_seconds):
        current = get_scan_run_plan(manifest["run_id"], db_path)
        if current and current["status"] == "awaiting_fallback_approval":
            approval_states.append(current)
            control.fallback_decision = "approve"
            control.fallback_decided_by = "Tester"
            control.fallback_authorization_note = "Approved test-only full-target fallback"
            control.fallback_decision_event.set()

    execute_scan_run(
        manifest["run_id"], control, db_path=db_path, data_dir=data_dir,
        popen_factory=fake_popen, sleep_fn=approve_full_target_fallback,
    )

    completed = get_scan_run_plan(manifest["run_id"], db_path)
    assert approval_states
    preview = approval_states[0]
    assert preview["fallback_trigger"] == "no_responsive_hosts"
    assert [item["name"] for item in preview["fallback_execution_phases"]] == [
        "tcp", "udp"
    ]
    tcp_preview, udp_preview = preview["fallback_execution_phases"]
    assert tcp_preview["command_argv"][
        tcp_preview["command_argv"].index("--top-ports") + 1
    ] == "1000"
    assert udp_preview["command_argv"][
        udp_preview["command_argv"].index("--top-ports") + 1
    ] == "100"
    assert completed["status"] == "completed"
    assert completed["fallback_decision"] == "approve"
    assert completed["coverage"]["actual_protocols"] == ["TCP", "UDP"]
    assert any("tcp-scan.xml" in command for command in launched)
    assert any("udp-scan.xml" in command for command in launched)


@pytest.mark.parametrize(
    ("failure_mode", "expected_reason"),
    [("exit", "exit status 4"), ("startup", "a startup error")],
)
def test_fping_failure_pauses_for_fallback_approval_instead_of_failing_scan(
    tmp_path, failure_mode, expected_reason
):
    db_path = tmp_path / "nct.db"
    data_dir = tmp_path / "data"
    request = ScanRunRequest(
        operator="Tester",
        name="FPING fallback test",
        reason="Verify failed discovery requires approval",
        originating_host="test-host",
        interface="eth0",
        profile="Custom",
        scan_options=ScanOptions(
            protocol="tcp",
            tcp_scope="common",
            discovery_mode="fping",
        ),
        targets=["192.0.2.10/32"],
        capture=True,
        timeout_seconds=30,
    )
    manifest = prepare_scan_run(request, db_path, interfaces={"eth0"})
    control = RunControl()
    approval_states = []

    def fake_popen(argv, *, cwd: Path, **kwargs):
        command = " ".join(str(item) for item in argv)
        if command.startswith("tcpdump"):
            return FakeProcess(None)
        if command.startswith("fping"):
            if failure_mode == "startup":
                raise FileNotFoundError("fping executable unavailable")
            kwargs["stderr"].write(b"fping: cannot create raw socket\n")
            kwargs["stderr"].flush()
            return FakeProcess(4)
        raise AssertionError(command)

    def record_and_decline(_seconds):
        current = get_scan_run_plan(manifest["run_id"], db_path)
        if current and current["status"] == "awaiting_fallback_approval":
            approval_states.append(current)
            control.fallback_decision = "decline"
            control.fallback_decided_by = "Tester"
            control.fallback_authorization_note = "Do not bypass discovery in this test"
            control.fallback_decision_event.set()

    execute_scan_run(
        manifest["run_id"],
        control,
        db_path=db_path,
        data_dir=data_dir,
        popen_factory=fake_popen,
        sleep_fn=record_and_decline,
    )

    completed = get_scan_run_plan(manifest["run_id"], db_path)
    assert approval_states
    assert approval_states[0]["fallback_trigger"] == "fping_failed"
    assert expected_reason in approval_states[0]["fallback_reason"]
    assert approval_states[0]["exact_fallback_command"]
    assert completed["status"] == "completed_without_nmap"
    assert completed["fallback_decision"] == "decline"
    assert completed["fallback_approval_required"] is False
    expected_error = (
        "cannot create raw socket"
        if failure_mode == "exit"
        else "fping executable unavailable"
    )
    assert expected_error in completed["discovery_error"]
