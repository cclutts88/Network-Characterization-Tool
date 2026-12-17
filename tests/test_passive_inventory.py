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
        "source.ip": src, "destination.ip": dst, "destination.port": 443, "ipProtocol": 6,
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


def test_path_focus_matches_either_endpoint_once_and_preserves_direction(saved, monkeypatch):
    import app.main as main
    db, lab, other, first = saved
    monkeypatch.setattr(main, "DB_PATH", db)
    with TestClient(main.app) as client:
        for url in ("/api/hunting/passive-context", "/api/arkime/traffic-analysis"):
            params = dict(import_id=first, passive_scope=lab, passive_ip="2001:0DB8::1")
            result = client.get(url, params=params).json()
            assert result["passive_ip"] == "2001:db8::1"
            path, = result["correlated_paths"]
            assert path["source_ip"] == "192.0.2.1" and path["destination_ip"] == "2001:db8::1"
            assert path["active_context"]["scope_id"] == lab
            assert not path["active_context"]["claims"]["listener_open"]
            params["passive_ip"] = "192.0.2.1"
            assert client.get(url, params=params).json()["correlated_path_count"] == 2
            for changes in (dict(passive_scope=other), dict(passive_ip="invalid"),
                            dict(passive_ip="192.0.2.10"), dict(passive_scope="")):
                assert client.get(url, params={**params, **changes}).status_code == 422
        retire_evidence(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=first, actor="admin",
                        reason="Training", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
        assert client.get(url, params=params).status_code == 404
        assert client.get("/api/hunting/passive-context", params=params).status_code == 409


def test_communication_groups_use_scope_ranges_and_ip_version():
    from app.passive_inventory import _peer_classifier

    address = "192.0.2.1"
    classify = _peer_classifier([("192.0.2.0/24", "lab"), ("192.0.2.0/26", "nested")], address)
    assert classify(address) == "same"
    assert classify("192.0.2.254") == "inside"
    assert classify("10.1.2.3") == "outside"  # A private IP can be external to this scope.
    assert classify("2001:db8::1") == "unknown"
    assert _peer_classifier([], address)("10.1.2.3") == "unknown"
    ipv6 = _peer_classifier([("2001:db8::/64", "lab")], address)
    assert ipv6("2001:db8::1") == "inside"
    assert ipv6("2001:db8:1::1") == "outside"
    assert ipv6("192.0.2.254") == "unknown"


def test_communication_review_and_reverse_pivot_stay_scoped(saved, monkeypatch):
    import app.main as main
    from app.saved_networks import SavedNetworkCreate, create_saved_network
    from app.saved_network_scope_associations import change_saved_network_scope_association

    db, lab, other, _ = saved
    monkeypatch.setattr(main, "DB_PATH", db)
    address, peer, second = "192.0.2.1", "198.51.100.4", "192.0.2.12"
    saved_peer = _window(db, lab, "D", [(address, peer), (peer, address), (second, peer)])
    _window(db, other, "E", [("192.0.2.99", peer)])
    net = create_saved_network(SavedNetworkCreate(name="Local", cidr="192.0.2.0/24",
                                                created_by="admin"), db)
    key = net["saved_network_id"]
    link = change_saved_network_scope_association(db, key, scope_id=lab, expected_revision=None,
        expected_association_id=None, actor="admin", reason="Example")
    url = "/api/analysis/passive-inventory"
    with TestClient(main.app) as client, connect_database(db, read_only=True) as reader:
        version = reader.execute("PRAGMA data_version").fetchone()[0]
        params = dict(scope_id=lab, address=address)
        ports = client.get(url, params={**params, "view": "ports"}).json()
        assert [(p["direction"], p["transport"], p["port"], p["records"]) for p in ports["items"]] == [
            ("to", "tcp", 443, 3), ("from", "tcp", 443, 2)]
        params.update(revision=ports["revision"], view="groups", direction="both")
        groups = client.get(url, params=params).json()
        assert {g["category"]: g["records"] for g in groups["items"]} == {
            "outside": 2, "same": 1, "unknown": 2}
        peers = client.get(url, params={**params, "view": "peers", "group": "outside"}).json()
        item, = peers["items"]
        assert (item["peer"], item["incoming"], item["outgoing"]) == (peer, 1, 1)
        assert item["import_id"] == saved_peer["import_id"]
        assert item["receipt_id"] == get_arkime_import(db, item["import_id"])["sessions"][1]["receipt_id"]
        params.update(address=peer, direction="to", port=443, transport="tcp")
        assert client.get(url, params=params).json()["items"][0]["peers"] == 2
        params.update(view="peers", group="inside", limit=1)
        pages = [client.get(url, params={**params, "offset": offset}).json() for offset in (0, 1)]
        assert [p["items"][0]["peer"] for p in pages] == [address, second]
        assert pages[0]["pagination"]["total"] == 2
        assert client.get(url, params={**params, "scope_id": other}).status_code == 409
        assert reader.execute("PRAGMA data_version").fetchone()[0] == version
        change_saved_network_scope_association(db, key, scope_id=None, expected_revision=1,
            expected_association_id=link["association_id"], actor="admin", reason="Correction")
        assert client.get(url, params=params).status_code == 409


def test_current_ownership_is_separate_from_saved_ranges_and_invalidates_old_pages(saved, monkeypatch):
    import app.main as main
    from app.mission_environment import init_mission_environment_storage, record_network_ownership

    db, lab, other, _ = saved
    init_mission_environment_storage(db)
    monkeypatch.setattr(main, "DB_PATH", db)
    route = "/api/analysis/passive-inventory"
    args = dict(scope_id=lab, view="groups", address="192.0.2.1", direction="both", basis="ownership")
    with TestClient(main.app) as client:
        initial = client.get(route, params=args).json()
        assert {g["category"] for g in initial["items"]} == {"unknown", "same"}
        for network, label in [("192.0.2.0/24", "internal"), ("2001:db8::/64", "external")]:
            record_network_ownership(db, scope_id=lab, network=network, classification=label,
                                     expected_version=0, actor="admin", reason="Private note")
        assert client.get(route, params={**args, "revision": initial["revision"]}).status_code == 409
        updated = client.get(route, params=args).json()
        assert updated["ownership"]["classification"] == "internal"
        assert updated["basis"] == "ownership"
        assert {g["category"] for g in updated["items"]} == {"external", "same"}
        assert {g["category"] for g in client.get(route, params={**args, "basis": "range"}).json()["items"]} == {
            "unknown", "same"}
        assert client.get(route, params={**args, "scope_id": other}).json()["ownership"]["classification"] == "unknown"
        page = {**args, "view": "peers", "group": "external", "revision": updated["revision"]}
        peers = client.get(route, params=page).json()
        assert "Private note" not in json.dumps(peers)
        peer, = peers["items"]
        assert peer["ownership"] == {"classification": "external", "basis": "reviewed", "network": "2001:db8::/64"}
        assert (peer["incoming"], peer["outgoing"]) == (1, 1)
        assert client.get(route, params={**page, "group": "outside"}).status_code == 422


def test_peer_category_lookup_scales_with_peers_not_record_count(saved, monkeypatch):
    from app import passive_inventory as inventory
    db, lab, _, _ = saved
    address, other = "198.51.100.3", "192.0.2.1"
    _window(db, lab, "Many", [(address, other)] * 100)
    calls = []
    original = inventory._peer_classifier

    def classifier(ranges, ip):
        classify = original(ranges, ip)

        def counted(peer):
            calls.append(peer)
            return classify(peer)
        return counted

    monkeypatch.setattr(inventory, "_peer_classifier", classifier)
    args = dict(scope_id=lab, address=address, direction="both")
    revision = passive_inventory(db, **args, view="ports")["revision"]
    peer, = passive_inventory(db, **args, view="peers", revision=revision, group="unknown")["items"]
    assert peer["records"] == 100 and peer["peer"] == other
    assert 1 <= len(calls) <= 2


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


@pytest.mark.parametrize("parts", [
    ["notes from partner", "interface Ethernet0\n ip address 192.0.2.254 255.255.255.0", "end"],
    ["interface Ethernet0\n ip address 192.0.2.254 255.255.255.0", "end", "notes from partner"],
    ["notes from partner", "unrecognized format 192.0.2.254/24"],
    ["notes from partner", " ip address 192.0.2.254 255.255.255.0"],
])
def test_partial_partner_upload_is_evidence_only_with_explicit_context(tmp_path, monkeypatch, parts):
    from test_device_observations import _assign_and_process, _complete_summary, _scope
    from app.device_observations import correct_device_scope
    from app.evidence_retirement_sources import DEVICE_COLLECTION

    db, run = _complete_summary(tmp_path, monkeypatch, "\n".join(parts) + "\n")
    lab, other = _scope(db, "Lab"), _scope(db, "Other")
    assignment = _assign_and_process(db, tmp_path, run, lab)
    for scope in (lab, other):
        _window(db, scope["scope_id"], "A", [("198.51.100.4", "192.0.2.1")])

    def matches(scope):
        return passive_inventory(db, scope_id=scope["scope_id"], address="192.0.2.1",
                                 view="ports")["configuration"]["interfaces"]

    assert matches(other) == []
    if not any(p.startswith("interface ") for p in parts):
        assert matches(lab) == []
        return
    match, = matches(lab)
    assert match["run_id"] == run and match["network"] == "192.0.2.0/24" and not match["exact"]
    assert match["source_line_number"] == (3 if parts[0].startswith("notes") else 2)
    if parts[0].startswith("notes"):
        correct_device_scope(db, expected_assignment_id=assignment["assignment_id"],
            destination_scope_id=other["scope_id"], actor="analyst",
            reason="Correction", whole_collection_confirmed=True)
    else:
        retire_evidence(db, source_family=DEVICE_COLLECTION, encounter_id=run, actor="analyst",
                        reason="Training", adapter=adapter_for_source(DEVICE_COLLECTION))
    assert matches(lab) == []


def test_observed_summary_limits_only_the_preview(saved):
    db, lab, _, _ = saved
    addr = "192.0.2.1"
    receipts = [{"id": str(i), "node": "extra", "firstPacket": 1893456000 + i,
                 "lastPacket": 1893456030 + i, "source.ip": "192.0.2.80", "destination.ip": addr,
                 "destination.port": port, "ipProtocol": 17}
                for i, port in enumerate([443, 53, 123, 161, 500])]
    import_arkime_sessions_json(
        db, content=json.dumps({"data": receipts}).encode(), original_filename="extra.json",
        media_type="application/json", scope_id=lab, operator_sensor="extra", actor="analyst",
        query_start="2030-01-01T00:00:00Z", query_end="2030-01-01T02:00:00Z",
        capture_coverage="unknown", operator_export_assessment="partial",
        bounding_mode="both", query_expression="",
    )
    overview = passive_inventory(db, scope_id=lab, search="=" + addr)
    row, = overview["items"]
    assert row["observed_port_count"] == 6 and len(row["observed_ports"]) == 4
    assert row["observed_ports"][0] == {"transport": "tcp", "port": 443, "records": 2}
    review = passive_inventory(db, scope_id=lab, address=addr, view="compare", revision=overview["revision"])
    assert review["comparisons"]["unconfirmed"] == 6
    assert {p["transport"] for p in review["items"] if p["port"] == 443} == {"tcp", "udp"}


def test_observed_ports_and_scope_bound_scan_comparison(saved):
    from test_arkime_analytics import _process_nmap, _nmap_xml
    db, lab, other, _ = saved
    addr = "192.0.2.1"
    initial = passive_inventory(db, scope_id=lab)
    item = next(row for row in initial["items"] if row["address"] == addr)
    assert item["observed_ports"] == [{"transport": "tcp", "port": 443, "records": 2}]
    assert item["observed_port_count"] == 1
    origin = passive_inventory(db, scope_id=other, search="=" + addr)["items"][0]
    assert origin["observed_ports"] == []
    args = dict(scope_id=lab, address=addr, view="compare", revision=initial["revision"])
    _process_nmap(db, {"scope_id": other}, _nmap_xml([443], [("tcp", 443, "open")], address=addr), "foreign")
    assert passive_inventory(db, **args)["comparisons"]["unconfirmed"] == 1
    _process_nmap(db, {"scope_id": lab}, _nmap_xml(
        [22, 443], [("tcp", 22, "open"), ("tcp", 443, "closed")], address=addr), "local")
    result = passive_inventory(db, **args, limit=1)
    assert result["comparisons"] == {"review": 1, "scan_only": 1, "both": 0, "unconfirmed": 0}
    first, = result["items"]
    assert first["port"] == 443 and first["scan"]["reported"] == "closed" and first["scan"]["sources"]
    assert first["scan"]["ended"] and first["receipt_id"] and first["import_id"]
    nxt = dict(args, revision=result["revision"], offset=1, limit=1)
    second, = passive_inventory(db, **nxt)["items"]
    assert second["port"] == 22 and second["records"] == 0
    _process_nmap(db, {"scope_id": lab}, _nmap_xml(
        [443], [("tcp", 443, "open")], address=addr, start=1893451000), "later")
    with pytest.raises(ArkimeEvidenceConflict):
        passive_inventory(db, **nxt)
    assert passive_inventory(db, **args)["comparisons"]["both"] == 1


def test_only_the_observed_destination_gets_exact_scan_context(saved):
    from test_arkime_analytics import _process_nmap, _nmap_xml
    db, lab, other, _ = saved
    args = dict(scope_id=lab, address="192.0.2.1", view="ports")
    for scope, state in [(other, "closed"), (lab, "open")]:
        _process_nmap(db, {"scope_id": scope}, _nmap_xml([443], [("tcp", 443, state)],
                      address="192.0.2.1"), state)
        incoming, outgoing = passive_inventory(db, **args)["items"]
        assert "scan" not in outgoing
        if scope == other:
            assert "scan" not in incoming
        else:
            assert incoming["scan"]["reported"] == "open" and incoming["scan"]["sources"]

    from app.evidence_retirement_sources import NMAP_IMPORT
    newer, _ = _process_nmap(db, {"scope_id": lab}, _nmap_xml(
        [443], [("tcp", 443, "closed")], address="192.0.2.1", start=1893451000), "later")
    assert passive_inventory(db, **args)["items"][0]["scan"]["reported"] == "closed"
    retire_evidence(db, source_family=NMAP_IMPORT, encounter_id=newer["observation_id"],
                    actor="analyst", reason="Correction", adapter=adapter_for_source(NMAP_IMPORT))
    fallback = passive_inventory(db, **args)["items"][0]["scan"]
    assert fallback["reported"] == "open"
    assert fallback["sources"] == incoming["scan"]["sources"]


def test_retired_sole_scan_cannot_supply_either_endpoint_link(saved):
    from test_arkime_analytics import _process_nmap, _nmap_xml
    from app.arkime_analytics import analyze_arkime_import, build_hunt_arkime_context
    from app.evidence_retirement_sources import NMAP_IMPORT
    from app.foundation_evidence import get_foundation_current_service_states
    db, lab, _, first = saved
    ip = "192.0.2.1"
    origin, _ = _process_nmap(db, {"scope_id": lab}, _nmap_xml(
        [443], [("tcp", 443, "open")], address=ip), "only")

    def same_address(function):
        data = function(db, first, passive_scope=lab, passive_ip=ip)
        return next(p["active_context"] for p in data["correlated_paths"] if p["destination_ip"] == ip)

    context = same_address(analyze_arkime_import)
    assert context["source_endpoint"] and context["destination_endpoint"]
    retire_evidence(db, source_family=NMAP_IMPORT, encounter_id=origin["observation_id"],
                    actor="analyst", reason="Correction", adapter=adapter_for_source(NMAP_IMPORT))
    for fn in (analyze_arkime_import, build_hunt_arkime_context):
        result = same_address(fn)
        assert result["source_endpoint"] is None and result["destination_endpoint"] is None
        assert not result["active_sources"]
    assert get_foundation_current_service_states(
        db, lab, context["source_endpoint"]["entity_id"])["services"] == []


def test_scan_only_crosses_pages_and_matches_scoped_host_comparisons(saved, monkeypatch):
    import app.main as main
    from test_arkime_analytics import _process_nmap, _nmap_xml

    db, lab, other, _ = saved
    source, dest = "192.0.2.2", "192.0.2.1"
    _window(db, lab, "third", [(source, dest)])
    for ip, scope, ports in [
        (dest, lab, [443, *range(1000, 1051)]), (source, lab, [443]),
        ("192.0.2.9", lab, [999]), (source, other, [888]),
    ]:
        _process_nmap(db, {"scope_id": scope},
                      _nmap_xml(ports, [("tcp", n, "open") for n in ports], address=ip), ip + scope)
    monkeypatch.setattr(main, "DB_PATH", db)
    url = "/api/analysis/passive-inventory"
    with TestClient(main.app) as client, connect_database(db, read_only=True) as reader:
        version = reader.execute("PRAGMA data_version").fetchone()[0]
        source_revision = client.get(url, params={"scope_id": lab}).json()["revision"]
        args = dict(scope_id=lab, view="scan_only", limit=25)
        assert client.get(url, params=args).status_code == 409
        args["revision"] = source_revision
        assert client.get(url, params=dict(args, address=dest)).status_code == 422
        assert client.get(url, params=dict(args, offset=25)).status_code == 409
        first = client.get(url, params=args).json()
        assert first["pagination"]["total"] == 52 and first["matching_addresses"] == 2
        assert first["read_only"] and first["source_revision"] == source_revision
        rows = first["items"]
        pinned = dict(args, revision=first["revision"])
        for offset in (25, 50):
            data = client.get(url, params=dict(pinned, offset=offset)).json()
            assert data["revision"] == first["revision"]
            rows.extend(data["items"])
        assert len(rows) == 52 and not data["pagination"]["has_more"]
        together = client.get(url, params=dict(pinned, limit=100)).json()
        assert together["items"] == rows and not together["pagination"]["has_more"]
        assert [(r["address"], r["port"]) for r in rows] == [
            *((dest, p) for p in range(1000, 1051)), (source, 443)]
        assert all(r["transport"] == "tcp" and r["scan"]["sources"] for r in rows)
        for ip in (dest, source):
            matches = [r for r in rows if r["address"] == ip]
            host = passive_inventory(db, scope_id=lab, view="compare", address=ip,
                                     revision=matches[0]["host_revision"], limit=100)
            assert host["comparisons"]["scan_only"] == len(matches)
            assert all(dict(r, address=ip, host_revision=host["revision"]) in matches
                       for r in host["items"] if r["comparison"] == "scan_only")
        assert client.get(url, params=dict(args, search="="+source)).json()["items"] == rows[-1:]
        assert client.get(url, params=dict(args, search="192.0.2.9")).json()["items"] == []
        assert client.get(url, params=dict(pinned, search=source)).status_code == 409
        assert reader.execute("PRAGMA data_version").fetchone()[0] == version
        _process_nmap(db, {"scope_id": lab}, _nmap_xml([443], [("tcp", 443, "closed")],
                      address=source, start=1893451000), "later-source")
        assert client.get(url, params=dict(pinned, offset=25)).status_code == 409
        assert client.get(url, params=args).json()["pagination"]["total"] == 51
        _window(db, lab, "newer", [(source, dest)])
        assert client.get(url, params=args).status_code == 409


def test_scan_only_respects_protocol_and_all_windows(saved):
    from test_arkime_analytics import _process_nmap, _nmap_xml

    db, lab, _, _ = saved
    addr = "192.0.2.1"
    xml = _nmap_xml([443], [("tcp", 443, "open")], address=addr).replace(
        b'"tcp"', b'"udp"').replace(b'"syn"', b'"udp"')
    _process_nmap(db, {"scope_id": lab}, xml, "udp")
    rev = passive_inventory(db, scope_id=lab)["revision"]
    row, = passive_inventory(db, scope_id=lab, view="scan_only", revision=rev)["items"]
    assert (row["address"], row["transport"], row["port"]) == (addr, "udp", 443)
    import_arkime_sessions_json(
        db, content=json.dumps({"data": [{"id": "one", "node": "udp", "firstPacket": 1893456000,
            "lastPacket": 1893456005, "source.ip": "192.0.2.9", "destination.ip": addr,
            "destination.port": 443, "ipProtocol": 17}]}).encode(), original_filename="udp.json",
        media_type="application/json", scope_id=lab, operator_sensor="udp", actor="analyst",
        query_start="2030-01-01T00:00:00Z", query_end="2030-01-01T02:00:00Z",
        capture_coverage="unknown", operator_export_assessment="partial",
        bounding_mode="both", query_expression="",
    )
    updated = passive_inventory(db, scope_id=lab)["revision"]
    assert passive_inventory(db, scope_id=lab, view="scan_only", revision=updated)["items"] == []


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
