from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import sqlite3
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from app import map_capture_evidence as capture
from app import schema_compatibility as schema
from app.arkime_evidence import get_arkime_import
from app.database import connect_database
from app.evidence_retirement import RetiredEvidenceDependency, retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, adapter_for_source
from app.network_map import add_membership_edges, ensure_ip_node, ensure_subnet_node
from app.poc import SavedNetworkContextSave, save_saved_network_with_context
from app.saved_network_scope_associations import change_saved_network_scope_association
from app.saved_networks import SavedNetworkCreate, create_saved_network, init_saved_network_storage, list_saved_networks
from test_arkime_evidence import export_bytes, ingest, scope, session_row
from test_collected_device_summary_authority import CONFIG, finalized_collection
from test_evidence_retirement import _source_v8


PFSENSE_CONFIG = """<pfsense><system><hostname>range-fw</hostname><domain>example.test</domain></system>
<interfaces><wan><if>vtnet0</if></wan><lan><if>vtnet3</if></lan></interfaces></pfsense>
"""
PFSENSE_ROW = "all tcp 198.51.100.2:50001 (192.0.2.10:51000) -> 203.0.113.10:443 ESTABLISHED:ESTABLISHED"
PFSENSE_STATE = (
    "range-fw.example.test\n2030-01-01T00:00:05+0000\n"
    "all tcp 203.0.113.10:443 <- 192.0.2.10:51000 ESTABLISHED:ESTABLISHED\n"
    f"{PFSENSE_ROW}\n   age 00:00:04, expires in 23:59:56, 7:6 pkts, 1985:2660 bytes\n"
)


def retained_session(db, network_scope, *, sensor, row):
    retained = ingest(db, network_scope, content=export_bytes([row], filtered=1), sensor=sensor)
    imported = get_arkime_import(db, retained["import_id"])
    return capture.Reference(import_id=retained["import_id"], receipt_id=imported["sessions"][0]["receipt_id"])


def prepare_capture_database(db):
    init_saved_network_storage(db)
    with connect_database(db) as connection:
        connection.execute("BEGIN IMMEDIATE")
        capture.create_map_capture_schema(connection)


def placement(db, session, *, attachment, method="span", network=None, **fields):
    return capture.save_capture_placement(
        db,
        capture.Placement(
            **session.model_dump(), method=method, direction="both",
            nat_side="inside", visibility="local_and_gateway" if method == "span" else "gateway_only",
            location="Sample lab rack", capture_point=attachment, attachment=attachment,
            saved_network_id=network, effective_from=datetime(2029, 12, 31, 23, tzinfo=timezone.utc),
            **fields,
        ),
        "admin",
    )


def test_saved_network_reuse_requires_distinct_reviewed_scopes(tmp_path):
    db = tmp_path / "nct.db"
    development = scope(db, "Development")
    users = scope(db, "User")
    prepare_capture_database(db)
    for address_scope in (development, users):
        data = SavedNetworkContextSave(name=address_scope["label"], cidr="10.0.0.0/24", scope_id=address_scope["scope_id"])
        save_saved_network_with_context(data, actor="admin", db_path=db)
    with pytest.raises(ValueError, match="normalized CIDR in this scope"):
        save_saved_network_with_context(data.model_copy(update={"name": "Overlap"}), actor="admin", db_path=db)
    with pytest.raises(ValueError, match="distinct Network Scope"):
        create_saved_network(SavedNetworkCreate(name="No scope", cidr="10.0.0.0/24", created_by="admin"), db)
    assert len(list_saved_networks(db)) == 2
    nodes = {}
    for address_scope in (development, users):
        context = {"scope_id": address_scope["scope_id"], "scope_label": address_scope["label"]}
        ensure_subnet_node(nodes, "10.0.0.0/24", context)
        ensure_ip_node(nodes, "10.0.0.25", source=context)
    edges = {}
    add_membership_edges(nodes, edges)
    for src, target, _ in edges:
        assert nodes[src]["scope_id"] == nodes[target]["scope_id"]
    assert len(nodes) == 4
    assert len(edges) == 2


def test_same_scope_parallel_creates_and_scope_clear_are_refused(tmp_path):
    db = tmp_path / "nct.db"
    dev = scope(db, "Dev")
    users = scope(db, "Users")
    prepare_capture_database(db)

    def add(name, target):
        try:
            return save_saved_network_with_context(
                SavedNetworkContextSave(name=name, cidr="10.0.0.0/24", scope_id=target["scope_id"]),
                actor="admin", db_path=db,
            )
        except ValueError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda name: add(name, dev), ("Dev A", "Dev B")))
    assert sum(item is not None for item in results) == 1
    network = add("Users", users)
    association = network["network_scope_association"]
    for destination in (None, dev["scope_id"]):
        with pytest.raises(ValueError, match="normalized CIDR"):
            change_saved_network_scope_association(
                db, network["saved_network_id"], scope_id=destination,
                expected_association_id=association["association_id"],
                expected_revision=association["revision"], actor="admin", reason="Review scope move",
            )
    assert len(list_saved_networks(db)) == 2


@pytest.fixture
def sample(tmp_path):
    db = tmp_path / "nct.db"
    development = scope(db, "Development")
    users = scope(db, "User")
    before = retained_session(
        db, development, sensor="Development mirror",
        row=session_row(source="10.0.0.25", destination="10.200.0.25"),
    )
    mirror = retained_session(
        db, development, sensor="Alternate mirror",
        row=session_row(source="10.0.0.25", destination="10.200.0.25"),
    )
    row = session_row(source="10.201.0.25", destination="10.0.0.25")
    row["source.port"] = 62001
    after = retained_session(db, users, sensor="User tap", row=row)
    prepare_capture_database(db)
    placement(db, before, attachment="fw/port1.17/dev")
    placement(db, mirror, attachment="switch/mirror2/dev")
    placement(db, after, attachment="fw/port2.42/user", method="tap")
    return db, development, users, before, mirror, after


def test_possible_duplicate_preserves_each_source(sample):
    db, _, _, before, mirror, after = sample
    result = capture.compare_capture_sessions(db, capture.SessionComparison(before=before, after=mirror))
    assert result["status"] == "Possible duplicate traffic"
    assert result["before"]["byte_count"] == result["after"]["byte_count"] == 4096
    assert before.receipt_id in result["before"]["source_url"]
    assert mirror.receipt_id in result["after"]["source_url"]
    handoff = parse_qs(urlsplit(result["traffic_url"]).query)["selection"][0]
    selected = capture.TrafficComparison.model_validate_json(handoff)
    opened = capture.read_comparison_traffic(db, selected)
    assert [row["byte_count"] for row in opened["observations"]] == [4096, 4096]
    assert [row["capture_point"] for row in opened["observations"]] == ["fw/port1.17/dev", "switch/mirror2/dev"]
    assert "traffic_url" not in capture.compare_capture_sessions(
        db, capture.SessionComparison(before=before, after=after),
    )
    assert capture.compare_capture_sessions(db, capture.SessionComparison(before=before, after=after))["status"] == "Needs review"
    assert capture.compare_capture_sessions(db, capture.SessionComparison(before=before, after=before))["status"] == "Needs review"
    assert {row["method"] for row in capture.capture_placements(db)[0]} == {"span", "tap"}
    with pytest.raises(ValueError, match="reload|Reload"):
        placement(db, before, attachment="Changed")
    retire_evidence(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=mirror.import_id,
                    actor="analyst", reason="Remove incorrect capture", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
    with pytest.raises(RetiredEvidenceDependency):
        capture.read_comparison_traffic(db, selected)


def _traffic_attachment(tmp_path, monkeypatch):
    from app import main

    db, config_dir, config_run, manifest = finalized_collection(tmp_path, monkeypatch)
    monkeypatch.setattr(capture, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(main, "DB_PATH", db)
    # Startup records collection pauses beside the database, even in a read-only Map test.
    monkeypatch.setattr(main, "DATA_DIR", db.parent)
    # Only the deliberate writes below should decide which verification pass runs.
    monkeypatch.setattr(main, "start_derived_job_worker", lambda *_: None)
    prepare_capture_database(db)
    local, unrelated = scope(db, "Blue"), scope(db, "Overlapping scope")
    cidr = "10.88.0.0/24"
    networks = {
        context["scope_id"]: save_saved_network_with_context(
            SavedNetworkContextSave(name=context["label"], cidr=cidr, scope_id=context["scope_id"]),
            actor="admin", db_path=db,
        )
        for context in (local, unrelated)
    }
    network = networks[local["scope_id"]]
    local_receipt = retained_session(db, local, sensor="Verified mirror", row=session_row(source="10.88.0.4"))
    other_receipt = retained_session(db, unrelated, sensor="Different scope", row=session_row(source="10.88.0.4"))
    reviewed = placement(db, local_receipt, attachment="router/GigabitEthernet0/1",
                         network=network["saved_network_id"], device_run_id=manifest["run_id"],
                         device_interface="GigabitEthernet0/1")
    placement(db, other_receipt, attachment="Unplaced feed", network=networks[unrelated["scope_id"]]["saved_network_id"])
    device = {"id": "verified-router", "kind": "device", "label": "Router",
              "device_configuration_run_ids": [manifest["run_id"]], "sources": [
        {"url": f"/api/device-configs/{manifest['run_id']}/files/manifest.json"},
    ]}
    observed_gateway = {"id": "next-hop", "kind": "gateway", "sources": device["sources"]}
    nodes = [device, observed_gateway, *[
        {"kind": "subnet", "id": f"subnet:{context['scope_id']}:{cidr}", "label": context["label"],
         "scope_id": context["scope_id"], "network": cidr,
         "saved_network_id": networks[context["scope_id"]]["saved_network_id"]}
        for context in (local, unrelated)
    ]]
    monkeypatch.setattr(main, "build_map_topology", lambda: {"nodes": nodes})
    selected = capture.TrafficPlacement(
        kind="placement", feed_id=reviewed["feed_id"], revision=1, scope_id=local["scope_id"],
        saved_network_id=network["saved_network_id"], device_id=device["id"],
    )
    return db, config_run, manifest, unrelated, network, local_receipt, other_receipt, nodes, selected


@pytest.mark.parametrize("write", ["unrelated", "changed_scope", "ambiguous", "twice", "retired", "moved"])
def test_traffic_placement_rechecks_one_concurrent_commit(tmp_path, monkeypatch, write):
    from app import main

    db, _, _, _, _, receipt, _, nodes, selected = _traffic_attachment(tmp_path, monkeypatch)
    calls = 0

    def topology_with_write():
        nonlocal calls
        calls += 1
        if calls == 1 or write == "twice":
            if write == "changed_scope":
                with connect_database(db) as writer:
                    writer.execute("UPDATE network_scopes SET version = version + 1 WHERE scope_id = ?",
                                   (selected.scope_id,))
            else:
                scope(db, f"Unrelated scope {calls}")
        if calls == 2 and write == "retired":
            retire_evidence(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=receipt.import_id,
                            actor="analyst", reason="wrong retained capture",
                            adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
        if calls == 2 and write == "moved":
            with connect_database(db) as writer:
                writer.execute("UPDATE device_collection_authority SET revision = revision + 1")
        if calls == 2 and write == "ambiguous":
            return {"nodes": [*nodes, {**nodes[0], "id": "another-router"}]}
        return {"nodes": nodes}

    with TestClient(main.app) as client:
        params = {"selection": selected.model_dump_json()}
        original = client.get("/network-map/traffic", params=params)
        assert original.status_code == 200
        monkeypatch.setattr(main, "build_map_topology", topology_with_write)
        reopened = client.get("/network-map/traffic", params=params)
        assert calls == (1 if write == "changed_scope" else 2)
        if write in {"unrelated", "twice"}:
            assert reopened.status_code == 200
            assert reopened.text == original.text
        else:
            assert reopened.status_code == 409
            assert receipt.receipt_id not in reopened.text


@pytest.mark.parametrize("change", ["unrelated", "sign_out", "late_logout", "downgrade", "protected_state"])
def test_traffic_recheck_requires_current_session_and_evidence_access(tmp_path, monkeypatch, change):
    from app import auth, main

    db, _, _, _, _, receipt, _, _, selected = _traffic_attachment(tmp_path, monkeypatch)
    auth.init_auth_storage(db)
    auth.create_user(db, username="reviewer", display_name="Reviewer", role="viewer",
                     password=secrets.token_urlsafe(32), created_by="admin")
    token, _ = auth.create_session(db, "reviewer")
    monkeypatch.setenv("NCT_AUTH_MODE", "local")
    original_topology = main.build_map_topology
    calls = 0

    def write_during_read():
        nonlocal calls
        calls += 1
        if calls == 1:
            if change == "sign_out":
                auth.end_session(db, token)
            elif change == "downgrade":
                with connect_database(db) as writer:
                    writer.execute("UPDATE analyst_users SET role = 'individual' WHERE username = 'reviewer'")
            else:
                scope(db, "Another network")
        if calls == 2 and change == "late_logout":
            auth.end_session(db, token)
        return original_topology()

    if change == "protected_state":
        monkeypatch.setattr(main, "retirement_runtime_config", lambda: SimpleNamespace(mode="required"))
        monkeypatch.setattr(main, "validate_retirement_projection_runtime",
                            lambda *_: SimpleNamespace(ready=calls == 0, reason="Protected state unavailable"))
    monkeypatch.setattr(main, "build_map_topology", write_during_read)
    with TestClient(main.app) as client:
        client.cookies.set(auth.SESSION_COOKIE, token)
        page = client.get("/network-map/traffic", params={"selection": selected.model_dump_json()})
        if change == "unrelated":
            assert calls == 2 and page.status_code == 200
            assert receipt.receipt_id in page.text
        else:
            assert calls == (2 if change == "late_logout" else 1)
            assert page.status_code == 409
            assert receipt.receipt_id not in page.text


def test_traffic_placement_requires_exact_current_scoped_device_attachment(tmp_path, monkeypatch):
    from app import main

    (db, config_run, manifest, unrelated, network, local_receipt,
     other_receipt, nodes, selected) = _traffic_attachment(tmp_path, monkeypatch)
    with TestClient(main.app) as client:
        def get(selection=selected):
            return client.get("/network-map/traffic", params={"selection": selection.model_dump_json()})

        opened = get()
        assert opened.status_code == 200
        assert opened.headers["cache-control"] == "no-store"
        assert "Saved example" in opened.text and "4,096" in opened.text
        assert "GigabitEthernet0/1" in opened.text and local_receipt.receipt_id in opened.text
        assert other_receipt.receipt_id not in opened.text and "Overlapping scope" not in opened.text
        with monkeypatch.context() as policy:
            policy.setattr(main, "auth_enabled", lambda: True)
            policy.setattr(main, "session_identity", lambda *_: None)
            assert client.get(opened.url, follow_redirects=False).status_code == 303
        with monkeypatch.context() as policy:
            policy.setattr(main, "retirement_runtime_config", lambda: SimpleNamespace(mode="required"))
            policy.setattr(main, "validate_retirement_projection_runtime",
                           lambda *_: SimpleNamespace(ready=False, reason="Protected state unavailable"))
            held = get()
            assert held.status_code == 503 and "Connection evidence unavailable" in held.text
            assert local_receipt.receipt_id not in held.text
        assert get(selected.model_copy(update={"scope_id": unrelated["scope_id"]})).status_code == 409
        assert get(selected.model_copy(update={"device_id": "other"})).status_code == 409
        assert get(selected.model_copy(update={"device_id": "next-hop"})).status_code == 409
        nodes.append({**nodes[0], "id": "ambiguous-second-device"})
        assert "Connection evidence unavailable" in get().text
        nodes.pop()
        assert client.get("/network-map/traffic", params={"selection": "{}"}).status_code == 400
        capture.save_capture_placement(db, capture.Placement(
            **local_receipt.model_dump(), method="span", direction="both", nat_side="inside",
            visibility="local_and_gateway", location="Sample lab rack", capture_point="router/GigabitEthernet0/1",
            attachment="router/GigabitEthernet0/1", saved_network_id=network["saved_network_id"],
            device_run_id=manifest["run_id"], device_interface="GigabitEthernet0/1",
            effective_from=datetime(2029, 12, 31, 23, 30, tzinfo=timezone.utc), expected_revision=1,
        ), "analyst")
        assert get().status_code == 409
        selected = selected.model_copy(update={"revision": 2})
        assert get(selected).status_code == 200
        raw = config_run / "router-config.txt"
        original = raw.read_bytes()
        raw.write_bytes(original + b"\n")
        assert get(selected).status_code == 409
        raw.write_bytes(original)
        current = network["network_scope_association"]
        moved = scope(db, "New scope")
        change_saved_network_scope_association(
            db, network["saved_network_id"], scope_id=moved["scope_id"],
            expected_association_id=current["association_id"], expected_revision=current["revision"],
            actor="analyst", reason="Move scope linkage",
        )
        assert get(selected).status_code == 409


def test_revoked_administrator_cannot_save_placement(sample, monkeypatch):
    db, _, _, before, _, _ = sample
    observed = []
    monkeypatch.setattr(capture, "auth_enabled", lambda: True)

    def revoked(db_path, token, *, connection):
        observed.append((db_path, token, connection.in_transaction))
        return None

    monkeypatch.setattr(capture, "session_identity", revoked)
    with pytest.raises(PermissionError, match="current administrator"):
        placement(db, before, attachment="Changed after sign-out")
    assert observed == [(db, None, True)]
    assert len(capture.capture_placements(db)[0]) == 3


def test_translation_requires_verified_firewall_and_full_tuples(tmp_path, monkeypatch):
    db = tmp_path / "analyzer.db"
    development = scope(db, "Development")
    users = scope(db, "User")
    before = retained_session(db, development, sensor="SPAN", row=session_row(source="10.0.0.25", destination="10.200.0.25"))
    row = session_row(source="10.201.0.25", destination="10.0.0.25")
    row["source.port"] = 62001
    after = retained_session(db, users, sensor="Tap", row=row)
    event = {
        "transport": "tcp",
        "observed_at": "2030-01-01T00:00:05Z",
        "before": {"source_ip": "10.0.0.25", "source_port": 51000, "destination_ip": "10.200.0.25",
                   "destination_port": 443, "scope_id": development["scope_id"], "attachment": "fw/port1.17/dev",
                   "interface": "GigabitEthernet0/1"},
        "after": {"source_ip": "10.201.0.25", "source_port": 62001, "destination_ip": "10.0.0.25",
                  "destination_port": 443, "scope_id": users["scope_id"], "attachment": "fw/port2.42/user",
                  "interface": "GigabitEthernet0/2"},
    }
    events = [{**event, "observed_at": "2030-01-01T00:05:00Z"}, event]
    collection_db, config_dir, folder, manifest = finalized_collection(
        tmp_path, monkeypatch, config=CONFIG+"\ninterface GigabitEthernet0/2\n ip address 10.89.0.1 255.255.255.0\n",
        raw_output=json.dumps({"contract": "nct-firewall-translation-v1", "device_address": "10.88.0.1", "events": events}),
    )
    assert collection_db == db
    run_id = manifest["run_id"]
    monkeypatch.setattr(capture, "CONFIG_DIR", config_dir)
    prepare_capture_database(db)
    placement(db, before, attachment="fw/port1.17/dev", device_run_id=run_id, device_interface="GigabitEthernet0/1")
    placement(db, after, attachment="fw/port2.42/user", device_run_id=run_id, device_interface="GigabitEthernet0/2", method="tap")
    comparison = capture.SessionComparison(
        before=before, after=after, translation=capture.TranslationReference(run_id=run_id, filename="stdout.txt"),
    )
    for ordinal, expected in [(0, "Needs review"), (1, "Observed translation")]:
        request = comparison.model_copy(update={"translation": comparison.translation.model_copy(update={"ordinal": ordinal})})
        result = capture.compare_capture_sessions(db, request)
        assert result["status"] == expected
        assert result["translation_url"].endswith("/stdout.txt")
        assert result["before"]["source_ip"] == result["after"]["destination_ip"] == "10.0.0.25"
        assert result["before"]["scope_id"] != result["after"]["scope_id"]
    automatic = comparison.model_copy(update={"translation": comparison.translation.model_copy(update={"format": "auto"})})
    auto_result = capture.compare_capture_sessions(db, automatic)
    assert auto_result["status"] == "Observed translation"
    assert auto_result["translation_event_number"] == 2
    assert auto_result["translation_url"].endswith("/stdout.txt")
    with connect_database(db, read_only=True) as connection:
        connection.row_factory = sqlite3.Row
        contexts = [capture._session(connection, session) for session in (before, after)]
        details = [json.loads(capture._placement_for(connection, session)["details"]) for session in contexts]
    competing = {**event, "after": {**event["after"], "source_port": 62002}}
    for rows in ([event, event], [competing, event], [event, {**event, "before": {}}]):
        number, reason = capture._automatic_translation_event(rows, *contexts, details, run_id)
        assert number is None and "More than one" in reason
    for shorter, changed_side in ((0, "before"), (1, "after")):
        windows = [dict(session) for session in contexts]
        windows[shorter]["last_packet"] = "2030-01-01T00:00:06Z"
        conflict = {**event, "observed_at": "2030-01-01T00:00:08Z",
                    changed_side: {**event[changed_side], "source_port": 12345}}
        number, reason = capture._automatic_translation_event([event, conflict], *windows, details, run_id)
        assert number is None and "More than one" in reason
    raw = (folder / "stdout.txt").read_bytes()
    (folder / "stdout.txt").write_bytes(raw + b" ")
    with pytest.raises(ValueError, match="exact-content"):
        capture.compare_capture_sessions(db, comparison)
    (folder / "stdout.txt").write_bytes(raw)
    translate = capture._structured_translation_events

    def retire_between_reads(*args, **kwargs):
        result = translate(*args, **kwargs)
        retire_evidence(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=after.import_id,
                        actor="analyst", reason="Outdated capture", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
        return result

    with monkeypatch.context() as patch:
        patch.setattr(capture, "_structured_translation_events", retire_between_reads)
        with pytest.raises(ValueError, match="changed during comparison"):
            capture.compare_capture_sessions(db, automatic)
    with pytest.raises(ValueError, match="retired"):
        capture.compare_capture_sessions(db, comparison)
    assert any(item["status"] == "Needs review" for item in capture.capture_placements(db)[0])
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT count(*) FROM map_capture_placements").fetchone()[0] == 2


def test_native_pfsense_comparison_links_all_originals_and_checks_authority(tmp_path, monkeypatch):
    from app import derived_jobs, main
    from app.network_evidence_cache import select_map_configuration_records
    from app.pipeline_intake import MANUAL_DEVICE_INTENT, get_admission_intent

    db, config_dir, _, manifest = finalized_collection(
        tmp_path, monkeypatch, config=PFSENSE_CONFIG, vendor="pfsense", device_type="firewall",
    )
    monkeypatch.setattr(capture, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "DATA_DIR", db.parent)
    monkeypatch.setattr(derived_jobs, "start_derived_job_worker", lambda *_: None)
    prepare_capture_database(db)
    inside, wan = scope(db, "Inside"), scope(db, "WAN")
    before = retained_session(db, inside, sensor="Blue interface", row=session_row(destination="203.0.113.10"))
    translated = session_row(source="198.51.100.2", destination="203.0.113.10")
    translated["source.port"] = 50001
    after = retained_session(db, wan, sensor="WAN interface", row=translated)
    def save_side(destination, session, cidr, side, interface, name):
        network = save_saved_network_with_context(
            SavedNetworkContextSave(name=name, cidr=cidr, scope_id=destination["scope_id"]),
            actor="admin", db_path=db,
        )
        capture.save_capture_placement(db, capture.Placement(
            **session.model_dump(), method="other", visibility="unknown", direction="both",
            nat_side=side, location="Test rack", capture_point=interface, attachment=f"firewall/{interface}",
            device_run_id=manifest["run_id"], device_interface=interface, saved_network_id=network["saved_network_id"],
            effective_from=datetime(2030, 1, 1, tzinfo=timezone.utc),
        ), "admin")

    save_side(inside, before, "192.0.2.0/24", "inside", "vtnet3", "Inside")
    save_side(wan, after, "198.51.100.0/24", "translated", "vtnet0", "WAN")
    wrong_inside = retained_session(db, inside, sensor="Wrong Blue network", row=session_row(destination="203.0.113.10"))
    wrong_translated = retained_session(db, wan, sensor="Wrong WAN network", row=translated)
    save_side(inside, wrong_inside, "10.123.1.0/24", "inside", "vtnet3", "Wrong Inside")
    save_side(wan, wrong_translated, "10.123.2.0/24", "translated", "vtnet0", "Wrong WAN")

    with TestClient(main.app) as client:
        def post_upload(content, address="10.88.0.1", evidence_type="firewall_runtime"):
            fields = {"operator": "analyst", "originating_host": "test", "device_type": "firewall",
                      "device_address": address, "evidence_type": evidence_type}
            if evidence_type == "configuration":
                fields["vendor"] = "pfsense"
            return client.post("/api/device-configs/upload", data=fields, files={"result_file": ("state.txt", content, "text/plain")})

        def upload(content, address="10.88.0.1", evidence_type="firewall_runtime"):
            response = post_upload(content, address, evidence_type)
            assert response.status_code == 200, response.text
            record = response.json()
            assert record["vendor"] == "pfsense"
            return {"run_id": record["run_id"], "filename": record["retained_filename"], "format": "auto"}

        with connect_database(db, read_only=True) as connection:
            previous_catalog = connection.execute("SELECT run_id FROM device_evidence_catalog").fetchall()
        reference = upload(PFSENSE_STATE)
        structured_text = '{"contract":"nct-firewall-translation-v1","events":[]}'
        assert "verified firewall collection" in post_upload(structured_text).json()["detail"]
        for unsupported in (PFSENSE_STATE + structured_text, "unrecognized firewall log"):
            rejected = post_upload(unsupported)
            assert rejected.status_code == 422 and rejected.json()["detail"].startswith("Needs review.")
        with connect_database(db, read_only=True) as connection:
            assert connection.execute("SELECT run_id FROM device_evidence_catalog").fetchall() == previous_catalog
        candidates, warning = select_map_configuration_records(config_dir)
        assert warning is None and [item[1]["run_id"] for item in candidates] == [manifest["run_id"]]
        assert get_admission_intent(db, intent_kind=MANUAL_DEVICE_INTENT, source_id=reference["run_id"]) is None
        payload = {"before": before.model_dump(), "after": after.model_dump(), "translation": reference}
        response = client.post("/api/network-map/compare-captures", json=payload)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["status"] == "Observed translation"
        assert result["translation_format"] == "pfsense_state"
        assert "operator-uploaded" in result["reason"]
        assert before.receipt_id in result["before"]["source_url"]
        assert after.receipt_id in result["after"]["source_url"]
        assert result["before"]["scope_label"] == "Inside" and result["after"]["scope_label"] == "WAN"
        assert client.get(result["translation_url"]).content == PFSENSE_STATE.encode()
        traffic = client.get(result["traffic_url"])
        assert traffic.status_code == 200 and "Inside capture" in traffic.text and "Translated capture" in traffic.text
        assert before.receipt_id in traffic.text and after.receipt_id in traffic.text
        assert "vtnet3" in traffic.text and "vtnet0" in traffic.text
        assert result["translation_url"] in traffic.text and "combined total is unavailable" in traffic.text
        for key, wrong, side in (("before", wrong_inside, "Inside"), ("after", wrong_translated, "Translated")):
            mistaken = client.post("/api/network-map/compare-captures", json={**payload, key: wrong.model_dump()}).json()
            assert mistaken["status"] == "Needs review"
            assert f"The {side} source address is outside" in mistaken["reason"]
        swapped = client.post("/api/network-map/compare-captures", json={**payload, "before": payload["after"], "after": payload["before"]})
        assert swapped.json()["status"] == "Needs review"
        other_device = client.post("/api/network-map/compare-captures", json={**payload, "translation": upload(PFSENSE_STATE, "192.0.2.50")})
        assert other_device.json()["status"] == "Needs review"
        generic = client.post("/api/network-map/compare-captures", json={
            **payload, "translation": upload(PFSENSE_STATE, evidence_type="configuration"),
        })
        assert generic.status_code == 200 and generic.json()["status"] == "Needs review"
        structured = client.post("/api/network-map/compare-captures", json={
            **payload, "translation": {**reference, "format": "structured"},
        })
        assert structured.status_code == 409 and "original verified device collection" in structured.json()["detail"]

        raw_file = config_dir / reference["run_id"] / reference["filename"]
        raw_file.write_bytes(PFSENSE_STATE.encode() + b" ")
        assert client.post("/api/network-map/compare-captures", json=payload).status_code == 409
        assert client.get(result["traffic_url"]).status_code == 409
        raw_file.write_bytes(PFSENSE_STATE.encode())
        native_review = capture._pfsense_state_review

        def retire_between_reads(*args):
            output = native_review(*args)
            retire_evidence(db, source_family="device_collection", encounter_id=reference["run_id"],
                            actor="analyst", reason="Wrong state file", adapter=adapter_for_source("device_collection"))
            return output

        monkeypatch.setattr(capture, "_pfsense_state_review", retire_between_reads)
        retired = client.post("/api/network-map/compare-captures", json=payload)
        assert retired.status_code == 409 and "changed during comparison" in retired.json()["detail"]
        assert client.get(result["traffic_url"]).status_code == 409


@pytest.mark.parametrize("change", [
    lambda state: state + PFSENSE_ROW + "\n",
    lambda state: state + PFSENSE_ROW.replace(":50001", ":50002") + "\n",
    lambda state: state + PFSENSE_ROW.replace(":51000", ":51002") + "\n",
    lambda state: state.replace("00:00:05+0000", "00:05:00+0000"),
    lambda state: state.replace("+0000", ""),
    lambda state: state.replace("range-fw.example.test", "other-firewall.example.test"),
    lambda state: state.replace("->", "<-"),
    lambda state: state + PFSENSE_ROW.replace("->", "<-") + "\n",
    lambda state: state.replace("all tcp 198", "vtnet3 tcp 198"),
    lambda state: state.replace("192.0.2.10:51000)", "192.0.2.10:51001)"),
    lambda state: state.replace("203.0.113.10:443 ESTABLISHED", "203.0.113.11:443 ESTABLISHED"),
])
def test_native_pfsense_rejects_unsupported_or_ambiguous_states(change):
    before = {"source_ip": "192.0.2.10", "source_port": 51000, "destination_ip": "203.0.113.10",
              "destination_port": 443, "transport": "tcp", "first_packet": "2030-01-01T00:00:00Z",
              "last_packet": "2030-01-01T00:00:10Z"}
    after = {**before, "source_ip": "198.51.100.2", "source_port": 50001}
    assert not capture._pfsense_state_matches(change(PFSENSE_STATE), before, after,
                                            hostname="range-fw.example.test", interface="vtnet0")


def test_auto_runtime_refuses_mixed_verified_export(tmp_path, monkeypatch):
    common = json.dumps({"contract": "nct-firewall-translation-v1", "device_address": "10.88.0.1", "events": []})
    raw = f"{PFSENSE_STATE}\n===== show NAT events =====\n{common}\n"
    db, config_dir, _, manifest = finalized_collection(tmp_path, monkeypatch, raw_output=raw)
    monkeypatch.setattr(capture, "CONFIG_DIR", config_dir)
    reference = capture.TranslationReference(run_id=manifest["run_id"], filename="stdout.txt", format="auto")
    assert capture._structured_translation_events(db, reference)[0] == []
    assert capture._structured_translation_events(db, reference, single_format=True)[0] is None


def test_version_10_upgrade_rolls_back_and_resumes(tmp_path, monkeypatch):
    db = _source_v8(tmp_path)
    for version in (9, 10):
        attempt = schema.begin_schema_migration(db)
        assert attempt.target_schema_version == version
        schema.complete_schema_migration(db, attempt)
    destination = scope(db, "Retained scope")
    session = retained_session(db, destination, sensor="Existing feed", row=session_row())
    attempt = schema.begin_schema_migration(db)
    assert attempt.target_schema_version == 11
    create = capture.create_map_capture_schema

    def interrupt(connection):
        create(connection)
        raise RuntimeError("Interrupted placement upgrade")

    with monkeypatch.context() as patch:
        patch.setattr(capture, "create_map_capture_schema", interrupt)
        with pytest.raises(RuntimeError) as failure:
            schema.complete_schema_migration(db, attempt)
    schema.fail_schema_migration(db, attempt, failure.value)
    assert schema.schema_state(db)["schema_version"] == 10
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        capture.capture_placements(db)
    assert schema.schema_state(db)["schema_version"] == 10
    retry = schema.begin_schema_migration(db)
    assert retry.attempt == 2
    schema.complete_schema_migration(db, retry)
    assert schema.schema_state(db)["schema_version"] == 11
    assert get_arkime_import(db, session.import_id)["sessions"][0]["receipt_id"] == session.receipt_id
    final = schema.begin_schema_migration(db)
    assert final.target_schema_version == 12
    schema.complete_schema_migration(db, final)
    assert schema.schema_state(db)["schema_version"] == 12
