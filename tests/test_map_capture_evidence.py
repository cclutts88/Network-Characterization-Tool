from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3

import pytest

from app import map_capture_evidence as capture
from app import schema_compatibility as schema
from app.arkime_evidence import get_arkime_import
from app.database import connect_database
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, adapter_for_source
from app.network_map import add_membership_edges, ensure_ip_node, ensure_subnet_node
from app.poc import SavedNetworkContextSave, save_saved_network_with_context
from app.saved_network_scope_associations import change_saved_network_scope_association
from app.saved_networks import SavedNetworkCreate, create_saved_network, init_saved_network_storage, list_saved_networks
from test_arkime_evidence import export_bytes, ingest, scope, session_row
from test_collected_device_summary_authority import CONFIG, finalized_collection
from test_evidence_retirement import _source_v8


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
    assert capture.compare_capture_sessions(db, capture.SessionComparison(before=before, after=after))["status"] == "Needs review"
    assert capture.compare_capture_sessions(db, capture.SessionComparison(before=before, after=before))["status"] == "Needs review"
    assert {row["method"] for row in capture.capture_placements(db)[0]} == {"span", "tap"}
    with pytest.raises(ValueError, match="reload|Reload"):
        placement(db, before, attachment="Changed")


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
    events = [event, {**event, "observed_at": "2030-01-01T00:05:00Z"}]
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
    for ordinal, expected in [(0, "Observed translation"), (1, "Needs review")]:
        request = comparison.model_copy(update={"translation": comparison.translation.model_copy(update={"ordinal": ordinal})})
        result = capture.compare_capture_sessions(db, request)
        assert result["status"] == expected
        assert result["translation_url"].endswith("/stdout.txt")
        assert result["before"]["source_ip"] == result["after"]["destination_ip"] == "10.0.0.25"
        assert result["before"]["scope_id"] != result["after"]["scope_id"]
    raw = (folder / "stdout.txt").read_bytes()
    (folder / "stdout.txt").write_bytes(raw + b" ")
    with pytest.raises(ValueError, match="exact-content"):
        capture.compare_capture_sessions(db, comparison)
    (folder / "stdout.txt").write_bytes(raw)
    translate = capture._translation_evidence

    def retire_between_reads(*args):
        result = translate(*args)
        retire_evidence(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=after.import_id,
                        actor="analyst", reason="Outdated capture", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
        return result

    with monkeypatch.context() as patch:
        patch.setattr(capture, "_translation_evidence", retire_between_reads)
        with pytest.raises(ValueError, match="changed during comparison"):
            capture.compare_capture_sessions(db, comparison)
    with pytest.raises(ValueError, match="retired"):
        capture.compare_capture_sessions(db, comparison)
    assert any(item["status"] == "Needs review" for item in capture.capture_placements(db)[0])
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT count(*) FROM map_capture_placements").fetchone()[0] == 2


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
