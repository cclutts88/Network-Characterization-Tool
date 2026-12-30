"""Map selection, history and reuse. Only disposable local evidence."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

import pytest

from app import network_evidence_cache as cache, network_map as network
from app.database import connect_database
from app.evidence_retirement import init_evidence_retirement_storage
from app.poc import init_poc_storage


@pytest.fixture
def directory(tmp_path, monkeypatch):
    db = tmp_path / "nct.db"
    init_poc_storage(db)
    init_evidence_retirement_storage(db)
    root = tmp_path / "configs"
    monkeypatch.setattr(network, "CONFIG_DIR", root)
    monkeypatch.setattr(network, "DB_PATH", db)
    return root


def collect(root, i, body="hostname edge", *, scope="blue", address="192.0.2.1", name="edge", **extra):
    folder = root / f"{i:032x}"
    folder.mkdir(parents=True)
    stamp = datetime(2030, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=i)
    manifest = dict(run_id=folder.name, operation="configuration_pull", status="completed",
                    device_address=address, device_name=name, vendor="generic", device_type="router",
                    completed_at=stamp.isoformat(), collection_safety_setup={"scope_id": scope})
    manifest.update(extra)
    (folder / "manifest.json").write_text(json.dumps(manifest))
    if isinstance(body, Path):
        (folder / "stdout.txt").hardlink_to(body)
    elif body is not None:
        (folder / "stdout.txt").write_text(body)
    return folder


def snapshot(root):
    return {p: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


def inputs(root, excluded=()):
    with connect_database(network.DB_PATH, read_only=True) as db:
        return cache.map_configuration_inputs(db, root, frozenset(excluded))


def versions(root, excluded=()):
    rows, warning, error = inputs(root, excluded)
    assert not error
    return [[int(p.parent.name, 16), *(int(q.parent.name, 16) for q, _ in older)]
            for p, _, _, older in cache.map_configuration_versions(rows)]


def test_duplicate_storm_preserves_every_receipt_and_scope(directory, monkeypatch):
    shared = collect(directory, 1, name="other", address="192.0.2.2") / "stdout.txt"
    collect(directory, 2, shared, scope="green")
    collect(directory, 3, "hostname old")
    for i in range(4, 305):
        collect(directory, i, shared)
    before = snapshot(directory)
    assert versions(directory) == [list(range(304, 3, -1)), [2], [1], [3]]
    parsed = []
    parse = network.map_configuration_details

    def counted(text, commands):
        parsed.append(text)
        return parse(text, commands)

    monkeypatch.setattr(network, "map_configuration_details", counted)
    nodes = {}
    assert network.configuration_devices(nodes, {}, []) == 304
    assert parsed == ["hostname edge"] * 3
    owner = nodes["ip:blue:192.0.2.1"]
    assert len(set(owner["device_configuration_run_ids"])) == 302
    assert nodes["ip:green:192.0.2.1"]["device_configuration_run_ids"] == [f"{2:032x}"]
    assert nodes["ip:blue:192.0.2.2"]["device_configuration_run_ids"] == [f"{1:032x}"]
    receipts = [s for s in owner["sources"] if s["kind"] == "device_configuration"]
    assert {s["url"] for s in receipts} == {f"/api/device-configs/{i:032x}/files/manifest.json"
                                             for i in range(3, 305)}
    assert len({s["timestamp"] for s in receipts}) == 302
    assert sum(s.get("configuration_version") == f"{304:032x}" for s in receipts) == 301
    assert snapshot(directory) == before


def test_more_than_300_devices_and_cache_inputs(directory):
    for i in range(1, 306):
        collect(directory, i, address=f"192.0.{i // 254}.{1 + i % 254}", name=f"edge-{i}")
    before = snapshot(directory)
    nodes = {}
    assert network.configuration_devices(nodes, {}, []) == 305
    assert len([n for n in nodes.values() if n.get("device_configuration_run_ids")]) == 305
    entries, warning, error = inputs(directory)
    assert len(entries) == 305 and not warning and not error
    assert snapshot(directory) == before


def test_return_to_previous_version_and_retirement(directory, monkeypatch):
    first = collect(directory, 1, "hostname original")
    middle = collect(directory, 2, "hostname changed")
    last = collect(directory, 3, "hostname original")
    collect(directory, 4, status="held", operation="mass_result")
    collect(directory, 5, status="running")
    before = snapshot(directory)
    assert versions(directory) == [[3, 1], [2]]
    assert versions(directory, [last.name]) == [[2], [1]]
    assert versions(directory, [middle.name]) == [[3, 1]]
    monkeypatch.setattr(network, "retired_encounter_ids", lambda *a, **kw: frozenset({last.name}))
    nodes = {}
    assert network.configuration_devices(nodes, {}, []) == 2
    owner = nodes["ip:blue:192.0.2.1"]
    assert owner["device_configuration_run_ids"] == [middle.name, first.name]
    assert all(last.name not in s["url"] for s in owner["sources"])
    assert next(s for s in owner["sources"] if s["kind"] == "configuration_output")["url"].endswith(
        f"/{middle.name}/files/stdout.txt")
    assert snapshot(directory) == before


@pytest.mark.parametrize("difference", [
    {"name": "other"}, {"vendor": "other"}, {"scope": "green"}, {"commands": ["show interfaces"]},
    {"status": "failed"}, {"output_truncated": True}, {"device_type": "switch"},
])
def test_matching_bytes_are_not_enough(directory, difference):
    collect(directory, 1)
    collect(directory, 2, **difference)
    assert versions(directory) == [[2], [1]]


@pytest.mark.parametrize("options", [{"scope": None}, {"name": ""}, {"name": "192.0.2.1"}])
def test_unresolved_collections_stay_independent(directory, options):
    for i in (1, 2):
        collect(directory, i, **options)
    assert versions(directory) == [[2], [1]]


def test_companion_change_invalidates_group_and_cache(directory):
    for i in (1, 2):
        folder = collect(directory, i)
        (folder / "running-config.txt").write_text("a")
    assert versions(directory) == [[2, 1]]
    old, _, _ = inputs(directory)
    (folder / "running-config.txt").write_text("b")
    assert versions(directory) == [[2], [1]]
    current, _, _ = inputs(directory)
    assert old != current


def test_shared_file_read_once_per_snapshot(directory, monkeypatch):
    first = collect(directory, 1) / "stdout.txt"
    collect(directory, 2, first)
    hashed = []
    original = cache.stable_file_identity

    def count(path):
        if path.name == "stdout.txt":
            hashed.append(path)
        return original(path)

    monkeypatch.setattr(cache, "stable_file_identity", count)
    assert versions(directory) == [[2, 1]]
    assert len(hashed) == 1
    assert versions(directory) == [[2, 1]]
    assert len(hashed) == 2


def test_reviewed_upload_scopes_keep_overlapping_ips_separate(tmp_path, monkeypatch):
    from test_device_observations import _complete_summary, _scope, _assign_and_process
    ids = {}
    for label in ("Blue", "Green"):
        db, run = _complete_summary(tmp_path, monkeypatch, (
            "===== show running-config =====\ninterface Ethernet0\n ip address 192.0.2.90 255.255.255.0\n"))
        scope = _scope(db, label)
        _assign_and_process(db, tmp_path, run, scope)
        ids[scope["scope_id"]] = run
    monkeypatch.setattr(network, "DB_PATH", db)
    monkeypatch.setattr(network, "CONFIG_DIR", tmp_path / "device-configs")
    before = snapshot(network.CONFIG_DIR)
    nodes, warnings = {}, []
    assert network.configuration_devices(nodes, {}, warnings) == 2, warnings
    for scope, run in ids.items():
        assert nodes[f"ip:{scope}:192.0.2.90"]["device_configuration_run_ids"] == [run]
    ports = [n for n in nodes.values() if n.get("kind") == "interface"]
    assert ports and not any(p.get("collection_scope_id") for p in ports)
    assert snapshot(network.CONFIG_DIR) == before


@pytest.mark.parametrize("blocked", ["marker", "preparing", "unreleased", "link", "missing"])
def test_unavailable_report_never_replaces_newest_readable_one(directory, blocked):
    from app.device_collection_authority import begin_manual_upload_authority
    collect(directory, 1, "hostname older", name="previous")
    usable = collect(directory, 2, "hostname latest")
    if blocked == "preparing":
        pending = collect(directory, 3)
        begin_manual_upload_authority(network.DB_PATH, pending.name)
    elif blocked == "marker":
        collect(directory, 3, summary_authority={"required": False})
    elif blocked == "unreleased":
        collect(directory, 3, mass_publication={"batch": "not-approved"})
    elif blocked == "missing":
        collect(directory, 3, None, status="failed")
    else:
        folder = collect(directory, 3, None)
        (folder / "stdout.txt").symlink_to(usable / "stdout.txt")
    before = snapshot(directory)
    nodes, warnings = {}, []
    assert network.configuration_devices(nodes, {}, warnings) == 2
    assert warnings
    owner = nodes["ip:blue:192.0.2.1"]
    assert owner["device_configuration_run_ids"][0] == usable.name
    assert all(f"{3:032x}" not in s["url"] for s in owner["sources"])
    assert snapshot(directory) == before


def test_generated_names_group_by_input_role(directory):
    for i in (1, 2):
        folder = collect(directory, i, operation="interactive_configuration_pull")
        (folder / f"edge-{i:012x}-config.txt").write_text("same bytes")
        (folder / "command-history.txt").write_text("show version")
    assert versions(directory) == [[2, 1]]
    (folder / "command-history.txt").write_text("different history")
    assert versions(directory) == [[2], [1]]


def test_collected_file_verification_follows_authority(tmp_path, monkeypatch):
    from test_collected_device_summary_authority import finalized_collection
    db, root, folder, _ = finalized_collection(tmp_path, monkeypatch)
    monkeypatch.setattr(network, "DB_PATH", db)
    assert len(inputs(root)[0]) == 1
    (folder / "stdout.txt").write_text("changed after collection")
    assert not inputs(root)[0]


def test_changed_source_during_render_is_rejected(directory):
    folder = collect(directory, 1)
    (record,), _, _ = inputs(directory)
    (folder / "stdout.txt").write_text("changed after selection")
    with pytest.raises(network.NetworkEvidenceSourceChanged):
        network.config_result_text(folder, record[2])


@pytest.mark.parametrize("contacts, expected", [
    (("blue", "blue"), True), (("east", "west"), False), (("east", "east"), False), ((None, None), False),
])
def test_reviewed_scope_does_not_create_contact_proof(directory, monkeypatch, contacts, expected):
    for i, scope in enumerate(contacts, 1):
        collect(directory, i, "===== show running-config =====\ninterface Ethernet0\n"
                f" ip address 10.0.0.{i} 255.255.255.252\n!", scope=scope,
                address=f"192.0.2.{i}", name=f"edge-{i}", vendor="cisco")
    reports, _, _ = inputs(directory)
    for _, _, metadata in reports:
        metadata["assigned_scope"] = "blue"
    monkeypatch.setattr(network, "map_configuration_inputs", lambda *args: (reports, None, None))
    nodes, edges, warnings = {}, {}, []
    assert network.configuration_devices(nodes, edges, warnings) == 2
    ports = [n for n in nodes.values() if n.get("kind") == "interface"]
    assert len(ports) == 2 and all(p["scope_id"] == "blue" for p in ports)
    assert {p.get("collection_scope_id") for p in ports} == set(contacts)
    network.add_point_to_point_edges(nodes, edges, warnings)
    assert any(edge["relation"] == "transit_segment" for edge in edges.values()) is expected


@pytest.mark.parametrize("changes", [
    {"device_address": "192.0.2.5"}, {"completed_at": "2033-01-01T00:00:00Z"},
    {"collection_safety_setup": {"scope_id": "unreviewed"}}, {"artifact_sha256": "d" * 64},
    {"artifact_observation_id": "e" * 32}, {"retained_filename": "uploaded-other.txt"},
])
def test_registered_upload_drift_is_not_shown(tmp_path, monkeypatch, changes):
    from test_device_summary_result import manual_upload
    db, root = tmp_path / "analyzer.db", tmp_path / "devices"
    folder, manifest = manual_upload(db, root, "a" * 32)
    monkeypatch.setattr(network, "CONFIG_DIR", root)
    monkeypatch.setattr(network, "DB_PATH", db)
    assert network.configuration_devices({}, {}, []) == 1
    (folder / "manifest.json").write_text(json.dumps(dict(manifest, **changes)))
    before = snapshot(root)
    warnings = []
    assert network.configuration_devices({}, {}, warnings) == 0 and warnings
    assert snapshot(root) == before
