"""E1 chronology checks on retained sources, independent of the machine's time zone."""
import hashlib
import json

import pytest

from app.artifacts import get_artifact, get_artifact_observation, register_artifact_bytes
from app.database import connect_database
from app.network_evidence_cache import select_map_configuration_records
from app.network_inventory import page_network_inventory
from app.network_map import add_mac_observation
from test_network_inventory import _model

EARLY = "2030-01-01T05:00:00.000001+05:00"
LATE = "2029-12-31T19:00:00.000002-05:00"
MID = "2030-01-01T00:00:00.0000015Z"


def register(db, stamp):
    return register_artifact_bytes(db_path=db, content=b"same saved evidence", source_kind="nmap_import",
                                   source_ref=stamp, observed_at=stamp, observation_key=stamp)


def test_registration_and_replay_keep_exact_observation_text(tmp_path):
    db = tmp_path / "analyzer.db"
    for stamp in (LATE, MID, EARLY, MID):
        record = register(db, stamp)
    assert (record["first_seen_at"], record["last_seen_at"]) == (EARLY, LATE)
    data = get_artifact(db, record["sha256"])
    assert [item["observed_at"] for item in data["observations"]] == [EARLY, MID, LATE]


def test_legacy_summary_reads_use_original_observations_without_repair_writes(tmp_path):
    db = tmp_path / "analyzer.db"
    for stamp in (MID, EARLY, LATE):
        record = register(db, stamp)
    with connect_database(db) as con:
        con.execute("UPDATE artifact_registry SET first_seen_at=?, last_seen_at=?", (LATE, EARLY))
    def snapshot():
        with connect_database(db, read_only=True) as con:
            return [con.execute("SELECT * FROM " + table).fetchall()
                    for table in ("artifact_registry", "artifact_observations")]
    before = snapshot()
    for data in (get_artifact(db, record["sha256"]), get_artifact_observation(db, record["observation_id"])):
        assert (data["first_seen_at"], data["last_seen_at"]) == (EARLY, LATE)
    assert snapshot() == before


def test_unordered_encounters_do_not_invent_observation_bounds(tmp_path):
    db = tmp_path / "analyzer.db"
    for stamp in ("date unavailable", "2030-01-01T12:00:00", EARLY):
        record = register(db, stamp)
    data = get_artifact(db, record["sha256"])
    assert data["first_seen_at"] is None and data["last_seen_at"] is None
    assert {r["observed_at"] for r in data["observations"]} == {"date unavailable", "2030-01-01T12:00:00", EARLY}


def test_map_retains_per_source_mac_bounds_and_link():
    node = {"sources": []}
    for ref, stamp in (("a", LATE), ("b", MID), ("a", EARLY)):
        add_mac_observation(node, {"mac": "00:11:22:33:44:55"},
                            {"kind": "arp_neighbor_table", "label": "table", "url": "/" + ref, "timestamp": stamp})
    assert [(r["source_url"], r["first_observed"], r["last_observed"]) for r in node["mac_observations"]] == [
        ("/a", EARLY, LATE), ("/b", MID, MID)]


def test_map_orders_by_instant_before_applying_limit(tmp_path):
    def manifest(index, stamp):
        directory = tmp_path / f"{index:032x}"
        directory.mkdir()
        (directory / "manifest.json").write_text(json.dumps({
            "run_id": directory.name, "operation": "manual_upload", "status": "uploaded", "created_at": stamp}))
    for index in range(1, 300):
        manifest(index, MID)
    manifest(300, EARLY)
    manifest(301, LATE)
    def originals():
        return {p: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
                for p in tmp_path.glob("*/manifest.json")}
    before = originals()
    rows, error = select_map_configuration_records(tmp_path, limit=300)
    assert not error and len(rows) == 300
    assert rows[0][1]["created_at"] == LATE and rows[-1][1]["created_at"] == MID
    assert originals() == before


def test_inventory_sorts_known_instants_before_unknown():
    model = _model(4)
    for host, stamp in zip(model["hosts"], ["unknown", EARLY, LATE, MID]):
        host["last_observed"] = stamp
    assert [h["last_observed"] for h in page_network_inventory(model, limit=25, sort="last")["hosts"]] == [
        LATE, MID, EARLY, "unknown"]


def test_hunt_and_multipart_groups_use_source_instants(tmp_path, monkeypatch):
    from app.comparison import describe_run_group
    from test_network_evidence_cache import _init_descriptor_database
    from test_scan_analysis_derived_results import XML_A, XML_B, configure_main, create_run, main

    db, runs = tmp_path / "nct.db", tmp_path / "scan-runs"
    _init_descriptor_database(db)
    configure_main(monkeypatch, db, runs)
    monkeypatch.setattr(main, "DATA_DIR", tmp_path)
    early, _ = create_run(db, runs, "a" * 32, XML_A)
    late, _ = create_run(db, runs, "b" * 32, XML_B)
    for run, stamp in ((early, EARLY), (late, LATE)):
        run.update(created_at=stamp, completed_at=stamp, targets=["192.0.2.0/24"])
    description = describe_run_group([early, late])
    assert (description["created_at"], description["completed_at"]) == (EARLY, LATE)
    for stamp in (EARLY, "unknown", LATE):
        early["completed_at"] = stamp
        for inputs in ([early, late], [late, early]):
            assert main._latest_hunting_groups(inputs) == [[late]]


def test_prepared_scan_evidence_keeps_newest_source_link(tmp_path, monkeypatch):
    from app.retained_scan_analysis import latest_prepared_host_scan
    from test_retained_scan_analysis import jobs, make_run, prepare, XML

    db, data = tmp_path / "nct.db", tmp_path / "data"
    monkeypatch.setattr(jobs, "start_derived_job_worker", lambda *args, **kwargs: None)
    monkeypatch.setattr("app.host_identities.retained_nmap_run_scopes",
                        lambda db, ids: {key: {"scope_id": "lab"} for key in ids})
    for key, stamp in (("b", LATE), ("a", EARLY), ("c", "unknown")):
        run = key * 32
        manifest, path = make_run(db, data, run, XML)
        manifest["completed_at"] = stamp
        with connect_database(db) as con:
            con.execute("UPDATE scan_runs SET manifest_json=? WHERE run_id=?", (json.dumps(manifest), run))
        prepare(db, run, path, "prepare-" + key)
    match = latest_prepared_host_scan(db, data, "lab", "192.0.2.10")["match"]
    assert (match["run_id"], match["date"]) == ("b" * 32, LATE)


def test_backfill_without_time_does_not_date_evidence_today(tmp_path):
    from test_storage_health import collection, backfill_storage

    folder, manifest = collection(tmp_path, "undated")
    del manifest["created_at"]
    path = folder / "manifest.json"
    path.write_text(json.dumps(manifest))
    original = path.read_bytes(), path.stat().st_mtime_ns
    db = tmp_path / "nct.db"
    assert backfill_storage(db)["completed"] == 1
    digest = hashlib.sha256(b"router evidence").hexdigest()
    data = get_artifact(db, digest)
    assert data["first_seen_at"] is data["last_seen_at"] is None
    assert data["observations"][0]["observed_at"] == ""
    assert original == (path.read_bytes(), path.stat().st_mtime_ns)


@pytest.mark.parametrize("interior", ["2030-01-01T07:00:00+09:00", "2030-01-01T07:00:00"])
def test_replay_does_not_trust_legacy_text_extremes(tmp_path, interior):
    db = tmp_path / "analyzer.db"
    low, high = "2030-01-01T05:00:00Z", "2030-01-01T09:00:00Z"
    for stamp in (low, interior, high):
        register(db, stamp)
    with connect_database(db) as con:
        con.execute("UPDATE artifact_registry SET first_seen_at=?, last_seen_at=?", (low, high))
    replay = register(db, low)
    saved = get_artifact(db, replay["sha256"])
    assert len(saved["observations"]) == 3
    expected = (interior, high) if "+" in interior else (None, None)
    for result in (replay, saved, get_artifact_observation(db, replay["observation_id"])):
        assert (result["first_seen_at"], result["last_seen_at"]) == expected


@pytest.mark.parametrize("other, earlier", [(EARLY, True), ("unknown", False),
                                            ("2030-01-01T00:00:00.000002Z", False)])
def test_comparison_needs_distinct_orderable_times(tmp_path, monkeypatch, other, earlier):
    from app import main
    from test_retained_scan_analysis import jobs, make_run, prepare, XML

    db, data = tmp_path / "nct.db", tmp_path / "data"
    monkeypatch.setattr(jobs, "start_derived_job_worker", lambda *args, **kwargs: None)
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "DATA_DIR", data)
    a, b = "a" * 32, "b" * 32
    for run, stamp in ((b, LATE), (a, other)):
        manifest, path = make_run(db, data, run, XML)
        manifest["completed_at"] = stamp
        with connect_database(db) as con:
            con.execute("UPDATE scan_runs SET manifest_json=? WHERE run_id=?", (json.dumps(manifest), run))
        prepare(db, run, path, "prepare-" + run[0])
    assert main.compare_scan_run_to_previous_scope(a)["status"] == "no_baseline"
    status = main.compare_scan_run_to_previous_scope(b)["status"]
    scope_result = main.analyze_current_network_changes(limit=5, offset=0, revision=None)["scopes"][0]
    if earlier:
        assert status == "baseline_found"
        assert scope_result["status"] == "comparison_complete"
        assert main.compare_selected_scan_groups(b, a)["before"]["run_ids"] == [a]
    else:
        assert status == scope_result["status"] == "no_baseline"
        with pytest.raises(main.HTTPException) as exc:
            main.compare_selected_scan_groups(a, b)
        assert exc.value.status_code == 422
