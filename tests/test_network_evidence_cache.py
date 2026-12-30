from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.artifacts import (
    init_artifact_storage,
    register_artifact_bytes,
    register_artifact_file,
)
from app.database import connect_database
from app.evidence_retirement import (
    EvidenceRetirementAdapter,
    EvidenceRetirementError,
    init_evidence_retirement_storage,
    retire_evidence,
)
from app.evidence_retirement_sources import DEVICE_COLLECTION, NMAP_IMPORT, NMAP_SCAN_RUN
from app.host_identities import init_host_identity_storage
from app.identity_overrides import init_os_override_storage
from app.network_evidence_cache import (
    NetworkEvidenceCache,
    NetworkEvidenceCacheLimitExceeded,
    NetworkEvidenceSourceChanged,
    NetworkEvidenceSnapshot,
    capture_network_evidence_snapshot,
    select_active_scan_rows,
    select_map_configuration_file,
    select_map_configuration_records,
    select_map_import_rows,
    select_map_scan_rows,
)
from app.poc import init_poc_storage
from app.saved_networks import init_saved_network_storage


def test_cache_returns_private_nested_values_and_keeps_one_entry():
    cache = NetworkEvidenceCache()
    state = {"key": "one"}
    builds = []

    def snapshot():
        return NetworkEvidenceSnapshot(state["key"], {"key": state["key"]})

    def build(context):
        builds.append(context["key"])
        return {"source": {"warnings": ["retained"]}, "hosts": [{"ip": "10.0.0.1"}]}

    first = cache.get(snapshot, build)
    first["source"]["warnings"].append("caller mutation")
    first["hosts"][0]["ip"] = "changed"
    second = cache.get(snapshot, build)

    assert second == {
        "source": {"warnings": ["retained"]},
        "hosts": [{"ip": "10.0.0.1"}],
    }
    assert builds == ["one"]
    assert cache.status()["entry_count"] == 1

    state["key"] = "two"
    cache.get(snapshot, build)
    assert builds == ["one", "two"]
    assert cache.status()["entry_count"] == 1


def test_bounded_cache_rejects_oversized_entry_without_publishing_it():
    cache = NetworkEvidenceCache(max_entry_bytes=20)
    snapshot = lambda: NetworkEvidenceSnapshot("stable", {})
    with pytest.raises(NetworkEvidenceCacheLimitExceeded, match="too large"):
        cache.get(snapshot, lambda _context: {"payload": "x" * 100})
    assert cache.status()["entry_count"] == 0
    assert cache.status()["in_flight"] == 0


def test_bounded_cache_rejects_excess_waiter_and_owner_can_finish():
    cache = NetworkEvidenceCache(max_waiters=0, wait_timeout_seconds=1)
    entered = threading.Event()
    release = threading.Event()
    snapshot = lambda: NetworkEvidenceSnapshot("stable", {})

    def build(_context):
        entered.set()
        assert release.wait(2)
        return {"ready": True}

    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(cache.get, snapshot, build)
        assert entered.wait(1)
        with pytest.raises(NetworkEvidenceCacheLimitExceeded, match="Too many"):
            cache.get(snapshot, build)
        release.set()
        assert owner.result() == {"ready": True}
    assert cache.status()["waiters"] == 0


def test_bounded_cache_waiter_times_out_without_interrupting_owner():
    cache = NetworkEvidenceCache(max_waiters=2, wait_timeout_seconds=0.01)
    entered = threading.Event()
    release = threading.Event()
    snapshot = lambda: NetworkEvidenceSnapshot("stable", {})

    def build(_context):
        entered.set()
        assert release.wait(2)
        return {"ready": True}

    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(cache.get, snapshot, build)
        assert entered.wait(1)
        with pytest.raises(NetworkEvidenceCacheLimitExceeded, match="Timed out"):
            cache.get(snapshot, build)
        release.set()
        assert owner.result(timeout=2) == {"ready": True}
    assert cache.status()["waiters"] == 0


def test_bounded_cache_limits_distinct_builds_globally():
    cache = NetworkEvidenceCache(max_in_flight=2, wait_timeout_seconds=1)
    release = threading.Event()
    entered = threading.Barrier(3)

    def request(key):
        def build(_context):
            entered.wait(timeout=2)
            assert release.wait(2)
            return {"key": key}
        return cache.get(lambda: NetworkEvidenceSnapshot(key, {}), build)

    with ThreadPoolExecutor(max_workers=3) as pool:
        first = pool.submit(request, "one")
        second = pool.submit(request, "two")
        entered.wait(timeout=2)
        with pytest.raises(NetworkEvidenceCacheLimitExceeded, match="different current views"):
            request("three")
        release.set()
        assert first.result(timeout=2) == {"key": "one"}
        assert second.result(timeout=2) == {"key": "two"}


def test_bounded_cache_limits_snapshot_construction_globally():
    cache = NetworkEvidenceCache(max_snapshot_workers=1, wait_timeout_seconds=0.01)
    entered = threading.Event()
    release = threading.Event()

    def snapshot():
        entered.set()
        assert release.wait(2)
        return NetworkEvidenceSnapshot("one", {})

    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(cache.get, snapshot, lambda _context: {"ready": True})
        assert entered.wait(1)
        with pytest.raises(NetworkEvidenceCacheLimitExceeded, match="inspect"):
            cache.get(snapshot, lambda _context: {"ready": True})
        release.set()
        assert owner.result(timeout=2) == {"ready": True}
    assert cache.status()["snapshot_workers"] == 0


def test_bounded_cache_limits_uncacheable_builds_globally():
    cache = NetworkEvidenceCache(max_in_flight=2, wait_timeout_seconds=0.01)
    release = threading.Event()
    saturated = threading.Event()
    lock = threading.Lock()
    state = {"active": 0, "peak": 0}

    def request(key):
        def build(_context):
            with lock:
                state["active"] += 1
                state["peak"] = max(state["peak"], state["active"])
                if state["active"] == 2:
                    saturated.set()
            try:
                assert release.wait(2)
                return {"key": key}
            finally:
                with lock:
                    state["active"] -= 1
        return cache.get(
            lambda: NetworkEvidenceSnapshot(None, {"key": key}), build,
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        owners = [pool.submit(request, str(index)) for index in range(2)]
        assert saturated.wait(1)
        rejected = [pool.submit(request, str(index)) for index in range(2, 4)]
        failures = sum(
            1 for future in rejected
            if isinstance(future.exception(timeout=1), NetworkEvidenceCacheLimitExceeded)
        )
        release.set()
        results = [future.result(timeout=2) for future in owners]
    assert state["peak"] == 2
    assert failures == 2
    assert len(results) == 2


def test_bounded_cache_shares_one_builder_limit_across_cacheability_modes():
    cache = NetworkEvidenceCache(max_in_flight=1, wait_timeout_seconds=0.01)
    entered = threading.Event()
    release = threading.Event()

    def uncacheable_build(_context):
        entered.set()
        assert release.wait(2)
        return {"mode": "uncacheable"}

    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(
            cache.get,
            lambda: NetworkEvidenceSnapshot(None, {}),
            uncacheable_build,
        )
        assert entered.wait(1)
        with pytest.raises(NetworkEvidenceCacheLimitExceeded, match="build"):
            cache.get(
                lambda: NetworkEvidenceSnapshot("cacheable", {}),
                lambda _context: {"mode": "cacheable"},
            )
        release.set()
        assert owner.result(timeout=2) == {"mode": "uncacheable"}
    assert cache.status()["active_builders"] == 0


def test_identical_threads_share_one_build():
    cache = NetworkEvidenceCache()
    entered = threading.Event()
    release = threading.Event()
    build_count = 0

    def snapshot():
        return NetworkEvidenceSnapshot("same", {})

    def build(_context):
        nonlocal build_count
        build_count += 1
        entered.set()
        assert release.wait(5)
        return {"hosts": [{"ip": "10.0.0.1"}]}

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(cache.get, snapshot, build) for _ in range(8)]
        assert entered.wait(5)
        release.set()
        results = [future.result(timeout=5) for future in futures]

    assert build_count == 1
    assert all(result == results[0] for result in results)
    assert len({id(result) for result in results}) == len(results)


def test_owner_finishes_as_second_reader_leaves_cache_lookup():
    cache = NetworkEvidenceCache()
    entered = threading.Event()
    release = threading.Event()
    builds = []

    def snapshot():
        return NetworkEvidenceSnapshot("same", {})

    def build(_context):
        builds.append(1)
        entered.set()
        assert release.wait(5)
        return {"hosts": [{"ip": "192.0.2.1"}]}

    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(cache.get, snapshot, build)
        assert entered.wait(5)
        lock = cache._lock

        @contextmanager
        def finish_after_lookup():
            with lock:
                yield
            # The owner publishes before this reader can take another lock.
            cache._lock = lock
            release.set()
            first.result(timeout=5)

        cache._lock = finish_after_lookup()
        second = cache.get(snapshot, build)
        assert second == first.result()
        assert second is not first.result()
    assert len(builds) == 1
    assert cache.status()["in_flight"] == 0


def test_changed_source_during_build_is_discarded_and_retried():
    cache = NetworkEvidenceCache()
    state = {"key": "before"}
    builds = []

    def snapshot():
        return NetworkEvidenceSnapshot(state["key"], state["key"])

    def build(context):
        builds.append(context)
        if context == "before":
            state["key"] = "after"
        return {"built_from": context}

    result = cache.get(snapshot, build)

    assert result == {"built_from": "after"}
    assert builds == ["before", "after"]
    assert cache.get(snapshot, build) == {"built_from": "after"}
    assert builds == ["before", "after"]


def test_changed_source_before_cached_return_is_rechecked_and_rebuilt():
    cache = NetworkEvidenceCache()
    state = {"key": "before", "calls": 0}
    builds = []

    def snapshot():
        state["calls"] += 1
        if state["calls"] == 4:
            state["key"] = "after"
        return NetworkEvidenceSnapshot(state["key"], {"key": state["key"]})

    def build(context):
        builds.append(context["key"])
        return {"built_from": context["key"]}

    assert cache.get(snapshot, build) == {"built_from": "before"}
    assert cache.get(snapshot, build) == {"built_from": "after"}
    assert builds == ["before", "after"]


def test_uncacheable_build_retries_when_retirement_changes():
    cache = NetworkEvidenceCache()
    state = {"token": "one"}
    builds = []

    def snapshot():
        return NetworkEvidenceSnapshot(
            None,
            {"retirement_token": state["token"]},
            "unverifiable source",
        )

    def build(context):
        builds.append(context["retirement_token"])
        if context["retirement_token"] == "one":
            state["token"] = "two"
        return {"built_from": context["retirement_token"]}

    assert cache.get(snapshot, build) == {"built_from": "two"}
    assert builds == ["one", "two"]


def test_uncacheable_build_retries_when_composite_stability_token_changes():
    cache = NetworkEvidenceCache()
    state = {"token": "one"}
    builds = []

    def snapshot():
        return NetworkEvidenceSnapshot(
            None,
            {"stability_token": state["token"], "value": state["token"]},
            "unverifiable source",
        )

    def build(context):
        builds.append(context["value"])
        if context["value"] == "one":
            state["token"] = "two"
        return {"built_from": context["value"]}

    assert cache.get(snapshot, build) == {"built_from": "two"}
    assert builds == ["one", "two"]


def test_sustained_source_churn_fails_without_publishing_stale_data():
    cache = NetworkEvidenceCache()
    revision = 0

    def snapshot():
        nonlocal revision
        revision += 1
        return NetworkEvidenceSnapshot(str(revision), revision)

    with pytest.raises(NetworkEvidenceSourceChanged):
        cache.get(snapshot, lambda context: {"revision": context})

    assert cache.status()["entry_count"] == 0
    assert cache.status()["in_flight"] == 0


def test_failed_build_releases_waiters_and_recovery_does_not_deadlock():
    cache = NetworkEvidenceCache()
    entered = threading.Event()
    release = threading.Event()

    def snapshot():
        return NetworkEvidenceSnapshot("same", {})

    def fail(_context):
        entered.set()
        assert release.wait(5)
        raise RuntimeError("build failed")

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(cache.get, snapshot, fail) for _ in range(4)]
        assert entered.wait(5)
        release.set()
        for future in futures:
            with pytest.raises(RuntimeError, match="build failed"):
                future.result(timeout=5)

    assert cache.status()["in_flight"] == 0
    assert cache.get(snapshot, lambda _context: {"recovered": True}) == {
        "recovered": True
    }


def test_uncacheable_snapshot_never_creates_or_reuses_an_entry():
    cache = NetworkEvidenceCache()
    builds = 0

    def snapshot():
        return NetworkEvidenceSnapshot(None, {}, "legacy evidence")

    def build(_context):
        nonlocal builds
        builds += 1
        return {"build": builds}

    assert cache.get(snapshot, build) == {"build": 1}
    assert cache.get(snapshot, build) == {"build": 2}
    assert cache.status()["entry_count"] == 0


def test_missing_database_snapshot_fails_closed_without_retirement_authority(tmp_path):
    with pytest.raises(EvidenceRetirementError, match="unavailable"):
        _capture(tmp_path / "missing.db", tmp_path / "device-configs")


def _init_descriptor_database(db_path: Path) -> None:
    init_poc_storage(db_path)
    init_artifact_storage(db_path)
    init_evidence_retirement_storage(db_path)
    init_host_identity_storage(db_path)
    init_os_override_storage(db_path)
    init_saved_network_storage(db_path)
    with connect_database(db_path) as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS imports (
                sha256 TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                analysis_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            )"""
        )


def _capture(db_path: Path, config_dir: Path) -> NetworkEvidenceSnapshot:
    return capture_network_evidence_snapshot(
        db_path=db_path,
        config_dir=config_dir,
        run_directory=lambda run_id: db_path.parent / "runs" / run_id,
        prepare_manifests=lambda manifests, _queued: manifests,
        select_groups=lambda _manifests: [],
    )


def _simple_retire(db_path: Path, source_family: str, encounter_id: str) -> None:
    retire_evidence(
        db_path,
        source_family=source_family,
        encounter_id=encounter_id,
        actor="map-retirement-test",
        reason="exclude this retained source from map topology",
        adapter=EvidenceRetirementAdapter(
            lambda _db, value: {"encounter_id": value},
            lambda _db, _value: None,
        ),
    )


def _scan_row(run_id: str, created_at: str) -> tuple:
    return (
        run_id,
        created_at,
        "completed",
        "operator",
        "map retirement test",
        "host",
        "eth0",
        "safe",
        json.dumps(
            {
                "run_id": run_id,
                "created_at": created_at,
                "completed_at": created_at,
                "status": "completed",
                "targets": ["192.0.2.0/24"],
            },
            sort_keys=True,
        ),
    )


def test_map_scan_selector_filters_retired_rows_before_source_limit(tmp_path):
    db_path = tmp_path / "scan-selector.db"
    _init_descriptor_database(db_path)
    with connect_database(db_path) as db:
        db.executemany(
            "INSERT INTO scan_runs VALUES (?,?,?,?,?,?,?,?,?)",
            [
                _scan_row(f"run-{number:03d}", f"2026-11-05T00:{number:03d}:00Z")
                for number in range(1, 202)
            ],
        )
    _simple_retire(db_path, NMAP_SCAN_RUN, "run-201")

    with connect_database(db_path, read_only=True) as db:
        rows = select_map_scan_rows(db, limit=200)
        current_rows = select_active_scan_rows(db, limit=200)

    run_ids = [row[rows["columns"].index("run_id")] for row in rows["rows"]]
    assert len(run_ids) == 200
    assert "run-201" not in run_ids
    assert "run-001" in run_ids
    assert current_rows == rows


def test_current_network_snapshot_excludes_retired_scan_before_grouping(tmp_path):
    db_path = tmp_path / "current-selector.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    active_id = "current-active"
    retired_id = "current-retired"
    with connect_database(db_path) as db:
        db.executemany(
            "INSERT INTO scan_runs VALUES (?,?,?,?,?,?,?,?,?)",
            [
                _scan_row(active_id, "2026-11-05T10:00:00Z"),
                _scan_row(retired_id, "2026-11-05T11:00:00Z"),
            ],
        )
    _simple_retire(db_path, NMAP_SCAN_RUN, retired_id)

    snapshot = capture_network_evidence_snapshot(
        db_path=db_path,
        config_dir=config_dir,
        run_directory=lambda run_id: tmp_path / "runs" / run_id,
        prepare_manifests=lambda manifests, _queued: manifests,
        select_groups=lambda manifests: [[item] for item in manifests],
    )

    selected = [
        item["run_id"]
        for group in snapshot.context["groups"]
        for item in group
    ]
    assert selected == [active_id]
    assert snapshot.context["retirement_token"]


def test_current_network_snapshot_fails_closed_without_retirement_authority(tmp_path):
    db_path = tmp_path / "missing-retirement-authority.db"
    init_poc_storage(db_path)

    with pytest.raises(EvidenceRetirementError, match="authority is unavailable"):
        capture_network_evidence_snapshot(
            db_path=db_path,
            config_dir=tmp_path / "device-configs",
            run_directory=lambda run_id: tmp_path / "runs" / run_id,
            prepare_manifests=lambda manifests, _queued: manifests,
            select_groups=lambda manifests: [[item] for item in manifests],
        )


def test_uncacheable_current_network_discards_group_retired_during_build(
    tmp_path, monkeypatch,
):
    db_path = tmp_path / "current-retirement-race.db"
    run_id = "current-retirement-race"
    _init_descriptor_database(db_path)
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO scan_runs VALUES (?,?,?,?,?,?,?,?,?)",
            _scan_row(run_id, "2026-11-05T12:00:00Z"),
        )
    monkeypatch.setattr(
        "app.network_evidence_cache.stable_path_identity",
        lambda _path: (_ for _ in ()).throw(OSError("injected fingerprint refusal")),
    )
    cache = NetworkEvidenceCache()
    builds: list[list[str]] = []

    def snapshot():
        return capture_network_evidence_snapshot(
            db_path=db_path,
            config_dir=tmp_path / "device-configs",
            run_directory=lambda value: tmp_path / "runs" / value,
            prepare_manifests=lambda manifests, _queued: manifests,
            select_groups=lambda manifests: [[item] for item in manifests],
        )

    def build(context):
        selected = [
            item["run_id"] for group in context["groups"] for item in group
        ]
        builds.append(selected)
        if selected:
            _simple_retire(db_path, NMAP_SCAN_RUN, run_id)
        return {"run_ids": selected}

    assert cache.get(snapshot, build) == {"run_ids": []}
    assert builds == [[run_id], []]
    assert cache.status()["entry_count"] == 0


def test_map_import_selector_uses_active_sibling_and_preserves_true_legacy(tmp_path):
    db_path = tmp_path / "import-selector.db"
    _init_descriptor_database(db_path)
    artifact_root = tmp_path / "artifacts"
    content = b"<nmaprun id='same-content'/>"
    observations = [
        register_artifact_bytes(
            db_path=db_path,
            artifact_root=artifact_root,
            content=content,
            source_kind=NMAP_IMPORT,
            source_ref=f"upload:{index}",
            original_filename=filename,
            actor=f"analyst-{index}",
            observed_at=observed_at,
        )
        for index, filename, observed_at in (
            (1, "older-active.xml", "2026-11-05T10:00:00Z"),
            (2, "newest-retired.xml", "2026-11-05T11:00:00Z"),
        )
    ]
    digest = hashlib.sha256(content).hexdigest()
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO imports VALUES (?,?,?,?,?,?)",
            (
                digest,
                "retired-metadata.xml",
                observations[0]["canonical_path"],
                "2026-11-05T09:00:00Z",
                '{"hosts":[]}',
                '{"scope_id":"must-not-leak"}',
            ),
        )
        db.execute(
            "INSERT INTO imports VALUES (?,?,?,?,?,?)",
            (
                "f" * 64,
                "legacy.xml",
                str(tmp_path / "legacy.xml"),
                "2026-01-01T00:00:00Z",
                '{"hosts":[]}',
                '{"display_name":"Legacy"}',
            ),
        )
    _simple_retire(db_path, NMAP_IMPORT, observations[1]["observation_id"])

    with connect_database(db_path, read_only=True) as db:
        first = select_map_import_rows(db)
    filename_index = first["columns"].index("filename")
    metadata_index = first["columns"].index("metadata_json")
    by_filename = {row[filename_index]: row for row in first["rows"]}
    assert "older-active.xml" in by_filename
    assert by_filename["older-active.xml"][metadata_index] == "{}"
    assert "legacy.xml" in by_filename

    _simple_retire(db_path, NMAP_IMPORT, observations[0]["observation_id"])
    with connect_database(db_path, read_only=True) as db:
        final = select_map_import_rows(db)
    assert [row[filename_index] for row in final["rows"]] == ["legacy.xml"]


@pytest.mark.parametrize("missing_table", [
    "evidence_retirement_events",
    "artifact_observations",
])
def test_map_selectors_fail_closed_when_authority_is_missing(tmp_path, missing_table):
    db_path = tmp_path / f"missing-{missing_table}.db"
    _init_descriptor_database(db_path)
    with connect_database(db_path) as db:
        db.execute(f"DROP TABLE {missing_table}")

    with connect_database(db_path, read_only=True) as db:
        with pytest.raises(EvidenceRetirementError, match="authority is unavailable"):
            if missing_table == "artifact_observations":
                select_map_import_rows(db)
            else:
                select_map_scan_rows(db)


def test_map_device_selector_filters_retired_and_rejects_identity_mismatch(tmp_path):
    config_dir = tmp_path / "device-configs"
    for run_id, created_at in (
        ("older-active", "2026-11-05T10:00:00Z"),
        ("newest-retired", "2026-11-05T11:00:00Z"),
    ):
        run_dir = config_dir / run_id
        run_dir.mkdir(parents=True)
        (run_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "run_id": run_id,
                    "operation": "manual_upload",
                    "status": "uploaded",
                    "created_at": created_at,
                }
            ),
            encoding="utf-8",
        )
    mismatch_dir = config_dir / "canonical-directory"
    mismatch_dir.mkdir()
    (mismatch_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": "different-run",
                "operation": "manual_upload",
                "status": "uploaded",
                "created_at": "2026-11-05T12:00:00Z",
            }
        ),
        encoding="utf-8",
    )

    records, error = select_map_configuration_records(
        config_dir,
        limit=1,
        retired_run_ids=frozenset({"newest-retired"}),
    )

    assert [path.parent.name for path, _manifest in records] == ["older-active"]
    assert "does not match its retained directory" in error


@pytest.mark.parametrize("status", ["queued", "running", "cancelled", "interrupted"])
def test_unfinished_device_collection_does_not_block_stable_network_revision(
    tmp_path, status,
):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("c" * 32)
    run_dir.mkdir(parents=True)
    _init_descriptor_database(db_path)
    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps({
            "run_id": "c" * 32,
            "operation": "interactive_configuration_pull",
            "status": status,
            "created_at": "2026-11-06T16:24:44Z",
            "device_address": "192.0.2.10",
            "device_name": "unfinished-router",
            "vendor": "cisco",
            "device_type": "router",
        }),
        encoding="utf-8",
    )

    first = _capture(db_path, config_dir)

    assert first.key is not None
    assert first.reason is None
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["operator_note"] = "retained attempt changed"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    second = _capture(db_path, config_dir)
    assert second.key == first.key

    manifest["status"] = "completed"
    manifest["completed_at"] = "2026-11-06T16:25:00Z"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    (run_dir / "stdout.txt").write_text("hostname completed-router\n", encoding="utf-8")
    third = _capture(db_path, config_dir)
    assert third.key is not None and third.key != first.key


def test_unfinished_device_manifests_do_not_consume_stable_selection_limit(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    stable_id = "stable-older"
    stable_dir = config_dir / stable_id
    stable_dir.mkdir(parents=True)
    (stable_dir / "manifest.json").write_text(json.dumps({
        "run_id": stable_id,
        "operation": "configuration_pull",
        "status": "completed",
        "created_at": "2026-01-01T00:00:00Z",
        "completed_at": "2026-01-01T00:01:00Z",
        "vendor": "cisco",
        "device_type": "router",
    }), encoding="utf-8")
    (stable_dir / "stdout.txt").write_text("hostname stable-router\n", encoding="utf-8")
    for index in range(300):
        run_id = f"pending-{index:03d}"
        run_dir = config_dir / run_id
        run_dir.mkdir()
        (run_dir / "manifest.json").write_text(json.dumps({
            "run_id": run_id,
            "operation": "interactive_configuration_pull",
            "status": "running",
            "created_at": f"2026-11-06T16:{index // 60:02d}:{index % 60:02d}Z",
            "vendor": "cisco",
            "device_type": "router",
        }), encoding="utf-8")

    selected, warning = select_map_configuration_records(config_dir, limit=1)
    snapshot = _capture(db_path, config_dir)

    assert warning is None
    assert [path.parent.name for path, _manifest in selected] == [stable_id]
    assert snapshot.key is not None


def test_running_manifest_is_not_fingerprinted_or_allowed_to_block_revision(
    tmp_path, monkeypatch,
):
    import app.network_evidence_cache as evidence_cache

    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("a" * 32)
    run_dir.mkdir(parents=True)
    _init_descriptor_database(db_path)
    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(json.dumps({
        "run_id": "a" * 32,
        "operation": "interactive_configuration_pull",
        "status": "running",
        "created_at": "2026-11-06T16:24:44Z",
        "vendor": "cisco",
        "device_type": "router",
    }), encoding="utf-8")
    original = evidence_cache.stable_file_identity

    def fail_if_running_manifest(path):
        if path == manifest_path:
            raise OSError("active manifest changed during fingerprinting")
        return original(path)

    monkeypatch.setattr(evidence_cache, "stable_file_identity", fail_if_running_manifest)

    snapshot = _capture(db_path, config_dir)

    assert snapshot.key is not None
    assert snapshot.reason is None


def test_ineligible_device_becoming_complete_is_detected_after_build(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("b" * 32)
    run_dir.mkdir(parents=True)
    _init_descriptor_database(db_path)
    manifest_path = run_dir / "manifest.json"
    manifest = {
        "run_id": "b" * 32,
        "operation": "interactive_configuration_pull",
        "status": "running",
        "created_at": "2026-11-06T16:24:44Z",
        "vendor": "cisco",
        "device_type": "router",
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    cache = NetworkEvidenceCache()
    builds = []

    def snapshot():
        return _capture(db_path, config_dir)

    def builder(context):
        builds.append(context["source_revision"])
        if len(builds) == 1:
            manifest["status"] = "completed"
            manifest["completed_at"] = "2026-11-06T16:25:00Z"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            (run_dir / "stdout.txt").write_text("hostname stable-router\n", encoding="utf-8")
        return {"revision": context["source_revision"]}

    result = cache.get(snapshot, builder)

    assert len(builds) == 2
    assert builds[0] != builds[1]
    assert result == {"revision": builds[1]}


def test_exact_database_rows_invalidate_without_timestamp_or_length_changes(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    previous = _capture(db_path, config_dir)
    assert previous.key is not None

    mutations = [
        (
            "INSERT INTO imports VALUES (?, ?, ?, ?, ?, ?)",
            ("a" * 64, "a.xml", "imports/a.xml", "2026-01-01", '{"hosts":[0]}', "{}"),
        ),
        (
            "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "1" * 32,
                "2026-01-01",
                "completed",
                "a",
                "r",
                "host",
                "eth0",
                "safe",
                json.dumps({
                    "run_id": "1" * 32,
                    "created_at": "2026-01-01",
                    "status": "completed",
                    "targets": ["10.0.0.0/24"],
                }, sort_keys=True),
            ),
        ),
        (
            "INSERT INTO host_os_overrides VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("ip:10.0.0.1", "10.0.0.1", None, "Linux", "a", "r", None, "t", "t"),
        ),
        (
            "INSERT INTO host_os_inference_reviews VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("ip:10.0.0.1", "10.0.0.1", None, "s", "{}", "investigate", "a", "r", "t", "t"),
        ),
        (
            "INSERT INTO saved_networks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("net", "Alpha", "10.0.0.0/24", "", "", "[]", "t", "a", "t", "a", 1),
        ),
        (
            "INSERT INTO app_settings VALUES (?, ?, ?, ?)",
            (
                "mission_special_role:" + "a" * 32 + ":000000000001",
                json.dumps({
                    "role_id": "a" * 32, "version": 1, "scope_id": "scope",
                    "address": "10.0.0.53", "role_key": "dns_server",
                    "custom_role": "", "device_label": "DNS", "active": True,
                }, sort_keys=True),
                "t", "admin",
            ),
        ),
    ]
    for statement, parameters in mutations:
        with connect_database(db_path) as db:
            db.execute(statement, parameters)
        current = _capture(db_path, config_dir)
        assert current.key is not None
        assert current.key != previous.key
        previous = current

    with connect_database(db_path) as db:
        db.execute(
            "UPDATE imports SET analysis_json = ? WHERE sha256 = ?",
            ('{"hosts":[1]}', "a" * 64),
        )
    current = _capture(db_path, config_dir)
    assert current.key != previous.key
    previous = current

    with connect_database(db_path) as db:
        manifest_json = db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id = ?", ("1" * 32,)
        ).fetchone()[0]
        changed = manifest_json.replace("10.0.0.0/24", "10.0.1.0/24")
        assert len(changed) == len(manifest_json)
        db.execute(
            "UPDATE scan_runs SET manifest_json = ? WHERE run_id = ?",
            (changed, "1" * 32),
        )
    current = _capture(db_path, config_dir)
    assert current.key != previous.key
    previous = current

    with connect_database(db_path) as db:
        db.execute("DELETE FROM saved_networks WHERE saved_network_id = 'net'")
    current = _capture(db_path, config_dir)
    assert current.key != previous.key


def test_same_size_same_mtime_device_and_oui_replacement_invalidates(tmp_path, monkeypatch):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("d" * 32)
    run_dir.mkdir(parents=True)
    _init_descriptor_database(db_path)
    manifest = {
        "run_id": "d" * 32,
        "operation": "manual_upload",
        "status": "uploaded",
        "created_at": "2026-01-01T00:00:00+00:00",
        "completed_at": "2026-01-01T00:00:00+00:00",
        "vendor": "generic",
        "device_type": "router",
        "device_address": "10.0.0.1",
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    evidence = run_dir / "stdout.txt"
    evidence.write_text("interface a\n", encoding="utf-8")
    oui_primary = tmp_path / "nmap-mac-prefixes-primary"
    oui_primary.write_text("AABBCC Primary\n", encoding="utf-8")
    oui = tmp_path / "nmap-mac-prefixes-fallback"
    oui.write_text("001122 VendorA\n", encoding="utf-8")
    monkeypatch.setattr(
        "app.network_evidence_cache.oui_search_paths", lambda: (oui_primary, oui)
    )

    first = _capture(db_path, config_dir)
    assert first.key is not None
    evidence_times = evidence.stat()
    evidence.write_text("interface b\n", encoding="utf-8")
    os.utime(evidence, ns=(evidence_times.st_atime_ns, evidence_times.st_mtime_ns))
    second = _capture(db_path, config_dir)
    assert second.key is not None and second.key != first.key

    oui_times = oui.stat()
    oui.write_text("001122 VendorB\n", encoding="utf-8")
    os.utime(oui, ns=(oui_times.st_atime_ns, oui_times.st_mtime_ns))
    third = _capture(db_path, config_dir)
    assert third.key is not None and third.key != second.key


def test_selected_group_context_is_part_of_descriptor(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_id = "4" * 32
    run_dir = tmp_path / "runs" / run_id
    run_dir.mkdir(parents=True)
    _init_descriptor_database(db_path)
    manifest = {
        "run_id": run_id,
        "created_at": "2026-01-01",
        "completed_at": "2026-01-01",
        "status": "completed",
        "targets": ["10.0.0.0/24"],
    }
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id, "2026-01-01", "completed", "a", "r", "host", "eth0",
                "safe", json.dumps(manifest, sort_keys=True),
            ),
        )
    calls = 0

    def select_groups(manifests):
        nonlocal calls
        calls += 1
        if calls == 1:
            (run_dir / "scan.xml").write_bytes(b"<nmaprun/>")
            return []
        return [[manifests[0]]]

    def capture():
        return capture_network_evidence_snapshot(
            db_path=db_path,
            config_dir=config_dir,
            run_directory=lambda value: tmp_path / "runs" / value,
            prepare_manifests=lambda manifests, _queued: manifests,
            select_groups=select_groups,
        )

    before = capture()
    after = capture()
    assert before.key is not None and after.key is not None
    assert before.key != after.key
    assert before.context["groups"] == []
    assert len(after.context["groups"]) == 1


def test_symlinked_selected_device_evidence_bypasses_cache(tmp_path, monkeypatch):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("5" * 32)
    run_dir.mkdir(parents=True)
    _init_descriptor_database(db_path)
    (run_dir / "manifest.json").write_text(
        json.dumps({
            "run_id": "5" * 32,
            "operation": "manual_upload",
            "status": "uploaded",
            "created_at": "2026-01-01",
            "completed_at": "2026-01-01",
            "vendor": "generic",
            "device_type": "router",
            "device_address": "10.0.0.1",
        }),
        encoding="utf-8",
    )
    target = tmp_path / "linked-output.txt"
    target.write_text("interface a\n", encoding="utf-8")
    try:
        (run_dir / "stdout.txt").symlink_to(target)
    except OSError:
        pytest.skip("symbolic links are unavailable on this platform")
    (run_dir / "uploaded-fallback").write_text("interface b\n", encoding="utf-8")
    monkeypatch.setattr("app.network_evidence_cache.oui_search_paths", lambda: ())

    snapshot = _capture(db_path, config_dir)
    assert snapshot.key is None
    assert "Stable regular file is unavailable" in str(snapshot.reason)


def test_database_file_replacement_changes_descriptor_identity(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    first = _capture(db_path, config_dir)
    replacement = tmp_path / "replacement.db"
    _init_descriptor_database(replacement)
    db_path.unlink()
    replacement.rename(db_path)
    second = _capture(db_path, config_dir)

    assert first.key is not None and second.key is not None
    assert first.key != second.key


def test_nmap_bytes_registration_and_corruption_change_cacheability(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_id = "2" * 32
    run_dir = tmp_path / "runs" / run_id
    run_dir.mkdir(parents=True)
    xml_path = run_dir / "scan.xml"
    xml_path.write_bytes(b"<nmaprun>A</nmaprun>")
    _init_descriptor_database(db_path)
    manifest = {
        "run_id": run_id,
        "created_at": "2026-01-01",
        "completed_at": "2026-01-01",
        "status": "completed",
        "targets": ["10.0.0.0/24"],
    }
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id, "2026-01-01", "completed", "a", "r", "host", "eth0",
                "safe", json.dumps(manifest, sort_keys=True),
            ),
        )

    def capture():
        return capture_network_evidence_snapshot(
            db_path=db_path,
            config_dir=config_dir,
            run_directory=lambda value: tmp_path / "runs" / value,
            prepare_manifests=lambda manifests, _queued: manifests,
            select_groups=lambda manifests: [[manifests[0]]],
        )

    legacy = capture()
    assert legacy.key is not None
    original_times = xml_path.stat()
    xml_path.write_bytes(b"<nmaprun>B</nmaprun>")
    os.utime(xml_path, ns=(original_times.st_atime_ns, original_times.st_mtime_ns))
    changed = capture()
    assert changed.key is not None and changed.key != legacy.key

    register_artifact_file(
        db_path=db_path,
        source_path=xml_path,
        source_kind="nmap_scan",
        source_ref=run_id,
        original_filename="scan.xml",
        media_type="application/xml",
        actor="tester",
    )
    registered = capture()
    assert registered.key is not None and registered.key != changed.key

    stdout_path = run_dir / "stdout.txt"
    stdout_path.write_text("saved scan output", encoding="utf-8")
    register_artifact_file(
        db_path=db_path,
        source_path=stdout_path,
        source_kind="nmap_scan",
        source_ref=run_id,
        original_filename="stdout.txt",
        media_type="text/plain",
        actor="tester",
    )
    with_companion_artifact = capture()
    assert with_companion_artifact.key is not None
    assert with_companion_artifact.reason is None

    registered_times = xml_path.stat()
    xml_path.write_bytes(b"<nmaprun>C</nmaprun>")
    os.utime(xml_path, ns=(registered_times.st_atime_ns, registered_times.st_mtime_ns))
    corrupt = capture()
    assert corrupt.key is None
    assert "does not match registry" in str(corrupt.reason)
    assert corrupt.context["groups"]
    assert corrupt.context["source_revision"] is None


def test_contract_bump_invalidates_descriptor(tmp_path, monkeypatch):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    first = _capture(db_path, config_dir)
    monkeypatch.setattr(
        "app.network_evidence_cache.NETWORK_MODEL_CONTRACT_VERSION", 999
    )
    second = _capture(db_path, config_dir)
    assert first.key is not None and second.key is not None
    assert first.key != second.key


def test_analyze_hunt_and_reach_share_only_the_base_model(monkeypatch):
    import app.main as main

    base = {
        "hosts": [],
        "findings": [],
        "warnings": [],
        "source": {"scope_summaries": []},
    }
    builds = []
    candidate_loads = []
    classifications = []
    main._NETWORK_EVIDENCE_CACHE.clear()
    main._HUNT_VIEW_CACHE.clear()
    monkeypatch.setattr(
        main,
        "_capture_network_evidence_snapshot",
        lambda: NetworkEvidenceSnapshot("stable", {"groups": [], "oui": {}}),
    )
    monkeypatch.setattr(
        main,
        "_build_latest_network_evidence",
        lambda _groups, _imports: builds.append("base") or base,
    )
    monkeypatch.setattr(main, "reset_oui_database_cache", lambda: None)
    monkeypatch.setattr(main, "_hunting_retirement_token", lambda: "stable")
    monkeypatch.setattr(main, "list_saved_networks", lambda _path: [])
    monkeypatch.setattr(
        main,
        "capture_device_analysis_snapshot",
        lambda **_kwargs: NetworkEvidenceSnapshot("device-stable", {}),
    )
    monkeypatch.setattr(main, "_latest_device_reachability_evidence", lambda: [])
    monkeypatch.setattr(
        main,
        "load_retained_searchsploit_candidates",
        lambda _path, run_ids: candidate_loads.append(list(run_ids)) or [],
    )
    monkeypatch.setattr(
        main,
        "classify_searchsploit_exposure",
        lambda _candidates, **_kwargs: classifications.append("built")
        or {"candidate_count": 0},
    )

    analyzed = main.analyze_current_network()
    hunted_once = main.analyze_hunting_network()
    reached = main.reachability_context()
    hunted_twice = main.analyze_hunting_network()

    assert builds == ["base"]
    # Each Hunt request verifies its descriptor before and after reuse, while
    # the expensive enriched view itself is built only once.
    assert candidate_loads == [[], [], [], []]
    assert classifications == ["built"]
    assert analyzed["status"] == "analysis_network_complete"
    assert hunted_once["status"] == hunted_twice["status"] == "hunting_network_complete"
    assert reached["status"] == "reachability_context_complete"
    assert "status" not in base and "searchsploit" not in base


def test_real_empty_model_hits_then_exact_context_change_rebuilds(tmp_path, monkeypatch):
    import app.main as main
    import app.network_map as network_map

    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    runs_dir = tmp_path / network_map.RUNS_DIR_NAME
    runs_dir.mkdir()
    _init_descriptor_database(db_path)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(main, "run_directory", lambda run_id: runs_dir / run_id)
    monkeypatch.setattr(network_map, "DB_PATH", db_path)
    monkeypatch.setattr(network_map, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    original_build = network_map.build_topology
    builds = []

    def counted_build():
        builds.append("topology")
        return original_build()

    monkeypatch.setattr(network_map, "build_topology", counted_build)
    main._NETWORK_EVIDENCE_CACHE.clear()

    first = main._latest_network_evidence()
    second = main._latest_network_evidence()
    assert first == second and first is not second
    assert first["source_revision"] == main._capture_network_evidence_snapshot().key
    assert builds == ["topology"]
    assert main._NETWORK_EVIDENCE_CACHE.status()["hits"] == 1

    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO saved_networks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("net", "Alpha", "10.0.0.0/24", "", "", "[]", "t", "a", "t", "a", 1),
        )
    third = main._latest_network_evidence()
    assert third["source"]["scan_count"] == 0
    assert third["source_revision"] != first["source_revision"]
    assert builds == ["topology", "topology"]


def test_map_refreshes_saved_server_roles_without_changing_connections(tmp_path, monkeypatch):
    import app.network_map as network_map
    from app.mission_environment import (
        create_special_device_roles, retire_special_device_role, save_special_device_role,
    )
    from app.network_scopes import create_network_scope

    db = tmp_path / "analyzer.db"
    _init_descriptor_database(db)
    monkeypatch.setattr(network_map, "DB_PATH", db)
    monkeypatch.setattr(network_map, "CONFIG_DIR", tmp_path / "configs")
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    monkeypatch.setattr(network_map, "_MAP_TOPOLOGY_CACHE", NetworkEvidenceCache())
    scope = create_network_scope(db, label="Training", created_by="admin")
    initial = network_map.build_topology()
    assert initial["summary"]["mission_partner_identified_devices"] == 0
    fields = dict(scope_id=scope["scope_id"], role_key="other", custom_role="Archive server",
                  declared_services=["Document storage"], reason="Training", actor="admin")
    role, = create_special_device_roles(
        db, addresses=["192.0.2.10"], device_label="Archive", **fields,
    )
    saved = network_map.build_topology()
    assert saved["summary"]["mission_partner_identified_devices"] == 1
    server, = saved["nodes"]
    assert server["declaration_only"] and server["mission_partner_identified"]
    assert server["mission_special_roles"][0]["role_label"] == "Archive server"
    assert saved["edges"] == initial["edges"]
    save_special_device_role(db, role_id=role["role_id"], expected_version=1,
                             address="192.0.2.10", device_label="Updated archive", **fields)
    updated = network_map.build_topology()
    marker, = updated["nodes"][0]["mission_special_roles"]
    assert marker["device_label"] == "Updated archive" and marker["version"] == 2
    retire_special_device_role(db, role_id=role["role_id"], expected_version=2,
                               actor="admin", reason="Remove training label")
    final = network_map.build_topology()
    assert final["nodes"] == initial["nodes"] and final["edges"] == initial["edges"]


def test_real_map_topology_excludes_retired_sources_and_keeps_active_sibling(
    tmp_path, monkeypatch,
):
    import app.network_map as network_map

    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    runs_dir = tmp_path / network_map.RUNS_DIR_NAME
    runs_dir.mkdir()
    _init_descriptor_database(db_path)
    monkeypatch.setattr(network_map, "DB_PATH", db_path)
    monkeypatch.setattr(network_map, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    monkeypatch.setattr(network_map, "reset_oui_database_cache", lambda: None)
    network_map._MAP_TOPOLOGY_CACHE.clear()

    scan_id = "scan-map-retirement"
    scan_dir = runs_dir / scan_id
    scan_dir.mkdir()
    scan_dir.joinpath("scan.xml").write_text(
        "<nmaprun scanner='nmap' start='100'><host><status state='up'/>"
        "<address addr='192.0.2.10' addrtype='ipv4'/></host>"
        "<runstats><finished time='101' exit='success'/>"
        "<hosts up='1' down='0' total='1'/></runstats></nmaprun>",
        encoding="utf-8",
    )
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO scan_runs VALUES (?,?,?,?,?,?,?,?,?)",
            _scan_row(scan_id, "2026-11-05T09:00:00Z"),
        )

    import_content = b"<nmaprun id='map-import'/>"
    import_observations = [
        register_artifact_bytes(
            db_path=db_path,
            artifact_root=tmp_path / "artifacts",
            content=import_content,
            source_kind=NMAP_IMPORT,
            source_ref=f"map-upload:{index}",
            original_filename=filename,
            actor="map-test",
            observed_at=observed_at,
        )
        for index, filename, observed_at in (
            (1, "map-import-older.xml", "2026-11-05T10:00:00Z"),
            (2, "map-import-newer.xml", "2026-11-05T11:00:00Z"),
        )
    ]
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO imports VALUES (?,?,?,?,?,?)",
            (
                import_observations[0]["sha256"],
                "retired-import-metadata.xml",
                import_observations[0]["canonical_path"],
                "2026-11-05T08:00:00Z",
                json.dumps(
                    {"hosts": [{"ip": "192.0.2.20", "status": "up", "ports": []}]}
                ),
                "{}",
            ),
        )

    device_id = "device-map-retirement"
    device_dir = config_dir / device_id
    device_dir.mkdir(parents=True)
    device_dir.joinpath("manifest.json").write_text(
        json.dumps(
            {
                "run_id": device_id,
                "operation": "manual_upload",
                "status": "uploaded",
                "created_at": "2026-11-05T12:00:00Z",
                "vendor": "generic",
                "device_type": "router",
                "device_address": "192.0.2.30",
            }
        ),
        encoding="utf-8",
    )
    device_dir.joinpath("uploaded-router.txt").write_text(
        "interface eth0\n ip address 192.0.2.30 255.255.255.0\n",
        encoding="utf-8",
    )
    mismatch_dir = config_dir / "wrong-device-directory"
    mismatch_dir.mkdir()
    mismatch_dir.joinpath("manifest.json").write_text(
        json.dumps(
            {
                "run_id": "different-device-run",
                "operation": "manual_upload",
                "status": "uploaded",
                "created_at": "2026-11-05T13:00:00Z",
                "device_address": "192.0.2.99",
            }
        ),
        encoding="utf-8",
    )

    before = network_map.build_topology()
    before_ips = {node.get("ip") for node in before["nodes"]}
    assert {"192.0.2.10", "192.0.2.20", "192.0.2.30"} <= before_ips
    assert "192.0.2.99" not in before_ips
    assert any(
        "does not match its retained directory" in warning
        for warning in before["warnings"]
    )

    _simple_retire(db_path, NMAP_SCAN_RUN, scan_id)
    _simple_retire(db_path, DEVICE_COLLECTION, device_id)
    _simple_retire(
        db_path, NMAP_IMPORT, import_observations[1]["observation_id"],
    )
    with_active_sibling = network_map.build_topology()
    sibling_ips = {node.get("ip") for node in with_active_sibling["nodes"]}
    assert "192.0.2.10" not in sibling_ips
    assert "192.0.2.30" not in sibling_ips
    assert "192.0.2.20" in sibling_ips

    _simple_retire(
        db_path, NMAP_IMPORT, import_observations[0]["observation_id"],
    )
    after = network_map.build_topology()
    after_ips = {node.get("ip") for node in after["nodes"]}
    assert not {"192.0.2.10", "192.0.2.20", "192.0.2.30"} & after_ips


def test_map_discards_topology_when_retirement_happens_during_build(
    tmp_path, monkeypatch,
):
    import app.network_map as network_map

    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    observation = register_artifact_bytes(
        db_path=db_path,
        artifact_root=tmp_path / "artifacts",
        content=b"<nmaprun id='retirement-race'/>",
        source_kind=NMAP_IMPORT,
        source_ref="map-retirement-race",
        original_filename="race.xml",
        actor="map-test",
        observed_at="2026-11-05T13:00:00Z",
    )
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO imports VALUES (?,?,?,?,?,?)",
            (
                observation["sha256"],
                "race.xml",
                observation["canonical_path"],
                "2026-11-05T13:00:00Z",
                json.dumps(
                    {"hosts": [{"ip": "198.51.100.40", "status": "up", "ports": []}]}
                ),
                "{}",
            ),
        )
    monkeypatch.setattr(network_map, "DB_PATH", db_path)
    monkeypatch.setattr(network_map, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    monkeypatch.setattr(network_map, "reset_oui_database_cache", lambda: None)
    monkeypatch.setattr(
        "app.network_evidence_cache.stable_path_identity",
        lambda _path: (_ for _ in ()).throw(OSError("injected fingerprint refusal")),
    )
    original_imported_hosts = network_map.imported_hosts
    calls = 0

    def retire_after_first_import(nodes, edges, warnings):
        nonlocal calls
        calls += 1
        count = original_imported_hosts(nodes, edges, warnings)
        if calls == 1:
            _simple_retire(
                db_path, NMAP_IMPORT, observation["observation_id"],
            )
        return count

    monkeypatch.setattr(network_map, "imported_hosts", retire_after_first_import)
    network_map._MAP_TOPOLOGY_CACHE.clear()

    topology = network_map.build_topology()

    assert calls == 2
    assert network_map._MAP_TOPOLOGY_CACHE.status()["entry_count"] == 0
    assert "198.51.100.40" not in {
        node.get("ip") for node in topology["nodes"]
    }


def test_uncacheable_map_withholds_result_when_import_authority_disappears(
    tmp_path, monkeypatch,
):
    import app.network_map as network_map

    db_path = tmp_path / "analyzer.db"
    _init_descriptor_database(db_path)
    observation = register_artifact_bytes(
        db_path=db_path,
        artifact_root=tmp_path / "artifacts",
        content=b"<nmaprun id='authority-race'/>",
        source_kind=NMAP_IMPORT,
        source_ref="map-authority-race",
        original_filename="authority.xml",
        actor="map-test",
        observed_at="2026-11-05T14:00:00Z",
    )
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO imports VALUES (?,?,?,?,?,?)",
            (
                observation["sha256"],
                "authority.xml",
                observation["canonical_path"],
                "2026-11-05T14:00:00Z",
                json.dumps(
                    {"hosts": [{"ip": "203.0.113.50", "status": "up", "ports": []}]}
                ),
                "{}",
            ),
        )
    monkeypatch.setattr(network_map, "DB_PATH", db_path)
    monkeypatch.setattr(network_map, "CONFIG_DIR", tmp_path / "device-configs")
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    monkeypatch.setattr(network_map, "reset_oui_database_cache", lambda: None)
    monkeypatch.setattr(
        "app.network_evidence_cache.stable_path_identity",
        lambda _path: (_ for _ in ()).throw(OSError("injected fingerprint refusal")),
    )
    original_imported_hosts = network_map.imported_hosts
    dropped = False

    def drop_authority_after_import(nodes, edges, warnings):
        nonlocal dropped
        count = original_imported_hosts(nodes, edges, warnings)
        if not dropped:
            dropped = True
            with connect_database(db_path) as db:
                db.execute("DROP TABLE artifact_observations")
        return count

    monkeypatch.setattr(network_map, "imported_hosts", drop_authority_after_import)
    network_map._MAP_TOPOLOGY_CACHE.clear()

    with pytest.raises(EvidenceRetirementError, match="authority is unavailable"):
        network_map.build_topology()
    assert network_map._MAP_TOPOLOGY_CACHE.status()["entry_count"] == 0


def test_combined_scan_companion_xml_reaches_paged_inventory(tmp_path, monkeypatch):
    import app.main as main

    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    runs_dir = tmp_path / "runs"
    run_id = "7" * 32
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True)
    _init_descriptor_database(db_path)
    manifest = {
        "run_id": run_id,
        "created_at": "2030-01-01T00:00:00+00:00",
        "completed_at": "2030-01-01T00:01:00+00:00",
        "status": "completed",
        "success": True,
        "targets": ["10.0.0.0/24"],
    }
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id, manifest["created_at"], "completed", "analyst", "reason",
                "host", "eth0", "safe", json.dumps(manifest, sort_keys=True),
            ),
        )
    for filename, content in (
        ("scan.xml", b"<nmaprun><runstats><finished time='1'/></runstats></nmaprun>"),
        ("tcp-scan.xml", b"<nmaprun><runstats><finished time='1'/></runstats></nmaprun>"),
        ("udp-scan.xml", b"<nmaprun><runstats><finished time='1'/></runstats></nmaprun>"),
    ):
        path = run_dir / filename
        path.write_bytes(content)
        register_artifact_file(
            db_path=db_path,
            source_path=path,
            source_kind="nmap_scan",
            source_ref=run_id,
            original_filename=filename,
            media_type="application/xml",
            actor="tester",
        )

    monkeypatch.setattr(
        main,
        "_capture_network_evidence_snapshot",
        lambda: capture_network_evidence_snapshot(
            db_path=db_path,
            config_dir=config_dir,
            run_directory=lambda value: runs_dir / value,
            prepare_manifests=lambda manifests, _queued: manifests,
            select_groups=lambda manifests: [[manifests[0]]],
        ),
    )
    monkeypatch.setattr(
        main,
        "_build_latest_network_evidence",
        lambda _groups, _imports: {
            "hosts": [],
            "findings": [],
            "warnings": [],
            "source": {"scope_summaries": []},
            "host_count": 0,
            "nmap_host_count": 0,
            "configuration_device_count": 0,
            "finding_count": 0,
            "facets": {"subnets": []},
        },
    )
    monkeypatch.setattr(main, "reset_oui_database_cache", lambda: None)
    main._NETWORK_EVIDENCE_CACHE.clear()

    response = TestClient(main.app).get("/api/analysis/network/page")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "analysis_network_page_complete"
    assert payload["source_revision"] == main._capture_network_evidence_snapshot().key
    assert len(payload["source_revision"]) == 64


def test_map_boundary_selectors_share_deterministic_limits(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    stamp = "2030-01-01T00:00:00+00:00"
    with connect_database(db_path) as db:
        for index in range(1, 202):
            run_id = f"{index:032x}"
            db.execute(
                "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id, stamp, "completed", "a", "r", "host", "eth0", "safe",
                    json.dumps({"run_id": run_id, "created_at": stamp}),
                ),
            )
            digest = f"{index:064x}"
            db.execute(
                "INSERT INTO imports VALUES (?, ?, ?, ?, ?, ?)",
                (digest, f"{index}.xml", f"imports/{index}.xml", stamp, '{"hosts":[]}', "{}"),
            )
        scans = select_map_scan_rows(db)
        imports = select_map_import_rows(db)

    scan_run_index = scans["columns"].index("run_id")
    import_name_index = imports["columns"].index("filename")
    assert len(scans["rows"]) == len(imports["rows"]) == 200
    assert scans["rows"][0][scan_run_index] == f"{201:032x}"
    assert scans["rows"][-1][scan_run_index] == f"{2:032x}"
    assert imports["rows"][0][import_name_index] == "201.xml"
    assert imports["rows"][-1][import_name_index] == "2.xml"

    for index in range(1, 302):
        run_id = f"{index:032x}"
        run_dir = config_dir / run_id
        run_dir.mkdir(parents=True)
        (run_dir / "manifest.json").write_text(json.dumps({
            "run_id": run_id,
            "operation": "manual_upload",
            "status": "uploaded",
            "created_at": stamp,
        }))
        (run_dir / "uploaded-z.txt").write_text("z")
        (run_dir / "uploaded-a.txt").write_text("a")
        (run_dir / "uploaded-A.txt").write_text("A")
    records, error = select_map_configuration_records(config_dir, limit=300)
    assert error is None and len(records) == 300
    assert records[0][1]["run_id"] == f"{301:032x}"
    assert records[-1][1]["run_id"] == f"{2:032x}"
    assert select_map_configuration_file(records[0][0].parent).name == "uploaded-A.txt"


def test_map_only_snapshot_tracks_selected_scans_not_the_excluded_201st(
    tmp_path,
):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    stamp = "2030-01-01T00:00:00+00:00"
    with connect_database(db_path) as db:
        for index in range(1, 202):
            run_id = f"{index:032x}"
            db.execute(
                "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id, stamp, "completed", "a", "r", "host", "eth0", "safe",
                    json.dumps({
                        "run_id": run_id,
                        "created_at": stamp,
                        "targets": [f"10.0.0.{index}"],
                    }, sort_keys=True),
                ),
            )

    def snapshot():
        return capture_network_evidence_snapshot(
            db_path=db_path,
            config_dir=config_dir,
            run_directory=lambda run_id: tmp_path / "runs" / run_id,
            prepare_manifests=lambda manifests, _queued: manifests,
            select_groups=lambda manifests: [manifests],
            map_only=True,
        )

    original = snapshot()
    assert original.key is not None

    excluded_run_id = f"{1:032x}"
    with connect_database(db_path) as db:
        manifest = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id = ?",
            (excluded_run_id,),
        ).fetchone()[0])
        manifest["targets"] = ["10.9.9.1"]
        db.execute(
            "UPDATE scan_runs SET manifest_json = ? WHERE run_id = ?",
            (json.dumps(manifest, sort_keys=True), excluded_run_id),
        )
    assert snapshot().key == original.key

    selected_run_id = f"{201:032x}"
    with connect_database(db_path) as db:
        manifest = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id = ?",
            (selected_run_id,),
        ).fetchone()[0])
        manifest["targets"] = ["10.9.9.201"]
        db.execute(
            "UPDATE scan_runs SET manifest_json = ? WHERE run_id = ?",
            (json.dumps(manifest, sort_keys=True), selected_run_id),
        )
    assert snapshot().key != original.key


def test_current_network_and_map_share_private_topology_with_stable_build_time(
    monkeypatch,
):
    import app.main as main
    import app.network_map as network_map

    builds = []
    network_map._MAP_TOPOLOGY_CACHE.clear()
    monkeypatch.setattr(
        network_map,
        "_capture_map_topology_snapshot",
        lambda: NetworkEvidenceSnapshot("stable", {}),
    )
    monkeypatch.setattr(
        network_map,
        "_build_topology_uncached",
        lambda: builds.append("build") or {
            "generated_at": "2030-01-01T00:00:00+00:00",
            "nodes": [{"id": "ip:10.0.0.1", "sources": []}],
            "edges": [], "summary": {}, "warnings": [],
        },
    )
    monkeypatch.setattr(main, "merge_hunting_analyses", lambda _items, source: {
        "hosts": [], "source": source,
    })
    monkeypatch.setattr(
        main, "correlate_hunting_identity",
        lambda hunting, topology, **_kwargs: {
            **hunting, "topology_generated_at": topology["generated_at"],
        },
    )

    current = main._build_latest_network_evidence([])
    direct = network_map.topology()
    direct["nodes"][0]["id"] = "caller mutation"
    again = network_map.build_topology()

    assert builds == ["build"]
    assert current["topology_generated_at"] == direct["generated_at"] == again["generated_at"]
    assert again["nodes"][0]["id"] == "ip:10.0.0.1"


def test_map_cache_retries_recovers_and_bypasses_unverifiable_inputs(monkeypatch):
    import app.network_map as network_map

    state = {"key": "before", "fail": False, "uncacheable": False}
    builds = []
    network_map._MAP_TOPOLOGY_CACHE.clear()

    def snapshot():
        return NetworkEvidenceSnapshot(
            None if state["uncacheable"] else state["key"], {}
        )

    def build():
        builds.append(state["key"])
        if state["fail"]:
            state["fail"] = False
            raise RuntimeError("injected map build failure")
        if state["key"] == "before":
            state["key"] = "after"
        return {"generated_at": state["key"], "nodes": [], "edges": []}

    monkeypatch.setattr(network_map, "_capture_map_topology_snapshot", snapshot)
    monkeypatch.setattr(network_map, "_build_topology_uncached", build)
    assert network_map.build_topology()["generated_at"] == "after"
    assert builds == ["before", "after"]

    network_map._MAP_TOPOLOGY_CACHE.clear()
    state["key"] = "recovery"
    state["fail"] = True
    with pytest.raises(RuntimeError, match="injected map build failure"):
        network_map.build_topology()
    assert network_map._MAP_TOPOLOGY_CACHE.status()["in_flight"] == 0
    assert network_map.build_topology()["generated_at"] == "recovery"

    network_map._MAP_TOPOLOGY_CACHE.clear()
    state["uncacheable"] = True
    network_map.build_topology()
    network_map.build_topology()
    assert builds[-2:] == ["recovery", "recovery"]
    assert network_map._MAP_TOPOLOGY_CACHE.status()["entry_count"] == 0


def test_identical_map_requests_share_one_build(monkeypatch):
    import app.network_map as network_map

    entered = threading.Event()
    release = threading.Event()
    builds = 0
    network_map._MAP_TOPOLOGY_CACHE.clear()
    monkeypatch.setattr(
        network_map,
        "_capture_map_topology_snapshot",
        lambda: NetworkEvidenceSnapshot("same", {}),
    )

    def delayed():
        nonlocal builds
        builds += 1
        entered.set()
        assert release.wait(5)
        return {"generated_at": "stable", "nodes": [], "edges": []}

    monkeypatch.setattr(network_map, "_build_topology_uncached", delayed)
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(network_map.build_topology) for _ in range(6)]
        assert entered.wait(5)
        release.set()
        results = [future.result(timeout=10) for future in futures]

    assert builds == 1
    assert all(result == results[0] for result in results)
    assert len({id(result) for result in results}) == len(results)


def test_map_cache_invalidates_on_database_change_and_replacement(tmp_path, monkeypatch):
    import app.network_map as network_map

    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    monkeypatch.setattr(network_map, "DB_PATH", db_path)
    monkeypatch.setattr(network_map, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    builds = 0

    def counted():
        nonlocal builds
        builds += 1
        return {"generated_at": str(builds), "nodes": [], "edges": []}

    monkeypatch.setattr(network_map, "_build_topology_uncached", counted)
    network_map._MAP_TOPOLOGY_CACHE.clear()
    assert network_map.build_topology()["generated_at"] == "1"
    assert network_map.build_topology()["generated_at"] == "1"

    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO saved_networks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("net", "Alpha", "10.0.0.0/24", "", "", "[]", "t", "a", "t", "a", 1),
        )
    assert network_map.build_topology()["generated_at"] == "2"

    replacement = tmp_path / "replacement.db"
    with sqlite3.connect(db_path) as source, sqlite3.connect(replacement) as target:
        source.backup(target)
    os.replace(replacement, db_path)
    assert network_map.build_topology()["generated_at"] == "3"
    assert builds == 3


def test_map_oui_second_fallback_exact_change_invalidates_and_reloads(
    tmp_path, monkeypatch,
):
    import app.mac_enrichment as mac_enrichment
    import app.network_evidence_cache as evidence_cache
    import app.network_map as network_map

    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    _init_descriptor_database(db_path)
    with connect_database(db_path) as db:
        db.execute(
            "INSERT INTO imports VALUES (?, ?, ?, ?, ?, ?)",
            (
                "a" * 64, "one.xml", "imports/one.xml", "2030-01-01",
                json.dumps({"hosts": [{"ip": "10.0.0.1", "mac": "00:11:22:33:44:55"}]}),
                "{}",
            ),
        )
    primary = tmp_path / "primary-oui"
    fallback = tmp_path / "fallback-oui"
    primary.write_text("AABBCC OtherVendor\n")
    fallback.write_text("001122 VendorOne\n")
    fallback_times = fallback.stat()
    monkeypatch.setattr(evidence_cache, "oui_search_paths", lambda: (primary, fallback))
    monkeypatch.setattr(mac_enrichment, "oui_search_paths", lambda: (primary, fallback))
    monkeypatch.setattr(network_map, "DB_PATH", db_path)
    monkeypatch.setattr(network_map, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    network_map._MAP_TOPOLOGY_CACHE.clear()

    first = network_map.build_topology()
    assert next(node for node in first["nodes"] if node.get("ip") == "10.0.0.1")["vendor"] == "VendorOne"
    fallback.write_text("001122 VendorTwo\n")
    os.utime(fallback, ns=(fallback_times.st_atime_ns, fallback_times.st_mtime_ns))
    second = network_map.build_topology()
    assert next(node for node in second["nodes"] if node.get("ip") == "10.0.0.1")["vendor"] == "VendorTwo"
    assert second["generated_at"] != first["generated_at"] or second != first
