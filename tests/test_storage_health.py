import hashlib
import json
import os
import sqlite3
import shutil
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.artifacts import (artifact_storage_summary, get_artifact, register_artifact_bytes,
                           register_artifact_file, register_finalized_files)
from app.evidence_maintenance import EvidenceMaintenanceBlocked, recovery_required
from app.storage_health import (
    _owned_storage_transaction, _save_status, analyze_storage, backfill_storage,
    start_storage_job, storage_status,
)
from app.work_coordination import (
    WorkLeaseLost,
    acquire_work_lease,
    renew_work_lease_on_connection,
)


def collection(root, run_id, content=b"router evidence", status="completed", folder="device-configs"):
    directory = root / folder / run_id
    directory.mkdir(parents=True)
    filename = "stdout.txt" if folder == "device-configs" else "scan.xml"
    (directory / filename).write_bytes(content)
    manifest = {"run_id": run_id, "status": status, "created_at": "2026-09-26T10:00:00+00:00",
                "operator": "alice", "local_output_name": filename}
    (directory / "manifest.json").write_text(json.dumps(manifest))
    return directory, manifest


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_dry_run_is_read_only_and_counts_distinct_physical_copies(tmp_path):
    collection(tmp_path, "a")
    collection(tmp_path, "b")
    before = snapshot(tmp_path)
    result = analyze_storage(tmp_path / "analyzer.db")
    assert snapshot(tmp_path) == before
    assert result["duplicate_bytes"] == len(b"router evidence")
    assert result["unique_artifact_count"] == 1
    assert result["reclaimable_bytes"] == 0  # no canonical copy verified yet
    assert result["used_bytes"] == sum(map(len, before.values()))
    assert result["compaction"]["enabled"] is False


def test_hardlinks_are_not_reclaimable_copies(tmp_path):
    first, _ = collection(tmp_path, "a")
    second, _ = collection(tmp_path, "b")
    (second / "stdout.txt").unlink()
    os.link(first / "stdout.txt", second / "stdout.txt")
    result = analyze_storage(tmp_path / "analyzer.db")
    assert result["duplicate_bytes"] == 0
    assert result["logical_bytes"] - result["used_bytes"] == len(b"router evidence")


def test_backfill_resumes_preserves_originals_and_observations(tmp_path):
    collection(tmp_path, "a")
    collection(tmp_path, "b")
    before = snapshot(tmp_path)
    db_path = tmp_path / "analyzer.db"
    first = backfill_storage(db_path)
    assert first["completed"] == 2
    assert first["issue_count"] == 0
    second = backfill_storage(db_path)
    assert second["completed"] == 0
    assert second["resumed_unchanged"] == 2
    assert all((tmp_path / name).read_bytes() == value for name, value in before.items())
    summary = artifact_storage_summary(db_path)
    assert summary["unique_artifact_count"] == 1
    assert summary["observation_count"] == 2
    result = analyze_storage(db_path)
    assert result["reclaimable_bytes"] == 2 * len(b"router evidence")
    assert result["verified_references"] == 2


def test_backfill_retries_after_checkpoint_loss_without_duplicate_observation(tmp_path):
    collection(tmp_path, "a")
    db_path = tmp_path / "analyzer.db"
    backfill_storage(db_path)
    with sqlite3.connect(db_path) as db:
        db.execute("DELETE FROM artifact_backfill")
    assert backfill_storage(db_path)["resumed_unchanged"] == 1
    assert artifact_storage_summary(db_path)["observation_count"] == 1


def test_backfill_lost_owner_cannot_publish_staged_canonical_content(tmp_path):
    collection(tmp_path, "a")
    db_path = tmp_path / "analyzer.db"
    calls = 0

    @contextmanager
    def fence():
        nonlocal calls
        calls += 1
        if calls == 2:
            raise WorkLeaseLost("superseded before canonical publication")
        with sqlite3.connect(db_path) as connection:
            yield connection

    with pytest.raises(WorkLeaseLost, match="superseded"):
        backfill_storage(db_path, ownership_fence=fence)

    assert not list((tmp_path / "artifacts" / "sha256").glob("*/*"))
    with sqlite3.connect(db_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM artifact_registry").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM artifact_backfill").fetchone()[0] == 0


def test_backfill_lost_owner_after_file_publication_cleans_canonical_and_database(tmp_path, monkeypatch):
    import app.storage_health as storage

    collection(tmp_path, "a")
    db_path = tmp_path / "analyzer.db"

    @contextmanager
    def fence():
        with sqlite3.connect(db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            yield connection

    def lose_ownership(**_kwargs):
        raise WorkLeaseLost("superseded after canonical publication")

    monkeypatch.setattr(storage, "_register_record_on_connection", lose_ownership)
    with pytest.raises(WorkLeaseLost, match="superseded"):
        backfill_storage(db_path, ownership_fence=fence)

    assert not list((tmp_path / "artifacts" / "sha256").glob("*/*"))
    with sqlite3.connect(db_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM artifact_registry").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM artifact_observations").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM artifact_backfill").fetchone()[0] == 0


def test_backfill_commit_failure_stops_for_recovery_with_uncertain_canonical(tmp_path):
    collection(tmp_path, "a")
    db_path = tmp_path / "analyzer.db"
    calls = 0

    @contextmanager
    def commit_failure_fence():
        nonlocal calls
        calls += 1
        connection = sqlite3.connect(db_path)
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
            if calls == 2:
                connection.rollback()
                raise sqlite3.OperationalError("simulated commit failure")
            connection.commit()
        finally:
            connection.close()

    with pytest.raises(EvidenceMaintenanceBlocked, match="stopped for safety"):
        backfill_storage(db_path, ownership_fence=commit_failure_fence)

    assert recovery_required(db_path) is True
    assert len(list((tmp_path / "artifacts" / "sha256").glob("*/*"))) == 1
    with sqlite3.connect(db_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM artifact_registry").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM artifact_observations").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM artifact_backfill").fetchone()[0] == 0


def test_background_backfill_commit_failure_stops_before_later_files(tmp_path, monkeypatch):
    import app.storage_health as storage

    collection(tmp_path, "a", content=b"first evidence")
    collection(tmp_path, "b", content=b"second evidence")
    db_path = tmp_path / "analyzer.db"
    original_fence = storage._owned_storage_transaction
    calls = 0

    @contextmanager
    def failing_fence(path, lease, heartbeat_lost):
        nonlocal calls
        calls += 1
        if calls != 3:
            with original_fence(path, lease, heartbeat_lost) as connection:
                yield connection
            return
        connection = storage.connect_database(path)
        try:
            connection.execute("BEGIN IMMEDIATE")
            renew_work_lease_on_connection(connection, lease, lease_seconds=30)
            yield connection
            connection.rollback()
            raise sqlite3.OperationalError("simulated commit failure")
        finally:
            connection.close()

    monkeypatch.setattr(storage, "_owned_storage_transaction", failing_fence)
    start_storage_job(db_path, "backfill")
    for _ in range(300):
        status = storage_status(db_path)
        if status["status"] != "running":
            break
        time.sleep(.01)

    assert status["status"] == "stopped_for_safety"
    assert status["coordination_state"] == "stopped_for_safety"
    assert recovery_required(db_path) is True
    with sqlite3.connect(db_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM artifact_registry").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM artifact_observations").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM artifact_backfill").fetchone()[0] == 0
    canonical_files = list((tmp_path / "artifacts" / "sha256").glob("*/*"))
    assert len(canonical_files) == 1
    assert canonical_files[0].read_bytes() == b"first evidence"


def test_missing_evidence_and_active_collection_block_candidates(tmp_path):
    directory, _ = collection(tmp_path, "a")
    (directory / "stdout.txt").unlink()
    collection(tmp_path, "b", status="running")
    report = analyze_storage(tmp_path / "analyzer.db")
    assert report["issue_count"] == 1
    assert report["active_collections_skipped"] == 1
    assert report["compaction"]["status"] == "blocked"
    assert report["reclaimable_bytes"] == 0


def test_corrupt_canonical_blocks_reclaim_and_backfill_does_not_overwrite(tmp_path):
    collection(tmp_path, "a")
    db_path = tmp_path / "analyzer.db"
    backfill_storage(db_path)
    canonical = next((tmp_path / "artifacts").glob("sha256/*/*"))
    canonical.write_bytes(b"damaged")
    assert backfill_storage(db_path)["issue_count"] == 1
    assert canonical.read_bytes() == b"damaged"
    report = analyze_storage(db_path)
    assert report["compaction"]["status"] == "blocked"
    assert report["reclaimable_bytes"] == 0


def test_symlinks_are_not_followed(tmp_path):
    directory, _ = collection(tmp_path, "a")
    (directory / "stdout.txt").unlink()
    (directory / "stdout.txt").symlink_to("/etc/passwd")
    report = analyze_storage(tmp_path / "analyzer.db")
    assert report["verified_references"] == 0
    assert report["issue_count"] > 0
    assert backfill_storage(tmp_path / "analyzer.db")["completed"] == 0


def test_registered_files_keep_download_paths_and_backfill_is_idempotent(tmp_path):
    directory, manifest = collection(tmp_path, "a")
    db_path = tmp_path / "analyzer.db"
    register_finalized_files(db_path, directory, manifest, "device_collection", ["stdout.txt"])
    assert manifest["artifact_registry"]["status"] == "complete"
    assert (directory / "stdout.txt").read_bytes() == b"router evidence"
    backfill_storage(db_path)
    assert artifact_storage_summary(db_path)["observation_count"] == 1
    assert analyze_storage(db_path)["duplicate_bytes"] == 0


def test_backfilled_dates_do_not_move_last_seen_backwards(tmp_path):
    db_path = tmp_path / "analyzer.db"
    for observed in ("2026-09-27T10:00:00+00:00", "2026-09-20T10:00:00+00:00"):
        record = register_artifact_bytes(db_path=db_path, content=b"same", source_kind="test", source_ref="test", observed_at=observed)
    retained = get_artifact(db_path, record["sha256"])
    assert retained["first_seen_at"].startswith("2026-09-20")
    assert retained["last_seen_at"].startswith("2026-09-27")


def test_changing_source_is_rejected(tmp_path, monkeypatch):
    import app.artifacts as artifacts
    path = tmp_path / "incoming"
    path.write_bytes(b"original")
    original = artifacts.sha256_file
    def change_after_hash(file):
        result = original(file)
        if file == path:
            path.write_bytes(b"changed")
        return result
    monkeypatch.setattr(artifacts, "sha256_file", change_after_hash)
    with pytest.raises(ValueError, match="changed"):
        register_artifact_file(db_path=tmp_path / "analyzer.db", source_path=path, source_kind="test", source_ref="test")
    assert not list((tmp_path / "artifacts").glob("sha256/*/*.tmp"))


def test_import_hash_mismatch_does_not_register_false_provenance(tmp_path):
    db_path = tmp_path / "analyzer.db"
    evidence = tmp_path / "legacy.xml"
    evidence.write_bytes(b"changed")
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE imports (sha256 TEXT, filename TEXT, stored_path TEXT, imported_at TEXT)")
        db.execute("INSERT INTO imports VALUES (?, ?, ?, ?)", (hashlib.sha256(b"original").hexdigest(), "old.xml", str(evidence), "2026-09-20"))
    assert backfill_storage(db_path)["issue_count"] == 1
    assert not (tmp_path / "artifacts").exists()


def test_background_status_survives_restart_and_prevents_overlap(tmp_path, monkeypatch):
    import app.storage_health as storage
    entered, release = threading.Event(), threading.Event()
    def inspect(_):
        entered.set()
        release.wait(3)
        return {"test": True}
    monkeypatch.setattr(storage, "analyze_storage", inspect)
    db_path = tmp_path / "analyzer.db"
    start_storage_job(db_path, "dry-run")
    assert entered.wait(2)
    try:
        with pytest.raises(ValueError, match="already running"):
            start_storage_job(db_path, "backfill")
    finally:
        release.set()
    for _ in range(100):
        if storage_status(db_path)["status"] == "complete":
            break
        time.sleep(.01)
    assert storage_status(db_path)["report"] == {"test": True}
    (tmp_path / "storage-health.json").write_text('{"status":"running"}')
    assert storage_status(db_path)["status"] == "interrupted"


@pytest.mark.parametrize("outcome", ["complete", "failed"])
def test_storage_status_during_worker_release(tmp_path, monkeypatch, outcome):
    import app.storage_health as storage

    db_path = tmp_path / "analyzer.db"
    finish = threading.Event()

    def inspect(_):
        assert finish.wait(10)
        if outcome == "failed":
            raise ValueError("test inspection failed")
        return {"checked": True}

    monkeypatch.setattr(storage, "analyze_storage", inspect)
    start_storage_job(db_path, "dry-run")
    worker = storage._THREADS[str(db_path)]
    original = storage.work_lease_status

    def finish_before_ownership_read(*args):
        # Force completion between reading the running file and checking its owner.
        finish.set()
        worker.join(10)
        assert not worker.is_alive()
        return original(*args)

    monkeypatch.setattr(storage, "work_lease_status", finish_before_ownership_read)
    result = storage_status(db_path)
    assert result["status"] == outcome
    assert result["coordination_state"] == "available"
    if outcome == "failed":
        assert result["error"] == "test inspection failed"
    else:
        assert result["report"] == {"checked": True}


def test_two_storage_jobs_finish_during_one_status_read(tmp_path, monkeypatch):
    import app.storage_health as storage

    db_path = tmp_path / "analyzer.db"
    original = storage.work_lease_status
    gates = [threading.Event(), threading.Event()]
    workers = []

    def start(index):
        def inspect(_):
            assert gates[index].wait(10)
            return {"job": index}

        monkeypatch.setattr(storage, "analyze_storage", inspect)
        with monkeypatch.context() as setup:
            setup.setattr(storage, "work_lease_status", original)
            start_storage_job(db_path, "dry-run")
        workers.append(storage._THREADS[str(db_path)])

    def finish_and_replace(*args):
        index = len(workers) - 1
        gates[index].set()
        workers[index].join(10)
        assert not workers[index].is_alive()
        result = original(*args)
        if index == 0:
            start(1)
        return result

    start(0)
    monkeypatch.setattr(storage, "work_lease_status", finish_and_replace)
    result = storage_status(db_path)
    assert result["status"] == "complete"
    assert result["report"] == {"job": 1}


@pytest.mark.parametrize("transition,expected", [
    ("orphan", "interrupted"),
    ("new_owner", "running"),
    ("safety_hold", "stopped_for_safety"),
])
def test_storage_status_rechecks_ownership_once(tmp_path, monkeypatch, transition, expected):
    import app.storage_health as storage
    from app.evidence_maintenance import recovery_required_path
    from app.work_coordination import release_work_lease

    db_path = tmp_path / "analyzer.db"

    def claim(owner):
        return acquire_work_lease(
            db_path, lease_key="storage-maintenance", work_kind="storage-dry-run",
            work_id=owner, owner_id=owner, expired_policy="recovery_required",
        )

    first = claim("first")
    _save_status(db_path, {"status": "running"})
    release_work_lease(db_path, first)
    original = storage.work_lease_status
    reads = []

    def between_checks(*args):
        result = original(*args)
        reads.append(result["state"])
        if len(reads) == 1:
            if transition == "new_owner":
                claim("second")
            elif transition == "safety_hold":
                marker = recovery_required_path(db_path)
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text("{}")
        return result

    monkeypatch.setattr(storage, "work_lease_status", between_checks)
    assert storage_status(db_path)["status"] == expected
    assert len(reads) == 2
    assert json.loads((tmp_path / "storage-health.json").read_text()) == {"status": "running"}


def test_rejected_storage_start_does_not_claim_an_extra_job(tmp_path, monkeypatch):
    import app.storage_health as storage

    db_path = tmp_path / "analyzer.db"
    original = storage._owned_storage_transaction
    released, cleanup = threading.Event(), threading.Event()

    @contextmanager
    def delay_cleanup(*args):
        with original(*args) as db:
            yield db
        if threading.current_thread().name == "storage-health":
            released.set()
            assert cleanup.wait(10)

    monkeypatch.setattr(storage, "_owned_storage_transaction", delay_cleanup)
    start_storage_job(db_path, "dry-run")
    worker = storage._THREADS[str(db_path)]
    try:
        assert released.wait(10)
        assert storage_status(db_path)["status"] == "complete"
        with pytest.raises(ValueError, match="already running"):
            start_storage_job(db_path, "dry-run")
    finally:
        cleanup.set()
        worker.join(10)
    assert storage_status(db_path)["status"] == "complete"
    assert storage.work_lease_status(db_path, "storage-maintenance")["state"] == "released"


def test_storage_start_failure_leaves_no_active_owner(tmp_path, monkeypatch):
    import app.storage_health as storage

    db_path = tmp_path / "analyzer.db"
    monkeypatch.setattr(storage, "_SHUTTING_DOWN", True)
    with pytest.raises(ValueError, match="shutting down"):
        start_storage_job(db_path, "dry-run")
    assert storage.work_lease_status(db_path, "storage-maintenance") is None

    monkeypatch.setattr(storage, "_SHUTTING_DOWN", False)
    def fail_save(*args):
        raise OSError("cannot write status")
    monkeypatch.setattr(storage, "_save_status", fail_save)
    with pytest.raises(OSError, match="cannot write status"):
        start_storage_job(db_path, "dry-run")
    assert storage.work_lease_status(db_path, "storage-maintenance")["state"] == "released"


def test_shutdown_during_blocked_storage_admission(tmp_path, monkeypatch):
    import app.storage_health as storage
    from app.work_coordination import init_work_coordination_storage
    from concurrent.futures import ThreadPoolExecutor

    db_path = tmp_path / "analyzer.db"
    init_work_coordination_storage(db_path)
    acquiring = threading.Event()
    original = storage.acquire_work_lease

    def acquire(*args, **kwargs):
        acquiring.set()
        return original(*args, **kwargs)

    monkeypatch.setattr(storage, "acquire_work_lease", acquire)
    try:
        with ThreadPoolExecutor(2) as pool, sqlite3.connect(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            start = pool.submit(start_storage_job, db_path, "dry-run")
            assert acquiring.wait(3)
            stop = pool.submit(storage.stop_storage_jobs, timeout=0)
            try:
                assert stop.result(timeout=2) is False
            finally:
                db.rollback()
            with pytest.raises(ValueError, match="shutting down"):
                start.result(timeout=5)
            assert storage.stop_storage_jobs(timeout=0) is True
            assert not (tmp_path / "storage-health.json").exists()
            assert storage.work_lease_status(db_path, "storage-maintenance")["state"] == "released"
    finally:
        storage.resume_storage_jobs()


def test_storage_job_refuses_another_current_instance(tmp_path):
    db_path = tmp_path / "analyzer.db"
    acquire_work_lease(
        db_path,
        lease_key="storage-maintenance",
        work_kind="storage-backfill",
        work_id="external-operation",
        owner_id="other-instance",
        expired_policy="recovery_required",
    )
    with pytest.raises(ValueError, match="Another NCT instance"):
        start_storage_job(db_path, "dry-run")


def test_expired_storage_owner_stops_for_safety(tmp_path):
    db_path = tmp_path / "analyzer.db"
    lease = acquire_work_lease(
        db_path,
        lease_key="storage-maintenance",
        work_kind="storage-compaction",
        work_id="uncertain-operation",
        owner_id="former-instance",
        expired_policy="recovery_required",
    )
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "UPDATE work_leases SET expires_at='2000-01-01T00:00:00.000Z' WHERE lease_key=?",
            (lease.lease_key,),
        )
    with pytest.raises(ValueError, match="stopped for safety"):
        start_storage_job(db_path, "dry-run")
    status = storage_status(db_path)
    assert status["status"] == "stopped_for_safety"
    assert status["coordination_state"] == "stopped_for_safety"


def test_expired_storage_owner_cannot_publish_terminal_status(tmp_path):
    db_path = tmp_path / "analyzer.db"
    lease = acquire_work_lease(
        db_path,
        lease_key="storage-maintenance",
        work_kind="storage-dry-run",
        work_id="old-operation",
        owner_id="old-instance",
        expired_policy="recovery_required",
    )
    _save_status(db_path, {"status": "running", "operation": "old-operation"})
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "UPDATE work_leases SET expires_at='2000-01-01T00:00:00.000Z' WHERE lease_key=?",
            (lease.lease_key,),
        )
    with pytest.raises(WorkLeaseLost):
        with _owned_storage_transaction(db_path, lease, threading.Event()):
            _save_status(db_path, {"status": "complete", "operation": "old-operation"})
    saved = json.loads((tmp_path / "storage-health.json").read_text())
    assert saved == {"status": "running", "operation": "old-operation"}


def manual_upload(root, registered=True):
    directory = root / "device-configs" / "upload-a"
    directory.mkdir(parents=True)
    path = directory / "uploaded-router-config.txt"
    path.write_bytes(b"original upload")
    manifest = {"run_id": "upload-a", "status": "uploaded", "operation": "manual_upload",
                "source_filename": "router config.txt", "operator": "alice",
                "completed_at": "2026-09-20T10:00:00+00:00",
                "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    if registered:
        record = register_artifact_file(db_path=root / "analyzer.db", source_path=path,
            source_kind="device_config_upload", source_ref="upload-a", original_filename="router config.txt",
            actor="alice", observed_at=manifest["completed_at"])
        manifest["artifact_observation_id"] = record["observation_id"]
    (directory / "manifest.json").write_text(json.dumps(manifest))
    return path


@pytest.mark.parametrize("damage", ["missing", "changed", "directory"])
def test_manual_upload_damage_blocks_inspection_and_false_backfill(tmp_path, damage):
    path = manual_upload(tmp_path)
    db_path = tmp_path / "analyzer.db"
    if damage == "missing":
        path.unlink()
    elif damage == "changed":
        path.write_bytes(b"replacement")
    else:
        shutil.rmtree(path.parent)
    report = analyze_storage(db_path)
    assert report["issue_count"] > 0
    assert report["compaction"]["status"] == "blocked"
    assert report["reclaimable_bytes"] == 0
    assert backfill_storage(db_path)["completed"] == 0
    assert artifact_storage_summary(db_path)["observation_count"] == 1


@pytest.mark.parametrize("registered", [True, False])
def test_upload_backfill_preserves_identity_and_provenance(tmp_path, registered):
    path = manual_upload(tmp_path, registered)
    db_path = tmp_path / "analyzer.db"
    before = get_artifact(db_path, hashlib.sha256(path.read_bytes()).hexdigest()) if registered else None
    assert backfill_storage(db_path)["issue_count"] == 0
    with sqlite3.connect(db_path) as db:
        db.execute("DELETE FROM artifact_backfill")
    assert backfill_storage(db_path)["issue_count"] == 0
    artifact = get_artifact(db_path, hashlib.sha256(path.read_bytes()).hexdigest())
    assert len(artifact["observations"]) == 1
    obs = artifact["observations"][0]
    assert (obs["source_kind"], obs["original_filename"], obs["actor"], obs["observed_at"]) == (
        "device_config_upload", "router config.txt", "alice", "2026-09-20T10:00:00+00:00")
    if registered:
        assert artifact["observations"] == before["observations"]


def test_traversal_import_does_not_copy_outside_storage(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    outside = tmp_path / "outside.xml"
    outside.write_bytes(b"outside")
    db_path = root / "analyzer.db"
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE imports (sha256 TEXT, filename TEXT, stored_path TEXT, imported_at TEXT)")
        db.execute("INSERT INTO imports VALUES (?, ?, ?, ?)", (hashlib.sha256(b"outside").hexdigest(),
            "outside.xml", str(root / ".." / "outside.xml"), "2026-09-20"))
    assert analyze_storage(db_path)["issue_count"] > 0
    assert backfill_storage(db_path)["completed"] == 0
    assert not (root / "artifacts").exists()


def test_timed_out_scan_is_finalized(tmp_path):
    collection(tmp_path, "timeout", status="timed_out", folder="scan-runs")
    result = backfill_storage(tmp_path / "analyzer.db")
    assert result["completed"] == 1
    assert result["active_collections_skipped"] == 0


def test_import_existing_observation_not_duplicated(tmp_path):
    db_path = tmp_path / "analyzer.db"
    record = register_artifact_bytes(db_path=db_path, content=b"xml", source_kind="nmap_import",
        source_ref="upload:original", original_filename="original name.xml", actor="alice", observed_at="2026-09-20")
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE imports (sha256 TEXT, filename TEXT, stored_path TEXT, imported_at TEXT)")
        db.execute("INSERT INTO imports VALUES (?, ?, ?, ?)", (record["sha256"], "original-name.xml",
            record["canonical_path"], "2026-09-20"))
    assert backfill_storage(db_path)["issue_count"] == 0
    assert artifact_storage_summary(db_path)["observation_count"] == 1


def test_checkpoint_does_not_hide_missing_observation(tmp_path):
    manual_upload(tmp_path)
    db_path = tmp_path / "analyzer.db"
    backfill_storage(db_path)
    with sqlite3.connect(db_path) as db:
        db.execute("DELETE FROM artifact_observations")
    assert backfill_storage(db_path)["completed"] == 1
    assert artifact_storage_summary(db_path)["observation_count"] == 1


def test_checkpoint_does_not_hide_changed_expected_hash(tmp_path):
    path = manual_upload(tmp_path)
    db_path = tmp_path / "analyzer.db"
    backfill_storage(db_path)
    manifest_path = path.parent / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["artifact_sha256"] = "f" * 64
    manifest_path.write_text(json.dumps(manifest))
    assert backfill_storage(db_path)["issue_count"] > 0
    assert analyze_storage(db_path)["compaction"]["status"] == "blocked"


@pytest.mark.parametrize("role,expected", [(None, 401), ("viewer", 403), ("analyst", 403), ("admin", 200)])
def test_storage_routes_require_administrator(tmp_path, monkeypatch, role, expected):
    import app.main as main
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "analyzer.db")
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(main, "session_identity", lambda *args: {"username": "test", "role": role} if role else None)
    client = TestClient(main.app)
    assert client.get("/api/system/storage").status_code == expected
    assert client.get("/api/system/runtime-health").status_code == expected
    assert client.get("/api/system/analysis-status").status_code == expected
    assert client.get("/api/system/analysis-versions").status_code == expected
    assert client.get("/api/system/analysis-jobs").status_code == expected
    assert client.get("/api/system/ingestion-status").status_code == expected
    if role != "admin":
        assert client.get("/api/system/analysis-status/missing/inputs").status_code == expected
        assert client.get(
            "/api/system/analysis-status/missing/inputs/nmap_xml/source-records"
        ).status_code == expected
        assert client.get(
            "/api/system/analysis-status/missing/inputs/nmap_xml/saved-calculations"
        ).status_code == expected
        assert client.get(
            "/api/system/analysis-versions/bad/results?representative_result_id=result"
        ).status_code == expected
        assert client.post("/api/system/storage/backfill").status_code == expected
        assert client.post(
            "/api/system/storage/compact",
            json={
                "plan_id": "a" * 64,
                "confirmation": "REMOVE VERIFIED DUPLICATE COPIES",
            },
        ).status_code == expected
    else:
        assert client.get("/settings/system-health").status_code == 200
        assert client.get("/api/system/analysis-status?limit=101").status_code == 422
        assert client.get("/api/system/analysis-versions?limit=101").status_code == 422
        assert client.get("/api/system/analysis-jobs?limit=101").status_code == 422
        assert client.get("/api/system/ingestion-status?limit=101").status_code == 422
        assert client.get(
            "/api/system/analysis-versions/bad/results?representative_result_id=result"
        ).status_code == 400
        assert client.get("/api/system/analysis-status/missing/inputs").status_code == 404
        assert client.get(
            "/api/system/analysis-status/missing/inputs/nmap_xml/source-records?limit=101"
        ).status_code == 422
        assert client.get(
            "/api/system/analysis-status/missing/inputs/nmap_xml/saved-calculations?limit=101"
        ).status_code == 422
        assert client.post("/api/system/storage/delete").status_code == 400
        assert client.post(
            "/api/system/storage/compact",
            json={"plan_id": "a" * 64, "confirmation": "wrong phrase"},
        ).status_code == 400
        assert client.post("/api/system/storage/dry-run", headers={"Origin": "https://unrelated.example"}).status_code == 403


@pytest.mark.parametrize("role,expected", [("viewer", 403), ("analyst", 202), ("admin", 202)])
def test_saved_analysis_mutation_roles_origin_and_server_actor(
    tmp_path, monkeypatch, role, expected,
):
    import app.main as main

    calls = []
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "analyzer.db")
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(
        main, "session_identity",
        lambda *args: {"username": "alice", "display_name": "Alice", "role": role},
    )
    monkeypatch.setattr(
        main, "enqueue_nmap_base_job",
        lambda db, run_id, **kwargs: calls.append(("initial", run_id, kwargs)) or {"job_id": "job"},
    )
    monkeypatch.setattr(
        main, "retry_derived_job",
        lambda db, job_id, **kwargs: calls.append(("retry", job_id, kwargs)) or {"job_id": job_id},
    )
    client = TestClient(main.app)
    body = {"request_token": "browser-request"}
    initial = client.post("/api/scan-runs/" + "a" * 32 + "/analysis-jobs", json=body)
    retry = client.post("/api/system/analysis-jobs/job/retry", json=body)
    assert initial.status_code == expected
    assert retry.status_code == expected
    if expected == 202:
        assert [call[2]["requested_by"] for call in calls] == ["alice", "alice"]
        blocked = client.post(
            "/api/scan-runs/" + "a" * 32 + "/analysis-jobs",
            json=body, headers={"Origin": "https://outside.example"},
        )
        assert blocked.status_code == 403
