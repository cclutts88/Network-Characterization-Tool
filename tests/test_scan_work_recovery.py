from __future__ import annotations

import hashlib
import json
from pathlib import Path
import threading
import uuid

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app import poc
from app.database import connect_database
from app.arkime_connector import create_pull_profile, init_arkime_connector_storage
from app.device_contact_work import (
    claim_device_contact_run,
    create_device_contact_run,
    init_device_contact_work_storage,
)
from app.derived_jobs import init_derived_job_storage
from app.device_vlan_observations import init_device_vlan_observation_storage
from app.network_scopes import create_network_scope, init_network_scope_storage
from app.scan_work_recovery import (
    PAUSE_CONTRACT,
    ScanWorkRecoveryError,
    apply_scan_work_recovery,
    device_contact_paused,
    diagnose_scan_work,
    local_processing_paused,
    pause_for_diagnosis,
    passive_contact_paused,
    recovery_pause,
    scan_contact_paused,
    storage_maintenance_paused,
    write_recovery_pause,
)
from app.schema_compatibility import begin_schema_migration, complete_schema_migration
from app.storage_health import _init_compaction_journal
from app.work_coordination import (
    acquire_work_lease,
    init_work_coordination_storage,
    work_lease_status,
)


def ready_database(
    tmp_path: Path, *, include_compaction: bool = False
) -> tuple[Path, Path]:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    db_path = data_dir / "analyzer.db"
    attempt = begin_schema_migration(db_path)
    poc._POC_STORAGE_READY.clear()
    poc.init_poc_storage(db_path)
    init_work_coordination_storage(db_path)
    init_device_vlan_observation_storage(db_path)
    if include_compaction:
        _init_compaction_journal(db_path)
    complete_schema_migration(db_path, attempt)
    return data_dir, db_path


def ready_full_database(tmp_path: Path) -> tuple[Path, Path]:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    db_path = data_dir / "analyzer.db"
    attempt = begin_schema_migration(db_path)
    poc._POC_STORAGE_READY.clear()
    poc.init_poc_storage(db_path)
    init_work_coordination_storage(db_path)
    init_network_scope_storage(db_path)
    init_device_vlan_observation_storage(db_path)
    init_arkime_connector_storage(db_path)
    init_device_contact_work_storage(db_path)
    init_derived_job_storage(db_path)
    complete_schema_migration(db_path, attempt)
    return data_dir, db_path


def add_run(
    db_path: Path,
    run_id: str,
    status: str,
    *,
    started: bool = False,
    execution_claim: bool = False,
    scheduled: bool = False,
) -> None:
    manifest = {
        "run_id": run_id,
        "created_at": f"2026-10-23T00:00:0{run_id[-1]}Z",
        "status": status,
        "operator": "analyst.one",
        "targets": ["192.0.2.0/29"],
        "profile": "Common ports",
        "scheduled": scheduled,
    }
    if started:
        manifest["started_at"] = "2026-10-23T00:01:00Z"
        manifest["progress"] = {"phase": "tcp"}
    if execution_claim:
        manifest["execution_claim"] = {"owner": "old-worker"}
    with connect_database(db_path) as db:
        db.execute(
            """INSERT INTO scan_runs(
                   run_id,created_at,status,operator_name,reason,originating_host,
                   interface_name,profile,manifest_json
               ) VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                run_id,
                manifest["created_at"],
                status,
                "analyst.one",
                "authorized test",
                "nct-test",
                "eth0",
                "Common ports",
                json.dumps(manifest, sort_keys=True),
            ),
        )


def test_clean_saved_state_is_safe_and_requires_no_reset(tmp_path: Path) -> None:
    _, db_path = ready_database(tmp_path)
    plan = diagnose_scan_work(db_path)
    assert plan["safe_to_apply"] is True
    assert plan["blockers"] == []
    assert plan["affected_count"] == 0
    assert plan["automatic_contact_after_recovery"] is False


def test_recovery_reconciles_arkime_device_and_local_processing_together(
    tmp_path: Path,
) -> None:
    data_dir, db_path = ready_full_database(tmp_path)
    scope = create_network_scope(
        db_path, label="Recovery scope", description="test", created_by="admin",
        reason="test setup",
    )
    profile = create_pull_profile(db_path, {
        "name": "Recovery pull", "scope_id": scope["scope_id"],
        "operator_sensor": "sensor", "query_expression": "vlan == 10",
        "bounding_mode": "both", "cadence_minutes": 60,
        "lookback_minutes": 60, "overlap_minutes": 5,
        "collection_delay_seconds": 60, "enabled": False,
    }, actor="admin")
    pull_id = uuid.uuid4().hex
    now = "2026-10-23T02:00:00Z"
    with connect_database(db_path) as db:
        version = db.execute(
            """SELECT version,scope_id,scope_label,scope_version,operator_sensor,
                      query_expression,bounding_mode
                 FROM arkime_pull_profile_versions WHERE profile_id=?""",
            (profile["profile_id"],),
        ).fetchone()
        db.execute(
            """INSERT INTO arkime_pull_runs VALUES(
               ?,?,?,'manual',NULL,'running',?,?,?,?,?,?,?,?,'connector','dataset',
               'nct-arkime-pull-v1','arkime-session-v1',0,?,'admin',?,?,NULL,'claim',0,NULL,NULL)""",
            (
                pull_id, profile["profile_id"], version[0], version[1], version[2],
                version[3], version[4], version[5], version[6], now,
                "2026-10-23T03:00:00Z", json.dumps({"date": "-1"}), now, now,
            ),
        )

    device_run = create_device_contact_run(
        db_path, operation_kind="configuration-pull", subject_key="router-1",
        request={"host": "192.0.2.1", "protocol": "ssh"}, created_by="admin",
    )
    claim_device_contact_run(db_path, device_run, owner_id="old-device-worker")

    job_id, attempt_id, claim_token = uuid.uuid4().hex, uuid.uuid4().hex, uuid.uuid4().hex
    with connect_database(db_path) as db:
        db.execute(
            """INSERT INTO pipeline_jobs(
               job_id,job_key,job_type,source_observation_id,source_status,source_sha256,
               source_size_bytes,source_kind,source_ref,definition_json,requested_by,requested_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                job_id, f"recovery-{job_id}", "test-local", f"observation-{job_id}",
                "complete", "b" * 64, 1, "test", f"source-{job_id}", "{}", "admin", now,
            ),
        )
        db.execute(
            "INSERT INTO pipeline_job_requests VALUES(?,?,'initial','admin',?)",
            (f"request-{job_id}", job_id, now),
        )
        db.execute(
            """INSERT INTO pipeline_job_attempts(
               attempt_id,job_id,attempt_number,state,claim_token,lease_owner,lease_epoch,
               lease_expires_at,requested_by,requested_at,started_at)
               VALUES(?,?,1,'running',?,'old-local-worker',1,?,'admin',?,?)""",
            (attempt_id, job_id, claim_token, "2099-10-23T03:00:00Z", now, now),
        )
        db.execute(
            """INSERT INTO work_leases VALUES(
               ?,?,?,?,?,?,'active',?,?,?,NULL,NULL)""",
            (
                f"derived-attempt:{attempt_id}", "derived-analysis", attempt_id, 1,
                claim_token, "old-local-worker", now, now, "2099-10-23T03:00:00Z",
            ),
        )

    plan = diagnose_scan_work(db_path)
    assert plan["safe_to_apply"] is True
    assert plan["affected_count"] == 3
    assert plan["arkime_pulls"][0]["action"] == "interrupt_for_review"
    assert plan["device_contacts"][0]["action"] == "close_precontact"
    assert plan["pipeline_attempts"][0]["action"] == "interrupt_and_requeue"

    receipt = apply_scan_work_recovery(
        db_path, data_dir, expected_plan_digest=plan["plan_digest"], actor="admin",
        backup_path="/backups/full-recovery.tar.gz", backup_sha256="f" * 64,
    )

    with connect_database(db_path, read_only=True) as db:
        assert db.execute(
            "SELECT state FROM arkime_pull_runs WHERE run_id=?", (pull_id,)
        ).fetchone()[0] == "interrupted"
        assert db.execute(
            "SELECT state,contact_phase FROM device_contact_runs WHERE run_id=?",
            (device_run,),
        ).fetchone() == ("failed", "contact_stopped")
        attempts = db.execute(
            "SELECT attempt_number,state,requested_by FROM pipeline_job_attempts WHERE job_id=? ORDER BY attempt_number",
            (job_id,),
        ).fetchall()
        assert attempts == [(1, "interrupted", "admin"), (2, "queued", "system-recovery")]
        active_leases = db.execute(
            "SELECT COUNT(*) FROM work_leases WHERE state='active'"
        ).fetchone()[0]
        assert active_leases == 0
    pause = recovery_pause(data_dir)
    assert pause is not None
    assert all(pause[name] for name in (
        "scan_contact_paused", "passive_contact_paused", "device_contact_paused",
        "local_processing_paused", "storage_maintenance_paused",
    ))
    assert receipt["interrupted_arkime_run_ids"] == [pull_id]
    assert receipt["requeued_pipeline_attempt_ids"] == [attempt_id]
    after = diagnose_scan_work(db_path)
    assert after["safe_to_apply"] is True
    assert after["affected_count"] == 0


def test_device_contact_that_may_have_started_is_held_for_review(tmp_path: Path) -> None:
    data_dir, db_path = ready_full_database(tmp_path)
    run_id = create_device_contact_run(
        db_path, operation_kind="configuration-pull", subject_key="router-review",
        request={"host": "192.0.2.9", "protocol": "ssh"}, created_by="admin",
    )
    claim_device_contact_run(db_path, run_id, owner_id="old-device-worker")
    with connect_database(db_path) as db:
        number = db.execute(
            "SELECT active_attempt_number FROM device_contact_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0]
        db.execute(
            """UPDATE device_contact_runs
                  SET state='contact_active',contact_phase='contact_active'
                WHERE run_id=?""",
            (run_id,),
        )
        db.execute(
            """UPDATE device_contact_attempts
                  SET state='contact_active',contact_phase='contact_active'
                WHERE run_id=? AND attempt_number=?""",
            (run_id, number),
        )

    plan = diagnose_scan_work(db_path)
    assert plan["safe_to_apply"] is True
    assert plan["device_contacts"][0]["action"] == "interrupt_for_review"
    apply_scan_work_recovery(
        db_path, data_dir, expected_plan_digest=plan["plan_digest"], actor="admin",
        backup_path="/backups/device-review.tar.gz", backup_sha256="d" * 64,
    )

    with connect_database(db_path, read_only=True) as db:
        assert db.execute(
            "SELECT state,contact_phase FROM device_contact_runs WHERE run_id=?", (run_id,)
        ).fetchone() == ("needs_attention", "uncertain")
        leases = db.execute(
            """SELECT state,lease_id,owner_id FROM work_leases
                 WHERE lease_key IN (?,?) ORDER BY lease_key""",
            (f"device-contact-run:{run_id}", "device-contact-capacity"),
        ).fetchall()
    assert leases == [
        ("recovery_required", None, None),
        ("recovery_required", None, None),
    ]
    after = diagnose_scan_work(db_path)
    assert after["safe_to_apply"] is True
    assert after["device_contacts"][0]["action"] == "preserve_review"


def test_recovery_preserves_queue_interrupts_uncertain_contact_and_keeps_evidence(
    tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    add_run(db_path, "a" * 31 + "1", "queued")
    add_run(db_path, "a" * 31 + "2", "dispatching", execution_claim=True)
    add_run(db_path, "a" * 31 + "3", "running", started=True)
    add_run(db_path, "a" * 31 + "4", "completed", started=True)
    evidence = data_dir / "scan-runs" / ("a" * 31 + "4") / "scan.xml"
    evidence.parent.mkdir(parents=True)
    evidence.write_bytes(b"<nmaprun><host/></nmaprun>")
    evidence_hash = hashlib.sha256(evidence.read_bytes()).hexdigest()

    plan = diagnose_scan_work(db_path)
    assert plan["safe_to_apply"] is True
    assert [item["action"] for item in plan["scans"]] == [
        "preserve_queue",
        "requeue_precontact",
        "interrupt_for_review",
    ]

    receipt = apply_scan_work_recovery(
        db_path,
        data_dir,
        expected_plan_digest=plan["plan_digest"],
        actor="admin",
        backup_path="/backups/nct-data.tar.gz",
        backup_sha256="b" * 64,
    )
    with connect_database(db_path, read_only=True) as db:
        rows = db.execute(
            "SELECT run_id,status,manifest_json FROM scan_runs ORDER BY rowid"
        ).fetchall()
        audits = db.execute(
            "SELECT run_id,event FROM scan_run_audit ORDER BY event_id"
        ).fetchall()
    assert [row[1] for row in rows] == [
        "queued", "queued", "interrupted", "completed"
    ]
    assert json.loads(rows[2][2])["recovery_required"] is True
    assert audits == [
        ("a" * 31 + "2", "recovery_requeued_precontact"),
        ("a" * 31 + "3", "recovery_interrupted"),
        (f"recovery:{receipt['recovery_id']}", "scan_work_recovery_receipt"),
    ]
    assert evidence.is_file()
    assert hashlib.sha256(evidence.read_bytes()).hexdigest() == evidence_hash
    assert receipt["completed_evidence_action"] == "preserved"
    assert receipt["preserved_queue_run_ids"] == [
        "a" * 31 + "1", "a" * 31 + "2"
    ]
    assert recovery_pause(data_dir)["state"] == "review_required"


def test_changed_plan_and_repeated_apply_fail_closed(tmp_path: Path) -> None:
    data_dir, db_path = ready_database(tmp_path)
    run_id = "c" * 32
    add_run(db_path, run_id, "dispatching", execution_claim=True)
    first = diagnose_scan_work(db_path)
    with connect_database(db_path) as db:
        manifest = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0])
        manifest["started_at"] = "2026-10-23T00:02:00Z"
        db.execute(
            "UPDATE scan_runs SET manifest_json=? WHERE run_id=?",
            (json.dumps(manifest, sort_keys=True), run_id),
        )
    with pytest.raises(ScanWorkRecoveryError, match="plan changed"):
        apply_scan_work_recovery(
            db_path,
            data_dir,
            expected_plan_digest=first["plan_digest"],
            actor="admin",
            backup_path="/backups/first.tar.gz",
            backup_sha256="d" * 64,
        )

    current = diagnose_scan_work(db_path)
    apply_scan_work_recovery(
        db_path,
        data_dir,
        expected_plan_digest=current["plan_digest"],
        actor="admin",
        backup_path="/backups/current.tar.gz",
        backup_sha256="e" * 64,
    )
    with pytest.raises(ScanWorkRecoveryError, match="plan changed"):
        apply_scan_work_recovery(
            db_path,
            data_dir,
            expected_plan_digest=current["plan_digest"],
            actor="admin",
            backup_path="/backups/current.tar.gz",
            backup_sha256="e" * 64,
        )


def test_schema_drift_and_unresolved_compaction_refuse_recovery(tmp_path: Path) -> None:
    _, db_path = ready_database(tmp_path)
    with connect_database(db_path) as db:
        db.execute("CREATE TABLE unfamiliar_state(value TEXT)")
    drifted = diagnose_scan_work(db_path)
    assert drifted["safe_to_apply"] is False
    assert "fingerprint" in " ".join(drifted["blockers"]).lower()

    _, compaction_db = ready_database(tmp_path / "compaction", include_compaction=True)
    with connect_database(compaction_db) as db:
        db.execute(
            """INSERT INTO artifact_compaction_journal(
                   compaction_id,item_id,source_path,canonical_path,recovery_path,
                   sha256,size_bytes,source_fingerprint_json,
                   canonical_fingerprint_json,state,detail,updated_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                "active-compaction", "item-1", "/data/source", "/data/canonical",
                "/data/recovery", "a" * 64, 1, "{}", "{}", "preparing", None,
                "2026-10-23T00:00:00Z",
            ),
        )
    blocked = diagnose_scan_work(compaction_db)
    assert blocked["safe_to_apply"] is False
    assert "compaction" in " ".join(blocked["blockers"]).lower()


def test_schedule_contact_is_held_without_reopening_completed_chunk(tmp_path: Path) -> None:
    data_dir, db_path = ready_database(tmp_path)
    schedule_id = "schedule-recovery-test"
    occurrence_id = "1" * 32
    digest = "2" * 64
    now = "2026-10-23T00:00:00Z"
    with connect_database(db_path) as db:
        profile_id, profile_version = db.execute(
            "SELECT profile_id,version FROM scan_profiles ORDER BY built_in DESC LIMIT 1"
        ).fetchone()
        db.execute(
            "INSERT INTO scan_schedules VALUES(?,?,?,?,?,?,?)",
            (
                schedule_id, "Recovery schedule", now, "admin", profile_id,
                profile_version, json.dumps({"enabled": True}),
            ),
        )
        db.execute(
            "INSERT INTO scan_schedule_definitions VALUES(?,?,?,?,?,?)",
            (schedule_id, 1, digest, "{}", now, "admin"),
        )
        db.execute(
            """INSERT INTO scan_schedule_occurrences(
                   occurrence_id,schedule_id,definition_version,definition_digest,
                   due_at,trigger_kind,trigger_key,actor,state,frozen_json,
                   frozen_digest,created_at,started_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                occurrence_id, schedule_id, 1, digest, now, "scheduled", "daily",
                "scheduler", "active", "{}", digest, now, now,
            ),
        )
        db.execute(
            """INSERT INTO scan_schedule_chunks(
                   occurrence_id,chunk_number,targets_json,targets_digest,target_count,
                   state,contact_phase,attempt_count,created_at,completed_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, 1, '["192.0.2.1"]', digest, 1, "complete", "complete", 1, now, now),
        )
        db.execute(
            """INSERT INTO scan_schedule_chunks(
                   occurrence_id,chunk_number,targets_json,targets_digest,target_count,
                   state,contact_phase,attempt_count,created_at,started_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, 2, '["192.0.2.2"]', digest, 1, "active", "contact_active", 1, now, now),
        )
        db.execute(
            """INSERT INTO scan_schedule_chunks(
                   occurrence_id,chunk_number,targets_json,targets_digest,target_count,
                   state,contact_phase,attempt_count,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, 3, '["192.0.2.3"]', digest, 1, "waiting", "not_started", 0, now),
        )
    plan = diagnose_scan_work(db_path)
    assert plan["safe_to_apply"] is True
    assert [item["action"] for item in plan["schedule_chunks"]] == [
        "hold_for_review", "hold_for_review"
    ]
    apply_scan_work_recovery(
        db_path,
        data_dir,
        expected_plan_digest=plan["plan_digest"],
        actor="admin",
        backup_path="/backups/schedules.tar.gz",
        backup_sha256="9" * 64,
    )
    with connect_database(db_path, read_only=True) as db:
        chunks = db.execute(
            "SELECT chunk_number,state,contact_phase FROM scan_schedule_chunks ORDER BY chunk_number"
        ).fetchall()
        occurrence = db.execute(
            "SELECT state FROM scan_schedule_occurrences WHERE occurrence_id=?",
            (occurrence_id,),
        ).fetchone()[0]
        enabled = json.loads(db.execute(
            "SELECT definition_json FROM scan_schedules WHERE schedule_id=?",
            (schedule_id,),
        ).fetchone()[0])["enabled"]
    assert chunks == [
        (1, "complete", "complete"),
        (2, "needs_attention", "uncertain"),
        (3, "needs_attention", "not_started"),
    ]
    assert occurrence == "needs_attention"
    assert enabled == 0


def test_live_scheduled_chunk_lease_is_not_reported_as_unsupported(tmp_path: Path) -> None:
    _, db_path = ready_database(tmp_path)
    schedule_id = "schedule-live-lease-test"
    occurrence_id = "3" * 32
    digest = "4" * 64
    now = "2026-10-23T00:00:00Z"
    lease_key = f"schedule-chunk:{occurrence_id}:1"
    run_id = "5" * 32
    add_run(db_path, run_id, "awaiting_fallback_approval", started=True, scheduled=True)
    with connect_database(db_path) as db:
        manifest = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0])
        manifest["work_claim"] = {
            "lease_key": lease_key, "lease_id": "live-lease",
            "lease_owner": "live-worker", "lease_epoch": 1,
        }
        db.execute(
            "UPDATE scan_runs SET manifest_json=? WHERE run_id=?",
            (json.dumps(manifest, sort_keys=True), run_id),
        )
        profile_id, profile_version = db.execute(
            "SELECT profile_id,version FROM scan_profiles ORDER BY built_in DESC LIMIT 1"
        ).fetchone()
        db.execute(
            "INSERT INTO scan_schedules VALUES(?,?,?,?,?,?,?)",
            (schedule_id, "Live schedule", now, "admin", profile_id, profile_version, '{}'),
        )
        db.execute(
            "INSERT INTO scan_schedule_definitions VALUES(?,?,?,?,?,?)",
            (schedule_id, 1, digest, '{}', now, "admin"),
        )
        db.execute(
            """INSERT INTO scan_schedule_occurrences(
                   occurrence_id,schedule_id,definition_version,definition_digest,due_at,
                   trigger_kind,trigger_key,actor,state,frozen_json,frozen_digest,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, schedule_id, 1, digest, now, "scheduled", "daily", "scheduler",
             "active", '{}', digest, now),
        )
        db.execute(
            """INSERT INTO scan_schedule_chunks(
                   occurrence_id,chunk_number,targets_json,targets_digest,target_count,
                   state,contact_phase,attempt_count,last_fencing_epoch,scan_run_id,
                   created_at,started_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, 1, '["192.0.2.1"]', digest, 1, "active", "contact_active",
             1, 1, run_id, now, now),
        )
        db.execute(
            """INSERT INTO work_leases VALUES(
                   ?,?,?,?,?,?,'active',?,?,?,NULL,NULL)""",
            (lease_key, "scheduled_scan_chunk", f"{occurrence_id}:1", 1,
             "live-lease", "live-worker", now, now, "2099-10-23T03:00:00Z"),
        )

    plan = diagnose_scan_work(db_path)

    assert not any("Unsupported active work lease" in item for item in plan["blockers"])
    assert plan["safe_to_apply"] is True
    assert plan["schedule_chunks"][0]["action"] == "hold_for_review"


@pytest.mark.parametrize(
    ("lease_work_id", "lease_epoch", "claim_lease_id"),
    [
        ("unrelated:1", 1, "live-lease"),
        (None, 999, "live-lease"),
        (None, 1, "different-lease"),
    ],
)
def test_mismatched_live_scheduled_chunk_lease_blocks_recovery(
    tmp_path: Path, lease_work_id: str | None, lease_epoch: int,
    claim_lease_id: str,
) -> None:
    _, db_path = ready_database(tmp_path)
    occurrence_id = "6" * 32
    run_id = "7" * 32
    lease_key = f"schedule-chunk:{occurrence_id}:1"
    now = "2026-10-23T00:00:00Z"
    add_run(db_path, run_id, "awaiting_fallback_approval", started=True, scheduled=True)
    with connect_database(db_path) as db:
        manifest = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0])
        manifest["work_claim"] = {
            "lease_key": lease_key, "lease_id": claim_lease_id,
            "lease_owner": "live-worker", "lease_epoch": 1,
        }
        db.execute(
            "UPDATE scan_runs SET manifest_json=? WHERE run_id=?",
            (json.dumps(manifest, sort_keys=True), run_id),
        )
        profile_id, profile_version = db.execute(
            "SELECT profile_id,version FROM scan_profiles ORDER BY built_in DESC LIMIT 1"
        ).fetchone()
        schedule_id = "schedule-mismatch-test"
        db.execute(
            "INSERT INTO scan_schedules VALUES(?,?,?,?,?,?,?)",
            (schedule_id, "Mismatch schedule", now, "admin", profile_id,
             profile_version, '{}'),
        )
        db.execute(
            "INSERT INTO scan_schedule_definitions VALUES(?,?,?,?,?,?)",
            (schedule_id, 1, "8" * 64, '{}', now, "admin"),
        )
        db.execute(
            """INSERT INTO scan_schedule_occurrences(
                   occurrence_id,schedule_id,definition_version,definition_digest,due_at,
                   trigger_kind,trigger_key,actor,state,frozen_json,frozen_digest,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, schedule_id, 1, "8" * 64, now, "scheduled", "daily",
             "scheduler", "active", '{}', "8" * 64, now),
        )
        db.execute(
            """INSERT INTO scan_schedule_chunks(
                   occurrence_id,chunk_number,targets_json,targets_digest,target_count,
                   state,contact_phase,attempt_count,last_fencing_epoch,scan_run_id,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, 1, '["192.0.2.1"]', "8" * 64, 1, "active",
             "contact_active", 1, 1, run_id, now),
        )
        db.execute(
            """INSERT INTO work_leases VALUES(
                   ?,?,?,?,?,?,'active',?,?,?,NULL,NULL)""",
            (lease_key, "scheduled_scan_chunk", lease_work_id or f"{occurrence_id}:1",
             lease_epoch, "live-lease", "live-worker", now, now,
             "2099-10-23T03:00:00Z"),
        )

    plan = diagnose_scan_work(db_path)

    assert plan["safe_to_apply"] is False
    assert "does not match its saved chunk and scan ownership" in " ".join(plan["blockers"])


def test_durable_pause_prevents_queued_scan_dispatch(tmp_path: Path) -> None:
    data_dir, db_path = ready_database(tmp_path)
    add_run(db_path, "f" * 32, "queued")
    plan = diagnose_scan_work(db_path)
    pause_for_diagnosis(data_dir, plan, "test pause")
    assert poc.dispatch_next_queued_run(db_path=db_path, data_dir=data_dir) is None
    with connect_database(db_path, read_only=True) as db:
        assert db.execute(
            "SELECT status FROM scan_runs WHERE run_id=?", ("f" * 32,)
        ).fetchone()[0] == "queued"


def test_durable_pause_blocks_every_automatic_work_family(
    monkeypatch, tmp_path: Path,
) -> None:
    from app import arkime_connector, derived_jobs, device_configs, storage_health
    from app.device_contact_work import DeviceContactConflict

    data_dir, db_path = ready_full_database(tmp_path)
    plan = diagnose_scan_work(db_path)
    write_recovery_pause(data_dir, {
        "contract": PAUSE_CONTRACT,
        "state": "review_required",
        "recorded_at": "2026-10-23T00:00:00Z",
        "reason": "test all gates",
        "plan_digest": plan["plan_digest"],
        "scan_contact_paused": True,
        "passive_contact_paused": True,
        "device_contact_paused": True,
        "local_processing_paused": True,
        "storage_maintenance_paused": True,
        "affected_count": 0,
        "blockers": [],
    })
    monkeypatch.setattr(
        derived_jobs, "init_pipeline_intake_storage",
        lambda _path: (_ for _ in ()).throw(AssertionError("worker crossed recovery gate")),
    )

    assert arkime_connector.start_arkime_pull_worker(db_path) is False
    assert derived_jobs.start_derived_job_worker(db_path, data_dir) is None
    with pytest.raises(DeviceContactConflict, match="paused"):
        device_configs.acquire_device_contact_fence(
            uuid.uuid4().hex,
            operation_kind="configuration-pull",
            subject_key="router-paused",
            request={"host": "192.0.2.20"},
            created_by="admin",
            db_path=db_path,
        )
    with pytest.raises(ValueError, match="paused"):
        storage_health.start_storage_job(db_path, "dry-run")


def test_read_only_status_is_available_to_queue_viewers(monkeypatch, tmp_path: Path) -> None:
    from app import main

    data_dir, db_path = ready_database(tmp_path)
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": []})
    request.state.analyst = {"username": "viewer.one", "role": "viewer"}

    result = main.scan_work_recovery_status(request)

    assert result["pause"] is None
    assert result["plan"]["safe_to_apply"] is True
    assert result["plan"]["affected_count"] == 0


def test_emergency_stop_clear_cancels_waiting_scans_and_releases_capacity(
    tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    run_id = "a" * 32
    add_run(db_path, run_id, "queued")
    acquire_work_lease(
        db_path,
        lease_key=poc.SCAN_CAPACITY_LEASE_KEY,
        work_kind="scan_execution",
        work_id="b" * 32,
        owner_id="former-worker",
        lease_seconds=30,
        expired_policy="recovery_required",
    )

    result = poc.emergency_stop_and_clear_scan_queue(
        actor="admin", db_path=db_path, data_dir=data_dir
    )

    assert result["stopped"] is True
    assert result["cancelled_run_ids"] == [run_id]
    assert result["scanner_capacity_released"] is True
    assert poc.get_scan_run_plan(run_id, db_path)["status"] == "cancelled"
    assert work_lease_status(db_path, poc.SCAN_CAPACITY_LEASE_KEY)["state"] == "released"
    with connect_database(db_path) as db:
        audit = db.execute(
            "SELECT event,actor FROM scan_run_audit WHERE run_id=? ORDER BY rowid DESC LIMIT 1",
            (run_id,),
        ).fetchone()
    assert audit == ("emergency_cancelled", "admin")


def test_emergency_clears_process_only_owner_and_allows_fresh_dispatch(
    monkeypatch, tmp_path: Path,
) -> None:
    class LeftoverCapture:
        pid = 999998

        def __init__(self) -> None:
            self.stopped = False

        def poll(self):
            return -15 if self.stopped else None

        def terminate(self):
            self.stopped = True

        def kill(self):
            self.stopped = True

        def wait(self, timeout=None):
            self.stopped = True
            return -15

    class FreshWorker:
        def __init__(self) -> None:
            self.started = False

        def start(self) -> None:
            self.started = True

        def is_alive(self) -> bool:
            return self.started

    data_dir, db_path = ready_database(tmp_path)
    orphan_id = "orphan-capture-owner"
    leftover = LeftoverCapture()
    with poc.ACTIVE_RUNS_LOCK:
        poc.ACTIVE_RUNS.clear()
        poc.ACTIVE_RUN_THREADS.clear()
        poc.ACTIVE_RUNS[orphan_id] = poc.RunControl(capture_process=leftover)
    workers: list[FreshWorker] = []

    def new_worker(*_args, **_kwargs):
        worker = FreshWorker()
        workers.append(worker)
        return worker

    try:
        result = poc.emergency_stop_and_clear_scan_queue(
            actor="admin", db_path=db_path, data_dir=data_dir
        )
        assert result["stopped"] is True
        assert leftover.stopped is True
        with poc.ACTIVE_RUNS_LOCK:
            assert orphan_id not in poc.ACTIVE_RUNS

        fresh_id = "f" * 32
        add_run(db_path, fresh_id, "queued")
        monkeypatch.setattr(poc, "_new_scan_worker_thread", new_worker)
        dispatched = poc.dispatch_next_queued_run(
            db_path=db_path, data_dir=data_dir
        )

        assert dispatched is not None and dispatched["run_id"] == fresh_id
        assert workers and workers[0].started is True
        assert poc.get_scan_run_plan(fresh_id, db_path)["status"] == "dispatching"
    finally:
        with poc.ACTIVE_RUNS_LOCK:
            poc.ACTIVE_RUNS.clear()
            poc.ACTIVE_RUN_THREADS.clear()
        poc.resume_scan_workers()


def test_emergency_stop_blocks_concurrent_scan_admission_until_resume(
    monkeypatch, tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    stop_entered = threading.Event()
    allow_stop = threading.Event()
    results: list[dict] = []
    errors: list[BaseException] = []

    def blocked_stop(timeout: float) -> bool:
        stop_entered.set()
        assert allow_stop.wait(timeout=max(2.0, timeout))
        return True

    def run_emergency() -> None:
        try:
            results.append(poc.emergency_stop_and_clear_scan_queue(
                actor="admin", db_path=db_path, data_dir=data_dir
            ))
        except BaseException as exc:
            errors.append(exc)

    monkeypatch.setattr(poc, "stop_scan_workers", blocked_stop)
    monkeypatch.setattr(poc, "stop_schedule_batch_workers", lambda timeout: True)
    worker = threading.Thread(target=run_emergency)
    worker.start()
    try:
        assert stop_entered.wait(1)
        assert poc._SCAN_ADMISSION_BLOCKED.is_set()
        request = poc.ScanRunRequest(
            operator="analyst",
            created_by="analyst",
            executed_by="analyst",
            name="Concurrent emergency admission",
            reason="Prove Emergency Stop excludes new durable work",
            originating_host="nct-test",
            interface="eth0",
            profile="standard",
            targets=["192.0.2.1"],
            capture=True,
        )
        with pytest.raises(poc.ScanAdmissionBlocked, match="Nothing was queued"):
            poc.prepare_scan_run(request, db_path=db_path, interfaces={"eth0"})
        with connect_database(db_path) as db:
            assert db.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM scan_run_audit").fetchone()[0] == 0
    finally:
        allow_stop.set()
        worker.join(timeout=2)

    assert not worker.is_alive()
    assert errors == []
    assert results[0]["stopped"] is True
    assert not poc._SCAN_ADMISSION_BLOCKED.is_set()
    accepted = poc.prepare_scan_run(request, db_path=db_path, interfaces={"eth0"})
    assert accepted["status"] == "queued"


def test_emergency_waits_for_earlier_admission_then_cancels_that_run(
    monkeypatch, tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    admission_entered = threading.Event()
    allow_admission = threading.Event()
    submit_results: list[dict] = []
    emergency_results: list[dict] = []
    errors: list[BaseException] = []
    original_insert = poc._insert_reviewed_scan_run_on_connection

    def blocked_insert(*args, **kwargs):
        admission_entered.set()
        assert allow_admission.wait(2)
        return original_insert(*args, **kwargs)

    request = poc.ScanRunRequest(
        operator="analyst",
        created_by="analyst",
        executed_by="analyst",
        name="Admission before emergency",
        reason="Prove earlier durable admission is included in Emergency Stop",
        originating_host="nct-test",
        interface="eth0",
        profile="standard",
        targets=["192.0.2.2"],
        capture=True,
    )

    def submit() -> None:
        try:
            submit_results.append(poc.prepare_scan_run(
                request, db_path=db_path, interfaces={"eth0"}
            ))
        except BaseException as exc:
            errors.append(exc)

    def emergency() -> None:
        try:
            emergency_results.append(poc.emergency_stop_and_clear_scan_queue(
                actor="admin", db_path=db_path, data_dir=data_dir
            ))
        except BaseException as exc:
            errors.append(exc)

    monkeypatch.setattr(poc, "_insert_reviewed_scan_run_on_connection", blocked_insert)
    submit_thread = threading.Thread(target=submit)
    submit_thread.start()
    assert admission_entered.wait(1)
    emergency_thread = threading.Thread(target=emergency)
    emergency_thread.start()
    emergency_thread.join(timeout=0.05)
    assert emergency_thread.is_alive()
    allow_admission.set()
    submit_thread.join(timeout=2)
    emergency_thread.join(timeout=2)

    assert not submit_thread.is_alive()
    assert not emergency_thread.is_alive()
    assert errors == []
    run_id = submit_results[0]["run_id"]
    assert emergency_results[0]["cancelled_run_ids"] == [run_id]
    assert poc.get_scan_run_plan(run_id, db_path)["status"] == "cancelled"
    assert not poc._SCAN_ADMISSION_BLOCKED.is_set()


def test_emergency_stop_clear_counts_active_worker_cancellation_and_waiting_run(
    monkeypatch, tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    active_id = "1" * 32
    waiting_id = "2" * 32
    add_run(db_path, active_id, "running", started=True)
    add_run(db_path, waiting_id, "queued")

    def stop_active_worker(timeout: float) -> bool:
        with connect_database(db_path) as db:
            manifest = json.loads(db.execute(
                "SELECT manifest_json FROM scan_runs WHERE run_id=?", (active_id,)
            ).fetchone()[0])
            manifest.update({"status": "cancelled", "execution_note": "Scan cancelled"})
            db.execute(
                "UPDATE scan_runs SET status='cancelled', manifest_json=? WHERE run_id=?",
                (json.dumps(manifest, sort_keys=True), active_id),
            )
        return True

    monkeypatch.setattr(poc, "stop_scan_workers", stop_active_worker)
    monkeypatch.setattr(poc, "stop_schedule_batch_workers", lambda timeout: True)

    result = poc.emergency_stop_and_clear_scan_queue(
        actor="admin", db_path=db_path, data_dir=data_dir
    )

    assert result["cancelled_count"] == 2
    assert result["cancelled_run_ids"] == [active_id, waiting_id]
    assert poc.get_scan_run_plan(active_id, db_path)["execution_note"].startswith(
        "Emergency Stop & Clear"
    )
    with connect_database(db_path) as db:
        active_audit = db.execute(
            "SELECT event FROM scan_run_audit WHERE run_id=? ORDER BY rowid DESC LIMIT 1",
            (active_id,),
        ).fetchone()
    assert active_audit == ("emergency_cancelled",)


def test_emergency_stop_clear_releases_only_scan_recovery_pause(
    tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    run_id = "9" * 32
    add_run(db_path, run_id, "queued")
    plan = diagnose_scan_work(db_path)
    pause_for_diagnosis(data_dir, plan, "stale scan owner")

    result = poc.emergency_stop_and_clear_scan_queue(
        actor="admin", db_path=db_path, data_dir=data_dir
    )

    pause = recovery_pause(data_dir)
    assert result["scan_recovery_pause_released"] is True
    assert result["scan_contact_ready"] is True
    assert pause is not None
    assert pause["scan_contact_paused"] is False
    assert pause["passive_contact_paused"] is True
    assert pause["device_contact_paused"] is True
    assert pause["local_processing_paused"] is True
    assert pause["storage_maintenance_paused"] is True
    assert pause["emergency_scan_released_by"] == "admin"


def test_emergency_stop_clear_refuses_to_mutate_if_every_worker_does_not_stop(
    monkeypatch, tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    run_id = "c" * 32
    add_run(db_path, run_id, "queued")
    monkeypatch.setattr(poc, "stop_schedule_batch_workers", lambda timeout: False)
    monkeypatch.setattr(poc, "stop_scan_workers", lambda timeout: True)
    monkeypatch.setattr(
        poc,
        "resume_scan_workers",
        lambda: pytest.fail("Failed shutdown must keep scan admission blocked"),
    )

    try:
        with pytest.raises(RuntimeError, match="did not stop safely"):
            poc.emergency_stop_and_clear_scan_queue(
                actor="admin", db_path=db_path, data_dir=data_dir
            )

        assert poc.get_scan_run_plan(run_id, db_path)["status"] == "queued"
        assert poc._SCAN_ADMISSION_BLOCKED.is_set()
        with pytest.raises(poc.ScanAdmissionBlocked, match="Nothing was queued"):
            with poc.scan_admission_guard():
                pytest.fail("Blocked admission guard must not enter")
    finally:
        with poc._SCAN_ADMISSION_LOCK:
            poc._SCAN_ADMISSION_BLOCKED.clear()


def test_emergency_pause_failure_keeps_workers_and_admission_fail_closed(
    monkeypatch, tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    monkeypatch.setattr(
        poc,
        "emergency_clear_scan_recovery_pause",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            OSError("recovery pause record unavailable")
        ),
    )

    try:
        with pytest.raises(OSError, match="recovery pause record unavailable"):
            poc.emergency_stop_and_clear_scan_queue(
                actor="admin", db_path=db_path, data_dir=data_dir
            )
        assert poc._SCAN_ADMISSION_BLOCKED.is_set()
        assert poc._SCAN_WORKER_SHUTDOWN.is_set()
        assert poc._SCHEDULE_WORKER_SHUTDOWN.is_set()
        with pytest.raises(poc.ScanAdmissionBlocked, match="Nothing was queued"):
            with poc.scan_admission_guard():
                pytest.fail("Failed recovery must keep admission blocked")
    finally:
        poc.resume_scan_workers()


def test_overlapping_emergency_requests_are_serialized_and_failure_stays_blocked(
    monkeypatch, tmp_path: Path,
) -> None:
    data_dir, db_path = ready_database(tmp_path)
    first_pause_entered = threading.Event()
    release_first_pause = threading.Event()
    second_stop_entered = threading.Event()
    release_second_stop = threading.Event()
    stop_calls = 0
    stop_calls_lock = threading.Lock()
    results: list[dict] = []
    errors: list[BaseException] = []
    original_stop = poc.stop_scan_workers
    original_clear = poc.emergency_clear_scan_recovery_pause

    def staged_stop(timeout: float) -> bool:
        nonlocal stop_calls
        with stop_calls_lock:
            stop_calls += 1
            call_number = stop_calls
        stopped = original_stop(timeout=timeout)
        if call_number == 2:
            second_stop_entered.set()
            assert release_second_stop.wait(2)
            return False
        return stopped

    def blocked_first_clear(*args, **kwargs):
        first_pause_entered.set()
        assert release_first_pause.wait(2)
        return original_clear(*args, **kwargs)

    def run_emergency(actor: str) -> None:
        try:
            results.append(poc.emergency_stop_and_clear_scan_queue(
                actor=actor, db_path=db_path, data_dir=data_dir
            ))
        except BaseException as exc:
            errors.append(exc)

    monkeypatch.setattr(poc, "stop_scan_workers", staged_stop)
    monkeypatch.setattr(poc, "emergency_clear_scan_recovery_pause", blocked_first_clear)
    first = threading.Thread(target=run_emergency, args=("admin-one",))
    second = threading.Thread(target=run_emergency, args=("admin-two",))
    first.start()
    assert first_pause_entered.wait(1)
    second.start()
    assert not second_stop_entered.wait(0.05)
    assert poc._SCAN_ADMISSION_BLOCKED.is_set()

    release_first_pause.set()
    assert second_stop_entered.wait(1)
    assert poc._SCAN_ADMISSION_BLOCKED.is_set()
    release_second_stop.set()
    first.join(timeout=2)
    second.join(timeout=2)

    try:
        assert not first.is_alive()
        assert not second.is_alive()
        assert len(results) == 1
        assert len(errors) == 1
        assert isinstance(errors[0], RuntimeError)
        assert "kept scan admission blocked" in str(errors[0])
        assert poc._SCAN_ADMISSION_BLOCKED.is_set()
        assert poc._SCAN_WORKER_SHUTDOWN.is_set()
        assert poc._SCHEDULE_WORKER_SHUTDOWN.is_set()
    finally:
        release_first_pause.set()
        release_second_stop.set()
        poc.resume_scan_workers()


def test_emergency_stop_clear_endpoint_requires_fresh_admin_credentials(
    monkeypatch, tmp_path: Path,
) -> None:
    from app import main

    data_dir, db_path = ready_database(tmp_path)
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    request.state.analyst = {"username": "viewer.one", "role": "viewer"}
    body = main.EmergencyStopClearRequest(username="admin", password="wrong")

    monkeypatch.setattr(main, "verify_credentials", lambda *_args: None)
    with pytest.raises(HTTPException, match="Administrator sign-in") as rejected:
        main.emergency_stop_clear_scan_work(request, body)
    assert rejected.value.status_code == 401

    monkeypatch.setattr(
        main,
        "verify_credentials",
        lambda *_args: {"username": "analyst", "role": "analyst"},
    )
    with pytest.raises(HTTPException, match="Administrator sign-in") as non_admin:
        main.emergency_stop_clear_scan_work(request, body)
    assert non_admin.value.status_code == 401

    monkeypatch.setattr(
        main,
        "verify_credentials",
        lambda *_args: {"username": "admin", "role": "admin"},
    )
    monkeypatch.setattr(
        main,
        "emergency_stop_and_clear_scan_queue",
        lambda **kwargs: {
            "stopped": True,
            "cancelled_count": 0,
            "cancelled_run_ids": [],
            "scanner_capacity_released": True,
        },
    )

    accepted = main.emergency_stop_clear_scan_work(request, body)

    assert accepted["cleared_by"] == "admin"
    assert accepted["stopped"] is True


def test_emergency_stop_clear_endpoint_accepts_empty_credentials_when_auth_disabled(
    monkeypatch, tmp_path: Path,
) -> None:
    from app import main

    data_dir, db_path = ready_database(tmp_path)
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(
        main,
        "emergency_stop_and_clear_scan_queue",
        lambda **kwargs: {
            "stopped": True,
            "cancelled_count": 0,
            "cancelled_run_ids": [],
            "scanner_capacity_released": True,
        },
    )
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    body = main.EmergencyStopClearRequest(username="", password="")

    accepted = main.emergency_stop_clear_scan_work(request, body)

    assert accepted["cleared_by"] == "local-operator"
    assert accepted["stopped"] is True


def test_resume_requires_exact_confirmation_then_restarts_preserved_work(
    monkeypatch, tmp_path: Path,
) -> None:
    from app import main
    from app.scan_work_recovery import write_recovery_pause

    calls: list[object] = []
    data_dir, db_path = ready_database(tmp_path)
    plan = diagnose_scan_work(db_path)
    write_recovery_pause(data_dir, {
        "contract": "nct-scan-work-recovery-pause-v1",
        "state": "review_required",
        "recorded_at": "2026-10-23T00:00:00Z",
        "reason": "test",
        "plan_digest": plan["plan_digest"],
        "affected_count": 0,
        "blockers": [],
    })
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(main, "recover_interrupted_pulls", lambda path: calls.append(("recover", path)))
    monkeypatch.setattr(main, "start_arkime_pull_worker", lambda path: calls.append(("arkime", path)))
    monkeypatch.setattr(
        main,
        "dispatch_next_queued_run",
        lambda **kwargs: calls.append(("dispatch", kwargs)) or None,
    )
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    request.state.analyst = None

    with pytest.raises(HTTPException, match="RESUME PRESERVED SCANS") as wrong:
        main.resume_recovered_scan_work(
            request,
            main.ScanRecoveryResumeRequest(
                plan_digest=plan["plan_digest"], confirmation="resume"
            ),
        )
    assert wrong.value.status_code == 422
    assert recovery_pause(data_dir)["state"] == "review_required"

    result = main.resume_recovered_scan_work(
        request,
        main.ScanRecoveryResumeRequest(
            plan_digest=plan["plan_digest"],
            confirmation="RESUME PRESERVED SCANS",
        ),
    )

    assert result["resumed"] is True
    assert result["resumed_by"] == "local-operator"
    paused = recovery_pause(data_dir)
    assert paused["scan_contact_paused"] is False
    assert paused["passive_contact_paused"] is True
    assert calls == [("dispatch", {"db_path": db_path, "data_dir": data_dir})]

    with pytest.raises(HTTPException, match="RESUME PASSIVE PULLS") as passive_wrong:
        main.resume_recovered_passive_work(
            request,
            main.PassiveRecoveryResumeRequest(
                plan_digest=plan["plan_digest"], confirmation="resume"
            ),
        )
    assert passive_wrong.value.status_code == 422

    passive = main.resume_recovered_passive_work(
        request,
        main.PassiveRecoveryResumeRequest(
            plan_digest=plan["plan_digest"], confirmation="RESUME PASSIVE PULLS"
        ),
    )
    assert passive["resumed"] is True
    assert passive["scan_contact_paused"] is False
    assert recovery_pause(data_dir) is None
    assert calls[-2:] == [("recover", db_path), ("arkime", db_path)]


def test_apply_requires_recorded_cold_backup_path(tmp_path: Path) -> None:
    data_dir, db_path = ready_database(tmp_path)
    plan = diagnose_scan_work(db_path)
    with pytest.raises(ScanWorkRecoveryError, match="backup path"):
        apply_scan_work_recovery(
            db_path,
            data_dir,
            expected_plan_digest=plan["plan_digest"],
            actor="admin",
            backup_path=" ",
            backup_sha256="a" * 64,
        )


def test_plan_digest_covers_full_scan_manifest(tmp_path: Path) -> None:
    _, db_path = ready_database(tmp_path)
    run_id = "m" * 32
    add_run(db_path, run_id, "dispatching", execution_claim=True)
    first = diagnose_scan_work(db_path)
    with connect_database(db_path) as db:
        manifest = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0])
        manifest["interface"] = "eth9"
        manifest["tcp_ports"] = [22, 443]
        db.execute(
            "UPDATE scan_runs SET manifest_json=? WHERE run_id=?",
            (json.dumps(manifest, sort_keys=True), run_id),
        )
    second = diagnose_scan_work(db_path)
    assert second["plan_digest"] != first["plan_digest"]
    assert second["scans"][0]["manifest_digest"] != first["scans"][0]["manifest_digest"]


def test_plan_digest_covers_frozen_schedule_targets(tmp_path: Path) -> None:
    _, db_path = ready_database(tmp_path)
    schedule_id = "schedule-digest-test"
    occurrence_id = "7" * 32
    digest = "8" * 64
    now = "2026-10-23T00:00:00Z"
    with connect_database(db_path) as db:
        profile_id, profile_version = db.execute(
            "SELECT profile_id,version FROM scan_profiles ORDER BY built_in DESC LIMIT 1"
        ).fetchone()
        db.execute(
            "INSERT INTO scan_schedules VALUES(?,?,?,?,?,?,?)",
            (schedule_id, "Digest schedule", now, "admin", profile_id, profile_version, '{}'),
        )
        db.execute(
            "INSERT INTO scan_schedule_definitions VALUES(?,?,?,?,?,?)",
            (schedule_id, 1, digest, '{}', now, "admin"),
        )
        db.execute(
            """INSERT INTO scan_schedule_occurrences(
                   occurrence_id,schedule_id,definition_version,definition_digest,due_at,
                   trigger_kind,trigger_key,actor,state,frozen_json,frozen_digest,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, schedule_id, 1, digest, now, "scheduled", "daily", "scheduler",
             "preparing", '{"targets":["192.0.2.1"]}', digest, now),
        )
        db.execute(
            """INSERT INTO scan_schedule_chunks(
                   occurrence_id,chunk_number,targets_json,targets_digest,target_count,
                   state,contact_phase,attempt_count,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, 1, '["192.0.2.1"]', digest, 1, "preparing", "preparing", 0, now),
        )
    first = diagnose_scan_work(db_path)
    with connect_database(db_path) as db:
        # Simulate a stopped-copy change below the application contract, then
        # restore the same immutability trigger before diagnosis.
        db.execute("DROP TRIGGER scan_schedule_chunk_frozen_fields")
        db.execute(
            "UPDATE scan_schedule_chunks SET targets_json=? WHERE occurrence_id=?",
            ('["192.0.2.99"]', occurrence_id),
        )
        db.executescript(
            """CREATE TRIGGER scan_schedule_chunk_frozen_fields
               BEFORE UPDATE OF occurrence_id, chunk_number, targets_json,
                   targets_digest, target_count, created_at
               ON scan_schedule_chunks
               BEGIN
                   SELECT RAISE(ABORT, 'Schedule chunk plan is immutable');
               END;"""
        )
    second = diagnose_scan_work(db_path)
    assert second["plan_digest"] != first["plan_digest"]
    assert second["schedule_chunks"][0]["targets_record_digest"] != first["schedule_chunks"][0]["targets_record_digest"]

    with connect_database(db_path) as db:
        db.execute(
            "UPDATE scan_schedules SET definition_json=? WHERE schedule_id=?",
            ('{"enabled":false,"note":"changed after preview"}', schedule_id),
        )
    third = diagnose_scan_work(db_path)
    assert third["plan_digest"] != second["plan_digest"]
    assert third["schedules"][0]["schedule_record"]["definition_json"] != second["schedules"][0]["schedule_record"]["definition_json"]


def test_changed_affected_schedule_definition_rejects_apply(tmp_path: Path) -> None:
    data_dir, db_path = ready_database(tmp_path)
    schedule_id = "schedule-apply-change-test"
    occurrence_id = "6" * 32
    digest = "7" * 64
    now = "2026-10-23T00:00:00Z"
    with connect_database(db_path) as db:
        profile_id, profile_version = db.execute(
            "SELECT profile_id,version FROM scan_profiles ORDER BY built_in DESC LIMIT 1"
        ).fetchone()
        db.execute(
            "INSERT INTO scan_schedules VALUES(?,?,?,?,?,?,?)",
            (schedule_id, "Apply change", now, "admin", profile_id, profile_version, '{"enabled":true}'),
        )
        db.execute(
            "INSERT INTO scan_schedule_definitions VALUES(?,?,?,?,?,?)",
            (schedule_id, 1, digest, '{}', now, "admin"),
        )
        db.execute(
            """INSERT INTO scan_schedule_occurrences(
                   occurrence_id,schedule_id,definition_version,definition_digest,due_at,
                   trigger_kind,trigger_key,actor,state,frozen_json,frozen_digest,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, schedule_id, 1, digest, now, "scheduled", "daily", "scheduler",
             "preparing", '{}', digest, now),
        )
        db.execute(
            """INSERT INTO scan_schedule_chunks(
                   occurrence_id,chunk_number,targets_json,targets_digest,target_count,
                   state,contact_phase,attempt_count,created_at
               ) VALUES(?,?,?,?,?,?,?,?,?)""",
            (occurrence_id, 1, '["192.0.2.1"]', digest, 1, "preparing", "preparing", 0, now),
        )
    preview = diagnose_scan_work(db_path)
    with connect_database(db_path) as db:
        db.execute(
            "UPDATE scan_schedules SET definition_json=? WHERE schedule_id=?",
            ('{"enabled":false,"note":"changed after preview"}', schedule_id),
        )
    with pytest.raises(ScanWorkRecoveryError, match="plan changed"):
        apply_scan_work_recovery(
            db_path,
            data_dir,
            expected_plan_digest=preview["plan_digest"],
            actor="admin",
            backup_path="/backups/schedule-change.tar.gz",
            backup_sha256="f" * 64,
        )


def test_plan_digest_covers_complete_active_lease_ownership(tmp_path: Path) -> None:
    _, db_path = ready_database(tmp_path)
    with connect_database(db_path) as db:
        db.execute(
            """INSERT INTO work_leases VALUES(
                   ?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                "scan-capacity:primary", "scan", "run-1", 1, "lease-1", "worker-1",
                "active", "2026-10-23T00:00:00Z", "2026-10-23T00:00:00Z",
                "2026-10-23T00:10:00Z", None, None,
            ),
        )
    first = diagnose_scan_work(db_path)
    with connect_database(db_path) as db:
        db.execute(
            "UPDATE work_leases SET owner_id=? WHERE lease_key=?",
            ("worker-2", "scan-capacity:primary"),
        )
    second = diagnose_scan_work(db_path)
    assert second["plan_digest"] != first["plan_digest"]
    assert second["leases"][0]["owner_id"] == "worker-2"


def test_non_scan_active_lease_blocks_recovery(tmp_path: Path) -> None:
    _, db_path = ready_database(tmp_path)
    with connect_database(db_path) as db:
        db.execute(
            """INSERT INTO work_leases VALUES(
                   'device-contact:1','device_contact','pull-1',1,'lease-1','worker-1',
                   'active','2026-10-23T00:00:00Z','2026-10-23T00:00:00Z',
                   '2026-10-23T00:10:00Z',NULL,NULL)"""
        )
    plan = diagnose_scan_work(db_path)
    assert plan["safe_to_apply"] is False
    assert "device-contact:1" in " ".join(plan["blockers"])


def test_plan_digest_covers_saved_storage_status(tmp_path: Path) -> None:
    data_dir, db_path = ready_database(tmp_path)
    status_path = data_dir / "storage-health.json"
    status_path.write_text('{"status":"running","mode":"backfill"}', encoding="utf-8")
    first = diagnose_scan_work(db_path)
    assert first["storage_status_record"]["reported_status"] == "running"

    status_path.write_text('{"status":"complete","mode":"backfill"}', encoding="utf-8")
    second = diagnose_scan_work(db_path)

    assert second["storage_status_record"]["reported_status"] == "complete"
    assert second["storage_status_record"]["sha256"] != first["storage_status_record"]["sha256"]
    assert second["plan_digest"] != first["plan_digest"]


def test_unreadable_pause_fails_closed_for_every_work_category(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    recovery_dir = data_dir / "recovery"
    recovery_dir.mkdir(parents=True)
    (recovery_dir / "scan-work-paused.json").write_text("{not-json", encoding="utf-8")

    assert scan_contact_paused(data_dir) is True
    assert passive_contact_paused(data_dir) is True
    assert device_contact_paused(data_dir) is True
    assert local_processing_paused(data_dir) is True
    assert storage_maintenance_paused(data_dir) is True


@pytest.mark.parametrize(
    ("case", "invalid_value"),
    [("unknown-contract", True), ("invalid-field", None), ("invalid-field", []), ("invalid-field", 0)],
)
def test_unknown_or_malformed_pause_contract_fails_closed(
    tmp_path: Path, case: str, invalid_value: object,
) -> None:
    data_dir = tmp_path / "data"
    recovery_dir = data_dir / "recovery"
    recovery_dir.mkdir(parents=True)
    record = {
        "contract": PAUSE_CONTRACT,
        "state": "review_required",
        "plan_digest": "0" * 64,
        "scan_contact_paused": True,
        "passive_contact_paused": True,
        "device_contact_paused": True,
        "local_processing_paused": True,
        "storage_maintenance_paused": True,
    }
    if case == "unknown-contract":
        record["contract"] = "unsupported-future-contract"
    else:
        record["local_processing_paused"] = invalid_value
    (recovery_dir / "scan-work-paused.json").write_text(
        json.dumps(record), encoding="utf-8",
    )

    pause = recovery_pause(data_dir)
    assert pause["state"] == "invalid"
    assert scan_contact_paused(data_dir) is True
    assert passive_contact_paused(data_dir) is True
    assert device_contact_paused(data_dir) is True
    assert local_processing_paused(data_dir) is True
    assert storage_maintenance_paused(data_dir) is True


def _storage_recovery_pause(data_dir: Path, db_path: Path) -> dict:
    with connect_database(db_path) as db:
        db.execute(
            """INSERT INTO work_leases VALUES(
                   'storage-maintenance','storage-backfill','storage-test',1,
                   NULL,NULL,'recovery_required',
                   '2026-10-23T00:00:00Z','2026-10-23T00:00:00Z',NULL,NULL,
                   'Former owner stopped')"""
        )
    plan = diagnose_scan_work(db_path)
    write_recovery_pause(data_dir, {
        "contract": PAUSE_CONTRACT,
        "state": "review_required",
        "recorded_at": "2026-10-23T00:00:00Z",
        "reason": "test",
        "plan_digest": plan["plan_digest"],
        "scan_contact_paused": False,
        "passive_contact_paused": False,
        "device_contact_paused": False,
        "local_processing_paused": False,
        "storage_maintenance_paused": True,
        "affected_count": 1,
        "blockers": [],
    })
    return plan


def test_storage_resume_verifies_evidence_then_clears_exact_safety_stop(
    monkeypatch, tmp_path: Path,
) -> None:
    from app import main

    data_dir, db_path = ready_database(tmp_path)
    plan = _storage_recovery_pause(data_dir, db_path)
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(main, "evidence_recovery_required", lambda _path: False)
    monkeypatch.setattr(
        main, "analyze_storage",
        lambda _path: {"issue_count": 0, "active_collections_skipped": 0},
    )
    resumed: list[bool] = []
    monkeypatch.setattr(main, "resume_storage_jobs", lambda: resumed.append(True))
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    request.state.analyst = None

    result = main.resume_recovered_storage_maintenance(
        request,
        main.RecoveryGateResumeRequest(
            plan_digest=plan["plan_digest"], confirmation="RESUME STORAGE MAINTENANCE",
        ),
    )

    assert result == {"resumed": True, "resumed_by": "local-operator"}
    assert recovery_pause(data_dir) is None
    assert resumed == [True]
    with connect_database(db_path, read_only=True) as db:
        assert db.execute(
            "SELECT state FROM work_leases WHERE lease_key='storage-maintenance'"
        ).fetchone()[0] == "released"
        assert db.execute(
            """SELECT COUNT(*) FROM work_lease_events
                 WHERE lease_key='storage-maintenance' AND event_kind='recovery_cleared'"""
        ).fetchone()[0] == 1


def test_storage_resume_stays_paused_when_evidence_verification_finds_issue(
    monkeypatch, tmp_path: Path,
) -> None:
    from app import main

    data_dir, db_path = ready_database(tmp_path)
    plan = _storage_recovery_pause(data_dir, db_path)
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(main, "evidence_recovery_required", lambda _path: False)
    monkeypatch.setattr(
        main, "analyze_storage",
        lambda _path: {"issue_count": 1, "active_collections_skipped": 0},
    )
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    request.state.analyst = None

    with pytest.raises(HTTPException, match="fresh retained-evidence verification") as failed:
        main.resume_recovered_storage_maintenance(
            request,
            main.RecoveryGateResumeRequest(
                plan_digest=plan["plan_digest"], confirmation="RESUME STORAGE MAINTENANCE",
            ),
        )

    assert failed.value.status_code == 409
    assert recovery_pause(data_dir)["storage_maintenance_paused"] is True
    with connect_database(db_path, read_only=True) as db:
        assert db.execute(
            "SELECT state FROM work_leases WHERE lease_key='storage-maintenance'"
        ).fetchone()[0] == "recovery_required"


@pytest.mark.parametrize("pause_state", ["missing", "invalid", "diagnosis", "wrong-digest"])
def test_rejected_storage_resume_does_not_clear_safety_stop(
    monkeypatch, tmp_path: Path, pause_state: str,
) -> None:
    from app import main

    data_dir, db_path = ready_database(tmp_path)
    plan = _storage_recovery_pause(data_dir, db_path)
    pause_file = data_dir / "recovery" / "scan-work-paused.json"
    submitted_digest = plan["plan_digest"]
    if pause_state == "missing":
        pause_file.unlink()
    elif pause_state == "invalid":
        pause_file.write_text("{not-json", encoding="utf-8")
    elif pause_state == "diagnosis":
        saved = recovery_pause(data_dir)
        saved.pop("path", None)
        saved["state"] = "diagnosis_required"
        write_recovery_pause(data_dir, saved)
    else:
        submitted_digest = "0" * 64

    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(main, "evidence_recovery_required", lambda _path: False)
    monkeypatch.setattr(
        main, "analyze_storage",
        lambda _path: pytest.fail("Rejected resume must not analyze or mutate storage"),
    )
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    request.state.analyst = None

    with pytest.raises(HTTPException) as failed:
        main.resume_recovered_storage_maintenance(
            request,
            main.RecoveryGateResumeRequest(
                plan_digest=submitted_digest,
                confirmation="RESUME STORAGE MAINTENANCE",
            ),
        )

    assert failed.value.status_code == 409
    with connect_database(db_path, read_only=True) as db:
        lease = db.execute(
            """SELECT state,fencing_epoch,lease_id,owner_id
                 FROM work_leases WHERE lease_key='storage-maintenance'"""
        ).fetchone()
        assert tuple(lease) == ("recovery_required", 1, None, None)


def test_database_receipt_is_atomic_and_complete(tmp_path: Path) -> None:
    data_dir, db_path = ready_database(tmp_path)
    add_run(db_path, "r" * 32, "dispatching", execution_claim=True)
    plan = diagnose_scan_work(db_path)
    receipt = apply_scan_work_recovery(
        db_path, data_dir, expected_plan_digest=plan["plan_digest"], actor="admin",
        backup_path="/backups/atomic.tar.gz", backup_sha256="a" * 64,
    )
    with connect_database(db_path) as db:
        row = db.execute(
            """SELECT details FROM scan_run_audit
                 WHERE run_id=? AND event='scan_work_recovery_receipt'""",
            (f"recovery:{receipt['recovery_id']}",),
        ).fetchone()
        durable = json.loads(row[0])
        assert durable["plan"]["plan_digest"] == plan["plan_digest"]
        changes = durable["changes"]
        assert changes[0]["before"][0]["status"] == "dispatching"
        assert changes[0]["after"][0]["status"] == "queued"
        assert durable["receipt"]["database_receipt"] is True


def test_external_receipt_failure_keeps_database_receipt_and_pause(
    monkeypatch, tmp_path: Path,
) -> None:
    import app.scan_work_recovery as recovery

    data_dir, db_path = ready_database(tmp_path)
    add_run(db_path, "w" * 32, "dispatching", execution_claim=True)
    plan = diagnose_scan_work(db_path)
    monkeypatch.setattr(
        recovery, "_write_external_receipt",
        lambda path, receipt: (_ for _ in ()).throw(OSError("disk unavailable")),
    )
    with pytest.raises(OSError, match="disk unavailable"):
        apply_scan_work_recovery(
            db_path, data_dir, expected_plan_digest=plan["plan_digest"], actor="admin",
            backup_path="/backups/durable.tar.gz", backup_sha256="d" * 64,
        )
    pause = recovery_pause(data_dir)
    assert pause["state"] == "diagnosis_required"
    assert pause["recovery_id"]
    with connect_database(db_path, read_only=True) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM scan_run_audit WHERE event='scan_work_recovery_receipt'"
        ).fetchone()[0] == 1


def test_passive_resume_failure_restores_contact_pause(monkeypatch, tmp_path: Path) -> None:
    from app import main
    from app.scan_work_recovery import write_recovery_pause

    data_dir, db_path = ready_database(tmp_path)
    plan = diagnose_scan_work(db_path)
    write_recovery_pause(data_dir, {
        "contract": "nct-scan-work-recovery-pause-v1", "state": "review_required",
        "recorded_at": "2026-10-23T00:00:00Z", "reason": "test",
        "plan_digest": plan["plan_digest"], "scan_contact_paused": False,
        "passive_contact_paused": True, "affected_count": 0, "blockers": [],
    })
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(main, "recover_interrupted_pulls", lambda path: (_ for _ in ()).throw(RuntimeError("failed")))
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    request.state.analyst = None
    with pytest.raises(HTTPException, match="remain paused") as failed:
        main.resume_recovered_passive_work(
            request,
            main.PassiveRecoveryResumeRequest(
                plan_digest=plan["plan_digest"], confirmation="RESUME PASSIVE PULLS"
            ),
        )
    assert failed.value.status_code == 503
    pause = recovery_pause(data_dir)
    assert pause["passive_contact_paused"] is True
    assert pause["scan_contact_paused"] is False


def test_scan_resume_failure_restores_contact_pause(monkeypatch, tmp_path: Path) -> None:
    from app import main
    from app.scan_work_recovery import write_recovery_pause

    data_dir, db_path = ready_database(tmp_path)
    plan = diagnose_scan_work(db_path)
    write_recovery_pause(data_dir, {
        "contract": "nct-scan-work-recovery-pause-v1", "state": "review_required",
        "recorded_at": "2026-10-23T00:00:00Z", "reason": "test",
        "plan_digest": plan["plan_digest"], "scan_contact_paused": True,
        "passive_contact_paused": False, "affected_count": 0, "blockers": [],
    })
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    monkeypatch.setattr(
        main, "dispatch_next_queued_run",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("failed")),
    )
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    request.state.analyst = None
    with pytest.raises(HTTPException, match="remain paused") as failed:
        main.resume_recovered_scan_work(
            request,
            main.ScanRecoveryResumeRequest(
                plan_digest=plan["plan_digest"], confirmation="RESUME PRESERVED SCANS"
            ),
        )
    assert failed.value.status_code == 503
    pause = recovery_pause(data_dir)
    assert pause["scan_contact_paused"] is True
    assert pause["passive_contact_paused"] is False


def test_cancelled_status_survives_restart_and_passes_update_inventory(tmp_path, monkeypatch):
    import runpy
    data_dir, db_path = ready_database(tmp_path)
    run_id = "4" * 32
    add_run(db_path, run_id, "running", started=True)
    add_run(db_path, "5" * 32, "queued")
    with connect_database(db_path) as db:
        manifest = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0])
    poc.write_manifest_file(manifest, data_dir)
    path = poc.run_directory(run_id, data_dir) / "manifest.json"
    original = path.read_bytes()
    other = path.with_name("evidence.txt")
    other.write_bytes(b"retained")
    check = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                               "scripts/nct-range-data-check.py"))["active_work"]
    assert any(x["source"] == "manifest" for x in check(data_dir))
    with monkeypatch.context() as patch:
        def interrupted(*args, **kwargs):
            raise OSError("storage failed")
        patch.setattr(poc, "write_manifest_file", interrupted)
        try:
            with pytest.raises(RuntimeError, match="Cancellation was saved"):
                poc.emergency_stop_and_clear_scan_queue(
                    actor="admin", db_path=db_path, data_dir=data_dir
                )
            assert poc._SCAN_ADMISSION_BLOCKED.is_set()
            assert path.read_bytes() == original
            assert poc.get_scan_run_plan(run_id, db_path)["status"] == "cancelled"
        finally:
            poc._CANCEL_SYNC_BLOCKED.clear()
            poc.resume_scan_workers()
    assert poc.recover_cancelled_status_files(db_path, data_dir)
    poc.recover_scheduler_state(db_path, data_dir)
    saved = json.loads(path.read_bytes())
    assert saved["status"] == saved["progress"]["phase"] == "cancelled"
    assert other.read_bytes() == b"retained"
    assert [p.read_bytes() for p in path.parent.glob("manifest.before-cancel-*.json")] == [original]
    assert not check(data_dir)
    poc._sync_cancelled_manifests(db_path, data_dir)
    with connect_database(db_path) as db:
        assert db.execute(
            "SELECT count(*) FROM scan_run_audit WHERE event='cancel_manifest_synced'"
        ).fetchone()[0] == 1


def test_status_holds_a_lost_worker_without_mutating_saved_work(tmp_path, monkeypatch):
    _, db_path = ready_database(tmp_path)
    run_id = "8" * 32
    add_run(db_path, run_id, "running", started=True)
    acquire_work_lease(db_path, lease_key=poc.SCAN_CAPACITY_LEASE_KEY, work_id=run_id,
                       owner_id="gone", work_kind="scan_execution")
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": []})
    monkeypatch.setattr(poc, "DB_PATH", db_path)
    assert not poc.scan_queue_status(request)["interruption"]
    with connect_database(db_path) as db:
        db.execute("UPDATE work_leases SET expires_at='2000-01-01T00:00:00Z'")
    assert "Interrupted" in poc.scan_queue_status(request)["interruption"]
    assert poc.get_scan_run_plan(run_id, db_path)["status"] == "running"
    monkeypatch.setattr(poc, "active_scan_worker_ids", lambda: [run_id])
    assert not poc.scan_queue_status(request)["interruption"]


def test_cancelled_file_repair_is_independent_of_scheduler_pause(tmp_path, monkeypatch):
    from app import main
    data_dir, db_path = ready_database(tmp_path)
    run_id = "6" * 32
    add_run(db_path, run_id, "cancelled", started=True)
    with connect_database(db_path) as db:
        record = json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0])
        poc.append_scan_audit_on_connection(
            db, run_id=run_id, event="cancel_manifest_pending", actor="admin"
        )
    digest = diagnose_scan_work(db_path)["plan_digest"]
    write_recovery_pause(data_dir, {
        "contract": PAUSE_CONTRACT, "state": "review_required", "scan_contact_paused": True,
        "reason": "test", "plan_digest": digest,
    })
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "auth_enabled", lambda: False)
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    path = poc.run_directory(run_id, data_dir) / "manifest.json"
    poc.write_manifest_file(dict(record, execution_note="worker acknowledged cancellation"), data_dir)
    before = path.read_bytes()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(poc, "write_manifest_file",
                          lambda *a: (_ for _ in ()).throw(OSError("storage unavailable")))
            assert not main.recover_cancelled_status_files(db_path, data_dir)
            with pytest.raises(HTTPException, match="still needs review") as error:
                main.resume_recovered_scan_work(request, main.ScanRecoveryResumeRequest(
                    plan_digest=digest, confirmation="RESUME PRESERVED SCANS"
                ))
            assert error.value.status_code == 409
        assert path.read_bytes() == before
        assert main.recover_cancelled_status_files(db_path, data_dir)
        assert json.loads(path.read_bytes()) == record
        assert scan_contact_paused(data_dir)
        assert not main.cancellation_review_required()
        assert [p.read_bytes() for p in path.parent.glob("manifest.before-cancel-*.json")] == [before]
    finally:
        poc._CANCEL_SYNC_BLOCKED.clear()
        poc.resume_scan_workers()


def test_local_finalization_and_device_ownership_are_isolated(tmp_path, monkeypatch):
    from app import work_coordination as work
    from app.device_contact_work import DEVICE_CONTACT_CAPACITY_LEASE_KEY, DeviceContactConflict
    _, db_path = ready_full_database(tmp_path)
    first = acquire_work_lease(
        db_path, lease_key=poc.SCAN_CAPACITY_LEASE_KEY, owner_id="operator-a",
        work_kind="saved-report", work_id="synthetic",
    )
    with work.maintain_finalization_leases(db_path, first.as_claim()):
        # Metadata and claim transactions only. No worker or transport is started.
        device_ids = [create_device_contact_run(
            db_path, operation_kind="configuration-pull", subject_key=subject,
            request={"fixture": True}, created_by=actor,
        ) for actor, subject in (("operator-b", "sample-b"), ("operator-c", "sample-c"))]
        claim_device_contact_run(db_path, device_ids[0], owner_id="operator-b")
        with pytest.raises((DeviceContactConflict, work.WorkLeaseConflict)):
            claim_device_contact_run(db_path, device_ids[1], owner_id="operator-c")
        with pytest.raises(work.WorkLeaseConflict):
            acquire_work_lease(db_path, lease_key=poc.SCAN_CAPACITY_LEASE_KEY,
                               owner_id="operator-d", work_kind="saved-report", work_id="other")
        with connect_database(db_path) as db:
            work.assert_work_lease_on_connection(db, first)
        device = work_lease_status(db_path, DEVICE_CONTACT_CAPACITY_LEASE_KEY)
        assert device["currently_owned"] and device["work_id"].startswith(device_ids[0])
        assert not work_lease_status(db_path, "device-contact-run:" + device_ids[1])


def test_inaccessible_status_file_keeps_audited_cancellation_pending(tmp_path, monkeypatch):
    data_dir, db_path = ready_database(tmp_path)
    run_id = "9" * 32
    add_run(db_path, run_id, "running", started=True)
    poc.write_manifest_file({"run_id": run_id, "status": "running"}, data_dir)
    path = poc.run_directory(run_id, data_dir) / "manifest.json"
    before = path.read_bytes()
    original_lstat = Path.lstat

    def deny_status(self, *args, **kwargs):
        if self == path:
            raise PermissionError("status inaccessible")
        return original_lstat(self, *args, **kwargs)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(Path, "lstat", deny_status)
            with pytest.raises(RuntimeError, match="Cancellation was saved"):
                poc.emergency_stop_and_clear_scan_queue(actor="admin", db_path=db_path, data_dir=data_dir)
        assert poc.cancellation_review_required() and poc._SCAN_ADMISSION_BLOCKED.is_set()
        assert path.read_bytes() == before
        with connect_database(db_path) as db:
            assert db.execute(
                "SELECT event FROM scan_run_audit WHERE run_id=? AND event LIKE 'cancel_manifest_%'",
                (run_id,),
            ).fetchall() == [("cancel_manifest_pending",)]
        assert poc.recover_cancelled_status_files(db_path, data_dir)
        assert json.loads(path.read_bytes())["status"] == "cancelled"
    finally:
        poc._CANCEL_SYNC_BLOCKED.clear()
        poc.resume_scan_workers()


def _retained_status(db_path, run_id):
    with connect_database(db_path, read_only=True) as db:
        return json.loads(db.execute(
            "SELECT manifest_json FROM scan_runs WHERE run_id=?", (run_id,)
        ).fetchone()[0])


def _upgrade_blocks(data_dir):
    import runpy
    check = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                               "scripts/nct-range-data-check.py"))["active_work"]
    return check(data_dir)


@pytest.mark.parametrize("changed", [False, True])
def test_stopped_repair_tracks_original_attempt_and_recovers_only_its_file(tmp_path, changed):
    data_dir, db_path = ready_database(tmp_path)
    key = "3" * 32
    add_run(db_path, key, "queued")
    claimed = poc.claim_next_queued_scan(db_path)
    claimed.update(status="running", started_at="2026-10-23T00:01:00Z")
    poc.update_scan_run_manifest(claimed, db_path)
    old = _retained_status(db_path, key)
    if changed:
        old["execution_claim"]["lease_id"] = "someone else"
    poc.write_manifest_file(old, data_dir)
    path = poc.run_directory(key, data_dir) / "manifest.json"
    before = path.read_bytes()
    partial = path.with_name("partial.txt")
    partial.write_bytes(b"preserve this")
    plan = diagnose_scan_work(db_path)
    apply_scan_work_recovery(
        db_path, data_dir, expected_plan_digest=plan["plan_digest"],
        actor="admin", backup_path="/backups/fixture.tar.gz", backup_sha256="a" * 64,
    )
    assert any(x.get("table") == "scan_run_audit" for x in _upgrade_blocks(data_dir))
    try:
        assert poc.recover_cancelled_status_files(db_path, data_dir) is (not changed)
        assert partial.read_bytes() == b"preserve this"
        assert scan_contact_paused(data_dir)
        if changed:
            assert path.read_bytes() == before and _upgrade_blocks(data_dir)
            assert poc.cancellation_review_required()
        else:
            current = _retained_status(db_path, key)
            assert current["status"] == "interrupted" and "execution_claim" not in current
            assert json.loads(path.read_bytes()) == current
            assert [p.read_bytes() for p in path.parent.glob("manifest.before-interrupted-*")] == [before]
            assert not _upgrade_blocks(data_dir)
    finally:
        poc._CANCEL_SYNC_BLOCKED.clear()
        poc.resume_scan_workers()


@pytest.mark.parametrize("late", [True, False])
def test_delayed_local_error_cannot_take_another_attempt(tmp_path, monkeypatch, late):
    data_dir, db_path = ready_database(tmp_path)
    key = "7" * 32
    add_run(db_path, key, "queued")
    manifest = poc.claim_next_queued_scan(db_path)
    manifest.update(status="running", started_at="2026-10-23T00:01:00Z")
    poc.update_scan_run_manifest(manifest, db_path)
    poc.write_manifest_file(manifest, data_dir)
    path = poc.run_directory(key, data_dir) / "manifest.json"
    before = path.read_bytes()
    control = poc.RunControl(attempt=poc.scan_attempt(manifest))
    successor = poc.RunControl()
    worker = object()
    monkeypatch.setattr(poc, "ACTIVE_RUNS", {key: control})
    import threading
    monkeypatch.setattr(poc, "ACTIVE_RUN_THREADS", {key: threading.current_thread()})
    dispatched = []
    monkeypatch.setattr(poc, "dispatch_next_queued_run", lambda **kw: dispatched.append(True))

    def fail(*args, **kw):
        if late:
            with connect_database(db_path) as db:
                db.execute("UPDATE work_leases SET lease_id='next', fencing_epoch=fencing_epoch+1")
                claim = manifest["execution_claim"]
                claim.update(lease_id="next", lease_epoch=claim["lease_epoch"] + 1)
                db.execute("UPDATE scan_runs SET manifest_json=? WHERE run_id=?", (json.dumps(manifest), key))
            poc.ACTIVE_RUNS[key] = successor
            poc.ACTIVE_RUN_THREADS[key] = worker
        raise OSError("simulated failure during local registration")

    monkeypatch.setattr(poc, "execute_scan_run", fail)
    poc._scan_worker_entry(key, control, db_path=db_path, data_dir=data_dir)
    current = _retained_status(db_path, key)
    if late:
        assert current == manifest and not dispatched
        assert path.read_bytes() == before
        assert poc.ACTIVE_RUNS[key] is successor and poc.ACTIVE_RUN_THREADS[key] is worker
        with connect_database(db_path) as db:
            assert db.execute("SELECT state,lease_id FROM work_leases").fetchone() == ("active", "next")
            assert not db.execute("SELECT 1 FROM scan_run_audit WHERE event='failed'").fetchone()
    else:
        assert current["status"] == "failed"
        assert json.loads(path.read_bytes()) == current
        assert [p.read_bytes() for p in path.parent.glob("manifest.before-failed-*")] == [before]
        assert dispatched == [True] and not _upgrade_blocks(data_dir)


def test_superseded_live_control_remains_supervised(tmp_path, monkeypatch):
    key = "6" * 32
    original, successor = poc.RunControl(), poc.RunControl()
    original.capture_process = type("Child", (), {"poll": lambda self: None})()
    monkeypatch.setattr(poc, "ACTIVE_RUNS", {key: successor})
    monkeypatch.setattr(poc, "ACTIVE_RUN_THREADS", {})
    monkeypatch.setattr(poc, "_HELD_CONTROLS", {})
    monkeypatch.setattr(poc, "terminate_process", lambda child: False)
    try:
        poc.hold_scan_process_ownership(key, original)
        poc._forget_worker(key, original, keep_control=True)
        assert poc.ACTIVE_RUNS[key] is successor
        assert key in poc.active_scan_worker_ids()
        assert not poc.stop_scan_workers()
        assert original.cancel_event.is_set() and successor.cancel_event.is_set()
        assert poc._SCAN_ADMISSION_BLOCKED.is_set()
        original.capture_process = None
        assert poc.stop_scan_workers() and not poc._HELD_CONTROLS
    finally:
        poc.resume_scan_workers()


def test_two_operators_contend_per_slot_while_saving_local_evidence(tmp_path, monkeypatch):
    """Database only. Never launch a worker or invoke a transport."""
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from app import work_coordination as work
    from app.device_contact_work import DEVICE_CONTACT_CAPACITY_LEASE_KEY, DeviceContactConflict

    data_dir, db_path = ready_full_database(tmp_path)
    run_ids = ["1" * 32, "2" * 32]
    for key in run_ids:
        add_run(db_path, key, "queued")
    devices = [create_device_contact_run(
        db_path, operation_kind="configuration-pull", subject_key="fixture-" + who,
        request={"fixture": True}, created_by=who,
    ) for who in ("one", "two")]
    gate = threading.Barrier(4)

    def claim(index):
        gate.wait(timeout=10)
        if index < 2:
            return poc.claim_next_queued_scan(db_path)
        try:
            return claim_device_contact_run(db_path, devices[index-2], owner_id=f"fixture-{index}")
        except (DeviceContactConflict, work.WorkLeaseConflict):
            return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(claim, range(4)))
    first, = [item for item in results[:2] if item]
    assert first["run_id"] == run_ids[0]
    assert sum(item is not None for item in results[2:]) == 1
    device = work_lease_status(db_path, DEVICE_CONTACT_CAPACITY_LEASE_KEY)
    assert device["currently_owned"]
    with work.maintain_finalization_leases(db_path, first["execution_claim"]):
        assert poc.claim_next_queued_scan(db_path) is None
        assert _retained_status(db_path, run_ids[1])["status"] == "queued"
        with connect_database(db_path) as db:
            work.assert_work_lease_on_connection(db, first["execution_claim"])
            assert db.execute("SELECT COUNT(*) FROM device_contact_attempts").fetchone()[0] == 1
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert device == work_lease_status(db_path, DEVICE_CONTACT_CAPACITY_LEASE_KEY)


def test_restart_after_terminal_file_swap_before_audit(tmp_path, monkeypatch):
    data_dir, db_path = ready_database(tmp_path)
    key = "5" * 32
    add_run(db_path, key, "queued")
    current = poc.claim_next_queued_scan(db_path)
    current.update(status="running", started_at="2026-10-23T00:01:00Z")
    poc.update_scan_run_manifest(current, db_path)
    poc.write_manifest_file(current, data_dir)
    path = poc.run_directory(key, data_dir) / "manifest.json"
    before = path.read_bytes()
    current.update(status="failed", success=False, completed_at=poc.utc_now())
    poc.publish_scan_terminal(current, db_path=db_path, check_failed_file=True)
    try:
        with monkeypatch.context() as patch:
            def crash(*args, **kwargs):
                raise OSError("simulated loss before acknowledgement")
            patch.setattr(poc, "append_scan_audit_on_connection", crash)
            assert not poc.recover_cancelled_status_files(db_path, data_dir)
        assert json.loads(path.read_bytes()) == current
        assert [p.read_bytes() for p in path.parent.glob("manifest.before-failed-*")] == [before]
        assert _upgrade_blocks(data_dir) == [{"source":"database","table":"scan_run_audit","count":1}]
        assert poc.recover_cancelled_status_files(db_path, data_dir)
        assert poc.recover_cancelled_status_files(db_path, data_dir)
        assert not _upgrade_blocks(data_dir)
        with connect_database(db_path) as db:
            assert db.execute("SELECT count(*) FROM scan_run_audit WHERE event='terminal_manifest_synced'").fetchone()[0] == 1
    finally:
        poc._CANCEL_SYNC_BLOCKED.clear()
        poc.resume_scan_workers()
