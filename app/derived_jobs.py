"""Durable, operator-requested jobs for verified saved calculations."""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
import re
import sqlite3
import threading
import uuid

from app.artifacts import get_artifact_observation, sha256_file, utc_now
from app.assigned_nmap_ingestion import ingest_assigned_nmap_observation
from app.database import connect_database, initialize_once_per_database
from app.derived_contracts import (
    DEVICE_SUMMARY_FAMILY,
    DEVICE_SUMMARY_PARAMETERS,
    DEVICE_SUMMARY_SCHEMA_VERSION,
    DEVICE_SUMMARY_VERSION,
    LEGACY_DEVICE_SUMMARY_VERSION,
    NMAP_BASE_ANALYSIS_FAMILY,
    NMAP_BASE_ANALYSIS_VERSION,
    NMAP_BASE_PARAMETERS,
    NMAP_BASE_PAYLOAD_SCHEMA_VERSION,
    PREVIOUS_DEVICE_SUMMARY_VERSION,
    SEARCHSPLOIT_CANDIDATES_FAMILY,
    SEARCHSPLOIT_CANDIDATES_PARAMETERS,
    SEARCHSPLOIT_CANDIDATES_SCHEMA_VERSION,
    SEARCHSPLOIT_CANDIDATES_VERSION,
)
from app.derived_results import derived_result_identity, init_derived_result_storage
from app.evidence_retirement import (
    RetiredEvidenceDependency,
    active_encounter_sql,
    require_active_encounter,
)
from app.evidence_retirement_sources import (
    DEVICE_COLLECTION,
    NMAP_IMPORT,
    NMAP_SCAN_RUN,
)
from app.nmap_base_analysis import (
    NMAP_ANALYSIS_TERMINAL_STATES,
    _parse_nmap_xml,
    _scan_authority_guard,
    _scan_xml_rows,
    scan_registration_problem,
    require_local_scan_claim,
    _verify_run_local_artifact,
    analyze_registered_nmap_result,
)
from app.nmap_evidence import NMAP_ENDPOINT_PARSER
from app.pipeline_intake import (
    AUTOMATED_NMAP_INTENT,
    AUTOMATED_NMAP_SOURCE,
    COLLECTED_DEVICE_INTENT,
    DEVICE_INGESTION_POLICY_VERSION,
    DEVICE_SUMMARY_JOB_TYPE,
    DEVICE_OBSERVATION_INTENT,
    MANUAL_NMAP_INTENT,
    MANUAL_DEVICE_INTENT,
    NMAP_INGESTION_POLICY_VERSION,
    NMAP_SCOPE_JOB_TYPE,
    NMAP_SCOPE_PAYLOAD_SCHEMA_VERSION,
    NMAP_SCOPE_TARGET_FAMILY,
    _device_authority_contract,
    init_pipeline_intake_storage,
)
from app.device_observations import (
    DEVICE_INTERFACE_EXTRACTOR,
    LEGACY_INTERFACE_EXTRACTOR,
    DEVICE_INTERFACE_JOB_TYPE,
    DEVICE_INTERFACE_SCHEMA_VERSION,
    DEVICE_INTERFACE_TARGET_FAMILY,
)
from app.device_vlan_observations import (
    DEVICE_VLAN_EXTRACTOR,
    DEVICE_VLAN_JOB_TYPE,
    DEVICE_VLAN_POLICY_VERSION,
    DEVICE_VLAN_SCHEMA_VERSION,
    DEVICE_VLAN_TARGET_FAMILY,
    admit_device_vlan_observation_intent,
    init_device_vlan_observation_storage,
)
from app.searchsploit import searchsploit_provider_snapshot
from app.searchsploit_results import (
    SEARCHSPLOIT_CANDIDATE_JOB_TYPE,
    candidate_result_identity,
    generate_searchsploit_candidate_result,
)
from app.work_coordination import (
    DEFAULT_LEASE_SECONDS,
    WorkLeaseLost,
    acquire_work_lease_on_connection,
    assert_work_lease_on_connection,
    init_work_coordination_storage,
    release_work_lease_on_connection,
    renew_work_lease_on_connection,
)


JOB_TYPE = "nmap_base_analysis"
_ACTIVE_STATES = {"queued", "running"}
_RUN_ID = re.compile(r"^[0-9a-f]{32}$")
_INTAKE_RETRY_DELAYS = (0.25, 1.0, 5.0)
_WORKERS: dict[Path, tuple[threading.Event, threading.Thread]] = {}
_WORKERS_LOCK = threading.RLock()
_WORKERS_SHUTTING_DOWN = False
_RUNTIME_WORKER_ID = f"nct-runtime-{uuid.uuid4().hex}"
_LEASE_RENEW_SECONDS = max(1.0, DEFAULT_LEASE_SECONDS / 3)


class DerivedJobConflict(ValueError):
    """The request conflicts with retained job identity or state."""


def _canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _job_key(payload: dict) -> str:
    return hashlib.sha256(_canonical_json(payload).encode()).hexdigest()


def _request_token(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError("A request token is required")
    if len(value) > 200:
        raise ValueError("Request token is too long")
    return value


def _run_local_path(data_dir: Path, run_id: str) -> Path:
    if not _RUN_ID.fullmatch(run_id):
        raise ValueError("Invalid scan run identifier")
    data_root = Path(data_dir).resolve()
    scan_root = data_root / "scan-runs"
    run_root = scan_root / run_id
    candidate = run_root / "scan.xml"
    if scan_root.is_symlink() or run_root.is_symlink() or candidate.is_symlink():
        raise ValueError("Run-local Nmap evidence cannot use symbolic links")
    if run_root.parent != scan_root or candidate.parent != run_root:
        raise ValueError("Run-local Nmap evidence is outside the scan storage area")
    return candidate


def _validate_supplied_run_path(path: Path, run_id: str) -> Path:
    candidate = Path(path)
    if (
        candidate.name != "scan.xml"
        or candidate.parent.name != run_id
        or candidate.is_symlink()
        or candidate.parent.is_symlink()
    ):
        raise ValueError("Run-local Nmap evidence has an unsafe path")
    return candidate


@initialize_once_per_database
def init_derived_job_storage(db_path: Path) -> None:
    init_pipeline_intake_storage(db_path)
    init_derived_result_storage(db_path)
    init_work_coordination_storage(db_path)
    with connect_database(db_path) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS pipeline_jobs (
                job_id TEXT PRIMARY KEY,
                job_key TEXT NOT NULL UNIQUE,
                job_type TEXT NOT NULL,
                source_run_id TEXT,
                source_observation_id TEXT NOT NULL,
                source_status TEXT NOT NULL,
                source_sha256 TEXT NOT NULL,
                source_size_bytes INTEGER NOT NULL CHECK(source_size_bytes >= 0),
                target_family TEXT,
                target_analysis_version TEXT,
                target_payload_schema_version INTEGER,
                target_parameters_json TEXT,
                target_computation_key TEXT,
                target_result_id TEXT,
                source_kind TEXT NOT NULL DEFAULT 'scan_run',
                source_ref TEXT,
                definition_json TEXT NOT NULL DEFAULT '{}',
                requested_by TEXT NOT NULL,
                requested_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pipeline_job_requests (
                request_token TEXT PRIMARY KEY,
                job_id TEXT NOT NULL REFERENCES pipeline_jobs(job_id) ON DELETE RESTRICT,
                request_kind TEXT NOT NULL CHECK(request_kind IN ('initial', 'retry')),
                requested_by TEXT NOT NULL,
                requested_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pipeline_job_attempts (
                attempt_id TEXT PRIMARY KEY,
                job_id TEXT NOT NULL REFERENCES pipeline_jobs(job_id) ON DELETE RESTRICT,
                attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
                state TEXT NOT NULL CHECK(state IN (
                    'queued', 'running', 'completed', 'failed', 'interrupted'
                )),
                claim_token TEXT,
                lease_owner TEXT,
                lease_epoch INTEGER NOT NULL DEFAULT 0 CHECK(lease_epoch >= 0),
                lease_expires_at TEXT,
                requested_by TEXT NOT NULL,
                requested_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                outcome TEXT CHECK(outcome IS NULL OR outcome IN ('created', 'reused')),
                result_id TEXT,
                output_kind TEXT,
                output_id TEXT,
                error TEXT,
                UNIQUE(job_id, attempt_number)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS pipeline_job_one_active_attempt
                ON pipeline_job_attempts(job_id)
                WHERE state IN ('queued', 'running');
            CREATE INDEX IF NOT EXISTS pipeline_job_attempt_queue
                ON pipeline_job_attempts(state, requested_at, attempt_id);
            CREATE INDEX IF NOT EXISTS pipeline_job_run_lookup
                ON pipeline_jobs(source_run_id, requested_at DESC);
            CREATE INDEX IF NOT EXISTS pipeline_job_type_run_lookup
                ON pipeline_jobs(
                    job_type, source_run_id, requested_at DESC, job_id DESC
                );
            CREATE INDEX IF NOT EXISTS pipeline_job_source_lookup
                ON pipeline_jobs(source_kind, source_ref, requested_at DESC);
            CREATE TABLE IF NOT EXISTS pipeline_job_migrations (
                migration_id TEXT PRIMARY KEY,
                legacy_jobs_count INTEGER NOT NULL,
                legacy_requests_count INTEGER NOT NULL,
                legacy_attempts_count INTEGER NOT NULL,
                legacy_jobs_digest TEXT NOT NULL,
                legacy_requests_digest TEXT NOT NULL,
                legacy_attempts_digest TEXT NOT NULL,
                completed_at TEXT NOT NULL
            );
            """
        )
        columns = {
            row[1] for row in db.execute("PRAGMA table_info(pipeline_job_attempts)")
        }
        if "lease_owner" not in columns:
            db.execute("ALTER TABLE pipeline_job_attempts ADD COLUMN lease_owner TEXT")
        if "lease_epoch" not in columns:
            db.execute(
                "ALTER TABLE pipeline_job_attempts ADD COLUMN "
                "lease_epoch INTEGER NOT NULL DEFAULT 0 CHECK(lease_epoch >= 0)"
            )
        if "lease_expires_at" not in columns:
            db.execute(
                "ALTER TABLE pipeline_job_attempts ADD COLUMN lease_expires_at TEXT"
            )
        db.execute("BEGIN IMMEDIATE")
        _migrate_legacy_derived_jobs(db)


_LEGACY_MIGRATION_ID = "derived-analysis-jobs-to-pipeline-v1"
_LEGACY_TABLES = {
    "jobs": (
        "derived_analysis_jobs",
        ("job_id", "job_key", "job_type", "source_run_id",
         "source_observation_id", "source_status", "source_sha256",
         "source_size_bytes", "target_family", "target_analysis_version",
         "target_payload_schema_version", "target_parameters_json",
         "target_computation_key", "target_result_id", "requested_by",
         "requested_at"),
        "job_id",
    ),
    "requests": (
        "derived_analysis_job_requests",
        ("request_token", "job_id", "request_kind", "requested_by",
         "requested_at"),
        "request_token",
    ),
    "attempts": (
        "derived_analysis_job_attempts",
        ("attempt_id", "job_id", "attempt_number", "state",
         "claim_token", "requested_by", "requested_at", "started_at",
         "finished_at", "outcome", "result_id", "error"),
        "attempt_id",
    ),
}


def _table_exists(db: sqlite3.Connection, name: str) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
    ).fetchone() is not None


def _projected_rows(
    db: sqlite3.Connection, table: str, columns: tuple[str, ...], order: str,
) -> list[tuple]:
    if not _table_exists(db, table):
        return []
    available = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
    if not set(columns).issubset(available):
        raise RuntimeError(f"Legacy queue table {table} has an unexpected schema")
    selected = ", ".join(columns)
    return db.execute(f"SELECT {selected} FROM {table} ORDER BY {order}").fetchall()


def _rows_digest(rows: list[tuple]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(_canonical_json(list(row)).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def _legacy_snapshot(db: sqlite3.Connection) -> dict[str, tuple[list[tuple], str]]:
    present = {
        label: _table_exists(db, table)
        for label, (table, _columns, _order) in _LEGACY_TABLES.items()
    }
    if any(present.values()) and not all(present.values()):
        missing = ", ".join(label for label, available in present.items() if not available)
        raise RuntimeError(
            f"Legacy saved-analysis queue has an incomplete schema; missing {missing}"
        )
    snapshot = {}
    for label, (table, columns, order) in _LEGACY_TABLES.items():
        rows = _projected_rows(db, table, columns, order)
        snapshot[label] = (rows, _rows_digest(rows))
    return snapshot


def _validate_legacy_job_histories(
    jobs: list[tuple], requests: list[tuple], attempts: list[tuple],
) -> None:
    requests_by_job: dict[str, list[tuple]] = {}
    attempts_by_job: dict[str, list[tuple]] = {}
    for row in requests:
        requests_by_job.setdefault(row[1], []).append(row)
    for row in attempts:
        attempts_by_job.setdefault(row[1], []).append(row)
    for job in jobs:
        job_id = job[0]
        job_requests = requests_by_job.get(job_id, [])
        job_attempts = sorted(attempts_by_job.get(job_id, []), key=lambda row: row[2])
        initial = [row for row in job_requests if row[2] == "initial"]
        retries = [row for row in job_requests if row[2] == "retry"]
        if not initial:
            raise RuntimeError(f"Legacy saved-analysis job {job_id} has no initial request")
        if not job_attempts:
            raise RuntimeError(f"Legacy saved-analysis job {job_id} has no execution attempt")
        numbers = [int(row[2]) for row in job_attempts]
        if numbers != list(range(1, len(job_attempts) + 1)):
            raise RuntimeError(
                f"Legacy saved-analysis job {job_id} has an incomplete attempt sequence"
            )
        first = job_attempts[0]
        if not any(row[3] == first[5] and row[4] == first[6] for row in initial):
            raise RuntimeError(
                f"Legacy saved-analysis job {job_id} initial request does not match its first attempt"
            )
        retry_events = sorted((row[3], row[4]) for row in retries)
        attempt_events = sorted((row[5], row[6]) for row in job_attempts[1:])
        if retry_events != attempt_events:
            raise RuntimeError(
                f"Legacy saved-analysis job {job_id} retry history does not match its attempts"
            )


_LEGACY_FREEZE_TRIGGER_PREFIX = "pipeline_freeze_legacy_queue"


def _legacy_freeze_triggers() -> list[tuple[str, str, str]]:
    return [
        (f"{_LEGACY_FREEZE_TRIGGER_PREFIX}_{label}_{action.lower()}", table, action)
        for label, (table, _columns, _order) in _LEGACY_TABLES.items()
        for action in ("INSERT", "UPDATE", "DELETE")
    ]


def _freeze_legacy_archive(db: sqlite3.Connection) -> None:
    if not all(_table_exists(db, item[0]) for item in _LEGACY_TABLES.values()):
        return
    for name, table, action in _legacy_freeze_triggers():
        db.execute(
            f"""CREATE TRIGGER {name}
                BEFORE {action} ON {table}
                BEGIN
                    SELECT RAISE(ABORT,
                        'legacy saved-analysis queue is frozen after pipeline migration');
                END"""
        )


def _validate_legacy_freeze(db: sqlite3.Connection) -> None:
    legacy_present = all(_table_exists(db, item[0]) for item in _LEGACY_TABLES.values())
    expected = {item[0] for item in _legacy_freeze_triggers()} if legacy_present else set()
    retained = {
        row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE ?",
            (f"{_LEGACY_FREEZE_TRIGGER_PREFIX}%",),
        )
    }
    if retained != expected:
        raise RuntimeError("Legacy saved-analysis queue freeze triggers are incomplete")


def _validate_frozen_legacy_archive(db: sqlite3.Connection, marker: tuple) -> None:
    snapshot = _legacy_snapshot(db)
    expected_counts = marker[:3]
    expected_digests = marker[3:]
    labels = ("jobs", "requests", "attempts")
    actual_counts = tuple(len(snapshot[label][0]) for label in labels)
    actual_digests = tuple(snapshot[label][1] for label in labels)
    if actual_counts != expected_counts or actual_digests != expected_digests:
        raise RuntimeError(
            "The frozen legacy saved-analysis queue changed after pipeline migration"
        )
    _validate_legacy_freeze(db)


def _migrate_legacy_derived_jobs(db: sqlite3.Connection) -> None:
    marker = db.execute(
        """SELECT legacy_jobs_count, legacy_requests_count, legacy_attempts_count,
                  legacy_jobs_digest, legacy_requests_digest, legacy_attempts_digest
           FROM pipeline_job_migrations WHERE migration_id = ?""",
        (_LEGACY_MIGRATION_ID,),
    ).fetchone()
    if marker is not None:
        _validate_frozen_legacy_archive(db, marker)
        return

    for table in ("pipeline_job_requests", "pipeline_job_attempts", "pipeline_jobs"):
        if db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() is not None:
            raise RuntimeError(
                "Pipeline job storage contains data without a completed migration marker"
            )

    snapshot = _legacy_snapshot(db)
    jobs = snapshot["jobs"][0]
    requests = snapshot["requests"][0]
    attempts = snapshot["attempts"][0]
    job_ids = {row[0] for row in jobs}
    if any(row[1] not in job_ids for row in requests):
        raise RuntimeError("Legacy saved-analysis requests contain a missing job relationship")
    if any(row[1] not in job_ids for row in attempts):
        raise RuntimeError("Legacy saved-analysis attempts contain a missing job relationship")
    _validate_legacy_job_histories(jobs, requests, attempts)

    if jobs:
        db.executemany(
            """INSERT INTO pipeline_jobs (
                   job_id, job_key, job_type, source_run_id, source_observation_id,
                   source_status, source_sha256, source_size_bytes, target_family,
                   target_analysis_version, target_payload_schema_version,
                   target_parameters_json, target_computation_key, target_result_id,
                   source_kind, source_ref, definition_json, requested_by, requested_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                         'scan_run', ?, '{}', ?, ?)""",
            [row[:14] + (row[3],) + row[14:] for row in jobs],
        )
    if requests:
        db.executemany(
            """INSERT INTO pipeline_job_requests
                   (request_token, job_id, request_kind, requested_by, requested_at)
               VALUES (?, ?, ?, ?, ?)""",
            requests,
        )
    if attempts:
        db.executemany(
            """INSERT INTO pipeline_job_attempts (
                   attempt_id, job_id, attempt_number, state, claim_token,
                   requested_by, requested_at, started_at, finished_at,
                   outcome, result_id, error, output_kind, output_id
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [row + (("derived_result" if row[10] else None), row[10]) for row in attempts],
        )

    projections = {
        "jobs": ("pipeline_jobs", _LEGACY_TABLES["jobs"][1], "job_id"),
        "requests": ("pipeline_job_requests", _LEGACY_TABLES["requests"][1], "request_token"),
        "attempts": ("pipeline_job_attempts", _LEGACY_TABLES["attempts"][1], "attempt_id"),
    }
    for label, (table, columns, order) in projections.items():
        copied = _projected_rows(db, table, columns, order)
        if copied != snapshot[label][0]:
            raise RuntimeError(f"Legacy saved-analysis {label} did not copy exactly")

    _freeze_legacy_archive(db)
    _validate_legacy_freeze(db)
    db.execute(
        """INSERT INTO pipeline_job_migrations VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            _LEGACY_MIGRATION_ID, len(jobs), len(requests), len(attempts),
            snapshot["jobs"][1], snapshot["requests"][1],
            snapshot["attempts"][1], utc_now(),
        ),
    )


def _source_snapshot(db: sqlite3.Connection, run_id: str, local: Path | None = None) -> dict:
    require_active_encounter(
        db, source_family=NMAP_SCAN_RUN, encounter_id=run_id,
    )
    row = db.execute("SELECT status FROM scan_runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None:
        raise KeyError("Scan run not found")
    status = str(row[0] or "")
    if status not in NMAP_ANALYSIS_TERMINAL_STATES:
        raise DerivedJobConflict("Only a finalized scan can prepare saved analysis")
    rows = _scan_xml_rows(db, run_id)
    if local is not None:
        require_local_scan_claim(local, run_id, status, rows)
    problem = scan_registration_problem(db, run_id, rows)
    if problem:
        raise DerivedJobConflict(problem[1])
    observation_id, digest, size_bytes = rows[0]
    parameters = dict(NMAP_BASE_PARAMETERS)
    identity = derived_result_identity(
        family=NMAP_BASE_ANALYSIS_FAMILY,
        analysis_version=NMAP_BASE_ANALYSIS_VERSION,
        payload_schema_version=NMAP_BASE_PAYLOAD_SCHEMA_VERSION,
        parameters=parameters,
        inputs=[{
            "role": "nmap_xml", "kind": "artifact_sha256", "identity": digest,
            "metadata": {"media_family": "nmap_xml"},
        }],
    )
    frozen = {
        "job_type": JOB_TYPE,
        "source_run_id": run_id,
        "source_observation_id": observation_id,
        "source_status": status,
        "source_sha256": digest,
        "source_size_bytes": int(size_bytes),
        "target_family": NMAP_BASE_ANALYSIS_FAMILY,
        "target_analysis_version": NMAP_BASE_ANALYSIS_VERSION,
        "target_payload_schema_version": NMAP_BASE_PAYLOAD_SCHEMA_VERSION,
        "target_parameters_json": _canonical_json(parameters),
        "target_computation_key": identity.computation_key,
        "target_result_id": identity.result_id,
    }
    frozen["job_key"] = _job_key(frozen)
    return frozen


def _require_active_job_source(
    db: sqlite3.Connection, job: sqlite3.Row | tuple,
) -> None:
    source_kind = str(job[13] or "")
    if source_kind == "nmap_import":
        source_family = NMAP_IMPORT
        encounter_id = str(job[3] or "")
    elif source_kind in {"nmap_scan", "scan_run"}:
        source_family = NMAP_SCAN_RUN
        encounter_id = str(job[2] or job[14] or "")
    elif source_kind in {
        "device_config_upload", "device_collection", "device_configuration",
    }:
        source_family = DEVICE_COLLECTION
        encounter_id = str(job[2] or "")
    else:
        return
    if not encounter_id:
        raise DerivedJobConflict("The Nmap evidence encounter identity is unavailable")
    require_active_encounter(
        db, source_family=source_family, encounter_id=encounter_id,
    )


def _attempt_dict(row) -> dict | None:
    if row is None:
        return None
    keys = (
        "attempt_id", "attempt_number", "state", "requested_by", "requested_at",
        "started_at", "finished_at", "outcome", "result_id", "output_kind",
        "output_id", "error", "lease_epoch", "lease_expires_at",
    )
    attempt = dict(zip(keys, row))
    attempt["recovery_attempt"] = attempt["requested_by"] == "system-recovery"
    attempt["coordination_state"] = (
        "protected" if attempt["state"] == "running" and attempt["lease_epoch"]
        else "not_active"
    )
    return attempt


def _job_dict(db: sqlite3.Connection, row) -> dict:
    latest = db.execute(
        """SELECT attempt_id, attempt_number, state, requested_by, requested_at,
                  started_at, finished_at, outcome, result_id, output_kind,
                  output_id, error, lease_epoch, lease_expires_at
           FROM pipeline_job_attempts WHERE job_id = ?
           ORDER BY attempt_number DESC LIMIT 1""",
        (row[0],),
    ).fetchone()
    attempts = db.execute(
        "SELECT COUNT(*) FROM pipeline_job_attempts WHERE job_id = ?", (row[0],)
    ).fetchone()[0]
    return {
        "job_id": row[0], "job_type": row[1], "source_run_id": row[2],
        "source_observation_id": row[3], "source_status": row[4],
        "source_sha256": row[5], "source_size_bytes": row[6],
        "target_family": row[7], "target_analysis_version": row[8],
        "target_payload_schema_version": row[9], "target_result_id": row[10],
        "requested_by": row[11], "requested_at": row[12],
        "source_kind": row[13], "source_ref": row[14],
        "definition": json.loads(row[15] or "{}"),
        "attempt_count": attempts, "latest_attempt": _attempt_dict(latest),
    }


_JOB_COLUMNS = """job_id, job_type, source_run_id, source_observation_id,
 source_status, source_sha256, source_size_bytes, target_family,
 target_analysis_version, target_payload_schema_version, target_result_id,
 requested_by, requested_at, source_kind, source_ref, definition_json"""


def enqueue_nmap_base_job(
    db_path: Path, run_id: str, *, request_token: str, requested_by: str,
) -> dict:
    init_derived_job_storage(db_path)
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        raise ValueError("Invalid scan run identifier")
    token = _request_token(request_token)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        result = _enqueue_nmap_base_job_on_connection(
            db, run_id, token=token, requested_by=requested_by,
        )
    start_derived_job_worker(db_path)
    return result


def _enqueue_nmap_base_job_on_connection(
    db: sqlite3.Connection, run_id: str, *, token: str, requested_by: str,
) -> dict:
    now = utc_now()
    frozen = _source_snapshot(db, run_id)
    prior = db.execute(
        "SELECT job_id, request_kind FROM pipeline_job_requests WHERE request_token = ?",
        (token,),
    ).fetchone()
    if prior is not None:
        job = db.execute(
            f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_id = ?", (prior[0],)
        ).fetchone()
        if job is None or prior[1] != "initial" or job[2] != run_id or job[3] != frozen["source_observation_id"]:
            raise DerivedJobConflict("That request token is already used for different work")
        return _job_dict(db, job)
    existing = db.execute(
        f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_key = ?",
        (frozen["job_key"],),
    ).fetchone()
    if existing is None:
        job_id = f"analysis_job_{uuid.uuid4().hex}"
        db.execute(
            """INSERT INTO pipeline_jobs (
                   job_id, job_key, job_type, source_run_id, source_observation_id,
                   source_status, source_sha256, source_size_bytes, target_family,
                   target_analysis_version, target_payload_schema_version,
                   target_parameters_json, target_computation_key, target_result_id,
                   source_kind, source_ref, definition_json, requested_by, requested_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'scan_run', ?, '{}', ?, ?)""",
            (job_id, frozen["job_key"], frozen["job_type"], run_id,
             frozen["source_observation_id"], frozen["source_status"],
             frozen["source_sha256"], frozen["source_size_bytes"],
             frozen["target_family"], frozen["target_analysis_version"],
             frozen["target_payload_schema_version"], frozen["target_parameters_json"],
             frozen["target_computation_key"], frozen["target_result_id"],
             run_id, requested_by, now),
        )
        db.execute(
            """INSERT INTO pipeline_job_attempts (
                   attempt_id, job_id, attempt_number, state, requested_by, requested_at
               ) VALUES (?, ?, 1, 'queued', ?, ?)""",
            (f"analysis_attempt_{uuid.uuid4().hex}", job_id, requested_by, now),
        )
        existing = db.execute(
            f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
    db.execute(
        """INSERT INTO pipeline_job_requests (
               request_token, job_id, request_kind, requested_by, requested_at
           ) VALUES (?, ?, 'initial', ?, ?)""",
        (token, existing[0], requested_by, now),
    )
    return _job_dict(db, existing)


def _automatic_nmap_base_candidate(db: sqlite3.Connection):
    """One finalized marked encounter, regardless of its scope decision.

    The existing immutable intake receipt proves successful finalization; a
    registered file alone can precede that boundary. Existing jobs of any state
    prevent automatic retries or version-driven recalculation.
    """
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'scan_runs'"
    ).fetchone() is None:
        return None
    active_clause, active_parameters = active_encounter_sql(
        NMAP_SCAN_RUN, "source.source_id",
    )
    return db.execute(
        f"""SELECT source.source_id, source.marked_by
           FROM pipeline_intake_sources source
           JOIN scan_runs run ON run.run_id = source.source_id
           WHERE source.source_kind = ? AND source.policy_version = ?
             AND run.status = 'completed'
             AND {active_clause}
             AND EXISTS (
                 SELECT 1 FROM pipeline_admission_intents intent
                 WHERE intent.source_id = source.source_id AND intent.intent_kind = ?
                   AND intent.policy_version = source.policy_version
             )
             AND 1 = (
                 SELECT COUNT(*) FROM artifact_observations observation
                 JOIN artifact_registry artifact ON artifact.sha256 = observation.sha256
                 WHERE observation.source_kind = 'nmap_scan'
                   AND observation.source_ref = source.source_id
                   AND observation.original_filename = 'scan.xml'
             )
             AND NOT EXISTS (
                 SELECT 1 FROM pipeline_jobs job
                 WHERE job.source_run_id = source.source_id AND job.job_type = ?
             )
           ORDER BY source.marked_at, source.source_id LIMIT 1""",
        (AUTOMATED_NMAP_SOURCE, NMAP_INGESTION_POLICY_VERSION, *active_parameters,
         AUTOMATED_NMAP_INTENT, JOB_TYPE),
    ).fetchone()


def dispatch_next_automatic_nmap_base_analysis(db_path: Path) -> bool:
    """Prepare one retained scan locally; never contact targets or infer scope."""
    init_pipeline_intake_storage(db_path)
    init_derived_job_storage(db_path)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        candidate = _automatic_nmap_base_candidate(db)
        if candidate is None:
            return False
        _enqueue_nmap_base_job_on_connection(
            db, candidate[0], token=f"automatic-nmap-base:{candidate[0]}",
            requested_by=candidate[1],
        )
    return True


def _nmap_scope_snapshot(
    db: sqlite3.Connection,
    assignment_id: str,
    *,
    required_source_kind: str,
    automated_context: dict | None = None,
) -> dict:
    row = db.execute(
        """SELECT assignment.artifact_observation_id, assignment.scope_id,
                  assignment.revision, assignment.event_kind,
                  assignment.assignment_mode, observation.sha256,
                  observation.source_kind, observation.source_ref,
                  artifact.size_bytes, scope.active
           FROM artifact_scope_assignments assignment
           JOIN artifact_observations observation
             ON observation.observation_id = assignment.artifact_observation_id
           JOIN artifact_registry artifact ON artifact.sha256 = observation.sha256
           JOIN network_scopes scope ON scope.scope_id = assignment.scope_id
           WHERE assignment.assignment_id = ?""",
        (assignment_id,),
    ).fetchone()
    if row is None:
        raise KeyError("Eligible Nmap scope assignment does not exist")
    if row[6] != required_source_kind:
        raise DerivedJobConflict("The assignment is not for the expected Nmap evidence source")
    require_active_encounter(
        db,
        source_family=(NMAP_SCAN_RUN if required_source_kind == "nmap_scan" else NMAP_IMPORT),
        encounter_id=(str(row[7]) if required_source_kind == "nmap_scan" else str(row[0])),
    )
    if db.execute(
        "SELECT 1 FROM artifact_scope_assignments WHERE supersedes_assignment_id = ?",
        (assignment_id,),
    ).fetchone():
        raise DerivedJobConflict("The selected scope assignment is no longer current")
    if not bool(row[9]):
        raise DerivedJobConflict("The selected Network Scope is archived")
    definition = {
        "assignment_id": assignment_id,
        "scope_id": row[1],
        "assignment_revision": int(row[2]),
        "assignment_event_kind": row[3],
        "assignment_mode": row[4],
        "parser_version": NMAP_ENDPOINT_PARSER,
    }
    if automated_context is not None:
        definition["automated_scope_context"] = automated_context
    source_run_id = row[7] if required_source_kind == "nmap_scan" else None
    frozen = {
        "job_type": NMAP_SCOPE_JOB_TYPE,
        "source_run_id": source_run_id,
        "source_observation_id": row[0],
        "source_status": "completed" if source_run_id else "assigned",
        "source_sha256": row[5],
        "source_size_bytes": int(row[8]),
        "target_family": NMAP_SCOPE_TARGET_FAMILY,
        "target_analysis_version": NMAP_ENDPOINT_PARSER,
        "target_payload_schema_version": NMAP_SCOPE_PAYLOAD_SCHEMA_VERSION,
        "target_parameters_json": "{}",
        "target_computation_key": None,
        "target_result_id": None,
        "source_kind": row[6],
        "source_ref": row[7],
        "definition_json": _canonical_json(definition),
    }
    frozen["job_key"] = _job_key(frozen)
    return frozen


def _enqueue_scope_snapshot(
    db: sqlite3.Connection,
    frozen: dict,
    *,
    request_token: str,
    requested_by: str,
    allow_retry: bool = True,
) -> dict:
    now = utc_now()
    prior = db.execute(
        "SELECT job_id, request_kind FROM pipeline_job_requests WHERE request_token = ?",
        (request_token,),
    ).fetchone()
    if prior is not None:
        job = db.execute(
            f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_id = ?", (prior[0],)
        ).fetchone()
        if job is None or job[1] != frozen["job_type"] or job[3] != frozen["source_observation_id"]:
            raise DerivedJobConflict("That request token is already used for different work")
        if job[15] != frozen["definition_json"]:
            raise DerivedJobConflict("That request token is already used for different work")
        return _job_dict(db, job)

    job = db.execute(
        f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_key = ?",
        (frozen["job_key"],),
    ).fetchone()
    request_kind = "initial"
    if job is None:
        job_id = f"pipeline_job_{uuid.uuid4().hex}"
        db.execute(
            """INSERT INTO pipeline_jobs (
                   job_id, job_key, job_type, source_run_id, source_observation_id,
                   source_status, source_sha256, source_size_bytes, target_family,
                   target_analysis_version, target_payload_schema_version,
                   target_parameters_json, target_computation_key, target_result_id,
                   source_kind, source_ref, definition_json, requested_by, requested_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (job_id, frozen["job_key"], frozen["job_type"], frozen["source_run_id"],
             frozen["source_observation_id"], frozen["source_status"],
             frozen["source_sha256"], frozen["source_size_bytes"],
             frozen["target_family"], frozen["target_analysis_version"],
             frozen["target_payload_schema_version"], frozen["target_parameters_json"],
             frozen["target_computation_key"], frozen["target_result_id"],
             frozen["source_kind"], frozen["source_ref"], frozen["definition_json"],
             requested_by, now),
        )
        db.execute(
            """INSERT INTO pipeline_job_attempts (
                   attempt_id, job_id, attempt_number, state, requested_by, requested_at
               ) VALUES (?, ?, 1, 'queued', ?, ?)""",
            (f"pipeline_attempt_{uuid.uuid4().hex}", job_id, requested_by, now),
        )
        job = db.execute(
            f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
    else:
        latest = db.execute(
            """SELECT attempt_number, state FROM pipeline_job_attempts
               WHERE job_id = ? ORDER BY attempt_number DESC LIMIT 1""",
            (job[0],),
        ).fetchone()
        if latest is None:
            raise DerivedJobConflict("The retained processing job has no attempt history")
        if not allow_retry:
            return _job_dict(db, job)
        if latest[1] in {"failed", "interrupted"}:
            request_kind = "retry"
            db.execute(
                """INSERT INTO pipeline_job_attempts (
                       attempt_id, job_id, attempt_number, state, requested_by, requested_at
                   ) VALUES (?, ?, ?, 'queued', ?, ?)""",
                (f"pipeline_attempt_{uuid.uuid4().hex}", job[0], int(latest[0]) + 1,
                 requested_by, now),
            )
    db.execute(
        """INSERT INTO pipeline_job_requests (
               request_token, job_id, request_kind, requested_by, requested_at
           ) VALUES (?, ?, ?, ?, ?)""",
        (request_token, job[0], request_kind, requested_by, now),
    )
    return _job_dict(db, job)


def _enqueue_searchsploit_candidate_job_on_connection(
    db: sqlite3.Connection,
    *,
    source_run_id: str | None,
    source_observation_id: str,
    source_status: str,
    source_sha256: str,
    source_size_bytes: int,
    source_kind: str,
    source_ref: str,
    provider: dict,
    requested_by: str,
) -> None:
    """Atomically append the offline-candidate stage after scoped Nmap ingestion."""
    now = utc_now()
    ready = bool(provider.get("available") and provider.get("provider_key"))
    identity = candidate_result_identity(source_sha256, provider) if ready else None
    definition = {
        "provider": provider,
        "automatic_supported_intake": True,
    }
    frozen = {
        "job_type": SEARCHSPLOIT_CANDIDATE_JOB_TYPE,
        "source_run_id": source_run_id,
        "source_observation_id": source_observation_id,
        "source_status": source_status,
        "source_sha256": source_sha256,
        "source_size_bytes": int(source_size_bytes),
        "target_family": SEARCHSPLOIT_CANDIDATES_FAMILY,
        "target_analysis_version": SEARCHSPLOIT_CANDIDATES_VERSION,
        "target_payload_schema_version": SEARCHSPLOIT_CANDIDATES_SCHEMA_VERSION,
        "target_parameters_json": _canonical_json(
            dict(SEARCHSPLOIT_CANDIDATES_PARAMETERS)
        ),
        "target_computation_key": identity.computation_key if identity else None,
        "target_result_id": identity.result_id if identity else None,
        "source_kind": source_kind,
        "source_ref": source_ref,
        "definition_json": _canonical_json(definition),
    }
    frozen["job_key"] = _job_key(frozen)
    existing = db.execute(
        "SELECT job_id FROM pipeline_jobs WHERE job_key = ?", (frozen["job_key"],)
    ).fetchone()
    if existing is not None:
        return
    job_id = f"pipeline_job_{uuid.uuid4().hex}"
    db.execute(
        """INSERT INTO pipeline_jobs (
               job_id, job_key, job_type, source_run_id, source_observation_id,
               source_status, source_sha256, source_size_bytes, target_family,
               target_analysis_version, target_payload_schema_version,
               target_parameters_json, target_computation_key, target_result_id,
               source_kind, source_ref, definition_json, requested_by, requested_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            job_id, frozen["job_key"], frozen["job_type"], source_run_id,
            source_observation_id, source_status, source_sha256,
            int(source_size_bytes), frozen["target_family"],
            frozen["target_analysis_version"],
            frozen["target_payload_schema_version"],
            frozen["target_parameters_json"], frozen["target_computation_key"],
            frozen["target_result_id"], source_kind, source_ref,
            frozen["definition_json"], requested_by, now,
        ),
    )
    attempt_id = f"pipeline_attempt_{uuid.uuid4().hex}"
    if ready:
        db.execute(
            """INSERT INTO pipeline_job_attempts (
                   attempt_id, job_id, attempt_number, state, requested_by, requested_at
               ) VALUES (?, ?, 1, 'queued', ?, ?)""",
            (attempt_id, job_id, requested_by, now),
        )
    else:
        db.execute(
            """INSERT INTO pipeline_job_attempts (
                   attempt_id, job_id, attempt_number, state, requested_by, requested_at,
                   finished_at, error
               ) VALUES (?, ?, 1, 'failed', ?, ?, ?, ?)""",
            (
                attempt_id, job_id, requested_by, now, now,
                provider.get("message")
                or "Offline Exploit-DB was unavailable when this evidence was processed.",
            ),
        )
    db.execute(
        """INSERT INTO pipeline_job_requests (
               request_token, job_id, request_kind, requested_by, requested_at
           ) VALUES (?, ?, 'initial', ?, ?)""",
        (
            f"automatic-searchsploit:{source_observation_id}:"
            f"{provider.get('provider_key') or 'unavailable'}",
            job_id, requested_by, now,
        ),
    )


def enqueue_manual_nmap_scope_job(
    db_path: Path,
    assignment_id: str,
    *,
    request_token: str,
    requested_by: str,
) -> dict:
    init_derived_job_storage(db_path)
    token = _request_token(request_token)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        result = _enqueue_manual_nmap_scope_job(
            db, assignment_id, request_token=token, requested_by=requested_by,
        )
    start_derived_job_worker(db_path)
    return result


def enqueue_automated_nmap_scope_job(
    db_path: Path,
    run_id: str,
    *,
    request_token: str,
    requested_by: str,
) -> dict:
    from app.automated_nmap_foundation import init_automated_nmap_foundation_storage

    init_automated_nmap_foundation_storage(db_path)
    init_derived_job_storage(db_path)
    token = _request_token(request_token)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        result, _ = _enqueue_automated_nmap_scope_job(
            db, run_id, request_token=token, requested_by=requested_by,
        )
    start_derived_job_worker(db_path)
    return result


def _enqueue_manual_nmap_scope_job(
    db: sqlite3.Connection,
    assignment_id: str,
    *,
    request_token: str,
    requested_by: str,
) -> dict:
    frozen = _nmap_scope_snapshot(
        db, assignment_id, required_source_kind="nmap_import",
    )
    return _enqueue_scope_snapshot(
        db, frozen, request_token=request_token, requested_by=requested_by,
    )


def _enqueue_automated_nmap_scope_job(
    db: sqlite3.Connection,
    run_id: str,
    *,
    request_token: str,
    requested_by: str,
    allow_retry: bool = True,
) -> tuple[dict, str]:
    from app.automated_nmap_foundation import _ensure_inherited_assignment, _run_evidence

    evidence = _run_evidence(db, run_id)
    assignment_id = _ensure_inherited_assignment(db, evidence, requested_by)
    context = {
        "run_id": run_id,
        "scope_id": evidence["scope_id"],
        "scope_label": evidence["scope_label"],
        "scope_version": evidence["scope_version"],
        "scope_recorded_at": evidence["scope_recorded_at"],
    }
    frozen = _nmap_scope_snapshot(
        db,
        assignment_id,
        required_source_kind="nmap_scan",
        automated_context=context,
    )
    if frozen["source_run_id"] != run_id or frozen["source_observation_id"] != evidence["observation_id"]:
        raise DerivedJobConflict("The inherited scan assignment changed before it was queued")
    return (
        _enqueue_scope_snapshot(
            db, frozen, request_token=request_token, requested_by=requested_by,
            allow_retry=allow_retry,
        ),
        assignment_id,
    )


def _manual_contract_from_frozen(frozen: dict) -> dict:
    definition = json.loads(frozen["definition_json"] or "{}")
    return {
        "intent_kind": MANUAL_NMAP_INTENT,
        "source_kind": frozen["source_kind"],
        "source_ref": frozen["source_ref"],
        "observation_id": frozen["source_observation_id"],
        "source_sha256": frozen["source_sha256"],
        "source_size_bytes": int(frozen["source_size_bytes"]),
        "assignment_id": definition.get("assignment_id"),
        "scope_id": definition.get("scope_id"),
        "assignment_revision": definition.get("assignment_revision"),
        "assignment_event_kind": definition.get("assignment_event_kind"),
        "assignment_mode": definition.get("assignment_mode"),
        "target_family": frozen["target_family"],
        "target_analysis_version": frozen["target_analysis_version"],
        "target_payload_schema_version": frozen["target_payload_schema_version"],
        "target_parameters": json.loads(frozen["target_parameters_json"] or "{}"),
    }


def _automated_contract_from_evidence(evidence: dict) -> dict:
    return {
        "intent_kind": AUTOMATED_NMAP_INTENT,
        "source_kind": "nmap_scan",
        "run_id": evidence["run_id"],
        "source_status": evidence["run_status"],
        "observation_id": evidence["observation_id"],
        "source_sha256": evidence["sha256"],
        "source_size_bytes": evidence["size_bytes"],
        "scope_id": evidence["scope_id"],
        "scope_label": evidence["scope_label"],
        "scope_version": evidence["scope_version"],
        "scope_recorded_at": evidence["scope_recorded_at"],
        "target_family": NMAP_SCOPE_TARGET_FAMILY,
        "target_analysis_version": NMAP_ENDPOINT_PARSER,
        "target_payload_schema_version": NMAP_SCOPE_PAYLOAD_SCHEMA_VERSION,
        "target_parameters": {},
        "eligibility_reasons": [],
    }


def _device_summary_snapshot(
    db: sqlite3.Connection, run_id: str, *, intent_kind: str,
) -> tuple[dict, dict]:
    require_active_encounter(
        db, source_family=DEVICE_COLLECTION, encounter_id=run_id,
    )
    contract, _context = _device_authority_contract(
        db, run_id, intent_kind=intent_kind,
    )
    observation_kind = (
        "device_config_upload"
        if intent_kind == MANUAL_DEVICE_INTENT else "device_collection"
    )
    frozen = {
        "job_type": DEVICE_SUMMARY_JOB_TYPE,
        "source_run_id": run_id,
        "source_observation_id": contract["source_observation_id"],
        "source_status": "active",
        "source_sha256": contract["source_sha256"],
        "source_size_bytes": int(contract["source_size_bytes"]),
        "target_family": DEVICE_SUMMARY_FAMILY,
        "target_analysis_version": DEVICE_SUMMARY_VERSION,
        "target_payload_schema_version": DEVICE_SUMMARY_SCHEMA_VERSION,
        "target_parameters_json": _canonical_json(dict(DEVICE_SUMMARY_PARAMETERS)),
        "target_computation_key": None,
        "target_result_id": None,
        "source_kind": observation_kind,
        "source_ref": run_id,
        "definition_json": _canonical_json(contract),
    }
    frozen["job_key"] = _job_key(frozen)
    return frozen, contract


def recover_outdated_device_summary_jobs(db_path: Path) -> list[str]:
    """Queue the current parser for active collections completed by an older parser."""
    init_derived_job_storage(db_path)
    recovered: list[str] = []
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        active_clause, active_parameters = active_encounter_sql(
            DEVICE_COLLECTION, "authority.run_id",
        )
        rows = db.execute(
            f"""SELECT DISTINCT authority.run_id, authority.selection_contract,
                              COALESCE(observation.actor, 'nct-contract-reconciliation')
                   FROM device_collection_authority authority
                   JOIN artifact_observations observation
                     ON observation.observation_id = authority.artifact_observation_id
                   JOIN pipeline_jobs old_job
                     ON old_job.source_run_id = authority.run_id
                    AND old_job.job_type = ?
                    AND old_job.target_family = ?
                    AND old_job.target_analysis_version IN (?, ?)
                   JOIN pipeline_job_attempts old_attempt
                     ON old_attempt.job_id = old_job.job_id
                    AND old_attempt.state = 'completed'
                    AND old_attempt.output_kind = 'derived_result'
                    AND old_attempt.output_id IS NOT NULL
                  WHERE authority.state = 'active'
                    AND {active_clause}
                    AND NOT EXISTS (
                        SELECT 1 FROM pipeline_jobs current_job
                         WHERE current_job.source_run_id = authority.run_id
                           AND current_job.job_type = ?
                           AND current_job.target_family = ?
                           AND current_job.target_analysis_version = ?
                           AND current_job.target_payload_schema_version = ?
                           AND current_job.target_parameters_json = ?
                    )
                  ORDER BY authority.run_id""",
            (
                DEVICE_SUMMARY_JOB_TYPE, DEVICE_SUMMARY_FAMILY,
                LEGACY_DEVICE_SUMMARY_VERSION, PREVIOUS_DEVICE_SUMMARY_VERSION,
                *active_parameters,
                DEVICE_SUMMARY_JOB_TYPE, DEVICE_SUMMARY_FAMILY,
                DEVICE_SUMMARY_VERSION, DEVICE_SUMMARY_SCHEMA_VERSION,
                _canonical_json(dict(DEVICE_SUMMARY_PARAMETERS)),
            ),
        ).fetchall()
        for run_id, selection_contract, requested_by in rows:
            intent_kind = {
                "manual-upload-single-file:1": MANUAL_DEVICE_INTENT,
                "collected-device-multi-file:1": COLLECTED_DEVICE_INTENT,
            }.get(str(selection_contract))
            if intent_kind is None:
                continue
            db.execute("SAVEPOINT recover_device_summary")
            try:
                frozen, _contract = _device_summary_snapshot(
                    db, str(run_id), intent_kind=intent_kind,
                )
                _enqueue_scope_snapshot(
                    db,
                    frozen,
                    request_token=(
                        f"automatic-device-summary-contract:{run_id}:"
                        f"{DEVICE_SUMMARY_VERSION}"
                    ),
                    requested_by=str(requested_by or "nct-contract-reconciliation"),
                    allow_retry=False,
                )
            except (RetiredEvidenceDependency, ValueError, KeyError) as exc:
                db.execute("ROLLBACK TO SAVEPOINT recover_device_summary")
                db.execute("RELEASE SAVEPOINT recover_device_summary")
                logging.getLogger(__name__).warning(
                    "Skipped device-summary contract recovery for run %s: %s",
                    run_id,
                    exc,
                )
                continue
            db.execute("RELEASE SAVEPOINT recover_device_summary")
            recovered.append(str(run_id))
    return recovered


def _device_observation_snapshot(
    db: sqlite3.Connection, assignment_id: str,
) -> tuple[dict, dict]:
    from app.device_observations import assignment_contract_on_connection

    contract = assignment_contract_on_connection(db, assignment_id)
    assignment = contract["assignment"]
    require_active_encounter(
        db,
        source_family=DEVICE_COLLECTION,
        encounter_id=str(assignment["run_id"]),
    )
    authority = contract["authority"]
    configuration = next(
        (
            item for item in authority["authority_inputs"]
            if item["role"] in {"configuration", "configuration_and_raw_output"}
            and item["source_kind"] == "artifact_file"
        ),
        None,
    )
    if configuration is None:
        raise DerivedJobConflict("Device observation has no selected configuration")
    summary = db.execute(
        """SELECT attempt.output_id
           FROM pipeline_jobs job
           JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
           WHERE job.job_type = ? AND job.source_run_id = ?
             AND attempt.state = 'completed'
             AND attempt.output_kind = 'derived_result'
             AND attempt.output_id IS NOT NULL
           ORDER BY attempt.attempt_number DESC LIMIT 1""",
        (DEVICE_SUMMARY_JOB_TYPE, assignment["run_id"]),
    ).fetchone()
    if summary is None:
        raise DerivedJobConflict(
            "Reusable device analysis is not complete for scoped normalization"
        )
    definition = {
        "assignment_contract": contract,
        "summary_result_id": summary[0],
    }
    frozen = {
        "job_type": DEVICE_INTERFACE_JOB_TYPE,
        "source_run_id": assignment["run_id"],
        "source_observation_id": configuration["observation_id"],
        "source_status": "active",
        "source_sha256": configuration["sha256"],
        "source_size_bytes": int(configuration["size_bytes"]),
        "target_family": DEVICE_INTERFACE_TARGET_FAMILY,
        "target_analysis_version": contract["extractor_version"],
        "target_payload_schema_version": DEVICE_INTERFACE_SCHEMA_VERSION,
        "target_parameters_json": "{}",
        "target_computation_key": None,
        "target_result_id": summary[0],
        "source_kind": "device_configuration",
        "source_ref": assignment_id,
        "definition_json": _canonical_json(definition),
    }
    frozen["job_key"] = _job_key(frozen)
    return frozen, contract


def _device_vlan_snapshot(contract: dict) -> dict:
    required = {
        "run_id", "source_observation_id", "source_status", "source_sha256",
        "source_size_bytes", "target_job_type", "target_family",
        "target_analysis_version", "target_payload_schema_version",
        "target_parameters", "target_result_id", "source_kind", "source_ref",
        "job_definition",
    }
    if not isinstance(contract, dict) or not required.issubset(contract):
        raise DerivedJobConflict("The retained device VLAN contract is incomplete")
    frozen = {
        "job_type": contract["target_job_type"],
        "source_run_id": contract["run_id"],
        "source_observation_id": contract["source_observation_id"],
        "source_status": contract["source_status"],
        "source_sha256": contract["source_sha256"],
        "source_size_bytes": int(contract["source_size_bytes"]),
        "target_family": contract["target_family"],
        "target_analysis_version": contract["target_analysis_version"],
        "target_payload_schema_version": int(contract["target_payload_schema_version"]),
        "target_parameters_json": _canonical_json(contract["target_parameters"]),
        "target_computation_key": None,
        "target_result_id": contract["target_result_id"],
        "source_kind": contract["source_kind"],
        "source_ref": contract["source_ref"],
        "definition_json": _canonical_json(contract["job_definition"]),
    }
    if (
        frozen["job_type"] != DEVICE_VLAN_JOB_TYPE
        or frozen["target_family"] != DEVICE_VLAN_TARGET_FAMILY
        or frozen["target_analysis_version"] != DEVICE_VLAN_EXTRACTOR
        or frozen["target_payload_schema_version"] != DEVICE_VLAN_SCHEMA_VERSION
        or frozen["target_parameters_json"] != "{}"
    ):
        raise DerivedJobConflict("The retained device VLAN target contract is unsupported")
    frozen["job_key"] = _job_key(frozen)
    return frozen


def _dispatch_next_device_vlan_intake_on_connection(db: sqlite3.Connection) -> bool:
    row = db.execute(
        """SELECT intent_id, assignment_id, policy_version, actor, request_token,
                  contract_json
             FROM device_vlan_admission_intents
            WHERE state = 'pending'
            ORDER BY created_at, intent_id LIMIT 1"""
    ).fetchone()
    if row is None:
        return False
    intent_id, assignment_id = row[0], row[1]
    db.execute(
        """UPDATE device_vlan_admission_intents
              SET activity_state = 'waiting', updated_at = ?, last_error = NULL
            WHERE intent_id = ? AND state = 'pending'""",
        (utc_now(), intent_id),
    )
    db.execute("SAVEPOINT device_vlan_admission")
    try:
        contract = json.loads(row[5] or "{}")
        require_active_encounter(
            db,
            source_family=DEVICE_COLLECTION,
            encounter_id=str(contract.get("run_id") or ""),
        )
        if (
            int(row[2]) != DEVICE_VLAN_POLICY_VERSION
            or contract.get("assignment_id") != assignment_id
        ):
            raise DerivedJobConflict("The device VLAN intake contract is unsupported")
        frozen = _device_vlan_snapshot(contract)
        job = _enqueue_scope_snapshot(
            db, frozen, request_token=row[4], requested_by=row[3], allow_retry=False,
        )
        admit_device_vlan_observation_intent(
            db, assignment_id=assignment_id, job_id=job["job_id"], admitted_at=utc_now(),
        )
        db.execute("RELEASE device_vlan_admission")
    except (KeyError, ValueError, json.JSONDecodeError) as exc:
        db.execute("ROLLBACK TO device_vlan_admission")
        db.execute("RELEASE device_vlan_admission")
        db.execute(
            """UPDATE device_vlan_admission_intents
                  SET state = 'blocked', activity_state = 'blocked', updated_at = ?,
                      last_error = ?
                WHERE intent_id = ? AND state = 'pending'""",
            (utc_now(), (str(exc).strip() or exc.__class__.__name__)[:2000], intent_id),
        )
    return True


def dispatch_next_pipeline_intake(db_path: Path) -> bool:
    """Admit one explicitly marked pending source without scanning historical rows."""
    from app.automated_nmap_foundation import (
        AutomatedNmapFoundationConflict,
        _run_evidence,
        init_automated_nmap_foundation_storage,
    )

    init_automated_nmap_foundation_storage(db_path)
    init_derived_job_storage(db_path)
    init_device_vlan_observation_storage(db_path)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT intent_id, intent_kind, source_id, policy_version,
                      assignment_id, actor, request_token, contract_json
               FROM pipeline_admission_intents
               WHERE state = 'pending'
               ORDER BY created_at, intent_id LIMIT 1"""
        ).fetchone()
        if row is None:
            return _dispatch_next_device_vlan_intake_on_connection(db)
        intent_id, intent_kind, source_id = row[0], row[1], row[2]
        db.execute(
            """UPDATE pipeline_admission_intents
               SET activity_state = 'waiting', updated_at = ?, last_error = NULL
               WHERE intent_id = ? AND state = 'pending'""",
            (utc_now(), intent_id),
        )
        db.execute("SAVEPOINT pipeline_admission")
        try:
            if (
                intent_kind in {MANUAL_NMAP_INTENT, AUTOMATED_NMAP_INTENT}
                and int(row[3]) != NMAP_INGESTION_POLICY_VERSION
            ):
                raise DerivedJobConflict("The intake policy version is no longer supported")
            retained_contract = json.loads(row[7] or "{}")
            if intent_kind == MANUAL_NMAP_INTENT:
                assignment_id = row[4]
                if not assignment_id:
                    raise DerivedJobConflict("The manual intake assignment is unavailable")
                frozen = _nmap_scope_snapshot(
                    db, assignment_id, required_source_kind="nmap_import",
                )
                if _manual_contract_from_frozen(frozen) != retained_contract:
                    raise DerivedJobConflict("The manual intake contract changed before admission")
                job = _enqueue_scope_snapshot(
                    db, frozen, request_token=row[6], requested_by=row[5],
                    allow_retry=False,
                )
                resolved_assignment_id = assignment_id
            elif intent_kind == AUTOMATED_NMAP_INTENT:
                evidence = _run_evidence(db, source_id)
                if not evidence["eligible"]:
                    raise AutomatedNmapFoundationConflict(
                        "; ".join(evidence["eligibility_reasons"])
                    )
                if _automated_contract_from_evidence(evidence) != retained_contract:
                    raise DerivedJobConflict("The automated intake contract changed before admission")
                job, resolved_assignment_id = _enqueue_automated_nmap_scope_job(
                    db,
                    source_id,
                    request_token=row[6],
                    requested_by=row[5],
                    allow_retry=False,
                )
            elif intent_kind in {MANUAL_DEVICE_INTENT, COLLECTED_DEVICE_INTENT}:
                if int(row[3]) != DEVICE_INGESTION_POLICY_VERSION:
                    raise DerivedJobConflict(
                        "The device intake policy version is no longer supported"
                    )
                frozen, current_contract = _device_summary_snapshot(
                    db, source_id, intent_kind=intent_kind,
                )
                if current_contract != retained_contract:
                    raise DerivedJobConflict(
                        "The device summary intake contract changed before admission"
                    )
                job = _enqueue_scope_snapshot(
                    db, frozen, request_token=row[6], requested_by=row[5],
                    allow_retry=False,
                )
                resolved_assignment_id = None
            elif intent_kind == DEVICE_OBSERVATION_INTENT:
                if int(row[3]) != DEVICE_INGESTION_POLICY_VERSION:
                    raise DerivedJobConflict(
                        "The device intake policy version is no longer supported"
                    )
                assignment_id = row[4]
                if not assignment_id:
                    raise DerivedJobConflict("The device scope assignment is unavailable")
                frozen, current_contract = _device_observation_snapshot(db, assignment_id)
                if current_contract != retained_contract:
                    raise DerivedJobConflict(
                        "The device observation intake contract changed before admission"
                    )
                job = _enqueue_scope_snapshot(
                    db, frozen, request_token=row[6], requested_by=row[5],
                    allow_retry=False,
                )
                resolved_assignment_id = assignment_id
            else:
                raise DerivedJobConflict("The intake intent type is unsupported")
            db.execute("RELEASE pipeline_admission")
            db.execute(
                """UPDATE pipeline_admission_intents
                   SET state = 'admitted', updated_at = ?, admitted_job_id = ?,
                       resolved_assignment_id = ?, activity_state = 'complete',
                       last_error = NULL
                   WHERE intent_id = ? AND state = 'pending'""",
                (utc_now(), job["job_id"], resolved_assignment_id, intent_id),
            )
        except (KeyError, ValueError, json.JSONDecodeError) as exc:
            db.execute("ROLLBACK TO pipeline_admission")
            db.execute("RELEASE pipeline_admission")
            db.execute(
                """UPDATE pipeline_admission_intents
                   SET state = 'blocked', updated_at = ?,
                       activity_state = 'blocked', last_error = ?
                   WHERE intent_id = ? AND state = 'pending'""",
                (utc_now(), (str(exc).strip() or exc.__class__.__name__)[:2000], intent_id),
            )
    return True


def retry_derived_job(
    db_path: Path, job_id: str, *, request_token: str, requested_by: str,
) -> dict:
    init_derived_job_storage(db_path)
    token = _request_token(request_token)
    now = utc_now()
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        job = db.execute(
            f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
        if job is None:
            raise KeyError("Saved-analysis job not found")
        prior = db.execute(
            "SELECT job_id, request_kind FROM pipeline_job_requests WHERE request_token = ?",
            (token,),
        ).fetchone()
        if prior is not None:
            if prior != (job_id, "retry"):
                raise DerivedJobConflict("That request token is already used for different work")
            return _job_dict(db, job)
        latest = db.execute(
            """SELECT attempt_number, state FROM pipeline_job_attempts
               WHERE job_id = ? ORDER BY attempt_number DESC LIMIT 1""",
            (job_id,),
        ).fetchone()
        if latest is None or latest[1] not in {"failed", "interrupted"}:
            raise DerivedJobConflict("Only failed or interrupted work can be retried")
        _require_active_job_source(db, job)
        attempt_id = f"analysis_attempt_{uuid.uuid4().hex}"
        db.execute(
            """INSERT INTO pipeline_job_attempts (
                   attempt_id, job_id, attempt_number, state, requested_by, requested_at
               ) VALUES (?, ?, ?, 'queued', ?, ?)""",
            (attempt_id, job_id, int(latest[0]) + 1, requested_by, now),
        )
        db.execute(
            """INSERT INTO pipeline_job_requests (
                   request_token, job_id, request_kind, requested_by, requested_at
               ) VALUES (?, ?, 'retry', ?, ?)""",
            (token, job_id, requested_by, now),
        )
        result = _job_dict(db, job)
    start_derived_job_worker(db_path)
    return result


def claim_next_derived_job(
    db_path: Path, *, worker_id: str | None = None,
) -> dict | None:
    init_derived_job_storage(db_path)
    owner = str(worker_id or _RUNTIME_WORKER_ID)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT attempt_id, job_id FROM pipeline_job_attempts
               WHERE state = 'queued' ORDER BY requested_at, attempt_id LIMIT 1"""
        ).fetchone()
        if row is None:
            return None
        lease = acquire_work_lease_on_connection(
            db,
            lease_key=f"derived-attempt:{row[0]}",
            work_kind="retained-evidence-analysis",
            work_id=row[0],
            owner_id=owner,
            expired_policy="reclaim",
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
               SET state = 'running', claim_token = ?, lease_owner = ?,
                   lease_epoch = ?, lease_expires_at = ?, started_at = ?
               WHERE attempt_id = ? AND state = 'queued'""",
            (
                lease.lease_id,
                lease.owner_id,
                lease.fencing_epoch,
                lease.expires_at,
                lease.acquired_at,
                row[0],
            ),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict(
                "The queued attempt changed while protected ownership was being recorded"
            )
        return {
            "attempt_id": row[0],
            "job_id": row[1],
            "claim_token": lease.lease_id,
            **lease.as_claim(),
        }


def _assert_claim_on_connection(
    db: sqlite3.Connection, claim: dict, message: str,
) -> None:
    try:
        assert_work_lease_on_connection(db, claim)
    except WorkLeaseLost as exc:
        raise DerivedJobConflict(message) from exc
    owned = db.execute(
        """SELECT 1 FROM pipeline_job_attempts
             WHERE attempt_id = ? AND job_id = ? AND state = 'running'
               AND claim_token = ? AND lease_owner = ? AND lease_epoch = ?
               AND lease_expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')""",
        (
            claim["attempt_id"], claim["job_id"], claim["claim_token"],
            claim["lease_owner"], int(claim["lease_epoch"]),
        ),
    ).fetchone()
    if owned is None:
        raise DerivedJobConflict(message)


def _complete_claim_on_connection(
    db: sqlite3.Connection, claim: dict, message: str,
) -> str:
    _assert_claim_on_connection(db, claim, message)
    return release_work_lease_on_connection(
        db, claim, detail="The saved attempt reached a terminal state."
    )


def _current_contract_matches(job: sqlite3.Row | tuple) -> bool:
    return (
        job[6] == NMAP_BASE_ANALYSIS_FAMILY
        and job[7] == NMAP_BASE_ANALYSIS_VERSION
        and int(job[8]) == NMAP_BASE_PAYLOAD_SCHEMA_VERSION
        and job[9] == _canonical_json(dict(NMAP_BASE_PARAMETERS))
    )


def execute_claimed_derived_job(db_path: Path, claim: dict, run_local_path: Path) -> dict:
    with connect_database(db_path, read_only=True) as db:
        row = db.execute(
            """SELECT job.job_id, job.source_run_id, job.source_observation_id,
                      job.source_status, job.source_sha256, job.source_size_bytes,
                      job.target_family, job.target_analysis_version,
                      job.target_payload_schema_version, job.target_parameters_json,
                      job.target_computation_key, job.target_result_id
               FROM pipeline_jobs job
               JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
               WHERE job.job_id = ? AND attempt.attempt_id = ?
                 AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
    if row is None:
        raise DerivedJobConflict("The saved-analysis worker no longer owns this attempt")
    with connect_database(db_path, read_only=True) as db:
        _assert_claim_on_connection(
            db, claim, "The saved-analysis worker lost its claim or protected ownership"
        )
    run_local_path = _validate_supplied_run_path(run_local_path, row[1])
    if not _current_contract_matches(row):
        raise DerivedJobConflict("The application calculation rules changed before this job ran")
    if row[3] not in NMAP_ANALYSIS_TERMINAL_STATES:
        raise DerivedJobConflict("The requested source state is not finalized")
    expected = derived_result_identity(
        family=row[6], analysis_version=row[7],
        payload_schema_version=int(row[8]), parameters=json.loads(row[9]),
        inputs=[{
            "role": "nmap_xml", "kind": "artifact_sha256", "identity": row[4],
            "metadata": {"media_family": "nmap_xml"},
        }],
    )
    if expected.computation_key != row[10] or expected.result_id != row[11]:
        raise DerivedJobConflict("The saved-analysis job identity is inconsistent")
    def verify_local():
        require_local_scan_claim(run_local_path, row[1], row[3], [(row[2], row[4], row[5])])
        _verify_run_local_artifact(run_local_path, row[4], int(row[5]))

    verify_local()
    source_guard = _scan_authority_guard(row[1], row[2], row[3])

    def guard(db: sqlite3.Connection) -> None:
        _assert_claim_on_connection(
            db, claim, "The saved-analysis worker lost its claim or protected ownership"
        )
        source_guard(db)
        owned = db.execute(
            """SELECT 1 FROM pipeline_job_attempts
               WHERE attempt_id = ? AND job_id = ? AND state = 'running' AND claim_token = ?""",
            (claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).fetchone()
        if owned is None:
            raise DerivedJobConflict("The saved-analysis worker lost its claim")

    def finalize(db: sqlite3.Connection, created: bool) -> None:
        finished_at = _complete_claim_on_connection(
            db, claim, "The saved-analysis worker lost its claim or protected ownership"
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
               SET state = 'completed', finished_at = ?, outcome = ?, result_id = ?,
                   output_kind = 'derived_result', output_id = ?, error = NULL
               WHERE attempt_id = ? AND job_id = ? AND state = 'running' AND claim_token = ?""",
            (finished_at, "created" if created else "reused", row[11], row[11],
             claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict("The saved-analysis worker lost its claim")

    result = analyze_registered_nmap_result(
        db_path, row[2], family=row[6], analysis_version=row[7],
        payload_schema_version=int(row[8]), parameters=json.loads(row[9]),
        parser=_parse_nmap_xml, authority_guard=guard,
        before_publish=verify_local,
        transaction_finalize=finalize,
    )
    return result


def execute_claimed_nmap_scope_job(db_path: Path, claim: dict) -> dict:
    job_columns = (
        "job_id", "job_key", "job_type", "source_run_id", "source_observation_id",
        "source_status", "source_sha256", "source_size_bytes", "target_family",
        "target_analysis_version", "target_payload_schema_version",
        "target_parameters_json", "target_computation_key", "target_result_id",
        "source_kind", "source_ref", "definition_json",
    )
    select_columns = ", ".join(f"job.{name}" for name in job_columns)
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        row = db.execute(
            f"""SELECT {select_columns}, attempt.requested_by AS attempt_requested_by
                FROM pipeline_jobs job
                JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                WHERE job.job_id = ? AND attempt.attempt_id = ?
                  AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
    if row is None:
        raise DerivedJobConflict("The Nmap scope worker no longer owns this attempt")
    with connect_database(db_path, read_only=True) as db:
        _assert_claim_on_connection(
            db, claim, "The Nmap scope worker lost its claim or protected ownership"
        )
    frozen_job = tuple(row[name] for name in job_columns)
    try:
        definition = json.loads(row["definition_json"] or "{}")
    except json.JSONDecodeError as exc:
        raise DerivedJobConflict("The scoped Nmap job definition is unreadable") from exc
    assignment_id = definition.get("assignment_id") if isinstance(definition, dict) else None
    identity_payload = {
        "job_type": row["job_type"],
        "source_run_id": row["source_run_id"],
        "source_observation_id": row["source_observation_id"],
        "source_status": row["source_status"],
        "source_sha256": row["source_sha256"],
        "source_size_bytes": int(row["source_size_bytes"]),
        "target_family": row["target_family"],
        "target_analysis_version": row["target_analysis_version"],
        "target_payload_schema_version": row["target_payload_schema_version"],
        "target_parameters_json": row["target_parameters_json"],
        "target_computation_key": row["target_computation_key"],
        "target_result_id": row["target_result_id"],
        "source_kind": row["source_kind"],
        "source_ref": row["source_ref"],
        "definition_json": row["definition_json"],
    }
    if (
        row["job_type"] != NMAP_SCOPE_JOB_TYPE
        or row["target_family"] != NMAP_SCOPE_TARGET_FAMILY
        or row["target_analysis_version"] != NMAP_ENDPOINT_PARSER
        or int(row["target_payload_schema_version"]) != NMAP_SCOPE_PAYLOAD_SCHEMA_VERSION
        or row["target_parameters_json"] != "{}"
        or row["target_computation_key"] is not None
        or row["target_result_id"] is not None
        or definition.get("parser_version") != NMAP_ENDPOINT_PARSER
        or _canonical_json(definition) != row["definition_json"]
        or _job_key(identity_payload) != row["job_key"]
        or not assignment_id
    ):
        raise DerivedJobConflict("The scoped Nmap job identity or processing rules changed before this job ran")

    def validate_authority(db: sqlite3.Connection) -> None:
        require_active_encounter(
            db,
            source_family=(
                NMAP_SCAN_RUN if row["source_kind"] == "nmap_scan" else NMAP_IMPORT
            ),
            encounter_id=(
                str(row["source_run_id"] or row["source_ref"])
                if row["source_kind"] == "nmap_scan"
                else str(row["source_observation_id"])
            ),
        )
        assignment = db.execute(
            """SELECT assignment.artifact_observation_id, assignment.scope_id,
                      assignment.revision, assignment.event_kind,
                      assignment.assignment_mode, observation.sha256,
                      observation.source_kind, observation.source_ref,
                      artifact.size_bytes, scope.active
               FROM artifact_scope_assignments assignment
               JOIN artifact_observations observation
                 ON observation.observation_id = assignment.artifact_observation_id
               JOIN artifact_registry artifact ON artifact.sha256 = observation.sha256
               JOIN network_scopes scope ON scope.scope_id = assignment.scope_id
               WHERE assignment.assignment_id = ?""",
            (assignment_id,),
        ).fetchone()
        expected_assignment = (
            row["source_observation_id"], definition.get("scope_id"),
            definition.get("assignment_revision"), definition.get("assignment_event_kind"),
            definition.get("assignment_mode"), row["source_sha256"],
            row["source_kind"], row["source_ref"], int(row["source_size_bytes"]),
        )
        if assignment is None or tuple(assignment[:9]) != expected_assignment:
            raise DerivedJobConflict("The queued assignment no longer matches the frozen job")
        if not bool(assignment[9]):
            raise DerivedJobConflict("The queued assignment scope is archived")
        if db.execute(
            "SELECT 1 FROM artifact_scope_assignments WHERE supersedes_assignment_id = ?",
            (assignment_id,),
        ).fetchone():
            raise DerivedJobConflict("The queued assignment is no longer current")
        automated = definition.get("automated_scope_context")
        if automated is None:
            if row["source_kind"] != "nmap_import" or row["source_run_id"] is not None:
                raise DerivedJobConflict("The manual Nmap source contract changed")
            if row["source_status"] != "assigned":
                raise DerivedJobConflict("The manual Nmap source state changed")
        else:
            from app.automated_nmap_foundation import _run_evidence

            current = _run_evidence(db, automated.get("run_id"))
            if not current["eligible"]:
                raise DerivedJobConflict("The retained scan is no longer eligible for processing")
            expected_context = {
                "run_id": current["run_id"],
                "scope_id": current["scope_id"],
                "scope_label": current["scope_label"],
                "scope_version": current["scope_version"],
                "scope_recorded_at": current["scope_recorded_at"],
            }
            if (
                expected_context != automated
                or current["observation_id"] != row["source_observation_id"]
                or row["source_run_id"] != current["run_id"]
                or row["source_ref"] != current["run_id"]
                or row["source_kind"] != "nmap_scan"
                or row["source_status"] != "completed"
            ):
                raise DerivedJobConflict("The retained scan scope authority changed")

    def verify_source_bytes() -> None:
        observation = get_artifact_observation(db_path, row["source_observation_id"])
        if observation is None:
            raise DerivedJobConflict("The queued Nmap evidence observation is unavailable")
        if (
            observation["sha256"] != row["source_sha256"]
            or int(observation["size_bytes"]) != int(row["source_size_bytes"])
            or observation["source_kind"] != row["source_kind"]
            or observation["source_ref"] != row["source_ref"]
        ):
            raise DerivedJobConflict("The queued Nmap evidence identity changed")
        canonical = Path(observation["canonical_path"])
        if canonical.is_symlink() or sha256_file(canonical) != (
            row["source_sha256"], int(row["source_size_bytes"]),
        ):
            raise DerivedJobConflict("The queued Nmap evidence failed exact-content verification")

    with connect_database(db_path, read_only=True) as db:
        validate_authority(db)
    verify_source_bytes()
    candidate_provider = searchsploit_provider_snapshot()

    def guard(db: sqlite3.Connection) -> None:
        _assert_claim_on_connection(
            db, claim, "The Nmap scope worker lost its claim or protected ownership"
        )
        db.row_factory = sqlite3.Row
        owned = db.execute(
            f"""SELECT {select_columns} FROM pipeline_jobs job
                JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                WHERE job.job_id = ? AND attempt.attempt_id = ?
                  AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
        if owned is None:
            raise DerivedJobConflict("The Nmap scope worker lost its claim")
        if tuple(owned[name] for name in job_columns) != frozen_job:
            raise DerivedJobConflict("The scoped Nmap job definition changed while processing")
        validate_authority(db)

    def finalize(db: sqlite3.Connection, created: bool, assessment_id: str) -> None:
        finished_at = _complete_claim_on_connection(
            db, claim, "The Nmap scope worker lost its claim or protected ownership"
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
               SET state = 'completed', finished_at = ?, outcome = ?, result_id = NULL,
                   output_kind = 'entity_assessment', output_id = ?, error = NULL
               WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                 AND claim_token = ?""",
            (finished_at, "created" if created else "reused", assessment_id,
             claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict("The Nmap scope worker lost its claim")
        _enqueue_searchsploit_candidate_job_on_connection(
            db,
            source_run_id=row["source_run_id"],
            source_observation_id=row["source_observation_id"],
            source_status=row["source_status"],
            source_sha256=row["source_sha256"],
            source_size_bytes=int(row["source_size_bytes"]),
            source_kind=row["source_kind"],
            source_ref=row["source_ref"],
            provider=candidate_provider,
            requested_by=row["attempt_requested_by"],
        )

    return ingest_assigned_nmap_observation(
        db_path,
        expected_assignment_id=assignment_id,
        linked_by=row["attempt_requested_by"],
        parser_version=row["target_analysis_version"],
        before_publish=verify_source_bytes,
        transaction_guard=guard,
        transaction_finalize=finalize,
    )


def execute_claimed_device_summary_job(
    db_path: Path, claim: dict, data_dir: Path,
) -> dict:
    job_columns = (
        "job_id", "job_key", "job_type", "source_run_id", "source_observation_id",
        "source_status", "source_sha256", "source_size_bytes", "target_family",
        "target_analysis_version", "target_payload_schema_version",
        "target_parameters_json", "target_computation_key", "target_result_id",
        "source_kind", "source_ref", "definition_json",
    )
    selected = ", ".join(f"job.{name}" for name in job_columns)
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        row = db.execute(
            f"""SELECT {selected} FROM pipeline_jobs job
                JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                WHERE job.job_id = ? AND attempt.attempt_id = ?
                  AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
    if row is None:
        raise DerivedJobConflict("The device summary worker no longer owns this attempt")
    with connect_database(db_path, read_only=True) as db:
        _assert_claim_on_connection(
            db, claim, "The device summary worker lost its claim or protected ownership"
        )
    frozen_job = tuple(row[name] for name in job_columns)
    definition = json.loads(row["definition_json"] or "{}")
    intent_kind = definition.get("intent_kind")
    if intent_kind not in {MANUAL_DEVICE_INTENT, COLLECTED_DEVICE_INTENT}:
        raise DerivedJobConflict("The device summary intake definition is unsupported")
    if (
        row["job_type"] != DEVICE_SUMMARY_JOB_TYPE
        or row["source_status"] != "active"
        or row["target_family"] != DEVICE_SUMMARY_FAMILY
        or row["target_analysis_version"] != DEVICE_SUMMARY_VERSION
        or int(row["target_payload_schema_version"]) != DEVICE_SUMMARY_SCHEMA_VERSION
        or row["target_parameters_json"] != _canonical_json(dict(DEVICE_SUMMARY_PARAMETERS))
        or row["target_computation_key"] is not None
        or row["target_result_id"] is not None
        or row["source_run_id"] != row["source_ref"]
    ):
        raise DerivedJobConflict("The device summary job contract is inconsistent")

    def validate_authority(db: sqlite3.Connection) -> None:
        require_active_encounter(
            db,
            source_family=DEVICE_COLLECTION,
            encounter_id=str(row["source_run_id"]),
        )
        current, _context = _device_authority_contract(
            db, row["source_run_id"], intent_kind=intent_kind,
        )
        if current != definition:
            raise DerivedJobConflict(
                "The queued device evidence authority changed before analysis"
            )
        if (
            current["source_observation_id"] != row["source_observation_id"]
            or current["source_sha256"] != row["source_sha256"]
            or int(current["source_size_bytes"]) != int(row["source_size_bytes"])
        ):
            raise DerivedJobConflict("The queued device evidence identity changed")

    with connect_database(db_path, read_only=True) as db:
        validate_authority(db)

    def guard(db: sqlite3.Connection) -> None:
        require_active_encounter(
            db,
            source_family=DEVICE_COLLECTION,
            encounter_id=str(row["source_run_id"]),
        )
        _assert_claim_on_connection(
            db, claim, "The device summary worker lost its claim or protected ownership"
        )
        db.row_factory = sqlite3.Row
        owned = db.execute(
            f"""SELECT {selected} FROM pipeline_jobs job
                JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                WHERE job.job_id = ? AND attempt.attempt_id = ?
                  AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
        if owned is None:
            raise DerivedJobConflict("The device summary worker lost its claim")
        if tuple(owned[name] for name in job_columns) != frozen_job:
            raise DerivedJobConflict("The device summary job changed while processing")
        validate_authority(db)

    def finalize(db: sqlite3.Connection, created: bool, result_id: str) -> None:
        finished_at = _complete_claim_on_connection(
            db, claim, "The device summary worker lost its claim or protected ownership"
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
               SET state = 'completed', finished_at = ?, outcome = ?, result_id = ?,
                   output_kind = 'derived_result', output_id = ?, error = NULL
               WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                 AND claim_token = ?""",
            (finished_at, "created" if created else "reused", result_id, result_id,
             claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict("The device summary worker lost its claim")

    from app.device_configs import device_collection_directory
    from app.device_summary_result import (
        analyze_collected_device_summary,
        analyze_manual_upload_summary,
    )

    run_dir = device_collection_directory(
        row["source_run_id"], Path(data_dir) / "device-configs",
    )
    analyze = (
        analyze_manual_upload_summary
        if intent_kind == MANUAL_DEVICE_INTENT else analyze_collected_device_summary
    )
    return analyze(
        db_path, row["source_run_id"], run_dir,
        analysis_version=row["target_analysis_version"],
        transaction_guard=guard,
        transaction_finalize=finalize,
    )


def execute_claimed_device_observation_job(
    db_path: Path, claim: dict, data_dir: Path,
) -> dict:
    from app.device_observations import (
        assignment_contract_on_connection,
        capture_device_interface_source,
        extract_device_interface_addresses,
        publish_device_interface_assessment,
    )

    selected = ", ".join(f"job.{name}" for name in (
        "job_id", "job_key", "job_type", "source_run_id", "source_observation_id",
        "source_status", "source_sha256", "source_size_bytes", "target_family",
        "target_analysis_version", "target_payload_schema_version",
        "target_parameters_json", "target_computation_key", "target_result_id",
        "source_kind", "source_ref", "definition_json",
    ))
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        row = db.execute(
            f"""SELECT {selected}, attempt.requested_by AS attempt_requested_by
                FROM pipeline_jobs job
                JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                WHERE job.job_id = ? AND attempt.attempt_id = ?
                  AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
    if row is None:
        raise DerivedJobConflict("The device observation worker no longer owns this attempt")
    with connect_database(db_path, read_only=True) as db:
        _assert_claim_on_connection(
            db, claim, "The device observation worker lost its claim or protected ownership"
        )
    definition = json.loads(row["definition_json"] or "{}")
    assignment_contract = definition.get("assignment_contract")
    summary_result_id = definition.get("summary_result_id")
    if (
        row["job_type"] != DEVICE_INTERFACE_JOB_TYPE
        or row["source_status"] != "active"
        or row["target_family"] != DEVICE_INTERFACE_TARGET_FAMILY
        or row["target_analysis_version"] not in (DEVICE_INTERFACE_EXTRACTOR, LEGACY_INTERFACE_EXTRACTOR)
        or int(row["target_payload_schema_version"]) != DEVICE_INTERFACE_SCHEMA_VERSION
        or row["target_parameters_json"] != "{}"
        or row["target_computation_key"] is not None
        or row["target_result_id"] != summary_result_id
        or row["source_kind"] != "device_configuration"
        or not isinstance(assignment_contract, dict)
        or not isinstance(summary_result_id, str)
    ):
        raise DerivedJobConflict("The device observation job contract is inconsistent")
    assignment_id = row["source_ref"]
    with connect_database(db_path, read_only=True) as db:
        require_active_encounter(
            db,
            source_family=DEVICE_COLLECTION,
            encounter_id=str(row["source_run_id"]),
        )
    snapshot = capture_device_interface_source(db_path, row["source_run_id"], data_dir)
    if (
        snapshot["observation_id"] != row["source_observation_id"]
        or snapshot["sha256"] != row["source_sha256"]
        or snapshot["size_bytes"] != int(row["source_size_bytes"])
    ):
        raise DerivedJobConflict("The selected device configuration changed")
    extracted = extract_device_interface_addresses(
        snapshot["content"].decode("utf-8", errors="replace"), version=row["target_analysis_version"]
    )
    repeated = capture_device_interface_source(db_path, row["source_run_id"], data_dir)
    if repeated != snapshot:
        raise DerivedJobConflict("Device configuration changed during extraction")

    def guard(db: sqlite3.Connection) -> None:
        require_active_encounter(
            db,
            source_family=DEVICE_COLLECTION,
            encounter_id=str(row["source_run_id"]),
        )
        _assert_claim_on_connection(
            db, claim, "The device observation worker lost its claim or protected ownership"
        )
        db.row_factory = sqlite3.Row
        owned = db.execute(
            """SELECT job.definition_json, job.target_result_id
               FROM pipeline_jobs job
               JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
               WHERE job.job_id = ? AND attempt.attempt_id = ?
                 AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
        if owned is None or owned[0] != row["definition_json"] or owned[1] != summary_result_id:
            raise DerivedJobConflict("The device observation worker lost its claim")
        if assignment_contract_on_connection(db, assignment_id) != assignment_contract:
            raise DerivedJobConflict("The device scope or evidence authority changed")
        completed = db.execute(
            """SELECT 1 FROM pipeline_jobs summary_job
               JOIN pipeline_job_attempts summary_attempt
                 ON summary_attempt.job_id = summary_job.job_id
               WHERE summary_job.job_type = ? AND summary_job.source_run_id = ?
                 AND summary_attempt.state = 'completed'
                 AND summary_attempt.output_kind = 'derived_result'
                 AND summary_attempt.output_id = ?""",
            (DEVICE_SUMMARY_JOB_TYPE, row["source_run_id"], summary_result_id),
        ).fetchone()
        if completed is None:
            raise DerivedJobConflict("The verified reusable summary is no longer authoritative")

    def finalize(db: sqlite3.Connection, created: bool, assessment_id: str) -> None:
        finished_at = _complete_claim_on_connection(
            db, claim, "The device observation worker lost its claim or protected ownership"
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
               SET state = 'completed', finished_at = ?, outcome = ?, result_id = NULL,
                   output_kind = 'device_interface_assessment', output_id = ?, error = NULL
               WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                 AND claim_token = ?""",
            (finished_at, "created" if created else "reused", assessment_id,
             claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict("The device observation worker lost its claim")

    return publish_device_interface_assessment(
        db_path,
        assignment_id=assignment_id,
        summary_result_id=summary_result_id,
        snapshot=snapshot,
        extracted=extracted,
        transaction_guard=guard,
        transaction_finalize=finalize,
    )


def execute_claimed_device_vlan_job(
    db_path: Path, claim: dict, data_dir: Path,
) -> dict:
    from app.device_observations import (
        _completed_summary_result,
        assignment_contract_on_connection,
        capture_device_interface_source,
    )
    from app.device_vlan_observations import (
        extract_device_vlan_observations,
        publish_device_vlan_assessment,
    )

    selected = ", ".join(f"job.{name}" for name in (
        "job_id", "job_key", "job_type", "source_run_id", "source_observation_id",
        "source_status", "source_sha256", "source_size_bytes", "target_family",
        "target_analysis_version", "target_payload_schema_version",
        "target_parameters_json", "target_computation_key", "target_result_id",
        "source_kind", "source_ref", "definition_json",
    ))
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        row = db.execute(
            f"""SELECT {selected}, intent.contract_json AS vlan_contract_json
                  FROM pipeline_jobs job
                  JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                  JOIN device_vlan_admission_intents intent
                    ON intent.admitted_job_id = job.job_id AND intent.state = 'admitted'
                 WHERE job.job_id = ? AND attempt.attempt_id = ?
                   AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
    if row is None:
        raise DerivedJobConflict("The device VLAN worker no longer owns this attempt")
    with connect_database(db_path, read_only=True) as db:
        _assert_claim_on_connection(
            db, claim, "The device VLAN worker lost its claim or protected ownership"
        )
    try:
        contract = json.loads(row["vlan_contract_json"] or "{}")
    except json.JSONDecodeError as exc:
        raise DerivedJobConflict("The retained device VLAN contract is invalid") from exc
    frozen = _device_vlan_snapshot(contract)
    retained = {
        "job_type": row["job_type"],
        "source_run_id": row["source_run_id"],
        "source_observation_id": row["source_observation_id"],
        "source_status": row["source_status"],
        "source_sha256": row["source_sha256"],
        "source_size_bytes": int(row["source_size_bytes"]),
        "target_family": row["target_family"],
        "target_analysis_version": row["target_analysis_version"],
        "target_payload_schema_version": int(row["target_payload_schema_version"]),
        "target_parameters_json": row["target_parameters_json"],
        "target_computation_key": row["target_computation_key"],
        "target_result_id": row["target_result_id"],
        "source_kind": row["source_kind"],
        "source_ref": row["source_ref"],
        "definition_json": row["definition_json"],
        "job_key": row["job_key"],
    }
    if retained != frozen:
        raise DerivedJobConflict("The device VLAN job contract is inconsistent")
    assignment_id = contract["assignment_id"]
    summary_result_id = contract["summary_result_id"]
    with connect_database(db_path, read_only=True) as db:
        require_active_encounter(
            db,
            source_family=DEVICE_COLLECTION,
            encounter_id=str(row["source_run_id"]),
        )
    snapshot = capture_device_interface_source(
        db_path, row["source_run_id"], data_dir,
    )
    if (
        snapshot["observation_id"] != row["source_observation_id"]
        or snapshot["sha256"] != row["source_sha256"]
        or snapshot["size_bytes"] != int(row["source_size_bytes"])
    ):
        raise DerivedJobConflict("The selected device VLAN configuration changed")
    extracted = extract_device_vlan_observations(
        snapshot["content"], device_context=row["source_run_id"],
    )
    repeated = capture_device_interface_source(
        db_path, row["source_run_id"], data_dir,
    )
    if repeated != snapshot:
        raise DerivedJobConflict("Device VLAN configuration changed during extraction")

    def guard(db: sqlite3.Connection) -> None:
        require_active_encounter(
            db,
            source_family=DEVICE_COLLECTION,
            encounter_id=str(row["source_run_id"]),
        )
        _assert_claim_on_connection(
            db, claim, "The device VLAN worker lost its claim or protected ownership"
        )
        db.row_factory = sqlite3.Row
        owned = db.execute(
            """SELECT job.definition_json, job.target_result_id, intent.contract_json
                 FROM pipeline_jobs job
                 JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                 JOIN device_vlan_admission_intents intent
                   ON intent.admitted_job_id = job.job_id AND intent.state = 'admitted'
                WHERE job.job_id = ? AND attempt.attempt_id = ?
                  AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
        if (
            owned is None
            or owned[0] != row["definition_json"]
            or owned[1] != summary_result_id
            or owned[2] != row["vlan_contract_json"]
        ):
            raise DerivedJobConflict("The device VLAN worker lost its frozen contract")
        if assignment_contract_on_connection(db, assignment_id) != contract["assignment_contract"]:
            raise DerivedJobConflict("The device VLAN scope or evidence authority changed")
        if _completed_summary_result(db, row["source_run_id"]) != summary_result_id:
            raise DerivedJobConflict("The verified reusable summary is no longer authoritative")

    def finalize(db: sqlite3.Connection, created: bool, assessment_id: str) -> None:
        finished_at = _complete_claim_on_connection(
            db, claim, "The device VLAN worker lost its claim or protected ownership"
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
                  SET state = 'completed', finished_at = ?, outcome = ?, result_id = NULL,
                      output_kind = 'device_vlan_assessment', output_id = ?, error = NULL
                WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                  AND claim_token = ?""",
            (finished_at, "created" if created else "reused", assessment_id,
             claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict("The device VLAN worker lost its claim")

    return publish_device_vlan_assessment(
        db_path, assignment_id=assignment_id, summary_result_id=summary_result_id,
        snapshot=snapshot, extracted=extracted, frozen_contract=contract,
        transaction_guard=guard, transaction_finalize=finalize,
    )


def execute_claimed_searchsploit_candidate_job(
    db_path: Path, claim: dict,
) -> dict:
    columns = (
        "job_id", "job_key", "job_type", "source_run_id", "source_observation_id",
        "source_status", "source_sha256", "source_size_bytes", "target_family",
        "target_analysis_version", "target_payload_schema_version",
        "target_parameters_json", "target_computation_key", "target_result_id",
        "source_kind", "source_ref", "definition_json",
    )
    selected = ", ".join(f"job.{name}" for name in columns)
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        row = db.execute(
            f"""SELECT {selected}
                FROM pipeline_jobs job
                JOIN pipeline_job_attempts attempt ON attempt.job_id = job.job_id
                WHERE job.job_id = ? AND attempt.attempt_id = ?
                  AND attempt.state = 'running' AND attempt.claim_token = ?""",
            (claim["job_id"], claim["attempt_id"], claim["claim_token"]),
        ).fetchone()
    if row is None:
        raise DerivedJobConflict("The offline-candidate worker no longer owns this attempt")
    with connect_database(db_path, read_only=True) as db:
        _assert_claim_on_connection(
            db, claim, "The offline-candidate worker lost its claim or protected ownership"
        )
    definition = json.loads(row["definition_json"] or "{}")
    provider = definition.get("provider")
    if not isinstance(provider, dict):
        raise DerivedJobConflict("The offline dataset identity is unavailable")
    identity = candidate_result_identity(row["source_sha256"], provider)
    frozen = {
        "job_type": row["job_type"],
        "source_run_id": row["source_run_id"],
        "source_observation_id": row["source_observation_id"],
        "source_status": row["source_status"],
        "source_sha256": row["source_sha256"],
        "source_size_bytes": int(row["source_size_bytes"]),
        "target_family": row["target_family"],
        "target_analysis_version": row["target_analysis_version"],
        "target_payload_schema_version": row["target_payload_schema_version"],
        "target_parameters_json": row["target_parameters_json"],
        "target_computation_key": row["target_computation_key"],
        "target_result_id": row["target_result_id"],
        "source_kind": row["source_kind"],
        "source_ref": row["source_ref"],
        "definition_json": row["definition_json"],
    }
    if (
        row["job_type"] != SEARCHSPLOIT_CANDIDATE_JOB_TYPE
        or row["source_kind"] not in {"nmap_scan", "nmap_import"}
        or row["target_family"] != SEARCHSPLOIT_CANDIDATES_FAMILY
        or row["target_analysis_version"] != SEARCHSPLOIT_CANDIDATES_VERSION
        or int(row["target_payload_schema_version"])
        != SEARCHSPLOIT_CANDIDATES_SCHEMA_VERSION
        or row["target_parameters_json"]
        != _canonical_json(dict(SEARCHSPLOIT_CANDIDATES_PARAMETERS))
        or row["target_computation_key"] != identity.computation_key
        or row["target_result_id"] != identity.result_id
        or _canonical_json(definition) != row["definition_json"]
        or _job_key(frozen) != row["job_key"]
    ):
        raise DerivedJobConflict(
            "The offline-candidate job identity or calculation rules changed"
        )

    def validate_source(db: sqlite3.Connection) -> None:
        source = db.execute(
            """SELECT observation.sha256, observation.source_kind,
                      observation.source_ref, artifact.size_bytes
               FROM artifact_observations observation
               JOIN artifact_registry artifact ON artifact.sha256 = observation.sha256
               WHERE observation.observation_id = ?""",
            (row["source_observation_id"],),
        ).fetchone()
        if source is None or tuple(source) != (
            row["source_sha256"], row["source_kind"], row["source_ref"],
            int(row["source_size_bytes"]),
        ):
            raise DerivedJobConflict("The retained Nmap source identity changed")

    with connect_database(db_path, read_only=True) as db:
        validate_source(db)

    def guard(db: sqlite3.Connection) -> None:
        _assert_claim_on_connection(
            db, claim, "The offline-candidate worker lost its claim or protected ownership"
        )
        owned = db.execute(
            """SELECT 1 FROM pipeline_job_attempts
               WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                 AND claim_token = ?""",
            (claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).fetchone()
        if owned is None:
            raise DerivedJobConflict("The offline-candidate worker lost its claim")
        validate_source(db)

    def finalize(db: sqlite3.Connection, created: bool) -> None:
        finished_at = _complete_claim_on_connection(
            db, claim, "The offline-candidate worker lost its claim or protected ownership"
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
               SET state = 'completed', finished_at = ?, outcome = ?, result_id = ?,
                   output_kind = 'derived_result', output_id = ?, error = NULL
               WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                 AND claim_token = ?""",
            (
                finished_at, "created" if created else "reused", identity.result_id,
                identity.result_id, claim["attempt_id"], claim["job_id"],
                claim["claim_token"],
            ),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict("The offline-candidate worker lost its claim")

    return generate_searchsploit_candidate_result(
        db_path,
        row["source_observation_id"],
        provider=provider,
        transaction_guard=guard,
        transaction_finalize=finalize,
    )


def fail_claimed_derived_job(db_path: Path, claim: dict, error: Exception) -> None:
    message = str(error).strip() or error.__class__.__name__
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            _assert_claim_on_connection(
                db, claim, "The worker lost ownership before failure could be saved"
            )
        except DerivedJobConflict:
            return
        finished_at = release_work_lease_on_connection(
            db, claim, detail="The saved attempt failed while ownership was current."
        )
        changed = db.execute(
            """UPDATE pipeline_job_attempts
               SET state = 'failed', finished_at = ?, error = ?
               WHERE attempt_id = ? AND job_id = ? AND state = 'running' AND claim_token = ?""",
            (finished_at, message[:2000], claim["attempt_id"], claim["job_id"], claim["claim_token"]),
        ).rowcount
        if changed != 1:
            raise DerivedJobConflict("The worker lost its claim while saving failure")


def _renew_claim_loop(
    db_path: Path,
    claim: dict,
    stop: threading.Event,
    lost: threading.Event,
) -> None:
    while not stop.wait(_LEASE_RENEW_SECONDS):
        try:
            with connect_database(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                renewed = renew_work_lease_on_connection(db, claim)
                changed = db.execute(
                    """UPDATE pipeline_job_attempts
                          SET lease_expires_at = ?
                        WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                          AND claim_token = ? AND lease_owner = ? AND lease_epoch = ?""",
                    (
                        renewed.expires_at,
                        claim["attempt_id"], claim["job_id"], claim["claim_token"],
                        claim["lease_owner"], int(claim["lease_epoch"]),
                    ),
                ).rowcount
                if changed != 1:
                    raise WorkLeaseLost("The saved attempt no longer matches its lease")
                claim["lease_expires_at"] = renewed.expires_at
        except (sqlite3.Error, WorkLeaseLost):
            lost.set()
            return


def run_next_derived_job(db_path: Path, data_dir: Path) -> bool:
    claim = claim_next_derived_job(db_path)
    if claim is None:
        return False
    heartbeat_stop = threading.Event()
    heartbeat_lost = threading.Event()
    heartbeat = threading.Thread(
        target=_renew_claim_loop,
        args=(db_path, claim, heartbeat_stop, heartbeat_lost),
        daemon=True,
        name=f"saved-analysis-heartbeat-{claim['attempt_id'][:8]}",
    )
    heartbeat.start()
    try:
        run_id = None
        with connect_database(db_path, read_only=True) as db:
            found = db.execute(
                "SELECT job_type, source_run_id FROM pipeline_jobs WHERE job_id = ?",
                (claim["job_id"],),
            ).fetchone()
            job_type = found[0] if found else None
            run_id = found[1] if found else None
        if job_type == JOB_TYPE:
            if not run_id:
                raise DerivedJobConflict("The saved-analysis job definition is unavailable")
            execute_claimed_derived_job(
                db_path, claim, _run_local_path(data_dir, run_id),
            )
        elif job_type == NMAP_SCOPE_JOB_TYPE:
            execute_claimed_nmap_scope_job(db_path, claim)
        elif job_type == DEVICE_SUMMARY_JOB_TYPE:
            execute_claimed_device_summary_job(db_path, claim, data_dir)
        elif job_type == DEVICE_INTERFACE_JOB_TYPE:
            execute_claimed_device_observation_job(db_path, claim, data_dir)
        elif job_type == DEVICE_VLAN_JOB_TYPE:
            execute_claimed_device_vlan_job(db_path, claim, data_dir)
        elif job_type == SEARCHSPLOIT_CANDIDATE_JOB_TYPE:
            execute_claimed_searchsploit_candidate_job(db_path, claim)
        else:
            raise DerivedJobConflict("The pipeline job type is not supported by this worker")
    except Exception as exc:
        fail_claimed_derived_job(db_path, claim, exc)
    finally:
        heartbeat_stop.set()
        heartbeat.join(timeout=2)
    return True


def _record_pipeline_intake_error(
    db_path: Path, error: Exception, *, paused: bool,
) -> None:
    prefix = (
        "Automatic admission paused after repeated queue storage errors"
        if paused else "Automatic admission delayed by a queue storage error"
    )
    message = f"{prefix}: {str(error).strip() or error.__class__.__name__}"[:2000]
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT intent_id FROM pipeline_admission_intents
               WHERE state = 'pending' ORDER BY created_at, intent_id LIMIT 1"""
        ).fetchone()
        if row is not None:
            db.execute(
                """UPDATE pipeline_admission_intents
                   SET updated_at = ?, activity_state = ?, last_error = ?
                   WHERE intent_id = ? AND state = 'pending'""",
                (utc_now(), "paused" if paused else "retrying", message, row[0]),
            )


def _worker_loop(db_path: Path, data_dir: Path, stop: threading.Event) -> None:
    paused_after_error = False
    intake_failures = 0
    admission_enabled = True
    try:
        while not stop.is_set():
            recovered = recover_interrupted_derived_jobs(db_path)
            admitted = False
            retry_delay = None
            if admission_enabled:
                try:
                    admitted = dispatch_next_pipeline_intake(db_path)
                    base_admitted = dispatch_next_automatic_nmap_base_analysis(db_path)
                    admitted = admitted or base_admitted
                    intake_failures = 0
                except sqlite3.OperationalError as exc:
                    intake_failures += 1
                    if intake_failures > len(_INTAKE_RETRY_DELAYS):
                        paused_after_error = True
                        admission_enabled = False
                    else:
                        retry_delay = _INTAKE_RETRY_DELAYS[intake_failures - 1]
                    try:
                        _record_pipeline_intake_error(
                            db_path, exc, paused=not admission_enabled,
                        )
                    except sqlite3.Error:
                        pass
            ran = run_next_derived_job(db_path, data_dir)
            if retry_delay is not None:
                if stop.wait(retry_delay):
                    break
                continue
            if not admitted and not ran:
                with connect_database(db_path, read_only=True) as db:
                    protected_running = db.execute(
                        "SELECT 1 FROM pipeline_job_attempts WHERE state = 'running' LIMIT 1"
                    ).fetchone()
                if protected_running:
                    if stop.wait(1.0):
                        break
                    continue
                if recovered:
                    continue
                break
    except Exception:
        paused_after_error = True
        raise
    finally:
        path = Path(db_path).resolve()
        with _WORKERS_LOCK:
            current = _WORKERS.get(path)
            if current and current[0] is stop:
                _WORKERS.pop(path, None)
            if not stop.is_set() and not paused_after_error:
                with connect_database(path, read_only=True) as db:
                    queued = db.execute(
                        "SELECT 1 FROM pipeline_job_attempts WHERE state = 'queued' LIMIT 1"
                    ).fetchone()
                    pending_intake = db.execute(
                        "SELECT 1 FROM pipeline_admission_intents WHERE state = 'pending' LIMIT 1"
                    ).fetchone()
                    pending_base = _automatic_nmap_base_candidate(db)
                if queued or pending_intake or pending_base:
                    start_derived_job_worker(path, data_dir)


def start_derived_job_worker(db_path: Path, data_dir: Path | None = None) -> None:
    path = Path(db_path).resolve()
    root = Path(data_dir) if data_dir is not None else path.parent
    from app.scan_work_recovery import local_processing_paused
    if local_processing_paused(root):
        return
    with _WORKERS_LOCK:
        if _WORKERS_SHUTTING_DOWN:
            return
        current = _WORKERS.get(path)
        if current and current[1].is_alive():
            return
        init_pipeline_intake_storage(path)
        with connect_database(path) as db:
            db.execute(
                """UPDATE pipeline_admission_intents
                   SET activity_state = 'waiting', updated_at = ?, last_error = NULL
                   WHERE state = 'pending'
                     AND activity_state IN ('retrying', 'paused')""",
                (utc_now(),),
            )
        stop = threading.Event()
        thread = _new_derived_worker_thread(path, root, stop)
        _WORKERS[path] = (stop, thread)
        try:
            thread.start()
        except BaseException:
            if _WORKERS.get(path) == (stop, thread):
                _WORKERS.pop(path, None)
            raise


def _new_derived_worker_thread(
    db_path: Path, data_dir: Path, stop: threading.Event,
) -> threading.Thread:
    return threading.Thread(
        target=_worker_loop, args=(db_path, data_dir, stop), daemon=True,
        name="saved-analysis-worker",
    )


def stop_derived_job_worker(db_path: Path, timeout: float = 2.0) -> bool:
    global _WORKERS_SHUTTING_DOWN
    path = Path(db_path).resolve()
    with _WORKERS_LOCK:
        _WORKERS_SHUTTING_DOWN = True
        current = _WORKERS.get(path)
    if current:
        current[0].set()
        current[1].join(timeout=timeout)
        stopped = not current[1].is_alive()
        if stopped:
            with _WORKERS_LOCK:
                if _WORKERS.get(path) is current:
                    _WORKERS.pop(path, None)
        return stopped
    return True


def resume_derived_job_worker() -> None:
    global _WORKERS_SHUTTING_DOWN
    with _WORKERS_LOCK:
        _WORKERS_SHUTTING_DOWN = False


def recover_interrupted_derived_jobs(db_path: Path) -> int:
    init_derived_job_storage(db_path)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        now = db.execute(
            "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"
        ).fetchone()[0]
        running = db.execute(
            """SELECT attempt.attempt_id, attempt.job_id, attempt.attempt_number,
                      attempt.claim_token, attempt.lease_owner, attempt.lease_epoch,
                      lease.fencing_epoch, lease.lease_id, lease.owner_id,
                      lease.state, lease.expires_at
                 FROM pipeline_job_attempts attempt
                 LEFT JOIN work_leases lease
                   ON lease.lease_key = 'derived-attempt:' || attempt.attempt_id
                WHERE attempt.state = 'running'
                ORDER BY attempt.requested_at, attempt.attempt_id"""
        ).fetchall()
        expired = []
        for row in running:
            attempt_id, job_id, attempt_number, claim_token, owner, epoch = row[:6]
            lease_epoch, lease_id, lease_owner, lease_state, lease_expiry = row[6:]
            expected = (
                lease_epoch is not None
                and int(lease_epoch) == int(epoch or 0)
                and lease_id == claim_token
                and lease_owner == owner
            )
            if expected and lease_state == "active" and lease_expiry and lease_expiry > now:
                continue
            if lease_state == "active" and not expected:
                # A different live identity at the same key is an inconsistent state.
                # Do not alter that lease, but fail this attempt closed so the UI
                # cannot present an unprotected row as indefinitely Processing.
                db.execute(
                    """UPDATE pipeline_job_attempts
                          SET state = 'failed', finished_at = ?,
                              error = 'Protected ownership does not match this attempt; administrator review is required'
                        WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                          AND claim_token IS ? AND lease_owner IS ? AND lease_epoch = ?""",
                    (now, attempt_id, job_id, claim_token, owner, int(epoch or 0)),
                )
                continue
            expired.append(row)
        for row in expired:
            attempt_id, job_id, attempt_number, claim_token, owner, epoch = row[:6]
            lease_epoch, lease_id, lease_owner, lease_state, lease_expiry = row[6:]
            changed = db.execute(
                """UPDATE pipeline_job_attempts
                      SET state = 'interrupted', finished_at = ?,
                          error = 'The former worker ownership expired; a new protected attempt was queued from retained evidence'
                    WHERE attempt_id = ? AND job_id = ? AND state = 'running'
                      AND claim_token IS ? AND lease_owner IS ? AND lease_epoch = ?""",
                (now, attempt_id, job_id, claim_token, owner, int(epoch or 0)),
            ).rowcount
            if changed != 1:
                continue
            lease_key = f"derived-attempt:{attempt_id}"
            if lease_state == "active":
                released = db.execute(
                    """UPDATE work_leases
                          SET lease_id = NULL, owner_id = NULL, state = 'released',
                              renewed_at = ?, expires_at = NULL, released_at = ?,
                              recovery_reason = NULL
                        WHERE lease_key = ? AND fencing_epoch = ?
                          AND lease_id = ? AND owner_id = ? AND state = 'active'
                          AND expires_at <= ?""",
                    (now, now, lease_key, int(epoch or 0), claim_token, owner, now),
                ).rowcount
                if released != 1:
                    raise DerivedJobConflict(
                        "Expired analysis ownership changed during recovery"
                    )
                db.execute(
                    """INSERT INTO work_lease_events(
                           event_id, lease_key, fencing_epoch, lease_id, owner_id,
                           event_kind, recorded_at, detail
                       ) VALUES (?, ?, ?, ?, ?, 'expired', ?, ?)""",
                    (
                        uuid.uuid4().hex, lease_key, int(epoch or 0),
                        claim_token, owner, now,
                        "Startup found no current protected owner; the attempt remains in history.",
                    ),
                )
            replacement_id = uuid.uuid4().hex
            db.execute(
                """INSERT INTO pipeline_job_attempts(
                       attempt_id, job_id, attempt_number, state, claim_token,
                       lease_owner, lease_epoch, lease_expires_at,
                       requested_by, requested_at
                   ) VALUES (?, ?, ?, 'queued', NULL, NULL, 0, NULL,
                             'system-recovery', ?)""",
                (replacement_id, job_id, int(attempt_number) + 1, now),
            )
            db.execute(
                """INSERT INTO pipeline_job_requests(
                       request_token, job_id, request_kind, requested_by, requested_at
                   ) VALUES (?, ?, 'retry', 'system-recovery', ?)""",
                (f"recovery-{attempt_id}-{int(epoch or 0)}", job_id, now),
            )
        return len(expired)


def list_derived_jobs(db_path: Path, *, limit: int = 25, offset: int = 0) -> dict:
    limit = max(1, min(int(limit), 100))
    offset = max(0, int(offset))
    if not Path(db_path).is_file():
        return {"items": [], "total": 0, "limit": limit, "offset": offset,
                "has_more": False}
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        available = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pipeline_jobs'"
        ).fetchone()
        if available is None:
            return {"items": [], "total": 0, "limit": limit, "offset": offset,
                    "has_more": False}
        total = db.execute("SELECT COUNT(*) FROM pipeline_jobs").fetchone()[0]
        rows = db.execute(
            f"""SELECT {_JOB_COLUMNS} FROM pipeline_jobs
                ORDER BY requested_at DESC, job_id DESC LIMIT ? OFFSET ?""",
            (limit, offset),
        ).fetchall()
        items = [_job_dict(db, row) for row in rows]
    return {"items": items, "total": total, "limit": limit, "offset": offset,
            "has_more": offset + len(items) < total}


def nmap_scope_job_for_assignment(
    db_path: Path, assignment_id: str,
) -> dict | None:
    if not Path(db_path).is_file():
        return None
    with connect_database(db_path, read_only=True) as db:
        available = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pipeline_jobs'"
        ).fetchone()
        if available is None:
            return None
        rows = db.execute(
            f"""SELECT {_JOB_COLUMNS}
                FROM pipeline_jobs job
                JOIN artifact_scope_assignments assignment
                  ON assignment.artifact_observation_id = job.source_observation_id
                WHERE job.job_type = ? AND assignment.assignment_id = ?
                ORDER BY job.requested_at DESC, job.job_id DESC""",
            (NMAP_SCOPE_JOB_TYPE, assignment_id),
        ).fetchall()
        for row in rows:
            if json.loads(row[15] or "{}").get("assignment_id") == assignment_id:
                return _job_dict(db, row)
    return None


def nmap_scope_job_for_run(db_path: Path, run_id: str) -> dict | None:
    if not Path(db_path).is_file():
        return None
    with connect_database(db_path, read_only=True) as db:
        available = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pipeline_jobs'"
        ).fetchone()
        if available is None:
            return None
        row = db.execute(
            f"""SELECT {_JOB_COLUMNS} FROM pipeline_jobs
                WHERE job_type = ? AND source_run_id = ?
                ORDER BY requested_at DESC, job_id DESC LIMIT 1""",
            (NMAP_SCOPE_JOB_TYPE, run_id),
        ).fetchone()
        return _job_dict(db, row) if row is not None else None


def nmap_scope_jobs_for_runs_on_connection(
    db: sqlite3.Connection, run_ids: list[str],
) -> dict[str, dict]:
    """Read the newest scoped-Nmap job for each run from one caller snapshot."""
    unique_run_ids = list(dict.fromkeys(str(run_id) for run_id in run_ids if run_id))
    if not unique_run_ids:
        return {}
    available = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pipeline_jobs'"
    ).fetchone()
    if available is None:
        return {}
    placeholders = ",".join("?" for _ in unique_run_ids)
    rows = db.execute(
        f"""SELECT {_JOB_COLUMNS} FROM pipeline_jobs
            WHERE job_type = ? AND source_run_id IN ({placeholders})
            ORDER BY requested_at DESC, job_id DESC""",
        (NMAP_SCOPE_JOB_TYPE, *unique_run_ids),
    ).fetchall()
    result: dict[str, dict] = {}
    for row in rows:
        run_id = str(row[2] or "")
        if run_id and run_id not in result:
            result[run_id] = _job_dict(db, row)
    return result


def device_summary_job_for_run(db_path: Path, run_id: str) -> dict | None:
    if not Path(db_path).is_file():
        return None
    with connect_database(db_path, read_only=True) as db:
        available = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pipeline_jobs'"
        ).fetchone()
        if available is None:
            return None
        row = db.execute(
            f"""SELECT {_JOB_COLUMNS} FROM pipeline_jobs
                WHERE job_type = ? AND source_run_id = ?
                ORDER BY CASE
                    WHEN target_family = ?
                     AND target_analysis_version = ?
                     AND target_payload_schema_version = ?
                     AND target_parameters_json = ? THEN 0 ELSE 1 END,
                    requested_at DESC, job_id DESC LIMIT 1""",
            (
                DEVICE_SUMMARY_JOB_TYPE, run_id, DEVICE_SUMMARY_FAMILY,
                DEVICE_SUMMARY_VERSION, DEVICE_SUMMARY_SCHEMA_VERSION,
                _canonical_json(dict(DEVICE_SUMMARY_PARAMETERS)),
            ),
        ).fetchone()
        return _job_dict(db, row) if row is not None else None


def scan_run_job_statuses(db_path: Path, run_ids: list[str], data_dir: Path) -> dict[str, dict]:
    result: dict[str, dict] = {}
    if not run_ids or not Path(db_path).is_file():
        return result
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        jobs_available = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pipeline_jobs'"
        ).fetchone() is not None
        for run_id in run_ids:
            try:
                local = _run_local_path(data_dir, run_id)
                frozen = _source_snapshot(db, run_id, local)
                eligible = local.is_file() and not local.is_symlink()
                reason = "" if eligible else "The retained run-local scan.xml is unavailable."
            except (KeyError, DerivedJobConflict, ValueError) as exc:
                eligible, reason, frozen = False, str(exc), None
            row = None
            if jobs_available and frozen is not None:
                row = db.execute(
                    f"SELECT {_JOB_COLUMNS} FROM pipeline_jobs WHERE job_key=? AND job_type=? AND source_run_id=?",
                    (frozen["job_key"], JOB_TYPE, run_id),
                ).fetchone()
            result[run_id] = {
                "eligible": eligible, "eligibility_reason": reason,
                "current_job": _job_dict(db, row) if row else None,
                "current_contract": frozen is not None,
            }
    return result
