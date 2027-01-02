#!/usr/bin/env python3
"""Read-only Range upgrade work and retained-data checks."""

from __future__ import annotations

import argparse
import os
import re
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import time


class CheckProgress:
    """Optional numeric checkpoints on stderr. stdout is the original inventory."""
    def __init__(self):
        self.stage = None
        self.count = self.size = 0
        self.next_report = 0

    def report(self, stage, count):
        now = time.monotonic()
        if self.stage == stage and now < self.next_report:
            return
        self.stage = stage
        self.next_report = now + 2
        print(f"NCT-CHECK {stage} {count} {self.size}", file=sys.stderr, flush=True)

    def entries(self, paths):
        for count, path in enumerate(paths, 1):
            self.report("listing", count)
            yield path


ACTIVE_MANIFEST_STATES = {
    "queued", "dispatching", "running", "waiting_for_password", "awaiting_fallback_approval",
    "updating", "migrating",
}
ACTIVE_DATABASE_STATES = (
    ("scan_runs", "status", ("queued", "dispatching", "running", "awaiting_fallback_approval")),
    ("pipeline_job_attempts", "state", ("queued", "running")),
    ("scan_foundation_processing_attempts", "status", ("running",)),
    ("device_contact_runs", "state", ("waiting", "preparing", "contact_starting", "contact_active", "needs_attention")),
    ("device_contact_attempts", "state", ("preparing", "contact_starting", "contact_active", "needs_attention")),
    ("scan_schedule_occurrences", "state", ("waiting", "preparing", "active", "needs_attention")),
    ("scan_schedule_chunks", "state", ("waiting", "preparing", "active", "needs_attention")),
    ("work_leases", "state", ("active", "recovery_required")),
    ("artifact_compaction_journal", "state", ("preparing", "prepared", "replaced", "verified", "recovery-required")),
)
DATABASE_FILES = {
    "analyzer.db", "analyzer.db-wal", "analyzer.db-shm", "analyzer.db-journal",
}


def _tables(connection: sqlite3.Connection) -> set[str]:
    return {
        str(row[0])
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }


def _read_only_connection(db_path: Path, *, immutable: bool) -> sqlite3.Connection:
    suffix = "&immutable=1" if immutable else ""
    return sqlite3.connect(f"file:{db_path}?mode=ro{suffix}", uri=True)


def active_work(root: Path, *, immutable: bool = False, progress=None) -> list[dict]:
    active: list[dict] = []
    def unreadable(_error):
        raise ValueError("Unable to verify retained status folders")

    for count, (folder, directories, files) in enumerate(os.walk(root, onerror=unreadable), 1):
        if progress:
            progress.report("folders", count)
        directory = Path(folder)
        if directory in (root, root / "scan-runs"):
            for name in directories:
                if (directory != root or name == "scan-runs") and (directory / name).is_symlink():
                    raise ValueError("Unable to verify retained status folders")
        if "manifest.json" not in files and "manifest.json" not in directories:
            continue
        path = directory / "manifest.json"
        try:
            if directory.parent == root / "scan-runs" and (path.is_symlink() or not path.is_file()):
                raise ValueError("Unsafe status file")
            item = json.loads(path.read_text(encoding="utf-8"))
            if directory.parent == root / "scan-runs" and (
                not isinstance(item, dict) or not isinstance(item.get("status"), str) or not item["status"].strip()
            ):
                raise ValueError("Invalid status")
        except (OSError, ValueError):
            if path.parent.parent == root / "scan-runs":
                raise ValueError("Unable to verify a retained run status file") from None
            continue
        if not isinstance(item, dict):
            raise ValueError("Invalid retained status record")
        state = item.get("status")
        if state in ACTIVE_MANIFEST_STATES:
            active.append({"source": "manifest", "path": str(path), "state": state})
    db_path = root / "analyzer.db"
    if not db_path.exists():
        return active
    if progress:
        progress.report("database", 0)
    connection = _read_only_connection(db_path, immutable=immutable)
    try:
        tables = _tables(connection)
        for table, column, states in ACTIVE_DATABASE_STATES:
            if table not in tables:
                continue
            placeholders = ",".join("?" for _ in states)
            count = int(connection.execute(
                f'SELECT COUNT(*) FROM "{table}" WHERE "{column}" IN ({placeholders})',
                states,
            ).fetchone()[0])
            if count:
                active.append({"source": "database", "table": table, "count": count})
        if "scan_run_audit" in tables:
            for kind, prefix in (("cancel", "Checked the retained status file for cancellation event "),
                                 ("terminal", "Verified terminal status for event ")):
                count = connection.execute(
                    "SELECT COUNT(*) FROM scan_run_audit a WHERE a.event=? AND NOT EXISTS ("
                    "SELECT 1 FROM scan_run_audit d WHERE d.run_id=a.run_id AND d.event=? "
                    "AND d.event_id>a.event_id AND d.details=(? || a.event_id))",
                    (kind + "_manifest_pending", kind + "_manifest_synced", prefix)
                ).fetchone()[0]
                if count:
                    active.append({"source": "database", "table": "scan_run_audit", "count": count})
        if "pipeline_admission_intents" in tables:
            count = int(connection.execute(
                "SELECT COUNT(*) FROM pipeline_admission_intents "
                "WHERE state = 'pending' OR activity_state IN ('waiting','retrying','paused')"
            ).fetchone()[0])
            if count:
                active.append({
                    "source": "database", "table": "pipeline_admission_intents", "count": count,
                })
    finally:
        connection.close()
    return active


def _hash_file(path: Path, progress=None, stage="files") -> dict:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
            if progress:
                progress.size += len(block)
                if len(block) == 1024 * 1024:
                    progress.report(stage, progress.count)
    if progress:
        progress.count += 1
        progress.report(stage, progress.count)
    return {"size": size, "sha256": digest.hexdigest()}


def snapshot(root: Path, *, immutable: bool = False, progress=None) -> dict:
    root = root.resolve()
    files: dict[str, dict] = {}
    restore_files: dict[str, dict] = {}
    paths = root.rglob("*")
    for path in sorted(progress.entries(paths) if progress else paths, key=lambda item: item.as_posix()):
        if path.is_symlink():
            raise ValueError(f"Saved data contains a symbolic link: {path.relative_to(root)}")
        if not path.is_file() or path.name == ".nct-writer.lock":
            continue
        relative = path.relative_to(root).as_posix()
        identity = _hash_file(path, progress)
        restore_files[relative] = identity
        if path.name not in DATABASE_FILES:
            files[relative] = identity
    result = {
        "files": files,
        "restore_files": restore_files,
        "database": {"present": False, "integrity": None, "foreign_key_errors": [], "tables": {}},
        "artifact_registry": [],
    }
    db_path = root / "analyzer.db"
    if not db_path.exists():
        return result
    if progress:
        progress.report("database", len(restore_files))
    connection = _read_only_connection(db_path, immutable=immutable)
    try:
        result["database"]["present"] = True
        result["database"]["integrity"] = connection.execute("PRAGMA integrity_check").fetchone()[0]
        result["database"]["foreign_key_errors"] = [
            list(row) for row in connection.execute("PRAGMA foreign_key_check")
        ]
        existing = sorted(name for name in _tables(connection) if not name.startswith("sqlite_"))
        for table in existing:
            escaped = table.replace('"', '""')
            result["database"]["tables"][table] = int(
                connection.execute(f'SELECT COUNT(*) FROM "{escaped}"').fetchone()[0]
            )
        if "artifact_registry" in existing:
            if progress:
                progress.count = progress.size = 0
            for digest, size_bytes, canonical_path in connection.execute(
                "SELECT sha256, size_bytes, canonical_path FROM artifact_registry ORDER BY sha256"
            ):
                path = Path(canonical_path).resolve()
                try:
                    path.relative_to(root)
                except ValueError as exc:
                    raise ValueError(f"Artifact path escapes {root}: {canonical_path}") from exc
                observed = _hash_file(path, progress, "artifacts")
                if observed != {"size": int(size_bytes), "sha256": digest}:
                    raise ValueError(f"Registered artifact does not match retained bytes: {digest}")
                result["artifact_registry"].append(observed)
    finally:
        connection.close()
    if result["database"]["integrity"] != "ok" or result["database"]["foreign_key_errors"]:
        raise ValueError("Saved database integrity or foreign-key validation failed")
    return result


def paused_upgrade(root: Path):
    """Fingerprint an unstarted queue without granting permission to run it."""
    from app.scan_limits import _waiting_only, verify_layout
    from app.scan_work_recovery import PAUSE_CONTRACT, pause_path
    from contextlib import closing

    marker = pause_path(root)
    if marker.parent.is_symlink() or marker.is_symlink() or not marker.is_file():
        raise ValueError("Keep the independent Nmap pause in place.")
    raw = marker.read_bytes()
    pause = json.loads(raw)
    if (pause.get("contract") != PAUSE_CONTRACT or pause.get("state") != "review_required"
            or not re.fullmatch("[a-f0-9]{64}", pause.get("plan_digest", ""))
            or pause.get("scan_contact_paused") is not True
            or any(type(pause.get(key + "_paused")) is not bool for key in (
                "passive_contact", "device_contact", "local_processing", "storage_maintenance"))):
        raise ValueError("Verify the independent Nmap pause before upgrading.")
    digest = hashlib.sha256(raw)
    with closing(_read_only_connection(root / "analyzer.db", immutable=True)) as db:
        db.execute("BEGIN")
        db.row_factory = sqlite3.Row
        if db.execute("SELECT 1 FROM app_settings WHERE key GLOB 'scan_limit_decision:*'").fetchone():
            raise ValueError("Use the approved scan limit review.")
        verify_layout(db, db.execute("SELECT data_layout_contract FROM nct_schema_state WHERE singleton=1").fetchone()[0])
        _waiting_only(db, root)
        for table, column, allowed in (("scan_runs", "status", "queued"),
                                       ("scan_schedule_chunks", "state", "waiting"),
                                       ("scan_schedule_occurrences", "state", "waiting")):
            states = next(r[2] for r in ACTIVE_DATABASE_STATES if r[0] == table)
            if db.execute(f"SELECT 1 FROM {table} WHERE {column} IN ({','.join('?' for _ in states)}) "
                          f"AND {column} != ?", (*states, allowed)).fetchone():
                raise ValueError("Resolve unfinished work before upgrading.")
        for table in ("scan_runs", "scan_run_scope_contexts", "scan_schedule_occurrences",
                      "scan_schedule_chunks", "scan_schedule_scope_contexts",
                      "scan_schedule_definitions", "scan_schedules"):
            digest.update(table.encode())
            for row in db.execute("SELECT * FROM " + table + " ORDER BY rowid"):
                digest.update(json.dumps(list(row), separators=(",", ":")).encode())
        count = sum(db.execute(sql).fetchone()[0] for sql in (
            "SELECT count(*) FROM scan_runs WHERE status='queued'",
            "SELECT count(*) FROM scan_schedule_occurrences WHERE state='waiting'"))
    return dict(contract="paused-upgrade-v1", snapshot=digest.hexdigest(), waiting=count)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("active", "snapshot", "paused-upgrade"))
    parser.add_argument("--root", type=Path, default=Path("/data"))
    parser.add_argument(
        "--immutable",
        action="store_true",
        help="Use only after the database is stopped and its WAL was checkpointed.",
    )
    parser.add_argument("--reviewed-waiting")
    args = parser.parse_args()
    progress = CheckProgress() if args.immutable and os.getenv("NCT_CHECK_PROGRESS") == "1" else None
    if args.mode == "paused-upgrade" and args.immutable:
        print(json.dumps(paused_upgrade(args.root)))
        return 0
    if args.mode == "active":
        active = active_work(args.root, immutable=args.immutable, progress=progress)
        if args.reviewed_waiting and args.immutable:
            proof = json.loads(args.reviewed_waiting)
            if proof.get("contract") == "paused-upgrade-v1":
                if paused_upgrade(args.root) != proof:
                    raise ValueError("The paused queue changed. Validate the update again.")
            else:
                from app.scan_limits import transition
                transition(args.root / "analyzer.db", proof["operation"], proof, immutable=True)
            # Keep every manifest, lease and unrelated blocker.
            active = [r for r in active if not (r["source"] == "database" and r["table"] in
                      {"scan_runs", "scan_schedule_chunks", "scan_schedule_occurrences"})]
        print(json.dumps(active, sort_keys=True))
        return 42 if active else 0
    print(json.dumps(snapshot(args.root, immutable=args.immutable, progress=progress), sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
