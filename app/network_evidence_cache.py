"""Exact-source, process-local reuse for the assembled current-network model."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from app.evidence_time import time_key
from app.database import connect_database
from app.evidence_retirement import (
    EvidenceRetirementError,
    require_artifact_observation_authority,
    require_retirement_authority,
    retired_encounter_ids,
    retirement_cache_token_for_sources_on_connection,
)
from app.evidence_retirement_sources import (
    DEVICE_COLLECTION,
    NMAP_IMPORT,
    NMAP_SCAN_RUN,
)
from app.derived_contracts import (
    NMAP_BASE_ANALYSIS_FAMILY,
    NMAP_BASE_ANALYSIS_VERSION,
    NMAP_BASE_PARAMETERS,
    NMAP_BASE_PAYLOAD_SCHEMA_VERSION,
    NMAP_TOPOLOGY_FAMILY,
    NMAP_TOPOLOGY_PARAMETERS,
    NMAP_TOPOLOGY_PAYLOAD_SCHEMA_VERSION,
    NMAP_TOPOLOGY_VERSION,
)
from app.mac_enrichment import oui_search_paths
from app.host_identities import retained_nmap_import_scopes, retained_nmap_run_scopes
from app.scoped_hostnames import approved_scoped_names


NETWORK_MODEL_CONTRACT_VERSION = 9
MAX_MAP_CONFIG_BYTES = 100 * 1024 * 1024
MAP_CONFIGURATION_OPERATIONS = frozenset({
    "configuration_pull",
    "interactive_configuration_pull",
    "manual_upload",
})
MAP_CONFIGURATION_STABLE_STATES = frozenset({"completed", "uploaded", "failed"})


class NetworkEvidenceSourceChanged(RuntimeError):
    """The source set did not remain stable long enough to publish a cache entry."""


class NetworkEvidenceCacheLimitExceeded(RuntimeError):
    """A bounded process cache cannot safely retain or wait for this result."""


@dataclass(frozen=True)
class NetworkEvidenceSnapshot:
    key: str | None
    context: Any
    reason: str | None = None


def _uncacheable_snapshot(
    groups: list[list[dict]], reason: str,
    *, retirement_token: str | None = None,
) -> NetworkEvidenceSnapshot:
    """Keep the builder context contract even when exact reuse is unavailable."""
    return NetworkEvidenceSnapshot(
        None,
        {
            "groups": groups,
            "oui": {"available": False, "paths": []},
            "source_revision": None,
            "retirement_token": retirement_token,
        },
        reason,
    )


@dataclass
class _Flight:
    event: threading.Event
    error: BaseException | None = None
    waiters: int = 0


def _serialize(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _digest_json(value: Any) -> str:
    return hashlib.sha256(_serialize(value)).hexdigest()


def stable_file_identity(path: Path) -> dict:
    """Hash one regular file while proving it did not change during the read."""
    if not path.is_file() or path.is_symlink():
        raise OSError(f"Stable regular file is unavailable: {path}")
    resolved = path.resolve(strict=True)
    before = resolved.stat()
    digest = hashlib.sha256()
    with resolved.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    after = resolved.stat()
    before_identity = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    after_identity = (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )
    if before_identity != after_identity:
        raise OSError(f"File changed during fingerprinting: {path}")
    return {
        "path": str(resolved),
        "device": int(after.st_dev),
        "inode": int(after.st_ino),
        "size": int(after.st_size),
        "sha256": digest.hexdigest(),
    }


def stable_path_identity(path: Path) -> dict:
    """Identify a path replacement without reading the mutable SQLite file bytes."""
    if path.is_symlink():
        raise OSError(f"Database path must not be a symbolic link: {path}")
    resolved = path.resolve(strict=True)
    info = resolved.stat()
    if not resolved.is_file():
        raise OSError(f"Regular file is unavailable: {path}")
    return {
        "path": str(resolved),
        "device": int(info.st_dev),
        "inode": int(info.st_ino),
    }


class NetworkEvidenceCache:
    """One-entry serialized cache with per-descriptor single-flight builds."""

    def __init__(
        self,
        *,
        max_entry_bytes: int | None = None,
        max_waiters: int | None = None,
        wait_timeout_seconds: float | None = None,
        max_in_flight: int | None = None,
        max_snapshot_workers: int | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._entry_key: str | None = None
        self._entry_json: bytes | None = None
        self._flights: dict[str, _Flight] = {}
        self._hits = 0
        self._misses = 0
        self._max_entry_bytes = max_entry_bytes
        self._max_waiters = max_waiters
        self._wait_timeout_seconds = wait_timeout_seconds
        self._max_in_flight = max_in_flight
        self._builder_slots = (
            threading.BoundedSemaphore(max_in_flight)
            if max_in_flight is not None else None
        )
        self._active_builders = 0
        self._snapshot_slots = (
            threading.BoundedSemaphore(max_snapshot_workers)
            if max_snapshot_workers is not None else None
        )
        self._snapshot_workers = 0

    def _enter_builder(self) -> None:
        if self._builder_slots is not None and not self._builder_slots.acquire(
            timeout=self._wait_timeout_seconds,
        ):
            raise NetworkEvidenceCacheLimitExceeded(
                "Timed out waiting to build a current view"
            )
        with self._lock:
            self._active_builders += 1

    def _leave_builder(self) -> None:
        with self._lock:
            self._active_builders = max(0, self._active_builders - 1)
        if self._builder_slots is not None:
            self._builder_slots.release()

    def _snapshot(
        self, provider: Callable[[], NetworkEvidenceSnapshot],
    ) -> NetworkEvidenceSnapshot:
        if self._snapshot_slots is None:
            return provider()
        if not self._snapshot_slots.acquire(timeout=self._wait_timeout_seconds):
            raise NetworkEvidenceCacheLimitExceeded(
                "Timed out waiting to inspect the current evidence sources"
            )
        with self._lock:
            self._snapshot_workers += 1
        try:
            return provider()
        finally:
            with self._lock:
                self._snapshot_workers = max(0, self._snapshot_workers - 1)
            self._snapshot_slots.release()

    def _serialized(self, value: Any) -> bytes:
        payload = _serialize(value)
        if self._max_entry_bytes is not None and len(payload) > self._max_entry_bytes:
            raise NetworkEvidenceCacheLimitExceeded(
                "The exact current view is too large for the bounded process cache"
            )
        return payload

    def clear(self) -> None:
        with self._lock:
            self._entry_key = None
            self._entry_json = None
            self._hits = 0
            self._misses = 0

    def status(self) -> dict:
        with self._lock:
            return {
                "entry_count": int(self._entry_json is not None),
                "entry_bytes": len(self._entry_json or b""),
                "in_flight": len(self._flights),
                "active_builders": self._active_builders,
                "snapshot_workers": self._snapshot_workers,
                "waiters": sum(flight.waiters for flight in self._flights.values()),
                "hits": self._hits,
                "misses": self._misses,
            }

    def get(
        self,
        snapshot_provider: Callable[[], NetworkEvidenceSnapshot],
        builder: Callable[[Any], Any],
        *,
        retry_on_change: int = 1,
    ) -> Any:
        attempts = 0
        while True:
            snapshot = self._snapshot(snapshot_provider)
            if snapshot.key is None:
                # Unverifiable legacy or changing inputs retain the existing behavior,
                # but never create or consume a weak cache entry.
                self._enter_builder()
                try:
                    result_json = self._serialized(builder(snapshot.context))
                finally:
                    self._leave_builder()
                stability_token = (
                    snapshot.context.get(
                        "stability_token",
                        snapshot.context.get("retirement_token"),
                    )
                    if isinstance(snapshot.context, dict) else None
                )
                if stability_token is None:
                    return json.loads(result_json)
                after = self._snapshot(snapshot_provider)
                after_stability_token = (
                    after.context.get(
                        "stability_token",
                        after.context.get("retirement_token"),
                    )
                    if isinstance(after.context, dict) else None
                )
                if after_stability_token == stability_token:
                    return json.loads(result_json)
                attempts += 1
                if attempts > retry_on_change:
                    raise NetworkEvidenceSourceChanged(
                        "Evidence retirement changed while the current view was built; retry the request"
                    )
                continue

            with self._lock:
                cached = (
                    self._entry_json
                    if self._entry_key == snapshot.key
                    and self._entry_json is not None
                    else None
                )
                # Join or reserve the build before another reader can publish
                # and remove its flight between our miss and registration.
                if cached is None:
                    flight = self._flights.get(snapshot.key)
                    owner = flight is None
                    if owner:
                        if (
                            self._max_in_flight is not None
                            and len(self._flights) >= self._max_in_flight
                        ):
                            raise NetworkEvidenceCacheLimitExceeded(
                                "Too many different current views are building at once"
                            )
                        flight = _Flight(threading.Event())
                        self._flights[snapshot.key] = flight
                        self._misses += 1
            if cached is not None:
                after = self._snapshot(snapshot_provider)
                if after.key != snapshot.key:
                    attempts += 1
                    if attempts > retry_on_change:
                        raise NetworkEvidenceSourceChanged(
                            "Retained network evidence changed while a cached view was checked; retry the request"
                        )
                    continue
                with self._lock:
                    self._hits += 1
                return json.loads(cached)

            if not owner:
                with self._lock:
                    if (
                        self._max_waiters is not None
                        and flight.waiters >= self._max_waiters
                    ):
                        raise NetworkEvidenceCacheLimitExceeded(
                            "Too many requests are waiting for the same current view"
                        )
                    flight.waiters += 1
                completed = flight.event.wait(self._wait_timeout_seconds)
                with self._lock:
                    flight.waiters = max(0, flight.waiters - 1)
                    error = flight.error
                if not completed:
                    raise NetworkEvidenceCacheLimitExceeded(
                        "Timed out waiting for the current view to finish building"
                    )
                if error is not None:
                    raise error
                continue

            builder_entered = False
            try:
                self._enter_builder()
                builder_entered = True
                result_json = self._serialized(builder(snapshot.context))
                after = self._snapshot(snapshot_provider)
                stable = after.key is not None and after.key == snapshot.key
                attempts += int(not stable)
                source_error = (
                    NetworkEvidenceSourceChanged(
                        "Retained network evidence changed while the current view was built; retry the request"
                    )
                    if not stable and attempts > retry_on_change
                    else None
                )
                with self._lock:
                    if stable:
                        self._entry_key = snapshot.key
                        self._entry_json = result_json
                    self._flights.pop(snapshot.key, None)
                    flight.error = source_error
                    flight.event.set()
                if stable:
                    return json.loads(result_json)
                if source_error is not None:
                    raise source_error
            except BaseException as exc:
                with self._lock:
                    if not flight.event.is_set():
                        self._flights.pop(snapshot.key, None)
                        flight.error = exc
                        flight.event.set()
                raise
            finally:
                if builder_entered:
                    self._leave_builder()


def _table_rows(
    db: sqlite3.Connection,
    table: str,
    *,
    where: str = "",
    order_by: str = "",
    limit: int | None = None,
) -> dict:
    columns = [row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()]
    if not columns:
        raise sqlite3.OperationalError(f"Required table is unavailable: {table}")
    query = f"SELECT rowid, * FROM {table}"
    if where:
        query += f" WHERE {where}"
    if order_by:
        query += f" ORDER BY {order_by}"
    if limit is not None:
        query += f" LIMIT {int(limit)}"
    return {
        "columns": ["rowid", *columns],
        "rows": [list(row) for row in db.execute(query).fetchall()],
    }


def select_active_scan_rows(db: sqlite3.Connection, limit: int) -> dict:
    """Select active automated scan rows before applying a bounded source limit."""
    require_retirement_authority(db)
    return _table_rows(
        db,
        "scan_runs",
        where=(
            "NOT EXISTS (SELECT 1 FROM evidence_retirement_events retired "
            "WHERE retired.source_family='nmap_scan_run' "
            "AND retired.encounter_id=scan_runs.run_id AND retired.sealed=1)"
        ),
        order_by="nct_time_key(created_at) DESC, rowid DESC",
        limit=limit,
    )


def select_map_scan_rows(db: sqlite3.Connection, limit: int = 200) -> dict:
    """Select the exact automated scan rows consumed by Map."""
    return select_active_scan_rows(db, limit)


def select_map_import_rows(db: sqlite3.Connection, limit: int = 200) -> dict:
    """Select the exact manual import rows consumed by Map."""
    require_retirement_authority(db)
    require_artifact_observation_authority(db)
    columns = [row[1] for row in db.execute("PRAGMA table_info(imports)").fetchall()]
    if not columns:
        raise sqlite3.OperationalError("Required table is unavailable: imports")
    selected = []
    for column in columns:
        if column == "filename":
            selected.append("COALESCE(active.original_filename,i.filename) AS filename")
        elif column == "imported_at":
            selected.append("COALESCE(active.observed_at,i.imported_at) AS imported_at")
        elif column == "metadata_json":
            selected.append(
                "CASE WHEN active.observation_id IS NULL THEN i.metadata_json "
                "ELSE '{}' END AS metadata_json"
            )
        else:
            selected.append(f"i.{column}")
    rows = db.execute(
        f"""WITH registered AS (
                SELECT observation.*,
                       EXISTS (
                           SELECT 1 FROM evidence_retirement_events retired
                            WHERE retired.source_family=?
                              AND retired.encounter_id=observation.observation_id
                              AND retired.sealed=1
                       ) retired
                  FROM artifact_observations observation
                 WHERE observation.source_kind=?
            ), active_ranked AS (
                SELECT registered.*,
                       row_number() OVER (
                           PARTITION BY registered.sha256
                           ORDER BY nct_time_key(registered.observed_at) DESC,
                                    registered.observation_id
                       ) active_rank
                  FROM registered WHERE retired=0
            ), registered_content AS (
                SELECT sha256,count(*) encounter_count
                  FROM registered GROUP BY sha256
            )
            SELECT i.rowid,{','.join(selected)},active.observation_id
              FROM imports i
              LEFT JOIN active_ranked active
                ON active.sha256=i.sha256 AND active.active_rank=1
              LEFT JOIN registered_content
                ON registered_content.sha256=i.sha256
             WHERE registered_content.sha256 IS NULL
                OR active.observation_id IS NOT NULL
             ORDER BY nct_time_key(COALESCE(active.observed_at,i.imported_at)) DESC,i.rowid DESC
             LIMIT ?""",
        (NMAP_IMPORT, NMAP_IMPORT, int(limit)),
    ).fetchall()
    return {"columns": ["rowid", *columns, "selected_observation_id"], "rows": [list(row) for row in rows]}


def _map_scan_receipts(db, imports, artifacts):
    """Fingerprint immutable assessment links without loading host facts on cache hits."""
    from app.nmap_evidence import NMAP_ENDPOINT_PARSER

    ids = [row[-1] for row in imports["rows"] if row[-1]]
    ids.extend(row[0] for row in artifacts if row[3] == "scan.xml")
    if not ids or not db.execute("SELECT 1 FROM sqlite_master WHERE name='endpoint_receipts'").fetchone():
        return []
    return [list(row) for row in db.execute("""
        SELECT a.artifact_observation_id, a.assignment_id, link.assessment_id
        FROM artifact_scope_assignments a
        JOIN assessment_scope_assignment_links link USING(assignment_id)
        JOIN entity_assessments e ON e.assessment_id=link.assessment_id AND e.scope_id=a.scope_id
        WHERE a.artifact_observation_id IN (SELECT value FROM json_each(?))
          AND e.parser_version=? AND NOT EXISTS (
              SELECT 1 FROM artifact_scope_assignments next WHERE next.supersedes_assignment_id=a.assignment_id)
        ORDER BY a.assignment_id, link.assessment_id
    """, (json.dumps(ids), NMAP_ENDPOINT_PARSER))]


def _scan_artifact_rows(db: sqlite3.Connection, run_ids: set[str]) -> list[list]:
    if not run_ids:
        return []
    rows: list[list] = []
    ordered = sorted(run_ids)
    for start in range(0, len(ordered), 400):
        chunk = ordered[start:start + 400]
        placeholders = ",".join("?" for _ in chunk)
        rows.extend(
            list(row)
            for row in db.execute(
                f"""SELECT observation.observation_id, observation.sha256,
                           observation.source_ref, observation.original_filename,
                           artifact.size_bytes, artifact.canonical_path,
                           context.scope_id, context.run_id
                    FROM artifact_observations observation
                    JOIN artifact_registry artifact
                      ON artifact.sha256 = observation.sha256
                    LEFT JOIN artifact_observation_scope_contexts context
                      ON context.observation_id = observation.observation_id
                    WHERE observation.source_kind = 'nmap_scan'
                      AND observation.original_filename IN ('scan.xml','tcp-scan.xml','udp-scan.xml')
                      AND observation.source_ref IN ({placeholders})
                    ORDER BY observation.source_ref, observation.observation_id""",
                chunk,
            ).fetchall()
        )
    return rows


def select_map_configuration_file(run_dir: Path) -> Path | None:
    candidates = [run_dir / "stdout.txt"]
    candidates.extend(
        path for path in sorted(
            run_dir.glob("uploaded-*"),
            key=lambda item: (item.name.casefold(), item.name),
        )
        if path.is_file()
    )
    for path in candidates:
        if path.is_file() and path.stat().st_size <= MAX_MAP_CONFIG_BYTES:
            return path
    return None


def map_configuration_record_is_stable(manifest: dict) -> bool:
    """Return whether a device record may contribute to the stable network model."""
    operation = manifest.get("operation")
    legacy_pull = operation is None and manifest.get("vendor") and manifest.get("device_type")
    if operation is not None and not isinstance(operation, str):
        return False
    if operation not in MAP_CONFIGURATION_OPERATIONS and not legacy_pull:
        return False
    return str(manifest.get("status") or "").casefold() in MAP_CONFIGURATION_STABLE_STATES


def select_map_configuration_records(
    config_dir: Path, limit: int | None = None,
    *, retired_run_ids: frozenset[str] = frozenset(),
    on_invalid_state: Callable[[str, dict], None] | None = None,
) -> tuple[list[tuple[Path, dict]], str | None]:
    """Map reads the full ordered set. Other consumers may request a bounded prefix."""
    if not config_dir.exists():
        return [], None
    records: list[tuple[Path, dict]] = []
    error: str | None = None
    for path in config_dir.glob("*/manifest.json"):
        try:
            if path.parent.is_symlink() or path.is_symlink():
                raise ValueError("Linked collection path")
            value = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                raise ValueError("Invalid collection manifest")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            error = error or f"Device manifest is not stable and readable: {exc}"
            continue
        directory_run_id = path.parent.name
        manifest_run_id = str(value.get("run_id") or directory_run_id)
        if value.get("run_id") and manifest_run_id != directory_run_id:
            error = error or (
                f"Device manifest run identity does not match its retained directory: "
                f"{directory_run_id}"
            )
            continue
        if manifest_run_id in retired_run_ids:
            continue
        if any(value.get(key) is not None and not isinstance(value[key], str)
               for key in ("operation", "status")):
            if on_invalid_state is None:
                error = error or "A device manifest has an unreadable operation or status."
            else:
                on_invalid_state(directory_run_id, value)
            continue
        if not map_configuration_record_is_stable(value):
            continue
        records.append((path, value))
    records.sort(
        key=lambda item: (
            time_key(item[1].get("completed_at") or item[1].get("created_at")),
            str(item[1].get("run_id") or item[0].parent.name),
            item[0].parent.name.casefold(),
        ),
        reverse=True,
    )
    return records[:limit], error


def _configuration_fingerprints(directory: Path, reuse: dict) -> list[dict]:
    """Fingerprint selected output and companion configurations. Reuse hard links only within this read."""
    primary = select_map_configuration_file(directory)
    if primary is None:
        return []
    companions = set(directory.glob("uploaded-*")) | set(directory.glob("*-config.txt"))
    if (directory / "command-history.txt").exists():
        companions.add(directory / "command-history.txt")
    files = [primary, *sorted(companions - {primary})]
    result = []
    for path in files:
        stat = path.stat()
        if path.is_symlink() or not path.is_file() or stat.st_size > MAX_MAP_CONFIG_BYTES:
            raise OSError(f"Stable regular file is unavailable or too large: {path}")
        key = _file_stamp(stat)
        linked = stat.st_nlink > 1 and stat.st_ino != 0
        if linked and key in reuse:
            identity = dict(reuse[key], path=str(path.resolve(strict=True)))
        else:
            identity = stable_file_identity(path)
            if linked and key == _file_stamp(path.stat()):
                reuse[key] = identity
        result.append(identity)
    return result


def _file_stamp(stat) -> tuple:
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def _verify_map_inputs(db, run, manifest, authority, files, tables):
    from app.device_evidence_catalog import _canonical_json, _digest_text
    from app.device_collection_authority import (
        COLLECTED_DEVICE_SELECTION_CONTRACT, MANUAL_UPLOAD_SELECTION_CONTRACT,
        _authority_input_rows, collected_device_manifest_semantics, manual_upload_manifest_semantics,
    )
    if not authority:
        return
    if "device_evidence_catalog" in tables:
        indexed = db.execute(
            "SELECT manifest_sha256 FROM device_evidence_catalog WHERE run_id=?", (run,),
        ).fetchone()
        if indexed and indexed[0] != _digest_text(_canonical_json(manifest)):
            raise ValueError("Indexed collection changed")
    stored = json.loads(authority["semantic_manifest_json"])
    primary = Path(files[0]["path"]).name
    hashes = {Path(f["path"]).name: f["sha256"] for f in files}
    if (manifest.get("run_id") != run or hashes.get(authority["retained_filename"]) != authority["artifact_sha256"]):
        raise ValueError("Configuration changed")
    if authority["selection_contract"] == MANUAL_UPLOAD_SELECTION_CONTRACT:
        if (manifest.get("operation") != "manual_upload" or manifest.get("status") != "uploaded"
                or manifest.get("collection_safety_setup")
                or any(manifest.get(key) != authority[key] for key in (
                    "artifact_sha256", "artifact_observation_id", "retained_filename"))
                or primary != authority["retained_filename"]
                or manual_upload_manifest_semantics(manifest, history_exists=False) != stored):
            raise ValueError("Upload changed")
        registration = db.execute(
            """SELECT observed_at, metadata_json FROM artifact_observations WHERE observation_id=?
               AND sha256=? AND source_ref=? AND source_kind='device_config_upload'""",
            (authority["artifact_observation_id"], authority["artifact_sha256"], run),
        ).fetchone()
        if not registration:
            raise ValueError("Missing upload receipt")
        metadata = json.loads(registration[1])
        if not isinstance(metadata, dict) or any(
            key in metadata and metadata[key] != manifest.get(key)
            for key in ("device_address", "device_name", "vendor", "device_type")
        ):
            raise ValueError("Upload identity changed")
        # Current upload receipts register the original completion time alongside the address.
        if "device_address" in metadata and registration[0] != manifest.get("completed_at"):
            raise ValueError("Upload time changed")
    elif authority["selection_contract"] == COLLECTED_DEVICE_SELECTION_CONTRACT:
        if manifest.get("status") != "completed" or collected_device_manifest_semantics(manifest) != stored:
            raise ValueError("Collection changed")
        inputs = _authority_input_rows(db, run)
        expected = {i["filename"]: i["sha256"] for i in inputs if i["source_kind"] == "artifact_file"}
        if hashes != expected or not any(i["role"] == "raw_output" and i["filename"] == primary for i in inputs):
            raise ValueError("Collection files changed")
        identity = stored.get("device_identity") or {}
        if identity and (identity.get("device_address") != manifest.get("device_address")
                         or identity.get("scope_id") != (manifest.get("collection_safety_setup") or {}).get("scope_id")):
            raise ValueError("Contact identity changed")
    else:
        raise ValueError("Unknown device evidence")


def map_configuration_inputs(db, config_dir: Path, retired_run_ids: frozenset[str]):
    """Use identical eligibility and exact file checks on a cold build and on every cache read."""
    from app.device_collection_authority import available_map_collection
    from app.device_observations import _current_assignment

    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    selected, warning = select_map_configuration_records(config_dir, retired_run_ids=retired_run_ids)
    records, reuse = [], {}
    problem = None
    for path, manifest in selected:
        run = path.parent.name
        try:
            authority = available_map_collection(
                db, run, manifest, has_authority="device_collection_authority" in tables,
            )
            assignment = _current_assignment(db, run) if "device_scope_assignments" in tables else None
            if assignment and (not authority or authority["revision"] != assignment["authority_revision"]):
                raise ValueError("Collection assignment changed")
            setup = manifest.get("collection_safety_setup") or {}
            if not isinstance(setup, dict) or not isinstance(setup.get("scope_id") or "", str):
                raise ValueError("Invalid collection scope")
            files = _configuration_fingerprints(path.parent, reuse)
            if not files or not files[0]["size"]:
                raise ValueError("Missing selected output")
            _verify_map_inputs(db, run, manifest, authority, files, tables)
            descriptor = {
                "manifest": stable_file_identity(path),
                "selected_evidence": files,
                "assigned_scope": assignment["scope_id"] if assignment else None,
            }
            records.append((path, manifest, descriptor))
        except (ValueError, OSError, KeyError, TypeError, IndexError) as exc:
            warning = warning or "Some device reports could not be verified. Check Collection History."
            if isinstance(exc, OSError):
                problem = "Stable regular file is unavailable for device evidence"
    return records, warning, problem


def map_configuration_versions(records):
    """Schedule current devices first. Only fold equivalent inputs with the same scoped identity."""
    versions, seen = {}, set()
    latest, history = [], []
    for path, manifest, descriptor in records:
        contact = (manifest.get("collection_safety_setup") or {}).get("scope_id")
        scope = descriptor["assigned_scope"] or contact
        address = str(manifest.get("device_address") or "").strip().casefold()
        name = str(manifest.get("device_name") or "").strip().casefold()
        # Scheduling by address is not proof of identity. Never fold unnamed or unscoped reports.
        device = (scope, address or name or path.parent.name)
        files = descriptor["selected_evidence"]
        version = None
        if scope and address and name and name != address:
            # Generated filenames include a run ID. Compare content by input role instead.
            inputs = [(("output" if index == 0 else "history" if Path(f["path"]).name == "command-history.txt"
                        else "configuration"), f["sha256"]) for index, f in enumerate(files)]
            settings = {field: manifest.get(field) for field in (
                "vendor", "device_type", "device_types", "operation", "status", "commands",
                "output_complete", "output_truncated",
            )}
            version = _digest_json([device, name, contact, settings, inputs])
        if version and version in versions:
            versions[version].append((path, manifest))
            continue
        repeats = []
        if version:
            versions[version] = repeats
        (history if device in seen else latest).append((path, manifest, descriptor, repeats))
        seen.add(device)
    yield from latest
    yield from history


def capture_network_evidence_snapshot(
    *,
    db_path: Path,
    config_dir: Path,
    run_directory: Callable[[str], Path],
    prepare_manifests: Callable[[list[dict], list[str]], list[dict]],
    select_groups: Callable[[list[dict]], list[list[dict]]],
    map_only: bool = False,
) -> NetworkEvidenceSnapshot:
    """Capture the exact dependencies and the group context built from that snapshot."""
    retirement_token: str | None = None
    retired_device_run_ids: frozenset[str] = frozenset()
    scan_rows = None
    manifest_index = None
    raw_manifests: list[dict] = []
    queued_ids: list[str] = []
    try:
        # The retirement token, automated-scan selection, topology selection and
        # retired-device set must come from one SQLite read snapshot.  Otherwise a
        # retirement committed between selectors could pair stale groups with a
        # newer token and make an unverifiable build look current.
        with connect_database(db_path, read_only=True) as db:
            db.execute("BEGIN")
            retirement_token = retirement_cache_token_for_sources_on_connection(
                db, (NMAP_SCAN_RUN, NMAP_IMPORT, DEVICE_COLLECTION),
            )
            require_artifact_observation_authority(db)
            retired_device_run_ids = retired_encounter_ids(
                db, source_family=DEVICE_COLLECTION,
            )
            if not map_only:
                scan_rows = select_active_scan_rows(db, 5000)
                manifest_index = scan_rows["columns"].index("manifest_json")
                raw_manifests = [
                    json.loads(row[manifest_index]) for row in scan_rows["rows"]
                ]
                queued_ids = [
                    str(row[0])
                    for row in db.execute(
                        "SELECT run_id FROM scan_runs WHERE status = 'queued' ORDER BY rowid"
                    ).fetchall()
                ]
            topology_scan_rows = select_map_scan_rows(db)
    except EvidenceRetirementError:
        raise
    except (sqlite3.Error, ValueError, json.JSONDecodeError) as exc:
        raise EvidenceRetirementError(
            f"retirement-backed source selection is unavailable: {exc}"
        ) from exc

    if map_only:
        groups: list[list[dict]] = []
    else:
        manifests = prepare_manifests(raw_manifests, queued_ids)
        groups = select_groups(manifests)
    try:
        database = stable_path_identity(db_path)
    except OSError as exc:
        return _uncacheable_snapshot(
            groups, str(exc), retirement_token=retirement_token,
        )
    selected_ids = {
        str(manifest.get("run_id"))
        for group in groups
        for manifest in group
        if manifest.get("run_id")
    }
    try:
        topology_manifest_index = topology_scan_rows["columns"].index("manifest_json")
        topology_manifests = [
            json.loads(row[topology_manifest_index])
            for row in topology_scan_rows["rows"]
        ]
    except EvidenceRetirementError:
        raise
    except (sqlite3.Error, ValueError, json.JSONDecodeError) as exc:
        return _uncacheable_snapshot(
            groups, f"Map scan selection cannot be fingerprinted: {exc}",
            retirement_token=retirement_token,
        )
    topology_ids = {
        str(manifest.get("run_id")) for manifest in topology_manifests
        if manifest.get("run_id")
    }
    relevant_run_ids = selected_ids | topology_ids

    try:
        with connect_database(db_path, read_only=True) as db:
            db.execute("BEGIN")
            artifact_rows = _scan_artifact_rows(db, relevant_run_ids)
            imports = select_map_import_rows(db)
            mutable = {
                "map_scan_receipts": _map_scan_receipts(db, imports, artifact_rows),
                "os_overrides": _table_rows(
                    db, "host_os_overrides", order_by="identity_key"
                ),
                "os_reviews": _table_rows(
                    db, "host_os_inference_reviews", order_by="identity_key"
                ),
                "saved_networks": _table_rows(
                    db, "saved_networks", where="active = 1", order_by="saved_network_id"
                ),
                "saved_network_scope_registry": _table_rows(
                    db, "network_scopes", order_by="scope_id"
                ),
                "saved_network_scopes": _table_rows(
                    db, "saved_network_scope_associations",
                    where="NOT EXISTS (SELECT 1 FROM saved_network_scope_associations successor "
                          "WHERE successor.predecessor_id=saved_network_scope_associations.association_id)",
                    order_by="saved_network_id",
                ),
            }
            from app.identity_overrides import os_address_context

            os_addresses = set()
            for decisions in (mutable["os_reviews"], mutable["os_overrides"]):
                ip_col = decisions["columns"].index("ip")
                os_addresses.update(row[ip_col] for row in decisions["rows"] if row[ip_col])
            mutable["os_address_context"] = os_address_context(db, os_addresses)
            app_settings_exists = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='app_settings'"
            ).fetchone()
            mutable["mission_special_roles"] = (
                _table_rows(
                    db, "app_settings",
                    where="key LIKE 'mission_special_role:%'",
                    order_by="key",
                    limit=1001,
                )
                if app_settings_exists
                else {"columns": [], "rows": []}
            )
        import_sha = imports["columns"].index("sha256")
        mutable["scoped_names"] = sorted(approved_scoped_names(db_path, for_scans=True).items())
        mutable["nmap_run_scopes"] = retained_nmap_run_scopes(db_path, sorted(relevant_run_ids))
        mutable["nmap_import_scopes"] = retained_nmap_import_scopes(
            db_path, [row[import_sha] for row in imports["rows"]],
        )
    except (sqlite3.Error, EvidenceRetirementError, OSError) as exc:
        return _uncacheable_snapshot(
            groups, f"Mutable context cannot be fingerprinted: {exc}",
            retirement_token=retirement_token,
        )

    artifact_by_run: dict[str, list[list]] = {}
    canonical_by_digest: dict[str, dict] = {}
    # The aggregate XML can omit phase timeouts. Reuse a network view only
    # while both the registered proof and the operator's copy still match.
    phase_inputs = []
    for row in artifact_rows:
        run_id, filename = str(row[2]), row[3]
        if filename == "scan.xml":
            artifact_by_run.setdefault(run_id, []).append(row)
        elif run_id in selected_ids:
            try:
                folder = run_directory(run_id)
                if folder.is_symlink():
                    raise OSError("Unavailable phase directory")
                local = stable_file_identity(folder / filename)
            except OSError as exc:
                return _uncacheable_snapshot(groups, str(exc), retirement_token=retirement_token)
            if (local["sha256"], local["size"]) != (row[1], row[4]):
                return _uncacheable_snapshot(
                    groups, "Phase XML differs from registry", retirement_token=retirement_token,
                )
            phase_inputs.append((row, local))
        else:
            continue
        digest, size_bytes, canonical_path = str(row[1]), int(row[4]), Path(row[5])
        if digest in canonical_by_digest:
            continue
        try:
            identity = stable_file_identity(canonical_path)
        except OSError as exc:
            return _uncacheable_snapshot(
                groups, str(exc), retirement_token=retirement_token,
            )
        if identity["sha256"] != digest or identity["size"] != size_bytes:
            return _uncacheable_snapshot(
                groups, f"Canonical Nmap artifact does not match registry: {digest}",
                retirement_token=retirement_token,
            )
        canonical_by_digest[digest] = identity

    nmap_inputs: list[dict] = []
    for run_id in sorted(relevant_run_ids):
        rows = artifact_by_run.get(run_id, [])
        if len(rows) > 1:
            return _uncacheable_snapshot(
                groups, f"Scan {run_id} has ambiguous registered XML",
                retirement_token=retirement_token,
            )
        path = run_directory(run_id) / "scan.xml"
        if not path.is_file():
            nmap_inputs.append({"run_id": run_id, "present": False, "registry": rows})
            continue
        try:
            local = stable_file_identity(path)
        except OSError as exc:
            return _uncacheable_snapshot(
                groups, str(exc), retirement_token=retirement_token,
            )
        if rows and (local["sha256"], local["size"]) != (str(rows[0][1]), int(rows[0][4])):
            return _uncacheable_snapshot(
                groups, f"Run-local Nmap XML does not match registry: {run_id}",
                retirement_token=retirement_token,
            )
        nmap_inputs.append({
            "run_id": run_id,
            "present": True,
            "local": local,
            "registry": rows,
        })

    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        records, config_warning, config_error = map_configuration_inputs(db, config_dir, retired_device_run_ids)
    configuration_inputs = [descriptor for _, _, descriptor in records]
    if config_error:
        return _uncacheable_snapshot(
            groups, config_error, retirement_token=retirement_token,
        )

    oui_identities: list[dict] = []
    for path in oui_search_paths():
        if not path.is_file():
            continue
        try:
            oui_identities.append(stable_file_identity(path))
        except OSError as exc:
            return _uncacheable_snapshot(
                groups, str(exc), retirement_token=retirement_token,
            )
    oui_identity = {
        "available": bool(oui_identities),
        "paths": oui_identities,
    }

    contract = {
        "network_model": NETWORK_MODEL_CONTRACT_VERSION,
        "nmap_base": {
            "family": NMAP_BASE_ANALYSIS_FAMILY,
            "version": NMAP_BASE_ANALYSIS_VERSION,
            "schema": NMAP_BASE_PAYLOAD_SCHEMA_VERSION,
            "parameters": dict(NMAP_BASE_PARAMETERS),
        },
        "nmap_topology": {
            "family": NMAP_TOPOLOGY_FAMILY,
            "version": NMAP_TOPOLOGY_VERSION,
            "schema": NMAP_TOPOLOGY_PAYLOAD_SCHEMA_VERSION,
            "parameters": dict(NMAP_TOPOLOGY_PARAMETERS),
        },
    }
    descriptor = {
        "contract": contract,
        "retirement_token": retirement_token,
        "database": {
            "path": database["path"],
            "device": database["device"],
            "inode": database["inode"],
        },
        "scan_rows": None if scan_rows is None else {
            "columns": scan_rows["columns"],
            "rows": [
                [*row[:manifest_index], _digest_json(row[manifest_index]), *row[manifest_index + 1:]]
                for row in scan_rows["rows"]
            ],
        },
        "selected_groups": [
            [str(manifest.get("run_id") or "") for manifest in group]
            for group in groups
        ],
        "topology_scan_rows": topology_scan_rows,
        "nmap_inputs": nmap_inputs,
        "phase_inputs": phase_inputs,
        "imports": {
            "columns": imports["columns"],
            "rows": [
                [
                    _digest_json(value) if imports["columns"][index] == "analysis_json" else value
                    for index, value in enumerate(row)
                ]
                for row in imports["rows"]
            ],
        },
        "configuration_inputs": configuration_inputs,
        "configuration_selection_warning": config_warning,
        "mutable_context": mutable,
        "oui": oui_identity,
    }
    revision = _digest_json(descriptor)
    context = {
        "groups": groups,
        "oui": oui_identity,
        "source_revision": revision,
        "reach_imports": {row[import_sha]: row[-1] for row in imports["rows"]},
        "retirement_token": retirement_token,
    }
    return NetworkEvidenceSnapshot(revision, context)
