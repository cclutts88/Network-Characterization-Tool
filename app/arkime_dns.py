"""A bounded, operator-requested DNS detail for one retained Arkime session."""
from __future__ import annotations

from contextlib import ExitStack, suppress
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3
from threading import Lock
from urllib.parse import urlencode

from app.arkime_connector import (
    ArkimeConnectorConfig, ArkimeConnectorConflict, _fetch_sessions,
)
from app.arkime_transport import SESSION_ID
from app.database import connect_database
from app.evidence_maintenance import evidence_mutation, evidence_mutations_blocked
from app.evidence_retirement import require_active_encounter
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, HOSTNAME_EVIDENCE_UPLOAD
from app.hostname_imports import (
    MAX_ARKIME_DNS_BYTES, arkime_parent_url, store_hostname_evidence,
)
from app.scan_work_recovery import passive_contact_paused


_DNS_PULL_LOCK = Lock()
_DNS_SOURCE_CONTRACT = "arkime-session-dns-v1"
_PENDING_DNS = ".pending-arkime-dns"


def _selected_session(db, import_id: str, receipt_id: str) -> dict:
    require_active_encounter(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=import_id)
    db.row_factory = sqlite3.Row
    row = db.execute(
        """SELECT s.session_id, s.source_node, s.first_packet, i.scope_id, i.scope_label,
                  i.scope_version, p.run_id, p.connector_id, p.dataset_identity
           FROM arkime_session_receipts s
           JOIN arkime_imports i ON i.import_id = s.import_id
           LEFT JOIN arkime_pull_runs p ON p.import_id = i.import_id
             AND p.state IN ('complete', 'partial')
             AND p.scope_id = i.scope_id AND p.scope_version = i.scope_version
             AND p.scope_label = i.scope_label
           WHERE i.import_id = ? AND s.receipt_id = ?""",
        (import_id, receipt_id),
    ).fetchone()
    if row is None:
        raise KeyError("Retained Arkime session not found")
    return {
        "contract": _DNS_SOURCE_CONTRACT,
        "import_id": import_id, "receipt_id": receipt_id, "pull_run_id": row["run_id"],
        "session_id": row["session_id"], "sensor": row["source_node"],
        "first_packet": row["first_packet"], "scope_id": row["scope_id"],
        "scope_label": row["scope_label"], "scope_version": row["scope_version"],
        "connector_id": row["connector_id"], "dataset_identity": row["dataset_identity"],
    }


def _evidence_id(parent: dict) -> str:
    return sha256(
        f"{_DNS_SOURCE_CONTRACT}\0{parent['import_id']}\0{parent['receipt_id']}".encode()
    ).hexdigest()[:32]


def _record_links(parent: dict, evidence_id: str) -> dict:
    query = urlencode({"scope": parent["scope_id"], "evidence": evidence_id})
    return {
        "evidence_id": evidence_id,
        "evidence_url": f"/api/hostnames/evidence/{evidence_id}/file",
        "parent_session_url": arkime_parent_url(parent),
        "hostname_evidence_url": f"/hostnames?{query}#arkimeDnsEvidence",
    }


def _saved_detail(db, evidence_dir: Path, parent: dict) -> dict | None:
    evidence_id = _evidence_id(parent)
    require_active_encounter(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=evidence_id)
    folder = evidence_dir / evidence_id
    if not folder.exists() and not folder.is_symlink():
        return None
    try:
        manifest_path = folder / "manifest.json"
        if folder.is_symlink() or manifest_path.is_symlink():
            raise ValueError("Unsafe saved detail path")
        if manifest_path.stat().st_size > MAX_ARKIME_DNS_BYTES:
            raise ValueError("Saved detail manifest is oversized")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        dns = manifest["arkime_dns"]
        stored_name = manifest["stored_name"]
        if (
            manifest["evidence_id"] != evidence_id or dns["parent"] != parent
            or Path(stored_name).name != stored_name
        ):
            raise ValueError("Saved detail does not match the parent receipt")
        original = folder / stored_name
        if original.is_symlink() or original.stat().st_size > MAX_ARKIME_DNS_BYTES:
            raise ValueError("Unsafe saved detail source")
        if sha256(original.read_bytes()).hexdigest() != dns["source_sha256"]:
            raise ValueError("Saved detail bytes have changed")
        count = len(manifest["records"])
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ArkimeConnectorConflict(
            "Saved DNS details could not be verified. Review the retained evidence before retrying."
        ) from exc
    return {"state": "saved", "valid_count": count, **_record_links(parent, evidence_id)}


def _indexed_stage(db, evidence_dir: Path, parent: dict) -> dict | None:
    """Find a saved, unpublished source after interruption following the database commit."""
    evidence_id = _evidence_id(parent)
    stage_root = evidence_dir / _PENDING_DNS
    if not (stage_root / evidence_id).exists():
        return None
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='short_hostname_dns_sources'").fetchone():
        return None
    row = db.execute("""SELECT source_sha256, manifest_sha256 FROM short_hostname_dns_sources
        WHERE evidence_id=? AND parent_id=?""", (evidence_id, parent["import_id"])).fetchone()
    if not row:
        return None
    if stage_root.is_symlink():
        raise ArkimeConnectorConflict("The saved DNS publication staging path could not be verified.")
    saved = _saved_detail(db, stage_root, parent)
    from app.hostname_imports import read_scoped_dns_source

    _, source = read_scoped_dns_source(db, stage_root, evidence_id)
    if (source["source_sha256"], source["manifest_sha256"]) != tuple(row):
        raise ArkimeConnectorConflict("The saved DNS publication could not be verified.")
    return saved


def _remove_empty_stage(stage_root: Path) -> None:
    with suppress(OSError):
        stage_root.rmdir()


def _publish_dns(evidence_dir: Path, evidence_id: str) -> None:
    stage_root = evidence_dir / _PENDING_DNS
    (stage_root / evidence_id).rename(evidence_dir / evidence_id)
    _remove_empty_stage(stage_root)


def _contact_config(db, data_dir: Path, parent: dict) -> ArkimeConnectorConfig:
    if not parent["pull_run_id"]:
        raise ArkimeConnectorConflict(
            "This session has no verified Arkime pull. Import saved session details in Hostname Evidence."
        )
    if not parent["sensor"] or not SESSION_ID.fullmatch(parent["session_id"] or ""):
        raise ArkimeConnectorConflict("This saved session lacks a usable ID or source node.")
    if passive_contact_paused(data_dir):
        raise ArkimeConnectorConflict("Passive collection is paused. Review System Health.")
    scope = db.execute(
        "SELECT label, version, active FROM network_scopes WHERE scope_id = ?",
        (parent["scope_id"],),
    ).fetchone()
    if scope is None or tuple(scope) != (parent["scope_label"], parent["scope_version"], 1):
        raise ArkimeConnectorConflict("The saved Network Scope changed. Review the original pull.")
    config = ArkimeConnectorConfig.from_environment()
    if (
        not config.enabled or not config.dataset_identity
        or config.connector_id != parent["connector_id"]
        or config.dataset_identity != parent["dataset_identity"]
    ):
        raise ArkimeConnectorConflict("The saved pull does not match the configured Arkime viewer and dataset.")
    return config


def session_dns_status(db_path: Path, evidence_dir: Path, data_dir: Path, import_id: str, receipt_id: str) -> dict:
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        parent = _selected_session(db, import_id, receipt_id)
        saved = _saved_detail(db, evidence_dir, parent)
        if saved:
            return saved
        try:
            if evidence_mutations_blocked(db_path):
                raise ArkimeConnectorConflict("Evidence changes are paused. Review System Health.")
            if _indexed_stage(db, evidence_dir, parent):
                return {"state": "ready", "scope_label": parent["scope_label"]}
            _contact_config(db, data_dir, parent)
        except ArkimeConnectorConflict as exc:
            return {"state": "unavailable", "detail": str(exc)}
    return {"state": "ready", "scope_label": parent["scope_label"]}


def pull_session_dns(
    db_path: Path, evidence_dir: Path, data_dir: Path, import_id: str, receipt_id: str, *, actor: str,
) -> dict:
    from app.short_hostname_review import index_and_check_new_dns

    if not _DNS_PULL_LOCK.acquire(blocking=False):
        raise ArkimeConnectorConflict("Another DNS detail pull is in progress. Try again when it finishes.")
    try:
        with connect_database(db_path, read_only=True) as db:
            db.execute("BEGIN")
            parent = _selected_session(db, import_id, receipt_id)
            saved = _saved_detail(db, evidence_dir, parent)
            if saved:
                return saved
            if evidence_mutations_blocked(db_path):
                raise ArkimeConnectorConflict("Evidence changes are paused. Review System Health.")
            config = None if _indexed_stage(db, evidence_dir, parent) else _contact_config(db, data_dir, parent)
        if config is None:
            with evidence_mutation(db_path), connect_database(db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                if _selected_session(db, import_id, receipt_id) != parent:
                    raise ArkimeConnectorConflict("The session changed during publication.")
                saved = _saved_detail(db, evidence_dir, parent)
                if saved:
                    return saved
                staged = _indexed_stage(db, evidence_dir, parent)
                if not staged:
                    raise ArkimeConnectorConflict("The saved DNS publication changed. Try again.")
                _publish_dns(evidence_dir, staged["evidence_id"])
                return staged
        content = _fetch_sessions(config, {}, session_id=parent["session_id"])
        with evidence_mutation(db_path), ExitStack() as unpublished, connect_database(db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            current = _selected_session(db, import_id, receipt_id)
            if current != parent or _contact_config(db, data_dir, current) != config:
                raise ArkimeConnectorConflict("The session or its Arkime connection changed during retrieval.")
            saved = _saved_detail(db, evidence_dir, current)
            if saved:
                return saved
            evidence_id = _evidence_id(parent)
            stage_root = evidence_dir / _PENDING_DNS
            pending = stage_root / evidence_id
            if stage_root.is_symlink():
                raise ArkimeConnectorConflict("The saved DNS publication staging path could not be verified.")
            staged = _indexed_stage(db, evidence_dir, parent)
            if staged:
                _publish_dns(evidence_dir, evidence_id)
                return staged
            if pending.exists():
                shutil.rmtree(pending)
            unpublished.callback(_remove_empty_stage, stage_root)
            stored = store_hostname_evidence(
                stage_root, content, filename=f"arkime-dns-{evidence_id}.json", imported_by=actor,
                arkime_scope={"scope_id": parent["scope_id"], "label": parent["scope_label"],
                              "version": parent["scope_version"]},
                arkime_parent=parent, evidence_id=evidence_id,
            )
            unpublished.callback(shutil.rmtree, pending, ignore_errors=True)
            index_and_check_new_dns(db, db_path, stage_root, stored)
            db.commit()
            unpublished.pop_all()
            _publish_dns(evidence_dir, evidence_id)
        return {"state": "saved", "valid_count": stored["valid_count"], **_record_links(parent, evidence_id)}
    finally:
        _DNS_PULL_LOCK.release()
