"""Explicit, append-only review of empty v1 interface assessments."""
from __future__ import annotations

import json
import sqlite3

from app.database import connect_database
from app.derived_contracts import INTERFACE_RECHECK
from app.derived_results import (
    derived_result_identity, load_linked_derived_result_from_connection,
    prepare_derived_result, publish_derived_result,
)
from app.device_observations import (
    DEVICE_INTERFACE_EXTRACTOR, LEGACY_INTERFACE_EXTRACTOR, DeviceObservationConflict,
    assignment_contract_on_connection, capture_device_interface_source,
    extract_device_interface_addresses, validate_interface_context,
)
from app.evidence_maintenance import guarded_evidence_mutation
from app.evidence_retirement import active_encounter_sql
from app.evidence_retirement_sources import DEVICE_COLLECTION


_FAMILY = INTERFACE_RECHECK.family
_MAX_BYTES = 8 * 1024 * 1024
_MAX_ROWS = 1024


def _identity(row):
    return dict(
        family=_FAMILY, analysis_version=INTERFACE_RECHECK.analysis_version,
        payload_schema_version=INTERFACE_RECHECK.payload_schema_version,
        parameters={key: row[key] for key in INTERFACE_RECHECK.identity_patterns},
        inputs=[{"role": "configuration", "kind": "artifact_sha256",
                 "identity": row["configuration_sha256"]}],
    )


def _load(db, row):
    return load_linked_derived_result_from_connection(
        db, derived_result_identity(**_identity(row)), role="configuration",
        observation_id=row["configuration_observation_id"],
    )


def _eligible(db, run_id, assessment_id):
    db.row_factory = sqlite3.Row
    active, params = active_encounter_sql(DEVICE_COLLECTION, "a.run_id")
    row = db.execute(f"""
        SELECT a.*, n.active AS scope_active FROM device_interface_assessments a
        JOIN device_scope_assignments s USING(assignment_id,scope_id,run_id,authority_revision)
        JOIN network_scopes n ON n.scope_id=a.scope_id
        JOIN device_collection_authority c ON c.run_id=a.run_id AND c.revision=a.authority_revision
        WHERE a.run_id=? AND a.assessment_id=? AND a.extractor_version=?
          AND a.configuration_size_bytes<=? AND c.state='active' AND {active}
          AND NOT EXISTS (SELECT 1 FROM device_scope_assignments successor
                          WHERE successor.supersedes_assignment_id=s.assignment_id)
          AND NOT EXISTS (SELECT 1 FROM device_interface_receipts r
                          WHERE r.assessment_id=a.assessment_id)
    """, (run_id, assessment_id, LEGACY_INTERFACE_EXTRACTOR, _MAX_BYTES, *params)).fetchone()
    if row and json.loads(row["coverage_json"])["reported_address_count"] == 0:
        return row
    return None


def recheck_status(db, run_id, assessment_id):
    row = _eligible(db, run_id, assessment_id)
    if row is None:
        return False, None
    saved = _load(db, row)
    return bool(row["scope_active"]) and saved is None, saved


@guarded_evidence_mutation(lambda db_path, *args, **kwargs: db_path)
def recheck_interfaces(db_path, data_dir, run_id, assessment_id, actor):
    def check(db):
        row = _eligible(db, run_id, assessment_id)
        if row is None or not row["scope_active"] or _load(db, row):
            raise DeviceObservationConflict(
                "Recheck requires a current, empty original assessment. Refresh scoped address receipts."
            )
        contract = assignment_contract_on_connection(db, row["assignment_id"])
        if contract["extractor_version"] != LEGACY_INTERFACE_EXTRACTOR:
            raise DeviceObservationConflict("Original assessment contract changed")
        return dict(row), contract

    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        row, contract = check(db)
    source = capture_device_interface_source(db_path, run_id, data_dir)
    if contract["authority"] != source["authority"] or any(
        row["configuration_" + field] != source[field]
        for field in ("observation_id", "sha256", "size_bytes", "filename")
    ):
        raise DeviceObservationConflict("Original configuration identity changed")
    parsed = extract_device_interface_addresses(source["content"].decode("utf-8", errors="replace"))
    validate_interface_context(parsed)
    if parsed["coverage"]["interface_review_issue"]:
        raise ValueError(parsed["coverage"]["interface_review_issue"])
    receipts = parsed["receipts"]
    if not receipts:
        raise ValueError("No supported pfSense or FreeBSD interface addresses found. Original result preserved.")
    if len(receipts) > _MAX_ROWS or any(
        item["source_syntax"] not in {"pfsense_xml", "freebsd_ifconfig"} for item in receipts
    ):
        raise ValueError("Recheck supports up to 1,024 pfSense or FreeBSD addresses only.")
    # Keep the operator and verification time on the new result, never on the old job.
    coverage = {k: v for k, v in parsed["coverage"].items() if not k.endswith("_samples")}
    prepared = prepare_derived_result(**_identity(row), payload={
        "actor": actor, "coverage": coverage, "receipts": receipts,
    })
    if source != capture_device_interface_source(db_path, run_id, data_dir):
        raise DeviceObservationConflict("Configuration changed during recheck")

    def guard(db):
        if check(db) != (row, contract):
            raise DeviceObservationConflict("Scope or configuration changed during recheck")

    return publish_derived_result(
        db_path, prepared, transaction_guard=guard,
        observation_links=[{"role": "configuration", "observation_id": source["observation_id"]}],
    )


def result_rows(saved):
    for index, item in enumerate(saved["payload"]["receipts"]):
        yield {**item, "receipt_id": f"{saved['result_id']}_{index}"}


def rechecked_interfaces(db, scope_id, tables, remaining):
    """Bounded projection of current results. Never parse files during a read."""
    if not {"derived_results", "derived_result_inputs", "derived_result_observation_links",
            "device_interface_assessments", "device_collection_authority", "network_scopes",
            "device_scope_assignments", "device_collections", "evidence_retirement_events"} <= tables:
        return []
    active, params = active_encounter_sql(DEVICE_COLLECTION, "a.run_id")
    selected = db.execute(f"""
        SELECT a.assessment_id, a.assignment_id, a.scope_id, a.configuration_sha256,
               a.configuration_observation_id, a.configuration_filename, a.recorded_at, a.run_id,
               dc.device_name, dc.device_address
        FROM derived_results d
        JOIN device_interface_assessments a ON a.assessment_id=json_extract(d.parameters_json,'$.assessment_id')
        JOIN device_scope_assignments s USING(assignment_id,scope_id,run_id,authority_revision)
        JOIN device_collection_authority c ON c.run_id=a.run_id AND c.revision=a.authority_revision
        JOIN network_scopes n ON n.scope_id=a.scope_id
        LEFT JOIN device_collections dc ON dc.run_id=a.run_id
        WHERE d.family=? AND d.analysis_version=? AND a.scope_id=? AND a.extractor_version=?
          AND c.state='active' AND {active}
          AND NOT EXISTS (SELECT 1 FROM device_scope_assignments successor
                          WHERE successor.supersedes_assignment_id=s.assignment_id)
        ORDER BY a.recorded_at DESC,a.run_id LIMIT ?
    """, (_FAMILY, DEVICE_INTERFACE_EXTRACTOR, scope_id, LEGACY_INTERFACE_EXTRACTOR,
          *params, remaining + 1))
    rows = []
    for row in selected:
        saved = _load(db, row)
        if saved is None or len(rows) + len(saved["payload"]["receipts"]) > remaining:
            return None
        for item in result_rows(saved):
            rows.append({
                "scope_id": scope_id, "run_id": row["run_id"], "recorded_at": row["recorded_at"],
                "configuration_filename": row["configuration_filename"],
                "device_label": row["device_name"] or row["device_address"] or row["run_id"],
                "device_address": row["device_address"] or item["address"],
                "ownership_hint": item["facts"]["ownership_hint"],
                **{key: item[key] for key in ("interface_name", "address", "prefix_length",
                                              "source_line_number", "receipt_id", "routing_context")},
            })
    return rows
