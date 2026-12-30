from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import sqlite3
from pathlib import Path

from app.database import connect_database, initialize_once_per_database


UNKNOWN_OS = {"", "unknown", "unknown os", "unclassified", "none", "n/a"}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_mac(value: object) -> str | None:
    text = str(value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{12}|[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}", text):
        return None
    compact = re.sub(r"[:.-]", "", text)
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2))


def normalize_ip(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return None


def identity_key(ip: object = None, mac: object = None, scope_id: str | None = None) -> str:
    normalized_mac = normalize_mac(mac)
    if mac and not normalized_mac:
        raise ValueError("Check the hardware address. Use six pairs of hexadecimal digits.")
    normalized_ip = normalize_ip(ip)
    if scope_id and normalized_ip:
        return f"scope:{scope_id}:{normalized_ip}:{normalized_mac or 'ip'}"
    if normalized_mac:
        return f"mac:{normalized_mac}"
    if normalized_ip:
        return f"ip:{normalized_ip}"
    raise ValueError("A valid host IP or MAC address is required")


@initialize_once_per_database
def init_os_override_storage(db_path: Path) -> None:
    with connect_database(db_path) as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS host_os_overrides (
                identity_key TEXT PRIMARY KEY,
                ip TEXT,
                mac TEXT,
                os_name TEXT NOT NULL,
                analyst TEXT NOT NULL,
                reason TEXT NOT NULL,
                scanner_os_at_change TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS host_os_inference_reviews (
                identity_key TEXT PRIMARY KEY,
                ip TEXT,
                mac TEXT,
                inference_signature TEXT NOT NULL,
                inference_json TEXT NOT NULL,
                status TEXT NOT NULL,
                analyst TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS host_os_inference_review_audit (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_key TEXT NOT NULL,
                inference_signature TEXT NOT NULL,
                inference_json TEXT NOT NULL,
                status TEXT NOT NULL,
                analyst TEXT NOT NULL,
                reason TEXT NOT NULL,
                changed_at TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS host_os_override_audit (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_key TEXT NOT NULL,
                action TEXT NOT NULL,
                ip TEXT,
                mac TEXT,
                os_name TEXT,
                analyst TEXT NOT NULL,
                reason TEXT NOT NULL,
                scanner_os_at_change TEXT,
                changed_at TEXT NOT NULL
            )"""
        )


def _row(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


def _clean_required(value: object, label: str, maximum: int) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{label} is required")
    if len(text) > maximum:
        raise ValueError(f"{label} must be {maximum} characters or fewer")
    return text


class OsDecisionConflict(ValueError):
    """The reviewed decision or its identity context changed."""


def _active_decisions(db, *, review=False, key=None):
    # Seconds are not unique. The audit sequence distinguishes even identical rapid edits.
    table, audit = (("host_os_inference_reviews", "host_os_inference_review_audit") if review
                    else ("host_os_overrides", "host_os_override_audit"))
    where = "WHERE identity_key = ?" if key is not None else ""
    return [dict(row) for row in db.execute(f"""
        SELECT current.*, COALESCE(latest.revision, 0) AS revision
        FROM {table} current LEFT JOIN (
            SELECT identity_key, MAX(audit_id) AS revision FROM {audit} {where} GROUP BY identity_key
        ) latest USING (identity_key)
        {where} ORDER BY current.updated_at DESC, current.identity_key
    """, (key, key) if key is not None else ())]


def _check_os_source(db, db_path, digest, ip, mac, scope_id, inference):
    from app.evidence_retirement import (
        EvidenceRetirementError, require_artifact_observation_authority, require_retirement_authority,
    )
    from app.scoped_hostnames import _verified_canonical_artifact
    from app.host_identities import import_scope_context
    from app.poc import _get_import_history_item_on_connection

    if not digest:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='imports'").fetchone():
            return
        if not db.execute("SELECT 1 FROM imports LIMIT 1").fetchone():
            return
        raise OsDecisionConflict("Open the saved report before reviewing this OS.")
    try:
        require_retirement_authority(db)
        require_artifact_observation_authority(db)
    except EvidenceRetirementError as exc:
        raise OsDecisionConflict("Cannot verify the original report and retirement history.") from exc
    context = import_scope_context(db, [digest]).get(digest, {})
    if context.get("os_scope_conflict") or context.get("scope_id") != scope_id:
        raise OsDecisionConflict("Check the original scope assignments and reload the saved report.")
    item = _get_import_history_item_on_connection(db, digest)
    if not item or not item.get("active_observation_id") or not _verified_canonical_artifact(db_path, digest):
        raise OsDecisionConflict("The original file is unavailable or changed. Check the retained evidence.")
    hosts = item["analysis"].get("hosts") or []
    selected = [h for h in hosts if normalize_ip(h.get("ip")) == ip]
    if len(selected) != 1 or _os_match_key(selected[0], scope_id) != (identity_key(ip, mac, scope_id), ip, scope_id):
        raise OsDecisionConflict("Cannot confirm this device. Reload the saved report.")
    if inference is not None and selected[0].get("os_inference") != inference:
        raise OsDecisionConflict("The displayed OS clues changed. Reload the saved report.")


def _begin_decision(db, db_path, key, ip, mac, scope_id, expected_revision, import_sha256, *, inference=None):
    db.execute("BEGIN IMMEDIATE")
    _check_os_source(db, db_path, import_sha256, ip, mac, scope_id, inference)
    existing = next(iter(_active_decisions(db, review=inference is not None, key=key)), None)
    if existing and existing["ip"] != ip:
        raise OsDecisionConflict("This hardware address has a decision for a different IP. Check the original device.")
    if ((existing and (not expected_revision or existing["revision"] != expected_revision))
            or (not existing and expected_revision)):
        raise OsDecisionConflict("The decision changed. Close this dialog and reload the saved report.")
    candidate = {"identity_key": key, "ip": ip, "mac": mac, "scope_id": scope_id}
    if not matching_os_decision(unambiguous_os_decisions(db, [candidate], [candidate]), candidate, scope_id):
        raise OsDecisionConflict("Cannot confirm the address and scope. Check the original evidence before saving.")
    return existing


def set_os_override(
    db_path: Path,
    *,
    ip: object = None,
    mac: object = None,
    os_name: object,
    analyst: object,
    reason: object,
    scanner_os: object = None,
    expected_revision: int = 0,
    scope_id: str | None = None,
    import_sha256: str | None = None,
) -> dict:
    key = identity_key(ip, mac, scope_id)
    normalized_ip, normalized_mac = normalize_ip(ip), normalize_mac(mac)
    clean_os = _clean_required(os_name, "Known operating system", 120)
    clean_analyst = _clean_required(analyst, "Analyst", 100)
    clean_reason = _clean_required(reason, "Reason", 500)
    clean_scanner = str(scanner_os or "").strip()[:240] or None
    changed_at = utc_now()
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        existing = _begin_decision(db, db_path, key, normalized_ip, normalized_mac, scope_id, expected_revision, import_sha256)
        created_at = existing["created_at"] if existing else changed_at
        db.execute(
            """INSERT INTO host_os_overrides (
                identity_key, ip, mac, os_name, analyst, reason,
                scanner_os_at_change, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity_key) DO UPDATE SET
                ip=excluded.ip, mac=excluded.mac, os_name=excluded.os_name,
                analyst=excluded.analyst, reason=excluded.reason,
                scanner_os_at_change=excluded.scanner_os_at_change,
                updated_at=excluded.updated_at
            """,
            (
                key, normalized_ip, normalized_mac, clean_os, clean_analyst,
                clean_reason, clean_scanner, created_at, changed_at,
            ),
        )
        db.execute(
            """INSERT INTO host_os_override_audit (
                identity_key, action, ip, mac, os_name, analyst, reason,
                scanner_os_at_change, changed_at
            ) VALUES (?, 'set', ?, ?, ?, ?, ?, ?, ?)""",
            (
                key, normalized_ip, normalized_mac, clean_os, clean_analyst,
                clean_reason, clean_scanner, changed_at,
            ),
        )
        result = _active_decisions(db, key=key)[0]
        result["disagrees_with_scanner"] = _disagrees(clean_scanner, clean_os)
        return result


def delete_os_override(
    db_path: Path, key: str, *, analyst: object, reason: object,
    ip: str, expected_revision: int, mac: str | None = None, scope_id: str | None = None,
    import_sha256: str | None = None,
) -> dict:
    clean_analyst = _clean_required(analyst, "Analyst", 100)
    clean_reason = _clean_required(reason, "Reason", 500)
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        if identity_key(ip, mac, scope_id) != key:
            raise OsDecisionConflict("This correction belongs to a different device. Reload the saved report.")
        existing = _begin_decision(db, db_path, key, normalize_ip(ip), normalize_mac(mac), scope_id, expected_revision, import_sha256)
        if existing is None:
            raise KeyError(key)
        changed_at = utc_now()
        db.execute(
            """INSERT INTO host_os_override_audit (
                identity_key, action, ip, mac, os_name, analyst, reason,
                scanner_os_at_change, changed_at
            ) VALUES (?, 'delete', ?, ?, ?, ?, ?, ?, ?)""",
            (
                key, existing["ip"], existing["mac"], existing["os_name"],
                clean_analyst, clean_reason, existing["scanner_os_at_change"],
                changed_at,
            ),
        )
        db.execute("DELETE FROM host_os_overrides WHERE identity_key = ?", (key,))
        return {"status": "deleted", "identity_key": key, "changed_at": changed_at}


def list_os_overrides(db_path: Path) -> list[dict]:
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        return _active_decisions(db)


def os_override_history(db_path: Path, key: str) -> list[dict]:
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(
            """SELECT * FROM host_os_override_audit
               WHERE identity_key = ? ORDER BY audit_id DESC""",
            (key,),
        ).fetchall()]


def inference_signature(inference: dict) -> str:
    retained = {
        "family": str(inference.get("family") or "").strip(),
        "confidence": str(inference.get("confidence") or "").strip(),
        "evidence": [str(item) for item in (inference.get("evidence") or [])],
        "source": str(inference.get("source") or "").strip(),
    }
    return hashlib.sha256(
        json.dumps(retained, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def set_inference_review(
    db_path: Path,
    *,
    ip: object = None,
    mac: object = None,
    inference: dict,
    status: object,
    analyst: object,
    reason: object,
    expected_revision: int = 0,
    scope_id: str | None = None,
    import_sha256: str | None = None,
) -> dict:
    key = identity_key(ip, mac, scope_id)
    clean_status = str(status or "").strip().lower()
    if clean_status not in {"confirmed", "dismissed", "investigate"}:
        raise ValueError("Inference review must be confirmed, dismissed, or investigate")
    if not isinstance(inference, dict) or not str(inference.get("family") or "").strip():
        raise ValueError("Current inference evidence is required")
    clean_analyst = _clean_required(analyst, "Analyst", 100)
    clean_reason = _clean_required(reason, "Review reason", 500)
    normalized_ip, normalized_mac = normalize_ip(ip), normalize_mac(mac)
    signature = inference_signature(inference)
    retained_json = json.dumps(inference, sort_keys=True)
    changed_at = utc_now()
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        existing = _begin_decision(db, db_path, key, normalized_ip, normalized_mac, scope_id, expected_revision, import_sha256, inference=inference)
        created_at = existing["created_at"] if existing else changed_at
        db.execute(
            """INSERT INTO host_os_inference_reviews (
                identity_key, ip, mac, inference_signature, inference_json,
                status, analyst, reason, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity_key) DO UPDATE SET
                ip=excluded.ip, mac=excluded.mac,
                inference_signature=excluded.inference_signature,
                inference_json=excluded.inference_json, status=excluded.status,
                analyst=excluded.analyst, reason=excluded.reason,
                updated_at=excluded.updated_at
            """,
            (
                key, normalized_ip, normalized_mac, signature, retained_json,
                clean_status, clean_analyst, clean_reason, created_at, changed_at,
            ),
        )
        db.execute(
            """INSERT INTO host_os_inference_review_audit (
                identity_key, inference_signature, inference_json, status,
                analyst, reason, changed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                key, signature, retained_json, clean_status, clean_analyst,
                clean_reason, changed_at,
            ),
        )
        return _active_decisions(db, review=True, key=key)[0]


def inference_review_history(db_path: Path, key: str) -> list[dict]:
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(
            """SELECT * FROM host_os_inference_review_audit
               WHERE identity_key = ? ORDER BY audit_id DESC""",
            (key,),
        ).fetchall()]


def os_address_context(db, addresses):
    """Retain ambiguity across retirement and filtered views. Never use history to assign a new scope."""
    if not addresses:
        return []
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('endpoint_entities','endpoint_receipts')"
    )}
    if "endpoint_entities" not in tables:
        return []
    from app.foundation_evidence import _reported_macs

    context = {}
    receipts = "endpoint_receipts" in tables
    facts = "json_extract(r.facts_json,'$.addresses')" if receipts else "NULL"
    join = "LEFT JOIN endpoint_receipts r ON r.host_id=e.entity_id" if receipts else ""
    for ip, scope, raw in db.execute(f"""
        SELECT DISTINCT e.address, e.scope_id, {facts}
        FROM endpoint_entities e {join}
        WHERE e.address IN (SELECT value FROM json_each(?))
    """, (json.dumps(sorted(addresses)),)):
        macs = context.setdefault((ip, scope), set())
        if raw:
            macs.update(normalize_mac(item["mac"]) for item in _reported_macs({"addresses": json.loads(raw)}))
    return [(ip, scope, sorted(macs)) for (ip, scope), macs in sorted(context.items())]


def unambiguous_os_decisions(db, decisions, records):
    """Use durable scopes, never just the subset an analyst happens to view."""
    decisions = [item for item in decisions if item.get("ip")]
    if not decisions:
        return {}
    scopes = {item["ip"]: set() for item in decisions}
    hardware = {}
    for ip, scope, macs in os_address_context(db, set(scopes)):
        scopes[ip].add(scope)
        hardware[ip, scope] = set(macs)
    for record in records:
        ip = normalize_ip(record.get("ip") or record.get("address"))
        if ip in scopes:
            mac = normalize_mac(record.get("mac"))
            if mac:
                hardware.setdefault((ip, record.get("scope_id")), set()).add(mac)
    matches = {}
    for item in decisions:
        ip = item["ip"]
        key = item["identity_key"]
        # Existing decisions have no durable scope. Never promote one to a newly processed scope.
        for scope in scopes[ip] or {None}:
            if key != identity_key(ip, item.get("mac"), scope):
                continue
            if not item.get("mac") and len(hardware.get((ip, scope), ())) > 1:
                continue
            matches[key, ip, scope] = item
    return matches


def _os_match_key(record, scope_id=None):
    if (record.get("os_scope_conflict") or record.get("mac_conflict")
            or record.get("mixed_identity") or record.get("hostname_conflict")):
        return None
    if scope_id and record.get("scope_id") and scope_id != record["scope_id"]:
        return None
    ip = normalize_ip(record.get("ip") or record.get("address"))
    mac = normalize_mac(record.get("mac"))
    if not ip or (record.get("mac") and not mac):
        return None
    scope = record.get("scope_id") or scope_id
    return identity_key(ip, mac, scope), ip, scope


def matching_os_decision(by_key, record, scope_id=None):
    """A shared MAC cannot move a decision, and a missing scope cannot stand in for a known one."""
    return by_key.get(_os_match_key(record, scope_id))


def recheck_os_decisions(record, current):
    """Discard view-only annotations if correlation changed the matching key."""
    match = _os_match_key(current)
    for field in ("analyst_os_override", "os_inference_review"):
        decision = record.get(field) or {}
        if not decision:
            continue
        key = decision.get("identity_key")
        if match and (key, decision.get("ip"), record.get("scope_id")) == match:
            continue
        record[field] = None
        if field == "analyst_os_override":
            scanner = record.get("scanner_os") or record.get("os")
            record.update(effective_os=scanner, os_disagreement=False,
                          os_source="scanner" if _meaningful_os(scanner) else "unclassified")


def apply_inference_reviews(records: list[dict], db_path: Path) -> list[dict]:
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        reviews = _active_decisions(db, review=True)
        by_key = unambiguous_os_decisions(db, reviews, records)
    for record in records:
        review = matching_os_decision(by_key, record)
        inference = record.get("os_inference")
        if not review or not isinstance(inference, dict):
            record.pop("os_inference_review", None)
            continue
        value = dict(review)
        value["current"] = value["inference_signature"] == inference_signature(inference)
        record["os_inference_review"] = value
    return records


def _meaningful_os(value: object) -> str | None:
    text = str(value or "").strip()
    return text if text.lower() not in UNKNOWN_OS else None


def _disagrees(scanner_os: object, analyst_os: object) -> bool:
    scanner = _meaningful_os(scanner_os)
    analyst = _meaningful_os(analyst_os)
    if not scanner or not analyst:
        return False
    normalized_scanner = re.sub(r"[^a-z0-9]+", " ", scanner.lower()).strip()
    normalized_analyst = re.sub(r"[^a-z0-9]+", " ", analyst.lower()).strip()
    return not (
        normalized_scanner == normalized_analyst
        or normalized_scanner in normalized_analyst
        or normalized_analyst in normalized_scanner
    )


def apply_os_overrides(records: list[dict], db_path: Path) -> list[dict]:
    init_os_override_storage(db_path)
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        by_key = unambiguous_os_decisions(db, _active_decisions(db), records)
    for record in records:
        override = matching_os_decision(by_key, record)
        scanner_os = record.get("scanner_os") or record.get("os")
        record["scanner_os"] = scanner_os
        if override:
            value = dict(override)
            value["disagrees_with_scanner"] = _disagrees(scanner_os, value["os_name"])
            record["analyst_os_override"] = value
            record["effective_os"] = value["os_name"]
            record["os_display"] = value["os_name"]
            record["os_source"] = "analyst"
            record["os_disagreement"] = value["disagrees_with_scanner"]
        else:
            if record.pop("analyst_os_override", None) or record.get("os_source") == "analyst":
                record["os_display"] = scanner_os or "Unclassified"
            record["effective_os"] = scanner_os
            record["os_source"] = "scanner" if _meaningful_os(scanner_os) else "unclassified"
            record["os_disagreement"] = False
    return records


def apply_analysis_os_overrides(analysis: dict, db_path: Path) -> dict:
    records = analysis.get("hosts") or []
    apply_os_overrides(records, db_path)
    apply_inference_reviews(records, db_path)
    return analysis
