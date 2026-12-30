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
    compact = re.sub(r"[^0-9a-f]", "", str(value or "").lower())
    if len(compact) != 12:
        return None
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2))


def normalize_ip(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return None


def identity_key(ip: object = None, mac: object = None) -> str:
    normalized_mac = normalize_mac(mac)
    if normalized_mac:
        return f"mac:{normalized_mac}"
    normalized_ip = normalize_ip(ip)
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


def set_os_override(
    db_path: Path,
    *,
    ip: object = None,
    mac: object = None,
    os_name: object,
    analyst: object,
    reason: object,
    scanner_os: object = None,
) -> dict:
    key = identity_key(ip, mac)
    normalized_ip, normalized_mac = normalize_ip(ip), normalize_mac(mac)
    clean_os = _clean_required(os_name, "Known operating system", 120)
    clean_analyst = _clean_required(analyst, "Analyst", 100)
    clean_reason = _clean_required(reason, "Reason", 500)
    clean_scanner = str(scanner_os or "").strip()[:240] or None
    changed_at = utc_now()
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        existing = db.execute(
            "SELECT created_at FROM host_os_overrides WHERE identity_key = ?", (key,)
        ).fetchone()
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
        result = dict(db.execute(
            "SELECT * FROM host_os_overrides WHERE identity_key = ?", (key,)
        ).fetchone())
        result["disagrees_with_scanner"] = _disagrees(clean_scanner, clean_os)
        return result


def delete_os_override(
    db_path: Path, key: str, *, analyst: object, reason: object
) -> dict:
    clean_analyst = _clean_required(analyst, "Analyst", 100)
    clean_reason = _clean_required(reason, "Reason", 500)
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        existing = db.execute(
            "SELECT * FROM host_os_overrides WHERE identity_key = ?", (key,)
        ).fetchone()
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
        return [dict(row) for row in db.execute(
            "SELECT * FROM host_os_overrides ORDER BY updated_at DESC, identity_key"
        ).fetchall()]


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
) -> dict:
    key = identity_key(ip, mac)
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
        existing = db.execute(
            "SELECT created_at FROM host_os_inference_reviews WHERE identity_key = ?",
            (key,),
        ).fetchone()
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
        return dict(db.execute(
            "SELECT * FROM host_os_inference_reviews WHERE identity_key = ?", (key,)
        ).fetchone())


def inference_review_history(db_path: Path, key: str) -> list[dict]:
    init_os_override_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(
            """SELECT * FROM host_os_inference_review_audit
               WHERE identity_key = ? ORDER BY audit_id DESC""",
            (key,),
        ).fetchall()]


def os_address_scopes(db, addresses):
    """Retirement cannot disambiguate a decision saved without a scope."""
    if not addresses or not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='endpoint_entities'"
    ).fetchone():
        return []
    return [tuple(row) for row in db.execute("""
        SELECT address, scope_id FROM endpoint_entities
        WHERE address IN (SELECT value FROM json_each(?))
        ORDER BY address, scope_id
    """, (json.dumps(sorted(addresses)),))]


def unambiguous_os_decisions(db, decisions, records, scope_id=None):
    """Withhold ambiguous legacy matches even in a filtered view."""
    by_key = {item["identity_key"]: item for item in decisions}
    if not by_key:
        return {}
    scopes = {key: set() for key in by_key}
    addresses = {}
    for key, item in by_key.items():
        if item.get("ip"):
            addresses.setdefault(item["ip"], []).append(key)
    for ip, scope in os_address_scopes(db, set(addresses)):
        for key in addresses[ip]:
            scopes[key].add(scope)
    for record in records:
        scope = record.get("scope_id") or scope_id
        if scope:
            for key in (f"ip:{record.get('ip') or record.get('address')}", f"mac:{normalize_mac(record.get('mac'))}"):
                if key in scopes:
                    scopes[key].add(scope)
    return {key: item for key, item in by_key.items() if len(scopes[key]) <= 1}


def matching_os_decision(by_key, record):
    """A decision for known hardware must never follow the address alone."""
    if record.get("mac_conflict") or record.get("mixed_identity") or record.get("hostname_conflict"):
        return None
    mac = normalize_mac(record.get("mac"))
    ip = normalize_ip(record.get("ip") or record.get("address"))
    if mac:
        return by_key.get(f"mac:{mac}")
    return by_key.get(f"ip:{ip}") if ip else None


def recheck_os_decisions(record, current):
    """Discard view-only annotations if correlation changed the matching key."""
    disputed = any(current.get(flag) for flag in ("mac_conflict", "hostname_conflict", "mixed_identity"))
    for field in ("analyst_os_override", "os_inference_review"):
        decision = record.get(field) or {}
        if not decision:
            continue
        key = decision.get("identity_key")
        if not disputed and (not key or matching_os_decision({key: decision}, current)):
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
        reviews = [dict(row) for row in db.execute(
            "SELECT * FROM host_os_inference_reviews"
        ).fetchall()]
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
    overrides = list_os_overrides(db_path)
    with connect_database(db_path, read_only=True) as db:
        by_key = unambiguous_os_decisions(db, overrides, records)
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
            record.pop("analyst_os_override", None)
            record["effective_os"] = scanner_os
            record["os_source"] = "scanner" if _meaningful_os(scanner_os) else "unclassified"
            record["os_disagreement"] = False
    return records


def apply_analysis_os_overrides(analysis: dict, db_path: Path) -> dict:
    records = analysis.get("hosts") or []
    apply_os_overrides(records, db_path)
    apply_inference_reviews(records, db_path)
    return analysis
