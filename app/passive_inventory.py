"""Read-only address history across retained Arkime Sessions in one Network Scope."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import sqlite3

from app.arkime_evidence import ArkimeEvidenceConflict, ArkimeEvidenceError, MAX_PAGE
from app.arkime_history import MAX_HISTORY_RECEIPTS, MAX_HISTORY_SOURCES
from app.database import connect_database
from app.evidence_retirement import active_encounter_sql, require_retirement_authority
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT


_ACTIVE, _PARAMS = active_encounter_sql(ARKIME_SESSIONS_IMPORT, "i.import_id")
MAX_SCOPE_CHOICES = 1_000
_SESSIONS = f"""
    FROM arkime_imports i JOIN arkime_session_receipts r USING(import_id)
    WHERE i.scope_id=? AND {_ACTIVE}
"""


def _scope_windows(db, scope_id):
    # Imports and their ordered receipts are immutable. Bind all pages and
    # drill-downs to this exact list, including the captured scope versions.
    windows = db.execute(f"""
        SELECT i.import_id,i.observation_id,i.scope_label,i.scope_version,
               i.operator_sensor,i.query_start,i.query_end,i.returned_count,
               i.calculated_export_completeness,i.capture_coverage
        FROM arkime_imports i WHERE i.scope_id=? AND {_ACTIVE}
        ORDER BY i.import_id LIMIT ?
    """, (scope_id, *_PARAMS, MAX_HISTORY_SOURCES + 1)).fetchall()
    count = sum(row["returned_count"] for row in windows)
    if len(windows) > MAX_HISTORY_SOURCES or count > MAX_HISTORY_RECEIPTS:
        raise ArkimeEvidenceError(
            f"Combined review is limited to {MAX_HISTORY_SOURCES:,} windows and "
            f"{MAX_HISTORY_RECEIPTS:,} records per scope. Review individual windows in Arkime."
        )
    # The schema makes each ordinal unique and nonnegative within an import.
    invalid = db.execute(f"""
        SELECT 1 FROM arkime_imports i
        LEFT JOIN arkime_session_receipts r USING(import_id)
        WHERE i.scope_id=? AND {_ACTIVE}
        GROUP BY i.import_id
        HAVING COUNT(r.receipt_id)<>i.returned_count
            OR MAX(r.source_ordinal)>=i.returned_count LIMIT 1
    """, (scope_id, *_PARAMS)).fetchone()
    if invalid:
        raise ArkimeEvidenceError("A saved window has incomplete receipts. No partial inventory was returned.")
    return [dict(row) for row in windows], count


def _address_page(db, scope_id, limit, offset, search):
    # Count a same-address row once, even when it appears on both sides.
    # Repeated imports remain separate records, never claimed as unique traffic.
    predicate = ""
    params = (scope_id, *_PARAMS)
    if search:
        predicate = " AND {ip}=?" if search.startswith("=") else " AND instr({ip},?)>0"
        params += (search.removeprefix("="),)
    rows = db.execute(f"""
        WITH observations AS (
            SELECT r.source_ip AS address,i.import_id,r.first_packet,r.last_packet
            {_SESSIONS} {predicate.format(ip='r.source_ip')}
            UNION ALL
            SELECT r.destination_ip,i.import_id,r.first_packet,r.last_packet
            {_SESSIONS} AND r.destination_ip<>r.source_ip {predicate.format(ip='r.destination_ip')}
        ), addresses AS (
            SELECT address,COUNT(DISTINCT import_id) AS windows,
                   MIN(first_packet) AS first_packet,MAX(last_packet) AS last_packet
            FROM observations GROUP BY address
        )
        SELECT *,COUNT(*) OVER () AS total FROM addresses
        ORDER BY last_packet DESC,address LIMIT ? OFFSET ?
    """, (*params, *params, limit, offset)).fetchall()
    if offset and not rows:
        raise ArkimeEvidenceError("Address page is outside this inventory.")
    return [{key: row[key] for key in row.keys() if key != "total"} for row in rows], (
        rows[0]["total"] if rows else 0
    )


def _window_page(db, scope_id, address, windows, limit, offset):
    # Keep only one summary and the two boundary receipt references per source.
    # A session ID alone cannot identify a receipt across different sensors.
    sources = {item["import_id"]: item for item in windows}
    matches = {}
    for row in db.execute(f"""
        SELECT i.import_id,r.receipt_id,r.first_packet,r.last_packet
        {_SESSIONS} AND (r.source_ip=? OR r.destination_ip=?)
        ORDER BY i.import_id,r.source_ordinal
    """, (scope_id, *_PARAMS, address, address)):
        key = row["import_id"]
        item = matches.setdefault(key, sources[key])
        item["records"] = item.get("records", 0) + 1
        if "first_packet" not in item or row["first_packet"] < item["first_packet"]:
            item.update(first_packet=row["first_packet"], first_receipt=row["receipt_id"])
        if "last_packet" not in item or row["last_packet"] > item["last_packet"]:
            item.update(last_packet=row["last_packet"], last_receipt=row["receipt_id"])
    ordered = sorted(matches.values(), key=lambda item: item["last_packet"], reverse=True)
    if not ordered or offset >= len(ordered):
        raise ArkimeEvidenceError("No matching address or window page in this selection.")
    return ordered[offset:offset + limit], len(ordered)


def passive_inventory(db_path: Path, *, scope_id: str = "", address: str = "",
                      revision: str = "", limit: int = 25, offset: int = 0, search: str = "") -> dict:
    if (type(limit) is not int or not 1 <= limit <= MAX_PAGE
            or type(offset) is not int or not 0 <= offset <= MAX_HISTORY_RECEIPTS * 2):
        raise ArkimeEvidenceError("Invalid passive inventory page.")
    search = search.strip().casefold()
    if search.startswith("="):
        try:
            search = "=" + str(ipaddress.ip_address(search[1:]))
        except ValueError as exc:
            raise ArkimeEvidenceError("Use a complete IP address after =.") from exc
    if address:
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError as exc:
            raise ArkimeEvidenceError("Select an observed IP address.") from exc
    if (offset or address) and (not scope_id or not revision):
        raise ArkimeEvidenceConflict("Refresh the scope before opening another page or its evidence.")
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        require_retirement_authority(db)
        if not scope_id:
            scopes = db.execute(f"""
                SELECT s.scope_id,s.label,s.active,COUNT(*) AS windows
                FROM network_scopes s JOIN arkime_imports i USING(scope_id)
                WHERE {_ACTIVE} GROUP BY s.scope_id ORDER BY s.active DESC,s.label_key,s.scope_id LIMIT ?
            """, (*_PARAMS, MAX_SCOPE_CHOICES + 1)).fetchall()
            if len(scopes) > MAX_SCOPE_CHOICES:
                raise ArkimeEvidenceError(
                    f"More than {MAX_SCOPE_CHOICES:,} scopes contain Sessions. Review individual windows in Arkime."
                )
            return {"scopes": [dict(row) for row in scopes], "read_only": True}
        scope = db.execute(
            "SELECT scope_id,label,active,version FROM network_scopes WHERE scope_id=?", (scope_id,)
        ).fetchone()
        if not scope:
            raise KeyError("Network Scope not found")
        windows, count = _scope_windows(db, scope_id)
        current = hashlib.sha256(json.dumps([dict(scope), windows], sort_keys=True).encode()).hexdigest()
        if revision and revision != current:
            raise ArkimeEvidenceConflict("Saved windows changed. Refresh the scope to continue.")
        if address:
            items, total = _window_page(db, scope_id, address, windows, limit, offset)
        else:
            items, total = _address_page(db, scope_id, limit, offset, search)
    return {
        "scope": dict(scope), "revision": current, "address": address,
        "window_count": len(windows), "sensor_count": len({w["operator_sensor"] for w in windows}),
        "record_count": count, "items": items, "read_only": True,
        "pagination": {"limit": limit, "offset": offset, "total": total,
                       "has_more": offset + len(items) < total},
    }
