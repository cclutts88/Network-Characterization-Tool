"""Read-only address history across retained Arkime Sessions in one Network Scope."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from bisect import bisect_right
from pathlib import Path
import sqlite3

from app.arkime_evidence import ArkimeEvidenceConflict, ArkimeEvidenceError, MAX_PAGE
from app.arkime_history import MAX_HISTORY_RECEIPTS, MAX_HISTORY_SOURCES
from app.database import connect_database
from app.evidence_retirement import active_encounter_sql, require_retirement_authority
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, DEVICE_COLLECTION
from app.foundation_evidence import get_foundation_exact_service_states_snapshot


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


def _configuration_context(db, scope_id, address, tables):
    required = {"device_interface_receipts", "device_interface_assessments",
                "device_scope_assignments", "device_collection_authority"}
    if not required <= tables:
        return []
    active, params = active_encounter_sql(DEVICE_COLLECTION, "a.run_id")
    rows = db.execute(f"""
        SELECT a.run_id,a.recorded_at,a.configuration_filename,r.interface_name,
               r.address,r.prefix_length,r.source_line_number,r.receipt_id,r.routing_context
        FROM device_interface_assessments a
        JOIN device_scope_assignments s USING(assignment_id,scope_id,run_id,authority_revision)
        JOIN device_collection_authority c ON c.run_id=a.run_id AND c.revision=a.authority_revision
        JOIN device_interface_receipts r USING(assessment_id)
        WHERE a.scope_id=? AND c.state='active' AND {active}
          AND r.routing_context_status IN ('known','default')
          AND NOT EXISTS (SELECT 1 FROM device_scope_assignments successor
                          WHERE successor.supersedes_assignment_id=s.assignment_id)
        ORDER BY a.recorded_at DESC,a.run_id,r.source_line_number,r.receipt_id LIMIT 10001
    """, (scope_id, *params)).fetchall()
    if len(rows) > 10000:
        return None
    selected = ipaddress.ip_address(address)
    matches = []
    for row in rows:
        network = ipaddress.ip_network(f"{row['address']}/{row['prefix_length']}", strict=False)
        if selected in network and network.prefixlen:
            matches.append({**dict(row), "network": str(network), "exact": row["address"] == address})
    return matches


def _scan_context(db, scope_id, address, items, tables):
    # Only inbound rows have a single known destination at this level.
    keys = [(p["transport"], p["port"]) for p in items if p["direction"] == "to"
            and p["transport"] in ("tcp", "udp", "sctp") and p["port"] is not None]
    if not keys or "endpoint_entities" not in tables:
        return
    row = db.execute("SELECT entity_id FROM endpoint_entities WHERE scope_id=? AND address=?",
                     (scope_id, address)).fetchone()
    if not row:
        return
    try:
        result = get_foundation_exact_service_states_snapshot(db, scope_id, row[0], keys)
    except ValueError as exc:
        raise ArkimeEvidenceError(f"Cannot compare saved Nmap reports: {exc}") from exc
    states = {(s["protocol"], s["port"]): s for s in result["services"]}
    for p in items:
        state = states.get((p["transport"], p["port"]))
        if p["direction"] != "to" or not state:
            continue
        p["scan"] = {
            "status": state["status"], "revision": result["selection_revision"],
            "reported": state.get("reported_state") if state["status"] == "reported" else None,
            "sources": [e["source"]["source_url"] for e in state["evidence"]
                        if e.get("source", {}).get("source_url")],
        }


def _peer_ranges(db, scope_id, tables):
    # Current saved ranges orient the analyst. They are not historical ownership.
    if not {"saved_networks", "saved_network_scope_associations"} <= tables:
        return []
    ranges = db.execute("""
        SELECT n.cidr, a.association_id FROM saved_networks n
        JOIN saved_network_scope_associations a ON a.saved_network_id=n.saved_network_id
        WHERE n.active=1 AND a.scope_id=? AND a.revision=(
            SELECT MAX(b.revision) FROM saved_network_scope_associations b
            WHERE b.saved_network_id=n.saved_network_id)
        ORDER BY n.saved_network_id LIMIT 10001
    """, (scope_id,)).fetchall()
    if len(ranges) > 10000:
        raise ArkimeEvidenceError("Too many saved ranges for peer review in this scope.")
    return [tuple(row) for row in ranges]


def _peer_classifier(ranges, address):
    # Collapse overlaps once, then classify each distinct peer by binary search.
    by_version = {4: [], 6: []}
    try:
        for cidr, _ in ranges:
            network = ipaddress.ip_network(cidr)
            by_version[network.version].append(network)
    except ValueError as exc:
        raise ArkimeEvidenceError("Check the saved network ranges for this scope.") from exc
    intervals = {}
    for version, networks in by_version.items():
        merged = list(ipaddress.collapse_addresses(networks))
        intervals[version] = ([int(n.network_address) for n in merged],
                              [int(n.broadcast_address) for n in merged])

    def classify(peer):
        if peer == address:
            return "same"
        ip = ipaddress.ip_address(peer)
        starts, ends = intervals[ip.version]
        if not starts:
            return "unknown"
        index = bisect_right(starts, int(ip)) - 1
        return "inside" if index >= 0 and int(ip) <= ends[index] else "outside"

    return classify


def _communication_page(db, scope_id, address, view, direction, transport, port, group,
                        ranges, limit, offset):
    # A same-address receipt belongs to the destination row once. A source
    # address never inherits the destination's port as its own.
    params = [address, address, scope_id, *_PARAMS, address, address]
    base = f"""
        WITH paths AS (
          SELECT CASE WHEN r.destination_ip=? THEN 'to' ELSE 'from' END AS direction,
                 CASE WHEN r.destination_ip=? THEN r.source_ip ELSE r.destination_ip END AS peer,
                 r.destination_port AS port, r.transport, r.receipt_id, r.last_packet
          {_SESSIONS} AND (r.source_ip=? OR r.destination_ip=?)
        )
    """
    if view == "ports":
        sql = base + """
            SELECT direction,transport,port,COUNT(*) AS records,COUNT(DISTINCT peer) AS peers,
                   COUNT(*) OVER () AS total
            FROM paths GROUP BY direction,transport,port
            ORDER BY direction DESC,records DESC,transport,port
        """
    else:
        if direction not in ("to", "from", "both"):
            raise ArkimeEvidenceError("Choose a recorded direction.")
        db.create_function("peer_group", 1, _peer_classifier(ranges, address), deterministic=True)
        where = ""
        if direction == "both":
            if transport or port is not None:
                raise ArkimeEvidenceError("Choose a direction to review a specific port.")
        else:
            where = "WHERE direction=? AND transport IS ? AND port IS ?"
            params.extend((direction, transport or None, port))
        # Classify the grouped key. MIN(peer) is the single address in this
        # group and prevents SQLite pushing a category test down to each row.
        base += f"""
            , peers AS (
              SELECT peer,peer_group(MIN(peer)) AS category,COUNT(*) AS records,
                     SUM(direction='to') AS incoming,SUM(direction='from') AS outgoing,
                     MAX(last_packet || '|' || receipt_id) AS latest
              FROM paths {where} GROUP BY peer
            )
        """
        if view == "groups":
            sql = base + """
                SELECT category,COUNT(*) AS peers,SUM(records) AS records,
                       SUM(incoming) AS incoming,SUM(outgoing) AS outgoing,COUNT(*) OVER () AS total
                FROM peers GROUP BY category ORDER BY peers DESC,category
            """
        else:
            if group not in ("inside", "outside", "unknown", "same"):
                raise ArkimeEvidenceError("Choose a peer group.")
            params.append(group)
            sql = base + """
                , page AS (
                  SELECT peer,records,incoming,outgoing,latest,COUNT(*) OVER () AS total FROM peers
                  WHERE category=? ORDER BY records DESC,peer LIMIT ? OFFSET ?
                )
                SELECT p.peer,p.records,p.incoming,p.outgoing,p.total,r.import_id,r.receipt_id,r.last_packet
                FROM page p JOIN arkime_session_receipts r
                  ON r.receipt_id=substr(p.latest, instr(p.latest,'|')+1)
                ORDER BY p.records DESC,p.peer
            """
    if view != "peers":
        sql += " LIMIT ? OFFSET ?"
    rows = db.execute(sql, (*params, limit, offset)).fetchall()
    if not rows and (offset or view == "peers" or (view == "groups" and direction != "both")):
        raise ArkimeEvidenceError("No matching communication page in this selection.")
    return [{k: row[k] for k in row.keys() if k != "total"} for row in rows], (
        rows[0]["total"] if rows else 0
    )


def passive_inventory(db_path: Path, *, scope_id: str = "", address: str = "",
                      revision: str = "", limit: int = 25, offset: int = 0, search: str = "",
                      view: str = "inventory", direction: str = "", transport: str = "",
                      port: int | None = None, group: str = "") -> dict:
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
    if view not in ("inventory", "ports", "groups", "peers") or (
        view != "inventory" and (not scope_id or not address)
    ):
        raise ArkimeEvidenceError("Choose an address and scope for communication review.")
    initial = view == "ports" or (view == "groups" and direction == "both")
    if (offset or (address and not initial)) and (not scope_id or not revision):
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
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        ranges = _peer_ranges(db, scope_id, tables) if view != "inventory" else []
        context = {}
        source = hashlib.sha256(json.dumps([dict(scope), windows], sort_keys=True).encode()).hexdigest()
        current = (hashlib.sha256(json.dumps([source, ranges]).encode()).hexdigest()
                   if view != "inventory" else source)
        if revision and revision != current:
            raise ArkimeEvidenceConflict("Saved windows or ranges changed. Refresh the scope to continue.")
        if view != "inventory":
            items, total = _communication_page(db, scope_id, address, view, direction, transport,
                                               port, group, ranges, limit, offset)
            if view == "ports":
                _scan_context(db, scope_id, address, items, tables)
                if total:
                    matches = _configuration_context(db, scope_id, address, tables)
                    context = {"interfaces": (matches or [])[:5],
                               "matches": len(matches) if matches is not None else None}
        elif address:
            items, total = _window_page(db, scope_id, address, windows, limit, offset)
        else:
            items, total = _address_page(db, scope_id, limit, offset, search)
    return {
        "scope": dict(scope), "revision": current, "address": address, "view": view,
        "source_revision": source, "range_count": len(ranges), "configuration": context,
        "window_count": len(windows), "sensor_count": len({w["operator_sensor"] for w in windows}),
        "record_count": count, "items": items, "read_only": True,
        "pagination": {"limit": limit, "offset": offset, "total": total,
                       "has_more": offset + len(items) < total},
    }
