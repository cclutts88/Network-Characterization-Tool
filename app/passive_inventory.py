"""Read-only address history across retained Arkime Sessions in one Network Scope."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from bisect import bisect_right
from itertools import groupby
from pathlib import Path
import sqlite3

from app.arkime_evidence import ArkimeEvidenceConflict, ArkimeEvidenceError, MAX_PAGE
from app.arkime_history import MAX_HISTORY_RECEIPTS, MAX_HISTORY_SOURCES
from app.database import connect_database
from app.evidence_retirement import active_encounter_sql, require_retirement_authority
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT
from app.network_ownership import Ownership
from app.foundation_evidence import (
    MAX_CURRENT_SERVICE_KEYS, comparison_service_pages, exact_service_page_reader,
)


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


def _observed_summary(db, scope_id, items):
    """One query for the page. Never assign a peer's port to the source."""
    addresses = {item["address"]: item for item in items}
    for item in items:
        item.update(observed_ports=[], observed_port_count=0)
    if not items:
        return
    rows = db.execute(f"""
        WITH counts AS (
            SELECT r.destination_ip AS ip, r.transport, r.destination_port AS port,
                   COUNT(*) AS records
            {_SESSIONS} AND r.destination_ip IN (SELECT value FROM json_each(?))
              AND r.destination_port IS NOT NULL
            GROUP BY r.destination_ip, r.transport, r.destination_port
        ), ranked AS (
            SELECT *, COUNT(*) OVER (PARTITION BY ip) AS total,
                   ROW_NUMBER() OVER (PARTITION BY ip ORDER BY records DESC, transport, port) AS pos
            FROM counts
        )
        SELECT * FROM ranked WHERE pos<=4 ORDER BY ip,pos
    """, (scope_id, *_PARAMS, json.dumps(list(addresses))))
    for row in rows:
        item = addresses[row["ip"]]
        item["observed_port_count"] = row["total"]
        item["observed_ports"].append({k: row[k] for k in ("transport", "port", "records")})


def _timing_note(state):
    evidence = state["evidence"]
    if state["status"] == "unresolved":
        if any(e["source"].get("original_filename") == "scan.xml"
               and e["source"].get("source_kind") == "nmap_scan" for e in evidence):
            return "Check the original phase files. Host times may be missing, unverified or overlapping."
        return "Host scan times are missing or overlap."
    if len(evidence) == 1 and evidence[0]["source"].get("parent_observation_id"):
        return "Verified " + state["protocol"].upper() + " phase"
    return None


def _scan_report(state):
    evidence = state["evidence"]
    end = evidence[0]["collection_window"]["end"] if len(evidence) == 1 else {}
    return {
        "ended": end.get("utc") if end.get("valid") else None,
        "reported": state["reported_state"] if state["status"] == "reported" else None,
        "status": state["status"], "basis": state["basis"], "timing_note": _timing_note(state),
        "sources": [e["source"]["source_url"] for e in evidence if e.get("source", {}).get("source_url")],
    }


def _comparison_revision(source, address, active):
    return hashlib.sha256(json.dumps([source, address, active]).encode()).hexdigest()


def _scan_only_page(db, db_path, scope_id, tables, source, search, limit, offset, revision):
    """Scan-only rows for the same addresses and windows as the passive list."""
    digest = hashlib.sha256(json.dumps(["scan_only", source, search]).encode())
    rows = []
    matched = 0
    if "endpoint_entities" in tables:
        # A source-only address is still a candidate. Only an exact destination
        # tuple excludes an open service, even when the address is also a source.
        predicate = ""
        params = (scope_id, *_PARAMS)
        if search:
            predicate = " AND {ip}=?" if search.startswith("=") else " AND instr({ip},?)>0"
            params += (search.removeprefix("="),)
        candidates = db.execute(f"""
            WITH seen(address,transport,port) AS (
                SELECT r.source_ip,NULL,NULL {_SESSIONS} {predicate.format(ip='r.source_ip')}
                UNION
                SELECT r.destination_ip,r.transport,r.destination_port
                {_SESSIONS} {predicate.format(ip='r.destination_ip')}
            )
            SELECT e.entity_id,e.address,s.transport,s.port FROM seen s
            JOIN endpoint_entities e ON e.scope_id=? AND e.address=s.address
            ORDER BY e.address,s.transport,s.port
        """, (*params, *params, scope_id))
        read_pages = exact_service_page_reader(db, scope_id, passive_db_path=db_path)
        work = 0
        try:
            for (address, entity), group in groupby(candidates, key=lambda r: (r["address"], r["entity_id"])):
                observed = set()
                for row in group:
                    if row["transport"] in ("tcp", "udp", "sctp") and row["port"] is not None:
                        observed.add((row["transport"], row["port"]))
                    if len(observed) > MAX_CURRENT_SERVICE_KEYS:
                        raise ValueError("Too many destination ports for one address.")
                before = len(rows)
                active = ""
                host_revision = None
                checked = 0
                for page in read_pages(entity, list(observed)):
                    active = page["selection_revision"]
                    if host_revision is None:
                        host_revision = _comparison_revision(source, address, active)
                    checked += len(page["services"])
                    if work + checked > MAX_CURRENT_SERVICE_KEYS:
                        raise ValueError("More than 10,000 services. Narrow the IP filter.")
                    for state in page["services"]:
                        key = state["protocol"], state["port"]
                        if key in observed or state["status"] != "reported" or state["reported_state"] != "open":
                            continue
                        rows.append(dict(address=address, transport=key[0], port=key[1], records=0,
                                         comparison="scan_only", scan=_scan_report(state),
                                         host_revision=host_revision))
                work += max(1, checked)
                if work > MAX_CURRENT_SERVICE_KEYS:
                    raise ValueError("More than 10,000 addresses or services. Narrow the IP filter.")
                matched += len(rows) > before
                digest.update(json.dumps([address, active]).encode())
        except (ValueError, OverflowError) as exc:
            raise ArkimeEvidenceError(f"Cannot compare this selection. {exc}") from exc
    current = digest.hexdigest()
    if revision != current and (offset or revision != source):
        raise ArkimeEvidenceConflict("Saved sessions or scan results changed. Refresh this scope.")
    if offset and offset >= len(rows):
        raise ArkimeEvidenceError("Port page is outside this selection.")
    rows.sort(key=lambda r: (ipaddress.ip_address(r["address"]).version,
                             int(ipaddress.ip_address(r["address"])), r["port"], r["transport"]))
    return rows[offset:offset + limit], len(rows), matched, current


def _compare_ports(db, db_path, scope_id, address, tables, source, limit, offset, revision):
    observed = db.execute(f"""
        WITH ranked AS (
            SELECT r.transport, r.destination_port AS port, i.import_id, r.receipt_id, r.last_packet,
                   COUNT(*) OVER (PARTITION BY r.transport, r.destination_port) AS records,
                   ROW_NUMBER() OVER (PARTITION BY r.transport, r.destination_port
                       ORDER BY r.last_packet DESC, i.import_id, r.receipt_id) AS pos
            {_SESSIONS} AND r.destination_ip=? AND r.destination_port IS NOT NULL
        )
        SELECT transport, port, records, last_packet, import_id, receipt_id
        FROM ranked WHERE pos=1 LIMIT ?
    """, (scope_id, *_PARAMS, address, MAX_CURRENT_SERVICE_KEYS + 1)).fetchall()
    if len(observed) > MAX_CURRENT_SERVICE_KEYS:
        raise ArkimeEvidenceError("Too many ports to compare. Use Communications to review this IP.")
    if not observed and not db.execute(f"""
        SELECT 1 {_SESSIONS} AND (r.source_ip=? OR r.destination_ip=?) LIMIT 1
    """, (scope_id, *_PARAMS, address, address)).fetchone():
        raise ArkimeEvidenceError("Choose an observed address in this scope.")
    rows = {(r["transport"], r["port"]): dict(r) for r in observed}
    entity = db.execute("SELECT entity_id FROM endpoint_entities WHERE scope_id=? AND address=?",
                        (scope_id, address)).fetchone() if "endpoint_entities" in tables else None
    active = ""
    if entity:
        keys = [key for key in rows if key[0] in ("tcp", "udp", "sctp")]
        try:
            for page in comparison_service_pages(db, scope_id, entity[0], keys, db_path=db_path):
                active = page["selection_revision"]
                for state in page["services"]:
                    key = (state["protocol"], state["port"])
                    reported = state["reported_state"] if state["status"] == "reported" else None
                    if key not in rows and reported != "open":
                        continue
                    item = rows.setdefault(key, dict(transport=key[0], port=key[1], records=0))
                    item["scan"] = _scan_report(state)
        except ValueError as exc:
            raise ArkimeEvidenceError(f"Cannot compare saved Nmap reports: {exc}") from exc
    current = _comparison_revision(source, address, active)
    if revision != current and (offset or revision != source):
        raise ArkimeEvidenceConflict("Saved sessions or scan results changed. Refresh this scope.")
    counts = dict(review=0, unconfirmed=0, scan_only=0, both=0)
    for item in rows.values():
        reported = item.get("scan", {}).get("reported")
        category = ("scan_only" if not item["records"] else "both" if reported == "open"
                    else "review" if reported else "unconfirmed")
        item["comparison"] = category
        counts[category] += 1
    rank = {key: i for i, key in enumerate(counts)}
    ordered = sorted(rows.values(), key=lambda r: (rank[r["comparison"]], r["transport"] or "", r["port"]))
    return ordered[offset:offset + limit], len(rows), counts, current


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


def _configuration_context(rows, address):
    if rows is None:
        return None
    selected = ipaddress.ip_address(address)
    matches = []
    for row in rows:
        network = ipaddress.ip_network(f"{row['address']}/{row['prefix_length']}", strict=False)
        if selected in network and network.prefixlen:
            fields = ("run_id", "recorded_at", "configuration_filename", "interface_name",
                      "address", "prefix_length", "source_line_number", "receipt_id", "routing_context")
            matches.append({**{k: row[k] for k in fields}, "network": str(network),
                            "exact": row["address"] == address})
    return matches


def _scan_context(db, db_path, scope_id, address, items, tables):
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
        states = {}
        for page in comparison_service_pages(db, scope_id, row[0], keys, db_path=db_path,
                                              include_reported=False):
            for state in page["services"]:
                states[state["protocol"], state["port"]] = (state, page["selection_revision"])
    except ValueError as exc:
        raise ArkimeEvidenceError(f"Cannot compare saved Nmap reports: {exc}") from exc
    for p in items:
        state, revision = states.get((p["transport"], p["port"]), (None, None))
        if p["direction"] != "to" or not state:
            continue
        p["scan"] = {
            "status": state["status"], "revision": revision, "timing_note": _timing_note(state),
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
                        ranges, limit, offset, owners=None):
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
        if owners is None:
            classify = _peer_classifier(ranges, address)
        else:
            def classify(peer):
                return "same" if peer == address else owners.resolve(peer)["classification"]
        db.create_function("peer_group", 1, classify, deterministic=True)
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
            groups = ("internal", "likely_internal", "external") if owners else ("inside", "outside")
            if group not in (*groups, "unknown", "same"):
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
                      port: int | None = None, group: str = "", basis: str = "range") -> dict:
    if basis not in ("range", "ownership"):
        raise ArkimeEvidenceError("Choose a valid peer grouping.")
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
    if view == "scan_only":
        if not scope_id or address:
            raise ArkimeEvidenceError("Choose a scope and use the IP filter for scan-only results.")
        if not revision:
            raise ArkimeEvidenceConflict("Refresh the scope before comparing scan results.")
    elif view not in ("inventory", "compare", "ports", "groups", "peers") or (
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
        communications = view not in ("inventory", "compare", "scan_only")
        comparisons = {}
        ranges = _peer_ranges(db, scope_id, tables) if communications else []
        context = {}
        owners = Ownership(db, scope_id, tables, keep_interfaces=view == "ports") if communications else None
        source = hashlib.sha256(json.dumps([dict(scope), windows], sort_keys=True).encode()).hexdigest()
        current = (hashlib.sha256(json.dumps([source, ranges, owners.revision]).encode()).hexdigest()
                   if communications else source)
        if view not in ("compare", "scan_only") and revision and revision != current:
            raise ArkimeEvidenceConflict("Saved windows or ranges changed, or network ownership was updated. Refresh the scope to continue.")
        if communications:
            items, total = _communication_page(db, scope_id, address, view, direction, transport,
                                               port, group, ranges, limit, offset,
                                               owners if basis == "ownership" else None)
            if view == "peers":
                for item in items:
                    item["ownership"] = owners.resolve(item["peer"])
            if view == "ports":
                _scan_context(db, db_path, scope_id, address, items, tables)
                if total:
                    matches = _configuration_context(owners.interfaces, address)
                    context = {"interfaces": (matches or [])[:5],
                               "matches": len(matches) if matches is not None else None}
        elif view == "scan_only":
            items, total, matched, current = _scan_only_page(
                db, db_path, scope_id, tables, source, search, limit, offset, revision)
        elif view == "compare":
            items, total, comparisons, current = _compare_ports(
                db, db_path, scope_id, address, tables, source, limit, offset, revision)
        elif address:
            items, total = _window_page(db, scope_id, address, windows, limit, offset)
        else:
            items, total = _address_page(db, scope_id, limit, offset, search)
            _observed_summary(db, scope_id, items)
    return {
        "scope": dict(scope), "revision": current, "address": address, "view": view,
        **({"comparisons": comparisons} if comparisons else {}),
        **({"matching_addresses": matched} if view == "scan_only" else {}),
        **({"ownership": owners.resolve(address), "basis": basis} if owners else {}),
        "source_revision": source, "range_count": len(ranges), "configuration": context,
        "window_count": len(windows), "sensor_count": len({w["operator_sensor"] for w in windows}),
        "record_count": count, "items": items, "read_only": True,
        "pagination": {"limit": limit, "offset": offset, "total": total,
                       "has_more": offset + len(items) < total},
    }
