"""Read-only inverse comparison against one entire retained Sessions import."""
from __future__ import annotations

import ipaddress
import hashlib
from itertools import groupby
import json
from pathlib import Path
import sqlite3

from app.arkime_analytics import ArkimeAnalyticsError, _window_context, _parse_utc
from app.arkime_evidence import MAX_ARKIME_SESSIONS
from app.database import connect_database
from app.evidence_retirement import RetiredEvidenceDependency, require_active_encounter
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT
from app.foundation_evidence import exact_service_page_reader
from app.mission_environment import SPECIAL_ROLE_PROTOCOL_PORTS, scoped_server_roles

MAX_CANDIDATE_SERVICES = 10_000

NOTE = (
    "No destination traffic in this selected source means no exact destination address, "
    "transport and port receipt exists in the entire selected import. Traffic filters "
    "and path pages are ignored. It does not mean unused, closed, currently open or "
    "outside sensor coverage. Export and capture declarations may be incomplete or unknown."
)


class ArkimeComparisonChanged(ArkimeAnalyticsError):
    pass


def _role_port_review(roles: list[dict], protocol, port, *, reported_open: bool) -> dict:
    """Compare the port with all active roles. Traffic and business need stay separate."""
    labels = [role["label"] for role in roles]
    declared, typical = [], []
    if protocol in {"tcp", "udp", "sctp"} and port is not None:
        for role in roles:
            if f"{port}/{protocol}" in role["ports"]:
                declared.append(role["label"])
            elif (protocol, port) in SPECIAL_ROLE_PROTOCOL_PORTS[role["role_key"]]:
                typical.append(role["label"])
    if declared:
        status = "declared_port"
    elif typical:
        status = "typical_port"
    elif not reported_open or not any(
        role["ports"] or SPECIAL_ROLE_PROTOCOL_PORTS[role["role_key"]] for role in roles
    ):
        status = "unassessed"
    else:
        status = "review_port"
    return {"status": status, "roles": labels, "declared": declared, "typical": typical}


def _service_order(key):
    address, protocol, port = key
    ip = ipaddress.ip_address(address)
    return ip.version, int(ip), protocol or "", -1 if port is None else port


def _resolved_services(db, scope_id, candidates):
    """Resolve address-ordered keys in bounded batches within the caller's snapshot."""
    read_pages = exact_service_page_reader(db, scope_id)
    for entity_id, group in groupby(candidates, key=lambda row: row["entity_id"]):
        rows = list(group)
        keys = {(r["protocol"], r["port"]) for r in rows
                if entity_id is not None and r["protocol"] in {"tcp", "udp", "sctp"}
                and r["port"] is not None}
        pages = read_pages(entity_id, list(keys))
        services = {}
        revision = None
        for row in rows:
            key = (row["protocol"], row["port"])
            if key not in keys:
                yield row, None, None
                continue
            if key not in services:
                # Both the inventory and exact selector order keys by transport and port.
                selection = next(pages)
                revision = selection["selection_revision"]
                ordered = selection["selection"]["status"] == "ordered"
                services = {(s["protocol"], s["port"]): s if ordered else None
                            for s in selection["services"]}
            yield row, services[key], revision


def compare_unobserved_services(db_path: Path, import_id: str, *, limit=25, offset=0, candidate_revision=None, include_traffic=False):
    if not isinstance(import_id, str) or not import_id.strip():
        raise ArkimeAnalyticsError("Select one retained Sessions import")
    if type(limit) is not int or not 1 <= limit <= 100 or type(offset) is not int or offset < 0:
        raise ArkimeAnalyticsError("Comparison needs a page size of 1–100 and a nonnegative offset")
    action = "Refresh port utilization" if include_traffic else "Choose Check saved services"
    try:
        with connect_database(db_path, read_only=True) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            require_active_encounter(
                db, source_family=ARKIME_SESSIONS_IMPORT,
                encounter_id=import_id,
            )
            if offset and not candidate_revision:
                raise ArkimeComparisonChanged(f"The page reference is missing. {action} to start again")
            record = db.execute("SELECT * FROM arkime_imports WHERE import_id=?", (import_id,)).fetchone()
            if record is None:
                raise ArkimeAnalyticsError("This comparison requires a retained Sessions import; summary groups are unsupported")
            receipts = db.execute("SELECT source_ordinal, destination_ip, transport, destination_port, first_packet, last_packet, packet_count, byte_count FROM arkime_session_receipts WHERE import_id=? ORDER BY source_ordinal LIMIT ?", (import_id, MAX_ARKIME_SESSIONS + 1)).fetchall()
            if len(receipts) > MAX_ARKIME_SESSIONS or len(receipts) != record["returned_count"] or any(row["source_ordinal"] != index for index, row in enumerate(receipts)):
                raise ArkimeAnalyticsError("Retained receipt inventory is incomplete or exceeds the comparison bound")
            if not include_traffic and any(row["transport"] not in {"tcp", "udp", "sctp"} or row["destination_port"] is None for row in receipts):
                raise ArkimeAnalyticsError("Destination transport or port is unknown or unsupported in this source; no missing-traffic comparison was produced")
            uncertain_destinations = {row["destination_ip"] for row in receipts if row["transport"] not in {"tcp", "udp", "sctp"} or row["destination_port"] is None}
            observed = {(row["destination_ip"], row["transport"], row["destination_port"]) for row in receipts}
            scope = db.execute("SELECT scope_id FROM network_scopes WHERE scope_id=?", (record["scope_id"],)).fetchone()
            if scope is None:
                raise ArkimeAnalyticsError("The retained Network Scope is unavailable")
            traffic_groups = {}
            for receipt in receipts:
                key = (receipt["destination_ip"], receipt["transport"], receipt["destination_port"])
                traffic_groups.setdefault(key, []).append(receipt)
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            candidates_sql = "FROM service_entities s JOIN endpoint_entities e ON e.entity_id=s.host_id WHERE e.scope_id=?"
            membership = [] if include_traffic and "service_entities" not in tables else db.execute("SELECT s.entity_id, e.entity_id AS host_id, e.address, s.protocol, s.port " + candidates_sql + " ORDER BY s.entity_id LIMIT ?", (record["scope_id"], MAX_CANDIDATE_SERVICES + 1)).fetchall()
            total = len(membership)
            if total > MAX_CANDIDATE_SERVICES:
                raise ArkimeAnalyticsError("Scope exceeds the reviewed 10,000 candidate-service bound; no partial comparison was produced")
            if include_traffic:
                endpoints = {row["address"]: row["host_id"] for row in membership}
                addresses = sorted({key[0] for key in traffic_groups} - set(endpoints))
                if addresses and "endpoint_entities" in tables:
                    marks = ",".join("?" for _ in addresses)
                    endpoints.update({row["address"]: row["entity_id"] for row in db.execute(f"SELECT entity_id,address FROM endpoint_entities WHERE scope_id=? AND address IN ({marks})", [record["scope_id"], *addresses])})
                service_keys = {(row["address"], row["protocol"], row["port"]) for row in membership} | set(traffic_groups)
                if len(service_keys) > MAX_CANDIDATE_SERVICES:
                    raise ArkimeAnalyticsError("Combined service inventory exceeds the reviewed candidate-service bound")
                ordered = sorted(service_keys, key=_service_order)
                membership = [{"entity_id": endpoints.get(address), "address": address, "protocol": protocol, "port": port} for address, protocol, port in ordered]
            roles = scoped_server_roles(db, record["scope_id"]) if include_traffic else {}
            digest = hashlib.sha256(json.dumps([import_id, record["scope_id"], include_traffic, roles, [list(row.values()) if isinstance(row, dict) else tuple(row) for row in membership]]).encode())
            # The inverse API pages raw candidates. Utilization pages only visible rows.
            if include_traffic:
                candidates = membership
                total = 0
                digest.update(b"eligible-services-v1")
            else:
                if candidate_revision is not None and candidate_revision != digest.hexdigest():
                    raise ArkimeComparisonChanged(f"The candidate list changed. {action} to start again")
                # Reuse the bounded membership already read for the revision. Python
                # slicing also handles offsets beyond SQLite's signed integer range.
                ordered = sorted(membership, key=lambda row: _service_order(
                    (row["address"], row["protocol"], row["port"])
                ))
                candidates = [dict(row, entity_id=row["host_id"]) for row in ordered[offset:offset + limit]]
            page = []
            for row, service, selection_revision in _resolved_services(db, record["scope_id"], candidates):
                key = (row["address"], row["protocol"], row["port"])
                reported_open = service and service["status"] == "reported" and service["reported_state"] == "open"
                visible = include_traffic if key in observed else reported_open
                if include_traffic:
                    # Assignment changes can move page boundaries without changing service keys.
                    digest.update((selection_revision or "-").encode())
                    digest.update(b"1" if visible else b"0")
                if not visible:
                    continue
                if include_traffic:
                    total += 1
                    if not offset < total <= offset + limit:
                        continue
                page.append((row, service, selection_revision))
            revision = digest.hexdigest()
            if include_traffic and candidate_revision is not None and candidate_revision != revision:
                raise ArkimeComparisonChanged(f"The candidate list changed. {action} to start again")
            if include_traffic and offset and offset >= total:
                raise ArkimeComparisonChanged("This page is outside the results. Refresh port utilization to start again")
            checked = len(page) if include_traffic else len(candidates)
            result = []
            for row, service, selection_revision in page:
                key = (row["address"], row["protocol"], row["port"])
                traffic = traffic_groups.get(key, [])
                if include_traffic and traffic:
                    evidence = service["evidence"][0] if service and len(service["evidence"]) == 1 else None
                    metrics = {}
                    for field in ("packet_count", "byte_count"):
                        missing = sum(receipt[field] is None for receipt in traffic)
                        metrics[field] = {"total": None if missing else str(sum(int(receipt[field]) for receipt in traffic)), "known_subtotal": str(sum(int(receipt[field]) for receipt in traffic if receipt[field] is not None)), "missing_rows": missing}
                    first_packet = min(receipt["first_packet"] for receipt in traffic)
                    last_packet = max(receipt["last_packet"] for receipt in traffic)
                    span = _parse_utc(last_packet) - _parse_utc(first_packet)
                    span_milliseconds = span.days * 86400000 + span.seconds * 1000 + span.microseconds // 1000
                    result.append({"address": key[0], "entity_id": row["entity_id"], "protocol": key[1], "port": key[2], "label": "Traffic recorded", "traffic_status": "observed", "retained_session_rows": len(traffic), "first_packet": first_packet, "last_packet": last_packet, "span_milliseconds": span_milliseconds, **metrics, "receipt_ordinals": [receipt["source_ordinal"] for receipt in traffic[:100]], "receipt_references_truncated": len(traffic) > 100, "active_source": evidence.get("source") if evidence else None, "active_label": ("Nmap reported " + str(service["reported_state"])) if evidence and service["status"] == "reported" else "No resolved Nmap service report", "evidence_windows": _window_context(record, evidence)})
                    if roles.get(key[0]):
                        result[-1]["role_review"] = _role_port_review(
                            roles[key[0]], key[1], key[2],
                            reported_open=bool(evidence and service["status"] == "reported"
                                               and service["reported_state"] == "open"),
                        )
                    continue
                evidence = service["evidence"][0]
                result.append({"address": row["address"], "entity_id": row["entity_id"], "protocol": row["protocol"], "port": row["port"], "label": ("Traffic comparison unresolved: destination fields are missing in some receipts" if include_traffic and key[0] in uncertain_destinations else "No traffic recorded in this selected source" if include_traffic else "No destination traffic in this selected source"), "traffic_status": ("unresolved" if include_traffic and key[0] in uncertain_destinations else "not_recorded"), "retained_session_rows": None if include_traffic and key[0] in uncertain_destinations else 0, "first_packet": None, "last_packet": None, "span_milliseconds": None, "packet_count": {"total": None, "known_subtotal": None, "missing_rows": 0}, "byte_count": {"total": None, "known_subtotal": None, "missing_rows": 0}, "active_label": "Nmap reported open", "active_source": evidence["source"], "evidence_windows": _window_context(record, evidence), "selection_revision": selection_revision})
                if roles.get(key[0]):
                    result[-1]["role_review"] = _role_port_review(
                        roles[key[0]], key[1], key[2], reported_open=True,
                    )
            return {"contract": "arkime-service-utilization:1" if include_traffic else "arkime-unobserved-services:1", "import_id": import_id, "candidate_revision": revision, "scope": {"scope_id": record["scope_id"], "label": record["scope_label"], "version": record["scope_version"]}, "operator_sensor": record["operator_sensor"], "query_start": record["query_start"], "query_end": record["query_end"], "export_completeness": record["calculated_export_completeness"], "capture_coverage": record["capture_coverage"], "raw_url": f"/api/arkime/imports/{import_id}/raw", "note": NOTE, "rows": result, "checked_candidates": checked, "pagination": {"offset": offset, "limit": limit, "candidate_total": total, "has_more": offset + checked < total}, "read_only": True}
    except (sqlite3.Error, ValueError) as exc:
        if isinstance(exc, RetiredEvidenceDependency):
            raise
        if isinstance(exc, ArkimeAnalyticsError):
            raise
        raise ArkimeAnalyticsError("Retained comparison is unavailable: " + str(exc)) from exc
