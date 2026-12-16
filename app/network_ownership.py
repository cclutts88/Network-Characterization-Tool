"""Scope-bound network ownership. Reviews describe context, never collection authority."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3

from app.database import connect_database
from app.evidence_retirement import active_encounter_sql
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.pfsense_interfaces import outside_interface


REVIEW_LIMIT = 1000
CHOICES = {"internal", "external", "unknown", "automatic"}
_PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def review_network(value: str) -> str:
    """Require explicit network boundaries. Never silently widen a host to its subnet."""
    try:
        text = value.strip()
        if "/" not in text or "%" in text or not text.rsplit("/", 1)[1].isdigit():
            raise ValueError
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ValueError("Enter a network CIDR with its network address, such as 192.0.2.0/24.") from exc
    if not network.prefixlen:
        raise ValueError("Choose a specific network instead of a default route.")
    return str(network)


def review_prefix(scope_id, network=""):
    """Use the same append-only app_settings convention as special roles."""
    scope = hashlib.sha256(scope_id.encode()).hexdigest()
    return f"mission_network_owner:{scope}:" + (network + ":" if network else "")


def reviews(db, scope_id, tables):
    if "app_settings" not in tables:
        return []
    prefix = review_prefix(scope_id)
    rows = db.execute("""
        SELECT value_json FROM app_settings
        WHERE key IN (
          SELECT MAX(key) FROM app_settings WHERE key GLOB ?
          GROUP BY substr(key,1,length(key)-13)
        ) ORDER BY key LIMIT ?
    """, (prefix + "*", REVIEW_LIMIT + 1)).fetchall()
    if len(rows) > REVIEW_LIMIT:
        raise ValueError("Too many ownership reviews for this scope.")
    result = []
    for row in rows:
        entry = json.loads(row[0])
        if entry["scope_id"] != scope_id or entry["classification"] not in CHOICES:
            raise ValueError("Invalid network ownership review.")
        result.append(entry)
    return result


def interface_rows(db, scope_id, tables):
    """Eligible interface receipts for both Communications and ownership."""
    required = {"device_interface_receipts", "device_interface_assessments",
                "device_scope_assignments", "device_collection_authority", "evidence_retirement_events"}
    if not required <= tables:
        return []
    active, params = active_encounter_sql(DEVICE_COLLECTION, "a.run_id")
    columns = {r[1] for r in db.execute("PRAGMA table_info(device_interface_receipts)")}
    hint = "COALESCE(json_extract(r.facts_json,'$.ownership_hint'),1)" if "facts_json" in columns else "1"
    rows = db.execute(f"""
        SELECT {hint} AS ownership_hint, a.run_id,a.recorded_at,a.configuration_filename,r.interface_name,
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
    return rows if len(rows) <= 10000 else None


def _supported_networks(rows):
    # Private space alone never establishes ownership. Limit hints to directly
    # addressed private interfaces and suppress outside-facing or ambiguous evidence.
    candidates, excluded = set(), set()
    for row in rows or ():
        try:
            network = ipaddress.ip_network(f"{row['address']}/{row['prefix_length']}", strict=False)
        except ValueError:
            continue
        if not any(network.version == block.version and network.subnet_of(block) for block in _PRIVATE):
            continue
        if not row["ownership_hint"] or outside_interface(row["interface_name"]):
            excluded.add(network)
        else:
            candidates.add(network)
    # Suppress overlapping outside-facing prefixes even when their masks differ.
    # Merging address intervals avoids pairwise checks on large receipt sets.
    from bisect import bisect_right

    supported = []
    for family in (4, 6):
        starts, ends = [], []
        for first, last in sorted((int(n.network_address), int(n.broadcast_address))
                                  for n in excluded if n.version == family):
            starts.append(first)
            ends.append(max(last, ends[-1] if ends else last))
        for network in candidates:
            if network.version != family:
                continue
            count = bisect_right(starts, int(network.broadcast_address))
            if not count or ends[count - 1] < int(network.network_address):
                supported.append(network)
    return sorted(supported, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


class Ownership:
    """Resolve the longest reviewed prefix before considering configuration hints."""

    def __init__(self, db, scope_id, tables, *, keep_interfaces=False):
        self.reviews = reviews(db, scope_id, tables)
        rows = interface_rows(db, scope_id, tables)
        from app.interface_recheck import rechecked_interfaces

        extra = rechecked_interfaces(db, scope_id, tables, 10000 - len(rows)) if rows is not None else None
        self.rechecked = extra or []
        if extra is None:
            rows = None
        elif extra:
            rows.extend(extra)
            rows.sort(key=lambda row: row["recorded_at"], reverse=True)
        self.interfaces = rows if keep_interfaces else []
        self.limited = rows is None
        hints = _supported_networks(rows)
        self.revision = [
            [(item["network"], item["version"]) for item in self.reviews],
            [str(network) for network in hints], self.limited,
        ]
        self._index = {}
        self._rules = []
        for item in self.reviews:
            if item["classification"] != "automatic":
                self._add(ipaddress.ip_network(item["network"]), item["classification"], "reviewed")
        for network in hints:
            self._add(network, "likely_internal", "interface")
        for family, prefixes in self._index.items():
            self._index[family] = sorted(prefixes.items(), reverse=True)

    def _add(self, network, classification, basis):
        key = network.version, basis
        rules = self._index.setdefault(key, {}).setdefault(network.prefixlen, {})
        rules[int(network.network_address)] = {
            "classification": classification, "basis": basis, "network": str(network),
        }
        if basis == "reviewed":
            self._rules.append((network, classification))

    def resolve(self, value):
        try:
            net = ipaddress.ip_network(str(value), strict=False) if "/" in str(value) else None
            ip = net.network_address if net else ipaddress.ip_address(value)
        except ValueError:
            return {"classification": "unknown", "basis": "unresolved"}
        bits = ip.max_prefixlen
        result = {"classification": "unknown", "basis": "limit" if self.limited else "none"}
        for basis in ("reviewed", "interface"):
            for length, rules in self._index.get((ip.version, basis), ()):
                if net and length > net.prefixlen:
                    continue
                shift = bits - length
                match = rules.get((int(ip) >> shift) << shift)
                if match:
                    result = match
                    break
            if result["basis"] == basis:
                break
        if net and any(child.version == net.version and child.prefixlen > net.prefixlen
                       and child.subnet_of(net) and label != result["classification"]
                       for child, label in self._rules):
            return {**result, "exceptions": True}
        return result


def annotate_map_ownership(db_path, graph):
    """Overlay current context on a private copy after the retained topology cache."""
    if not db_path.is_file() or not graph.get("nodes"):
        return graph
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "network_scopes" not in tables:
            return graph
        known = {r[0] for r in db.execute("SELECT scope_id FROM network_scopes")}
        indexes = {}
        for node in graph["nodes"]:
            scope = node.get("scope_id")
            other = [node.get("collection_scope_id"), *(node.get("scope_ids") or ()),
                     *(node.get("capture_scope_ids") or ())]
            if not scope or scope == "unresolved" or scope not in known or any(s and s != scope for s in other):
                continue
            if scope not in indexes:
                indexes[scope] = Ownership(db, scope, tables)
            index = indexes[scope]
            if node.get("network"):
                node["ownership"] = index.resolve(node["network"])
            addresses = node.get("addresses") or [node.get("ip") or node.get("address")]
            by_address = {ip: index.resolve(ip.split("/")[0]) for ip in addresses if isinstance(ip, str) and ip}
            if by_address:
                node["address_ownership"] = by_address
                if "ownership" not in node and len(by_address) == 1:
                    node["ownership"] = next(iter(by_address.values()))
    return graph
