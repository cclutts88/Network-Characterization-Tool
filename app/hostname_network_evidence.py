"""Index reviewed DHCP and ARP exports for the existing hostname decision workflow."""
from __future__ import annotations

import csv
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import io
import ipaddress
import json
from pathlib import Path
import re
import shutil
import sqlite3
from uuid import uuid4

from app.database import connect_database
from app.evidence_maintenance import evidence_mutation
from app.evidence_retirement import require_retirement_authority
from app.evidence_retirement_sources import HOSTNAME_EVIDENCE_UPLOAD
from app.hostname_imports import MAX_HOSTNAME_NETWORK_EXPORT_BYTES, _active_hostname_upload, dns_observation_window, store_hostname_evidence
from app.saved_network_scope_associations import current_scope_association_in_transaction
from app.saved_networks import get_saved_network_on_connection


MAX_EXPORT_ROWS = 5000
MAX_REVIEW_ROWS = 100
MAX_CONTEXT_ROWS = 12
EXPORT_COLUMNS = (
    "source", "authority", "segment", "ip", "hostname", "mac", "valid_from",
    "valid_until", "clock_basis", "state",
)


def create_hostname_network_schema(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE hostname_network_exports (
        evidence_id TEXT PRIMARY KEY, source TEXT NOT NULL CHECK(source IN ('dhcp','arp')),
        authority TEXT NOT NULL, segment TEXT NOT NULL, saved_network_id TEXT NOT NULL,
        cidr TEXT NOT NULL, scope_id TEXT NOT NULL REFERENCES network_scopes(scope_id),
        scope_version INTEGER NOT NULL, association_id TEXT NOT NULL,
        stored_name TEXT NOT NULL, source_sha256 TEXT NOT NULL, manifest_sha256 TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE hostname_network_rows (
        evidence_id TEXT NOT NULL REFERENCES hostname_network_exports(evidence_id),
        ordinal INTEGER NOT NULL, ip TEXT NOT NULL, hostname TEXT NOT NULL, mac TEXT NOT NULL,
        valid_from TEXT, valid_until TEXT, clock_basis TEXT NOT NULL, state TEXT NOT NULL,
        issue TEXT,
        PRIMARY KEY(evidence_id, ordinal)
    )""")
    db.execute("""CREATE TABLE hostname_network_suspensions (
        decision_id TEXT PRIMARY KEY REFERENCES scoped_hostname_decisions(decision_id),
        evidence_id TEXT NOT NULL,
        ordinal INTEGER NOT NULL,
        reason TEXT NOT NULL,
        FOREIGN KEY(evidence_id, ordinal) REFERENCES hostname_network_rows(evidence_id, ordinal)
    )""")
    db.execute("CREATE INDEX hostname_network_rows_ip ON hostname_network_rows(ip, evidence_id)")
    db.execute("""CREATE INDEX hostname_network_rows_window
        ON hostname_network_rows(ip, valid_until, valid_from) WHERE issue IS NULL""")
    db.execute("""CREATE INDEX hostname_network_exports_segment
                  ON hostname_network_exports(source, authority, segment)""")
    for table in ("hostname_network_exports", "hostname_network_rows", "hostname_network_suspensions"):
        for operation in ("UPDATE", "DELETE"):
            db.execute(f"""CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table}
                          BEGIN SELECT RAISE(ABORT, 'Hostname network evidence is immutable'); END""")


def _utc(value: str, basis: str) -> str | None:
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    offset = timestamp.utcoffset()
    if offset is None or (basis == "source-utc" and offset.total_seconds() != 0):
        return None
    return timestamp.astimezone(timezone.utc).isoformat()


def _row(record: dict[str, str], ordinal: int, *, require_full_hostname: bool = True) -> dict:
    from app.scoped_hostnames import normalize_hostname

    source = record["source"].lower()
    if source not in {"dhcp", "arp"} or not record["authority"] or not record["segment"]:
        raise ValueError(f"CSV row {ordinal} needs a source, authority, and segment.")
    try:
        ip = str(ipaddress.IPv4Address(record["ip"]))
    except ValueError as exc:
        raise ValueError(f"CSV row {ordinal} needs a valid IPv4 address.") from exc
    name = ""
    if source == "dhcp":
        try:
            name = normalize_hostname(record["hostname"])
        except ValueError:
            pass
    mac = record["mac"].lower().replace("-", ":")
    valid_mac = (re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
                 and mac != "00:00:00:00:00:00" and int(mac[:2], 16) & 1 == 0)
    basis = record["clock_basis"].lower()
    start, end = _utc(record["valid_from"], basis), _utc(record["valid_until"], basis)
    state = record["state"].lower()
    if source == "dhcp" and (not name or (require_full_hostname and "." not in name)):
        issue = "The DHCP hostname needs a verified full domain name."
    elif basis not in {"source-utc", "source-offset"} or not start or not end or (
        datetime.fromisoformat(start) >= datetime.fromisoformat(end)
    ):
        issue = "This row needs a verified start, end, and clock basis."
    elif not valid_mac:
        issue = "This row needs a valid unicast interface MAC."
    elif state != ("active" if source == "dhcp" else "local"):
        issue = "The lease is inactive." if source == "dhcp" else "This ARP observation is not a verified local interface."
    else:
        issue = None
    return {
        "ordinal": ordinal, "ip": ip, "hostname": name, "mac": mac, "valid_from": start,
        "valid_until": end, "clock_basis": basis, "state": state, "issue": issue,
    }


def parse_network_export(content: bytes) -> tuple[tuple[str, str, str], list[dict]]:
    if not content or len(content) > MAX_HOSTNAME_NETWORK_EXPORT_BYTES:
        raise ValueError("Choose a nonempty DHCP or ARP CSV under 2 MB.")
    try:
        reader = csv.reader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
        if tuple(next(reader, ())) != EXPORT_COLUMNS:
            raise ValueError("Use the DHCP and ARP review CSV template.")
        binding = None
        rows = []
        while True:
            ordinal = reader.line_num + 1
            values = next(reader, None)
            if values is None:
                break
            if len(values) != len(EXPORT_COLUMNS) or any(len(value) > 253 or any(ord(ch) < 32 for ch in value) for value in values):
                raise ValueError(f"CSV row {ordinal} has an invalid field.")
            record = dict(zip(EXPORT_COLUMNS, map(str.strip, values), strict=True))
            current = tuple(record[column].casefold() for column in ("source", "authority", "segment"))
            if binding is not None and current != binding:
                raise ValueError("Use one source, authority, and reported segment per export.")
            binding = current
            if len(rows) == MAX_EXPORT_ROWS:
                raise ValueError("Use at most 5,000 records per export.")
            rows.append(_row(record, ordinal))
    except (UnicodeDecodeError, csv.Error, OverflowError) as exc:
        raise ValueError("Use a valid UTF-8 CSV with timezone-aware evidence times.") from exc
    if not rows:
        raise ValueError("The CSV contains no retained DHCP or ARP records.")
    return binding, rows


def retain_network_export(
    db_path: Path, content: bytes, *, filename: str, saved_network_id: str, actor: str,
    expected_association_id: str, expected_cidr: str,
    session_token: str | None = None,
) -> dict:
    from app.scoped_hostnames import ScopedHostnameConflict, _authorize_write, _matches_file

    (kind, authority, segment), rows = parse_network_export(content)
    evidence_dir = db_path.parent / "hostname-evidence"
    evidence_id = uuid4().hex
    with evidence_mutation(db_path), ExitStack() as unpublished, connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        require_retirement_authority(db)
        _authorize_write(db, db_path, actor, session_token, {"admin"})
        network = get_saved_network_on_connection(db, saved_network_id)
        association = current_scope_association_in_transaction(db, saved_network_id)
        scope = db.execute("SELECT version FROM network_scopes WHERE scope_id=? AND active=1",
                           (association["scope_id"],)).fetchone() if association and association["scope_id"] else None
        if not network or not network["active"] or not scope:
            raise ValueError("Choose an active Saved Network with a reviewed scope association.")
        if association["association_id"] != expected_association_id or network["cidr"] != expected_cidr:
            raise ScopedHostnameConflict("The Saved Network changed. Reload and review its scope again.")
        cidr = ipaddress.IPv4Network(network["cidr"])
        if any(ipaddress.IPv4Address(row["ip"]) not in cidr for row in rows):
            raise ValueError("Every address in the export must belong to the reviewed Saved Network.")
        binding = {
            "contract": "nct-hostname-network-evidence-v1", "source": kind, "authority": authority,
            "segment": segment, "saved_network_id": saved_network_id, "cidr": str(cidr),
            "scope_id": association["scope_id"], "scope_version": scope[0],
            "association_id": association["association_id"], "source_sha256": sha256(content).hexdigest(),
        }
        native_filter = ""
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='hostname_vyos_bindings'").fetchone():
            native_filter = ("AND NOT EXISTS(SELECT 1 FROM hostname_vyos_bindings b "
                             "WHERE b.binding_id=exports.evidence_id)")
        related = db.execute(f"""SELECT exports.* FROM hostname_network_exports exports
            JOIN saved_networks network ON network.saved_network_id=exports.saved_network_id
            JOIN network_scopes scope ON scope.scope_id=exports.scope_id
            WHERE exports.source=? AND exports.authority=? AND exports.segment=?
              AND network.active=1 AND scope.active=1 AND network.cidr=exports.cidr
              AND NOT EXISTS(SELECT 1 FROM saved_network_scope_associations next
                             WHERE next.predecessor_id=exports.association_id)
              {native_filter}
        """, (kind, authority, segment)).fetchall()
        for earlier in related:
            previous_id = earlier["evidence_id"]
            if not _active_hostname_upload(db, previous_id):
                continue
            if earlier["saved_network_id"] != saved_network_id:
                raise ScopedHostnameConflict("This authority and segment already have a different reviewed Saved Network.")
            if earlier["source_sha256"] == binding["source_sha256"]:
                folder = evidence_dir / previous_id
                if _matches_file(folder / "manifest.json", earlier["manifest_sha256"]) and _matches_file(
                    folder / earlier["stored_name"], earlier["source_sha256"],
                ):
                    return {"evidence_id": previous_id, "evidence_url": f"/api/hostnames/evidence/{previous_id}/file",
                            "record_count": len(rows)}
        result = store_hostname_evidence(
            evidence_dir, content, filename=filename, imported_by=actor, evidence_id=evidence_id,
            network_evidence=binding,
        )
        unpublished.callback(shutil.rmtree, evidence_dir / evidence_id, ignore_errors=True)
        manifest_digest = sha256((evidence_dir / evidence_id / "manifest.json").read_bytes()).hexdigest()
        db.execute("""INSERT INTO hostname_network_exports VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (
            evidence_id, kind, authority, segment, saved_network_id, str(cidr), binding["scope_id"],
            binding["scope_version"], binding["association_id"], result["stored_name"], binding["source_sha256"],
            manifest_digest,
        ))
        db.executemany("""INSERT INTO hostname_network_rows VALUES (
            :evidence_id,:ordinal,:ip,:hostname,:mac,:valid_from,:valid_until,:clock_basis,:state,:issue
        )""", ({"evidence_id": evidence_id, **row} for row in rows))
        _record_conflict_suspensions(db, db_path, evidence_id, binding["scope_id"])
        db.commit()
        unpublished.pop_all()
    return {"evidence_id": evidence_id, "evidence_url": result["evidence_url"], "record_count": len(rows)}


def _record_conflict_suspensions(db: sqlite3.Connection, db_path: Path, evidence_id: str, scope_id: str) -> None:
    """Keep an approval suspended until an analyst records a replacement decision."""
    from app.foundation_evidence import FoundationEvidenceConflict
    from app.scoped_hostnames import _dns_scan_support

    decisions = db.execute("""SELECT d.decision_id, d.scope_id, d.context_json
        FROM scoped_hostname_decisions d
        WHERE d.action='approved'
          AND EXISTS(SELECT 1 FROM hostname_network_rows r
                     WHERE r.evidence_id=? AND r.ip=d.ip AND r.issue IS NULL
                       AND (d.scope_id=? OR d.hostname=r.hostname))
          AND NOT EXISTS(SELECT 1 FROM scoped_hostname_decisions newer
                         WHERE newer.scope_id=d.scope_id AND newer.ip=d.ip
                           AND newer.action='approved' AND newer.revision>d.revision)
          AND NOT EXISTS(SELECT 1 FROM hostname_network_suspensions s WHERE s.decision_id=d.decision_id)
    """, (evidence_id, scope_id))
    for decision_id, recorded_scope, payload in decisions:
        context = json.loads(payload)
        if "kind" in context:
            continue
        scans = context.get("supporting", ())
        if not context.get("vyos_lease"):
            # A different receipt can provide hardware without supplying a name.
            try:
                matching, _, _, unnamed = _dns_scan_support(db, db_path, context["answer"], recorded_scope)
            except FoundationEvidenceConflict:
                pass  # Check recorded support only. Current selection still blocks on unavailable coverage.
            else:
                scans = matching + unnamed
        conflicts = network_hostname_support(
            db, db_path, context["answer"], recorded_scope, preferred_evidence_id=evidence_id, include_context=False,
            comparison_lease=context.get("vyos_lease"), scan_support=scans,
        )["conflicting"]
        if conflicts:
            conflict = conflicts[0]
            db.execute("INSERT INTO hostname_network_suspensions VALUES (?,?,?,?)",
                       (decision_id, conflict["evidence_id"], conflict["ordinal"], conflict["issue"]))


def network_hostname_support(
    db: sqlite3.Connection, db_path: Path, answer: dict, scope_id: str, *,
    preferred_evidence_id: str = "", include_context: bool = True,
    comparison_lease: dict | None = None, scan_support=(),
) -> dict:
    from app.scoped_hostnames import _matches_file

    result = {"supporting": [], "corroborating": [], "conflicting": [], "uncertain": [],
              "overflow": False, "context_more": False}
    observed_at = answer.get("observed_at")
    if not observed_at or not db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='hostname_network_rows'"
    ).fetchone():
        return result
    window = dns_observation_window(db, answer)
    observed, observed_end = window or (None, None)
    native = db.execute("SELECT 1 FROM sqlite_master WHERE name='hostname_vyos_bindings'").fetchone()
    encounter = "COALESCE(native.evidence_id,exports.evidence_id)" if native else "exports.evidence_id"
    native_column = "native.evidence_id" if native else "NULL"
    native_join = "LEFT JOIN hostname_vyos_bindings native ON native.binding_id=exports.evidence_id" if native else ""
    native_interface = "CASE WHEN exports.source='arp' THEN native.pool END" if native else "NULL"
    native_current = """AND (native.binding_id IS NULL OR
            (scope.version=exports.scope_version AND NOT EXISTS(
                SELECT 1 FROM hostname_vyos_bindings successor WHERE successor.predecessor_id=native.binding_id
            )))""" if native else ""
    candidates = f"""WITH candidates AS (
        SELECT records.*, exports.source, exports.authority, exports.segment, exports.saved_network_id,
               exports.scope_id, exports.association_id, exports.source_sha256, exports.manifest_sha256,
               exports.stored_name, scope.label AS scope_label, network.name AS network_label,
               {encounter} AS encounter_id, {native_column} AS native_evidence_id,
               {native_interface} AS native_interface,
               network.active=1 AND scope.active=1 AND network.cidr=exports.cidr
                 AND NOT EXISTS(SELECT 1 FROM saved_network_scope_associations next
                                WHERE next.predecessor_id=exports.association_id) {native_current} AS current_binding,
               EXISTS(SELECT 1 FROM evidence_retirement_events event WHERE event.source_family=?
                      AND event.encounter_id={encounter} AND event.sealed=1) AS retired
        FROM hostname_network_rows records JOIN hostname_network_exports exports USING(evidence_id)
        JOIN network_scopes scope ON scope.scope_id=exports.scope_id
        LEFT JOIN saved_networks network ON network.saved_network_id=exports.saved_network_id
        {native_join}
        WHERE records.ip=? AND (exports.scope_id=? OR (exports.source='dhcp' AND records.hostname=?))
    ) SELECT * FROM candidates
    """
    comparable = """current_binding=1 AND retired=0 AND issue IS NULL AND
        ((native_interface IS NULL AND valid_until>? AND valid_from<=?) OR
         (native_interface IS NOT NULL AND valid_from>=? AND valid_from<=?))"""
    observed_text = observed.astimezone(timezone.utc).isoformat() if observed else ""
    end = observed_end.astimezone(timezone.utc).isoformat() if observed_end and observed_end >= observed else ""
    parameters = (HOSTNAME_EVIDENCE_UPLOAD, answer["ip"], scope_id, answer["hostname"],
                  observed_text, end, observed_text, end)
    rows = db.execute(
        candidates + f" WHERE {comparable} ORDER BY (evidence_id=?) DESC, source DESC, evidence_id, ordinal LIMIT ?",
        (*parameters, preferred_evidence_id, MAX_REVIEW_ROWS + 1),
    ).fetchall()
    result["overflow"] = len(rows) > MAX_REVIEW_ROWS
    rows = rows[:MAX_REVIEW_ROWS]
    if include_context:
        history = db.execute(
            candidates + f" WHERE NOT COALESCE(({comparable}),0) ORDER BY evidence_id, ordinal LIMIT ?",
            (*parameters, MAX_CONTEXT_ROWS + 1),
        ).fetchall()
        result["context_more"] = len(history) > MAX_CONTEXT_ROWS
        rows.extend(history[:MAX_CONTEXT_ROWS])
    verified = {}
    leases = []
    arp = []
    for entry in rows:
        row = dict(entry)
        encounter_id = row["encounter_id"]
        if encounter_id not in verified:
            if row["native_evidence_id"]:
                from app.vyos_lease_evidence import verified_vyos_source

                verified[encounter_id] = not row["retired"] and bool(verified_vyos_source(
                    db, db_path, encounter_id, row["source_sha256"], row["manifest_sha256"],
                ))
            else:
                folder = db_path.parent / "hostname-evidence" / encounter_id
                verified[encounter_id] = (
                    not row["retired"]
                    and _matches_file(folder / "manifest.json", row["manifest_sha256"])
                    and _matches_file(folder / row["stored_name"], row["source_sha256"])
                )
        receipt = {key: row[key] for key in (
            "evidence_id", "ordinal", "source", "authority", "segment", "saved_network_id", "scope_id",
            "scope_label", "network_label", "association_id", "source_sha256", "manifest_sha256",
            "hostname", "mac", "valid_from", "valid_until", "clock_basis",
        )}
        receipt["source_url"] = f"/api/hostnames/evidence/{encounter_id}/file"
        if row["native_evidence_id"]:
            receipt["source_line_url"] = f"/api/hostnames/vyos-leases/{encounter_id}/lines/{row['ordinal']}"
        if row["native_interface"]:
            receipt["interface"] = row["native_interface"]
            receipt["captured_at"] = receipt["valid_from"]
            receipt["valid_from"] = None
        if not verified[encounter_id]:
            receipt["source_url"] = None
            receipt.pop("source_line_url", None)
        issue = row["issue"]
        if not row["current_binding"]:
            issue = "The reviewed Saved Network association is no longer current."
        elif not verified[encounter_id]:
            issue = "The retained source is retired or could not be verified."
        elif not issue and row["native_interface"]:
            snapshot = datetime.fromisoformat(row["valid_from"])
            if observed_end is None or not observed <= snapshot <= observed_end:
                issue = "This ARP snapshot is outside the verified DNS observation window."
        elif not issue:
            start, end = datetime.fromisoformat(row["valid_from"]), datetime.fromisoformat(row["valid_until"])
            if observed_end is None or observed_end < observed:
                issue = "The retained DNS source needs a complete observation window."
            elif end <= observed or start > observed_end:
                issue = "This evidence window does not overlap the retained DNS observation."
            else:
                receipt["covers_answer"] = start <= observed and observed_end < end
        if issue:
            result["uncertain"].append(receipt | {"issue": issue})
        elif row["source"] == "dhcp":
            leases.append(receipt)
        else:
            arp.append(receipt)
    named_leases = [lease for lease in leases if lease["scope_id"] == scope_id and lease["hostname"] == answer["hostname"]]
    scan_macs = {entry["mac"].lower() for item in scan_support for entry in item["macs"]}
    supporting = [lease for lease in named_leases if lease["covers_answer"] and not scan_macs - {lease["mac"]}]
    result["supporting"] = supporting
    for lease in leases:
        if lease in named_leases and scan_macs - {lease["mac"]}:
            result["conflicting"].append(lease | {
                "issue": "The DHCP lease and scoped Nmap observation show different MACs.", "scan_mac_conflict": True,
            })
        elif (lease not in named_leases or any(other["mac"] != lease["mac"] for other in named_leases)
                or comparison_lease and lease["mac"] != comparison_lease["mac"]):
            result["conflicting"].append(lease | {"issue": "An overlapping DHCP assignment disagrees with the suggested scope, name, or MAC."})
        elif not lease["covers_answer"]:
            result["uncertain"].append(lease | {"issue": "The lease covers only part of the retained DNS observation."})
    peers_for_segment = supporting
    if comparison_lease:
        peers_for_segment = [*supporting, comparison_lease["binding"] | {"mac": comparison_lease["mac"]}]
    for observation in arp:
        peers = [lease for lease in peers_for_segment
                 if lease["saved_network_id"] == observation["saved_network_id"]
                 and lease["segment"] == observation["segment"]]
        if not peers:
            result["uncertain"].append(observation | {"issue": "No eligible lease binds this ARP observation to the suggested name and segment."})
        elif any(lease["mac"] != observation["mac"] for lease in peers):
            result["conflicting"].append(observation | {"issue": "Local ARP disagrees with the DHCP lease MAC."})
        elif observation.get("interface") or observation["covers_answer"]:
            result["corroborating"].append(observation)
        else:
            result["uncertain"].append(observation | {"issue": "ARP covers only part of the retained DNS observation."})
    return result
