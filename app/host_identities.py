from __future__ import annotations

import csv
import io
import ipaddress
import re
import sqlite3
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from app.database import connect_database, initialize_once_per_database
from app.mac_enrichment import normalize_mac


_HOSTNAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\.?$")
_IP_HEADERS = {"ip", "ip_address", "ip address", "address", "host_ip"}
_HOST_HEADERS = {"hostname", "host_name", "host name", "name", "dns_name", "dns name"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@initialize_once_per_database
def init_host_identity_storage(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with connect_database(db_path) as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS analyst_host_identities (
                   ip TEXT PRIMARY KEY,
                   hostname TEXT NOT NULL,
                   source_filename TEXT NOT NULL,
                   imported_by TEXT NOT NULL,
                   imported_at TEXT NOT NULL,
                   selection_source TEXT NOT NULL DEFAULT 'operator_import',
                   version INTEGER NOT NULL DEFAULT 1
               )"""
        )
        columns = {
            row[1] for row in db.execute("PRAGMA table_info(analyst_host_identities)")
        }
        if "selection_source" not in columns:
            db.execute(
                "ALTER TABLE analyst_host_identities "
                "ADD COLUMN selection_source TEXT NOT NULL DEFAULT 'operator_import'"
            )


def _clean_hostname(value: object) -> str:
    hostname = str(value or "").strip().rstrip(".")
    if not hostname:
        raise ValueError("hostname is missing")
    if len(hostname) > 253 or not _HOSTNAME.fullmatch(hostname):
        raise ValueError("hostname contains unsupported characters")
    if any(len(label) > 63 for label in hostname.split(".")):
        raise ValueError("hostname label exceeds 63 characters")
    return hostname


def _clean_ip(value: object) -> str:
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError as exc:
        raise ValueError("invalid IP address") from exc
    if address.version != 4:
        raise ValueError("IPv6 is not supported in this release")
    return str(address)


def _rows(text: str, filename: str) -> list[tuple[int, list[str]]]:
    meaningful = [
        (number, line)
        for number, raw in enumerate(text.splitlines(), start=1)
        if (line := raw.strip()) and not line.startswith("#")
    ]
    if not meaningful:
        return []
    comma_mode = Path(filename).suffix.casefold() == ".csv" or any(
        "," in line for _, line in meaningful[:3]
    )
    parsed = []
    for number, line in meaningful:
        if comma_mode:
            values = next(csv.reader([line], skipinitialspace=True))
        elif "\t" in line:
            values = next(csv.reader([line], delimiter="\t", skipinitialspace=True))
        else:
            values = re.split(r"\s+", line, maxsplit=1)
        parsed.append((number, [value.strip() for value in values]))
    return parsed


def parse_host_identity_file(content: bytes, filename: str) -> dict:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Host identity files must use UTF-8 text") from exc
    if "\x00" in text:
        raise ValueError("The uploaded file does not appear to be text")
    rows = _rows(text, filename)
    if not rows:
        raise ValueError("The uploaded file contains no IP and hostname rows")

    ip_index, hostname_index, start = 0, 1, 0
    header = [value.casefold().strip() for value in rows[0][1]]
    for index, value in enumerate(header):
        if value in _IP_HEADERS:
            ip_index = index
        if value in _HOST_HEADERS:
            hostname_index = index
    if any(value in _IP_HEADERS for value in header) and any(
        value in _HOST_HEADERS for value in header
    ):
        start = 1

    identities: dict[str, dict] = {}
    errors = []
    duplicate_count = 0
    for number, values in rows[start:]:
        try:
            if max(ip_index, hostname_index) >= len(values):
                raise ValueError("expected both IP address and hostname")
            ip = _clean_ip(values[ip_index])
            hostname = _clean_hostname(values[hostname_index])
        except ValueError as exc:
            if len(errors) < 100:
                errors.append({"line": number, "reason": str(exc)})
            continue
        if ip in identities:
            duplicate_count += 1
        identities[ip] = {"ip": ip, "hostname": hostname, "line": number}
    if not identities:
        raise ValueError("No valid IPv4 and hostname pairs were found")
    return {
        "identities": list(identities.values()),
        "valid_count": len(identities),
        "skipped_count": len(rows) - start - len(identities) - duplicate_count,
        "duplicate_count": duplicate_count,
        "errors": errors,
    }


def import_host_identities(
    db_path: Path, content: bytes, *, filename: str, imported_by: str
) -> dict:
    parsed = parse_host_identity_file(content, filename)
    init_host_identity_storage(db_path)
    imported_at = _now()
    created = updated = unchanged = 0
    with connect_database(db_path) as db:
        for identity in parsed["identities"]:
            row = db.execute(
                """SELECT hostname, source_filename, imported_by, selection_source
                   FROM analyst_host_identities WHERE ip = ?""",
                (identity["ip"],),
            ).fetchone()
            if row is None:
                db.execute(
                    """INSERT INTO analyst_host_identities
                       (ip, hostname, source_filename, imported_by, imported_at,
                        selection_source, version)
                       VALUES (?, ?, ?, ?, ?, 'operator_import', 1)""",
                    (
                        identity["ip"], identity["hostname"], filename,
                        imported_by, imported_at,
                    ),
                )
                created += 1
            elif row == (identity["hostname"], filename, imported_by, "operator_import"):
                unchanged += 1
            else:
                db.execute(
                    """UPDATE analyst_host_identities
                       SET hostname = ?, source_filename = ?, imported_by = ?,
                           imported_at = ?, selection_source = 'operator_import',
                           version = version + 1
                       WHERE ip = ?""",
                    (
                        identity["hostname"], filename, imported_by,
                        imported_at, identity["ip"],
                    ),
                )
                updated += 1
    return {
        **parsed,
        "created_count": created,
        "updated_count": updated,
        "unchanged_count": unchanged,
        "source_filename": filename,
        "imported_by": imported_by,
        "imported_at": imported_at,
        "retained_count": len(list_host_identities(db_path)),
    }


def list_host_identities(db_path: Path) -> list[dict]:
    init_host_identity_storage(db_path)
    with connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            "SELECT * FROM analyst_host_identities ORDER BY length(ip), ip"
        ).fetchall()
    return [dict(row) for row in rows]


def select_host_identity(
    db_path: Path,
    *,
    ip: object,
    hostname: object,
    selection_source: str,
    imported_by: str,
) -> dict:
    """Persist one operator-approved hostname while retaining its evidence source."""
    cleaned_ip = _clean_ip(ip)
    cleaned_hostname = _clean_hostname(hostname)
    source = re.sub(r"[^a-z0-9_-]+", "_", selection_source.strip().casefold())[:40]
    if not source:
        raise ValueError("hostname source is missing")
    actor = str(imported_by or "local operator").strip()[:100] or "local operator"
    observed_at = _now()
    source_filename = f"Hostname workspace · {source.replace('_', ' ').title()}"
    init_host_identity_storage(db_path)
    with connect_database(db_path) as db:
        current = db.execute(
            """SELECT hostname, selection_source, source_filename, imported_by, version
               FROM analyst_host_identities WHERE ip = ?""",
            (cleaned_ip,),
        ).fetchone()
        if current is None:
            db.execute(
                """INSERT INTO analyst_host_identities
                   (ip, hostname, source_filename, imported_by, imported_at,
                    selection_source, version)
                   VALUES (?, ?, ?, ?, ?, ?, 1)""",
                (
                    cleaned_ip, cleaned_hostname, source_filename, actor,
                    observed_at, source,
                ),
            )
            version = 1
        elif current[0] == cleaned_hostname and current[1] == source:
            version = int(current[4])
        else:
            db.execute(
                """UPDATE analyst_host_identities
                   SET hostname = ?, source_filename = ?, imported_by = ?,
                       imported_at = ?, selection_source = ?, version = version + 1
                   WHERE ip = ?""",
                (
                    cleaned_hostname, source_filename, actor, observed_at, source,
                    cleaned_ip,
                ),
            )
            version = int(current[4]) + 1
    return {
        "ip": cleaned_ip,
        "hostname": cleaned_hostname,
        "selection_source": source,
        "source_filename": source_filename,
        "imported_by": actor,
        "imported_at": observed_at,
        "version": version,
    }


class HostnameSelectionConflict(ValueError):
    """A reviewed name changed between the preview and the write."""


def select_host_identities(
    db_path: Path, selections: list[dict], *, imported_by: str,
    sources_current: Callable[[sqlite3.Connection], bool] | None = None,
) -> dict:
    """Persist a reviewed batch from one retained hostname evidence source."""
    actor = str(imported_by or "local operator").strip()[:100] or "local operator"
    observed_at = _now()
    prepared = []
    for item in selections:
        source = re.sub(
            r"[^a-z0-9_-]+", "_",
            str(item.get("source") or "retained_evidence").strip().casefold(),
        )[:40]
        if not source:
            raise ValueError("hostname source is missing")
        prepared.append({
            "ip": _clean_ip(item.get("ip")),
            "hostname": _clean_hostname(item.get("hostname")),
            "source": source,
            "expected_version": item["expected_version"],
            "source_filename": f"Hostname workspace · {source.replace('_', ' ').title()}",
        })
    init_host_identity_storage(db_path)
    saved = []
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        for item in prepared:
            current = db.execute(
                "SELECT hostname, selection_source, version FROM analyst_host_identities WHERE ip = ?",
                (item["ip"],),
            ).fetchone()
            if (current[2] if current else None) != item["expected_version"]:
                raise HostnameSelectionConflict("A selected name changed. Refresh retained evidence and review again.")
            if current is None:
                version = 1
                db.execute(
                    """INSERT INTO analyst_host_identities
                       (ip, hostname, source_filename, imported_by, imported_at,
                        selection_source, version)
                       VALUES (?, ?, ?, ?, ?, ?, 1)""",
                    (
                        item["ip"], item["hostname"], item["source_filename"],
                        actor, observed_at, item["source"],
                    ),
                )
            elif current[0] == item["hostname"] and current[1] == item["source"]:
                version = int(current[2])
            else:
                version = int(current[2]) + 1
                db.execute(
                    """UPDATE analyst_host_identities
                       SET hostname = ?, source_filename = ?, imported_by = ?,
                           imported_at = ?, selection_source = ?, version = ?
                       WHERE ip = ?""",
                    (
                        item["hostname"], item["source_filename"], actor,
                        observed_at, item["source"], version, item["ip"],
                    ),
                )
            saved.append({
                "ip": item["ip"],
                "hostname": item["hostname"],
                "selection_source": item["source"],
                "source_filename": item["source_filename"],
                "imported_by": actor,
                "imported_at": observed_at,
                "version": version,
            })
        if sources_current is not None and not sources_current(db):
            raise HostnameSelectionConflict("Evidence changed. Refresh retained evidence and review again.")
    return {"updated_count": len(saved), "selections": saved}


def scoped_address(host: dict, address: object = None) -> tuple[str, str]:
    value = str(address or host.get("ip") or host.get("address") or "").strip()
    try:
        value = str(ipaddress.ip_address(value))
    except ValueError:
        pass
    return str(host.get("scope_id") or ""), value


def retained_nmap_run_scopes(db_path: Path, run_ids: list[str]) -> dict[str, dict]:
    """Read the explicit scope recorded for each run, including later corrections."""
    run_ids = list(dict.fromkeys(item for item in run_ids if item))
    if not run_ids or not db_path.is_file():
        return {}
    with connect_database(db_path, read_only=True) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"scan_run_scope_contexts", "network_scopes"} <= tables:
            return {}
        selection = "SELECT frozen.scope_id, scope.label"
        joins = ""
        if {"artifact_scope_assignments", "artifact_observations"} <= tables:
            selection = "SELECT COALESCE(corrected.scope_id, frozen.scope_id), COALESCE(destination.label, scope.label)"
            joins = """
                LEFT JOIN artifact_observations observation ON observation.source_kind='nmap_scan'
                    AND observation.source_ref=frozen.run_id AND observation.original_filename='scan.xml'
                LEFT JOIN artifact_scope_assignments corrected ON corrected.artifact_observation_id=observation.observation_id
                    AND NOT EXISTS (SELECT 1 FROM artifact_scope_assignments next
                        WHERE next.supersedes_assignment_id=corrected.assignment_id)
                LEFT JOIN network_scopes destination ON destination.scope_id=corrected.scope_id
            """
        groups: dict[str, set[tuple[str, str]]] = {}
        for start in range(0, len(run_ids), 500):
            batch = run_ids[start:start + 500]
            markers = ",".join("?" for _ in batch)
            for scope, label, run_id in db.execute(f"""
                {selection}, frozen.run_id FROM scan_run_scope_contexts frozen
                JOIN network_scopes scope ON scope.scope_id=frozen.scope_id
                {joins}
                WHERE frozen.run_id IN ({markers})
            """, batch):
                groups.setdefault(run_id, set()).add((scope, label))
    return {
        run_id: {"scope_id": scope, "scope_label": label}
        for run_id, group in groups.items() if len(group) == 1
        for scope, label in group
    }


def retained_nmap_import_scopes(db_path: Path, digests: list[str]) -> dict[str, dict]:
    """Resolve a hash-based view only when all active encounters agree."""
    digests = list(dict.fromkeys(digests))
    if not digests or not db_path.is_file():
        return {}
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        return import_scope_context(db, digests)


def import_scope_context(db, digests):
    """Keep a disputed original distinct from an unassigned one even after retirement."""
    active = import_scope_groups(db, digests, active_only=True)
    history = import_scope_groups(db, digests)
    result = {
        digest: {"scope_id": scope, "scope_label": label}
        for digest, group in active.items() if len(group) == 1
        for scope, label in group if scope
    }
    for digest, group in history.items():
        if len(group) > 1 or digest not in active:
            result.setdefault(digest, {})["os_scope_conflict"] = True
    return result


def import_scope_groups(db, digests: list[str], *, active_only: bool = False) -> dict:
    """Resolve all assignments in the caller's read snapshot, including ambiguity."""
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"artifact_observations", "artifact_scope_assignments", "network_scopes"} <= tables:
        return {}
    retired = """AND NOT EXISTS (
            SELECT 1 FROM evidence_retirement_events event
            WHERE event.source_family=observation.source_kind
            AND event.encounter_id=observation.observation_id AND event.sealed=1
        )""" if active_only else ""
    groups: dict[str, set[tuple[str | None, str | None]]] = {}
    for start in range(0, len(digests), 500):
        batch = digests[start:start + 500]
        markers = ",".join("?" for _ in batch)
        for digest, scope, label in db.execute(f"""
            SELECT observation.sha256, assignment.scope_id, scope.label
            FROM artifact_observations observation
            LEFT JOIN artifact_scope_assignments assignment ON assignment.artifact_observation_id=observation.observation_id
                AND NOT EXISTS (SELECT 1 FROM artifact_scope_assignments next
                    WHERE next.supersedes_assignment_id=assignment.assignment_id)
            LEFT JOIN network_scopes scope ON scope.scope_id=assignment.scope_id
            WHERE observation.source_kind='nmap_import' AND observation.sha256 IN ({markers}) {retired}
        """, batch):
            groups.setdefault(digest, set()).add((scope, label))
    return groups


def annotate_scan_scope(analysis: dict, scope: dict | None) -> dict:
    if scope:
        for host in analysis.get("hosts") or []:
            host.update(scope)
    return analysis


def retain_common_service_facts(summary: dict, other: dict) -> None:
    """One combined port cannot claim a device or fingerprint the sources dispute."""
    identity = ("hostname", "mac", "vendor", "os", "analyst_hostname")
    fingerprint = ("service", "product", "version")
    if (summary.get("mixed_identity") or other.get("mixed_identity")
            or any((summary.get(k) or None) != (other.get(k) or None) for k in identity)):
        summary["mixed_identity"] = True
        for key in (*identity, "scanner_os", "effective_os", "analyst_os_override", "os_inference_review",
                    "os_inference", "os_disagreement", "mac_provenance", "device_type"):
            if key in summary:
                summary[key] = None
        for key in ("os_group", "os_display", "os_filter"):
            if key in summary:
                summary[key] = "Unclassified"
    if (summary.get("mixed_service") or other.get("mixed_service")
            or any((summary.get(k) or None) != (other.get(k) or None) for k in fingerprint)):
        summary["mixed_service"] = True
        for key in fingerprint:
            if (summary.get(key) or None) != (other.get(key) or None):
                summary[key] = None


def matches_reviewed_observation(host: dict, identity: dict) -> bool:
    """Do not project today's approval onto a different historical observation."""
    observed = str(host.get("hostname") or "").strip().rstrip(".").casefold()
    mac = normalize_mac(host.get("mac"))
    return (not observed or observed == identity["hostname"].casefold()
            or observed in identity.get("reviewed_names", ())) and (
        not mac or not identity.get("reviewed_macs") or mac in identity["reviewed_macs"]
    )


def _apply_scoped_name(host: dict, identity: dict) -> None:
    observed = str(host.get("hostname") or "").strip()
    name = identity["hostname"]
    aliases = [*(host.get("hostname_aliases") or []), name]
    if observed and observed.rstrip(".").casefold() != name.casefold():
        host.setdefault("observed_hostname", observed)
        host["hostname_conflict"] = True
        aliases.append(observed)
    host["hostname"] = name
    host["hostname_origin"] = "analyst_scoped_review"
    host["hostname_aliases"] = list(dict.fromkeys(aliases))
    host["analyst_hostname"] = dict(identity)


def apply_analysis_host_identities(
    analysis: dict, db_path: Path, *, identities: dict[tuple[str, str], dict] | None = None,
    scan_runs: dict | None = None, import_sha256: str | None = None,
) -> dict:
    """Keep current Map labels separate from time-bound scan projections."""
    from app.scoped_hostnames import approved_scoped_names

    hosts = analysis.get("hosts") or []
    if any(host.get("scope_id") for host in hosts):
        if identities is None:
            identities = approved_scoped_names(db_path, for_scans=scan_runs is not None or import_sha256 is not None)
        for host in hosts:
            key = scoped_address(host)
            identity = identities.get(key)
            if not identity or host.get("mac_conflict") or host.get("hostname_conflict") or not matches_reviewed_observation(host, identity):
                continue
            if scan_runs is not None or import_sha256 is not None or "scan_coverages" in host:
                required = ({("nmap_import", import_sha256)} if import_sha256 is not None else
                            (scan_runs or {}).get(key, set()))
                if not required or not required.issubset(identity.get("_scan_sources", ())):
                    continue
                identity = {k: v for k, v in identity.items() if k != "_scan_sources"}
            _apply_scoped_name(host, identity)
    return analysis


def apply_topology_host_identities(nodes: dict[str, dict], db_path: Path) -> None:
    apply_analysis_host_identities({"hosts": nodes.values()}, db_path)
    for node in nodes.values():
        identity = node.get("analyst_hostname")
        if identity is None:
            continue
        if node.get("kind") == "host":
            node["label"] = identity["hostname"]
        node.setdefault("sources", []).append({
            "kind": "analyst_host_identity",
            "ip": node.get("ip"),
            "label": "Scoped hostname review",
            "url": identity["review_url"],
            "timestamp": identity["imported_at"],
            "imported_by": identity["imported_by"],
        })
