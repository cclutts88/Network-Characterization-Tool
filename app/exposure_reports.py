from __future__ import annotations

import hashlib
import ipaddress
import sqlite3
import json
from pathlib import Path
from urllib.parse import unquote

from app.evidence_retirement_sources import (
    ARKIME_SESSIONS_IMPORT, ARKIME_SUMMARY_IMPORT, DEVICE_COLLECTION,
    HOSTNAME_EVIDENCE_UPLOAD, NMAP_IMPORT, NMAP_SCAN_RUN,
)
from app.retirement_guard import RetirementGuardError, _event_receipts

from app.database import connect_database, initialize_once_per_database
from app.evidence_retirement import (
    RetiredEvidenceDependency,
    require_active_encounter,
    EvidenceRetirementError,
    require_retirement_authority_token,
    retirement_authority_token,
)


@initialize_once_per_database
def init_exposure_report_storage(db_path: Path) -> None:
    with connect_database(db_path) as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS reach_exposure_reports (
                saved_network_id TEXT PRIMARY KEY,
                target_name TEXT NOT NULL,
                target_cidr TEXT NOT NULL,
                generated_at TEXT NOT NULL,
                generated_by TEXT NOT NULL DEFAULT '',
                port_snapshot_json TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )


def exposure_port_snapshot(hunting: dict, cidr: str, scope_id: str | None = None) -> list[str]:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    if network.version != 4:
        return []
    snapshot: set[str] = set()
    for finding in hunting.get("findings") or []:
        if finding.get("evidence_kind") == "device_configuration":
            continue
        finding_scope = finding.get("scope_id")
        if scope_id and finding_scope != scope_id:
            continue
        try:
            address = ipaddress.ip_address(str(finding.get("ip") or ""))
            port = int(finding.get("port"))
        except (ValueError, TypeError):
            continue
        protocol = str(finding.get("protocol") or "").strip().lower()
        if address.version != 4 or address not in network or not protocol:
            continue
        state = str(finding.get("state") or "").strip().lower() or "unknown"
        description = f"{address}|{protocol}|{port}|{state}"
        snapshot.add(f"{description}|{finding_scope}" if finding_scope else description)
    return sorted(snapshot)


def snapshot_changes(previous: list[str], current: list[str]) -> dict:
    previous_set = set(previous)
    current_set = set(current)
    added = sorted(current_set - previous_set)
    removed = sorted(previous_set - current_set)
    return {
        "changed": bool(added or removed),
        "added_count": len(added),
        "removed_count": len(removed),
        "added": added,
        "removed": removed,
    }


def topology_sources(topology: dict, imports: dict) -> dict:
    """Index Map's actual source links by address, including aliases and conflicts.

    Only the private network cache carries these IDs. Import URLs identify bytes,
    so bind them to the observation chosen in the same verified snapshot.
    """
    result = {}
    for node in topology.get("nodes") or []:
        refs = set()
        sources = list(node.get("sources") or [])
        sources.extend({"url": item.get("source_url")} for item in node.get("mac_observations") or [])
        for source in sources:
            if source.get("kind") in {"saved_network", "mission_role_declaration"}:
                continue
            if source.get("kind") == "analyst_host_identity":
                name = node.get("analyst_hostname") or {}
                if (source.get("ip") == node.get("ip") and source.get("url")
                        and source["url"] == name.get("review_url") and name.get("decision_id")):
                    refs.add(("decision", name["decision_id"]))
                    continue
            parts = str(source.get("url") or "").split("/")
            if len(parts) < 4 or parts[:2] != ["", "api"]:
                refs.add(("", ""))
                continue
            kind, key = parts[2], unquote(parts[3])
            if kind == "imports":
                refs.add((NMAP_IMPORT, imports.get(key) or ""))
            elif kind == "scan-runs":
                refs.add((NMAP_SCAN_RUN, key))
            elif kind == "device-configs":
                refs.add((DEVICE_COLLECTION, key))
            else:
                refs.add(("", ""))
        for address in (node.get("ip"), *(node.get("addresses") or [])):
            if address and refs:
                result.setdefault(address, set()).update(refs)
    return {key: sorted(values) for key, values in result.items()}


def report_dependencies(hunting: dict, devices: list[dict], report: dict,
                        port_snapshot: list[str]) -> tuple[list[dict], bool]:
    """Freeze identities used by this report, never just IPs or content hashes."""
    topology = hunting.get("_reach_sources")
    complete = topology is not None
    # Alternative routes, exclusions, policy and NAT may depend on any device
    # evaluated, even one that did not win the final path selection.
    identities = {(DEVICE_COLLECTION, device.get("run_id") or "") for device in devices}
    runs = {
        run for group in (hunting.get("source") or {}).get("scope_summaries") or []
        for run in group.get("run_ids") or [] if run
    }
    # The port comparison can include observations that are not evaluable
    # services (for example, port zero). Never omit them from retirement.
    addresses = {row.split("|", 1)[0] for row in port_snapshot}
    addresses.update(item["ip"] for item in report["services"])
    # A scan with only closed ports can supply the only coverage for this
    # network. Its retirement must not leave a device-only baseline.
    target = report["target"]
    subnet = ipaddress.ip_network(target["cidr"])
    for host in hunting.get("hosts") or []:
        if not host.get("scan_coverages") or (target.get("scope_id") and host.get("scope_id") != target["scope_id"]):
            continue
        try:
            if ipaddress.ip_address(host["ip"]) in subnet:
                addresses.add(host["ip"])
        except (KeyError, ValueError):
            complete = False
    for source in report["sources"]:
        for path in source["results"]:
            translated = path["query"].get("effective_destination")
            if translated:
                addresses.add(translated)
    # Reach rejects ambiguous addresses anywhere in a source subnet.
    if report["services"]:
        from app.reachability import _overlapping_scope_addresses

        networks = [ipaddress.ip_network(s["cidr"], strict=False)
                    for s in report["sources"] if s.get("cidr")]
        addresses.update(ip for ip in _overlapping_scope_addresses(hunting)
                         if any(ipaddress.ip_address(ip) in net for net in networks))
    decisions = {
        (service["ip"], service["analyst_hostname"]["decision_id"])
        for service in report["services"] if (service.get("analyst_hostname") or {}).get("decision_id")
    }
    for ip in addresses:
        for family, source in (topology or {}).get(ip, []):
            if family == "decision":
                if (ip, source) not in decisions:
                    complete = False
            else:
                identities.add((family, source))
    # Scan groups may contribute coverage, host fields or warnings even when
    # the rendered path itself has no scan link.
    # An unavailable provider reports only its own state. Other warnings
    # may summarize inventory-wide query limits or failed lookups.
    lookup = report["searchsploit"]
    all_runs = bool(lookup["warnings"]) and lookup["status"] != "searchsploit_unavailable"
    for bucket in ("hosts", "findings"):
        for item in hunting.get(bucket) or []:
            if item.get("ip") not in addresses or item.get("evidence_kind") == "device_configuration":
                continue
            refs = item.get("source_refs") or []
            if not refs:
                all_runs = True
            for ref in refs:
                if ref.get("kind") in {"device_configuration", "configuration_output"}:
                    continue  # Map links above cover these.
                if ref.get("run_id") not in runs:
                    all_runs = True
                else:
                    identities.add((NMAP_SCAN_RUN, ref["run_id"]))
    if all_runs:
        identities.update((NMAP_SCAN_RUN, run) for run in runs)
    if not any(family == NMAP_SCAN_RUN for family, _ in identities):
        complete = False
    if any(not family or not key for family, key in identities):
        complete = False
    return [
        {"source_family": family, "encounter_id": key}
        for family, key in sorted(identities) if family and key
    ], complete


def matches_network(record: dict, network: dict) -> bool:
    target = record["report"].get("target") or {}
    return (
        target.get("saved_network_id") == network["saved_network_id"]
        and target.get("scope_id") == network.get("scope_id")
        and target.get("cidr") == str(ipaddress.ip_network(network["cidr"], strict=False))
    )


def require_current_target(db, target):
    """Route targets always carry the reviewed association, even when unset."""
    from app.saved_networks import get_saved_network_on_connection
    from app.saved_network_scope_associations import current_scope_association_in_transaction

    if "network_scope_association" not in target:
        return  # Standalone storage callers do not resolve a live network.
    key = target["saved_network_id"]
    network = get_saved_network_on_connection(db, key)
    association = current_scope_association_in_transaction(db, key) or {}
    if (not network or not network["active"] or network["cidr"] != target["cidr"]
            or association.get("scope_id") != target.get("scope_id")
            or association.get("association_id") != (target["network_scope_association"] or {}).get("association_id")):
        raise RetiredEvidenceDependency("Saved Network changed while checking the report")


def _binding_digest(stored, snapshot):
    # Detect loss or substitution of a source list, including a partial list.
    return hashlib.sha256(json.dumps(
        [stored.get(key) for key in ("contract", "retirement_authority", "source_dependencies", "report")] + [snapshot],
        sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()


def save_exposure_report(
    db_path: Path,
    *,
    saved_network: dict,
    generated_by: str,
    port_snapshot: list[str],
    report: dict,
    source_dependencies: list[dict] | None = None,
    authority_token: dict | None = None,
    complete: bool = False,
) -> None:
    init_exposure_report_storage(db_path)
    with connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        if authority_token is None:
            raise RetiredEvidenceDependency(
                "a saved exposure report requires an exact retirement authority token"
            )
        require_retirement_authority_token(db, authority_token)
        require_current_target(db, saved_network)
        dependencies = source_dependencies or []
        for dependency in dependencies:
            require_active_encounter(
                db,
                source_family=str(dependency["source_family"]),
                encounter_id=str(dependency["encounter_id"]),
            )
        require_supported_names(db, db_path, report, dependencies)
        stored_report = {
            "contract": "nct-reach-exposure-report-v3" if complete else "nct-reach-exposure-report-v2",
            "report": report,
            "retirement_authority": authority_token,
            "source_dependencies": dependencies,
        }
        if complete:
            stored_report["binding_digest"] = _binding_digest(stored_report, port_snapshot)
        db.execute(
            """
            INSERT INTO reach_exposure_reports (
                saved_network_id, target_name, target_cidr, generated_at,
                generated_by, port_snapshot_json, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(saved_network_id) DO UPDATE SET
                target_name = excluded.target_name,
                target_cidr = excluded.target_cidr,
                generated_at = excluded.generated_at,
                generated_by = excluded.generated_by,
                port_snapshot_json = excluded.port_snapshot_json,
                report_json = excluded.report_json
            """,
            (
                saved_network["saved_network_id"],
                saved_network.get("name") or saved_network["cidr"],
                saved_network["cidr"],
                report["generated_at"],
                generated_by,
                json.dumps(port_snapshot, separators=(",", ":")),
                json.dumps(stored_report, separators=(",", ":")),
            ),
        )
        require_retirement_authority_token(db, authority_token)
        db.commit()


def _row_to_record(row: tuple) -> dict:
    stored = json.loads(row[6])
    protected = (
        stored if isinstance(stored, dict)
        and stored.get("contract") in ("nct-reach-exposure-report-v2", "nct-reach-exposure-report-v3")
        else None
    )
    complete = bool(protected and protected["contract"] == "nct-reach-exposure-report-v3")
    snapshot = json.loads(row[5])
    valid = protected and (not complete or stored.get("binding_digest") == _binding_digest(stored, snapshot))
    return {
        "complete": complete,
        "saved_network_id": row[0],
        "target_name": row[1],
        "target_cidr": row[2],
        "generated_at": row[3],
        "generated_by": row[4],
        "port_snapshot": snapshot,
        "report": protected.get("report") if protected else stored,
        "source_dependencies": protected.get("source_dependencies") if valid else None,
        "retirement_authority": protected.get("retirement_authority") if protected else None,
    }


def _names_still_supported(db, db_path, report, dependencies):
    """Each service must still have support from its own linked observations."""
    from app.scoped_hostnames import supported_hostname_services

    db.row_factory = sqlite3.Row
    bound_runs = {item["encounter_id"] for item in dependencies if item["source_family"] == NMAP_SCAN_RUN}
    verified = {}
    for service in report.get("services") or []:
        if not isinstance(service, dict):
            return False
        name = service.get("analyst_hostname")
        if name is None:
            continue
        if not isinstance(name, dict):
            return False
        identity = (name.get("decision_id"), service.get("scope_id"), service.get("ip"), name.get("hostname"))
        if not all(isinstance(value, str) and value for value in identity):
            return False
        if (service.get("state") not in (None, "open")
                or not isinstance(service.get("protocol"), str) or type(service.get("port")) is not int
                or service.get("hostname") != identity[3]
                or (report.get("target") or {}).get("scope_id") not in (None, identity[1])):
            return False
        if identity not in verified:
            verified[identity] = supported_hostname_services(db, db_path, *identity)
        refs = service.get("source_refs")
        if not isinstance(refs, list) or not refs:
            return False
        for ref in refs:
            run = ref.get("run_id") if isinstance(ref, dict) else None
            if (not isinstance(run, str) or run not in bound_runs
                    or (run, service.get("protocol"), service.get("port")) not in verified[identity]
                    or ref.get("url") != f"/api/scan-runs/{run}/artifacts/xml"
                    or ref.get("analysis_url", f"/analysis?run={run}") != f"/analysis?run={run}"):
                return False
    return True


def require_supported_names(db, db_path, report, dependencies):
    if not _names_still_supported(db, db_path, report, dependencies):
        raise RetiredEvidenceDependency("A service no longer has a verified hostname for its source scans.")


def _active_reports(db, db_path, records):
    """Use one read snapshot and one verified history for the entire catalog."""
    current = retirement_authority_token(db)
    history = None
    for key, record in records.items():
        saved = record["retirement_authority"]
        deps = record["source_dependencies"]
        if not isinstance(record["report"], dict) or not isinstance(deps, list) or not isinstance(saved, dict):
            continue
        revision = saved.get("revision")
        if (type(revision) is not int or not 0 <= revision <= current["revision"]
                or saved.get("lineage_id") != current["lineage_id"]):
            continue
        if not all(isinstance(item, dict)
                   and item.get("source_family") in (NMAP_SCAN_RUN, DEVICE_COLLECTION, NMAP_IMPORT)
                   and isinstance(item.get("encounter_id"), str)
                   and item["encounter_id"] and item["encounter_id"].strip() == item["encounter_id"]
                   for item in deps):
            continue
        if current == saved:
            try:
                for item in deps:
                    require_active_encounter(db, source_family=item["source_family"],
                                             encounter_id=item["encounter_id"])
            except RetiredEvidenceDependency:
                continue
        else:
            if not deps or revision == current["revision"]:
                continue
            if history is None:
                try:
                    lineage, events = _event_receipts(db)
                except RetirementGuardError as exc:
                    raise EvidenceRetirementError("Cannot verify retirement history") from exc
                history = {0: "root"}
                retired = set()
                # Old reports omitted indirect identities. Only Arkime summaries
                # are known to have no contribution to those reports.
                last_indirect = last_unknown = 0
                for event in events:
                    family = event["source_family"]
                    history[event["revision"]] = event["event_digest"]
                    retired.add((family, event["encounter_id"]))
                    if family != ARKIME_SUMMARY_IMPORT:
                        last_indirect = event["revision"]
                    if family not in (NMAP_SCAN_RUN, DEVICE_COLLECTION, NMAP_IMPORT,
                                      HOSTNAME_EVIDENCE_UPLOAD, ARKIME_SESSIONS_IMPORT, ARKIME_SUMMARY_IMPORT):
                        last_unknown = event["revision"]
            if (lineage != saved["lineage_id"] or revision not in history
                    or saved.get("event_digest") != history[revision]
                    or revision < last_unknown
                    or (not record["complete"] and revision < last_indirect)
                    or any((item["source_family"], item["encounter_id"]) in retired for item in deps)):
                continue
        # Conflicting observations can arrive without any retirement event.
        try:
            if not _names_still_supported(db, db_path, record["report"], deps):
                continue
        except (OSError, sqlite3.Error, KeyError, TypeError, ValueError):
            continue
        yield key, record


def get_exposure_report(
    db_path: Path, saved_network_id: str, *, active_only: bool = False,
) -> dict | None:
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        row = db.execute(
            """
            SELECT saved_network_id, target_name, target_cidr, generated_at,
                   generated_by, port_snapshot_json, report_json,
                   NULL
            FROM reach_exposure_reports
            WHERE saved_network_id = ?
            """,
            (saved_network_id,),
        ).fetchone()
        record = _row_to_record(row) if row else None
        if active_only and record is not None:
            return dict(_active_reports(db, db_path, {saved_network_id: record})).get(saved_network_id)
    return record


def _all_exposure_reports(
    db_path: Path, *, active_only: bool = False,
) -> dict[str, dict]:
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        rows = db.execute(
            """
            SELECT saved_network_id, target_name, target_cidr, generated_at,
                   generated_by, port_snapshot_json, report_json,
                   NULL
            FROM reach_exposure_reports
            """
        ).fetchall()
        records = {row[0]: _row_to_record(row) for row in rows}
        if active_only:
            records = dict(_active_reports(db, db_path, records))
    return records


def exposure_report_status(record: dict, current_snapshot: list[str]) -> dict:
    changes = snapshot_changes(record["port_snapshot"], current_snapshot)
    return {
        "has_report": True,
        "freshness": "out_of_date" if changes["changed"] else "current",
        "generated_at": record["generated_at"],
        "generated_by": record["generated_by"],
        "service_count": int(record["report"].get("service_count") or 0),
        "source_count": int(record["report"].get("source_count") or 0),
        "evaluated_path_count": int(record["report"].get("evaluated_path_count") or 0),
        "changes": changes,
    }


def list_exposure_report_summaries(
    db_path: Path,
    saved_networks: list[dict],
    hunting: dict,
    *,
    active_only: bool = False,
    checked_reports: list | None = None,
) -> list[dict]:
    summaries: list[dict] = []
    retained_reports = _all_exposure_reports(db_path, active_only=active_only)
    for network in saved_networks:
        saved_network_id = str(network.get("saved_network_id") or "")
        base = {
            "saved_network_id": saved_network_id,
            "name": network.get("name") or network.get("cidr"),
            "cidr": network.get("cidr"),
            "has_report": False,
            "freshness": "not_generated",
            "generated_at": None,
            "generated_by": "",
            "service_count": 0,
            "source_count": 0,
            "evaluated_path_count": 0,
            "changes": {
                "changed": False,
                "added_count": 0,
                "removed_count": 0,
                "added": [],
                "removed": [],
            },
        }
        record = retained_reports.get(saved_network_id)
        if record and (not active_only or matches_network(record, network)):
            current = exposure_port_snapshot(hunting, str(network.get("cidr") or ""), network.get("scope_id"))
            base.update(exposure_report_status(record, current))
            if checked_reports is not None:
                checked_reports.append(record)
        summaries.append(base)
    return summaries
