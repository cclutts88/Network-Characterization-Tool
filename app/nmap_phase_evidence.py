"""Read-only protocol coverage and timing from original NCT scan phases."""

from decimal import Decimal, InvalidOperation
from functools import lru_cache
import hashlib
import io
import ipaddress
import re
import sqlite3
from pathlib import Path

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from app.nmap_evidence import (
    _host_facts, _time_window, nmap_xml_coverage, verified_xml_bytes,
)
from app.nmap_merge import write_merged_xml


# Bound the entire lookup, including older records with unknown chronology.
MAX_PHASE_BYTES = 64 * 1024 * 1024
MAX_PHASE_RUNS = 32
PROTOCOLS = ("tcp", "udp")


def _components(db, db_path, scope_id, source, budget):
    result = _verified_phases(db, db_path, source["source_ref"], PROTOCOLS, budget, source, scope_id)
    if not result:
        return None
    roots, files = result
    return {p: _phase_index(root) for p, root in roots.items()}, files


def _verified_phases(db, db_path, run, protocols, budget, source=None, scope_id=None, *, data_dir=None, manifest=None):
    """Require one registered set from this run and reproduce the saved merge exactly."""
    if not re.fullmatch("[0-9a-f]{32}", run):
        return None
    cursor = db.cursor()
    cursor.row_factory = sqlite3.Row
    rows = cursor.execute("""
        SELECT o.observation_id, o.original_filename, o.sha256, a.size_bytes,
               a.canonical_path, c.scope_id, c.run_id, r.status
        FROM artifact_observations o
        JOIN artifact_registry a ON a.sha256=o.sha256
        LEFT JOIN artifact_observation_scope_contexts c ON c.observation_id=o.observation_id
        LEFT JOIN scan_runs r ON r.run_id=o.source_ref
        WHERE o.source_kind='nmap_scan' AND o.source_ref=?
          AND o.original_filename IN ('scan.xml','tcp-scan.xml','udp-scan.xml')
        LIMIT 4
    """, (run,)).fetchall()
    files = {r["original_filename"]: r for r in rows}
    required = {"scan.xml", *(p + "-scan.xml" for p in protocols)}
    if len(rows) != len(files) or not required.issubset(files):
        return None
    parent = files["scan.xml"]
    if source and (parent["observation_id"] != source["observation_id"]
                   or parent["scope_id"] != scope_id or parent["run_id"] != run):
        return None
    if (parent["run_id"] not in (None, run)
            or any(r["run_id"] != parent["run_id"] or r["scope_id"] != parent["scope_id"]
                   or r["status"] != "completed" or r["size_bytes"] <= 0 for r in rows)):
        return None
    budget["remaining"] -= sum(r["size_bytes"] for r in rows)
    if budget["remaining"] < 0:
        return None

    def read(row):
        content = verified_xml_bytes(db_path, row)
        if data_dir is not None:
            # The download and registered copy must describe the same evidence.
            folder = Path(data_dir) / "scan-runs" / run
            local = folder / row["original_filename"]
            if folder.is_symlink() or local.is_symlink() or not local.is_file():
                raise ValueError("Unavailable phase evidence")
            with local.open("rb") as stream:
                if stream.read(len(content) + 1) != content:
                    raise ValueError("Run-local evidence differs from the registered copy")
        return content

    if manifest:
        registry = manifest.get("artifact_registry") or {}
        for item in registry.get("files") or []:
            name = item.get("filename")
            if name in required and item.get("sha256") and item["sha256"] != files[name]["sha256"]:
                return None
    original = read(parent)
    roots = {}
    for protocol in protocols:
        row = files[protocol + "-scan.xml"]
        root = ET.fromstring(read(row))
        if (root.tag != "nmaprun" or root.get("nct_source") is not None
                or root.get("nct_phase_count") is not None
                or [s.get("protocol") for s in root.findall("scaninfo")] != [protocol]
                or any(p.get("protocol") != protocol for p in root.iterfind("./host/ports/port"))
                or len(root.findall("./runstats/finished")) != 1
                or root.find("./runstats/finished").get("exit") != "success"):
            return None
        roots[protocol] = root
    # Reject substituted or unrelated phases even if the filenames match.
    rebuilt = io.BytesIO()
    write_merged_xml(list(roots.values()), rebuilt)
    if rebuilt.getvalue() != original:
        return None
    return roots, files


def _protocols(coverage):
    return {p for key in ("requested_protocols", "protocols", "actual_protocols")
            if isinstance(coverage.get(key), list)
            for p in coverage[key] if p in ("TCP", "UDP")}


def _registered_protocols(manifest):
    registry = manifest.get("artifact_registry")
    records = registry.get("files") if isinstance(registry, dict) else None
    if not isinstance(records, list):
        return set()
    return {p.upper() for p in PROTOCOLS for item in records
            if isinstance(item, dict) and item.get("filename") == p + "-scan.xml"}


def phase_review_needed(manifest):
    """History catalogs can flag unchecked phase runs without opening files."""
    coverage = manifest.get("coverage", {})
    return manifest.get("status") == "completed" and bool(
        manifest.get("execution_phases") or _registered_protocols(manifest) or not isinstance(coverage, dict)
        or "actual_protocols" in coverage or "requested_protocols" in coverage
        or len(_protocols(coverage)) > 1
        or (coverage.get("protocols") and not _protocols(coverage))
    )


def reviewed_scan(db, db_path, manifest, budget, receipt=None, *, data_dir=None, analysis=None):
    """Project phase evidence onto a copy. Never amend the run or child result."""
    # A damaged summary may name only TCP while the saved child also claims UDP.
    child = (analysis or {}).get("coverage") or {}
    observed = _protocols(child)
    observed.update(str(item.get("protocol", "")).upper() for item in child.get("scan_types") or []
                    if str(item.get("protocol", "")).lower() in PROTOCOLS)
    # A legacy manifest can omit the original phase inventory entirely.
    composition = child.get("source_composition") or {}
    native = (composition.get("kind", "native_or_unmarked") == "native_or_unmarked"
              and composition.get("provenance_valid", True))
    if native and len(observed) < 2 and not phase_review_needed(manifest):
        return manifest
    coverage = dict(manifest["coverage"]) if isinstance(manifest.get("coverage"), dict) else {}
    for field in ("unverified_protocols", "failed_protocols", "incomplete_protocols"):
        coverage.pop(field, None)
    phases = manifest.get("execution_phases")
    phases = phases if isinstance(phases, list) else []
    planned = [p for p in phases if isinstance(p, dict) and p.get("protocol") in ("TCP", "UDP")]
    requested = sorted(observed | _protocols(coverage) | _registered_protocols(manifest) | {p["protocol"] for p in planned})
    completed = [p["protocol"] for p in planned if p.get("status") == "completed"]
    failed = {p["protocol"] for p in planned
              if p.get("status") in ("failed", "cancelled", "interrupted", "timed_out", "timeout")}
    counts = coverage.pop("host_timeouts", {})
    timeouts = {k: v for k, v in counts.items() if k in ("TCP", "UDP") and type(v) is int and v > 0
                } if isinstance(counts, dict) else {}
    sources = {}
    result = None
    budget["runs"] -= 1
    if (budget["runs"] >= 0 and completed and counts == timeouts and len(planned) == len(phases)
            and len({p["protocol"] for p in planned}) == len(planned)
            and all(p.get("xml_filename") == p["protocol"].lower() + "-scan.xml" for p in planned)):
        try:
            result = _verified_phases(db, db_path, manifest["run_id"],
                                      [p.lower() for p in completed], budget,
                                      data_dir=data_dir, manifest=manifest)
        except (OSError, ValueError, TypeError, AttributeError, ET.ParseError, DefusedXmlException,
                RecursionError, sqlite3.OperationalError):
            # A missing legacy registry, damaged file or unsafe XML cannot prove coverage.
            pass
    gaps = {}
    if result and (not receipt or result[1]["scan.xml"]["observation_id"] == receipt["observation_id"]):
        roots, files = result
        for protocol, root in roots.items():
            name = protocol.upper()
            row = files[protocol + "-scan.xml"]
            sources[name] = {k: row[k] for k in ("observation_id", "sha256", "original_filename")}
            if analysis and len(roots) > 1:
                try:
                    hosts = _phase_hosts(root)
                except ValueError:
                    hosts = {}  # An invalid address cannot prove host coverage.
                for item in analysis.get("hosts") or []:
                    address = item.get("ip")
                    host = hosts.get(address)
                    if address and (host is None or len(host.findall("status")) != 1
                                    or host.find("status").get("state") != "up"):
                        gaps.setdefault(address, []).append(name)
            count = sum(host.get("timedout", "").lower() in {"true", "1"} for host in root.iterfind("host"))
            if count:
                timeouts[name] = count
    unknown = sorted(set(requested or ("TCP", "UDP")) - sources.keys() - timeouts.keys() - failed)
    verified = sorted(sources.keys() - timeouts.keys() - failed)
    coverage.update(phase_sources=sources, requested_protocols=requested,
                    protocols=verified, actual_protocols=verified)
    notes = [manifest["execution_note"] if isinstance(manifest.get("execution_note"), str) else ""]
    if timeouts:
        coverage["host_timeouts"] = timeouts
        for name, count in timeouts.items():
            note = f"{name} timed out on {count} host{'s' if count != 1 else ''}."
            if note not in notes[0]:
                notes.append(note)
    if failed:
        coverage["failed_protocols"] = sorted(failed)
        notes.append(f"{' and '.join(sorted(failed))} did not finish.")
    if unknown:
        coverage["unverified_protocols"] = unknown
        notes.append(f"{' and '.join(unknown)} coverage unverified. Original phases could not be verified.")
    view = dict(manifest, coverage=coverage, execution_phases=planned)
    if gaps:
        view["phase_host_gaps"] = gaps
    if timeouts or failed or unknown or manifest.get("partial_results") or coverage.get("partial_results"):
        coverage["partial_results"] = view["partial_results"] = True
        if "Missing results are unknown." not in notes[0]:
            notes.append("Missing results are unknown.")
        view["execution_note"] = " ".join(filter(None, notes))
    return view


def review_scan_group(db, db_path, manifests, receipts=None, *, data_dir=None, analyses=None):
    budget = {"runs": MAX_PHASE_RUNS, "remaining": MAX_PHASE_BYTES}
    return [reviewed_scan(db, db_path, item, budget, receipts[i] if receipts else None,
                          data_dir=data_dir, analysis=analyses[i] if analyses else None)
            for i, item in enumerate(manifests)]


def _phase_hosts(root):
    """Index one verified phase once. A second host with the same IP is ambiguous."""
    hosts = {}
    for host in root.findall("host"):
        addresses = {str(ipaddress.ip_address(a.get("addr", "")))
                     for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")}
        for address in addresses:
            hosts[address] = None if address in hosts else host
    return hosts


def _phase_index(root):
    hosts = _phase_hosts(root)
    start, end = _time_window(root.get("start"), root.find("./runstats/finished").get("time"))
    return hosts, nmap_xml_coverage(root), start, end


def _host_candidate(index, address, protocol, record, row):
    hosts, coverage, start, end = index
    host = hosts.get(address)
    if host is None or not (start["valid"] and end["valid"]):
        return None
    ports = host.findall("./ports/port")
    if (len(host.findall("status")) != 1 or len(host.findall("ports")) > 1
            or any(len(p.findall("state")) != 1 for p in ports)
            or len({int(p.get("portid", "")) for p in ports}) != len(ports)):
        return None
    facts = _host_facts(host, "./host", coverage, start, end)
    receipt = facts["port_coverage"]
    window = receipt["collection_interval"]
    if not window["eligible"] or not receipt["protocols"][protocol]["explicit_observation_eligible"]:
        return None
    original = record["source"]
    phase = dict(original, observation_id=row["observation_id"], sha256=row["sha256"],
                 original_filename=row["original_filename"], label=protocol.upper() + " scan phase",
                 source_url=f'/api/scan-runs/{original["source_ref"]}/artifacts/{protocol}_xml',
                 parent_observation_id=original["observation_id"])
    timing = {k: window[k] for k in ("start", "end")}
    return {"record": dict(record, source=phase, endpoint_facts=facts,
                           collection_window=timing, presence=facts["presence"]),
            "interval": tuple(Decimal(timing[k]["raw"]) for k in ("start", "end"))}


def shared_phase_reader(db, db_path, scope_id):
    """Verify each shared run once per scoped read, never across snapshots."""
    budget = {"remaining": MAX_PHASE_BYTES}

    @lru_cache(maxsize=MAX_PHASE_RUNS)
    def read(run, observation_id):
        source = {"source_ref": run, "observation_id": observation_id}
        try:
            result = _components(db, db_path, scope_id, source, budget)
        except (ValueError, OSError, InvalidOperation, ET.ParseError, DefusedXmlException, RecursionError):
            return None
        if budget["remaining"] < 0:
            raise OverflowError("Phase evidence exceeds the review limit. Narrow the IP filter.")
        return result

    return read


def passive_phase_candidates(db, db_path, scope_id, address, candidates, revision, phase_reader=None):
    """Substitute timing per protocol only. Never add a competing assessment."""
    # A verified reconstruction must reproduce the merge marker and phase
    # count, so no display message or filename alone can establish a merge.
    merged = [(index, item["record"]) for index, item in enumerate(candidates)
              if item["interval"] is None
              and item["record"]["source"]["source_kind"] == "nmap_scan"
              and item["record"]["source"]["original_filename"] == "scan.xml"]
    if not merged or len(merged) > MAX_PHASE_RUNS:
        return {}, revision
    if db.execute("""SELECT COUNT(*) FROM sqlite_master WHERE type='table'
                     AND name IN ('artifact_observation_scope_contexts','scan_runs')""").fetchone()[0] != 2:
        return {}, revision
    budget = {"remaining": MAX_PHASE_BYTES}
    replacements = {p: {} for p in PROTOCOLS}
    digest = hashlib.sha256(revision.encode())
    for index, record in merged:
        try:
            source = record["source"]
            result = (phase_reader(source["source_ref"], source["observation_id"])
                      if phase_reader else _components(db, db_path, scope_id, source, budget))
            if not result:
                continue
            indexes, files = result
            for protocol in PROTOCOLS:
                phase = _host_candidate(indexes[protocol], address, protocol, record,
                                        files[protocol + "-scan.xml"])
                if phase:
                    replacements[protocol][index] = phase
                    digest.update(record["assessment"]["assessment_id"].encode())
                    digest.update(protocol.encode())
                    digest.update(phase["record"]["source"]["sha256"].encode())
        except (ValueError, OSError, InvalidOperation, ET.ParseError, DefusedXmlException, RecursionError):
            # An unverifiable source keeps its original unknown interval.
            continue
    return {p: [changes.get(i, item) for i, item in enumerate(candidates)]
            for p, changes in replacements.items() if changes}, digest.hexdigest()
