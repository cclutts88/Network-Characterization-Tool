"""Read-only protocol timing for passive comparisons of assigned NCT aggregates."""

from decimal import Decimal, InvalidOperation
from functools import lru_cache
import hashlib
import io
import ipaddress
import re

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
    run = source["source_ref"]
    if not re.fullmatch("[0-9a-f]{32}", run):
        return None
    rows = db.execute("""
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
    if len(rows) != 3 or len(files) != 3:
        return None
    parent = files["scan.xml"]
    # A phase must share both the run's frozen context and the active assignment.
    if (parent["observation_id"] != source["observation_id"] or parent["scope_id"] != scope_id
            or any(r["run_id"] != run or r["scope_id"] != parent["scope_id"]
                   or r["status"] != "completed" or r["size_bytes"] <= 0 for r in rows)):
        return None
    budget["remaining"] -= sum(r["size_bytes"] for r in rows)
    if budget["remaining"] < 0:
        return None
    original = verified_xml_bytes(db_path, parent)
    roots = {}
    for protocol in PROTOCOLS:
        row = files[protocol + "-scan.xml"]
        root = ET.fromstring(verified_xml_bytes(db_path, row))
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
    return {p: _phase_index(root) for p, root in roots.items()}, files


def _phase_index(root):
    """Index one verified phase once. A second host with the same IP is ambiguous."""
    hosts = {}
    for host in root.findall("host"):
        addresses = {str(ipaddress.ip_address(a.get("addr", "")))
                     for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")}
        for address in addresses:
            hosts[address] = None if address in hosts else host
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
