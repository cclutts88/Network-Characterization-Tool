from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from collections import Counter, defaultdict
from typing import Iterable

from app.evidence_time import time_key
from app.ip_sort import ip_sort_key


MAX_COMPARISON_HOST_DETAILS = 2_000
MAX_COMPARISON_PORT_DETAILS = 10_000


class ComparisonLimitExceeded(ValueError):
    """A comparison would exceed the reviewed interactive response bounds."""


TERMINAL_STATES = {
    "completed",
    "completed_without_nmap",
    "failed",
    "cancelled",
    "timed_out",
}

_CHUNK_NAME_RE = re.compile(
    r"(?:[ _])Chunk(?:[ _])\d+(?:[ _])of(?:[ _])\d+",
    re.IGNORECASE,
)


def _entries(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if str(item).strip()]


def _ipv4_networks(entries: Iterable[str]) -> list[ipaddress.IPv4Network]:
    result: list[ipaddress.IPv4Network] = []
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if network.version == 4:
            result.append(network)
    return list(ipaddress.collapse_addresses(result))


def _subtract_networks(
    targets: Iterable[ipaddress.IPv4Network],
    exclusions: Iterable[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    remaining = list(ipaddress.collapse_addresses(targets))
    for exclusion in ipaddress.collapse_addresses(exclusions):
        updated: list[ipaddress.IPv4Network] = []
        for target in remaining:
            if not target.overlaps(exclusion):
                updated.append(target)
            elif target.subnet_of(exclusion):
                continue
            elif exclusion.subnet_of(target):
                updated.extend(target.address_exclude(exclusion))
        remaining = list(ipaddress.collapse_addresses(updated))
    return remaining


def run_group_key(manifest: dict) -> str:
    batch_id = str(manifest.get("schedule_batch_id") or "").strip()
    if batch_id:
        return f"schedule-batch:{batch_id}"
    return f"run:{manifest.get('run_id', '')}"


def group_run_manifests(manifests: Iterable[dict]) -> list[list[dict]]:
    groups: defaultdict[str, list[dict]] = defaultdict(list)
    for manifest in manifests:
        if manifest.get("run_id"):
            groups[run_group_key(manifest)].append(manifest)
    return [
        sorted(group, key=lambda item: (item.get("chunk_number") or 0, time_key(item.get("created_at"))))
        for group in groups.values()
    ]


def effective_scope(manifests: Iterable[dict]) -> dict:
    target_entries: list[str] = []
    exclusion_entries: list[str] = []
    for manifest in manifests:
        coverage = manifest["coverage"] if isinstance(manifest.get("coverage"), dict) else {}
        target_entries.extend(_entries(coverage.get("targets") or manifest.get("targets")))
        exclusion_entries.extend(_entries(coverage.get("no_strike") or manifest.get("no_strike")))
    targets = _ipv4_networks(target_entries)
    exclusions = _ipv4_networks(exclusion_entries)
    effective = _subtract_networks(targets, exclusions)
    collapsed = [str(network) for network in effective]
    payload = json.dumps(collapsed, separators=(",", ":"), sort_keys=True)
    return {
        "fingerprint": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "targets": collapsed,
        "address_count": sum(network.num_addresses for network in effective),
        "excluded_address_count": (
            sum(network.num_addresses for network in targets)
            - sum(network.num_addresses for network in effective)
        ),
    }


def _timestamp(manifests: Iterable[dict]) -> str:
    return max((time_key(m.get("completed_at") or m.get("created_at")) for m in manifests), default="")


def _group_date(manifests: list[dict], field: str, bound) -> str:
    values = [m[field] for m in manifests if m.get(field)]
    return bound((v for v in values if time_key(v)), key=time_key, default=values[0] if values else "")


def describe_run_group(manifests: list[dict]) -> dict:
    first = manifests[0]
    display_name = str(first.get("display_name") or first.get("name") or "Scan")
    display_name = _CHUNK_NAME_RE.sub("", display_name)
    saved_networks: list[dict] = []
    seen_networks: set[str] = set()
    manual_targets: list[str] = []
    for manifest in manifests:
        values = manifest.get("saved_networks") or (
            manifest.get("target_selection") or {}
        ).get("saved_networks") or []
        for value in values:
            if not isinstance(value, dict):
                continue
            key = str(
                value.get("saved_network_id")
                or value.get("name")
                or value.get("cidr")
                or ""
            ).casefold()
            if not key or key in seen_networks:
                continue
            seen_networks.add(key)
            saved_networks.append(value)
        for value in manifest.get("manual_targets") or (
            manifest.get("target_selection") or {}
        ).get("manual_targets") or []:
            value = str(value).strip()
            if value and value not in manual_targets:
                manual_targets.append(value)
    return {
        "group_id": run_group_key(first),
        "run_ids": [item["run_id"] for item in manifests],
        "name": first.get("name") or first.get("campaign"),
        "display_name": display_name,
        "scheduled": bool(first.get("scheduled") or first.get("schedule_id")),
        "schedule_id": first.get("schedule_id"),
        "schedule_batch_id": first.get("schedule_batch_id"),
        "saved_networks": saved_networks,
        "manual_targets": manual_targets,
        "created_at": _group_date(manifests, "created_at", min),
        "completed_at": _group_date(manifests, "completed_at", max),
        "chunk_count": len(manifests),
        "scope": effective_scope(manifests),
    }


def group_is_finished(manifests: list[dict]) -> bool:
    return bool(manifests) and all(item.get("status") in TERMINAL_STATES for item in manifests)


def group_is_comparable(manifests: list[dict]) -> bool:
    return bool(manifests) and all(
        item.get("status") == "completed"
        and item.get("_comparison_xml_available", True)
        for item in manifests
    )


def select_same_scope_baseline(current_run_id: str, manifests: list[dict]) -> dict:
    groups = group_run_manifests(manifests)
    current_group = next(
        (group for group in groups if any(item.get("run_id") == current_run_id for item in group)),
        None,
    )
    if current_group is None:
        raise KeyError("Scan run not found")
    current = describe_run_group(current_group)
    if not group_is_finished(current_group):
        return {"status": "current_running", "current": current, "baseline": None}
    if not group_is_comparable(current_group):
        return {"status": "current_incomplete", "current": current, "baseline": None}

    current_fingerprint = current["scope"]["fingerprint"]
    current_time = _timestamp(current_group)
    candidates = []
    for group in groups:
        if group is current_group or not group_is_comparable(group):
            continue
        group_time = _timestamp(group)
        if not group_time or group_time >= current_time:
            continue
        description = describe_run_group(group)
        if description["scope"]["fingerprint"] == current_fingerprint:
            candidates.append((group_time, group, description))
    if not candidates:
        return {"status": "no_baseline", "current": current, "baseline": None}
    _, baseline_group, baseline = max(candidates, key=lambda item: item[0])
    return {
        "status": "baseline_found",
        "current": current,
        "baseline": baseline,
        "current_manifests": current_group,
        "baseline_manifests": baseline_group,
    }


def _apply_phase_limits(coverage: dict, manifests: list[dict]) -> None:
    # A successful phase exit does not prove all hosts finished. Treat the
    # affected protocol conservatively across all chunks, keeping observations.
    incomplete = {
        protocol for manifest in manifests
        for protocol in (manifest.get("coverage") or {}).get("host_timeouts", {})
    }
    for field in ("unverified_protocols", "failed_protocols"):
        limited = {p for m in manifests for p in (m.get("coverage") or {}).get(field, [])}
        if limited:
            coverage[field] = sorted(limited)
            incomplete.update(limited)
    if incomplete:
        for key in ("protocols", "actual_protocols"):
            if key in coverage:
                coverage[key] = [p for p in coverage[key] if p not in incomplete]
        coverage["partial_results"] = True
        coverage["incomplete_protocols"] = sorted(incomplete)


def _phase_limit_reason(coverage, protocol):
    if protocol in coverage.get("unverified_protocols", []):
        return f"{protocol} coverage is unverified because original phases could not be verified"
    if protocol in coverage.get("failed_protocols", []):
        return f"{protocol} coverage is incomplete because the phase did not finish"
    return f"{protocol} coverage is incomplete due to a host timeout"


def representative_coverage(manifests: list[dict]) -> dict:
    coverage = dict((manifests[0].get("coverage") or {}) if manifests else {})
    _apply_phase_limits(coverage, manifests)
    coverage["profile_id"] = manifests[0].get("profile_id") if manifests else None
    coverage["profile_version"] = manifests[0].get("profile_version") if manifests else None
    coverage["interface"] = manifests[0].get("interface") if manifests else None
    if manifests:
        scope = effective_scope(manifests)
        coverage["effective_targets"] = scope["targets"]
        coverage["effective_address_count"] = scope["address_count"]
        coverage["excluded_address_count"] = scope["excluded_address_count"]
    return coverage


def _protocol_port_coverage(coverage: dict, protocol: str) -> object:
    scan_services = sorted({
        str(item.get("services") or "")
        for item in coverage.get("scan_types", []) or []
        if str(item.get("protocol") or "").upper() == protocol and item.get("services") is not None
    })
    if scan_services:
        return scan_services
    prefix = protocol.lower()
    scope = coverage.get(f"{prefix}_scope")
    ports = coverage.get(f"{prefix}_ports")
    return {"scope": scope, "ports": ports} if scope is not None or ports is not None else None


def coverage_warnings(before: dict, after: dict, comparison: dict | None = None) -> list[str]:
    labels = {
        "effective_targets": "Effective targets differ",
        "target_arguments": "Scan targets differ",
        "protocols": "Protocols differ",
        "service_detection": "Service/version detection differs",
        "os_detection": "OS detection differs",
        "discovery_mode": "Host discovery method differs",
        "traceroute": "Traceroute collection differs",
        "timing": "Nmap timing differs",
        "dns_resolution_disabled": "DNS resolution behavior differs",
        "profile_id": "Saved profile differs",
        "profile_version": "Profile version differs",
        "interface": "Analyzer interface differs",
    }
    warnings = []
    if (comparison or {}).get("findings_not_assessed"):
        warnings.append("Some findings lack matching port coverage in the other scan.")
    if (comparison or {}).get("hosts_not_assessed"):
        warnings.append("Some addresses were confirmed in only one scan. Check Hosts not assessed.")
    for side, coverage in (("Earlier", before), ("Later", after)):
        for protocol in coverage.get("incomplete_protocols", []):
            warnings.append(f"{side} {_phase_limit_reason(coverage, protocol)}")
    for field, label in labels.items():
        old = before.get(field)
        new = after.get(field)
        if field == "protocols":
            old = sorted(old or [])
            new = sorted(new or [])
        if old != new:
            warnings.append(f"{label}: {old!r} -> {new!r}")
    for protocol in ("TCP", "UDP"):
        old = _protocol_port_coverage(before, protocol)
        new = _protocol_port_coverage(after, protocol)
        if old != new and (old is not None or new is not None):
            prefix = protocol.lower()
            label = (
                f"{protocol} port scope differs"
                if before.get(f"{prefix}_scope") is not None
                or after.get(f"{prefix}_scope") is not None
                else f"{protocol} port coverage differs"
            )
            warnings.append(f"{label}: {old!r} -> {new!r}")
    return warnings


def merge_scan_group(analyses: Iterable[dict], manifests: list[dict]) -> dict:
    """Overlay run warnings on the view without editing a reused child result."""
    merged = merge_analyses(analyses)
    notes = [
        str(m.get("execution_note") or "A scan phase did not complete.")
        for m in manifests if m.get("partial_results")
    ]
    # Carry missing phase hosts separately from observed ports. A merged
    # host can have been up for only one of the selected protocols.
    gaps = {}
    for manifest in manifests:
        for ip, protocols in manifest.get("phase_host_gaps", {}).items():
            gaps.setdefault(ip, []).extend(protocols)
    if gaps:
        merged = {**merged, "phase_host_gaps": gaps}
    if not notes:
        return merged
    coverage = {**(merged.get("coverage") or {}), "partial_results": True}
    _apply_phase_limits(coverage, manifests)
    warnings = list(dict.fromkeys([
        *(merged.get("warnings") or []),
        *[f"Partial scan evidence: {note}" for note in notes],
    ]))
    return {**merged, "warnings": warnings, "coverage": coverage}


def merge_analyses(analyses: Iterable[dict]) -> dict:
    analysis_list = list(analyses)
    if not analysis_list:
        return {
            "hosts": [], "host_count": 0, "up_count": 0, "mac_count": 0,
            "peer_groups": [], "os_groups": [], "rare_ports": [],
        }
    if len(analysis_list) == 1:
        return analysis_list[0]

    hosts: dict[str, dict] = {}
    for analysis in analysis_list:
        for host in analysis.get("hosts", []) or []:
            key = canonical_host_key(host)
            if key:
                if key not in hosts:
                    hosts[key] = dict(host)
                    continue
                merged = hosts[key]
                for field in ("ports", "observed_ports"):
                    values = {_port_key(item): item for item in merged.get(field, []) or []}
                    values.update({_port_key(item): item for item in host.get(field, []) or []})
                    merged[field] = [values[item] for item in sorted(values)]
                coverage_values = list(merged.get("scan_coverages") or [])
                coverage_keys = {
                    json.dumps(item, sort_keys=True, default=str)
                    for item in coverage_values
                }
                for coverage in host.get("scan_coverages") or []:
                    coverage_key = json.dumps(coverage, sort_keys=True, default=str)
                    if coverage_key not in coverage_keys:
                        coverage_values.append(coverage)
                        coverage_keys.add(coverage_key)
                merged["scan_coverages"] = coverage_values
                for field, value in host.items():
                    if field not in {"ports", "observed_ports", "scan_coverages"} and value not in (None, "", [], {}):
                        merged[field] = value
    values = sorted(hosts.values(), key=lambda item: ip_sort_key(item.get("ip") or item.get("hostname")))
    summary = _summarize_hosts(values)
    first, last = analysis_list[0], analysis_list[-1]
    return {
        **first,
        "started": first.get("started") or "",
        "finished": last.get("finished") or "",
        "reported_total": sum(int(item.get("reported_total") or 0) for item in analysis_list),
        "reported_up_count": sum(
            int(item.get("reported_up_count", item.get("up_count", 0)) or 0)
            for item in analysis_list
        ),
        "assumed_up_count": sum(
            int(item.get("assumed_up_count") or 0) for item in analysis_list
        ),
        "coverage": _merge_xml_coverage(analysis_list),
        "warnings": list(dict.fromkeys(
            warning
            for item in analysis_list
            for warning in (item.get("warnings") or [])
        )),
        "hosts": values,
        **summary,
    }


def _merge_xml_coverage(analyses: list[dict]) -> dict:
    coverages = [item.get("coverage") or {} for item in analyses]
    merged = dict(coverages[0]) if coverages else {}
    merged["protocols"] = sorted({
        str(protocol)
        for coverage in coverages
        for protocol in (coverage.get("protocols") or [])
        if protocol
    })
    scan_types = []
    seen_scan_types = set()
    for coverage in coverages:
        for scan_type in coverage.get("scan_types", []) or []:
            key = (
                scan_type.get("type"), scan_type.get("protocol"),
                scan_type.get("services"), scan_type.get("service_count"),
            )
            if key not in seen_scan_types:
                scan_types.append(scan_type)
                seen_scan_types.add(key)
    merged["scan_types"] = scan_types
    merged["target_arguments"] = sorted({
        str(target)
        for coverage in coverages
        for target in (coverage.get("target_arguments") or [])
        if target
    })
    commands = list(dict.fromkeys(
        str(coverage.get("command"))
        for coverage in coverages
        if coverage.get("command")
    ))
    merged["command"] = "\n".join(commands)
    for field in ("dns_resolution_disabled", "traceroute"):
        values = [coverage.get(field) for coverage in coverages]
        merged[field] = all(values) if values else False
    timings = {coverage.get("timing") for coverage in coverages}
    merged["timing"] = timings.pop() if len(timings) == 1 else "mixed"
    return merged


def _summarize_hosts(hosts: list[dict]) -> dict:
    up_hosts = [host for host in hosts if host.get("state") == "up"]
    peer_groups: defaultdict[str, list[str]] = defaultdict(list)
    grouped_hosts: defaultdict[str, list[dict]] = defaultdict(list)
    port_frequency: Counter[tuple[str, int]] = Counter()
    for host in hosts:
        open_ports = host.get("ports", []) or []
        signature = ",".join(
            f"{port.get('port')}/{port.get('protocol')}"
            for port in sorted(open_ports, key=_port_key)
        ) or "no-open-ports"
        if host.get("ip"):
            peer_groups[signature].append(host["ip"])
        if host.get("state") == "up":
            grouped_hosts[str(host.get("os_group") or "Unclassified")].append(host)
            port_frequency.update({_port_key(port) for port in open_ports})

    os_groups = []
    for group_name, members in sorted(grouped_hosts.items()):
        port_members: defaultdict[tuple[str, int], list[dict]] = defaultdict(list)
        port_examples: dict[tuple[str, int], dict] = {}
        for host in members:
            for port in host.get("ports", []) or []:
                key = _port_key(port)
                port_examples.setdefault(key, port)
                if host not in port_members[key]:
                    port_members[key].append(host)
        outlier_limit = max(1, math.ceil(len(members) * 0.20))
        outlier_keys = {
            key for key, affected in port_members.items()
            if len(members) >= 2 and len(affected) <= outlier_limit
        }
        for host in members:
            for port in host.get("ports", []) or []:
                key = _port_key(port)
                port["outlier"] = key in outlier_keys
                port["group_host_count"] = len(members)
                port["group_port_host_count"] = len(port_members[key])
        os_groups.append({
            "name": group_name,
            "host_count": len(members),
            "outlier_limit": outlier_limit,
            "outlying_ports": [{
                "port": key[1],
                "protocol": key[0],
                "service": port_examples[key].get("service", "unknown"),
                "product": port_examples[key].get("product", ""),
                "host_count": len(port_members[key]),
                "group_host_count": len(members),
                "prevalence_percent": round((len(port_members[key]) / len(members)) * 100, 1),
                "hosts": [host.get("ip") for host in port_members[key] if host.get("ip")],
            } for key in sorted(outlier_keys, key=lambda value: (value[1], value[0]))],
        })

    rare_limit = max(1, len(up_hosts) // 10)
    return {
        "host_count": len(hosts),
        "up_count": len(up_hosts),
        "mac_count": sum(1 for host in hosts if host.get("mac")),
        "peer_groups": [
            {"open_ports": signature, "hosts": members}
            for signature, members in sorted(peer_groups.items())
        ],
        "os_groups": os_groups,
        "rare_ports": [
            {"protocol": key[0], "port": key[1], "host_count": count}
            for key, count in sorted(port_frequency.items(), key=lambda item: (item[0][1], item[0][0]))
            if count <= rare_limit
        ],
    }


def canonical_host_key(host: dict) -> str:
    raw_ip = str(host.get("ip") or "").strip()
    if raw_ip:
        try:
            address = str(ipaddress.ip_address(raw_ip))
            scope_id = host.get("scope_id")
            return f"{scope_id}:{address}" if scope_id else address
        except ValueError:
            pass
    return str(host.get("hostname") or host.get("name") or "").strip().lower()


def _port_key(port: dict) -> tuple[str, int]:
    return str(port.get("protocol") or "").lower(), int(port.get("port") or 0)


def _service_evidence(port: dict) -> dict:
    return {
        "protocol": port.get("protocol"),
        "port": port.get("port"),
        "state": port.get("state"),
        "reason": port.get("reason"),
        "service": port.get("service"),
        "product": port.get("product"),
        "version": port.get("version"),
    }


def _port_inventory(host: dict) -> dict[tuple[str, int], dict]:
    values = host.get("observed_ports")
    if not isinstance(values, list) or not values:
        values = host.get("ports", []) or []
    return {_port_key(port): port for port in values}


def _analysis_protocols(analysis: dict) -> set[str]:
    return {
        str(value).lower()
        for value in (analysis.get("coverage") or {}).get("protocols", []) or []
        if str(value).strip()
    }


def _explicit_port_assessed(analysis: dict, protocol: str, port: int, host: dict | None = None) -> tuple[bool, str]:
    if host:
        if any(item.get("host_timed_out") for item in host.get("scan_coverages") or []):
            return False, "The host timed out before assessment finished"
        if protocol.upper() in (analysis.get("phase_host_gaps") or {}).get(host.get("ip"), []):
            return False, f"The {protocol.upper()} phase did not verify this host"
    coverage = analysis.get("coverage") or {}
    if protocol.upper() in coverage.get("incomplete_protocols", []):
        return False, _phase_limit_reason(coverage, protocol.upper())
    completion = coverage.get("completion") or {}
    if not completion.get("successful"):
        return False, "The source did not prove successful completion"
    matches = [
        item for item in coverage.get("scan_types", []) or []
        if str(item.get("protocol") or "").lower() == protocol
    ]
    if len(matches) != 1:
        return False, f"Exact {protocol.upper()} coverage is unavailable"
    item = matches[0]
    if not item.get("service_list_exact"):
        return False, "The requested port list is not exact"
    intervals = item.get("service_intervals") or []
    if not any(int(value.get("start", 1)) <= port <= int(value.get("end", -1)) for value in intervals):
        return False, f"{protocol.upper()} port {port} was outside the selected ports"
    return True, f"The source successfully and explicitly assessed {protocol.upper()} port {port}"


def _protocol_deltas(before_analysis: dict, after_analysis: dict) -> list[dict]:
    before = _analysis_protocols(before_analysis)
    after = _analysis_protocols(after_analysis)
    return [
        {
            "protocol": protocol,
            "before_assessed": protocol in before,
            "after_assessed": protocol in after,
            "classification": (
                "assessed_in_both" if protocol in before and protocol in after
                else "newly_assessed" if protocol in after
                else "not_assessed_later"
            ),
            "reason": (
                "Both saved results include this protocol"
                if protocol in before and protocol in after
                else "Only the later saved result includes this protocol"
                if protocol in after
                else "The later saved result did not assess this protocol"
            ),
        }
        for protocol in sorted(before | after)
    ]


def _trace_evidence(host: dict) -> dict | None:
    trace = host.get("trace")
    if not trace:
        return None
    return {
        "port": trace.get("port"),
        "protocol": trace.get("protocol"),
        "hops": [
            {
                "ttl": hop.get("ttl"),
                "ip": hop.get("ip"),
                "hostname": hop.get("hostname"),
            }
            for hop in trace.get("hops", []) or []
        ],
    }


def _trace_path_identity(trace: dict | None) -> tuple[tuple[int, str], ...] | None:
    """Return only the ordered hop identity used to compare saved paths.

    Probe transport, target port, and resolved names describe how a trace was
    collected or displayed. They do not establish a different network path.
    A trace with an unresolved hop is incomplete and cannot support a change claim.
    """
    if not trace:
        return None
    hops = trace.get("hops") or []
    if not hops:
        return None
    identity = []
    expected_ttl = 1
    for hop in hops:
        try:
            ttl = int(str(hop.get("ttl") or "").strip())
        except ValueError:
            return None
        if ttl != expected_ttl:
            return None
        raw_address = str(hop.get("ip") or "").strip()
        try:
            address = str(ipaddress.ip_address(raw_address))
        except ValueError:
            return None
        identity.append((ttl, address))
        expected_ttl += 1
    return tuple(identity)


def _trace_assessment(
    before_trace: dict | None, after_trace: dict | None,
    *,
    before_collected: bool = False,
    after_collected: bool = False,
) -> dict:
    if not before_collected and not after_collected and not before_trace and not after_trace:
        return {
            "classification": "not_collected",
            "reason": "Neither saved source declared or retained traceroute collection.",
            "before": None,
            "after": None,
        }
    before_identity = _trace_path_identity(before_trace)
    after_identity = _trace_path_identity(after_trace)
    if before_identity is None or after_identity is None:
        missing = []
        if before_identity is None:
            missing.append("earlier")
        if after_identity is None:
            missing.append("later")
        return {
            "classification": "not_assessed",
            "reason": (
                f"The {', '.join(missing)} saved source did not retain a complete "
                "ordered traceroute path, so NCT cannot determine whether the route changed."
            ),
            "before": before_trace,
            "after": after_trace,
        }
    if before_identity == after_identity:
        return {
            "classification": "unchanged",
            "reason": (
                "The ordered TTL and hop-address path is unchanged. Probe transport, "
                "target port, and resolved-name differences do not create a route change."
            ),
            "before": before_trace,
            "after": after_trace,
        }
    return {
        "classification": "changed",
        "reason": "The ordered TTL and hop-address path differs between the saved sources.",
        "before": before_trace,
        "after": after_trace,
    }


def host_coverage_gaps(before: dict, after: dict) -> dict[str, str]:
    """Saved host lists contain confirmations, never proof of absence.

    Even successful scans of the same subnet can omit skipped or silent targets.
    Keep the source side explicit so the caller can link to the actual observation.
    """
    return {key: "before" if key in before else "after"
            for key in sorted(before.keys() ^ after.keys(), key=ip_sort_key)}


def compare_analyses(
    before_analysis: dict,
    after_analysis: dict,
    *,
    before_evidence: dict | None = None,
    after_evidence: dict | None = None,
    max_host_details: int | None = None,
    max_port_details: int | None = None,
) -> dict:
    before = {
        canonical_host_key(host): host
        for host in before_analysis.get("hosts", []) or []
        if canonical_host_key(host)
    }
    after = {
        canonical_host_key(host): host
        for host in after_analysis.get("hosts", []) or []
        if canonical_host_key(host)
    }
    gaps = host_coverage_gaps(before, after)
    host_detail_count = len(gaps)
    if max_host_details is not None and host_detail_count > max_host_details:
        raise ComparisonLimitExceeded("The comparison contains too many host details")
    port_detail_count = sum(
        len(_port_inventory(before[key] if side == "before" else after[key]))
        for key, side in gaps.items()
    )
    if max_port_details is not None and port_detail_count > max_port_details:
        raise ComparisonLimitExceeded("The comparison contains too many port details")
    changed = []
    coverage_only = []
    missing_port_count = 0
    path_not_assessed = []
    before_trace_collected = bool((before_analysis.get("coverage") or {}).get("traceroute"))
    after_trace_collected = bool((after_analysis.get("coverage") or {}).get("traceroute"))
    unchanged_port_count = 0
    for key in sorted(set(before) & set(after), key=ip_sort_key):
        old_host, new_host = before[key], after[key]
        old_ports = _port_inventory(old_host)
        new_ports = _port_inventory(new_host)
        added_ports = []
        removed_ports = []
        not_assessed_ports = []
        port_deltas = []
        for port_key in sorted(set(old_ports) | set(new_ports)):
            old_port, new_port = old_ports.get(port_key), new_ports.get(port_key)
            protocol, port = port_key
            if old_port is None or new_port is None:
                port_detail_count += 1
                if max_port_details is not None and port_detail_count > max_port_details:
                    raise ComparisonLimitExceeded("The comparison contains too many port details")
                missing_analysis = before_analysis if old_port is None else after_analysis
                assessed, reason = _explicit_port_assessed(
                    missing_analysis, protocol, port, old_host if old_port is None else new_host
                )
                # A missing explicit row cannot establish the omitted state because
                # the reusable base result deliberately does not invent extraport
                # attribution. Preserve the port as Not assessed even if the scan
                # selected it; processed scoped receipts can provide stronger proof.
                classification = "not_assessed"
                reason = (
                    f"{reason}; no explicit source-reported state was retained"
                    if assessed else reason
                )
                item = {
                    "protocol": protocol,
                    "port": port,
                    "before": _service_evidence(old_port) if old_port else None,
                    "after": _service_evidence(new_port) if new_port else None,
                    "classification": classification,
                    "reason": reason,
                }
                not_assessed_ports.append(item)
                port_deltas.append(item)
                continue
            old_evidence, new_evidence = _service_evidence(old_port), _service_evidence(new_port)
            if old_evidence == new_evidence:
                classification = "unchanged"
                reason = "Both saved results explicitly reported the same state and fingerprint"
                unchanged_port_count += 1
            elif old_evidence.get("state") == "open" and new_evidence.get("state") in {"closed", "filtered"}:
                assessed, reason = _explicit_port_assessed(after_analysis, protocol, port, new_host)
                classification = "no_longer_observed" if assessed else "not_assessed"
                if classification == "no_longer_observed":
                    removed_ports.append(old_evidence)
            elif old_evidence.get("state") in {"closed", "filtered"} and new_evidence.get("state") == "open":
                assessed, reason = _explicit_port_assessed(before_analysis, protocol, port, old_host)
                classification = "newly_observed" if assessed else "not_assessed"
                if classification == "newly_observed":
                    added_ports.append(new_evidence)
            else:
                classification = "changed"
                reason = "Both saved results explicitly reported this port with different fields"
            port_deltas.append({
                "protocol": protocol, "port": port,
                "before": old_evidence, "after": new_evidence,
                "classification": classification, "reason": reason,
            })
            port_detail_count += 1
            if max_port_details is not None and port_detail_count > max_port_details:
                raise ComparisonLimitExceeded("The comparison contains too many port details")
            if classification == "not_assessed":
                not_assessed_ports.append(port_deltas[-1])
        service_changes = []
        port_state_changes = []
        unassessed_keys = {_port_key(item) for item in not_assessed_ports}
        for port_key in sorted((set(old_ports) & set(new_ports)) - unassessed_keys):
            old_service = _service_evidence(old_ports[port_key])
            new_service = _service_evidence(new_ports[port_key])
            if old_service != new_service:
                changed_fields = [
                    field for field in ("state", "reason", "service", "product", "version")
                    if old_service.get(field) != new_service.get(field)
                ]
                service_changes.append({
                    "protocol": port_key[0],
                    "port": port_key[1],
                    "before": old_service,
                    "after": new_service,
                    "changed_fields": changed_fields,
                })
                port_detail_count += 1
                if max_port_details is not None and port_detail_count > max_port_details:
                    raise ComparisonLimitExceeded("The comparison contains too many port details")
                if "state" in changed_fields:
                    port_state_changes.append({
                        "protocol": port_key[0],
                        "port": port_key[1],
                        "before": old_service.get("state"),
                        "after": new_service.get("state"),
                        "reason_before": old_service.get("reason"),
                        "reason_after": new_service.get("reason"),
                    })
        identity_fields = (
            "hostname", "hostnames", "state", "mac", "vendor", "os",
            "os_vendor", "os_family", "os_generation", "device_type",
        )
        identity_changes = {
            field: {"before": old_host.get(field), "after": new_host.get(field)}
            for field in identity_fields
            if old_host.get(field) != new_host.get(field)
        }
        old_trace, new_trace = _trace_evidence(old_host), _trace_evidence(new_host)
        route_assessment = _trace_assessment(
            old_trace, new_trace,
            before_collected=before_trace_collected,
            after_collected=after_trace_collected,
        )
        route_change = (
            {"before": old_trace, "after": new_trace}
            if route_assessment["classification"] == "changed" else None
        )
        route_not_assessed = route_assessment["classification"] == "not_assessed"
        # A missing result limits coverage. Explicitly different reported
        # states remain evidence even if lifecycle inference is inconclusive.
        missing_port_count += len(not_assessed_ports)
        host_changed = bool(service_changes or identity_changes or route_change)
        if route_not_assessed or host_changed or not_assessed_ports:
            host_detail_count += 1
            if max_host_details is not None and host_detail_count > max_host_details:
                raise ComparisonLimitExceeded("The comparison contains too many host details")
        if route_not_assessed:
            path_not_assessed.append({
                "key": key,
                "ip": new_host.get("ip") or old_host.get("ip"),
                "hostname": new_host.get("hostname") or old_host.get("hostname"),
                "route_assessment": route_assessment,
                "evidence": {"before": before_evidence, "after": after_evidence},
            })
        if host_changed or not_assessed_ports:
            bucket = changed if host_changed else coverage_only
            bucket.append({
                "key": key,
                "ip": new_host.get("ip") or old_host.get("ip"),
                "hostname": new_host.get("hostname") or old_host.get("hostname"),
                "added_ports": added_ports,
                "removed_ports": removed_ports,
                "not_assessed_ports": not_assessed_ports,
                "port_deltas": port_deltas,
                "service_changes": service_changes,
                "port_state_changes": port_state_changes,
                "identity_changes": identity_changes,
                "route_change": route_change,
                "route_assessment": route_assessment,
                "evidence": {"before": before_evidence, "after": after_evidence},
            })

    def unassessed_host(key: str, side: str) -> dict:
        host = before[key] if side == "before" else after[key]
        return {
            "observed_side": side,
            "classification": "not_assessed",
            "key": key,
            "ip": host.get("ip"),
            "hostname": host.get("hostname") or host.get("name"),
            "mac": host.get("mac"),
            "vendor": host.get("vendor"),
            "os": host.get("os"),
            "state": host.get("state"),
            "ports": [_service_evidence(port) for port in _port_inventory(host).values()],
            "evidence": before_evidence if side == "before" else after_evidence,
        }

    return {
        "summary": {
            # Preserve the existing response shape for older clients.
            "hosts_added": 0,
            "hosts_removed": 0,
            "hosts_not_assessed": len(gaps),
            "hosts_changed": len(changed),
            "ports_added": sum(len(host["added_ports"]) for host in changed),
            "ports_removed": sum(len(host["removed_ports"]) for host in changed),
            "ports_not_assessed": missing_port_count,
            "ports_unchanged": unchanged_port_count,
            "service_changes": sum(len(host["service_changes"]) for host in changed),
            "port_state_changes": sum(len(host["port_state_changes"]) for host in changed),
            "identity_changes": sum(len(host["identity_changes"]) for host in changed),
            "route_changes": sum(1 for host in changed if host["route_change"]),
            "routes_not_assessed": len(path_not_assessed),
            "before_hosts": len(before),
            "after_hosts": len(after),
        },
        "hosts_added": [],
        "hosts_removed": [],
        "hosts_not_assessed": [unassessed_host(key, side) for key, side in gaps.items()],
        "hosts_changed": changed,
        "coverage_only_hosts": coverage_only,
        "path_assessments_not_assessed": path_not_assessed,
        "protocol_deltas": _protocol_deltas(before_analysis, after_analysis),
        "evidence": {"before": before_evidence, "after": after_evidence},
    }
