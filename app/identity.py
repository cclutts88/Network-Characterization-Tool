from __future__ import annotations

from app.evidence_time import time_key
from app.mac_enrichment import normalize_mac
from app.host_identities import scoped_address

TOPOLOGY_SOURCE_RANK = {
    "arp_neighbor_table": 4,
    "device_configuration": 3,
    "configuration_output": 3,
    "lldp_cdp_neighbor": 3,
    "automated_nmap": 2,
    "nmap_import": 2,
}


def topology_by_address(topology):
    nodes, disputed = {}, set()
    for node in topology.get("nodes") or []:
        for value in [node.get("ip"), *(node.get("addresses") or [])]:
            if not value:
                continue
            address = scoped_address(node, value)
            if address in nodes and nodes[address] is not node:
                disputed.add(address)
            if node.get("mac_conflict") and (
                not node.get("disputed_addresses") or address[1] in node["disputed_addresses"]
            ):
                disputed.add(address)
            nodes[address] = node
    return nodes, disputed


def address_mac(node, ip, direct=None):
    """Return only an undisputed observation for this address on this device."""
    primary = node.get("ip") == ip
    single = not any(a and a != ip for a in node.get("addresses") or [])
    values = [item for item in node.get("mac_observations") or []
              if item.get("mac") and (item.get("ip") == ip or
                  (not item.get("ip") and primary and single))]
    macs = {normalize_mac(value) for value in
            [direct, node.get("mac") if primary else None, *(item["mac"] for item in values)] if value}
    if len(macs) > 1 or None in macs:
        return None, True
    best = max(values, key=lambda item: (
        TOPOLOGY_SOURCE_RANK.get(str(item.get("source_kind") or ""), 1),
        time_key(item.get("last_observed")),
    ), default=None)
    return best, False


def enrich_analysis_macs(
    analysis: dict,
    topology: dict | None = None,
    *,
    direct_source_label: str = "Selected Nmap XML",
    direct_source_url: str | None = None,
) -> dict:
    """Cross-reference missing scan MACs while retaining their evidence origin."""
    result = dict(analysis)
    nodes_by_ip, disputed = topology_by_address(topology or {})
    hosts = []
    for original in analysis.get("hosts") or []:
        host = dict(original)
        direct_mac = str(host.get("mac") or "").strip()
        if direct_mac:
            host["mac_provenance"] = {
                "indirect": False,
                "origin": "Selected Nmap scan",
                "source_kind": "nmap",
                "source_label": direct_source_label,
                "source_url": direct_source_url,
                "detail": "MAC address reported directly in this Nmap scan.",
            }
            hosts.append(host)
            continue
        node = nodes_by_ip.get(scoped_address(host))
        observation, conflict = address_mac(node or {}, host.get("ip"))
        if conflict or scoped_address(host) in disputed:
            host["mac_conflict"] = True
            hosts.append(host)
            continue
        if not observation:
            hosts.append(host)
            continue
        host["mac"] = observation.get("mac")
        if not host.get("vendor"):
            host["vendor"] = observation.get("vendor")
        is_neighbor = observation.get("source_kind") == "arp_neighbor_table"
        details = [
            "MAC address correlated by IP; it was not reported in this Nmap scan.",
            f"Protocol: {observation.get('protocol')}" if observation.get("protocol") else None,
            f"Interface: {observation.get('interface')}" if observation.get("interface") else None,
            f"Segment: {observation.get('segment')}" if observation.get("segment") else None,
        ]
        host["mac_provenance"] = {
            "indirect": True,
            "origin": (
                "Router/firewall neighbor table" if is_neighbor
                else "Other retained topology evidence"
            ),
            "source_kind": observation.get("source_kind"),
            "source_label": observation.get("source_label") or "Saved topology evidence",
            "source_url": observation.get("source_url"),
            "timestamp": observation.get("last_observed"),
            "detail": " ".join(item for item in details if item),
        }
        hosts.append(host)
    result["hosts"] = hosts
    result["mac_count"] = sum(1 for host in hosts if host.get("mac"))
    result["direct_mac_count"] = sum(
        1 for host in hosts
        if host.get("mac") and not (host.get("mac_provenance") or {}).get("indirect")
    )
    result["correlated_mac_count"] = sum(
        1 for host in hosts if (host.get("mac_provenance") or {}).get("indirect")
    )
    return result
