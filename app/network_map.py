from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, HTTPException

from app.evidence_time import time_key
from app.scoped_hostname_inventory import scan_observation_windows
from app.database import connect_database
from app.map_interface_scopes import report_proof, annotate_interfaces
from app.device_configs import CONFIG_DIR, _labeled_command_sections, active_configuration_text
from app.evidence_retirement import (
    EvidenceRetirementError,
    retired_encounter_ids,
)
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.mac_enrichment import (
    lookup_oui_vendor,
    normalize_mac,
    oui_database_info,
    parse_neighbor_text,
    reset_oui_database_cache,
)
from app.map_link_reviews import annotate_reviews
from app.map_vlan import map_vlan_ports, routed_vif
from app.network_ownership import annotate_map_ownership
from app.pfsense_interfaces import prefix_from_netmask
from app.mission_environment import list_active_special_device_roles
from app.network_evidence_cache import (
    map_configuration_versions,
    map_configuration_inputs,
    MAX_MAP_CONFIG_BYTES,
    NetworkEvidenceCache,
    NetworkEvidenceSourceChanged,
    capture_network_evidence_snapshot,
    select_map_import_rows,
    select_map_scan_rows, _scan_artifact_rows,
)
from app.poc import DATA_DIR, DB_PATH, RUNS_DIR_NAME
from app.ip_sort import ip_sort_key
from app.identity_overrides import apply_inference_reviews, apply_os_overrides
from app.host_identities import (
    apply_topology_host_identities, retained_nmap_import_scopes, retained_nmap_run_scopes,
)
from app.nmap_base_analysis import scan_run_has_registered_nmap_xml
from app.nmap_topology_analysis import (
    analyze_scan_run_nmap_topology,
    parse_nmap_topology_bytes,
)
from app.os_inference import infer_os_identity, os_display
from app.switching import interface_key, merge_switch_interfaces, parse_switch_evidence
from app.topology_neighbors import parse_topology_neighbors


router = APIRouter(prefix="/api/network-map", tags=["network-map"])

IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
CIDR_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}(?![\w.])")
VIA_RE = re.compile(r"\bvia\s+((?:\d{1,3}\.){3}\d{1,3})\b", re.IGNORECASE)
NEXT_HOP_RE = re.compile(r"\bnext-hop\s+['\"]?((?:\d{1,3}\.){3}\d{1,3})\b", re.IGNORECASE)
INTERFACE_RE = re.compile(r"\b(?:dev\s+)?([A-Za-z][A-Za-z0-9_.:/-]{0,31})\b")
DIRECT_MARKERS = ("directly connected", " connected", "direct/", "link#", "scope link")
MAC_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"
    r"|(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f])"
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def valid_ip(value: object) -> str | None:
    try:
        parsed = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    return str(parsed)


def container_default_gateway() -> str | None:
    """Return Docker's private bridge gateway without classifying it as mission evidence."""
    if not Path("/.dockerenv").exists():
        return None
    try:
        rows = Path("/proc/net/route").read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return None
    for row in rows:
        fields = row.split()
        if len(fields) < 4 or fields[1] != "00000000":
            continue
        try:
            if not int(fields[3], 16) & 0x2:
                continue
            octets = bytes.fromhex(fields[2])[::-1]
            return valid_ip(".".join(str(value) for value in octets))
        except (ValueError, IndexError):
            continue
    return None


def valid_network(value: object) -> str | None:
    try:
        parsed = ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return None
    return str(parsed) if parsed.version == 4 else None


def valid_interface_address(value: object) -> str | None:
    try:
        parsed = ipaddress.ip_interface(str(value))
    except ValueError:
        return None
    return str(parsed) if parsed.version == 4 else None


def source_record(kind: str, label: str, timestamp: str | None, url: str | None = None) -> dict:
    return {"kind": kind, "label": label, "timestamp": timestamp, "url": url}


def add_source(node: dict, source: dict) -> None:
    signature = (source.get("kind"), source.get("label"), source.get("timestamp"), source.get("url"))
    existing = {
        (item.get("kind"), item.get("label"), item.get("timestamp"), item.get("url"))
        for item in node["sources"]
    }
    if signature not in existing:
        node["sources"].append(source)


def service_signature(service: dict) -> tuple:
    return (
        service.get("address"),
        service.get("port"),
        service.get("protocol"),
        service.get("service"),
        service.get("product"),
        service.get("version"),
    )


def merge_service_observation(
    destination: list[dict],
    service: dict,
    *,
    default_address: str | None = None,
    source: dict | None = None,
) -> None:
    observation = dict(service)
    if default_address and not observation.get("address"):
        observation["address"] = default_address
    references = [dict(item) for item in observation.pop("sources", []) if isinstance(item, dict)]
    if isinstance(source, dict):
        references.append(dict(source))
    existing = next((item for item in destination if service_signature(item) == service_signature(observation)), None)
    if existing is None:
        observation["sources"] = []
        destination.append(observation)
        existing = observation
    retained = existing.setdefault("sources", [])
    known = {
        (item.get("kind"), item.get("label"), item.get("timestamp"), item.get("url"))
        for item in retained
        if isinstance(item, dict)
    }
    for reference in references:
        signature = (
            reference.get("kind"),
            reference.get("label"),
            reference.get("timestamp"),
            reference.get("url"),
        )
        if signature not in known:
            retained.append(reference)
            known.add(signature)


def _scoped_node_id(kind: str, key: str, scope_id: object = None) -> str:
    return f"{kind}:{scope_id}:{key}" if scope_id else f"{kind}:{key}"


def ensure_ip_node(nodes: dict[str, dict], ip: str, **values: object) -> dict:
    source = values.get("source")
    scope = source if isinstance(source, dict) else {}
    scope_id = scope.get("scope_id")
    node_id = _scoped_node_id("ip", ip, scope_id)
    node = nodes.setdefault(
        node_id,
        {
            "id": node_id,
            "kind": "host",
            "label": ip,
            "ip": ip,
            "addresses": [ip],
            "hostname": None,
            "role": None,
            "vendor": None,
            "mac": None,
            "os": None,
            "state": None,
            "services": [],
            "interfaces": [],
            "routes": [],
            "mac_observations": [],
            "scan_observations": [],
            "sources": [],
        },
    )
    if scope_id:
        node.update(scope_id=scope_id, scope_label=scope.get("scope_label"))
    if ip not in node.setdefault("addresses", []):
        node["addresses"].append(ip)
    for key in ("hostname", "role", "vendor", "mac", "os", "state"):
        if values.get(key) and not node.get(key):
            node[key] = values[key]
    if values.get("role") in {"router", "firewall", "switch"}:
        node["kind"] = "device"
    elif values.get("kind") == "gateway" and node["kind"] == "host":
        node["kind"] = "gateway"
    node["label"] = node.get("hostname") or node.get("role") or ip
    if node.get("kind") == "host" and _disputed(node, ip):
        _withhold_host_identity(node)
    if isinstance(source, dict):
        add_source(node, source)
    for service in values.get("services") or []:
        merge_service_observation(
            node["services"],
            service,
            default_address=ip,
            source=source if isinstance(source, dict) else None,
        )
    return node


def _disputed(node, ip):
    return ip in (node.get("disputed_addresses") or ()) or ip in (node.get("disputed_names") or ())


def _withhold_host_identity(node):
    node.update(mac=None, vendor=None, os=None, hostname=None, label=node["ip"])


def add_mac_observation(node: dict, observation: dict, source: dict) -> bool:
    """Attach one normalized, attributable MAC observation to a topology node."""
    mac = normalize_mac(observation.get("mac"))
    if not mac:
        return False
    reported_vendor = (observation.get("vendor") or "").strip() or None
    lookup = lookup_oui_vendor(mac)
    vendor = reported_vendor or lookup["vendor"]
    vendor_source = "reported_by_source" if reported_vendor else lookup["source"]
    timestamp = observation.get("timestamp") or source.get("timestamp")
    item = {
        "ip": observation.get("ip") or node.get("ip"),
        "mac": mac,
        "vendor": vendor,
        "vendor_source": vendor_source,
        "protocol": observation.get("protocol") or "ethernet",
        "interface": observation.get("interface"),
        "segment": observation.get("segment"),
        "confidence": observation.get("confidence") or "observed",
        "first_observed": observation.get("first_observed") or timestamp,
        "last_observed": observation.get("last_observed") or timestamp,
        "packet_count": int(observation.get("packet_count") or 1),
        "source_kind": source.get("kind"),
        "source_label": source.get("label"),
        "source_url": source.get("raw_url") or source.get("url"),
        "evidence": observation.get("evidence"),
    }
    signature = (
        item["mac"], item["protocol"], item["interface"],
        item["source_kind"], item["source_label"], item["source_url"], item["ip"],
    )
    existing = next(
        (
            value for value in node.setdefault("mac_observations", [])
            if (
                value.get("mac"), value.get("protocol"), value.get("interface"),
                value.get("source_kind"), value.get("source_label"), value.get("source_url"), value.get("ip"),
            ) == signature
        ),
        None,
    )
    if existing:
        for field, bound in (("first_observed", min), ("last_observed", max)):
            known = (value for value in (existing.get(field), item[field]) if time_key(value))
            existing[field] = bound(known, key=time_key, default=None)
        existing["packet_count"] = int(existing.get("packet_count") or 0) + item["packet_count"]
    else:
        node["mac_observations"].append(item)
    disputed = set(node.get("disputed_addresses") or [])
    ip = item["ip"]
    if any(value["mac"] != mac and value.get("ip") == ip for value in node["mac_observations"]):
        disputed.add(ip)
        node["disputed_addresses"] = sorted(disputed, key=str)
    node["mac_conflict"] = bool(disputed)
    if node.get("ip") == ip or node.get("kind") == "interface":
        if _disputed(node, ip):
            node["mac"] = None
            if node.get("kind") == "host":
                _withhold_host_identity(node)
        else:
            if not node.get("mac"):
                node["mac"] = mac
            if vendor and not node.get("vendor"):
                node["vendor"] = vendor
    add_source(node, source)
    return True


def ensure_subnet_node(nodes: dict[str, dict], network: str, source: dict | None = None) -> dict:
    scope = source or {}
    node_id = _scoped_node_id("subnet", network, scope.get("scope_id"))
    node = nodes.setdefault(
        node_id,
        {
            "id": node_id,
            "kind": "subnet",
            "label": network,
            "network": network,
            # A subnet can be present on more than one device (for example a
            # transit segment).  Keep all owners so the UI can place it near
            # the devices that actually advertise/own the interface.
            "owners": [],
            "sources": [],
        },
    )
    if scope.get("scope_id"):
        node.update(scope_id=scope["scope_id"], scope_label=scope.get("scope_label"))
    if source:
        add_source(node, source)
    return node


def add_subnet_owner(subnet: dict, owner_id: str | None) -> None:
    if owner_id and owner_id not in subnet.setdefault("owners", []):
        subnet["owners"].append(owner_id)


def apply_subnet_zone(subnet: dict, zone: str | None, source: dict | None = None) -> None:
    """Attach an operator-defined interface/zone label without hiding the CIDR."""
    clean = re.sub(r"\s+", " ", str(zone or "").strip(" \t\r\n'\""))[:80]
    if not clean or clean.lower() in {"none", "null", "interface"}:
        return
    zones = subnet.setdefault("zone_names", [])
    if clean not in zones:
        zones.append(clean)
    subnet["label"] = f"{' / '.join(zones)} · {subnet['network']}"
    if source:
        add_source(subnet, source)


def apply_saved_network_names(nodes: dict[str, dict], saved_networks: list[dict]) -> None:
    """Attach an exact active Saved Network reference without inferring containment."""
    records_by_cidr = {
        (item.get("scope_id"), str(item.get("cidr") or "")): item
        for item in saved_networks
        if item.get("active", True)
    }
    for subnet in (node for node in nodes.values() if node.get("kind") == "subnet"):
        record = records_by_cidr.get((subnet.get("scope_id"), str(subnet.get("network") or "")))
        if not record:
            continue
        name = str(record.get("name") or "").strip()
        saved_network_id = str(record.get("saved_network_id") or "").strip()
        if not name:
            continue
        subnet["saved_network_name"] = name
        if saved_network_id:
            subnet["saved_network_id"] = saved_network_id
            subnet["saved_network_cidr"] = str(record.get("cidr") or "")
        subnet["label"] = f"{name} · {subnet['network']}"


def ensure_interface_node(nodes: dict[str, dict], device: dict, name: str,
                          address: str | None = None, source: dict | None = None,
                          mac: str | None = None) -> dict:
    safe = re.sub(r"[^A-Za-z0-9_.:-]+", "-", name or "interface")[:64]
    node_id = _scoped_node_id("interface", f"{device['ip']}:{safe}", device.get("scope_id"))
    if node_id in nodes and nodes[node_id]["interface"] != name:
        node_id = f"{node_id}:{quote(name, safe='')}"
    node = nodes.setdefault(
        node_id,
        {
            "id": node_id,
            "kind": "interface",
            "label": name or "interface",
            "interface": name or "interface",
            "address": address,
            "addresses": [address] if address else [],
            "device_id": device["id"],
            "device_ip": device["ip"],
            "mac": normalize_mac(mac),
            "mac_observations": [],
            "sources": [],
        },
    )
    if device.get("scope_id"):
        node.update(scope_id=device["scope_id"], scope_label=device.get("scope_label"))
    if address and not node.get("address"):
        node["address"] = address
    if address and address not in node.setdefault("addresses", []):
        node["addresses"].append(address)
    normalized_mac = normalize_mac(mac)
    if normalized_mac and not node.get("mac"):
        node["mac"] = normalized_mac
    if source:
        add_source(node, source)
    return node


_EQUIPMENT_MAKES = {
    name.casefold(): name for name in (
        "Cisco", "Juniper", "Arista", "Aruba", "HPE", "HP", "Dell", "Fortinet",
        "Palo Alto Networks", "Ubiquiti", "MikroTik", "Huawei", "Extreme Networks",
    )
}
_EQUIPMENT_MAKES.update({"juniper networks": "Juniper", "cisco systems": "Cisco"})
_NON_MODEL_PREFIX = re.compile(
    r"(?:ios|nx[-_]?os|junos|eos|forti[-_]?os|pan[-_]?os|aruba[-_]?os|linux|windows|"
    r"software|firmware|version|ver[-_\d]|v\d|serial|s[-_]?n|uuid|asset[-_]?tag)",
    re.I,
)


def _record_equipment(node: dict, make: str, model: str, origin: str) -> None:
    """Only retain compact hardware identifiers, never a system description."""
    brand = _EQUIPMENT_MAKES.get(make.casefold())
    if not brand or (model and not (
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_-]{1,39}", model)
        and not _NON_MODEL_PREFIX.match(model)
        and re.search(r"[0-9]", model) and re.search(r"[a-zA-Z]", model)
    )):
        return
    # Two origins can each supply a make alone or the same make and model.
    # Stop retaining variants once a conflict is established.
    if node.get("equipment_conflict"):
        return
    report = {"make": brand, "model": model, "origin": origin}
    reports = node.setdefault("equipment_reports", [])
    if any(r["make"] != brand or (r["model"] and model and r["model"].casefold() != model.casefold())
           for r in reports):
        node["equipment_conflict"] = True
    if not any(r["origin"] == origin and r["make"] == brand
               and r["model"].casefold() == model.casefold() for r in reports):
        reports.append(report)


def _configuration_equipment(node: dict, text: str, vendor: str | None) -> None:
    # Configuration profiles, MAC vendors and OS names alone do not identify
    # hardware. Never attribute another device's neighbor block to the owner.
    if vendor not in ("cisco", "juniper") or not re.search(r"===== +show version\b", text, re.I):
        return
    for heading, body in _labeled_command_sections(text).items():
        if not re.fullmatch(r"show version(?:\s*\|\s*no-more)?", heading, re.I):
            continue
        for line in body.splitlines():
            match = re.fullmatch(r"Model(?:\s+number)?\s*:\s*(\S+)", line.strip(), re.I)
            if not match and vendor == "cisco":
                match = re.match(r"cisco\s+(\S+)\s+\([^)]*\)\s+processor\b", line.strip(), re.I)
            if match:
                _record_equipment(node, vendor, match[1], "Show version")


def ensure_topology_neighbor_node(
    nodes: dict[str, dict],
    observation: dict,
    source: dict,
    aliases: dict[str, str],
) -> dict:
    """Resolve an LLDP/CDP neighbor to an existing device or a discovered one."""
    management_ip = valid_ip(observation.get("management_ip"))
    chassis_mac = normalize_mac(observation.get("chassis_mac"))
    neighbor_name = str(observation.get("neighbor_name") or "").strip()
    node = None
    # Preserve the existing link resolution, but don't promote the first
    # of several matching identities into an equipment attribution.
    ambiguous = False
    if management_ip and management_ip in aliases and aliases[management_ip] in nodes:
        node = nodes[aliases[management_ip]]
    if node is None and management_ip:
        node = ensure_ip_node(
            nodes, management_ip, hostname=neighbor_name or None, source=source
        )
        aliases[management_ip] = node["id"]
    if node is None and chassis_mac:
        matches = (
            item for item in nodes.values()
            if item.get("scope_id") == source.get("scope_id")
            and item.get("kind") in {"device", "gateway", "host"}
            and not item.get("mac_conflict") and normalize_mac(item.get("mac")) == chassis_mac
        )
        node = next(matches, None)
        ambiguous = next(matches, None) is not None
    if node is None and neighbor_name:
        lowered = neighbor_name.lower()
        matches = (
            item for item in nodes.values()
            if item.get("kind") in {"device", "gateway", "host"}
            and item.get("scope_id") == source.get("scope_id")
            and str(item.get("hostname") or item.get("label") or "").lower() == lowered
        )
        node = next(matches, None)
        ambiguous = next(matches, None) is not None
        if node and chassis_mac and node.get("mac") and normalize_mac(node["mac"]) != chassis_mac:
            ambiguous = True
    if node is not None and ambiguous:
        # The link retains the original observation. Writing its name or MAC
        # onto this candidate would make a repeated report look unique.
        return node
    if node is None:
        identity = chassis_mac or neighbor_name or observation.get("chassis_id") or "unknown"
        safe_identity = re.sub(r"[^A-Za-z0-9_.:-]+", "-", str(identity))[:100]
        node_id = _scoped_node_id("topology", safe_identity, source.get("scope_id"))
        node = nodes.setdefault(
            node_id,
            {
                "id": node_id,
                "kind": "device",
                "label": neighbor_name or str(identity),
                "ip": None,
                "addresses": [],
                "hostname": neighbor_name or None,
                "role": None,
                "vendor": None,
                "mac": chassis_mac,
                "os": None,
                "state": "observed",
                "services": [],
                "interfaces": [],
                "routes": [],
                "mac_observations": [],
                "scan_observations": [],
                "sources": [],
            },
        )
        if source.get("scope_id"):
            node.update(scope_id=source["scope_id"], scope_label=source.get("scope_label"))
    if node.get("kind") != "gateway":
        node["kind"] = "device"
    capabilities = str(observation.get("capabilities") or "").lower()
    observed_role = (
        "switch" if any(value in capabilities for value in ("switch", "bridge"))
        else "router" if "router" in capabilities
        else "discovered neighbor"
    )
    node["role"] = node.get("role") or observed_role
    if neighbor_name and not node.get("hostname"):
        node["hostname"] = neighbor_name
    node["label"] = node.get("hostname") or node.get("label") or management_ip or "Network device"
    if observation.get("platform") and not node.get("platform"):
        node["platform"] = observation["platform"]
    platform_report = str(observation.get("platform") or "").strip()
    make, _, model = platform_report.rpartition(" ")
    if platform_report.casefold() in _EQUIPMENT_MAKES:
        make, model = platform_report, ""
    if (make and node.get("scope_id") == source.get("scope_id")
            and (management_ip or chassis_mac or neighbor_name or observation.get("chassis_id"))):
        _record_equipment(node, make, model, "LLDP/CDP")
    if not node.get("vendor"):
        platform = str(observation.get("platform") or "").lower()
        node["vendor"] = next(
            (vendor for vendor in ("cisco", "juniper", "arista", "vyos") if vendor in platform),
            None,
        )
    details = {
        field: observation.get(field)
        for field in (
            "protocol", "local_interface", "remote_port", "neighbor_name",
            "management_ip", "chassis_id", "platform", "capabilities",
        )
        if observation.get(field)
    }
    if details not in node.setdefault("topology_observations", []):
        node["topology_observations"].append(details)
    add_source(node, source)
    if chassis_mac:
        add_mac_observation(
            node,
            {
                "ip": management_ip,
                "mac": chassis_mac,
                "protocol": observation.get("protocol") or "lldp",
                "confidence": "confirmed",
                "evidence": observation.get("evidence"),
            },
            source,
        )
    return node


def add_edge(edges: dict[tuple[str, str, str], dict], source: str, target: str, relation: str,
             label: str, confidence: str, evidence: str | None = None,
             interface_label: bool = False, *, observation: dict | None = None) -> None:
    key = (source, target, relation)
    if key not in edges:
        edges[key] = {
            "id": f"edge:{len(edges) + 1}",
            "source": source,
            "target": target,
            "relation": relation,
            "label": label,
            "confidence": confidence,
            "evidence": evidence,
            "interface_label": interface_label,
        }
    if observation:
        observations = edges[key].setdefault("connection_observations", [])
        if observation not in observations:
            observations.append(observation)


def os_label(host: dict) -> str | None:
    group = host.get("os_group")
    if isinstance(group, str) and group.strip():
        return group.strip()
    group = group if isinstance(group, dict) else {}
    pieces = [
        group.get("vendor") or host.get("os_vendor"),
        group.get("family") or host.get("os_family"),
        group.get("generation") or host.get("os_generation"),
    ]
    label = " ".join(str(piece) for piece in pieces if piece)
    return label or host.get("os") or None


def add_analysis_hosts(
    nodes: dict[str, dict],
    analysis: dict,
    source: dict,
    edges: dict[tuple[str, str, str], dict] | None = None,
    *, windows: dict | None = None,
) -> int:
    added = 0
    original = source
    tool_gateway = container_default_gateway()
    for host in analysis.get("hosts") or []:
        ip = valid_ip(host.get("ip"))
        if not ip:
            continue
        source = original
        if windows is not None:
            first, last = windows.get(ip, (None, None))
            source = dict(original, timestamp=last, first_observed=first, recorded_at=original.get("timestamp"))
        services = []
        for port in host.get("ports") or []:
            services.append(
                {
                    "address": ip,
                    "port": port.get("port"),
                    "protocol": port.get("protocol"),
                    "service": port.get("service"),
                    "product": port.get("product"),
                    "version": port.get("version"),
                }
            )
        destination = ensure_ip_node(
            nodes,
            ip,
            hostname=host.get("hostname") or host.get("name"),
            state=host.get("state"),
            mac=host.get("mac"),
            vendor=host.get("vendor"),
            os=os_label(host),
            services=services,
            source=source,
        )
        if source.get("os_scope_conflict"):
            destination["os_scope_conflict"] = True
        scan_observation = {
            "ip": ip,
            "hostname": host.get("hostname") or host.get("name"),
            "mac": normalize_mac(host.get("mac")),
            "vendor": host.get("vendor"),
            "os": os_label(host),
            "source_kind": source.get("kind"),
            "source_label": source.get("label"),
            "first_observed": source.get("first_observed"),
            "recorded_at": source.get("recorded_at"),
            "timestamp": source.get("timestamp"),
            "source_url": source.get("url"),
        }
        if scan_observation not in destination.setdefault("scan_observations", []):
            destination["scan_observations"].append(scan_observation)
        if host.get("mac"):
            add_mac_observation(
                destination,
                {
                    "ip": ip,
                    "mac": host.get("mac"),
                    "vendor": host.get("vendor"),
                    "protocol": "nmap",
                    "first_observed": source.get("first_observed"),
                    "confidence": "confirmed",
                    "evidence": "MAC address reported in Nmap XML",
                },
                source,
            )
        if scan_observation["hostname"] and any(
            row.get("hostname") and row["hostname"].rstrip(".").casefold() != scan_observation["hostname"].rstrip(".").casefold()
            for row in destination["scan_observations"] if row.get("ip") == ip
        ):
            destination.update(hostname_conflict=True, disputed_names=[ip])
        if _disputed(destination, ip):
            _withhold_host_identity(destination)
        trace = host.get("trace") or {}
        hops = trace.get("hops") or []
        if hops:
            path = []
            trace_id = f"{destination['id']}:{len(destination.get('paths', []))}"
            trace_source = source
            if source.get("kind") == "nmap_import" and source.get("url"):
                trace_source = {**source, "url": f"{source['url']}/raw"}
            previous_id = None
            for hop in hops:
                hop_ip = valid_ip(hop.get("ip"))
                if not hop_ip:
                    continue
                path.append(
                    {
                        "ttl": hop.get("ttl"),
                        "rtt": hop.get("rtt"),
                        "ip": hop_ip,
                        "hostname": hop.get("hostname"),
                        "tool_local": bool(not previous_id and tool_gateway == hop_ip),
                    }
                )
                # Docker's bridge gateway is part of the scanner runtime, not the
                # assessed network. Preserve it in the raw path while keeping it
                # out of the mission topology and layout calculations.
                if not previous_id and tool_gateway == hop_ip:
                    continue
                hop_node = (
                    destination
                    if hop_ip == ip
                    else ensure_ip_node(
                        nodes,
                        hop_ip,
                        hostname=hop.get("hostname"),
                        kind="gateway",
                        source=source,
                    )
                )
                if edges is not None and previous_id and previous_id != hop_node["id"]:
                    add_edge(
                        edges,
                        previous_id,
                        hop_node["id"],
                        "trace_hop",
                        f"TTL {hop.get('ttl') or '?'} · {hop.get('rtt') or '?'} ms",
                        "observed",
                        "Nmap traceroute",
                        True,
                        observation={"trace_id": trace_id},
                    )
                previous_id = hop_node["id"]
            if path:
                destination.setdefault("paths", []).append(
                    {
                        "id": trace_id,
                        "protocol": trace.get("protocol"),
                        "port": trace.get("port"),
                        "hops": path,
                        "source": trace_source,
                    }
                )
                if edges is not None and previous_id and previous_id != destination["id"]:
                    add_edge(
                        edges,
                        previous_id,
                        destination["id"],
                        "trace_destination",
                        "Observed destination",
                        "observed",
                        "Nmap traceroute",
                        True,
                        observation={"trace_id": trace_id},
                    )
        added += 1
    return added


def imported_hosts(nodes: dict[str, dict], edges: dict, warnings: list[str]) -> int:
    try:
        with connect_database(DB_PATH) as db:
            selected = select_map_import_rows(db)
    except sqlite3.Error:
        return 0
    columns = selected["columns"]
    indexes = {
        name: columns.index(name)
        for name in ("sha256", "filename", "imported_at", "analysis_json")
    }
    scopes = retained_nmap_import_scopes(DB_PATH, [row[indexes["sha256"]] for row in selected["rows"]])
    windows = scan_observation_windows(DB_PATH, [
        (row[-1], scopes.get(row[indexes["sha256"]], {}).get("scope_id")) for row in selected["rows"]
    ])
    count = 0
    for row in selected["rows"]:
        sha256, filename, imported_at, analysis_json = (
            row[indexes[name]]
            for name in ("sha256", "filename", "imported_at", "analysis_json")
        )
        try:
            analysis = json.loads(analysis_json)
        except (TypeError, json.JSONDecodeError):
            warnings.append(f"Could not read analyzed import {filename}")
            continue
        source = source_record(
            "nmap_import", filename, imported_at, f"/api/imports/{sha256}"
        )
        source.update(scopes.get(sha256) or {})
        source["raw_url"] = f"/api/nmap-observations/{quote(row[-1], safe='')}/raw" if row[-1] else f"/api/imports/{sha256}/raw"
        count += add_analysis_hosts(nodes, analysis, source, edges, windows=windows.get(row[-1], {}))
    return count


def parse_nmap_xml(path: Path) -> list[dict]:
    try:
        return parse_nmap_topology_bytes(path.read_bytes())
    except OSError:
        return []


def automated_scan_source_label(manifest: dict, run_id: str) -> str:
    display_name = str(
        manifest.get("display_name")
        or manifest.get("scan_name")
        or manifest.get("name")
        or ""
    ).strip()
    if display_name:
        display_name = re.sub(r"[_]+", " ", display_name)
        display_name = re.sub(r"\s+", " ", display_name).strip()
    if not display_name:
        saved_networks = manifest.get("saved_networks") or []
        network_labels = [
            str(item.get("name") or item.get("cidr") or "").strip()
            for item in saved_networks
            if isinstance(item, dict)
        ]
        display_name = ", ".join(label for label in network_labels if label)
    if not display_name:
        targets = manifest.get("targets") or []
        display_name = ", ".join(str(target).strip() for target in targets[:2] if target)
        if len(targets) > 2:
            display_name += f" +{len(targets) - 2} more"
    if not display_name:
        display_name = str(manifest.get("profile") or "Automated scan").strip()
    return f"{display_name} · scan {run_id[:8]}"


def automated_scan_hosts(nodes: dict[str, dict], edges: dict, warnings: list[str]) -> int:
    try:
        with connect_database(DB_PATH) as db:
            selected = select_map_scan_rows(db)
    except sqlite3.Error:
        return 0
    manifest_index = selected["columns"].index("manifest_json")
    manifests = []
    for row in selected["rows"]:
        try:
            manifests.append(json.loads(row[manifest_index]))
        except (TypeError, json.JSONDecodeError):
            continue
    scopes = retained_nmap_run_scopes(DB_PATH, [item.get("run_id") for item in manifests])
    with connect_database(DB_PATH, read_only=True) as db:
        artifacts = _scan_artifact_rows(db, set(scopes)) if scopes else []
    selected_ids = {row[2]: row[0] for row in artifacts if row[3] == "scan.xml"}
    windows = scan_observation_windows(DB_PATH, [
        (source_id, scopes[run]["scope_id"]) for run, source_id in selected_ids.items()
    ])
    count = 0
    for manifest in manifests:
        run_id = manifest.get("run_id")
        if not run_id:
            continue
        path = DATA_DIR / RUNS_DIR_NAME / run_id / "scan.xml"
        registry = manifest.get("artifact_registry") or {}
        manifest_registration = any(
            isinstance(item, dict) and item.get("filename") == "scan.xml"
            for item in (registry.get("files") or [])
        )
        try:
            registration_expected = manifest_registration or scan_run_has_registered_nmap_xml(
                DB_PATH, run_id
            )
            if not path.is_file() and not registration_expected:
                continue
            result = analyze_scan_run_nmap_topology(
                DB_PATH,
                run_id,
                path,
                registration_expected=registration_expected,
            )
        except (KeyError, OSError, sqlite3.Error, ValueError) as exc:
            warnings.append(f"Could not verify automated scan {run_id[:8]}: {exc}")
            continue
        hosts = result["payload"]
        if not hosts:
            continue
        source = source_record(
            "automated_nmap",
            automated_scan_source_label(manifest, run_id),
            manifest.get("completed_at") or manifest.get("created_at"),
            f"/api/scan-runs/{run_id}/artifacts/xml",
        )
        source.update(scopes.get(run_id) or {})
        count += add_analysis_hosts(nodes, {"hosts": hosts}, source, edges, windows=windows.get(selected_ids.get(run_id), {}))
        if source.get("scope_id"):
            for target in manifest.get("targets") or []:
                try:
                    network = ipaddress.ip_network(target, strict=False)
                except ValueError:
                    continue
                if network.prefixlen < network.max_prefixlen:
                    ensure_subnet_node(nodes, str(network), source)
    return count


def interface_name(line: str) -> str | None:
    stripped = line.strip()
    if not stripped:
        return None
    first = stripped.split()[0].rstrip(":,")
    # FreeBSD ifconfig and Linux `ip -details` emit type/detail lines beginning
    # with ``ether`` or ``bridge``. They are not interface headers; do not let
    # them replace the preceding vtnet/igb/br/etc. name while parsing addresses.
    if first.lower() in {"ether", "bridge"}:
        return None
    if re.fullmatch(
        r"(?:eth|ens|enp|lo|bond|br|bridge|vlan|ge-|xe-|em|fxp|vtnet|vmx|ix|igb|lagg|tap|tun|wg|enc|pflog|pfsync|pppoe|gif|gre)[A-Za-z0-9_.:/-]*",
        first,
        re.I,
    ):
        return first
    linux_dev = re.search(r"\bdev\s+([A-Za-z][A-Za-z0-9_.:/-]{0,31})\b", line, re.I)
    if linux_dev:
        return linux_dev.group(1)
    cisco_route_interface = re.search(
        r",\s*((?:Fast|Gigabit|TenGigabit|TwentyFiveGigE|FortyGigabit|HundredGigE)?Ethernet"
        r"|Serial|Loopback|Vlan|Port-channel|Tunnel|Dialer|Null)[A-Za-z0-9_.:/-]*\s*$",
        line,
        re.I,
    )
    if cisco_route_interface:
        return cisco_route_interface.group(0).lstrip(", ").strip()
    direct = re.search(r"directly connected,\s*([A-Za-z0-9_.:/-]+)", line, re.I)
    return direct.group(1).rstrip(",") if direct else None


def route_sort_key(route: dict) -> tuple:
    """Return a stable network order without changing routing semantics."""
    try:
        network = ipaddress.ip_network(str(route.get("network") or ""), strict=False)
        version = network.version
        address = int(network.network_address)
        prefix = -network.prefixlen
    except ValueError:
        version, address, prefix = 99, 0, 0
    via = str(route.get("via") or "")
    try:
        parsed_via = ipaddress.ip_address(via)
        via_key = (parsed_via.version, int(parsed_via))
    except ValueError:
        via_key = (99, via.casefold())
    return (
        version,
        address,
        prefix,
        0 if route.get("direct") else 1,
        via_key,
        str(route.get("interface") or "").casefold(),
        str(route.get("line") or "").casefold(),
    )


def reported_link_speed(value: str) -> str | None:
    """Normalize an explicitly reported operational rate for display."""
    match = re.fullmatch(r"([1-9]\d{0,6}(?:\.\d{1,3})?)\s*([KMGT])(?:b/s|bps|b)", value, re.I)
    if not match:
        return None
    units = "KMGT"
    rate = Decimal(match[1])
    unit = units.index(match[2].upper())
    while rate >= 1000 and unit < len(units) - 1:
        rate /= 1000
        unit += 1
    return f"{rate.normalize():f} {units[unit]}b/s"


def parse_config_text(text: str, *, link_details: bool = False) -> tuple[list[dict], list[dict]]:
    interfaces: list[dict] = []
    routes: list[dict] = []
    zone_by_interface: dict[str, str] = {}
    seen_interfaces: set[tuple[str | None, str]] = set()
    seen_routes: set[tuple[str, str | None, str | None, bool]] = set()
    interface_macs: dict[str, str] = {}
    interface_mac_evidence: dict[str, str] = {}
    details_by_interface: dict[str, dict[str, list[str]]] = {}
    operational_iface: str | None = None
    media_iface: str | None = None
    media_rate: str | None = None
    media_state: str | None = None
    cisco_status_table = False
    current_iface: str | None = None
    current_cisco_route_network: str | None = None
    current_cisco_route_code: str | None = None

    def set_zone(name: str | None, value: str | None) -> None:
        if not name or not value:
            return
        clean = re.sub(r"\s+", " ", html.unescape(value).strip(" \t\r\n'\""))[:80]
        if clean and clean.lower() not in {"none", "null", "interface"}:
            zone_by_interface[name] = clean

    def add_interface(name: str | None, address: str | None) -> None:
        normalized = valid_interface_address(address) if address else None
        if not name or not normalized:
            return
        key = (name, normalized)
        if key not in seen_interfaces:
            interfaces.append({"name": name, "address": normalized})
            seen_interfaces.add(key)

    def set_interface_mac(name: str | None, value: str | None, evidence: str) -> None:
        normalized = normalize_mac(value)
        if name and normalized and name not in interface_macs:
            interface_macs[name] = normalized
            interface_mac_evidence[name] = evidence[:500]

    def add_detail(name: str | None, field: str, value: str | None) -> None:
        if not link_details or not name or not value:
            return
        values = details_by_interface.setdefault(name, {}).setdefault(field, [])
        if value not in values:
            values.append(value)

    vif_section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("====="):
            vif_section = line.strip("= ").lower()
            current_cisco_route_network = None
            current_cisco_route_code = None
            operational_iface = None
            cisco_status_table = False
            if link_details:
                current_iface = None
                media_iface = None
        ifconfig_header = re.match(r"^([A-Za-z][A-Za-z0-9_.:/-]*):\s+(?:flags|link|mtu)\b", line, re.I)
        ip_header = re.match(r"^\d+:\s+([^:@\s]+)(?:@[^:]+)?:", line)
        config_header = re.match(r"^interface\s+([A-Za-z0-9_.:/-]+)\b", line, re.I)
        cisco_oper_header = re.match(
            r"^([A-Za-z][A-Za-z0-9_.:/-]*(?:\s+\d+(?:/\d+)*)?)\s+is\s+"
            r"(?:administratively\s+)?(?:up|down|reset|deleted|disabled)\b",
            line,
            re.I,
        )
        juniper_physical_header = re.match(
            r"^Physical interface:\s*([^,\s]+)", line, re.I
        )
        if vif := routed_vif(line, vif_section):
            current_iface = vif[0]
            add_interface(current_iface, vif[1])
            add_detail(current_iface, "vlan", vif[2])
            operational_iface = None
            continue
        if re.match(r"^set interfaces \S+ \S+ vif ", line):
            continue
        vyos_set_address = re.search(
            r"\bset\s+interfaces\s+\S+\s+([A-Za-z0-9_.:/-]+)\s+address\s+['\"]?((?:\d{1,3}\.){3}\d{1,3}/\d{1,2})",
            line,
            re.I,
        )
        juniper_set = re.search(
            r"\binterfaces\s+([A-Za-z0-9_.:/-]+)\s+unit\s+(\d+).*?\baddress\s+['\"]?((?:\d{1,3}\.){3}\d{1,3}/\d{1,2})",
            line,
            re.I,
        )
        if ifconfig_header:
            current_iface = ifconfig_header.group(1)
        elif ip_header:
            current_iface = ip_header.group(1)
        elif juniper_physical_header:
            current_iface = juniper_physical_header.group(1)
        elif cisco_oper_header:
            current_iface = re.sub(r"\s+", "", cisco_oper_header.group(1))
        elif config_header:
            current_iface = config_header.group(1)
        elif vyos_set_address:
            current_iface = vyos_set_address.group(1)
            add_interface(current_iface, vyos_set_address.group(2))
        elif juniper_set:
            base = juniper_set.group(1)
            current_iface = f"{base}.{juniper_set.group(2)}"
            add_interface(current_iface, juniper_set.group(3))

        if link_details:
            ethtool_header = re.fullmatch(r"Settings for ([A-Za-z0-9_.:/-]+):", line, re.I)
            if ifconfig_header or ethtool_header:
                media_iface = (ifconfig_header or ethtool_header)[1]
                media_rate = media_state = None
            elif config_header or cisco_oper_header or juniper_physical_header or ip_header:
                media_iface = None
            if media_iface:
                active_media = re.match(r"^media:\s+Ethernet\s+autoselect\s+\(([1-9]\d*)base", line, re.I)
                ethtool_rate = re.fullmatch(r"Speed:\s*([\d.]+\s*[KMGT](?:b/s|bps))", line, re.I)
                media_status = re.fullmatch(r"(?:status:\s*(active|no carrier)|Link detected:\s*(yes|no))", line, re.I)
                if active_media or ethtool_rate:
                    raw_rate = f"{active_media[1]} Mb/s" if active_media else ethtool_rate[1]
                    media_rate = reported_link_speed(raw_rate)
                if media_status:
                    status_value = media_status[1] or media_status[2]
                    media_state = "up" if status_value.lower() in {"active", "yes"} else "down"
                    add_detail(media_iface, "state", media_state)
                if media_rate and media_state == "up":
                    add_detail(media_iface, "speed", media_rate)
            if config_header or vyos_set_address or juniper_set or ethtool_header:
                operational_iface = None
            cisco_state = re.search(r",\s+line protocol is (up|down)\b", line, re.I) if cisco_oper_header else None
            juniper_state = re.search(r"\bPhysical link is (up|down)\b", line, re.I) if juniper_physical_header else None
            linux_state = re.search(r"\bstate (UP|DOWN)\b", line) if ip_header else None
            state = cisco_state or juniper_state or linux_state
            if ifconfig_header or ip_header or juniper_physical_header or cisco_oper_header:
                operational_iface = current_iface if state and state[1].lower() == "up" else None
            if state:
                add_detail(current_iface, "state", state[1].lower())
            if operational_iface:
                speed = re.search(r"^(?:full|half)-duplex,\s*([^,]+)", line, re.I)
                if not speed:
                    speed = re.search(r"(?:^|,\s*)Speed:\s*([^,]+)", line, re.I)
                if speed:
                    add_detail(operational_iface, "speed", reported_link_speed(speed[1].strip()))
            if re.fullmatch(r"Port\s+Name\s+Status\s+Vlan\s+Duplex\s+Speed\s+Type", line, re.I):
                cisco_status_table = True
                operational_iface = None
            if cisco_status_table:
                row = re.match(
                    r"^([A-Za-z]\w*[\d/]+)\s+.*?\b(connected|notconnect|disabled|err-disabled)"
                    r"\s+(\d+|trunk|routed)\s+\S+\s+(?:a-)?(\d+[KMG]?)\s+", line, re.I,
                )
                if row:
                    name, status, vlan_id, speed = row.groups()
                    canonical = interface_key(name)
                    matches = {item for item, _ in seen_interfaces if interface_key(item) == canonical}
                    matches.update(item for item in details_by_interface if interface_key(item) == canonical)
                    if len(matches) == 1:
                        name = next(iter(matches))
                    add_detail(name, "state", "up" if status.lower() == "connected" else "down")
                    if status.lower() == "connected":
                        rate = f"{speed}b/s" if speed[-1].isalpha() else f"{speed}Mb/s"
                        add_detail(name, "speed", reported_link_speed(rate))
                    if vlan_id.isdigit() and 1 <= int(vlan_id) <= 4094:
                        add_detail(name, "vlan", f"Access {vlan_id}")
            vlan = re.fullmatch(r"encapsulation\s+dot1q\s+([1-9]\d{0,3})(?:\s+native)?", line, re.I)
            if vlan and current_iface and not operational_iface and int(vlan[1]) <= 4094:
                add_detail(current_iface, "vlan", vlan[1])

        vyos_hw_id = re.search(
            r"\bset\s+interfaces\s+\S+\s+([A-Za-z0-9_.:/-]+)\s+hw-id\s+['\"]?([^'\"\s]+)",
            line,
            re.I,
        )
        if vyos_hw_id:
            current_iface = vyos_hw_id.group(1)
            set_interface_mac(vyos_hw_id.group(1), vyos_hw_id.group(2), line)
        mac_line = bool(
            re.search(
                r"\b(?:address\s+is|current\s+address|hardware\s+address|mac(?:\s+address)?|hw-id|ether|link/ether)\b",
                line,
                re.I,
            )
        )
        if current_iface and mac_line:
            mac_match = MAC_CANDIDATE_RE.search(line)
            if mac_match:
                set_interface_mac(current_iface, mac_match.group(0), line)

        vyos_description = re.search(
            r"\bset\s+interfaces\s+\S+\s+([A-Za-z0-9_.:/-]+)\s+description\s+['\"]?(.+?)['\"]?$",
            line,
            re.I,
        )
        juniper_zone = re.search(
            r"\bsecurity\s+zones\s+security-zone\s+['\"]?([^'\"\s]+)['\"]?\s+interfaces\s+['\"]?([A-Za-z0-9_.:/-]+)",
            line,
            re.I,
        )
        nameif = re.match(r"^nameif\s+(.+)$", line, re.I)
        description = re.match(r"^description\s+(.+)$", line, re.I)
        if vyos_description:
            set_zone(vyos_description.group(1), vyos_description.group(2))
            add_detail(vyos_description.group(1), "description", vyos_description.group(2)[:160])
        if juniper_zone:
            set_zone(juniper_zone.group(2), juniper_zone.group(1))
        if nameif and current_iface:
            set_zone(current_iface, nameif.group(1))
        elif description and current_iface:
            set_zone(current_iface, description.group(1))
            add_detail(current_iface, "description", description.group(1)[:160])

        inet_match = re.search(
            r"\binet\s+((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?\s+(?:netmask\s+([^\s]+))?",
            line,
            re.I,
        )
        if inet_match and current_iface:
            prefix = inet_match.group(2)
            if prefix is None and inet_match.group(3):
                parsed_prefix = prefix_from_netmask(inet_match.group(3))
                prefix = str(parsed_prefix) if parsed_prefix is not None else None
            if prefix is not None:
                add_interface(current_iface, f"{inet_match.group(1)}/{prefix}")

        cisco_address = re.search(
            r"\bip\s+address\s+((?:\d{1,3}\.){3}\d{1,3})\s+((?:\d{1,3}\.){3}\d{1,3})\b",
            line,
            re.I,
        )
        if cisco_address and current_iface:
            prefix = prefix_from_netmask(cisco_address.group(2))
            if prefix is not None:
                add_interface(current_iface, f"{cisco_address.group(1)}/{prefix}")

        # Cisco operational routing output can omit ``/32`` from learned host
        # routes even though the destination is a single address. Retain those
        # routes (and any indented equal-cost continuation paths) instead of
        # requiring CIDR notation that is not present in the device output.
        cisco_operational_route = re.match(
            r"^(?P<code>[A-Za-z][A-Za-z0-9*+]*(?:\s+[A-Za-z][A-Za-z0-9*+]*)?)\s+"
            r"(?P<destination>(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?)\s+"
            r"(?P<body>(?:\[[^\]]+\]\s+)?(?:via\b|is\s+directly\s+connected\b).*)$",
            line,
            re.I,
        )
        if cisco_operational_route:
            destination = cisco_operational_route.group("destination")
            network = valid_network(
                destination if "/" in destination else f"{destination}/32"
            )
            body = cisco_operational_route.group("body")
            via_match = VIA_RE.search(body)
            via = valid_ip(via_match.group(1)) if via_match else None
            direct = "directly connected" in body.lower()
            iface = interface_name(line)
            if network and (direct or via):
                route_key = (network, via, iface, direct)
                if route_key not in seen_routes:
                    routes.append(
                        {
                            "network": network,
                            "via": via,
                            "interface": iface,
                            "direct": direct,
                            "line": line[:500],
                        }
                    )
                    seen_routes.add(route_key)
                current_cisco_route_network = network
                current_cisco_route_code = cisco_operational_route.group("code")
        else:
            cisco_continuation = re.match(
                r"^(?:\[[^\]]+\]\s+)?via\s+((?:\d{1,3}\.){3}\d{1,3})\b.*$",
                line,
                re.I,
            )
            if (
                cisco_continuation
                and current_cisco_route_network
                and raw_line[:1].isspace()
            ):
                via = valid_ip(cisco_continuation.group(1))
                iface = interface_name(line)
                route_key = (current_cisco_route_network, via, iface, False)
                if via and route_key not in seen_routes:
                    evidence = f"{current_cisco_route_code or ''} {line}".strip()
                    routes.append(
                        {
                            "network": current_cisco_route_network,
                            "via": via,
                            "interface": iface,
                            "direct": False,
                            "line": evidence[:500],
                        }
                    )
                    seen_routes.add(route_key)

        route_parts = line.strip(" ;").split()
        lower_route_parts = [value.lower() for value in route_parts]

        # FreeBSD/pfSense ``netstat -rn`` rows use positional columns rather
        # than the ``via``/``dev`` words emitted by Linux and Cisco devices:
        #
        #   Destination       Gateway          Flags  Netif
        #   33.107.4.0/24     33.107.80.146    UGS    vmx2
        #   33.107.80.144/30  link#3           U      vmx2
        #
        # Parse these rows before the generic route handling so both static
        # and connected routes retain their actual egress interface.
        if (
            len(route_parts) >= 4
            and re.fullmatch(r"[A-Z0-9]+", route_parts[2], re.I)
            and "u" in lower_route_parts[2]
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:/-]*", route_parts[3])
        ):
            destination = route_parts[0]
            if destination.lower() == "default":
                bsd_network = "0.0.0.0/0"
            elif "/" in destination:
                bsd_network = valid_network(destination)
            else:
                destination_ip = valid_ip(destination)
                bsd_network = (
                    valid_network(f"{destination_ip}/32")
                    if destination_ip
                    else None
                )
            if bsd_network:
                try:
                    is_ipv4 = ipaddress.ip_network(bsd_network).version == 4
                except ValueError:
                    is_ipv4 = False
                gateway = valid_ip(route_parts[1])
                direct = lower_route_parts[1].startswith("link#")
                route_interface = route_parts[3]
                if is_ipv4 and (gateway or direct):
                    route_key = (
                        bsd_network,
                        gateway,
                        route_interface,
                        direct,
                    )
                    if route_key not in seen_routes:
                        routes.append(
                            {
                                "network": bsd_network,
                                "via": gateway,
                                "interface": route_interface,
                                "direct": direct,
                                "line": line[:500],
                            }
                        )
                        seen_routes.add(route_key)
                    continue

        explicit_route: tuple[str, str | None, str | None] | None = None
        if len(route_parts) >= 4 and lower_route_parts[:2] == ["ip", "route"]:
            destination = route_parts[2]
            remaining = route_parts[3:]
            network = valid_network(destination) if "/" in destination else None
            if network is None and remaining:
                prefix = prefix_from_netmask(remaining[0])
                if prefix is not None:
                    network = valid_network(f"{destination}/{prefix}")
                    remaining = remaining[1:]
            gateway = next((valid_ip(value) for value in remaining if valid_ip(value)), None)
            route_interface = next(
                (value for value in remaining if not valid_ip(value)), None
            )
            if network and gateway:
                explicit_route = (network, gateway, route_interface)
        elif len(route_parts) >= 5 and lower_route_parts[0] == "route":
            prefix = prefix_from_netmask(route_parts[3])
            gateway = valid_ip(route_parts[4])
            network = (
                valid_network(f"{route_parts[2]}/{prefix}")
                if prefix is not None
                else None
            )
            if network and gateway:
                explicit_route = (network, gateway, route_parts[1])
        if explicit_route:
            network, gateway, route_interface = explicit_route
            route_key = (network, gateway, route_interface, False)
            if route_key not in seen_routes:
                routes.append(
                    {
                        "network": network,
                        "via": gateway,
                        "interface": route_interface,
                        "direct": False,
                        "line": line[:500],
                    }
                )
                seen_routes.add(route_key)

        if route_parts and lower_route_parts[0] == "default":
            gateway = next((valid_ip(value) for value in route_parts[1:] if valid_ip(value)), None)
            route_interface = interface_name(line)
            route_key = ("0.0.0.0/0", gateway, route_interface, False)
            if (gateway or route_interface) and route_key not in seen_routes:
                routes.append(
                    {
                        "network": "0.0.0.0/0",
                        "via": gateway,
                        "interface": route_interface,
                        "direct": False,
                        "line": line[:500],
                    }
                )
                seen_routes.add(route_key)

        lower = f" {line.lower()}"
        cidrs = [valid_network(value) for value in CIDR_RE.findall(line)]
        cidrs = [value for value in cidrs if value]
        via_match = VIA_RE.search(line) or NEXT_HOP_RE.search(line)
        via = valid_ip(via_match.group(1)) if via_match else None
        direct = any(marker in lower for marker in DIRECT_MARKERS)
        iface = interface_name(line)
        if iface and not (via or any(marker in lower for marker in DIRECT_MARKERS)):
            current_iface = iface
        for network in cidrs:
            parsed = ipaddress.ip_network(network)
            route_key = (network, via, iface, direct)
            if (direct or via) and route_key not in seen_routes:
                routes.append(
                    {
                        "network": network,
                        "via": via,
                        "interface": iface,
                        "direct": direct,
                        "line": line[:500],
                    }
                )
                seen_routes.add(route_key)
            if iface and not (direct or via) and parsed.prefixlen > 0:
                address_match = next(
                    (value for value in CIDR_RE.findall(line) if valid_network(value) == network),
                    None,
                )
                add_interface(iface, address_match or network)
    interfaces_xml = re.search(r"<interfaces>(.*?)</interfaces>", text, re.I | re.S)
    if interfaces_xml:
        for match in re.finditer(r"<([A-Za-z][A-Za-z0-9_-]*)>(.*?)</\1>", interfaces_xml.group(1), re.I | re.S):
            block = match.group(2)
            iface_match = re.search(r"<if>([^<]+)</if>", block, re.I)
            label_match = re.search(r"<descr>([^<]+)</descr>", block, re.I)
            if iface_match:
                set_zone(iface_match.group(1), label_match.group(1) if label_match else match.group(1).upper())
                if label_match:
                    add_detail(iface_match.group(1), "description", html.unescape(label_match.group(1))[:160])
    matched_mac_interfaces: set[str] = set()
    for interface in interfaces:
        name = interface.get("name") or ""
        base_name = name.rsplit(".", 1)[0] if "." in name else name
        mac_name = name if name in interface_macs else base_name
        if mac_name in interface_macs:
            interface["mac"] = interface_macs[mac_name]
            interface["mac_evidence"] = interface_mac_evidence[mac_name]
            matched_mac_interfaces.add(mac_name)
    for name, mac in interface_macs.items():
        if name not in matched_mac_interfaces:
            interfaces.append(
                {
                    "name": name,
                    "address": None,
                    "mac": mac,
                    "mac_evidence": interface_mac_evidence[name],
                }
            )
    represented = {item.get("name") for item in interfaces}
    interfaces.extend({"name": name, "address": None} for name in details_by_interface if name not in represented)
    for interface in interfaces:
        name = interface.get("name")
        if name in details_by_interface:
            interface["link_details"] = details_by_interface[name]
        zone = zone_by_interface.get(name or "")
        if not zone and name and "." in name:
            zone = zone_by_interface.get(name.rsplit(".", 1)[0])
        if zone:
            interface["zone"] = zone
    routes.sort(key=route_sort_key)
    return interfaces, routes


def configuration_network_candidates(
    *,
    config_dir: Path | None = None,
    db_path: Path | None = None,
    limit: int = 100,
) -> list[dict]:
    """Return review-only IPv4 subnet candidates found in saved device configs."""
    from app.saved_networks import list_saved_networks

    config_dir = CONFIG_DIR if config_dir is None else config_dir
    db_path = DB_PATH if db_path is None else db_path
    saved_by_cidr = {
        item["cidr"]: item
        for item in list_saved_networks(db_path, include_archived=True)
    }
    candidates: dict[str, dict] = {}

    def add_candidate(network_value: str, source: dict) -> None:
        network = ipaddress.ip_network(network_value, strict=False)
        if (
            network.version != 4
            or network.prefixlen in {0, 32}
            or network.is_loopback
            or network.is_link_local
            or network.is_multicast
            or network.is_unspecified
        ):
            return
        cidr = str(network)
        if cidr in saved_by_cidr:
            return
        label = source.get("zone") or source.get("device_name") or source.get("interface")
        suggested_name = f"{label} · {cidr}" if label else cidr
        if len(suggested_name) > 100:
            suggested_name = f"{suggested_name[: max(0, 97 - len(cidr))].rstrip()} · {cidr}"
        record = candidates.setdefault(
            cidr,
            {
                "cidr": cidr,
                "suggested_name": suggested_name,
                "category": "Device configuration",
                "tags": ["config-derived"],
                "description": "",
                "sources": [],
            },
        )
        # Manifests are newest-first. Keep one useful provenance row for the
        # same device/interface path instead of repeating it for every pull or
        # for both an interface address and its equivalent connected route.
        signature = (
            source.get("device_address") or source.get("device_name"),
            source.get("interface"),
            source.get("zone"),
            None if source.get("interface") or source.get("zone") else source.get("kind"),
        )
        if signature not in {
            (
                item.get("device_address") or item.get("device_name"),
                item.get("interface"), item.get("zone"),
                None if item.get("interface") or item.get("zone") else item.get("kind"),
            )
            for item in record["sources"]
        }:
            record["sources"].append(source)

    if not config_dir.exists():
        return []
    manifests = sorted(
        config_dir.glob("*/manifest.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )[:limit]
    for manifest_path in manifests:
        try:
            manifest = json.loads(manifest_path.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        if manifest.get("status") not in {"completed", "uploaded"}:
            continue
        run_dir = manifest_path.parent
        artifacts = sorted(path for path in run_dir.glob("uploaded-*") if path.is_file())
        if not artifacts:
            artifacts = sorted(path for path in run_dir.glob("*-config.txt") if path.is_file())
        if not artifacts and (run_dir / "stdout.txt").is_file():
            artifacts = [run_dir / "stdout.txt"]
        if not artifacts:
            continue
        try:
            text = "\n".join(path.read_text(errors="replace") for path in artifacts)
        except OSError:
            continue
        interfaces, routes = parse_config_text(active_configuration_text(text))
        device_name = manifest.get("device_name") or manifest.get("device_address")
        common = {
            "run_id": manifest.get("run_id") or run_dir.name,
            "device_name": device_name,
            "device_address": manifest.get("device_address"),
            "vendor": manifest.get("vendor"),
            "observed_at": manifest.get("completed_at") or manifest.get("created_at"),
        }
        for interface in interfaces:
            address = valid_interface_address(interface.get("address"))
            if not address:
                continue
            network = str(ipaddress.ip_interface(address).network)
            add_candidate(
                network,
                {
                    **common,
                    "kind": "interface",
                    "interface": interface.get("name"),
                    "zone": interface.get("zone"),
                    "evidence": address,
                },
            )
        for route in routes:
            network = valid_network(route.get("network"))
            if not network:
                continue
            add_candidate(
                network,
                {
                    **common,
                    "kind": "connected route" if route.get("direct") else "route",
                    "interface": route.get("interface"),
                    "zone": None,
                    "evidence": route.get("line"),
                },
            )

    for record in candidates.values():
        source_labels = []
        for source in record["sources"]:
            label = source.get("device_name") or source.get("device_address") or "device config"
            if source.get("zone"):
                label += f" zone {source['zone']}"
            elif source.get("interface"):
                label += f" interface {source['interface']}"
            if label not in source_labels:
                source_labels.append(label)
        record["description"] = (
            "Identified from " + ", ".join(source_labels[:4])
            + ". Review authorization before scanning."
        )[:500]
    return sorted(
        candidates.values(),
        key=lambda item: (
            int(ipaddress.ip_network(item["cidr"]).network_address),
            ipaddress.ip_network(item["cidr"]).prefixlen,
        ),
    )


def replace_edge_node(edges: dict[tuple[str, str, str], dict], old_id: str, new_id: str) -> None:
    if old_id == new_id:
        return
    rewritten: dict[tuple[str, str, str], dict] = {}
    for edge in edges.values():
        edge = dict(edge)
        if edge["source"] == old_id:
            edge["source"] = new_id
        if edge["target"] == old_id:
            edge["target"] = new_id
        if edge["source"] == edge["target"]:
            continue
        key = (edge["source"], edge["target"], edge["relation"])
        retained = rewritten.setdefault(key, edge)
        if retained is not edge:
            observations = edge.get("connection_observations") or []
            if observations:
                combined = retained.setdefault("connection_observations", [])
                combined.extend(item for item in observations if item not in combined)
    edges.clear()
    edges.update(rewritten)


def merge_device_alias(nodes: dict[str, dict], edges: dict[tuple[str, str, str], dict],
                       device: dict, alias_ip: str, aliases: dict[str, str]) -> None:
    if alias_ip not in device.setdefault("addresses", []):
        device["addresses"].append(alias_ip)
    alias_id = _scoped_node_id("ip", alias_ip, device.get("scope_id"))
    aliases[alias_ip] = device["id"]
    if alias_id == device["id"]:
        return
    alias = nodes.pop(alias_id, None)
    if not alias:
        return
    for source in alias.get("sources") or []:
        add_source(device, source)
    for report in alias.get("equipment_reports") or []:
        _record_equipment(device, **report)
    if owned_runs := alias.get("device_configuration_run_ids"):
        device["device_configuration_run_ids"] = list(dict.fromkeys(
            [*device.get("device_configuration_run_ids", []), *owned_runs]
        ))
    for service in alias.get("services") or []:
        merge_service_observation(
            device.setdefault("services", []),
            service,
            default_address=alias_ip,
        )
    if alias.get("hostname_conflict"):
        disputed = set(device.get("disputed_names") or []) | set(alias.get("disputed_names") or [alias_ip])
        device.update(disputed_names=sorted(disputed), hostname_conflict=True)
    for observation in alias.get("mac_observations") or []:
        observation_source = source_record(
            observation.get("source_kind") or "merged_observation",
            observation.get("source_label") or "Merged address evidence",
            observation.get("last_observed"),
            observation.get("source_url"),
        )
        add_mac_observation(device, observation, observation_source)
    for observation in alias.get("scan_observations") or []:
        if observation not in device.setdefault("scan_observations", []):
            device["scan_observations"].append(observation)
    if alias.get("paths"):
        device.setdefault("paths", []).extend(alias["paths"])
    replace_edge_node(edges, alias_id, device["id"])


def config_result_text(run_dir: Path, descriptor: dict) -> tuple[str, str]:
    from app.device_observations import _safe_bytes

    selected = descriptor["selected_evidence"][0]
    path = Path(selected["path"])
    try:
        content = _safe_bytes(run_dir / path.name, root=run_dir, label="Map report", maximum=MAX_MAP_CONFIG_BYTES)
    except (ValueError, OSError) as exc:
        raise NetworkEvidenceSourceChanged("Device report changed. Refresh Map.") from exc
    if hashlib.sha256(content).hexdigest() != selected["sha256"]:
        raise NetworkEvidenceSourceChanged("Device report changed. Refresh Map.")
    return content.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n"), path.name


def configuration_identity_node(
    nodes: dict[str, dict], *values: object, scope_id: str | None = None,
) -> dict | None:
    """Return one unambiguous existing IP node identified by a saved device name."""
    expected = {
        str(value).strip().rstrip(".").casefold()
        for value in values
        if value is not None and str(value).strip()
    }
    if not expected:
        return None
    matches: list[dict] = []
    for node in nodes.values():
        if node.get("kind") not in {"host", "device", "gateway"}:
            continue
        if node.get("scope_id") != scope_id:
            continue
        if not valid_ip(node.get("ip")):
            continue
        observed = {
            str(value).strip().rstrip(".").casefold()
            for value in (node.get("label"), node.get("hostname"))
            if value is not None and str(value).strip()
        }
        if expected & observed:
            matches.append(node)
    return matches[0] if len(matches) == 1 else None


def map_configuration_details(text: str, commands: list[str] | None) -> tuple[list[dict], list[dict], dict]:
    """Parse the configuration once for both device identity and map details."""
    interfaces, routes = parse_config_text(text, link_details=True)
    switch_detail = parse_switch_evidence(text, commands or [])
    interfaces = merge_switch_interfaces(interfaces, switch_detail)
    for item in interfaces:
        switching = item.get("switching") or {}
        for field in ("state", "speed"):
            values = switching.get("link_details", {}).get(field, [])
            if values:
                combined = item.setdefault("link_details", {}).setdefault(field, [])
                for value in values:
                    value = reported_link_speed(value) if field == "speed" else value
                    if value and value not in combined:
                        combined.append(value)
        vlan_details = []
        if switching.get("access_vlan") and switching.get("mode") != "trunk":
            vlan_details.append(f"Access {switching['access_vlan']}")
        if switching.get("native_vlan"):
            vlan_details.append(f"Native {switching['native_vlan']}")
        if switching.get("allowed_vlans"):
            vlan_details.append("Allowed " + ", ".join(switching["allowed_vlans"]))
        if vlan_details:
            combined = item.setdefault("link_details", {}).setdefault("vlan", [])
            combined.extend(value for value in vlan_details if value not in combined)
    interfaces = [
        item
        for item in interfaces
        if not item.get("name", "").lower().startswith("lo")
        and not (
            valid_network(item.get("address"))
            and ipaddress.ip_network(valid_network(item.get("address"))).is_loopback
        )
    ]
    return interfaces, routes, switch_detail


def configuration_interface_ips(interfaces: list[dict]) -> list[str]:
    """Return stable, unique IPv4 interface addresses suitable for node identity."""
    addresses = {
        str(ipaddress.ip_interface(address).ip)
        for interface in interfaces
        if (address := valid_interface_address(interface.get("address")))
    }
    return sorted(addresses, key=lambda value: int(ipaddress.ip_address(value)))


def configuration_devices(nodes: dict[str, dict], edges: dict[tuple[str, str, str], dict],
                          warnings: list[str]) -> int:
    with connect_database(DB_PATH, read_only=True) as db:
        db.execute("BEGIN")
        retired_run_ids = retired_encounter_ids(
            db, source_family=DEVICE_COLLECTION,
        )
        manifests, selection_error, _ = map_configuration_inputs(db, CONFIG_DIR, retired_run_ids)
    if selection_error:
        warnings.append(selection_error)
    parsed_devices: set[str] = set()
    pending_switches = []
    pending_interfaces = []
    scoped_aliases: dict[str | None, dict[str, str]] = {}
    count = 0
    for path, manifest, descriptor, repeats in map_configuration_versions(manifests):
        device_address = str(manifest.get("device_address") or "").strip()
        ip = valid_ip(device_address)
        run_id = manifest.get("run_id") or path.parent.name
        source = source_record(
            "device_configuration",
            f"{manifest.get('vendor', 'device')} {manifest.get('device_type', '')} configuration",
            manifest.get("completed_at") or manifest.get("created_at"),
            f"/api/device-configs/{run_id}/files/manifest.json",
        )
        setup = manifest.get("collection_safety_setup") or {}
        evidence_scope = descriptor["assigned_scope"] or setup.get("scope_id")
        if evidence_scope:
            source["scope_id"] = evidence_scope
            if evidence_scope == setup.get("scope_id"):
                source["scope_label"] = setup.get("scope_label")
        if repeats:
            source["configuration_version"] = run_id
        aliases = scoped_aliases.setdefault(evidence_scope, {})
        text: str | None = None
        filename: str | None = None
        interfaces: list[dict] | None = None
        routes: list[dict] | None = None
        switch_detail: dict | None = None
        identity_hostname = manifest.get("device_name") or (device_address if not ip else None)
        node: dict | None = None
        if ip and ip in aliases and aliases[ip] in nodes:
            node = nodes[aliases[ip]]
            add_source(node, source)
        elif ip:
            node = ensure_ip_node(
                nodes,
                ip,
                hostname=manifest.get("device_name"),
                role=manifest.get("device_type"),
                vendor=manifest.get("vendor"),
                state=manifest.get("status"),
                source=source,
            )
            aliases[ip] = node["id"]
        else:
            node = configuration_identity_node(
                nodes,
                manifest.get("device_name"),
                device_address,
                scope_id=evidence_scope,
            )
            if node is None:
                text, filename = config_result_text(path.parent, descriptor)
                if text:
                    interfaces, routes, switch_detail = map_configuration_details(
                        text, manifest.get("commands")
                    )
                interface_ips = configuration_interface_ips(interfaces or [])
                for interface_ip in interface_ips:
                    alias_id = aliases.get(interface_ip)
                    candidate = nodes.get(alias_id or _scoped_node_id("ip", interface_ip, evidence_scope))
                    if candidate and candidate.get("kind") in {"host", "device", "gateway"}:
                        node = candidate
                        break
                if node is None and interface_ips:
                    node = ensure_ip_node(
                        nodes,
                        interface_ips[0],
                        hostname=identity_hostname,
                        role=manifest.get("device_type"),
                        vendor=manifest.get("vendor"),
                        state=manifest.get("status"),
                        source=source,
                    )
            if node is None:
                continue
            node_ip = valid_ip(node.get("ip"))
            if not node_ip:
                continue
            node = ensure_ip_node(
                nodes,
                node_ip,
                hostname=identity_hostname,
                role=manifest.get("device_type"),
                vendor=manifest.get("vendor"),
                state=manifest.get("status"),
                source=source,
            )
            aliases[node_ip] = node["id"]
        if manifest.get("device_name") and not node.get("hostname"):
            node["hostname"] = manifest["device_name"]
            node["label"] = manifest["device_name"]
        # Configuration sources also appear on next hops. Record their owner separately.
        owners = node.setdefault("device_configuration_run_ids", [])
        owners.append(run_id)
        # Each run directory occurs once. Repeats own their links, never the current interface proof.
        for prior, receipt in repeats:
            owners.append(prior.parent.name)
            previous = dict(source, timestamp=receipt.get("completed_at") or receipt.get("created_at"),
                            url=f"/api/device-configs/{prior.parent.name}/files/manifest.json")
            if "scope_label" in source:
                previous["scope_label"] = receipt["collection_safety_setup"].get("scope_label")
            node["sources"].append(previous)
        count += 1 + len(repeats)
        if node["id"] in parsed_devices:
            continue
        if text is None:
            text, filename = config_result_text(path.parent, descriptor)
        if not text:
            continue
        if manifest.get("status") == "failed" and node.get("state") in {None, "failed"}:
            node["state"] = "partial"
        parsed_devices.add(node["id"])
        _configuration_equipment(node, text, manifest.get("vendor"))
        if interfaces is None or routes is None or switch_detail is None:
            interfaces, routes, switch_detail = map_configuration_details(
                text, manifest.get("commands")
            )
        declared_roles = {
            str(item).lower()
            for item in (manifest.get("device_types") or [manifest.get("device_type")])
            if item
        }
        # A filter stanza may be empty or used for traffic selection. Routes
        # and filter text are evidence, not additional device declarations.
        role_order = ("router", "firewall", "switch")
        node["roles"] = [role for role in role_order if role in declared_roles]
        node["role_label"] = " + ".join(role.title() for role in node["roles"])
        if node["roles"]:
            node["role"] = "firewall" if "firewall" in node["roles"] else node["roles"][0]
        if routes:
            node.setdefault("configuration_indicators", []).append("Route entries")
        if re.search(
            r"(?im)^\*filter\s*$|^(?:ip\s+)?access-list\b|\bset\s+(?:firewall|security\s+policies)\b",
            text,
        ):
            node.setdefault("configuration_indicators", []).append("Filter or access-list text")
        neighbors = parse_neighbor_text(text)
        topology_neighbors = parse_topology_neighbors(text)
        node["interfaces"] = interfaces
        # Routes are consumed below to build topology relationships, but the
        # full list can contain tens of thousands of entries and is not useful
        # in the map details pane. Reach and Analyze read the retained source
        # independently when they need the complete routing table.
        node["routes"] = []
        node["switching"] = switch_detail
        evidence_url = f"/api/device-configs/{quote(str(run_id), safe='')}/files/{quote(filename, safe='')}" if filename else None
        output_source = source_record(
            "configuration_output", filename or "configuration output", source["timestamp"], evidence_url,
        )
        if evidence_url:
            add_source(node, output_source)
            proof = report_proof(manifest, text, filename)
            if proof:
                node["interface_report"] = proof
            if (evidence_scope and node.get("scope_id") == evidence_scope
                    and manifest.get("status") in ("completed", "uploaded")):
                vlan_ports = map_vlan_ports(text)
                if vlan_ports:
                    node["vlan_context"] = {
                        "scope_id": evidence_scope, "source": output_source, "ports": vlan_ports,
                    }
        for interface in interfaces:
            address = valid_interface_address(interface.get("address"))
            if address:
                merge_device_alias(nodes, edges, node, str(ipaddress.ip_interface(address).ip), aliases)
        interface_addresses = {
            item.get("name"): item.get("address")
            for item in interfaces
            if item.get("name")
        }
        interface_zones = {
            item.get("name"): item.get("zone")
            for item in interfaces
            if item.get("name") and item.get("zone")
        }
        interface_nodes: dict[str, dict] = {}
        for interface in interfaces:
            name = interface.get("name") or "interface"
            interface_node = ensure_interface_node(
                nodes, node, name, interface.get("address"), source,
                mac=interface.get("mac"),
            )
            if interface_node["interface"] == name and evidence_url:
                interface_node["detail_source"] = output_source
                interface_node["link_details"] = interface.get("link_details") or {}
                # Placement is a review decision. Only the recorded contact can prove a transit link.
                if setup.get("scope_id") and manifest.get("operation") != "manual_upload":
                    interface_node["collection_scope_id"] = setup["scope_id"]
            if interface.get("zone"):
                interface_node["zone"] = interface["zone"]
            address = valid_interface_address(interface.get("address"))
            bound_ip = str(ipaddress.ip_interface(address).ip) if address else None
            if interface.get("mac"):
                interface["mac_vendor"] = lookup_oui_vendor(interface["mac"]).get("vendor")
                observed = {
                    "ip": bound_ip, "mac": interface["mac"], "interface": name,
                    "protocol": "device_configuration", "confidence": "confirmed",
                    "evidence": interface.get("mac_evidence"),
                }
                add_mac_observation(interface_node, observed, output_source)
                if bound_ip:
                    add_mac_observation(node, observed, output_source)
            elif bound_ip:
                pending_interfaces.append((node, interface_node, interface, bound_ip))
            interface_nodes[name] = interface_node
            if interface.get("switching"):
                interface_node["switching"] = interface["switching"]
            add_edge(
                edges,
                node["id"],
                interface_node["id"],
                "owns_interface",
                name,
                "confirmed",
                interface.get("address"),
            )
        neighbor_source = source_record(
            "arp_neighbor_table",
            f"{manifest.get('vendor', 'device')} ARP/neighbor table",
            source["timestamp"],
            evidence_url,
        )
        if evidence_scope:
            neighbor_source.update(scope_id=evidence_scope, scope_label=source.get("scope_label"))
        for observation in neighbors:
            observation_ip = observation["ip"]
            if observation_ip in aliases and aliases[observation_ip] in nodes:
                neighbor = nodes[aliases[observation_ip]]
                add_source(neighbor, neighbor_source)
            else:
                neighbor = ensure_ip_node(nodes, observation_ip, source=neighbor_source)
            interface = observation.get("interface")
            segment = valid_network(interface_addresses.get(interface)) if interface else None
            if segment:
                observation["segment"] = segment
            origin = interface_nodes.get(interface) or node
            if neighbor["id"] == node["id"]:
                if origin["id"] != node["id"]:
                    add_mac_observation(origin, observation, neighbor_source)
                continue
            add_mac_observation(neighbor, observation, neighbor_source)
            add_edge(
                edges,
                origin["id"],
                neighbor["id"],
                "arp_neighbor",
                f"ARP neighbor{f' on {interface}' if interface else ''}",
                "confirmed",
                observation.get("evidence"),
                bool(interface),
                observation={"source": neighbor_source, "source_interface": interface,
                             "peer_address": observation_ip, "evidence": observation.get("evidence")},
            )
        topology_source = source_record(
            "lldp_cdp_neighbor",
            f"{manifest.get('vendor', 'device')} LLDP/CDP neighbor evidence",
            source["timestamp"],
            evidence_url,
        )
        if evidence_scope:
            topology_source.update(scope_id=evidence_scope, scope_label=source.get("scope_label"))
        for observation in topology_neighbors:
            local_interface = observation.get("local_interface")
            origin = interface_nodes.get(local_interface)
            if origin is None and local_interface:
                origin = ensure_interface_node(
                    nodes,
                    node,
                    local_interface,
                    interface_addresses.get(local_interface),
                    source,
                )
                if evidence_url:
                    origin["detail_source"] = output_source
                    interfaces.append({"name": local_interface, "address": None})
                interface_nodes[local_interface] = origin
                add_edge(
                    edges,
                    node["id"],
                    origin["id"],
                    "owns_interface",
                    local_interface,
                    "confirmed",
                    interface_addresses.get(local_interface),
                )
            neighbor = ensure_topology_neighbor_node(
                nodes, observation, topology_source, aliases
            )
            source_node = origin or node
            if source_node["id"] == neighbor["id"]:
                continue
            protocol = str(observation.get("protocol") or "lldp").upper()
            local_label = local_interface or node.get("label") or "local device"
            remote_label = (
                observation.get("remote_port")
                or observation.get("neighbor_name")
                or observation.get("management_ip")
                or "remote device"
            )
            add_edge(
                edges,
                source_node["id"],
                neighbor["id"],
                "topology_neighbor",
                f"{local_label} ↔ {remote_label} ({protocol})",
                "confirmed",
                observation.get("evidence"),
                True,
                observation={
                    "source": topology_source, "source_interface": local_interface,
                    "target_interface": observation.get("remote_port"),
                    "peer_address": valid_ip(observation.get("management_ip")),
                    "protocol": protocol, "evidence": observation.get("evidence"),
                },
            )
            if local_interface:
                local_key = interface_key(local_interface)
                for switch_port in switch_detail.get("ports", []):
                    if interface_key(switch_port.get("interface")) == local_key:
                        switch_port["uplink"] = True
                        switch_port["neighbor"] = (
                            observation.get("neighbor_name")
                            or observation.get("management_ip")
                            or observation.get("chassis_id")
                        )
                        break
        switch_source = source_record(
            "switch_forwarding_table",
            f"{manifest.get('vendor', 'device')} learned MAC table",
            source["timestamp"],
            evidence_url,
        )
        interface_nodes_by_key = {
            interface_key(name): interface_node for name, interface_node in interface_nodes.items()
        }
        if switch_detail.get("mac_table"):
            pending_switches.append((node, interface_nodes_by_key, switch_detail, switch_source))
        for route in routes:
            network = route["network"]
            parsed_network = ipaddress.ip_network(network)
            route_source = node
            if route.get("interface"):
                name = route["interface"]
                route_source = interface_nodes.get(name) or ensure_interface_node(
                    nodes, node, name, interface_addresses.get(name), source
                )
                interface_nodes[name] = route_source
                add_edge(
                    edges,
                    node["id"],
                    route_source["id"],
                    "owns_interface",
                    name,
                    "confirmed",
                    interface_addresses.get(name),
                )
            if (
                route["direct"]
                and network != "0.0.0.0/0"
                and parsed_network.prefixlen < 32
                and not parsed_network.is_loopback
            ):
                subnet = ensure_subnet_node(nodes, network, source)
                apply_subnet_zone(subnet, interface_zones.get(route.get("interface")), source)
                add_subnet_owner(subnet, route_source.get("device_id") or node["id"])
                add_edge(
                    edges,
                    route_source["id"],
                    subnet["id"],
                    "directly_connected",
                    route.get("interface") or "direct",
                    "confirmed",
                    route.get("line"),
                    observation={"source": output_source, "source_interface": route.get("interface"), "evidence": route.get("line")},
                )
            if route.get("via"):
                if route["via"] in aliases and aliases[route["via"]] in nodes:
                    gateway = nodes[aliases[route["via"]]]
                    add_source(gateway, source)
                else:
                    gateway = ensure_ip_node(nodes, route["via"], kind="gateway", source=source)
                add_edge(
                    edges,
                    route_source["id"],
                    gateway["id"],
                    "next_hop",
                    f"{network} via {route['via']}",
                    "confirmed",
                    route.get("line"),
                    observation={"source": output_source, "source_interface": route.get("interface"),
                                 "peer_address": route["via"], "evidence": route.get("line")},
                )
        for interface in interfaces:
            address = interface.get("address")
            network = valid_network(address)
            if not network or network == "0.0.0.0/0":
                continue
            parsed_network = ipaddress.ip_network(network)
            if parsed_network.prefixlen >= 32 or parsed_network.is_loopback:
                continue
            subnet = ensure_subnet_node(nodes, network, source)
            name = interface.get("name") or "interface"
            apply_subnet_zone(subnet, interface.get("zone"), source)
            interface_node = interface_nodes.get(name) or ensure_interface_node(
                nodes, node, name, interface.get("address"), source
            )
            if interface.get("zone"):
                interface_node["zone"] = interface["zone"]
            interface_nodes[name] = interface_node
            add_subnet_owner(subnet, interface_node.get("device_id") or node["id"])
            add_edge(
                edges,
                interface_node["id"],
                subnet["id"],
                "directly_connected",
                interface.get("name") or "interface",
                "confirmed",
                address,
                observation={"source": output_source, "source_interface": name, "evidence": address},
            )
    # Never relabel a scan observation as a configuration fact.
    for device, port, interface, ip in pending_interfaces:
        if _disputed(device, ip) or port.get("mac_conflict") or port.get("mac"):
            continue
        seen = next((row for row in device.get("mac_observations") or []
                     if row.get("ip") == ip and row.get("protocol") == "nmap"), None)
        if seen:
            interface.update(mac=seen["mac"], mac_vendor=seen.get("vendor"),
                             mac_evidence="MAC address reported for this interface IP in saved scan evidence")
            port["mac"] = seen["mac"]
            port["mac_observations"].append(dict(seen))
    _match_switch_ports(nodes, edges, pending_switches)
    return count


def _match_switch_ports(nodes, edges, pending_switches):
    # A later device report may dispute a MAC seen earlier in this same build.
    for node, interface_nodes_by_key, switch_detail, switch_source in pending_switches:
        if node["id"] not in nodes:
            continue
        for observation in switch_detail.get("mac_table", []):
            learned_mac = normalize_mac(observation.get("mac"))
            if not learned_mac:
                continue
            candidates = []
            for candidate in nodes.values():
                if candidate.get("scope_id") != node.get("scope_id"):
                    continue
                if candidate["id"] == node["id"] or candidate.get("kind") in {"interface", "subnet"}:
                    continue
                candidate_macs = {normalize_mac(item.get("mac")) for item in candidate.get("mac_observations") or []
                                  if not _disputed(candidate, item.get("ip"))}
                if not _disputed(candidate, candidate.get("ip")):
                    candidate_macs.add(normalize_mac(candidate.get("mac")))
                if learned_mac in candidate_macs:
                    candidates.append(candidate)
            if not candidates:
                continue
            origin = interface_nodes_by_key.get(interface_key(observation.get("interface"))) or node
            for candidate in candidates:
                add_source(candidate, switch_source)
                port_observation = {
                    **observation,
                    "switch_id": node["id"],
                    "unique_match": len(candidates) == 1,
                    "switch_label": node.get("label"),
                    "source_kind": switch_source["kind"],
                    "source_label": switch_source["label"],
                    "source_url": switch_source["url"],
                    "timestamp": switch_source["timestamp"],
                }
                if port_observation not in candidate.setdefault("switchport_observations", []):
                    candidate["switchport_observations"].append(port_observation)
                label_parts = [observation.get("interface") or "switch port"]
                if observation.get("vlan_id") is not None:
                    label_parts.append(f"VLAN {observation['vlan_id']}")
                label_parts.append("learned MAC")
                add_edge(
                    edges,
                    origin["id"],
                    candidate["id"],
                    "switchport_learning",
                    " · ".join(label_parts),
                    "confirmed",
                    observation.get("evidence"),
                    True,
                    observation={
                        "source": switch_source, "source_interface": observation.get("interface"),
                        "vlan_id": observation.get("vlan_id") if len(candidates) == 1 else None,
                        "evidence": observation.get("evidence"),
                    },
                )


def add_membership_edges(nodes: dict[str, dict], edges: dict[tuple[str, str, str], dict]) -> None:
    subnet_nodes = [node for node in nodes.values() if node["kind"] == "subnet"]
    networks = sorted(
        ((ipaddress.ip_network(node["network"]), node) for node in subnet_nodes),
        key=lambda item: item[0].prefixlen,
        reverse=True,
    )
    linked = {(edge["source"], edge["target"]) for edge in edges.values()}
    for node in list(nodes.values()):
        ip = valid_ip(node.get("ip"))
        if not ip:
            continue
        address = ipaddress.ip_address(ip)
        for network, subnet in networks:
            if node.get("scope_id") != subnet.get("scope_id"):
                continue
            if address.version != network.version:
                continue
            if address not in network:
                continue
            if (node["id"], subnet["id"]) not in linked:
                add_edge(
                    edges,
                    node["id"],
                    subnet["id"],
                    "subnet_membership",
                    "address membership",
                    "inferred",
                    f"{ip} falls within {network}",
                )
            break


def add_point_to_point_edges(
    nodes: dict[str, dict],
    edges: dict[tuple[str, str, str], dict],
    warnings: list[str],
) -> None:
    """Infer a two-ended /30 or /31 connection from saved interface configuration.

    Only interface evidence on a directly connected subnet is eligible. Static
    route next hops are intentionally excluded because they do not prove a
    physical or point-to-point adjacency.
    """
    for subnet in sorted(
        (node for node in nodes.values() if node.get("kind") == "subnet"),
        key=lambda item: ip_sort_key(item.get("network")),
    ):
        try:
            network = ipaddress.ip_network(str(subnet.get("network") or ""), strict=False)
        except ValueError:
            continue
        if network.version != 4 or network.prefixlen not in {30, 31}:
            continue
        endpoints: dict[str, dict] = {}
        for edge in edges.values():
            if edge.get("relation") != "directly_connected" or edge.get("target") != subnet["id"]:
                continue
            interface = nodes.get(str(edge.get("source") or ""))
            if not interface or interface.get("kind") != "interface":
                continue
            owner_id = str(interface.get("device_id") or "")
            owner = nodes.get(owner_id)
            if not owner or owner.get("kind") not in {"device", "gateway"}:
                continue
            addresses = interface.get("addresses") or [interface.get("address")]
            matching_addresses = set()
            for candidate in addresses:
                try:
                    parsed = ipaddress.ip_interface(str(candidate)).ip
                except ValueError:
                    continue
                if parsed in network:
                    matching_addresses.add(str(parsed))
            if not matching_addresses:
                continue
            previous = endpoints.get(owner_id)
            if previous and previous.get("conflict"):
                continue
            if len(matching_addresses) != 1 or (
                previous and (
                    previous["address"] not in matching_addresses
                    or previous["interface_id"] != interface["id"]
                )
            ):
                warnings.append(
                    f"Point-to-point segment {network} has conflicting interfaces "
                    f"for {owner.get('label') or owner_id}; no direct link was inferred."
                )
                endpoints[owner_id] = {"conflict": True}
                continue
            if not previous:
                endpoints[owner_id] = {
                    "owner_id": owner_id,
                    "address": next(iter(matching_addresses)),
                    "interface_id": interface["id"],
                    "interface_name": interface.get("interface") or interface.get("label") or "interface",
                }
        valid_endpoints = [item for item in endpoints.values() if not item.get("conflict")]
        if len(valid_endpoints) > 2:
            warnings.append(
                f"Point-to-point segment {network} is connected to more than two network devices; "
                "no direct link was inferred."
            )
            continue
        if len(valid_endpoints) != 2 or any(item.get("conflict") for item in endpoints.values()):
            continue
        valid_endpoints.sort(
            key=lambda item: (int(ipaddress.ip_address(item["address"])), item["owner_id"])
        )
        first, second = valid_endpoints
        scopes = [nodes[item["interface_id"]].get("collection_scope_id") for item in (first, second)]
        conflicting_scope = any(
            nodes[item["interface_id"]].get("scope_id") not in (None, scope)
            for item, scope in zip((first, second), scopes)
        )
        if (first["address"] == second["address"] or not all(scopes)
                or scopes[0] != scopes[1] or conflicting_scope):
            warnings.append(
                f"Point-to-point segment {network} has overlapping addresses or lacks a "
                "matching recorded collection scope; no direct link was inferred."
            )
            continue
        transit_key = (
            first["owner_id"], second["owner_id"], f"transit_segment:{network}"
        )
        transit = edges.setdefault(transit_key, {
            "id": f"edge:{len(edges) + 1}",
            "source": first["owner_id"],
            "target": second["owner_id"],
            "relation": "transit_segment",
            "label": str(network),
            "confidence": "inferred",
            "evidence": f"Two configured interfaces share {network} within the recorded collection scope",
            "interface_label": True,
        })
        transit.update({
            "network": str(network),
            "source_interface_id": first["interface_id"],
            "source_interface_name": first["interface_name"],
            "source_interface_address": first["address"],
            "target_interface_id": second["interface_id"],
            "target_interface_name": second["interface_name"],
            "target_interface_address": second["address"],
        })


def annotate_subnet_scan_observations(nodes: dict[str, dict]) -> None:
    """Retain scanned router/firewall/switch addresses in their owning subnet summary."""
    infrastructure_kinds = {"device", "gateway"}
    scanned_devices = [
        node for node in nodes.values()
        if node.get("kind") in infrastructure_kinds
        and node.get("scan_observations")
    ]
    for subnet in (node for node in nodes.values() if node.get("kind") == "subnet"):
        network = ipaddress.ip_network(subnet["network"])
        observations = []
        seen: set[tuple[str, str]] = set()
        for device in scanned_devices:
            if device.get("scope_id") != subnet.get("scope_id"):
                continue
            for observation in device.get("scan_observations") or []:
                ip = valid_ip(observation.get("ip"))
                if not ip or ipaddress.ip_address(ip) not in network:
                    continue
                signature = (device["id"], ip)
                if signature in seen:
                    continue
                seen.add(signature)
                observations.append(
                    {
                        "node_id": device["id"],
                        "label": device.get("label") or ip,
                        "ip": ip,
                        "role": device.get("role") or device.get("kind"),
                        "source_kind": observation.get("source_kind"),
                        "source_label": observation.get("source_label"),
                        "timestamp": observation.get("timestamp"),
                        "source_url": observation.get("source_url"),
                    }
                )
        observations.sort(key=lambda item: (ip_sort_key(item["ip"]), item["label"].casefold()))
        subnet["infrastructure_observations"] = observations
        subnet["infrastructure_count"] = len(observations)


def annotate_mission_partner_roles(nodes: dict[str, dict], db_path: Path) -> int:
    """Mark operator declarations without converting them into discovered topology."""
    roles = list_active_special_device_roles(db_path)
    marked: set[str] = set()

    def node_addresses(node: dict) -> set[str]:
        values = [node.get("ip"), node.get("address"), *(node.get("addresses") or [])]
        result = set()
        for value in values:
            if not value:
                continue
            candidate = str(value).split("/", 1)[0]
            parsed = valid_ip(candidate)
            if parsed:
                result.add(parsed)
        return result

    def exact_node_scope(node: dict) -> str | None:
        values = {
            str(value) for value in (
                [node.get("scope_id")] + list(node.get("scope_ids") or [])
            ) if value
        }
        return next(iter(values)) if len(values) == 1 else None

    def declaration_node(scope_id: str, scope_label: str, address: str) -> dict:
        node_id = f"mission:{scope_id}:{address}"
        if node_id not in nodes:
            seed: dict[str, dict] = {}
            node = ensure_ip_node(seed, address)
            node.update({
                "id": node_id,
                "label": address,
                "scope_id": scope_id,
                "scope_ids": [scope_id],
                "scope_label": scope_label,
                "declaration_only": True,
                "state": "mission partner identified",
            })
            nodes[node_id] = node
        return nodes[node_id]

    for declaration in roles:
        address = valid_ip(declaration.get("address"))
        if address is None:
            continue
        scope_id = str(declaration["scope_id"])
        matches = [
            node for node in nodes.values()
            if node.get("kind") in {"host", "device", "gateway"}
            and address in node_addresses(node)
            and exact_node_scope(node) == scope_id
        ]
        node = next(
            (item for item in matches if item.get("kind") in {"device", "gateway"}),
            matches[0] if matches else None,
        )
        if node is None:
            # An unscoped or multi-scope topology node is deliberately not used:
            # the same address can identify different systems in different scopes.
            node = declaration_node(scope_id, str(declaration["scope_label"]), address)
        item = {
            "role_id": declaration["role_id"],
            "version": declaration["version"],
            "scope_id": declaration["scope_id"],
            "scope_label": declaration["scope_label"],
            "address": address,
            "role_key": declaration["role_key"],
            "role_label": declaration["role_label"],
            "device_label": declaration.get("device_label") or "",
            "declared_ports": list(declaration.get("declared_ports") or []),
            "declared_port_names": dict(declaration.get("declared_port_names") or {}),
            "declared_services": list(declaration.get("declared_services") or []),
            "declared_by": declaration.get("actor"),
            "declared_at": declaration.get("recorded_at"),
            "reason": declaration.get("reason"),
            "source_url": "/settings/mission-environment#specialDeviceRolesPanel",
        }
        signature = (item["role_id"], item["version"])
        existing = {
            (value.get("role_id"), value.get("version"))
            for value in node.setdefault("mission_special_roles", [])
        }
        if signature not in existing:
            node["mission_special_roles"].append(item)
        node["mission_partner_identified"] = True
        add_source(node, source_record(
            "mission_role_declaration",
            f"{item['scope_label']} · {item['role_label']}",
            item["declared_at"], item["source_url"],
        ))
        marked.add(node["id"])
    for node in nodes.values():
        if node.get("mission_special_roles"):
            node["mission_special_roles"].sort(key=lambda item: (
                item["scope_label"].casefold(), item["role_label"].casefold(), item["address"]
            ))
    return len(marked)


def annotate_os_inferences(nodes: dict[str, dict]) -> None:
    """Add non-destructive OS hints after all service and device evidence is merged."""
    for node in nodes.values():
        if node.get("kind") not in {"host", "device", "gateway"}:
            continue
        node["os_inference"] = infer_os_identity(node)
        node["os_display"] = os_display(node)


def map_edges_for_display(edges: dict[tuple[str, str, str], dict]) -> list[dict]:
    """Keep existing layout IDs and disambiguate any reused after alias merges."""
    seen_ids = set()
    result = []
    for index, edge in enumerate(edges.values(), start=1):
        edge_id = edge["id"]
        if edge_id in seen_ids:
            edge = {**edge, "id": f"{edge_id}:merged:{index}"}
        seen_ids.add(edge["id"])
        result.append(edge)
    return result


def _build_topology_uncached() -> dict:
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    warnings: list[str] = []
    imported_count = imported_hosts(nodes, edges, warnings)
    automated_count = automated_scan_hosts(nodes, edges, warnings)
    config_count = configuration_devices(nodes, edges, warnings)
    mission_special_count = annotate_mission_partner_roles(nodes, DB_PATH)
    apply_topology_host_identities(nodes, DB_PATH)
    apply_os_overrides(
        [
            node for node in nodes.values()
            if node.get("kind") in {"host", "device", "gateway"}
        ],
        DB_PATH,
    )
    annotate_os_inferences(nodes)
    identity_nodes = [
        node for node in nodes.values()
        if node.get("kind") in {"host", "device", "gateway"}
    ]
    apply_inference_reviews(identity_nodes, DB_PATH)
    for node in identity_nodes:
        node["os_display"] = os_display(node)
    add_point_to_point_edges(nodes, edges, warnings)
    annotate_subnet_scan_observations(nodes)
    try:
        from app.saved_networks import list_saved_networks
        from app.saved_network_scope_associations import attach_scope_associations

        saved_networks = attach_scope_associations(DB_PATH, list_saved_networks(DB_PATH))
        saved_networks = [
            {**record, "scope_id": (record.get("network_scope_association") or {}).get("scope_id")}
            for record in saved_networks
        ]
        for record in saved_networks:
            scope = (record.get("network_scope_association") or {}).get("scope")
            if scope and scope["active"]:
                ensure_subnet_node(nodes, record["cidr"], {
                    **source_record("saved_network", record["name"], record["updated_at"], "/scans#savedNetworks"),
                    "scope_id": scope["scope_id"], "scope_label": scope["label"],
                })
        apply_saved_network_names(nodes, saved_networks)
    except sqlite3.Error as exc:
        warnings.append(f"Saved Network names could not be loaded for the map: {exc}")
    add_membership_edges(nodes, edges)
    # Use current names for display without rewriting historical source labels.
    mapped_scopes = {node.get("scope_id") for node in nodes.values()}
    scope_labels = {}
    if any(mapped_scopes):
        try:
            with connect_database(DB_PATH, read_only=True) as db:
                scope_labels = {
                    key: label if active else f"{label} (archived)"
                    for key, label, active in db.execute("SELECT scope_id, label, active FROM network_scopes")
                    if key in mapped_scopes and label != f"Legacy scope {key}"
                }
        except sqlite3.Error as exc:
            warnings.append(f"Network Scope names could not be loaded for the map: {exc}")
    node_list = sorted(
        nodes.values(),
        key=lambda item: (
            {"device": 0, "gateway": 1, "interface": 2, "subnet": 3, "host": 4}.get(item["kind"], 5),
            ip_sort_key(item.get("ip") or item.get("network") or item.get("address") or item.get("label")),
            str(item.get("label") or "").casefold(),
        ),
    )
    for node in node_list:
        node["sources"].sort(key=lambda item: time_key(item.get("timestamp")), reverse=True)
        node["mac_observations"].sort(
            key=lambda item: time_key(item.get("last_observed")), reverse=True
        ) if node.get("mac_observations") else None
        node["services"].sort(key=lambda item: (item.get("port") or 0, item.get("protocol") or "")) if node.get("services") else None
    summary = {
        "devices": sum(1 for node in node_list if node["kind"] == "device"),
        "gateways": sum(1 for node in node_list if node["kind"] == "gateway"),
        "interfaces": sum(1 for node in node_list if node["kind"] == "interface"),
        "subnets": sum(1 for node in node_list if node["kind"] == "subnet"),
        "hosts": sum(1 for node in node_list if node["kind"] == "host"),
        "relationships": len(edges),
        "nmap_records_read": imported_count + automated_count,
        "configuration_records_read": config_count,
        "mission_partner_identified_devices": mission_special_count,
        "mac_observations": sum(len(node.get("mac_observations") or []) for node in node_list),
        "mac_identified_hosts": sum(1 for node in node_list if node.get("mac")),
        "mac_conflicts": sum(1 for node in node_list if node.get("mac_conflict")),
        "arp_neighbors": sum(
            1 for edge in edges.values() if edge.get("relation") == "arp_neighbor"
        ),
        "topology_neighbors": sum(
            1 for edge in edges.values() if edge.get("relation") == "topology_neighbor"
        ),
        "switchport_links": sum(
            1 for edge in edges.values() if edge.get("relation") == "switchport_learning"
        ),
    }
    if not node_list:
        warnings.append("No saved Nmap or network-device records are available yet.")
    if summary["subnets"] == 0 and summary["hosts"]:
        warnings.append("Hosts are available, but no directly connected subnets were parsed from device configurations.")
    return {
        "generated_at": utc_now(),
        "summary": summary,
        "oui_database": oui_database_info(),
        "nodes": node_list,
        "scope_labels": scope_labels,
        "edges": map_edges_for_display(edges),
        "warnings": warnings,
    }


_MAP_TOPOLOGY_CACHE = NetworkEvidenceCache()


def _capture_map_topology_snapshot():
    return capture_network_evidence_snapshot(
        db_path=DB_PATH,
        config_dir=CONFIG_DIR,
        run_directory=lambda run_id: DATA_DIR / RUNS_DIR_NAME / run_id,
        prepare_manifests=lambda manifests, _queued: manifests,
        select_groups=lambda _manifests: [],
        map_only=True,
    )


def build_topology() -> dict:
    """Return one private topology built at the retained generated_at time."""
    def build(_context: dict) -> dict:
        reset_oui_database_cache()
        return _build_topology_uncached()

    return _MAP_TOPOLOGY_CACHE.get(_capture_map_topology_snapshot, build)


@router.get("")
def topology() -> dict:
    try:
        graph = annotate_reviews(DB_PATH, annotate_map_ownership(DB_PATH, build_topology()))
        return annotate_interfaces(DB_PATH, CONFIG_DIR, graph)
    except (EvidenceRetirementError, NetworkEvidenceSourceChanged) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
