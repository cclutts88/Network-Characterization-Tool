from __future__ import annotations

from collections import Counter, defaultdict
import ipaddress
import json

from app.comparison import _explicit_port_assessed, _port_inventory, canonical_host_key, host_coverage_gaps
from app.evidence_time import time_key
from app.host_identities import retain_common_service_facts, scoped_address
from app.ip_sort import ip_sort_key
from app.identity_overrides import inference_signature
from app.os_inference import authoritative_os, infer_os_identity


DATASET_RULES = {
    "Authentication": {
        "services": ("kerberos", "kpasswd", "radius", "tacacs", "diameter", "ntlm"),
        "ports": {49, 88, 464, 1645, 1646, 1812, 1813, 3868},
        "source_types": ("nmap",),
    },
    "Directory & Identity": {
        "services": ("ldap", "ldaps", "globalcatldap", "active directory"),
        "ports": {389, 636, 3268, 3269},
        "source_types": ("nmap",),
    },
    "Remote Access & Administration": {
        "services": ("ssh", "telnet", "rdp", "ms-wbt", "vnc", "winrm", "pcanywhere", "x11"),
        "ports": {22, 23, 3389, 5800, 5900, 5901, 5985, 5986},
        "source_types": ("nmap",),
    },
    "Web Applications & APIs": {
        "services": ("http", "https", "http-proxy", "ssl/http", "web"),
        "ports": {80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888},
        "source_types": ("nmap",),
    },
    "File Sharing": {
        "services": ("smb", "microsoft-ds", "netbios-ssn", "nfs", "afp"),
        "ports": {111, 137, 138, 139, 445, 548, 2049},
        "source_types": ("nmap",),
    },
    "File Transfer": {
        "services": ("ftp", "tftp", "sftp", "scp", "rsync"),
        "inferred_services": ("ssh",),
        "ports": {20, 21, 69, 115, 873, 989, 990},
        "source_types": ("nmap",),
    },
    "Databases & Data Stores": {
        "services": (
            "mysql", "mariadb", "postgres", "ms-sql", "mssql", "oracle",
            "mongodb", "redis", "cassandra", "couchdb", "db2", "sybase",
            "elasticsearch", "opensearch",
        ),
        "ports": {1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 27017},
        "source_types": ("nmap",),
    },
    "Name Resolution": {
        "services": ("domain", "dns", "mdns", "llmnr", "netbios-ns"),
        "ports": {53, 137, 5353, 5355},
        "source_types": ("nmap",),
    },
    "Address Assignment": {
        "services": ("bootps", "bootpc", "dhcp", "dhcpv6"),
        "ports": {67, 68, 546, 547},
        "source_types": ("nmap",),
    },
    "Network Management": {
        "services": ("snmp", "netconf", "restconf", "gnmi"),
        "ports": {161, 162, 830, 9339},
        "source_types": ("nmap", "network_device"),
    },
    "Monitoring, Logging & Security": {
        "services": (
            "syslog", "zabbix", "nagios", "nrpe", "splunk", "beats",
            "kibana", "prometheus", "grafana",
        ),
        "ports": {514, 5044, 5601, 5666, 6514, 9090, 10050, 10051},
        "source_types": ("nmap",),
    },
    "VPN & Tunneling": {
        "services": ("isakmp", "ike", "ipsec", "openvpn", "wireguard", "pptp", "l2tp", "sstp"),
        "ports": {500, 1194, 1701, 1723, 4500, 51820},
        "source_types": ("nmap", "network_device"),
    },
    "Proxies, Gateways & Load Balancers": {
        "services": ("socks", "squid", "http-proxy", "haproxy", "load balancer", "reverse proxy"),
        "ports": {1080, 3128},
        "source_types": ("nmap",),
    },
    "Email & Messaging": {
        "services": (
            "smtp", "submission", "pop3", "imap", "amqp", "rabbitmq",
            "kafka", "xmpp",
        ),
        "ports": {25, 110, 143, 465, 587, 993, 995, 5222, 5269, 5671, 5672, 9092},
        "source_types": ("nmap",),
    },
    "Virtualization & Containers": {
        "services": (
            "vmware", "vcenter", "docker", "kubernetes", "kube", "libvirt",
            "proxmox", "openstack",
        ),
        "ports": {902, 903, 2375, 2376, 6443, 8006, 10250, 16509},
        "source_types": ("nmap",),
    },
    "Backup & Storage": {
        "services": ("iscsi", "ndmp", "bacula", "veeam", "backup", "storage"),
        "ports": {3260, 9101, 9102, 9103, 10000},
        "source_types": ("nmap",),
    },
    "Development & Automation": {
        "services": ("git", "svn", "jenkins", "gitea", "gitlab", "artifactory", "nexus repository"),
        "ports": {3690, 9418},
        "source_types": ("nmap",),
    },
    "Time Synchronization": {
        "services": ("ntp", "ptp", "precision time"),
        "ports": {123, 319, 320},
        "source_types": ("nmap",),
    },
    "Voice, Video & Collaboration": {
        "services": ("sip", "h323", "rtsp", "mgcp", "voip"),
        "ports": {554, 1720, 2427, 2727, 5060, 5061},
        "source_types": ("nmap",),
    },
    "Printing & Imaging": {
        "services": ("ipp", "printer", "jetdirect", "pdl-datastream", "lpd"),
        "ports": {515, 631, 9100},
        "source_types": ("nmap",),
    },
    "Discovery & Device Advertisement": {
        "services": ("ssdp", "upnp", "ws-discovery", "slp", "mdns"),
        "ports": {427, 1900, 3702, 5353},
        "source_types": ("nmap",),
    },
    "IoT & Building Automation": {
        "services": ("mqtt", "coap", "bacnet", "home assistant", "building automation"),
        "ports": {1883, 5683, 5684, 8883, 47808},
        "source_types": ("nmap",),
    },
    "Industrial / OT": {
        "services": (
            "modbus", "dnp3", "ethernet-ip", "enip", "s7", "opcua",
            "bacnet", "iec-104", "fox",
        ),
        "ports": {102, 502, 1911, 2404, 4840, 20000, 44818, 47808},
        "source_types": ("nmap",),
    },
    "Routing & Network Control Plane": {
        "services": ("bgp", "ospf", "rip", "bfd", "ldp", "isis", "vrrp"),
        "ports": {179, 520, 521, 646, 3784, 3785},
        "source_types": ("nmap", "network_device"),
    },
    "Firewall, NAT & Policy": {
        "services": ("firewall", "pfsense", "opnsense", "pan-os", "fortigate", "cisco asa"),
        "ports": set(),
        "source_types": ("network_device",),
    },
}

# CATEGORY_RULES remains as a compatibility alias for older integrations while
# the analyst-facing language uses datasets.
CATEGORY_RULES = DATASET_RULES
OTHER_DATASET = "Unknown / Other Service"
DATASET_ORDER = (*DATASET_RULES.keys(), OTHER_DATASET)
CATEGORY_ORDER = DATASET_ORDER
STATE_ORDER = ("exposed", "inferred", "observed", "correlated", "configuration")
UNKNOWN_IDENTITY = {"", "unknown", "unclassified", "unknown server"}


def _port_number(port: dict) -> int:
    try:
        return int(port.get("port") or 0)
    except (TypeError, ValueError):
        return 0


def _service_text(port: dict) -> str:
    return " ".join(
        str(port.get(field) or "").strip().lower()
        for field in ("service", "product")
    ).strip()


def _scope_subnet(ip_value: object, subnets: list[str] | None) -> str:
    try:
        address = ipaddress.ip_address(str(ip_value or ""))
    except ValueError:
        return "Unmapped"
    matches = []
    for value in subnets or []:
        try:
            network = ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            matches.append(network)
    if not matches:
        return "Unmapped"
    return str(max(matches, key=lambda network: network.prefixlen))


def _configured_subnet(node: dict) -> str:
    """Choose the most relevant configured network for a topology device."""
    try:
        management_ip = ipaddress.ip_address(str(node.get("ip") or ""))
    except ValueError:
        management_ip = None
    networks = []
    for interface in node.get("interfaces") or []:
        try:
            network = ipaddress.ip_interface(str(interface.get("address") or "")).network
        except ValueError:
            continue
        if network.is_loopback:
            continue
        networks.append(network)
    if not networks:
        return "Unmapped"
    containing = [
        network for network in networks
        if management_ip and management_ip.version == network.version and management_ip in network
    ]
    return str(max(containing, key=lambda network: network.prefixlen) if containing else networks[0])


def _configuration_categories(node: dict) -> list[tuple[str, list[str]]]:
    """Map explicit retained device roles to non-port configuration evidence."""
    role = str(node.get("role") or "").strip().lower()
    interfaces = len(node.get("interfaces") or [])
    routes = len(node.get("routes") or [])
    categories = []
    if role == "router":
        basis = ["retained device configuration identifies a router"]
        if interfaces:
            basis.append(f"{interfaces} configured interface{'s' if interfaces != 1 else ''}")
        if routes:
            basis.append(f"{routes} retained route{'s' if routes != 1 else ''}")
        categories.append(("Routing & Network Control Plane", basis))
    if role == "firewall":
        basis = ["retained device configuration identifies a firewall"]
        if interfaces:
            basis.append(f"{interfaces} configured interface{'s' if interfaces != 1 else ''}")
        categories.append(("Firewall, NAT & Policy", basis))
    if role == "switch":
        basis = ["retained device configuration identifies a switch"]
        if interfaces:
            basis.append(f"{interfaces} configured interface{'s' if interfaces != 1 else ''}")
        categories.append(("Routing & Network Control Plane", basis))
    return categories


def _device_type(host: dict, categories: set[str]) -> str:
    explicit = str(host.get("device_type") or host.get("role") or "").strip()
    identity = " ".join(
        [
            *(
                str(host.get(field) or "").strip().lower()
                for field in ("os", "os_group", "vendor")
            ),
            *(
                _service_text(item) for item in (host.get("ports") or [])
            ),
        ]
    )
    for marker, label in (
        ("pfsense", "Firewall"), ("opnsense", "Firewall"),
        ("fortigate", "Firewall"), ("cisco asa", "Firewall"),
        ("firewall", "Firewall"), ("vyos", "Router"),
        ("router", "Router"), ("switch", "Switch"),
        ("access point", "Wireless access point"), ("printer", "Printer"),
        ("phone", "Phone"),
    ):
        if marker in identity:
            return label
    if explicit.casefold() not in {
        "", "unknown", "unclassified", "general purpose", "general-purpose"
    }:
        return explicit.replace("_", " ").title()
    for marker, label in (
        ("workstation", "Workstation"), ("server", "Server"),
    ):
        if marker in identity:
            return label
    for category, label in (
        ("Authentication", "Authentication server"),
        ("Directory & Identity", "Identity server"),
        ("Databases & Data Stores", "Database server"),
        ("Email & Messaging", "Messaging server"), ("File Sharing", "File server"),
        ("File Transfer", "File-transfer host"),
        ("Virtualization & Containers", "Virtualization host"),
        ("Printing & Imaging", "Printer"),
        ("Industrial / OT", "Industrial / OT device"),
        ("IoT & Building Automation", "IoT / building device"),
        ("Network Management", "Network device"),
        ("Web Applications & APIs", "Web host"),
        ("Remote Access & Administration", "Remote-access host"),
    ):
        if category in categories:
            return label
    return "Unclassified"


def _apply_host_os_identity(host: dict) -> None:
    """Attach a display/filter identity while retaining the original OS fields."""
    direct = authoritative_os(host)
    inference = infer_os_identity(host) if not direct else None
    host["os_inference"] = inference
    review = host.get("os_inference_review") or {}
    if review and inference:
        review["current"] = review.get("inference_signature") == inference_signature(inference)
    dismissed = review.get("current") and review.get("status") == "dismissed"
    host["os_display"] = direct or (
        None if dismissed else (inference or {}).get("display")
    ) or "Unclassified"
    host["os_filter"] = host["os_display"]


def _facet_values(items: list[dict], field: str) -> list[dict]:
    counts = Counter(str(item.get(field) or "Unclassified") for item in items)
    return [
        {"name": name, "host_count": count}
        for name, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def _summarize_hunting(
    hosts: list[dict], findings: list[dict], *, source: dict, warnings: list[str]
) -> dict:
    findings.sort(key=lambda item: (
        ip_sort_key(item.get("ip") or item.get("hostname")),
        CATEGORY_ORDER.index(item["category"]),
        int(item.get("port") or 0),
        item.get("protocol") or "",
    ))
    hosts.sort(key=lambda item: ip_sort_key(item.get("ip") or item.get("hostname")))
    category_counts = Counter(item["category"] for item in findings)
    state_counts = Counter(
        state for item in findings for state in item["evidence_states"]
    )
    active_datasets = [
        {"name": name, "finding_count": category_counts.get(name, 0)}
        for name in DATASET_ORDER
        if category_counts.get(name)
    ]
    return {
        "status": "hunting_complete",
        "source": source,
        "host_count": len(hosts),
        "nmap_host_count": sum(
            1 for item in hosts if item.get("evidence_origin") != "configuration_only"
        ),
        "configuration_device_count": sum(
            1 for item in hosts if item.get("has_configuration_evidence")
        ),
        "configuration_only_device_count": sum(
            1 for item in hosts if item.get("evidence_origin") == "configuration_only"
        ),
        "hosts_with_findings_count": sum(
            1 for item in hosts if item.get("finding_count")
        ),
        "finding_count": len(findings),
        "nonstandard_finding_count": sum(
            1 for item in findings if item["nonstandard_port"]
        ),
        "datasets": active_datasets,
        "categories": active_datasets,
        "dataset_catalog": [
            {
                "name": name,
                "active": bool(category_counts.get(name)),
                "finding_count": category_counts.get(name, 0),
                "source_types": list(
                    DATASET_RULES.get(name, {}).get("source_types", ("nmap",))
                ),
            }
            for name in DATASET_ORDER
        ],
        "capability_states": {
            state: state_counts.get(state, 0) for state in STATE_ORDER
        },
        "facets": {
            "operating_systems": _facet_values(hosts, "os_filter"),
            "subnets": _facet_values(hosts, "subnet"),
            "device_types": _facet_values(hosts, "device_type"),
        },
        "hosts": hosts,
        "findings": findings,
        "warnings": list(dict.fromkeys(warnings)),
    }


def categorize_port(port: dict) -> list[dict]:
    """Classify one open service using independent port and fingerprint signals."""
    number = _port_number(port)
    service_text = _service_text(port)
    categories = []
    for category, rules in CATEGORY_RULES.items():
        service_matches = sorted({
            marker for marker in rules["services"] if marker in service_text
        })
        inferred_service_matches = sorted({
            marker for marker in rules.get("inferred_services", ())
            if marker in service_text
        })
        port_matches = number in rules["ports"]
        if not service_matches and not inferred_service_matches and not port_matches:
            continue
        if service_matches and port_matches:
            capability_state = "correlated"
        elif service_matches:
            capability_state = "observed"
        else:
            capability_state = "inferred"
        evidence_states = ["exposed"]
        if port_matches or inferred_service_matches:
            evidence_states.append("inferred")
        if service_matches:
            evidence_states.append("observed")
        if service_matches and port_matches:
            evidence_states.append("correlated")
        basis = []
        if port_matches:
            basis.append(f"port {number}/{str(port.get('protocol') or '').lower()}")
        if service_matches:
            basis.append("fingerprint: " + ", ".join(service_matches))
        if inferred_service_matches:
            basis.append(
                "capability inference: SSH may provide SCP/SFTP file transfer"
            )
        categories.append({
            "category": category,
            "capability_state": capability_state,
            "evidence_states": evidence_states,
            "standard_port": port_matches,
            "nonstandard_port": bool(service_matches and not port_matches),
            "match_basis": basis,
        })
    if categories:
        return categories
    return [{
        "category": OTHER_DATASET,
        "capability_state": "exposed",
        "evidence_states": ["exposed"],
        "standard_port": False,
        "nonstandard_port": False,
        "match_basis": ["scan port observation"],
    }]


def _service_observations(findings: list[dict]) -> list[dict]:
    """Collapse capability rows without losing a nonstandard-port observation."""
    services: dict[tuple, dict] = {}
    for finding in findings:
        item = {
            "port": finding.get("port"),
            "protocol": finding.get("protocol"),
            "service": finding.get("service"),
            "product": finding.get("product"),
            "version": finding.get("version"),
            "nonstandard_port": bool(finding.get("nonstandard_port")),
        }
        key = tuple(item[field] for field in (
            "port", "protocol", "service", "product", "version"
        ))
        if key in services:
            services[key]["nonstandard_port"] = bool(
                services[key]["nonstandard_port"] or item["nonstandard_port"]
            )
        else:
            services[key] = item
    return list(services.values())


def build_hunting_analysis(
    analysis: dict,
    *,
    evidence: dict | None = None,
    subnets: list[str] | None = None,
) -> dict:
    if analysis.get("_scan_parts"):
        return _multipart_hunt(analysis, evidence or {}, subnets)
    findings = []
    hosts = []
    for host in analysis.get("hosts", []) or []:
        host_findings = []
        for port in host.get("ports", []) or []:
            if port.get("state") not in (None, "", "open", "open|filtered"):
                continue
            for classification in categorize_port(port):
                finding = {
                    "host_key": canonical_host_key(host),
                    "ip": host.get("ip"),
                    "scope_id": host.get("scope_id"),
                    "scope_label": host.get("scope_label"),
                    "hostname": host.get("hostname"),
                    "analyst_hostname": host.get("analyst_hostname"),
                    "mac": host.get("mac"),
                    "vendor": host.get("vendor"),
                    "os": host.get("os"),
                    "os_group": host.get("os_group"),
                    "scanner_os": host.get("scanner_os") or host.get("os"),
                    "effective_os": host.get("effective_os"),
                    "analyst_os_override": host.get("analyst_os_override"),
                    "os_disagreement": bool(host.get("os_disagreement")),
                    "os_inference_review": host.get("os_inference_review"),
                    "protocol": str(port.get("protocol") or "").lower(),
                    "port": _port_number(port),
                    "state": port.get("state") or None,
                    "service": port.get("service"),
                    "product": port.get("product"),
                    "version": port.get("version"),
                    "outlier": bool(port.get("outlier")),
                    **classification,
                }
                findings.append(finding)
                host_findings.append(finding)
        categories = {item["category"] for item in host_findings}
        subnet = _scope_subnet(host.get("ip"), subnets)
        os_group = str(host.get("os_group") or "Unclassified").strip()
        device_type = _device_type(host, categories)
        os_identity = dict(host)
        os_identity["os_group"] = os_group
        os_identity["device_type"] = device_type
        _apply_host_os_identity(os_identity)
        source_refs = list((evidence or {}).get("evidence", {}).get("sources") or [])
        observed_at = (evidence or {}).get("completed_at") or None
        raw_coverages = list(host.get("scan_coverages") or [])
        if not raw_coverages and analysis.get("coverage"):
            raw_coverages = [analysis["coverage"]]
        # Keep run-level coverage limits off the reusable XML result. Apply
        # them to this host before combining it with other evidence groups.
        incomplete = set((analysis.get("coverage") or {}).get("incomplete_protocols") or [])
        incomplete.update((analysis.get("phase_host_gaps") or {}).get(host.get("ip"), []))
        scan_coverages = [
            {
                **coverage,
                **({"incomplete_protocols": sorted(incomplete)} if incomplete else {}),
                "source_refs": source_refs,
                "observed_at": observed_at,
            }
            for coverage in raw_coverages
        ]
        for finding in host_findings:
            finding.update({
                "subnet": subnet,
                "device_type": device_type,
                "os_display": os_identity["os_display"],
                "os_filter": os_identity["os_filter"],
                "os_inference": os_identity["os_inference"],
                "source_refs": source_refs,
                "last_observed": observed_at,
            })
        hosts.append({
            "host_key": canonical_host_key(host),
            "ip": host.get("ip"),
            "scope_id": host.get("scope_id"),
            "scope_label": host.get("scope_label"),
            "hostname": host.get("hostname"),
            "analyst_hostname": host.get("analyst_hostname"),
            "hostname_aliases": list(host.get("hostname_aliases") or []),
            "hostname_origin": host.get("hostname_origin"),
            "hostname_conflict": bool(host.get("hostname_conflict")),
            "mac": host.get("mac"),
            "vendor": host.get("vendor"),
            "os": host.get("os"),
            "scanner_os": host.get("scanner_os") or host.get("os"),
            "effective_os": host.get("effective_os"),
            "analyst_os_override": host.get("analyst_os_override"),
            "os_disagreement": bool(host.get("os_disagreement")),
            "os_inference_review": host.get("os_inference_review"),
            "os_group": os_group,
            "os_display": os_identity["os_display"],
            "os_filter": os_identity["os_filter"],
            "os_inference": os_identity["os_inference"],
            "subnet": subnet,
            "device_type": device_type,
            **_host_service_summary(host_findings, categories),
            "state": host.get("state"),
            "observed_ports": list(host.get("observed_ports") or []),
            "scan_coverages": scan_coverages,
            "evidence_origin": "nmap",
            "has_configuration_evidence": False,
            "source_refs": source_refs,
            "last_observed": observed_at,
        })
    return _summarize_hunting(
        hosts,
        findings,
        source=evidence or {},
        warnings=list(analysis.get("warnings") or []),
    )


def _host_service_summary(host_findings, categories):
    return {
        "categories": sorted(
            categories, key=lambda item: CATEGORY_ORDER.index(item)
        ),
        "protocols": sorted({
            item["protocol"] for item in host_findings if item.get("protocol")
        }),
        "services": _service_observations(host_findings),
        "nonstandard_port": any(
            item.get("nonstandard_port") for item in host_findings
        ),
        "capability_states": [
            state for state in STATE_ORDER
            if any(state in item["evidence_states"] for item in host_findings)
        ],
        "finding_count": len(host_findings),
    }


def _multipart_hunt(analysis, evidence, subnets):
    """Keep per-service sources exact and retain group-wide coverage dependencies."""
    refs = (evidence.get("evidence") or {}).get("sources") or []
    by_run = {ref["run_id"]: ref for ref in refs}
    parts = []
    for run, hosts in analysis["_scan_parts"]:
        ref = by_run[run]
        partial = {"hosts": hosts, "coverage": analysis.get("coverage"),
                   "phase_host_gaps": analysis.get("phase_host_gaps")}
        parts.append(build_hunting_analysis(
            partial, evidence={"evidence": {"sources": [ref]}, "completed_at": ref.get("timestamp")},
            subnets=subnets,
        ))
    hosts, findings, _ = _merge_hunt_rows(parts, multipart=True)
    original = {canonical_host_key(host): host for host in analysis.get("hosts") or []}
    services = defaultdict(list)
    for service in findings:
        services[service["host_key"]].append(service)
    for host in hosts:
        key = host["host_key"]
        host["source_refs"] = list(refs)
        host["observed_ports"] = list(original[key].get("observed_ports") or [])
        categories = {item["category"] for item in services[key]}
        host.update(_host_service_summary(services[key], categories))
        if not host.get("mixed_identity"):
            host["device_type"] = _device_type(host, categories)
        for coverage in host["scan_coverages"]:
            coverage["source_refs"] = list(refs)
    return _summarize_hunting(hosts, findings, source=evidence, warnings=list(analysis.get("warnings") or []))


def merge_hunting_analyses(
    analyses: list[dict], *, source: dict | None = None
) -> dict:
    """Combine newest-first hunting results while retaining one current host/service view."""
    hosts, findings, warnings = _merge_hunt_rows(analyses)
    return _summarize_hunting(hosts, findings, source=source or {}, warnings=warnings)


def _merge_hunt_rows(analyses, *, multipart=False):
    hosts: dict[str, dict] = {}
    observed_macs = defaultdict(set)
    findings: dict[tuple[str, str, int, str], dict] = {}
    warnings = []
    for analysis in analyses:
        warnings.extend(analysis.get("warnings") or [])
        for host in analysis.get("hosts") or []:
            key = str(host.get("host_key") or "")
            if not key:
                continue
            if host.get("mac"):
                observed_macs[key].add(host["mac"].casefold().replace("-", ":"))
            if key not in hosts:
                hosts[key] = dict(host, source_refs=list(host.get("source_refs") or []),
                                  scan_coverages=list(host.get("scan_coverages") or []))
            else:
                if multipart:
                    combined = hosts[key]
                    retain_common_service_facts(combined, host)
                    if combined.get("mixed_identity"):
                        combined.update(hostname_origin=None, hostname_aliases=[], hostname_conflict=True)
                    if time_key(host.get("last_observed")) > time_key(combined.get("last_observed")):
                        combined["last_observed"] = host["last_observed"]
                if host.get("mac_conflict") or len(observed_macs[key]) > 1:
                    hosts[key]["mac_conflict"] = True
                known_sources = {
                    item.get("url") for item in hosts[key].get("source_refs") or []
                }
                hosts[key].setdefault("source_refs", []).extend(
                    item for item in host.get("source_refs") or []
                    if item.get("url") not in known_sources
                )
                known_coverages = {
                    json.dumps(item, sort_keys=True, default=str)
                    for item in hosts[key].get("scan_coverages") or []
                }
                hosts[key].setdefault("scan_coverages", []).extend(
                    item for item in host.get("scan_coverages") or []
                    if json.dumps(item, sort_keys=True, default=str)
                    not in known_coverages
                )
        for finding in analysis.get("findings") or []:
            key = _finding_key(finding)
            if key not in findings:
                findings[key] = dict(finding, source_refs=list(finding.get("source_refs") or []))
            else:
                retain_common_service_facts(findings[key], finding)
                if multipart:
                    combined = findings[key]
                    if time_key(finding.get("last_observed")) > time_key(combined.get("last_observed")):
                        combined["last_observed"] = finding["last_observed"]
                    if combined.get("state") != finding.get("state"):
                        combined["state"] = "open|filtered"
                known_sources = {
                    item.get("url") for item in findings[key].get("source_refs") or []
                }
                findings[key].setdefault("source_refs", []).extend(
                    item for item in finding.get("source_refs") or []
                    if item.get("url") not in known_sources
                )
    return list(hosts.values()), list(findings.values()), warnings


def correlate_hunting_identity(
    result: dict, topology: dict, *, include_configuration_devices: bool = False
) -> dict:
    """Add attributable topology identity without replacing direct scan evidence."""
    nodes_by_ip = {}
    conflicting_addresses = set()
    for node in topology.get("nodes") or []:
        for value in [node.get("ip"), *(node.get("addresses") or [])]:
            if value:
                address = scoped_address(node, value)
                if node.get("mac_conflict") or (
                    address in nodes_by_ip and nodes_by_ip[address] is not node
                ):
                    conflicting_addresses.add(address)
                nodes_by_ip[address] = node

    hosts = [dict(item, source_refs=list(item.get("source_refs") or []))
             for item in result.get("hosts") or []]
    hosts_by_key = {}
    hosts_by_ip = {}
    for host in hosts:
        key = str(host.get("host_key") or "")
        hosts_by_key[key] = host
        if host.get("ip"):
            hosts_by_ip[scoped_address(host)] = host
        direct_mac = str(host.get("mac") or "").strip()
        if direct_mac:
            # A grouped result may not identify which XML supplied the MAC.
            refs = host.get("source_refs") or []
            source_ref = refs[0] if len(refs) == 1 else {}
            host["mac_provenance"] = {
                "indirect": False,
                "origin": "Selected Nmap scan",
                "source_kind": "nmap",
                "source_label": source_ref.get("label") or "Scan evidence (exact file unknown)",
                "source_url": source_ref.get("url"),
                "timestamp": source_ref.get("timestamp"),
                "detail": "MAC address reported directly in the selected Nmap evidence.",
            }
        node = nodes_by_ip.get(scoped_address(host))
        if not node or host.get("mixed_identity"):
            continue
        if scoped_address(host) in conflicting_addresses or (direct_mac and any(
            item.get("mac") and item["mac"].casefold() != direct_mac.casefold()
            for item in node.get("mac_observations") or []
        )):
            host["mac_conflict"] = True
        if direct_mac and node.get("mac") and direct_mac.casefold().replace("-", ":") != node["mac"].casefold().replace("-", ":"):
            host["mac_conflict"] = True
        # Selected scans already have source-checked names. A current Map label
        # cannot fill an unnamed historical observation, even for the same MAC.
        if not host.get("vendor") and node.get("vendor"):
            host["vendor"] = node["vendor"]
        if not host.get("os") and node.get("os"):
            host["os"] = node["os"]
        role = str(node.get("role") or "").strip()
        if role.casefold() in {"router", "firewall", "switch"}:
            host["device_type"] = role.replace("_", " ").title()
        if direct_mac:
            continue
        observations = [
            item for item in (node.get("mac_observations") or []) if item.get("mac")
        ]
        observations.sort(
            key=lambda item: (
                item.get("source_kind") == "arp_neighbor_table",
                item.get("source_kind") in {
                    "device_configuration", "configuration_output", "lldp_cdp_neighbor",
                },
                time_key(item.get("last_observed")),
            ),
            reverse=True,
        )
        if not observations:
            continue
        observation = observations[0]
        host["mac"] = observation.get("mac")
        if not host.get("vendor") and observation.get("vendor"):
            host["vendor"] = observation["vendor"]
        is_neighbor = observation.get("source_kind") == "arp_neighbor_table"
        detail_parts = [
            "MAC address was correlated by IP and was not reported in the selected Nmap scan.",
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
            "detail": " ".join(item for item in detail_parts if item),
        }

    findings = []
    for item in result.get("findings") or []:
        finding = dict(item)
        identity = hosts_by_key.get(str(finding.get("host_key") or ""), {})
        # A merged address can span different devices. Keep each service's
        # original identity (including blanks) and its own capture links.
        if not finding.get("mixed_identity") and finding.get("source_refs") == identity.get("source_refs"):
            for field in ("mac", "vendor", "device_type", "mac_provenance"):
                if identity.get(field) not in (None, "", {}):
                    finding[field] = identity[field]
        findings.append(finding)

    if include_configuration_devices:
        for node in topology.get("nodes") or []:
            if node.get("kind") != "device":
                continue
            configuration_sources = [
                dict(item) for item in (node.get("sources") or [])
                if item.get("kind") in {"device_configuration", "configuration_output"}
            ]
            if not configuration_sources:
                continue
            addresses = [
                str(value) for value in [node.get("ip"), *(node.get("addresses") or [])]
                if value
            ]
            host = next((hosts_by_ip[key] for value in addresses
                         if (key := scoped_address(node, value)) in hosts_by_ip), None)
            role = str(node.get("role") or "network_device").strip()
            timestamp = max(
                (item.get("timestamp") for item in configuration_sources if time_key(item.get("timestamp"))),
                key=time_key, default="",
            ) or None
            if host is None:
                host_key = f"configuration:{node.get('id') or node.get('ip') or node.get('hostname')}"
                os_name = str(node.get("os") or "").strip()
                os_filter = os_name if os_name.lower() not in UNKNOWN_IDENTITY else "Unclassified"
                host = {
                    "host_key": host_key,
                    "ip": node.get("ip"),
                    "scope_id": node.get("scope_id"),
                    "scope_label": node.get("scope_label"),
                    "hostname": node.get("hostname") or node.get("label"),
                    "mac": node.get("mac"),
                    "vendor": node.get("vendor"),
                    "os": node.get("os"),
                    "scanner_os": node.get("scanner_os") or node.get("os"),
                    "effective_os": node.get("effective_os"),
                    "analyst_os_override": node.get("analyst_os_override"),
                    "os_disagreement": bool(node.get("os_disagreement")),
                    "os_inference_review": node.get("os_inference_review"),
                    "os_group": "Network device",
                    "os_filter": os_filter,
                    "subnet": _configured_subnet(node),
                    "device_type": role.replace("_", " ").title(),
                    "categories": [],
                    "protocols": ["configuration"],
                    "services": [],
                    "nonstandard_port": False,
                    "capability_states": ["configuration"],
                    "finding_count": 0,
                    "evidence_origin": "configuration_only",
                    "has_configuration_evidence": True,
                    "source_refs": configuration_sources,
                    "last_observed": timestamp,
                }
                hosts.append(host)
                hosts_by_key[host_key] = host
                for value in addresses:
                    hosts_by_ip[scoped_address(host, value)] = host
            else:
                host["has_configuration_evidence"] = True
                host["evidence_origin"] = "nmap_and_configuration"
                known_urls = {item.get("url") for item in host.get("source_refs") or []}
                host.setdefault("source_refs", []).extend(
                    item for item in configuration_sources if item.get("url") not in known_urls
                )
                if time_key(timestamp) > time_key(host.get("last_observed")):
                    host["last_observed"] = timestamp

            if any(scoped_address(node, value) in conflicting_addresses for value in addresses):
                host["mac_conflict"] = True
            configuration_findings = []
            for category, basis in _configuration_categories(node):
                configuration_findings.append({
                    "host_key": host["host_key"],
                    "scope_id": host.get("scope_id"),
                    "scope_label": host.get("scope_label"),
                    "ip": host.get("ip"),
                    "hostname": host.get("hostname"),
                    "mac": host.get("mac"),
                    "vendor": host.get("vendor"),
                    "os": host.get("os"),
                    "os_group": host.get("os_group"),
                    "os_filter": host.get("os_filter"),
                    "subnet": host.get("subnet"),
                    "device_type": host.get("device_type"),
                    "protocol": "configuration",
                    "port": None,
                    "state": "retained",
                    "service": f"{role.replace('_', ' ')} configuration",
                    "product": node.get("vendor"),
                    "version": None,
                    "outlier": False,
                    "category": category,
                    "capability_state": "configuration",
                    "evidence_states": ["configuration"],
                    "evidence_kind": "device_configuration",
                    "standard_port": False,
                    "nonstandard_port": False,
                    "match_basis": basis,
                    "source_refs": configuration_sources,
                    "last_observed": timestamp,
                })
            findings.extend(configuration_findings)
            if configuration_findings:
                categories = set(host.get("categories") or [])
                categories.update(item["category"] for item in configuration_findings)
                host["categories"] = sorted(
                    categories, key=lambda item: CATEGORY_ORDER.index(item)
                )
                host["finding_count"] = int(host.get("finding_count") or 0) + len(configuration_findings)
                if "configuration" not in (host.get("capability_states") or []):
                    host.setdefault("capability_states", []).append("configuration")
        for finding in findings:
            identity = hosts_by_key.get(str(finding.get("host_key") or ""), {})
            for field in ("evidence_origin", "has_configuration_evidence"):
                if field in identity:
                    finding[field] = identity[field]
    for host in hosts:
        _apply_host_os_identity(host)
    for finding in findings:
        identity = hosts_by_key.get(str(finding.get("host_key") or ""), {})
        if finding.get("mixed_identity") or finding.get("source_refs") != identity.get("source_refs"):
            continue
        for field in (
            "os", "scanner_os", "effective_os", "analyst_os_override",
            "os_disagreement", "os_inference_review", "os_group", "os_display",
            "os_filter", "os_inference",
        ):
            if field in identity:
                finding[field] = identity[field]
    return _summarize_hunting(
        hosts,
        findings,
        source=result.get("source") or {},
        warnings=list(result.get("warnings") or []),
    )


def _finding_key(item: dict) -> tuple[str, str, int, str]:
    return (
        str(item.get("host_key") or ""),
        str(item.get("protocol") or ""),
        int(item.get("port") or 0),
        str(item.get("category") or ""),
    )


def compare_hunting_results(before: dict, after: dict) -> dict:
    # Use the address inventory, including hosts with no classified findings.
    earlier = {h["host_key"]: h for h in before.get("hosts", []) if h.get("host_key")}
    later = {h["host_key"]: h for h in after.get("hosts", []) if h.get("host_key")}
    gaps = host_coverage_gaps(earlier, later)
    comparable = earlier.keys() & later.keys()

    def assessed_findings(result: dict) -> dict:
        return {_finding_key(item): item for item in result.get("findings", [])
                if item.get("host_key") in comparable}

    old, new = assessed_findings(before), assessed_findings(after)
    # A finding can be absent because the other scan never checked its port.
    # Index once per host and keep unsupported transitions for review.
    not_assessed = []

    def supported_changes(observed, opposite, peers, side):
        ports = {}
        changes = []
        for key in sorted(observed.keys() - opposite.keys()):
            address, protocol, port, _ = key
            peer = peers[address]
            if address not in ports:
                ports[address] = _port_inventory(peer)
            state = ports[address].get((protocol, port), {}).get("state")
            verified = state == "open" or (
                state in {"closed", "filtered"}
                and any(not item.get("host_timed_out")
                        and _explicit_port_assessed({"coverage": item}, protocol, port)[0]
                        for item in peer.get("scan_coverages") or [])
            )
            if verified:
                changes.append(observed[key])
            else:
                not_assessed.append({"finding": observed[key], "observed_side": side})
        return changes

    added = supported_changes(new, old, earlier, "after")
    removed = supported_changes(old, new, later, "before")
    changed = []
    watched_fields = (
        "capability_state", "evidence_states", "service", "product", "version",
        "state", "nonstandard_port",
    )
    for key in sorted(old.keys() & new.keys()):
        changes = {
            field: {"before": old[key].get(field), "after": new[key].get(field)}
            for field in watched_fields
            if old[key].get(field) != new[key].get(field)
        }
        if changes:
            changed.append({"finding": new[key], "changes": changes})

    def categories_by_host(findings) -> dict[str, set[str]]:
        values: defaultdict[str, set[str]] = defaultdict(set)
        for item in findings:
            values[str(item.get("host_key") or "")].add(str(item.get("category") or ""))
        return values

    old_hosts, new_hosts = categories_by_host(old.values()), categories_by_host(new.values())
    gains, losses = categories_by_host(added), categories_by_host(removed)
    uncertain = categories_by_host(entry["finding"] for entry in not_assessed)
    host_category_changes = []
    for host_key in sorted(gains.keys() | losses.keys()):
        categories_added = sorted(gains[host_key] - old_hosts[host_key] - uncertain[host_key])
        categories_removed = sorted(losses[host_key] - new_hosts[host_key] - uncertain[host_key])
        if categories_added or categories_removed:
            host_category_changes.append({
                "host_key": host_key,
                "categories_added": categories_added,
                "categories_removed": categories_removed,
            })
    return {
        "status": "hunting_comparison_complete",
        "before": before.get("source") or {},
        "after": after.get("source") or {},
        "summary": {
            "findings_added": len(added),
            "findings_removed": len(removed),
            "findings_not_assessed": len(not_assessed),
            "findings_changed": len(changed),
            "hosts_with_category_changes": len(host_category_changes),
            "hosts_not_assessed": len(gaps),
        },
        "findings_added": added,
        "findings_removed": removed,
        "findings_not_assessed": not_assessed,
        "findings_changed": changed,
        "host_category_changes": host_category_changes,
        "hosts_not_assessed": [
            {"key": key, "ip": (earlier if side == "before" else later)[key].get("ip"),
             "observed_side": side, "classification": "not_assessed"}
            for key, side in gaps.items()
        ],
    }
