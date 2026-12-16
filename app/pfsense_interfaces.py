"""Line-backed pfSense interface evidence. No device contact or ownership declarations."""
from __future__ import annotations

from collections import defaultdict
import ipaddress
import re
from xml.parsers import expat


_OUTSIDE = re.compile(r"wan|outside|external|internet|untrust|uplink|upstream|\bisp\b", re.I)
_PORT = re.compile(r"[a-zA-Z][a-zA-Z0-9_.:-]{0,63}")
_HEADER = re.compile(r"([a-zA-Z][a-zA-Z0-9_.:-]{0,63}):\s+flags[= ].*")
_COMMAND = re.compile(r"===== (.+?) =====")
_XML = {"cat /cf/conf/config.xml", "cat /conf/config.xml", "cat /etc/config.xml"}
_MAX_XML = 8 * 1024 * 1024


def outside_interface(label: str) -> bool:
    return bool(_OUTSIDE.search(label))


def prefix_from_netmask(value: str) -> int | None:
    value = value.strip().lower()
    try:
        if value.startswith("0x"):
            bits = f"{int(value, 16):032b}"
            if "01" in bits:
                return None
            return bits.count("1")
        return ipaddress.IPv4Network(f"0.0.0.0/{value}").prefixlen
    except ValueError:
        return None


def _xml_interfaces(lines, start, end):
    """Accept only direct fields of /pfsense/interfaces/{wan,lan,optN}."""
    if sum(len(lines[i]) + 1 for i in range(start, end)) > _MAX_XML:
        raise ValueError("XML section exceeds the bounded interface review")
    parser = expat.ParserCreate()
    path, records = [], {}
    address_lines = last_line = 0
    fields = {"if", "enable", "disable", "ipaddr", "subnet", "ipaddrv6", "subnetv6",
              "gateway", "gatewayv6", "descr", "fib", "vrf", "routing_instance"}
    seen_interfaces = False

    def reject(*args):
        raise ValueError("Ambiguous or unsupported pfSense XML")

    def begin(tag, attrs):
        nonlocal seen_interfaces, address_lines, last_line
        path.append(tag)
        if len(path) > 96 or path[0] != "pfsense":
            reject()
        if path == ["pfsense", "interfaces"]:
            if seen_interfaces:
                reject()
            seen_interfaces = True
        if tag == "address" and parser.CurrentLineNumber != last_line:
            address_lines += 1
            last_line = parser.CurrentLineNumber
        if path[:2] != ["pfsense", "interfaces"] or len(path) < 3:
            return
        key = path[2]
        if not re.fullmatch(r"wan|lan|opt[0-9]+", key):
            return
        if len(path) == 3:
            if attrs or key in records or len(records) >= 1024:
                reject()
            records[key] = {}
        if len(path) == 4 and tag in fields:
            if tag in records[key] or attrs:
                reject()
            records[key][tag] = [start + parser.CurrentLineNumber, ""]
        if len(path) > 4 and path[3] in fields:
            reject()

    def data(value):
        if len(path) == 4 and path[:2] == ["pfsense", "interfaces"] and path[2] in records and path[3] in fields:
            field = records[path[2]][path[3]]
            if len(field[1]) + len(value) > 1024:
                reject()
            field[1] += value

    parser.StartDoctypeDeclHandler = reject
    parser.ExternalEntityRefHandler = reject
    parser.StartElementHandler = begin
    parser.EndElementHandler = lambda tag: path.pop()
    parser.CharacterDataHandler = data
    for i in range(start, end):
        parser.Parse(lines[i] + "\n", False)
    parser.Parse("", True)
    return records, address_lines


def _address(value, length, version):
    if not re.fullmatch(r"\d{1,3}", length) or "%" in value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if (ip.version != version or not 0 < int(length) <= ip.max_prefixlen
            or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local):
        return None
    return str(ip), int(length)


def read_pfsense(lines):
    """Correlate explicit statements within one artifact, independent of section order."""
    sections = [(i, m[1].strip()) for i, line in enumerate(lines)
                if (m := _COMMAND.fullmatch(line.strip()))]
    if not sections:
        first = next((line.strip() for line in lines if line.strip()), "")
        if first.startswith(("<pfsense", "<?xml", "<!DOCTYPE")):
            sections = [(-1, "cat /cf/conf/config.xml")]
        elif _HEADER.fullmatch(first):
            sections = [(-1, "ifconfig")]
    skip, generic, physical, records = bytearray(len(lines)) if sections else None, 0, [], {}
    problems = []
    upstream_ports = set()
    xml_seen = False
    for index, (marker, command) in enumerate(sections):
        start = marker + 1
        end = sections[index + 1][0] if index + 1 < len(sections) else len(lines)
        if command in _XML:
            skip[start:end] = b"\x01" * (end - start)
            if xml_seen:
                problems.append("Multiple pfSense configurations")
                continue
            xml_seen = True
            while start < end and not lines[start].strip():
                start += 1
            try:
                records, generic = _xml_interfaces(lines, start, end)
            except (ValueError, expat.ExpatError):
                problems.append("Incomplete or ambiguous pfSense XML")
        elif command in {"ifconfig", "ifconfig -a"}:
            skip[start:end] = b"\x01" * (end - start)
            port = None
            for i in range(start, end):
                raw = lines[i]
                if re.search(r"\b(?:fib|vrf|rdomain)\b", raw, re.I) and not re.fullmatch(
                        r"\s*fib:?\s+0\s*", raw, re.I):
                    problems.append("Unresolved interface routing context")
                if header := _HEADER.fullmatch(raw):
                    port = header[1]
                    continue
                if raw and not raw[0].isspace():
                    port = None
                if not port:
                    continue
                if raw.strip().lower().startswith("description:") and outside_interface(raw):
                    upstream_ports.add(port)
                if len(raw) > 512:
                    continue
                inet = re.fullmatch(r"\s*inet\s+(\S+)\s+netmask\s+(\S+)(?:\s+broadcast\s+[0-9.]+)?\s*", raw)
                inet6 = re.fullmatch(r"\s*inet6\s+(\S+)\s+prefixlen\s+(\d+)(?:\s+(?:autoconf|temporary|secured|deprecated|pltime \d+|vltime \d+))*\s*", raw)
                if inet:
                    mask = inet[2]
                    if not re.fullmatch(r"0[xX][\da-fA-F]{8}|(?:\d{1,3}\.){3}\d{1,3}", mask):
                        continue
                    length = prefix_from_netmask(mask)
                    if not length or ('.' in mask and str(ipaddress.IPv4Network((0, length)).netmask) != mask):
                        continue
                    pair = _address(inet[1], str(length), 4)
                elif inet6:
                    pair = _address(inet6[1], inet6[2], 6)
                else:
                    continue
                if pair:
                    physical.append((port, pair, i + 1))
    if problems:
        issue = next((p for p in problems if "routing context" in p), problems[0])
        return skip, generic, [], issue

    # A physical interface can be a private WAN. Only corroborated, explicitly
    # enabled, non-upstream configuration can support an ownership hint.
    mapping = defaultdict(list)
    configured = {}
    outside_networks = set()
    for key, attrs in records.items():
        values = {k: v[1].strip() for k, v in attrs.items()}
        port = values.get("if", "")
        if any(k in values for k in ("vrf", "routing_instance")) or values.get("fib", "0") != "0":
            return skip, generic, [], "Unresolved pfSense routing context"
        if not _PORT.fullmatch(port):
            continue
        enabled = values.get("enable") in {"", "1", "true"} and "disable" not in values
        outside = (port in upstream_ports or outside_interface(" ".join((key, port, values.get("descr", ""))))
                   or bool(values.get("gateway") or values.get("gatewayv6")))
        mapping[port].append((key, enabled, outside))
        if not enabled:
            continue
        for field, prefix, version in (("ipaddr", "subnet", 4), ("ipaddrv6", "subnetv6", 6)):
            pair = _address(values.get(field, ""), values.get(prefix, ""), version)
            if pair:
                configured[port, key, version] = (pair, attrs[field][0])
                if outside:
                    outside_networks.add(ipaddress.ip_network(pair, strict=False))
    # Compact XML may be unsafe to quote as a receipt. Its explicit upstream
    # prefixes still disqualify overlapping hints within this configuration.
    blocked = set()
    for pair, _ in configured.values():
        network = ipaddress.ip_network(pair, strict=False)
        if any(network.version == other.version and network.overlaps(other) for other in outside_networks):
            blocked.add(pair)
    rows, matched = [], set()
    for port, pair, number in physical:
        keys = mapping.get(port, [])
        key, enabled, outside = keys[0] if len(keys) == 1 else ("", False, True)
        version = ipaddress.ip_address(pair[0]).version
        cfg = configured.get((port, key, version))
        agrees = bool(cfg and cfg[0] == pair)
        if agrees:
            matched.add((port, key, version))
        rows.append((port, pair, number, "freebsd_ifconfig", {
            "logical_interface": key, "configuration_line": cfg[1] if agrees else None,
            "ownership_hint": bool(enabled and agrees and not outside and pair not in blocked),
        }))
    for identity, (pair, number) in configured.items():
        if identity in matched:
            continue
        port, key, version = identity
        field = "ipaddr" if version == 4 else "ipaddrv6"
        # Never return an entire compact XML line that can contain unrelated secrets.
        if lines[number - 1].strip() != f"<{field}>{pair[0]}</{field}>":
            continue
        rows.append((port, pair, number, "pfsense_xml", {
            "logical_interface": key, "ownership_hint": False,
        }))
    return skip, generic, rows, None
