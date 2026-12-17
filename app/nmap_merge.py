"""One serializer for the retained Nmap aggregate and read-only verification."""

import xml.etree.ElementTree as ET


def write_merged_xml(roots, destination) -> int:
    merged_attributes = dict(roots[0].attrib)
    merged_attributes["nct_source"] = "protocol-phase-merge"
    merged_attributes["nct_phase_count"] = str(len(roots))
    merged = ET.Element("nmaprun", merged_attributes)
    for root in roots:
        for scaninfo in root.findall("scaninfo"):
            merged.append(ET.fromstring(ET.tostring(scaninfo, encoding="unicode")))
    hosts: dict[str, ET.Element] = {}
    for root in roots:
        for host in root.findall("host"):
            address = next(
                (
                    item.get("addr")
                    for item in host.findall("address")
                    if item.get("addrtype") == "ipv4" and item.get("addr")
                ),
                ET.tostring(host, encoding="unicode"),
            )
            if address not in hosts:
                copy = ET.fromstring(ET.tostring(host, encoding="unicode"))
                hosts[address] = copy
                merged.append(copy)
                continue
            existing = hosts[address]
            existing_ports = existing.find("ports")
            source_ports = host.find("ports")
            if source_ports is None:
                continue
            if existing_ports is None:
                existing_ports = ET.SubElement(existing, "ports")
            known = {
                (port.get("protocol"), port.get("portid"))
                for port in existing_ports.findall("port")
            }
            for port in source_ports.findall("port"):
                key = (port.get("protocol"), port.get("portid"))
                if key not in known:
                    existing_ports.append(
                        ET.fromstring(ET.tostring(port, encoding="unicode"))
                    )
                    known.add(key)
            for extraports in source_ports.findall("extraports"):
                existing_ports.append(
                    ET.fromstring(ET.tostring(extraports, encoding="unicode"))
                )
    finished = roots[-1].find("runstats/finished")
    hosts_up = sum(
        1
        for host in hosts.values()
        if host.find("status") is None or host.find("status").get("state") == "up"
    )
    runstats = ET.SubElement(merged, "runstats")
    ET.SubElement(runstats, "finished", dict(finished.attrib) if finished is not None else {})
    ET.SubElement(
        runstats,
        "hosts",
        {"up": str(hosts_up), "down": "0", "total": str(len(hosts))},
    )
    ET.ElementTree(merged).write(destination, encoding="utf-8", xml_declaration=True)
    return hosts_up
