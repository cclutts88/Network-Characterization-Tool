from __future__ import annotations

from app.device_configs import TEMPLATES
from app.network_map import (
    _configuration_equipment,
    ensure_ip_node,
    ensure_topology_neighbor_node,
    merge_device_alias,
)
from app.topology_neighbors import parse_topology_neighbors


def test_equipment_requires_a_hardware_report_and_keeps_alias_conflicts_scoped():
    nodes = {}
    source = {"kind": "lldp_cdp_neighbor", "scope_id": "north"}
    owner = ensure_ip_node(nodes, "192.0.2.1", source=source, vendor="Cisco")
    foreign = ensure_ip_node(nodes, "192.0.2.2", source={**source, "scope_id": "south"})
    for platform in ("Cisco IOS 17.5", "Cisco IOS15", "Cisco 192.0.2.4", "Cisco C123 S/N SECRET", "Linux"):
        neighbor = ensure_topology_neighbor_node(
            nodes, {"management_ip": "192.0.2.2", "platform": platform}, source, {}
        )
        assert "equipment_reports" not in neighbor
    _configuration_equipment(owner, "===== show lldp neighbors =====\nModel: EX4300", "juniper")
    _configuration_equipment(owner, "Model number : WS-C3850", "cisco")
    for token in ("IOS-XE17", "Serial-ABC123", "SNabc123", "NXOS9", "Version-X17", "Junos22"):
        _configuration_equipment(owner, f"===== show version =====\nModel: {token}", "cisco")
        rejected = ensure_topology_neighbor_node(
            nodes, {"management_ip": "192.0.2.2", "platform": f"Cisco {token}"}, source, {}
        )
        assert "equipment_reports" not in rejected
    assert "equipment_reports" not in owner
    for _ in range(2):
        _configuration_equipment(owner, "===== show version | no-more =====\nModel: EX4300", "juniper")
        ensure_topology_neighbor_node(nodes, {
            "management_ip": "192.0.2.2", "platform": "Juniper Networks EX4400",
        }, source, {})
    merge_device_alias(nodes, {}, owner, "192.0.2.2", {})
    assert owner["equipment_conflict"] is True
    assert owner["equipment_reports"] == [
        {"make": "Juniper", "model": "EX4300", "origin": "Show version"},
        {"make": "Juniper", "model": "EX4400", "origin": "LLDP/CDP"},
    ]
    assert "equipment_reports" not in foreign


def test_equipment_does_not_follow_an_ambiguous_neighbor_name_or_mac():
    source = {"kind": "lldp_cdp_neighbor", "scope_id": "north"}
    mac = "00:11:22:33:44:55"
    for identity in ({"neighbor_name": "SWITCH"}, {"chassis_mac": mac},
                     {"neighbor_name": "SWITCH", "chassis_mac": mac}):
        nodes = {}
        known_mac = mac if "neighbor_name" not in identity else None
        for ip in ("192.0.2.1", "192.0.2.2"):
            ensure_ip_node(nodes, ip, source=source, hostname="switch", mac=known_mac)
        neighbor = {**identity, "platform": "Cisco C3850"}
        for _ in range(2):
            ensure_topology_neighbor_node(nodes, neighbor, source, {})
        assert all(n.get("mac") == known_mac for n in nodes.values())
        assert not any(n.get("platform") for n in nodes.values())
        assert not any(n.get("equipment_reports") for n in nodes.values())
        matched = ensure_topology_neighbor_node(
            nodes, {**neighbor, "management_ip": "192.0.2.2"}, source, {}
        )
        assert matched["ip"] == "192.0.2.2"
        assert matched["equipment_reports"][0]["model"] == "C3850"
        assert sum(bool(n.get("equipment_reports")) for n in nodes.values()) == 1


def test_cisco_cdp_detail_retains_interface_and_remote_device_identity():
    observations = parse_topology_neighbors(
        """
Device ID: core-sw1.example
Entry address(es):
  IP address: 10.20.30.2
Platform: cisco WS-C3850, Capabilities: Router Switch IGMP
Interface: GigabitEthernet0/1, Port ID (outgoing port): GigabitEthernet1/0/24
Holdtime : 131 sec
"""
    )

    assert observations == [{
        "protocol": "cdp",
        "local_interface": "GigabitEthernet0/1",
        "remote_port": "GigabitEthernet1/0/24",
        "neighbor_name": "core-sw1.example",
        "management_ip": "10.20.30.2",
        "chassis_id": None,
        "chassis_mac": None,
        "platform": "cisco WS-C3850",
        "capabilities": "Router Switch IGMP",
        "confidence": "confirmed",
        "evidence": observations[0]["evidence"],
    }]


def test_lldp_detail_retains_chassis_mac_ports_and_management_ip():
    observations = parse_topology_neighbors(
        """
Local interface: ge-0/0/0
Chassis ID: 00:11:22:33:44:55
Port ID: ge-0/0/1
System Name: edge-fw
Management address: 10.20.30.3
System Capabilities: Bridge Router
"""
    )

    assert observations[0]["protocol"] == "lldp"
    assert observations[0]["local_interface"] == "ge-0/0/0"
    assert observations[0]["remote_port"] == "ge-0/0/1"
    assert observations[0]["neighbor_name"] == "edge-fw"
    assert observations[0]["management_ip"] == "10.20.30.3"
    assert observations[0]["chassis_mac"] == "00:11:22:33:44:55"


def test_lldpctl_style_multiple_neighbors_are_separate_observations():
    observations = parse_topology_neighbors(
        """
Interface: eth0, via: LLDP, RID: 1
  Chassis:
    ChassisID: mac aa:bb:cc:dd:ee:10
    SysName: switch-a
    MgmtIP: 192.0.2.10
  Port:
    PortID: ifname Ethernet1
Interface: eth1, via: LLDP, RID: 2
  Chassis:
    ChassisID: mac aa:bb:cc:dd:ee:20
    SysName: switch-b
    MgmtIP: 192.0.2.20
  Port:
    PortID: ifname Ethernet2
"""
    )

    assert [item["neighbor_name"] for item in observations] == ["switch-a", "switch-b"]
    assert [item["local_interface"] for item in observations] == ["eth0", "eth1"]
    assert [item["remote_port"] for item in observations] == ["Ethernet1", "Ethernet2"]


def test_supported_network_device_templates_collect_neighbor_detail():
    for vendor in ("vyos", "cisco", "juniper"):
        for device_type in ("router", "firewall"):
            commands = "\n".join(TEMPLATES[vendor][device_type]).lower()
            assert "lldp neighbors detail" in commands
    for device_type in ("router", "firewall"):
        commands = "\n".join(TEMPLATES["cisco"][device_type]).lower()
        assert "cdp neighbors detail" in commands


def test_supported_templates_collect_interface_mac_evidence():
    assert "show interfaces" in TEMPLATES["cisco"]["router"]
    assert "show interface" in TEMPLATES["cisco"]["firewall"]
    for device_type in ("router", "firewall"):
        assert "show interfaces detail" in TEMPLATES["juniper"][device_type]
    for device_type in ("router", "firewall"):
        assert "ifconfig" in TEMPLATES["pfsense"][device_type]
        assert "cat /cf/conf/config.xml" in TEMPLATES["pfsense"][device_type]
        assert any("__NCT_PF_TABLE__" in command for command in TEMPLATES["pfsense"][device_type])
        assert "pfSsh.php playback config" not in TEMPLATES["pfsense"][device_type]
    for device_type in ("router", "firewall"):
        assert "show configuration commands" in TEMPLATES["vyos"][device_type]
    for device_type in ("router", "firewall"):
        commands = TEMPLATES["unifi"][device_type]
        assert "ip -details address show" in commands
        assert "ip -4 neigh show" in commands
        assert "ip -6 neigh show" in commands
        assert "iptables-save" in commands
        assert "ipset save" in commands
        assert "nft list ruleset" in commands
        assert "lldpcli show neighbors details" in commands
