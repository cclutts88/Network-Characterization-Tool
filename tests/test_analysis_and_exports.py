from __future__ import annotations

import json

import pytest

from app.evidence_retirement import init_evidence_retirement_storage
from app.exports import host_summary_rows, port_level_rows, rows_to_csv, PORT_LEVEL_FIELDS
from app.main import parse_xml
from app.network_map import (
    add_analysis_hosts,
    add_edge,
    add_membership_edges,
    add_point_to_point_edges,
    annotate_subnet_scan_observations,
    automated_scan_source_label,
    apply_saved_network_names,
    apply_subnet_zone,
    configuration_network_candidates,
    configuration_devices,
    ensure_ip_node,
    ensure_interface_node,
    ensure_subnet_node,
    ensure_topology_neighbor_node,
    map_configuration_details,
    map_edges_for_display,
    merge_device_alias,
    parse_config_text,
    replace_edge_node,
)
from app.saved_networks import SavedNetworkCreate, create_saved_network
from app.poc import init_poc_storage


SAMPLE_XML = b'''<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95" args="nmap -n -sS -sU --traceroute -p T:502,U:47808 10.20.30.0/24" startstr="Wed Sep 9 14:30:00 2026">
  <scaninfo type="syn" protocol="tcp" numservices="1" services="502"/>
  <scaninfo type="udp" protocol="udp" numservices="1" services="47808"/>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="10.20.30.15" addrtype="ipv4"/>
    <address addr="3C:52:82:11:22:33" addrtype="mac" vendor="Dell"/>
    <hostnames><hostname name="plc-15" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="502"><state state="open" reason="syn-ack"/><service name="modbus" product="Modbus device" version="1"/></port>
      <port protocol="udp" portid="47808"><state state="open" reason="udp-response"/><service name="bacnet"/></port>
    </ports>
    <os><osmatch name="Linux 5.x" accuracy="90"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X"/></osmatch></os>
    <trace port="502" proto="tcp"><hop ttl="1" rtt="0.85" ipaddr="10.20.30.1" host="range-gateway"/><hop ttl="2" rtt="1.40" ipaddr="10.20.30.15" host="plc-15"/></trace>
  </host>
  <runstats><finished timestr="Wed Sep 9 14:31:00 2026"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>'''


def test_parser_surfaces_mac_hostname_protocol_and_coverage():
    analysis = parse_xml(SAMPLE_XML)
    host = analysis["hosts"][0]
    assert host["mac"] == "3C:52:82:11:22:33"
    assert host["vendor"] == "Dell"
    assert host["hostname"] == "plc-15"
    assert {port["protocol"] for port in host["ports"]} == {"tcp", "udp"}
    assert all(port["state"] == "open" for port in host["ports"])
    assert analysis["mac_count"] == 1
    assert analysis["coverage"]["protocols"] == ["TCP", "UDP"]
    assert analysis["coverage"]["dns_resolution_disabled"] is True
    assert analysis["coverage"]["traceroute"] is True
    assert host["trace"]["hops"][0]["ip"] == "10.20.30.1"
    assert host["trace"]["hops"][0]["ttl"] == 1
    assert len(host["observed_ports"]) == 2
    assert host["scan_coverages"] == [analysis["coverage"]]


def test_automated_map_source_uses_retained_human_scan_identity():
    assert automated_scan_source_label(
        {
            "display_name": "Users_LAN_verification",
            "completed_at": "2026-09-29T08:46:00+00:00",
        },
        "1234567890abcdef",
    ) == "Users LAN verification · scan 12345678"

    assert automated_scan_source_label(
        {"saved_networks": [{"name": "Operations", "cidr": "10.20.0.0/24"}]},
        "abcdef1234567890",
    ) == "Operations · scan abcdef12"


def test_parser_warns_when_reset_responses_make_an_entire_subnet_look_online():
    hosts = "".join(
        f'''<host><status state="up" reason="reset" reason_ttl="63"/>
        <address addr="10.0.0.{index}" addrtype="ipv4"/></host>'''
        for index in range(1, 65)
    )
    xml = f'''<?xml version="1.0"?>
    <nmaprun scanner="nmap" version="7.95" args="nmap -n -sS 10.0.0.0/26">
      <scaninfo type="syn" protocol="tcp" numservices="1" services="80"/>
      {hosts}
      <runstats><finished timestr="done"/><hosts up="64" down="0" total="64"/></runstats>
    </nmaprun>'''.encode()

    analysis = parse_xml(xml)

    assert analysis["discovery_reason_counts"] == {"reset": 64}
    assert analysis["hosts"][0]["state_reason"] == "reset"
    assert analysis["hosts"][0]["state_reason_ttl"] == "63"
    assert any("Docker Desktop NAT" in warning for warning in analysis["warnings"])


def test_parser_does_not_warn_for_a_small_directly_observed_scan():
    analysis = parse_xml(SAMPLE_XML)

    assert analysis["discovery_reason_counts"] == {"arp-response": 1}
    assert not any("Scan-quality warning" in warning for warning in analysis["warnings"])


def test_parser_does_not_treat_pn_assumptions_as_confirmed_live_hosts():
    hosts = "".join(
        f'''<host><status state="up" reason="user-set"/>
        <address addr="192.0.2.{index}" addrtype="ipv4"/>
        <ports><extraports state="filtered" count="1000"><extrareasons reason="no-response" count="1000"/></extraports></ports>
        </host>'''
        for index in range(256)
    )
    xml = f'''<?xml version="1.0"?>
    <nmaprun scanner="nmap" version="7.95" args="nmap -Pn 192.0.2.0/24">
      {hosts}
      <runstats><finished timestr="done"/><hosts up="256" down="0" total="256"/></runstats>
    </nmaprun>'''.encode()

    analysis = parse_xml(xml)

    assert analysis["reported_total"] == 256
    assert analysis["reported_up_count"] == 256
    assert analysis["assumed_up_count"] == 256
    assert analysis["host_count"] == 0
    assert analysis["up_count"] == 0
    assert analysis["hosts"] == []
    assert any(
        "assumed 256 targets up" in warning
        and "Only 0 targets returned direct response evidence" in warning
        for warning in analysis["warnings"]
    )


def test_parser_confirms_a_pn_target_when_a_port_directly_responds():
    xml = b'''<?xml version="1.0"?>
    <nmaprun scanner="nmap" version="7.95" args="nmap -Pn -p 22,23 192.0.2.10">
      <host><status state="up" reason="user-set"/>
        <address addr="192.0.2.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/></port>
          <port protocol="tcp" portid="23"><state state="filtered" reason="no-response"/></port>
        </ports>
      </host>
      <runstats><finished timestr="done"/><hosts up="1" down="0" total="1"/></runstats>
    </nmaprun>'''

    analysis = parse_xml(xml)

    assert analysis["reported_up_count"] == 1
    assert analysis["assumed_up_count"] == 0
    assert analysis["host_count"] == 1
    assert analysis["up_count"] == 1
    assert analysis["hosts"][0]["presence_status"] == "confirmed"
    assert "port response" in analysis["hosts"][0]["presence_detail"]


def test_parser_retains_non_open_port_observations_for_comparison():
    xml = SAMPLE_XML.replace(
        b'<state state="open" reason="syn-ack"/>',
        b'<state state="filtered" reason="no-response"/>',
        1,
    )
    host = parse_xml(xml)["hosts"][0]

    assert len(host["ports"]) == 1
    assert len(host["observed_ports"]) == 2
    filtered = next(item for item in host["observed_ports"] if item["port"] == 502)
    assert filtered["state"] == "filtered"
    assert filtered["reason"] == "no-response"


def test_normalized_export_has_one_row_per_ip_protocol_port():
    analysis = parse_xml(SAMPLE_XML)
    port_rows = port_level_rows(analysis)
    assert len(port_rows) == 2
    assert {(row["ip"], row["protocol"], row["port"]) for row in port_rows} == {
        ("10.20.30.15", "tcp", 502),
        ("10.20.30.15", "udp", 47808),
    }
    assert len(host_summary_rows(analysis)) == 1
    csv_bytes = rows_to_csv(port_rows, PORT_LEVEL_FIELDS)
    assert b"protocol,port,port_state" in csv_bytes
    assert b"10.20.30.15" in csv_bytes


def test_traceroute_hops_become_observed_map_relationships():
    analysis = parse_xml(SAMPLE_XML)
    nodes, edges = {}, {}
    count = add_analysis_hosts(
        nodes,
        analysis,
        {"kind": "test", "label": "sample", "timestamp": "2026-09-09"},
        edges,
    )
    assert count == 1
    assert nodes["ip:10.20.30.15"]["kind"] == "host"
    assert nodes["ip:10.20.30.15"]["mac"] == "3C:52:82:11:22:33"
    assert nodes["ip:10.20.30.15"]["mac_observations"][0]["vendor"] == "Dell"
    assert nodes["ip:10.20.30.15"]["mac_observations"][0]["source_kind"] == "test"
    assert nodes["ip:10.20.30.1"]["kind"] == "gateway"
    assert nodes["ip:10.20.30.15"]["paths"][0]["hops"][0]["ttl"] == 1
    assert any(edge["relation"] == "trace_hop" for edge in edges.values())


def test_map_keeps_separate_saved_traces_and_resolves_destination_aliases():
    nodes, edges = {}, {}
    analysis = parse_xml(SAMPLE_XML)
    for digest in ("a" * 64, "b" * 64):
        add_analysis_hosts(nodes, analysis, {
            "kind": "nmap_import", "label": digest[0], "timestamp": None,
            "url": f"/api/imports/{digest}",
        }, edges)
    device = ensure_ip_node(nodes, "192.0.2.11", role="router")
    merge_device_alias(nodes, edges, device, "10.20.30.15", {})
    paths = device["paths"]
    assert len(paths) == 2
    assert all(path["source"]["url"].endswith("/raw") for path in paths)
    link = next(edge for edge in edges.values() if edge["relation"] == "trace_hop")
    assert {item["trace_id"] for item in link["connection_observations"]} == {path["id"] for path in paths}


def test_map_alias_merge_does_not_reuse_a_visible_connections_identity():
    edges = {}
    add_edge(edges, "alias", "router", "trace_hop", "first", "observed")
    add_edge(edges, "router", "peer", "trace_hop", "second", "observed")
    replace_edge_node(edges, "alias", "router")
    add_edge(edges, "router", "different", "next_hop", "third", "confirmed")

    display_edges = map_edges_for_display(edges)

    assert [(item["id"], item["target"]) for item in display_edges] == [
        ("edge:2", "peer"), ("edge:2:merged:2", "different"),
    ]


def test_map_services_preserve_observed_address_and_source_when_aliases_merge():
    nodes, edges = {}, {}
    wan_source = {
        "kind": "automated_nmap",
        "label": "WAN observation",
        "timestamp": "2026-10-25T10:00:00+00:00",
        "url": "/api/scan-runs/wan/artifacts/xml",
    }
    lan_source = {
        "kind": "automated_nmap",
        "label": "LAN observation",
        "timestamp": "2026-10-25T10:05:00+00:00",
        "url": "/api/scan-runs/lan/artifacts/xml",
    }
    add_analysis_hosts(
        nodes,
        {"hosts": [{"ip": "198.51.100.1", "ports": [{
            "port": 443, "protocol": "tcp", "service": "https",
            "product": "nginx", "version": "1.26",
        }]}]},
        wan_source,
        edges,
    )
    add_analysis_hosts(
        nodes,
        {"hosts": [{"ip": "10.0.0.1", "ports": [{
            "port": 443, "protocol": "tcp", "service": "https",
            "product": "admin portal", "version": "4",
        }]}]},
        lan_source,
        edges,
    )
    firewall = ensure_ip_node(nodes, "10.0.0.1", role="firewall")
    firewall["device_configuration_run_ids"] = ["a" * 32]
    nodes["ip:198.51.100.1"]["device_configuration_run_ids"] = ["b" * 32, "a" * 32]
    merge_device_alias(nodes, edges, firewall, "198.51.100.1", {})

    assert firewall["device_configuration_run_ids"] == ["a" * 32, "b" * 32]
    assert "ip:198.51.100.1" not in nodes
    services = sorted(firewall["services"], key=lambda item: item["address"])
    assert [(item["address"], item["port"], item["product"]) for item in services] == [
        ("10.0.0.1", 443, "admin portal"),
        ("198.51.100.1", 443, "nginx"),
    ]
    assert services[0]["sources"][0]["label"] == "LAN observation"
    assert services[1]["sources"][0]["url"] == "/api/scan-runs/wan/artifacts/xml"


def test_docker_bridge_gateway_stays_in_path_but_out_of_mission_map(monkeypatch):
    monkeypatch.setattr(
        "app.network_map.container_default_gateway", lambda: "172.17.0.1"
    )
    nodes, edges = {}, {}
    add_analysis_hosts(
        nodes,
        {
            "hosts": [
                {
                    "ip": "10.0.0.20",
                    "ports": [],
                    "trace": {
                        "hops": [
                            {"ttl": 1, "ip": "172.17.0.1", "rtt": "0.10"},
                            {"ttl": 2, "ip": "10.0.0.1", "rtt": "0.50"},
                            {"ttl": 3, "ip": "10.0.0.20", "rtt": "0.90"},
                        ]
                    },
                }
            ]
        },
        {"kind": "automated_nmap", "label": "container scan"},
        edges,
    )

    assert "ip:172.17.0.1" not in nodes
    path = nodes["ip:10.0.0.20"]["paths"][0]
    assert path["hops"][0]["ip"] == "172.17.0.1"
    assert path["hops"][0]["tool_local"] is True
    assert any(
        edge["source"] == "ip:10.0.0.1"
        and edge["target"] == "ip:10.0.0.20"
        for edge in edges.values()
    )


def test_scanned_infrastructure_counts_as_subnet_characterization():
    nodes, edges = {}, {}
    scan_source = {
        "kind": "automated_nmap",
        "label": "Automated scan test",
        "timestamp": "2026-09-10T00:25:46+00:00",
        "url": "/api/scan-runs/test/artifacts/xml",
    }
    add_analysis_hosts(
        nodes,
        {
            "hosts": [
                {"ip": "172.22.255.1", "state": "up", "ports": []},
                {"ip": "172.22.255.2", "state": "up", "ports": []},
            ]
        },
        scan_source,
        edges,
    )
    config_source = {
        "kind": "device_configuration",
        "label": "device configuration",
        "timestamp": "2026-09-09T23:00:00+00:00",
        "url": None,
    }
    firewall = ensure_ip_node(
        nodes, "172.22.70.1", role="firewall", source=config_source
    )
    merge_device_alias(nodes, edges, firewall, "172.22.255.1", {})
    ensure_ip_node(nodes, "172.22.255.2", role="router", source=config_source)
    subnet = ensure_subnet_node(nodes, "172.22.255.0/30", config_source)

    add_membership_edges(nodes, edges)
    annotate_subnet_scan_observations(nodes)

    assert subnet["infrastructure_count"] == 2
    assert {item["ip"] for item in subnet["infrastructure_observations"]} == {
        "172.22.255.1",
        "172.22.255.2",
    }
    assert all(
        item["source_kind"] == "automated_nmap"
        for item in subnet["infrastructure_observations"]
    )


def test_configuration_zone_names_label_subnets_without_hiding_cidr():
    interfaces, _ = parse_config_text(
        """
interface GigabitEthernet0/1
 description OPERATIONS-LAN
 ip address 10.40.0.1 255.255.255.0
interface GigabitEthernet0/2
 nameif DMZ
 ip address 10.50.0.1 255.255.255.0
set security zones security-zone TRUST interfaces ge-0/0/3.0
set interfaces ge-0/0/3 unit 0 family inet address 10.60.0.1/24
"""
    )
    by_name = {item["name"]: item for item in interfaces}
    assert by_name["GigabitEthernet0/1"]["zone"] == "OPERATIONS-LAN"
    assert by_name["GigabitEthernet0/2"]["zone"] == "DMZ"
    assert by_name["ge-0/0/3.0"]["zone"] == "TRUST"

    subnet = ensure_subnet_node({}, "10.40.0.0/24")
    apply_subnet_zone(subnet, "OPERATIONS-LAN")
    assert subnet["label"] == "OPERATIONS-LAN · 10.40.0.0/24"
    assert subnet["zone_names"] == ["OPERATIONS-LAN"]


def test_saved_network_name_labels_matching_map_subnet_without_hiding_cidr():
    subnet = ensure_subnet_node({}, "10.40.0.0/24")
    apply_subnet_zone(subnet, "OPERATIONS-LAN")

    apply_saved_network_names(
        {subnet["id"]: subnet},
        [
            {
                "saved_network_id": "saved-plant",
                "name": "Plant Operations",
                "cidr": "10.40.0.0/24",
                "active": True,
            }
        ],
    )

    assert subnet["label"] == "Plant Operations · 10.40.0.0/24"
    assert subnet["saved_network_name"] == "Plant Operations"
    assert subnet["saved_network_id"] == "saved-plant"
    assert subnet["saved_network_cidr"] == "10.40.0.0/24"
    assert subnet["zone_names"] == ["OPERATIONS-LAN"]


def test_map_saved_network_reference_requires_exact_active_cidr():
    exact = ensure_subnet_node({}, "10.40.0.0/24")
    child = ensure_subnet_node({}, "10.40.0.0/25")

    apply_saved_network_names(
        {exact["id"]: exact, child["id"]: child},
        [
            {
                "saved_network_id": "archived-exact",
                "name": "Archived exact",
                "cidr": "10.40.0.0/24",
                "active": False,
            },
            {
                "saved_network_id": "active-parent",
                "name": "Active parent",
                "cidr": "10.40.0.0/16",
                "active": True,
            },
        ],
    )

    assert "saved_network_id" not in exact
    assert "saved_network_id" not in child


def test_switch_role_promotes_scanned_ip_to_map_device():
    node = ensure_ip_node({}, "10.40.0.2", role="switch")

    assert node["kind"] == "device"
    assert node["role"] == "switch"


def test_configuration_parser_associates_hardware_addresses_with_interfaces():
    interfaces, _ = parse_config_text(
        """
interface GigabitEthernet0/1
 ip address 10.40.0.1 255.255.255.0
GigabitEthernet0/1 is up, line protocol is up
  Hardware is Gigabit Ethernet, address is 0011.2233.4455 (bia 0011.2233.4455)
set interfaces ethernet eth0 address '10.50.0.1/24'
set interfaces ethernet eth0 hw-id '00:11:22:33:44:66'
set interfaces ge-0/0/3 unit 0 family inet address 10.60.0.1/24
Physical interface: ge-0/0/3, Enabled, Physical link is Up
  Current address: 00:11:22:33:44:77, Hardware address: 00:11:22:33:44:77
vtnet0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
  ether 00:11:22:33:44:88
  inet 10.70.0.1 netmask 0xffffff00 broadcast 10.70.0.255
"""
    )

    by_name = {item["name"]: item for item in interfaces}
    assert by_name["GigabitEthernet0/1"]["mac"] == "00:11:22:33:44:55"
    assert by_name["eth0"]["mac"] == "00:11:22:33:44:66"
    assert by_name["ge-0/0/3.0"]["mac"] == "00:11:22:33:44:77"
    assert by_name["vtnet0"]["mac"] == "00:11:22:33:44:88"
    assert all(item.get("mac_evidence") for item in by_name.values())


def test_configuration_parser_reads_unifi_linux_interfaces_connected_and_default_routes():
    interfaces, routes = parse_config_text(
        """
2: br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
    link/ether 00:11:22:33:44:99 brd ff:ff:ff:ff:ff:ff
    bridge forward_delay 1500 hello_time 200 stp_state 0
    inet 10.80.0.1/24 brd 10.80.0.255 scope global br0
10.80.0.0/24 dev br0 proto kernel scope link src 10.80.0.1
default via 192.0.2.254 dev eth8 proto static
"""
    )

    by_name = {item["name"]: item for item in interfaces}
    assert by_name["br0"]["address"] == "10.80.0.1/24"
    assert "bridge" not in by_name
    assert by_name["br0"]["mac"] == "00:11:22:33:44:99"
    by_network = {item["network"]: item for item in routes}
    assert by_network["10.80.0.0/24"]["interface"] == "br0"
    assert by_network["10.80.0.0/24"]["direct"] is True
    assert by_network["0.0.0.0/0"]["via"] == "192.0.2.254"
    assert by_network["0.0.0.0/0"]["interface"] == "eth8"


def test_configuration_parser_reads_pfsense_netstat_static_routes():
    _, routes = parse_config_text(
        """
Routing tables

Internet:
Destination        Gateway            Flags     Netif Expire
default            33.107.55.37       UGS        vmx0
33.107.4.0/24      33.107.80.146      UGS        vmx2
33.107.80.144/30   link#3             U          vmx2
"""
    )

    by_network = {item["network"]: item for item in routes}
    assert by_network["0.0.0.0/0"]["via"] == "33.107.55.37"
    assert by_network["0.0.0.0/0"]["interface"] == "vmx0"
    assert by_network["33.107.4.0/24"]["via"] == "33.107.80.146"
    assert by_network["33.107.4.0/24"]["interface"] == "vmx2"
    assert by_network["33.107.4.0/24"]["direct"] is False
    assert by_network["33.107.80.144/30"]["via"] is None
    assert by_network["33.107.80.144/30"]["interface"] == "vmx2"
    assert by_network["33.107.80.144/30"]["direct"] is True


def test_configuration_routes_have_stable_numeric_longest_prefix_order():
    _, routes = parse_config_text(
        """
ip route 10.0.1.1 255.255.255.255 192.0.2.4
ip route 10.0.0.0 255.0.0.0 192.0.2.3
ip route 0.0.0.0 0.0.0.0 192.0.2.1
ip route 10.0.0.0 255.255.255.0 192.0.2.2
"""
    )

    assert [route["network"] for route in routes] == [
        "0.0.0.0/0",
        "10.0.0.0/24",
        "10.0.0.0/8",
        "10.0.1.1/32",
    ]


def test_configuration_parser_reads_cisco_operational_host_and_multipath_routes():
    _, routes = parse_config_text(
        """
B    3.13.152.157 [20/0] via 175.0.92.21, 1w6d
B    3.13.205.162 [20/0] via 175.0.92.21, 1w6d
O E2 10.80.0.0/24 [110/20] via 175.0.92.21, 00:10:00, GigabitEthernet1
     [110/20] via 175.0.92.25, 00:10:00, GigabitEthernet2
C    175.0.92.20/30 is directly connected, GigabitEthernet1
"""
    )

    assert any(
        route["network"] == "3.13.152.157/32"
        and route["via"] == "175.0.92.21"
        for route in routes
    )
    multipath = [route for route in routes if route["network"] == "10.80.0.0/24"]
    assert {route["via"] for route in multipath} == {"175.0.92.21", "175.0.92.25"}
    assert {route["interface"] for route in multipath} == {
        "GigabitEthernet1", "GigabitEthernet2"
    }
    connected = next(route for route in routes if route["network"] == "175.0.92.20/30")
    assert connected["direct"] is True
    assert connected["interface"] == "GigabitEthernet1"


def test_lldp_neighbor_becomes_confirmed_device_to_device_map_link():
    nodes, edges, aliases = {}, {}, {}
    source = {
        "kind": "lldp_cdp_neighbor",
        "label": "Cisco LLDP/CDP neighbor evidence",
        "timestamp": "2026-09-09T20:00:00+00:00",
        "url": "/api/device-configs/example/files/stdout.txt",
    }
    local = ensure_ip_node(nodes, "10.20.30.1", hostname="edge-router", role="router", source=source)
    interface = ensure_interface_node(nodes, local, "GigabitEthernet0/1", "10.20.30.1/24", source)
    observation = {
        "protocol": "lldp",
        "local_interface": "GigabitEthernet0/1",
        "remote_port": "GigabitEthernet1/0/24",
        "neighbor_name": "core-switch",
        "management_ip": "10.20.30.2",
        "chassis_id": "00:11:22:33:44:55",
        "chassis_mac": "00:11:22:33:44:55",
        "platform": "Cisco C3850",
        "capabilities": "Bridge Router",
        "evidence": "retained LLDP detail",
    }

    neighbor = ensure_topology_neighbor_node(nodes, observation, source, aliases)
    add_edge(
        edges, interface["id"], neighbor["id"], "topology_neighbor",
        "GigabitEthernet0/1 ↔ GigabitEthernet1/0/24 (LLDP)",
        "confirmed", observation["evidence"], True,
    )

    assert neighbor["kind"] == "device"
    assert neighbor["role"] == "switch"
    assert neighbor["vendor"] == "cisco"
    assert neighbor["equipment_reports"] == [
        {"make": "Cisco", "model": "C3850", "origin": "LLDP/CDP"}
    ]
    assert neighbor["hostname"] == "core-switch"
    assert neighbor["mac"] == "00:11:22:33:44:55"
    assert neighbor["topology_observations"][0]["remote_port"] == "GigabitEthernet1/0/24"
    edge = next(iter(edges.values()))
    assert edge["relation"] == "topology_neighbor"
    assert edge["confidence"] == "confirmed"
    assert edge["interface_label"] is True


def test_two_confirmed_device_interfaces_create_one_point_to_point_link():
    nodes, edges, warnings = {}, {}, []
    source = {"kind": "configuration", "label": "device configs", "timestamp": None}
    left = ensure_ip_node(nodes, "192.0.2.1", hostname="edge-a", role="router", source=source)
    right = ensure_ip_node(nodes, "192.0.2.2", hostname="edge-b", role="router", source=source)
    subnet = ensure_subnet_node(nodes, "10.0.0.0/31", source)
    left_interface = ensure_interface_node(nodes, left, "eth0", "10.0.0.0/31", source)
    right_interface = ensure_interface_node(nodes, right, "eth0", "10.0.0.1/31", source)
    left_interface["collection_scope_id"] = right_interface["collection_scope_id"] = "one-scope"
    add_edge(edges, left_interface["id"], subnet["id"], "directly_connected", "eth0", "confirmed")
    add_edge(edges, right_interface["id"], subnet["id"], "directly_connected", "eth0", "confirmed")

    add_point_to_point_edges(nodes, edges, warnings)

    transit = [edge for edge in edges.values() if edge["relation"] == "transit_segment"]
    assert len(transit) == 1
    assert transit[0]["source"] == left["id"]
    assert transit[0]["target"] == right["id"]
    assert transit[0]["network"] == "10.0.0.0/31"
    assert transit[0]["confidence"] == "inferred"
    assert transit[0]["source_interface_address"] == "10.0.0.0"
    assert transit[0]["target_interface_address"] == "10.0.0.1"
    assert warnings == []


@pytest.mark.parametrize(("left_addresses", "right_ip", "scopes"), [
    (["198.51.100.1/30", "198.51.100.2/30"], "198.51.100.2/30", ("a", "a")),
    (["198.51.100.2/30", "198.51.100.1/30"], "198.51.100.2/30", ("a", "a")),
    (["198.51.100.2/30"], "198.51.100.2/30", ("a", "a")),
    (["198.51.100.1/30"], "198.51.100.2/30", ("a", "b")),
    (["198.51.100.1/30"], "198.51.100.2/30", ("a", None)),
    (["198.51.100.1/30"], "198.51.100.2/30", (None, None)),
])
def test_map_leaves_ambiguous_point_to_point_segments_uncollapsed(left_addresses, right_ip, scopes):
    nodes, edges, warnings = {}, {}, []
    subnet = ensure_subnet_node(nodes, "198.51.100.0/30")
    for address, addresses, scope in (
        ("192.0.2.11", left_addresses, scopes[0]),
        ("192.0.2.12", [right_ip], scopes[1]),
    ):
        device = ensure_ip_node(nodes, address, role="router")
        for interface_address in addresses:
            interface = ensure_interface_node(nodes, device, "eth1", interface_address)
        interface["collection_scope_id"] = scope
        add_edge(edges, interface["id"], subnet["id"], "directly_connected", "eth1", "confirmed")
    add_point_to_point_edges(nodes, edges, warnings)
    assert {edge["relation"] for edge in edges.values()} == {"directly_connected"}
    assert len(warnings) == 1


def test_map_port_speed_requires_matching_operational_interface_output():
    config = """===== show running-config =====
interface GigabitEthernet0/1
 description Office
 ip address 192.0.2.1 255.255.255.0
 speed 100
interface GigabitEthernet0/2
 speed 10000
===== show interfaces =====
GigabitEthernet0/1 is up, line protocol is up
  MTU 1500 bytes, BW 10000000 Kbit/sec
  Full-duplex, 1000Mb/s, media type is RJ45
GigabitEthernet0/2 is down, line protocol is down
  Full-duplex, 10000Mb/s, media type is RJ45
===== show interfaces status =====
Port Name Status Vlan Duplex Speed Type
Gi0/1 Office connected 42 a-full a-1000 10/100/1000BaseTX
Gi0/3 Office connected 60 a-full a-100 10/100/1000BaseTX
"""
    interfaces, _, _ = map_configuration_details(config, None)
    by_name = {item["name"]: item for item in interfaces}
    assert by_name["GigabitEthernet0/1"]["link_details"] == {
        "description": ["Office"], "speed": ["1 Gb/s"], "state": ["up"], "vlan": ["Access 42"],
    }
    assert by_name["GigabitEthernet0/2"]["link_details"] == {"state": ["down"]}
    assert by_name["Gi0/3"]["link_details"]["speed"] == ["100 Mb/s"]
    assert "Gi0/1" not in by_name


def test_map_ethtool_report_does_not_borrow_the_previous_interface_state():
    config = """2: eth0: <UP> mtu 1500 state UP
Settings for eth1:
 Speed: 1000Mb/s
 Link detected: no
Settings for eth2:
 Speed: 100Mb/s
 Link detected: yes
em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX> mtu 1500
 media: Ethernet autoselect (1000baseT <full-duplex>)
 status: active
"""
    interfaces, _, _ = map_configuration_details(config, None)
    reports = {item["name"]: item["link_details"] for item in interfaces}
    assert reports == {
        "eth0": {"state": ["up"]},
        "eth1": {"state": ["down"]},
        "eth2": {"state": ["up"], "speed": ["100 Mb/s"]},
        "em0": {"state": ["up"], "speed": ["1 Gb/s"]},
    }


def test_static_route_next_hop_does_not_create_a_point_to_point_link():
    nodes, edges, warnings = {}, {}, []
    source = {"kind": "configuration", "label": "device config", "timestamp": None}
    router = ensure_ip_node(nodes, "192.0.2.1", hostname="edge-a", role="router", source=source)
    gateway = ensure_ip_node(nodes, "192.0.2.2", hostname="edge-b", role="router", source=source)
    add_edge(
        edges, router["id"], gateway["id"], "next_hop",
        "10.20.0.0/16 via 192.0.2.2", "confirmed",
    )

    add_point_to_point_edges(nodes, edges, warnings)

    assert not any(edge["relation"] == "transit_segment" for edge in edges.values())


@pytest.fixture
def map_config_storage(tmp_path, monkeypatch):
    db_path = tmp_path / "analyzer.db"
    init_poc_storage(db_path)
    init_evidence_retirement_storage(db_path)
    monkeypatch.setattr("app.network_map.CONFIG_DIR", tmp_path)
    monkeypatch.setattr("app.network_map.DB_PATH", db_path)


def test_map_current_scope_name_does_not_replace_retained_label(tmp_path, map_config_storage, monkeypatch):
    from app import network_map
    from app.network_scopes import create_network_scope

    db = tmp_path / "analyzer.db"
    scope = create_network_scope(db, label="North campus", created_by="tester")
    create_network_scope(db, label="Unrelated", created_by="tester")
    monkeypatch.setattr(network_map, "DATA_DIR", tmp_path)
    run = tmp_path / ("b" * 32)
    run.mkdir()
    (run / "manifest.json").write_text(json.dumps({
        "run_id": run.name, "operation": "interactive_configuration_pull",
        "device_address": "192.0.2.1", "device_name": "edge", "vendor": "cisco",
        "device_type": "switch", "status": "completed",
        "collection_safety_setup": {"scope_id": scope["scope_id"], "scope_label": "Previous name"},
    }))
    (run / "stdout.txt").write_text("===== show running-config =====\nhostname edge\n")
    result = network_map._build_topology_uncached()
    assert result["scope_labels"] == {scope["scope_id"]: "North campus"}
    assert any(node.get("scope_label") == "Previous name" for node in result["nodes"])


def test_map_vlan_ports_keep_exact_scope_device_and_peer_attachment(tmp_path, map_config_storage):
    for index, scope in enumerate(("blue", "gold"), 1):
        run_id = str(index) * 32
        run_dir = tmp_path / run_id
        run_dir.mkdir()
        (run_dir / "manifest.json").write_text(json.dumps({
            "run_id": run_id, "operation": "interactive_configuration_pull",
            "device_address": "192.0.2.1", "device_name": "edge", "vendor": "cisco",
            "device_type": "switch", "status": "completed",
            "collection_safety_setup": {"scope_id": scope, "scope_label": scope},
        }))
        (run_dir / "stdout.txt").write_text(f"""
===== show running-config =====
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 30,{index}0
!
===== show lldp neighbors detail =====
Local interface: GigabitEthernet0/1
Chassis ID: 00:11:22:33:44:55
Port ID: GigabitEthernet1/0/24
System Name: core-switch
Management address: 192.0.2.2
System Capabilities: Bridge Router
""")
    nodes, edges = {}, {}
    assert configuration_devices(nodes, edges, []) == 2
    for index, scope in enumerate(("blue", "gold"), 1):
        owner = nodes[f"ip:{scope}:192.0.2.1"]
        context = owner["vlan_context"]
        assert context["scope_id"] == scope
        assert context["ports"]["gi0/1"]["allowed"] == [index * 10, 30]
        peer = nodes[f"ip:{scope}:192.0.2.2"]
        assert "vlan_context" not in peer
        link, = [e for e in edges.values() if e["target"] == peer["id"] and e["relation"] == "topology_neighbor"]
        report, = link["connection_observations"]
        assert report["peer_address"] == peer["ip"]
        assert report["source"]["url"] == context["source"]["url"]


def test_collected_configuration_adds_lldp_link_to_complete_topology(tmp_path, map_config_storage):
    run_id = "a" * 32
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    manifest = {
        "run_id": run_id,
        "operation": "interactive_configuration_pull",
        "device_address": "10.20.30.1",
        "device_name": "edge-router",
        "vendor": "cisco",
        "device_type": "router",
        "status": "completed",
        "created_at": "2026-09-09T20:00:00+00:00",
        "completed_at": "2026-09-09T20:01:00+00:00",
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        """
===== show version =====
Model number : ISR4331-K9
System serial number : ABC12345
===== show running-config =====
interface GigabitEthernet0/1
 description TRANSIT
 ip address 10.20.30.1 255.255.255.0
GigabitEthernet0/1 is up, line protocol is up
  Hardware is Gigabit Ethernet, address is 0011.2233.4499 (bia 0011.2233.4499)
===== show lldp neighbors detail =====
Local interface: GigabitEthernet0/1
Chassis ID: 00:11:22:33:44:55
Port ID: GigabitEthernet1/0/24
System Name: core-switch
System Description: Cisco WS-C3850
Management address: 10.20.30.2
System Capabilities: Bridge Router
""",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []

    assert configuration_devices(nodes, edges, warnings) == 1

    assert nodes["ip:10.20.30.1"]["hostname"] == "edge-router"
    assert nodes["ip:10.20.30.1"]["interfaces"][0]["mac"] == "00:11:22:33:44:99"
    assert nodes["ip:10.20.30.1"]["equipment_reports"] == [
        {"make": "Cisco", "model": "ISR4331-K9", "origin": "Show version"}
    ]
    assert nodes["ip:10.20.30.2"]["equipment_reports"] == [
        {"make": "Cisco", "model": "WS-C3850", "origin": "LLDP/CDP"}
    ]
    assert nodes["interface:10.20.30.1:GigabitEthernet0-1"]["mac"] == "00:11:22:33:44:99"
    assert nodes["ip:10.20.30.2"]["hostname"] == "core-switch"
    links = [edge for edge in edges.values() if edge["relation"] == "topology_neighbor"]
    assert len(links) == 1
    assert links[0]["label"] == "GigabitEthernet0/1 ↔ GigabitEthernet1/0/24 (LLDP)"
    assert links[0]["evidence"].startswith("Local interface: GigabitEthernet0/1")


def test_hostname_configuration_prefers_unique_existing_name_identity(tmp_path, map_config_storage):
    run_dir = tmp_path / ("1" * 32)
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "1" * 32,
        "operation": "interactive_configuration_pull",
        "device_address": "edge-router.example.test",
        "device_name": "Edge Router",
        "vendor": "cisco",
        "device_type": "router",
        "status": "completed",
    }), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        "interface GigabitEthernet0/1\n ip address 10.80.0.1 255.255.255.0\n",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []
    named = ensure_ip_node(nodes, "192.0.2.50", hostname="Edge Router")
    ensure_ip_node(nodes, "10.80.0.1", hostname="interface-only-match")

    assert configuration_devices(nodes, edges, warnings) == 1

    assert named["id"] == "ip:192.0.2.50"
    assert nodes[named["id"]]["kind"] == "device"
    assert set(nodes[named["id"]]["addresses"]) == {"192.0.2.50", "10.80.0.1"}
    assert "ip:10.80.0.1" not in nodes


def test_hostname_configuration_reuses_an_existing_interface_ip_identity(tmp_path, map_config_storage):
    run_dir = tmp_path / ("2" * 32)
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "2" * 32,
        "operation": "configuration_pull",
        "device_address": "router-login.example.test",
        "vendor": "vyos",
        "device_type": "router",
        "status": "completed",
    }), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        "set interfaces ethernet eth0 address '10.90.0.1/24'\n",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []
    existing = ensure_ip_node(nodes, "10.90.0.1", hostname="observed-by-nmap")

    assert configuration_devices(nodes, edges, warnings) == 1

    assert list(node_id for node_id in nodes if node_id.startswith("ip:")) == [existing["id"]]
    assert nodes[existing["id"]]["kind"] == "device"
    assert nodes[existing["id"]]["interfaces"] == [
        {"name": "eth0", "address": "10.90.0.1/24"}
    ]


def test_hostname_configuration_uses_interface_ip_when_name_is_ambiguous(tmp_path, map_config_storage):
    run_dir = tmp_path / ("6" * 32)
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "6" * 32,
        "operation": "configuration_pull",
        "device_address": "shared-login.example.test",
        "device_name": "Duplicate Router",
        "vendor": "cisco",
        "device_type": "router",
        "status": "completed",
    }), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        "interface GigabitEthernet0/1\n ip address 192.0.2.22 255.255.255.0\n",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []
    first = ensure_ip_node(nodes, "192.0.2.11", hostname="Duplicate Router")
    second = ensure_ip_node(nodes, "192.0.2.22", hostname="Duplicate Router")

    assert configuration_devices(nodes, edges, warnings) == 1

    assert nodes[first["id"]]["kind"] == "host"
    assert nodes[second["id"]]["kind"] == "device"
    assert nodes[second["id"]]["interfaces"][0]["address"] == "192.0.2.22/24"


def test_hostname_configuration_uses_stable_parsed_interface_ip_when_new(tmp_path, map_config_storage):
    run_dir = tmp_path / ("3" * 32)
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "3" * 32,
        "operation": "manual_upload",
        "device_address": "new-router.example.test",
        "vendor": "cisco",
        "device_type": "router",
        "status": "uploaded",
    }), encoding="utf-8")
    (run_dir / "uploaded-router.txt").write_text(
        "interface GigabitEthernet0/2\n"
        " ip address 10.20.0.5 255.255.255.0\n"
        "interface GigabitEthernet0/1\n"
        " ip address 10.10.0.5 255.255.255.0\n",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []

    assert configuration_devices(nodes, edges, warnings) == 1

    device = nodes["ip:10.10.0.5"]
    assert device["hostname"] == "new-router.example.test"
    assert set(device["addresses"]) == {"10.10.0.5", "10.20.0.5"}
    assert "ip:10.20.0.5" not in nodes


def test_hostname_configuration_without_identity_or_interface_ip_is_not_invented(tmp_path, map_config_storage):
    run_dir = tmp_path / ("4" * 32)
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "4" * 32,
        "operation": "configuration_pull",
        "device_address": "unknown-router.example.test",
        "vendor": "cisco",
        "device_type": "router",
        "status": "completed",
    }), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        "hostname unknown-router\nip access-list standard EXAMPLE\n permit any\n",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []

    assert configuration_devices(nodes, edges, warnings) == 0
    assert nodes == {}
    assert edges == {}


@pytest.mark.parametrize("status", ["queued", "running", "cancelled", "interrupted"])
def test_unfinished_configuration_does_not_create_current_map_device(
    tmp_path, map_config_storage, status,
):
    run_dir = tmp_path / ("c" * 32)
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "c" * 32,
        "operation": "interactive_configuration_pull",
        "device_address": "192.0.2.40",
        "device_name": "unfinished-router",
        "vendor": "cisco",
        "device_type": "router",
        "status": status,
    }), encoding="utf-8")
    nodes, edges, warnings = {}, {}, []

    assert configuration_devices(nodes, edges, warnings) == 0
    assert nodes == {}
    assert edges == {}


def test_hostname_configuration_can_attach_to_unique_name_without_interface_ip(tmp_path, map_config_storage):
    run_dir = tmp_path / ("5" * 32)
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": "5" * 32,
        "operation": "configuration_pull",
        "device_address": "known-router.example.test",
        "vendor": "cisco",
        "device_type": "router",
        "status": "completed",
    }), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        "hostname known-router\nip access-list standard EXAMPLE\n permit any\n",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []
    existing = ensure_ip_node(nodes, "192.0.2.77", hostname="known-router.example.test")

    assert configuration_devices(nodes, edges, warnings) == 1
    assert nodes[existing["id"]]["kind"] == "device"
    assert any(
        source["kind"] == "device_configuration"
        for source in nodes[existing["id"]]["sources"]
    )


def test_large_uploaded_configuration_still_supplies_map_interface_ip(tmp_path, map_config_storage):
    run_id = "f" * 32
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "operation": "manual_upload",
                "device_address": "192.0.2.10",
                "device_name": "large-route-router",
                "vendor": "cisco",
                "device_type": "router",
                "status": "uploaded",
                "created_at": "2026-09-24T12:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    padding = "! retained route evidence padding\n" * 70_000
    source = run_dir / "uploaded-large-config.txt"
    source.write_text(
        "interface GigabitEthernet0/1\n"
        " ip address 10.80.0.1 255.255.255.0\n"
        "ip route 10.90.0.0 255.255.255.0 192.0.2.1\n"
        + padding,
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []

    assert configuration_devices(nodes, edges, warnings) == 1
    device = nodes["ip:192.0.2.10"]
    assert device["interfaces"] == [
        {"name": "GigabitEthernet0/1", "address": "10.80.0.1/24"}
    ]
    assert device["routes"] == []
    ownership = next(
        edge for edge in edges.values() if edge["relation"] == "owns_interface"
    )
    assert ownership["evidence"] == "10.80.0.1/24"
    assert source.stat().st_size > 2_000_000


@pytest.mark.parametrize("vendor,role,marker", [
    ("vyos", "router", "set firewall group address-group example"),
    ("vyos", "router", "*filter"),
    ("cisco", "router", "access-list 1 permit any"),
    ("pfsense", "firewall", "*filter"),
])
def test_map_keeps_collection_role_separate_from_configuration_indicators(
    tmp_path, map_config_storage, vendor, role, marker,
):
    run_id = "7" * 32
    folder = tmp_path / run_id
    folder.mkdir()
    record = {
        "run_id": run_id, "device_address": "192.0.2.2", "device_name": "core",
        "vendor": vendor, "device_type": role, "status": "completed",
    }
    if vendor == "vyos":
        record["device_types"] = [role]
    (folder / "manifest.json").write_text(json.dumps(record))
    (folder / "stdout.txt").write_text(f"default via 192.0.2.1 dev eth9\n{marker}\n")
    nodes = {}
    assert configuration_devices(nodes, {}, []) == 1
    device = nodes["ip:192.0.2.2"]
    assert device["role"] == role
    assert device["roles"] == [role]
    assert device["role_label"] == role.title()
    assert device["configuration_indicators"] == ["Route entries", "Filter or access-list text"]
    assert "configuration_indicators" not in nodes["ip:192.0.2.1"]


def test_combined_router_firewall_is_labeled_as_both_on_map(tmp_path, map_config_storage):
    run_id = "9" * 32
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": run_id,
        "device_address": "10.80.0.1",
        "device_name": "core-gateway",
        "vendor": "unifi",
        "device_type": "firewall",
        "device_types": ["router", "firewall"],
        "status": "completed",
        "created_at": "2026-09-12T20:00:00+00:00",
    }), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        """2: eth0: <UP> mtu 1500
    inet 10.80.0.1/24 scope global eth0
default via 192.0.2.1 dev eth9
*filter
:FORWARD DROP [0:0]
COMMIT
""",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []

    assert configuration_devices(nodes, edges, warnings) == 1

    gateway = nodes["ip:10.80.0.1"]
    assert gateway["role"] == "firewall"
    assert gateway["roles"] == ["router", "firewall"]
    assert gateway["role_label"] == "Router + Firewall"
    next_hop = nodes["ip:192.0.2.1"]
    assert next_hop["kind"] == "gateway"
    route, = [edge for edge in edges.values() if edge["relation"] == "next_hop"]
    assert route["connection_observations"][0]["peer_address"] == "192.0.2.1"
    assert next_hop["sources"][0]["url"] == f"/api/device-configs/{run_id}/files/manifest.json"
    assert gateway["device_configuration_run_ids"] == [run_id]
    assert "device_configuration_run_ids" not in next_hop


def test_switch_mac_table_correlates_known_nmap_mac_to_physical_port(tmp_path, map_config_storage):
    run_id = "b" * 32
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_id": run_id,
        "operation": "configuration_pull",
        "device_address": "10.80.0.2",
        "device_name": "access-switch",
        "vendor": "cisco",
        "device_type": "switch",
        "status": "completed",
        "commands": ["show interfaces switchport", "show mac address-table"],
        "created_at": "2026-09-12T20:00:00+00:00",
    }), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        """
interface GigabitEthernet1/0/10
 switchport mode access
 switchport access vlan 80
80 0011.2233.4455 DYNAMIC Gi1/0/10
""",
        encoding="utf-8",
    )
    source = {
        "kind": "automated_nmap", "label": "Nmap", "timestamp": "2026-09-12T19:00:00+00:00", "url": "/scan.xml",
    }
    nodes, edges, warnings = {}, {}, []
    host = ensure_ip_node(nodes, "10.80.0.25", mac="00:11:22:33:44:55", source=source)

    assert configuration_devices(nodes, edges, warnings) == 1

    switch = nodes["ip:10.80.0.2"]
    assert switch["switching"]["mac_table"][0]["interface"] == "Gi1/0/10"
    assert host["switchport_observations"][0]["switch_label"] == "access-switch"
    link = next(edge for edge in edges.values() if edge["relation"] == "switchport_learning")
    assert link["source"] == "interface:10.80.0.2:GigabitEthernet1-0-10"
    assert link["target"] == "ip:10.80.0.25"
    assert link["label"] == "Gi1/0/10 · VLAN 80 · learned MAC"


def test_pfsense_self_arp_entry_does_not_spawn_endpoint(tmp_path, map_config_storage):
    run_id = "c" * 32
    run_dir = tmp_path / run_id
    run_dir.mkdir()
    manifest = {
        "run_id": run_id,
        "operation": "interactive_configuration_pull",
        "device_address": "172.22.70.1",
        "device_name": "Core_Firewall",
        "vendor": "pfsense",
        "device_type": "firewall",
        "status": "completed",
        "created_at": "2026-09-10T02:19:00+00:00",
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (run_dir / "stdout.txt").write_text(
        """
vtnet3: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
  ether bc:24:11:3a:d4:c2
  inet 172.22.70.1 netmask 0xffffff00 broadcast 172.22.70.255
em0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
  ether bc:24:11:01:a1:79
  inet 172.22.255.1 netmask 0xfffffffc broadcast 172.22.255.3
? (172.22.255.1) at bc:24:11:01:a1:79 on em0 permanent [ethernet]
""",
        encoding="utf-8",
    )
    nodes, edges, warnings = {}, {}, []

    assert configuration_devices(nodes, edges, warnings) == 1

    firewall = nodes["ip:172.22.70.1"]
    assert "172.22.255.1" in firewall["addresses"]
    assert "ip:172.22.255.1" not in nodes
    assert not any(edge["relation"] == "arp_neighbor" for edge in edges.values())
    em0 = nodes["interface:172.22.70.1:em0"]
    assert em0["mac"] == "BC:24:11:01:A1:79"


def test_config_identified_subnet_disappears_after_it_is_saved(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("a" * 32)
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": "a" * 32,
                "status": "uploaded",
                "device_name": "Core Firewall",
                "device_address": "192.0.2.1",
                "vendor": "cisco",
                "completed_at": "2026-09-11T12:00:00+00:00",
            }
        )
    )
    (run_dir / "uploaded-config.txt").write_text(
        """interface GigabitEthernet0/1
description OPERATIONS-LAN
ip address 10.40.0.1 255.255.255.0
ip route 10.50.0.0/24 192.0.2.2
ip route 0.0.0.0/0 192.0.2.254
"""
    )

    candidates = configuration_network_candidates(
        config_dir=config_dir, db_path=db_path
    )
    assert [item["cidr"] for item in candidates] == ["10.40.0.0/24", "10.50.0.0/24"]
    interface_candidate = candidates[0]
    assert interface_candidate["suggested_name"] == "OPERATIONS-LAN · 10.40.0.0/24"
    assert interface_candidate["sources"][0]["device_name"] == "Core Firewall"
    assert len(interface_candidate["sources"]) == 1

    create_saved_network(
        SavedNetworkCreate(
            name=interface_candidate["suggested_name"],
            cidr=interface_candidate["cidr"],
            created_by="operator",
        ),
        db_path,
    )
    remaining = configuration_network_candidates(config_dir=config_dir, db_path=db_path)
    assert [item["cidr"] for item in remaining] == ["10.50.0.0/24"]


def test_config_identified_subnets_exclude_startup_and_history_sections(tmp_path):
    db_path = tmp_path / "analyzer.db"
    config_dir = tmp_path / "device-configs"
    run_dir = config_dir / ("c" * 32)
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "run_id": "c" * 32,
                "status": "uploaded",
                "device_name": "Recovery Router",
                "device_address": "192.0.2.1",
                "vendor": "cisco",
            }
        )
    )
    (run_dir / "uploaded-config.txt").write_text(
        """===== show history =====
ip route 10.60.0.0 255.255.255.0 192.0.2.2
===== show running-config =====
interface GigabitEthernet0/1
 ip address 10.40.0.1 255.255.255.0
ip route 10.50.0.0 255.255.255.0 192.0.2.2
===== show startup-config =====
ip route 10.70.0.0 255.255.255.0 192.0.2.2
"""
    )

    candidates = configuration_network_candidates(
        config_dir=config_dir, db_path=db_path
    )

    assert [item["cidr"] for item in candidates] == [
        "10.40.0.0/24",
        "10.50.0.0/24",
    ]
