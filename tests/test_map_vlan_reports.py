from app.map_vlan import map_vlan_ports


def test_explicit_routed_tags_and_command_isolation():
    reports = """===== show configuration commands =====
set interfaces ethernet eth1 vif 105 address '192.0.2.1/24'
set interfaces ethernet eth1 vif 105 disable
set interfaces ethernet eth1.33 address '198.51.100.1/24'
===== show history =====
set interfaces ethernet eth1 vif 999 address '192.0.2.1/24'
===== ifconfig =====
vtnet2.81: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500
    vlan: 81 vlanproto: 802.1q vlanpcp: 0 parent interface: vtnet2
"""
    p = map_vlan_ports(reports)
    assert set(p)=={"eth1.105","vtnet2.81"}
    assert p["eth1.105"]["down"] and p["eth1.105"]["routed"]==[105]
    assert p["vtnet2.81"]["routed"]==[81] and "forward" not in p["vtnet2.81"]


def test_switchport_and_bundle_reports_are_distinct():
    data = """===== show interfaces switchport =====
Name: Gi1/0/1
Administrative Mode: trunk
Operational Mode: trunk
Trunking Native Mode VLAN: 10 (Users)
Trunking VLANs Enabled: 10,20
Name: Gi1/0/2
Administrative Mode: trunk
Operational Mode: static access
===== show etherchannel summary =====
1 Po1(SU) LACP Gi1/0/1(P) Gi1/0/2(s)
"""
    ports=map_vlan_ports(data)
    p=ports["gi1/0/1"]
    assert p["configured"]==p["operational"]=="trunk"
    assert p["native"]==[10] and p["allowed"]==[10,20] and p["bundled"]
    assert ports["gi1/0/2"]["uncertain"] and not ports["gi1/0/2"]["bundled"]
    assert "forward" not in p


def test_scope_of_vif_and_inactive_fields():
    from app.network_map import map_configuration_details
    source = """===== show configuration commands =====
set interfaces ethernet eth2 vif 101 address '192.0.2.1/24'
set interfaces ethernet eth2 vif 102 address '999.0.2.1/24'
set interfaces ethernet eth2 vif 103 address '192.0.2.1/99'
===== show history =====
set interfaces ethernet eth2 vif 101 address '203.0.113.1/24'
"""
    assert list(map_vlan_ports(source)) == ["eth2.101"]
    assert [(i["name"],i["address"]) for i in map_configuration_details(source,None)[0]] == [
        ("eth2.101","192.0.2.1/24")]
    ports = map_vlan_ports("""===== show interfaces switchport =====
Name: Gi1/3
Administrative Mode: static access
Operational Mode: static access
Access Mode VLAN: 20 (Lab)
Trunking Native Mode VLAN: 1 (default)
Trunking VLANs Enabled: 10
Name: ???
Access Mode VLAN: 23 (Management)
""")
    assert ports["gi1/3"]["access"]==[20]
    assert not {"native","allowed","uncertain"}.intersection(ports["gi1/3"])


def test_access_conflict_preserves_operational_exclusions():
    port = map_vlan_ports("""===== show interfaces switchport =====
Name: Gi1/3
Operational Mode: static access
Access Mode VLAN: 20 (Lab)
===== show spanning-tree =====
VLAN0020
Gi1/3 Desg FWD 4
===== show interfaces trunk =====
Port Vlans in spanning tree forwarding state and not pruned
Gi1/3 none
""")["gi1/3"]
    assert port["uncertain"] and port["blocked"] == [20]
    assert port["forward"] == port["unpruned"] == []
