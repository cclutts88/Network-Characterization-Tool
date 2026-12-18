from app.map_vlan import map_vlan_ports


def test_configuration_and_spanning_tree_require_per_vlan_evidence():
    ports = map_vlan_ports("""
===== show running-config =====
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk allowed vlan 10,20-22
 switchport trunk allowed vlan add 31
!
interface Vlan20
 ip address 192.0.2.2 255.255.255.0
!
interface Gi0/2
 switchport mode access
 switchport access vlan 21
 shutdown
!
interface Gi0/3.991
 encapsulation dot1Q 40
!
===== show startup-config =====
interface Gi0/1
 switchport trunk allowed vlan 99
===== show spanning-tree =====
Gi0/1 Desg FWD 4
VLAN0020
Gi0/1 Desg FWD 4
VLAN0021
Gi0/1 Altn BLK 4
===== show history all =====
VLAN0022
Gi0/1 Desg FWD 4
""")
    assert ports["gi0/1"] == {
        "name": "GigabitEthernet0/1", "mode": "trunk", "native": [10],
        "allowed": [10, 20, 21, 22, 31], "forward": [20], "blocked": [21],
    }
    assert ports["gi0/2"]["access"] == [21] and ports["gi0/2"]["down"]
    assert ports["vlan20"]["routed"] == [20]
    assert ports["gi0/3.991"]["routed"] == [40]


def test_retained_trunk_table_separates_allowed_and_forwarding():
    ports = map_vlan_ports("""
===== show interfaces trunk =====
Port        Mode             Encapsulation  Status        Native vlan
Gi0/1       on               802.1q         trunking      10
Port        Vlans allowed on trunk
Gi0/1       10,11,21
Port        Vlans allowed and active in management domain
Gi0/1       10,11
Port        Vlans in spanning tree forwarding state and not pruned
Gi0/1       10
""")
    assert ports["gi0/1"] == {"name": "Gi0/1", "mode": "trunk", "native": [10],
                               "allowed": [10, 11, 21], "active": [10, 11], "forward": [10],
                               "unpruned": [10], "blocked": [11, 21]}


def test_pruning_overrides_stp_in_either_order_even_when_none_forward():
    stp = "===== show spanning-tree =====\nVLAN0020\nGi0/1 Desg FWD 4\n"
    for values in ("10", "none"):
        trunk = ("===== show interfaces trunk =====\n"
                 "Port Vlans in spanning tree forwarding state and not pruned\n"
                 f"Gi0/1 {values}\n")
        a = map_vlan_ports(trunk + stp)
        assert a == map_vlan_ports(stp + trunk)
        assert a["gi0/1"]["blocked"] == [20]
        assert a["gi0/1"]["forward"] == ([10] if values == "10" else [])


def test_vlan_unsupported_or_conflicting_data_cannot_assert_configured_paths():
    for commands in (
        "switchport trunk allowed vlan all",
        "switchport trunk allowed vlan 4095",
        "switchport trunk allowed vlan 1-2\n switchport trunk allowed vlan remove 2",
        "switchport mode access\n switchport mode trunk",
    ):
        assert map_vlan_ports("interface Gi0/1\n " + commands)["gi0/1"]["uncertain"]
    assert not map_vlan_ports("interface Gi0/1.30\n description VLAN30")
    assert not map_vlan_ports("===== show startup-config =====\ninterface Vlan30")
    assert not map_vlan_ports("===== show spanning-tree =====\nGi0/4 Root FWD 10")
    assert not map_vlan_ports("interface Vlan3\n" + "!\n"*250001)


def test_numeric_junos_members_stay_bound_to_their_interface():
    result = map_vlan_ports("""
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ 10 40 ]
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members 30
""")
    assert result["ge-0/0/1"]["allowed"] == [10, 40]
    assert result["ge-0/0/2"]["access"] == [30]
