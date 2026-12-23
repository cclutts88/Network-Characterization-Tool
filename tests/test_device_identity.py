"""Retained synthetic reports only."""
from importlib.util import find_spec
import unittest
from app.device_identity import assess


class IdentityChecks(unittest.TestCase):
    def test_local_report(self):
        data = {"show version": "Version: VyOS 1.4\nHardware vendor: Sample\nHardware model: Edge 1",
                "show configuration commands": "set protocols static route 192.0.2.0/24 next-hop X\n"
                                               "set firewall ipv4 name demo rule 4 action drop",
                "show history": "Hardware model: Wrong",
                "show cdp neighbors detail": "Manufacturer: Other"}
        result = assess(data, ["VyOS"])
        self.assertEqual((result["make"], result["model"]), ("Sample", "Edge 1"))
        self.assertEqual(set(result["indicators"]), {"router", "firewall"})
        self.assertIsNone(assess(data, ["Cisco", "VyOS"]))
        data["show version"] += "\nModel: Wrong"
        self.assertIsNone(assess(data, ["VyOS"]))

    def test_ambiguous_or_indirect(self):
        self.assertIsNone(assess({"": "Version: VyOS 1.4"}, ["VyOS"]))
        self.assertIsNone(assess({"show history": "Version: VyOS 1.4"}, ["VyOS"]))
        self.assertIsNone(assess({"show version": "Linux"}, ["Cisco"]))
        self.assertIsNone(assess({"show version": "Cisco IOS\nCisco Nexus NX-OS"}, ["Cisco"]))
        router = assess({"show version": "Version: VyOS 1.4"}, ["VyOS"])
        self.assertIsNone(router["make"])
        self.assertFalse(router["indicators"])

    def test_joined_vyos(self):
        raw = ("Version: VyOS 1.4\nset interfaces ethernet eth0 address 192.0.2.1/24\n"
               "set protocols static route 192.0.2.0/24 next-hop 192.0.2.254")
        self.assertEqual(list(assess({"":raw}, ["VyOS"])["indicators"]), ["router"])
        self.assertIsNone(assess({"":raw + "\nChassis ID: peer"}, ["VyOS"]))
        self.assertIsNone(assess({"":"History\n" + raw}, ["VyOS"]))

    def test_named_switch(self):
        result = assess({"show version": "Cisco IOS XE Software\nModel: Example",
                         "show running-config": " switchport mode trunk"}, ["Cisco"])
        self.assertEqual(result["platform"], "IOS XE")
        self.assertEqual(list(result["indicators"]), ["switch"])
        self.assertIsNone(result["make"])

    @unittest.skipUnless(find_spec("defusedxml"), "requires NCT runtime")
    def test_virtual_firewall(self):
        xml = ("<pfsense><filter><rule><type>block</type></rule></filter>"
               "<staticroutes><route><network>192.0.2.0/24</network></route></staticroutes></pfsense>")
        result = assess({"": xml}, ["pfSense"])
        self.assertEqual(set(result["indicators"]), {"router", "firewall"})
        self.assertIsNone(result["model"])
        self.assertIsNone(assess({"": xml[:-1]}, ["pfSense"]))
        self.assertFalse(assess({"": xml.replace("<rule>", "<rule><disabled/>")},
                                ["pfSense"])["indicators"].get("firewall"))
