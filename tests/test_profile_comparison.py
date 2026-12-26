"""Read-only candidate rules, independent of collection execution."""
import unittest

from app.profile_comparison import preview


class Comparison(unittest.TestCase):
    def setUp(self):
        self.data = dict(address="192.0.2.1", scope_id="blue", scope="Blue", conflicts=[], incomplete=False)
        self.report = dict(reporter=self.data["address"], kind="Collection", selection="sample",
                           families=["VyOS"], platform=["VyOS"], indicators={"router": "routing"},
                           make=["Example"], model=["Router"])
        self.profile = dict(name="Edge", version=2, roles=["router"], family="vyos")

    def view(self, *ports):
        return preview(self.data, self.report, [self.profile], list(ports))

    def test_hardware_and_downstream_are_optional(self):
        self.assertEqual(self.view()["title"], "Family and role match")
        for key in ("make", "model"):
            self.report[key] = []
            for state in ("stale", "unknown", "unresolved", "transit", "needs_review", "infrastructure"):
                self.assertEqual(self.view(dict(address="10.0.0.1/24", state=state))["candidates"], 1)
        self.assertEqual(self.view()["title"], "Possible match · Hardware unknown")

    def test_management_conflict_only(self):
        port = dict(address="192.0.2.1/24", interface="eth1", context="default", state="confirmed",
                    scope_id="users", scope="Users")
        self.assertIn("Management scope conflict", self.view(port)["holds"][0])
        self.assertEqual(self.view(port)["candidates"], 0)
        self.assertEqual(self.view(dict(port, address="192.0.2.10/24"))["candidates"], 1)
        self.assertEqual(self.view(dict(port, scope_id="blue"), dict(port, context="DEV"))["candidates"], 1)
        self.report.update(kind="Assigned upload", reporter=None)
        self.assertEqual(self.view()["candidates"], 0)

    def test_no_borrowing_or_dropping_roles(self):
        self.report["indicators"]["firewall"] = "filter"
        self.assertEqual(self.view()["candidates"], 0)
        self.profile["roles"] = ["firewall", "router"]
        self.assertEqual(self.view()["candidates"], 1)
        self.report.update(families=["Cisco"], platform=["IOS"], indicators={"router": "", "switch": ""})
        self.profile.update(family="cisco", roles=["router"])
        self.assertIn("unsupported", self.view()["holds"][0])

    def test_cisco_family_does_not_certify_software(self):
        from app.device_identity import assess
        self.profile.update(family="cisco")
        for name, banner in [("NX-OS", "Cisco Nexus Operating System NX-OS"),
                             ("IOS", "Cisco IOS Software"), ("IOS XE", "Cisco IOS XE Software")]:
            observed = assess({"show version": banner, "show running-config": "ip routing"}, ["Cisco"])
            self.assertEqual(observed["platform"], name)
            self.report.update(platform=[name], families=["Cisco"], indicators=observed["indicators"])
            result = self.view()
            self.assertEqual(result["title"], "Family and role match")
            self.assertIn("Software and command compatibility unverified", result["software_check"])

    def test_missing_or_inconsistent(self):
        for field in ("platform", "families", "indicators"):
            self.report[field], original = [], self.report[field]
            self.assertEqual(self.view()["candidates"], 0)
            self.report[field] = original
        for field in ("model", "make", "platform", "analyst roles", "configured roles", "platform family"):
            self.data["conflicts"] = [field]
            self.assertEqual(self.view()["candidates"], 0)
        self.data.update(conflicts=[], incomplete=True)
        self.assertEqual(self.view()["candidates"], 0)
