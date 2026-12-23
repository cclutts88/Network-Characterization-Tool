"""Isolated inventory decisions. No application data, scans or device access."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app import inventory_review as inventory
from app.collection_safety_setup import record_collection_safety_review
from app.database import connect_database
from app.evidence_retirement import init_evidence_retirement_storage
from app.hunting import correlate_hunting_identity, merge_hunting_analyses
from app.network_inventory import page_network_inventory
from app.network_scopes import create_network_scope


class InventoryReview(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "inventory.db"
        init_evidence_retirement_storage(self.path)
        self.scope = create_network_scope(self.path, label="Training", created_by="test")["scope_id"]
        with connect_database(self.path) as db:
            db.executescript("""
                CREATE TABLE app_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);
                CREATE TABLE global_no_strike_history (
                    revision INTEGER PRIMARY KEY, entries_json TEXT NOT NULL,
                    action TEXT NOT NULL, changed_at TEXT NOT NULL, changed_by TEXT NOT NULL);
            """)
        self.setup_review(0)
        self.host = dict(scope_id=self.scope, scope_label="Training", ip="192.0.2.1",
                         host_key="fixture", hostname="router", mac="02:00:00:00:00:01",
                         source_refs=[{"run_id": "fixture"}], last_observed="2026-01-01T00:00:00Z",
                         services=[dict(port=443, protocol="tcp", service="https")])
        self.model = dict(source_revision="a"*64, hosts=[self.host])
        self.boundary(1, ["192.0.2.1/32"])

    def setup_review(self, revision):
        record_collection_safety_review(
            self.path, scope_id=self.scope, expected_scope_version=1,
            expected_no_strike_revision=revision, empty_no_strike_reviewed=True,
            reviewed_by="lead", reason="Test review",
        )

    def boundary(self, revision, entries, enabled=True):
        with connect_database(self.path) as db:
            db.execute("INSERT INTO app_settings VALUES (?,?,'now','lead')", (
                f"device_boundary:{revision:020d}", json.dumps(dict(
                    scope_id=self.scope, enabled=enabled, entries=entries, revision=revision,
                )),
            ))

    def read(self):
        page = page_network_inventory(self.model, limit=25)
        inventory.annotate_page(self.path, self.model, page)
        return page["hosts"][0]["inventory_review"]

    def save(self, action, token=None, name="", revision=None):
        return inventory.record(
            self.path, self.model, lambda: revision or self.model["source_revision"],
            scope_id=self.host["scope_id"], ip=self.host["ip"], action=action,
            token=token or self.read()["token"], actor="analyst", name=name,
        )

    def test_isolated_history_and_changed_evidence(self):
        original = deepcopy(self.model)
        self.save("approve")
        self.assertTrue(self.read()["scannable"])
        self.assertEqual(self.read()["state"], "Pending")
        with self.assertRaises(inventory.ReviewConflict):
            self.save("verify", name="  ")
        self.save("verify", name=" Edge ")
        self.assertEqual(self.read()["state"], "Verified")
        self.assertEqual(original, self.model)
        self.host["services"] = []
        review = self.read()
        self.assertEqual(review["state"], "Changed")
        self.assertFalse(review["scannable"])
        self.assertEqual(review["good"]["name"], "Edge")
        self.assertIn("443/tcp", review["good"]["summary"]["Services"])
        self.assertFalse(review["current"]["Services"])
        self.save("withdraw")
        self.assertNotIn("approve", self.read()["actions"])
        self.save("verify", name="Replacement")
        self.assertFalse(self.read()["scannable"])
        self.assertIn("approve", self.read()["actions"])
        with connect_database(self.path, read_only=True) as db:
            self.assertEqual(len(db.execute(
                "SELECT key FROM app_settings WHERE key GLOB 'inventory_review:*'"
            ).fetchall()), 4)

    def test_hold_survives_new_observations_and_old_timestamps(self):
        self.save("approve")
        self.save("verify", name="Edge")
        self.save("hold")
        self.assertTrue(self.read()["scannable"])
        self.host["last_observed"] = "2026-01-02T00:00:00Z"
        self.assertEqual(self.read()["state"], "On hold")
        self.assertFalse(self.read()["scannable"])
        self.save("withdraw")
        self.assertEqual(self.read()["state"], "On hold")

    def test_policy_changes_and_no_strike(self):
        self.save("approve")
        token = self.read()["token"]
        with connect_database(self.path) as db:
            db.execute("INSERT INTO global_no_strike_history VALUES(1,?,'add','now','lead')",
                       (json.dumps(["192.0.2.0/24"]),))
        self.assertFalse(self.read()["scannable"])
        self.setup_review(1)
        self.assertIn("No-Strike", self.read()["reason"])
        with self.assertRaises(inventory.ReviewConflict):
            self.save("verify", token, "old")
        self.save("hold")
        self.save("withdraw")
        self.assertEqual(self.read()["actions"], [])

    def test_exclusions_and_duplicates(self):
        for field, value in [("scope_id", "other"), ("scope_id", "unresolved"),
                             ("ip", "192.0.2.10"), ("hostname_conflict", True)]:
            original = deepcopy(self.host)
            self.host[field] = value
            self.assertEqual(self.read()["actions"], [])
            self.host.clear()
            self.host.update(original)
        self.model["hosts"].append(dict(self.host))
        self.assertEqual(self.read()["actions"], [])
        self.model["hosts"].pop()
        self.boundary(2, ["192.0.2.0/24"])
        self.assertEqual(self.read()["actions"], [])
        self.boundary(3, ["192.0.2.1/32"], False)
        self.assertEqual(self.read()["actions"], [])

    def test_conflicting_topology_blocks_direct_and_configuration_rows(self):
        self.save("approve")
        node = dict(kind="device", scope_id=self.scope, ip=self.host["ip"], mac_conflict=True,
                    mac_observations=[{"mac": self.host["mac"]}, {"mac": "02:00:00:00:00:02"}],
                    sources=[{"kind": "device_configuration", "url": "fixture"}])
        for hosts in ([self.host], []):
            result = correlate_hunting_identity(
                {"hosts": hosts, "findings": []}, {"nodes": [node]}, include_configuration_devices=True,
            )
            self.model["hosts"] = result["hosts"]
            self.assertFalse(self.read()["scannable"])
            self.assertEqual(self.read()["actions"], ["withdraw", "hold"])
            with self.assertRaises(inventory.ReviewConflict):
                self.save("verify", name="unsafe")

    def test_missing_latest_mac_does_not_hide_conflicting_older_sources(self):
        hosts = [dict(self.host, mac=mac, source_refs=[]) for mac in
                 (None, self.host["mac"], "02:00:00:00:00:02")]
        self.model["hosts"] = merge_hunting_analyses([{"hosts": [h]} for h in hosts])["hosts"]
        self.assertFalse(self.read()["actions"])

    def test_retirement_hides_prior_verification_for_surviving_host(self):
        self.save("approve")
        self.save("verify", name="Old device")
        self.host.update(hostname="replacement", mac=None, services=[], source_refs=[{"run_id": "new"}])
        with patch.object(inventory, "retirement_cache_token_for_sources_on_connection",
                          return_value="changed-retirement-token"):
            review = self.read()
            self.assertIsNone(review["good"])
            self.assertNotIn("Old device", json.dumps(review))
            self.assertNotIn("443/tcp", json.dumps(review))
            self.assertFalse(review["scannable"])
            self.save("withdraw")
            self.save("verify", name="New device")
            self.assertEqual(self.read()["good"]["name"], "New device")

    def test_competing_writer_during_capture_finishes_and_invalidates_request(self):
        def recapture():
            with connect_database(self.path, busy_timeout_ms=100) as writer:
                writer.execute("INSERT INTO app_settings VALUES('other','{}','now','test')")
            return self.model["source_revision"]

        with self.assertRaisesRegex(inventory.ReviewConflict, "Storage changed"):
            inventory.record(self.path, self.model, recapture, scope_id=self.scope, ip=self.host["ip"],
                             action="approve", token=self.read()["token"], actor="analyst", name="")
        self.assertFalse(self.read()["scannable"])

    def test_concurrent_approval_and_stale_revision(self):
        token = self.read()["token"]
        with self.assertRaises(inventory.ReviewConflict):
            self.save("approve", token, revision="b"*64)

        def attempt(_):
            try:
                self.save("approve", token)
                return True
            except inventory.ReviewConflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt, range(2))), 1)
        self.host["mac"] = "02:00:00:00:00:02"
        self.assertFalse(self.read()["scannable"])
        self.assertNotIn("approve", self.read()["actions"])
