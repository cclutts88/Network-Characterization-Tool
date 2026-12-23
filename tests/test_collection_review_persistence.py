"""Exercise the shared review gates on isolated SQLite files without network I/O."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app import collection_safety_setup as safety
from app.database import connect_database
from app.network_scopes import create_network_scope, update_network_scope


class CollectionReviewPersistenceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "review.db"
        scope = create_network_scope(self.path, label="Lab", created_by="test")
        self.scope = scope["scope_id"]
        with connect_database(self.path) as db:
            db.executescript("""
                CREATE TABLE app_settings (
                    key TEXT PRIMARY KEY, value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL, updated_by TEXT NOT NULL
                );
                CREATE TABLE global_no_strike_history (
                    revision INTEGER PRIMARY KEY, entries_json TEXT NOT NULL,
                    action TEXT NOT NULL, changed_at TEXT NOT NULL, changed_by TEXT NOT NULL
                );
            """)

    def review(self, version=1, exclusions=0):
        return safety.record_collection_safety_review(
            self.path, scope_id=self.scope, expected_scope_version=version,
            expected_no_strike_revision=exclusions, empty_no_strike_reviewed=True,
            reviewed_by="operator", reason="Isolated review test",
        )["review"]

    def assert_blocked(self, scope):
        with self.assertRaises(safety.CollectionSafetySetupIncomplete):
            safety.require_collection_safety_ready(self.path, expected_scope_id=scope)
        with connect_database(self.path, read_only=True) as db:
            with self.assertRaises(safety.CollectionSafetySetupIncomplete):
                safety.require_collection_safety_ready_on_connection(
                    db, expected_scope_id=scope,
                )

    def test_scope_identity_required_on_both_paths_even_after_reopen(self):
        self.assert_blocked(self.scope)
        reviewed = self.review()
        other = create_network_scope(self.path, label="Other", created_by="test")
        for identity in (None, "", other["scope_id"]):
            with self.subTest(identity=identity):
                self.assert_blocked(identity)
        with connect_database(self.path, read_only=True) as db:
            status = safety.require_collection_safety_ready_on_connection(
                db, expected_scope_id=self.scope,
            )
        self.assertEqual(status["review"], reviewed)

    def test_scope_edit_invalidates_saved_review_until_fresh_confirmation(self):
        original = self.review()
        update_network_scope(
            self.path, self.scope, expected_version=1, updated_by="admin",
            reason="Second review needed", label="Renamed lab",
        )
        self.assert_blocked(self.scope)
        with self.assertRaises(safety.CollectionSafetySetupIncomplete):
            self.review(version=1)
        self.assertEqual(safety.get_collection_safety_status(self.path)["review"], original)
        fresh = self.review(version=2)
        self.assertEqual((fresh["scope_version"], fresh["revision"]), (2, 2))
        self.assertTrue(safety.get_collection_safety_status(self.path)["ready"])

    def test_restoring_same_exclusion_list_does_not_restore_old_approval(self):
        first = self.review()
        with connect_database(self.path) as db:
            previous = db.execute("SELECT key, value_json FROM app_settings").fetchone()
        for revision, entries in ((1, '["192.0.2.1/32"]'), (2, '[]')):
            with connect_database(self.path) as db:
                db.execute(
                    "INSERT INTO global_no_strike_history "
                    "VALUES (?, ?, 'edit', CURRENT_TIMESTAMP, 'test')",
                    (revision, entries),
                )
            self.assert_blocked(self.scope)
        with self.assertRaises(safety.CollectionSafetySetupIncomplete):
            self.review(exclusions=first["no_strike_revision"])
        fresh = self.review(exclusions=2)
        self.assertEqual((fresh["revision"], fresh["no_strike_revision"]), (2, 2))
        status = safety.require_collection_safety_ready(self.path, expected_scope_id=self.scope)
        self.assertEqual(status["review"], fresh)
        with connect_database(self.path, read_only=True) as db:
            rows = db.execute("SELECT key, value_json FROM app_settings ORDER BY key").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], previous)

    def test_scope_switch_never_relabels_existing_context(self):
        self.review()
        with connect_database(self.path, read_only=True) as db:
            _, original = safety.bind_collection_scope_context_on_connection(db, context=None)
        other = create_network_scope(self.path, label="Other", created_by="test")
        self.scope = other["scope_id"]
        self.review()
        with connect_database(self.path, read_only=True) as db:
            with self.assertRaises(safety.CollectionSafetySetupIncomplete):
                safety.bind_collection_scope_context_on_connection(db, context=original)
            _, current = safety.bind_collection_scope_context_on_connection(db, context=None)
        self.assertEqual(original["scope_label"], "Lab")
        self.assertEqual(current["scope_id"], other["scope_id"])
