from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import json

import pytest
from fastapi.testclient import TestClient

from app import main, schema_compatibility as schema
from app.artifacts import artifact_root_for, canonical_artifact_path
from app.auth import SESSION_COOKIE, create_session, create_user, init_auth_storage
from app.database import connect_database
from app.evidence_library import list_evidence
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import HOSTNAME_EVIDENCE_UPLOAD, adapter_for_source
from app.saved_network_scope_associations import change_saved_network_scope_association
from app.scoped_hostnames import ScopedHostnameConflict, approved_scoped_names, review_scoped_hostname
from app.vyos_lease_evidence import (
    correct_vyos_groups, create_vyos_lease_schema, preview_vyos_leases, retained_vyos_leases, save_vyos_leases,
)
from test_arkime_dns_pull import selected
from test_evidence_retirement import _source_v8
from test_foundation_evidence import scope
from test_hostname_network_evidence import ADDRESS, review_fixture
from test_scoped_hostnames import decide


LABELS = ("IP Address", "MAC address", "State", "Lease start", "Lease expiration",
          "Remaining", "Pool", "Hostname", "Origin")
WIDTHS = (15, 18, 9, 20, 20, 23, 12, 24, 8)


def lease_table(time, entries):
    def line(fields):
        return "  ".join(str(value).ljust(width) for value, width in zip(fields, WIDTHS, strict=True)).rstrip()

    return ("\n".join([
        line(LABELS), line("-" * width for width in WIDTHS),
        *(line((ADDRESS, mac, state, (time - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"),
                (time + timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"), "2 days, 01:30:42",
                pool, hostname, "local"))
          for pool, hostname, mac, state in entries),
    ]) + "\n").encode()


def group(network, pool, segment, **extra):
    association = network["network_scope_association"]
    return {
        "pool": pool, "segment": segment, "saved_network_id": network["saved_network_id"],
        "association_id": association["association_id"], "cidr": network["cidr"],
        "scope_version": association["scope"]["version"], "expected_binding_id": "",
    } | extra


@pytest.fixture
def candidate(review_fixture):
    db, _, _, _, _, time = review_fixture
    with connect_database(db) as conn:
        create_vyos_lease_schema(conn, include_arp=True)
    content = lease_table(time, (
        ("Develop", "build.dev.test", "02:04:06:08:10:12", "active"),
        ("Users", "desktop.users.mil", "02:04:06:08:10:13", "active"),
        ("Review", "shortname", "02:04:06:08:10:13", "active"),
        ("Review", "entry.users.mil", "02:04:06:08:10:13", "static"),
    ))
    captured = (time + timedelta(seconds=5)).isoformat()
    preview = preview_vyos_leases(content, utc_offset="+00:00", captured_at=captured)
    return review_fixture, content, captured, preview


def test_preview_and_confirm_vyos_pools_reuse_retirement_and_scope_paths(candidate, monkeypatch):
    (db, root, answer_id, _, (dev, users), _), content, captured, preview = candidate
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "HOSTNAME_EVIDENCE_DIR", root)
    browser = TestClient(main.app)
    fields = {"utc_offset": "+00:00", "captured_at": captured}
    files = {"file": ("saved-leases.txt", content)}
    response = browser.post("/api/hostnames/vyos-leases/preview", files=files, data=fields)
    assert response.status_code == 200, response.text
    assert response.json()["groups"] == {"Develop": 1, "Users": 1, "Review": 2}
    assert [row["ordinal"] for row in response.json()["rows"]] == [3, 4, 5, 6]
    assert response.json()["rows"][2]["issue"] and response.json()["rows"][3]["issue"]
    with connect_database(db, read_only=True) as conn:
        assert conn.execute("SELECT count(*) FROM hostname_vyos_sources").fetchone()[0] == 0
    groups = [group(dev, "Develop", "dev"), group(users, "Users", "user")]
    fields |= {"authority": "vyos-test", "preview_sha256": preview["sha256"],
               "review": json.dumps({"reviewed": True, "groups": groups})}
    saved = browser.post("/api/hostnames/vyos-leases", files=files, data=fields)
    assert saved.status_code == 201, saved.text
    encounter = saved.json()
    ident = encounter["evidence_id"]
    assert encounter["groups"]["Review"] is None
    assert browser.post("/api/hostnames/vyos-leases", files=files, data=fields).json()["evidence_id"] == ident
    assert browser.get(encounter["evidence_url"]).content == content
    assert not approved_scoped_names(db)
    for index, network in enumerate((dev, users)):
        review = review_scoped_hostname(db, answer_id, index)
        assert review["approve_ready"], review
        lease = review["required_lease"]
        assert lease["source_url"] == encounter["evidence_url"]
        assert browser.get(lease["source_line_url"]).text == content.decode().splitlines()[index + 2] + "\n"
        decide(db, answer_id, index, review)
        scope_id = network["network_scope_association"]["scope"]["scope_id"]
        found = list_evidence(db, db.parent, hostname_root=root, kind="hostname", scope=scope_id, file_format="other")
        rows = [row for row in found["items"] if row["source_id"] == ident]
        assert len(rows) == 1 and rows[0]["analysis_url"] == f"/hostnames?vyos={ident}#scopedHostnameReview"
    assert len(approved_scoped_names(db)) == 2

    previous = encounter["groups"]["Develop"]["binding_id"]
    competing = [group(dev, "Develop", segment, expected_binding_id=previous) for segment in ("other-a", "other-b")]
    with pytest.raises(ValueError, match="Enter a reason"):
        correct_vyos_groups(db, ident, [competing[0]], actor="correcting-admin", reason="")
    with ThreadPoolExecutor(2) as workers:
        pending = [workers.submit(correct_vyos_groups, db, ident, [item],
                                  actor="correcting-admin", reason="Verified segment correction") for item in competing]
        assert sum(isinstance(future.exception(), ScopedHostnameConflict) for future in pending) == 1
        assert sum(future.exception() is None for future in pending) == 1
        winner = next(index for index, future in enumerate(pending) if future.exception() is None)
        corrected = pending[winner].result()
    correction = corrected["groups"]["Develop"]
    assert correction["reviewed_by"] == "correcting-admin"
    assert correction["reason"] == "Verified segment correction"
    assert correction["reviewed_at"] >= encounter["groups"]["Develop"]["reviewed_at"]
    importer = encounter["groups"]["Develop"]["reviewed_by"]
    assert importer != correction["reviewed_by"]
    assert any(item["binding_id"] == previous and item["reviewed_by"] == importer
               for item in corrected["history"])
    assert any(item["predecessor_id"] == previous and item["reviewed_by"] == "correcting-admin"
               for item in corrected["history"])
    retry = correct_vyos_groups(db, ident, [competing[winner]], actor="correcting-admin", reason="Retry")
    assert retry["history"] == corrected["history"]
    assert {row["hostname"] for row in approved_scoped_names(db).values()} == {"desktop.users.mil"}
    assert browser.get(encounter["evidence_url"]).content == content

    later_time = (preview["rows"][0]["valid_until"])
    later_capture = (datetime.fromisoformat(later_time) + timedelta(seconds=1)).isoformat()
    second = save_vyos_leases(db, content, filename="second.txt", authority="vyos-test", actor="admin",
                            utc_offset="+00:00", captured_at=later_capture, preview_sha256=preview["sha256"], groups=[])
    assert second["evidence_id"] != ident
    with connect_database(db, read_only=True) as conn:
        assert conn.execute("SELECT count(*),count(DISTINCT source_sha256) FROM hostname_vyos_sources").fetchone() == (2, 1)
    retire_evidence(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=ident, actor="admin",
                    reason="Retired test table",
                    adapter=adapter_for_source(HOSTNAME_EVIDENCE_UPLOAD, hostname_evidence_dir=root))
    assert browser.get(encounter["evidence_url"]).status_code == 404
    assert browser.get(f"/api/hostnames/vyos-leases/{ident}/lines/3").status_code == 404
    assert browser.get(second["evidence_url"]).content == content
    assert not approved_scoped_names(db)


def test_mismatched_hash_or_scope_does_not_publish(candidate):
    (db, root, _, _, (dev, _), _), content, captured, preview = candidate
    arguments = {"actor": "admin", "authority": "vyos", "filename": "fixture.txt", "utc_offset": "+00:00",
                 "captured_at": captured, "preview_sha256": preview["sha256"],
                 "groups": [group(dev, "Develop", "dev", scope_version=999)]}
    before = set(root.iterdir())
    path = canonical_artifact_path(artifact_root_for(db), preview["sha256"])
    assert not path.exists()
    with pytest.raises(ScopedHostnameConflict, match="scope changed"):
        save_vyos_leases(db, content, **arguments)
    with pytest.raises(ValueError, match="pool from the saved table"):
        save_vyos_leases(db, content, **(arguments | {"groups": [group(dev, "Not in table", "dev")]}))
    with pytest.raises(ScopedHostnameConflict, match="original file changed"):
        save_vyos_leases(db, content + b"\n", **arguments)
    with connect_database(db, read_only=True) as conn:
        assert conn.execute("SELECT count(*) FROM hostname_vyos_sources").fetchone()[0] == 0
    assert set(root.iterdir()) == before
    assert not path.exists()


def test_reassigned_network_binding_is_marked_stale(candidate):
    (db, _, _, _, (dev, _), _), content, captured, preview = candidate
    saved = save_vyos_leases(db, content, filename="source.txt", authority="vyos", utc_offset="+00:00",
                             captured_at=captured, preview_sha256=preview["sha256"], actor="admin",
                             groups=[group(dev, "Develop", "dev")])
    assert saved["groups"]["Develop"]["current"]
    association = dev["network_scope_association"]
    change_saved_network_scope_association(
        db, dev["saved_network_id"], scope_id=scope(db, "Another scope")["scope_id"],
        expected_association_id=association["association_id"], expected_revision=association["revision"],
        actor="admin", reason="Moved",
    )
    retained = retained_vyos_leases(db, saved["evidence_id"])
    assert retained["groups"]["Develop"]["saved_network_id"] == dev["saved_network_id"]
    assert not retained["groups"]["Develop"]["current"]


def test_read_only_account_cannot_preview_save_or_correct(candidate, monkeypatch):
    (db, root, _, _, (dev, _), _), content, captured, preview = candidate
    saved = save_vyos_leases(db, content, filename="source.txt", authority="vyos", utc_offset="+00:00",
                             captured_at=captured, preview_sha256=preview["sha256"], actor="admin",
                             groups=[group(dev, "Develop", "dev")])
    init_auth_storage(db)
    monkeypatch.setenv("NCT_AUTH_MODE", "local")
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "HOSTNAME_EVIDENCE_DIR", root)
    create_user(db, username="viewer", display_name="Viewer", role="viewer",
                password="Sample-only phrase 123", created_by="fixture")
    browser = TestClient(main.app)
    browser.cookies.set(SESSION_COOKIE, create_session(db, "viewer")[0])
    files = {"file": ("source.txt", content)}
    fields = {"utc_offset": "+00:00", "captured_at": captured}
    review = {"reviewed": True, "groups": [group(dev, "Develop", "new")]}
    assert browser.post("/api/hostnames/vyos-leases/preview", files=files, data=fields).status_code == 403
    data = fields | {"authority": "vyos", "preview_sha256": preview["sha256"], "review": json.dumps(review)}
    assert browser.post("/api/hostnames/vyos-leases", files=files, data=data).status_code == 403
    endpoint = "/api/hostnames/vyos-leases/" + saved["evidence_id"]
    assert browser.put(endpoint, json=review).status_code == 403
    assert browser.get(endpoint).status_code == 200
    assert browser.get(saved["evidence_url"]).content == content


def test_interrupted_v14_migration_preserves_v13_lease(tmp_path, monkeypatch):
    db = _source_v8(tmp_path)
    for version in range(9, 14):
        assert (step := schema.begin_schema_migration(db)).target_schema_version == version
        schema.complete_schema_migration(db, step)
    preserved = scope(db, "Retained").get("scope_id")
    step = schema.begin_schema_migration(db)
    assert step.target_schema_version == 14

    def interrupted(connection):
        create_vyos_lease_schema(connection)
        raise RuntimeError("Interrupted v14 migration")

    with monkeypatch.context() as patch:
        patch.setattr("app.vyos_lease_evidence.create_vyos_lease_schema", interrupted)
        with pytest.raises(RuntimeError, match="Interrupted v14 migration") as failure:
            schema.complete_schema_migration(db, step)
    schema.fail_schema_migration(db, step, failure.value)
    retry = schema.begin_schema_migration(db)
    assert retry.attempt == 2
    schema.complete_schema_migration(db, retry)
    successor = schema.begin_schema_migration(db)
    assert successor.target_schema_version == 15
    schema.complete_schema_migration(db, successor)
    snapshot_migration = schema.begin_schema_migration(db)
    assert snapshot_migration.target_schema_version == 16
    schema.complete_schema_migration(db, snapshot_migration)
    access_migration = schema.begin_schema_migration(db)
    assert access_migration.target_schema_version == 17
    schema.complete_schema_migration(db, access_migration)
    roles = schema.begin_schema_migration(db)
    assert roles.target_schema_version == 18
    schema.complete_schema_migration(db, roles)
    limits = schema.begin_schema_migration(db)
    assert limits.target_schema_version == 19
    schema.complete_schema_migration(db, limits)
    assert schema.begin_schema_migration(db) is None
    with connect_database(db, read_only=True) as conn:
        assert conn.execute("SELECT label FROM network_scopes WHERE scope_id=?", (preserved,)).fetchone() == ("Retained",)
