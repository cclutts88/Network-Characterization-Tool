from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json

import pytest
from fastapi.testclient import TestClient

from app import main, schema_compatibility as schema
from app.database import connect_database
from app.evidence_library import list_evidence
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import HOSTNAME_EVIDENCE_UPLOAD, adapter_for_source
from app.scoped_hostnames import approved_scoped_names, review_scoped_hostname, scoped_hostname_history
from app.vyos_lease_evidence import (
    ARP_FORMAT, add_vyos_arp_schema, correct_vyos_groups, preview_vyos_arp, retained_vyos_leases, save_vyos_leases,
)
from test_arkime_dns_pull import selected
from test_evidence_retirement import _source_v8
from test_hostname_network_evidence import ADDRESS, csv_export, retain, review_fixture
from test_scoped_hostnames import decide
from test_vyos_lease_evidence import candidate, group, lease_table


MAC = "00:12:22:33:44:aa"
OTHER = "02:00:00:00:42:42"


def table(*neighbors):
    widths = (15, 13, 20, 10)

    def line(values):
        return "  ".join(value.ljust(width) for value, width in zip(values, widths, strict=True)).rstrip()

    return ("\r\n".join([
        line(("Address", "Interface", "Link layer address", "State")), line(["-" * width for width in widths]),
        *(line((ADDRESS, interface, mac, state)) for interface, mac, state in neighbors),
    ]) + "\r\n").encode()


def save(db, content, time, groups=None, **changes):
    return save_vyos_leases(db, content, **({
        "filename": "neighbors.txt", "authority": "vyos-core", "utc_offset": "", "source_format": ARP_FORMAT,
        "captured_at": time.isoformat() if time else "", "preview_sha256": sha256(content).hexdigest(),
        "groups": groups or [], "actor": "admin",
    } | changes))


def retire(db, root, source):
    retire_evidence(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=source["evidence_id"],
                    actor="admin", reason="Retired sample source",
                    adapter=adapter_for_source(HOSTNAME_EVIDENCE_UPLOAD, hostname_evidence_dir=root))


def test_snapshot_parser_preserves_failed_rows_lines_and_optional_time(candidate):
    (*_, time), _, _, _ = candidate
    content = table(("eth1.105", MAC, "REACHABLE"), ("eth1.101", "", "FAILED"),
                    ("eth1.105", OTHER, "STALE"), ("eth1.105", "00:00:00:00:00:00", "REACHABLE"))
    result = preview_vyos_arp(content, captured_at=time.isoformat())
    assert result["sha256"] == sha256(content).hexdigest()
    assert result["groups"] == {"eth1.105": 3, "eth1.101": 1}
    assert [row["reported_line"] for row in result["rows"]] == content.decode().splitlines()[2:]
    assert [row["ordinal"] for row in result["rows"]] == [3, 4, 5, 6]
    assert result["rows"][0]["issue"] is None and result["rows"][0]["valid_until"] is None
    assert all(row["issue"] for row in result["rows"][1:])
    untimed = preview_vyos_arp(content, captured_at="")
    assert untimed["captured_at"] is None and all(row["issue"] for row in untimed["rows"])
    with pytest.raises(ValueError, match="four-column"):
        preview_vyos_arp(content.replace(b"Interface", b"Different"), captured_at="")


def test_import_links_scope_and_retirement_are_independent(candidate, monkeypatch):
    (db, root, dns_id, _, (dev, user), time), leases, captured, lease_preview = candidate
    lease_source = save_vyos_leases(db, leases, filename="leases.txt", authority="vyos-core", utc_offset="+00:00",
        captured_at=captured, preview_sha256=lease_preview["sha256"], groups=[], actor="admin")
    content = table(("eth1.105", MAC, "REACHABLE"), ("eth1.101", OTHER, "REACHABLE"))
    groups = [group(dev, "eth1.105", "dev-vlan17", direct=True), group(user, "eth1.101", "user-vlan42")]
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "HOSTNAME_EVIDENCE_DIR", root)
    browser = TestClient(main.app)
    endpoint = "/api/hostnames/vyos-leases"
    files = {"file": ("neighbors.txt", content)}
    data = {"captured_at": captured, "source_format": ARP_FORMAT}
    response = browser.post(endpoint + "/preview", files=files, data=data)
    assert response.status_code == 200, response.text
    data |= {"authority": "vyos-core", "preview_sha256": response.json()["sha256"],
             "review": json.dumps({"reviewed": True, "groups": groups})}
    response = browser.post(endpoint, files=files, data=data)
    assert response.status_code == 201, response.text
    item = response.json()
    assert item["evidence_id"] != lease_source["evidence_id"]
    assert item["groups"]["eth1.105"]["scope_id"] != item["groups"]["eth1.101"]["scope_id"]
    assert item["groups"]["eth1.105"]["direct"] and not item["groups"]["eth1.101"]["direct"]
    assert browser.get(item["evidence_url"]).content == content
    line = f"{endpoint}/{item['evidence_id']}/lines/3"
    assert browser.get(line).text == content.decode().splitlines()[2] + "\n"
    assert browser.get(line + "/dns-match").status_code == 404
    assert not review_scoped_hostname(db, dns_id, 0)["approve_ready"]
    catalog = list_evidence(db, db.parent, hostname_root=root, kind="hostname", file_format="other")
    assert any(row["source_id"] == item["evidence_id"] and row["status"] == "Retained VyOS neighbor table"
               and f"?vyos={item['evidence_id']}" in row["analysis_url"] for row in catalog["items"])

    with ThreadPoolExecutor(2) as executor:
        retries = list(executor.map(lambda _: save(db, content, datetime.fromisoformat(captured), groups), range(2)))
    assert {retry["evidence_id"] for retry in retries} == {item["evidence_id"]}
    previous = item["groups"]["eth1.101"]["binding_id"]
    replaced = correct_vyos_groups(db, item["evidence_id"], [group(user, "eth1.101", "new-user-segment",
        expected_binding_id=previous)], actor="admin", reason="Checked the source interface")
    assert len(replaced["history"]) == 3
    assert replaced["groups"]["eth1.101"]["binding_id"] != previous
    retire(db, root, item)
    assert browser.get(item["evidence_url"]).status_code == browser.get(line).status_code == 404
    assert browser.get(lease_source["evidence_url"]).content == leases


def test_only_verified_same_segment_point_conflicts_suspend(candidate):
    (db, root, evidence_id, _, (dev, user), time), _, _, _ = candidate
    retain(db, dev, csv_export(time))
    agreeing = save(db, table(("eth1.105", MAC, "REACHABLE")), time,
                    [group(dev, "eth1.105", "dev-vlan17", direct=True)])
    review = review_scoped_hostname(db, evidence_id, 0)
    assert review["network_evidence"]["corroborating"], review["network_evidence"]
    receipt = review["network_evidence"]["corroborating"][0]
    assert receipt["captured_at"] == time.isoformat() and receipt["valid_from"] is None
    assert receipt["source_line_url"].endswith("/lines/3") and review["approve_ready"]
    decide(db, evidence_id, 0, review)
    retire(db, root, agreeing)
    assert approved_scoped_names(db)
    saved = table(("eth1.105", OTHER, "REACHABLE"))
    for capture_time, peer, segment, direct, label in (
        (None, dev, "dev-vlan17", True, "untimed"),
        (time, user, "dev-vlan17", True, "other-scope"),
        (time, dev, "different-segment", True, "other-segment"),
        (time, dev, "dev-vlan17", False, "unverified"),
        (time - timedelta(microseconds=1), dev, "dev-vlan17", True, "earlier"),
        (time + timedelta(seconds=1), dev, "dev-vlan17", True, "later"),
    ):
        save(db, saved, capture_time, [group(peer, "eth1.105", segment, direct=direct)], authority=label)
        assert approved_scoped_names(db), label
    mismatch = save(db, saved, time, [group(dev, "eth1.105", "dev-vlan17", direct=True)], authority="conflict")
    assert review_scoped_hostname(db, evidence_id, 0)["network_evidence"]["conflicting"]
    assert not approved_scoped_names(db)
    retire(db, root, mismatch)
    assert not approved_scoped_names(db)
    item = scoped_hostname_history(db)["items"][0]
    assert item["network_suspension"]["source_url"] is None


def test_arp_conflict_remains_visible_when_lease_arrives_later(candidate):
    (db, _, evidence_id, _, (dev, _), time), _, _, _ = candidate
    save(db, table(("eth1.105", OTHER, "REACHABLE")), time, [group(dev, "eth1.105", "dev-vlan17", direct=True)])
    assert not review_scoped_hostname(db, evidence_id, 0)["approve_ready"]
    retain(db, dev, csv_export(time))
    review = review_scoped_hostname(db, evidence_id, 0)
    assert not review["approve_ready"] and review["network_evidence"]["conflicting"][0]["interface"] == "eth1.105"


def test_v16_migration_rollback_keeps_verified_lease_identity(tmp_path, monkeypatch):
    db = _source_v8(tmp_path)
    for version in range(9, 16):
        assert (step := schema.begin_schema_migration(db)).target_schema_version == version
        schema.complete_schema_migration(db, step)
    from app.artifacts import register_artifact_bytes
    from app.hostname_imports import store_hostname_evidence

    capture = datetime(2025, 11, 25, tzinfo=timezone.utc)
    content = lease_table(capture, [("Develop", "build.dev.test", MAC, "active")])
    evidence_id = "ef" * 16
    root = db.parent / "hostname-evidence"
    kind = "vyos-ipv4-leases-v1"
    with connect_database(db) as conn:
        artifact = register_artifact_bytes(db_path=db, connection=conn, content=content, source_kind=kind,
            source_ref=evidence_id, original_filename="leases.txt", actor="admin", observed_at=capture.isoformat())
        original = store_hostname_evidence(root, content, filename="leases.txt", imported_by="admin",
            evidence_id=evidence_id, network_evidence={"contract": kind, "observation_id": artifact["observation_id"]},
            canonical_source=True)
        manifest = sha256((root / evidence_id / "manifest.json").read_bytes()).hexdigest()
        conn.execute("INSERT INTO hostname_vyos_sources VALUES (?,?,?,?,?,?,?,?,?)", (
            evidence_id, artifact["observation_id"], "vyos-core", capture.isoformat(), "+00:00", original["stored_name"],
            sha256(content).hexdigest(), manifest, "[]",
        ))
    upgrade = schema.begin_schema_migration(db)
    assert upgrade.target_schema_version == 16

    def interrupted(conn):
        add_vyos_arp_schema(conn)
        raise RuntimeError("Interrupted snapshot migration")

    with monkeypatch.context() as patch:
        patch.setattr("app.vyos_lease_evidence.add_vyos_arp_schema", interrupted)
        with pytest.raises(RuntimeError, match="Interrupted snapshot migration") as failure:
            schema.complete_schema_migration(db, upgrade)
    schema.fail_schema_migration(db, upgrade, failure.value)
    retry = schema.begin_schema_migration(db)
    assert retry.attempt == 2
    schema.complete_schema_migration(db, retry)
    assert retained_vyos_leases(db, evidence_id)["sha256"] == sha256(content).hexdigest()
    with connect_database(db, read_only=True) as conn:
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
