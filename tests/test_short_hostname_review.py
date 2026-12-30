from datetime import timedelta
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import arkime_dns, main
from app.arkime_dns import _selected_session
from app.arkime_evidence import get_arkime_import, import_arkime_sessions_json
from app.database import connect_database
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, HOSTNAME_EVIDENCE_UPLOAD, NMAP_IMPORT, adapter_for_source
from app.hostname_imports import read_scoped_dns_answer, store_hostname_evidence
from app.scoped_hostnames import approved_scoped_names, scoped_hostname_history
from app.short_hostname_review import create_short_hostname_review_schema, index_and_check_new_dns, review_short_hostname
from app.vyos_lease_evidence import create_vyos_lease_schema, preview_vyos_leases, save_vyos_leases
from test_arkime_dns_pull import NODE, SESSION, detail, selected
from test_foundation_evidence import assign, lifecycle_xml, observation, process
from test_hostname_network_evidence import ADDRESS, review_fixture
from test_vyos_lease_evidence import group, lease_table


def named_observation(db, scope, name, time, *, host_end=None):
    start = int(time.timestamp()) - 3
    xml = lifecycle_xml([22], [("tcp", 22, "open")], address=ADDRESS, start=start, host_end=host_end)
    xml = xml.replace(b"</ports>", f'</ports><hostnames><hostname name="{name}" type="PTR"/></hostnames>'.encode())
    return process(db, assign(db, observation(db, f"upload:{name}", content=xml), scope))


def retain_extra_dns(db, existing, time, *names, separate_session=False):
    root = db.parent / "hostname-evidence"
    if separate_session:
        with connect_database(db, read_only=True) as conn:
            answer = read_scoped_dns_answer(conn, root, existing, 0)
        first = int(time.timestamp()) * 1000
        session = {"id": SESSION, "node": NODE, "firstPacket": first, "lastPacket": first + 500,
                   "source.ip": "192.0.2.10", "source.port": 45000, "destination.ip": "198.51.100.1",
                   "destination.port": 53, "ipProtocol": 17}
        new_import = import_arkime_sessions_json(
            db, content=json.dumps({"data": [session], "recordsFiltered": 1, "recordsTotal": 1}).encode(),
            original_filename="second-sessions.json", media_type="application/json",
            scope_id=answer["capture_scope"]["scope_id"], operator_sensor=NODE,
            query_start=(time - timedelta(minutes=1)).isoformat(), query_end=(time + timedelta(minutes=1)).isoformat(),
            bounding_mode="both", operator_export_assessment="unknown", capture_coverage="unknown",
            query_expression="", actor="fixture",
        )["import_id"]
        new_receipt = get_arkime_import(db, new_import)["sessions"][0]["receipt_id"]
    with connect_database(db) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        answer = read_scoped_dns_answer(conn, root, existing, 0)
        raw = detail(int(time.timestamp()) * 1000, dns=[{"answers": [
            {"type": "A", "class": "IN", "name": name, "ip": ADDRESS, "ttl": 300} for name in names
        ]}])
        parent = _selected_session(conn, new_import, new_receipt) if separate_session else answer["parent"]
        saved = store_hostname_evidence(root, raw, filename="fixture-dns.json", imported_by="analyst",
                                        arkime_scope=answer["capture_scope"], arkime_parent=parent)
        index_and_check_new_dns(conn, db, root, saved)
    return saved["evidence_id"]


def retire(db, encounter_id, family=HOSTNAME_EVIDENCE_UPLOAD):
    retire_evidence(db, source_family=family, encounter_id=encounter_id, actor="admin",
                    reason="Fixture retirement", adapter=adapter_for_source(
                        family, hostname_evidence_dir=db.parent / "hostname-evidence"))


def decision_form(review, lease_id, ordinal):
    return {"review_token": review["review_token"], "action": "approved", "reason": "Verified both originals",
            "request_id": uuid4().hex, "vyos_lease": {"evidence_id": lease_id, "ordinal": ordinal}}


@pytest.fixture
def short_lease(review_fixture, monkeypatch):
    db, root, dns, capture_scope, (dev, users), time = review_fixture
    with connect_database(db) as conn:
        create_vyos_lease_schema(conn, include_arp=True)
        create_short_hostname_review_schema(conn, db)
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "HOSTNAME_EVIDENCE_DIR", root)
    content = lease_table(time, (
        ("Develop", "BUILD", "02:04:06:08:10:12", "active"),
        ("Users", "build", "02:04:06:08:10:13", "active"),
        ("Develop", "build", "ff:ff:ff:ff:ff:ff", "active"),
        ("Develop", "build", "02:04:06:08:10:12", "inactive"),
    ))
    capture = (time + timedelta(seconds=80)).isoformat()
    saved = save_vyos_leases(
        db, content, filename="leases.txt", authority="fixture", utc_offset="+00:00", captured_at=capture,
        preview_sha256=preview_vyos_leases(content, utc_offset="+00:00", captured_at=capture)["sha256"],
        groups=[group(dev, "Develop", "dev"), group(users, "Users", "user")], actor="admin",
    )
    return db, dns, capture_scope, dev, users, time, saved["evidence_id"], content


def test_short_matches_use_distinct_scopes_and_keep_original_source_links(short_lease):
    db, dns, capture_scope, dev, user, time, lease, content = short_lease
    browser = TestClient(main.app)
    retain_extra_dns(db, dns, time, "build.users.mil")
    for ordinal, network, name in ((3, dev, "build.dev.test"), (4, user, "build.users.mil")):
        scope = network["network_scope_association"]["scope"]
        url = f"/api/hostnames/vyos-leases/{lease}/lines/{ordinal}/dns-match"
        assert not browser.get(url).json()["review"]
        named_observation(db, scope, name, time)
        result = browser.get(url).json()
        review = result["review"]
        assert review, result
        # Stored DHCP approvals compare the full binding with their pre-ARP snapshot.
        assert "direct" not in result["lease"]["binding"]
        assert review["rule"]["scope_id"] == scope["scope_id"]
        answer = review["answer"]
        assert answer["capture_scope"]["scope_id"] == capture_scope["scope_id"]
        assert answer["hostname"] == name
        assert browser.get(answer["evidence_url"]).json()["dns"]
        assert browser.get(answer["parent_session_url"]).status_code == 200
        assert browser.get(result["lease"]["source_line_url"]).content == content.splitlines()[ordinal - 1] + b"\n"
        form = decision_form(review, lease, ordinal)
        destination = f"/api/hostnames/scoped-review/{answer['evidence_id']}/{answer['answer_index']}"
        saved = browser.post(destination, json=form)
        assert saved.status_code == 200, saved.text
        assert browser.post(destination, json=form).json() == saved.json()
        history = scoped_hostname_history(db, decision_id=saved.json()["decision_id"])["items"][0]
        assert history["vyos_lease"]["source_line_url"] == result["lease"]["source_line_url"]
        assert history["vyos_lease"]["binding"] == result["lease"]["binding"]
        assert history["answer"]["evidence_url"] == answer["evidence_url"]
    assert {(value["hostname"], value["scope_id"]) for value in approved_scoped_names(db).values()} == {
        ("build.dev.test", dev["network_scope_association"]["scope"]["scope_id"]),
        ("build.users.mil", user["network_scope_association"]["scope"]["scope_id"]),
    }
    assert "valid unicast" in review_short_hostname(db, lease, 5)["issue"]
    assert "inactive" in review_short_hostname(db, lease, 6)["issue"]
    retire(db, lease)
    assert not approved_scoped_names(db)


@pytest.mark.parametrize("retired", ["lease", "dns", "parent", "scan"])
def test_history_links_follow_their_own_sources_across_all_decisions(short_lease, retired):
    db, dns, _, dev, _, time, lease, _ = short_lease
    named_observation(db, dev["network_scope_association"]["scope"], "build.dev.test", time)
    browser = TestClient(main.app)
    for action in ("declined", "approved", "approved"):
        review = review_short_hostname(db, lease, 3)["review"]
        saved = browser.post(f"/api/hostnames/scoped-review/{dns}/0",
                             json=decision_form(review, lease, 3) | {"action": action})
        assert saved.status_code == 200, saved.text

    def decisions():
        with connect_database(db, read_only=True) as connection:
            return connection.execute("SELECT * FROM scoped_hostname_decisions ORDER BY revision").fetchall()

    original = decisions()
    old = scoped_hostname_history(db)["items"]
    assert {row["status"] for row in old} == {"approved", "superseded", "declined"}
    scan = review["supporting"][0]["source"]
    source, family = {
        "lease": (lease, HOSTNAME_EVIDENCE_UPLOAD), "dns": (dns, HOSTNAME_EVIDENCE_UPLOAD),
        "parent": (review["answer"]["parent"]["import_id"], ARKIME_SESSIONS_IMPORT),
        "scan": (scan["observation_id"], NMAP_IMPORT),
    }[retired]
    retire(db, source, family)
    after = scoped_hostname_history(db)["items"]
    assert {row["status"] for row in after} == {"suspended", "superseded", "declined"}
    for row in after:
        assert bool(row["vyos_lease"]["source_line_url"]) == (retired != "lease")
        assert bool(row["answer"]["parent_session_url"]) == (retired != "parent")
        assert bool(row["answer"]["evidence_url"]) == (retired not in ("parent", "dns"))
        assert bool(row["supporting"][0]["source"]["source_url"]) == (retired != "scan")
        assert bool(row["review_url"]) == (retired == "scan")
    assert decisions() == original


def test_partial_window_and_same_scope_name_conflict_keep_lease_in_review(short_lease):
    db, _, _, dev, _, time, lease, _ = short_lease
    scope = dev["network_scope_association"]["scope"]
    named_observation(db, scope, "build.dev.test", time, host_end=int(time.timestamp()))
    result = review_short_hostname(db, lease, 3)
    assert result["review"] is None
    assert "Nmap source" in result["candidates"][0]["issue"]
    named_observation(db, scope, "build.dev.test", time)
    assert review_short_hostname(db, lease, 3)["review"]
    named_observation(db, scope, "build.other.test", time)
    result = review_short_hostname(db, lease, 3)
    assert result["review"] is None
    assert result["candidates"][0]["conflicting"]


def test_later_dns_conflict_remains_suspended_after_conflict_is_retired(short_lease):
    db, dns, _, dev, _, time, lease, _ = short_lease
    scope = dev["network_scope_association"]["scope"]
    named_observation(db, scope, "build.dev.test", time)
    browser = TestClient(main.app)
    review = review_short_hostname(db, lease, 3)["review"]
    path = f"/api/hostnames/scoped-review/{dns}/0"
    save = browser.post(path, json=decision_form(review, lease, 3))
    assert save.status_code == 200, save.text
    decision = save.json()["decision_id"]
    late = retain_extra_dns(db, dns, time, "build.other.test")
    assert "More than one full name" in review_short_hostname(db, lease, 3)["issue"]
    assert not approved_scoped_names(db)
    history = scoped_hostname_history(db, decision_id=decision)["items"][0]
    assert history["network_suspension"]["source_url"].endswith(f"/{late}/file")
    retire(db, late)
    assert not approved_scoped_names(db)
    next_review = review_short_hostname(db, lease, 3)["review"]
    assert browser.post(path, json=decision_form(review, lease, 3) | {"review_token": "0" * 64}).status_code == 409
    assert browser.post(path, json=decision_form(next_review, lease, 3)).status_code == 200
    assert approved_scoped_names(db)
    parent = next_review["answer"]["parent"]["import_id"]
    retire(db, parent, ARKIME_SESSIONS_IMPORT)
    assert not approved_scoped_names(db)


def test_index_ignores_unrelated_uploads_and_detects_omitted_competing_manifest_record(short_lease):
    db, dns, _, dev, _, time, lease, _ = short_lease
    scope = dev["network_scope_association"]["scope"]
    named_observation(db, scope, "build.dev.test", time)
    root = db.parent / "hostname-evidence"
    for _ in range(550):
        (root / uuid4().hex).mkdir()
    assert review_short_hostname(db, lease, 3)["review"]
    conflict = retain_extra_dns(db, dns, time, "build.other.test")
    manifest_path = root / conflict / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["records"] = []
    manifest_path.write_text(json.dumps(manifest))
    result = review_short_hostname(db, lease, 3)
    assert not result["review"]
    assert "original could not be verified" in result["issue"]


@pytest.mark.parametrize("unnamed", [False, True])
def test_later_nmap_conflict_stays_suspended_when_nmap_evidence_is_retired(short_lease, unnamed):
    db, dns, _, dev, _, time, lease, _ = short_lease
    scope = dev["network_scope_association"]["scope"]
    named_observation(db, scope, "build.dev.test", time)
    browser = TestClient(main.app)
    initial = review_short_hostname(db, lease, 3)["review"]
    path = f"/api/hostnames/scoped-review/{dns}/0"
    saved = browser.post(path, json=decision_form(initial, lease, 3))
    assert saved.status_code == 200, saved.text
    if unnamed:
        from test_foundation_evidence import mac_lifecycle_xml

        xml = mac_lifecycle_xml(address=ADDRESS, start=int(time.timestamp()) - 3, mac="00:12:22:33:44:bb")
        process(db, assign(db, observation(db, "upload:unnamed", content=xml), scope))
    else:
        named_observation(db, scope, "build.other.test", time)
    assert not approved_scoped_names(db)
    history = scoped_hostname_history(db, decision_id=saved.json()["decision_id"])["items"][0]
    assert "later scoped Nmap" in history["network_suspension"]["reason"]
    source = history["network_suspension"]["source_url"].split("/")[-2]
    retire(db, source, NMAP_IMPORT)
    assert not approved_scoped_names(db)
    assert review_short_hostname(db, lease, 3)["review"]


@pytest.mark.parametrize("retire_parent", [False, True])
def test_later_nmap_corroborates_competing_dns_in_a_different_window(short_lease, retire_parent):
    db, dns, _, dev, _, time, lease, _ = short_lease
    scope = dev["network_scope_association"]["scope"]
    later = time + timedelta(seconds=30)
    competing_dns = retain_extra_dns(db, dns, later, "build.other.test", separate_session=True)
    named_observation(db, scope, "build.dev.test", time)
    initial = review_short_hostname(db, lease, 3)["review"]
    assert initial
    browser = TestClient(main.app)
    saved = browser.post(f"/api/hostnames/scoped-review/{dns}/0", json=decision_form(initial, lease, 3))
    assert saved.status_code == 200, saved.text
    named_observation(db, scope, "build.other.test", later)
    assert not approved_scoped_names(db)
    history = scoped_hostname_history(db, decision_id=saved.json()["decision_id"])["items"][0]
    assert history["network_suspension"]["source_url"].endswith(f"/{competing_dns}/file")
    if retire_parent:
        with connect_database(db, read_only=True) as conn:
            parent = conn.execute("SELECT parent_id FROM short_hostname_dns_sources WHERE evidence_id=?",
                                  (competing_dns,)).fetchone()[0]
        retire(db, parent, ARKIME_SESSIONS_IMPORT)
    else:
        retire(db, competing_dns)
    assert not approved_scoped_names(db)
    after = scoped_hostname_history(db, decision_id=saved.json()["decision_id"])["items"][0]
    assert after == history | {"network_suspension": history["network_suspension"] | {"source_url": None}}


def test_interrupted_dns_publication_reuses_verified_staged_original(selected, monkeypatch):
    db, root, data, import_id, receipt, _, first = selected
    from app.scoped_hostnames import create_scoped_hostname_schema

    with connect_database(db) as conn:
        create_scoped_hostname_schema(conn)
        create_short_hostname_review_schema(conn, db)
    original = detail(first)
    fetches = []

    def fetch(*args, **kwargs):
        fetches.append(True)
        return original

    monkeypatch.setattr(arkime_dns, "_fetch_sessions", fetch)
    real_rename = Path.rename

    def interrupt_final_rename(path, destination):
        if path.parent == root / arkime_dns._PENDING_DNS and destination.parent == root:
            raise OSError("Simulated interruption after commit")
        return real_rename(path, destination)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "rename", interrupt_final_rename)
        with pytest.raises(OSError, match="after commit"):
            arkime_dns.pull_session_dns(db, root, data, import_id, receipt, actor="fixture")
    with connect_database(db, read_only=True) as conn:
        indexed = conn.execute("SELECT evidence_id FROM short_hostname_dns_sources").fetchone()[0]
    assert not (root / indexed).exists()
    assert arkime_dns.session_dns_status(db, root, data, import_id, receipt)["state"] == "ready"
    saved = arkime_dns.pull_session_dns(db, root, data, import_id, receipt, actor="fixture")
    assert saved["evidence_id"] == indexed
    assert len(fetches) == 1
    assert (root / indexed / f"uploaded-arkime-dns-{indexed}.json").read_bytes() == original
