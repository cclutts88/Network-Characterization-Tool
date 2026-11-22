from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
from threading import Event
from uuid import uuid4

import pytest

from app import arkime_dns
from app import schema_compatibility as schema
from app import scoped_hostnames
from app.artifacts import artifact_root_for, canonical_artifact_path
from app.auth import create_session, create_user, init_auth_storage, session_identity
from app.comparison import merge_analyses
from app.database import connect_database
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, adapter_for_source
from app.host_identities import apply_analysis_host_identities, apply_topology_host_identities
from app.hunting import build_hunting_analysis, correlate_hunting_identity, merge_hunting_analyses
from app.network_inventory import filtered_network_inventory_endpoints, page_network_inventory
from app.network_map import add_analysis_hosts, add_membership_edges, ensure_subnet_node
from app.reachability import build_source_exposure_report
from app.searchsploit_results import _merge_payloads
from app.scoped_hostnames import (
    ScopedHostnameConflict, approved_scoped_names, create_scoped_hostname_schema,
    list_scope_rules, match_scope_rule, record_hostname_decision, review_scoped_hostname,
    retained_nmap_observation_file, save_scope_rule, scoped_hostname_history,
)
from test_arkime_dns_pull import SESSION, NODE, selected
from test_foundation_evidence import assign, lifecycle_xml, observation, process, scope
from test_evidence_retirement import _source_v8


ADDRESS = "192.0.2.42"


@pytest.fixture
def reviewed_sources(selected, monkeypatch):
    db, evidence, data, parent_id, receipt, capture_scope, first = selected
    with connect_database(db) as connection:
        create_scoped_hostname_schema(connection)
    development = scope(db, "Development")
    users = scope(db, "User")
    for suffix, destination, name, port in [
        (".TEST.", development, "build.dev.test", 22),
        (".mil", users, "desktop.users.mil", 445),
    ]:
        save_scope_rule(db, suffix=suffix, scope_id=destination["scope_id"], expected_revision=0, actor="admin")
        start = first // 1000 - 3
        xml = lifecycle_xml([port], [("tcp", port, "open")], address=ADDRESS, start=start)
        xml = xml.replace(b"</ports>", f'</ports><hostnames><hostname name="{name}" type="PTR"/></hostnames>'.encode())
        process(db, assign(db, observation(db, f"upload:{name}", content=xml), destination))
    payload = {
        "id": SESSION, "node": NODE, "firstPacket": first,
        "source": {"mac": ["02:00:00:00:00:aa"]},
        "destination": {"mac": ["00:11:22:33:44:bb"]},
        "dns": [{"answers": [
            {"class": "IN", "type": "A", "name": name, "ip": ADDRESS, "ttl": 300}
            for name in ["BUILD.DEV.TEST.", "desktop.users.mil", "missing.dev.test", "contest"]
        ]}],
    }
    monkeypatch.setattr(arkime_dns, "_fetch_sessions", lambda *args, **kwargs: json.dumps(payload).encode())
    saved = arkime_dns.pull_session_dns(db, evidence, data, parent_id, receipt, actor="analyst")
    return db, saved["evidence_id"], development, users, capture_scope, parent_id


def decide(db, evidence_id, index, review, **kwargs):
    details = {"action": "approved", "reason": "Confirmed scoped evidence", "request_id": uuid4().hex}
    return record_hostname_decision(
        db, evidence_id=evidence_id, answer_index=index, review_token=review["review_token"],
        actor="analyst", **(details | kwargs),
    )


def test_two_scopes_keep_sources_and_names_separate(reviewed_sources):
    db, evidence_id, development, users, capture_scope, parent_id = reviewed_sources
    from app.hostname_imports import list_hostname_evidence

    records = list_hostname_evidence(db.parent / "hostname-evidence", db_path=db, arkime_scope_id=capture_scope["scope_id"])
    decisions = {}
    for record in records:
        index = record["answer_index"]
        result = review_scoped_hostname(db, evidence_id, index)
        name = result["answer"]["hostname"]
        decisions[name] = result
        assert result["answer"]["capture_scope"]["scope_id"] == capture_scope["scope_id"]
        assert result["answer"]["parent"]["import_id"] == parent_id
        assert result["answer"]["link_participant_macs"]["source"] == ["02:00:00:00:00:aa"]
        if name in {"build.dev.test", "desktop.users.mil"}:
            assert result["approve_ready"], result
            decide(db, evidence_id, index, result)
        else:
            assert not result["approve_ready"]
    assert decisions["contest"]["rule"] is None
    names = approved_scoped_names(db)
    assert names[development["scope_id"], ADDRESS]["hostname"] == "build.dev.test"
    assert names[users["scope_id"], ADDRESS]["hostname"] == "desktop.users.mil"

    analyses = [
        {"hosts": [{"ip": ADDRESS, "scope_id": item["scope_id"], "scope_label": item["label"],
                    "ports": [{"port": port, "protocol": "tcp", "state": "open", "service": service}]}]}
        for item, port, service in [(development, 22, "ssh"), (users, 445, "microsoft-ds")]
    ]
    combined = apply_analysis_host_identities(merge_analyses(analyses), db)
    assert len(combined["hosts"]) == 2
    assert {host["hostname"] for host in combined["hosts"]} == {"build.dev.test", "desktop.users.mil"}
    topology = {}
    edges = {}
    for analysis in analyses:
        host = analysis["hosts"][0]
        scope_data = {"scope_id": host["scope_id"], "scope_label": host["scope_label"]}
        add_analysis_hosts(topology, analysis, scope_data, edges)
        ensure_subnet_node(topology, "192.0.2.0/24", scope_data)
    apply_topology_host_identities(topology, db)
    add_membership_edges(topology, edges)
    assert len(topology) == 4
    assert all(node["sources"][-1]["url"].endswith("#scopedHostnameReview")
               for node in topology.values() if node["kind"] == "host")
    assert len(edges) == 2
    assert all(topology[edge["source"]]["scope_id"] == topology[edge["target"]]["scope_id"] for edge in edges.values())
    hunt = correlate_hunting_identity(
        merge_hunting_analyses([build_hunting_analysis(combined)]), {"nodes": list(topology.values())},
    )
    assert len(hunt["hosts"]) == 2
    assert {(item["hostname"], item["port"]) for item in hunt["findings"]} == {
        ("build.dev.test", 22), ("desktop.users.mil", 445),
    }
    model = hunt | {"source_revision": "a" * 64}
    page = page_network_inventory(model, limit=1, scope=users["scope_id"])
    assert page["hosts"][0]["hostname"] == "desktop.users.mil"
    assert page["pagination"]["total"] == 1
    assert len(filtered_network_inventory_endpoints(model)) == 2
    report = build_source_exposure_report(hunting=hunt, saved_networks=[], device_analyses=[])
    assert {service["scope_id"] for service in report["services"]} == {development["scope_id"], users["scope_id"]}
    assert report["sources"][0]["counts"]["Unknown"] == 2
    unscoped = apply_analysis_host_identities({"hosts": [{"ip": ADDRESS}]}, db)
    assert not unscoped["hosts"][0].get("hostname")


def test_saved_candidate_projection_keeps_same_service_in_two_scopes():
    candidate = {
        "host_key": ADDRESS, "ip": ADDRESS, "protocol": "tcp", "port": 22,
        "product": "sample", "version": "1", "match_key": f"{ADDRESS}|tcp|22|sample|1",
        "candidates": [{"edb_id": "fixture", "cves": ["CVE-2026-0001"]}],
    }
    retained = {"payload": {"matches": [candidate]}}
    result = _merge_payloads([
        (retained, {"scope_id": "development", "scope_label": "Development"}),
        (retained, {"scope_id": "user", "scope_label": "User"}),
    ])
    assert {item["host_key"] for item in result["matches"]} == {f"development:{ADDRESS}", f"user:{ADDRESS}"}
    assert result["matched_host_count"] == 2
    assert result["cve_facets"][0]["matched_host_count"] == 2
    assert candidate["host_key"] == ADDRESS


def test_review_rejects_stale_tokens_and_suspends_retired_parent(reviewed_sources):
    db, evidence_id, development, users, capture, parent_id = reviewed_sources
    records = [review_scoped_hostname(db, evidence_id, index) for index in range(4)]
    index, review = next((index, item) for index, item in enumerate(records)
                         if item["answer"]["hostname"] == "build.dev.test")
    rule = review["rule"]
    save_scope_rule(db, suffix="dev.test", scope_id=development["scope_id"], expected_revision=0, actor="admin")
    assert match_scope_rule("build.dev.test", list_scope_rules(db))["suffix"] == "dev.test"
    assert rule["suffix"] == "test"
    with pytest.raises(ScopedHostnameConflict, match="changed"):
        decide(db, evidence_id, index, review)
    review = review_scoped_hostname(db, evidence_id, index)
    request_id = uuid4().hex
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [workers.submit(decide, db, evidence_id, index, review, request_id=request_id) for _ in range(2)]
        assert futures[0].result() == futures[1].result()
    with pytest.raises(ScopedHostnameConflict, match="different decision"):
        decide(db, evidence_id, index, review, request_id=request_id, replace=True)
    with pytest.raises(ScopedHostnameConflict, match="different decision"):
        decide(db, evidence_id, (index + 1) % 4, review, request_id=request_id)
    assert len(approved_scoped_names(db)) == 1
    retire_evidence(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=parent_id,
                    actor="admin", reason="Fixture retirement", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
    assert not approved_scoped_names(db)
    assert scoped_hostname_history(db, ip=ADDRESS)["items"][0]["status"] == "suspended"
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM scoped_hostname_decisions").fetchone()[0] == 1


@pytest.mark.parametrize("source", ["dns", "support", "parent"])
def test_same_size_corruption_suspends_approval(reviewed_sources, source):
    db, evidence_id, development, _, _, parent_id = reviewed_sources
    index = next(index for index in range(4)
                 if review_scoped_hostname(db, evidence_id, index)["answer"]["hostname"] == "build.dev.test")
    review = review_scoped_hostname(db, evidence_id, index)
    decision = decide(db, evidence_id, index, review)
    assert (development["scope_id"], ADDRESS) in approved_scoped_names(db)
    support = review["supporting"][0]["source"]
    xml, _ = retained_nmap_observation_file(db, support["observation_id"])
    assert b"build.dev.test" in xml.read_bytes()
    if source == "dns":
        path = db.parent / "hostname-evidence" / evidence_id / review["answer"]["stored_name"]
    elif source == "support":
        path = xml
    else:
        from app.arkime_evidence import arkime_raw_source

        digest = arkime_raw_source(db, parent_id)["sha256"]
        path = canonical_artifact_path(artifact_root_for(db), digest)
    original = path.read_bytes()
    stamp = path.stat()
    path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert not approved_scoped_names(db)
    audit = scoped_hostname_history(db, decision_id=decision["decision_id"])
    assert audit["items"][0]["status"] == "suspended"
    if source == "support":
        with pytest.raises(KeyError, match="unavailable"):
            retained_nmap_observation_file(db, support["observation_id"])


def test_revoked_session_cannot_write_after_lock(reviewed_sources, monkeypatch):
    db, evidence_id, development, _, _, _ = reviewed_sources
    init_auth_storage(db)
    create_user(db, username="analyst", display_name="Fixture analyst", role="analyst",
                password="fixture-password-only", created_by="fixture")
    token, _ = create_session(db, "analyst")
    monkeypatch.setenv("NCT_AUTH_MODE", "local")
    index = next(index for index in range(4)
                 if review_scoped_hostname(db, evidence_id, index)["answer"]["hostname"] == "build.dev.test")
    review = review_scoped_hostname(db, evidence_id, index)
    started = Event()

    def submit():
        assert session_identity(db, token)["role"] == "analyst"
        started.set()
        return decide(db, evidence_id, index, review, session_token=token)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with connect_database(db) as connection:
            connection.execute("BEGIN IMMEDIATE")
            future = pool.submit(submit)
            assert started.wait(5)
            connection.execute("UPDATE analyst_users SET disabled=1 WHERE username='analyst'")
        with pytest.raises(scoped_hostnames.ScopedHostnamePermissionError):
            future.result()
    assert not approved_scoped_names(db)


def test_v9_scoped_migration_preserves_evidence_after_rollback_and_restore(tmp_path, monkeypatch):
    db = _source_v8(tmp_path)
    prior = schema.begin_schema_migration(db)
    assert prior.target_schema_version == 9
    schema.complete_schema_migration(db, prior)
    with connect_database(db) as connection:
        connection.execute(
            """INSERT INTO analyst_host_identities
               (ip, hostname, source_filename, imported_by, imported_at, selection_source, version)
               VALUES (?, ?, 'fixture.csv', 'analyst', '2026-01-01', 'dns', 1)""",
            (ADDRESS, "old-name.example"),
        )
    backup = tmp_path / "v9-backup.db"
    shutil.copyfile(db, backup)
    upgrade = schema.begin_schema_migration(db)
    assert upgrade.target_schema_version == 10

    def interrupt(connection):
        create_scoped_hostname_schema(connection)
        raise RuntimeError("Fixture interruption during schema change")

    with monkeypatch.context() as patch:
        patch.setattr(scoped_hostnames, "create_scoped_hostname_schema", interrupt)
        with pytest.raises(RuntimeError, match="Fixture interruption") as failure:
            schema.complete_schema_migration(db, upgrade)
    schema.fail_schema_migration(db, upgrade, failure.value)
    assert schema.schema_state(db)["schema_version"] == 9
    with connect_database(db, read_only=True) as connection:
        assert not connection.execute("SELECT 1 FROM sqlite_master WHERE name='scoped_hostname_decisions'").fetchone()
    retry = schema.begin_schema_migration(db)
    assert retry.attempt == 2
    schema.complete_schema_migration(db, retry)
    assert schema.schema_state(db)["schema_version"] == 10
    assert schema.schema_state(backup)["schema_version"] == 9
    schema.complete_schema_migration(backup, schema.begin_schema_migration(backup))
    for copy in (db, backup):
        with connect_database(copy, read_only=True) as connection:
            assert connection.execute("SELECT hostname FROM analyst_host_identities WHERE ip=?", (ADDRESS,)).fetchone()[0] == "old-name.example"
            assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert schema.schema_state(copy)["schema_version"] == 10
