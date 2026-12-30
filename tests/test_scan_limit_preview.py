from datetime import datetime, timezone
import json
import sqlite3

import pytest

from test_collection_safety_setup import client_for, reviewed_setup
from test_individual_access import lab


URL = "/api/mission-environment/scan-limit-preview"


def proposal(scope, ranges="192.0.2.0/24"):
    return {"scope_id": scope["scope_id"], "version": scope["version"], "ranges": ranges}


@pytest.fixture
def work(tmp_path, monkeypatch):
    from app import main, poc
    monkeypatch.setattr(main, "schedule_worker", lambda stop: stop.wait())
    path = tmp_path / "analyzer.db"
    monkeypatch.setenv("NCT_ACTIVE_COLLECTION_MODE", "enabled")
    with client_for(tmp_path, monkeypatch) as client:
        scope = reviewed_setup(client)
        when = datetime(2030, 1, 1, tzinfo=timezone.utc)
        targets = ["192.0.2.0/28"]
        schedule = poc.create_scan_schedule(
            poc.ScanScheduleCreate(
                name="Saved test", enabled=True, created_by="analyst.one", profile_id="builtin-standard",
                profile_version=2, targets=targets, manual_targets=targets,
                interface="eth0", first_run_at=when,
            ), path,
        )
        poc.prepare_schedule_occurrence(
            schedule["schedule_id"], advance_schedule=False,
            trigger_key="limits", actor="analyst.one", now=when, db_path=path,
        )
        poc.prepare_scan_run(
            poc.ScanRunRequest(
                operator="analyst.one", originating_host="nct-test", interface="eth0",
                targets=targets, manual_targets=targets, capture=True,
            ), path, interfaces={"eth0"},
        )
        with monkeypatch.context() as guard:
            guard.setattr(poc, "dispatch_next_queued_run", lambda **kw: pytest.fail("dispatch"))
            yield client, path, scope


def snapshot(path):
    with sqlite3.connect(path) as db:
        return list(db.iterdump())


def test_combine_exact_ranges_and_preserve_work(work):
    client, path, scope = work
    before = snapshot(path)
    response = client.post(URL, json={"scopes": [proposal(scope, "192.0.2.0/29\n192.0.2.8/29")]})
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert "analyst.one" not in response.text and "eth0" not in response.text
    items = response.json()["items"]
    assert [(r["kind"], r["state"]) for r in items] == [
        ("Schedule", "Enabled"), ("Prepared run", "waiting"), ("Scan", "queued"),
    ]
    for item in items:
        assert item["outcome"] == "Inside proposed limits", item
    assert snapshot(path) == before


def test_partial_overlap_and_different_scope(work):
    client, _, scope = work
    other = client.post("/api/network-scopes", json={"label": "Separate"}).json()
    for scopes, expected in [
        ([proposal(other)], "Needs review"),
        ([proposal(other), proposal(scope, "192.0.2.0/29")], "Outside proposed limits"),
    ]:
        items = client.post(URL, json={"scopes": scopes}).json()["items"]
        assert len(items) == 3 and {r["outcome"] for r in items} == {expected}


def test_invalid_proposals_and_stale_scope(work):
    client, _, scope = work
    entry = proposal(scope)
    for scopes in [[], [entry, entry], [dict(entry, version=scope["version"] + 1)],
                   [dict(entry, resume=True)], *[[proposal(scope, r)] for r in (
                       " ", "::1", "192.0.2.1/24", "192.0.2.2/255.255.255.0", "host",
                   )]]:
        assert client.post(URL, json={"scopes": scopes}).status_code == 422


def test_damaged_records_and_pause(work):
    client, path, scope = work
    with sqlite3.connect(path) as db:
        db.execute("UPDATE scan_schedules SET definition_json=json_set(definition_json,'$.enabled',json('false'))")
        db.execute("UPDATE scan_runs SET manifest_json=json_remove(manifest_json,'$.collection_safety_setup')")
        db.execute("DELETE FROM scan_schedule_chunks")
    before = snapshot(path)
    items = client.post(URL, json={"scopes": [proposal(scope)]}).json()["items"]
    assert items[0]["state"] == "Paused"
    assert items[0]["outcome"] == "Inside proposed limits"
    assert [r["outcome"] for r in items[1:]] == ["Needs review", "Needs review"]
    assert snapshot(path) == before


def test_authenticated_preview(lab):
    from app import poc
    poc.init_poc_storage(lab.path)
    request = {"scopes": [{"scope_id": lab.scope, "version": 1, "ranges": "192.0.2.0/24"}]}
    for role in ("legacy", "alex"):
        assert lab.client(role).post(URL, json=request).status_code == 403
    response = lab.admin.post(URL, json=request)
    assert response.status_code == 200, response.text
    assert response.json() == {"items": []}


def test_schedule_hold_and_completed_work(work):
    client, path, scope = work
    with sqlite3.connect(path) as db:
        db.execute("""UPDATE scan_schedules SET definition_json=
                   json_set(definition_json,'$.batch_status','blocked_network_scope')""")
        db.execute("UPDATE scan_runs SET status='blocked_mission_environment'")
    items = client.post(URL, json={"scopes": [proposal(scope)]}).json()["items"]
    assert [r["kind"] for r in items] == ["Schedule", "Prepared run"]
    assert items[0]["state"] == "Enabled · blocked network scope"


def test_missing_review_and_interrupted_schedule(work):
    client, path, scope = work
    with sqlite3.connect(path) as db:
        db.execute("""UPDATE scan_schedules SET definition_json=
                   json_set(definition_json,'$.enabled',0,'$.batch_status','needs_attention')""")
        db.execute("DELETE FROM app_settings WHERE key LIKE 'collection_safety_setup_review:%'")
    before = snapshot(path)
    rows = client.post(URL, json={"scopes": [proposal(scope)]}).json()["items"]
    assert rows[0]["state"] == "Paused · needs attention"
    assert [row["outcome"] for row in rows] == ["Needs review"] * 3
    assert snapshot(path) == before


def test_moved_network_requires_review(work):
    from app import poc
    from test_saved_network_scope_associations import assign, saved_network
    client, path, scope = work
    when = datetime(2030, 1, 1, tzinfo=timezone.utc)
    network = saved_network(path, "Nested", "192.0.2.32/28")
    link = assign(path, network, scope)
    options = dict(
        saved_network_ids=[network["saved_network_id"]], targets=[network["cidr"]],
        reviewed_scope_associations=[dict(association_id=link["association_id"], revision=link["revision"])],
        reviewed_mission_scopes=[dict(scope_id=scope["scope_id"], version=0)], interface="eth0",
    )
    schedule = poc.create_scan_schedule(poc.ScanScheduleCreate(
        name="Linked", enabled=True, created_by="tester", profile_id="builtin-standard",
        profile_version=2, first_run_at=when, **options), path)
    poc.prepare_schedule_occurrence(schedule["schedule_id"], advance_schedule=False,
                                    trigger_key="linked", actor="tester", now=when, db_path=path)
    poc.prepare_scan_run(poc.ScanRunRequest(
        operator="tester", originating_host="fixture", capture=True, **options), path, interfaces={"eth0"})
    other = client.post("/api/network-scopes", json={"label": "Separate"}).json()
    payload = {"scopes": [proposal(scope), proposal(other)]}
    rows = client.post(URL, json=payload).json()["items"]
    assert [row["outcome"] for row in rows] == ["Inside proposed limits"] * 6
    assign(path, network, other, link)
    rows = client.post(URL, json=payload).json()["items"]
    changed = [row for row in rows if row["outcome"] == "Needs review"]
    assert [row["kind"] for row in changed] == ["Schedule", "Prepared run", "Scan"]
    assert {row["reason"] for row in changed} == {"Saved Network or its scope changed"}


@pytest.mark.parametrize("case", ["different", "missing", "wrong_scope", "selection_only"])
def test_conflicting_selection(work, case):
    from test_saved_network_scope_associations import assign, saved_network
    client, path, scope = work
    with sqlite3.connect(path) as db:
        record = json.loads(db.execute("SELECT manifest_json FROM scan_runs").fetchone()[0])
        if case == "wrong_scope":
            other = client.post("/api/network-scopes", json={"label": "Separate"}).json()
            network = saved_network(path, "Other", "192.0.2.8/29")
            link = assign(path, network, other)
            record["saved_network_ids"] = [network["saved_network_id"]]
            record["reviewed_scope_associations"] = [dict(
                association_id=link["association_id"], revision=link["revision"])]
            record["saved_networks"] = [network]
            record["manual_targets"] = ["192.0.2.0/29"]
        elif case == "selection_only":
            record["target_selection"]["manual_targets"] = []
        else:
            record["manual_targets"] = ["198.51.100.0/24"] if case == "different" else None
        if case != "selection_only":
            record["target_selection"] = {k: record[k] for k in ("saved_networks", "manual_targets")}
        db.execute("UPDATE scan_runs SET manifest_json=?", (json.dumps(record),))
    rows = client.post(URL, json={"scopes": [proposal(scope)]}).json()["items"]
    assert rows[-1]["outcome"] == "Needs review"
    assert rows[0]["outcome"] == rows[1]["outcome"] == "Inside proposed limits"


def test_chunk_keeps_narrower_target_list(work):
    from app import poc, scheduled_work
    client, path, scope = work
    when = datetime(2030, 1, 1, tzinfo=timezone.utc)
    schedule = poc.create_scan_schedule(poc.ScanScheduleCreate(
        name="Split", enabled=True, created_by="tester", profile_id="builtin-standard",
        profile_version=2, first_run_at=when, interface="eth0", targets=["192.0.2.0/29"],
        chunking_enabled=True, chunk_size=3), path)
    occurrence = poc.prepare_schedule_occurrence(
        schedule["schedule_id"], advance_schedule=False, trigger_key="split",
        actor="tester", now=when, db_path=path)
    oid = occurrence["occurrence_id"]
    chunk, lease = scheduled_work.claim_next_chunk(path, oid, owner_id="schedule:synthetic")
    request = poc._scheduled_request(
        schedule, chunk["targets"], batch_id=oid, chunk_number=1, chunk_count=2,
        batch_hosts_total=6, batch_hosts_completed_before=0, db_path=path)
    run = poc.prepare_scan_run(request, path, interfaces={"eth0"}, reserved_run_id="c" * 32,
                               scheduled_chunk_claim=(oid, 1, lease))
    ranges = "\n".join(chunk["targets"])
    rows = client.post(URL, json={"scopes": [proposal(scope, ranges)]}).json()["items"]
    assert len(rows) == 6
    for item in rows:
        expected = "Inside proposed limits" if item["id"] == run["run_id"] else "Outside proposed limits"
        assert item["outcome"] == expected, item


def test_admin_required_before_read(work, monkeypatch):
    client, _, scope = work
    from app import main
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(main, "preview_limits", lambda *args: pytest.fail("read"))
    assert client.post(URL, json={"scopes": [proposal(scope)]}).status_code in (401, 403)
