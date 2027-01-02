from contextlib import closing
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
    with closing(sqlite3.connect(path)) as db:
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


def test_device_choices_leave_scheduled_prepared_and_queued_work_unchanged(work):
    from app import device_boundary, device_review
    from app.device_collection_profiles import create_device_collection_profile

    client, path, scope = work
    sid = scope["scope_id"]
    device_boundary.save_boundary(path, device_boundary.BoundaryRequest(
        scope_id=sid, enabled=True, revision=0, entries=["203.0.113.9"]), "lead")
    for ip in ("203.0.113.9", "192.0.2.1"):
        create_device_collection_profile(path, name=ip, description="", created_by="lead", settings=dict(
            vendor="vyos", device_address=ip, device_type="router", device_types=["router"],
            preferred_scope_id=sid, username="fixture", ssh_port=22, device_name=ip, additional_commands=[]))
    before = snapshot(path)
    for ranges in ("192.0.2.0/28", "203.0.113.0/24"):
        view = client.post(URL, json={"scopes": [proposal(scope, ranges)]}).raise_for_status().json()
        assert {item["kind"] for item in view["items"]} == {"Schedule", "Prepared run", "Scan"}
        assert all((item["outcome"] == "Inside proposed limits") == (ranges == "192.0.2.0/28")
                   for item in view["items"])
        rows = device_review.queue(path, path.parent / "device-configs", include_context=True)["rows"]
        assert {r["address"]: r["status"] for r in rows} == {"203.0.113.9": "known", "192.0.2.1": "blocked"}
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
    assert response.json()["items"] == [] and response.json()["comparison"]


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
    third = client.post("/api/network-scopes", json={"label": "Third"}).json()
    second = assign(path, network, other, link)
    rows = client.post(URL, json=payload).json()["items"]
    changed = [row for row in rows if row["outcome"] == "Needs review"]
    assert [row["kind"] for row in changed] == ["Schedule", "Prepared run", "Scan"]
    assert {row["reason"] for row in changed} == {"Saved Network or its scope changed"}
    assert client.post(REVIEW, json=compare(client, scope)).status_code == 200
    pending = compare(client, scope)
    assign(path, network, third, second)
    assert client.get(REVIEW).json()["review"]["current"] is False
    assert client.post(REVIEW, json=pending).status_code == 409
    assert client.post(REVIEW, json=compare(client, scope)).status_code == 200
    pending = compare(client, scope)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE saved_networks SET cidr='198.51.100.0/28' WHERE saved_network_id=?",
                   (network["saved_network_id"],))
    assert client.get(REVIEW).json()["review"]["current"] is False
    assert client.post(REVIEW, json=pending).status_code == 409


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


REVIEW = "/api/mission-environment/scan-limit-review"


def compare(client, scope, ranges="192.0.2.0/29"):
    payload = {"scopes": [proposal(scope, ranges)]}
    result = client.post(URL, json=payload)
    assert result.status_code == 200, result.text
    return {"proposal": payload, "comparison": result.json()["comparison"]}


def test_record_only_and_verify_on_reopen(work):
    from pathlib import Path
    import runpy

    from app.scan_limit_preview import latest_limit_review

    client, path, scope = work
    script = Path(__file__).resolve().parents[1] / "scripts" / "nct-range-data-check.py"
    active_work = runpy.run_path(str(script))["active_work"]
    # A saved comparison cannot clear Recovery's independent unfinished-work checks.
    blockers = active_work(path.parent)
    assert {"scan_runs", "scan_schedule_occurrences", "scan_schedule_chunks"} <= {
        item.get("table") for item in blockers
    }
    change = compare(client, scope)
    assert client.get(REVIEW).json() == {"review": None}
    before = snapshot(path)
    response = client.post(REVIEW, json=change)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    saved = response.json()
    assert saved["current"] and saved["revision"] == 1
    assert saved["actor"] == "local-operator"
    assert [item["kind"] for item in saved["holds"]] == ["Schedule", "Prepared run", "Scan"]
    assert saved["holds"][0]["scope"] == scope["label"]
    assert saved["holds"][0]["name"] == "Saved test"
    assert saved["holds"][0]["ranges"] == ["192.0.2.0/28"]
    assert {item["outcome"] for item in saved["holds"]} == {"Outside proposed limits"}
    assert client.get(REVIEW).json()["review"] == latest_limit_review(path) == saved
    assert active_work(path.parent) == blockers
    assert client.post(REVIEW, json=change).status_code == 409
    second = client.post(REVIEW, json=compare(client, scope, "192.0.2.0/24")).json()
    assert second["revision"] == 2 and second["holds"] == []
    assert active_work(path.parent) == blockers
    after = snapshot(path)
    reviews = [s for s in after if "scan_limit_comparison:" in s]
    assert len(reviews) == 2 and all("analyst.one" not in s and "eth0" not in s for s in reviews)
    assert [s for s in after if s not in reviews] == before


@pytest.mark.parametrize("sql", [
    "UPDATE scan_runs SET manifest_json=x'80'",
    "UPDATE app_settings SET value_json=json_set(value_json,'$.scope_version',json('[1]')) WHERE key GLOB 'collection_safety_setup_review:*'",
    "UPDATE scan_runs SET manifest_json=json_set(manifest_json,'$.reason','Revised')",
    "UPDATE scan_schedules SET definition_json=json_set(definition_json,'$.enabled',json('false'))",
    "UPDATE scan_schedule_chunks SET state='preparing'",
    "UPDATE app_settings SET value_json=json_set(value_json,'$.reason','Changed') WHERE key GLOB 'collection_safety_setup_review:*'",
    "INSERT INTO scan_run_control(run_id,cancellation_requested_at,cancellation_requested_by,cancellation_cause) SELECT run_id,'now','test','requested' FROM scan_runs",
    "UPDATE network_scopes SET version=version+1",
])
def test_changed_work_rejects_confirmation_and_marks_saved_review_stale(work, sql):
    client, path, scope = work
    assert client.post(REVIEW, json=compare(client, scope)).status_code == 200
    next_review = compare(client, scope)
    with sqlite3.connect(path) as db:
        db.execute(sql)
    before = snapshot(path)
    assert client.post(REVIEW, json=next_review).status_code in (409, 422)
    assert client.get(REVIEW).json()["review"]["current"] is False
    assert snapshot(path) == before


def test_conflicting_reviews_and_proposal_substitution(work):
    from concurrent.futures import ThreadPoolExecutor
    client, path, scope = work
    change = compare(client, scope)
    other = compare(client, scope, "192.0.2.0/24")
    assert client.post(REVIEW, json=dict(change, proposal=other["proposal"])).status_code == 409
    with ThreadPoolExecutor(2) as pool:
        replies = list(pool.map(lambda body: client.post(REVIEW, json=body).status_code, [change, other]))
    assert sorted(replies) == [200, 409]
    assert client.get(REVIEW).json()["review"]["revision"] == 1


def test_review_restricted_to_admin(lab):
    from app import poc
    from app.scan_limit_preview import SaveLimitReview, save_limit_review
    poc.init_poc_storage(lab.path)
    change = compare(lab.admin, {"scope_id": lab.scope, "version": 1})
    for user in ("alex", "legacy"):
        assert lab.client(user).post(REVIEW, json=change).status_code == 403
        assert lab.client(user).get(REVIEW).status_code == 403
    with pytest.raises(PermissionError):
        save_limit_review(lab.path, SaveLimitReview(**change), "alex", authenticated=True)
    result = lab.admin.post(REVIEW, json=change)
    assert result.status_code == 200, result.text
    assert result.json()["actor"] == "lead"
    assert lab.admin.get(REVIEW).json()["review"] == result.json()


DECISION = "/api/mission-environment/scan-limit-decision"


def decide(client, action="approve", **kwargs):
    status = client.get(DECISION).raise_for_status().json()
    return client.post(DECISION, json=dict(token=status["token"], action=action,
                                           reason="Reviewed waiting work", **kwargs))


def activate(client, path, scope, ranges, operation):
    from app import scan_limits
    client.post(REVIEW, json=compare(client, scope, ranges)).raise_for_status()
    decide(client).raise_for_status()
    before = snapshot(path)
    receipt = scan_limits.transition(path, operation)
    assert snapshot(path) == before
    pause = path.parent / "recovery" / "update-maintenance.json"
    pause.parent.mkdir(exist_ok=True)
    pause.write_text(json.dumps(dict(contract="nct-update-pause-v1", operation=operation)))
    assert scan_limits.transition(path, operation, receipt, activate=True) == receipt
    assert scan_limits.transition(path, operation, receipt, activate=True) == receipt
    pause.unlink()
    return receipt


@pytest.fixture
def approved_work(work, monkeypatch):
    from app import main, auth
    from fastapi.testclient import TestClient
    import os

    local, path, scope = work
    assert local.get(DECISION).status_code == 403
    monkeypatch.setenv("NCT_AUTH_MODE", "disabled")
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(auth, "PASSWORD_ROUNDS", 1000)
    auth.init_auth_storage(path)
    monkeypatch.setenv("NCT_AUTH_MODE", "local")
    auth.create_user(path, username="lead", display_name="Lead", role="admin",
                     password=os.urandom(32).hex()+"!Az7", created_by="lead")
    client = TestClient(main.app, base_url="https://testserver")
    client.cookies.set(auth.SESSION_COOKIE, auth.create_session(path, "lead")[0])
    return client, path, scope


def test_upgrade_exceptions(approved_work):
    from app import poc
    from app.schema_compatibility import begin_schema_migration
    client, path, scope = approved_work
    assert activate(client,path,scope,"192.0.2.0/29","first")["exceptions"] == 3
    assert begin_schema_migration(path) is None
    assert poc.claim_next_queued_scan(path) is None
    assert len(client.get(DECISION).json()["holds"]) == 3
    assert activate(client,path,scope,"192.0.2.0/24","second")["exceptions"] == 3
    assert poc.claim_next_queued_scan(path) is None
    for item in client.get(DECISION).json()["holds"]:
        assert item["resumable"]
        decide(client,"resume",kind=item["kind"],id=item["id"]).raise_for_status()
    assert poc.claim_next_queued_scan(path)


def test_reviewed_resume_after_first_adoption(approved_work, monkeypatch):
    from app import main, scan_work_recovery as recovery

    client, path, scope = approved_work
    calls = []
    monkeypatch.setattr(main, "DATA_DIR", path.parent)
    monkeypatch.setattr(main, "dispatch_next_queued_run", lambda **kwargs: calls.append(True))
    digest = recovery.diagnose_scan_work(path)["plan_digest"]
    recovery.write_recovery_pause(path.parent, dict(
        contract=recovery.PAUSE_CONTRACT, state="review_required", reason="Independent review",
        plan_digest=digest, scan_contact_paused=True, passive_contact_paused=False,
        device_contact_paused=False, local_processing_paused=False, storage_maintenance_paused=False))
    assert activate(client, path, scope, "192.0.2.0/29", "first")["exceptions"] == 3
    assert recovery.scan_contact_paused(path.parent) and not calls
    before = client.get(DECISION).raise_for_status().json()
    route = "/api/system/scan-work-recovery/resume"
    body = dict(confirmation="RESUME PRESERVED SCANS", plan_digest=digest)
    assert client.post(route, json=dict(body, plan_digest="0" * 64)).status_code == 409
    assert recovery.scan_contact_paused(path.parent) and not calls
    response = client.post(route, json=body)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["resumed_by"] == "lead" and result["dispatched_run_id"] is None
    assert not recovery.scan_contact_paused(path.parent) and calls == [True]
    after = client.get(DECISION).raise_for_status().json()
    assert after["holds"] == before["holds"] and len(after["holds"]) == 3
    assert after["active"] == before["active"]


def test_eligible(approved_work):
    from app import poc
    client,path,scope=approved_work
    assert activate(client,path,scope,"192.0.2.0/24","allowed")["exceptions"] == 0
    assert poc.claim_next_queued_scan(path)


def test_eligible_behind_exception(approved_work):
    from app import poc
    client, path, scope = approved_work
    poc.prepare_scan_run(poc.ScanRunRequest(
        operator="analyst.one", originating_host="nct-test", interface="eth0",
        targets=["192.0.2.1"], manual_targets=["192.0.2.1"], capture=True,
    ), path, interfaces={"eth0"})
    assert activate(client, path, scope, "192.0.2.0/29", "mixed")["exceptions"] == 3
    claimed = poc.claim_next_queued_scan(path)
    assert claimed["targets"] == ["192.0.2.1/32"]
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT count(*) FROM scan_runs WHERE status='queued'").fetchone()[0] == 1


@pytest.mark.parametrize("change", ["owner", "session", "expiry", "pause", "broken_pause"])
def test_stale_resume(approved_work, monkeypatch, change):
    from datetime import timedelta
    from app import auth, scan_limits
    client, path, scope = approved_work
    activate(client, path, scope, "192.0.2.0/29", "first")
    activate(client, path, scope, "192.0.2.0/24", "second")
    review = client.get(DECISION).json()
    item = next(row for row in review["holds"] if row["kind"] == "Scan")
    marker = path.parent / "recovery" / "update-maintenance.json"
    if change == "session":
        client.cookies.set(auth.SESSION_COOKIE, auth.create_session(path, "lead")[0])
    if change == "owner":
        with sqlite3.connect(path) as db:
            db.execute("""UPDATE scan_runs SET manifest_json=json_set(manifest_json,
                '$.operator','other','$.queue_assignment_revision',1)""")

    original = scan_limits._snapshot

    def delayed_review(*args, **kwargs):
        result = original(*args, **kwargs)
        if change == "expiry":
            later = auth.utc_now() + timedelta(days=100)
            monkeypatch.setattr(auth, "utc_now", lambda: later)
        if change == "pause":
            marker.write_text("{}")
        if change == "broken_pause" and not marker.is_symlink():
            marker.symlink_to(marker.with_name("missing"))
        return result

    monkeypatch.setattr(scan_limits, "_snapshot", delayed_review)
    before = snapshot(path)
    response = client.post(DECISION, json=dict(action="resume", kind="Scan", id=item["id"],
                                               token=review["token"], reason="Old review"))
    assert response.status_code in (403, 409)
    assert snapshot(path) == before


@pytest.mark.parametrize("missing", ["head", "decision", "both"])
def test_missing_limit_history(approved_work, missing):
    from app import poc, schema_compatibility
    from app.collection_safety_setup import CollectionSafetySetupIncomplete
    client, path, scope = approved_work
    activate(client, path, scope, "192.0.2.0/24", "first")
    with sqlite3.connect(path) as db:
        if missing != "decision":
            db.execute("DELETE FROM app_settings WHERE key='scan_limit_head_v1'")
        if missing == "decision":
            db.execute("""DELETE FROM app_settings WHERE key=(SELECT max(key) FROM app_settings
                WHERE key GLOB 'scan_limit_decision:*')""")
        if missing == "both":
            db.execute("DELETE FROM app_settings WHERE key GLOB 'scan_limit_decision:*'")
    with pytest.raises(CollectionSafetySetupIncomplete):
        poc.claim_next_queued_scan(path)
    with pytest.raises(schema_compatibility.SchemaCompatibilityError):
        schema_compatibility.begin_schema_migration(path)
    assert client.get(DECISION).status_code == 409


@pytest.mark.parametrize("fault", ["none", "older", "stale", "withdrawn", "started", "status_file",
                                   "chunk", "after_release", "late_file", "rename", "retry",
                                   "bridge_cancel", "bridge_decision", "bridge_edit", "bridge_return"])
def test_upgrade_recovery_path(approved_work, tmp_path, fault, monkeypatch):
    """Exercise the real Recovery controller and backup with only container execution simulated."""
    import subprocess
    import sys
    from pathlib import Path

    from test_update_recovery_console import StorageHost, host_module, planned_host
    from app import scan_limits, poc
    from app.schema_compatibility import begin_schema_migration

    class Host(StorageHost):
        compatibility = host_module.Host.compatibility
        helper = host_module.Host.helper

        def checkpoint(self, image):
            with closing(sqlite3.connect(self.data / "analyzer.db")) as db:
                assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0

        def run_helper(self, image, options, command, **kwargs):
            source = next(x.split("src=")[1].split(",")[0] for x in options if "dst=/data" in x)
            if fault == "older" and image == state["candidate_image_id"] and "scan_limits" in str(command):
                raise ValueError("This image lacks limit support")
            checker = Path(__file__).resolve().parents[1] / "scripts/nct-range-data-check.py"
            args = [s.replace("/nct-check.py", str(checker)).replace("/data", source) for s in command]
            result = subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=45)
            if result.returncode:
                raise ValueError(result.stderr or result.stdout)
            return result.stdout

    client, path, scope = approved_work
    bridge = fault.startswith("bridge_")
    if not bridge:
        client.post(REVIEW, json=compare(client, scope)).raise_for_status()
        decide(client).raise_for_status()
    from app.auth import SESSION_COOKIE
    session = client.cookies.get(SESSION_COOKIE)
    host, engine = planned_host(tmp_path, Host)
    state = host.read()
    with closing(sqlite3.connect(path)) as src, closing(sqlite3.connect(host.data / "analyzer.db")) as dst:
        src.backup(dst)
    db_path = host.data / "analyzer.db"
    if bridge:
        from app import scan_work_recovery as recovery
        host.PAUSED_PAIR = (state["original"]["Image"], state["candidate_image_id"])
        recovery.write_recovery_pause(host.data, dict(
            contract=recovery.PAUSE_CONTRACT, state="review_required", reason="Rehearsal",
            plan_digest=recovery.diagnose_scan_work(db_path)["plan_digest"],
            scan_contact_paused=True, passive_contact_paused=False, device_contact_paused=False,
            local_processing_paused=False, storage_maintenance_paused=False))
    host.checkpoint(None)
    initial = snapshot(db_path)
    if fault == "older":
        with pytest.raises(ValueError, match="Cannot verify scan limits"):
            host.compatibility(state, preview=True)
        assert snapshot(db_path) == initial
        return
    host.compatibility(state, preview=True)
    host.phase(state, "validated")
    if fault == "withdrawn":
        token = scan_limits.decisions(db_path, "lead", session=session)["token"]
        scan_limits.decisions(db_path, "lead", scan_limits.Decision(
            action="withdraw", reason="Reconsider", token=token), session=session)
    if fault == "status_file":
        with closing(sqlite3.connect(db_path)) as db, db:
            run = db.execute("SELECT run_id FROM scan_runs").fetchone()[0]
        folder = host.data / "scan-runs" / run
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text(json.dumps(dict(run_id=run, status="completed")))
    if fault == "chunk":
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE scan_schedule_chunks SET completed_at='unexpected'")
    if fault == "started":
        assert poc.claim_next_queued_scan(db_path)
    if fault == "bridge_edit":
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE scan_runs SET manifest_json=manifest_json || ' '")
    host.apply(state["plan_digest"], "lead")
    state = host.read()
    if bridge:
        assert state["paused_upgrade"]["waiting"] > 0
        if fault != "bridge_edit":
            assert state["phase"] == "awaiting_sign_in", state.get("apply_failure")
            host.phase(state, "release_intent", verified_runtime_id="new", verified_result_phase="complete",
                       controller_sign_in_verified=True)
            host.finalize(state)
            if fault in ("bridge_cancel", "bridge_decision"):
                if fault == "bridge_cancel":
                    with closing(sqlite3.connect(db_path)) as db, db:
                        db.execute("UPDATE scan_runs SET status='cancelled' WHERE status='queued'")
                else:
                    from app.scan_limit_preview import save_limit_review, SaveLimitReview
                    save_limit_review(db_path, SaveLimitReview(**compare(client, scope)), "lead", authenticated=True)
                    token = scan_limits.decisions(db_path, "lead", session=session)["token"]
                    scan_limits.decisions(db_path, "lead", scan_limits.Decision(
                        action="approve", reason="Approved", token=token), session=session)
                with pytest.raises(ValueError):
                    host.rollback("lead")
                assert engine.inspect("new")["State"]["Running"]
                return
            host.rollback("lead")
        state = host.read()
        assert state["phase"] == "awaiting_restore_sign_in", state.get("detail")
        host.phase(state, "release_intent", verified_runtime_id="old", verified_result_phase="restored",
                   controller_sign_in_verified=True)
        host.finalize(state)
        assert host.read()["phase"] == "restored"
        assert recovery.scan_contact_paused(host.data)
        assert engine.inspect("old")["State"]["Running"]
        return
    if fault in {"withdrawn", "status_file", "chunk", "started"}:
        assert not state.get("backup_verified") and not state.get("candidate_may_have_written")
        assert engine.inspect("old")["State"]["Running"]
        return
    assert state["phase"] == "awaiting_sign_in", state.get("apply_failure")
    assert state["backup_verified"] and state["evidence_verified"]
    assert snapshot(db_path) == initial
    if fault == "stale":
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE scan_runs SET manifest_json=json_set(manifest_json,'$.reason','Edited')")
    host.phase(state, "release_intent", verified_runtime_id="new", verified_result_phase="complete",
               controller_sign_in_verified=True)
    if fault == "stale":
        with pytest.raises(ValueError, match="Cannot verify scan limits"):
            host.finalize(state)
    elif fault in ("rename", "retry"):
        phase = host.phase

        def interrupt(record, name, **updates):
            if updates.get("release_restart_started"):
                raise ValueError("Interrupted after activation")
            phase(record, name, **updates)

        with monkeypatch.context() as patch:
            patch.setattr(host, "phase", interrupt)
            with pytest.raises(ValueError, match="Interrupted after activation"):
                host.finalize(state)
        assert host.read()["limits_activation_intent"]
        assert not host.read().get("release_restart_started")
        if fault == "rename":
            rename = host_module.os.rename

            def first_swap(src, dst, *args, **kwargs):
                rename(src, dst, *args, **kwargs)
                if src == host.data:
                    raise ValueError("Interrupted swap")

            with monkeypatch.context() as patch:
                patch.setattr(host_module.os, "rename", first_swap)
                with pytest.raises(ValueError, match="Interrupted swap"):
                    host.rollback("lead")
            assert not host.data.exists()
            host = Host(host.config, engine, reconcile=True)
    else:
        host.finalize(state)
        assert host.read()["phase"] == "complete"
        assert begin_schema_migration(db_path) is None
        assert len(scan_limits.decisions(db_path, "lead", session=session)["holds"]) == 3
    if fault in ("after_release", "late_file"):
        with closing(sqlite3.connect(db_path)) as db, db:
            if fault == "after_release":
                db.execute("UPDATE scan_runs SET manifest_json=json_set(manifest_json,'$.reason','New work')")
            else:
                run = db.execute("SELECT run_id FROM scan_runs").fetchone()[0]
                (host.data / "scan-runs" / run).mkdir(parents=True)
        with pytest.raises(ValueError, match="Cannot verify scan limits"):
            host.rollback("lead")
        assert engine.inspect("new")["State"]["Running"]
        return
    host.rollback("lead")
    if fault == "retry":
        assert host.read()["phase"] == "awaiting_restore_sign_in"
        host.rollback("lead")
    state = host.read()
    assert state["phase"] == "awaiting_restore_sign_in", state.get("detail")
    host.phase(state, "release_intent", verified_runtime_id="old", verified_result_phase="restored",
               controller_sign_in_verified=True)
    host.finalize(state)
    assert host.read()["phase"] == "restored"
    assert len(scan_limits.decisions(db_path, "lead", session=session)["holds"]) == (0 if fault == "stale" else 3)
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"
    def originals(lines):
        return [line for line in lines if "scan_limit_" not in line and "nct_schema_state" not in line]
    assert originals(snapshot(db_path)) == originals(initial)


def test_manifest_store_requires_exact_transition_config(tmp_path):
    import hashlib
    import io
    import tarfile
    from types import SimpleNamespace
    from test_update_recovery_console import host_module

    image = "sha256:" + "a" * 64
    body = b'{"test":"sealed"}'

    def save(command, option, path, identifier):
        assert (command, option, identifier) == ("save", "-o", image)
        with tarfile.open(path, "w") as archive:
            for name, data in (("manifest.json", b'[{"Config":"config.json"}]'), ("config.json", body)):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    host = host_module.Host.__new__(host_module.Host)
    host.root = tmp_path
    host.engine = SimpleNamespace(command=save)
    host.verify_transition_image(image, "sha256:" + hashlib.sha256(body).hexdigest())
    with pytest.raises(ValueError, match="differs"):
        host.verify_transition_image(image, host.PAUSED_PAIR[0])
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("fault", ["clean", "pause", "started", "change", "file", "lease", "source", "target"])
def test_paused_first_upgrade(work, fault, monkeypatch):
    import runpy
    from pathlib import Path
    from contextlib import closing
    from test_update_recovery_console import host_module
    from app import scan_work_recovery as recovery

    _, path, _ = work
    root = path.parent
    guard = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/nct-range-data-check.py"))
    pause = dict(contract=recovery.PAUSE_CONTRACT, state="review_required", reason="Paused",
                 scan_contact_paused=True, passive_contact_paused=False, device_contact_paused=False,
                 local_processing_paused=False, storage_maintenance_paused=False)
    pause["plan_digest"] = recovery.diagnose_scan_work(path)["plan_digest"]
    recovery.write_recovery_pause(root, pause)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
        run_id = db.execute("SELECT run_id FROM scan_runs").fetchone()[0]
        copy = root / "preview"
        copy.mkdir()
        with closing(sqlite3.connect(copy / "analyzer.db")) as saved:
            db.backup(saved)
    host = host_module.Host.__new__(host_module.Host)
    host.data = root
    state = dict(original=dict(Image="sha256:7b897fa1add6157ab7a432198817227ae9b07576ce29544961e9ebd10a518f77"),
                 candidate_image_id="sha256:f59697bc3a34d73b6fb61a8b3d567d18d7bcd176ec5dc44de00319394ce90d34")
    host.helper = lambda image, mode, root: guard["paused_upgrade"](root)
    if fault == "source":
        state["original"]["Image"] += "x"
    if fault == "target":
        state["candidate_image_id"] += "x"
    host.check_paused_upgrade(state, copy)
    if fault in ("source", "target"):
        assert "paused_upgrade" not in state
        return
    proof = state["paused_upgrade"]
    assert proof["waiting"] == 2
    if fault == "pause":
        recovery.pause_path(root).unlink()
    if fault == "file":
        (root / "scan-runs" / run_id).mkdir(parents=True)
    if fault in ("change", "started", "lease"):
        with closing(sqlite3.connect(path)) as db:
            if fault == "started":
                db.execute("UPDATE scan_schedule_chunks SET attempt_count=1")
            elif fault == "lease":
                db.execute("UPDATE scan_runs SET status='dispatching'")
            else:
                db.execute("UPDATE scan_runs SET manifest_json=manifest_json || ' '")
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    monkeypatch.setattr("sys.argv", ["checker", "active", "--immutable", "--root", str(root),
                                     "--reviewed-waiting", json.dumps(proof)])
    if fault == "clean":
        assert guard["main"]() == 0
        assert recovery.scan_contact_paused(root)
        assert guard["paused_upgrade"](root) == proof
        assert recovery.clear_recovery_pause(root, pause["plan_digest"])
        assert not recovery.scan_contact_paused(root)
    else:
        with pytest.raises(ValueError):
            guard["main"]()
