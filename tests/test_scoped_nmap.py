"""Scope authorization only. Queue dispatch and process creation are doubles."""
import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest
from test_individual_access import lab
from app import auth, individual_access, mission_environment, poc, scoped_nmap
from app.database import connect_database
from app.collection_safety_setup import CollectionSafetySetupIncomplete


def authorize(path, scope):
    mission_environment.update_scope_context(
        path, scope, expected_version=0, nmap_coverage="unknown", arkime_coverage="unknown",
        kibana_coverage="unknown", config_coverage="unknown", nmap_authorization="authorized",
        device_evidence="unknown", blind_spots=[], notes="", actor="lead", reason="Training")


def network(path, scope, name, cidr):
    return poc.save_saved_network_with_context(poc.SavedNetworkContextSave(
        name=name, cidr=cidr, scope_id=scope, scope_reason="Training"),
        actor="lead", db_path=path)["saved_network_id"]


@pytest.fixture
def ready(lab, monkeypatch):
    monkeypatch.setenv("NCT_ACTIVE_COLLECTION_MODE", "enabled")
    monkeypatch.setattr(poc, "available_interfaces", lambda: {"test0"})
    monkeypatch.setattr(poc, "dispatch_next_queued_run", Mock())
    poc.init_poc_storage(lab.path)
    from app.map_capture_evidence import create_map_capture_schema
    with connect_database(lab.path) as db:
        create_map_capture_schema(db)
    authorize(lab.path, lab.scope)
    lab.local = network(lab.path, lab.scope, "Local", "192.0.2.0/28")
    lab.foreign = network(lab.path, lab.other, "Private", "198.51.100.0/28")
    lab.listing = lab.url("nmap")
    lab.preview = lab.url("nmap/preview")
    lab.start = lab.url("nmap/start")
    lab.change = lambda rights, revision: lab.admin.post(lab.edit, json=dict(
        lab.body, rights=rights, revision=revision)).raise_for_status()
    lab.change(["nmap"], 0)
    lab.c = lab.client()
    lab.choice = dict(network=lab.local)
    return lab


def review(f):
    reply = f.c.post(f.preview, json=f.choice)
    assert reply.status_code == 200, reply.text
    return dict(f.choice, confirmation=reply.json()["confirmation"])


def accept(f):
    req = review(f)
    result = f.c.post(f.start, json=req)
    assert result.status_code == 200, result.text
    assert set(result.json()) == {"run_id", "status"}
    assert f.c.post(f.start, json=req).status_code == 409
    poc.dispatch_next_queued_run.assert_called_once()
    with connect_database(f.path) as db:
        return json.loads(db.execute("SELECT manifest_json FROM scan_runs").fetchone()[0])


def launch(f, run):
    factory = Mock()
    poc.spawn_scan_process_unless_cancelled(run["run_id"], poc.RunControl(), ["dummy"],
                                            db_path=f.path, manifest=run, popen_factory=factory)
    factory.assert_called_once()


def test_scope(ready):
    f = ready
    assert all("nmap" not in rights for rights in individual_access.TEMPLATES.values())
    assert f.c.get(f.listing).json()["networks"] == [dict(name="Local", cidr="192.0.2.0/28", network=f.local)]
    for name in ("fixture", "lead", "legacy"):
        assert f.client(name).get(f.listing).status_code == 403
    assert f.c.get(f.listing.replace(f.scope, f.other)).status_code == 403
    assert f.c.post(f.preview, json=dict(network=f.foreign)).status_code == 403
    for endpoint in ("/api/scan-runs", "/api/scan-runs/batch", "/api/scan-schedules", "/api/saved-networks"):
        assert f.c.post(endpoint, json={}).status_code == 403
    req = review(f)
    for field in ("manual_targets", "profile", "targets", "interface", "operator", "scheduled", "capture"):
        assert f.c.post(f.start, json={**req, field: "other"}).status_code == 422
    assert f.client().post(f.start, json=req).status_code == 409
    assert f.c.post(f.start, json=dict(req, network=f.foreign)).status_code == 403
    run = accept(f)
    assert run["targets"] == ["192.0.2.0/28"]
    assert run["network_scope_context"]["scope_id"] == f.scope
    assert run["owner"] == "alex" and run["capture_requested"]
    launch(f, run)
    f.change([], 1)
    f.change(["nmap"], 2)
    with pytest.raises(CollectionSafetySetupIncomplete):
        launch(f, run)


@pytest.mark.parametrize("cidr", ["192.0.2.8/30", "192.0.2.0/28", "192.0.2.0/24"])
def test_overlaps_and_stale_confirmation(ready, cidr):
    f = ready
    req = review(f)
    network(f.path, f.other, "Confidential", cidr)
    result = f.c.get(f.listing)
    assert not result.json()["networks"] and "Confidential" not in result.text
    assert f.c.post(f.start, json=req).status_code == 403
    poc.dispatch_next_queued_run.assert_not_called()


def test_race(ready):
    f = ready
    req = review(f)
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: f.c.post(f.start, json=req).status_code, range(2)))
    assert sorted(results) == [200, 409]
    assert len(f.c.get(f.listing).json()["recent"]) == 1
    poc.dispatch_next_queued_run.assert_called_once()


@pytest.mark.parametrize("change", ["review", "mission", "disabled", "session", "role", "archived",
                                    "missing", "changed", "owner", "interface", "overlap"])
def test_recheck(ready, change, monkeypatch):
    f = ready
    run = accept(f)
    if change == "review":
        f.setup_review(0)
    elif change == "disabled":
        for value in (True, False):
            auth.set_user_disabled(f.path, username="alex", disabled=value, actor="lead")
        f.client()
    elif change == "session":
        with connect_database(f.path) as db:
            db.execute("UPDATE analyst_sessions SET expires_at='2000' WHERE username='alex'")
        f.client()
    elif change == "role":
        with connect_database(f.path) as db:
            db.execute("UPDATE analyst_users SET role='admin' WHERE username='alex'")
    elif change == "archived":
        with connect_database(f.path) as db:
            db.execute("UPDATE saved_networks SET active=0 WHERE saved_network_id=?", (f.local,))
    elif change == "mission":
        with connect_database(f.path) as db:
            db.execute("UPDATE mission_scope_contexts SET nmap_authorization='unknown'")
    elif change == "interface":
        monkeypatch.setattr(poc, "available_interfaces", lambda: {"test0", "test1"})
    elif change == "overlap":
        network(f.path, f.other, "Other", "192.0.2.4/32")
    elif change == "changed":
        run["targets"] = ["198.51.100.0/28"]
    elif change == "missing":
        del run["individual_scope"]
    else:
        with pytest.raises(poc.ScanRunAssignmentConflict):
            poc.reassign_queued_scan_operator(run["run_id"], poc.ScanRunOwnerChange(
                owner="legacy", expected_owner="alex", expected_assignment_revision=0),
                f.path, actor="lead", role="admin")
        run["owner"] = "legacy"
    with pytest.raises(CollectionSafetySetupIncomplete):
        launch(f, run)


def test_retry_and_revocation(ready):
    f = ready
    accept(f)
    job = poc.claim_next_queued_scan(f.path)
    assert poc.requeue_scan_after_precontact_failure(job, reason="fixture", db_path=f.path)
    f.change([], 1)
    job = poc.claim_next_queued_scan(f.path)
    assert not poc.publish_scan_contact_starting(job, db_path=f.path)
    assert job["status"] == "blocked_mission_environment"
    assert not poc.claim_next_queued_scan(f.path)


def test_exclusions(ready):
    f = ready
    req = review(f)
    poc.add_global_no_strike(poc.NoStrikeUpdate(entries=["192.0.2.1"], changed_by="lead"), f.path)
    assert f.c.post(f.start, json=req).status_code == 403
    f.setup_review(1)
    assert f.c.post(f.start, json=req).status_code == 409
    run = accept(f)
    assert "192.0.2.1" not in poc.expanded_discovery_targets(run["targets"], run["no_strike"])


def test_inactive_scope_and_expiry(ready):
    f = ready
    req = review(f)
    with connect_database(f.path) as db:
        db.execute("UPDATE collection_plans SET expires_at='2000'")
    assert f.c.post(f.start, json=req).status_code == 409
    f.change(["nmap"], 1)
    assert f.c.post(f.start, json=req).status_code == 401
    f.c = f.client()
    assert f.c.post(f.start, json=req).status_code == 409
    req = review(f)
    from app.collection_safety_setup import record_collection_safety_review
    record_collection_safety_review(f.path, scope_id=f.other, expected_scope_version=1,
        expected_no_strike_revision=0, empty_no_strike_reviewed=True, reviewed_by="lead", reason="Other")
    assert f.c.post(f.start, json=req).status_code == 403
    assert not f.c.get(f.listing).json()["networks"]
    poc.dispatch_next_queued_run.assert_not_called()


def test_role_conversion(ready):
    f = ready
    with connect_database(f.path) as db:
        item = scoped_nmap.selection(db, dict(username="alex", role="individual"), f.scope, f.local)
    request = scoped_nmap.plan_for(dict(item, user="legacy"))
    run = poc.prepare_scan_run(request, f.path)
    launch(f, run)
    f.admin.post(f.edit.replace("alex", "legacy"), json=dict(
        f.body, rights=[], convert=True, previous_role="analyst")).raise_for_status()
    with pytest.raises(CollectionSafetySetupIncomplete):
        launch(f, run)
    job = poc.claim_next_queued_scan(f.path)
    assert not poc.publish_scan_contact_starting(job, db_path=f.path)
    assert job["status"] == "blocked_mission_environment"
    with pytest.raises(CollectionSafetySetupIncomplete):
        launch(f, dict(run, created_by="lead", requested_by="lead", owner="lead",
                       operator="lead", scheduled_by="legacy", scheduled=True))


def test_revoked_during_retry(ready):
    f = ready
    accept(f)
    job = poc.claim_next_queued_scan(f.path)
    f.change([], 1)
    assert poc.requeue_scan_after_precontact_failure(job, reason="fixture", db_path=f.path)
    assert job["status"] == "blocked_mission_environment"
    assert not poc.claim_next_queued_scan(f.path)


def test_personal_status(ready):
    f = ready
    run = accept(f)
    with connect_database(f.path) as db:
        db.execute("""UPDATE scan_runs SET status='completed',
            manifest_json=json_set(manifest_json,'$.partial_results',1,'$.execution_note','private')""")
    assert f.c.get(f.listing).json()["recent"] == [
        dict(status="completed", partial=True, run_id=run["run_id"], created_at=run["created_at"])]
    f.admin.post(f.edit.replace("alex", "fixture"), json=dict(f.body, rights=["nmap"])).raise_for_status()
    assert f.client("fixture").get(f.listing).json()["recent"] == []


def test_pause_and_exclusions(ready, monkeypatch):
    f = ready
    req = review(f)
    with monkeypatch.context() as mp:
        mp.setattr(poc, "scan_contact_paused", lambda _: True)
        assert f.c.post(f.start, json=req).status_code == 403
    poc.add_global_no_strike(poc.NoStrikeUpdate(entries=["192.0.2.0/28"], changed_by="lead"), f.path)
    f.setup_review(1)
    assert not f.c.get(f.listing).json()["networks"]
    assert f.c.post(f.preview, json=f.choice).status_code == 403
    poc.dispatch_next_queued_run.assert_not_called()


def test_unassigned_overlap(ready):
    f = ready
    req = review(f)
    network(f.path, None, "Unassigned", "192.0.2.4/32")
    response = f.c.get(f.listing)
    assert not response.json()["networks"] and "Unassigned" not in response.text
    assert f.c.post(f.start, json=req).status_code == 403
    poc.dispatch_next_queued_run.assert_not_called()


def test_admin_queue(ready, monkeypatch):
    f = ready
    monkeypatch.setattr(poc, "DB_PATH", f.path)
    accept(f)
    from types import SimpleNamespace
    admin = SimpleNamespace(state=SimpleNamespace(analyst=dict(username="lead", role="admin")))
    entry, = poc.scan_queue_status(admin)["runs"]
    assert entry["can_cancel"] and not entry["can_reassign"]


def test_approved_then_revoked_between_phases(ready):
    f = ready
    accept(f)
    job = poc.claim_next_queued_scan(f.path)
    assert poc.publish_scan_contact_starting(job, db_path=f.path)
    launch(f, job)
    f.change([], 1)
    with pytest.raises(CollectionSafetySetupIncomplete):
        launch(f, job)


def test_association_changed_then_restored(ready):
    f = ready
    req = review(f)
    for scope in (f.other, f.scope):
        with connect_database(f.path) as db:
            ctx = poc.current_scope_association_in_transaction(db, f.local)
            version = db.execute("SELECT updated_at FROM saved_networks WHERE saved_network_id=?",
                                 (f.local,)).fetchone()[0]
        poc.save_saved_network_with_context(poc.SavedNetworkContextSave(
            name="Local", cidr="192.0.2.0/28", scope_id=scope, saved_network_id=f.local, scope_reason="Training",
            expected_revision=ctx["revision"], expected_association_id=ctx["association_id"],
            expected_updated_at=version), actor="lead", db_path=f.path)
    assert f.c.post(f.start, json=req).status_code == 409
    poc.dispatch_next_queued_run.assert_not_called()


def restrict(f):
    options = f.admin.get(f.edit).json()["networks"]
    assert [n["name"] for n in options] == ["Local"]
    body = dict(f.body, rights=["nmap"], revision=1, networks=[options[0]["key"]])
    for bad in [[], ["unavailable"]]:
        assert f.admin.post(f.edit, json=dict(body, networks=bad)).status_code == 409
    assert f.admin.post(f.edit, json=body).status_code == 200
    f.c = f.client()
    return dict(body, revision=2)


@pytest.mark.parametrize("mode", ["single", "batch"])
def test_device_management_choice_outside_scan_grant_preserves_queue(ready, mode):
    """A management profile and a saved scan target confer no rights on each other."""
    import os

    f = ready
    scan = network(f.path, f.scope, "Workstations", "203.0.113.0/28")
    option, = [n for n in f.admin.get(f.edit).json()["networks"] if n["name"] == "Workstations"]
    acct, = f.admin.get(f.edit).json()["accounts"]
    f.admin.post(f.url("account"), json=dict(
        profile=acct["id"], revision=0, action="add", password=os.urandom(16).hex(),
        binding=acct["binding"])).raise_for_status()
    acct, = f.admin.get(f.edit).json()["accounts"]
    assigned = {acct["id"]: acct["assignment"]}
    permissions = dict(f.body, revision=1, rights=["devices", "use", mode, "nmap"],
                       profiles=assigned, networks=[option["key"]])
    f.admin.post(f.edit, json=permissions).raise_for_status()
    f.c = f.client()
    f.choice = dict(network=scan)
    queued = accept(f)
    assert queued["targets"] == ["203.0.113.0/28"]

    def snapshot():
        with connect_database(f.path, read_only=True) as db:
            return {table: list(db.execute("SELECT * FROM " + table)) for table in (
                "individual_grants", "scan_runs", "app_settings", "network_scopes")}

    before = snapshot()
    assert f.c.get("/api/device-configs/review-queue").status_code == 403
    reviewed = f.admin.get("/api/device-configs/review-queue").raise_for_status().json()
    rows = {r["scope_id"]: r for r in reviewed["rows"] if r["address"] == "192.0.2.1"}
    assert rows[f.scope]["status"] == "known" and rows[f.other]["status"] == "evidence"
    assert rows[f.other]["profiles"] == []
    assert [item["network"] for item in f.c.get(f.listing).json()["networks"]] == [scan]
    assert f.c.post(f.preview, json=dict(network=f.local)).status_code == 403
    f.c.post(f.url("unlock"), json=dict(password=f.password)).raise_for_status()
    plan = dict(mode=mode, accounts=assigned, interface="test0", reason="Independent management")
    result = f.c.post(f.url("preview"), json=plan).raise_for_status().json()
    assert [t["address"] for t in result["targets"]] == ["192.0.2.1"]
    assert f.c.post(f.url("preview").replace(f.scope, f.other), json=plan).status_code == 403
    assert f.c.post(f.url("preview"), json=dict(plan, accounts={"unassigned": "unknown"})).status_code == 403
    assert snapshot() == before
    poc.dispatch_next_queued_run.assert_called_once()


def test_personal_network_selection(ready):
    f = ready
    body = restrict(f)
    later = network(f.path, f.scope, "Later", "203.0.113.0/28")
    assert [n["network"] for n in f.c.get(f.listing).json()["networks"]] == [f.local]
    assert f.c.post(f.preview, json=dict(network=later)).status_code == 403
    run = accept(f)
    with connect_database(f.path) as db:
        db.execute("UPDATE saved_networks SET cidr='192.0.2.0/27' WHERE saved_network_id=?", (f.local,))
    assert not f.c.get(f.listing).json()["networks"]
    with pytest.raises(CollectionSafetySetupIncomplete):
        launch(f, run)
    assert f.admin.post(f.edit, json=body).status_code == 409
    body["networks"] = None
    assert f.admin.post(f.edit, json=body).status_code == 422
    assert f.admin.post(f.edit, json=dict(body, confirm_all_networks=True)).status_code == 200
    assert len(f.client().get(f.listing).json()["networks"]) == 2


def test_bulk_and_unlink_preserve_network_limit(ready):
    from test_individual_access import _all_scopes
    from test_custom_roles import save, CREATE, GROUP
    f = ready
    body = restrict(f)
    url, request = _all_scopes(f, rights=["devices", "nmap"])
    assert f.admin.post(url, json=request).status_code == 200
    assert f.admin.get(f.edit).json()["grant"]["networks"] == body["networks"]
    save(f, dict(CREATE, rights=["nmap"]))
    save(f, GROUP)
    save(f, dict(GROUP, action="remove"))
    assert f.admin.get(f.edit).json()["grant"]["networks"] == body["networks"]


def test_role_preserves_personal_limit(ready):
    from test_custom_roles import save, CREATE, GROUP, EDIT
    f = ready
    body = restrict(f)
    f.change([], 2)
    f.change(["nmap"], 3)
    save(f, dict(CREATE, rights=["nmap"]))
    save(f, GROUP)
    save(f, dict(EDIT, rights=["inventory", "nmap"]))
    network(f.path, f.scope, "Later", "203.0.113.0/28")
    assert f.admin.get(f.edit).json()["grant"]["networks"] == body["networks"]
    c = f.client()
    assert [n["network"] for n in c.get(f.listing).json()["networks"]] == [f.local]
    with connect_database(f.path) as db:
        db.execute("UPDATE individual_grants SET network_limits='invalid' WHERE username='alex'")
    assert not c.get(f.listing).json()["networks"]


@pytest.mark.parametrize("overlap", [False, True])
def test_routed_path_does_not_authorize_network(ready, overlap, monkeypatch):
    """Persist and reopen a Reach report. Only the retained inputs are synthetic."""
    from app import main
    from app.exposure_reports import init_exposure_report_storage
    from test_reachability import retained_two_hop_path
    f = ready
    remote = network(f.path, f.other, "Remote", "10.90.0.0/24")
    approved = review(f)
    before = f.c.get("/api/access/context").json()
    init_exposure_report_storage(f.path)
    devices = retained_two_hop_path()
    for item, key in zip(devices, ("d", "e")):
        item["run_id"] = key * 32
    host = dict(ip="10.90.0.8", host_key="10.90.0.8", scope_id=f.other,
                source_refs=[dict(run_id="a" * 32)])
    evidence = dict(hosts=[host], findings=[dict(host, protocol="tcp", port=443, state="open")],
                    source=dict(scope_summaries=[dict(run_ids=["a" * 32])]))
    originals = json.dumps([devices, evidence], sort_keys=True)
    monkeypatch.setattr(main, "_latest_device_reachability_evidence", lambda: devices)
    monkeypatch.setattr(main, "_latest_network_evidence", lambda **kw: evidence)
    monkeypatch.setattr(main, "enrich_hunting_with_searchsploit", lambda _: {})
    catalog = "/api/reachability/exposure-reports"
    url = f"{catalog}/{remote}"
    report = f.admin.post(url).raise_for_status().json()["report"]
    assert report["target"]["scope_id"] == f.other
    assert report["service_count"] == 1
    (result,) = next(s["results"] for s in report["sources"] if s["kind"] == "external")
    assert result["outcome"] == "Routed"
    assert [r["device"] for r in result["retained_objects"]["selected_path_routes"]] == [
        "edge-wan-rtr", "distribution-rtr"]
    assert f.c.get(catalog).status_code == 403
    assert f.c.get(url).status_code == f.c.post(url).status_code == 403
    assert f.client("lead").get(url).raise_for_status().json()["report"] == report
    assert [n["network"] for n in f.c.get(f.listing).json()["networks"]] == [f.local]
    assert json.dumps([devices, evidence], sort_keys=True) == originals
    if overlap:
        network(f.path, f.other, "Conflicting", "192.0.2.8/30")
    assert f.c.get("/api/access/context").json() == before
    assert f.c.post(f.preview, json=dict(network=remote)).status_code == 403
    assert f.c.post(f.start, json=dict(approved, network=remote)).status_code == 403
    if overlap:
        assert f.c.post(f.start, json=approved).status_code == 403
    poc.dispatch_next_queued_run.assert_not_called()
    with connect_database(f.path) as db:
        assert db.execute("SELECT count(*) FROM scan_runs").fetchone()[0] == 0
    if not overlap:
        run = accept(f)
        assert run["targets"] == ["192.0.2.0/28"]
        assert run["network_scope_context"]["scope_id"] == f.scope


def test_verified_translation_cannot_expand_collection_rights(ready, monkeypatch):
    """A real match links two saved networks. It never delegates the translated side."""
    from app import derived_jobs
    monkeypatch.setattr(derived_jobs, "start_derived_job_worker", lambda *_args: None)
    from test_arkime_evidence import session_row
    from test_collected_device_summary_authority import CONFIG, finalized_collection
    from test_map_capture_evidence import retained_session
    from app import map_capture_evidence as capture

    f = ready
    target = "203.0.113.10"
    original = session_row(destination=target)
    translated = session_row(source="198.51.100.2", destination=target)
    translated["source.port"] = 50001
    before = retained_session(f.path, {"scope_id": f.scope}, sensor="Inside", row=original)
    after = retained_session(f.path, {"scope_id": f.other}, sensor="Outside", row=translated)

    def side(row, scope, interface):
        return dict(source_ip=row["source.ip"], source_port=row["source.port"],
                    destination_ip=target, destination_port=443, scope_id=scope,
                    attachment="fw/" + interface, interface=interface)

    inside = side(original, f.scope, "GigabitEthernet0/1")
    outside = side(translated, f.other, "GigabitEthernet0/2")
    event = dict(transport="tcp", observed_at="2030-01-01T00:00:05Z", before=inside, after=outside)
    record = dict(contract="nct-firewall-translation-v1", device_address="10.88.0.1", events=[event])
    _, directory, folder, manifest = finalized_collection(
        f.path.parent, monkeypatch, db_path=f.path, raw_output=json.dumps(record),
        config=CONFIG + "\ninterface GigabitEthernet0/2\n ip address 198.51.100.1 255.255.255.240\n",
    )
    monkeypatch.setattr(capture, "CONFIG_DIR", directory)
    run_id = manifest["run_id"]
    for session, endpoint, saved in ((before, inside, f.local), (after, outside, f.foreign)):
        f.admin.post("/api/network-map/capture-placements", json=dict(
            **session.model_dump(), attachment=endpoint["attachment"], saved_network_id=saved,
            device_run_id=run_id, device_interface=endpoint["interface"], method="span",
            visibility="local_and_gateway", direction="both", location="Test rack",
            nat_side="inside" if saved == f.local else "translated", capture_point=endpoint["interface"],
            effective_from="2029-12-31T23:00:00Z",
        )).raise_for_status()
    scope_access = f.c.get("/api/access/context").json()["scopes"]
    confirmation = review(f)
    payload = dict(before=before.model_dump(), after=after.model_dump(),
                   translation=dict(run_id=run_id, filename="stdout.txt"))
    evidence = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir() if p.is_file()}
    result = f.admin.post("/api/network-map/compare-captures", json=payload).raise_for_status().json()
    assert result["status"] == "Observed translation", result.get("reason")
    assert (result["before"]["scope_id"], result["after"]["scope_id"]) == (f.scope, f.other)
    assert f.c.post("/api/network-map/compare-captures", json=payload).status_code == 403
    assert f.c.get("/api/access/context").json()["scopes"] == scope_access
    assert [item["network"] for item in f.c.get(f.listing).json()["networks"]] == [f.local]
    assert f.c.get(f.listing.replace(f.scope, f.other)).status_code == 403
    assert f.c.post(f.preview, json={"network": f.foreign}).status_code == 403
    assert f.c.post(f.start, json=dict(confirmation, network=f.foreign)).status_code == 403
    poc.dispatch_next_queued_run.assert_not_called()
    with connect_database(f.path) as db:
        assert db.execute("SELECT count(*) FROM scan_runs").fetchone()[0] == 0
    accepted = f.c.post(f.start, json=review(f)).raise_for_status().json()
    poc.dispatch_next_queued_run.assert_called_once()
    with connect_database(f.path) as db:
        (row,) = db.execute("SELECT run_id, manifest_json FROM scan_runs")
    run = json.loads(row[1])
    assert row[0] == run["run_id"] == accepted["run_id"]
    assert run["targets"] == ["192.0.2.0/28"]
    assert run["network_scope_context"]["scope_id"] == f.scope
    assert all((p.read_bytes(), p.stat().st_mtime_ns) == value for p, value in evidence.items())


def test_views_cannot_extend_individual_collection_authority(ready):
    f = ready
    before = f.admin.get("/api/collection-safety-setup")
    assert before.status_code == 200
    original = f.c.get("/api/access/context").json()["scopes"]
    assert len(original) == 1
    reviewed = review(f)
    for label in (f.other, "", "all", "unresolved"):
        for route, key in (("analysis", "inventoryScope"), ("network-map", "mapScope"),
                           ("hunting", "huntScope"), ("arkime", "filterScope")):
            url = "/" + route
            assert f.admin.get(url, params={key: label}).status_code == 200
            assert f.c.get(url, params={key: label}).status_code == 403
        assert f.c.get(f.listing + "&mapScope=" + label).json()["networks"] == [
            dict(name="Local", cidr="192.0.2.0/28", network=f.local)]
        assert f.c.post(f.preview + "&inventoryScope=" + label, json={"network": f.foreign}).status_code == 403
        assert f.c.post(f.start + "&mapScope=" + label, json=dict(reviewed, network=f.foreign)).status_code == 403
        assert f.c.get("/api/access/context").json()["scopes"] == original
        assert f.admin.get("/api/collection-safety-setup").json() == before.json()
    poc.dispatch_next_queued_run.assert_not_called()
    assert review(f)["network"] == f.local
