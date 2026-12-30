import base64
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app import device_boundary as policy, device_vault as vault, device_configs as dc
from app.collection_safety_setup import (
    record_collection_safety_review, get_collection_safety_status, CollectionSafetySetupIncomplete,
)
from app.device_collection_profiles import create_device_collection_profile, create_device_collection_profile_version
from app.mission_environment import init_mission_environment_storage
from app.network_scopes import create_network_scope


@pytest.fixture
def lab(tmp_path):
    path = tmp_path / "test.db"
    init_mission_environment_storage(path)
    scope = create_network_scope(path, label="Lab", created_by="admin")
    sid = scope["scope_id"]
    record_collection_safety_review(path, scope_id=sid, expected_scope_version=scope["version"],
        expected_no_strike_revision=get_collection_safety_status(path)["no_strike"]["revision"],
        empty_no_strike_reviewed=True, reviewed_by="admin", reason="isolated test")
    settings = dict(vendor="vyos",device_type="router",device_types=["router"],device_address="192.0.2.1",
                    device_name="Edge",username="operator",ssh_port=22,additional_commands=[],preferred_scope_id=sid)
    item = create_device_collection_profile(path,name="Edge",description="",created_by="admin",settings=settings)
    plan = dc.DeviceConfigPlan(**settings, operator="admin",originating_host="test",accountability_interface="eth0",
        authentication_mode="password_prompt",collection_profile_id=item["profile_id"],collection_profile_version=1)
    return path, sid, plan, settings


def allow(path, sid, revision=0, entries=("192.0.2.1",)):
    return policy.save_boundary(path,policy.BoundaryRequest(scope_id=sid,revision=revision,
                                entries=list(entries),enabled=True),"admin")


def test_preview_is_admin_only_and_matches_save_without_writing(lab, monkeypatch):
    import json
    path, sid, plan, _ = lab
    monkeypatch.setattr(dc, "DB_PATH", path)
    monkeypatch.setattr(dc, "auth_enabled", lambda: True)
    req = Request({"type": "http", "scheme": "https", "path": "/", "headers": [], "server": ("fixture", 443)})
    change = policy.BoundaryRequest(scope_id=sid, revision=0, enabled=True,
                                    entries=["192.0.2.1", "192.0.2.1/32"])
    req.state.analyst = {"username": "analyst", "role": "analyst"}
    with pytest.raises(HTTPException) as denied:
        dc.preview_device_boundary(change, req)
    assert denied.value.status_code == 403
    req.state.analyst = {"username": "admin", "role": "admin"}
    response = dc.preview_device_boundary(change, req)
    assert response.headers["cache-control"] == "no-store"
    preview = json.loads(response.body)
    assert preview["profiles"] == [dict(name="Edge", address=plan.device_address, eligible=True, reason="")]
    assert preview["boundary"]["entries"] == ["192.0.2.1/32"]
    for enabled in (True, False):
        empty = vault.preview_boundary(path, change.model_copy(update=dict(entries=[], enabled=enabled)))
        assert not empty["profiles"][0]["eligible"]
    for entries in (["192.0.2.1/24"], ["0.0.0.0/0"]):
        with pytest.raises(HTTPException):
            vault.preview_boundary(path, change.model_copy(update=dict(entries=entries)))
    assert policy.read_boundary(path) is None
    assert not (path.parent / ".nct-device-vault").exists()
    commit = policy.BoundaryCommit(**change.model_dump(), scope_version=preview["scope_version"],
                                   no_strike_revision=preview["no_strike_revision"])
    saved = policy.save_boundary(path, commit, "admin")
    assert all(saved[k] == v for k, v in preview["boundary"].items())
    with pytest.raises(HTTPException) as stale:
        vault.preview_boundary(path, change)
    assert stale.value.status_code == 409


@pytest.mark.parametrize("changed", ["scope", "no_strike"])
def test_commit_rejects_rereviewed_setup(lab, monkeypatch, changed):
    from app import collection_safety_setup as safety
    from app.network_scopes import update_network_scope
    path, sid, *_ = lab
    change = policy.BoundaryRequest(scope_id=sid, revision=0, enabled=True, entries=["192.0.2.1"])
    preview = vault.preview_boundary(path, change)
    commit = policy.BoundaryCommit(**change.model_dump(), scope_version=preview["scope_version"],
                                   no_strike_revision=preview["no_strike_revision"])
    if changed == "scope":
        update_network_scope(path, sid, expected_version=commit.scope_version, label="Updated lab",
                             updated_by="admin", reason="Testing a scope change")
    else:
        original = safety._latest_no_strike
        monkeypatch.setattr(safety, "_latest_no_strike", lambda db: dict(original(db), revision=commit.no_strike_revision+1))
    status = get_collection_safety_status(path)
    record_collection_safety_review(path, scope_id=sid, expected_scope_version=status["scope"]["version"],
        expected_no_strike_revision=status["no_strike"]["revision"], empty_no_strike_reviewed=True,
        reviewed_by="second admin", reason="Updated review")
    assert get_collection_safety_status(path)["ready"]
    with pytest.raises(HTTPException) as stale:
        policy.save_boundary(path, commit, "admin")
    assert stale.value.status_code == 409
    assert policy.read_boundary(path) is None


def test_preview_preserves_no_strike(lab, monkeypatch):
    from app import collection_safety_setup as safety
    path, sid, _, _ = lab
    original = safety._latest_no_strike
    monkeypatch.setattr(safety, "_latest_no_strike", lambda db: dict(original(db), entries=["192.0.2.1/32"]))
    change = policy.BoundaryRequest(scope_id=sid, revision=0, enabled=True, entries=["192.0.2.0/24"])
    preview = vault.preview_boundary(path, change)
    assert preview["overlaps"] == ["192.0.2.0/24"]
    assert not preview["profiles"][0]["eligible"]
    assert "No-Strike" in preview["profiles"][0]["reason"]


def test_boundary_fail_closed_and_mid_review_change(lab):
    path,sid,plan,_=lab
    assert not vault.inventory(path)["profiles"][0]["binding"]
    allow(path,sid)
    _,cert=dc.certify_device_collection_plan(plan,path)
    dc.require_device_contact_certification_ready(cert,path)
    with pytest.raises(CollectionSafetySetupIncomplete):
        dc.certify_device_collection_plan(plan.model_copy(update={"device_address":"192.0.2.2"}),path)
    with pytest.raises(HTTPException):
        allow(path,sid)
    with pytest.raises(HTTPException):
        allow(path,sid,1,["192.0.2.1/24"])
    allow(path,sid,1,[])
    with pytest.raises(CollectionSafetySetupIncomplete):
        dc.require_device_contact_certification_ready(cert,path)
    with pytest.raises(CollectionSafetySetupIncomplete):
        dc.require_device_contact_manifest_ready(dict(device_address="192.0.2.1",preferred_scope_id=sid,
                device_contact_certification=cert),path)


def test_vault_keeps_private_storage_timeout_and_rolls_back_failed_write(lab):
    path, *_ = lab
    with vault._store(path, create=False) as store:
        assert store is None
    with vault._store(path, create=True) as store:
        assert store.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert store.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert store.execute("PRAGMA secure_delete").fetchone()[0] == 1
        assert store.execute("PRAGMA database_list").fetchone()[2] == str(
            (path.parent / ".nct-device-vault" / "vault.sqlite3").resolve()
        )
    with pytest.raises(RuntimeError, match="interrupted"):
        with vault._store(path, create=True) as store:
            store.execute("INSERT INTO entries(id, version, binding, revision) VALUES ('sample', 1, 'test', 1)")
            raise RuntimeError("interrupted")
    with vault._store(path, create=False) as store:
        assert store.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 0


def test_vault_binding_audit_replace_and_revoke(lab):
    path,sid,plan,settings=lab
    allow(path,sid)
    def row():
        return vault.inventory(path)["profiles"][0]
    def action(verb,**kw):
        p=row()
        return vault.VaultChange(action=verb,profile_id=p["profile_id"],version=p["version"],
                binding=p["binding"],revision=p["revision"],**kw)
    sealed=base64.b64encode(bytes(range(64))).decode()
    first=action("save",envelope=sealed)
    vault.change(path,first,"admin")
    assert row()["saved"] and sealed not in str(vault.inventory(path))
    assert sealed.encode() not in path.read_bytes()
    with pytest.raises(HTTPException):
        vault.change(path,first,"admin")
    for field,value in (("device_address","192.0.2.2"),("username","other"),("ssh_port",23),
                        ("preferred_scope_id","another"),("collection_profile_version",4)):
        with pytest.raises(HTTPException):
            vault.change(path,action("release"),"admin",plan.model_copy(update={field:value}))
    assert vault.change(path,action("release"),"second-admin",plan)=={"envelope":sealed}
    use=action("use")
    vault.change(path,use,"second-admin",plan)
    vault.change(path,action("save",envelope=sealed),"admin")
    with pytest.raises(HTTPException):
        vault.change(path,use,"second-admin",plan)
    create_device_collection_profile_version(path,profile_id=plan.collection_profile_id,expected_version=1,
        name="Edge 2",description="",settings=settings,created_by="admin")
    assert row()["stale"]
    with pytest.raises(HTTPException):
        vault.change(path,action("release"),"admin",plan)
    vault.change(path,action("remove"),"admin")
    assert not row()["saved"]
    assert [e["action"] for e in vault.inventory(path)["events"]]==["remove","replace","use","release","save"]


@pytest.mark.parametrize("what",["cancel","expired","revoked","terminated"])
def test_lost_prompt_cannot_use_a_vault_entry(monkeypatch,what):
    import threading
    import time
    req=Request({"type":"http","scheme":"https","path":"/","headers":[],"server":("fixture",443)})
    req.state.analyst={"username":"admin","role":"admin"}
    monkeypatch.setattr(dc,"auth_enabled",lambda:True)
    monkeypatch.setattr(dc,"require_active_collection",lambda:None)
    monkeypatch.setattr(dc,"require_device_contact_manifest_ready",lambda *_:None)
    writes,closed=[],[]
    def fence():
        if what=="cancel" and session.lost:
            raise dc.DeviceContactConflict("cancelled")
    session=SimpleNamespace(action_lock=threading.Lock(),closed=False,session_owner="admin",
        manifest={},plan=None,password_prompt=True,fence=SimpleNamespace(assert_contact_allowed=fence),
        created_monotonic=time.monotonic(),pty_fd=0,lost=False,
        master_process=SimpleNamespace(poll=lambda:1 if session.lost and what=="terminated" else None))
    monkeypatch.setattr(dc,"_INTERACTIVE_SESSIONS",{"prompt":session})
    def change(*a):
        session.lost=True
        if what=="expired":
            session.created_monotonic-=dc.PASSWORD_SESSION_TTL_SECONDS+1
        if what=="revoked":
            raise HTTPException(409,"removed")
    monkeypatch.setattr(vault,"change",change)
    monkeypatch.setattr(dc,"_finish_interactive_session",lambda *a,**kw:closed.append(kw["status"]))
    monkeypatch.setattr(dc.os,"write",lambda *a:writes.append("unexpected"))
    use=vault.VaultChange(action="use",profile_id="p",version=1,revision=1,binding="a"*64,session_id="prompt")
    submission=dc.InteractivePasswordSubmission(password="synthetic",vault_use=use)
    with pytest.raises(HTTPException):
        dc.submit_interactive_password("prompt",submission,req)
    assert not writes and closed==["cancelled"]


def test_authenticated_https_admin_only(monkeypatch):
    req=Request({"type":"http","scheme":"https","path":"/","headers":[],"server":("fixture",443)})
    req.state.analyst={"username":"admin","role":"admin"}
    monkeypatch.setattr(dc,"auth_enabled",lambda:False)
    with pytest.raises(HTTPException):
        dc._vault_actor(req)
    monkeypatch.setattr(dc,"auth_enabled",lambda:True)
    assert dc._vault_actor(req)=="admin"
    req.state.analyst["role"]="analyst"
    with pytest.raises(HTTPException):
        dc._vault_actor(req)


@pytest.fixture
def reviewed(lab, tmp_path):
    import json
    from app.evidence_retirement import init_evidence_retirement_storage
    path, sid, *_ = lab
    init_evidence_retirement_storage(path)
    root = tmp_path / "collections"
    def add(run, scope, address, text):
        folder = root / (run * 32)
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text(json.dumps(dict(
            run_id=folder.name, device_name="Edge", vendor="vyos", device_address=address,
            status="completed", operation="configuration_pull", collection_safety_setup={"scope_id":scope},
        )))
        (folder / "stdout.txt").write_text(text)
    report = """===== show version =====
Version: VyOS 1.4
===== show cdp neighbors detail =====
Device ID: switch1
IP address: 192.0.2.7
Platform: Cisco WS-C, Capabilities: Switch
Interface: eth0, Port ID (outgoing port): Gi0/1
===== show history =====
Device ID: stale
IP address: 192.0.2.99
Interface: eth0, Port ID (outgoing port): Gi0/1
"""
    add("a", sid, "192.0.2.1", report)
    add("b", "other", "192.0.2.8", report.replace("switch1", "unrelated"))
    return path, root, sid, add, report


def test_review_identity_and_stale_decisions(reviewed):
    import json
    from app.device_review import queue, ReviewDecision
    path, root, sid, add, report = reviewed
    initial = queue(path, root)
    assert initial["scope_id"] == sid
    assert len(initial["rows"]) == 2
    assert all(r["status"] == "blocked" for r in initial["rows"])
    assert all(s not in json.dumps(initial) for s in ("unrelated", "192.0.2.99", "username", "password"))
    allow(path, sid, entries=("192.0.2.0/24",))
    peer, seed = queue(path, root)["rows"]
    assert seed["platforms"] == ["VyOS"] and len(seed["profiles"]) == 1
    assert peer["address"] == "192.0.2.7" and peer["platforms"] == ["Cisco"]
    assert peer["reports"][0]["roles"] == ["Switch"]
    approve = ReviewDecision(fingerprint=peer["fingerprint"], revision=0, approve=True)
    queue(path, root, change=approve, actor="test")
    assert queue(path, root)["rows"][0]["status"] == "approved"
    with pytest.raises(HTTPException, match="Review changed"):
        queue(path, root, change=approve, actor="test")
    queue(path, root, change=approve.model_copy(update=dict(approve=False,revision=1)), actor="test")
    assert queue(path, root)["rows"][0]["decision"]["revision"] == 2
    add("c", sid, "192.0.2.2", report)
    rows = queue(path, root)["rows"]
    assert len(rows) == 3 and len(rows[0]["reports"]) == 2 and not rows[0]["decision"]
    with pytest.raises(HTTPException):
        queue(path, root, change=approve.model_copy(update=dict(revision=2)), actor="test")
    allow(path, sid, 1, ())
    assert all(row["status"] == "blocked" for row in queue(path,root)["rows"])


def test_review_unaddressed_and_conflicting_reports(reviewed):
    from app.device_review import queue, identify
    path, root, sid, add, report = reviewed
    allow(path, sid, entries=("192.0.2.0/24",))
    add("c", sid, "192.0.2.2", report.replace("Cisco", "Juniper"))
    add("d", sid, "192.0.2.4", report.replace("IP address: 192.0.2.7", ""))
    peers = [row for row in queue(path, root)["rows"] if row["peer"]]
    assert len(peers)==2 and all(row["status"]=="blocked" for row in peers)
    assert peers[0]["conflict"] and not peers[1]["address"]
    assert identify("===== show startup-config =====\nVersion: VyOS 1.2")[0] == []
    assert identify("<pfsense><interfaces/></pfsense>")[0] == ["pfSense"]
    assert identify("set interfaces ethernet eth0 address '192.0.2.1/24'")[0] == ["VyOS"]


def test_review_viewer_is_denied(monkeypatch):
    monkeypatch.setattr(dc, "auth_enabled", lambda: True)
    req = Request({"type":"http","scheme":"https","state":{"analyst":{"role":"viewer"}}})
    with pytest.raises(HTTPException) as denied:
        dc.device_review_queue(req)
    assert denied.value.status_code == 403


def test_unmarked_neighbor_and_opaque_chassis_conflicts(reviewed):
    from app.device_review import queue, identify
    path, root, sid, add, _ = reviewed
    allow(path, sid, entries=("192.0.2.0/24",))
    report = """Local Intf: Gi0/1
Chassis ID: Alpha
System Name: edge
Management address: 192.0.2.11
System Description: Cisco
Cisco IOS Software
"""
    assert not identify(report)[0]
    add("c", sid, "192.0.2.3", report)
    add("d", sid, "192.0.2.4", report.replace("Alpha", "Beta"))
    peer = next(r for r in queue(path, root)["rows"] if r["address"] == "192.0.2.11")
    assert peer["conflict"] and peer["status"]=="blocked"
    assert sorted(o["chassis"] for o in peer["reports"]) == ["Alpha","Beta"]


def test_identity_receipt_mismatch_or_truncation_cannot_approve(reviewed, monkeypatch):
    import hashlib, json
    from app import device_review as dr
    path, root, sid, *_ = reviewed
    folder = root / ("a"*32)
    file = folder / "manifest.json"
    m = json.loads(file.read_text())
    m.update(command_receipt_schema_version=1, preferred_scope_id=sid, output_complete=True)
    authority = dict(semantic_manifest_json=json.dumps(dr.collected_device_manifest_semantics(m)),
        selection_contract=dr.COLLECTED_DEVICE_SELECTION_CONTRACT,retained_filename="stdout.txt",
        artifact_sha256=hashlib.sha256((folder/"stdout.txt").read_bytes()).hexdigest())
    monkeypatch.setattr(dr, "require_available_collection", lambda *a, **kw:authority)
    allow(path, sid, entries=("192.0.2.0/24",))
    file.write_text(json.dumps(m))
    assert dr.queue(path, root)["rows"][0]["status"]=="review"
    for change in (dict(device_address="192.0.2.12"),dict(output_truncated=True),
                   dict(output_complete=False),dict(preferred_scope_id="elsewhere")):
        file.write_text(json.dumps(dict(m,**change)))
        result=dr.queue(path,root)
        assert result["warnings"] and not any(r["peer"] for r in result["rows"])



def test_staged_account_moves_once_and_failed_revision_is_suspended(lab):
    path,sid,plan,_=lab
    sealed=base64.b64encode(bytes(range(64))).decode()
    def pending(name="operator",key="a"):
        return vault.PendingChange(action="add",account_id=key*32,username=name,scope_id=sid,
                                   scope_version=1,envelope=sealed)
    first=pending()
    vault.pending_change(path,first,"admin")
    with pytest.raises(HTTPException):
        vault.pending_change(path,first,"admin")
    second=pending("other","b")
    vault.pending_change(path,second,"admin")
    result=vault.inventory(path)
    assert len(result["pending"])==2 and sealed not in str(result)
    assert not result["profiles"][0]["binding"]
    allow(path,sid)
    def action(verb,**kw):
        p=vault.inventory(path)["profiles"][0]
        return vault.VaultChange(action=verb,profile_id=p["profile_id"],version=p["version"],
            binding=p["binding"],revision=p["revision"],**kw)
    with pytest.raises(HTTPException):
        vault.change(path,action("prepare",account_id=second.account_id),"admin")
    with pytest.raises(HTTPException):
        vault.change(path,action("save",account_id=second.account_id,envelope=sealed),"admin")
    vault.pending_change(path,second.model_copy(update={"action":"discard","envelope":None}),"admin")
    assert vault.change(path,action("prepare",account_id=first.account_id),"admin")=={"envelope":sealed}
    vault.change(path,action("save",account_id=first.account_id,envelope=sealed),"admin")
    assert not vault.inventory(path)["pending"]
    with pytest.raises(HTTPException):
        vault.change(path,action("prepare",account_id=first.account_id),"admin")
    use=action("use")
    vault.change(path,use,"admin",plan)
    vault.suspend(path,use,"admin")
    assert vault.inventory(path)["profiles"][0]["suspended"]
    for verb in ("release","use"):
        with pytest.raises(HTTPException):
            vault.change(path,action(verb),"admin",plan)
    vault.change(path,action("save",envelope=sealed),"admin")
    vault.suspend(path,use,"admin")
    assert not vault.inventory(path)["profiles"][0]["stale"]
    assert vault.change(path,action("release"),"admin",plan)=={"envelope":sealed}


@pytest.mark.parametrize("prompt,allowed", [
    ("Password: ", True), ("operator@192.0.2.1's password:", True),
    ("Verification code:", False), ("One-time password:", False),
    ("Password or verification code:", False), ("Token + password:", False),
])
def test_only_clear_password_challenge_can_use_vault(prompt,allowed):
    plan=SimpleNamespace(username="operator",device_address="192.0.2.1")
    assert dc._unambiguous_password_prompt(prompt,plan) is allowed
    if not allowed:
        with pytest.raises(HTTPException):
            dc._check_vault_prompt(SimpleNamespace(password_prompt=False))


def test_scoped_outcomes_preserve_success_failure_and_account(reviewed):
    import json,sqlite3
    from app.device_review import queue
    path,root,sid,*_=reviewed
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE device_contact_runs(run_id,state,completed_at,terminal_manifest_json,operation_kind)")
        for i, state in enumerate(["complete","failed","cancelled"]):
            run=str(i)*32
            m=dict(run_id=run,device_address="192.0.2.1",username="operator",status="completed" if i==0 else state,
                   collection_safety_setup=dict(scope_id=sid if i!=2 else "other"),stderr="sensitive",
                   failure_class="authentication_failed" if i==1 else None)
            db.execute("INSERT INTO device_contact_runs VALUES(?,?,?,?,?)",
                       (run,state,str(i),json.dumps(m),"interactive_configuration_pull"))
    row=next(r for r in queue(path,root)["rows"] if r["address"]=="192.0.2.1")
    assert [h["status"] for h in row["history"]]==["Failed","Completed"]
    assert row["history"][0]["authentication_failed"] and row["history"][0]["account"]=="operator"
    assert "sensitive" not in json.dumps(row)


def test_queue_context_keeps_overlaps_and_approvals_separate(reviewed, lab, monkeypatch):
    import json
    from app.device_review import queue, ReviewDecision
    path, root, sid, add, report = reviewed
    allow(path, sid, entries=("192.0.2.0/24",))
    peer = queue(path, root)["rows"][0]
    approve = ReviewDecision(fingerprint=peer["fingerprint"], revision=0, approve=True)
    queue(path, root, change=approve, actor="analyst")
    before = queue(path, root)
    other = create_network_scope(path, label="Training", created_by="admin")["scope_id"]
    add("d", other, "192.0.2.1", report.replace("switch1", "second"))
    add("e", other, "192.0.2.3", report.replace("IP address: 192.0.2.7", ""))
    settings = dict(lab[3], preferred_scope_id=other, username="private-account", device_name="Other edge")
    create_device_collection_profile(path, name="private-profile", description="", created_by="admin",
                                     settings=settings)
    monkeypatch.setattr(dc, "auth_enabled", lambda: True)
    monkeypatch.setattr(dc, "DB_PATH", path)
    monkeypatch.setattr(dc, "CONFIG_DIR", root)
    req = Request({"type":"http", "scheme":"https", "state":{}})
    for role in ("admin", "analyst"):
        req.state.analyst = dict(role=role, username="reviewer")
        response = dc.device_review_queue(req)
        assert response.headers["cache-control"] == "no-store"
        result = json.loads(response.body)
        current = [row for row in result["rows"] if row["scope_id"] == sid]
        extra = [row for row in result["rows"] if row["scope_id"] == other]
        assert len(current) == 2 and len(extra) == 4
        assert current[0]["decision"]["approved"] and current[0]["fingerprint"] == peer["fingerprint"]
        assert all(row["scope_label"] == "Training" and row["status"] == "evidence" for row in extra)
        assert all(not row["profiles"] and not row.get("fingerprint") and not row.get("decision")
                   and not row.get("assessment") for row in extra)
        assert "private-" not in json.dumps(extra) and "unrelated" not in json.dumps(result)
        second, = [row for row in extra if row["address"] == peer["address"]]
        assert second["name"] == "second" and second["reports"][0]["source"]["run"] == "d"*32
        assert extra[0]["profile_labels"] == [{"label":"Other edge","vendor":"vyos"}]
        assert queue(path, root) == before
    for role in ("viewer", "individual"):
        req.state.analyst = dict(role=role, username="restricted")
        req.state.managed_plan = ("other",)
        with pytest.raises(HTTPException) as denied:
            dc.device_review_queue(req)
        assert denied.value.status_code == 403
    from app.network_scopes import archive_network_scope
    archive_network_scope(path, other, expected_version=1, archived_by="admin", reason="End exercise")
    assert len(queue(path, root, include_context=True)["rows"]) == 2


@pytest.mark.parametrize('field,value', [
    ('device_name', {'username':'private-field'}), ('device_types', [{'account':'private-field'}]),
    ('vendor', ['private-field']), ('device_type', {'value':'private-field'}),
    ('operation', ['private-field']), ('collection_safety_setup', ['private-field']),
    ('completed_at', {'invalid':'private-field'}), ('status', {'detail':'private-field'}),
])
def test_queue_context_skips_damaged_metadata(reviewed, field, value):
    import json
    from app.device_review import queue, ReviewDecision
    path, root, sid, add, report = reviewed
    allow(path, sid, entries=("192.0.2.0/24",))
    peer = queue(path, root)["rows"][0]
    approve = ReviewDecision(fingerprint=peer["fingerprint"], revision=0, approve=True)
    queue(path, root, change=approve, actor="analyst")
    approved = queue(path, root)
    assert approved["rows"][0]["status"] == "approved"
    visible = queue(path, root, include_context=True)["rows"]
    other = create_network_scope(path, label="Training", created_by="admin")["scope_id"]
    add("d", other, "192.0.2.33", report)
    manifest = root / ("d"*32) / "manifest.json"
    manifest.write_text(json.dumps({**json.loads(manifest.read_text()), field:value}))
    before = manifest.read_bytes()
    result = queue(path, root, include_context=True)
    assert result["warnings"] and "private-field" not in json.dumps(result)
    assert len(result["rows"]) == 2 and all(row["scope_id"] == sid for row in result["rows"])
    if field == "collection_safety_setup":
        assert all(row["status"] == "blocked" for row in result["rows"])
    else:
        assert queue(path, root) == approved
        assert result["rows"] == visible
    if field in ("operation", "status"):
        from app.network_evidence_cache import select_map_configuration_records
        assert select_map_configuration_records(root)[1]
    assert manifest.read_bytes() == before


def test_queue_context_damaged_history_is_partial(reviewed):
    import json
    import sqlite3
    from app.device_review import queue
    path, root, sid, *_ = reviewed
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE device_contact_runs(run_id,state,completed_at,terminal_manifest_json,operation_kind)")
        for i, payload in enumerate(("{", '[]', '{"collection_safety_setup":[1]}',
                                     '{"username":{"other":"private-field"}}')):
            db.execute("INSERT INTO device_contact_runs VALUES(?,?,?,?,?)",
                       (str(i)*32, "failed", str(i), payload, "interactive_configuration_pull"))
    result = queue(path, root, include_context=True)
    assert len(result["rows"]) == 2 and all(not row["history"] for row in result["rows"])
    assert any("history" in warning for warning in result["warnings"])
    assert "private-field" not in json.dumps(result)


def test_queue_context_malformed_other_scope_does_not_block_approval(reviewed, lab, monkeypatch):
    import sqlite3
    import json
    from app import device_review as dr
    path, root, sid, *_ = reviewed
    allow(path, sid, entries=("192.0.2.0/24",))
    peer = dr.queue(path, root)["rows"][0]
    approve = dr.ReviewDecision(fingerprint=peer["fingerprint"], revision=0, approve=True)
    dr.queue(path, root, change=approve, actor="reviewer")
    baseline = dr.queue(path, root)
    other = create_network_scope(path, label="Other", created_by="admin")["scope_id"]
    create_device_collection_profile(path, name="Held", description="", created_by="admin",
                                     settings=dict(lab[3], preferred_scope_id=other))
    original = dr._snapshot
    def damaged(record):
        profile = original(record)
        if profile["settings"]["preferred_scope_id"] == other:
            profile["settings"]["device_name"] = {"account": "never-output"}
        return profile
    monkeypatch.setattr(dr, "_snapshot", damaged)
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE device_contact_runs(run_id,state,completed_at,terminal_manifest_json,operation_kind)")
        run = "0"*32
        payload = dict(run_id=run, device_address=peer["address"], username={"private":"never-output"},
                       collection_safety_setup={"scope_id":other})
        db.execute("INSERT INTO device_contact_runs VALUES(?,?,?,?,?)",
                   (run, "failed", "2026-12-01", json.dumps(payload), "interactive_configuration_pull"))
    assert dr.queue(path, root) == baseline
    combined = dr.queue(path, root, include_context=True)
    assert combined["warnings"] and "never-output" not in json.dumps(combined)
    approved = combined["rows"][0]
    assert approved["status"] == "approved" and approved["fingerprint"] == peer["fingerprint"]
    assert approved["decision"] == baseline["rows"][0]["decision"]

    from app import device_observations
    device_observations.init_device_observation_storage(path)
    monkeypatch.setattr(device_observations, "_current_assignment",
                        lambda db, key: {"scope_id": other} if key == run else None)
    with sqlite3.connect(path) as db:
        broken = dict(payload, collection_safety_setup=[sid])
        db.execute("UPDATE device_contact_runs SET terminal_manifest_json=? WHERE run_id=?",
                   (json.dumps(broken), run))
    assert dr.queue(path, root) == baseline
    assert dr.queue(path, root, include_context=True) == combined


@pytest.mark.parametrize("in_active_scope", [False, True])
def test_queue_context_damaged_original_scope_uses_current_assignment(reviewed, monkeypatch, in_active_scope):
    import json
    from app import device_observations, device_review
    path, root, sid, add, report = reviewed
    allow(path, sid, entries=("192.0.2.0/24",))
    other = create_network_scope(path, label="Training", created_by="admin")["scope_id"]
    device_observations.init_device_observation_storage(path)
    before = device_review.queue(path, root)
    assigned = sid if in_active_scope else other
    add("d", other, "192.0.2.33", report)
    manifest = root / ("d"*32) / "manifest.json"
    manifest.write_text(json.dumps({**json.loads(manifest.read_text()),
                                    "collection_safety_setup": ["private-field"]}))
    data = manifest.read_bytes()
    monkeypatch.setattr(device_observations, "_current_assignment", lambda db, run:
                        {"scope_id": assigned, "authority_revision": 1} if run == "d"*32 else None)
    result = device_review.queue(path, root, include_context=True)
    assert result["warnings"] and "private-field" not in json.dumps(result)
    assert len(result["rows"]) == 2
    if in_active_scope:
        assert all(row["status"] == "blocked" for row in result["rows"])
    else:
        assert device_review.queue(path, root) == before
    assert manifest.read_bytes() == data
