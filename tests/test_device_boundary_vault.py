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
        manifest={},plan=None,fence=SimpleNamespace(assert_contact_allowed=fence),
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
