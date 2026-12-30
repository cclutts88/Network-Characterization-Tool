"""Synthetic sessions, scopes, enrolled profiles and retained results. No network access."""
import json
import os
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app import auth, device_configs as dc, main
from app.device_collection_profiles import create_device_collection_profile
from app.device_contact_work import init_device_contact_work_storage
from app.network_scopes import archive_network_scope, create_network_scope, update_network_scope


@pytest.fixture
def lab(monkeypatch, tmp_path):
    from test_inventory_review import InventoryReview
    fixture = InventoryReview()
    fixture.setUp()
    path = fixture.path
    for module in (dc, main):
        monkeypatch.setattr(module, "DB_PATH", path)
        monkeypatch.setattr(module, "CONFIG_DIR", path.parent / "device-configs")
    monkeypatch.setattr(main, "DATA_DIR", path.parent)
    monkeypatch.setenv("NCT_AUTH_MODE", "disabled")
    monkeypatch.setenv("NCT_RETIREMENT_GUARD_MODE", "disabled")
    monkeypatch.setattr(auth, "PASSWORD_ROUNDS", 1000)
    auth.init_auth_storage(path)
    from app.individual_access import initialize
    from app.custom_roles import initialize_roles
    from app.database import connect_database
    with connect_database(path) as connection:
        initialize(connection)
        initialize_roles(connection)
        from app.individual_access import initialize_network_limits
        initialize_network_limits(connection)
    init_device_contact_work_storage(path)
    monkeypatch.setenv("NCT_AUTH_MODE", "local")
    key = tmp_path / "key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    monkeypatch.setenv("NCT_VAULT_KEY_FILE", str(key))
    fixture.key = key
    fixture.other = create_network_scope(path, label="Restricted", created_by="lead")["scope_id"]
    fixture.password = os.urandom(16).hex()
    for name, role in (("lead","admin"), ("alex","individual"), ("legacy","analyst"), ("fixture","individual")):
        auth.create_user(path, username=name, display_name=name, role=role,
                         password=fixture.password, created_by="lead")
    for scope, label in ((fixture.scope, "Core"), (fixture.other, "Other")):
        create_device_collection_profile(path, name=label, description="", created_by="lead", settings=dict(
            vendor="vyos", device_address="192.0.2.1", device_type="router", device_types=["router"],
            preferred_scope_id=scope, username="fixture", ssh_port=22, device_name=label, additional_commands=[]))

    def client(name="alex"):
        c = TestClient(main.app, base_url="https://testserver")
        c.cookies.set(auth.SESSION_COOKIE, auth.create_session(path, name)[0])
        return c

    fixture.client = client
    fixture.admin = client("lead")
    fixture.url = lambda action: "/api/access/"+action+"?scope="+fixture.scope
    fixture.edit = fixture.url("edit")+"&username=alex"
    fixture.body = dict(previous_role="individual", rights=["devices"], profiles={}, revision=0,
                        independent=False, policy_revision=0, reason="Training")
    monkeypatch.setattr(dc, "available_interfaces", lambda: {"test0"})
    yield fixture
    fixture.doCleanups()


def test_grants(lab):
    c = lab.client()
    assert c.get("/api/access/context").json()["scopes"] == []
    for endpoint in ("/admin/users", "/api/auth/users", "/network-map", "/api/analysis/network/page",
                     lab.edit, lab.url("workspace"), lab.url("hosts")+"&area=inventory"):
        assert c.get(endpoint).status_code == 403
    a = lab.admin
    assert c.post(lab.edit, json=lab.body).status_code == 403
    assert a.post(lab.edit, json=dict(lab.body, rights=["self"])).status_code == 422
    assert a.post(lab.edit, json=dict(lab.body, rights=["everything"])).status_code == 422
    assert a.post(lab.edit, json=lab.body).status_code == 200
    assert c.get("/api/access/context").status_code == 401
    assert a.post(lab.edit, json=lab.body).status_code == 409
    c = lab.client()
    assert len(c.get("/api/access/context").json()["scopes"]) == 1
    data = c.get(lab.url("workspace"))
    assert data.json()["accounts"] == [] and data.headers["cache-control"] == "no-store"
    assert c.get(lab.url("workspace").replace(lab.scope,lab.other)).status_code == 403
    assert c.get(lab.url("arkime")).status_code == 403
    assert a.post(lab.edit.replace("alex","lead"), json=lab.body).status_code == 403
    legacy = lab.edit.replace("alex","legacy")
    body = dict(lab.body, previous_role="analyst")
    assert a.post(legacy,json=body).status_code == 409
    assert a.post(legacy,json=dict(body,convert=True)).status_code == 200
    assert lab.client("legacy").get("/api/auth/users").status_code == 403


def enroll(lab):
    a = lab.admin
    row, = a.get(lab.edit).json()["accounts"]
    secret = os.urandom(12).hex()
    change = dict(profile=row["id"], revision=0, action="add", password=secret, binding=row["binding"])
    response = a.post(lab.url("account"), json=change)
    assert response.status_code == 200, response.text
    info = a.get(lab.edit)
    assert secret not in info.text and secret.encode() not in (
        lab.path.parent/".nct-device-vault"/"vault.sqlite3").read_bytes()
    row, = info.json()["accounts"]
    assert row["available"]
    profiles = {row["id"]:row["assignment"]}
    assert a.post(lab.edit, json=dict(lab.body, profiles=profiles,
        rights=["devices","single","batch","use"])).status_code == 200
    return change, dict(mode="single", accounts=profiles, interface="test0", reason="Training")


def test_session(lab):
    change, plan = enroll(lab)
    c, other = lab.client(), lab.client()
    unlock = lab.url("unlock")
    pwd = dict(password=lab.password)
    assert c.post(unlock,json=dict(pwd, bad=True)).status_code == 422
    assert lab.password not in c.post(unlock,json=dict(pwd,bad=True)).text
    assert c.post(lab.url("account"),json=change).status_code == 403
    assert c.post(lab.url("preview"),json=plan).status_code == 403
    assert c.post(unlock,json=dict(password="wrong")).status_code == 403
    assert c.post(unlock,json=pwd).status_code == 200
    assert not other.get(lab.url("workspace")).json()["unlocked"]
    preview = c.post(lab.url("preview"),json=plan)
    assert preview.status_code == 200, preview.text
    start = dict(plan, confirmation=preview.json()["confirmation"])
    with (patch.object(dc,"start_interactive_session", return_value={"status":"completed"}) as start_contact,
          patch("app.access_routes.trust_file_present", return_value=True)):
        assert c.post(lab.url("start"),json=dict(start, mode="batch")).status_code == 409
        with patch("app.access_routes.trust_file_present",return_value=False):
            assert c.post(lab.url("start"),json=start).status_code==409
        start["confirmation"]=c.post(lab.url("preview"),json=plan).json()["confirmation"]
        assert c.post(lab.url("start"),json=start).status_code == 200
        assert c.post(lab.url("start"),json=start).status_code == 409
        assert start_contact.call_count == 1
        from app.session_vault import authorize_plan
        p, request = start_contact.call_args.args
        authorize_plan(request, p)
        assert c.post(lab.url("lock"),json={}).status_code == 200
        assert c.post(lab.url("preview"),json=plan).status_code == 403
        assert c.post(unlock,json=pwd).status_code == 200
        stale_plan=dict(plan,confirmation=c.post(lab.url("preview"),json=plan).json()["confirmation"])
        lab.boundary(2, ["192.0.2.2/32"])
        assert not c.get(lab.url("workspace")).json()["unlocked"]
        lab.boundary(3, ["192.0.2.1/32"])
        assert c.post(unlock,json=pwd).status_code == 200
        assert c.post(lab.url("start"),json=stale_plan).status_code==409
        assert lab.admin.post(lab.url("account"),json=dict(change,action="replace",revision=1)).status_code == 200
        assert not c.get(lab.url("workspace")).json()["accounts"]
        assert c.post(unlock,json=pwd).status_code == 200
        assert c.post(lab.url("preview"),json=plan).status_code == 409
        assert lab.admin.post(lab.url("account"),json=dict(change,action="revoke",revision=2)).status_code == 200
        assert not lab.admin.get(lab.edit).json()["accounts"][0]["available"]
        assert start_contact.call_count == 1


def test_policy(lab):
    from fastapi import HTTPException
    from mass_result_asgi import seed
    from app import device_publication
    root = lab.path.parent/"device-configs"
    run = seed(lab,root)
    url = lab.edit.replace("alex","fixture")
    body = dict(lab.body,rights=["devices","publish","self"])
    from types import SimpleNamespace
    with (patch.object(main,"_latest_network_evidence",return_value=lab.model),
          patch.object(main,"_capture_network_evidence_snapshot", return_value=SimpleNamespace(key=lab.model["source_revision"]))):
        assert lab.admin.post(url,json=body).status_code == 200
        c = lab.client("fixture")
        assert c.get(lab.url("workspace")).json()["devices"]["192.0.2.1"][0]["run"] == run
        target = lab.url("result")+"&run="+run
        result = c.get(target).json()
        assert "token" in result and "files" not in result, result
        assert c.get(target+"&filename=config.txt").status_code == 403
        assert lab.admin.post(lab.edit,json=dict(lab.body,independent=True)).status_code == 200
        blocked = c.get(target).json()
        assert "token" not in blocked and "device_name" not in blocked and "authorized reviewer" in blocked["detail"]
        with patch.object(main, "_latest_network_evidence", return_value={"hosts": []}):
            unsupported = c.get(target).json()
            assert "single matching inventory row" in unsupported["detail"]
            assert not {"token", "choices", "identity"}.intersection(unsupported)
        change = dict(token=result["token"],roles=result["choices"],confirm_unknown=True,reason="Local evidence")
        assert c.post(lab.url("publish")+"&run="+run,json=change).status_code == 403
        with pytest.raises(HTTPException) as err:
            device_publication.review(run, actor="fixture",change=device_publication.PublishDecision(**change),
                                      session_token=c.cookies[auth.SESSION_COOKIE])
        assert err.value.status_code == 403
        # A different reviewer can publish this same attempt, without vault use.
        permissions=dict(lab.body,revision=1,policy_revision=1,independent=True,rights=["devices","publish","files"])
        assert lab.admin.post(lab.edit,json=permissions).status_code==200
        second=lab.client()
        fresh=second.get(target).json()
        assert fresh["device_name"] == "Lab" and fresh["address"] == "192.0.2.1"
        assert "router-config.txt" in fresh["files"]
        source = root / run / "router-config.txt"
        original = source.read_bytes()
        download = second.get(target+"&filename=router-config.txt")
        assert download.status_code == 200
        assert download.headers["content-disposition"].startswith("attachment;")
        assert download.content == original == source.read_bytes()
        with patch("app.derived_jobs.start_derived_job_worker"):
            approved=second.post(lab.url("publish")+"&run="+run,json=dict(change,token=fresh["token"]))
        assert approved.status_code==200, approved.text
        assert not second.get(lab.url("workspace")).json()["devices"]


def test_access_migration(tmp_path, monkeypatch):
    from app import schema_compatibility as schema, individual_access
    from app.database import connect_database
    from test_evidence_retirement import _source_v8
    db = _source_v8(tmp_path)
    for version in range(9,17):
        step = schema.begin_schema_migration(db)
        assert step.target_schema_version == version
        schema.complete_schema_migration(db, step)
    backup = tmp_path / "saved.db"
    with connect_database(db) as src, connect_database(backup) as dest:
        src.backup(dest)
    upgrade = schema.begin_schema_migration(db)
    assert upgrade.target_schema_version == 17
    init = individual_access.initialize
    def interrupt(connection):
        init(connection)
        raise RuntimeError("Simulated interruption")
    with monkeypatch.context() as p:
        p.setattr(individual_access,"initialize",interrupt)
        with pytest.raises(RuntimeError) as exc:
            schema.complete_schema_migration(db, upgrade)
    schema.fail_schema_migration(db, upgrade, exc.value)
    schema.complete_schema_migration(db, schema.begin_schema_migration(db))
    roles = schema.begin_schema_migration(db)
    assert roles.target_schema_version == 18
    schema.complete_schema_migration(db, roles)
    before_limits = tmp_path / "v18.db"
    with connect_database(db) as src:
        src.execute("INSERT INTO analyst_users VALUES ('legacy18','Test','individual','test','test',1,'t','admin')")
        src.execute("INSERT INTO network_scopes VALUES ('old','Old','old','',1,1,'t','a','t','a',NULL,NULL,0)")
        src.execute("INSERT INTO custom_roles VALUES (100,'Team','team','',2,?)", ('["nmap"]',))
        src.execute("INSERT INTO role_links VALUES ('legacy18','old',100,'[]','[]')")
        src.execute("INSERT INTO individual_grants VALUES ('legacy18','old',8,?,?)", ('["nmap"]', '{"saved":"v1"}'))
    with connect_database(db) as src, connect_database(before_limits) as dest:
        src.backup(dest)
    limits = schema.begin_schema_migration(db)
    assert limits.target_schema_version == 19
    init = individual_access.initialize_network_limits
    with monkeypatch.context() as p:
        p.setattr(individual_access, "initialize_network_limits", interrupt)
        with pytest.raises(RuntimeError) as exc:
            schema.complete_schema_migration(db, limits)
    schema.fail_schema_migration(db, limits, exc.value)
    with connect_database(db) as src:
        assert "network_limits" not in [r[1] for r in src.execute("PRAGMA table_info(individual_grants)")]
    schema.complete_schema_migration(db, schema.begin_schema_migration(db))
    assert schema.begin_schema_migration(db) is None
    with connect_database(db) as src, connect_database(before_limits) as saved:
        assert individual_access.grant(src, "legacy18", "old") == dict(
            revision=8, networks=None, rights=["nmap"], profiles={"saved":"v1"})
        for table in ("role_links", "custom_roles", "analyst_users", "managed_accounts"):
            assert list(src.execute("SELECT * FROM "+table)) == list(saved.execute("SELECT * FROM "+table))
    with monkeypatch.context() as p:
        p.setattr(schema, "MIGRATION_PLAN", schema.MIGRATION_PLAN[:18])
        p.setattr(schema, "MIGRATION_ID", schema.CUSTOM_ROLES_MIGRATION_ID)
        p.setattr(schema, "WRITABLE_SCHEMA_VERSION", 18)
        p.setattr(schema, "SCHEMA_CONTRACT_VERSION", 18)
        p.setattr(schema, "READABLE_SCHEMA_VERSIONS", tuple(range(1,19)))
        with pytest.raises(schema.SchemaCompatibilityError):
            schema.begin_schema_migration(db)
        restored = tmp_path / "restored.db"
        with connect_database(before_limits) as saved, connect_database(restored) as dest:
            saved.backup(dest)
        assert schema.begin_schema_migration(restored) is None
        with connect_database(restored) as dest:
            assert dest.execute("SELECT revision FROM individual_grants WHERE username='legacy18'").fetchone()[0] == 8
    with monkeypatch.context() as p:
        p.setattr(schema,"MIGRATION_PLAN",schema.MIGRATION_PLAN[:16])
        p.setattr(schema,"MIGRATION_ID",schema.VYOS_ARP_MIGRATION_ID)
        p.setattr(schema,"WRITABLE_SCHEMA_VERSION",16)
        p.setattr(schema,"SCHEMA_CONTRACT_VERSION",16)
        p.setattr(schema,"READABLE_SCHEMA_VERSIONS",tuple(range(1,17)))
        with pytest.raises(schema.SchemaCompatibilityError):
            schema.begin_schema_migration(db)
        assert schema.begin_schema_migration(backup) is None


def test_interruption_and_concurrent_changes(lab):
    from app.database import connect_database
    from concurrent.futures import ThreadPoolExecutor
    change, plan = enroll(lab)
    c = lab.client()
    with patch("app.session_vault.audit",side_effect=RuntimeError("Power loss")):
        with pytest.raises(RuntimeError):
            lab.admin.post(lab.url("account"), json=dict(change, action="replace", revision=1))
    assert lab.admin.get(lab.edit).json()["accounts"][0]["revision"] == 1
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _:lab.client().post(lab.url("unlock"),json={"password":"bad"}).status_code,range(8)))
    assert sorted(codes)==[403]*5+[429]*3
    with connect_database(lab.path) as db:
        db.execute("PRAGMA journal_mode=WAL")
    assert lab.admin.post(lab.edit,json=dict(lab.body,revision=1,rights=["inventory"])).status_code == 200
    c = lab.client()
    def revoke(*args,**kwargs):
        assert lab.admin.post(lab.edit,json=dict(lab.body,revision=2,rights=[])).status_code == 200
        return {"items":[{"ip":"192.0.2.1","last_observed":"now","selection":None}],"has_more":False}
    with patch("app.scoped_hostname_inventory.page_scoped_hostnames",side_effect=revoke):
        response=c.get(lab.url("hosts")+"&area=inventory")
    assert response.status_code == 409 and "192.0.2.1" not in response.text



def test_fresh_signin_and_restart(tmp_path):
    import subprocess
    import sys
    env = dict(os.environ, ANALYZER_DATA_DIR=str(tmp_path/"data"), NCT_AUTH_MODE="local",
               NCT_BOOTSTRAP_ADMIN="training", NCT_BOOTSTRAP_PASSWORD=os.urandom(20).hex(),
               NCT_BOOTSTRAP_PASSWORD_FILE="", NCT_ACTIVE_COLLECTION_MODE="disabled",
               NCT_RETIREMENT_GUARD_MODE="disabled", NCT_COOKIE_SECURE="1")
    script = """
from app import main,auth
from app.network_scopes import create_network_scope
from fastapi.testclient import TestClient
import os
password=os.environ["NCT_BOOTSTRAP_PASSWORD"]
with TestClient(main.app,base_url="https://testserver") as c:
    def login(name):
        r=c.post("/api/auth/login",json={"username":name,"password":password})
        assert r.status_code==200,r.text
    if os.environ["PHASE"]=="seed":
        login("training")
        assert "Edit access" in c.get("/admin/users").text
        assert "Grant a whole section" in c.get("/help/how-nct-works").text
        assert "Grant all in this section" in c.get("/access").text
        scope=create_network_scope(main.DB_PATH,label="Allowed",created_by="training")["scope_id"]
        create_network_scope(main.DB_PATH,label="Outside",created_by="training")
        r=c.post("/api/auth/users",json=dict(username="individual",display_name="Training user",password=password))
        assert r.json()["role"]=="individual",r.text
        roles=c.get("/api/access/context").json()["groups"]["Visible pages"]
        r=c.post("/api/access/edit",params=dict(scope=scope,username="individual"),
            json=dict(previous_role="individual",revision=0,policy_revision=0,independent=True,
                      rights=list(roles),profiles={},reason="View only"))
        assert r.status_code==200,r.text
        c.post("/api/auth/logout")
    login("individual")
    assert c.get("/").url.path=="/access"
    help_text = c.get("/help/how-nct-works").text
    assert "Start in My workspace" in help_text and "Grant a whole section" not in help_text
    scope,=c.get("/api/access/context").json()["scopes"]
    assert scope["label"]=="Allowed"
    for endpoint in ("workspace","library","hosts?area=map","hosts?area=inventory","hosts?area=names","arkime"):
        r=c.get("/api/access/"+endpoint+("&" if "?" in endpoint else "?")+"scope="+scope["scope_id"])
        assert r.status_code==200 and "Outside" not in r.text,(endpoint,r.text)
    assert c.get("/api/analysis/network/page").status_code==403
"""
    for phase in ("seed","restart"):
        subprocess.run([sys.executable,"-c",script], env=dict(env,PHASE=phase), check=True, timeout=90)

def test_trust_list_is_exact_for_the_whole_plan(tmp_path, monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace
    from app.access_routes import trust_file_present
    path = tmp_path / "pins"
    device = SimpleNamespace(device_address="192.0.2.4", ssh_port=22)
    other = SimpleNamespace(device_address="192.0.2.4", ssh_port=2222)
    with monkeypatch.context() as p:
        p.setattr("pathlib.Path", lambda _: path)
        assert not trust_file_present([device])
        path.write_text("")
        assert not trust_file_present([device])
        if os.geteuid() != 0:
            return
        line = "192.0.2.4 ssh-ed25519 placeholder\n"
        path.write_text(line)
        path.chmod(0o400)
        assert trust_file_present([device])
        assert not trust_file_present([device, other])
        path.chmod(0o600)
        path.write_text(line + "[192.0.2.4]:2222 ssh-ed25519 placeholder\n")
        assert trust_file_present([device, other])
        for extra in (line, "* ssh-ed25519 placeholder\n"):
            path.write_text(line + extra)
            assert not trust_file_present([device])


def test_protected_key_copy_is_required_for_existing_entries(lab):
    change, plan = enroll(lab)
    key = lab.key.read_bytes()
    user = lab.client()
    assert user.post(lab.url("unlock"), json=dict(password=lab.password)).status_code == 200
    def allowed():
        return user.post(lab.url("preview"), json=plan).status_code
    assert allowed() == 200
    for bad in (os.urandom(32), b"short"):
        lab.key.write_bytes(bad)
        assert allowed() == 503
    lab.key.write_bytes(key)
    lab.key.chmod(0o644)
    assert allowed() == 503
    lab.key.unlink()
    assert allowed() == 503
    lab.key.write_bytes(key)
    lab.key.chmod(0o400)
    assert allowed() == 200


def _all_scopes(lab, username="alex", rights=("inventory",)):
    review = lab.admin.get(lab.edit.replace("username=alex", "username=" + username)).json()["review"]
    return "/api/access/apply-all?username=" + username, dict(
        snapshot=review["snapshot"], rights=list(rights), reason="  Scope training  ")


def test_all_scopes_authority_and_explicit_role_conversion(lab):
    url, body = _all_scopes(lab, "legacy")
    legacy = lab.client("legacy")
    for client in (legacy, lab.client()):
        assert client.post(url, json=dict(body, convert=True)).status_code == 403
    assert lab.admin.post(url.replace("legacy", "lead"), json=body).status_code == 403
    assert lab.admin.post(url.replace("legacy", "alex"), json=body).status_code == 409
    assert lab.admin.post(url, json=body).status_code == 409
    assert legacy.get("/api/auth/me").json()["analyst"]["role"] == "analyst"
    for invalid in (dict(profiles={}), dict(independent=False), dict(reason=" "),
                    dict(rights=["unknown"]), dict(rights=["self"]), dict(rights=["devices", "single"])):
        assert lab.admin.post(url, json=dict(body, convert=True, **invalid)).status_code == 422
    assert lab.admin.post(url, json=dict(body, convert=True)).json() == {"saved": True, "changed": 2}
    assert legacy.get("/api/auth/me").status_code == 401
    assert lab.client("legacy").get("/api/auth/me").json()["analyst"]["role"] == "individual"


def test_all_scopes_review_is_personal_and_skips_unchanged_scopes(lab):
    auth.create_user(lab.path, username="reviewer", display_name="Reviewer", role="admin",
                     password=lab.password, created_by="lead")
    reviewer = lab.client("reviewer")
    assert lab.admin.post(lab.edit, json=lab.body).status_code == 200
    prior = lab.admin.get(lab.edit).json()
    url, body = _all_scopes(lab, rights=["devices"])
    assert reviewer.post(url, json=body).status_code == 409
    assert lab.admin.post(url.replace("alex", "reviewer"), json=body).status_code == 403
    assert lab.admin.post(url, json=body).json() == {"saved": True, "changed": 1}
    current = lab.admin.get(lab.edit).json()
    assert current["grant"] == prior["grant"] and current["history"] == prior["history"]
    assert lab.admin.post(url, json=body).status_code == 409


def test_all_scopes_preference_audit_and_membership(lab):
    from app.database import connect_database
    excluded = create_network_scope(lab.path, label="Archived", created_by="lead")["scope_id"]
    archive_network_scope(lab.path, excluded, expected_version=1, archived_by="lead", reason="Retired")
    assert lab.admin.get("/api/access/context").json()["preferred"] == lab.scope
    assert lab.admin.post(lab.edit.replace(lab.scope, lab.other), json=lab.body).status_code == 200
    first, second, untouched = lab.client(), lab.client(), lab.client("fixture")
    limited = first.get("/api/access/context").json()
    assert limited["preferred"] is None and lab.scope not in json.dumps(limited)
    url, body = _all_scopes(lab)
    assert lab.admin.post(url, json=body).json() == {"saved": True, "changed": 2}
    for client in (first, second):
        assert client.get("/api/access/context").status_code == 401
    assert untouched.get("/api/access/context").status_code == 200
    future = create_network_scope(lab.path, label="Future", created_by="lead")["scope_id"]
    user = lab.client()
    context = user.get("/api/access/context").json()
    assert context["preferred"] == lab.scope
    assert {item["scope_id"] for item in context["scopes"]} == {lab.scope, lab.other}
    for scope in (excluded, future):
        assert user.get("/api/access/workspace", params={"scope": scope}).status_code == 403
    with connect_database(lab.path) as db:
        rows = db.execute("SELECT scope_id,rights,revision FROM individual_grants WHERE username='alex'")
        assert {s: (json.loads(r), v) for s, r, v in rows} == {
            lab.scope: (["inventory"], 1), lab.other: (["inventory"], 2)}
        changes = db.execute("SELECT scope_id,detail FROM access_events WHERE action='change access' "
                             "AND actor='lead' AND subject='alex' ORDER BY seq DESC LIMIT 2")
        events = {s: json.loads(detail) for s, detail in changes}
    assert set(events) == {lab.scope, lab.other}
    assert events[lab.other]["before"]["rights"] == ["devices"]
    assert events[lab.scope]["before"]["rights"] == []
    assert all(e["reason"] == "Scope training" and e["rights"] == ["inventory"] for e in events.values())


@pytest.mark.parametrize("changed", ["created", "archived", "renamed", "policy", "grant"])
def test_all_scopes_requires_current_review(lab, changed):
    url, body = _all_scopes(lab)
    if changed == "created":
        create_network_scope(lab.path, label="Added", created_by="lead")
    elif changed == "archived":
        archive_network_scope(lab.path, lab.other, expected_version=1, archived_by="lead", reason="Retired")
    elif changed == "renamed":
        update_network_scope(lab.path, lab.other, expected_version=1, updated_by="lead",
                             label="Updated", reason="New label")
    else:
        edit = lab.edit.replace(lab.scope, lab.other)
        if changed == "policy":
            edit = edit.replace("username=alex", "username=fixture")
        assert lab.admin.post(edit, json=dict(lab.body, independent=changed == "policy")).status_code == 200
    user = lab.client()
    current = lab.admin.get(lab.edit).json()["review"]
    assert current["snapshot"] != body["snapshot"]
    assert lab.admin.post(url, json=body).status_code == 409
    assert lab.admin.get(lab.edit).json()["review"] == current
    assert user.get("/api/access/context").status_code == 200


def test_all_scopes_failure_rolls_back_role_sessions_grants_and_audit(lab):
    from app import individual_access
    from app.database import connect_database
    user = lab.client("legacy")
    url, body = _all_scopes(lab, "legacy")
    real_audit = individual_access.audit
    recorded = []

    def interrupt(db, who, subject, scope, action, **details):
        real_audit(db, who, subject, scope, action, **details)
        recorded.append(scope)
        if len(recorded) == 2:
            raise RuntimeError("Synthetic interruption")

    with patch.object(individual_access, "audit", interrupt), pytest.raises(RuntimeError, match="Synthetic"):
        lab.admin.post(url, json=dict(body, convert=True))
    assert set(recorded) == {lab.scope, lab.other}
    assert user.get("/api/auth/me").json()["analyst"]["role"] == "analyst"
    with connect_database(lab.path) as db:
        assert not db.execute("SELECT 1 FROM individual_grants WHERE username='legacy'").fetchone()
        assert not db.execute("SELECT 1 FROM access_events WHERE subject='legacy'").fetchone()
    assert lab.admin.post(url, json=dict(body, convert=True)).json()["changed"] == 2


def test_all_scopes_keeps_assignments_local_and_requires_confirmed_removal(lab):
    _, plan = enroll(lab)
    other = lab.edit.replace(lab.scope, lab.other)
    assert lab.admin.post(other, json=dict(lab.body, independent=True)).status_code == 200
    rights = ["devices", "single", "batch", "use", "publish", "self"]
    url, body = _all_scopes(lab, rights=rights)
    assert lab.admin.post(url, json=body).json()["changed"] == 2
    here, there = (lab.admin.get(path).json() for path in (lab.edit, other))
    assert here["grant"]["profiles"] == plan["accounts"] and there["grant"]["profiles"] == {}
    assert here["rule"] == {"required": False, "revision": 0}
    assert there["rule"] == {"required": True, "revision": 1}
    user = lab.client()
    _, unchanged = _all_scopes(lab, rights=rights)
    assert lab.admin.post(url, json=unchanged).status_code == 422
    with patch.object(dc, "start_interactive_session") as contact:
        assert user.post(lab.url("unlock"), json={"password": lab.password}).status_code == 200
        assert user.post(lab.url("preview"), json=plan).status_code == 200
        def other_url(action):
            return lab.url(action).replace(lab.scope, lab.other)

        assert user.get(other_url("workspace")).json()["accounts"] == []
        assert user.post(other_url("unlock"), json={"password": lab.password}).status_code == 403
        for mode in ("single", "batch"):
            denied = dict(plan, mode=mode)
            assert user.post(other_url("preview"), json=denied).status_code == 403
            assert user.post(other_url("start"), json=dict(denied, confirmation="unused")).status_code == 403
        contact.assert_not_called()
    _, remove = _all_scopes(lab, rights=[])
    assert lab.admin.post(url, json=remove).status_code == 422
    assert user.get(lab.url("workspace")).json()["unlocked"]
    assert lab.admin.post(url, json=dict(remove, clear_assignments=True)).json()["changed"] == 2
    assert user.get("/api/access/context").status_code == 401
    assert lab.client().get("/api/access/context").json()["scopes"] == []
    assert lab.admin.get(lab.edit).json()["grant"]["profiles"] == {}
    assert lab.admin.get(other).json()["rule"] == there["rule"]
    assert lab.admin.get(lab.edit).json()["accounts"][0]["available"]


def test_scope_picker_uses_current_review_for_named_and_all_scopes(lab):
    page = lab.admin.get("/access?user=alex").text
    assert 'id="allScopes"' not in page and "All active scopes (" in page
    assert "select All active scopes from the same dropdown" in lab.admin.get("/help/how-nct-works").text
    url, stale = _all_scopes(lab)
    update_network_scope(lab.path, lab.other, expected_version=1, updated_by="lead",
                         label="All active scopes (2)", reason="Check name collision")
    assert lab.admin.post(url, json=stale).status_code == 409
    rows = lab.admin.get(lab.edit).json()["review"]["scopes"]
    assert {s["scope"]: s["label"] for s in rows} == {
        lab.scope: "Training", lab.other: "All active scopes (2)"}
    assert all(not s["grant"]["rights"] for s in rows)
    assert lab.admin.get("/api/access/context").json()["preferred"] == lab.scope


def test_access_guide_and_restricted_navigation(lab):
    from html import unescape
    from app.individual_access import EXPLANATIONS, RIGHTS
    assert set(EXPLANATIONS) == RIGHTS
    help_page = unescape(lab.client().get("/help/how-nct-works").text)
    assert all(value in help_page for value in EXPLANATIONS.values())
    assert 'data-access-mode="individual"' in help_page and 'href="/access"' in help_page
    assert 'data-access-mode="individual"' not in lab.admin.get("/help/how-nct-works").text
    assert lab.admin.get("/api/access/context").json()["preferred"] == lab.scope
    assert lab.client().get("/api/access/context").json()["preferred"] is None


@pytest.mark.parametrize("mode", ["unrelated", "repeated", "revoked", "ordinary"])
@pytest.mark.parametrize("view", ["result", "workspace"])
def test_result_read_retry(lab, mode, view):
    from app import access_routes
    from app import device_publication
    from app.database import connect_database
    from mass_result_asgi import seed
    from fastapi import HTTPException
    run = seed(lab, lab.path.parent / "device-configs")
    assert lab.admin.post(lab.edit.replace("alex", "fixture"), json=lab.body).status_code == 200
    c = lab.client("fixture")
    def observe(*args, **kwargs):
        if mode == "ordinary":
            raise HTTPException(409, "Source unavailable")
        if mode != "unrelated" or mocked.call_count == 1:
            with connect_database(lab.path) as db:
                if mode == "revoked":
                    db.execute("DELETE FROM analyst_sessions WHERE username='fixture'")
                else:
                    db.execute("UPDATE analyst_users SET display_name=display_name||'x' WHERE username='legacy'")
        return dict(eligible=False, detail="Verified read")
    target = (device_publication, "review") if view == "result" else (access_routes, "_pending")
    with patch.object(*target, side_effect=observe) as mocked:
        r = c.get(lab.url(view)+("&run="+run if view == "result" else ""))
        assert mocked.call_count == (2 if mode in ("unrelated", "repeated") else 1)
        assert r.status_code == (200 if mode == "unrelated" else 409)
        assert ("Verified read" in r.text) == (mode == "unrelated")
