"""Authenticated, disposable role management and enforcement."""
from concurrent.futures import ThreadPoolExecutor
import sqlite3

import pytest
from app import custom_roles, individual_access as access, schema_compatibility as schema
from app.database import connect_database
from app.network_scopes import create_network_scope
from test_individual_access import lab, enroll


URL = "/api/access/roles"
CREATE = dict(action="create", name="Map reviewer", rights=["map", "inventory"], reason="Training")
GROUP = dict(action="assign", role_id=1, revision=1, users=["alex", "fixture"],
             all_scopes=True, reason="New shift")
EDIT = dict(CREATE, action="edit", role_id=1, revision=1, rights=["library", "inventory"])


def review(lab, p):
    response = lab.admin.post(URL + "/preview", json=p)
    assert response.status_code == 200, response.text
    return response.json()


def confirm(lab, p, snap, code=200):
    response = lab.admin.post(URL + "/apply", json=dict(proposal=p, snapshot=snap))
    assert response.status_code == code, response.text
    return response.json()


def save(lab, p):
    result = review(lab, p)
    confirm(lab, p, result["snapshot"])
    return result


def rights(lab, scope, name="alex"):
    with connect_database(lab.path) as db:
        return access.grant(db, name, scope)["rights"]


def new(lab, label="New"):
    return create_network_scope(lab.path, label=label, created_by="lead")["scope_id"]


def test_rollout(lab):
    c = lab.client()
    save(lab, CREATE)
    assert c.get(lab.url("workspace")).status_code == 403
    response = save(lab, GROUP)
    assert len(response["rows"]) == 4 and len(response["future"]) == 2
    assert c.get(URL).status_code == 401
    third = new(lab)
    assert rights(lab, third) == ["inventory", "map"]
    before = lab.client()
    assert before.get(lab.url("library")).status_code == 403
    preview = save(lab, EDIT)
    assert len(preview["rows"]) == 6 and all(r["before"] == ["inventory", "map"] for r in preview["rows"])
    assert before.get("/api/access/context").status_code == 401
    assert rights(lab, new(lab, "After edit")) == ["inventory", "library"]
    assert lab.client().get(lab.url("hosts")+"&area=map").status_code == 403
    history = lab.admin.get(URL).json()["history"]
    assert history[0]["actor"] == "lead" and history[0]["detail"]["previous"]["revision"] == 1
    assert history[0]["detail"]["reason"] == EDIT["reason"]


def test_default_opt_out_and_stop(lab):
    save(lab, CREATE)
    save(lab, dict(GROUP, future=False, users=["alex"]))
    save(lab, dict(GROUP, users=["fixture"]))
    third = new(lab)
    assert not rights(lab, third) and rights(lab, third, "fixture")
    save(lab, dict(GROUP, action="stop", users=["fixture"], all_scopes=False))
    assert not rights(lab, new(lab, "Later"), "fixture")
    assert rights(lab, third, "fixture") and rights(lab, lab.scope)
    save(lab, GROUP)
    save(lab, dict(GROUP, future=False))
    assert not rights(lab, new(lab, "Opted out"))


def test_scope_replacement_and_remove(lab):
    save(lab, CREATE)
    save(lab, GROUP)
    save(lab, dict(CREATE, name="Names only", rights=["names"]))
    one = dict(GROUP, users=["alex"], scopes=[lab.other], all_scopes=False, role_id=2)
    save(lab, one)
    assert rights(lab, lab.other) == ["names"] and rights(lab, lab.scope) == ["inventory", "map"]
    save(lab, EDIT)
    assert rights(lab, lab.other) == ["names"]
    assert rights(lab, new(lab)) == ["inventory", "library"]
    save(lab, dict(GROUP, revision=2, action="remove"))
    assert rights(lab, lab.other) == ["names"] and not rights(lab, lab.scope)
    assert not rights(lab, new(lab, "After removal"))


def test_only_affected_people_and_no_revision_churn(lab):
    save(lab, CREATE)
    for user, scope in (("alex",lab.scope), ("fixture",lab.other)):
        save(lab, dict(GROUP, users=[user], scopes=[scope], all_scopes=False))
    c = lab.client()
    updated = save(lab, dict(EDIT, rights=CREATE["rights"], description="New description"))
    assert updated["sign_out"] == []
    assert c.get("/api/access/context").status_code == 200
    with connect_database(lab.path) as db:
        assert access.grant(db,"alex",lab.scope)["revision"] == 1
    removed = save(lab, dict(GROUP, action="remove", revision=2, scopes=[lab.scope], all_scopes=False))
    assert removed["users"] == ["alex"] and removed["skipped"] == ["fixture"]
    assert rights(lab, lab.other, "fixture") and not rights(lab, lab.scope)


def test_saved_exceptions(lab):
    save(lab, CREATE)
    save(lab, GROUP)
    personal = dict(lab.body, revision=1, rights=["names","inventory"])
    assert lab.admin.post(lab.edit,json=personal).status_code == 200
    r = save(lab, EDIT)
    match = next(row for row in r["rows"] if row["user"]=="alex" and row["scope"]==lab.scope)
    assert match["added"] == ["names"] and match["blocked"] == ["map"]
    assert rights(lab, lab.scope) == ["inventory","library","names"]
    save(lab, dict(EDIT, revision=2, rights=["map"]))
    assert rights(lab, lab.scope) == ["names"] and rights(lab, lab.other) == ["map"]
    assert rights(lab, new(lab)) == ["map"]
    save(lab, dict(GROUP, revision=3, preserve=False))
    assert rights(lab, lab.scope) == ["map"]


def test_stale_grant_scope_and_duplicate(lab):
    save(lab, CREATE)
    prior = review(lab, GROUP)["snapshot"]
    confirm(lab, dict(GROUP, future=False), prior, 409)
    new(lab)
    confirm(lab, GROUP, prior, 409)
    save(lab, GROUP)
    snap = review(lab, EDIT)["snapshot"]
    assert lab.admin.post(lab.edit,json=dict(lab.body, revision=1)).status_code == 200
    confirm(lab, EDIT, snap, 409)
    assert rights(lab, lab.other) == ["inventory","map"]
    snap = review(lab, EDIT)["snapshot"]
    def run(_):
        return lab.admin.post(URL+"/apply",json=dict(proposal=EDIT,snapshot=snap)).status_code
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(run,range(2))) == [200,409]


def test_concurrent_scope_creation_and_role_update(lab):
    from threading import Barrier
    save(lab, CREATE)
    save(lab, GROUP)
    snap = review(lab, EDIT)["snapshot"]
    start = Barrier(2, timeout=10)

    def apply_edit():
        start.wait()
        return lab.admin.post(URL+"/apply",json=dict(proposal=EDIT,snapshot=snap)).status_code

    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(apply_edit)
        start.wait()
        scope = new(lab)
        status = pending.result()
    assert status in (200,409)
    expected = ["inventory","library" if status == 200 else "map"]
    for user in GROUP["users"]:
        assert rights(lab, scope, user) == rights(lab, lab.scope, user) == expected


def test_failed_inheritance_rolls_back_entire_scope(lab):
    save(lab, CREATE)
    save(lab, GROUP)
    with connect_database(lab.path) as db:
        db.execute("""CREATE TRIGGER fail_inherit BEFORE INSERT ON role_links WHEN NEW.username='fixture'
            BEGIN SELECT RAISE(ABORT,'test failure'); END""")
        counts = [db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in
                  ("network_scopes","role_links","individual_grants","access_events")]
    with pytest.raises(sqlite3.IntegrityError,match="test failure"):
        new(lab)
    with connect_database(lab.path) as db:
        assert counts == [db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in
                          ("network_scopes","role_links","individual_grants","access_events")]


def test_independent_and_accounts(lab):
    _, plan = enroll(lab)
    save(lab, CREATE)
    assert lab.admin.post(URL+"/preview",json=GROUP).status_code == 422
    assert lab.admin.get(lab.edit).json()["grant"]["profiles"] == plan["accounts"]
    save(lab, dict(GROUP,preserve=True))
    with connect_database(lab.path) as db:
        db.execute("INSERT INTO independent_review VALUES(?,1,1)",(lab.other,))
    save(lab, dict(CREATE, name="Approvers", rights=["devices","publish","self","use","single"]))
    r = save(lab, dict(GROUP,role_id=2))
    assert lab.admin.get(lab.edit).json()["grant"]["profiles"] == plan["accounts"]
    assert all("self" not in row["after"] and row["missing_account"] for row in r["rows"] if row["scope"]==lab.other)
    assert all("self" in row["after"] for row in r["rows"] if row["scope"]==lab.scope)
    assert "assignment" not in str(r)
    assert lab.admin.post(URL+"/preview",json=dict(GROUP,role_id=2,action="remove")).status_code == 422


def test_atomic_failure(lab):
    save(lab, CREATE)
    save(lab, GROUP)
    snap = review(lab, EDIT)["snapshot"]
    with connect_database(lab.path) as db:
        db.execute("""CREATE TRIGGER fail_last BEFORE UPDATE ON individual_grants WHEN NEW.username='fixture'
            BEGIN SELECT RAISE(ABORT,'simulated failure'); END""")
    with pytest.raises(Exception,match="simulated failure"):
        lab.admin.post(URL+"/apply",json=dict(proposal=EDIT,snapshot=snap))
    assert rights(lab,lab.scope)==["inventory","map"]
    assert lab.admin.get(URL).json()["roles"][0]["revision"]==1
    with connect_database(lab.path) as db:
        db.execute("""CREATE TRIGGER fail_inherit BEFORE INSERT ON role_links WHEN NEW.username='fixture'
            BEGIN SELECT RAISE(ABORT,'future failure'); END""")
    with pytest.raises(sqlite3.IntegrityError,match="future failure"):
        new(lab)
    with connect_database(lab.path) as db:
        assert not db.execute("SELECT 1 FROM network_scopes WHERE label='New'").fetchone()
        assert db.execute("SELECT count(*) FROM role_links").fetchone()[0]==4


def test_direct_denials(lab):
    save(lab, CREATE)
    for c in [lab.client(), lab.client("legacy")]:
        assert c.get(URL).status_code==403
        assert c.post(URL+"/preview",json=GROUP).status_code==403
        assert c.post(URL+"/apply",json=dict(proposal=GROUP,snapshot="a"*64)).status_code==403
    for proposal in [dict(GROUP,users=["lead"]),dict(GROUP,users=["legacy"]),dict(GROUP,profiles={}),
                     dict(GROUP,all_scopes=False,scopes=[lab.scope],future=True),
                     dict(EDIT,rights=["admin"]),dict(EDIT,rights=["export"]),dict(EDIT,reason=" "),
                     dict(CREATE,name="map REVIEWER"),dict(EDIT,rights=["single","devices"])]:
        assert lab.admin.post(URL+"/preview",json=proposal).status_code in (403,422)
    assert not rights(lab,lab.scope)


def test_role_migration(tmp_path,monkeypatch):
    from test_evidence_retirement import _source_v8
    db = _source_v8(tmp_path)
    for version in range(9,18):
        step=schema.begin_schema_migration(db)
        assert step.target_schema_version==version
        schema.complete_schema_migration(db,step)
    backup=tmp_path/"v17.db"
    with connect_database(db) as conn,connect_database(backup) as dest:
        conn.backup(dest)
    upgrade=schema.begin_schema_migration(db)
    assert upgrade.target_schema_version==18
    init=custom_roles.initialize_roles
    def interrupt(conn):
        init(conn)
        raise RuntimeError("Interrupt")
    with monkeypatch.context() as p:
        p.setattr(custom_roles,"initialize_roles",interrupt)
        with pytest.raises(RuntimeError) as e:
            schema.complete_schema_migration(db,upgrade)
    schema.fail_schema_migration(db,upgrade,e.value)
    schema.complete_schema_migration(db,schema.begin_schema_migration(db))
    schema.complete_schema_migration(db,schema.begin_schema_migration(db))
    assert schema.begin_schema_migration(db) is None
    with monkeypatch.context() as p:
        p.setattr(schema,"MIGRATION_PLAN",schema.MIGRATION_PLAN[:17])
        p.setattr(schema,"MIGRATION_ID",schema.INDIVIDUAL_ACCESS_MIGRATION_ID)
        p.setattr(schema,"WRITABLE_SCHEMA_VERSION",17)
        p.setattr(schema,"SCHEMA_CONTRACT_VERSION",17)
        p.setattr(schema,"READABLE_SCHEMA_VERSIONS",tuple(range(1,18)))
        with pytest.raises(schema.SchemaCompatibilityError):
            schema.begin_schema_migration(db)
        assert schema.begin_schema_migration(backup) is None
