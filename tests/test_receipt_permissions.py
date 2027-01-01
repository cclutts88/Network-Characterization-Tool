"""Scope grants are preparatory. Nothing here changes a receipt or its retirement."""
import pytest
from fastapi import HTTPException

from app import individual_access as access
from app.database import connect_database
from test_custom_roles import CREATE, EDIT, GROUP, URL, new, rights, save
from test_individual_access import lab


def allowed(lab, action, by=None, *, username="alex", scope=None):
    with connect_database(lab.path, read_only=True) as db:
        role, = db.execute("SELECT role FROM analyst_users WHERE username=?", (username,)).fetchone()
        try:
            access.require_receipt_permission(
                db, {"username": username, "role": role}, scope or lab.scope,
                action=action, protected_by=by,
            )
        except HTTPException as exc:
            assert exc.status_code == 403
            return False
        return True


@pytest.mark.parametrize("grants,protect,release", [
    ([], False, False),
    (["protect_receipt"], True, False),
    (["release_receipt"], False, True),
    (["protect_receipt", "release_receipt"], True, True),
])
def test_staged_grants_are_separate(lab, grants, protect, release):
    session = lab.client()
    payload = dict(lab.body, rights=["arkime", *grants])
    assert lab.admin.post(lab.edit, json=payload).status_code == 200
    assert session.get("/api/access/context").status_code == 401
    assert allowed(lab, "protect") == protect
    assert allowed(lab, "release", "another") == release
    assert allowed(lab, "release", "ALEX") == (protect and release)
    assert not allowed(lab, "release")
    assert not allowed(lab, "retire")
    assert not allowed(lab, "protect", scope=lab.other)
    assert not allowed(lab, "release", "another", scope=lab.other)
    current = lab.client()
    assert current.get(lab.url("original")+"&receipt=example").status_code == 403
    assert current.post("/api/evidence-retirements/preview", json={}).status_code == 403
    assert lab.admin.post(lab.edit, json=dict(lab.body, revision=1, rights=["arkime"])).status_code == 200
    assert current.get("/api/access/context").status_code == 401
    assert not allowed(lab, "release", "another")
    assert not allowed(lab, "protect")


def test_damaged_access_cannot_authorize_receipt_actions(lab):
    change = dict(lab.body, rights=["arkime", "release_receipt"])
    assert lab.admin.post(lab.edit, json=change).status_code == 200
    assert allowed(lab, "release", "former.user")
    for owner in ("alex\x00", "Alex Smith", " ALEX ", "  ", 12):
        assert not allowed(lab, "release", owner)
    for raw in ('{"arkime":false,"protect_receipt":false,"release_receipt":false}',
                'null', '[', '"arkime protect_receipt release_receipt"',
                *('["arkime","protect_receipt","release_receipt",'+bad+']'
                  for bad in ('null', '{}', '"unknown"', '"arkime"'))):
        with connect_database(lab.path) as db:
            db.execute("UPDATE individual_grants SET rights=? WHERE username=? AND scope_id=?",
                       (raw, "alex", lab.scope))
            db.commit()
        assert not allowed(lab, "release", "lead")
        assert not allowed(lab, "protect")


def test_default_privileges(lab):
    for username, expected in (("lead", True), ("legacy", False), ("alex", False)):
        assert allowed(lab, "protect", username=username) is expected
        assert allowed(lab, "release", username, username=username) is expected
        assert not allowed(lab, "protect", scope="unknown", username=username)
    for template in access.TEMPLATES.values():
        assert not set(template).intersection({"protect_receipt", "release_receipt"})


@pytest.mark.parametrize("right", ["protect_receipt", "release_receipt"])
def test_requires_arkime_for_both_direct_and_role_grants(lab, right):
    assert lab.admin.post(lab.edit, json=dict(lab.body, rights=[right])).status_code == 422
    result = lab.admin.post(URL+"/preview", json=dict(CREATE, rights=[right]))
    assert result.status_code == 422
    assert "Select Arkime under Visible pages" in result.text
    assert not rights(lab, lab.scope)


def test_role_default_and_exception_do_not_expand_privileges(lab):
    save(lab, dict(CREATE, rights=["arkime", "protect_receipt"]))
    save(lab, GROUP)
    third = new(lab)
    assert allowed(lab, "protect", scope=third)
    assert not allowed(lab, "release", "lead", scope=third)
    assert lab.admin.post(lab.edit, json=dict(lab.body, revision=1, rights=["arkime"])).status_code == 200
    session = lab.client()
    save(lab, dict(EDIT, rights=["arkime", "protect_receipt", "release_receipt"]))
    assert session.get("/api/access/context").status_code == 401
    assert allowed(lab, "release", "lead")
    assert not allowed(lab, "protect")
    assert not allowed(lab, "release", "alex")
    assert allowed(lab, "release", "alex", scope=third)
    assert allowed(lab, "release", "alex", scope=new(lab, "Fourth"))
