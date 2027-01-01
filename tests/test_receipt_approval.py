"""All host records here are disposable. No deployment or network dispatch."""
from concurrent.futures import ThreadPoolExecutor
import sys

import pytest

from app import build_info, receipt_approval as approval, receipt_protection as policy, retirement_guard as guard
from app.database import connect_database
from app.evidence_retirement import EvidenceRetirementBlocked, retire_evidence
from test_receipt_protection import environment, lab, backup, params, restore

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux history locks")
URL = "/api/access/protection"
ACTION = "/api/access/arkime/protection"


@pytest.fixture
def ready(environment, monkeypatch):
    e = environment
    monkeypatch.setattr(build_info, "BUILD_ID", "isolated")
    monkeypatch.setattr(build_info, "BUILD_COMMIT", "a"*40)
    e.host = dict(contract=approval.CONTRACT, review_id="c"*32, build_id="isolated",
                  build_commit="a"*40, helper_sha256=approval.HELPER_SHA256, checkpoint=e.initial)
    e.stage = lambda: guard._atomic_receipt(e.root / approval.REVIEW, e.host)
    e.stage()
    return e


def plan(e):
    response = e.admin.get(URL)
    assert response.status_code == 200, response.text
    data = response.json()
    assert not data["enabled"] and data["fallback"] == e.initial["fallback_sha256"]
    return dict(review=data["review"], reason="Reviewed the installation")


def enable(e):
    result = e.admin.post(URL, json=plan(e))
    assert result.status_code == 200, result.text
    assert result.json()["actor"] == "lead" and result.json()["enabled"]


def review(e, client):
    data = client.get(ACTION, params=dict(scope=e.scope, receipt=e.one)).raise_for_status().json()
    return dict(data, receipt=e.one, reason="Review case")


def save(e, client, body):
    return client.post(ACTION, params=dict(scope=e.scope), json=body)


def test_admin_approval_and_restore(ready, tmp_path):
    e = ready
    assert "reviewProtection" in e.admin.get("/settings/updates").text
    assert "reviewProtection" not in e.client("legacy").get("/settings/updates").text
    assert e.admin.get(ACTION, params=dict(scope=e.scope, receipt=e.one)).status_code == 409
    proposal = plan(e)
    assert not list(e.root.glob("receipt-approved*"))
    for other in (e.client("legacy"), e.client()):
        assert other.get(URL).status_code == other.post(URL, json=proposal).status_code == 403
    assert e.client("lead").post(URL, json=proposal).status_code == 409
    assert e.admin.post(URL, json=dict(proposal, checkpoint=e.initial)).status_code == 422
    assert e.admin.post(URL, json=dict(proposal, reason=" ")).status_code == 422
    assert e.admin.post(URL, json=proposal, headers={"sec-fetch-site":"cross-site"}).status_code == 403
    enable(e)
    assert e.admin.post(URL, json=proposal).status_code == 409
    assert not (e.root / policy.DIRECTORY).exists()
    assert e.admin.get(URL).json()["holds"] == 0
    hold = review(e, e.admin)
    assert save(e, e.admin, hold).status_code == 200
    assert save(e, e.admin, hold).status_code == 409
    held = tmp_path / "held.db"
    backup(e.path, held)
    restore(e, e.before, "before")
    with pytest.raises(EvidenceRetirementBlocked):
        e.retire()
    result = save(e, e.admin, review(e, e.admin))
    assert result.json()["action"] == "release"
    restore(e, held, "after")
    status = e.admin.get(URL).json()
    assert status["decisions"] == 2 and status["holds"] == 0 and status["enabled"]
    assert guard._read_receipt(e.root / guard.PROVISIONING_FILE)["contract"] == policy.CONTRACT
    assert e.review()
    assert [x["reason"] for x in policy.read(e.root, "training")[2]] == ["Review case"]*2


@pytest.mark.parametrize("what", ["host", "helper", "build", "db", "proof", "fallback", "hold", "scope",
                                 "changed_role", "corruption", "retirement"])
def test_review_must_still_match(ready, what, monkeypatch):
    e = ready
    proposal = plan(e)
    if what == "host":
        (e.root / approval.REVIEW).unlink()
    if what == "helper":
        e.host["helper_sha256"] = "e"*64
        e.stage()
    if what == "build":
        monkeypatch.setattr(build_info, "BUILD_COMMIT", "f"*40)
    if what == "db":
        e.initial["lineage_id"] = "other"
        e.stage()
    if what == "proof":
        (e.root / policy.PROOF).unlink()
    if what == "fallback":
        (e.root / policy.ARTIFACT).write_bytes(b"changed")
    if what == "hold":
        guard.mark_retirement_restore_hold(e.root, data_identity="training", operation_id="busy", detail="test")
    if what == "scope":
        e.admin.post(e.edit, json=dict(e.body, rights=["arkime", "protect_receipt"])).raise_for_status()
    if what == "changed_role":
        with connect_database(e.path) as db:
            db.execute("UPDATE analyst_users SET role='analyst' WHERE username='lead'")
    if what == "corruption":
        (e.root / approval.REVIEW).chmod(0o644)
    if what == "retirement":
        retire_evidence(e.path, **params(e.two), reason="retired")
        guard.check_retirement_guard(e.path, **e.args)
    assert e.admin.post(URL, json=proposal).status_code in (403, 409, 503)
    assert not list(e.root.glob("receipt-approved*"))


def test_assigned_actions_and_first_use(ready):
    e = ready
    def grant(rev, *rights):
        e.admin.post(e.edit, json=dict(e.body, revision=rev, rights=["arkime", *rights])).raise_for_status()
        return e.client()
    c = grant(0, "protect_receipt")
    assert e.admin.get(URL).json()["assigned"][0]["actions"] == ["protect"]
    enable(e)
    hold = review(e, c)
    assert c.get(ACTION, params=dict(scope=e.other, receipt=e.two)).status_code == 403
    assert save(e, c, dict(hold, receipt=e.two)).status_code == 403
    assert save(e, c, dict(hold, action="release")).status_code == 409
    assert save(e, c, hold).status_code == 200
    c = grant(1, "release_receipt")
    assert c.get(ACTION, params=dict(scope=e.scope, receipt=e.one)).status_code == 403
    c = grant(2, "protect_receipt", "release_receipt")
    release = review(e, c)
    assert save(e, c, release).status_code == 200
    old = review(e, c)
    grant(3)
    assert save(e, c, old).status_code == 401


@pytest.mark.parametrize("what", ["approval", "helper", "fallback", "retirement"])
def test_first_hold_rechecks_host(ready, what):
    e = ready
    enable(e)
    hold = review(e, e.admin)
    if what == "approval":
        next(e.root.glob("receipt-approved*")).write_text("{}")
    if what == "helper":
        e.host["helper_sha256"] = "f"*64
        e.stage()
    if what == "fallback":
        (e.root / policy.ARTIFACT).write_bytes(b"changed")
    if what == "retirement":
        retire_evidence(e.path, **params(e.two), reason="retired")
        guard.check_retirement_guard(e.path, **e.args)
    assert save(e, e.admin, hold).status_code == 409
    assert not (e.root / policy.DIRECTORY).exists()


def test_only_one_confirmation_wins(ready):
    e = ready
    body = plan(e)
    with ThreadPoolExecutor(max_workers=2) as pool:
        codes = list(pool.map(lambda _: e.admin.post(URL, json=body).status_code, range(2)))
    assert sorted(codes) == [200, 409]
    assert len(list(e.root.glob("receipt-approved*"))) == 1


@pytest.mark.parametrize("stage", ["unavailable", "waiting", "enabled", "held", "released"])
def test_scans_are_independent(ready, monkeypatch, stage):
    from test_scoped_nmap import ready as network_fixture, accept
    f = network_fixture.__wrapped__(ready, monkeypatch)
    if stage == "unavailable":
        (f.root / approval.REVIEW).unlink()
    if stage in ("enabled", "held", "released"):
        enable(f)
    if stage in ("held", "released"):
        save(f, f.admin, review(f, f.admin)).raise_for_status()
    if stage == "released":
        save(f, f.admin, review(f, f.admin)).raise_for_status()
    def no_setup(*args, **kwargs):
        pytest.fail("Scan unexpectedly required administrator approval")
    monkeypatch.setattr(approval, "installation", no_setup)
    assert f.c.post(f.preview, json=dict(network=f.foreign)).status_code == 403
    listing = f.c.get(f.listing).json()
    assert listing.get("networks"), listing
    run = accept(f)
    assert run["targets"] == ["192.0.2.0/28"]
    assert run["network_scope_context"]["scope_id"] == f.scope
    assert run["owner"] == "alex"


@pytest.mark.parametrize("field,value", [("actor", True), ("time", "not a date"), ("reason", 123),
                                         ("assigned", "invalid"), ("assigned", [{}]), ("extra", 1)])
def test_reject_malformed_approval(ready, field, value):
    e = ready
    enable(e)
    hold = review(e, e.admin)
    path = next(e.root.glob("receipt-approved*"))
    guard._atomic_receipt(path, {**guard._read_receipt(path), field: value})
    assert e.admin.get(URL).status_code == 409
    assert save(e, e.admin, hold).status_code == 409
    assert not (e.root / policy.DIRECTORY).exists()


def test_outside_scope_cannot_disclose_state(ready):
    e = ready
    e.admin.post(e.edit, json=dict(e.body, rights=["arkime", "protect_receipt"])).raise_for_status()
    enable(e)
    c = e.client()
    hold = review(e, c)
    response = save(e, c, dict(hold, receipt="unknown"))
    assert response.status_code == 403
    for status in ("unheld", "held"):
        other = save(e, c, dict(hold, receipt=e.two))
        assert other.status_code == response.status_code and other.json() == response.json()
        if status == "unheld":
            params = dict(scope=e.other, receipt=e.two)
            data = e.admin.get(ACTION, params=params).raise_for_status().json()
            e.admin.post(ACTION, params=dict(scope=e.other),
                         json=dict(data, receipt=e.two, reason="test")).raise_for_status()


@pytest.mark.parametrize("stage", ["approve", "hold", "release"])
@pytest.mark.parametrize("timing", ["before", "during"])
def test_recovery_fences_changes(ready, monkeypatch, stage, timing):
    from app.scan_work_recovery import PAUSE_FOLDER
    e = ready
    if stage != "approve":
        enable(e)
    if stage == "release":
        save(e, e.admin, review(e, e.admin)).raise_for_status()
    body = plan(e) if stage == "approve" else review(e, e.admin)
    pause = e.path.parent / PAUSE_FOLDER / "update-maintenance.json"
    pause.parent.mkdir(exist_ok=True)
    original = policy._qualification
    def fence(*args):
        result = original(*args)
        pause.touch()
        return result
    if timing == "before":
        pause.touch()
    else:
        monkeypatch.setattr(policy, "_qualification", fence)
    result = e.admin.post(URL, json=body) if stage == "approve" else save(e, e.admin, body)
    assert result.status_code == 409
    assert len(list(e.root.glob("receipt-approved*"))) == int(stage != "approve")
    assert len(policy.read(e.root, "training")[2]) == int(stage == "release")


@pytest.mark.parametrize("where", ["administration", "receipt"])
def test_review_expiring_during_verification(ready, monkeypatch, where):
    from app import auth
    e = ready
    enable(e)
    original = policy._qualification
    def expire(*args):
        result = original(*args)
        monkeypatch.setattr(auth, "session_identity", lambda *a, **k: None)
        return result
    monkeypatch.setattr(policy, "_qualification", expire)
    result = (e.admin.get(URL) if where == "administration" else
              e.admin.get(ACTION, params=dict(scope=e.scope, receipt=e.one)))
    assert result.status_code == 409
    assert "review" not in result.json()


@pytest.mark.parametrize("stage", ["approval", "first", "release"])
def test_missing_lock_is_never_recreated_by_requests(ready, stage):
    e = ready
    if stage != "approval":
        enable(e)
    if stage == "release":
        save(e, e.admin, review(e, e.admin)).raise_for_status()
    proposal = plan(e) if stage == "approval" else review(e, e.admin)
    lock = e.root / ".retirement-guard.lock"
    lock.unlink()
    before = {p: p.read_bytes() for p in e.root.rglob("*") if p.is_file()}
    assert e.admin.get(URL).status_code in (409, 503)
    assert e.admin.get(ACTION, params=dict(scope=e.scope, receipt=e.one)).status_code in (409, 503)
    result = e.admin.post(URL, json=proposal) if stage == "approval" else save(e, e.admin, proposal)
    assert result.status_code in (409, 503)
    assert not lock.exists()
    assert before == {p: p.read_bytes() for p in e.root.rglob("*") if p.is_file()}


@pytest.mark.parametrize("field", ["preparing", "pending"])
def test_unfinished_metadata_after_first_hold(ready, field):
    e = ready
    enable(e)
    save(e, e.admin, review(e, e.admin)).raise_for_status()
    release = review(e, e.admin)
    path = e.root / guard.PROVISIONING_FILE
    guard._atomic_receipt(path, {**guard._read_receipt(path), field: None})
    before = path.read_bytes()
    assert e.admin.get(URL).status_code in (409, 503)
    assert e.admin.get(ACTION, params=dict(scope=e.scope, receipt=e.one)).status_code in (409, 503)
    assert save(e, e.admin, release).status_code in (409, 503)
    assert path.read_bytes() == before and not policy._event_path(e.root / policy.DIRECTORY, 2).exists()


def test_reviewed_helper_is_pinned_to_linux_source():
    import hashlib
    from pathlib import Path
    source = Path(__file__).resolve().parents[1] / "scripts" / "nct_update_host.py"
    assert hashlib.sha256(source.read_bytes()).hexdigest() == approval.HELPER_SHA256
