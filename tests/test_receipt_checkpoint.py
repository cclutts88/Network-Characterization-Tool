"""An independent checkpoint must be newer than any superseded recovery set."""
import hashlib
import json
import shutil
import sqlite3
import sys
from contextlib import closing

import pytest

from app import receipt_protection as policy, retirement_guard as guard
from app import receipt_checkpoint as audit
from test_receipt_protection import environment, lab, backup, install_fixture_proof

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Installed Linux guard lock")


def expected(e, last=None):
    return dict(installation_id="fixture", data_identity="training",
                lineage_id=guard._read_receipt(e.root / guard.BINDING_FILE)["lineage_id"],
                fallback_sha256=hashlib.sha256(b"fixture build").hexdigest(),
                decisions=last["revision"] if last else 0,
                decision_head=guard._digest(last) if last else "uninitialized",
                retirement_revision=0, retirement_head="root")


def stamp(e):
    return {p: (p.read_bytes(), p.stat().st_mtime_ns)
            for p in [e.path, *e.root.rglob("*")] if p.is_file()}


def refuse(e, record):
    before = stamp(e)
    with pytest.raises((policy.Error, OSError)):
        audit.verify(record, e.path)
    assert stamp(e) == before


@pytest.mark.parametrize("change", ["missing", "both", "retirement", "duplicate", "type", "during"])
def test_first_hold_rechecks_independent_preflight(environment, monkeypatch, change):
    from types import SimpleNamespace
    from app.evidence_retirement import retire_evidence
    from test_receipt_protection import params
    e = environment
    assert not audit.verify(e.initial, e.path)["initialized"]
    if change == "missing":
        e.options.clear()
    elif change == "both":
        install_fixture_proof(e.root, SimpleNamespace(lineage_id=e.initial["lineage_id"]), b"replacement")
    elif change == "retirement":
        retire_evidence(e.path, **params(e.two), reason="unrelated receipt")
        assert guard.check_retirement_guard(e.path, **e.args).revision == 1
    elif change == "duplicate":
        p = e.root / policy.PROOF
        p.write_text('{"installation_id":"different",' + p.read_text()[1:])
    elif change == "type":
        e.initial["decisions"] = False
    else:
        original = policy._qualification
        def substitute(*args):
            digest = original(*args)
            install_fixture_proof(e.root, SimpleNamespace(lineage_id=e.initial["lineage_id"]), b"replacement")
            return digest
        monkeypatch.setattr(policy, "_qualification", substitute)
    before = stamp(e)
    with pytest.raises(policy.Error, match="independent checkpoint|Duplicate checkpoint|Storage changed"):
        e.decide()
    after = stamp(e)
    if change == "during":
        for path in (e.root / policy.PROOF, e.root / policy.ARTIFACT):
            assert before.pop(path) != after.pop(path)
    assert before == after
    assert not (e.root / policy.DIRECTORY).exists()


@pytest.mark.parametrize("fault", ["pending", "preparing", "lock", "hardlink", "audit", "unsafe", "db"])
def test_both_checks_reject_changed_storage_without_repair(environment, fault):
    e = environment
    assert not audit.verify(e.initial, e.path)["initialized"]
    lock = e.root / ".retirement-guard.lock"
    folder = e.root / "audit"
    if fault in ("pending", "preparing"):
        path = e.root / guard.PROVISIONING_FILE
        guard._atomic_receipt(path, {**guard._read_receipt(path), fault: None})
    elif fault == "lock":
        lock.unlink()
    elif fault == "hardlink":
        (e.root / "extra").hardlink_to(lock)
    elif fault == "audit":
        folder.rename(e.root / "saved-audit")
        folder.touch()
    elif fault == "unsafe":
        folder.chmod(0o770)
    else:
        e.path.rename(e.before.with_suffix(".detached"))
    refuse(e, e.initial)
    before = stamp(e)
    with pytest.raises((policy.Error, OSError)):
        e.decide()
    assert before == stamp(e)
    assert not (e.root / policy.DIRECTORY).exists()


def test_subsequent_decisions_need_no_initial_record(environment):
    e = environment
    e.decide()
    e.options.clear()
    assert e.decide("release", 1)["revision"] == 2
    assert e.decide("protect", 2)["revision"] == 3


def test_preflight_and_released_receipt(environment):
    e = environment
    empty = expected(e)
    before = stamp(e)
    assert audit.verify(empty, e.path) == dict(decisions=0, initialized=False, holds=0, retirements=0)
    assert before == stamp(e)
    event = e.decide()
    pinned = expected(e, event)
    assert audit.verify(pinned, e.path)["holds"] == 1
    refuse(e, empty)
    released = expected(e, e.decide("release", 1))
    refuse(e, pinned)
    assert audit.verify(released, e.path)["holds"] == 0
    for key in released:
        refuse(e, dict(released, **{key: "wrong"}))
        refuse(e, {k: v for k, v in released.items() if k != key})
    refuse(e, dict(released, retirement_revision=False))
    with pytest.raises(policy.Error):
        json.loads('{"decisions":1,"decisions":2}', object_pairs_hook=audit.unique)


def test_consistent_old_pair_denied(environment, tmp_path):
    e = environment
    first = expected(e, e.decide())
    older = tmp_path / "older"
    shutil.copytree(e.root, older)
    backup(e.path, tmp_path / "copy.db")
    current = expected(e, e.decide("release", 1))
    e.root.rename(tmp_path / "current")
    older.rename(e.root)
    backup(tmp_path / "copy.db", e.path)
    assert audit.verify(first, e.path)["holds"] == 1
    refuse(e, current)
    # A valid alternative chain of identical length is not the approved one.
    alternate = expected(e, e.decide("release", 1, "different"))
    assert audit.verify(alternate, e.path)["decisions"] == current["decisions"]
    refuse(e, current)


def test_retirement_and_protection_independently_pinned(environment, tmp_path):
    e = environment
    e.decide()
    released = expected(e, e.decide("release", 1))
    older = tmp_path / "older"
    shutil.copytree(e.root, older)
    backup(e.path, tmp_path / "copy.db")
    e.retire()
    assert guard.check_retirement_guard(e.path, **e.args).revision == 1
    with closing(sqlite3.connect(e.path)) as db:
        current = dict(released, retirement_revision=1, retirement_head=guard._event_receipts(db)[1][0]["event_digest"])
    assert audit.verify(current, e.path)["retirements"] == 1
    refuse(e, released)
    e.root.rename(tmp_path / "current")
    older.rename(e.root)
    backup(tmp_path / "copy.db", e.path)
    refuse(e, current)


@pytest.mark.parametrize("fault", ["lock", "held", "proof", "changed", "replacement", "edited", "lost",
                                   "pending", "wrong_database", "unbound", "disabled", "unsafe"])
def test_no_repair_or_write(environment, fault, monkeypatch):
    e = environment
    record = expected(e, e.decide())
    file = e.root / policy.ARTIFACT
    if fault == "lock":
        (e.root / ".retirement-guard.lock").unlink()
    elif fault == "held":
        guard.mark_retirement_restore_hold(e.root, data_identity="training", operation_id="test", detail="review")
    elif fault == "proof":
        (e.root / policy.PROOF).unlink()
    elif fault == "changed":
        file.write_bytes(b"other")
    elif fault == "replacement":
        from types import SimpleNamespace
        install_fixture_proof(e.root, SimpleNamespace(lineage_id=record["lineage_id"]), b"substitute")
        record["fallback_sha256"] = hashlib.sha256(b"substitute").hexdigest()
    elif fault == "edited":
        path = policy._event_path(e.root / policy.DIRECTORY, 1)
        guard._atomic_receipt(path, dict(guard._read_receipt(path), reason="edited"))
    elif fault == "lost":
        policy._event_path(e.root / policy.DIRECTORY, 1).unlink()
    elif fault == "pending":
        path = e.root / guard.PROVISIONING_FILE
        guard._atomic_receipt(path, dict(guard._read_receipt(path), pending={}))
    elif fault == "wrong_database":
        from app.evidence_retirement import init_evidence_retirement_storage
        other = e.path.with_name("other.db")
        init_evidence_retirement_storage(other)
        with pytest.raises(policy.Error, match="Retirement history differs"):
            audit.verify(record, other)
        return
    elif fault == "unbound":
        (e.root / guard.BINDING_FILE).unlink()
    elif fault == "disabled":
        monkeypatch.setenv("NCT_RETIREMENT_GUARD_MODE", "disabled")
    elif fault == "unsafe":
        file.chmod(0o644)
    refuse(e, record)


def test_incomplete_first_hold(environment, monkeypatch):
    e = environment
    empty = expected(e)
    write = guard._atomic_receipt
    def interrupt(path, body):
        write(path, body)
        if body.get("preparing"):
            raise OSError("interrupted")
    with monkeypatch.context() as m:
        m.setattr(guard, "_atomic_receipt", interrupt)
        with pytest.raises((policy.Error, OSError)):
            e.decide()
    refuse(e, empty)
    policy.startup(e.path, e.path.parent)
    refuse(e, empty)
    initialized = dict(empty, decision_head=guard._read_receipt(e.root / guard.PROVISIONING_FILE)["decision_head"])
    assert audit.verify(initialized, e.path)["initialized"]


def test_busy_or_replaced_after_read(environment, monkeypatch):
    e = environment
    check = expected(e, e.decide())
    with guard._guard_lock(e.root):
        refuse(e, check)
    original = policy._qualification
    def switch(*args):
        digest = original(*args)
        path = e.root / policy.PROOF
        guard._atomic_receipt(path, guard._read_receipt(path))
        return digest
    monkeypatch.setattr(policy, "_qualification", switch)
    with pytest.raises(policy.Error, match="Storage changed"):
        audit.verify(check, e.path)


def test_missing_mirror_after_sequence_gap(environment):
    e = environment
    from app.evidence_retirement import retire_evidence
    from test_receipt_protection import params
    with closing(sqlite3.connect(e.path)) as db, db:
        db.execute("INSERT INTO sqlite_sequence(name,seq) VALUES ('evidence_retirement_events',1)")
    retire_evidence(e.path, **params(e.two), reason="second scope")
    assert guard.check_retirement_guard(e.path, **e.args).revision == 2
    mirror, = (e.root / "events").glob("*.json")
    check = dict(expected(e), retirement_revision=2, retirement_head=guard._read_receipt(mirror)["event_digest"])
    assert audit.verify(check, e.path)["retirements"] == 1
    mirror.unlink()
    refuse(e, check)
    with pytest.raises(policy.Error, match="mirrored"):
        e.decide()


@pytest.mark.parametrize("fault", ["revision", "lineage", "intent", "completion", "duplicate"])
def test_strict_receipts(environment, fault):
    e = environment
    check = expected(e)
    if fault == "duplicate":
        path = e.root / guard.PROVISIONING_FILE
        path.write_text('{"installation_id":"stale",' + path.read_text()[1:])
    elif fault == "revision":
        path = e.root / guard.HIGH_WATER_FILE
        guard._atomic_receipt(path, dict(guard._read_receipt(path), revision=0.9))
    elif fault == "lineage":
        path = e.root / guard.INITIAL_BIND_COMPLETE_FILE
        guard._atomic_receipt(path, dict(guard._read_receipt(path), lineage_id="foreign"))
    else:
        (e.root / (guard.INITIAL_BIND_FILE if fault == "intent" else guard.INITIAL_BIND_COMPLETE_FILE)).unlink()
    refuse(e, check)
    with pytest.raises(policy.Error):
        e.decide()


def test_cold_and_changing_wal(environment, tmp_path, monkeypatch):
    e = environment
    record = expected(e, e.decide())
    path = tmp_path / "standalone" / "copy.db"
    path.parent.mkdir()
    backup(e.path, path)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=wal")
    files = set(path.parent.iterdir())
    assert audit.verify(record, path)["holds"] == 1
    assert set(path.parent.iterdir()) == files
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("CREATE TABLE sample (value TEXT)")
        prior = audit.snapshot
        calls = 0
        def change(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                writer.execute("INSERT INTO sample VALUES ('new')")
                writer.commit()
            return prior(*args)
        monkeypatch.setattr(audit, "snapshot", change)
        with pytest.raises(policy.Error, match="Storage changed"):
            audit.verify(record, path)
