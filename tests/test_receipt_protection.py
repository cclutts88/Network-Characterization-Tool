"""Isolated decision/recovery tests. Synthetic qualification records are fixture-only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import sqlite3
import threading

import pytest
from fastapi import HTTPException

from app import auth, receipt_protection as policy, retirement_guard as guard
from app.database import connect_database
from app.evidence_retirement import (
    EvidenceRetirementBlocked, preview_evidence_retirement, retire_evidence,
)
from app.evidence_retirement_sources import adapter_for_source
from test_arkime_evidence import ingest
from test_individual_access import lab


def backup(db_path, target):
    with closing(sqlite3.connect(db_path)) as source, closing(sqlite3.connect(target)) as dst:
        source.backup(dst)


def original(path, name):
    with connect_database(path, read_only=True) as db:
        return policy._identity(db, name)


def install_fixture_proof(root, data, artifact=b"fixture build"):
    # Deliberately model a host-issued qualification for the permission unit tests.
    path = root / policy.ARTIFACT
    path.write_bytes(artifact)
    path.chmod(0o600)
    guard._atomic_receipt(root / policy.PROOF, {
        "contract": policy.CONTRACT, "installation_id": "fixture", "data_identity": "training",
        "lineage_id": data.lineage_id, "artifact_sha256": hashlib.sha256(artifact).hexdigest(),
        "checks": ["hold", "release", "restore", "conflict", "rollback"],
    })


@pytest.fixture
def environment(lab, tmp_path, monkeypatch):
    lab.root = root = tmp_path / "authority"
    lab.one = ingest(lab.path, {"scope_id": lab.scope})["import_id"]
    lab.two = ingest(lab.path, {"scope_id": lab.other})["import_id"]
    lab.receipt = original(lab.path, lab.one)
    lab.session = auth.create_session(lab.path, "lead")[0]
    guard.provision_retirement_guard(root, installation_id="fixture", data_identity="training")
    lab.args = dict(data_dir=lab.path.parent, guard_dir=root, data_identity="training")
    state = guard.check_retirement_guard(lab.path, **lab.args)
    assert state.ready, state
    install_fixture_proof(root, state)
    lab.initial = dict(installation_id="fixture", data_identity="training", lineage_id=state.lineage_id,
                       fallback_sha256=hashlib.sha256(b"fixture build").hexdigest(), decisions=0,
                       decision_head="uninitialized", retirement_revision=0, retirement_head="root")
    # The source drill also exercises an earlier compatible reader.
    from inspect import signature
    def drill_decision(path, token, receipt, *, action, reason, expected_revision, initial_checkpoint=None):
        if not hasattr(policy, "_commit"):
            extra = {"initial_checkpoint": initial_checkpoint} if initial_checkpoint is not None else {}
            return policy.decide(path, token, receipt, action=action, reason=reason,
                                 expected_revision=expected_revision, **extra)
        from app import receipt_checkpoint
        def check(root, p, head, events, retired, who, actual):
            policy._ensure(actual == receipt, "Receipt changed. Review again.")
            if not events:
                return receipt_checkpoint.require_match(initial_checkpoint, root, p, head, events)
        return policy._commit(path, token, receipt["import_id"], action=action, reason=reason,
                              expected_revision=expected_revision, authorize=check)

    lab.options = {"initial_checkpoint": lab.initial} if (hasattr(policy, "_commit") or "initial_checkpoint" in signature(policy.decide).parameters) else {}
    monkeypatch.setenv("NCT_RETIREMENT_GUARD_DIR", str(root))
    monkeypatch.setenv("NCT_RETIREMENT_DATA_IDENTITY", "training")
    monkeypatch.setenv("NCT_RETIREMENT_GUARD_MODE", "required")
    lab.decide = lambda action="protect", revision=0, reason="investigation", token=None: drill_decision(
        lab.path, token or lab.session, lab.receipt,
        action=action, reason=reason, expected_revision=revision, **lab.options,
    )
    lab.review = lambda: preview_evidence_retirement(lab.path, **params(lab.one))
    lab.retire = lambda **kw: retire_evidence(lab.path, **params(lab.one), reason="retire", **kw)
    lab.before = tmp_path / "prior.db"
    backup(lab.path, lab.before)
    yield lab


def params(name):
    return dict(source_family=policy.FAMILY, encounter_id=name, actor="lead",
                adapter=adapter_for_source(policy.FAMILY))


def restore(lab, path, operation):
    guard.mark_retirement_restore_hold(lab.root, data_identity="training", operation_id=operation, detail="restore")
    backup(path, lab.path)
    result = guard.reconcile_retirement_restore(lab.path, **lab.args, operation_id=operation)
    assert result.ready
    policy.startup(lab.path, lab.path.parent)


def test_restore_and_stale_confirmation(environment, tmp_path):
    e = environment
    held = tmp_path / "held.db"
    assert original(e.path, e.two)["sha256"] == e.receipt["sha256"]
    stale = e.review()
    first = e.decide()
    assert first["actor"] == "lead" and first["time"] and first["reason"] == "investigation"
    backup(e.path, held)
    restore(e, e.before, "first")
    for f in (e.review, e.retire):
        with pytest.raises(EvidenceRetirementBlocked, match="protected"):
            f()
    preview_evidence_retirement(e.path, **params(e.two))
    second = e.decide("release", 1, "corrected")
    restore(e, held, "second")
    assert policy.read(e.root, "training")[2] == [first, second]
    assert guard.check_retirement_guard(e.path, **e.args).revision == 0
    import json
    fingerprint = hashlib.sha256(json.dumps(stale["impact"], separators=(",", ":")).encode()).hexdigest()
    with pytest.raises(EvidenceRetirementBlocked, match="impact changed"):
        e.retire(expected_impact_sha256=fingerprint)
    assert "Protection released" in e.review()["impact"][-1]
    e.retire()
    assert guard.check_retirement_guard(e.path, **e.args).revision == 1
    with pytest.raises(guard.RetirementGuardError, match="already retired"):
        e.decide("protect", 2)
    restore(e, e.before, "third")
    assert guard.check_retirement_guard(e.path, **e.args).revision == 1
    assert policy.read(e.root, "training")[2] == [first, second]
    with pytest.raises(guard.RetirementGuardError):
        guard._provisioning(e.root, "training")


@pytest.mark.parametrize("failure", ["missing", "changed", "proof", "untested", "foreign"])
def test_no_protection_without_verified_fallback(environment, failure):
    e = environment
    path = e.root / policy.ARTIFACT
    if failure == "missing":
        path.unlink()
    elif failure == "changed":
        path.write_bytes(b"changed")
    elif failure == "proof":
        (e.root / policy.PROOF).unlink()
    else:
        proof = guard._read_receipt(e.root / policy.PROOF)
        if failure == "untested":
            proof["checks"].remove("restore")
        else:
            proof["installation_id"] = "another"
        guard._atomic_receipt(e.root / policy.PROOF, proof)
    with pytest.raises((guard.RetirementGuardError, OSError)):
        e.decide()
    assert guard._provisioning(e.root, "training")["contract"] == guard.GUARD_CONTRACT
    assert not (e.root / policy.DIRECTORY).exists()


@pytest.mark.parametrize("step", [1, 2, 3, 4, 5, 6])
def test_interruption_never_duplicates_or_lowers_floor(environment, monkeypatch, step):
    e = environment
    write = guard._atomic_receipt
    count = 0
    def crash(path, body):
        nonlocal count
        count += 1
        write(path, body)
        if count == step:
            raise OSError("simulated interruption")
    with monkeypatch.context() as m:
        m.setattr(guard, "_atomic_receipt", crash)
        with pytest.raises((OSError, guard.RetirementGuardError)) as error:
            e.decide()
        assert "simulated interruption" in str(error.value.__cause__ or error.value)
    with pytest.raises(guard.RetirementGuardError):
        guard._provisioning(e.root, "training")
    before = {p:p.read_bytes() for p in e.root.rglob("*.json")}
    policy.read(e.root, "training", inspect_pending=True)
    assert before == {p:p.read_bytes() for p in e.root.rglob("*.json")}
    policy.startup(e.path, e.path.parent)
    if step <= 3:
        if e.options:
            with pytest.raises(policy.Error, match="independent checkpoint"):
                e.decide()
            e.initial["decision_head"] = guard._digest(dict(
                contract=policy.CONTRACT, **{k: e.initial[k] for k in
                ("installation_id", "data_identity", "lineage_id", "fallback_sha256")}))
        e.decide()
    with pytest.raises(guard.RetirementGuardError):
        e.decide()
    assert len(policy.read(e.root, "training")[2]) == 1
    with pytest.raises(EvidenceRetirementBlocked):
        e.retire()


@pytest.mark.parametrize("fault", ["missing", "changed", "other", "truncated", "anchor", "downgrade"])
def test_bad_history_fails_before_start_or_retirement(environment, fault):
    e = environment
    before = guard._read_receipt(e.root / guard.PROVISIONING_FILE)
    e.decide()
    e.decide("release", 1)
    path = policy._event_path(e.root / policy.DIRECTORY, 2)
    if fault == "missing":
        path.unlink()
    elif fault == "changed":
        guard._atomic_receipt(path, dict(guard._read_receipt(path), reason="changed"))
    elif fault == "other":
        guard._atomic_receipt(path, dict(guard._read_receipt(path), lineage_id="wrong"))
    elif fault == "anchor":
        (path.parent / "minimum.json").unlink()
    elif fault == "downgrade":
        guard._atomic_receipt(e.root / guard.PROVISIONING_FILE, before)
    else:
        path.write_bytes(b"{")
    snapshot = e.path.read_bytes()
    with pytest.raises(guard.RetirementGuardError):
        policy.startup(e.path, e.path.parent)
    assert snapshot == e.path.read_bytes()
    with pytest.raises(EvidenceRetirementBlocked):
        e.retire()


def test_changed_during_hash(environment, monkeypatch):
    e = environment
    digest = hashlib.file_digest
    def change(src, algorithm):
        result = digest(src, algorithm)
        (e.root / policy.ARTIFACT).write_bytes(b"changed")
        return result
    monkeypatch.setattr(hashlib, "file_digest", change)
    with pytest.raises(policy.Error, match="Fallback changed"):
        e.decide()
    assert not (e.root / policy.DIRECTORY).exists()


def test_disabled_mode_refused_after_release(environment, monkeypatch):
    e = environment
    e.decide()
    e.decide("release", 1)
    monkeypatch.setenv("NCT_RETIREMENT_GUARD_MODE", "disabled")
    with pytest.raises(policy.Error, match="remain enabled"):
        policy.startup(e.path, e.path.parent)
    with pytest.raises(EvidenceRetirementBlocked):
        e.retire()


def test_access_rechecked_at_decision(environment):
    e = environment
    for bad in ("", "  ", "x"*501):
        with pytest.raises(guard.RetirementGuardError):
            e.decide(reason=bad)
    with pytest.raises(HTTPException):
        e.decide(token=auth.create_session(e.path, "alex")[0])
    with pytest.raises(guard.RetirementGuardError):
        e.decide(token="expired")
    e.decide()
    with pytest.raises(guard.RetirementGuardError):
        e.decide("release", 1, "  ")
    with pytest.raises(HTTPException):
        e.decide("release", 1, token=auth.create_session(e.path, "alex")[0])
    assert len(policy.read(e.root, "training")[2]) == 1


@pytest.mark.parametrize("change", ["disabled", "missing", "other", "identity", "data", "valid"])
def test_recovery_binds_actual_writer_after_release(environment, change):
    from test_update_recovery_console import Engine, host_module
    import json
    e = environment
    e.decide()
    e.decide("release", 1)
    config = dict(container="fixture", state_dir=str(e.root.parent / "management"),
                  data_dir=str(e.path.parent), retirement_guard_dir=str(e.root))
    engine = Engine(config)
    host = host_module.Host(config, engine, initialize_state=False)
    host.retirement_data_identity = "training"
    item = engine.items["old"]
    item["State"]["Running"] = False
    dst = "/run/nct-retirement-guard"
    src = e.root if change != "other" else e.root.parent / "wrong"
    if change != "missing":
        item["Mounts"].append(dict(Type="bind", Source=str(src), Destination=dst, RW=True))
        item["HostConfig"]["Binds"].append(f"{src}:{dst}:rw")
    if change == "data":
        item["Mounts"][0]["Source"] = str(e.root.parent / "wrong-data")
    item["Config"]["Env"].extend([
        "NCT_RETIREMENT_GUARD_MODE=" + ("disabled" if change == "disabled" else "required"),
        "NCT_RETIREMENT_GUARD_DIR=" + dst,
        "NCT_RETIREMENT_DATA_IDENTITY=" + ("foreign" if change == "identity" else "training"),
    ])
    def inspect_history(image, options, command):
        assert change == "valid"
        assert f"type=bind,src={e.path.parent},dst=/data,readonly" in options
        assert f"type=bind,src={e.root},dst=/retirement-guard,readonly" in options
        assert command[-1] == "/data/analyzer.db"
        return json.dumps([policy.CONTRACT, e.root.stat().st_dev, e.root.stat().st_ino])
    host.run_helper = inspect_history
    if change == "valid":
        host.start_writer("old")
    else:
        with pytest.raises(ValueError):
            host.start_writer("old")
    assert item["State"]["Running"] == (change == "valid")


def test_racing_retirement_and_protection(environment):
    e = environment
    start = threading.Barrier(2)
    def run(task):
        start.wait(timeout=5)
        try:
            task()
            return True
        except (guard.RetirementGuardError, EvidenceRetirementBlocked):
            return False
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(run, [e.decide, e.retire])) == [False, True]
