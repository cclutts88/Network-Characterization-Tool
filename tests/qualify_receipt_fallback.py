"""Offline source qualification. Run in an isolated tree with fallback.tar and legacy.tar.

No external arguments, installation paths or live databases are accepted. Evidence,
history, qualification records and all write operations stay inside temporary storage.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile


def exercise(action):
    from fastapi.testclient import TestClient
    from app import auth, main, receipt_protection as policy, retirement_guard as guard
    from app.database import connect_database
    from app.evidence_retirement import preview_evidence_retirement, EvidenceRetirementBlocked
    from app.evidence_retirement_sources import adapter_for_source
    from app.network_scopes import create_network_scope
    from test_arkime_evidence import ingest

    assert Path(policy.__file__).resolve().parent.parent == Path.cwd()
    root = Path(os.environ["NCT_RETIREMENT_GUARD_DIR"])
    db, data = main.DB_PATH, main.DATA_DIR
    identity = os.environ["NCT_RETIREMENT_DATA_IDENTITY"]
    assert identity == "bind:" + str(data)
    assert data == root.parent / "data" and root.name == "history"
    assert (root.parent / ".trial").read_text() == os.environ["NCT_TRIAL_ID"]
    args = dict(data_dir=data, guard_dir=root, data_identity=identity)
    info = root.parent / "sample.json"
    if action == "init":
        guard.provision_retirement_guard(root, installation_id="trial", data_identity=identity)
    if action.startswith("restore"):
        guard.mark_retirement_restore_hold(root, data_identity=identity, operation_id=action, detail="drill")
        shutil.move(data, root.parent / ("discarded-" + action))
        shutil.copytree(root.parent / action, data, copy_function=shutil.copy2)
        assert guard.reconcile_retirement_restore(db, **args, operation_id=action).ready

    def snapshot():
        with connect_database(db, read_only=True) as conn:
            paths = [Path(row[0]) for row in conn.execute("SELECT canonical_path FROM artifact_registry")]
            rights = list(map(list, conn.execute("SELECT username,role FROM analyst_users ORDER BY username")))
        assert paths and rights
        return [rights, [[p.name, hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns]
                         for p in sorted(paths)]]

    def review(receipt):
        return preview_evidence_retirement(db, source_family=policy.FAMILY, encounter_id=receipt["import_id"],
                                          actor="lead", adapter=adapter_for_source(policy.FAMILY))

    auth.PASSWORD_ROUNDS = 1000
    if action == "init":
        password = root.parent / "bootstrap"
        password.write_text(os.urandom(24).hex())
        password.chmod(0o600)
        os.environ.update(NCT_BOOTSTRAP_ADMIN="lead", NCT_BOOTSTRAP_PASSWORD_FILE=str(password))
    with TestClient(main.app, base_url="https://testserver"):
        if action == "init":
            password.unlink()
            assert auth.auth_enabled()
            ids = [ingest(db, create_network_scope(db, label=name, created_by="lead"))["import_id"]
                   for name in ("First", "Second")]
            with connect_database(db, read_only=True) as conn:
                receipts = [policy._identity(conn, key) for key in ids]
            assert receipts[0]["sha256"] == receipts[1]["sha256"]
            initial = guard.check_retirement_guard(db, **args)
            assert initial.ready and initial.revision == 0
            info.write_text(json.dumps([receipts, snapshot(), initial.lineage_id]))
            return
        (receipt, other), expected, lineage = json.loads(info.read_text())
        assert snapshot() == expected
        state = guard.check_retirement_guard(db, **args)
        assert state.ready and state.revision == 0
        session = auth.create_session(db, "lead")[0]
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

        def decide(kind, rev):
            options = {}
            if kind == "protect":
                options["initial_checkpoint"] = dict(
                    installation_id="trial", data_identity=identity, lineage_id=lineage,
                    fallback_sha256=os.environ["NCT_TRIAL_DIGEST"], decisions=0,
                    decision_head="uninitialized", retirement_revision=0, retirement_head="root")
            return drill_decision(db, session, receipt, action=kind, reason="trial " + kind,
                                 expected_revision=rev, **options)
        if action == "hold":
            # Issued inside this disposable installation only after testing the exact archive.
            archive = root / policy.ARTIFACT
            shutil.copyfile(root.parent / "verified.tar", archive)
            archive.chmod(0o600)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            assert digest == os.environ["NCT_TRIAL_DIGEST"]
            guard._atomic_receipt(root / policy.PROOF, dict(
                contract=policy.CONTRACT, installation_id="trial", data_identity=identity,
                lineage_id=state.lineage_id, artifact_sha256=digest,
                checks=["hold", "release", "restore", "conflict", "rollback"]))
            decide("protect", 0)
        if action == "release":
            decide("release", 1)
        events = policy.read(root, identity)[2]
        held = action in ("hold", "restore-before")
        assert [e["action"] for e in events] == (["protect"] if held else ["protect", "release"])
        assert all(e["actor"] == "lead" and e["reason"] == "trial " + e["action"]
                   and e["receipt"] == receipt for e in events)
        review(other)
        try:
            result = review(receipt)
        except EvidenceRetirementBlocked as exc:
            assert held and "protected" in str(exc)
        else:
            assert not held and "Protection released" in result["impact"][-1]
        assert snapshot() == expected


def qualify(folder):
    source = Path.cwd()
    fallback = folder / "fallback"
    legacy = folder / "legacy"
    data, root = folder / "data", folder / "history"
    identity = "bind:" + str(data)
    trial = os.urandom(24).hex()
    (folder / ".trial").write_text(trial)
    env = dict(os.environ, NCT_TRIAL_ID=trial, ANALYZER_DATA_DIR=str(data), NCT_ACTIVE_COLLECTION_MODE="disabled",
               NCT_AUTH_MODE="local", NCT_RETIREMENT_GUARD_MODE="required",
               NCT_RETIREMENT_GUARD_DIR=str(root), NCT_RETIREMENT_DATA_IDENTITY=identity)
    def run(cwd, *args, reject=None):
        result = subprocess.run([sys.executable, "-B", *args], cwd=cwd, timeout=90,
                                env=dict(env, PYTHONPATH=str(cwd) + os.pathsep + str(source / "tests")),
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if reject:
            assert result.returncode and reject in result.stdout, result.stdout[-1300:]
        elif result.returncode:
            raise RuntimeError(result.stdout[-1700:])
        return result.stdout
    shutil.copyfile("fallback.tar", folder / "verified.tar")
    env["NCT_TRIAL_DIGEST"] = hashlib.sha256((folder / "verified.tar").read_bytes()).hexdigest()
    for archive, dest in ((folder / "verified.tar", fallback), (Path("legacy.tar"), legacy)):
        with tarfile.open(archive) as tar:
            tar.extractall(dest, filter="data")
        print(archive.name, hashlib.sha256(archive.read_bytes()).hexdigest(), flush=True)
    assert (source / "app/how_nct_works_ui.py").read_bytes() != (fallback / "app/how_nct_works_ui.py").read_bytes()
    assert not (legacy / "app/receipt_protection.py").exists()
    shutil.copytree(source / "tests", fallback / "tests")
    tests = run(fallback, "-m", "pytest", "-q", "--tb=short", "tests/test_receipt_protection.py")
    assert " passed" in tests
    print("Fallback trial", tests.strip().splitlines()[-1], flush=True)

    def stage(build, action):
        run(build, str(Path(__file__).resolve()), action)
        print("PASS", "primary" if build == source else "fallback", action, flush=True)

    def incompatible():
        def audit(build, variable):
            return run(build, "-c", "from scripts.nct_update_host import "+variable+";print("+variable+")")
        before = (data / "analyzer.db").read_bytes()
        run(legacy, "-c", audit(source, "PROTECTION_AUDIT"), str(root), identity, "trial",
            reject="cannot import name 'receipt_protection'")
        run(fallback, "-c", audit(legacy, "RETIREMENT_AUDIT"), str(root), str(data), identity,
            "trial", reject="protection-aware Recovery helper")
        assert (data / "analyzer.db").read_bytes() == before
        print("PASS incompatible application and helper refused before database write", flush=True)

    stage(source, "init")
    shutil.copytree(data, folder / "restore-before")
    stage(source, "hold")
    incompatible()
    shutil.copytree(data, folder / "restore-held")
    stage(fallback, "restore-before")
    stage(fallback, "release")
    incompatible()
    stage(source, "restore-held")
    stage(fallback, "restart")
    incompatible()
    print("PASS decisions, scopes, accounts, evidence bytes and timestamps", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Qualification requires assertions")
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as work:
            qualify(Path(work))
    else:
        exercise(sys.argv[1])
