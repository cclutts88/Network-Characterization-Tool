"""Check the dedicated Recovery migration without running a host service."""
import json
from pathlib import Path
import shutil
import sqlite3
import sys

import pytest

pytest.importorskip("fcntl")
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import nct_phase1_migration as migration
from app.schema_compatibility import MIGRATION_PLAN, migration_plan_digest, schema_fingerprint


def test_migration_does_not_admit_this_stack_to_general_installer():
    assert migration.SOURCE not in migration.transaction["BASELINES"]
    obj = migration.Migration.__new__(migration.Migration)
    obj.release = lambda: {"helper_upgrade_source": {"console_image_id": migration.CONSOLE}}
    assert obj.baseline(migration.SOURCE)["app_config_digest"] == migration.APP
    assert obj.baseline((migration.SOURCE[0], "wrong")) is None


@pytest.mark.parametrize("installed", ["1ae2654", "4530211"])
@pytest.mark.parametrize("damage", ["none", "extra", "wrong_digest", "other_build", "source", "unknown", "swapped"])
def test_migration_only_manifest(tmp_path, monkeypatch, damage, installed):
    source = tmp_path / "scripts"
    source.mkdir()
    monkeypatch.setattr(migration, "protected", lambda p, directory=False: p)
    for name in (*migration.TOOLS, *migration.FILES):
        shutil.copyfile(migration.HERE / name, source / name)
    monkeypatch.setattr(migration, "CANDIDATE", {n: migration.digest_file(source / n) for n in migration.FILES})
    declaration = migration.declaration(source, "a" * 40, installed)
    if damage == "unknown":
        declaration["helper_upgrade_source"]["console_image_id"] = "sha256:" + "b" * 64
    if damage == "swapped":
        other = "4530211" if installed == "1ae2654" else "1ae2654"
        (tmp_path / "release.json").write_text(json.dumps(migration.declaration(source, "a" * 40, other)))
        migration.write_manifest(tmp_path)
        other_manifest = migration.verify_manifest(tmp_path)
    if damage == "extra":
        (source / "unexpected").touch()
    if damage == "other_build":
        declaration["commit"] = "b" * 40
    if damage == "source":
        (source / "nct_update_host.py").write_bytes(b"other")
    (tmp_path / "release.json").write_text(json.dumps(declaration))
    migration.write_manifest(tmp_path)
    manifest = migration.verify_manifest(tmp_path)
    if damage == "none":
        assert migration.verify_package(source, manifest) == declaration
        obj = migration.Migration.__new__(migration.Migration)
        obj.source, obj.manifest = source, manifest
        assert obj.baseline(migration.SOURCE)["console_config_digest"] == migration.SOURCE_CONSOLES[installed]
        assert migration.CONSOLE != migration.FIELD_CONSOLE
    elif damage == "swapped":
        with pytest.raises(ValueError):
            migration.verify_package(source, other_manifest)
    else:
        with pytest.raises(ValueError):
            migration.verify_package(source, "0" * 64 if damage == "wrong_digest" else manifest)


@pytest.mark.parametrize("damage", [
    "", "CREATE TABLE unexpected(extra)", "UPDATE nct_schema_state SET schema_contract_version=18",
    "UPDATE nct_schema_state SET schema_version=20", "DELETE FROM nct_schema_migrations",
    "UPDATE nct_schema_migrations SET status='failed' WHERE target_schema_version=1",
    "UPDATE nct_schema_migrations SET migration_id='other' WHERE target_schema_version=2",
    "UPDATE nct_schema_state SET schema_fingerprint='wrong'",
])
def test_migration_check_is_read_only_and_requires_complete_history(tmp_path, damage):
    obj = migration.Migration.__new__(migration.Migration)
    obj.config = {"data_dir": str(tmp_path)}
    path = tmp_path / "analyzer.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE nct_schema_state(singleton,schema_contract_version,schema_version,"
               "data_layout_contract,migration_plan_digest,schema_fingerprint)")
    db.execute("CREATE TABLE nct_schema_migrations(migration_id,target_schema_version,status,after_schema_fingerprint)")
    db.execute("INSERT INTO nct_schema_state VALUES(1,19,19,'nct-data-layout-v1',?,'fp')",
               (migration_plan_digest(MIGRATION_PLAN[:19]),))
    db.executemany("INSERT INTO nct_schema_migrations VALUES(?,?,'completed','fp')",
                   [(name, i) for i, name in enumerate(MIGRATION_PLAN[:19], 1)])
    fp = schema_fingerprint(db)
    db.execute("UPDATE nct_schema_state SET schema_fingerprint=?", (fp,))
    db.execute("UPDATE nct_schema_migrations SET after_schema_fingerprint=?", (fp,))
    if damage:
        db.execute(damage)
    db.commit()
    db.close()
    original = path.read_bytes()
    if damage:
        with pytest.raises(ValueError):
            obj.check_schema()
    else:
        obj.check_schema()
    assert path.read_bytes() == original


@pytest.mark.parametrize("fault", ["missing", "empty", "hardlink", "paused", "idle", "unverified", "none"])
def test_migration_requires_a_finished_operation(tmp_path, monkeypatch, fault):
    obj = migration.Migration.__new__(migration.Migration)
    obj.state = tmp_path / "state"
    obj.state.mkdir()
    obj.config = {"data_dir": str(tmp_path)}
    monkeypatch.setattr(migration, "protected", lambda path: path)
    path = obj.state / "operation.json"
    if fault != "missing":
        path.write_text(json.dumps({"phase": "idle" if fault == "idle" else "complete",
                                    "controller_sign_in_verified": fault != "unverified"}))
    if fault == "hardlink":
        (tmp_path / "link").hardlink_to(path)
    if fault == "empty":
        path.write_bytes(b"")
    if fault == "paused":
        (tmp_path / "recovery").mkdir()
        (tmp_path / "recovery/update-maintenance.json").touch()
    if fault == "none":
        assert obj.operation() == migration.digest_file(path)
    else:
        with pytest.raises((ValueError, OSError)):
            obj.operation()


def test_migration_access_check_cannot_initialize_state(tmp_path):
    obj = migration.Migration.__new__(migration.Migration)
    obj.state = tmp_path / "state"
    obj.config = {"state_dir": str(obj.state), "data_dir": str(tmp_path / "data"),
                  "managed_vault_dir": "/etc/nct-managed"}
    obj.engine = object()
    with pytest.raises((ValueError, OSError)):
        obj.check_access({"Image": "never-approved"})
    assert not obj.state.exists()


@pytest.mark.parametrize("guard", ["legacy", "conflict"])
def test_migration_refuses_unverified_retirement_history_before_transfer(tmp_path, monkeypatch, guard):
    obj = migration.Migration.__new__(migration.Migration)
    obj.config = {"state_dir": str(tmp_path / "state"), "data_dir": str(tmp_path / "data"),
                  "container": "nct", "managed_vault_dir": "/etc/nct-managed"}
    obj.engine = object()
    host = migration.transaction["Host"]
    monkeypatch.setattr(host, "managed_bindings", lambda self, state: ["fixture"])
    monkeypatch.setattr(host, "bind_managed_files", lambda *args: None)
    app = {"Image": "fixture", "Config": {}, "HostConfig": {}, "Mounts": []}
    if guard == "conflict":
        app["Mounts"].append({"Destination": "/run/nct-retirement-guard", "Source": "/different"})
    before = dict(obj.config)
    with pytest.raises(ValueError, match="verified retirement history"):
        obj.check_access(app)
    assert obj.config == before and not list(tmp_path.iterdir())


def test_generic_rollback_cannot_recover_a_separate_migration():
    generic = migration.transaction["Upgrade"].__new__(migration.transaction["Upgrade"])
    for field in ("migration_manifest", "prior_receipts"):
        with pytest.raises(ValueError, match="Phase 1"):
            generic.check_rollback({field: "protected", "phase": "start_intent"})

@pytest.mark.parametrize("drift", ["none", "missing", "mixed", "dns", "network", "no_record", "nonempty_record"])
def test_only_oldest_explicit_empty_dns_can_reproduce_the_previous_identity(drift):
    fields = ("Dns", "DnsOptions", "DnsSearch")
    recorded = dict.fromkeys(fields)
    item = {"Id": "old", "Image": "retained", "Mounts": [], "Config": {}, "HostConfig": recorded}
    expected = migration.fingerprint(item)
    observed = {k: [] for k in fields}
    if drift == "missing":
        del observed["Dns"]
    if drift == "mixed":
        observed["DnsSearch"] = None
    if drift == "dns":
        observed["Dns"] = ["192.0.2.9"]
    if drift == "network":
        observed["NetworkMode"] = "host"
    if drift == "no_record":
        recorded = None
    if drift == "nonempty_record":
        recorded = {**recorded, "DnsOptions": ["rotate"]}
    assert migration.historical_match({**item, "HostConfig": observed}, expected, recorded) == (drift == "none")
