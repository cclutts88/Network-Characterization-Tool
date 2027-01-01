from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tarfile
import threading
import time

import pytest
pytest.importorskip("fcntl")
from fastapi.testclient import TestClient

from app import schema_compatibility as schema
from app.evidence_retirement import (
    active_encounter_sql,
    init_evidence_retirement_storage,
    retire_evidence,
)
from app.evidence_retirement_sources import NMAP_IMPORT, nmap_import_adapter
import app.retirement_guard as guard_module
from app.retirement_guard import (
    BINDING_FILE,
    HIGH_WATER_FILE,
    HOLD_FILE,
    PROVISIONING_FILE,
    check_retirement_guard,
    mark_retirement_restore_hold,
    provision_retirement_guard,
    reconcile_retirement_restore,
)
from app.scan_history_index import init_scan_history_index_storage

spec = importlib.util.spec_from_file_location("update_host", Path(__file__).parents[1] / "scripts/nct_update_host.py")
host_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host_module)


@pytest.mark.parametrize(("target", "missing"), [(11, 10), (12, 10), (12, 11), (15, 14), (16, 15), (17, 16), (18, 17), (19, 18)])
def test_recovery_requires_supported_prior_schemas(monkeypatch, target, missing):
    host = object.__new__(host_module.Host)
    runtime = {"build_id": "candidate", "build_commit": "a" * 40,
               "guard_contract": "nct-retirement-guard-v1", "schema": schema.image_schema_contract()}
    runtime["schema"]["writable_schema_version"] = target
    state = {"candidate_image_id": "candidate-image", "manifest": {"build_id": "candidate", "build_commit": "a" * 40}}
    monkeypatch.setattr(host, "runtime_recovery_contract", lambda _: runtime)
    assert host.candidate_runtime_contract(state) == runtime
    runtime["schema"]["readable_schema_versions"].remove(missing)
    with pytest.raises(ValueError, match="protected recovery runtime"):
        host.candidate_runtime_contract(state)


def test_recovery_accepts_current_contract_and_rejects_an_unqualified_future_schema(monkeypatch):
    host = object.__new__(host_module.Host)
    runtime = {"build_id": "candidate", "build_commit": "a" * 40,
               "guard_contract": "nct-retirement-guard-v1", "schema": schema.image_schema_contract()}
    state = {"candidate_image_id": "candidate-image", "manifest": {"build_id": "candidate", "build_commit": "a" * 40}}
    monkeypatch.setattr(host, "runtime_recovery_contract", lambda _: runtime)
    assert host.candidate_runtime_contract(state) == runtime
    runtime["schema"]["writable_schema_version"] = 20
    runtime["schema"]["readable_schema_versions"].append(20)
    with pytest.raises(ValueError, match="protected recovery runtime"):
        host.candidate_runtime_contract(state)


def image_archive(path, *, tags=None, extra=False, multiple=False):
    config = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": ["sha256:" + hashlib.sha256(b"retained layer").hexdigest()]}}).encode()
    image_id = "sha256:" + hashlib.sha256(config).hexdigest()
    entries = {"config.json": config, "layer.tar": b"retained layer"}
    manifest = {"Config": "config.json", "Layers": ["layer.tar"], "RepoTags": tags or []}
    entries["manifest.json"] = json.dumps([manifest] * (2 if multiple else 1)).encode()
    if extra:
        entries["other-image.json"] = b"{}"
    with tarfile.open(path, "w") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return image_id


def package(tmp_path, *, member="image.tar", link=False, duplicate=False, wrong_digest=False, tags=None, extra=False, multiple=False):
    image_path = tmp_path / "image.tar"
    image_id = image_archive(image_path, tags=tags, extra=extra, multiple=multiple)
    release = {"contract": "nct-update-v1", "image_config_id": image_id,
        "image_sha256": "0" * 64 if wrong_digest else host_module.digest_file(image_path),
        "build_id": "nct-test-new", "build_commit": "b" * 40,
        "source_builds": [{"build_id": "old", "build_commit": "a" * 40}]}
    target = tmp_path / "release.tar.gz"
    with tarfile.open(target, "w:gz") as archive:
        content = json.dumps(release).encode()
        info = tarfile.TarInfo("release.json")
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
        if duplicate:
            archive.addfile(info, io.BytesIO(content))
        if link:
            info = tarfile.TarInfo(member)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            archive.addfile(info)
        else:
            info = tarfile.TarInfo(member)
            info.size = image_path.stat().st_size
            with image_path.open("rb") as stream:
                archive.addfile(info, stream)
    return target, release


def test_package_accepts_one_tagless_image_and_embedded_checksum(tmp_path):
    archive, release = package(tmp_path)
    assert host_module.validate_package(archive, tmp_path / "extracted") == release


def test_first_update_creates_missing_retirement_guard_before_inspection(
    tmp_path, monkeypatch,
):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    assert not host.retirement_guard.exists()

    def provision(_image, _command, **_kwargs):
        assert host.retirement_guard.is_dir()
        (host.retirement_guard / PROVISIONING_FILE).write_text(
            json.dumps({"contract": "nct-retirement-guard-v1"})
        )

    monkeypatch.setattr(host, "retirement_helper", provision)

    assert host.provision_retirement_guard("candidate") == {
        "contract": "nct-retirement-guard-v1"
    }


def test_retirement_guard_refuses_link_without_changing_target(tmp_path):
    config = configuration(tmp_path)
    canary = tmp_path / "unrelated-storage"
    canary.mkdir(mode=0o755)
    before = canary.lstat()
    linked = tmp_path / "retirement-guard"
    linked.symlink_to(canary, target_is_directory=True)
    config["retirement_guard_dir"] = str(linked)
    host = host_module.Host(config, Engine(config))

    with pytest.raises(ValueError, match="outside evidence data|owned directory|linked"):
        host.ensure_retirement_guard_storage()

    after = canary.lstat()
    assert linked.is_symlink()
    assert stat.S_IMODE(after.st_mode) == stat.S_IMODE(before.st_mode) == 0o755
    assert list(canary.iterdir()) == []


def test_retirement_guard_refuses_linked_recovery_root_before_creation(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    with sqlite3.connect(data / "analyzer.db") as db:
        db.execute("CREATE TABLE evidence (id TEXT PRIMARY KEY)")
    target = tmp_path / "unrelated-root"
    target.mkdir(mode=0o755)
    before = target.lstat()
    linked_root = tmp_path / "linked-recovery-root"
    linked_root.symlink_to(target, target_is_directory=True)
    config = {
        "state_dir": str(linked_root / "management"),
        "data_dir": str(data),
        "retirement_guard_dir": str(linked_root / "retirement-guard"),
        "container": "nct",
        "console_container": "console",
        "console_image_id": "sha256:" + "c" * 64,
        "application_url": "https://nct.test:8445",
        "console_url": "https://nct.test:8446",
        "maintenance_lock": str(tmp_path / "maintenance.lock"),
    }
    host = host_module.Host(config, Engine(config))

    with pytest.raises(ValueError, match="owner-protected"):
        host.ensure_retirement_guard_storage()

    after = target.lstat()
    assert stat.S_IMODE(after.st_mode) == stat.S_IMODE(before.st_mode) == 0o755
    assert not (target / "retirement-guard").exists()


@pytest.mark.parametrize("options", [
    {"member": "../image.tar"}, {"member": "/image.tar"}, {"link": True},
    {"duplicate": True}, {"wrong_digest": True}, {"tags": ["installed:latest"]},
    {"extra": True}, {"multiple": True},
])
def test_package_rejects_unsafe_or_ambiguous_release_without_extraction(tmp_path, options):
    archive, _ = package(tmp_path, **options)
    with pytest.raises((ValueError, KeyError)):
        host_module.validate_package(archive, tmp_path / "extracted")
    assert not (tmp_path / "extracted").exists()


def configuration(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    with sqlite3.connect(data / "analyzer.db") as db:
        db.execute("CREATE TABLE evidence (id TEXT PRIMARY KEY, source TEXT)")
        db.execute("INSERT INTO evidence VALUES ('one','retained')")
    (data / "evidence.xml").write_text("original exact bytes")
    return {"state_dir": str(tmp_path / "management"), "data_dir": str(data), "container": "nct",
        "console_container": "console", "console_image_id": "sha256:" + "c" * 64,
        "application_url": "https://nct.test:8445", "console_url": "https://nct.test:8446",
        "maintenance_lock": str(tmp_path / "maintenance.lock")}


def staged_upload(host, number, *, phase="complete", receipt=True, body=b"offline update"):
    identifier = f"{number:032x}"
    folder = host.root / identifier
    folder.mkdir()
    upload = folder / "upload.tar.gz"
    upload.write_bytes(body)
    os.utime(upload, (number, number))
    if receipt:
        saved = host.root / (identifier + ".json")
        host_module.save(saved, {"id": identifier, "phase": phase,
                                 "package_sha256": hashlib.sha256(body).hexdigest()})
    return upload


def recovered_staging(host):
    uploads = [staged_upload(host, i, phase=phase) for i, phase in enumerate(
        ("restored", "restored", "validated", "complete"), 1)]
    for path in uploads:
        saved = host.root / (path.parent.name + ".json")
        receipt = json.loads(saved.read_text())
        if receipt["phase"] == "validated":
            continue
        receipt.update(build_commit="a" * 40, evidence_verified=True, controller_sign_in_verified=True)
        if receipt["phase"] == "complete":
            receipt.update(completion_kind="update", backup_verified=True, running_build_commit="a" * 40)
            host_module.save(host.current, receipt)
        else:
            receipt.update(completion_kind="original_reconciliation", candidate_may_have_written=False)
        host_module.save(saved, receipt)
    return uploads


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_recovered_duplicates_require_manual_verification(tmp_path, monkeypatch):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    first, second, validated, current = recovered_staging(host)
    backup = first.parent / "backup.tar"
    backup.write_bytes(b"backup")
    preserved = {p: p.read_bytes() for p in (*host.root.glob("*.json"), backup, validated, current)}
    reads = []
    digest = host_module.digest_file
    monkeypatch.setattr(host_module, "digest_file", lambda p: reads.append(p) or digest(p))
    status = host.staging_status()
    assert status["recovered_candidates"] == 2 and status["available_bytes"] == 0
    assert not status["can_archive"] and host.archive_completed_updates("admin")["archived_uploads"] == 0
    with pytest.raises(ValueError, match="staging is full"):
        host.make_staging_room(1, host.read(), "admin")
    plan = status["recovered_plan"]
    with host.exclusive(), pytest.raises(ValueError, match="already running"):
        host.archive_recovered_uploads("admin", plan)
    assert reads == []
    assert host.archive_recovered_uploads("admin", plan) == {"archived_uploads": 2}
    assert reads[0] == current and sorted(reads[1:]) == [first, second]
    assert host.staging_status()["used"] == 2 and not host.staging_status()["recovered_plan"]
    assert all(p.read_bytes() == content for p, content in preserved.items())
    for p in (first, second):
        assert not p.exists()
        assert (host.root / "archived-uploads" / p.parent.name / p.name).read_bytes() == current.read_bytes()
    with pytest.raises(ValueError, match="changed"):
        host.archive_recovered_uploads("admin", plan)


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
@pytest.mark.parametrize("change", [
    {"phase": "failed"}, {"completion_kind": "backup_restore"}, {"candidate_may_have_written": True},
    {"evidence_verified": False}, {"controller_sign_in_verified": None}, {"id": "invalid"},
    {"package_sha256": "b"*64}, {"build_commit": "c"*40},
])
def test_recovered_archive_excludes_unsafe_receipts_and_refuses_stale_plan(tmp_path, change):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    first, second, *rest = recovered_staging(host)
    plan = host.staging_status()["recovered_plan"]
    receipt = host.root / (first.parent.name + ".json")
    host_module.save(receipt, {**json.loads(receipt.read_text()), **change})
    assert host.staging_status()["recovered_candidates"] == 1
    with pytest.raises(ValueError, match="changed"):
        host.archive_recovered_uploads("admin", plan)
    assert all(p.exists() for p in (first, second, *rest))


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
@pytest.mark.parametrize("index", [1, 3])
def test_recovered_archive_checks_current_and_copies_before_moving_any(tmp_path, index):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    files = recovered_staging(host)
    files[index].write_bytes(b"X" * files[index].stat().st_size)
    with pytest.raises(ValueError, match="checksum mismatch"):
        host.archive_recovered_uploads("admin", host.staging_status()["recovered_plan"])
    assert all(p.exists() for p in files)
    os.link(files[index], tmp_path / "linked")
    assert host.staging_status()["recovered_candidates"] == (0 if index == 3 else 1)


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_manual_staging_archive_moves_only_older_completed_uploads(tmp_path):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = host_module.Host(config, engine)
    completed = staged_upload(host, 1)
    current = staged_upload(host, 2)
    failed = staged_upload(host, 3, phase="failed")
    unknown = staged_upload(host, 4, receipt=False)
    host_module.save(host.current, {"id": current.parent.name, "phase": "complete"})
    backup = completed.parent / "backup.tar"
    backup.write_bytes(b"backup exact bytes")
    receipt = host.root / (completed.parent.name + ".json")
    before = {path: path.read_bytes() for path in (backup, receipt, host.current, current, failed, unknown)}

    assert host.staging_status()["can_archive"]
    assert host.archive_completed_updates("admin") == {"archived_uploads": 1}
    assert host.archive_completed_updates("admin") == {"archived_uploads": 0}

    saved = host.root / "archived-uploads" / completed.parent.name / completed.name
    assert saved.read_bytes() == b"offline update"
    assert not completed.exists()
    assert all(path.read_bytes() == value for path, value in before.items())
    assert host.staging_status()["used"] == 3
    assert not host.staging_status()["can_archive"]
    assert not engine.calls


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_upload_archives_oldest_completed_only_when_limits_require_it(tmp_path, monkeypatch):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = host_module.Host(config, engine)
    old = staged_upload(host, 1)
    current = staged_upload(host, 9)
    state = {"id": current.parent.name, "phase": "complete"}
    host_module.save(host.current, state)
    assert host.make_staging_room(1, state, "admin") == 0
    newer = staged_upload(host, 3)
    newest = staged_upload(host, 4)
    archive, release = package(tmp_path)
    image_id = release["image_config_id"]
    original_command = engine.command

    def command(*args):
        if args[0] == "info":
            return str(tmp_path)
        if args[0] == "exec":
            return json.dumps(release["source_builds"][0])
        return original_command(*args)

    def run(arguments, **kwargs):
        if arguments == ["docker", "load"]:
            return "Loaded image ID: " + image_id
        assert arguments == ["docker", "image", "inspect", image_id]
        return json.dumps([{"Id": image_id, "Config": {"Env": [
            "NCT_APP_VERSION=test", "NCT_BUILD_ID=" + release["build_id"],
            "NCT_BUILD_COMMIT=" + release["build_commit"]]}}])

    monkeypatch.setattr(engine, "command", command)
    monkeypatch.setattr(host_module, "run", run)
    for method in ("run_helper", "compatibility", "prepare_compatible_recovery_proof"):
        monkeypatch.setattr(host, method, lambda *args, **kwargs: None)
    with archive.open("rb") as stream:
        result = host.stage(stream, archive.stat().st_size, "admin")

    assert result["phase"] == "validated" and result["archived_uploads"] == 1
    assert host.staging_status()["used"] == 4
    assert not old.exists()
    assert (host.root / "archived-uploads" / old.parent.name / old.name).is_file()
    assert all(path.is_file() for path in (current, newer, newest))


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_staging_byte_limit_and_low_disk_are_distinct(tmp_path, monkeypatch):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    monkeypatch.setattr(host_module, "STAGING_MAX_BYTES", 12)
    old = staged_upload(host, 1, body=b"1234")
    newer = staged_upload(host, 2, body=b"1234")
    current = staged_upload(host, 3, body=b"1234")
    state = {"id": current.parent.name, "phase": "complete"}
    host_module.save(host.current, state)
    assert host.staging_status()["available_bytes"] == 8
    with pytest.raises(ValueError, match="staging is full"):
        host.make_staging_room(9, state, "admin")
    assert all(path.exists() for path in (old, newer, current))

    with monkeypatch.context() as patch:
        patch.setattr(host_module.shutil, "disk_usage", lambda _path: type("DiskUsage", (), {"free": 0})())
        with pytest.raises(ValueError, match="Insufficient private staging space"):
            host.stage(io.BytesIO(b"12345"), 5, "admin")
    assert all(path.exists() for path in (old, newer, current))
    assert host.make_staging_room(5, state, "admin") == 2
    assert current.is_file() and not old.exists() and not newer.exists()


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_archive_refuses_active_work_and_unsafe_destination(tmp_path):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    completed = staged_upload(host, 1)
    unlinked_upload = staged_upload(host, 2)
    unlinked_upload.unlink()
    unlinked_upload.symlink_to(host.data / "evidence.xml")
    host_module.save(host.current, {"phase": "candidate_start_intent"})
    with pytest.raises(ValueError, match="current recovery operation"):
        host.archive_completed_updates("admin")
    assert completed.is_file()
    host_module.save(host.current, {"phase": "idle"})
    with host.exclusive():
        with pytest.raises(ValueError, match="already running"):
            host.archive_completed_updates("admin")
    assert host.staging_status()["archivable"] == 1
    unsafe = host.root / "archived-uploads"
    unsafe.symlink_to(host.data, target_is_directory=True)
    with pytest.raises(ValueError, match="root-owned and protected"):
        host.archive_completed_updates("admin")
    assert completed.is_file() and unlinked_upload.is_symlink()
    assert sorted(path.name for path in host.data.iterdir()) == ["analyzer.db", "evidence.xml"]


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_confirmed_deletion_removes_only_reviewed_archived_uploads(tmp_path):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = host_module.Host(config, engine)
    completed = staged_upload(host, 1)
    restored = staged_upload(host, 2, phase="restored", body=b"old restored package")
    current = staged_upload(host, 3)
    failed = staged_upload(host, 4, phase="failed")
    backup = completed.parent / "backup.tar"
    backup.write_bytes(b"unequivocally separate backup")
    completed_receipt = host.root / (completed.parent.name + ".json")
    restored_receipt = host.root / (restored.parent.name + ".json")
    host_module.save(host.current, {"id": current.parent.name, "phase": "complete"})
    host.archive_uploads([completed, restored], "admin", "fixture")
    archive = host.root / "archived-uploads"
    archived = [archive / file.parent.name / file.name for file in (completed, restored)]
    different_file = archived[0].with_name("receipt.json")
    different_file.write_bytes(b"unrelated history")
    protected = (backup, completed_receipt, restored_receipt, host.current, current, failed, different_file)
    before = {path: path.read_bytes() for path in protected}

    review = host.review_archived_uploads()
    assert review["count"] == 2
    assert review["bytes"] == sum(file.stat().st_size for file in archived)
    with pytest.raises(ValueError, match="Review and confirm"):
        host.delete_archived_uploads(review["plan_digest"], "", "admin")
    assert all(path.is_file() for path in archived)

    result = host.delete_archived_uploads(review["plan_digest"], "DELETE ARCHIVED UPLOADS", "admin")
    assert result == {"deleted_uploads": 2, "deleted_bytes": review["bytes"]}
    assert all(not path.exists() for path in archived)
    assert {path: path.read_bytes() for path in protected} == before
    with pytest.raises(ValueError, match="Archived uploads changed"):
        host.delete_archived_uploads(review["plan_digest"], "DELETE ARCHIVED UPLOADS", "admin")
    assert not engine.calls


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_delete_refuses_stale_review_and_running_work(tmp_path):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    original = staged_upload(host, 1)
    host.archive_completed_updates("admin")
    old = host.review_archived_uploads()
    newer = staged_upload(host, 2)
    host.archive_completed_updates("admin")
    with pytest.raises(ValueError, match="Archived uploads changed"):
        host.delete_archived_uploads(old["plan_digest"], "DELETE ARCHIVED UPLOADS", "admin")
    review = host.review_archived_uploads()
    assert review["count"] == 2
    host_module.save(host.current, {"phase": "candidate_start_intent"})
    with pytest.raises(ValueError, match="current recovery operation"):
        host.delete_archived_uploads(review["plan_digest"], "DELETE ARCHIVED UPLOADS", "admin")
    assert all((host.root / "archived-uploads" / file.parent.name / file.name).is_file()
               for file in (original, newer))


@pytest.mark.skipif(os.geteuid() != 0, reason="Run protected recovery storage checks as root in isolated Linux")
def test_delete_never_selects_unproven_linked_or_current_archives(tmp_path):
    config = configuration(tmp_path)
    host = host_module.Host(config, Engine(config))
    completed = staged_upload(host, 1)
    current = staged_upload(host, 2)
    linked = staged_upload(host, 3)
    hardlinked = staged_upload(host, 4)
    orphan = staged_upload(host, 5, receipt=False)
    files = [completed, current, linked, hardlinked, orphan]
    host.archive_uploads(files, "admin", "fixture")
    archived = [host.root / "archived-uploads" / file.parent.name / file.name for file in files]
    evidence = host.data / "evidence.xml"
    archived[2].unlink()
    archived[2].symlink_to(evidence)
    archived[3].unlink()
    os.link(evidence, archived[3])
    host_module.save(host.current, {"phase": "complete", "id": current.parent.name})
    review = host.review_archived_uploads()
    assert review["count"] == 1
    host.delete_archived_uploads(review["plan_digest"], "DELETE ARCHIVED UPLOADS", "admin")
    assert not archived[0].exists()
    assert all(path.exists() for path in archived[1:])
    assert archived[2].is_symlink() and archived[3].stat().st_ino == evidence.stat().st_ino
    assert evidence.read_text() == "original exact bytes"


class Engine:
    def __init__(self, config):
        self.calls = []
        self.items = {"old": {"Id": "old", "Image": "sha256:" + "a" * 64, "Name": "/nct",
            "Config": {"Env": ["NCT_AUTH_MODE=local"], "Labels": {}, "Cmd": ["uvicorn", "app.main:app"]},
            "State": {"Running": True, "Status": "running"},
            "NetworkSettings": {"Networks": {"bridge": {}}},
            "Mounts": [{"Destination": "/data", "Type": "bind", "Source": config["data_dir"]}],
            "HostConfig": {"Binds": [config["data_dir"] + ":/data:rw"],
                           "RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 4}}}}

    def inspect(self, name):
        for value in self.items.values():
            if name in (value["Id"], value["Name"].lstrip("/")):
                return copy.deepcopy(value)
        raise ValueError("not found")

    def exists(self, name):
        try:
            return self.inspect(name)
        except ValueError:
            return None

    def command(self, *args):
        self.calls.append(args)
        if args[:2] == ("ps", "-aq"):
            return "\n".join(self.items)
        if args[0] in {"stop", "start", "update", "rename"}:
            target = self.items[self.inspect(args[-2] if args[0] == "rename" else args[-1])["Id"]]
            if args[0] == "stop":
                target["State"] = {"Running": False, "Status": "exited"}
            elif args[0] == "start":
                target["State"] = {"Running": True, "Status": "running"}
            elif args[0] == "update":
                policy = args[1].split("=", 1)[1].split(":")
                target["HostConfig"]["RestartPolicy"] = {"Name": policy[0], "MaximumRetryCount": int(policy[1]) if len(policy) > 1 else 0}
            else:
                target["Name"] = "/" + args[-1]
        return ""

    def create(self, name, config):
        original = copy.deepcopy(self.items["old"])
        index = 1
        identifier = "new"
        while identifier in self.items:
            index += 1
            identifier = f"new-{index}"
        mounts = []
        for binding in config["HostConfig"].get("Binds", []):
            source, destination, *_options = binding.split(":")
            mounts.append({"Destination": destination, "Type": "bind", "Source": source,
                           "RW": not _options or _options[0] != "ro"})
        original.update(Id=identifier, Name="/" + name, Image=config["Image"], Config=config,
                        HostConfig=config["HostConfig"], Mounts=mounts,
                        NetworkSettings={"Networks": {
                            host_module.expected_network_name(config): {}
                        }})
        original["State"] = {"Running": False, "Status": "created"}
        self.items[identifier] = original
        return identifier


class StorageHost(host_module.Host):
    """Real cold backup/restore, simulated Docker process state."""
    def restore_history(self, state, original, current, protected):
        # This adapter has no application process. The mounted fixture below
        # executes the real read-only check against actual retirement records.
        return None

    def helper(self, image, mode, *, root=None, immutable=True, progress=None):
        root = Path(root or self.data)
        if mode == "active":
            return []
        files = {p.relative_to(root).as_posix(): host_module.digest_file(p) for p in root.rglob("*") if p.is_file()}
        return {"restore_files": files, "files": {k: v for k, v in files.items() if k != "analyzer.db"},
            "artifact_registry": [], "database": {"tables": {"evidence": 1}}}

    def compatibility(self, *_args, **_kwargs):
        pass

    def candidate_runtime_contract(self, state):
        return {
            "build_id": state["manifest"].get("build_id", "candidate"),
            "build_commit": state["manifest"].get("build_commit", "b" * 40),
            "schema": {
                "writable_schema_version": 9,
                "readable_schema_versions": [8, 9],
                "data_layout_contract": schema.DATA_LAYOUT_CONTRACT,
            },
            "guard_contract": "nct-retirement-guard-v1",
        }

    def checkpoint(self, image):
        with sqlite3.connect(self.data / "analyzer.db") as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def provision_retirement_guard(self, image):
        return {"contract": "nct-retirement-guard-v1"}

    def mark_retirement_restore_hold(self, image, operation_id):
        return {"state": "hold", "operation_id": operation_id}

    def reconcile_retirement_restore(self, image, operation_id):
        return {"state": "ready", "revision": 0, "event_digest": "root"}

    def runtime_supports_retirement_guard(self, target):
        return True

    def verify_original_restore_contract(self, state):
        pass

    def verify_health(self, state, original=False):
        if getattr(self, "fail_candidate", False) and not original:
            (self.data / "evidence.xml").write_text("candidate damaged bytes")
            raise ValueError("Candidate failed startup")
        return {"status": "ok"}


class VirginGuardHost(StorageHost):
    """Exercise the real independent provisioner before any runtime can bind it."""

    def provision_retirement_guard(self, image):
        return provision_retirement_guard(
            self.retirement_guard,
            installation_id=self.config["container"],
            data_identity=self.retirement_data_identity,
        )

    def mark_retirement_restore_hold(self, image, operation_id):
        raise AssertionError("a candidate that never started cannot require restore")

    def reconcile_retirement_restore(self, image, operation_id):
        raise AssertionError("a candidate that never started cannot require reconcile")


class EarlyStartVirginGuardHost(VirginGuardHost):
    """Run the exact v8-to-v9 and guard reconciliation after early start failure."""

    def mark_retirement_restore_hold(self, image, operation_id):
        return mark_retirement_restore_hold(
            self.retirement_guard,
            data_identity=self.retirement_data_identity,
            operation_id=operation_id,
            detail="before replacing live evidence with a verified backup",
        ).__dict__

    def reconcile_retirement_restore(self, image, operation_id):
        db_path = self.data / "analyzer.db"
        attempt = schema.begin_schema_migration(db_path)
        init_evidence_retirement_storage(db_path)
        schema.complete_schema_migration(db_path, attempt)
        return reconcile_retirement_restore(
            db_path,
            data_dir=self.data,
            guard_dir=self.retirement_guard,
            data_identity=self.retirement_data_identity,
            operation_id=operation_id,
        ).__dict__

    def runtime_supports_retirement_guard(self, target):
        return False


class FirstBindInterruptedHost(EarlyStartVirginGuardHost):
    """Model candidate startup dying during its normal first guard binding."""

    def verify_health(self, state, original=False):
        if not original and not getattr(self, "first_bind_attempted", False):
            self.first_bind_attempted = True
            db_path = self.data / "analyzer.db"
            attempt = schema.begin_schema_migration(db_path)
            init_evidence_retirement_storage(db_path)
            schema.complete_schema_migration(db_path, attempt)
            try:
                check_retirement_guard(
                    db_path,
                    data_dir=self.data,
                    guard_dir=self.retirement_guard,
                    data_identity=self.retirement_data_identity,
                )
            except BaseException as exc:
                raise ValueError(
                    "candidate disappeared during first retirement binding"
                ) from exc
        return super().verify_health(state, original=original)


class CompatibleRecoveryHost(EarlyStartVirginGuardHost):
    """Fail once after a protected write, then accept only the pinned candidate."""

    def runtime_supports_retirement_guard(self, target):
        return (
            target.get("Image") == "sha256:" + "b" * 64
            and host_module.Host.runtime_supports_retirement_guard(self, target)
        )

    def check_retirement_guard(self, image):
        return check_retirement_guard(
            self.data / "analyzer.db",
            data_dir=self.data,
            guard_dir=self.retirement_guard,
            data_identity=self.retirement_data_identity,
        ).__dict__

    def verify_health(self, state, original=False):
        if not original and not getattr(self, "failed_once", False):
            self.failed_once = True
            db_path = self.data / "analyzer.db"
            attempt = schema.begin_schema_migration(db_path)
            init_evidence_retirement_storage(db_path)
            schema.complete_schema_migration(db_path, attempt)
            check_retirement_guard(
                db_path,
                data_dir=self.data,
                guard_dir=self.retirement_guard,
                data_identity=self.retirement_data_identity,
            )
            retire_evidence(
                db_path,
                source_family=NMAP_IMPORT,
                encounter_id="observation-retired",
                actor="analyst",
                reason="qualification failure-path retirement",
                adapter=nmap_import_adapter(),
            )
            check_retirement_guard(
                db_path,
                data_dir=self.data,
                guard_dir=self.retirement_guard,
                data_identity=self.retirement_data_identity,
            )
            (self.data / "evidence.xml").write_text("candidate later bytes")
            raise ValueError("candidate failed after protected retirement")
        return {"status": "ok"}


def _replace_database_with_exact_v8(path: Path) -> None:
    path.unlink()
    with sqlite3.connect(path) as db:
        db.executescript(
            (Path(__file__).parent / "fixtures/phase5_r1_schema.sql").read_text()
        )
        v7_fingerprint = schema.schema_fingerprint(db)
        for version, identity in enumerate(schema.MIGRATION_PLAN[:7], 1):
            db.execute(
                "INSERT INTO nct_schema_migrations VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    identity, version, "v8-updater-fixture", "fixture", "completed", 1,
                    "fixture", "fixture", "fixture", v7_fingerprint,
                    v7_fingerprint, None,
                ),
            )
        db.execute(schema.HISTORY_INTENT_DDL)
        db.execute(
            "INSERT INTO nct_schema_state VALUES (1,7,7,?,?,?,?,?,?)",
            (
                schema.DATA_LAYOUT_CONTRACT,
                schema.migration_plan_digest(schema.MIGRATION_PLAN[:7]),
                v7_fingerprint, "v8-updater-fixture", "fixture", "fixture",
            ),
        )
    init_scan_history_index_storage.__wrapped__(path)
    with sqlite3.connect(path) as db:
        v8_fingerprint = schema.schema_fingerprint(db)
        db.execute(
            "INSERT INTO nct_schema_migrations VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                schema.HISTORY_RULES_MIGRATION_ID, 8, "v8-updater-fixture", "fixture",
                "completed", 1, "fixture", "fixture", "fixture",
                v7_fingerprint, v8_fingerprint, None,
            ),
        )
        db.execute(
            """UPDATE nct_schema_state
                  SET schema_contract_version=8,schema_version=8,
                      migration_plan_digest=?,schema_fingerprint=?""",
            (
                schema.migration_plan_digest(schema.MIGRATION_PLAN[:8]),
                v8_fingerprint,
            ),
        )


def planned_host(tmp_path, host_class=StorageHost):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = host_class(config, engine)
    folder = host.root / ("1" * 32)
    (folder / "release").mkdir(parents=True)
    image = folder / "release/image.tar"
    image.write_bytes(b"candidate image")
    state = {"id": "1" * 32, "actor": "analyst", "original": engine.inspect("old"),
        "candidate_image_id": "sha256:" + "b" * 64,
        "candidate_runtime_env": {
            "NCT_APP_VERSION": "test-version",
            "NCT_BUILD_ID": "candidate",
            "NCT_BUILD_COMMIT": "b" * 40,
        },
        "original_build": {"build_id": "old", "build_commit": "a" * 40},
        "manifest": {
            "build_id": "candidate", "build_commit": "b" * 40,
            "image_config_id": "sha256:" + "b" * 64,
            "image_sha256": host_module.digest_file(image),
        },
        "plan_digest": "d" * 64}
    host.phase(state, "validated")
    return host, engine


def test_candidate_replacement_always_receives_required_protected_guard(tmp_path):
    host, _engine = planned_host(tmp_path)
    replacement = host.replacement(host.read())
    environment = {
        item.split("=", 1)[0]: item.split("=", 1)[1]
        for item in replacement["Env"] if "=" in item
    }
    assert environment["NCT_RETIREMENT_GUARD_MODE"] == "required"
    assert environment["NCT_RETIREMENT_GUARD_DIR"] == "/run/nct-retirement-guard"
    assert environment["NCT_RETIREMENT_DATA_IDENTITY"] == host.retirement_data_identity
    assert any(
        item == f"{host.retirement_guard}:/run/nct-retirement-guard:rw"
        for item in replacement["HostConfig"]["Binds"]
    )


def _protected_source(tmp_path, *, custom=False):
    import subprocess
    import sys

    class MountedEngine(Engine):
        def command(self, *args, **kwargs):
            if args[:2] != ("exec", "old"):
                return super().command(*args, **kwargs)
            assert args[2:5] == ("python", "-B", "-c")
            command = [sys.executable, *args[3:6], str(folder), str(data), *args[8:]]
            result = subprocess.run(command, capture_output=True, text=True, timeout=15)
            if result.returncode:
                raise host_module.HostCommandFailed(args, result.returncode)
            return result.stdout

    config = configuration(tmp_path)
    config["state_dir"] = str(tmp_path / ("other" if custom else "deployment") / "recovery-console")
    data = Path(config["data_dir"])
    folder = tmp_path / "retirement-guard"
    engine = MountedEngine(config)
    host = host_module.Host(config, engine, initialize_state=False)
    target = engine.items["old"]
    target["Config"]["Env"] += [
        "NCT_RETIREMENT_GUARD_MODE=required",
        "NCT_RETIREMENT_GUARD_DIR=/run/nct-retirement-guard",
        "NCT_RETIREMENT_DATA_IDENTITY=" + host.retirement_data_identity,
    ]
    target["Mounts"].append({
        "Destination": "/run/nct-retirement-guard", "Source": str(folder), "Type": "bind", "RW": True,
    })
    target["HostConfig"]["Binds"].append(f"{folder}:/run/nct-retirement-guard:rw")
    db = data / "analyzer.db"
    init_evidence_retirement_storage(db)
    provision_retirement_guard(folder, installation_id="nct", data_identity=host.retirement_data_identity)
    guard = dict(data_dir=data, guard_dir=folder, data_identity=host.retirement_data_identity)
    assert check_retirement_guard(db, **guard).ready
    from app.evidence_retirement import EvidenceRetirementAdapter
    retire_evidence(
        db, source_family=NMAP_IMPORT, encounter_id="example", actor="reviewer",
        reason="test retirement before update",
        adapter=EvidenceRetirementAdapter(
            resolve_identities=lambda _db, key: {"encounter_id": key, "observation_id": "sample"},
            active_work_detail=lambda *_args: None,
        ),
    )
    assert check_retirement_guard(db, **guard).revision == 1
    return host, target, folder


@pytest.mark.parametrize("custom", [False, True])
def test_install_pins_application_history_before_first_update(tmp_path, custom):
    host, target, folder = _protected_source(tmp_path, custom=custom)
    fallback = host.retirement_guard
    with pytest.raises(ValueError, match="one verified"):
        host.verify_guard_source(target)
    host.guard_for_install(target)
    assert host.config["retirement_guard_dir"] == str(folder)
    installed = host_module.Host(host.config, host.engine, initialize_state=False)
    assert installed.verify_guard_source(target).st_ino == folder.stat().st_ino
    assert not fallback.exists() and not installed.root.exists()


@pytest.mark.parametrize("fault", [
    "missing", "wrong_source", "duplicate", "identity", "link", "split", "hold",
    "high_water", "event", "missing_bind", "permissions", "intent", "incomplete",
    "nested", "overlay", "extra_bind", "tmpfs", "mount_spec", "stripped",
])
def test_update_does_not_repair_or_replace_uncertain_guard(tmp_path, fault):
    host, target, folder = _protected_source(tmp_path)
    fallback = host.retirement_guard
    host.guard_for_install(target)
    if fault == "missing":
        folder.rename(tmp_path / "held")
    elif fault == "wrong_source":
        target["Mounts"][-1]["Source"] = str(fallback)
    elif fault == "duplicate":
        target["Mounts"].append(target["Mounts"][-1])
    elif fault == "identity":
        target["Config"]["Env"][-1] += "-other"
    elif fault == "link":
        folder.rename(tmp_path / "held")
        folder.symlink_to(tmp_path / "held", target_is_directory=True)
    elif fault == "split":
        fallback.parent.mkdir()
        import shutil
        shutil.copytree(folder, fallback)
    elif fault == "hold":
        (folder / HOLD_FILE).touch()
    elif fault == "high_water":
        (folder / HIGH_WATER_FILE).unlink()
    elif fault == "intent":
        (folder / guard_module.INITIAL_BIND_FILE).write_bytes(b"bad")
    elif fault == "incomplete":
        (folder / guard_module.INITIAL_BIND_COMPLETE_FILE).unlink()
    elif fault == "event":
        next((folder / "events").glob("*.json")).unlink()
    elif fault == "missing_bind":
        target["Mounts"].pop()
    elif fault == "permissions":
        folder.chmod(0o755)
    elif fault == "stripped":
        target["Config"]["Env"] = []
        target["Mounts"].pop()
        target["HostConfig"]["Binds"].pop()
        folder.rename(tmp_path / "held")
        folder.mkdir(mode=0o700)
    elif fault == "mount_spec":
        target["HostConfig"]["Binds"].pop()
        target["HostConfig"]["Mounts"] = [{
            "Type": "bind", "Source": str(folder), "Target": "/run/nct-retirement-guard",
        }]
    elif fault == "extra_bind":
        target["HostConfig"]["Binds"].append("/tmp:/run/nct-retirement-guard/events:rw")
    elif fault == "tmpfs":
        target["HostConfig"]["Tmpfs"] = {"/run/nct-retirement-guard/events": "rw"}
    elif fault in {"nested", "overlay"}:
        target["Mounts"].append({"Destination": "/run/nct-retirement-guard/events"
                                 if fault == "nested" else "/run"})

    def records():
        return {p: (p.lstat().st_mode, p.read_bytes() if p.is_file() else None)
                for p in tmp_path.rglob("*") if p.suffix != ".db" and not p.name.endswith(("-wal", "-shm"))}

    before = records()
    with pytest.raises(ValueError, match="one verified"):
        host.verify_guard_source(target)
    assert records() == before
    assert target["State"]["Running"]


def _retained_restore(tmp_path, monkeypatch):
    import subprocess
    import sys

    host, original, folder = _protected_source(tmp_path)
    host.guard_for_install(original)
    original.update(Name="/nct-rollback-original", State={"Running": False, "Status": "exited"})
    state = {"id": "9" * 32, "original": copy.deepcopy(original), "candidate_may_have_written": True}
    current = copy.deepcopy(original)
    current.update(Name="/nct", Id="candidate", State={"Running": True, "Status": "running"})
    current["Config"]["Labels"]["org.nct.update-operation"] = state["id"]
    host.engine.items["candidate"] = current
    host = host_module.Host(host.config, host.engine)
    host.phase(state, "complete")
    mounted = folder

    def run_helper(image, options, command):
        assert image == original["Image"]
        assert options == ["--read-only", "--mount", f"type=bind,src={folder},dst=/retirement-guard,readonly"]
        process = subprocess.run([sys.executable, *command[:3], str(folder), *command[4:]],
                                 capture_output=True, text=True, timeout=15)
        if process.returncode:
            raise ValueError(process.stderr)
        return process.stdout

    real_command = host.engine.command

    def command(*args, **kwargs):
        if args[:2] == ("exec", "candidate"):
            if mounted != folder:
                return json.dumps([mounted.stat().st_dev, mounted.stat().st_ino])
            return real_command("exec", "old", *args[2:])
        return real_command(*args, **kwargs)

    def replace_directory():
        nonlocal mounted
        import shutil
        mounted = folder.rename(tmp_path / "still-mounted")
        shutil.copytree(mounted, folder)

    monkeypatch.setattr(host, "run_helper", run_helper)
    monkeypatch.setattr(host.engine, "command", command)
    return host, original, current, folder, replace_directory


@pytest.mark.parametrize("fault", ["inode", PROVISIONING_FILE, BINDING_FILE, HIGH_WATER_FILE, "mirror", "foreign"])
def test_retained_rollback_checks_history_on_every_attempt(tmp_path, monkeypatch, fault):
    host, original, current, folder, replace_directory = _retained_restore(tmp_path, monkeypatch)
    assert host.check_restore_guards(host.read(), original, current)
    if fault == "inode":
        replace_directory()
    else:
        current["State"]["Running"] = False
        if fault == "mirror":
            next((folder / "events").glob("*.json")).unlink()
        elif fault == "foreign":
            guard_module.mark_retirement_restore_hold(folder, data_identity=host.retirement_data_identity,
                                                     operation_id="other", detail="other restore")
        else:
            (folder / fault).unlink()
    before = {p: p.read_bytes() for p in folder.rglob("*") if p.is_file()}
    writers = copy.deepcopy(host.engine.items)
    for _ in range(2):
        with pytest.raises(ValueError, match="one verified"):
            host.rollback("analyst")
        assert host.public()["recovery_guidance"] == "guard_review"
        assert not host.read().get("swap") and host.engine.items == writers
        assert before == {p: p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@pytest.mark.parametrize("running", [False, True])
@pytest.mark.parametrize("may_have_written", [False, True])
def test_unsupported_guard_blocks_restart_and_restore(tmp_path, monkeypatch, running, may_have_written):
    """An older helper must refuse a valid but unsupported independent history."""
    host, original, current, folder, _ = _retained_restore(tmp_path, monkeypatch)
    current["State"]["Running"] = running
    state = host.read()
    state["candidate_may_have_written"] = may_have_written
    host.phase(state, "interrupted")
    assert host.check_restore_guards(host.read(), original, current)
    path = folder / PROVISIONING_FILE
    record = guard_module._read_receipt(path)
    record["contract"] = "synthetic-unsupported-guard"
    guard_module._atomic_receipt(path, record)
    assert guard_module._read_receipt(path) == record
    history = {p: p.read_bytes() for p in folder.rglob("*") if p.is_file()}
    writers = copy.deepcopy(host.engine.items)
    for _ in range(2):
        with pytest.raises(ValueError, match="one verified"):
            host.rollback("analyst")
        assert host.public()["recovery_guidance"] == "guard_review"
        assert not host.read().get("swap")
        assert host.engine.items == writers
        assert history == {p: p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def test_stopped_rollback_allows_own_restore_hold_without_opening_database(tmp_path, monkeypatch):
    host, original, current, folder, _ = _retained_restore(tmp_path, monkeypatch)
    state = host.read()
    current["State"]["Running"] = False
    guard_module.mark_retirement_restore_hold(folder, data_identity=host.retirement_data_identity,
                                             operation_id=state["id"], detail="restore")
    host.data.rename(tmp_path / "parked")
    assert host.check_restore_guards(state, original, current).st_ino == folder.stat().st_ino


@pytest.mark.parametrize("fault", ["saved", "original", "candidate", "other_history"])
def test_guard_drift_blocks_retained_restore_before_stopping_either_writer(tmp_path, fault):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    state = host.read()
    if fault == "other_history":
        (tmp_path / "deployment" / "retirement-guard").mkdir(parents=True)
    else:
        target = {"saved": state["original"], "original": engine.items["old"],
                  "candidate": engine.items["new"]}[fault]
        target["Mounts"].append({"Destination": "/run/nct-retirement-guard/events"})
    host.phase(state, "complete")
    before = copy.deepcopy(engine.items)
    with pytest.raises(ValueError, match="one verified"):
        host.rollback("analyst")
    assert engine.items == before and engine.inspect("new")["State"]["Running"]
    assert not (host.retirement_guard / HOLD_FILE).exists()
    assert not host.read().get("swap")
    assert not host.read().get("compatible_recovery")


def test_other_mount_with_similar_name_is_preserved(tmp_path):
    host, engine = planned_host(tmp_path)
    state = host.read()
    item = "/safe:/run/nct-retirement-guard-notes:ro"
    state["original"]["HostConfig"]["Binds"].append(item)
    assert not host.guard_declared(state["original"])
    assert item in host.replacement(state)["HostConfig"]["Binds"]


def test_guard_drift_blocks_apply_before_stopping_the_original(tmp_path):
    host, engine = planned_host(tmp_path)
    original = engine.items["old"]
    original["Config"]["Env"].append("NCT_RETIREMENT_GUARD_MODE=required")
    state = host.read()
    state["original"] = engine.inspect("old")
    host.phase(state, "validated")
    with pytest.raises(ValueError, match="one verified"):
        host.apply(state["plan_digest"], "admin")
    assert engine.inspect("old")["State"]["Running"]
    assert host.read()["phase"] == "validated"
    assert not host.retirement_guard.exists()


def test_runtime_guard_support_requires_exact_host_bind_source_type_and_mode(tmp_path):
    host, _engine = planned_host(tmp_path)
    target = {
        "Config": {"Env": [
            "NCT_RETIREMENT_GUARD_MODE=required",
            "NCT_RETIREMENT_GUARD_DIR=/run/nct-retirement-guard",
            "NCT_RETIREMENT_DATA_IDENTITY=" + host.retirement_data_identity,
        ]},
        "Mounts": [{
            "Type": "bind", "Source": str(host.retirement_guard),
            "Destination": "/run/nct-retirement-guard", "RW": True,
        }],
    }
    assert host_module.Host.runtime_supports_retirement_guard(host, target)
    target["Mounts"][0]["Source"] = str(tmp_path / "wrong")
    assert not host_module.Host.runtime_supports_retirement_guard(host, target)
    target["Mounts"][0]["Source"] = str(host.retirement_guard)
    target["Mounts"][0]["Type"] = "volume"
    assert not host_module.Host.runtime_supports_retirement_guard(host, target)


def test_handoff_is_expiring_one_use_and_not_a_console_session(tmp_path):
    host = host_module.Host(configuration(tmp_path))
    code = host.token("analyst")
    with pytest.raises(PermissionError):
        host.identity(code)
    assert host.identity(code, "handoff", consume=True) == "analyst"
    with pytest.raises(PermissionError):
        host.identity(code, "handoff", consume=True)
    expired = host.token("analyst", seconds=-1)
    with pytest.raises(PermissionError):
        host.identity(expired, "handoff")


def test_access_code_process_does_not_interrupt_service_owned_operation(tmp_path):
    host, engine = planned_host(tmp_path)
    host.phase(host.read(), "candidate_created")
    host_module.Host(host.config, engine)
    assert host.read()["phase"] == "candidate_created"
    host_module.Host(host.config, engine, reconcile=True)
    assert host.read()["phase"] == "interrupted"


def test_exclusive_conflict_does_not_change_current_operation(tmp_path):
    host, _ = planned_host(tmp_path)
    before = host.read()
    with host.exclusive(), pytest.raises(ValueError):
        host.apply("d" * 64, "other")
    assert host.read() == before


def test_real_backup_and_failed_candidate_restore_preserve_both_versions(tmp_path):
    host, engine = planned_host(tmp_path)
    host.fail_candidate = True
    host.apply("d" * 64, "analyst")
    state = host.read()
    assert state["phase"] == "awaiting_restore_sign_in"
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"
    assert Path(state["quarantine_path"]).joinpath("evidence.xml").read_text() == "candidate damaged bytes"
    assert engine.inspect("nct")["Id"] == "old"
    assert engine.inspect("old")["HostConfig"]["RestartPolicy"] == {"Name": "on-failure", "MaximumRetryCount": 4}


def test_first_v8_upgrade_create_failure_restarts_without_binding_virgin_guard(
    tmp_path, monkeypatch,
):
    host, engine = planned_host(tmp_path, VirginGuardHost)
    _replace_database_with_exact_v8(host.data / "analyzer.db")

    def fail_before_candidate_exists(*_args, **_kwargs):
        raise ValueError("simulated container create refusal")

    monkeypatch.setattr(engine, "create", fail_before_candidate_exists)
    host.apply("d" * 64, "analyst")

    state = host.read()
    assert state["phase"] == "awaiting_restore_sign_in"
    assert state["candidate_may_have_written"] is False
    assert state["completion_kind"] == "original_reconciliation"
    assert state["recovery_outcome"] == {
        "backup_swapped": False,
        "later_evidence_preserved": False,
    }
    assert engine.inspect("old")["State"]["Running"] is True
    assert schema.schema_state(host.data / "analyzer.db")["schema_version"] == 8
    assert (host.retirement_guard / PROVISIONING_FILE).is_file()
    assert not (host.retirement_guard / BINDING_FILE).exists()
    assert not (host.retirement_guard / HIGH_WATER_FILE).exists()
    assert not (host.retirement_guard / HOLD_FILE).exists()
    assert not state.get("quarantine_path")
    receipt = host.retirement_guard / PROVISIONING_FILE
    original = receipt.read_bytes()
    assert host.verify_guard_source(engine.inspect("old")) is None
    assert receipt.read_bytes() == original
    receipt.write_bytes(original.replace(b"nct-retirement", b"bad-retirement"))
    with pytest.raises(ValueError, match="one verified"):
        host.verify_guard_source(engine.inspect("old"))
    receipt.write_bytes(original)
    (host.retirement_guard / "events" / "unexpected").touch()
    with pytest.raises(ValueError, match="one verified"):
        host.verify_guard_source(engine.inspect("old"))


def test_first_v8_upgrade_early_start_failure_recovers_virgin_guard_and_stays_fenced(
    tmp_path, monkeypatch,
):
    host, engine = planned_host(tmp_path, EarlyStartVirginGuardHost)
    _replace_database_with_exact_v8(host.data / "analyzer.db")
    original_command = engine.command

    def fail_before_candidate_start(*arguments):
        if arguments == ("start", "new"):
            raise ValueError("simulated early candidate start refusal")
        return original_command(*arguments)

    monkeypatch.setattr(engine, "command", fail_before_candidate_start)
    host.apply("d" * 64, "analyst")

    state = host.read()
    assert state["phase"] == "interrupted"
    assert state["candidate_may_have_written"] is True
    assert "restart policy remains disabled" in state["detail"]
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"
    assert schema.schema_state(host.data / "analyzer.db")["schema_version"] == 9
    status = check_retirement_guard(
        host.data / "analyzer.db",
        data_dir=host.data,
        guard_dir=host.retirement_guard,
        data_identity=host.retirement_data_identity,
    )
    assert status.ready and status.revision == 0
    assert not (host.retirement_guard / HOLD_FILE).exists()
    assert (host.retirement_guard / BINDING_FILE).is_file()
    assert (host.retirement_guard / HIGH_WATER_FILE).is_file()
    assert (host.retirement_guard / "virgin-restore-binding.json").is_file()
    assert engine.inspect("old")["State"]["Running"] is False
    assert engine.inspect("old")["HostConfig"]["RestartPolicy"]["Name"] == "no"


def _prepare_v8_compatible_restore(tmp_path):
    host, engine = planned_host(tmp_path, CompatibleRecoveryHost)
    _replace_database_with_exact_v8(host.data / "analyzer.db")
    with sqlite3.connect(host.data / "analyzer.db") as db:
        db.execute(
            "INSERT INTO analyst_users VALUES (?,?,?,?,?,?,?,?)",
            (
                "admin", "Range Administrator", "admin", "salt", "hash", 0,
                "now", "fixture",
            ),
        )
        db.executemany(
            "INSERT INTO artifact_registry VALUES (?,?,?,?,?,?)",
            [
                ("1" * 64, 14, "application/xml", "/data/retired.xml", "now", "now"),
                ("2" * 64, 13, "application/xml", "/data/active.xml", "now", "now"),
            ],
        )
        db.executemany(
            "INSERT INTO artifact_observations VALUES (?,?,?,?,?,?,?,?)",
            [
                ("observation-retired", "1" * 64, "nmap_import", "import-retired", "now", "retired.xml", "analyst", "{}"),
                ("observation-active", "2" * 64, "nmap_import", "import-active", "now", "active.xml", "analyst", "{}"),
            ],
        )
    (host.data / "retired.xml").write_text("retired bytes")
    (host.data / "active.xml").write_text("active bytes")
    state = host.read()
    state["manifest"].update(build_id="candidate", build_commit="b" * 40)
    host.prepare_compatible_recovery_proof(state)
    host.phase(state, "validated")
    host.apply("d" * 64, "analyst")
    return host, engine


def test_v8_restore_returns_on_exact_compatible_runtime_with_retirement_preserved(
    tmp_path,
):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    state = host.read()
    assert state["phase"] == "awaiting_compatible_recovery"
    assert state["retirement"]["revision"] == 1
    assert state["retirement"]["state"] == "ready"
    assert engine.inspect("old")["State"]["Running"] is False
    assert engine.inspect("old")["HostConfig"]["RestartPolicy"]["Name"] == "no"
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"
    assert Path(state["quarantine_path"]).joinpath("evidence.xml").read_text() == "candidate later bytes"

    host.resume_compatible_recovery("analyst")
    state = host.read()
    assert state["phase"] == "awaiting_restore_sign_in"
    assert state["compatible_runtime_recovery"] is True
    runtime = engine.inspect("nct")
    assert runtime["Id"] == state["compatible_recovery_runtime_id"]
    assert runtime["Image"] == "sha256:" + "b" * 64
    assert runtime["State"]["Running"] is True
    assert runtime["HostConfig"]["RestartPolicy"]["Name"] == "no"
    with sqlite3.connect(host.data / "analyzer.db") as db:
        active_sql, active_parameters = active_encounter_sql(
            NMAP_IMPORT, "o.observation_id",
        )
        rows = db.execute(
            "SELECT observation_id FROM artifact_observations o WHERE "
            + active_sql + " ORDER BY observation_id",
            active_parameters,
        ).fetchall()
        account = db.execute(
            "SELECT username,display_name,role,password_salt,password_hash,disabled "
            "FROM analyst_users WHERE username='admin'"
        ).fetchone()
    assert rows == [("observation-active",)]
    assert account == (
        "admin", "Range Administrator", "admin", "salt", "hash", 0,
    )
    assert (host.data / "retired.xml").read_text() == "retired bytes"
    assert (host.data / "active.xml").read_text() == "active bytes"


def test_compatible_recovery_existing_account_and_final_restart_complete(
    tmp_path, monkeypatch,
):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    host.resume_compatible_recovery("analyst")

    class Cookie:
        name = "nct_session"

    class Response:
        status = 200

        def __init__(self, value):
            self.value = value

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class Opener:
        def __init__(self):
            self.responses = iter((
                {"authenticated": True},
                {"analyst": {"username": "admin", "role": "admin"}},
            ))

        def open(self, *_args, **_kwargs):
            return Response(next(self.responses))

    monkeypatch.setattr(
        host_module.ssl, "create_default_context", lambda **_kwargs: object(),
    )
    monkeypatch.setattr(
        host_module.http.cookiejar, "CookieJar", lambda: [Cookie()],
    )
    monkeypatch.setattr(
        host_module.urllib.request, "build_opener", lambda *_args: Opener(),
    )
    monkeypatch.setattr(
        host_module.json, "load", lambda response: response.value,
    )

    result = host.confirm(
        "admin", "temporary local value", "recovery-console",
    )
    state = host.read()
    assert state["phase"] == "restored"
    assert state["controller_sign_in_verified"] is True
    assert result["operation"]["phase"] == "restored"
    runtime = engine.inspect("nct")
    assert runtime["State"]["Running"] is True
    assert runtime["HostConfig"]["RestartPolicy"]["Name"] == "on-failure"
    assert not (host.data / "recovery" / "update-maintenance.json").exists()
    assert engine.inspect("old")["State"]["Running"] is False
    assert engine.inspect("old")["HostConfig"]["RestartPolicy"]["Name"] == "no"


def test_compatible_recovery_create_interruption_is_safe_to_retry(tmp_path, monkeypatch):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    original_create = engine.create
    interrupted = False

    def interrupt_once(name, config):
        nonlocal interrupted
        if name == "nct" and not interrupted:
            interrupted = True
            raise ValueError("simulated compatible runtime create interruption")
        return original_create(name, config)

    monkeypatch.setattr(engine, "create", interrupt_once)
    with pytest.raises(ValueError, match="create interruption"):
        host.resume_compatible_recovery("analyst")
    assert host.read()["phase"] == "compatible_recovery_create_intent"
    assert engine.inspect("old")["State"]["Running"] is False
    monkeypatch.setattr(engine, "create", original_create)
    host.resume_compatible_recovery("analyst")
    assert host.read()["phase"] == "awaiting_restore_sign_in"


def test_compatible_recovery_adopts_exact_container_created_before_host_loss(
    tmp_path, monkeypatch,
):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    original_create = engine.create
    interrupted = False

    class SimulatedHostLoss(BaseException):
        pass

    def create_then_lose_host(name, config):
        nonlocal interrupted
        identity = original_create(name, config)
        if name == "nct" and not interrupted:
            interrupted = True
            raise SimulatedHostLoss()
        return identity

    monkeypatch.setattr(engine, "create", create_then_lose_host)
    with pytest.raises(SimulatedHostLoss):
        host.resume_compatible_recovery("analyst")
    assert host.read()["phase"] == "compatible_recovery_create_intent"
    assert engine.inspect("nct")["State"]["Running"] is False

    restarted = CompatibleRecoveryHost(host.config, engine, reconcile=True)
    restarted.failed_once = True
    restarted.resume_compatible_recovery("analyst")
    assert restarted.read()["phase"] == "awaiting_restore_sign_in"
    assert restarted.read()["compatible_recovery_runtime_id"] == engine.inspect("nct")["Id"]


@pytest.mark.parametrize(
    "change",
    ["command", "environment", "capability", "restart", "port", "mount", "network"],
)
def test_compatible_recovery_refuses_drift_after_create_before_host_receipt(
    tmp_path, monkeypatch, change,
):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    original_create = engine.create

    class SimulatedHostLoss(BaseException):
        pass

    def create_then_lose_host(name, config):
        identity = original_create(name, config)
        if name == "nct":
            raise SimulatedHostLoss()
        return identity

    monkeypatch.setattr(engine, "create", create_then_lose_host)
    with pytest.raises(SimulatedHostLoss):
        host.resume_compatible_recovery("analyst")
    current = engine.items[engine.inspect("nct")["Id"]]
    if change == "command":
        current["Config"]["Cmd"] = ["sh", "-c", "sleep infinity"]
    elif change == "environment":
        current["Config"]["Env"].append("UNREVIEWED=1")
    elif change == "capability":
        current["HostConfig"]["CapAdd"] = ["SYS_ADMIN"]
    elif change == "restart":
        current["HostConfig"]["RestartPolicy"] = {
            "Name": "always", "MaximumRetryCount": 0,
        }
    elif change == "port":
        current["HostConfig"]["PortBindings"] = {
            "8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "1"}],
        }
    elif change == "mount":
        current["Mounts"].append({
            "Destination": "/host", "Type": "bind",
            "Source": str(tmp_path), "RW": True,
        })
    else:
        current["NetworkSettings"]["Networks"]["unreviewed"] = {}

    restarted = CompatibleRecoveryHost(host.config, engine, reconcile=True)
    restarted.failed_once = True
    with pytest.raises(ValueError, match="configuration differs|mount contract|network identity"):
        restarted.resume_compatible_recovery("analyst")
    assert engine.inspect("nct")["State"]["Running"] is False
    assert engine.inspect("old")["State"]["Running"] is False


def test_compatible_recovery_start_crash_is_safe_to_retry_after_helper_restart(
    tmp_path, monkeypatch,
):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    original_health = host.verify_health
    interrupted = False

    class SimulatedHostCrash(BaseException):
        pass

    def crash_after_start(state, original=False):
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            raise SimulatedHostCrash()
        return original_health(state, original=original)

    monkeypatch.setattr(host, "verify_health", crash_after_start)
    with pytest.raises(SimulatedHostCrash):
        host.resume_compatible_recovery("analyst")
    assert host.read()["phase"] == "compatible_recovery_start_intent"
    assert engine.inspect("nct")["State"]["Running"] is True

    restarted = CompatibleRecoveryHost(host.config, engine, reconcile=True)
    restarted.failed_once = True
    restarted.resume_compatible_recovery("analyst")
    assert restarted.read()["phase"] == "awaiting_restore_sign_in"
    assert engine.inspect("nct")["State"]["Running"] is True


@pytest.mark.parametrize("change", ["missing", "changed", "untested"])
def test_compatible_recovery_requires_verified_proof_before_start(tmp_path, change):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    state = host.read()
    assert state["phase"] == "awaiting_compatible_recovery"
    proof = host.root / state["id"] / "compatible-recovery.json"
    assert host.compatible_recovery_proof(state)["image_id"] == state["candidate_image_id"]
    if change == "missing":
        proof.rename(proof.with_suffix(".aside"))
    elif change == "changed":
        proof.write_bytes(proof.read_bytes() + b" ")
    else:
        state.pop("compatible_recovery_proof_sha256")
        host.phase(state, "awaiting_compatible_recovery")
    writers = copy.deepcopy(engine.items)
    for _ in range(2):
        with pytest.raises((ValueError, FileNotFoundError), match="Compatible recovery proof|compatible-recovery.json"):
            host.resume_compatible_recovery("analyst")
        assert host.read()["phase"] == "awaiting_compatible_recovery"
        assert engine.items == writers
        assert not any(item["State"]["Running"] for item in writers.values())
        assert (host.data / "evidence.xml").read_bytes() == b"original exact bytes"


@pytest.mark.parametrize("change", ["image", "mount"])
def test_compatible_recovery_refuses_changed_runtime_identity(tmp_path, change):
    host, engine = _prepare_v8_compatible_restore(tmp_path)
    state = host.read()
    host._compatible_recovery_container(state)
    current = engine.items[state["compatible_recovery_runtime_id"]]
    if change == "image":
        current["Image"] = "sha256:" + "d" * 64
    else:
        guard_mount = next(
            item for item in current["Mounts"]
            if item["Destination"] == "/run/nct-retirement-guard"
        )
        guard_mount["Source"] = str(tmp_path / "wrong-guard")
    with pytest.raises(
        ValueError,
        match="identity changed|guard binding|mount contract|unrelated container",
    ):
        host.resume_compatible_recovery("analyst")
    assert engine.inspect("old")["State"]["Running"] is False


def test_first_v8_candidate_binding_crash_restores_through_journaled_partial_root(
    tmp_path, monkeypatch,
):
    host, engine = planned_host(tmp_path, FirstBindInterruptedHost)
    _replace_database_with_exact_v8(host.data / "analyzer.db")
    original_atomic = guard_module._atomic_receipt
    interrupted = False

    class Crash(BaseException):
        pass

    def interrupt_first_high_water(path, body):
        nonlocal interrupted
        if path.name == HIGH_WATER_FILE and not interrupted:
            interrupted = True
            raise Crash()
        return original_atomic(path, body)

    monkeypatch.setattr(
        guard_module, "_atomic_receipt", interrupt_first_high_water,
    )
    host.apply("d" * 64, "analyst")

    state = host.read()
    assert interrupted
    assert state["phase"] == "interrupted"
    assert state["candidate_may_have_written"] is True
    assert "restart policy remains disabled" in state["detail"]
    status = check_retirement_guard(
        host.data / "analyzer.db",
        data_dir=host.data,
        guard_dir=host.retirement_guard,
        data_identity=host.retirement_data_identity,
    )
    assert status.ready and status.revision == 0
    assert (host.retirement_guard / guard_module.INITIAL_BIND_FILE).is_file()
    assert (host.retirement_guard / guard_module.VIRGIN_RESTORE_FILE).is_file()
    assert not (host.retirement_guard / HOLD_FILE).exists()
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"
    assert engine.inspect("old")["State"]["Running"] is False
    assert engine.inspect("old")["HostConfig"]["RestartPolicy"]["Name"] == "no"


def test_success_waits_for_real_sign_in_and_does_not_start_old_image(tmp_path):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    assert host.read()["phase"] == "awaiting_sign_in"
    assert host.read()["backup_verified"]
    assert host.read()["evidence_verified"]
    assert not host.read().get("controller_sign_in_verified")
    assert not engine.inspect("old")["State"]["Running"]
    assert engine.inspect("nct")["Id"] == "new"


def test_proven_fresh_first_session_creates_durable_release_intent(tmp_path, monkeypatch):
    config = configuration(tmp_path)
    for name in ("ca.pem", "cert.pem", "key.pem"):
        (tmp_path / name).write_text(name)
    config["ca_file"] = str(tmp_path / "ca.pem")
    engine = Engine(config)
    original = engine.items["old"]
    original["Name"] = "/retained"
    original["State"] = {"Running": False, "Status": "exited"}
    original["HostConfig"]["RestartPolicy"] = {"Name": "no", "MaximumRetryCount": 0}
    candidate = copy.deepcopy(original)
    candidate.update(Id="new", Name="/nct", Image=original["Image"])
    candidate["State"] = {"Running": True, "Status": "running"}
    engine.items["new"] = candidate
    engine.items["console"] = {
        "Id": "console", "Image": config["console_image_id"], "Name": "/console",
        "Config": {"Env": []}, "HostConfig": {"RestartPolicy": {"Name": "no", "MaximumRetryCount": 0}},
        "State": {"Running": False, "Status": "exited"}, "Mounts": [],
    }
    host = StorageHost(config, engine)
    operation_id = "e" * 32
    proof = {
        "contract": "nct-fresh-handoff-v1", "operation_id": operation_id,
        "expected_admin": "admin", "expires_at": time.time() + 600,
        "application_image_id": candidate["Image"],
        "console_image_id": config["console_image_id"],
        "original_container_id": original["Id"],
        "original_runtime_sha256": hashlib.sha256(host_module.canonical(host_module.runtime_snapshot(original))).hexdigest(),
        "ca_file": str(tmp_path / "ca.pem"), "ca_sha256": host_module.digest_file(tmp_path / "ca.pem"),
        "cert_file": str(tmp_path / "cert.pem"), "cert_sha256": host_module.digest_file(tmp_path / "cert.pem"),
        "key_file": str(tmp_path / "key.pem"), "key_sha256": host_module.digest_file(tmp_path / "key.pem"),
    }
    binding = {
        "application_url": config["application_url"], "console_url": config["console_url"],
        "data_dir": str(host.data), "container": config["container"],
        "console_container": config["console_container"],
        "console_image_id": config["console_image_id"], "ca_file": config.get("ca_file"),
    }
    proof["runtime_config_sha256"] = hashlib.sha256(host_module.canonical(binding)).hexdigest()
    operation_dir = host.root / operation_id
    operation_dir.mkdir()
    (operation_dir / "fresh-handoff.json").write_bytes(host_module.canonical(proof))
    state = {
        "id": operation_id, "kind": "enable_console", "phase": "awaiting_sign_in",
        "actor": "host-installer", "original": copy.deepcopy(original),
        "candidate_id": "new", "candidate_image_id": candidate["Image"],
        "fresh_handoff": proof,
    }
    candidate_sha256 = hashlib.sha256(host_module.canonical(host_module.runtime_snapshot(candidate))).hexdigest()
    state["candidate_runtime_sha256"] = candidate_sha256
    (operation_dir / "candidate-runtime.json").write_bytes(host_module.canonical({
        "container_id": "new", "sha256": candidate_sha256,
    }))
    host_module.save(host.root / "operation.json", state)
    checked = []
    monkeypatch.setattr(host_module, "verify_fresh_empty", lambda *a, **kw: checked.append((a, kw)))

    class Response:
        def __enter__(self): return self
        def __exit__(self, *_): return False
    monkeypatch.setattr(host_module.ssl, "create_default_context", lambda **kwargs: object())
    monkeypatch.setattr(host_module.urllib.request, "urlopen", lambda *a, **kw: Response())
    monkeypatch.setattr(host_module.json, "load", lambda response: {"analyst": {"username": "admin", "role": "admin"}})
    result = host.confirm_fresh_session(operation_id, "admin", "s" * 64)
    saved = host.read()
    assert result == {"accepted": True}
    assert checked and checked[0][1]["expected_session_token"] == "s" * 64
    assert saved["phase"] == "release_intent"
    assert saved["controller_sign_in_verified"] is True
    assert saved["verification_mode"] == "fresh_normal_sign_in"


def test_completed_and_obsolete_fresh_markers_are_not_applicable(tmp_path):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = StorageHost(config, engine)
    operation_id = "a" * 32
    host_module.save(host.root / "operation.json", {
        "id": operation_id,
        "kind": "enable_console",
        "phase": "complete",
        "controller_sign_in_verified": True,
        "verification_mode": "fresh_normal_sign_in",
        "fresh_handoff": {
            "contract": "nct-fresh-handoff-v1",
            "operation_id": operation_id,
        },
    })
    assert host.confirm_fresh_session(operation_id, "admin", "s" * 64) == {
        "accepted": False,
        "disposition": "not_applicable",
    }
    host_module.save(host.root / "operation.json", {
        "id": "b" * 32,
        "kind": "update",
        "phase": "validated",
        "activity": {"active": True, "step": "review", "label": "Review"},
    })
    assert host.confirm_fresh_session(operation_id, "admin", "s" * 64) == {
        "accepted": False,
        "disposition": "not_applicable",
    }
    assert host.fresh_session_disposition(operation_id, busy=True) == {
        "accepted": False,
        "disposition": "not_applicable",
    }
    assert host.read()["activity"]["active"] is True
    host_module.save(host.root / "operation.json", {
        "id": operation_id,
        "kind": "enable_console",
        "phase": "awaiting_sign_in",
    })
    assert host.fresh_session_disposition(operation_id, busy=True) == {
        "accepted": True,
        "disposition": "finishing",
    }


def test_console_sign_in_fallback_completes_fresh_marker_for_later_login(
    tmp_path, monkeypatch
):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = StorageHost(config, engine)
    operation_id = "c" * 32
    original = engine.inspect("old")
    host_module.save(host.root / "operation.json", {
        "id": operation_id,
        "kind": "enable_console",
        "phase": "awaiting_sign_in",
        "actor": "host-installer",
        "original": original,
        "candidate_id": original["Id"],
        "candidate_image_id": original["Image"],
        "release_restart_started": True,
        "fresh_handoff": {
            "contract": "nct-fresh-handoff-v1",
            "operation_id": operation_id,
        },
    })

    class Cookie:
        name = "nct_session"

    class Response:
        def __init__(self, value):
            self.status = 200
            self.value = value

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class Opener:
        def __init__(self):
            self.responses = iter((
                {"authenticated": True},
                {"analyst": {"username": "admin", "role": "admin"}},
            ))

        def open(self, *_args, **_kwargs):
            return Response(next(self.responses))

    monkeypatch.setattr(host_module.ssl, "create_default_context", lambda **_kwargs: object())
    monkeypatch.setattr(host_module.http.cookiejar, "CookieJar", lambda: [Cookie()])
    monkeypatch.setattr(host_module.urllib.request, "build_opener", lambda *_args: Opener())
    monkeypatch.setattr(host_module.json, "load", lambda response: response.value)

    host.confirm("admin", "temporary local value", "recovery-console")
    saved = host.read()
    assert saved["phase"] == "complete"
    assert saved["controller_sign_in_verified"] is True
    assert "verification_mode" not in saved
    assert json.loads(
        (host.data / "recovery" / "fresh-handoff-complete.json").read_text()
    ) == {
        "contract": "nct-fresh-handoff-complete-v1",
        "operation_id": operation_id,
    }
    assert host.confirm_fresh_session(operation_id, "admin", "s" * 64) == {
        "accepted": False,
        "disposition": "not_applicable",
    }


@pytest.mark.parametrize("change", ["missing", "expired", "operation", "receipt"])
def test_fresh_session_never_bypasses_missing_or_changed_proof(tmp_path, change):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = StorageHost(config, engine)
    operation_id = "e" * 32
    proof = {"contract": "nct-fresh-handoff-v1", "operation_id": operation_id,
        "expected_admin": "admin", "expires_at": time.time() + 600}
    operation_dir = host.root / operation_id
    operation_dir.mkdir()
    (operation_dir / "fresh-handoff.json").write_bytes(host_module.canonical(proof))
    state = {"id": operation_id, "kind": "enable_console", "phase": "awaiting_sign_in",
        "original": engine.inspect("old"), "fresh_handoff": proof}
    if change == "missing": state.pop("fresh_handoff")
    elif change == "expired": proof["expires_at"] = time.time() - 1
    elif change == "operation": proof["operation_id"] = "f" * 32
    else: (operation_dir / "fresh-handoff.json").write_text("{}")
    host_module.save(host.root / "operation.json", state)
    before = host.read()
    with pytest.raises(PermissionError):
        host.confirm_fresh_session(operation_id, "admin", "s" * 64)
    assert host.read() == before


def test_corrupt_backup_keeps_old_image_stopped_and_preserves_candidate_data(tmp_path):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    (host.root / host.read()["id"] / "backup.tar.gz").write_bytes(b"corrupt")
    with pytest.raises(ValueError, match="checksum"):
        host.rollback("analyst")
    assert host.read()["phase"] == "interrupted"
    assert not engine.inspect("old")["State"]["Running"]
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"


@pytest.mark.parametrize("unfinished", [False, True])
def test_apply_failure_survives_successful_original_recovery(tmp_path, monkeypatch, unfinished):
    host, engine = planned_host(tmp_path)
    planned = host.read()
    planned["candidate_may_have_written"] = False
    host_module.save(host.root / "operation.json", planned)
    if unfinished:
        reason = "Update blocked by unfinished work."
        original_helper = host.helper

        def block(image, mode, **kwargs):
            if mode == "active":
                raise host_module.UnfinishedWork(reason)
            return original_helper(image, mode, **kwargs)

        monkeypatch.setattr(host, "helper", block)
    else:
        reason = "exact compatibility failure"
        monkeypatch.setattr(host, "compatibility", lambda state: (_ for _ in ()).throw(ValueError(reason)))

    host.apply("d" * 64, "analyst")

    saved = host.read()
    assert saved["phase"] == "awaiting_restore_sign_in"
    assert saved["detail"].startswith("The original installation restarted")
    assert saved["apply_failure"]["phase"] == "fence_intent"
    assert saved["apply_failure"]["detail"] == reason
    assert saved["apply_failure"]["recorded_at"] <= saved["updated_at"]
    assert host.public()["apply_failure"] == saved["apply_failure"]
    assert engine.inspect("old")["State"]["Running"] is True

    class Cookie:
        name = "nct_session"

    class Response:
        status = 200

        def __init__(self, value):
            self.value = value

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class Opener:
        def __init__(self):
            self.responses = iter((
                {"authenticated": True},
                {"analyst": {"username": "admin", "role": "admin"}},
            ))

        def open(self, *_args, **_kwargs):
            return Response(next(self.responses))

    monkeypatch.setattr(host_module.ssl, "create_default_context", lambda **_kwargs: object())
    monkeypatch.setattr(host_module.http.cookiejar, "CookieJar", lambda: [Cookie()])
    monkeypatch.setattr(host_module.urllib.request, "build_opener", lambda *_args: Opener())
    monkeypatch.setattr(host_module.json, "load", lambda response: response.value)

    result = host.confirm("admin", "temporary local value", "recovery-console")
    terminal = host.read()
    assert terminal["phase"] == "restored"
    assert terminal["recovery_outcome"] == {"backup_swapped": False, "later_evidence_preserved": False}
    assert terminal["apply_failure"] == saved["apply_failure"]
    assert result["operation"]["apply_failure"] == saved["apply_failure"]
    diagnostic = host.diagnose()
    assert diagnostic["operation"]["apply_failure"] == saved["apply_failure"]
    assert diagnostic["operation"]["completion_kind"] == "original_reconciliation"


def test_wrong_target_and_shared_writer_are_refused(tmp_path):
    host, engine = planned_host(tmp_path)
    with pytest.raises(ValueError, match="identity changed"):
        host.target(expected_id="unrelated")
    other = copy.deepcopy(engine.items["old"])
    other.update(Id="other", Name="/other")
    engine.items["other"] = other
    with pytest.raises(ValueError, match="Another container"):
        host.target()


def test_lifecycle_restart_preserves_retry_limit(tmp_path):
    host, engine = planned_host(tmp_path)
    host.lifecycle("restart", "analyst")
    assert engine.inspect("old")["HostConfig"]["RestartPolicy"] == {"Name": "on-failure", "MaximumRetryCount": 4}


@pytest.mark.parametrize("crash_at", ["before_first", "between", "after_second"])
def test_interrupted_restore_reconciles_exact_folder_identities(tmp_path, monkeypatch, crash_at):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    rename = host_module.os.rename
    count = 0
    class Crash(BaseException):
        pass
    def interrupted(source, destination):
        nonlocal count
        count += 1
        if crash_at == "before_first" and count == 1 or crash_at == "between" and count == 2:
            raise Crash()
        result = rename(source, destination)
        if crash_at == "after_second" and count == 2:
            raise Crash()
        return result
    with monkeypatch.context() as patch:
        patch.setattr(host_module.os, "rename", interrupted)
        with pytest.raises(Crash):
            host.rollback("analyst")
    resumed = StorageHost(host.config, engine, reconcile=True)
    resumed.rollback("analyst")
    assert resumed.read()["phase"] == "awaiting_restore_sign_in"
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"
    assert Path(resumed.read()["quarantine_path"]).exists()


def test_interruption_after_retirement_reconciliation_resumes_before_app_start(
    tmp_path, monkeypatch,
):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    reconciliations = []
    original_reconcile = StorageHost.reconcile_retirement_restore

    def record_reconciliation(self, image, operation_id):
        assert self.read()["restore_reconciliation_image"] == image
        reconciliations.append((image, operation_id))
        return original_reconcile(self, image, operation_id)

    monkeypatch.setattr(
        StorageHost, "reconcile_retirement_restore", record_reconciliation,
    )
    original_command = engine.command

    class Crash(BaseException):
        pass

    crashed = False

    def interrupt_before_start(*arguments):
        nonlocal crashed
        if arguments[0] == "start" and not crashed:
            crashed = True
            raise Crash()
        return original_command(*arguments)

    monkeypatch.setattr(engine, "command", interrupt_before_start)
    with pytest.raises(Crash):
        host.rollback("analyst")

    resumed = StorageHost(host.config, engine, reconcile=True)
    resumed.rollback("analyst")
    assert reconciliations == [(engine.inspect("old")["Image"], host.read()["id"])] * 2
    assert resumed.read()["phase"] == "awaiting_restore_sign_in"
    assert engine.inspect("old")["State"]["Running"] is True


def test_original_restore_contract_requires_exact_backup_schema(tmp_path):
    host, engine = planned_host(tmp_path)
    with sqlite3.connect(host.data / "analyzer.db") as db:
        db.execute("CREATE TABLE nct_schema_state(singleton, schema_version, data_layout_contract)")
        db.execute("INSERT INTO nct_schema_state VALUES(1,9,?)", (schema.DATA_LAYOUT_CONTRACT,))
    contract = {
        **host.read()["original_build"],
        "guard_contract": "nct-retirement-guard-v1",
        "schema": {
            "writable_schema_version": 9,
            "readable_schema_versions": [8, 9],
            "data_layout_contract": schema.DATA_LAYOUT_CONTRACT,
        },
    }

    def image_contract(image):
        assert image == engine.inspect("old")["Image"]
        return contract

    host.runtime_recovery_contract = image_contract
    verify = host_module.Host.verify_original_restore_contract
    verify(host, host.read())
    contract["schema"]["writable_schema_version"] = 10
    with pytest.raises(ValueError, match="without changing its schema"):
        verify(host, host.read())


def test_unexplained_missing_data_is_never_treated_as_a_journaled_gap(tmp_path):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    host_module.os.rename(host.data, host.data.with_name("unexplained"))
    with pytest.raises(ValueError, match="disappeared without"):
        host.rollback("analyst")
    assert not engine.inspect("old")["State"]["Running"]


def test_failed_restored_readiness_fences_original_container(tmp_path):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    host.verify_health = lambda *args, **kwargs: (_ for _ in ()).throw(ValueError("not ready"))
    with pytest.raises(ValueError, match="remains stopped"):
        host.rollback("analyst")
    assert not engine.inspect("old")["State"]["Running"]
    assert engine.inspect("old")["HostConfig"]["RestartPolicy"]["Name"] == "no"


def test_restore_never_restarts_an_older_runtime_without_exact_guard_mount(tmp_path):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    host.runtime_supports_retirement_guard = lambda _target: False
    with pytest.raises(ValueError, match="restart policy remains disabled"):
        host.rollback("analyst")
    original = engine.inspect("old")
    assert host.read()["restore_reconciliation_image"] == host.read()["candidate_image_id"]
    assert original["State"]["Running"] is False
    assert original["HostConfig"]["RestartPolicy"]["Name"] == "no"


def test_repeated_verification_removes_only_disposable_copies(tmp_path):
    host, _ = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    for _ in range(3):
        assert host.verify_backup()["verified"]
    assert not list(host.data.parent.glob("nct-verification-*"))
    assert not list(host.data.parent.glob("nct-backup-verification-*"))
    assert Path(host.read()["backup_path"]).is_file()
    assert (host.data / "evidence.xml").is_file()


@pytest.mark.parametrize("purpose", ["backup-verification", "verification", "work-verification", "restored"])
def test_small_extraction_only_syncs_a_copy_that_can_become_live(tmp_path, monkeypatch, purpose):
    host, _ = planned_host(tmp_path)
    nested = host.data / "references" / "sample.txt"
    nested.parent.mkdir(mode=0o750)
    nested.write_text("synthetic reference")
    nested.chmod(0o640)
    state = host.read()
    host.backup(state)

    synced = []

    def record_sync(path):
        copy = path / nested.relative_to(host.data)
        assert copy.read_bytes() == nested.read_bytes()
        for source, reproduced in ((nested, copy), (nested.parent, copy.parent)):
            expected, actual = source.stat(), reproduced.stat()
            assert (actual.st_mode, actual.st_uid, actual.st_gid) == (
                expected.st_mode, expected.st_uid, expected.st_gid,
            )
        synced.append(path)

    monkeypatch.setattr(host_module, "sync_restored_filesystem", record_sync)
    fsync = host_module.os.fsync
    destination = host.data.parent / f"nct-{purpose}-{state['id']}"
    with monkeypatch.context() as patch:
        def reject_tree_fsync(descriptor):
            path = Path(host_module.os.readlink(f"/proc/self/fd/{descriptor}"))
            assert destination not in (path, *path.parents), "Extraction attempted a per-file sync"
            fsync(descriptor)

        patch.setattr(host_module.os, "fsync", reject_tree_fsync)
        restored = host.extract_backup(state, purpose)
    assert restored.joinpath(nested.relative_to(host.data)).read_bytes() == nested.read_bytes()
    assert synced == ([restored] if purpose == "restored" else [])


@pytest.mark.parametrize(("value", "expected"), [
    ("1798677549.817525403", 1798677549817525403),
    ("1700000000.1234567", 1700000000123456700),
    ("1e-06", 1000),
    ("-0.123456789", -123456789),
    (None, 1700000000000000000),
])
def test_restore_recorded_file_time(tmp_path, value, expected):
    file = tmp_path / "sample"
    file.write_bytes(b"original")
    member = tarfile.TarInfo("sample")
    member.mtime = 1700000000
    if value is not None:
        member.pax_headers["mtime"] = value
    host_module.restore_mtime(file, member)
    assert file.stat().st_mtime_ns == expected
    assert file.read_bytes() == b"original"


@pytest.mark.parametrize("bad", ["NaN", "inf", "1e+99", "?", ""])
def test_invalid_file_time_is_rejected(tmp_path, bad):
    file = tmp_path / "sample"
    file.touch()
    member = tarfile.TarInfo("sample")
    member.pax_headers["mtime"] = bad
    with pytest.raises(ValueError, match="modification time"):
        host_module.restore_mtime(file, member)


def test_older_archive_restores_available_time_precision(tmp_path):
    host, _ = planned_host(tmp_path)
    state = host.read()
    archive = host.root / state["id"] / "backup.tar.gz"
    with tarfile.open(archive, "w:gz") as output:
        for filename, timestamp in (("whole", 1700000000), ("fraction", 1700000000.1234567)):
            info = tarfile.TarInfo(filename)
            info.mtime = timestamp
            info.uid, info.gid = os.geteuid(), os.getegid()
            info.size = 3
            output.addfile(info, io.BytesIO(b"old"))
    state["backup_sha256"] = host_module.digest_file(archive)
    state["data_metadata"] = dict(uid=os.geteuid(), gid=os.getegid(), mode=0o700)
    restored = host.extract_backup(state, "restored")
    for name, ns in (("whole", 1700000000000000000), ("fraction", 1700000000123456700)):
        assert (restored / name).read_bytes() == b"old"
        assert (restored / name).stat().st_mtime_ns == ns


def test_inexact_backup_time_is_rejected(tmp_path, monkeypatch):
    host, _ = planned_host(tmp_path)
    original = host.data / "evidence.xml"
    before = original.stat().st_mtime_ns
    monkeypatch.setattr(host_module, "archive_mtime", lambda ns: "123.000000001")
    state = host.read()
    with pytest.raises(ValueError, match="differs from the original"):
        host.backup(state)
    assert not state.get("backup_verified")
    assert original.stat().st_mtime_ns == before


def test_rounded_restore_time_stops_before_swap_and_retries(tmp_path, monkeypatch):
    host, engine = planned_host(tmp_path)
    source = host.data / "evidence.xml"
    original_ns = 1798677549817525403
    os.utime(source, ns=(original_ns, original_ns))
    host.apply("d" * 64, "analyst")
    source.write_text("post-update bytes")
    new_ns = source.stat().st_mtime_ns
    set_time = os.utime

    def coarse_storage(path, *, ns):
        set_time(path, ns=(ns[0], ns[1] // 10**9 * 10**9))

    with monkeypatch.context() as p:
        p.setattr(host_module.os, "utime", coarse_storage)
        with pytest.raises(ValueError, match="differs from the backup"):
            host.rollback("analyst")
    state = host.read()
    assert state["phase"] == "interrupted" and "swap" not in state
    assert source.read_text() == "post-update bytes"
    assert source.stat().st_mtime_ns == new_ns
    resumed = StorageHost(host.config, engine, reconcile=True)
    resumed.rollback("analyst")
    assert resumed.read()["phase"] == "awaiting_restore_sign_in"
    assert source.read_text() == "original exact bytes"
    assert source.stat().st_mtime_ns == original_ns
    assert Path(resumed.read()["quarantine_path"], "evidence.xml").read_text() == "post-update bytes"


def test_failed_restore_sync_keeps_live_data_and_retries_extraction(tmp_path, monkeypatch):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    (host.data / "evidence.xml").write_text("post-update bytes")

    def fail_sync(path):
        assert (path / "evidence.xml").read_text() == "original exact bytes"
        raise OSError("injected sync failure")

    with monkeypatch.context() as patch:
        patch.setattr(host_module, "sync_restored_filesystem", fail_sync)
        with pytest.raises(OSError, match="injected sync failure"):
            host.rollback("analyst")

    state = host.read()
    assert state["phase"] == "interrupted"
    assert "swap" not in state
    assert (host.data / "evidence.xml").read_text() == "post-update bytes"
    assert not engine.inspect("old")["State"]["Running"]
    assert not engine.inspect(state["candidate_id"])["State"]["Running"]
    Path(state["restore_extraction_path"], "evidence.xml").write_text("incomplete copy")

    resumed = StorageHost(host.config, engine, reconcile=True)
    resumed.rollback("analyst")
    assert resumed.read()["phase"] == "awaiting_restore_sign_in"
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"
    assert Path(resumed.read()["quarantine_path"], "evidence.xml").read_text() == "post-update bytes"


def test_terminal_and_gui_maintenance_share_the_same_lock(tmp_path):
    import subprocess
    host, _ = planned_host(tmp_path)
    script = Path(__file__).parents[1] / "scripts/nct-maintenance-lock.sh"
    with host.exclusive():
        result = subprocess.run(["sh", "-c", '. "$1"; nct_maintenance_lock "$2"', "lock-test", str(script), host.config["maintenance_lock"]], capture_output=True, text=True)
    assert result.returncode == 2
    assert "another NCT update or recovery operation" in result.stderr


@pytest.mark.parametrize("phase", sorted(host_module.SIGN_IN_PHASES))
def test_sign_in_readiness_tracks_saved_step_and_maintenance_ownership(tmp_path, phase):
    host, _ = planned_host(tmp_path)
    operation = {"id": "reviewed-operation", "phase": phase}
    host_module.save(host.current, operation)
    with host.exclusive():
        assert not host.sign_in_ready(operation)
    with host.worker_guard:
        assert not host.sign_in_ready(operation)
        with pytest.raises(ValueError, match=host_module.RECOVERY_BUSY):
            host.confirm("operator", "fixture-password", "operator")

    descriptor = os.open(host.config["maintenance_lock"], os.O_RDWR)
    try:
        host_module.fcntl.flock(descriptor, host_module.fcntl.LOCK_EX | host_module.fcntl.LOCK_NB)
        assert not host.sign_in_ready(operation)
        with pytest.raises(ValueError, match=host_module.RECOVERY_BUSY):
            host.confirm("operator", "fixture-password", "operator")
    finally:
        os.close(descriptor)
    assert host.sign_in_ready(operation)

    host_module.save(host.current, {**operation, "id": "new-operation"})
    assert not host.sign_in_ready(operation)
    with pytest.raises(ValueError, match="sign-in step changed"):
        host.confirm("operator", "fixture-password", "operator", expected=(operation["id"], phase))

    Path(host.config["maintenance_lock"]).unlink()
    assert not host.sign_in_ready(host.public())


class RepairHost(StorageHost):
    def work_tool(self, state, mode, *arguments):
        if mode == "preview":
            return {"safe_to_apply": True, "affected_count": 1, "blockers": [], "plan_digest": "e" * 64,
                "scans": [{"run_id": "queued", "action": "preserve_queue"}, {"run_id": "interrupted", "action": "interrupt_for_review"}]}
        if getattr(self, "fail_after_write", False):
            with sqlite3.connect(self.data / "analyzer.db") as db:
                db.execute("INSERT INTO evidence VALUES ('changed','repair')")
            raise ValueError("Repair helper stopped after writing its transaction")
        return {"status": "repaired"}


def repair_host(tmp_path):
    host, engine = planned_host(tmp_path)
    return RepairHost(host.config, engine), engine


def test_repair_preview_lists_actions_and_cancel_preserves_queue(tmp_path):
    host, engine = repair_host(tmp_path)
    host.prepare_repair("analyst")
    state = host.read()
    assert state["phase"] == "repair_review"
    assert state["backup_verified"]
    assert state["repair_summary"]["preserved_scan_queue"] == 1
    assert state["repair_summary"]["categories"][0]["actions"][1] == {"action": "interrupt_for_review", "record": "interrupted"}
    assert not engine.inspect("old")["State"]["Running"]
    host.cancel_repair("analyst")
    assert host.read()["phase"] == "restored"
    assert engine.inspect("old")["State"]["Running"]
    assert (host.data / "evidence.xml").read_text() == "original exact bytes"


def test_repair_refuses_changed_plan_then_requires_fresh_sign_in(tmp_path):
    from app.scan_work_recovery import scan_contact_paused
    host, engine = repair_host(tmp_path)
    host.prepare_repair("analyst")
    with pytest.raises(ValueError, match="current safe"):
        host.apply_repair("changed-plan", "analyst")
    assert not engine.inspect("old")["State"]["Running"]
    host.apply_repair("e" * 64, "analyst")
    assert host.read()["phase"] == "awaiting_repair_sign_in"
    assert host.read()["controller_sign_in_verified"] is False
    assert scan_contact_paused(host.data)


def test_repair_failure_after_write_holds_stopped_and_backup_can_restore(tmp_path):
    host, engine = repair_host(tmp_path)
    host.prepare_repair("analyst")
    host.fail_after_write = True
    with pytest.raises(ValueError, match="after writing"):
        host.apply_repair("e" * 64, "analyst")
    assert host.read()["phase"] == "interrupted"
    assert not engine.inspect("old")["State"]["Running"]
    host.rollback("analyst")
    with sqlite3.connect(host.data / "analyzer.db") as db:
        assert db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1
    with sqlite3.connect(Path(host.read()["quarantine_path"]) / "analyzer.db") as db:
        assert db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 2


def test_repair_writer_lock_failure_still_exposes_recovery(tmp_path, monkeypatch):
    host, engine = repair_host(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(host, "writer_lock", lambda: (_ for _ in ()).throw(ValueError("writer still owns data")))
        with pytest.raises(ValueError, match="writer still"):
            host.prepare_repair("analyst")
    assert host.read()["phase"] == "interrupted"
    assert not engine.inspect("old")["State"]["Running"]
    host.rollback("analyst")
    assert host.read()["phase"] == "awaiting_restore_sign_in"


def test_update_marker_fences_all_work_even_if_malformed(tmp_path):
    from app.scan_work_recovery import scan_contact_paused, passive_contact_paused, device_contact_paused, local_processing_paused, storage_maintenance_paused
    root = tmp_path / "evidence"
    (root / "recovery").mkdir(parents=True)
    marker = root / "recovery/update-maintenance.json"
    marker.write_text("incomplete marker")
    assert all(check(root) for check in (scan_contact_paused, passive_contact_paused, device_contact_paused, local_processing_paused, storage_maintenance_paused))


def test_restoration_never_inherits_candidate_sign_in_verification(tmp_path):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    state = host.read()
    host.phase(state, "complete", controller_sign_in_verified=True)
    host.rollback("analyst")
    assert host.read()["phase"] == "awaiting_restore_sign_in"
    assert host.read()["controller_sign_in_verified"] is False


def test_finalization_never_clears_another_operations_collection_pause(tmp_path):
    host, _ = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    state = host.read()
    host.phase(state, "release_intent", verified_runtime_id="new", verified_result_phase="complete", controller_sign_in_verified=True)
    marker = host.data / "recovery/update-maintenance.json"
    marker.write_text(json.dumps({"operation": "different"}))
    with pytest.raises(ValueError, match="pause identity changed"):
        host.finalize(state)
    assert marker.exists()
    resumed = StorageHost(host.config, host.engine, reconcile=True)
    assert resumed.read()["phase"] == "interrupted"
    assert marker.exists()


def test_changed_operator_policy_revokes_existing_console_session(tmp_path):
    host = host_module.Host(configuration(tmp_path))
    token = host.token("analyst", "session", 3600)
    assert host.identity(token) == "analyst"
    host.config["allowed_operators"] = ["administrator"]
    with pytest.raises(PermissionError, match="policy restricts"):
        host.identity(token)
    code = host.token("host-recovery", "session", 3600)
    assert host.identity(code) == "host-recovery"


def test_console_readiness_requires_the_independent_helper(monkeypatch):
    import app.recovery_console as console
    monkeypatch.setattr(console, "local_request", lambda *a, **kw: (_ for _ in ()).throw(OSError("not listening")))
    assert TestClient(console.app).get("/health").status_code == 503


def test_chunked_management_body_stops_at_limit_before_authentication(monkeypatch):
    import asyncio
    import app.recovery_console as console
    from starlette.requests import Request
    chunks = iter([b"x" * 20000, b"y" * 20000, b"must not be consumed"])
    consumed = []
    async def receive():
        chunk = next(chunks)
        consumed.append(chunk)
        return {"type": "http.request", "body": chunk, "more_body": True}
    monkeypatch.setattr(console, "local_request", lambda *a, **kw: pytest.fail("Oversized unauthenticated input reached helper"))
    request = Request({"type": "http", "method": "POST", "path": "/api/exchange", "headers": []}, receive)
    response = asyncio.run(console.proxy("exchange", request))
    assert response.status_code == 409
    assert b"too large" in response.body
    assert len(consumed) == 2


def test_configuration_change_invalidates_apply_without_stopping_original(tmp_path):
    host, engine = planned_host(tmp_path)
    engine.items["old"]["HostConfig"]["RestartPolicy"]["MaximumRetryCount"] = 9
    with pytest.raises(ValueError, match="configuration changed"):
        host.apply("d" * 64, "analyst")
    assert engine.inspect("old")["State"]["Running"]
    assert host.read()["phase"] == "validated"


def mount_plan(tmp_path):
    host, engine = planned_host(tmp_path)
    engine.items["old"]["Mounts"].append({"Destination": "/reference", "Type": "bind",
        "Source": "/reference-source", "RW": False, "Mode": "ro", "Propagation": "rprivate"})
    state = host.read()
    state["original"] = engine.inspect("old")
    host_module.save(host.root / "operation.json", state)
    return host, engine


def test_reordered_mounts_allow_full_backup_and_apply(tmp_path):
    host, engine = mount_plan(tmp_path)
    original = host.read()["original"]
    engine.items["old"]["Mounts"].reverse()
    host.apply("d" * 64, "analyst")
    state = host.read()
    assert state["phase"] == "awaiting_sign_in"
    assert state["backup_verified"] and state["evidence_verified"]
    assert state["original"] == original
    assert state["plan_digest"] == "d" * 64


@pytest.mark.parametrize("field,value", [
    ("Source", "/different"), ("Destination", "/different"), ("Type", "volume"),
    ("RW", True), ("Mode", "rw"), ("Propagation", "shared"),
    ("Options", {"changed": True}), ("Unexpected", "new-value"),
])
def test_actual_mount_drift_refused_before_any_stop(tmp_path, field, value):
    host, engine = mount_plan(tmp_path)
    engine.items["old"]["Mounts"][1][field] = value
    before = host.read()
    with pytest.raises(ValueError, match="configuration changed"):
        host.apply("d" * 64, "analyst")
    assert host.read() == before
    assert not any(call[0] in {"stop", "rename", "start"} for call in engine.calls)
    assert not (host.root / before["id"] / "backup.tar.gz").exists()


@pytest.mark.parametrize("change", ["missing", "duplicate", "image", "config", "hostconfig"])
def test_runtime_drift_refused_before_fence(tmp_path, change):
    host, engine = mount_plan(tmp_path)
    current = engine.items["old"]
    if change == "missing":
        current["Mounts"].pop()
    elif change == "duplicate":
        current["Mounts"].append(copy.deepcopy(current["Mounts"][1]))
    elif change == "image":
        current["Image"] = "sha256:" + "f" * 64
    elif change == "config":
        current["Config"]["Env"].reverse()
        current["Config"]["Env"].append("CHANGED=1")
    else:
        current["HostConfig"]["RestartPolicy"]["MaximumRetryCount"] = 9
    before = host.read()
    with pytest.raises(ValueError, match="configuration changed"):
        host.apply("d" * 64, "analyst")
    assert host.read() == before
    assert engine.inspect("old")["State"]["Running"]
    assert not any(call[0] in {"stop", "rename", "start"} for call in engine.calls)


@pytest.mark.parametrize("crash_at", ["unlink", "normal_start", "damaged_history"])
def test_final_restart_replays_without_losing_new_normal_outputs(tmp_path, monkeypatch, crash_at):
    class Crash(BaseException):
        pass
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    state = host.read()
    host.phase(state, "release_intent", verified_runtime_id="new", verified_result_phase="complete", controller_sign_in_verified=True)
    marker = host.data / "recovery/update-maintenance.json"
    original_unlink, original_command = Path.unlink, engine.command
    def unlink(path, *args, **kwargs):
        result = original_unlink(path, *args, **kwargs)
        if path == marker and crash_at == "unlink":
            raise Crash()
        return result
    def command(*args):
        result = original_command(*args)
        if args == ("start", "new") and crash_at != "unlink":
            (host.data / "new-normal-output.txt").write_text("retained after release")
            raise Crash()
        return result
    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", unlink)
        patch.setattr(engine, "command", command)
        with pytest.raises(Crash):
            host.finalize(state)
    assert host.read()["release_restart_started"] is True
    if crash_at == "damaged_history":
        assert not marker.exists() and engine.inspect("new")["State"]["Running"]
        (host.retirement_guard / "receipt-history").mkdir(mode=0o700, parents=True)
        resumed = StorageHost(host.config, engine, reconcile=True)
        assert resumed.read()["phase"] == "interrupted"
        assert marker.exists() and not engine.inspect("new")["State"]["Running"]
        assert (host.data / "new-normal-output.txt").read_text() == "retained after release"
        return
    stops = sum(call[0] == "stop" for call in engine.calls)
    resumed = StorageHost(host.config, engine, reconcile=True)
    assert resumed.read()["phase"] == "complete"
    assert not marker.exists() and engine.inspect("new")["State"]["Running"]
    if crash_at == "normal_start":
        assert (host.data / "new-normal-output.txt").read_text() == "retained after release"
        assert sum(call[0] == "stop" for call in engine.calls) == stops


def test_protection_orphan_fencing_and_restart(tmp_path):
    config = configuration(tmp_path)
    engine = Engine(config)
    host = host_module.Host(config, engine)
    (host.retirement_guard / "receipt-history").mkdir(mode=0o700, parents=True)
    worker = engine.items["worker"] = copy.deepcopy(engine.items["old"])
    worker.update(Id="worker", Name="/worker", Mounts=[])
    note = host.root / "nct-maintenance-helper-test.json"
    host_module.save(note, dict(name="worker", image=worker["Image"], phase="running"))
    host_module.Host(config, engine, reconcile=True)
    assert not worker["State"]["Running"]
    assert ("rm", "worker") in engine.calls
    assert json.loads(note.read_text())["phase"] == "stopped"
    with pytest.raises(ValueError):
        host.lifecycle("restart", "lead")
    assert engine.inspect("old")["State"]["Running"]
    host.lifecycle("stop", "lead")
    assert not engine.inspect("old")["State"]["Running"]


def test_failed_final_restart_proves_stop_before_reinstating_pause(tmp_path, monkeypatch):
    host, engine = planned_host(tmp_path)
    host.apply("d" * 64, "analyst")
    state = host.read()
    host.phase(state, "release_intent", verified_runtime_id="new", verified_result_phase="complete", controller_sign_in_verified=True)
    def damaged(*args, **kwargs):
        (host.retirement_guard / "receipt-history").mkdir(mode=0o700, parents=True)
        raise ValueError("Candidate failed")
    monkeypatch.setattr(host, "verify_health", damaged)
    with pytest.raises(ValueError, match="Candidate failed"):
        host.finalize(state)
    assert host.read()["phase"] == "interrupted"
    assert not engine.inspect("new")["State"]["Running"]
    assert (host.data / "recovery/update-maintenance.json").exists()


def test_console_refuses_cross_origin_and_unknown_actions(monkeypatch):
    import app.recovery_console as console
    monkeypatch.setattr(console, "local_request", lambda *a, **kw: {"contract": "nct-update-v1", "status": "ready"})
    app = console.app
    client = TestClient(app)
    assert client.get("/health").json()["contract"] == "nct-update-v1"
    assert client.post("/api/start", json={}, headers={"Origin": "https://unrelated.test", "X-NCT-Recovery": "1"}).status_code == 403
    assert client.post("/api/start", json={}).status_code == 403
    assert client.post("/api/shell", json={}, headers={"X-NCT-Recovery": "1"}).status_code == 404


def test_console_exchange_hides_token_in_http_only_cookie(monkeypatch):
    import app.recovery_console as console
    monkeypatch.setattr(console, "local_request", lambda *a, **kw: {"token": "private-session", "actor": "analyst"})
    client = TestClient(console.app)
    response = client.post("/api/exchange", json={"code": "once"}, headers={"X-NCT-Recovery": "1"})
    assert response.json() == {"actor": "analyst"}
    assert "HttpOnly" in response.headers["set-cookie"]
    assert "Secure" in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"


def test_update_pages_explain_offline_intake_and_backup_time():
    from app.update_ui import updates_page, console_page
    assert "Updates and Recovery" in updates_page().body.decode()
    html = console_page().body.decode()
    assert "image checksum is included" in html
    assert "independently" in html
    assert "Operator Guide" in html
    assert "var(--panel)" in html
    assert "Update failure that started recovery" in html
    assert "Start the checked recovery version" in html
    assert "/resume-compatible" in html
    assert "START COMPATIBLE RECOVERY" in html


def test_recovery_feedback_survives_status_polling():
    import shutil
    import subprocess
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is unavailable; run recovery_feedback_runtime.mjs separately")
    result = subprocess.run([node, str(Path(__file__).with_name("recovery_feedback_runtime.mjs"))], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr

@pytest.mark.skipif(os.geteuid() != 0, reason="Run in private Linux user namespace")
def test_managed_files_bound_to_exact_plan(tmp_path, monkeypatch):
    host, _ = planned_host(tmp_path)
    state = host.read()
    original = copy.deepcopy(state["original"])
    folder = tmp_path / "managed"
    folder.mkdir(mode=0o700)
    host.config["managed_vault_dir"] = str(folder)
    # A public temporary parent is deliberately rejected. Isolate the trusted
    # root for the remainder of this synthetic test.
    with pytest.raises(ValueError):
        host.managed_bindings(state)
    protect = host_module.protected_root_path
    monkeypatch.setattr(host_module, "protected_root_path",
                        lambda p, root, *a, **kw: protect(p, tmp_path if root == Path("/") else root, *a, **kw))
    key = folder / "vault.key"
    trust = folder / "managed_known_hosts"
    image = folder / "approved-image"
    key.write_bytes(os.urandom(32))
    trust.write_bytes(b"")
    image.write_text(state["candidate_image_id"])
    for f in (key, trust, image):
        f.chmod(0o400)
    state["managed_bindings"] = host.managed_bindings(state)
    expected = host.replacement(state)
    assert f"{key}:/run/nct-vault.key:ro" in expected["HostConfig"]["Binds"]
    assert f"{trust}:/etc/nct/managed_known_hosts:ro" in expected["HostConfig"]["Binds"]
    assert "NCT_VAULT_KEY_FILE=/run/nct-vault.key" in expected["Env"]
    assert state["original"] == original
    for file, new in ((key, os.urandom(32)), (trust, b"other"), (image, b"unknown")):
        old = file.read_bytes()
        file.chmod(0o600)
        file.write_bytes(new)
        with pytest.raises(ValueError):
            host.replacement(state)
        file.write_bytes(old)
    for target in ["/run/nct-vault.key", "/etc/nct", "/etc/nct/managed_known_hosts"]:
        other = copy.deepcopy(state)
        other["original"]["HostConfig"].setdefault("Binds", []).append(f"/conflict:{target}:rw")
        with pytest.raises(ValueError):
            host.replacement(other)
    key.chmod(0o644)
    with pytest.raises(ValueError):
        host.replacement(state)
    key.unlink()
    key.symlink_to(trust)
    with pytest.raises(ValueError):
        host.replacement(state)
