"""Synthetic, offline recovery of an enrolled account on a replacement host."""
import hashlib
import os
from types import SimpleNamespace
import secrets
import shutil
from unittest.mock import patch

from app import auth, device_configs as dc, main, session_vault as vault
from app.database import connect_database
from app.individual_access import grant
from test_assigned_reads import retained
from test_individual_access import enroll, lab
from test_update_recovery_console import planned_host


def test_replacement_host(lab, tmp_path, monkeypatch):
    change, plan = enroll(lab)
    receipt, raw, source = retained(lab, lab.scope, "training")
    client = lab.client()

    def verify():
        return client.post(lab.url("unlock"), json={"password": lab.password})

    def preview():
        return client.post(lab.url("preview"), json=plan)

    def dates(db):
        return tuple(db.execute("SELECT query_start,query_end,imported_at FROM arkime_imports "
                                "WHERE import_id=?", (receipt,)).fetchone())

    assert verify().status_code == 200
    prior = dict(plan, confirmation=preview().json()["confirmation"])
    old_data = lab.path.parent
    separate = tmp_path / "custody"
    separate.mkdir(mode=0o700)
    saved_key = separate / "protected-copy"
    shutil.copyfile(lab.key, saved_key)
    saved_key.chmod(0o400)
    source_time = source.stat().st_mtime_ns
    with connect_database(lab.path) as db:
        before = grant(db, "alex", lab.scope)
        timestamps = dates(db)

    # Real Recovery archive, checksum, independent extraction and verification.
    # StorageHost substitutes the Docker engine and inventory helper.
    first, second = tmp_path / "original", tmp_path / "replacement"
    for folder in (first, second):
        folder.mkdir()
    host, _ = planned_host(first)
    host.data = old_data
    state = host.read()
    host.backup(state)
    assert state["backup_verified"]
    replacement, _ = planned_host(second)
    archive = replacement.root / state["id"] / "backup.tar.gz"
    shutil.copyfile(state["backup_path"], archive)
    restored = replacement.extract_backup(state, "restored")
    for original in old_data.rglob("*"):
        if original.is_file():
            copy = restored / original.relative_to(old_data)
            assert copy.is_file()
            data = copy.read_bytes()
            assert hashlib.sha256(data).digest() == hashlib.sha256(original.read_bytes()).digest()
            for private in (saved_key.read_bytes(), lab.password.encode(), change["password"].encode()):
                if private in data:
                    raise AssertionError("Private value in data backup")
    recovered_source = restored / source.relative_to(old_data)
    assert recovered_source.read_bytes() == raw
    assert source.stat().st_mtime_ns == source_time

    # Leave the old data intact but unavailable and simulate a fresh process.
    old_data.rename(first / "offline")
    lab.key.rename(first / "offline-key")
    db_path = restored / lab.path.name
    for module in (main, dc):
        monkeypatch.setattr(module, "DB_PATH", db_path)
        monkeypatch.setattr(module, "CONFIG_DIR", restored / "device-configs")
    monkeypatch.setattr(main, "DATA_DIR", restored)
    monkeypatch.setattr(vault, "_PROCESS", secrets.token_hex(16))
    key = second / "vault-key"
    monkeypatch.setenv("NCT_VAULT_KEY_FILE", str(key))
    with connect_database(db_path) as db:
        assert grant(db, "alex", lab.scope) == before
        assert dates(db) == timestamps
    with patch.object(dc, "start_interactive_session", side_effect=AssertionError("Unexpected contact")) as contact:
        assert not client.get(lab.url("workspace")).json()["unlocked"]
        assert preview().status_code == 403
        assert verify().status_code == 200
        assert client.post(lab.url("start"), json=prior).status_code in (409, 503)
        assert preview().status_code == 503
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        assert preview().status_code == 503
        shutil.copyfile(saved_key, key)
        key.chmod(0o400)
        assert client.post(lab.url("start"), json=prior).status_code == 409
        current = dict(plan, confirmation=preview().json()["confirmation"])
        with patch("app.access_routes.trust_file_present", return_value=False):
            assert client.post(lab.url("start"), json=current).status_code == 409
        contact.assert_not_called()
    # A matching protected key must actually recover the same test value.
    # Verify in memory only, without handing anything to a device or log.
    who = auth.session_identity(db_path, client.cookies.get(auth.SESSION_COOKIE))
    request = SimpleNamespace(url=SimpleNamespace(scheme="https"), cookies=client.cookies,
                              state=SimpleNamespace(analyst=who))
    (pid, assignment), = plan["accounts"].items()
    with vault.transaction(request) as (db, actor):
        secret = vault.check(db, request, actor, lab.scope, "single", pid, assignment, release=True)
        if not secrets.compare_digest(secret, change["password"].encode()):
            raise AssertionError("Recovered test value differs")
    assert recovered_source.read_bytes() == raw
    assert recovered_source.stat().st_mtime_ns == source_time
