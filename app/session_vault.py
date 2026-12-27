"""Server-enrolled device credentials. The legacy passphrase vault is never decrypted here."""
import hashlib
import json
import os
import secrets
import stat
from datetime import timedelta
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException

from app import auth, device_vault
from app.collection_safety_setup import (
    CollectionSafetySetupIncomplete, collection_safety_status_on_connection, current_device_boundary,
)
from app.device_collection_profiles import PROFILE_SETTING_KEYS, _select_sql, _snapshot
from app.individual_access import audit, deny, require, stale, token_hash, transaction


# A restored database or restarted server must not restore a verified session.
_PROCESS = secrets.token_hex(16)


def _key():
    from app.main import DB_PATH
    path = Path(os.environ.get("NCT_VAULT_KEY_FILE", ""))
    try:
        if not path.is_absolute() or path.resolve().is_relative_to(DB_PATH.parent.resolve()):
            raise ValueError
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_mode & 0o077 or s.st_uid not in {0, os.geteuid()}:
                raise ValueError
            key = os.read(fd, 33)
            if len(key) != 32:
                raise ValueError
            return key
        finally:
            os.close(fd)
    except (AttributeError, ValueError, OSError, RuntimeError):
        raise HTTPException(503, "The protected vault key is unavailable. Contact an administrator.") from None


def _rows(db):
    return {r["id"]: r for r in db.execute("SELECT * FROM managed_accounts")}


def _check_key(db, key):
    fingerprint = hashlib.sha256(key).hexdigest()
    if db.execute("SELECT 1 FROM managed_accounts WHERE key_id<>?", (fingerprint,)).fetchone():
        raise HTTPException(503, "Recover the original vault key before using saved accounts.")
    return fingerprint


def _blobs(store):
    if store is None or not store.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sealed_accounts'").fetchone():
        return set()
    return {r[0] for r in store.execute("SELECT blob_id FROM sealed_accounts")}


def _binding(db, profile):
    if not profile or not profile["active"] or profile["settings"]["additional_commands"]:
        stale()
    try:
        return device_vault._target(db, profile, current_device_boundary(db))
    except CollectionSafetySetupIncomplete:
        stale()


def _assignment(binding, revision):
    return f"{binding}.{revision}"


def inventory(db, scope):
    from app.main import DB_PATH
    with device_vault._store(DB_PATH, create=False) as store:
        entries = _rows(db)
        blobs = _blobs(store)
        legacy = {r[0] for r in store.execute("SELECT id FROM entries WHERE envelope IS NOT NULL")} if store else set()
        try:
            _check_key(db, _key())
            ready = True
        except HTTPException:
            ready = False
    rows = []
    for row in db.execute(_select_sql("v.version = r.active_version") + " ORDER BY r.active_name"):
        p = _snapshot(row)
        s = p["settings"]
        if s["preferred_scope_id"] != scope or not p["active"]:
            continue
        pid = p["profile_id"]
        entry = entries.get(pid)
        rev = entry["revision"] if entry else 0
        try:
            binding = _binding(db, p)
        except HTTPException:
            binding = None
        available = bool(ready and binding and entry and entry["enabled"] and entry["binding"] == binding
                         and entry["blob_id"] in blobs)
        rows.append(dict(id=pid, name=p["name"], address=s["device_address"], username=s["username"],
                         version=p["version"], vendor=s["vendor"], port=s["ssh_port"], legacy=pid in legacy,
                         revision=rev, enrolled=bool(entry), available=available, ready=ready,
                         binding=binding, assignment=_assignment(binding, rev) if available else None))
    return rows


def _profile(db, scope, pid):
    p = _snapshot(db.execute(_select_sql("v.version = r.active_version") +
                             " WHERE r.profile_id=?", (pid,)).fetchone())
    if not p or p["settings"]["preferred_scope_id"] != scope or not p["active"]:
        deny()
    return p


def enroll(db, who, scope, change):
    from app.main import DB_PATH
    pid = change.profile
    require(db, who, scope, change.action)
    p = _profile(db, scope, pid)
    entry = _rows(db).get(pid)
    if change.revision != (entry["revision"] if entry else 0):
        stale()
    if change.action == "revoke":
        if not entry:
            stale()
        db.execute("UPDATE managed_accounts SET enabled=0,revision=revision+1 WHERE id=?", (pid,))
    else:
        if bool(entry) != (change.action == "replace"):
            stale()
        binding = _binding(db, p)
        if change.binding != binding:
            stale()
        secret = change.password.get_secret_value()
        if not secret or len(secret) > 1024 or not secret.isprintable():
            raise HTTPException(422, "Enter a valid device password.")
        key = _key()
        key_id = _check_key(db, key)
        nonce = secrets.token_bytes(12)
        aad = _assignment(binding, change.revision + 1).encode()
        sealed = nonce + AESGCM(key).encrypt(nonce, secret.encode(), aad)
        # An unreferenced object is inert. Activation, revision, invalidation
        # and audit commit together, even when the data store uses WAL.
        blob = hashlib.sha256(sealed).hexdigest()
        with device_vault._store(DB_PATH, create=True) as store:
            store.execute("CREATE TABLE IF NOT EXISTS sealed_accounts(blob_id TEXT PRIMARY KEY, envelope BLOB NOT NULL)")
            store.execute("INSERT INTO sealed_accounts VALUES(?,?)", (blob, sealed))
        db.execute("INSERT OR REPLACE INTO managed_accounts VALUES(?,?,?,1,?,?)",
                   (pid, binding, change.revision + 1, blob, key_id))
    db.execute("DELETE FROM collection_plans")
    db.execute("DELETE FROM collection_unlocks")
    audit(db, who, pid, scope, change.action, revision=change.revision+1)


def context(db, who):
    setup = collection_safety_status_on_connection(db)
    body = [_PROCESS, who["username"], setup.get("scope"), setup.get("review"), setup.get("no_strike"),
            current_device_boundary(db), setup["ready"]]
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def unlocked(db, request, who):
    row = db.execute("SELECT context FROM collection_unlocks WHERE token_hash=?", (token_hash(request),)).fetchone()
    return bool(row and row[0] == context(db, who))


def unlock(request, password):
    from app.main import DB_PATH
    with transaction(request, write=True) as (db, who):
        name = who["username"]
        limit = (auth.utc_now() - timedelta(minutes=5)).isoformat()
        recent = db.execute("SELECT attempts FROM verification_failures WHERE username=? AND since>?",
                            (name, limit)).fetchone()
        if recent and recent[0] >= 5:
            raise HTTPException(429, "Wait five minutes before verifying again.")
        db.execute("DELETE FROM verification_failures WHERE since<=?", (limit,))
        db.execute("INSERT INTO verification_failures VALUES(?,?,1) ON CONFLICT(username) "
                   "DO UPDATE SET attempts=attempts+1", (name, auth.utc_now().isoformat()))
    valid = auth.verify_credentials(DB_PATH, name, password.get_secret_value())
    with transaction(request, write=True) as (db, who):
        db.execute("DELETE FROM collection_plans WHERE token_hash=?", (token_hash(request),))
        if valid:
            db.execute("DELETE FROM verification_failures WHERE username=?", (name,))
            db.execute("INSERT OR REPLACE INTO collection_unlocks VALUES(?,?)",
                       (token_hash(request), context(db, who)))
        else:
            db.execute("DELETE FROM collection_unlocks WHERE token_hash=?", (token_hash(request),))
        audit(db, who, name, "", "session verified" if valid else "verification failed")
    if not valid:
        raise HTTPException(403, "NCT verification failed.")


def check(db, request, who, scope, mode, pid, assignment, *, release=False):
    from app.main import DB_PATH
    g = require(db, who, scope, mode)
    if ("use" not in g["rights"] or not assignment or g["profiles"].get(pid) != assignment
            or not unlocked(db, request, who)):
        deny()
    profile = _profile(db, scope, pid)
    binding = _binding(db, profile)
    with device_vault._store(DB_PATH, create=False) as store:
        row = _rows(db).get(pid)
        if (not row or not row["enabled"] or row["binding"] != binding
                or _assignment(binding, row["revision"]) != assignment):
            stale()
        key = _key()
        _check_key(db, key)
        if row["blob_id"] not in _blobs(store):
            stale()
        if not release:
            return profile
        data = store.execute("SELECT envelope FROM sealed_accounts WHERE blob_id=?", (row["blob_id"],)).fetchone()[0]
        if hashlib.sha256(data).hexdigest() != row["blob_id"]:
            stale()
        try:
            return AESGCM(key).decrypt(data[:12], data[12:], assignment.encode())
        except (InvalidTag, ValueError):
            raise HTTPException(503, "Saved account verification failed.") from None


def authorize_plan(request, plan, *, session=None):
    """Check the same immutable plan at contact and again at the confirmed prompt."""
    from app import device_configs as dc
    scope, mode, pid, assignment = request.state.managed_plan
    with transaction(request, write=True) as (db, who):
        approved = check(db, request, who, scope, mode, pid, assignment)
        if (plan.collection_profile_id != pid or plan.collection_profile_version != approved["version"]
                or plan.operator != who["username"] or plan.preferred_scope_id != scope
                or any(getattr(plan, k) != v for k, v in approved["settings"].items() if k in PROFILE_SETTING_KEYS)):
            stale()
        if session is None:
            audit(db, who, pid, scope, "start " + mode, version=approved["version"])
            return
        if session.session_owner != who["username"] or session.plan != plan:
            deny()
        dc._check_vault_prompt(session, connection=db)
        secret = bytearray(check(db, request, who, scope, mode, pid, assignment, release=True))
        try:
            dc._check_vault_prompt(session, connection=db)
            secret.append(10)
            if os.write(session.pty_fd, secret) != len(secret):
                raise OSError("Credential transfer interrupted")
            audit(db, who, pid, scope, "used saved account", run=session.preview["run_id"])
        finally:
            secret[:] = bytes(len(secret))


def suspend(request):
    """A failed sign-in requires management review before any further use."""
    scope, _, pid, assignment = request.state.managed_plan
    from app.main import DB_PATH
    from app.database import connect_database
    import sqlite3
    with connect_database(DB_PATH) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        row = _rows(db).get(pid)
        if row and _assignment(row["binding"], row["revision"]) == assignment:
            db.execute("UPDATE managed_accounts SET enabled=0,revision=revision+1 WHERE id=?", (pid,))
            db.execute("DELETE FROM collection_unlocks")
            db.execute("DELETE FROM collection_plans")
            audit(db, request.state.analyst, pid, scope, "suspended after sign-in failure")
