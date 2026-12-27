"""Named, versioned grants. No inference from an IP, a role template or the viewing scope."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager

from fastapi import HTTPException
from app import auth
from app.database import connect_database

# Each section is a finite snapshot. New capabilities never join previous selections.
GROUPS = {
    "Visible pages": {"inventory": "Host Inventory", "map": "Map overview", "names": "Approved hostnames",
                      "devices": "Device Collections", "arkime": "Arkime", "library": "Evidence Library"},
    "Evidence": {"originals": "Save original Arkime files", "export": "Export host summaries",
                 "files": "Open retained batch files"},
    "Collection": {"single": "Single device", "batch": "Reviewed batch", "use": "Use assigned accounts"},
    "Review": {"publish": "Publish reviewed batch results", "self": "Approve own batch results"},
    "Vault management": {"add": "Enroll an account", "replace": "Replace a password",
                         "revoke": "Suspend a saved account", "audit": "View vault activity"},
}
RIGHTS = {k for group in GROUPS.values() for k in group}
NEEDS = {"originals": "arkime", "export": "inventory", "files": "devices",
         "single": "devices", "batch": "devices", "use": "devices", "publish": "devices",
         "self": "publish"}
TEMPLATES = {
    "Viewer": ["inventory", "map"],
    "Analyst": ["inventory", "map", "names", "devices", "arkime", "library"],
    "Collector": ["inventory", "map", "devices", "single", "batch", "use"],
    "Reviewer": ["devices", "publish"],
    "Vault manager": ["add", "replace", "revoke", "audit"],
}


def initialize(db):
    from app.database import execute_sql_script_statements
    execute_sql_script_statements(db, """
    CREATE TABLE managed_accounts (
      id TEXT PRIMARY KEY, binding TEXT NOT NULL, revision INTEGER NOT NULL,
      enabled INTEGER NOT NULL, blob_id TEXT NOT NULL, key_id TEXT NOT NULL);
    CREATE TABLE individual_grants (
      username TEXT NOT NULL REFERENCES analyst_users(username), scope_id TEXT NOT NULL,
      revision INTEGER NOT NULL, rights TEXT NOT NULL, profiles TEXT NOT NULL,
      PRIMARY KEY(username,scope_id));
    CREATE TABLE independent_review (
      scope_id TEXT PRIMARY KEY, required INTEGER NOT NULL, revision INTEGER NOT NULL);
    CREATE TABLE access_events (
      seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, subject TEXT NOT NULL,
      scope_id TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
    CREATE TABLE collection_unlocks (
      token_hash TEXT PRIMARY KEY REFERENCES analyst_sessions(token_hash) ON DELETE CASCADE,
      context TEXT NOT NULL);
    CREATE TABLE collection_plans (
      token_hash TEXT PRIMARY KEY REFERENCES analyst_sessions(token_hash) ON DELETE CASCADE,
      digest TEXT NOT NULL, expires_at TEXT NOT NULL);
    CREATE TABLE verification_failures (
      username TEXT PRIMARY KEY, since TEXT NOT NULL, attempts INTEGER NOT NULL);
    """)


def audit(db, identity, subject, scope, action, **details):
    db.execute("INSERT INTO access_events(at,actor,subject,scope_id,action,detail) VALUES(?,?,?,?,?,?)",
               (auth.utc_now().isoformat(), identity["username"], subject, scope, action,
                json.dumps(details, sort_keys=True)))


def deny():
    raise HTTPException(403, "This action is unavailable for your account.")


def stale():
    raise HTTPException(409, "Access or safety checks changed. Refresh and review again.")


def token_hash(request):
    return hashlib.sha256(request.cookies.get(auth.SESSION_COOKIE, "").encode()).hexdigest()


@contextmanager
def transaction(request, *, write=False, admin=False):
    from app.main import DB_PATH
    if not auth.auth_enabled() or request.url.scheme != "https":
        deny()
    with connect_database(DB_PATH) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        who = auth.session_identity(DB_PATH, request.cookies.get(auth.SESSION_COOKIE), connection=db)
        if not who or who != request.state.analyst or (admin and who["role"] != "admin"):
            deny()
        revision = db.execute("PRAGMA data_version").fetchone()[0]
        yield db, who
        if not write:
            # Check the latest commit after leaving the snapshot. Some evidence
            # readers verify the original using a separate read-only connection.
            db.rollback()
            if (db.execute("PRAGMA data_version").fetchone()[0] != revision
                    or auth.session_identity(DB_PATH, request.cookies.get(auth.SESSION_COOKIE), connection=db) != who):
                stale()


def policy(db, scope):
    row = db.execute("SELECT required,revision FROM independent_review WHERE scope_id=?", (scope,)).fetchone()
    return dict(required=bool(row[0]), revision=row[1]) if row else dict(required=False, revision=0)


def grant(db, username, scope):
    row = db.execute("SELECT rights,profiles,revision FROM individual_grants WHERE username=? AND scope_id=?",
                     (username, scope)).fetchone()
    return dict(rights=json.loads(row[0]), profiles=json.loads(row[1]), revision=row[2]) if row else dict(
        rights=[], profiles={}, revision=0)


def require(db, who, scope, right):
    if not db.execute("SELECT 1 FROM network_scopes WHERE scope_id=? AND active=1", (scope,)).fetchone():
        deny()
    g = grant(db, who["username"], scope)
    if who["role"] != "admin" and (who["role"] != "individual" or right not in g["rights"]):
        deny()
    return g


def publication_allowed(db, who, run, scope):
    # Use the immutable work creator, never a display name or submitted operator.
    row = db.execute("SELECT created_by FROM device_contact_runs WHERE run_id=?", (run,)).fetchone()
    if not row or not row[0]:
        return False
    own = row[0].strip().casefold() == who["username"].casefold()
    if own and policy(db, scope)["required"]:
        return False
    if who["role"] in {"admin", "analyst"}:
        return True  # Existing accounts keep their pre-migration role.
    if who["role"] != "individual":
        return False
    rights = grant(db, who["username"], scope)["rights"]
    return "publish" in rights and (not own or "self" in rights)


def save(db, who, username, scope, change):
    from app.session_vault import inventory
    if who["role"] != "admin" or username == who["username"]:
        deny()
    target = db.execute("SELECT role FROM analyst_users WHERE username=?", (username,)).fetchone()
    if not target or target[0] == "admin":
        deny()
    require(db, who, scope, "devices")
    old, rule = grant(db, username, scope), policy(db, scope)
    if (change.revision != old["revision"] or change.policy_revision != rule["revision"]
            or change.previous_role != target[0]):
        stale()
    rights = sorted(set(change.rights))
    if (not change.reason.strip() or set(rights) - RIGHTS or
            any(k in rights and parent not in rights for k, parent in NEEDS.items()) or
            (change.profiles and "use" not in rights) or
            ({"single", "batch"}.intersection(rights) and not change.profiles)):
        raise HTTPException(422, "Review the permission dependencies and change reason.")
    if change.profiles:
        available = {p["id"]: p["assignment"] for p in inventory(db, scope) if p["available"]}
        if any(not value or available.get(k) != value for k, value in change.profiles.items()):
            stale()
    if target[0] != "individual":
        if not change.convert:
            raise HTTPException(409, "Confirm replacement of the previous role across all scopes.")
        db.execute("UPDATE analyst_users SET role='individual' WHERE username=?", (username,))
    db.execute("""INSERT INTO individual_grants VALUES(?,?,?,?,?)
        ON CONFLICT(username,scope_id) DO UPDATE SET rights=excluded.rights,
        profiles=excluded.profiles, revision=excluded.revision""",
        (username, scope, old["revision"] + 1, json.dumps(rights), json.dumps(change.profiles)))
    if change.independent != rule["required"]:
        db.execute("INSERT OR REPLACE INTO independent_review VALUES(?,?,?)",
                   (scope, int(change.independent), rule["revision"] + 1))
    db.execute("DELETE FROM analyst_sessions WHERE username=?", (username,))
    audit(db, who, username, scope, "change access", previous_role=target[0], before=old,
          rights=rights, profiles=change.profiles, reason=change.reason.strip(),
          independent_before=rule["required"], independent_after=change.independent)
