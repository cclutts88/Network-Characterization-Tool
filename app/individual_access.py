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
    "Scoped Nmap": {"nmap": "Start a saved network scan"},
    "Receipt protection (staged)": {
        "protect_receipt": "Protect an Arkime receipt (staged)",
        "release_receipt": "Release protection (staged)",
    },
}
EXPLANATIONS = {
    "protect_receipt": "Stage a scope permission to protect a saved Arkime Sessions receipt against retirement. Requires Arkime access. No protection is applied by granting access. Actions remain unavailable until Recovery safeguards are verified. Keeping the latest hold or release after a restore requires the current, verified independent history.",
    "release_receipt": "Stage permission to release an Arkime protection with a reason. Requires Arkime access and both permissions to release your own hold. Release does not retire evidence. Actions remain unavailable until Recovery safeguards are verified.",
    "nmap": "Start Standard scans of selected Saved Networks or all current and future eligible networks in this scope. Limit a person under Scan access. Role grants alone cover the scope. The active review and Nmap authorization must match. No manual targets, schedules or access to scan files.",
    "inventory": "Read retained hosts in the selected scope. Export requires a separate permission.",
    "map": "Group hosts on the current page by saved network. This overview cannot edit the full Map.",
    "names": "Read addresses in this scope, including those without an approved hostname. This does not allow changing or approving a name.",
    "devices": "View devices and pending batch results. Collecting, opening files and publishing are separate choices.",
    "arkime": "Read saved receipt IDs, capture windows and counts. Live pulls and original files are separate.",
    "library": "View evidence types and saved dates for this scope. File contents stay hidden.",
    "originals": "Download the verified original response for a saved Arkime receipt. Check the entire file for sensitive data before granting this.",
    "export": "Save a copy of the displayed host summaries outside NCT. Requires Host Inventory.",
    "files": "Open retained files for a batch result. Files can contain more detail than the summary.",
    "single": "Collect from one approved device. A verified single result takes effect immediately.",
    "batch": "Collect from approved devices together. Batch results wait for review before publication.",
    "use": "Use assigned device accounts after verifying your NCT password. The saved password stays hidden. Choose a collection method separately.",
    "publish": "Review and publish another person's batch results. Opening retained files is a separate permission.",
    "self": "Allow publication of the person's own batch results. Requires Publish. A scope requiring another reviewer overrides this choice.",
    "add": "Store a shared device password for an eligible profile. Enrollment alone does not assign it or establish device trust.",
    "replace": "Replace a shared password for everyone using that account. Existing assignments must be reviewed again.",
    "revoke": "Stop everyone using this saved account. Review assignments again before reuse. Retained evidence stays in place.",
    "audit": "Read recent vault actions, times and participants in this scope. Passwords stay hidden.",
}

RIGHTS = {k for group in GROUPS.values() for k in group}
NEEDS = {"protect_receipt": "arkime", "release_receipt": "arkime",
         "originals": "arkime", "export": "inventory", "files": "devices",
         "single": "devices", "batch": "devices", "use": "devices", "publish": "devices",
         "self": "publish"}
TEMPLATES = {
    "Viewer": ["inventory", "map"],
    "Analyst": ["inventory", "map", "names", "devices", "arkime", "library"],
    "Collector": ["inventory", "map", "devices", "single", "batch", "use"],
    "Reviewer": ["devices", "publish"],
    "Vault manager": ["add", "replace", "revoke", "audit"],
}


def initialize_network_limits(db):
    # Only pre-existing grants migrate as scope-wide. An empty list grants no targets.
    db.execute("ALTER TABLE individual_grants ADD COLUMN network_limits TEXT NOT NULL DEFAULT '[]'")
    db.execute("UPDATE individual_grants SET network_limits='all'")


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


class ConcurrentRead(HTTPException):
    """An overlapping commit invalidated the read snapshot."""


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
            if auth.session_identity(DB_PATH, request.cookies.get(auth.SESSION_COOKIE), connection=db) != who:
                stale()
            if db.execute("PRAGMA data_version").fetchone()[0] != revision:
                raise ConcurrentRead(409, "Access or safety checks changed. Refresh and review again.")


def policy(db, scope):
    row = db.execute("SELECT required,revision FROM independent_review WHERE scope_id=?", (scope,)).fetchone()
    return dict(required=bool(row[0]), revision=row[1]) if row else dict(required=False, revision=0)


def grant(db, username, scope):
    row = db.execute("SELECT rights,profiles,revision,network_limits FROM individual_grants WHERE username=? AND scope_id=?",
                     (username, scope)).fetchone()
    if not row:
        return dict(rights=[], profiles={}, revision=0, networks=None)
    limits = None
    if row[3] != "all":
        try:
            values = json.loads(row[3])
            limits = values if isinstance(values, list) and all(isinstance(k, str) for k in values) else []
        except (TypeError, ValueError):
            limits = []
    return dict(rights=json.loads(row[0]), profiles=json.loads(row[1]), revision=row[2], networks=limits)


def require(db, who, scope, right):
    if not db.execute("SELECT 1 FROM network_scopes WHERE scope_id=? AND active=1", (scope,)).fetchone():
        deny()
    g = grant(db, who["username"], scope)
    if who["role"] != "admin" and (who["role"] != "individual" or right not in g["rights"]):
        deny()
    return g


def require_receipt_permission(db, who, scope, *, action, protected_by=None):
    """Use current session and receipt state from the caller's write transaction."""
    if action not in ("protect", "release"):
        deny()
    try:
        if action == "release":
            if not isinstance(protected_by, str):
                deny()
            owner = auth.normalize_username(protected_by)
        current = require(db, who, scope, "arkime")
    except (TypeError, ValueError, RecursionError):
        # A damaged stored grant or unrecognizable owner is never authorization.
        deny()
    if who["role"] == "admin":
        return
    rights = current["rights"]
    if not _valid_rights(rights):
        deny()
    needed = {action + "_receipt"}
    if action == "release" and owner == who["username"].casefold():
        needed.add("protect_receipt")
    if not needed.issubset(rights):
        deny()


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


def _target_role(db, who, username):
    if who["role"] != "admin" or username == who["username"]:
        deny()
    target = db.execute("SELECT role FROM analyst_users WHERE username=?", (username,)).fetchone()
    if not target or target[0] == "admin":
        deny()
    return target[0]


def _valid_rights(rights):
    return (isinstance(rights, list)
            and all(isinstance(key, str) and key in RIGHTS for key in rights)
            and len(rights) == len(set(rights))
            and all(key not in rights or parent in rights for key, parent in NEEDS.items())
            and (not {"single", "batch"}.intersection(rights) or "use" in rights))


def _rights(change):
    rights = sorted(set(change.rights))
    if "arkime" not in rights and {"protect_receipt", "release_receipt"}.intersection(rights):
        raise HTTPException(422, "Select Arkime under Visible pages to use receipt protection permissions.")
    if not change.reason.strip() or not _valid_rights(rights):
        raise HTTPException(422, "Review the permission dependencies and change reason.")
    return rights


def _prepare(db, role, username, change):
    if role != "individual":
        if not change.convert:
            raise HTTPException(409, "Confirm replacement of the previous role across all scopes.")
        db.execute("UPDATE analyst_users SET role='individual' WHERE username=?", (username,))
    db.execute("DELETE FROM analyst_sessions WHERE username=?", (username,))


def _record(db, who, username, scope, role, old, rule, rights, profiles, independent, reason, *, networks="keep"):
    # Bulk and role operations cannot widen a person's network allowance.
    if networks == "keep":
        networks = old["networks"]
    db.execute("""INSERT INTO individual_grants
        (username,scope_id,revision,rights,profiles,network_limits) VALUES(?,?,?,?,?,?)
        ON CONFLICT(username,scope_id) DO UPDATE SET rights=excluded.rights,
        profiles=excluded.profiles, revision=excluded.revision, network_limits=excluded.network_limits""",
        (username, scope, old["revision"] + 1, json.dumps(rights), json.dumps(profiles),
         "all" if networks is None else json.dumps(networks)))
    if independent != rule["required"]:
        db.execute("INSERT OR REPLACE INTO independent_review VALUES(?,?,?)",
                   (scope, int(independent), rule["revision"] + 1))
    audit(db, who, username, scope, "change access", previous_role=role, before=old,
          rights=rights, profiles=profiles, networks=networks, reason=reason.strip(),
          independent_before=rule["required"], independent_after=independent)


def save(db, who, username, scope, change):
    from app.session_vault import inventory
    role = _target_role(db, who, username)
    require(db, who, scope, "devices")
    old, rule = grant(db, username, scope), policy(db, scope)
    if (change.revision != old["revision"] or change.policy_revision != rule["revision"]
            or change.previous_role != role):
        stale()
    rights = _rights(change)
    if ((change.profiles and "use" not in rights) or
            ({"single", "batch"}.intersection(rights) and not change.profiles)):
        raise HTTPException(422, "Review the permission dependencies and change reason.")
    if change.profiles:
        available = {p["id"]: p["assignment"] for p in inventory(db, scope) if p["available"]}
        if any(not value or available.get(k) != value for k, value in change.profiles.items()):
            stale()
    limits = old["networks"]
    if "networks" in change.model_fields_set:
        from app.scoped_nmap import network_options
        if "nmap" not in rights:
            raise HTTPException(422, "Select scan access before choosing networks.")
        if change.networks is None:
            if limits is not None and not change.confirm_all_networks:
                raise HTTPException(422, "Confirm access to all current and future eligible networks.")
            limits = None
        else:
            limits = sorted(set(change.networks))
            if not limits or not set(limits).issubset(n["key"] for n in network_options(db, scope)):
                raise HTTPException(409, "Network selection changed. Refresh and review the network list.")
    _prepare(db, role, username, change)
    from app.custom_roles import personal_edit
    personal_edit(db, username, scope, old["rights"], rights)
    _record(db, who, username, scope, role, old, rule, rights, change.profiles,
            change.independent, change.reason, networks=limits)


def scope_review(db, who, username):
    """Bind review to the exact current membership, assignments, rules and person."""
    from app.custom_roles import link
    role = _target_role(db, who, username)
    rows = []
    for scope, label, version in db.execute(
            "SELECT scope_id,label,version FROM network_scopes WHERE active=1 ORDER BY label,scope_id"):
        rows.append(dict(scope=scope, label=label, version=version, rule=policy(db, scope),
                         grant=grant(db, username, scope), linked=link(db, username, scope)))
    encoded = json.dumps([who["username"], username, role, rows], sort_keys=True).encode()
    return dict(role=role, snapshot=hashlib.sha256(encoded).hexdigest(), scopes=rows)


def apply_all(db, who, username, change):
    review = scope_review(db, who, username)
    if not review["scopes"] or change.snapshot != review["snapshot"]:
        stale()
    rights = _rights(change)
    changes = []
    for row in review["scopes"]:
        old = row["grant"]
        # Never accept account identifiers or policy edits in a bulk request.
        profiles = old["profiles"] if "use" in rights else {}
        if old["profiles"] and not profiles and not change.clear_assignments:
            raise HTTPException(422, "Confirm removal of existing account assignments.")
        if rights != old["rights"] or profiles != old["profiles"] or review["role"] != "individual":
            changes.append((row, profiles))
    if not changes:
        raise HTTPException(422, "No permissions would change.")
    _prepare(db, review["role"], username, change)
    from app.custom_roles import personal_edit
    for row, profiles in changes:
        personal_edit(db, username, row["scope"], row["grant"]["rights"], rights)
        _record(db, who, username, row["scope"], review["role"], row["grant"], row["rule"],
                rights, profiles, row["rule"]["required"], change.reason)
    return len(changes)
