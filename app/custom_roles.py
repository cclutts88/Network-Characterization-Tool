"""Linked roles materialize ordinary grants. Readers still authorize only from those grants."""
import hashlib
import json
from types import SimpleNamespace
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app import individual_access as access
from app.database import execute_sql_script_statements


def initialize_roles(db):
    execute_sql_script_statements(db, """
    CREATE TABLE custom_roles (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, name_key TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL, revision INTEGER NOT NULL, rights TEXT NOT NULL);
    CREATE TABLE role_links (
        username TEXT NOT NULL REFERENCES analyst_users(username),
        scope_id TEXT NOT NULL REFERENCES network_scopes(scope_id),
        role_id INTEGER NOT NULL REFERENCES custom_roles(id),
        added TEXT NOT NULL, blocked TEXT NOT NULL, PRIMARY KEY(username,scope_id));
    CREATE INDEX role_members ON role_links(role_id,username,scope_id);
    CREATE TABLE role_defaults (
        username TEXT PRIMARY KEY REFERENCES analyst_users(username),
        role_id INTEGER NOT NULL REFERENCES custom_roles(id));
    """)


class Proposal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["create", "edit", "assign", "remove", "stop"]
    role_id: int = Field(default=0, ge=0, le=2**63-1)
    revision: int = Field(default=0, ge=0)
    name: str = Field(default="", max_length=72)
    description: str = Field(default="", max_length=240)
    rights: list[str] = Field(default_factory=list, max_length=100)
    users: list[str] = Field(default_factory=list, max_length=1000)
    scopes: list[str] = Field(default_factory=list, max_length=1000)
    all_scopes: bool = False
    future: bool | None = None
    preserve: bool = False
    reason: str = Field(min_length=1, max_length=300)


class Confirmation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    proposal: Proposal
    snapshot: str = Field(min_length=64, max_length=64)


def invalid(message):
    raise HTTPException(422, message)


def link(db, user, scope):
    row = db.execute("""SELECT r.id,r.name,r.revision,r.rights,l.added,l.blocked
        FROM role_links l JOIN custom_roles r ON r.id=l.role_id
        WHERE l.username=? AND l.scope_id=?""", (user, scope)).fetchone()
    if row:
        return dict(id=row[0], name=row[1], revision=row[2], rights=json.loads(row[3]),
                    added=json.loads(row[4]), blocked=json.loads(row[5]))


def _bind(db, user, scope, role_id, added, blocked):
    db.execute("""INSERT INTO role_links VALUES(?,?,?,?,?)
        ON CONFLICT(username,scope_id) DO UPDATE SET role_id=excluded.role_id,
        added=excluded.added,blocked=excluded.blocked""",
               (user, scope, role_id, json.dumps(added), json.dumps(blocked)))


def personal_edit(db, user, scope, previous, rights):
    # Preserve explicit exceptions even if a later role version agrees with them.
    item = link(db, user, scope)
    if not item:
        return
    added, blocked = set(item["added"]), set(item["blocked"])
    for key in set(previous) ^ set(rights):
        added.discard(key)
        blocked.discard(key)
        if key in rights and key not in item["rights"]:
            added.add(key)
        if key not in rights and key in item["rights"]:
            blocked.add(key)
    _bind(db, user, scope, item["id"], sorted(added), sorted(blocked))


def inherit(db, scope, actor):
    # The caller has an immediate write transaction. No application-side scan or copy of credentials.
    if not db.execute("SELECT 1 FROM role_defaults LIMIT 1").fetchone():
        return
    for user, rid, version, rights in db.execute("""
            SELECT d.username,r.id,r.revision,r.rights FROM role_defaults d
            JOIN custom_roles r ON r.id=d.role_id JOIN analyst_users a ON a.username=d.username
            WHERE a.role='individual' ORDER BY d.username""").fetchall():
        old = access.grant(db, user, scope)
        if old["revision"]:
            access.stale()
        who = {"username": actor}
        reason = f"New scope covered by role {rid} version {version}"
        _bind(db, user, scope, rid, [], [])
        access._record(db, who, user, scope, "individual", old, access.policy(db, scope),
                       json.loads(rights), {}, False, reason)
        db.execute("DELETE FROM analyst_sessions WHERE username=?", (user,))


def _roles(db):
    return {r[0]: dict(id=r[0], name=r[1], description=r[2], revision=r[3], rights=json.loads(r[4]))
            for r in db.execute("SELECT id,name,description,revision,rights FROM custom_roles ORDER BY name_key")}


def catalog(db):
    roles = _roles(db)
    for item in roles.values():
        item.update(members=[], future=[])
    for rid, user, scope in db.execute("""SELECT l.role_id,l.username,l.scope_id FROM role_links l
            JOIN network_scopes s ON l.scope_id=s.scope_id WHERE s.active=1 ORDER BY l.username,s.label"""):
        roles[rid]["members"].append(dict(user=user, scope=scope))
    for user, rid in db.execute("SELECT username,role_id FROM role_defaults ORDER BY username"):
        roles[rid]["future"].append(user)
    return dict(roles=list(roles.values()),
                users=[r[0] for r in db.execute("SELECT username FROM analyst_users WHERE role='individual' ORDER BY username")],
                scopes=[dict(scope=r[0], label=r[1]) for r in db.execute(
                    "SELECT scope_id,label FROM network_scopes WHERE active=1 ORDER BY label,scope_id")],
                history=[dict(at=r[0], actor=r[1], detail=json.loads(r[2])) for r in db.execute(
                    "SELECT at,actor,detail FROM access_events WHERE action='custom role' ORDER BY seq DESC LIMIT 25")])


def _assignment(db, user, scope, label, version, target, p, eligible):
    old = access.grant(db, user, scope)
    rule = access.policy(db, scope)
    prior = link(db, user, scope)
    added, blocked = [], []
    base = set(target["rights"])
    if p.action == "remove":
        base.clear()
    elif p.action == "edit" or (p.preserve and prior and prior["id"] == target["id"]):
        added, blocked = prior["added"], prior["blocked"]
    elif p.preserve and old["revision"]:
        added = sorted(set(old["rights"]) - base)
        blocked = sorted(base - set(old["rights"]))
    proposed = sorted((base | set(added)) - set(blocked))
    access._rights(SimpleNamespace(rights=proposed, reason=p.reason))
    if old["profiles"] and "use" not in proposed:
        invalid(f"{user} in {label} has assigned accounts. Review and remove those assignments separately first.")
    if old["profiles"]:
        from app.session_vault import inventory
        if scope not in eligible:
            eligible[scope] = {a["id"]: a["assignment"] for a in inventory(db, scope) if a["available"]}
        if any(not value or eligible[scope].get(key) != value for key, value in old["profiles"].items()):
            invalid(f"Review outdated account assignments for {user} in {label} first.")

    def effective(rights):
        return [r for r in rights if r != "self" or not rule["required"]]
    before, after = effective(old["rights"]), effective(proposed)
    return dict(user=user, scope=scope, label=label, version=version, prior=prior, revision=old["revision"],
                old=old["rights"], rights=proposed, before=before, after=after, rule=rule,
                added=added, blocked=blocked, accounts=len(old["profiles"]),
                restricted_networks=old["networks"] is not None,
                missing_account=bool({"single", "batch"}.intersection(proposed) and not old["profiles"]))


def preview(db, who, p):
    if who["role"] != "admin":
        access.deny()
    roles = _roles(db)
    current = roles.get(p.role_id)
    defining = p.action in ("edit", "create")
    if p.action == "create":
        if p.role_id or p.revision:
            access.stale()
    elif not current or p.revision != current["revision"]:
        access.stale()
    if not p.reason.strip():
        invalid("Give a reason for this change.")
    if defining:
        name = " ".join(p.name.split())
        if not name or not p.rights:
            invalid("Enter a role name and choose at least one permission.")
        if (name.casefold() in {n.casefold() for n in (*access.TEMPLATES, "admin", "administrator", "individual", "custom")}
                or any(i != p.role_id and r["name"].casefold() == name.casefold() for i, r in roles.items())):
            invalid("Choose a different role name.")
        target = dict(id=p.role_id, name=name, revision=p.revision+1,
                      description=p.description.strip(), rights=access._rights(p))
    else:
        target = current
        if p.rights or p.name or p.description or not p.users:
            invalid("Select people and an existing role.")
    if (defining and p.users or p.preserve and p.action != "assign" or
            p.future is not None and not (p.all_scopes and p.action == "assign") or
            (defining or p.action == "stop") and (p.scopes or p.all_scopes)):
        invalid("Check scope and assignment choices.")
    active = {r[0]: (r[1], r[2]) for r in db.execute(
        "SELECT scope_id,label,version FROM network_scopes WHERE active=1 ORDER BY label,scope_id")}
    defaults = dict(db.execute("SELECT username,role_id FROM role_defaults"))
    pairs, future = [], []
    limit = 5000
    if p.action == "edit":
        pairs = list(db.execute("""SELECT username,l.scope_id FROM role_links l JOIN network_scopes s
            ON s.scope_id=l.scope_id WHERE role_id=? AND active=1 ORDER BY username,label,l.scope_id
            LIMIT ?""", (p.role_id, limit+1)))
        users = sorted({u for u, _ in pairs} | {u for u in defaults if defaults[u] == p.role_id})
    else:
        users = sorted(set(p.users))
    for user in users:
        if access._target_role(db, who, user) != "individual":
            invalid("Use Permissions to review conversion to Individual access first.")
        previous = defaults.get(user)
        if p.action == "edit" and previous == p.role_id:
            future.append(dict(user=user, before=current, after=target))
        elif p.action == "assign" and p.all_scopes:
            future.append(dict(user=user, before=roles.get(previous), after=target if p.future is not False else None))
        elif p.action == "stop" or (p.action == "remove" and p.all_scopes and previous == p.role_id):
            if previous != p.role_id:
                access.stale()
            future.append(dict(user=user, before=current, after=None))
    if p.action in ("assign", "remove"):
        selected = list(active) if p.all_scopes else sorted(set(p.scopes))
        if not selected or (p.all_scopes and p.scopes) or not set(selected) <= active.keys():
            invalid("Choose active scopes or All scopes.")
        if len(users) * len(selected) > limit:
            invalid("Preview up to 5,000 person and scope combinations at once. Choose fewer people or scopes.")
        for user in users:
            for scope in selected:
                if p.action == "remove":
                    previous = link(db, user, scope)
                    if not previous or previous["id"] != p.role_id:
                        continue
                pairs.append((user, scope))
        if not pairs and not future:
            invalid("No matching assignments in those scopes.")
    if len(pairs) > limit:
        invalid("More than 5,000 assignments. Split this role into smaller roles before editing.")
    affected = {u for u, _ in pairs} | {entry["user"] for entry in future}
    skipped = sorted(set(users) - affected)
    users = sorted(affected)
    eligible = {}
    rows = [_assignment(db, u, s, *active[s], target, p, eligible) for u, s in pairs]
    disabled = [u for u, in db.execute("SELECT username FROM analyst_users WHERE disabled=1 ORDER BY username")
                if u in users]
    result = dict(current=current, target=target, rows=rows, future=future, users=users, skipped=skipped,
                  disabled=disabled, sign_out=sorted({r["user"] for r in rows if r["before"] != r["after"]}))
    # Bind confirmation to the exact inputs and observed assignment state, including
    # the last rollout so a repeated submission can never append a second receipt.
    seq = db.execute("SELECT max(seq) FROM access_events WHERE action='custom role'").fetchone()[0]
    data = json.dumps([who["username"], seq, p.model_dump(), result], sort_keys=True)
    result["snapshot"] = hashlib.sha256(data.encode()).hexdigest()
    return result


def apply(db, who, change):
    p = change.proposal
    result = preview(db, who, p)
    if result["snapshot"] != change.snapshot:
        access.stale()
    target = result["target"]
    if p.action in ("create", "edit"):
        fields = (target["name"], target["name"].casefold(), target["description"],
                  target["revision"], json.dumps(target["rights"]))
        if p.action == "create":
            target["id"] = db.execute("INSERT INTO custom_roles VALUES(NULL,?,?,?,?,?)", fields).lastrowid
        else:
            db.execute("""UPDATE custom_roles SET name=?,name_key=?,description=?,revision=?,rights=?
                WHERE id=?""", (*fields, p.role_id))
    for r in result["rows"]:
        user, scope = r["user"], r["scope"]
        # Metadata edits must not invalidate queued work bound to the grant revision.
        # A new link or different exception set still invalidates a personal draft.
        prior = r["prior"]
        if (p.action != "remove" and prior and prior["id"] == target["id"]
                and prior["added"] == r["added"] and prior["blocked"] == r["blocked"]
                and r["old"] == r["rights"]):
            continue
        if p.action == "remove":
            db.execute("DELETE FROM role_links WHERE username=? AND scope_id=?", (user, scope))
        else:
            _bind(db, user, scope, target["id"], r["added"], r["blocked"])
        old = access.grant(db, user, scope)
        access._record(db, who, user, scope, "individual", old, r["rule"], r["rights"],
                       old["profiles"], r["rule"]["required"], p.reason)
    for entry in result["future"]:
        if entry["after"]:
            db.execute("INSERT OR REPLACE INTO role_defaults VALUES(?,?)", (entry["user"], target["id"]))
        else:
            db.execute("DELETE FROM role_defaults WHERE username=?", (entry["user"],))
    for user in result["sign_out"]:
        db.execute("DELETE FROM analyst_sessions WHERE username=?", (user,))
    access.audit(db, who, target["name"], "", "custom role", operation=p.action, reason=p.reason.strip(),
                 previous=result["current"], role=target, users=result["users"], future=result["future"],
                 scopes=[(r["user"], r["scope"]) for r in result["rows"]])
    return dict(id=target["id"], revision=target["revision"], assignments=len(result["rows"]))
