"""Explicit, scoped access surface. All records are reduced here before serialization."""
from collections import defaultdict
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app import auth, custom_roles, device_publication as publication, individual_access as access, session_vault as vault
from app.evidence_maintenance import guarded_evidence_mutation
from app.individual_access import deny, grant, require, transaction


class ProtectedRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def run(request):
            if request.method == "POST" and (
                request.headers.get("content-type", "").split(";")[0] != "application/json"
                or request.headers.get("sec-fetch-site", "same-origin") != "same-origin"
            ):
                deny()
            try:
                return await handler(request)
            except RequestValidationError:
                # FastAPI's default response can include the rejected password.
                raise HTTPException(422, "Review the required fields and try again.") from None
        return run


router = APIRouter(route_class=ProtectedRoute)


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    previous_role: Literal["analyst", "viewer", "individual"]
    convert: bool = False
    revision: int
    rights: list[str] = Field(max_length=100)
    profiles: dict[str, str] = Field(max_length=500)
    networks: list[str] | None = Field(default=None, max_length=500)
    confirm_all_networks: bool = False
    independent: bool
    policy_revision: int
    reason: str = Field(max_length=300)


class AllScopes(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    snapshot: str = Field(min_length=64, max_length=64)
    convert: bool = False
    clear_assignments: bool = False
    rights: list[str] = Field(max_length=100)
    reason: str = Field(max_length=300)


class Password(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    password: SecretStr = Field(max_length=1024)


class Enrollment(Password):
    action: Literal["add", "replace", "revoke"]
    profile: str
    revision: int
    binding: str | None


def path(*args, **kwargs):
    from app.main import DB_PATH
    return DB_PATH


@router.get("/access", response_class=HTMLResponse)
def workspace(request: Request):
    from app.access_ui import PAGE
    with transaction(request) as (_, who):
        if who["role"] not in {"admin", "individual"}:
            deny()
    page = PAGE.replace("__ACCESS_MODE__", who["role"])
    return HTMLResponse(page, headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY",
                                       "Referrer-Policy": "no-referrer"})


@router.get("/api/access/context")
def context(request: Request):
    with transaction(request) as (db, who):
        admin = who["role"] == "admin"
        if not admin and who["role"] != "individual":
            deny()
        scopes = [dict(r) for r in db.execute(
            "SELECT scope_id,label FROM network_scopes WHERE active=1 ORDER BY label")
            if admin or grant(db, who["username"], r[0])["rights"]]
        from app.collection_safety_setup import collection_safety_status_on_connection
        active = (collection_safety_status_on_connection(db).get("scope") or {}).get("scope_id")
        preferred = next((s["scope_id"] for s in scopes if s["scope_id"] == active), None)
        data = dict(username=who["username"], admin=admin, scopes=scopes, preferred=preferred)
        if admin:
            data.update(groups=access.GROUPS, explanations=access.EXPLANATIONS, needs=access.NEEDS, templates=access.TEMPLATES,
                        users=[dict(r) for r in db.execute(
                            "SELECT username,role FROM analyst_users WHERE role!='admin' ORDER BY username")])
        return data


@router.get("/api/access/edit")
def edit(request: Request, scope: str, username: str = ""):
    with transaction(request, admin=True) as (db, who):
        require(db, who, scope, "devices")
        from app.scoped_nmap import network_options
        return dict(grant=grant(db, username, scope), rule=access.policy(db, scope),
                    networks=network_options(db, scope),
                    linked=custom_roles.link(db, username, scope),
                    review=access.scope_review(db, who, username) if username else None,
                    accounts=vault.inventory(db, scope),
                    history=[dict(r) for r in db.execute(
                        "SELECT at,actor,subject,detail FROM access_events WHERE scope_id=? "
                        "AND action='change access' ORDER BY seq DESC LIMIT 25", (scope,))])


@router.post("/api/access/edit")
@guarded_evidence_mutation(path)
def apply_change(request: Request, scope: str, username: str, change: Change):
    with transaction(request, write=True, admin=True) as (db, who):
        access.save(db, who, username, scope, change)
    return {"saved": True}


@router.post("/api/access/apply-all")
@guarded_evidence_mutation(path)
def apply_all(request: Request, username: str, change: AllScopes):
    with transaction(request, write=True, admin=True) as (db, who):
        count = access.apply_all(db, who, username, change)
    return {"saved": True, "changed": count}


@router.get("/api/access/roles")
def role_catalog(request: Request):
    with transaction(request, admin=True) as (db, _):
        return custom_roles.catalog(db)


@router.post("/api/access/roles/preview")
def role_review(request: Request, change: custom_roles.Proposal):
    with transaction(request, admin=True) as (db, who):
        return custom_roles.preview(db, who, change)


@router.post("/api/access/roles/apply")
@guarded_evidence_mutation(path)
def role_apply(request: Request, change: custom_roles.Confirmation):
    with transaction(request, write=True, admin=True) as (db, who):
        return custom_roles.apply(db, who, change)


@router.post("/api/access/account")
@guarded_evidence_mutation(path)
def account(request: Request, scope: str, change: Enrollment):
    with transaction(request, write=True) as (db, who):
        vault.enroll(db, who, scope, change)
    return {"saved": True}


@router.post("/api/access/unlock")
def verify(request: Request, scope: str, change: Password):
    with transaction(request, write=True) as (db, who):
        if not require(db, who, scope, "use")["profiles"]:
            deny()
    vault.unlock(request, change.password)
    return {"verified": True}


@router.post("/api/access/lock")
def lock(request: Request):
    with transaction(request, write=True) as (db, who):
        db.execute("DELETE FROM collection_unlocks WHERE token_hash=?", (access.token_hash(request),))
        db.execute("DELETE FROM collection_plans WHERE token_hash=?", (access.token_hash(request),))
        access.audit(db, who, who["username"], "", "session locked")
    return {"locked": True}


def _fields(row, names):
    return {k: row[k] for k in names.split() if k in row}


def _fresh_read(read, *args):
    # Reopen the snapshot and repeat authorization once. Never replay a write.
    try:
        return read(*args)
    except access.ConcurrentRead:
        return read(*args)


@router.get("/api/access/workspace")
def summary(request: Request, scope: str):
    return _fresh_read(_read_workspace, request, scope)


def _read_workspace(request, scope):
    with transaction(request) as (db, who):
        g = grant(db, who["username"], scope)
        rights = set(g["rights"]) if who["role"] != "admin" else set(access.GROUPS["Vault management"])
        if not rights:
            deny()
        require(db, who, scope, next(iter(rights)))
        data = dict(rights=sorted(rights), accounts=[], unlocked=vault.unlocked(db, request, who))
        managing = bool(rights.intersection({"add", "replace", "revoke"}))
        if managing or "use" in rights:
            for row in vault.inventory(db, scope):
                assigned = row["available"] and g["profiles"].get(row["id"]) == row["assignment"]
                if managing or assigned:
                    data["accounts"].append(dict(row, assigned=assigned))
        if "audit" in rights:
            data["activity"] = [dict(r) for r in db.execute(
                "SELECT at,actor,subject,action FROM access_events WHERE scope_id=? "
                "AND action!='change access' ORDER BY seq DESC LIMIT 50", (scope,))]
        if "devices" in rights:
            data["devices"] = _pending(db, scope)
            if "use" in rights and rights.intersection({"single", "batch"}) and any(a["assigned"] for a in data["accounts"]):
                from app.device_configs import available_interfaces
                data["interfaces"] = sorted(available_interfaces())
        return data


def _pending(db, scope):
    from app.collection_safety_setup import collection_safety_status_on_connection
    active = collection_safety_status_on_connection(db).get("scope") or {}
    if active.get("scope_id") != scope:
        return {}
    retired = publication.retired_encounter_ids(db, source_family=publication.DEVICE_COLLECTION)
    devices = defaultdict(list)
    for run, at in db.execute("""
            SELECT run_id,completed_at FROM device_contact_runs WHERE presentation_synced=1
            AND instr(request_json,'"mass_batch_id"')>0 AND NOT EXISTS
            (SELECT 1 FROM app_settings WHERE key='mass_release:'||run_id)
            ORDER BY completed_at DESC"""):
        origin = publication._origin(db, run)
        if origin and origin["preferred_scope_id"] == scope and run not in retired:
            address = origin["device_address"]
            if db.execute("SELECT 1 FROM app_settings WHERE key=?",
                          (publication._prefix(scope, address)+run,)).fetchone():
                devices[address].append(dict(run=run, at=at))
    return devices


@router.get("/api/access/hosts")
def hosts(request: Request, scope: str, area: Literal["inventory", "map", "names"],
          offset: int = 0, download: bool = False):
    from app.scoped_hostname_inventory import page_scoped_hostnames
    with transaction(request) as (db, who):
        rights = require(db, who, scope, area)["rights"]
        if offset < 0 or (download and (area != "inventory" or "export" not in rights)):
            deny()
        page = page_scoped_hostnames(path(), scope, limit=50, offset=offset, search="", filter="all")
        items = []
        networks = []
        if area == "map":
            from ipaddress import ip_network, ip_address
            networks = [(ip_network(r[0], strict=False), r[1]) for r in db.execute("""
                SELECT n.cidr, n.name FROM saved_networks n
                JOIN saved_network_scope_associations a USING(saved_network_id)
                WHERE n.active=1 AND a.scope_id=? AND NOT EXISTS (
                   SELECT 1 FROM saved_network_scope_associations b WHERE b.predecessor_id=a.association_id)
                ORDER BY n.cidr,n.name""", (scope,))]
        for row in page["items"]:
            item = dict(ip=row["ip"])
            if area == "map":
                matches = [f"{name} · {cidr}" for cidr, name in networks if ip_address(row["ip"]) in cidr]
                item["network"] = matches[0] if len(matches) == 1 else (
                    "Overlapping networks" if matches else "No saved network match")
            if "inventory" in rights:
                item["seen"] = row["last_observed"]
            selection = row["selection"] or {}
            if "names" in rights and selection.get("status") == "approved":
                item["name"] = selection["hostname"]
            items.append(item)
        if download:
            return JSONResponse(items, headers={"Content-Disposition": 'attachment; filename="hosts-page.json"'})
        return dict(items=items, more=page["has_more"])


@router.get("/api/access/library")
def library(request: Request, scope: str, offset: int = 0):
    from app import main
    from app.evidence_library import list_evidence
    with transaction(request) as (db, who):
        require(db, who, scope, "library")
        if offset < 0:
            deny()
        page = list_evidence(path(), main.CONFIG_DIR, scope=scope, limit=50, offset=offset)
        # No filenames, titles, identities, labels, global counts, unassigned
        # or multi-scope rows, links or attachments in the restricted catalog.
        return dict(items=[_fields(row, "kind saved_at") for row in page["items"]
                           if row.get("scope_id") == scope], more=bool(page["next_cursor"]))


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    review: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: str = Field(min_length=1, max_length=500, pattern=r"\S")


class ReceiptAction(Approval):
    receipt: str = Field(min_length=1, max_length=200)
    action: Literal["protect", "release"]
    revision: int = Field(ge=0)


def _protection(request, function, *args, admin=False):
    import sqlite3
    from app.receipt_protection import Error
    from app.retirement_runtime import RetirementRuntimeError
    if admin and request.state.analyst["role"] != "admin":
        deny()
    try:
        return function(path(), request.cookies.get(auth.SESSION_COOKIE), *args)
    except (Error, RetirementRuntimeError, OSError, ValueError, TypeError, KeyError,
            RecursionError, sqlite3.Error):
        text = ("Approval unavailable. Check the host review, build, fallback, latest histories and scope permissions. "
                "If another operation is running, wait and review again." if admin else
                "Receipt action unavailable. Refresh and check the receipt, access and installation approval.")
        raise HTTPException(409, text) from None


@router.get("/api/access/protection")
def protection_review(request: Request):
    from app.receipt_approval import installation
    return _protection(request, installation, admin=True)


@router.post("/api/access/protection")
@guarded_evidence_mutation(path)
def protection_approve(request: Request, change: Approval):
    from app.receipt_approval import installation
    return _protection(request, installation, change, admin=True)


@router.get("/api/access/arkime/protection")
def receipt_review(request: Request, scope: str, receipt: str):
    from app.receipt_approval import preview
    return _protection(request, preview, scope, receipt)


@router.post("/api/access/arkime/protection")
@guarded_evidence_mutation(path)
def receipt_decision(request: Request, scope: str, change: ReceiptAction):
    from app.receipt_protection import decide
    event = _protection(request, decide, scope, change)
    return _fields(event, "revision action time")


@router.get("/api/access/arkime")
def receipts(request: Request, scope: str, offset: int = 0):
    from app.arkime_evidence import list_arkime_imports
    with transaction(request) as (db, who):
        require(db, who, scope, "arkime")
        if offset < 0:
            deny()
        page = list_arkime_imports(path(), scope_id=scope, limit=50, offset=offset)
        return dict(items=[_fields(row, "import_id query_start query_end returned_count")
                           for row in page["items"]], more=page["pagination"]["has_more"])


@router.get("/api/access/original")
def original(request: Request, scope: str, receipt: str):
    from app.arkime_evidence import ArkimeEvidenceError, read_verified_arkime_source
    from app.evidence_retirement import RetiredEvidenceDependency
    with transaction(request) as (db, who):
        require(db, who, scope, "originals")
        if not db.execute("SELECT 1 FROM arkime_imports WHERE import_id=? AND scope_id=?",
                          (receipt, scope)).fetchone():
            deny()
        try:
            _, raw = read_verified_arkime_source(path(), receipt)
        except (RetiredEvidenceDependency, KeyError):
            raise HTTPException(404, "This source is no longer available. Refresh the Arkime list.") from None
        except ArkimeEvidenceError:
            raise HTTPException(409, "NCT could not verify the original. Ask an administrator to check it.") from None
        return Response(raw, media_type="application/octet-stream",
                        headers={"Content-Disposition": 'attachment; filename="arkime-original.json"'})


def _result(db, who, scope, run, right):
    g = require(db, who, scope, right)
    origin = publication._origin(db, run)
    if not origin or origin["preferred_scope_id"] != scope:
        deny()
    return g["rights"]


@router.get("/api/access/result")
def result(request: Request, scope: str, run: str, filename: str = ""):
    return _fresh_read(_read_result, request, scope, run, filename)


def _read_result(request, scope, run, filename):
    with transaction(request) as (db, who):
        rights = _result(db, who, scope, run, "files" if filename else "devices")
        review = publication.review(run, actor=who["username"], filename=filename or None)
        if filename:
            return review
        data = _fields(review, "address batch outcome platform detail original_roles")
        if "files" in rights:
            data["files"] = review["files"]
        if not review["eligible"]:
            return data
        if not access.publication_allowed(db, who, run, scope):
            data["detail"] = "An authorized reviewer must publish this result. Check the scope’s review rule and your permissions."
        else:
            data.update(token=review["token"], choices=review["choices"], device_name=review.get("device_name"),
                        identity=_fields(review["identity"], "make model"))
        return data


@router.post("/api/access/publish")
@guarded_evidence_mutation(path)
def publish(request: Request, scope: str, run: str, change: publication.PublishDecision):
    with transaction(request) as (db, who):
        _result(db, who, scope, run, "publish")
        if not access.publication_allowed(db, who, run, scope):
            deny()
    publication.review(run, actor=who["username"], change=change,
                       session_token=request.cookies.get(auth.SESSION_COOKIE))
    return {"published": True}

class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    mode: Literal["single", "batch"]
    accounts: dict[str, str] = Field(min_length=1, max_length=20)
    interface: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=300)


class Start(Plan):
    confirmation: str


def _digest(scope, plan, nonce):
    import hashlib
    import json
    return hashlib.sha256(json.dumps([scope, plan.model_dump(exclude={"confirmation"}), nonce],
                                     sort_keys=True).encode()).hexdigest()


def _plans(db, request, who, scope, plan):
    import socket
    from app import device_configs as dc
    from app.device_collection_profiles import PROFILE_SETTING_KEYS
    if plan.mode == "single" and len(plan.accounts) != 1 or not plan.reason.strip():
        deny()
    if plan.interface not in dc.available_interfaces():
        access.stale()
    addresses = set()
    plans = []
    for pid, assignment in sorted(plan.accounts.items()):
        profile = vault.check(db, request, who, scope, plan.mode, pid, assignment)
        settings = profile["settings"]
        if settings["device_address"] in addresses:
            raise HTTPException(422, "Choose only one account per device.")
        addresses.add(settings["device_address"])
        plans.append(dc.DeviceConfigPlan(
            operator=who["username"], reason=plan.reason, originating_host=socket.gethostname(),
            authentication_mode="password_prompt", accountability_interface=plan.interface,
            collection_profile_id=pid, collection_profile_version=profile["version"],
            **{k: settings[k] for k in PROFILE_SETTING_KEYS}))
    return plans


@router.post("/api/access/preview")
def preview(request: Request, scope: str, plan: Plan):
    import secrets
    from datetime import timedelta
    from app import device_configs as dc
    with transaction(request, write=True) as (db, who):
        plans = _plans(db, request, who, scope, plan)
        nonce = secrets.token_hex(16)
        db.execute("INSERT OR REPLACE INTO collection_plans VALUES(?,?,?)",
                   (access.token_hash(request), _digest(scope, plan, nonce),
                    (auth.utc_now()+timedelta(minutes=5)).isoformat()))
        return dict(confirmation=nonce, targets=[
            dict(address=p.device_address, name=p.device_name, account=p.username, port=p.ssh_port,
                 commands=dc.build_plan(p)["commands"]) for p in plans])


def trust_file_present(plans):
    """Require exact, unique endpoint entries before starting any managed contact.

    OpenSSH verifies the presented host key. Only plain numeric pins belong in
    this separate file, never aliases, wildcard patterns or first-use keys.
    """
    import stat
    from pathlib import Path
    path = Path("/etc/nct/managed_known_hosts")
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or info.st_size > 1048576 or path.resolve() != path):
            return False
        hosts = set()
        for line in path.read_text(encoding="ascii").splitlines():
            fields = line.split()
            if not fields or fields[0].startswith("#"):
                continue
            if (len(fields) < 3 or fields[0] in hosts or
                    any(ch not in "0123456789.[]:" for ch in fields[0])):
                return False
            hosts.add(fields[0])
        return all((p.device_address if p.ssh_port == 22 else
                    f"[{p.device_address}]:{p.ssh_port}") in hosts for p in plans)
    except (OSError, ValueError, RuntimeError):
        return False


@router.post("/api/access/start")
def start(request: Request, scope: str, plan: Start):
    import uuid
    from app import device_configs as dc
    with transaction(request, write=True) as (db, who):
        plans = _plans(db, request, who, scope, plan)
        if not db.execute("DELETE FROM collection_plans WHERE token_hash=? AND digest=? AND expires_at>?",
                          (access.token_hash(request), _digest(scope, plan, plan.confirmation),
                           auth.utc_now().isoformat())).rowcount:
            access.stale()
    if not trust_file_present(plans):
        raise HTTPException(409, "An administrator must verify each device identity before collection. Check the trusted device list.")
    results = []
    request.state.batch_id = uuid.uuid4().hex if plan.mode == "batch" else None
    for p in plans:
        pid = p.collection_profile_id
        assignment = plan.accounts[pid]
        request.state.managed_plan = scope, plan.mode, pid, assignment
        try:
            with transaction(request) as (db, who):
                vault.check(db, request, who, scope, plan.mode, pid, assignment)
            result = dc.start_interactive_session(p, request)
            if result.get("status") == "waiting_for_password":
                result = dc.submit_interactive_password(result["session_id"], None, request)
            status = result["status"]
        except (HTTPException, dc.DeviceContactConflict, ValueError, OSError):
            status = "stopped"
        results.append(dict(address=p.device_address, status=status))
        if status not in {"completed", "held"}:
            break
    return {"results": results}


class NetworkChoice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    network: str = Field(min_length=1, max_length=100)


class ConfirmNetwork(NetworkChoice):
    confirmation: str = Field(pattern=r"^[a-f0-9]{32}$")


@router.get("/api/access/nmap")
def networks(request: Request, scope: str):
    from app import scoped_nmap
    with transaction(request) as (db, who):
        items, message = scoped_nmap.choices(db, who, scope)
        recent = db.execute("""
            SELECT r.run_id,r.created_at,r.status,
                   json_extract(r.manifest_json,'$.partial_results') IS 1 AS partial
            FROM scan_runs r
            JOIN scan_run_audit a ON a.run_id=r.run_id AND a.event='scope_authority'
            WHERE a.actor=? AND json_extract(r.manifest_json,'$.individual_scope')=?
            ORDER BY r.created_at DESC,a.event_id DESC LIMIT 5""", (who["username"], scope))
        return dict(networks=[_fields(item, "name cidr network") for item in items],
                    recent=[dict(row, partial=bool(row["partial"])) for row in recent],
                    message=message)


@router.post("/api/access/nmap/preview")
def network_preview(request: Request, scope: str, choice: NetworkChoice):
    import secrets
    from datetime import timedelta
    from app import scoped_nmap
    with transaction(request, write=True) as (db, who):
        item = scoped_nmap.selection(db, who, scope, choice.network)
        nonce = secrets.token_hex(16)
        db.execute("INSERT OR REPLACE INTO collection_plans VALUES(?,?,?)",
                   (access.token_hash(request), scoped_nmap.digest("nmap", item, nonce),
                    (auth.utc_now()+timedelta(minutes=5)).isoformat()))
        return dict(confirmation=nonce, name=item["name"], cidr=item["cidr"], interface=item["interface"])


@router.post("/api/access/nmap/start")
@guarded_evidence_mutation(path)
def network_start(request: Request, scope: str, choice: ConfirmNetwork):
    from app import main, poc, scoped_nmap
    token = access.token_hash(request)

    def confirm(db, who):
        item = scoped_nmap.selection(db, who, scope, choice.network)
        if not db.execute("SELECT 1 FROM collection_plans WHERE token_hash=? AND digest=? AND expires_at>?",
                          (token, scoped_nmap.digest("nmap", item, choice.confirmation),
                           auth.utc_now().isoformat())).fetchone():
            access.stale()
        return item

    try:
        with transaction(request) as (db, who):
            reviewed = confirm(db, who)
        plan = scoped_nmap.plan_for(reviewed)
        poc.require_active_collection()
        poc.require_scan_plan_collection_setup(plan, path())
        run = poc.build_scan_run_manifest(plan, capture=True, timeout_seconds=plan.timeout_seconds,
                                          status="queued", db_path=path())
        poc.init_pipeline_intake_storage(path())
        with poc.scan_admission_guard(), transaction(request, write=True) as (db, who):
            if confirm(db, who) != reviewed:
                access.stale()
            db.execute("DELETE FROM collection_plans WHERE token_hash=?", (token,))
            run["individual_scope"] = scope
            poc._insert_reviewed_scan_run_on_connection(db, run, plan, audit_event="queued")
            if not scoped_nmap.matches(run, reviewed):
                access.stale()
            db.execute("""INSERT INTO scan_run_audit(run_id,event,actor,changed_at,details)
                          VALUES(?, 'scope_authority', ?, ?, ?)""",
                       (run["run_id"], who["username"], run["created_at"],
                        scoped_nmap.digest(run["run_id"], reviewed, token)))
    except (ValueError, RuntimeError):
        access.stale()
    poc.dispatch_next_queued_run(db_path=path(), data_dir=main.DATA_DIR)
    return dict(run_id=run["run_id"], status="accepted")
