"""Manual release of retained mass-device results. This module never contacts devices."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
from datetime import datetime, timezone

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app import device_boundary
from app.auth import session_identity
from app.accountability import device_capture_receipt
from app.collection_safety_setup import collection_safety_status_on_connection
from app.database import connect_database
from app.device_collection_authority import (
    AUTHORITY_MARKER, COLLECTED_DEVICE_SELECTION_CONTRACT, DeviceCollectionIntegrityError,
    authority_manifest_marker,
)
from app.device_contact_work import _canonical, _digest, mark_device_contact_presentation_synced
from app.evidence_retirement import (
    require_active_encounter, retirement_cache_token_for_sources_on_connection,
    retired_encounter_ids,
)
from app.evidence_retirement_sources import DEVICE_COLLECTION


class PublishDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    token: str = Field(pattern=r"^[0-9a-f]{64}$")
    roles: list[str] = Field(min_length=1, max_length=2)
    reason: str = Field(max_length=200, default="")
    confirm_unknown: bool = False


def _origin(db, run):
    # Older retained stores have only attempt summaries, with no work plan.
    if not db.execute("SELECT 1 FROM pragma_table_info('device_contact_runs') WHERE name='request_json'").fetchone():
        return None
    row = db.execute("SELECT request_json,request_digest FROM device_contact_runs WHERE run_id=?",
                     (run,)).fetchone()
    if not row:
        return None
    request = json.loads(row[0])
    if "mass_batch_id" not in request:
        return None
    if _digest(request) != row[1]:
        raise DeviceCollectionIntegrityError("Contact request changed")
    return request


def check_release(db, run, manifest):
    """Never accept a retry, file edit or manual upload in place of the batch decision."""
    origin = _origin(db, run)
    decision = manifest.get("mass_publication")
    if origin is None and not decision and manifest.get("operation") != "mass_result":
        return
    if not origin or not decision:
        raise DeviceCollectionIntegrityError("Mass device results require analyst publication")
    row = db.execute("SELECT value_json FROM app_settings WHERE key=?", ("mass_release:" + run,)).fetchone()
    if not (row and row[0] == _canonical(decision) and decision["run_id"] == run
            and decision["batch"] == origin["mass_batch_id"]
            and decision["roles"] == manifest.get("device_types")
            and manifest.get("device_address") == origin["device_address"]
            and manifest.get("vendor") == origin["vendor"]
            and manifest.get("preferred_scope_id") == origin["preferred_scope_id"]):
        raise DeviceCollectionIntegrityError("Mass device results require analyst publication")


def _prefix(scope, address):
    return "mass_result:" + _digest([scope, address]) + ":"


def _append(db, key, value, actor):
    # Same append-only store as host reviews. Separate keys prevent a decision
    # from replacing the original. A duplicate insert aborts the transaction.
    db.execute("""INSERT INTO app_settings(key,value_json,updated_at,updated_by)
                  VALUES(?,?,?,?)""", (key, _canonical(value), datetime.now(timezone.utc).isoformat(), actor))


def retain_mass_result(db, manifest, run):
    origin = _origin(db, run)
    if not origin:
        return False
    if manifest.get("run_id") != run:
        raise DeviceCollectionIntegrityError("Mass result identity changed")
    digest = _digest(manifest)
    key = _prefix(origin["preferred_scope_id"], origin["device_address"]) + run
    _append(db, key, manifest, manifest.get("operator") or "system")
    # Ordinary readers only see a non-final placeholder. The original and file
    # journal remain private, including on restart and after a failed attempt.
    manifest.clear()
    manifest.update(run_id=run, status="held", operation="mass_result", original_digest=digest)
    manifest[AUTHORITY_MARKER] = authority_manifest_marker(COLLECTED_DEVICE_SELECTION_CONTRACT)
    return True


def annotate_results(db, hosts, scope, counts):
    """Join on an unambiguous in-scope row. Never load reports during polling."""
    if not scope or not scope.get("active") or not db.execute(
            "SELECT 1 FROM app_settings WHERE key GLOB 'mass_result:*' LIMIT 1").fetchone():
        return
    retired = retired_encounter_ids(db, source_family=DEVICE_COLLECTION)
    for host in hosts:
        address = host.get("ip")
        if (not address or host.get("scope_id") != scope["scope_id"]
                or counts[(scope["scope_id"], address)] != 1):
            continue
        prefix = _prefix(scope["scope_id"], address)
        rows = db.execute("""
            SELECT r.run_id,r.request_json,r.completed_at,r.state
            FROM app_settings o JOIN device_contact_runs r ON r.run_id=substr(o.key,?)
            WHERE o.key GLOB ? AND NOT EXISTS (
                SELECT 1 FROM app_settings WHERE key='mass_release:' || r.run_id)
            ORDER BY r.completed_at DESC,r.run_id
        """, (len(prefix)+1, prefix+"*"))
        results = [dict(run_id=run, batch=json.loads(plan)["mass_batch_id"], at=at,
                        complete=state == "complete")
                   for run, plan, at, state in rows if run not in retired]
        if results:
            host["inventory_review"]["mass_results"] = results


def _read(db, run):
    require_active_encounter(db, source_family=DEVICE_COLLECTION, encounter_id=run)
    origin = _origin(db, run)
    if not origin:
        raise HTTPException(404, "Unknown mass result.")
    key = _prefix(origin["preferred_scope_id"], origin["device_address"]) + run
    row = db.execute("""SELECT o.value_json,d.value_json,r.state,r.terminal_manifest_json,
            r.presentation_synced,p.files_json,r.operation_kind
            FROM device_contact_runs r JOIN app_settings o ON o.key=?
            LEFT JOIN app_settings d ON d.key='mass_release:' || r.run_id
            LEFT JOIN device_contact_publications p ON p.run_id=r.run_id AND p.state='committed'
            WHERE r.run_id=?""", (key, run)).fetchone()
    setup = collection_safety_status_on_connection(db)
    scope = setup.get("scope") or {}
    if not row or not scope.get("active") or origin["preferred_scope_id"] != scope["scope_id"]:
        raise HTTPException(404, "No result in this active scope.")
    original = json.loads(row[0])
    terminal = json.loads(row[3])
    decision = json.loads(row[1]) if row[1] else None
    if (original["run_id"] != run or terminal["run_id"] != run or not row[4]
            or original["operation"] != row[6] or terminal.get("mass_publication") != decision
            or (decision or terminal).get("original_digest") != _digest(original)):
        raise HTTPException(409, "Result changed or recovery is incomplete.")
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='device_scope_assignments'").fetchone():
        from app.device_observations import _current_assignment
        assignment = _current_assignment(db, run)
        if assignment and assignment["scope_id"] != scope["scope_id"]:
            raise HTTPException(409, "The evidence scope changed.")
    lineage = retirement_cache_token_for_sources_on_connection(db, (DEVICE_COLLECTION,))
    boundary = device_boundary.current(db)
    token = _digest([list(row), setup, boundary, lineage])
    files = json.loads(row[5] or "[]")
    return original, terminal, decision, origin, files, token, setup, boundary, row[2]


def _review(dc, run, record):
    from app import inventory_review, main
    from app.device_review import identify

    m, terminal, decision, origin, files, token, setup, boundary, state = record
    root = dc.CONFIG_DIR / run
    if root.is_symlink() or (root / "manifest.json").is_symlink() or json.loads(
            (root / "manifest.json").read_bytes()) != terminal:
        raise HTTPException(409, "The retained result changed. Check recovery before continuing.")
    prior = m.get("device_types") or [m.get("device_type")]
    result = dict(run_id=run, batch=origin["mass_batch_id"], address=origin["device_address"],
                  scope=setup["scope"]["label"], outcome=state, original_roles=prior,
                  platform=m.get("vendor"), decision=decision, token=token, eligible=False,
                  files=[], detail="Attempt retained. Only complete, verified results can be published.")
    if decision:
        result.update(detail="Published once. The original attempt is unchanged.")
        return result
    available = {item["name"] for item in dc.artifact_records(run, root)} - {"manifest.json"}
    if available != {f["filename"] for f in files}:
        raise HTTPException(409, "The original set of files changed.")
    for f in files:
        path = root / f["filename"]
        if path.is_symlink() or dc.sha256_file(path) != (f["sha256"], f["size_bytes"]):
            raise HTTPException(409, "A retained file changed. Publication is blocked.")
        result["files"].append(f["filename"])
    if (state != "complete" or not dc._verified_collection_eligible(m)
            or not m.get("accountability_capture") or not files
            or device_capture_receipt(root, "clean", None) != m["accountability_capture"]
            or m.get("command_receipt_schema_version") != 1
            or m.get("command_history_truncated") or m.get("recovery_required")):
        return result
    scope = origin["preferred_scope_id"]
    address = ipaddress.IPv4Address(origin["device_address"])
    model = main._latest_network_evidence()
    matches = [host for host in model["hosts"] if host.get("scope_id") == scope
               and host.get("ip") == str(address)]
    if len(matches) != 1:
        result["detail"] = "This device needs a single matching inventory row in the original scope."
        return result
    result["token"] = _digest([token, matches[0], model["source_revision"]])
    result["source_revision"] = model["source_revision"]
    if (inventory_review._blocked(matches[0], setup, boundary, False)
            or (m.get("collection_safety_setup") or {}).get("scope_id") != scope
            or any(m.get(k) != origin.get(k) for k in
                   ("device_address", "preferred_scope_id", "vendor", "username", "ssh_port", "device_types"))
            ):
        result["detail"] = "Review the device identity, active scope, device boundary and Global No-Strike."
        return result
    name = next((f for f in dc._configuration_source_names(root) if f in available), None)
    if not name or (root / name).stat().st_size > 8 * 1024 * 1024:
        result["detail"] = ("Configuration exceeds the review size limit. Keep pending for an administrator."
                            if name else "No retained configuration file. Runtime output alone cannot confirm a role.")
        return result
    raw = (root / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != next(f["sha256"] for f in files if f["filename"] == name):
        raise HTTPException(409, "The configuration changed.")
    _, _, identity = identify(raw.decode("utf-8", errors="replace"), include_assessment=True)
    if not identity or identity["family"].lower() != m["vendor"] or not identity["indicators"]:
        result["detail"] = "The local evidence does not establish a compatible platform and role."
        return result
    choices = sorted(set(identity["indicators"]).intersection(dc.DEVICE_TYPES_BY_VENDOR.get(m["vendor"], ())))
    if set(choices) != set(identity["indicators"]):
        result["detail"] = "Unsupported role combination. Keep this result pending."
        return result
    result.update(eligible=bool(choices), identity=identity, choices=choices, device_name=m.get("device_name"),
                  detail="Check the original report and confirm the roles. No further contact will occur.")
    return result


def review(run, *, actor, change=None, filename=None, session_token=None):
    from app import device_configs as dc
    from fastapi.responses import Response
    from app.evidence_retirement import EvidenceRetirementError

    if not dc.RUN_ID_RE.fullmatch(run):
        raise HTTPException(404, "Unknown result.")
    root = dc.CONFIG_DIR / run
    try:
        with connect_database(dc.DB_PATH) as db:
            db.row_factory = sqlite3.Row
            record = _read(db, run)
            m, terminal, decision, origin, files, token, setup, boundary, state = record
            if change and decision:
                raise HTTPException(409, "This result changed. Reopen it before reviewing.")
            result = _review(dc, run, record)
            if filename:
                if filename not in result["files"]:
                    raise HTTPException(404, "Unavailable file.")
                item = next(f for f in files if f["filename"] == filename)
                if item["size_bytes"] > 8 * 1024 * 1024:
                    raise HTTPException(413, "This file exceeds the restricted review download limit.")
                content = (root / filename).read_bytes()
                if hashlib.sha256(content).hexdigest() != item["sha256"] or _read(db, run)[5] != token:
                    raise HTTPException(409, "This result changed.")
                return Response(content, media_type="application/octet-stream", headers={
                    "Cache-Control":"no-store", "Content-Disposition":f'attachment; filename="{run}-{filename}"'})
            if not change:
                if _read(db, run)[5] != token:
                    raise HTTPException(409, "Review context changed.")
                return result
            if result["token"] != change.token:
                raise HTTPException(409, "The result or inventory changed. Reopen the result.")
            if not result["eligible"]:
                raise HTTPException(409, result["detail"])
            roles = sorted(set(change.roles))
            reason = change.reason.strip()
            unknown = not all(result["identity"].get(k) for k in ("make","model"))
            previous = sorted(result["original_roles"])
            if (not set(roles).issubset(result["choices"]) or len(roles) != len(change.roles)
                    or ("switch" in roles and len(roles) > 1) or (unknown and not change.confirm_unknown)
                    or (previous != roles and not reason) or (reason and not reason.isprintable())):
                raise HTTPException(422, "Check supported roles, correction reason and unknown hardware.")
            decision = dict(revision=result["source_revision"], run_id=run, batch=origin["mass_batch_id"], scope_id=origin["preferred_scope_id"],
                            original_digest=_digest(m), actor=actor, at=datetime.now(timezone.utc).isoformat(),
                            previous=previous, roles=roles, reason=reason, confirm_unknown=change.confirm_unknown)
            m.update(device_types=roles, device_type="firewall" if len(roles)==2 else roles[0],
                     device_role_label=" + ".join(s.title() for s in roles), mass_publication=decision)
            from app import main
            version = db.execute("PRAGMA data_version").fetchone()[0]
            if main._capture_network_evidence_snapshot().key != result["source_revision"]:
                raise HTTPException(409, "Inventory changed. Reopen the result.")
            db.execute("BEGIN IMMEDIATE")
            session = session_identity(dc.DB_PATH, session_token, connection=db)
            from app.individual_access import publication_allowed
            if (not session or session["username"] != actor
                    or not publication_allowed(db, session, run, origin["preferred_scope_id"])):
                raise HTTPException(403, "Sign in again or check your review permissions.")
            if db.execute("PRAGMA data_version").fetchone()[0] != version:
                raise HTTPException(409, "Evidence changed while saving. Reopen the result.")
            if _read(db, run)[5] != token:
                raise HTTPException(409, "Already reviewed or changed. Refresh inventory.")
            _append(db, "mass_release:" + run, decision, actor)
            if not dc._finalize_device_collection(root,m,connection=db,strict=True,
                                                  write_manifest=False,start_worker=False,retained_files=files):
                raise HTTPException(409, "Publication failed verification.")
            db.execute("""UPDATE device_contact_runs SET terminal_manifest_json=?,presentation_synced=0
                           WHERE run_id=?""", (_canonical(m),run))
        # Same restart reconciliation as an ordinary terminal device contact.
        dc._write_json_atomic(root / "manifest.json", m)
        mark_device_contact_presentation_synced(dc.DB_PATH,run)
    except (ValueError, OSError, KeyError, TypeError, sqlite3.Error, EvidenceRetirementError) as error:
        raise HTTPException(409, "Review unavailable. Check the original files, scope and recovery status.") from error
    from app.derived_jobs import start_derived_job_worker
    try:
        start_derived_job_worker(dc.DB_PATH,dc.DB_PATH.parent)
    except Exception:
        pass  # The existing durable intent is retried on startup.
    return {"decision":decision,"published":True,"network_contacted":False}
