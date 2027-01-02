"""Scan ranges only restrict work. Recovery activates an approved review while stopped."""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.collection_safety_setup import CollectionSafetySetupIncomplete
from app.database import connect_database
from app.scan_limit_preview import (
    INSIDE, ChangedReview, ScanLimitProposal, _latest, _limits, _networks,
    _snapshot, _within,
)
from app.scheduled_work import canonical_json, content_digest

CONTRACT = "nct-scan-limits-v1"
PREFIX = "scan_limit_decision:"


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["approve", "withdraw", "resume"]
    token: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: str = Field(min_length=1, max_length=500)
    kind: Literal["Schedule", "Prepared run", "Scan"] | None = None
    id: str | None = Field(default=None, max_length=200)


def _latest_state(db):
    row = db.execute("SELECT key,value_json FROM app_settings WHERE key GLOB ? ORDER BY key DESC LIMIT 1",
                     (PREFIX + "*",)).fetchone()
    head = db.execute("SELECT value_json FROM app_settings WHERE key='scan_limit_head_v1'").fetchone()
    if not row and not head:
        return dict(revision=0, pending=None, active=None, holds=[], checksum=None)
    try:
        state = json.loads(row[1])
        digest = state.pop("checksum")
        if (head and head[0] == canonical_json(digest) and row[0] == PREFIX + f"{state['revision']:020d}" and state["contract"] == CONTRACT
                and digest == content_digest(state)):
            return dict(state, checksum=digest)
    except (KeyError, TypeError, ValueError, RecursionError):
        pass
    raise ChangedReview("Cannot verify scan limits. Keep collection paused and check Recovery.")


def _append(db, prior, actor, reason, action, **changes):
    state = dict(prior, contract=CONTRACT, previous=prior["checksum"], revision=prior["revision"] + 1,
                 actor=actor, reason=reason, action=action, at=datetime.now(timezone.utc).isoformat(), **changes)
    state.pop("checksum")
    state["checksum"] = content_digest(state)
    db.execute("INSERT INTO app_settings(key,value_json,updated_at,updated_by) VALUES(?,?,?,?)",
               (PREFIX + f"{state['revision']:020d}", canonical_json(state), state["at"], actor))
    db.execute("""INSERT INTO app_settings(key,value_json,updated_at,updated_by)
                  VALUES('scan_limit_head_v1',?,?,?) ON CONFLICT(key) DO UPDATE SET
                  value_json=excluded.value_json,updated_at=excluded.updated_at,updated_by=excluded.updated_by""",
               (canonical_json(state["checksum"]), state["at"], actor))
    return state


def _admin(db, actor):
    if not db.execute("SELECT 1 FROM analyst_users WHERE username=? AND role='admin' AND disabled=0",
                      (actor,)).fetchone():
        raise PermissionError("Administrator access required")


def _key(item):
    return item["kind"], item["id"]


def _status(db, state, session):
    saved = _latest(db)
    current = False
    if saved:
        try:
            _, snapshot = _snapshot(db, ScanLimitProposal.model_validate(saved["proposal"]))
            current = snapshot == saved["snapshot"]
        except ValueError:
            pass
    held = {_key(row) for row in state["holds"]}
    rows = []
    work = None
    if state["active"]:
        items, work = _snapshot(db, ScanLimitProposal.model_validate(state["active"]["proposal"]), active=True)
        for item in items:
            if _key(item) in held:
                rows.append(dict(item, resumable=item["outcome"] == INSIDE,
                                 outcome=item["outcome"].replace("proposed", "active"),
                                 reason=item["reason"].replace("proposed", "active").replace(
                                     "No proposal for this scope", "No active range for this scope")))
    return dict(active=state["active"], pending=state["pending"], holds=rows,
                saved={k: saved[k] for k in ("actor", "holds", "proposal")} if saved else None,
                review=saved["revision"] if saved else None, current=current,
                token=content_digest([session, state["checksum"], saved and saved["checksum"], current, work, rows]))


def decisions(path, actor, change=None, *, session):
    from app import auth
    with closing(connect_database(path, read_only=not change)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE" if change else "BEGIN")

        def check_access():
            user = auth.session_identity(path, session, connection=db)
            if not user or user["username"] != actor or user["role"] != "admin":
                raise PermissionError
            pause = path.parent / "recovery" / "update-maintenance.json"
            if change and (pause.is_symlink() or pause.exists()):
                raise ChangedReview("Finish the update before changing scan limits.")

        check_access()
        layout = db.execute("SELECT data_layout_contract FROM nct_schema_state WHERE singleton=1").fetchone()
        verify_layout(db, layout and layout[0])
        state = _latest_state(db)
        result = _status(db, state, session)
        if not change:
            return result
        if not change.reason.strip():
            raise ValueError("Enter a reason.")
        if change.token != result["token"]:
            raise ChangedReview("Saved work or limits changed. Check the latest review again.")
        pending = state["pending"]
        if change.action == "approve":
            if pending or not result["current"]:
                raise ChangedReview("Withdraw any pending approval and save a current comparison first.")
            review = _latest(db)
            if state["active"] and review["revision"] <= state["active"]["revision"]:
                raise ChangedReview("Save a new comparison first.")
            changes = dict(pending=dict(revision=review["revision"], checksum=review["checksum"],
                                        actor=actor))
        elif change.action == "withdraw":
            if not pending:
                raise ChangedReview("No approval is pending.")
            changes = dict(pending=None)
        else:
            key = change.kind, change.id
            if pending or not any(_key(r) == key and r["resumable"] for r in result["holds"]):
                raise ChangedReview("Review the active limits and any pending approval before resuming.")
            changes = dict(holds=[r for r in state["holds"] if _key(r) != key])
        check_access()
        state = _append(db, state, actor, change.reason.strip(), change.action, **changes)
        result = _status(db, state, session)
        check_access()
        return result


def policy(db):
    """One indexed lookup per transaction. No work inventory on the dispatch path."""
    try:
        state = _latest_state(db)
        active = state["active"]
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='nct_schema_state'").fetchone():
            layout = db.execute("SELECT data_layout_contract FROM nct_schema_state WHERE singleton=1").fetchone()
            if bool(active) != bool(layout and layout[0] == CONTRACT):
                raise ChangedReview("Missing or inconsistent scan limit history.")
        if not active:
            return None
        proposal = ScanLimitProposal.model_validate(active["proposal"])
        versions = {s.scope_id: (None, s.version) for s in proposal.scopes}
        limits = _limits(proposal, versions)
        current = {k: v for k, v in db.execute("SELECT scope_id,version FROM network_scopes WHERE active=1")}
        return ({k: v for k, v in versions.items() if current.get(k) == v[1]},
                limits, {_key(r) for r in state["holds"]})
    except (ValueError, KeyError, TypeError) as exc:
        raise CollectionSafetySetupIncomplete("Cannot verify active scan limits.") from exc


def permits(rules, kind, identity, context, targets):
    if rules is None:
        return True
    versions, limits, held = rules
    try:
        key = context["scope_id"]
        version = context["scope_version"]
        return ((kind, identity) not in held and type(version) is int
                and versions[key][1] == version and _within(_networks(targets), limits[key]))
    except (KeyError, TypeError, ValueError):
        return False


def require(db, kind, identity, context, targets):
    if not permits(policy(db), kind, identity, context, targets):
        raise CollectionSafetySetupIncomplete(
            "Scan limited by the administrator. Check the scope and upgrade exceptions in Mission Environment.")


def waiting_permitted(db, rules, occurrence_id):
    if not rules:
        return True
    row = db.execute("SELECT frozen_json, frozen_digest FROM scan_schedule_occurrences WHERE occurrence_id=?",
                     (occurrence_id,)).fetchone()
    if not row:
        return False
    try:
        frozen = json.loads(row[0])
        if content_digest(frozen) != row[1]:
            return False
        targets = []
        for number, raw, state in db.execute(
            "SELECT chunk_number,targets_json,state FROM scan_schedule_chunks WHERE occurrence_id=?",
            (occurrence_id,),
        ):
            if state in ("complete", "cancelled"):
                continue
            chunk = json.loads(raw)
            if number < 1 or chunk != frozen["ordered_chunks"][number - 1]:
                return False
            targets.extend(chunk)
        return permits(rules, "Prepared run", occurrence_id, frozen["network_scope_context"], targets)
    except (ValueError, KeyError, IndexError, TypeError):
        return False


def verify_layout(db, layout):
    from app.schema_compatibility import DATA_LAYOUT_CONTRACT
    active = _latest_state(db)["active"]
    if layout != (CONTRACT if active else DATA_LAYOUT_CONTRACT):
        raise ChangedReview("The installation and its scan limit history disagree.")
    if active:
        policy(db)


def _waiting_only(db, root):
    from app.scan_work_recovery import _diagnose
    db.row_factory = None
    report = _diagnose(db, root)
    db.row_factory = sqlite3.Row
    if report["blockers"] or report["affected_count"] or report["leases"]:
        raise ChangedReview("Recovery found unfinished or uncertain work. Run the unfinished work check.")
    for row in db.execute("SELECT run_id,manifest_json FROM scan_runs WHERE status='queued'"):
        record = json.loads(row[1])
        folder = root / "scan-runs" / row[0]
        if (folder.parent != root / "scan-runs" or (root / "scan-runs").is_symlink()
                or folder.is_symlink() or folder.exists()):
            raise ChangedReview("Queued work has retained files. Check its original status before upgrading.")
        if (record.get("run_id") != row[0] or record.get("status") != "queued"
                or any(record.get(k) for k in ("started_at", "completed_at", "work_claim",
                                                "scheduled", "execution_claim", "dispatching_at"))):
            raise ChangedReview("Cannot verify that queued work never started.")
    if db.execute("""SELECT 1 FROM scan_schedule_chunks c LEFT JOIN scan_schedule_occurrences o
                  USING(occurrence_id) WHERE c.state='waiting' AND
                  (o.state IS NOT 'waiting' OR c.contact_phase IS NOT 'not_started'
                   OR c.started_at IS NOT NULL OR c.scan_run_id IS NOT NULL OR c.last_fencing_epoch IS NOT NULL OR c.attempt_count>0
                   OR c.completed_at IS NOT NULL)""").fetchone():
        raise ChangedReview("Cannot verify scheduled ownership. Check unfinished work.")
    if db.execute("""SELECT 1 FROM scan_schedule_occurrences o WHERE o.state='waiting' AND
                   (o.completed_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM scan_schedule_chunks c
                    WHERE c.occurrence_id=o.occurrence_id AND c.state='waiting') OR EXISTS
                    (SELECT 1 FROM scan_schedule_chunks c WHERE c.occurrence_id=o.occurrence_id
                     AND c.state NOT IN ('complete','cancelled','waiting')))""").fetchone():
        raise ChangedReview("The prepared run has no verified waiting portion.")


def transition(path, operation, expected=None, *, activate=False, immutable=False):
    """Called by Recovery with the original stopped or on its consistent validation copy."""
    with connect_database(path, read_only=not activate, immutable=immutable, existing_only=True) as db:
        db.execute("BEGIN IMMEDIATE" if activate else "BEGIN")
        layout = db.execute("SELECT data_layout_contract FROM nct_schema_state WHERE singleton=1").fetchone()[0]
        verify_layout(db, layout)
        state = _latest_state(db)
        pending = state["pending"]
        if not (pending or state["active"]):
            raise ChangedReview("No approved scan limits.")
        _waiting_only(db, path.parent)
        if pending:
            _admin(db, pending["actor"])
            saved = _latest(db)
            if not saved or pending["checksum"] != saved["checksum"]:
                raise ChangedReview("Withdraw outdated approval and review the latest comparison.")
            active = dict(revision=saved["revision"], proposal=saved["proposal"], actor=pending["actor"])
        else:
            active = state["active"]
        items, snapshot = _snapshot(db, ScanLimitProposal.model_validate(active["proposal"]), active=not pending)
        if pending and snapshot != saved["snapshot"]:
            raise ChangedReview("Waiting work changed. Withdraw approval and compare again.")
        held = {_key(item) for item in state["holds"]}
        holds = [item for item in items if item["outcome"] != INSIDE or _key(item) in held]
        receipt = dict(contract=CONTRACT, operation=operation, decision=state["checksum"],
                       snapshot=snapshot, revision=active["revision"], exceptions=len(holds))
        if expected is not None and receipt != expected:
            if state.get("applied") == expected and expected["operation"] == operation and (
                    snapshot == expected["snapshot"] and state["action"] == "activate"):
                return expected
            raise ChangedReview("The approved upgrade or saved work changed. Validate the package again.")
        if activate:
            if not expected:
                raise ChangedReview("Recovery must verify the approved plan first.")
            pause = path.parent / "recovery" / "update-maintenance.json"
            marker = json.loads(pause.read_text(encoding="utf-8"))
            if (pause.is_symlink() or marker.get("operation") != operation
                    or marker.get("contract") != "nct-update-pause-v1"):
                raise ChangedReview("Missing verified update pause.")
            _append(db, state, active["actor"], operation, "activate",
                    pending=None, active=active, holds=holds, applied=receipt)
            db.execute("UPDATE nct_schema_state SET data_layout_contract=? WHERE singleton=1", (CONTRACT,))
        return receipt
