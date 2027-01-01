"""Receipt decisions live in the independent host guard, never inside a data backup.

Only the offline qualification path calls decide. No HTTP mutation is exposed.
The host installs the independently checked fallback proof and artifact.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import os
import re
import sqlite3
import stat

from app import retirement_guard as guard
from app.database import connect_database


CONTRACT = "nct-receipt-protection-v1"
DIRECTORY = "receipt-history"
PROOF = "receipt-fallback.json"
ARTIFACT = "receipt-fallback.tar"
FAMILY = "arkime_sessions_import"
Error = guard.RetirementGuardError


def _ensure(condition, message="Receipt protection history is inconsistent"):
    if not condition:
        raise Error(message)


def _qualification(root, provisioning, lineage):
    """Read the administrator-owned rehearsal result and recheck the offline bytes."""
    proof = guard._read_receipt(root / PROOF)
    with os.fdopen(os.open(root / ARTIFACT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        info = os.fstat(src.fileno())
        _ensure(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077 and info.st_nlink == 1 and info.st_size > 0)
        digest = hashlib.file_digest(src, "sha256").hexdigest()
        def fingerprint(s):
            return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        _ensure(fingerprint(info) == fingerprint(os.fstat(src.fileno()))
                == fingerprint((root / ARTIFACT).lstat()), "Fallback changed during verification")
        _ensure(guard._read_receipt(root / PROOF) == proof)
    _ensure(proof == {
        "contract": CONTRACT, "installation_id": provisioning["installation_id"],
        "data_identity": provisioning["data_identity"], "lineage_id": lineage,
        "artifact_sha256": digest, "checks": ["hold", "release", "restore", "conflict", "rollback"],
    }, "A verified protection-aware fallback is required")
    return digest


def _event_path(folder, revision):
    return folder / f"{revision:016d}.json"


def _check_event(event, revision, previous, lineage, prior):
    from app.auth import normalize_username
    _ensure(set(event) == {"revision", "previous", "lineage_id", "receipt", "action",
                           "actor", "reason", "time"})
    _ensure(type(event["revision"]) is int and event["revision"] == revision
            and event["previous"] == previous and event["lineage_id"] == lineage)
    receipt = event["receipt"]
    _ensure(isinstance(receipt, dict) and set(receipt) == {
        "import_id", "observation_id", "scope_id", "sha256", "imported_at"
    } and all(isinstance(v, str) and v.strip() for v in receipt.values())
        and re.fullmatch("[a-f0-9]{64}", receipt["sha256"]))
    last = prior.get(receipt["import_id"])
    _ensure(not last or last["receipt"] == receipt)
    _ensure(event["action"] == ("release" if last and last["action"] == "protect" else "protect"))
    _ensure(isinstance(event["reason"], str) and event["reason"].strip()
            and len(event["reason"]) <= 500 and isinstance(event["actor"], str))
    try:
        _ensure(normalize_username(event["actor"]) == event["actor"]
                and datetime.fromisoformat(event["time"]).tzinfo is not None)
    except (ValueError, TypeError) as exc:
        raise Error("Receipt protection decision is invalid") from exc
    prior[receipt["import_id"]] = event


def _read(root, identity, *, finish=False, inspect_pending=False):
    """Caller holds the host lock. Only reconcile a durable, exact pending decision."""
    p = guard._read_receipt(root / guard.PROVISIONING_FILE)
    folder = root / DIRECTORY
    if p.get("contract") != CONTRACT:
        _ensure(not os.path.lexists(folder), "Protection history cannot be downgraded")
        return guard._provisioning(root, identity), {}, []
    _ensure(p.get("data_identity") == identity and p.get("admission") == "host-provisioned-fresh-or-pre-retirement")
    binding = guard._read_binding(root, p)
    water = guard._read_high_water(root, p)
    _ensure(binding and water and binding["lineage_id"] == water["lineage_id"] == p.get("lineage_id"))
    anchor = {key:p[key] for key in ("contract", "installation_id", "data_identity",
                                    "lineage_id", "fallback_sha256")}
    if "preparing" in p:
        _ensure((finish or inspect_pending) and p["preparing"] is True and p.get("decisions") == 0
                and "pending" not in p and p.get("decision_head") == guard._digest(anchor),
                "First protection setup needs reconciliation")
        if os.path.lexists(folder):
            guard._secure_directory(folder)
            _ensure(not (set(folder.glob("*.json")) - {folder / "minimum.json"}))
            if os.path.lexists(folder / "minimum.json"):
                _ensure(guard._read_receipt(folder / "minimum.json") == anchor)
        if not finish:
            return p, {}, []
        folder.mkdir(mode=0o700, exist_ok=True)
        guard._secure_directory(folder)
        if not os.path.lexists(folder / "minimum.json"):
            guard._atomic_receipt(folder / "minimum.json", anchor)
        _ensure(anchor == guard._read_receipt(folder / "minimum.json"))
        p.pop("preparing")
        guard._atomic_receipt(root / guard.PROVISIONING_FILE, p)
    guard._secure_directory(folder)
    _ensure(anchor == guard._read_receipt(folder / "minimum.json"))
    files = set(folder.glob("*.json")) - {folder / "minimum.json"}
    count = p.get("decisions")
    pending = p.get("pending")
    _ensure(type(count) is int and 0 <= count <= len(files) <= count + int(pending is not None))
    latest, events, previous = {}, [], guard._digest(anchor)
    for index in range(1, count+1):
        path = _event_path(folder, index)
        _ensure(path in files)
        event = guard._read_receipt(path)
        _check_event(event, index, previous, p["lineage_id"], latest)
        events.append(event)
        previous = guard._digest(event)
    _ensure(previous == p.get("decision_head"))
    if pending is not None:
        _ensure(finish or inspect_pending, "An interrupted receipt decision needs reconciliation")
        _check_event(pending, count+1, previous, p["lineage_id"], latest)
        path = _event_path(folder, count+1)
        if len(files) > count or os.path.lexists(path):
            _ensure(guard._read_receipt(path) == pending)
        elif finish:
            guard._atomic_receipt(path, pending)
        if not finish:
            return p, latest, events + [pending]
        p.pop("pending")
        p.update(decisions=count+1, decision_head=guard._digest(pending))
        guard._atomic_receipt(root / guard.PROVISIONING_FILE, p)
        events.append(pending)
    return p, latest, events


def read(root, identity, *, finish=False, inspect_pending=False):
    try:
        return _read(root, identity, finish=finish, inspect_pending=inspect_pending)
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        raise Error("Cannot verify receipt protection history") from exc


def _identity(db, encounter):
    from app.arkime_evidence import ARKIME_SOURCE_KIND
    row = db.execute("""
        SELECT a.import_id,a.observation_id,a.scope_id,r.sha256,a.imported_at
        FROM arkime_imports a
        JOIN artifact_observations o ON o.observation_id=a.observation_id
        JOIN artifact_registry r ON r.sha256=o.sha256
        WHERE a.import_id=? AND o.source_ref=a.import_id AND o.source_kind=?
    """, (encounter, ARKIME_SOURCE_KIND)).fetchone()
    _ensure(row, "Original Arkime receipt is unavailable")
    return dict(zip(("import_id","observation_id","scope_id","sha256","imported_at"), row))


def verify_database(db, p, latest):
    if p["contract"] != CONTRACT:
        return
    row = db.execute("SELECT lineage_id FROM evidence_retirement_lineage WHERE singleton=1").fetchone()
    _ensure(row and row[0] == p["lineage_id"], "Protection belongs to a different database")
    for encounter, last in latest.items():
        if db.execute("SELECT 1 FROM arkime_imports WHERE import_id=?", (encounter,)).fetchone():
            _ensure(_identity(db, encounter) == last["receipt"], "Protected receipt identity changed")
        if last["action"] == "protect":
            _ensure(not db.execute("SELECT 1 FROM evidence_retirement_events WHERE source_family=? AND encounter_id=?",
                                   (FAMILY, encounter)).fetchone(), "Protected receipt conflicts with retirement")


def _check_disabled(cfg):
    from pathlib import Path
    for root in {cfg.guard_dir, Path("/run/nct-retirement-guard")} - {None}:
        _ensure(not os.path.lexists(root / DIRECTORY), "Receipt protection must remain enabled")
        if os.path.lexists(root / guard.PROVISIONING_FILE):
            _ensure(guard._read_receipt(root / guard.PROVISIONING_FILE)["contract"] != CONTRACT,
                    "Receipt protection must remain enabled")


def startup(db_path, data):
    from app.retirement_runtime import runtime_config
    cfg = runtime_config()
    if cfg.mode == "disabled":
        _check_disabled(cfg)
        return
    _, root = guard._separate_paths(data, cfg.guard_dir)
    guard._secure_directory(root)
    with guard._guard_lock(root):
        p, latest, _ = read(root, cfg.data_identity, inspect_pending=True)
        if p["contract"] == CONTRACT:
            _ensure(not os.path.lexists(root / guard.HOLD_FILE), "Recovery is incomplete")
            with connect_database(db_path, read_only=True) as db:
                verify_database(db, p, latest)
            if "pending" in p or "preparing" in p:
                read(root, cfg.data_identity, finish=True)


def retirement_revision(db, encounter):
    from app.retirement_runtime import runtime_config
    from app.evidence_retirement import EvidenceRetirementBlocked
    try:
        cfg = runtime_config()
        if cfg.mode == "disabled":
            _check_disabled(cfg)
            return None
        root = cfg.guard_dir
        guard._secure_directory(root)
        # The SQLite write transaction serializes decisions against retirement.
        # Do not take the file lock here (restore takes it before SQLite).
        p, latest, _ = read(root, cfg.data_identity)
        if p["contract"] != CONTRACT:
            return None
        _ensure(not os.path.lexists(root / guard.HOLD_FILE), "Recovery is incomplete")
        verify_database(db, p, latest)
        event = latest.get(encounter)
        if event:
            _ensure(event["action"] != "protect", "This receipt is protected. Release protection before retirement.")
            return event["revision"]
    except (Error, sqlite3.Error) as exc:
        raise EvidenceRetirementBlocked(str(exc)) from exc
    return None


def decide(db_path, session, receipt, *, action, reason, expected_revision):
    """Internal service. Caller supplies a previously reviewed immutable receipt identity."""
    from app import auth, individual_access
    from app.retirement_runtime import runtime_config
    cfg = runtime_config()
    _ensure(cfg.mode == "required" and auth.auth_enabled(), "Authenticated protected storage required")
    _ensure(isinstance(reason, str) and 0 < len(reason.strip()) <= 500, "Enter a reason")
    _ensure(type(expected_revision) is int and expected_revision >= 0)
    _, root = guard._separate_paths(db_path.parent, cfg.guard_dir)
    guard._secure_directory(root)
    with guard._guard_lock(root), connect_database(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        p, latest, _ = read(root, cfg.data_identity)
        _ensure(not os.path.lexists(root / guard.HOLD_FILE), "Recovery is incomplete")
        lineage, retired = guard._event_receipts(db)
        water = guard._read_high_water(root, p)
        binding = guard._read_binding(root, p)
        _ensure(binding and binding["lineage_id"] == lineage and water
                and all(water[k] == v for k,v in guard._head(lineage, retired).items()))
        guard._validate_mirrored_events(root, retired, len(retired))
        verify_database(db, p, latest)
        encounter = receipt["import_id"]
        actual = _identity(db, encounter)
        _ensure(receipt == actual, "Receipt changed. Review again.")
        _ensure(not any(r["source_family"] == FAMILY and r["encounter_id"] == encounter for r in retired),
                "The receipt is already retired")
        last = latest.get(encounter)
        _ensure(expected_revision == (last["revision"] if last else 0), "Review the current protection again")
        owner = last["actor"] if last and last["action"] == "protect" else None
        _ensure(action == ("release" if owner else "protect"), "The protection state changed")
        if p["contract"] != CONTRACT or not p["decisions"]:
            fallback = _qualification(root, p, lineage)
            _ensure(p.get("fallback_sha256", fallback) == fallback)
        who = auth.session_identity(db_path, session, connection=db)
        _ensure(who, "A current sign-in is required")
        individual_access.require_receipt_permission(db, who, actual["scope_id"], action=action, protected_by=owner)
        if p["contract"] != CONTRACT:
            anchor = dict(contract=CONTRACT, installation_id=p["installation_id"],
                          data_identity=cfg.data_identity, lineage_id=lineage, fallback_sha256=fallback)
            p.update(anchor, decisions=0, decision_head=guard._digest(anchor), preparing=True)
            guard._atomic_receipt(root / guard.PROVISIONING_FILE, p)
            p, latest, _ = read(root, cfg.data_identity, finish=True)
        event = dict(revision=p["decisions"]+1, previous=p["decision_head"], lineage_id=lineage,
                     receipt=actual, action=action, actor=who["username"], reason=reason.strip(), time=guard._now())
        _check_event(event, event["revision"], p["decision_head"], lineage, latest)
        guard._atomic_receipt(root / guard.PROVISIONING_FILE, dict(p, pending=event))
        return read(root, cfg.data_identity, finish=True)[2][-1]
