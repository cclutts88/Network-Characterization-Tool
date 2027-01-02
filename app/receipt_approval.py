"""Installation review. Host authorization is never taken from a browser request."""
from __future__ import annotations

from datetime import datetime
import os
import re
from contextlib import contextmanager

from app import auth, build_info, individual_access, receipt_checkpoint as audit
from app import receipt_protection as policy, retirement_guard as guard
from app.retirement_runtime import runtime_config
from app.scan_work_recovery import storage_maintenance_paused

REVIEW = "receipt-enrollment.json"
CONTRACT = "nct-receipt-enrollment-v1"
# The host attests to the installed helper. NCT never receives Docker access.
HELPER_SHA256 = "88521427d6bd6038d02508229b4a84e7009e9e84a60a36cbd581c0eecc9914d3"
require = audit.require


def _read(path):
    require(path.lstat().st_nlink == 1, "Unexpected history link")
    return guard._read_receipt(path)


def _host(root):
    # Only a host administrator can stage this receipt. No route creates it.
    record = _read(root / REVIEW)
    require(set(record) == {"contract", "review_id", "build_id", "build_commit",
                            "helper_sha256", "checkpoint"}
            and record["contract"] == CONTRACT
            and re.fullmatch(r"[a-f0-9]{32}", record["review_id"])
            and record["helper_sha256"] == HELPER_SHA256
            and record["build_id"] == build_info.BUILD_ID
            and record["build_commit"] == build_info.BUILD_COMMIT
            and re.fullmatch(r"[a-f0-9]{40}", build_info.BUILD_COMMIT),
            "Host review does not cover this build")
    return record


def _approved(root, record):
    path = root / ("receipt-approved-" + record["review_id"] + ".json")
    if not os.path.lexists(path):
        return path, None
    approval = _read(path)

    def username(value):
        return isinstance(value, str) and auth.normalize_username(value) == value

    def text(value):
        return isinstance(value, str) and bool(value.strip())

    require(set(approval) == {"host", "actor", "reason", "time", "assigned"}
            and guard._canonical(approval["host"]) == guard._canonical(record)
            and username(approval["actor"]) and text(approval["time"])
            and datetime.fromisoformat(approval["time"]).tzinfo is not None
            and text(approval["reason"]) and len(approval["reason"]) <= 500
            and isinstance(approval["assigned"], list)
            and all(isinstance(row, dict) and set(row) == {"username", "scope", "scope_id", "actions"}
                    and username(row["username"]) and text(row["scope"]) and text(row["scope_id"])
                    and row["actions"] in (["protect"], ["release"], ["protect", "release"])
                    for row in approval["assigned"]), "Administrator approval is invalid")
    return path, approval


def _verify(root, p, head, events, retired, *, enabled=False):
    require(not {"pending", "preparing"}.intersection(p), "Interrupted decision")
    record = _host(root)
    path, saved = _approved(root, record)
    require(not enabled or saved, "Administrator approval required")
    pin = record["checkpoint"]
    require(isinstance(pin, dict) and type(pin["retirement_revision"]) is int
            and pin["retirement_revision"] >= 0 and type(pin["decisions"]) is int,
            "Invalid checkpoint counters")
    if not saved or not events:
        # Changes between approval and the first hold require a new host review.
        audit.require_match(pin, root, p, head, events)
    else:
        # The current chains were checked against both durable heads under lock.
        # The enrolled heads must still belong to those exact chains.
        count = pin["decisions"]
        require(type(count) is int and 0 <= count <= len(events), "Invalid history length")
        digest = policy._qualification(root, p, head["lineage_id"])
        prefix = guard._head(head["lineage_id"], [x for x in retired if x["revision"] <= pin["retirement_revision"]])
        first = events[0]["previous"]
        prior = guard._digest(events[count - 1]) if count else first
        if not count and pin["decision_head"] == "uninitialized":
            prior = "uninitialized"
        expected = dict(installation_id=p["installation_id"], data_identity=p["data_identity"],
                        lineage_id=head["lineage_id"], fallback_sha256=digest,
                        decisions=count, decision_head=prior, retirement_revision=prefix["revision"],
                        retirement_head=prefix["event_digest"])
        require(guard._canonical(expected) == guard._canonical(pin) and p["fallback_sha256"] == digest,
                "Enrolled history differs")
    return record, path, saved


@contextmanager
def locked(db_path, token, *, admin=False, write=False):
    require(not storage_maintenance_paused(db_path.parent), "Recovery is in progress")
    cfg = runtime_config()
    require(auth.auth_enabled(), "Sign-in required")
    with (audit.locked_history(cfg, db_path, exclusive=write) as (root, lock),
          policy.connect_database(db_path, existing_only=True) as db):
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        who = auth.session_identity(db_path, token, connection=db)
        if not who or (admin and who["role"] != "admin"):
            individual_access.deny()
        version = db.execute("PRAGMA data_version").fetchone()[0]
        before = audit.checked_snapshot(root, db_path, lock)
        p, latest, events = policy.read(root, cfg.data_identity)
        head, retired = audit.retirement_history(db, root, p)
        policy.verify_database(db, p, latest)
        yield db, who, root, p, latest, events, head, retired, before
        db.rollback()
        if not write:
            require(auth.session_identity(db_path, token, connection=db) == who
                    and db.execute("PRAGMA data_version").fetchone()[0] == version,
                    "Sign-in or data changed")
            require(not storage_maintenance_paused(db_path.parent), "Recovery is in progress")


def _eligible(db):
    rows = db.execute("""
        SELECT g.username, g.scope_id, s.label FROM individual_grants g
        JOIN analyst_users a ON a.username=g.username JOIN network_scopes s ON g.scope_id=s.scope_id
        WHERE a.role='individual' AND a.disabled=0 AND s.active=1 ORDER BY g.username,g.scope_id
    """)
    for name, scope, label in rows:
        rights = individual_access.grant(db, name, scope)["rights"]
        if individual_access._valid_rights(rights) and "arkime" in rights:
            actions = [k for k in ("protect", "release") if k + "_receipt" in rights]
            if actions:
                yield dict(username=name, scope=label, scope_id=scope, actions=actions)


def installation(db_path, token, confirmation=None):
    with locked(db_path, token, admin=True, write=confirmation is not None) as state:
        db, who, root, p, latest, events, head, retired, before = state
        record, path, saved = _verify(root, p, head, events, retired)
        impact = list(_eligible(db))
        public = dict(installation=p["installation_id"], build=record["build_id"],
                      fallback=record["checkpoint"]["fallback_sha256"], helper=record["helper_sha256"],
                      decisions=len(events), holds=sum(e["action"] == "protect" for e in latest.values()),
                      retirements=len(retired), assigned=impact, enabled=bool(saved))
        review = guard._digest([token, who, record, public, head, p.get("decision_head")])
        require(audit.snapshot(root, db_path) == before, "Storage changed")
        if confirmation is not None:
            require(not saved and review == confirmation.review and confirmation.reason.strip(),
                    "Review again")
            require(auth.session_identity(db_path, token, connection=db) == who, "Sign in again")
            saved = dict(host=record, actor=who["username"], time=guard._now(),
                         reason=confirmation.reason.strip(), assigned=impact)
            require(not storage_maintenance_paused(db_path.parent), "Recovery is in progress")
            guard._atomic_receipt(path, saved)
            require(_approved(root, record)[1] == saved, "Approval needs verification")
            public["enabled"] = True
        if saved:
            return dict(public, actor=saved["actor"], time=saved["time"])
        return dict(public, review=review)


def _receipt_review(token, who, record, saved, receipt, action, revision, head, p):
    return guard._digest([token, who, record, saved, receipt, action, revision,
                          head, p.get("decision_head")])


def preview(db_path, token, scope, encounter):
    with locked(db_path, token) as state:
        db, who, root, p, latest, events, head, retired, before = state
        individual_access.require(db, who, scope, "arkime")
        if not db.execute("SELECT 1 FROM arkime_imports WHERE import_id=? AND scope_id=?",
                          (encounter, scope)).fetchone():
            individual_access.deny()
        current = latest.get(encounter)
        owner = current["actor"] if current and current["action"] == "protect" else None
        action = "release" if owner else "protect"
        individual_access.require_receipt_permission(db, who, scope, action=action, protected_by=owner)
        record, _, saved = _verify(root, p, head, events, retired, enabled=True)
        receipt = policy._identity(db, encounter)
        require(not any(x["source_family"] == policy.FAMILY and x["encounter_id"] == encounter
                        for x in retired), "Receipt retired")
        revision = current["revision"] if current else 0
        review = _receipt_review(token, who, record, saved, receipt, action, revision, head, p)
        require(audit.snapshot(root, db_path) == before, "Storage changed")
        return dict(action=action, revision=revision, review=review)


def authorize(root, p, head, events, retired, token, who, receipt, action, revision, review):
    record, _, saved = _verify(root, p, head, events, retired, enabled=True)
    require(_receipt_review(token, who, record, saved, receipt, action, revision, head, p) == review,
            "Review the receipt again")
    return record["checkpoint"]["fallback_sha256"]
