"""Compare stored scan destinations with an unsaved proposal. Never admit work."""
from contextlib import closing
from ipaddress import IPv4Network, collapse_addresses
import json
import sqlite3
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.collection_safety_setup import REVIEW_KEY_PREFIX
from app.database import connect_database
from app.saved_network_scope_associations import (
    current_scope_association_in_transaction,
)
from app.saved_networks import get_saved_network_on_connection
from app.scheduled_work import (
    OCCURRENCE_OPEN_STATES, canonical_json, content_digest, definition_identity,
)


class ProposedScope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scope_id: str = Field(min_length=1, max_length=128)
    version: int = Field(ge=1)
    ranges: str = Field(min_length=1, max_length=8192)


class ScanLimitProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scopes: list[ProposedScope] = Field(min_length=1, max_length=100)


def _networks(items):
    if not isinstance(items, list) or not items:
        raise ValueError
    networks = []
    for item in items:
        if not isinstance(item, str) or not item or (
            "/" in item and not item.partition("/")[2].isdecimal()
        ):
            raise ValueError
        networks.append(IPv4Network(item, strict=True))
    return list(collapse_addresses(networks))


def _limits(proposal, scopes):
    limits = {}
    for entry in proposal.scopes:
        if entry.scope_id in limits:
            raise ValueError("Combine the ranges for each scope in one box.")
        if scopes.get(entry.scope_id, (None, None))[1] != entry.version:
            raise ValueError("A scope changed or is inactive. Reload Mission Environment.")
        try:
            limits[entry.scope_id] = _networks(
                [s.strip() for s in entry.ranges.splitlines() if s.strip()]
            )
        except ValueError:
            raise ValueError(
                "Enter one IPv4 address or exact network per line, such as 192.0.2.0/24."
            ) from None
    return limits


def _scope(record):
    context = record["network_scope_context"]
    version = context["scope_version"]
    if type(version) is not int or not isinstance(context["scope_id"], str):
        raise ValueError
    return context["scope_id"], version


def _within(targets, limits):
    return all(any(net.subnet_of(boundary) for boundary in limits) for net in targets)


def _remaining(db, row, frozen):
    definition = frozen["definition"]
    if (content_digest(frozen) != row["frozen_digest"]
            or frozen["schedule_id"] != row["schedule_id"]
            or frozen["definition_version"] != row["definition_version"]
            or content_digest(definition) != row["definition_digest"]
            or frozen["definition_digest"] != row["definition_digest"]
            or _scope(definition) != _scope(frozen)
            or definition["targets"] != frozen["resolved_targets"]):
        raise ValueError
    original = _networks(frozen["resolved_targets"])
    chunks = frozen["ordered_chunks"]
    remaining = []
    rows = db.execute(
        """SELECT chunk_number, targets_json, targets_digest, target_count, state
           FROM scan_schedule_chunks WHERE occurrence_id=? ORDER BY chunk_number""",
        (row["id"],),
    ).fetchall()
    if not rows or len(rows) != len(chunks):
        raise ValueError
    for number, chunk in enumerate(rows, 1):
        targets = json.loads(chunk["targets_json"])
        if (number != chunk["chunk_number"] or targets != chunks[number - 1]
                or len(targets) != chunk["target_count"]
                or content_digest(targets) != chunk["targets_digest"]
                or not _within(_networks(targets), original)):
            raise ValueError
        if chunk["state"] not in ("complete", "cancelled"):
            remaining.extend(targets)
    return _networks(remaining)


def _work(db):
    yield from db.execute(
        """SELECT 'Schedule' kind, s.schedule_id id, 'Unknown' status,
                  s.definition_json payload, c.scope_id, c.scope_version
           FROM scan_schedules s LEFT JOIN scan_schedule_scope_contexts c USING(schedule_id)
           ORDER BY s.schedule_id"""
    )
    yield from db.execute(
        """SELECT 'Prepared run' kind, occurrence_id id, state status, frozen_json payload,
                  schedule_id, frozen_digest, definition_version, definition_digest
           FROM scan_schedule_occurrences WHERE state IN (?,?,?,?) ORDER BY occurrence_id""",
        OCCURRENCE_OPEN_STATES,
    )
    yield from db.execute(
        """SELECT 'Scan' kind, r.run_id id, r.status, r.manifest_json payload,
                  c.scope_id, c.scope_version
           FROM scan_runs r LEFT JOIN scan_run_scope_contexts c USING(run_id)
           WHERE r.status IN ('queued','dispatching','running','awaiting_fallback_approval') ORDER BY r.run_id"""
    )


def _saved_definition(db, key, version, digest, contract):
    saved = db.execute(
        """SELECT definition_digest, contract_json FROM scan_schedule_definitions
           WHERE schedule_id=? AND definition_version=?""", (key, version),
    ).fetchone()
    return saved is not None and tuple(saved) == (digest, canonical_json(contract))


def _selection_matches(db, record, is_scan):
    """Check the complete retained selection without expanding a scheduled chunk."""
    keys = ("saved_network_ids", "saved_networks", "manual_targets", "reviewed_scope_associations")
    if not all(isinstance(record[key], list) for key in keys):
        return False
    if record["saved_network_ids"] != [s["saved_network_id"] for s in record["saved_networks"]]:
        return False
    chosen = record["manual_targets"] + [s["cidr"] for s in record["saved_networks"]]
    targets = _networks(record["targets"])
    if not is_scan:
        # Older, digest-checked schedules can store targets without a manual list.
        return not chosen or targets == _networks(chosen)
    if record["target_selection"] != {k: record[k] for k in ("saved_networks", "manual_targets")}:
        return False
    if record["scheduled"] is False and not record.get("schedule_id"):
        return bool(chosen) and targets == _networks(chosen)
    if record["scheduled"] is not True or not record["schedule_id"]:
        return False
    chunk = db.execute(
        """SELECT c.targets_json, c.targets_digest, o.frozen_json, o.frozen_digest
           FROM scan_schedule_chunks c JOIN scan_schedule_occurrences o USING(occurrence_id)
           WHERE c.scan_run_id=? AND o.schedule_id=? AND c.occurrence_id=? AND c.chunk_number=?""",
        (record["run_id"], record["schedule_id"], record["schedule_batch_id"], record["chunk_number"]),
    ).fetchone()
    if not chunk:
        return False
    original = json.loads(chunk["frozen_json"])
    portion = json.loads(chunk["targets_json"])
    definition = original["definition"]
    return (content_digest(original) == chunk["frozen_digest"]
            and content_digest(portion) == chunk["targets_digest"]
            and portion == original["ordered_chunks"][record["chunk_number"] - 1]
            and targets == _networks(portion)
            and _scope(record) == _scope(definition)
            and all(record[key] == definition[key] for key in keys)
            and _within(targets, _networks(definition["targets"])))


def _current_networks(db, record):
    scope_id, _ = _scope(record)
    reviews = []
    for item in record["saved_networks"]:
        key = item["saved_network_id"]
        current = get_saved_network_on_connection(db, key)
        if not current or not current["active"] or current["cidr"] != item["cidr"]:
            return False
        # Check each association even when the selection also has manual targets.
        link = current_scope_association_in_transaction(db, key)
        if link:
            if link["scope_id"] not in (None, scope_id):
                return False
            reviews.append((link["association_id"], link["revision"]))
    submitted = record["reviewed_scope_associations"]
    if any(type(r["revision"]) is not int for r in submitted):
        return False
    return sorted(reviews) == sorted((r["association_id"], r["revision"]) for r in submitted)


def _compare(db, row, scopes, limits):
    result = {"kind": row["kind"], "id": row["id"], "state": row["status"],
              "scope": "Unverified", "outcome": "Needs review",
              "reason": "Missing or inconsistent saved details"}
    try:
        record = json.loads(row["payload"])
        if row["kind"] == "Schedule":
            status = record.get("batch_status")
            enabled = record["enabled"]
            # Recovery writes integer zero when it stops an interrupted schedule.
            recovered = type(enabled) is int and enabled == 0 and status == "needs_attention"
            if record["schedule_id"] != row["id"] or not (type(enabled) is bool or recovered):
                return result
            result["state"] = "Enabled" if enabled else "Paused"
            if status in ("paused_after_current_chunk", "needs_attention", "recovery_review_required",
                          "failed_to_dispatch", "blocked_network_scope", "blocked_mission_environment"):
                result["state"] += " · " + status.replace("_", " ")
            version, digest, contract = definition_identity(record)
            if (digest != record["definition_digest"]
                    or not _saved_definition(db, row["id"], version, digest, contract)):
                return result
        elif row["kind"] == "Scan":
            if (record["run_id"] != row["id"] or record["status"] != row["status"]
                    or record["coverage"]["targets"] != record["targets"]):
                return result
        key, version = _scope(record)
        review = record["collection_safety_setup"]
        if (review["scope_id"] != key or type(review["scope_version"]) is not int
                or review["scope_version"] != version):
            return result
        revision = review["revision"]
        if type(revision) is not int or revision < 1:
            return result
        saved = db.execute("SELECT value_json FROM app_settings WHERE key=?",
                           (f"{REVIEW_KEY_PREFIX}{revision:012d}",)).fetchone()
        if not saved or canonical_json(json.loads(saved[0])) != canonical_json(review):
            result["reason"] = "Original collection review missing or inconsistent"
            return result
        if row["kind"] == "Prepared run":
            if not _saved_definition(db, row["schedule_id"], row["definition_version"],
                                     row["definition_digest"], record["definition"]):
                return result
            targets = _remaining(db, row, record)
            record = record["definition"]
        else:
            if (row["scope_id"], row["scope_version"]) != (key, version):
                return result
            targets = _networks(record["targets"])
        name = record.get("name") or record.get("display_name")
        if isinstance(name, str):
            result["name"] = name[:160]
        if key not in scopes or scopes[key][1] != version:
            result["reason"] = "Scope changed or inactive"
            return result
        result["scope"] = scopes[key][0]
        if not _selection_matches(db, record, row["kind"] == "Scan"):
            return result
        if not _current_networks(db, record):
            result["reason"] = "Saved Network or its scope changed"
        elif key not in limits:
            result["reason"] = "No proposal for this scope"
        elif _within(targets, limits[key]):
            result.update(outcome="Inside proposed limits", reason="Address match only. Existing holds still apply")
        else:
            result.update(outcome="Outside proposed limits", reason="Review before resuming")
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError, sqlite3.ProgrammingError):
        # A damaged record must remain visible without exposing its payload.
        pass
    return result


def preview_limits(db_path: Path, proposal: ScanLimitProposal) -> list[dict]:
    with closing(connect_database(db_path, read_only=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        scopes = {key: (label, version) for key, label, version in db.execute(
            "SELECT scope_id, label, version FROM network_scopes WHERE active=1"
        )}
        limits = _limits(proposal, scopes)
        return [_compare(db, row, scopes, limits) for row in _work(db)]
