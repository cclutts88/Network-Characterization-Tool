"""Device-only destination restrictions layered on the reviewed mission scope."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.collection_safety_setup import (
    CollectionSafetySetupIncomplete,
    require_collection_safety_ready_on_connection,
)
from app.database import connect_database


class BoundaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scope_id: str = Field(min_length=1, max_length=200)
    revision: int = Field(ge=0)
    entries: list[str] = Field(max_length=128)
    enabled: bool


class BoundaryCommit(BoundaryRequest):
    scope_version: int = Field(ge=1)
    no_strike_revision: int = Field(ge=0)


def current(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='app_settings'").fetchone():
        return None
    row = db.execute(
        "SELECT value_json FROM app_settings WHERE key GLOB 'device_boundary:*' ORDER BY key DESC LIMIT 1"
    ).fetchone()
    return json.loads(row[0]) if row else None


def read_boundary(path):
    with connect_database(path, read_only=True) as db:
        return current(db)


def proposed_boundary(db, change):
    """Normalize the same scope, destinations and revision for preview and save."""
    try:
        entries = sorted({str(ipaddress.IPv4Network(value.strip())) for value in change.entries})
    except ValueError as exc:
        raise HTTPException(422, "Use one exact IPv4 address or aligned IPv4 subnet per line.") from exc
    if any(v.endswith("/0") for v in entries) or (entries and not change.enabled):
        raise HTTPException(422, "Choose explicit device networks. Clear entries before disabling.")
    setup = require_collection_safety_ready_on_connection(db, expected_scope_id=change.scope_id)
    if isinstance(change, BoundaryCommit) and (
        change.scope_version != setup["scope"]["version"]
        or change.no_strike_revision != setup["no_strike"]["revision"]
    ):
        raise HTTPException(409, "Scope or Global No-Strike changed. Preview the boundary again.")
    previous = current(db)
    if (previous or {}).get("revision", 0) != change.revision:
        raise HTTPException(409, "Device boundary changed. Refresh before saving.")
    return dict(scope_id=change.scope_id, scope_label=setup["scope"]["label"],
                entries=entries, enabled=change.enabled, revision=change.revision+1)


def save_boundary(path, change, actor):
    with connect_database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        record = proposed_boundary(db, change)
        now = datetime.now(timezone.utc).isoformat()
        record.update(actor=actor, updated_at=now)
        db.execute(
            "INSERT INTO app_settings(key,value_json,updated_by,updated_at) VALUES(?,?,?,?)",
            (f"device_boundary:{record['revision']:020d}", json.dumps(record), actor, now),
        )
        return record


def enforce(boundary, scope, addresses, *, vault=False):
    if not boundary or not boundary["enabled"]:
        if vault:
            raise CollectionSafetySetupIncomplete("Enable a device boundary before using the vault.")
        return
    networks = [ipaddress.IPv4Network(s) for s in boundary["entries"]]
    if boundary["scope_id"] != scope or not addresses or any(
        not any(ipaddress.ip_address(address) in network for network in networks) for address in addresses
    ):
        raise CollectionSafetySetupIncomplete("Outside the approved device boundary. Check Device Configuration.")
