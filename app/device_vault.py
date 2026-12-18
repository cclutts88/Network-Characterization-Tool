"""Administrator-only storage for client-encrypted, single-profile envelopes.

The server keeps the ciphertext in a private database, separate from analysis
and evidence. A release requires the owner's existing interactive prompt.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import sqlite3
from contextlib import contextmanager, closing
from datetime import datetime, timezone
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.collection_safety_setup import require_collection_safety_ready_on_connection
from app.database import connect_database
from app.device_boundary import current, enforce
from app.device_collection_profiles import _select_sql, _snapshot


class VaultChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["save", "remove", "release", "use"]
    profile_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,80}$")
    version: int = Field(ge=1)
    revision: int = Field(ge=0)
    binding: str = Field(pattern=r"^[a-f0-9]{64}$")
    envelope: str | None = Field(default=None, max_length=5600)
    session_id: str | None = Field(default=None, max_length=100)


@contextmanager
def _store(path, *, create):
    folder = path.parent / ".nct-device-vault"
    file = folder / "vault.sqlite3"
    if not create and not file.exists():
        yield None
        return
    folder.mkdir(mode=0o700, exist_ok=True)
    if folder.is_symlink() or file.is_symlink() or not folder.is_dir():
        raise HTTPException(503, "Vault storage unavailable.")
    if not file.exists():
        if not create:
            raise HTTPException(503, "Vault storage unavailable.")
        os.close(os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    if os.name == "posix" and (folder.stat().st_mode & 0o077 or file.stat().st_mode & 0o077):
        raise HTTPException(503, "Vault storage permissions need administrator review.")
    with closing(sqlite3.connect(file, timeout=5)) as vault, vault:
        vault.row_factory = sqlite3.Row
        if create:
            vault.execute("PRAGMA secure_delete=ON")
            vault.execute("BEGIN IMMEDIATE")
            vault.execute("""CREATE TABLE IF NOT EXISTS entries (
                id TEXT PRIMARY KEY, version INTEGER NOT NULL, binding TEXT NOT NULL,
                revision INTEGER NOT NULL, envelope TEXT)""")
            vault.execute("""CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY, id TEXT, version INTEGER, revision INTEGER,
                actor TEXT, action TEXT, recorded_at TEXT)""")
        yield vault


def _target(db, profile, boundary):
    settings = profile["settings"]
    scope = settings.get("preferred_scope_id")
    setup = require_collection_safety_ready_on_connection(db, expected_scope_id=scope)
    try:
        ip = ipaddress.IPv4Address(settings.get("device_address") or "")
    except ValueError as exc:
        raise HTTPException(409, "A vault entry requires one fixed IPv4 address.") from exc
    enforce(boundary, scope, [ip], vault=True)
    if any(ip in ipaddress.ip_network(cidr, strict=False) for cidr in setup["no_strike"]["entries"]):
        raise HTTPException(409, "Address excluded by Global No-Strike.")
    binding = [profile["profile_id"], profile["version"], scope, setup["scope"]["version"],
               str(ip), settings["ssh_port"], settings["username"], settings["vendor"]]
    return hashlib.sha256(json.dumps(binding).encode()).hexdigest()


def inventory(path):
    from app.collection_safety_setup import CollectionSafetySetupIncomplete, collection_safety_status_on_connection
    with connect_database(path, read_only=True) as db, _store(path, create=False) as vault:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        setup = collection_safety_status_on_connection(db)
        boundary = current(db)
        entries = {r["id"]: r for r in vault.execute(
            "SELECT id,revision,version,binding,envelope IS NOT NULL AS saved FROM entries"
        )} if vault else {}
        rows = []
        for row in db.execute(_select_sql("v.version = r.active_version") + " ORDER BY r.active_name"):
            profile = _snapshot(row)
            pid = profile["profile_id"]
            item = entries.get(pid, {})
            saved = bool(item and item["saved"])
            if not profile["active"] and not saved:
                continue
            binding, reason = None, "Archived profile"
            if profile["active"]:
                try:
                    binding = _target(db, profile, boundary)
                    reason = ""
                except (CollectionSafetySetupIncomplete, HTTPException) as exc:
                    reason = str(getattr(exc, "detail", exc))
            settings = profile["settings"]
            rows.append(dict(profile_id=pid, name=profile["name"], version=profile["version"],
                             address=settings["device_address"], username=settings["username"],
                             port=settings["ssh_port"], vendor=settings["vendor"],
                             scope=setup["scope"]["label"] if binding else settings.get("preferred_scope_label"),
                             binding=binding, reason=reason,
                             revision=item["revision"] if item else 0, saved=saved,
                             stale=saved and item["binding"] != binding))
        audit = [dict(r) for r in vault.execute("SELECT * FROM events ORDER BY seq DESC LIMIT 50")] if vault else []
        return {"scope": setup.get("scope") if setup["ready"] else None, "boundary": boundary,
                "profiles": rows, "events": audit}


def change(path, request, actor, plan=None):
    with connect_database(path) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(_select_sql("v.version = r.active_version")+" WHERE r.profile_id=?",
                         (request.profile_id,)).fetchone()
        profile = _snapshot(row)
        if not profile or request.version != profile["version"]:
            raise HTTPException(409, "Refresh the collection profile before continuing.")
        if request.action != "remove":
            if not profile["active"] or _target(db, profile, current(db)) != request.binding:
                raise HTTPException(409, "Profile or scope changed. Refresh and review.")
        if request.action in {"release", "use"}:
            settings = profile["settings"]
            if (not plan or plan.collection_profile_id != request.profile_id
                    or plan.collection_profile_version != request.version or any(
                        getattr(plan, k) != settings[k] for k in (
                            "device_address", "preferred_scope_id", "ssh_port", "username", "vendor"))):
                raise HTTPException(409, "The waiting prompt does not match this entry.")
        if request.action == "save":
            try:
                data = base64.b64decode(request.envelope or "", validate=True)
                if not 45 <= len(data) <= 4140:
                    raise ValueError
            except ValueError as exc:
                raise HTTPException(422, "Invalid sealed entry.") from exc
        elif request.envelope is not None:
            raise HTTPException(422, "Unexpected entry.")
        with _store(path, create=request.action=="save") as vault:
            if vault is None:
                raise HTTPException(409, "Vault is empty.")
            record = vault.execute("SELECT * FROM entries WHERE id=?", (request.profile_id,)).fetchone()
            revision = record["revision"] if record else 0
            if revision != request.revision:
                raise HTTPException(409, "Entry changed. Refresh before continuing.")
            result = {}
            if request.action != "save" and (not record or not record["envelope"]):
                raise HTTPException(409, "No active entry.")
            if request.action in {"release", "use"}:
                if record["binding"] != request.binding:
                    raise HTTPException(409, "Entry needs replacement.")
                if request.action == "release":
                    result["envelope"] = record["envelope"]
            else:
                revision += 1
                vault.execute("PRAGMA secure_delete=ON")
                vault.execute("INSERT OR REPLACE INTO entries VALUES(?,?,?,?,?)",
                              (request.profile_id, request.version, request.binding, revision, request.envelope))
            action = "replace" if request.action == "save" and record and record["envelope"] else request.action
            vault.execute("INSERT INTO events(id,version,revision,actor,action,recorded_at) VALUES(?,?,?,?,?,?)",
                          (request.profile_id,request.version,revision,actor,action,datetime.now(timezone.utc).isoformat()))
            return result
