"""Append-only, scope-bound human decisions about configured transit links."""

from contextlib import contextmanager
import hashlib
import json
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.auth import auth_enabled, session_identity
from app.database import connect_database
from app.evidence_maintenance import evidence_mutation


_PREFIX = "map_link_review:"
SIDES = ("source", "target")


class LinkReview(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)

    link_key: str = Field(pattern="^[a-f0-9]{64}$")
    fingerprint: str = Field(pattern="^[a-f0-9]{64}$")
    revision: int = Field(ge=0)
    decision: Literal["confirmed", "disputed", "revoked"]
    medium: Literal["physical", "virtual"] | None = None
    basis: str = Field(min_length=1, max_length=180)
    notes: str = Field(default="", max_length=1000)
    preview: bool = False

    @model_validator(mode="after")
    def validate_medium(self):
        if (self.decision == "confirmed") != bool(self.medium):
            raise ValueError("Select physical or virtual only when confirming a connection.")
        return self


def _digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _targets(graph):
    """Bind to both ends from the server. Drawing IDs and line direction can change."""
    nodes = {n["id"]: n for n in graph["nodes"]}
    neighbors = {}
    for e in graph["edges"]:
        if e["relation"] == "topology_neighbor":
            neighbors.setdefault(e["source"], []).append(e)
    result = {}
    for edge in graph["edges"]:
        if edge["relation"] != "transit_segment":
            continue
        ends = []
        for side in SIDES:
            device = nodes.get(edge[side])
            port = nodes.get(edge.get(side + "_interface_id"))
            if not device or not port or port.get("device_id") != device["id"]:
                break
            scope = device.get("scope_id")
            if not scope or port.get("scope_id") != scope or port.get("collection_scope_id") != scope:
                break
            ends.append(dict(scope=scope, device=device["id"], port=port["id"],
                             interface=port["interface"], address=edge[side + "_interface_address"],
                             mac=port.get("mac")))
        if len(ends) != 2 or ends[0]["scope"] != ends[1]["scope"]:
            continue
        ends.sort(key=lambda end: end["device"])
        # Include conflicting local-port neighbor reports. A matching LLDP report
        # can corroborate an existing decision without forcing a new review.
        conflicts = set()
        for local, remote in (ends, ends[::-1]):
            for report in neighbors.get(local["port"], []) + neighbors.get(local["device"], []):
                for obs in report.get("connection_observations", []):
                    if obs.get("source_interface") != local["interface"]:
                        continue
                    other = obs.get("target_interface")
                    if report["target"] != remote["device"] or (other and other != remote["interface"]):
                        conflicts.add((local["port"], report["target"], other or ""))
        key = _digest([scope, edge["network"]])
        identity = dict(scope_id=scope, network=edge["network"], ends=ends, conflicts=sorted(conflicts))
        # A second candidate for this segment makes either match unsafe.
        result[key] = None if key in result else (edge, identity)
    return {k: v for k, v in result.items() if v}


def _history(db, key, prefix=_PREFIX):
    return [json.loads(r[0]) for r in db.execute(
        "SELECT value_json FROM app_settings WHERE key GLOB ? ORDER BY key DESC LIMIT 50",
        (prefix + key + ":*",),
    )]


def _summary(key, identity, last):
    info = dict(link_key=key, fingerprint=_digest(identity), revision=0, state="inferred",
                neighbor_conflict=bool(identity["conflicts"]), medium=None)
    if last:
        info["revision"] = last["revision"]
        if last["decision"] != "revoked":
            if info["fingerprint"] != last["fingerprint"]:
                info["state"] = "needs_review"
            else:
                info.update(state=last["decision"], medium=last["medium"])
    return info


def annotate_reviews(db_path, graph):
    """Overlay only public status on the private graph after the evidence cache."""
    targets = _targets(graph)
    if not targets or not db_path.is_file():
        return graph
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"network_scopes", "app_settings"} <= tables:
            return graph
        active = {r[0] for r in db.execute("SELECT scope_id FROM network_scopes WHERE active=1")}
        for key, (edge, identity) in targets.items():
            if identity["scope_id"] not in active:
                continue
            row = db.execute(
                "SELECT value_json FROM app_settings WHERE key GLOB ? ORDER BY key DESC LIMIT 1",
                (_PREFIX + key + ":*",),
            ).fetchone()
            edge["link_review"] = _summary(key, identity, json.loads(row[0]) if row else None)
    return graph


def review_history(db_path, key):
    with connect_database(db_path, read_only=True) as db:
        return _history(db, key)


@contextmanager
def map_review_transaction(db_path, build, actor, session_token, resolve):
    """Read evidence outside the writer lock, then fence intervening commits."""
    with evidence_mutation(db_path):
        with connect_database(db_path) as db:
            version = db.execute("PRAGMA data_version").fetchone()
            targets = resolve(build())
            db.execute("BEGIN IMMEDIATE")
            if version != db.execute("PRAGMA data_version").fetchone():
                raise ValueError("Data changed while checking the connection. Refresh and try again.")
            if auth_enabled():
                user = session_identity(db_path, session_token, connection=db)
                if not user or user["username"] != actor or user["role"] not in {"admin", "analyst"}:
                    raise PermissionError("Sign in again as an analyst or administrator.")
            yield db, targets


def review_connection(db_path, build, request, actor, session_token=None):
    def resolve(graph):
        target = _targets(graph).get(request.link_key)
        if not target:
            raise ValueError("The connection is no longer available. Refresh the map.")
        return target[1]

    with map_review_transaction(db_path, build, actor, session_token, resolve) as (db, identity):
        if not db.execute("SELECT 1 FROM network_scopes WHERE active=1 AND scope_id=?",
                          (identity["scope_id"],)).fetchone():
            raise ValueError("The network scope is inactive.")
        prior = _history(db, request.link_key)
        current = _summary(request.link_key, identity, prior[0] if prior else None)
        if current["fingerprint"] != request.fingerprint or current["revision"] != request.revision:
            raise ValueError("The interfaces, evidence or review changed. Refresh the map before reviewing.")
        if request.decision == "revoked" and current["state"] == "inferred":
            raise ValueError("There is no active review to revoke.")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        event = dict(request.model_dump(exclude={"preview", "revision"}),
                     revision=request.revision + 1, actor=actor, recorded_at=now, **identity)
        if request.preview:
            return {"preview": True, "actor": actor, "decision": request.decision}
        db.execute(
            "INSERT INTO app_settings(key,value_json,updated_by,updated_at) VALUES(?,?,?,?)",
            (f"{_PREFIX}{request.link_key}:{event['revision']:012d}", json.dumps(event), actor, now),
        )
        db.commit()
        return {"preview": False, "review": _summary(request.link_key, identity, event)}
