"""Reviewed interface attachments are an analytical layer, never evidence ownership."""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import sqlite3
from typing import Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field

from app.database import connect_database
from app.device_collection_authority import (
    collected_device_manifest_semantics, manual_upload_manifest_semantics,
    COLLECTED_DEVICE_SELECTION_CONTRACT, MANUAL_UPLOAD_SELECTION_CONTRACT,
    _canonical_json, _digest_text, authority_manifest_marker, AUTHORITY_MARKER,
)
from app.device_observations import _current_assignment, _safe_bytes, extract_device_interface_addresses
from app.evidence_retirement import retirement_cache_token_for_sources_on_connection, retired_encounter_ids
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.network_evidence_cache import NetworkEvidenceSourceChanged
from app.map_link_reviews import _digest, _history, map_review_transaction

_PREFIX = "map_interface_scope:"
_LIMIT = 5000


class InterfaceReview(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    key: str = Field(pattern="^[0-9a-f]{64}$")
    fingerprint: str = Field(pattern="^[0-9a-f]{64}$")
    revision: int = Field(ge=0)
    decision: Literal["network", "infrastructure", "unresolved"]
    saved_network_id: str | None = Field(default=None, min_length=1, max_length=128)
    reason: str = Field(default="", max_length=240)


def report_proof(manifest, text, filename):
    """Bind the already selected Map output to its original report during the cold build."""
    run = manifest.get("run_id", "")
    if (not isinstance(run, str) or not re.fullmatch("[a-f0-9]{32}", run)
            or not manifest.get(AUTHORITY_MARKER) or len(text) > 8 * 1024 * 1024):
        return None
    try:
        upload = manifest.get("operation") == "manual_upload"
        if upload and manifest.get("status") == "uploaded":
            semantics = manual_upload_manifest_semantics(manifest, history_exists=False)
        elif not upload and manifest.get("status") == "completed":
            semantics = collected_device_manifest_semantics(manifest)
            if not semantics["output_complete"] or semantics["output_truncated"]:
                return None
        else:
            return None
        context = extract_device_interface_addresses(text)
        coverage = context["coverage"]
        if coverage.get("unsupported_context_line_count") or coverage.get("interface_review_issue"):
            return None
        return dict(run=run, filename=filename, text_digest=_digest_text(text),
                    semantic=_digest_text(_canonical_json(semantics)), marker=manifest[AUTHORITY_MARKER],
                    upload=upload, contexts=[
                        [i["interface_name"], i["address"] + "/" + str(i["prefix_length"]),
                         i["routing_context_status"], i["routing_context"]]
                        for i in context["receipts"][:_LIMIT]
                    ])
    except (ValueError, TypeError, KeyError, OverflowError):
        return None


def _verified(db, tables, root, device, proof, active, retired, budget):
    run = proof["run"]
    if run in retired or "device_collection_authority" not in tables:
        return None
    row = db.execute("SELECT * FROM device_collection_authority WHERE run_id=? AND state='active'",
                     (run,)).fetchone()
    contract = MANUAL_UPLOAD_SELECTION_CONTRACT if proof["upload"] else COLLECTED_DEVICE_SELECTION_CONTRACT
    if (not row or row["selection_contract"] != contract or proof["marker"] != authority_manifest_marker(contract)
            or row["semantic_manifest_sha256"] != proof["semantic"]
            or _digest_text(row["semantic_manifest_json"]) != proof["semantic"]):
        return None
    assignment = _current_assignment(db, run) if "device_scope_assignments" in tables else None
    scope = device.get("scope_id")
    if not proof["upload"]:
        identity = json.loads(row["semantic_manifest_json"]).get("device_identity") or {}
        if not scope or identity.get("scope_id") != scope or identity.get("device_address") != device.get("ip"):
            return None
    if assignment:
        if assignment["authority_revision"] != row["revision"]:
            return None
        scope = assignment["scope_id"]
    elif proof["upload"]:
        return None
    if scope not in active or (device.get("scope_id") and device["scope_id"] not in active):
        return None
    folder = root / run
    if folder.is_symlink() or (folder / proof["filename"]).is_symlink():
        return None
    try:
        raw = _safe_bytes(folder / row["retained_filename"], root=folder,
                          label="Interface report", maximum=min(budget[0], 8 * 1024 * 1024))
        budget[0] -= len(raw)
        text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        if hashlib.sha256(raw).hexdigest() != row["artifact_sha256"] or _digest_text(text) != proof["text_digest"]:
            return None
    except (OSError, ValueError):
        return None
    return dict(run=run, revision=row["revision"], digest=row["artifact_sha256"],
                semantic=proof["semantic"], assignment=assignment["assignment_id"] if assignment else None,
                evidence_scope=scope, evidence_version=active[scope])


def _networks(db, nodes):
    """Only current, explicitly associated networks already present in this graph."""
    by_cidr = defaultdict(list)
    mapped = {(n.get("saved_network_id"), n.get("scope_id"), n.get("network")): n["id"]
              for n in nodes if n["kind"] == "subnet" and n.get("saved_network_id")}
    for row in db.execute("""
        SELECT n.saved_network_id, n.name, n.cidr, n.updated_at, a.scope_id,
               a.association_id, a.revision, s.label, s.version
        FROM saved_networks n JOIN saved_network_scope_associations a USING(saved_network_id)
        JOIN network_scopes s USING(scope_id)
        WHERE n.active=1 AND s.active=1 AND NOT EXISTS (
          SELECT 1 FROM saved_network_scope_associations b WHERE b.predecessor_id=a.association_id)
        ORDER BY n.cidr,a.scope_id,n.saved_network_id"""):
        item = dict(row)
        item["node"] = mapped.get((row["saved_network_id"], row["scope_id"], row["cidr"]))
        by_cidr[row["cidr"]].append(item)
    return by_cidr


def _segments(port, contexts):
    switching = port.get("switching") or {}
    trunk = switching.get("mode") == "trunk"
    port["infrastructure_kind"] = "trunk" if trunk else None
    vlan = switching.get("access_vlan") if not trunk else None
    for address in dict.fromkeys(port.get("addresses") or [port.get("address")]):
        if not address or "/" not in address:
            continue
        try:
            ip = ipaddress.ip_interface(address)
        except ValueError:
            continue
        if ip.network.prefixlen in (0, ip.max_prefixlen) or ip.is_loopback or ip.is_link_local:
            continue
        found = contexts.get((port["interface"], str(ip)), set())
        if len(found) != 1:
            continue
        status, vrf = next(iter(found))
        if status in ("default", "known"):
            yield dict(address=str(ip), network=str(ip.network), context=vrf or "default", vlan=vlan,
                       context_status=status)
    if not trunk and vlan and not port.get("address") and str(vlan).isdigit() and 1 <= int(vlan) <= 4094:
        yield dict(address=None, network=None, context="Access VLAN", vlan=str(vlan), context_status="vlan")
    if trunk:
        # Explicit VLANs are separate attachments. Never expand a wildcard/range into guesses.
        for tag in dict.fromkeys(switching.get("allowed_vlans") or []):
            if str(tag).isdigit() and 1 <= int(tag) <= 4094:
                yield dict(address=None, network=None, context="Tagged VLAN", vlan=str(tag),
                           context_status="vlan")


def _targets(db, root, graph):
    db.row_factory = sqlite3.Row
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"network_scopes", "app_settings", "saved_networks",
            "saved_network_scope_associations"}.issubset(tables):
        return {}
    nodes = {n["id"]: n for n in graph["nodes"]}
    active = dict(db.execute("SELECT scope_id, version FROM network_scopes WHERE active=1"))
    networks = _networks(db, graph["nodes"])
    retired = retired_encounter_ids(db, source_family=DEVICE_COLLECTION)
    epoch = retirement_cache_token_for_sources_on_connection(db, (DEVICE_COLLECTION,))
    budget = [48 * 1024 * 1024]
    sources, targets = {}, {}
    all_choices = [n for group in networks.values() for n in group]
    choice_digests = {cidr: _digest(rows) for cidr, rows in networks.items()}
    choice_digests[None] = _digest(all_choices)
    empty = _digest([])
    transit = {edge.get(side + "_interface_id") for edge in graph["edges"]
               if edge["relation"] == "transit_segment" for side in ("source", "target")}
    for port in graph["nodes"]:
        if port["kind"] != "interface":
            continue
        device = nodes.get(port.get("device_id"), {})
        proof = device.get("interface_report")
        if (port.get("switching") or {}).get("mode") == "trunk":
            port["infrastructure_kind"] = "trunk"
        if not proof or not port.get("detail_source") or not port.get("interface"):
            continue
        url = f"/api/device-configs/{proof['run']}/files/{quote(proof['filename'], safe='')}"
        if (port["detail_source"].get("url") != url
                or port.get("scope_id") != device.get("scope_id")):
            continue
        if device["id"] not in sources:
            verified = _verified(db, tables, root, device, proof, active, retired, budget)
            contexts = defaultdict(set)
            for name, address, status, vrf in proof["contexts"]:
                contexts[name, address].add((status, vrf))
            sources[device["id"]] = verified, contexts
        verified, contexts = sources[device["id"]]
        if not verified:
            port["attachment_issue"] = "No current verified report and scope, or review coverage is limited."
            continue
        for segment in _segments(port, contexts):
            if len(targets) >= _LIMIT:
                graph["warnings"].append("Interface scope review is limited to 5,000 attachments.")
                return targets
            options = networks.get(segment["network"], [])
            if segment["network"] is None:
                options = all_choices
            subject = dict(owner=device["id"], interface=port["interface"], **segment)
            key = _digest(subject)
            identity = dict(subject=subject, report=verified, epoch=epoch, options=choice_digests.get(segment["network"], empty),
                            transit=port["id"] in transit, mac=port.get("mac"))
            targets[key] = (identity, options, port, device)
    return targets


def _public(key, target, last):
    identity, options, port, _ = target
    segment = identity["subject"]
    fingerprint = _digest(identity)
    state = "unknown"
    if identity["transit"]:
        state = "transit"
    elif segment["network"] and len(options) == 1 and options[0]["node"]:
        state = "suggested"
    elif options:
        state = "needs_review"
    selected = None
    if last:
        if last["fingerprint"] != fingerprint:
            state = "stale"
        elif last["decision"] == "network":
            selected = next((o for o in options if o["saved_network_id"] == last["saved_network_id"]), None)
            state = "confirmed" if selected and selected["node"] else "stale"
        else:
            state = last["decision"]
    return dict(key=key, fingerprint=fingerprint, revision=last["revision"] if last else 0,
                state=state, run=identity["report"]["run"], evidence_scope=identity["report"]["evidence_scope"],
                address=segment["address"], network=segment["network"], vlan=segment["vlan"],
                context=segment["context"], selected=selected if state == "confirmed" else None,
                choices=[o for o in options if o["node"]] if segment["network"] else [])


def annotate_interfaces(db_path, root, graph):
    if not db_path.is_file() or not any(n.get("interface_report") for n in graph["nodes"]):
        return graph
    with connect_database(db_path, read_only=True) as db:
        version = db.execute("PRAGMA data_version").fetchone()[0]
        db.execute("BEGIN")
        targets = _targets(db, root, graph)
        # Details use verified source links, never the private extraction index.
        for node in graph["nodes"]:
            node.pop("interface_report", None)
        # Fetch only the latest event for each visible segment, in bounded batches.
        latest = {}
        keys = list(targets)
        for start in range(0, len(keys), 400):
            batch = keys[start:start + 400]
            values = ",".join("(?)" for _ in batch)
            rows = db.execute(f"""
                WITH visible(id) AS (VALUES {values})
                SELECT id, (SELECT value_json FROM app_settings
                            WHERE key >= ? || id || ':' AND key < ? || id || ';'
                            ORDER BY key DESC LIMIT 1)
                FROM visible""", [*batch, _PREFIX, _PREFIX])
            latest.update({key: json.loads(value) for key, value in rows if value})
        for key, target in targets.items():
            _, _, port, device = target
            public = _public(key, target, latest.get(key))
            if not public["network"] and "vlan_scope_choices" not in graph:
                graph["vlan_scope_choices"] = [n for n in target[1] if n["node"]]
            port.setdefault("scope_attachments", []).append(public)
            if public["selected"]:
                scope = public["selected"]["scope_id"]
                scopes = device.setdefault("attached_scopes", [])
                if scope not in scopes:
                    scopes.append(scope)
        # SQLite pins data_version inside a read transaction. End that snapshot
        # before checking on the same connection, even for cache hits.
        db.commit()
        if version != db.execute("PRAGMA data_version").fetchone()[0]:
            raise NetworkEvidenceSourceChanged(
                "Map data changed while checking interface scopes. Refresh the map.")
    return graph


def interface_history(db_path, key):
    with connect_database(db_path, read_only=True) as db:
        return _history(db, key, _PREFIX)


def review_interface(db_path, root, build, request, actor, session_token=None):
    def resolve(graph):
        with connect_database(db_path, read_only=True) as db:
            db.execute("BEGIN")
            return _targets(db, root, graph).get(request.key)

    with map_review_transaction(db_path, build, actor, session_token, resolve) as (db, target):
        if not target:
            raise ValueError("The interface or source is unavailable. Refresh the map.")
        identity, options, _, _ = target
        history = _history(db, request.key, _PREFIX)
        current = _public(request.key, target, history[0] if history else None)
        if request.revision != current["revision"] or request.fingerprint != current["fingerprint"]:
            raise ValueError("The evidence, network or decision changed. Refresh and review again.")
        selected = next((o for o in options if o["node"] and o["saved_network_id"] == request.saved_network_id), None)
        if request.decision == "network":
            if not selected:
                raise ValueError("Select a current matching Saved Network.")
        elif request.saved_network_id is not None:
            raise ValueError("Only a network association may select a Saved Network.")
        if (current["state"] != "suggested" or request.decision != "network") and not request.reason:
            raise ValueError("Explain the exception or change.")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        event = dict(request.model_dump(exclude={"revision"}), revision=request.revision + 1,
                     actor=actor, recorded_at=now, selected=selected, **identity)
        db.execute("INSERT INTO app_settings(key,value_json,updated_by,updated_at) VALUES(?,?,?,?)",
                   (f"{_PREFIX}{request.key}:{event['revision']:012d}", json.dumps(event), actor, now))
        db.commit()
        return _public(request.key, target, event)
