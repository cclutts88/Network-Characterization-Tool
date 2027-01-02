"""Least privilege for Individual users of the existing Saved Network queue."""
import hashlib
import ipaddress
import json
from bisect import bisect_right
from collections import Counter

from fastapi import HTTPException

from app import auth, individual_access as access, poc
from app.collection_safety_setup import (
    CollectionSafetySetupIncomplete, collection_safety_status_on_connection,
)


def digest(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _unambiguous(db, scope):
    # Keep unbound networks in the ambiguity check. Never expose other labels.
    rows = db.execute("""
        SELECT s.saved_network_id,s.cidr,s.name,s.updated_at,a.scope_id,a.association_id,a.revision
        FROM saved_networks s LEFT JOIN saved_network_scope_associations a
          ON s.saved_network_id=a.saved_network_id AND NOT EXISTS (
            SELECT 1 FROM saved_network_scope_associations b WHERE b.predecessor_id=a.association_id)
        WHERE s.active=1 ORDER BY s.name,s.saved_network_id""").fetchall()
    counts = Counter(row[0] for row in rows)
    foreign, candidates = [], []
    for key, cidr, name, updated, bound, association, revision in rows:
        net = ipaddress.IPv4Network(cidr)
        if bound != scope or counts[key] != 1:
            foreign.append(net)
        elif net.num_addresses <= poc.MAX_EXPANDED_ADDRESSES:
            candidates.append((net, dict(network=key, name=name, cidr=cidr, updated=updated,
                                         association_id=association, revision=revision)))
    blocked = list(ipaddress.collapse_addresses(foreign))
    starts = [n.network_address for n in blocked]
    for net, item in candidates:
        i = bisect_right(starts, net.broadcast_address)
        if not i or not blocked[i-1].overlaps(net):
            yield item


def _binding(scope, item):
    return digest(scope, item["network"], item["cidr"], item["association_id"], item["revision"], item["updated"])


def network_options(db, scope):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='saved_networks'").fetchone():
        return []
    return [dict(key=_binding(scope, item), name=item["name"], cidr=item["cidr"])
            for item in _unambiguous(db, scope)]


def choices(db, who, scope):
    if who["role"] != "individual":
        access.deny()
    grant = access.require(db, who, scope, "nmap")
    setup = collection_safety_status_on_connection(db)
    mission = db.execute("SELECT version,nmap_authorization FROM mission_scope_contexts WHERE scope_id=?",
                         (scope,)).fetchone()
    if not setup["ready"] or setup["scope"]["scope_id"] != scope:
        return [], "This scope needs an active Mission Environment review."
    if not mission or mission[1] != "authorized":
        return [], "Nmap is not authorized for this scope."
    from app.main import DATA_DIR
    if poc.scan_contact_paused(DATA_DIR):
        return [], "Scan contact is paused for recovery."
    interfaces = poc.available_interfaces()
    if not poc.active_collection_enabled() or len(interfaces) != 1:
        return [], "Collection requires an enabled analyzer with one available interface."
    excluded = list(ipaddress.collapse_addresses(
        ipaddress.IPv4Network(cidr, strict=False) for cidr in setup["no_strike"]["entries"]))
    from app import scan_limits
    rules = scan_limits.policy(db)
    allowed = None if grant["networks"] is None else set(grant["networks"])
    items = [dict(item, scope=scope, user=who["username"], grant=grant["revision"],
                  mission=mission[0], interface=next(iter(interfaces)),
                  review=setup["review"]["revision"], safety=setup["no_strike"]["revision"])
             for item in _unambiguous(db, scope)
             if allowed is None or _binding(scope, item) in allowed
             if scan_limits.permits(rules, "Scan", None, setup["review"], [item["cidr"]])
             if not any(ipaddress.IPv4Network(item["cidr"]).subnet_of(n) for n in excluded)]
    return items, "" if items else "No eligible Saved Networks. Ask an administrator to check assignments, exclusions and overlaps."


def selection(db, who, scope, network):
    items, _ = choices(db, who, scope)
    for item in items:
        if item["network"] == network:
            return item
    access.deny()


def plan_for(item):
    import socket
    return poc.ScanRunRequest(
        operator=item["user"], created_by=item["user"], executed_by=item["user"],
        originating_host=socket.gethostname(), interface=item["interface"],
        profile="standard", fallback_policy="stop_without_nmap",
        saved_network_ids=[item["network"]],
        reviewed_scope_associations=[dict(association_id=item["association_id"], revision=item["revision"])],
        reviewed_mission_scopes=[dict(scope_id=item["scope"], version=item["mission"])],
    )


def matches(manifest, item):
    review = manifest.get("collection_safety_setup") or {}
    return (
        all(manifest.get(k) == item["user"] for k in ("owner", "created_by", "requested_by", "operator", "executed_by"))
        and manifest.get("saved_network_ids") == [item["network"]]
        and manifest.get("targets") == [item["cidr"]] and manifest.get("manual_targets") == []
        and manifest.get("interface") == item["interface"]
        and manifest.get("capture_requested") is True and manifest.get("scheduled") is False
        and manifest.get("profile_id") == "builtin-standard" and manifest.get("profile_version") == 1
        and manifest.get("fallback_policy") == "stop_without_nmap"
        and (manifest.get("network_scope_context") or {}).get("scope_id") == item["scope"]
        and (manifest.get("no_strike_submission") or {}).get("revision") == item["safety"]
        and review.get("revision") == item["review"]
    )


def restricted(db, run_id, manifest):
    return (manifest is not None and "individual_scope" in manifest) or db.execute(
        "SELECT 1 FROM scan_run_audit WHERE run_id=? AND event='scope_authority'", (run_id,)
    ).fetchone() is not None


def check_launch(db, run_id, manifest):
    """Runs inside the same write lock as cancellation and each process start."""
    from app import scan_limits
    source = manifest or {}
    scan_limits.require(db, "Scan", run_id, source.get("network_scope_context"), source.get("targets"))
    if not restricted(db, run_id, manifest):
        # Retained work must not inherit an account's former role after conversion.
        if auth.auth_enabled() and manifest:
            people = tuple(manifest.get(k) for k in
                           ("created_by", "requested_by", "scheduled_by", "owner", "operator"))
            if db.execute("""SELECT 1 FROM analyst_users WHERE role='individual'
                             AND username IN (?,?,?,?,?)""", people).fetchone():
                raise CollectionSafetySetupIncomplete("Account access changed. Review a new request.")
        return
    try:
        actor, proof = db.execute(
            "SELECT actor,details FROM scan_run_audit WHERE run_id=? AND event='scope_authority'",
            (run_id,)).fetchone()
        if (auth.auth_enabled() and manifest["run_id"] == run_id and db.execute(
                "SELECT 1 FROM analyst_users WHERE username=? AND disabled=0 AND role='individual'",
                (actor,)).fetchone()):
            item = selection(db, dict(username=actor, role="individual"),
                             manifest["individual_scope"], manifest["saved_network_ids"][0])
            # Bind to the precise session without saving its identifier in the run.
            if matches(manifest, item) and any(
                digest(run_id, item, row[0]) == proof for row in db.execute(
                    "SELECT token_hash FROM analyst_sessions WHERE username=? AND expires_at>?",
                    (actor, auth.utc_now().isoformat()))):
                return
    except (HTTPException, KeyError, TypeError, IndexError, ValueError, AttributeError, OSError):
        pass
    raise CollectionSafetySetupIncomplete("Scoped scan access changed. Review a new request.")
