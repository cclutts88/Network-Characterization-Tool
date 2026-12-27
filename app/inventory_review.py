"""Append-only inventory annotations. Never consumed by collection or assignment."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
from ipaddress import IPv4Address, IPv4Network, ip_network
import json

from app.collection_safety_setup import collection_safety_status_on_connection, current_device_boundary
from app.database import connect_database
from app.evidence_retirement import retirement_cache_token_for_sources_on_connection
from app.evidence_retirement_sources import DEVICE_COLLECTION, NMAP_IMPORT, NMAP_SCAN_RUN
from app.network_inventory import network_inventory_services


class ReviewConflict(ValueError):
    pass


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _key(host):
    return host.get("scope_id"), host.get("ip")


def _summary(host):
    services = [
        " ".join(filter(None, [f"{item.get('port')}/{item.get('protocol')}",
                               item.get("service"), item.get("product"), item.get("version")]))
        for item in network_inventory_services(host)
    ]
    return {
        "Hostname": host.get("hostname"), "MAC": host.get("mac"),
        "OS": host.get("os_display") or host.get("effective_os") or host.get("os"),
        "Device type": host.get("device_type"), "Services": ", ".join(services),
        "Observed": host.get("last_observed"),
    }


def _blocked(host, setup, boundary, duplicate):
    scope, ip = _key(host)
    if not scope or scope == "unresolved":
        return "Assign the source evidence to a Network Scope first."
    if duplicate or host.get("mac_conflict") or host.get("hostname_conflict") or host.get("os_disagreement"):
        return "Resolve conflicting evidence first."
    if not setup["ready"] or scope != setup["scope"]["scope_id"]:
        return "Requires the active reviewed Network Scope."
    try:
        addr = IPv4Address(str(ip))
        if addr.is_unspecified or addr.is_multicast or addr.is_reserved or addr.is_loopback:
            return "Requires a unicast host address."
        if any(addr in ip_network(entry, strict=False) for entry in setup["no_strike"]["entries"]):
            return "Excluded by Global No-Strike."
        if (not boundary or boundary["enabled"] is not True or boundary["scope_id"] != scope
                or IPv4Network(f"{addr}/32") not in [IPv4Network(s) for s in boundary["entries"]]):
            return "Requires an enabled device /32 in this scope."
    except (KeyError, ValueError, TypeError):
        return "Check the address, exclusions and device boundary."
    return ""


def _context(db, model):
    setup = collection_safety_status_on_connection(db)
    boundary = current_device_boundary(db)
    lineage = retirement_cache_token_for_sources_on_connection(
        db, (NMAP_SCAN_RUN, NMAP_IMPORT, DEVICE_COLLECTION),
    )
    policy = _digest([setup, boundary, lineage])
    counts = Counter(map(_key, model["hosts"]))
    return setup, boundary, policy, counts, model["source_revision"], lineage


def _review(db, host, context):
    setup, boundary, policy, counts, source, lineage = context
    key = _key(host)
    prefix = f"inventory_review:{_digest(key)}:"
    reason = _blocked(host, setup, boundary, counts[key] != 1)
    row = db.execute(
        "SELECT value_json FROM app_settings WHERE key GLOB ? ORDER BY key DESC LIMIT 1",
        (prefix + "*",),
    ).fetchone()
    previous = json.loads(row[0]) if row else {}
    snapshot = _digest([host, policy])
    good = previous.get("good")
    marker = previous.get("marker")
    held = previous.get("held", False)
    changed = bool(good and good["snapshot"] != snapshot)
    approved = bool(marker and marker == snapshot and not reason and not changed)
    actions = []
    if marker:
        actions.append("withdraw")
    if not reason:
        if not marker and not changed:
            actions.append("approve")
        actions.append("verify")
    if not held and (not reason or good or marker):
        actions.append("hold")
    state = "On hold" if held else "Changed" if changed else "Verified" if good else "Pending"
    if not reason and marker and not approved:
        reason = "Approval stale. Withdraw and review before approving again."
    elif not reason and changed:
        reason = "Evidence or policy changed. Verify before approving again."
    review = {
        "token": _digest([snapshot, source, previous]), "state": state,
        "scannable": approved, "reason": reason, "actions": actions,
        "scope": (setup.get("scope") or {}).get("label") if "verify" in actions else None,
        "good": good if good and good.get("lineage") == lineage else None,
        "current": _summary(host),
        "last_action": previous.get("action"), "actor": previous.get("actor"),
        "at": previous.get("at"),
    }
    return review, previous, prefix, snapshot, lineage


def annotate_page(path, model, page, *, include_mass=False):
    """Only decorate page copies. Keep shared cached evidence immutable."""
    with connect_database(path, read_only=True) as db:
        db.execute("BEGIN")
        context = _context(db, model)
        for host in page["hosts"]:
            review = host["inventory_review"] = _review(db, host, context)[0]
            active = context[0].get("scope") or {}
            if (include_mass and active.get("active") and active["scope_id"] == host.get("scope_id")
                    and host.get("ip") and context[3][_key(host)] == 1):
                review["identity_available"] = True
        if include_mass:
            from app.device_publication import annotate_results
            annotate_results(db, page["hosts"], context[0].get("scope"), context[3])


def _management_link(host, comparison, review, result, token):
    linked = comparison.management
    if not linked and not comparison.ambiguous:
        return
    if (comparison.ambiguous or len({r["reporter"] for r in linked}) != 1 or result["incomplete"]
            or result["conflicts"] or result["reports"] or host.get("mac_conflict")):
        result["management_issue"] = "Management link needs review. Check the original reports in the Evidence Library."
        return
    # Reports are in newest-first order. Never attach the report or its roles
    # to the interface. Bind the separate link to this inventory row and the
    # management profile versions without exposing account or command fields.
    source = linked[0]
    profiles = [(p["id"], p["version"]) for row in review["rows"] if row["address"] == source["reporter"]
                for p in row["profiles"]]
    result["management"] = dict(source, selection=_digest([token, result, linked, profiles]))


def device_evidence(path, root, model, current_revision, *, scope_id, ip, token, compare=None):
    """Compare only the current, unambiguous selected row. No write or network activity."""
    from app.device_identity import EvidenceComparison
    from app.device_review import build
    hosts = [host for host in model["hosts"] if _key(host) == (scope_id, ip)]
    conflict = "Inventory or evidence changed. Refresh inventory and reopen Device identity."
    if len(hosts) != 1 or not model.get("source_revision"):
        raise ReviewConflict(conflict)
    with connect_database(path, read_only=True) as db:
        before = db.execute("PRAGMA data_version").fetchone()[0]
        db.execute("BEGIN")
        context = _context(db, model)
        scope = context[0].get("scope") or {}
        if not scope.get("active") or scope.get("scope_id") != scope_id:
            raise ReviewConflict("Select the matching active Network Scope and refresh inventory.")
        if _review(db, hosts[0], context)[0]["token"] != token:
            raise ReviewConflict(conflict)
        comparison = EvidenceComparison(ip, hosts[0].get("source_refs") or (), scope_id)
        review = build(db, path, root, correlation=comparison)
        result = comparison.result(review)
        # Bind the click to the displayed sources, assessments and current profile versions.
        stamp = _digest([scope["version"], result, comparison.constraints])
        for report in result["reports"]:
            report["selection"] = _digest([stamp, report["run"]])
        _management_link(hosts[0], comparison, review, result, token)
        if compare is not None:
            from app.profile_comparison import preview, report_interfaces
            link = result.get("management")
            if link and compare == link["selection"]:
                # Only a deliberate click opens a second bounded comparison.
                # Recheck all reports and conflicts at the original endpoint.
                comparison = EvidenceComparison(link["reporter"])
                result = comparison.result(build(db, path, root, correlation=comparison))
                result["interface_address"] = ip
                for report in result["reports"]:
                    if (report["kind"] == "Collection" and
                            all(report[k] == link[k] for k in ("run", "digest", "revision", "assignment", "reporter"))):
                        report["selection"] = compare
            selected = [r for r in result["reports"] if r.get("selection") == compare]
            if len(selected) != 1:
                raise ReviewConflict("Reports or profiles changed. Refresh inventory and reopen Device identity.")
            ports = report_interfaces(path, root, selected[0], scope_id)
            result["comparison"] = preview(result, selected[0], comparison.constraints, ports)
        db.rollback()
        if current_revision() != context[4] or db.execute("PRAGMA data_version").fetchone()[0] != before:
            raise ReviewConflict(conflict)
        return result


def record(path, model, current_revision, *, scope_id, ip, token, action, name, actor):
    hosts = [host for host in model["hosts"] if _key(host) == (scope_id, ip)]
    if not hosts or not model.get("source_revision"):
        raise ReviewConflict("This host is no longer current. Refresh Host Inventory.")
    host = hosts[0]
    with connect_database(path, busy_timeout_ms=2000) as db:
        # Capture manifests and file identities outside the writer lock. SQLite
        # data_version is comparable only on this same open connection.
        version = db.execute("PRAGMA data_version").fetchone()
        if current_revision() != model["source_revision"]:
            raise ReviewConflict("Evidence changed. Refresh and review again.")
        context = _context(db, model)
        db.execute("BEGIN IMMEDIATE")
        if version != db.execute("PRAGMA data_version").fetchone():
            raise ReviewConflict("Storage changed during review. Refresh and try again.")
        review, previous, prefix, snapshot, lineage = _review(db, host, context)
        if token != review["token"]:
            raise ReviewConflict("Evidence, policy or a decision changed. Refresh and review again.")
        if action not in review["actions"]:
            raise ReviewConflict(review["reason"] or "This action is no longer available.")
        now = datetime.now(timezone.utc).isoformat()
        revision = previous.get("revision", 0) + 1
        event = dict(previous, scope_id=scope_id, ip=ip, revision=revision, action=action,
                     snapshot=snapshot, actor=actor, at=now, source_revision=model["source_revision"])
        if action == "verify":
            if not name.strip() or not name.isprintable():
                raise ReviewConflict("Enter a device name without control characters.")
            event["good"] = dict(name=name.strip(), actor=actor, at=now, snapshot=snapshot, lineage=lineage,
                                 summary=review["current"], source_revision=model["source_revision"])
            event["held"] = False
        elif action == "hold":
            event["held"] = True
        else:
            event["marker"] = snapshot if action == "approve" else None
        db.execute(
            "INSERT INTO app_settings(key,value_json,updated_by,updated_at) VALUES(?,?,?,?)",
            (f"{prefix}{revision:020d}", json.dumps(event), actor, now),
        )
        return {"action": action, "revision": revision, "ip": ip}
