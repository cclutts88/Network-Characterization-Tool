"""Review retained, scope-bound device identities. Never initiate device contact."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timezone

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.collection_safety_setup import collection_safety_status_on_connection
from app.database import connect_database
from app.device_boundary import current
from app.device_identity import assess
from app.device_collection_authority import (
    require_available_collection, manual_upload_manifest_semantics,
    collected_device_manifest_semantics, COLLECTED_DEVICE_SELECTION_CONTRACT,
    MANUAL_UPLOAD_SELECTION_CONTRACT,
)
from app.device_collection_profiles import _select_sql, _snapshot, _validated_settings_payload
from app.evidence_retirement import (
    retired_encounter_ids, retirement_cache_token_for_sources_on_connection,
)
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.network_evidence_cache import select_map_configuration_records
from app.topology_neighbors import parse_topology_neighbors


class ReviewDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    revision: int = Field(ge=0)
    approve: bool


class Classification(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    token: str = Field(pattern=r"^[a-f0-9]{64}$")
    revision: int = Field(ge=0)
    roles: list[str] = Field(min_length=1, max_length=3)
    reason: str = Field(min_length=1, max_length=200)
    confirm_unknown: bool = False


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def ip(value):
    try:
        return str(ipaddress.IPv4Address(str(value)))
    except ValueError:
        return None


def platform_names(text):
    return [name for name, pattern in (
        ("Cisco", r"\bcisco\b"), ("Juniper", r"\b(?:juniper|junos)\b"),
        ("VyOS", r"\bvyos\b"), ("pfSense", r"\bpfsense\b"),
        ("UniFi", r"\bunifi\b"), ("Arista", r"\barista\b"),
        ("Aruba", r"\baruba\b"), ("Fortinet", r"\b(?:fortinet|fortigate)\b"),
    ) if re.search(pattern, text, re.I)]


def identify(text, *, include_assessment=False, observations=None):
    """Keep local reports separate from peer claims and command history."""
    from app.device_configs import _labeled_command_sections
    sections = _labeled_command_sections(text)
    if not sections and not re.search(r"(?m)^\s*=====", text):
        sections = {"": text}
    facts, peers = set(), []
    for title, body in sections.items():
        title = " ".join(title.lower().split()).removesuffix(" | no-more")
        unmarked_peers = not title and re.search(
            r"(?im)^\s*(?:device id|local intf|local interface|chassis id|interface)\s*:", body)
        if (observations is not None and observations.get("check_interface")
                and not unmarked_peers and title in {
                    "", "show running-config", "show configuration commands", "cat /cf/conf/config.xml"}):
            from app.device_observations import extract_device_interface_addresses
            parsed = extract_device_interface_addresses(body)
            for receipt in parsed["receipts"]:
                if receipt["address"] != observations["check_interface"]:
                    continue
                if observations.get("management_source"):
                    coverage = parsed["coverage"]
                    uncertain = coverage.get("unsupported_context_line_count") or coverage.get("interface_review_issue")
                    observations.setdefault("local_interfaces", []).append(
                        "unknown" if uncertain else receipt["routing_context_status"])
                elif receipt["routing_context_status"] == "default":
                    observations["interface"] = True
        if title in {"", "show version"} and not unmarked_peers:
            for line in body.splitlines():
                if re.match(r"^(?:Cisco (?:IOS|Nexus)|Junos:|Version:\s*VyOS\b|VyOS \d|Juniper Networks\b)", line.strip(), re.I):
                    facts.update(platform_names(line[:100]))
        if not unmarked_peers and title in {"", "cat /cf/conf/config.xml"} and re.match(
                r"\s*(?:<\?xml[^>]*>\s*)?<pfsense(?:\s|>)", body, re.I):
            facts.add("pfSense")
        if not unmarked_peers and title in {"", "show configuration commands"} and re.search(
                r"(?m)^set interfaces ethernet eth\d+ (?:vif \d+ )?address ", body):
            facts.add("VyOS")
        if title in {"", "show lldp neighbors detail", "show cdp neighbors detail",
                     "lldpcli show neighbors details"}:
            for peer in parse_topology_neighbors(body):
                caps = peer.get("capabilities") or ""
                roles = [name for name, pattern in (
                    ("Switch", r"\b(?:bridge|switch|b)\b"),
                    ("Router", r"\b(?:router|r)\b"),
                    ("Access point", r"\b(?:wlan access point|access point)\b"),
                ) if re.search(pattern, caps, re.I)]
                peers.append(dict(address=ip(peer.get("management_ip")),
                                  name=peer.get("neighbor_name") or peer.get("chassis_mac"),
                                  platform=platform_names(peer.get("platform") or ""),
                                  roles=roles, kind=peer["protocol"].upper(),
                                  local=peer.get("local_interface"), remote=peer.get("remote_port"),
                                  chassis=peer.get("chassis_mac") or peer.get("chassis_id")))
    result = sorted(facts), peers
    return (*result, assess(sections, result[0], observations=observations)) if include_assessment else result


def _valid_report_labels(manifest):
    # Older files may lack fields. Never serialize nested values as device labels.
    fields = ("device_name", "device_address", "vendor", "device_type", "created_at", "completed_at")
    roles = manifest.get("device_types")
    return (all(manifest.get(k) is None or isinstance(manifest[k], str) for k in fields)
            and (roles is None or isinstance(roles, list) and all(isinstance(r, str) for r in roles)))


def _report_context(db, assignments, run, manifest):
    from app.device_observations import _current_assignment
    assignment = _current_assignment(db, run) if assignments else None
    if assignment:
        return assignment, assignment["scope_id"]
    return None, _collection_scope(manifest)


def _collection_scope(manifest):
    setup = manifest.get("collection_safety_setup")
    if setup is None:
        return None
    if not isinstance(setup, dict) or not isinstance(setup.get("scope_id"), (str, type(None))):
        raise ValueError("Invalid collection scope")
    return setup.get("scope_id")


def _ordered_reports(db, records, assignments, scope, other_scopes, warnings):
    """Use the shared read budget for the active queue first, then other evidence."""
    from app.device_configs import RUN_ID_RE
    deferred = []
    for file, m in records:
        run = file.parent.name
        if not RUN_ID_RE.fullmatch(run) or file.is_symlink() or file.parent.is_symlink():
            continue
        if m.get("status") not in {"completed", "uploaded"} or m.get("operation") not in {
            "configuration_pull", "interactive_configuration_pull", "manual_upload",
        }:
            continue
        try:
            assignment, sid = _report_context(db, assignments, run, m)
        except ValueError:
            warnings.add("A device report has unreadable scope information. The list is partial.")
            continue
        if sid and sid == scope:
            yield file, m, assignment, sid
        elif isinstance(sid, str) and sid in other_scopes:
            deferred.append((file, m, assignment, sid))
    yield from deferred


def reports(db, path, root, scope, warnings, *, correlation=None, other_scopes=(), extra_warnings=None):
    from app.device_configs import _configuration_source_names
    retired = retired_encounter_ids(db, source_family=DEVICE_COLLECTION)
    assignments = db.execute("SELECT 1 FROM sqlite_master WHERE name='device_scope_assignments'").fetchone()

    def invalid_state(run, manifest):
        try:
            _, sid = _report_context(db, assignments, run, manifest)
        except ValueError:
            sid = None
        if not sid or sid == scope or not db.execute(
                "SELECT 1 FROM network_scopes WHERE scope_id = ?", (sid,)).fetchone():
            warnings.add("Coverage is partial. Some device records could not be read.")
        elif sid in other_scopes and extra_warnings is not None:
            extra_warnings.add("Some reports from other scopes could not be verified. The list is partial.")

    records, issue = select_map_configuration_records(
        root, limit=301, retired_run_ids=retired, on_invalid_state=invalid_state)
    if issue:
        warnings.add("Coverage is partial. Some device records could not be read.")
    if len(records) > 300:
        warnings.add("Coverage is partial. Only the newest 300 readable Map records are considered.")
    budget = 48 * 1024 * 1024
    seen = set()
    for file, m, assignment, sid in _ordered_reports(db, records[:300], assignments, scope, other_scopes, warnings):
        run = file.parent.name
        address = ip(m.get("device_address"))
        older = address and (sid, address) in seen
        if older and correlation is None:
            continue
        try:
            if not _valid_report_labels(m) or m.get("output_truncated") or m.get("output_complete") is False:
                raise ValueError
            contact_scope = _collection_scope(m)
            identity = None
            authority = require_available_collection(path, run, manifest=m)
            if authority:
                stored = json.loads(authority["semantic_manifest_json"])
                if not isinstance(stored, dict):
                    raise ValueError
                if authority["selection_contract"] == COLLECTED_DEVICE_SELECTION_CONTRACT:
                    observed = collected_device_manifest_semantics(m)
                    identity = stored.get("device_identity")
                    if (not observed["output_complete"] or observed["command_history_truncated"]
                            or (identity and identity["scope_id"] and
                                identity["scope_id"] != contact_scope)):
                        raise ValueError
                elif authority["selection_contract"] == MANUAL_UPLOAD_SELECTION_CONTRACT and m["operation"] == "manual_upload":
                    observed = manual_upload_manifest_semantics(m, history_exists=False)
                else:
                    raise ValueError
                if stored != observed:
                    raise ValueError
            if assignment and (not authority or authority["revision"] != assignment["authority_revision"]):
                raise ValueError
            names = _configuration_source_names(file.parent)
            candidate = next(file.parent / name for name in names if (file.parent / name).is_file())
            if candidate.is_symlink() or candidate.stat().st_size > min(budget, 8 * 1024 * 1024):
                raise ValueError
            if correlation is not None:
                from app.device_observations import _safe_bytes
                raw = _safe_bytes(candidate, root=file.parent, label="Device report",
                                  maximum=min(budget, 8 * 1024 * 1024))
            else:
                raw = candidate.read_bytes()
            budget -= len(raw)
            fingerprint = hashlib.sha256(raw).hexdigest()
            if authority and (candidate.name != authority["retained_filename"]
                              or fingerprint != authority["artifact_sha256"]):
                raise ValueError
        except (OSError, StopIteration, KeyError, TypeError, ValueError):
            if sid == scope or extra_warnings is None:
                warnings.add("Some collections were unavailable, oversized or failed verification.")
            else:
                extra_warnings.add("Some reports from other scopes could not be verified. The list is partial.")
            continue
        if address:
            seen.add((sid, address))
        details = {} if correlation is not None else None
        if details is not None and assignment and m["operation"] == "manual_upload":
            details["check_interface"] = correlation.address
        elif (details is not None and run in correlation.linked_runs and address and address != correlation.address
              and identity and identity.get("scope_id") == scope and identity.get("device_address") == address):
            details.update(check_interface=correlation.address, management_source=True)
        facts, neighbors, assessment = identify(
            raw.decode("utf-8", errors="replace"), include_assessment=True, observations=details
        )
        if correlation is not None:
            if (authority and authority["state"] == "active" and m.get("run_id") == run
                    and (assignment or (identity and identity.get("scope_id") == scope))):
                correlation.observe(run, authority, stored, assignment, facts, details, neighbors)
            elif address == correlation.address or any(p["address"] == correlation.address for p in neighbors):
                correlation.incomplete = True
        if older:
            continue
        if assessment:
            assessment["bound"] = bool(
                authority and identity and identity.get("scope_id") == scope
                and identity.get("device_address") == address
                and stored.get("accountability_capture", {}).get("status") == "validated"
            )
        source = dict(run=run, time=m.get("completed_at") or m.get("created_at"),
                      reporter=m.get("device_name") or m.get("device_address") or "Unnamed device",
                      address=address, digest=fingerprint,
                      assignment=assignment["assignment_id"] if assignment else None)
        context = {} if sid == scope else {"evidence_scope_id": sid}
        yield dict(**context, address=address, name=m.get("device_name") or m.get("device_address"),
                   platform=facts, roles=m.get("device_types") or [m.get("device_type") or ""],
                   declared=m.get("vendor"), kind="Upload" if m["operation"] == "manual_upload" else "Collection",
                   source=source, assessment=assessment)
        for peer in neighbors:
            yield dict(peer, **context, source=source)


def outcomes(db, scope, warnings):
    """Read the final collection state without returning requests, errors or secrets."""
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "device_contact_runs" not in tables:
        return {}
    from app.device_observations import _current_assignment
    retired = retired_encounter_ids(db, source_family=DEVICE_COLLECTION)
    history = {}
    for run, state, at, payload in db.execute("""
            SELECT run_id,state,completed_at,terminal_manifest_json FROM device_contact_runs
            WHERE operation_kind IN ('configuration_pull','interactive_configuration_pull')
              AND state IN ('complete','cancelled','failed') AND terminal_manifest_json IS NOT NULL
            ORDER BY completed_at DESC,run_id DESC LIMIT 1000"""):
        if run in retired:
            continue
        assignment = _current_assignment(db, run) if "device_scope_assignments" in tables else None
        if assignment and assignment["scope_id"] != scope:
            continue
        try:
            m = json.loads(payload)
            if not isinstance(m, dict):
                raise ValueError
            contact_scope = _collection_scope(m)
        except (TypeError, ValueError):
            warnings.add("Some collection history could not be verified. The list is partial.")
            continue
        if m.get("run_id") != run or contact_scope != scope:
            continue
        if "device_collection_authority" in tables:
            record = db.execute("SELECT state FROM device_collection_authority WHERE run_id=?", (run,)).fetchone()
            if record and record[0] != "active":
                continue
        if not _valid_report_labels(m) or any(
            m.get(key) is not None and not isinstance(m[key], expected)
            for key, expected in (("username", str), ("ssh_port", int),
                                  ("collection_profile_id", str), ("collection_profile_version", int))
        ):
            warnings.add("Some collection history could not be verified. The list is partial.")
            continue
        address = ip(m.get("device_address"))
        if not address:
            continue
        entries = history.setdefault(address, [])
        if len(entries) < 10:
            status = "Completed" if state == "complete" and m.get("status") == "completed" else (
                "Cancelled" if state == "cancelled" else "Failed")
            entries.append(dict(run=run, status=status, time=at, account=m.get("username"),
                                port=m.get("ssh_port"), profile=m.get("collection_profile_id"),
                                version=m.get("collection_profile_version"),
                                authentication_failed=m.get("failure_class") == "authentication_failed"))
    return history


def build(db, path, root, *, correlation=None, include_context=False):
    db.row_factory = sqlite3.Row
    setup = collection_safety_status_on_connection(db)
    scope = setup.get("scope")
    if not scope or not scope["active"]:
        if not include_context:
            return dict(scope=None, rows=[], warnings=["Review the active Network Scope in Mission Environment."])
        scope = None
    sid = scope["scope_id"] if scope else None
    other_scopes = {}
    if include_context:
        other_scopes = {key: label for key, label in db.execute(
            "SELECT scope_id, label FROM network_scopes WHERE active = 1") if key != sid}
    extra_warnings = set()
    boundary = current(db)
    enabled = bool(scope and boundary and boundary["enabled"])
    warnings = set(setup["missing_checks"])
    groups = {}
    def group(context, address, key):
        return groups.setdefault((context, address or key), dict(address=address, reports=[], profiles=[]))

    observations = reports(db, path, root, sid, warnings, correlation=correlation,
                           other_scopes=other_scopes, extra_warnings=extra_warnings)
    for i, observation in enumerate(observations):
        context = observation.pop("evidence_scope_id", sid)
        if i >= 5000:
            if correlation is not None:
                correlation.incomplete = True
            (warnings if context == sid else extra_warnings).add(
                "Only the first 5,000 observations are included. Review the source reports.")
            break
        group(context, observation["address"], str(i))["reports"].append(observation)
    for record in db.execute(_select_sql("v.version = r.active_version") +
                             " WHERE r.archived_at IS NULL ORDER BY r.active_name"):
        context = None
        try:
            profile = _snapshot(record)
            s = profile["settings"]
            if not isinstance(s, dict) or not isinstance(s.get("preferred_scope_id"), (str, type(None))):
                raise ValueError
            context = s.get("preferred_scope_id")
            if not context or (context != sid and context not in other_scopes):
                continue
            # Stored snapshots also have a display label. Always use the scope registry.
            s.pop("preferred_scope_label", None)
            s = _validated_settings_payload(s)
        except (ValueError, TypeError, KeyError):
            target_warnings = extra_warnings if context in other_scopes else warnings
            target_warnings.add("A saved device profile needs review. The list is partial.")
            continue
        if context != sid:
            # A profile is a label, never an account choice outside the reviewed context.
            row = group(context, ip(s["device_address"]), profile["profile_id"])
            row.setdefault("profile_labels", []).append(dict(
                label=s.get("device_name") or s.get("device_address"), vendor=s.get("vendor")))
            continue
        # Keep comparison inputs out of the planning and approval fingerprints.
        if correlation is not None and s["device_address"] == correlation.address:
            correlation.constraints.append(dict(
                id=profile["profile_id"], version=profile["version"], name=profile["name"],
                family=s["vendor"], roles=s.get("device_types") or []))
        group(sid, ip(s["device_address"]), profile["profile_id"])["profiles"].append(dict(
            id=profile["profile_id"], version=profile["version"], name=profile["name"],
            vendor=s["vendor"], account=s["username"], port=s["ssh_port"], label=s.get("device_name") or s.get("device_address")))
    if correlation is not None and warnings - set(setup["missing_checks"]):
        correlation.incomplete = True
    activity = outcomes(db, sid, warnings) if sid else {}
    lineage = retirement_cache_token_for_sources_on_connection(db, (DEVICE_COLLECTION,))
    for address in activity:
        group(sid, address, address)
    blocked = [ipaddress.ip_network(v, strict=False) for v in setup["no_strike"]["entries"]]
    allowed = [ipaddress.ip_network(v) for v in boundary["entries"]] if enabled else []
    rows = []
    for (context, _), row in groups.items():
        address, observations, profiles = row["address"], row["reports"], row["profiles"]
        peer = any(o["kind"] in ("LLDP", "CDP") for o in observations)
        names = [o["name"] for o in observations if o["name"]]
        facts = sorted({p for o in observations for p in o["platform"]})
        expected = {str(p["vendor"]).lower() for p in profiles}
        expected.update(str(o["declared"]).lower() for o in observations if o.get("declared"))
        conflict = len(expected | {p.lower() for p in facts}) > 1 or len({
            o["chassis"].casefold() for o in observations if o.get("chassis")}) > 1
        if context != sid:
            for observation in observations:
                observation.pop("assessment", None)
            labels = row.get("profile_labels", [])
            rows.append(dict(**row, name=next(iter(names), None) or (labels[0]["label"] if labels else None),
                             peer=peer, platforms=facts, conflict=conflict, history=[],
                             scope_id=context, scope_label=other_scopes[context], status="evidence",
                             reason="Evidence only. No account or approval carries over from this scope."))
            continue
        target = ipaddress.IPv4Address(address) if address else None
        if not setup["ready"]:
            status, reason = "blocked", "Mission Environment needs review"
        elif not target or target.is_multicast or target.is_unspecified or target.is_loopback or target.is_reserved:
            status, reason = "blocked", "Needs a usable management IPv4 address"
        elif any(target in net for net in blocked):
            status, reason = "blocked", "Global No-Strike"
        elif not enabled:
            status, reason = "blocked", "Device boundary is off"
        elif boundary["scope_id"] != sid or not any(target in net for net in allowed):
            status, reason = "blocked", "Outside the device boundary"
        elif warnings:
            status, reason = "blocked", "Incomplete review data"
        elif conflict:
            status, reason = "blocked", "Conflicting identity evidence"
        elif not peer:
            status, reason = "known", "No reported neighbor link"
        else:
            status, reason = "review", "Eligible for planning review"
        # Keep the existing planning decision fingerprint independent of classification.
        evidence = [o.pop("assessment") for o in observations if "assessment" in o]
        stamp = digest([scope["version"], sid, setup["review"], boundary, row])
        latest = db.execute("SELECT value_json FROM app_settings WHERE key GLOB ? ORDER BY key DESC LIMIT 1",
                            (f"device_review:{stamp}:*",)).fetchone() if peer else None
        decision = json.loads(latest[0]) if latest else None
        if status == "review" and decision and decision["approved"]:
            status, reason = "approved", "Approved for planning only"
        name = next(iter(names), None) or (profiles[0]["label"] if profiles else None)
        assessment = evidence[0] if len(evidence) == 1 else None
        if assessment:
            from app.device_configs import DEVICE_TYPES_BY_VENDOR
            choices = sorted(DEVICE_TYPES_BY_VENDOR.get(assessment["family"].lower(), ()))
            assessment["choices"] = choices
            if (status != "blocked" and assessment["bound"] and assessment["indicators"]
                    and set(assessment["indicators"]).issubset(choices)):
                token = digest(["classification:1", lineage, stamp, assessment])
                assessment["token"] = token
                previous = db.execute(
                    "SELECT value_json FROM app_settings WHERE key GLOB ? ORDER BY key DESC LIMIT 1",
                    (f"device_classification:{token}:*",),
                ).fetchone()
                assessment["decision"] = json.loads(previous[0]) if previous else None
        rows.append(dict(**row, assessment=assessment, name=name, peer=peer, platforms=facts, conflict=conflict,
                         history=activity.get(address, []),
                         fingerprint=stamp, decision=decision, status=status, reason=reason))
    rows.sort(key=lambda r: (["review", "approved", "known", "blocked", "evidence"].index(r["status"]),
                             int(ipaddress.IPv4Address(r["address"])) if r["address"] else 2**32))
    if include_context:
        for row in rows:
            if row["status"] != "evidence":
                row.update(scope_id=sid, scope_label=scope["label"])
        if not scope:
            extra_warnings.add("Review Mission Environment before planning a collection.")
    return dict(scope=scope["label"] if scope else None, scope_id=sid, rows=rows,
                warnings=sorted(warnings | extra_warnings), enabled=enabled)


def queue(path, root, *, change=None, actor=None, include_context=False):
    with connect_database(path, read_only=change is None) as db:
        # Keep file checks and parsing outside the writer transaction. Compare
        # data_version on the same connection, as in inventory_review.record.
        if change:
            version = db.execute("PRAGMA data_version").fetchone()[0]
        else:
            db.execute("BEGIN")
        # Decisions and inventory consumers always use the original, single-scope read.
        data = (build(db, path, root, include_context=True) if include_context and change is None
                else build(db, path, root))
        if change:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("PRAGMA data_version").fetchone()[0] != version:
                raise HTTPException(409, "Storage changed during review. Refresh the queue.")
        if isinstance(change, Classification):
            row = next((r for r in data["rows"]
                        if (r["assessment"] or {}).get("token") == change.token), None)
            if not row or not actor:
                raise HTTPException(409, "The evidence or scope changed. Refresh the queue.")
            proposal = row["assessment"]
            prior = proposal.get("decision") or {}
            roles = sorted(set(change.roles))
            if prior.get("revision", 0) != change.revision:
                raise HTTPException(409, "Another analyst changed the classification.")
            if (not change.reason.strip() or not change.reason.isprintable() or len(roles) != len(change.roles)
                    or not set(roles).issubset(proposal["choices"])
                    or (not change.confirm_unknown and (not proposal["make"] or not proposal["model"]))):
                raise HTTPException(422, "Check the roles, reason and unknown hardware confirmation.")
            now = datetime.now(timezone.utc).isoformat()
            source, = [o["source"] for o in row["reports"] if o["kind"] == "Collection"]
            decision = dict(revision=change.revision+1, actor=actor, time=now,
                            scope_id=data["scope_id"], address=row["address"], source=source,
                            observed={k: proposal[k] for k in ("family", "platform", "make", "model", "indicators")},
                            previous=prior.get("roles", sorted(proposal["indicators"])),
                            roles=roles, reason=change.reason.strip(), confirm_unknown=change.confirm_unknown)
            db.execute("INSERT INTO app_settings(key,value_json,updated_by,updated_at) VALUES(?,?,?,?)",
                       (f"device_classification:{change.token}:{decision['revision']:020d}",
                        json.dumps(decision), actor, now))
            return decision
        if change:
            row = next((r for r in data["rows"] if r["fingerprint"] == change.fingerprint), None)
            if (not row or row["status"] != ("review" if change.approve else "approved")
                    or (row["decision"] or {}).get("revision", 0) != change.revision):
                raise HTTPException(409, "Review changed or unavailable. Refresh the queue.")
            now = datetime.now(timezone.utc).isoformat()
            decision = dict(revision=change.revision+1, approved=change.approve, actor=actor, time=now,
                            address=row["address"], scope=data["scope"], fingerprint=change.fingerprint,
                            runs=sorted({o["source"]["run"] for o in row["reports"]}))
            db.execute("INSERT INTO app_settings(key,value_json,updated_by,updated_at) VALUES(?,?,?,?)",
                       (f"device_review:{change.fingerprint}:{decision['revision']:020d}",
                        json.dumps(decision), actor, now))
            return decision
        return data
