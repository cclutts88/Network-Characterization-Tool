"""Read the saved address and name evidence attached to one Network Scope."""
from __future__ import annotations

from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import sqlite3
from urllib.parse import quote, urlencode

from app.database import connect_database
from app.evidence_retirement import retirement_authority_token
from app.foundation_evidence import FoundationEvidenceConflict, _PRIMARY_CTE, _reported_macs
from app.hostname_imports import arkime_parent_url, list_hostname_evidence
from app.nmap_evidence import NMAP_ENDPOINT_PARSER
from typing import NamedTuple
from app.evidence_time import time_key


# The scan part uses the same current assignment and assessment selection as
# the retained scope and endpoint views. Other evidence keeps its own identity.
_SCAN_SOURCES = _PRIMARY_CTE.replace("assignment.scope_id = ?", "assignment.scope_id = :scope").replace(
    "assessment.parser_version = ?", "assessment.parser_version = :parser",
) + """
, retired AS (
    SELECT identity.source_family, identity.identity_namespace,
           identity.identity_value, identity.encounter_id
    FROM evidence_retirement_identities identity
    JOIN evidence_retirement_events event ON event.revision=identity.revision AND event.sealed=1
), scan_times AS MATERIALIZED (
    -- Evaluate completion once per report, not once per host in a large report.
    SELECT primary_links.assignment_id, assessment.assessment_id, assessment.artifact_observation_id,
           json_type(assessment.payload_json,'$.facts.coverage.completion.successful')='true' AS completed
    FROM primary_links
    JOIN entity_assessments assessment USING(assessment_id)
    WHERE :ip='' OR assessment.assessment_id IN (
        SELECT r.assessment_id FROM endpoint_entities e JOIN endpoint_receipts r ON r.host_id=e.entity_id
        WHERE e.scope_id=:scope AND e.address=:ip
    )
), scoped_scan AS (
    SELECT endpoint.address AS ip, 'nmap' AS kind, source.observation_id AS source_id,
           assessment.assignment_id AS binding, assessment.assessment_id AS receipt,
           source.sha256, source.source_ref AS locator, source.source_kind AS label,
           CASE WHEN assessment.completed
                 AND json_type(receipt.facts_json,'$.port_coverage.collection_interval.eligible')='true'
                THEN json_extract(receipt.facts_json,'$.evidence_time.host_end.utc') END AS observed_at,
           receipt.facts_json, NULL AS hostname, NULL AS answer_index
    FROM scan_times assessment
    JOIN endpoint_receipts receipt USING(assessment_id)
    JOIN endpoint_entities endpoint ON endpoint.entity_id=receipt.host_id
      AND endpoint.scope_id=:scope
    JOIN artifact_observations source ON source.observation_id=assessment.artifact_observation_id
    WHERE source.source_kind IN ('nmap_scan','nmap_import')
      AND (:ip='' OR endpoint.address=:ip)
      AND NOT EXISTS (
          SELECT 1 FROM retired WHERE identity_value=source.observation_id
            AND ((source.source_kind='nmap_scan' AND source_family='nmap_scan_run'
                  AND identity_namespace='artifact_observation:' || source.observation_id)
              OR (source.source_kind='nmap_import' AND source_family='nmap_import'
                  AND identity_namespace='encounter_id'))
      )
)"""

_SOURCES = _SCAN_SOURCES + """
, signals AS (
    SELECT * FROM scoped_scan
    UNION ALL
    SELECT json_extract(value,'$.ip'),'dns',json_extract(value,'$.evidence_id'),NULL,NULL,NULL,NULL,
           json_extract(value,'$.sensor'),json_extract(value,'$.verified_observation_end'),
           json_object('dns_start',json_extract(value,'$.observed_at')),
           json_extract(value,'$.hostname'),json_extract(value,'$.answer_index')
    FROM json_each(:dns)
)
, scoped_session AS (
    SELECT session.import_id, session.receipt_id, session.source_ip, session.destination_ip,
           session.source_node, session.last_packet, imported.observation_id, source.sha256
    FROM arkime_imports imported
    JOIN arkime_session_receipts session USING(import_id)
    JOIN artifact_observations source ON source.observation_id=imported.observation_id
    WHERE imported.scope_id=:scope
      AND (:ip='' OR session.source_ip=:ip OR session.destination_ip=:ip)
      AND NOT EXISTS (
          SELECT 1 FROM retired WHERE source_family='arkime_sessions_import' AND encounter_id=imported.import_id
      )
), scoped_device AS (
    SELECT receipt.address AS ip, 'device' AS kind, assessment.run_id AS source_id,
           assignment.assignment_id AS binding, receipt.receipt_id AS receipt,
           assessment.configuration_sha256 AS sha256, assessment.configuration_filename AS locator,
           'Device interface' AS label, NULL AS observed_at,
           NULL AS facts_json, NULL AS hostname, NULL AS answer_index
    FROM device_scope_assignments assignment
    JOIN device_interface_assessments assessment USING(assignment_id)
    JOIN device_interface_receipts receipt USING(assessment_id)
    JOIN device_collection_authority authority ON authority.run_id=assignment.run_id
      AND authority.state='active' AND authority.revision=assignment.authority_revision
      AND authority.artifact_observation_id=assessment.configuration_observation_id
      AND authority.artifact_sha256=assessment.configuration_sha256
    WHERE assignment.scope_id=:scope AND assessment.scope_id=:scope
      AND (:ip='' OR receipt.address=:ip)
      AND NOT EXISTS (SELECT 1 FROM device_scope_assignments newer
                      WHERE newer.supersedes_assignment_id=assignment.assignment_id)
      AND NOT EXISTS (
          SELECT 1 FROM retired WHERE source_family='device_collection' AND encounter_id=assessment.run_id
      )
), observations AS (
    SELECT * FROM signals
    UNION ALL
    SELECT source_ip,'arkime',import_id,observation_id,receipt_id,sha256,NULL,source_node,last_packet,NULL,NULL,NULL
    FROM scoped_session WHERE :ip='' OR source_ip=:ip
    UNION ALL
    SELECT destination_ip,'arkime',import_id,observation_id,receipt_id,sha256,NULL,source_node,last_packet,NULL,NULL,NULL
    FROM scoped_session WHERE (:ip='' OR destination_ip=:ip) AND destination_ip<>source_ip
    UNION ALL
    SELECT * FROM scoped_device
)
"""

_PAGE = """
, observed_names AS (
    SELECT ip, lower(rtrim(hostname,'.')) AS name FROM observations WHERE hostname IS NOT NULL
    UNION
    SELECT source.ip, lower(rtrim(json_extract(name.value,'$.name'),'.'))
    FROM scoped_scan source JOIN json_each(source.facts_json,'$.hostnames') name
    WHERE json_type(name.value,'$.name')='text'
), names AS (
    SELECT ip, count(*) AS name_count, max(instr(name,:search)>0) AS matches
    FROM observed_names WHERE name<>'' GROUP BY ip
), endpoints AS (
    SELECT ip, CASE WHEN max(nct_time_key(observed_at)) <> '' THEN observed_at END AS last_observed
    FROM observations GROUP BY ip
), latest AS (
    SELECT decision.* FROM scoped_hostname_decisions decision
    WHERE scope_id=:scope AND action='approved'
      AND NOT EXISTS (SELECT 1 FROM scoped_hostname_decisions later
                      WHERE later.scope_id=:scope AND later.ip=decision.ip
                        AND later.action='approved' AND later.revision>decision.revision)
)
SELECT endpoints.*, COALESCE(names.name_count,0) AS name_count,
       latest.context_json, latest.hostname, latest.decision_id, latest.revision, COUNT(*) OVER() AS total
FROM endpoints LEFT JOIN names USING(ip) LEFT JOIN latest USING(ip)
WHERE (:search='' OR instr(endpoints.ip,:search)>0 OR names.matches=1
       OR (instr(latest.hostname,:search)>0
           AND selection_is_active(endpoints.ip,latest.decision_id,latest.hostname,latest.context_json)))
  AND (:filter='all' OR (:filter='unnamed' AND names.name_count IS NULL
       AND NOT selection_is_active(endpoints.ip,latest.decision_id,latest.hostname,latest.context_json))
       OR (:filter='conflict' AND identity_conflict(endpoints.ip,latest.decision_id,latest.hostname,latest.context_json)))
ORDER BY endpoints.ip
LIMIT :limit OFFSET :offset
"""


def normalized_endpoint(value: str) -> str:
    return str(ipaddress.ip_address(value.strip()))


def inventory_params(
    db: sqlite3.Connection, db_path: Path, scope_id: str, ip: str = "", *,
    anchor: dict | None = None,
) -> dict:
    dns = []
    if anchor is None or anchor["kind"] == "dns":
        dns = list_hostname_evidence(
            db_path.parent / "hostname-evidence", arkime_scope_id=scope_id, connection=db,
            evidence_id=anchor["source_id"] if anchor else None,
        )
    return {
        "scope": scope_id, "parser": NMAP_ENDPOINT_PARSER, "ip": ip,
        "dns": json.dumps([row for row in dns if not ip or row["ip"] == ip], sort_keys=True),
    }


def _signals(row):
    names = {str(value["name"]).rstrip(".").casefold() for value in json.loads(row["names_json"] or "[]")
             if value.get("name")}
    if row["hostname"]:
        names.add(row["hostname"].rstrip(".").casefold())
    macs = {item["mac"].upper() for item in _reported_macs({"addresses": json.loads(row["addresses_json"] or "[]")})}
    return sorted(names), sorted(macs)


# Use only address-bound fields. A DNS session's link participants are not
# evidence of the answer's MAC. Never order by receipt or processing time.
_IDENTITY_FIELDS = """
    json_extract(facts_json,'$.hostnames') AS names_json,
    json_extract(facts_json,'$.addresses') AS addresses_json,
    CASE WHEN kind='dns' THEN json_extract(facts_json,'$.dns_start')
         WHEN observed_at IS NOT NULL THEN json_extract(facts_json,'$.evidence_time.host_start.utc') END AS started_at,
    json_extract(facts_json,'$.presence.classification') AS presence
"""


class IdentitySignal(NamedTuple):
    source_id: str
    receipt: str | None
    answer_index: int | None
    start: str
    end: str
    names: list[str]
    macs: list[str]


def scan_observation_windows(db_path, selected):
    """Resolve only the selected XML encounters. A receipt date is not a host observation."""
    by_scope = {}
    for source_id, scope in selected:
        if source_id and scope:
            by_scope.setdefault(scope, []).append(source_id)
    windows = {}
    if not by_scope:
        return windows
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='endpoint_receipts'").fetchone():
            return windows
        query = _SCAN_SOURCES + """
            SELECT source_id, ip, json_extract(facts_json,'$.evidence_time.host_start.utc'), observed_at
            FROM scoped_scan WHERE source_id IN (SELECT value FROM json_each(:chosen))
            AND json_extract(facts_json,'$.presence.classification')='confirmed'
        """
        for scope, ids in by_scope.items():
            params = dict(ip="", scope=scope, parser=NMAP_ENDPOINT_PARSER, chosen=json.dumps(ids))
            for source_id, ip, start, end in db.execute(query, params):
                if time_key(start) and time_key(start) < time_key(end):
                    windows.setdefault(source_id, {})[ip] = (start, end)
    return windows


def identity_observations(db, params, addresses, *, scan_sources=None):
    """Batch identity signals for the requested addresses across all source pages."""
    result = {ip: [] for ip in addresses}
    if not result:
        return result
    # DNS and lease-only scopes can predate the first registered scan.
    for answer in json.loads(params["dns"]):
        if answer["ip"] in result and answer.get("hostname"):
            instant = time_key(answer.get("observed_at"))
            result[answer["ip"]].append(IdentitySignal(answer["evidence_id"], None, answer["answer_index"],
                                         instant, time_key(answer.get("verified_observation_end")),
                                         [answer["hostname"].rstrip(".").casefold()], []))
    if not db.execute("SELECT 1 FROM endpoint_entities WHERE scope_id=? LIMIT 1", (params["scope"],)).fetchone():
        return result
    query = _SCAN_SOURCES + """SELECT ip,kind,source_id,receipt,answer_index,observed_at,hostname,label,locator,sha256,
        """ + _IDENTITY_FIELDS + """
        FROM scoped_scan WHERE ip IN (SELECT value FROM json_each(:addresses))
        ORDER BY ip,source_id,receipt,answer_index"""
    for row in db.execute(query, dict(params, addresses=json.dumps(list(result)))):
        if row["presence"] != "confirmed":
            continue
        if scan_sources is not None:
            # Keep source locators outside the immutable review-token inputs.
            scan_sources[row["source_id"]] = (
                row["label"], row["locator"] if row["label"] == "nmap_scan" else row["sha256"]
            )
        names, macs = _signals(row)
        end = time_key(row["observed_at"])
        start = time_key(row["started_at"])
        result[row["ip"]].append(IdentitySignal(row["source_id"], row["receipt"], row["answer_index"],
                                  start, end, names, macs))
    return result


def review_reference(records, context):
    answer = (context or {}).get("answer")
    if answer:
        # Only the reviewed address binding is a hardware baseline. The DNS
        # session endpoints can be a resolver or a gateway on another segment.
        lease = context.get("required_lease") or context.get("vyos_lease")
        macs = {item["mac"].upper() for scan in context.get("supporting", ()) for item in scan["macs"]}
        if lease:
            macs.add(lease["mac"].upper())
        else:
            macs.update(context.get("confirmed_lease_macs", []))
        return IdentitySignal(answer["evidence_id"], None, answer["answer_index"],
                              time_key(answer.get("observed_at")), time_key(answer.get("verified_observation_end")),
                              [answer["hostname"].casefold()], sorted(macs))
    anchor = (context or {}).get("anchor")
    if anchor:
        return next((item for item in records if item[:3] == (
            anchor["source_id"], anchor["receipt"], anchor["answer_index"])), None)
    return None


def identity_assessment(records, context=None, hostname=None):
    """Compare source intervals to the actual reviewed source, never the approval date."""
    answer = (context or {}).get("answer", {})
    reference = review_reference(records, context)
    start = end = time_key(answer.get("observed_at"))
    names = {hostname.casefold()} if hostname else set()
    macs = set()
    if reference:
        start, end = reference.start, reference.end
        names.update(reference.names)  # A manual alias need not match the original PTR.
        macs.update(reference.macs)
    relevant = []
    for item in records:
        if item is reference or not (item.names or item.macs):
            continue
        if start and end and item.start and item.end and item.end < start:
            continue  # Late import of an entirely earlier interval.
        relevant.append(item)
    changes = set()
    unknown = overlap = False
    for _, _, _, first, last, seen_names, seen_macs in relevant:
        conflict = False
        for baseline, observed, field in ((names, seen_names, "name"), (macs, seen_macs, "mac")):
            if not observed:
                continue
            if not baseline:
                baseline.update(observed)
                different = len(baseline) > 1
            else:
                different = not baseline.issuperset(observed)
            if different:
                changes.add(field)
                conflict = True
        if conflict:
            unknown |= not (first and last and start and end)
            overlap |= bool(first and end and first <= end)
    if not changes:
        return None
    if context and unknown:
        return "Order unknown"
    if context and overlap:
        return "Overlapping observations"
    if len(changes) == 2:
        return "Possible address reuse"
    return "Check new MAC" if "mac" in changes else "Conflicting names"


def read_scope(db: sqlite3.Connection, scope_id: str) -> dict:
    row = db.execute("SELECT scope_id,label,version,active FROM network_scopes WHERE scope_id=?", (scope_id,)).fetchone()
    if row is None:
        raise KeyError("Network Scope not found")
    return dict(row)


def hostname_page_revision(db: sqlite3.Connection, scope: dict | None = None, dns: str = "") -> str:
    """Witness shared decision inputs in the same read transaction as the requested page."""
    # Older installations can lack optional sources. A new table also changes this witness.
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    tails = {
        table: db.execute(f"SELECT COALESCE(MAX(rowid),0) FROM {table}").fetchone()[0]
        for table in (
            "artifact_scope_assignments", "assessment_scope_assignment_links",
            "arkime_session_receipts", "device_interface_receipts", "device_scope_assignments",
            "scoped_hostname_decisions", "hostname_scope_rules", "saved_network_scope_associations",
            "hostname_network_exports", "hostname_network_suspensions", "hostname_vyos_bindings",
            "short_hostname_dns_sources", "short_hostname_suspensions",
        ) if table in tables
    }
    # A competing claim in another scope can suspend the same name or address.
    scopes = [tuple(row) for row in db.execute(
        "SELECT scope_id,version,active FROM network_scopes ORDER BY scope_id"
    )]
    networks = [tuple(row) for row in db.execute(
        "SELECT saved_network_id,cidr,active FROM saved_networks ORDER BY saved_network_id"
    )] if "saved_networks" in tables and "hostname_network_exports" in tables else []
    device_authority = [tuple(row) for row in db.execute("""
        SELECT authority.run_id, authority.state, authority.revision,
               authority.artifact_observation_id, authority.artifact_sha256
        FROM device_collection_authority authority
        WHERE authority.run_id IN (
            SELECT run_id FROM device_scope_assignments WHERE :scope IS NULL OR scope_id=:scope
        )
        ORDER BY authority.run_id
    """, {"scope": scope["scope_id"] if scope else None})] if {
        "device_collection_authority", "device_scope_assignments"
    } <= tables else []
    value = [scope, tails, scopes, networks, device_authority, retirement_authority_token(db), dns]
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def page_scoped_hostnames(
    db_path: Path, scope_id: str, *, limit: int, offset: int, search: str, filter: str,
    expected_revision: str | None = None,
) -> dict:
    from app.scoped_hostnames import current_hostname_selection

    if filter not in {"all", "unnamed", "conflict"}:
        raise ValueError("Choose a supported hostname filter.")
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        scope = read_scope(db, scope_id)
        params = inventory_params(db, db_path, scope_id)
        revision = hostname_page_revision(db, scope, params["dns"])
        if expected_revision is not None and revision != expected_revision:
            raise FoundationEvidenceConflict("Saved hostname evidence changed. Open the first page again.")
        selections = {}
        signals = {}

        def read_selection(ip, decision_id, hostname, context_json):
            if decision_id not in selections:
                selections[decision_id] = current_hostname_selection(db, db_path, {
                    "ip": ip, "scope_id": scope_id, "decision_id": decision_id, "hostname": hostname, "context_json": context_json,
                }, signals=signals.get(ip))
            return selections[decision_id]

        def selection_is_active(ip, decision_id, hostname, context_json):
            return bool(decision_id and read_selection(ip, decision_id, hostname, context_json)["status"] == "approved")

        # Only filtered selections and approvals visible on this page need
        # a fresh evidence check. Reuse the result when rendering those rows.
        def identity_conflict(ip, decision_id, hostname, context_json):
            if decision_id:
                return read_selection(ip, decision_id, hostname, context_json)["status"] != "approved"
            return bool(identity_assessment(signals.get(ip, [])))

        db.create_function("selection_is_active", 4, selection_is_active)
        db.create_function("identity_conflict", 4, identity_conflict)
        if filter == "conflict":
            addresses = db.execute(_SOURCES + "SELECT DISTINCT ip FROM signals", params)
            signals.update(identity_observations(db, params, (row[0] for row in addresses)))
        params.update(limit=limit, offset=offset, search=search.strip().casefold(), filter=filter)
        rows = db.execute(_SOURCES + _PAGE, params).fetchall()
        signals.update(identity_observations(db, params, [r["ip"] for r in rows if r["ip"] not in signals]))
        total = rows[0]["total"] if rows else 0
        if not rows and offset:
            row = db.execute(_SOURCES + _PAGE, dict(params, limit=1, offset=0)).fetchone()
            total = row["total"] if row else 0
        return {
            "scope": scope, "revision": revision, "total": total, "has_more": offset + len(rows) < total,
            "items": [{
                "ip": row["ip"], "name_count": row["name_count"], "last_observed": row["last_observed"],
                "assessment": identity_assessment(signals[row["ip"]]) if not row["decision_id"] else None,
                "selection": read_selection(row["ip"], row["decision_id"], row["hostname"], row["context_json"])
                if row["decision_id"] else None,
            } for row in rows],
        }


def _evidence_url(row: dict) -> tuple[str, str]:
    kind = row["kind"]
    source = quote(row["source_id"], safe="")
    if kind == "nmap":
        if row["label"] == "nmap_scan":
            return "Saved Nmap scan", f"/api/scan-runs/{quote(row['locator'], safe='')}/artifacts/xml"
        return "Imported Nmap scan", f"/api/nmap-observations/{source}/raw"
    if kind == "arkime":
        return "Arkime session", arkime_parent_url({"import_id": row["source_id"], "receipt_id": row["receipt"]})
    if kind == "device":
        return "Saved device interface", f"/api/device-configs/{source}/files/{quote(row['locator'], safe='')}"
    return "Arkime DNS answer", f"/api/hostnames/evidence/{source}/file"


def address_sources(
    db: sqlite3.Connection, db_path: Path, scope_id: str, ip: str, *, limit: int = 25, offset: int = 0,
    anchor: dict | None = None, chronological=False, params=None,
) -> list[dict]:
    params = dict(params or inventory_params(db, db_path, scope_id, ip, anchor=anchor))
    params.update(limit=limit, offset=offset)
    exact = ""
    if not chronological and anchor is None:
        exact = "WHERE kind <> 'nmap' OR json_extract(facts_json,'$.presence.classification')='confirmed'"
    if anchor is not None:
        params.update({key: anchor[key] for key in ("kind", "source_id", "binding", "receipt", "answer_index")})
        exact = """WHERE kind=:kind AND source_id=:source_id AND binding IS :binding
                         AND receipt IS :receipt AND answer_index IS :answer_index"""
    order = ("nct_time_key(observed_at)='', nct_time_key(observed_at)" if chronological else
             "CASE kind WHEN 'nmap' THEN 0 WHEN 'dns' THEN 1 WHEN 'device' THEN 2 ELSE 3 END, nct_time_key(observed_at) DESC")
    rows = db.execute(_SOURCES + "SELECT *, " + _IDENTITY_FIELDS + " FROM observations " + exact + " ORDER BY " + order + """
                 , source_id, receipt, answer_index
        LIMIT :limit OFFSET :offset
    """, params).fetchall()
    items = []
    for item in rows:
        row = dict(item)
        names, macs = _signals(row)
        for key in ("facts_json", "names_json", "addresses_json"):
            row.pop(key)
        row["macs"] = macs
        if not time_key(row["observed_at"]):
            row["observed_at"] = None
        label, url = _evidence_url(row)
        row.update(names=sorted(names), source_label=label, source_url=url)
        if row["kind"] == "dns":
            row["review_url"] = "/hostnames?" + urlencode({
                "scope": scope_id, "evidence": row["source_id"], "answer": row["answer_index"],
            }) + "#scopedHostnameReview"
        items.append(row)
    return items
