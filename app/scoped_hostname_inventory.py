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
from app.foundation_evidence import FoundationEvidenceConflict, _PRIMARY_CTE
from app.hostname_imports import arkime_parent_url, list_hostname_evidence
from app.nmap_evidence import NMAP_ENDPOINT_PARSER


# The scan part uses the same current assignment and assessment selection as
# the retained scope and endpoint views. Other evidence keeps its own identity.
_SOURCES = _PRIMARY_CTE.replace("assignment.scope_id = ?", "assignment.scope_id = :scope").replace(
    "assessment.parser_version = ?", "assessment.parser_version = :parser",
) + """
, retired AS (
    SELECT identity.source_family, identity.identity_namespace,
           identity.identity_value, identity.encounter_id
    FROM evidence_retirement_identities identity
    JOIN evidence_retirement_events event ON event.revision=identity.revision AND event.sealed=1
), scoped_scan AS (
    SELECT endpoint.address AS ip, 'nmap' AS kind, source.observation_id AS source_id,
           primary_links.assignment_id AS binding, assessment.assessment_id AS receipt,
           source.sha256, source.source_ref AS locator, source.source_kind AS label,
           COALESCE(assessment.assessed_at, source.observed_at) AS observed_at,
           receipt.facts_json, NULL AS hostname, NULL AS answer_index
    FROM primary_links
    JOIN entity_assessments assessment USING(assessment_id)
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
), scoped_session AS (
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
           'Device interface' AS label, assessment.recorded_at AS observed_at,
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
    SELECT * FROM scoped_scan
    UNION ALL
    SELECT source_ip,'arkime',import_id,observation_id,receipt_id,sha256,NULL,source_node,last_packet,NULL,NULL,NULL
    FROM scoped_session WHERE :ip='' OR source_ip=:ip
    UNION ALL
    SELECT destination_ip,'arkime',import_id,observation_id,receipt_id,sha256,NULL,source_node,last_packet,NULL,NULL,NULL
    FROM scoped_session WHERE (:ip='' OR destination_ip=:ip) AND destination_ip<>source_ip
    UNION ALL
    SELECT * FROM scoped_device
    UNION ALL
    SELECT json_extract(value,'$.ip'),'dns',json_extract(value,'$.evidence_id'),NULL,NULL,NULL,NULL,
           json_extract(value,'$.sensor'),json_extract(value,'$.observed_at'),NULL,
           json_extract(value,'$.hostname'),json_extract(value,'$.answer_index')
    FROM json_each(:dns)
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
           AND selection_is_active(latest.decision_id,latest.hostname,latest.context_json)))
  AND (:filter='all' OR (:filter='unnamed' AND names.name_count IS NULL
       AND NOT selection_is_active(latest.decision_id,latest.hostname,latest.context_json))
       OR (:filter='conflict' AND names.name_count>1))
ORDER BY endpoints.ip
LIMIT :limit OFFSET :offset
"""


def normalized_endpoint(value: str) -> str:
    return str(ipaddress.ip_address(value.strip()))


def _params(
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


def read_scope(db: sqlite3.Connection, scope_id: str) -> dict:
    row = db.execute("SELECT scope_id,label,version,active FROM network_scopes WHERE scope_id=?", (scope_id,)).fetchone()
    if row is None:
        raise KeyError("Network Scope not found")
    return dict(row)


def _revision(db: sqlite3.Connection, scope: dict, dns: str) -> str:
    # These diagnostic records are append-only. Retirement and reassignments
    # also invalidate pages. The witness only applies to the current read.
    tails = [
        db.execute(f"SELECT COALESCE(MAX(rowid),0) FROM {table}").fetchone()[0]
        for table in (
            "artifact_scope_assignments", "assessment_scope_assignment_links",
            "arkime_session_receipts", "device_interface_receipts", "device_scope_assignments",
            "scoped_hostname_decisions",
        )
    ]
    device_authority = [tuple(row) for row in db.execute("""
        SELECT authority.run_id, authority.state, authority.revision,
               authority.artifact_observation_id, authority.artifact_sha256
        FROM device_collection_authority authority
        WHERE authority.run_id IN (
            SELECT run_id FROM device_scope_assignments WHERE scope_id=?
        )
        ORDER BY authority.run_id
    """, (scope["scope_id"],))]
    value = [scope, tails, device_authority, retirement_authority_token(db), dns]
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
        params = _params(db, db_path, scope_id)
        revision = _revision(db, scope, params["dns"])
        if expected_revision is not None and revision != expected_revision:
            raise FoundationEvidenceConflict("Saved hostname evidence changed. Open the first page again.")
        selections = {}

        def read_selection(decision_id, hostname, context_json):
            if decision_id not in selections:
                selections[decision_id] = current_hostname_selection(db, db_path, {
                    "decision_id": decision_id, "hostname": hostname, "context_json": context_json,
                })
            return selections[decision_id]

        def selection_is_active(decision_id, hostname, context_json):
            return bool(decision_id and read_selection(decision_id, hostname, context_json)["status"] == "approved")

        # Only filtered selections and approvals visible on this page need
        # a fresh evidence check. Reuse the result when rendering those rows.
        db.create_function("selection_is_active", 3, selection_is_active)
        params.update(limit=limit, offset=offset, search=search.strip().casefold(), filter=filter)
        rows = db.execute(_SOURCES + _PAGE, params).fetchall()
        total = rows[0]["total"] if rows else 0
        if not rows and offset:
            row = db.execute(_SOURCES + _PAGE, dict(params, limit=1, offset=0)).fetchone()
            total = row["total"] if row else 0
        return {
            "scope": scope, "revision": revision, "total": total, "has_more": offset + len(rows) < total,
            "items": [{
                "ip": row["ip"], "name_count": row["name_count"], "last_observed": row["last_observed"],
                "selection": read_selection(row["decision_id"], row["hostname"], row["context_json"])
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
    anchor: dict | None = None,
) -> list[dict]:
    params = _params(db, db_path, scope_id, ip, anchor=anchor)
    params.update(limit=limit, offset=offset)
    exact = ""
    if anchor is not None:
        params.update({key: anchor[key] for key in ("kind", "source_id", "binding", "receipt", "answer_index")})
        exact = """WHERE kind=:kind AND source_id=:source_id AND binding IS :binding
                         AND receipt IS :receipt AND answer_index IS :answer_index"""
    rows = db.execute(_SOURCES + "SELECT * FROM observations " + exact + """
        ORDER BY CASE kind WHEN 'nmap' THEN 0 WHEN 'dns' THEN 1 WHEN 'device' THEN 2 ELSE 3 END,
                 nct_time_key(observed_at) DESC, source_id, receipt, answer_index
        LIMIT :limit OFFSET :offset
    """, params).fetchall()
    items = []
    for item in rows:
        row = dict(item)
        facts = json.loads(row.pop("facts_json") or "{}")
        names = {str(value["name"]).rstrip(".").casefold() for value in facts.get("hostnames", []) if value.get("name")}
        if row["hostname"]:
            names.add(row["hostname"])
        label, url = _evidence_url(row)
        row.update(names=sorted(names), source_label=label, source_url=url)
        if row["kind"] == "dns":
            row["review_url"] = "/hostnames?" + urlencode({
                "scope": scope_id, "evidence": row["source_id"], "answer": row["answer_index"],
            }) + "#scopedHostnameReview"
        items.append(row)
    return items
