"""Review retained DNS names against one short-name VyOS lease."""
from datetime import datetime
from decimal import Decimal
import json
from pathlib import Path
import re
import sqlite3

from app.database import connect_database
from app.evidence_retirement import require_retirement_authority
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, HOSTNAME_EVIDENCE_UPLOAD, NMAP_IMPORT, NMAP_SCAN_RUN
from app.foundation_evidence import FoundationEvidenceConflict, scoped_hostname_support
from app.hostname_imports import MAX_ARKIME_DNS_BYTES, _active_hostname_upload, dns_observation_window, read_scoped_dns_source
from app.hostname_network_evidence import network_hostname_support
from app.scoped_hostnames import (
    identity_revision, _current_rules, _dns_scan_support, _previous, _token, _verified_canonical_artifact, _verified_parent,
    match_scope_rule, normalize_hostname,
)
from app.vyos_lease_evidence import short_vyos_lease


def create_short_hostname_review_schema(db: sqlite3.Connection, db_path: Path) -> None:
    db.execute("""CREATE TABLE short_hostname_dns_sources (
        evidence_id TEXT PRIMARY KEY, parent_id TEXT,
        source_sha256 TEXT, manifest_sha256 TEXT
    )""")
    db.execute("""CREATE TABLE short_hostname_dns_answers (
        evidence_id TEXT NOT NULL REFERENCES short_hostname_dns_sources(evidence_id),
        answer_index INTEGER NOT NULL, ip TEXT NOT NULL, short_name TEXT NOT NULL,
        observed_at TEXT NOT NULL, hostname TEXT NOT NULL,
        PRIMARY KEY(evidence_id,answer_index)
    )""")
    db.execute("""CREATE INDEX short_hostname_dns_match
        ON short_hostname_dns_answers(ip,short_name,observed_at,evidence_id,answer_index)""")
    db.execute("""CREATE TABLE short_hostname_suspensions (
        decision_id TEXT PRIMARY KEY REFERENCES scoped_hostname_decisions(decision_id),
        source_family TEXT NOT NULL, evidence_id TEXT NOT NULL, answer_index INTEGER,
        reason TEXT NOT NULL, source_url TEXT NOT NULL
    )""")
    db.execute("""CREATE INDEX scoped_hostname_vyos_approved_ip ON scoped_hostname_decisions(ip)
        WHERE action='approved' AND json_extract(context_json, '$.vyos_lease.hostname') IS NOT NULL""")
    for table in ("short_hostname_dns_sources", "short_hostname_dns_answers", "short_hostname_suspensions"):
        for operation in ("UPDATE", "DELETE"):
            db.execute(f"""CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table}
                BEGIN SELECT RAISE(ABORT, 'Scoped DNS review records are immutable'); END""")
    _index_retained_dns(db, db_path)


def _index_retained_dns(db: sqlite3.Connection, db_path: Path) -> None:
    root = db_path.parent / "hostname-evidence"
    for folder in root.iterdir() if root.is_dir() else ():
        evidence_id = folder.name
        if not re.fullmatch(r"[a-f0-9]{32}", evidence_id) or not _active_hostname_upload(db, evidence_id):
            continue
        arkime = None
        path = folder / "manifest.json"
        try:
            if not folder.is_symlink() and not path.is_symlink() and path.stat().st_size <= MAX_ARKIME_DNS_BYTES:
                arkime = json.loads(path.read_bytes()).get("arkime_dns")
        except (OSError, ValueError, AttributeError, RecursionError):
            pass
        parent = arkime.get("parent") if isinstance(arkime, dict) else None
        if not parent and not (folder / f"uploaded-arkime-dns-{evidence_id}.json").exists():
            continue
        parent_id = parent.get("import_id") if isinstance(parent, dict) else None
        if parent_id and db.execute("SELECT 1 FROM evidence_retirement_events WHERE source_family=? AND encounter_id=? AND sealed=1",
                                    (ARKIME_SESSIONS_IMPORT, parent_id)).fetchone():
            continue
        try:
            records, source = read_scoped_dns_source(db, root, evidence_id)
            if not source["parent"] or not _verified_parent(db, db_path, source["parent"]):
                raise KeyError("The retained parent could not be verified")
        except (KeyError, ValueError):
            db.execute("INSERT INTO short_hostname_dns_sources(evidence_id,parent_id) VALUES (?,?)", (evidence_id, parent_id))
        else:
            _index_dns_source(db, records, source)


def _index_dns_source(db: sqlite3.Connection, records: list[dict], source: dict) -> None:
    db.execute("INSERT INTO short_hostname_dns_sources VALUES (?,?,?,?)",
               (source["evidence_id"], source["parent"]["import_id"], source["source_sha256"], source["manifest_sha256"]))
    rows = []
    for index, record in enumerate(records):
        try:
            name = normalize_hostname(record["hostname"])
        except ValueError:
            continue
        short, dot, _ = name.partition(".")
        if dot and record["observed_at"]:
            rows.append((source["evidence_id"], index, record["ip"], short, record["observed_at"], name))
    db.executemany("INSERT INTO short_hostname_dns_answers VALUES (?,?,?,?,?,?)", rows)


_RETAINED_DNS = """NOT EXISTS (SELECT 1 FROM evidence_retirement_events e WHERE e.sealed=1 AND
    ((e.source_family=? AND e.encounter_id=s.evidence_id) OR (e.source_family=? AND e.encounter_id=s.parent_id)))"""
_DNS_FAMILIES = (HOSTNAME_EVIDENCE_UPLOAD, ARKIME_SESSIONS_IMPORT)


def retained_dns_conflict(db: sqlite3.Connection, evidence_id: str) -> bool:
    return db.execute("SELECT 1 FROM short_hostname_dns_sources s WHERE s.evidence_id=? AND " + _RETAINED_DNS,
                      (evidence_id, *_DNS_FAMILIES)).fetchone() is not None


def _candidate_locators(db: sqlite3.Connection, lease: dict) -> tuple[list[sqlite3.Row], str | None]:
    incomplete = db.execute("SELECT evidence_id FROM short_hostname_dns_sources s WHERE source_sha256 IS NULL AND " + _RETAINED_DNS,
                            _DNS_FAMILIES).fetchone()
    if incomplete:
        return [], f"Saved DNS source {incomplete[0]} could not be verified. Check it in Evidence Library."
    locators = db.execute("""SELECT a.evidence_id,a.answer_index,s.source_sha256,s.manifest_sha256,a.hostname
        FROM short_hostname_dns_answers a JOIN short_hostname_dns_sources s USING(evidence_id)
        WHERE a.ip=? AND a.short_name=? AND ?<=a.observed_at AND a.observed_at<? AND """ + _RETAINED_DNS + """
        ORDER BY a.observed_at,a.evidence_id,a.answer_index LIMIT 25""",
        (lease["ip"], lease["hostname"], lease["valid_from"], lease["valid_until"], *_DNS_FAMILIES)).fetchall()
    if len(locators) > 24:
        return [], "More than 24 saved DNS answers match this lease window. The lease stays in Needs review."
    return locators, None


def short_hostname_suspension(db: sqlite3.Connection, decision_id: str) -> sqlite3.Row | None:
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='short_hostname_suspensions'").fetchone():
        return None
    return db.execute("""SELECT source_family,evidence_id,reason,source_url FROM short_hostname_suspensions
        WHERE decision_id=?""", (decision_id,)).fetchone()


def _observation_window(db: sqlite3.Connection, answer: dict, lease: dict) -> tuple[datetime, datetime] | None:
    window = dns_observation_window(db, answer) if answer["parent"] else None
    if not window:
        return None
    start, end = window
    if not datetime.fromisoformat(lease["valid_from"]) <= start <= end < datetime.fromisoformat(lease["valid_until"]):
        return None
    return start, end


def _answer_review(db: sqlite3.Connection, db_path: Path, lease: dict, answer: dict, rules: list[dict],
                   *, include_context: bool = True) -> dict:
    name = answer["hostname"]
    rule = match_scope_rule(name, rules)
    actual_scope = lease["binding"]["scope_id"]
    result = {"answer": answer, "rule": rule, "supporting": [], "conflicting": [], "unavailable_source_count": 0,
              "network_evidence": None, "approve_ready": False, "plausible": False}
    if not rule:
        return result | {"issue": "No active suffix rule agrees with this lease scope."}
    if rule["scope_id"] != actual_scope:
        return result | {"issue": f"The suffix rule points to {rule['scope_label']}."}
    window = _observation_window(db, answer, lease)
    if not window:
        return result | {"issue": "The full DNS observation must fall inside the verified lease window."}
    try:
        observations = scoped_hostname_support(
            db, answer["ip"], Decimal(str(window[0].timestamp())), observed_until=Decimal(str(window[1].timestamp())),
        )
    except FoundationEvidenceConflict as exc:
        return result | {"issue": str(exc), "unavailable_source_count": 1}
    for item in observations:
        same_scope = item["scope_id"] == actual_scope
        same_name = name in item["names"]
        if not same_scope and not same_name:
            continue
        source = item["source"]
        if not _verified_canonical_artifact(db_path, source["sha256"]):
            result["unavailable_source_count"] += 1
            continue
        if source["source_kind"] == "nmap_import":
            source["source_url"] = f"/api/nmap-observations/{source['observation_id']}/raw"
        if same_scope and any(candidate.split(".", 1)[0] == lease["hostname"] for candidate in item["names"]):
            result["plausible"] = True
        different_mac = same_scope and any(mac["mac"].lower() != lease["mac"].lower() for mac in item["macs"])
        alternate_name = same_scope and any(
            candidate != name and candidate.startswith(lease["hostname"] + ".") for candidate in item["names"]
        )
        if same_scope and same_name and not different_mac and not alternate_name:
            result["supporting"].append(item)
        if (item["names"] and same_scope != same_name) or different_mac or alternate_name:
            result["conflicting"].append(item)
    answer["verified_observation_end"] = window[1].isoformat()
    network = network_hostname_support(
        db, db_path, answer, actual_scope, comparison_lease=lease, include_context=include_context,
    )
    result["network_evidence"] = network
    if result["unavailable_source_count"] or network["overflow"]:
        issue = "Some scoped evidence could not be verified. Review the saved sources."
    elif result["conflicting"] or network["conflicting"]:
        issue = "Conflicting scoped evidence needs review."
    elif not result["supporting"]:
        issue = "A verified scoped Nmap source must show the full name and address for the DNS window."
    else:
        issue = None
    return result | {"issue": issue, "approve_ready": issue is None}


def short_hostname_review(db: sqlite3.Connection, db_path: Path, evidence_id: str, ordinal: int) -> dict:
    require_retirement_authority(db)
    lease = short_vyos_lease(db, db_path, evidence_id, ordinal)
    result = {"lease": lease, "candidates": [], "review": None}
    if lease["issue"]:
        return result | {"issue": lease["issue"]}
    evidence_dir = db_path.parent / "hostname-evidence"
    locators, incomplete = _candidate_locators(db, lease)
    if incomplete:
        return result | {"issue": incomplete}
    rules = _current_rules(db)
    groups = {}
    verified = {}
    for locator in locators:
        source_id, index, source_hash, manifest_hash, indexed_name = locator
        try:
            if source_id not in verified:
                records, source = read_scoped_dns_source(db, evidence_dir, source_id)
                if (not source["parent"] or source["source_sha256"] != source_hash
                        or source["manifest_sha256"] != manifest_hash or not _verified_parent(db, db_path, source["parent"])):
                    raise KeyError("The saved DNS source changed.")
                verified[source_id] = records, source
            records, source = verified[source_id]
            answer = records[index] | source | {"answer_index": index}
            answer["hostname"] = normalize_hostname(answer["hostname"])
            if (answer["hostname"] != indexed_name or answer["source"] != "dns" or answer["ip"] != lease["ip"]
                    or answer["hostname"].partition(".")[:2] != (lease["hostname"], ".")):
                raise ValueError("The selected sources no longer match.")
        except (KeyError, ValueError, IndexError):
            return result | {"issue": "A saved DNS original could not be verified. Reopen its source before approving."}
        groups.setdefault(answer["hostname"], []).append(_answer_review(db, db_path, lease, answer, rules))

    candidates = []
    ready = []
    plausible_names = set()
    for name, items in sorted(groups.items()):
        plausible = next((item for item in items if item["plausible"]), items[0])
        preferred = next((item for item in items if item["approve_ready"]), plausible)
        candidates.append(preferred | {"originals": [item["answer"] for item in items]})
        if preferred["approve_ready"]:
            ready.append(preferred)
        if any(item["plausible"] for item in items):
            plausible_names.add(name)
    if len(plausible_names) > 1:
        issue = "More than one full name has plausible evidence in this scope. Review the original sources."
    elif len(ready) != 1:
        issue = "No saved answer meets all checks for this lease. Review the sources below." if candidates else (
            "No matching saved Arkime DNS answer was found for this address and short name."
        )
    elif any(item["unavailable_source_count"] or (item["network_evidence"] or {}).get("overflow")
             for items in groups.values() for item in items):
        issue = "The saved sources could not all be verified. The lease stays in Needs review."
    else:
        scope_id = lease["binding"]["scope_id"]
        revision, previous = _previous(db, scope_id, lease["ip"])
        review = ready[0] | {"identity_revision": identity_revision(db, db_path, scope_id, lease["ip"]),
                             "vyos_lease": lease, "revision": revision, "previous": previous}
        return result | {"candidates": candidates, "review": review, "issue": None}
    return result | {"candidates": candidates, "issue": issue}


def review_short_hostname(db_path: Path, evidence_id: str, ordinal: int) -> dict:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        result = short_hostname_review(db, db_path, evidence_id, ordinal)
    if result["review"]:
        review = result["review"]
        result["review"] = review | {"review_token": _token(review)}
    return result


def index_and_check_new_dns(
    db: sqlite3.Connection, db_path: Path, evidence_dir: Path, saved: dict,
) -> None:
    """Remember a later verified conflicting DNS answer before it can be retired."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='short_hostname_suspensions'").fetchone():
        return
    records, source = read_scoped_dns_source(db, evidence_dir, saved["evidence_id"])
    if not source["parent"] or not _verified_parent(db, db_path, source["parent"]):
        raise KeyError("The saved DNS parent could not be verified.")
    _index_dns_source(db, records, source)
    rules = None
    for index, candidate in enumerate(records):
        try:
            name = normalize_hostname(candidate["hostname"])
        except ValueError:
            continue
        short, dot, _ = name.partition(".")
        if not dot:
            continue
        decisions = db.execute("""SELECT d.decision_id,d.context_json FROM scoped_hostname_decisions d
            WHERE d.action='approved' AND d.ip=? AND d.hostname<>?
              AND json_extract(d.context_json, '$.vyos_lease.hostname') IS NOT NULL
              AND json_extract(d.context_json, '$.vyos_lease.hostname')=?
              AND NOT EXISTS(SELECT 1 FROM scoped_hostname_decisions newer
                    WHERE newer.scope_id=d.scope_id AND newer.ip=d.ip
                      AND newer.action='approved' AND newer.revision>d.revision)
              AND NOT EXISTS(SELECT 1 FROM short_hostname_suspensions saved WHERE saved.decision_id=d.decision_id)
        """, (candidate["ip"], name, short)).fetchall()
        if not decisions:
            continue
        answer = candidate | source | {"answer_index": index, "hostname": name}
        if rules is None:
            rules = _current_rules(db)
        for decision_id, payload in decisions:
            lease = json.loads(payload)["vyos_lease"]
            try:
                current = short_vyos_lease(db, db_path, lease["evidence_id"], lease["ordinal"])
            except KeyError:
                continue
            if current != lease:
                continue
            result = _answer_review(db, db_path, lease, answer, rules)
            if result["plausible"]:
                db.execute("INSERT INTO short_hostname_suspensions VALUES (?,?,?,?,?,?)", (
                    decision_id, HOSTNAME_EVIDENCE_UPLOAD, answer["evidence_id"], index,
                    f"A later scoped DNS answer reported {name}.", answer["evidence_url"],
                ))


def _record_dns_scan_conflict(db, db_path, decision_id, context, observation_id):
    """Reuse the scan suspension ledger for full names, including lease-first reviews."""
    answer, scope_id = context["answer"], context["rule"]["scope_id"]
    try:
        matching, conflicting, _, unnamed = _dns_scan_support(db, db_path, answer, scope_id)
    except FoundationEvidenceConflict:
        return  # An unavailable interval is not proof of a new conflict.
    item = next((entry for entry in conflicting if entry["source"]["observation_id"] == observation_id), None)
    reason = "A later scoped Nmap observation conflicts with this hostname decision."
    if item is None:
        item = next((entry for entry in matching + unnamed if entry["source"]["observation_id"] == observation_id), None)
        if not item or not item["macs"]:
            return
        network = network_hostname_support(db, db_path, answer, scope_id, include_context=False, scan_support=[item])
        if not any(lease.get("scan_mac_conflict") for lease in network["conflicting"]):
            return
        reason = "A later scoped Nmap observation disagrees with the DHCP lease MAC."
    source = item["source"]
    family = NMAP_IMPORT if source["source_kind"] == "nmap_import" else NMAP_SCAN_RUN
    db.execute("INSERT INTO short_hostname_suspensions VALUES (?,?,?,?,?,?)", (
        decision_id, family, observation_id, None, reason, source["source_url"],
    ))


def suspend_for_new_nmap_observation(
    db: sqlite3.Connection, db_path: Path, assessment_id: str, observation_id: str,
) -> None:
    """Capture conflicts while a new scoped observation is still retained."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='short_hostname_suspensions'").fetchone():
        return
    decisions = db.execute("""SELECT DISTINCT d.decision_id,d.context_json
        FROM endpoint_receipts r JOIN endpoint_entities e ON e.entity_id=r.host_id
        JOIN scoped_hostname_decisions d ON d.ip=e.address
        WHERE r.assessment_id=? AND d.action='approved'
          AND json_extract(d.context_json, '$.answer.ip') IS NOT NULL
          AND NOT EXISTS(SELECT 1 FROM scoped_hostname_decisions newer
              WHERE newer.scope_id=d.scope_id AND newer.ip=d.ip
                AND newer.action='approved' AND newer.revision>d.revision)
          AND NOT EXISTS(SELECT 1 FROM short_hostname_suspensions saved WHERE saved.decision_id=d.decision_id)
    """, (assessment_id,)).fetchall()
    if not decisions:
        return
    original_factory = db.row_factory
    db.row_factory = sqlite3.Row
    try:
        rules = _current_rules(db)
        for decision_id, payload in decisions:
            context = json.loads(payload)
            if not context.get("vyos_lease"):
                _record_dns_scan_conflict(db, db_path, decision_id, context, observation_id)
                continue
            lease = context["vyos_lease"]
            try:
                current = short_vyos_lease(db, db_path, lease["evidence_id"], lease["ordinal"])
            except KeyError:
                continue
            if current != lease:
                continue
            result = _answer_review(db, db_path, lease, context["answer"], rules, include_context=False)
            for item in result["conflicting"]:
                source = item["source"]
                if source["observation_id"] != observation_id:
                    continue
                family = NMAP_IMPORT if source["source_kind"] == "nmap_import" else NMAP_SCAN_RUN
                db.execute("INSERT INTO short_hostname_suspensions VALUES (?,?,?,?,?,?)", (
                    decision_id, family, observation_id, None,
                    "A later scoped Nmap observation conflicts with this hostname decision.", source["source_url"],
                ))
                break
            else:
                alternate = db.execute("""SELECT 1 FROM short_hostname_dns_answers
                    WHERE ip=? AND short_name=? AND ?<=observed_at AND observed_at<? AND hostname<>? LIMIT 1""",
                    (lease["ip"], lease["hostname"], lease["valid_from"], lease["valid_until"],
                     context["answer"]["hostname"])).fetchone()
                if not alternate:
                    continue
                review = short_hostname_review(db, db_path, lease["evidence_id"], lease["ordinal"])
                competitor = next((candidate["answer"] for candidate in review["candidates"]
                                   if candidate["plausible"] and candidate["answer"]["hostname"] != context["answer"]["hostname"]), None)
                if competitor:
                    db.execute("INSERT INTO short_hostname_suspensions VALUES (?,?,?,?,?,?)", (
                        decision_id, HOSTNAME_EVIDENCE_UPLOAD, competitor["evidence_id"], competitor["answer_index"],
                        f"Later scoped evidence corroborated a competing DNS name, {competitor['hostname']}.",
                        competitor["evidence_url"],
                    ))
    finally:
        db.row_factory = original_factory
