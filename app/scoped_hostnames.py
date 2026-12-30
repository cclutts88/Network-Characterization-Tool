"""Reviewed names for exact, scoped address endpoints."""
from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from functools import lru_cache
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
from uuid import uuid4
from urllib.parse import urlencode

from app.artifacts import artifact_root_for, canonical_artifact_path, sha256_file
from app.auth import auth_enabled, session_identity
from app.database import connect_database
from app.evidence_maintenance import evidence_mutation
from app.evidence_retirement import (
    RetiredEvidenceDependency, require_artifact_observation_authority, require_retirement_authority, retired_dependency,
)
from app.evidence_retirement_sources import HOSTNAME_EVIDENCE_UPLOAD, NMAP_IMPORT, NMAP_SCAN_RUN, artifact_observation_dependency
from app.foundation_evidence import FoundationEvidenceConflict, scoped_hostname_support
from app.hostname_imports import (
    _active_hostname_upload, _file_stamp, active_arkime_dns_parent, dns_observation_window,
    read_scoped_dns_answer, saved_detail_end,
)
from app.hostname_network_evidence import network_hostname_support
from app.scoped_hostname_inventory import (
    address_sources, hostname_page_revision, identity_assessment, identity_observations, inventory_params, normalized_endpoint, read_scope, review_reference,
)


class ScopedHostnameConflict(ValueError):
    """The review context changed or the requested relationship is unsupported."""


class ScopedHostnamePermissionError(PermissionError):
    """The signed-in account can no longer record this change."""


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_MANUAL_CONTEXT = "nct-scoped-manual-hostname-v1"

_DDL = (
    """CREATE TABLE hostname_scope_rules (
           suffix TEXT NOT NULL,
           revision INTEGER NOT NULL CHECK(revision > 0),
           scope_id TEXT REFERENCES network_scopes(scope_id),
           actor TEXT NOT NULL,
           recorded_at TEXT NOT NULL,
           PRIMARY KEY(suffix, revision)
       )""",
    """CREATE TABLE scoped_hostname_decisions (
           decision_id TEXT PRIMARY KEY,
           scope_id TEXT NOT NULL REFERENCES network_scopes(scope_id),
           ip TEXT NOT NULL,
           hostname TEXT NOT NULL,
           revision INTEGER NOT NULL CHECK(revision > 0),
           action TEXT NOT NULL CHECK(action IN ('approved','declined')),
           actor TEXT NOT NULL,
           request_id TEXT NOT NULL,
           review_token TEXT NOT NULL,
           submission_digest TEXT NOT NULL,
           reason TEXT NOT NULL,
           recorded_at TEXT NOT NULL,
           context_json TEXT NOT NULL,
           UNIQUE(scope_id, ip, revision),
           UNIQUE(actor, request_id)
       )""",
    """CREATE INDEX scoped_hostname_approved_endpoint
       ON scoped_hostname_decisions(scope_id, ip, revision DESC) WHERE action = 'approved'""",
)


def create_scoped_hostname_schema(db: sqlite3.Connection) -> None:
    """Create the versioned schema in the caller's migration transaction."""
    for statement in _DDL:
        db.execute(statement)
    for table in ('hostname_scope_rules', 'scoped_hostname_decisions'):
        for operation in ('UPDATE', 'DELETE'):
            db.execute(f'''CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table}
                BEGIN SELECT RAISE(ABORT, 'Scoped hostname records are immutable'); END''')


def normalize_hostname(value: str) -> str:
    name = value.strip().removesuffix('.').lower()
    if len(name) > 253 or not all(_LABEL.fullmatch(part) for part in name.split('.')):
        raise ValueError('Enter a valid DNS name using complete labels')
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError('Use a DNS name instead of an IP address')


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _token(value: object) -> str:
    return sha256(_json(value).encode()).hexdigest()


def _authorize_write(db: sqlite3.Connection, db_path: Path, actor: str, session_token: str | None, roles: set[str]) -> None:
    if auth_enabled():
        session = session_identity(db_path, session_token, connection=db)
        if not session or session['username'] != actor or session['role'] not in roles:
            raise ScopedHostnamePermissionError('Your account can no longer save this change. Sign in again or check your role.')


def _current_rules(db: sqlite3.Connection) -> list[dict]:
    return [dict(row) for row in db.execute("""
        SELECT rule.suffix, rule.revision, rule.scope_id, rule.actor, rule.recorded_at,
               scope.label AS scope_label, scope.version AS scope_version, scope.active
        FROM hostname_scope_rules rule
        LEFT JOIN network_scopes scope ON scope.scope_id = rule.scope_id
        WHERE NOT EXISTS (SELECT 1 FROM hostname_scope_rules later
                          WHERE later.suffix = rule.suffix AND later.revision > rule.revision)
        ORDER BY length(rule.suffix) DESC, rule.suffix
    """)]


def list_scope_rules(db_path: Path) -> list[dict]:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        return _current_rules(db)


def match_scope_rule(hostname: str, rules: list[dict]) -> dict | None:
    name = normalize_hostname(hostname)
    return max((rule for rule in rules if rule['active'] and (
        name == rule['suffix'] or name.endswith('.' + rule['suffix'])
    )), key=lambda rule: len(rule['suffix']), default=None)


def save_scope_rule(
    db_path: Path, *, suffix: str, scope_id: str | None, expected_revision: int, actor: str,
    session_token: str | None = None,
) -> dict:
    suffix = normalize_hostname(suffix.strip().removeprefix('.'))
    with evidence_mutation(db_path), connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN IMMEDIATE')
        _authorize_write(db, db_path, actor, session_token, {'admin'})
        row = db.execute(
            'SELECT revision, scope_id FROM hostname_scope_rules WHERE suffix=? ORDER BY revision DESC LIMIT 1',
            (suffix,),
        ).fetchone()
        revision = row['revision'] if row else 0
        if revision != expected_revision:
            raise ScopedHostnameConflict('This suffix rule changed. Reload it before saving.')
        if scope_id is not None and db.execute(
            'SELECT 1 FROM network_scopes WHERE scope_id=? AND active=1', (scope_id,),
        ).fetchone() is None:
            raise ValueError('Choose an active Network Scope')
        if row is None or row['scope_id'] != scope_id:
            db.execute('INSERT INTO hostname_scope_rules VALUES (?,?,?,?,?)',
                       (suffix, revision + 1, scope_id, actor, _utc_now()))
        return next(item for item in _current_rules(db) if item['suffix'] == suffix)


@lru_cache(maxsize=1024)
def _verified_digest(path: Path, stamp: tuple[int, int, int, int, int]) -> str:
    digest, size = sha256_file(path)
    if size != stamp[2] or _file_stamp(path) != stamp:
        raise OSError('Evidence changed while it was verified')
    return digest


def _matches_file(path: Path, digest: str) -> bool:
    try:
        stamp = _file_stamp(path)
        return _verified_digest(path, stamp) == digest and _file_stamp(path) == stamp
    except (OSError, RuntimeError):
        return False


def _verified_canonical_artifact(db_path: Path, digest: str) -> bool:
    if not re.fullmatch(r'[a-f0-9]{64}', digest):
        return False
    return _matches_file(canonical_artifact_path(artifact_root_for(db_path), digest), digest)


def _verified_parent(db: sqlite3.Connection, db_path: Path, parent: dict | None) -> bool:
    if parent is None:
        return True
    if not active_arkime_dns_parent(db, {'parent': parent}):
        return False
    row = db.execute('''
        SELECT observation.sha256 FROM arkime_imports parent
        JOIN artifact_observations observation ON observation.observation_id=parent.observation_id
        WHERE parent.import_id=?
    ''', (parent['import_id'],)).fetchone()
    return row is not None and _verified_canonical_artifact(db_path, row[0])


def retained_nmap_observation_file(db_path: Path, observation_id: str) -> tuple[Path, str]:
    if not re.fullmatch(r'[a-f0-9]{32}(?:[a-f0-9]{32})?', observation_id):
        raise KeyError('Retained observation is unavailable')
    with connect_database(db_path, read_only=True) as db:
        db.execute('BEGIN')
        require_retirement_authority(db)
        require_artifact_observation_authority(db)
        row = db.execute('''
            SELECT observation.sha256, observation.original_filename, artifact.size_bytes
            FROM artifact_observations observation JOIN artifact_registry artifact USING (sha256)
            WHERE observation.observation_id=? AND observation.source_kind='nmap_import'
        ''', (observation_id,)).fetchone()
        if row is None or retired_dependency(db, artifact_observation_dependency(NMAP_IMPORT, observation_id)):
            raise KeyError('Retained observation is unavailable')
        path = canonical_artifact_path(artifact_root_for(db_path), row[0])
        if not _verified_canonical_artifact(db_path, row[0]):
            raise KeyError('Retained observation is unavailable')
        return path, row[1] or 'scan.xml'


def _previous(db: sqlite3.Connection, scope_id: str, ip: str) -> tuple[int, dict | None]:
    revision = db.execute('SELECT COALESCE(MAX(revision), 0) FROM scoped_hostname_decisions WHERE scope_id=? AND ip=?',
                          (scope_id, ip)).fetchone()[0]
    prior = db.execute('''
        SELECT decision_id, revision, hostname, action FROM scoped_hostname_decisions
        WHERE scope_id=? AND ip=? AND action='approved' ORDER BY revision DESC LIMIT 1
    ''', (scope_id, ip)).fetchone()
    approved = dict(prior) if prior else None
    if approved:
        approved['review_url'] = _decision_url(approved['decision_id'])
    return revision, approved


def _review_url(answer: dict) -> str:
    query = urlencode({'scope': answer['capture_scope']['scope_id'], 'evidence': answer['evidence_id'],
                       'answer': answer['answer_index']})
    return '/hostnames?' + query + '#scopedHostnameReview'


def _decision_url(decision_id: str) -> str:
    return '/hostnames?' + urlencode({'decision': decision_id}) + '#scopedHostnameReview'


def _short_review_url(lease: dict) -> str:
    return '/hostnames?' + urlencode({'vyos': lease['evidence_id'], 'lease': lease['ordinal']}) + '#scopedHostnameReview'


def identity_revision(db, db_path, scope_id, ip):
    params = inventory_params(db, db_path, scope_id, ip)
    return _token(identity_observations(db, params, [ip])[ip])


def _dns_scan_support(db, db_path, answer, scope_id):
    records = []
    unavailable = 0
    window = dns_observation_window(db, answer)
    answer["verified_observation_end"] = window[1].isoformat() if window else None
    if scope_id and window:
        for item in scoped_hostname_support(
            db, answer['ip'], Decimal(str(window[0].timestamp())), observed_until=Decimal(str(window[1].timestamp())),
        ):
            if item["scope_id"] != scope_id and answer["hostname"] not in item["names"]:
                continue
            source = item['source']
            if not _verified_canonical_artifact(db_path, source['sha256']):
                unavailable += 1
                continue
            if source['source_kind'] == 'nmap_import':
                source['source_url'] = f"/api/nmap-observations/{source['observation_id']}/raw"
            records.append(item)
    name = answer['hostname']
    supporting = [item for item in records if item['scope_id'] == scope_id and name in item['names']]
    conflicting = [item for item in records if item["names"] and (item['scope_id'] == scope_id) != (name in item['names'])]
    unnamed = [item for item in records if not item["names"]]
    return supporting, conflicting, unavailable, unnamed


def _review(db: sqlite3.Connection, db_path: Path, evidence_id: str, answer_index: int) -> dict:
    require_retirement_authority(db)
    answer = read_scoped_dns_answer(db, db_path.parent / 'hostname-evidence', evidence_id, answer_index)
    if not _verified_parent(db, db_path, answer['parent']):
        raise KeyError('Saved DNS parent source could not be verified')
    answer['hostname'] = normalize_hostname(answer['hostname'])
    rule = match_scope_rule(answer['hostname'], _current_rules(db))
    scope_id = rule['scope_id'] if rule else None
    supporting, conflicting, unavailable, unnamed = _dns_scan_support(db, db_path, answer, scope_id)
    network = network_hostname_support(db, db_path, answer, scope_id, scan_support=supporting + unnamed) if scope_id else None
    if network:
        disputed = {lease["mac"] for lease in network["conflicting"] if lease.get("scan_mac_conflict")}
        conflicting.extend(item for item in unnamed if any(disputed - {mac["mac"].lower()} for mac in item["macs"]))
    required_lease = None
    if network and not supporting and network['supporting']:
        required_lease = network['supporting'][0]
    ready = bool(supporting or required_lease) and not conflicting and not unavailable
    if network and (network['conflicting'] or network['overflow']):
        ready = False
    revision, previous = _previous(db, scope_id, answer['ip']) if scope_id else (0, None)
    return {
        'answer': answer, 'rule': rule, 'supporting': supporting, 'conflicting': conflicting,
        'previous': previous, 'revision': revision,
        'identity_revision': identity_revision(db, db_path, scope_id, answer['ip']) if scope_id else None,
        'unavailable_source_count': unavailable,
        'network_evidence': network, 'required_lease': required_lease,
        'approve_ready': ready,
    }


def review_scoped_hostname(db_path: Path, evidence_id: str, answer_index: int) -> dict:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        review = _review(db, db_path, evidence_id, answer_index)
    return {**review, 'review_token': _token(review)}


def record_hostname_decision(
    db_path: Path, *, evidence_id: str, answer_index: int, review_token: str,
    action: str, actor: str, request_id: str, reason: str, replace: bool = False,
    session_token: str | None = None, vyos_lease: dict | None = None,
) -> dict:
    reason = reason.strip()
    if action not in {'approved', 'declined'} or not reason or len(reason) > 500:
        raise ValueError('Choose a decision and enter a reason of up to 500 characters')
    if not re.fullmatch(r'[a-f0-9]{32}', request_id):
        raise ValueError('A new decision request ID is required')
    claims = [evidence_id, answer_index, review_token, action, reason, replace]
    if vyos_lease is not None:
        claims.append(vyos_lease)
    submission = _token(claims)
    with evidence_mutation(db_path), connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN IMMEDIATE')
        _authorize_write(db, db_path, actor, session_token, {'admin', 'analyst'})
        prior = db.execute('''
            SELECT decision_id, revision, submission_digest
            FROM scoped_hostname_decisions WHERE actor=? AND request_id=?
        ''', (actor, request_id)).fetchone()
        if prior is not None:
            if prior['submission_digest'] != submission:
                raise ScopedHostnameConflict('This request ID already recorded a different decision')
            return {'decision_id': prior['decision_id'], 'revision': prior['revision'], 'action': action}
        if vyos_lease is None:
            review = _review(db, db_path, evidence_id, answer_index)
        else:
            from app.short_hostname_review import short_hostname_review

            try:
                review = short_hostname_review(db, db_path, vyos_lease["evidence_id"], vyos_lease["ordinal"])["review"]
            except KeyError as exc:
                raise ScopedHostnameConflict("The saved lease changed. Reopen the lease and check the sources.") from exc
            if (not review or review["answer"]["evidence_id"] != evidence_id
                    or review["answer"]["answer_index"] != answer_index):
                raise ScopedHostnameConflict("The saved DNS match changed. Reopen the lease and check the sources.")
        if _token(review) != review_token or not review['rule']:
            raise ScopedHostnameConflict('The review changed. Reload and confirm the evidence again.')
        if action == 'approved' and not review['approve_ready']:
            raise ScopedHostnameConflict('An approval requires compatible scoped evidence with no conflicting match.')
        answer = review['answer']
        previous = review['previous']
        if action == 'approved' and previous and previous['hostname'] != answer['hostname'] and not replace:
            raise ScopedHostnameConflict('Review and confirm replacing the existing approved name.')
        decision_id = uuid4().hex
        revision = review['revision'] + 1
        db.execute('''INSERT INTO scoped_hostname_decisions(
            decision_id,scope_id,ip,hostname,revision,action,actor,request_id,review_token,submission_digest,reason,recorded_at,context_json
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''', (
            decision_id, review['rule']['scope_id'], answer['ip'], answer['hostname'], revision, action,
            actor, request_id, review_token, submission, reason, _utc_now(), _json(review),
        ))
    return {'decision_id': decision_id, 'revision': revision, 'action': action}


def _source_anchor(db: sqlite3.Connection, db_path: Path, scope_id: str, source: dict) -> dict | None:
    anchor = {key: source[key] for key in (
        "ip", "kind", "source_id", "binding", "receipt", "sha256", "answer_index", "source_label", "source_url",
    )}
    if source["kind"] != "dns":
        return anchor if _verified_canonical_artifact(db_path, anchor["sha256"]) else None
    try:
        answer = read_scoped_dns_answer(db, db_path.parent / "hostname-evidence", source["source_id"], source["answer_index"])
    except (KeyError, RetiredEvidenceDependency):
        return None
    if (answer["ip"] != source["ip"] or answer["capture_scope"]["scope_id"] != scope_id
            or not _verified_parent(db, db_path, answer["parent"])):
        return None
    return dict(anchor, sha256=answer["source_sha256"], manifest_sha256=answer["manifest_sha256"])


def _manual_review(db: sqlite3.Connection, db_path: Path, scope_id: str, ip: str, *, offset: int = 0) -> dict:
    require_retirement_authority(db)
    scope = read_scope(db, scope_id)
    params = inventory_params(db, db_path, scope_id, ip)
    rows = address_sources(db, db_path, scope_id, ip, limit=26, offset=offset, chronological=True, params=params)
    signals = identity_observations(db, params, [ip])[ip]
    if not rows and offset == 0:
        raise KeyError("This IP has no retained evidence in the selected scope.")
    review_revision, prior = _previous(db, scope_id, ip)
    anchor = preview = None
    if scope["active"] and offset == 0:
        # Preserve the existing anchor preference independently of display order.
        for row in address_sources(db, db_path, scope_id, ip, params=params):
            anchor = _source_anchor(db, db_path, scope_id, row)
            if anchor is not None:
                preview = row
                break
    assessment = identity_assessment(signals)
    if prior:
        decision = db.execute("SELECT * FROM scoped_hostname_decisions WHERE decision_id=?",
                              (prior["decision_id"],)).fetchone()
        selected = current_hostname_selection(db, db_path, decision, signals=signals)
        assessment = selected.get("assessment")
        prior.update(status=selected["status"], recorded_at=decision["recorded_at"])
        context = json.loads(decision["context_json"])
        original = context.get("anchor") or {}
        answer = context.get("answer") or {}
        for row in rows:
            row["reviewed_source"] = (
                (row["source_id"] == original.get("source_id") and row["receipt"] == original.get("receipt")
                 and row["binding"] == original.get("binding") and row["answer_index"] == original.get("answer_index"))
                or (row["kind"] == "dns" and row["source_id"] == answer.get("evidence_id")
                    and row["answer_index"] == answer.get("answer_index")))
    witness = _token([scope, ip, review_revision, signals])
    return {
        "assessment": assessment, "identity_revision": witness,
        "scope": scope, "ip": ip, "sources": rows[:25], "has_more": len(rows) > 25,
        "previous": prior, "revision": review_revision,
        "review_token": _token([witness, anchor]) if anchor else None,
        "anchor": anchor, "approval_source": preview,
    }


def review_manual_hostname(db_path: Path, scope_id: str, ip: str, *, offset: int = 0) -> dict:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        return _manual_review(db, db_path, scope_id, normalized_endpoint(ip), offset=offset)


def record_manual_hostname(
    db_path: Path, *, scope_id: str, ip: str, hostname: str, review_token: str, request_id: str,
    actor: str, replace: bool = False, session_token: str | None = None,
) -> dict:
    ip = normalized_endpoint(ip)
    hostname = normalize_hostname(hostname)
    if not re.fullmatch(r"[a-f0-9]{32}", request_id):
        raise ValueError("A new decision request ID is required")
    submission = _token([_MANUAL_CONTEXT, scope_id, ip, hostname, review_token, replace])
    with evidence_mutation(db_path), connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        _authorize_write(db, db_path, actor, session_token, {"admin", "analyst"})
        prior = db.execute("""
            SELECT decision_id, revision, submission_digest
            FROM scoped_hostname_decisions WHERE actor=? AND request_id=?
        """, (actor, request_id)).fetchone()
        if prior:
            if prior["submission_digest"] != submission:
                raise ScopedHostnameConflict("This request ID already recorded a different decision")
            return {"decision_id": prior["decision_id"], "revision": prior["revision"], "action": "approved"}
        review = _manual_review(db, db_path, scope_id, ip)
        if not review["anchor"] or review["review_token"] != review_token:
            raise ScopedHostnameConflict("The saved evidence or selected name changed. Reopen the IP before saving.")
        previous = review["previous"]
        if previous and previous["hostname"] != hostname and not replace:
            raise ScopedHostnameConflict("Confirm replacing the existing selected name.")
        decision_id = uuid4().hex
        revision = review["revision"] + 1
        context = {"kind": _MANUAL_CONTEXT, "scope": review["scope"], "anchor": review["anchor"]}
        db.execute("""INSERT INTO scoped_hostname_decisions(
            decision_id,scope_id,ip,hostname,revision,action,actor,request_id,review_token,submission_digest,reason,recorded_at,context_json
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            decision_id, scope_id, ip, hostname, revision, "approved", actor, request_id, review_token,
            submission, "Manual hostname entered by the operator", _utc_now(), _json(context),
        ))
    return {"decision_id": decision_id, "revision": revision, "action": "approved"}


def _network_suspension(db: sqlite3.Connection, decision_id: str) -> dict | None:
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='hostname_network_suspensions'").fetchone():
        return None
    recorded = db.execute(
        "SELECT evidence_id, ordinal, reason FROM hostname_network_suspensions WHERE decision_id=?", (decision_id,),
    ).fetchone()
    if recorded is None:
        return None
    evidence_id, ordinal, reason = recorded
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='hostname_vyos_bindings'").fetchone():
        native = db.execute("SELECT evidence_id FROM hostname_vyos_bindings WHERE binding_id=?",
                            (evidence_id,)).fetchone()
        if native:
            evidence_id = native[0]
    return {"ordinal": ordinal, "reason": reason, "source_url": (
        f"/api/hostnames/evidence/{evidence_id}/file" if _active_hostname_upload(db, evidence_id) else None
    )}


def _answer_available(db, db_path, answer) -> bool:
    folder = db_path.parent / 'hostname-evidence' / answer['evidence_id']
    source = folder / answer['stored_name']
    if (not _matches_file(source, answer['source_sha256'])
            or not _matches_file(folder / 'manifest.json', answer['manifest_sha256'])):
        return False
    if not _active_hostname_upload(db, answer['evidence_id']):
        return False
    return _verified_parent(db, db_path, answer.get('parent'))


def _active_decision(db: sqlite3.Connection, db_path: Path, context: dict) -> bool:
    if context.get("kind") == _MANUAL_CONTEXT:
        scope = context["scope"]["scope_id"]
        anchor = context["anchor"]
        rows = address_sources(db, db_path, scope, anchor["ip"], limit=1, anchor=anchor)
        return bool(rows and _source_anchor(db, db_path, scope, rows[0]) == anchor)
    if "kind" in context:
        return False
    answer = context['answer']
    if not _answer_available(db, db_path, answer):
        return False
    # The original rule and approval are immutable. Re-evaluate the destination by ID.
    rules = _current_rules(db)
    rule = match_scope_rule(answer["hostname"], rules)
    if not rule or rule["scope_id"] != context["rule"]["scope_id"]:
        return False
    if "invalid_observation_end" not in answer and not answer.get("observation_end"):
        # Older reviews did not distinguish absent from malformed detail times.
        try:
            answer["observation_end"], answer["invalid_observation_end"] = saved_detail_end(
                db_path.parent / "hostname-evidence" / answer["evidence_id"], answer["stored_name"], answer["source_sha256"],
            )
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            return False
    short_lease = context.get("vyos_lease")
    if short_lease:
        from app.short_hostname_review import _answer_review
        from app.vyos_lease_evidence import short_vyos_lease

        try:
            current_lease = short_vyos_lease(db, db_path, short_lease["evidence_id"], short_lease["ordinal"])
        except KeyError:
            return False
        if current_lease != short_lease:
            return False
        review = _answer_review(db, db_path, short_lease, answer, rules, include_context=False)
        if not review["approve_ready"]:
            return False
        supporting = review["supporting"]
    else:
        try:
            supporting, conflicting, unavailable, unnamed = _dns_scan_support(db, db_path, answer, rule["scope_id"])
        except FoundationEvidenceConflict:
            return False
        if not answer["verified_observation_end"] or conflicting or unavailable:
            return False
    # Another scan covering the same time cannot stand in for a reviewed encounter.
    def binding(item):
        return (item["source"]["observation_id"], item["assignment"]["assignment_id"],
                item["assessment"]["assessment_id"])
    if not {binding(item) for item in context["supporting"]} <= {binding(item) for item in supporting}:
        return False
    if short_lease:
        return True
    network = network_hostname_support(db, db_path, answer, rule["scope_id"], include_context=False,
                                       scan_support=supporting + unnamed)
    if network['overflow'] or network['conflicting']:
        return False
    required = context.get('required_lease')
    if required:
        fields = ('evidence_id', 'ordinal', 'association_id', 'source_sha256', 'manifest_sha256')
        return any(all(item[key] == required[key] for key in fields) for item in network['supporting'])
    # Optional corroboration can constrain a match only while its exact source is active.
    original = {(item["evidence_id"], item["ordinal"]) for item in
                (context.get("network_evidence") or {}).get("supporting", [])}
    context["confirmed_lease_macs"] = [
        item["mac"].upper() for item in network["supporting"]
        if (item["evidence_id"], item["ordinal"]) in original
    ]
    return bool(context["supporting"])


def _eligible_scan_sources(records, reference, hostname, sources):
    """Only the reviewed encounter, or corroborated evidence strictly after it."""
    end = reference.end if reference else ""
    names = {hostname.casefold(), *(reference.names if reference else ())}
    macs = set(reference.macs if reference else ())
    eligible, rejected = set(), set()
    for record in records:
        source = sources.get(record.source_id)
        if not source:
            continue
        later = end and record.start and record.end and record.start > end
        corroborated = names.intersection(record.names) or macs.intersection(record.macs)
        if record is reference or (later and corroborated):
            eligible.add(source)
        else:
            rejected.add(source)
    # A digest-based view cannot pick between two different encounters.
    return sorted(eligible - rejected)


def supported_hostname_services(db, db_path, decision_id, scope_id, ip, hostname):
    """Recheck a retained decision and scan receipts in the caller's snapshot."""
    row = db.execute(
        """SELECT * FROM scoped_hostname_decisions
           WHERE scope_id=? AND ip=? AND action='approved'
           ORDER BY revision DESC LIMIT 1""", (scope_id, ip),
    ).fetchone()
    if not row or row["decision_id"] != decision_id or row["hostname"] != hostname:
        return set()
    sources = {}
    params = inventory_params(db, db_path, scope_id, ip)
    records = identity_observations(db, params, [ip], scan_sources=sources)[ip]
    context = json.loads(row["context_json"])
    if current_hostname_selection(db, db_path, row, signals=records, context=context)["status"] != "approved":
        return set()
    eligible = _eligible_scan_sources(records, review_reference(records, context), hostname, sources)
    receipts = {record.receipt: sources[record.source_id][1] for record in records
                if record.receipt and sources.get(record.source_id) in eligible
                and sources[record.source_id][0] == "nmap_scan"}
    if not receipts:
        return set()
    rows = db.execute("""
        SELECT r.assessment_id, s.protocol, s.port
        FROM service_receipts r
        JOIN service_entities s ON s.entity_id=r.service_id
        JOIN endpoint_entities e ON e.entity_id=s.host_id
        WHERE e.scope_id=? AND e.address=?
          AND r.assessment_id IN (SELECT value FROM json_each(?))
          AND json_extract(r.facts_json, '$.state.state') = 'open'
    """, (scope_id, ip, json.dumps(list(receipts))))
    return {(receipts[assessment], protocol, port) for assessment, protocol, port in rows}


def approved_scoped_names(db_path: Path, scope_id: str | None = None, *, for_scans=False) -> dict[tuple[str, str], dict]:
    if not db_path.is_file():
        return {}
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='scoped_hostname_decisions'").fetchone():
            return {}
        rows = db.execute('''
            SELECT decision.*, scope.label AS scope_label FROM scoped_hostname_decisions decision
            JOIN network_scopes scope ON scope.scope_id=decision.scope_id AND scope.active=1
            WHERE decision.action='approved' AND (? IS NULL OR decision.scope_id=?)
            AND NOT EXISTS (SELECT 1 FROM scoped_hostname_decisions newer
                WHERE newer.scope_id=decision.scope_id AND newer.ip=decision.ip
                  AND newer.action='approved' AND newer.revision > decision.revision)
        ''', (scope_id, scope_id)).fetchall()
        if rows:
            require_retirement_authority(db)
        approved = {}
        by_scope = {}
        for row in rows:
            by_scope.setdefault(row["scope_id"], []).append(row["ip"])
        sources = {} if for_scans else None
        signals = {scope: identity_observations(db, inventory_params(db, db_path, scope), addresses,
                                                scan_sources=sources)
                   for scope, addresses in by_scope.items()}
        for row in rows:
            context = json.loads(row["context_json"])
            selected = current_hostname_selection(db, db_path, row, signals=signals[row["scope_id"]][row["ip"]],
                                                  context=context)
            if selected['status'] == 'approved':
                records = signals[row["scope_id"]][row["ip"]]
                reference = review_reference(records, context)
                identity = approved[row['scope_id'], row['ip']] = {
                    "reviewed_names": reference.names if reference else [],
                    "reviewed_macs": reference.macs if reference else [],
                    **{key: value for key, value in selected.items() if key != "status"},
                    'scope_id': row['scope_id'], 'scope_label': row['scope_label'],
                    'source_filename': 'Operator entry' if selected["source"] == "manual" else 'Scoped hostname review',
                    'imported_by': row['actor'],
                    'imported_at': row['recorded_at'], 'version': row['revision'],
                }
                if for_scans:
                    identity["_scan_sources"] = _eligible_scan_sources(
                        records, reference, row["hostname"], sources,
                    )
        return approved


def current_hostname_selection(db: sqlite3.Connection, db_path: Path, row, *, signals=None, context=None) -> dict:
    if context is None:
        context = json.loads(row["context_json"])
    active = (read_scope(db, row["scope_id"])["active"]
              and not _decision_suspension(db, row["decision_id"], context)
              and _active_decision(db, db_path, context))
    assessment = None
    if active:
        if signals is None:
            params = inventory_params(db, db_path, row["scope_id"], row["ip"])
            signals = identity_observations(db, params, [row["ip"]])[row["ip"]]
        assessment = identity_assessment(signals, context, row["hostname"])
    return {
        "assessment": assessment,
        "hostname": row["hostname"], "decision_id": row["decision_id"], "review_url": _decision_url(row["decision_id"]),
        "source": "manual" if context.get("kind") == _MANUAL_CONTEXT else "evidence",
        "status": "needs_review" if assessment else "approved" if active else "suspended",
    }


def _decision_suspension(db: sqlite3.Connection, decision_id: str, context: dict) -> dict | None:
    if context.get("answer"):
        from app.short_hostname_review import retained_dns_conflict, short_hostname_suspension

        conflict = short_hostname_suspension(db, decision_id)
        if conflict:
            family, evidence_id, reason, url = conflict
            if family == HOSTNAME_EVIDENCE_UPLOAD:
                source_active = retained_dns_conflict(db, evidence_id)
            else:
                source_active = not retired_dependency(db, artifact_observation_dependency(family, evidence_id))
            return {"reason": reason, "source_url": url if source_active else None}
    return _network_suspension(db, decision_id)


def _history_links(db, db_path, context, fields, status, suspension):
    """Keep the decision as recorded. Only offer links whose own sources remain available."""
    if fields["source"] == "manual":
        if not _active_decision(db, db_path, context):
            fields["anchor"]["source_url"] = None
        return
    if fields["source"] != "evidence":
        return
    answer = fields["answer"]
    if not _answer_available(db, db_path, answer):
        answer["evidence_url"] = None
        fields["review_url"] = None
        if not _verified_parent(db, db_path, answer.get("parent")):
            answer["parent_session_url"] = None
    lease = fields["vyos_lease"]
    if lease:
        if not _active_hostname_upload(db, lease["evidence_id"]):
            fields["suspension_detail"] = "The required original lease was retired."
            lease["source_line_url"] = None
            fields["review_url"] = None
        elif status == "suspended" and not suspension and fields["review_url"]:
            fields["suspension_detail"] = "Required evidence or its reviewed scope changed. Reopen the review."
    for item in fields["supporting"]:
        source = item["source"]
        family = NMAP_IMPORT if source["source_kind"] == "nmap_import" else NMAP_SCAN_RUN
        if (retired_dependency(db, artifact_observation_dependency(family, source["observation_id"]))
                or not _verified_canonical_artifact(db_path, source["sha256"])):
            source["source_url"] = None


def scoped_hostname_history(
    db_path: Path, *, ip: str = '', decision_id: str = '', offset: int = 0,
    expected_revision: str | None = None,
) -> dict:
    if ip:
        ip = str(ipaddress.ip_address(ip.strip()))
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        rows = db.execute('''
            SELECT decision.*, scope.active,
                EXISTS(SELECT 1 FROM scoped_hostname_decisions newer
                    WHERE newer.scope_id=decision.scope_id AND newer.ip=decision.ip
                      AND newer.action='approved' AND newer.revision > decision.revision) AS superseded
            FROM scoped_hostname_decisions decision JOIN network_scopes scope ON scope.scope_id=decision.scope_id
            WHERE (?='' OR decision.ip=?) AND (?='' OR decision.decision_id=?)
            ORDER BY decision.recorded_at DESC, decision.decision_id DESC LIMIT 26 OFFSET ?
        ''', (ip, ip, decision_id, decision_id, offset)).fetchall()
        # Standalone DNS uploads publish immutable manifests without advancing a database row.
        uploads = sorted(path.parent.name for path in (db_path.parent / "hostname-evidence").glob("*/manifest.json")
                         if re.fullmatch(r"[a-f0-9]{32}", path.parent.name))
        revision = hostname_page_revision(db, dns=json.dumps(uploads))
        if expected_revision is not None and expected_revision != revision:
            raise ScopedHostnameConflict("Saved decisions changed. Open the first page again.")
        retired_exports = {
            f"/api/hostnames/evidence/{item[0]}/file"
            for item in db.execute("""SELECT encounter_id FROM evidence_retirement_events
                WHERE source_family=? AND sealed=1""", (HOSTNAME_EVIDENCE_UPLOAD,))
        } if rows else set()
        items = []
        for row in rows[:25]:
            context = json.loads(row['context_json'])
            # Strip retired download targets only from this response, never the saved decision.
            for group in ("supporting", "corroborating", "conflicting", "uncertain"):
                for receipt in (context.get("network_evidence") or {}).get(group, []):
                    if receipt.get("source_url") in retired_exports:
                        receipt["source_url"] = None
                        receipt.pop("source_line_url", None)
            status = row['action']
            suspension = _decision_suspension(db, row['decision_id'], context) if status == 'approved' else None
            if status == 'approved':
                if row['superseded']:
                    status = 'superseded'
                elif not row['active'] or suspension:
                    status = 'suspended'
                else:
                    status = current_hostname_selection(db, db_path, row)["status"]
            label_fields = {
                "source": "manual", "scope_label": context["scope"]["label"], "scope_version": context["scope"]["version"],
                "anchor": context["anchor"], "review_url": _decision_url(row["decision_id"]),
            } if context.get("kind") == _MANUAL_CONTEXT else {
                "source": "evidence", "scope_label": context['rule']['scope_label'],
                "scope_version": context['rule']['scope_version'], "suffix": context['rule']['suffix'],
                "rule_version": context['rule']['revision'], "answer": context['answer'],
                "supporting": context['supporting'], "network_evidence": context.get('network_evidence'),
                "vyos_lease": context.get("vyos_lease"),
                "review_url": (_short_review_url(context["vyos_lease"]) if context.get("vyos_lease")
                               else _review_url(context['answer'])),
            } if "kind" not in context else {
                "source": "unknown", "scope_label": row["scope_id"], "review_url": _decision_url(row["decision_id"]),
            }
            _history_links(db, db_path, context, label_fields, status, suspension)
            items.append({
                **{field: row[field] for field in (
                    'decision_id', 'scope_id', 'ip', 'hostname', 'revision', 'actor', 'reason', 'recorded_at',
                )},
                **label_fields, 'status': status, 'network_suspension': suspension,
            })
    return {'items': items, 'revision': revision, 'next_offset': offset + 25 if len(rows) > 25 else None}
