"""Retain original VyOS tables and bind reviewed pools or interfaces to scopes."""
from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
import shutil
import sqlite3
from uuid import uuid4

from app.artifacts import artifact_root_for, canonical_artifact_path, register_artifact_bytes
from app.database import connect_database
from app.evidence_maintenance import evidence_mutation
from app.evidence_retirement import require_retirement_authority
from app.hostname_imports import MAX_HOSTNAME_NETWORK_EXPORT_BYTES, _active_hostname_upload, store_hostname_evidence
from app.hostname_network_evidence import MAX_EXPORT_ROWS, _record_conflict_suspensions, _row
from app.mac_enrichment import is_unicast_mac
from app.saved_network_scope_associations import current_scope_association_in_transaction
from app.saved_networks import get_saved_network_on_connection


FORMAT = "vyos-ipv4-leases-v1"
ARP_FORMAT = "vyos-ipv4-arp-v1"
VYOS_FORMATS = (FORMAT, ARP_FORMAT)
_HEADER = re.compile(
    r"^(IP Address) {2,}(MAC address) {2,}(State) {2,}(Lease start) {2,}"
    r"(Lease expiration) {2,}(Remaining) {2,}(Pool) {2,}(Hostname) {2,}(Origin) *$",
    re.IGNORECASE,
)
_ID = re.compile(r"[a-f0-9]{32}")
_OFFSET = re.compile(r"([+-])([01]\d|2[0-3]):([0-5]\d)")
_ARP_HEADER = re.compile(r"^(Address) {2,}(Interface) {2,}(Link layer address) {2,}(State) *$")
_INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_NEIGHBOR_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)


def create_vyos_lease_schema(db: sqlite3.Connection, *, include_arp: bool = False) -> None:
    capture_type = "TEXT" if include_arp else "TEXT NOT NULL"
    discriminator = (
        f"source_format TEXT NOT NULL CHECK(source_format IN ('{FORMAT}','{ARP_FORMAT}')),\n        "
        if include_arp else ""
    )
    uniqueness = "authority,captured_at,source_format" if include_arp else "authority,captured_at"
    db.execute(f"""CREATE TABLE hostname_vyos_sources (
        evidence_id TEXT PRIMARY KEY,
        observation_id TEXT NOT NULL UNIQUE REFERENCES artifact_observations(observation_id),
        authority TEXT NOT NULL, captured_at {capture_type}, utc_offset TEXT NOT NULL,
        stored_name TEXT NOT NULL, source_sha256 TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
        rows_json TEXT NOT NULL CHECK(json_valid(rows_json)),
        {discriminator}UNIQUE({uniqueness})
    )""")
    locality = ", direct INTEGER NOT NULL CHECK(direct IN (0,1))" if include_arp else ""
    db.execute(f"""CREATE TABLE hostname_vyos_bindings (
        binding_id TEXT PRIMARY KEY REFERENCES hostname_network_exports(evidence_id),
        evidence_id TEXT NOT NULL REFERENCES hostname_vyos_sources(evidence_id),
        pool TEXT NOT NULL,
        predecessor_id TEXT UNIQUE REFERENCES hostname_vyos_bindings(binding_id),
        reviewed_by TEXT NOT NULL, reviewed_at TEXT NOT NULL, reason TEXT NOT NULL{locality}
    )""")
    db.execute("""CREATE UNIQUE INDEX hostname_vyos_first_binding
        ON hostname_vyos_bindings(evidence_id,pool) WHERE predecessor_id IS NULL""")
    db.execute("CREATE INDEX hostname_vyos_binding_source ON hostname_vyos_bindings(evidence_id,pool)")
    if include_arp:
        db.execute("""CREATE UNIQUE INDEX hostname_vyos_untimed_capture
            ON hostname_vyos_sources(source_format,authority,source_sha256) WHERE captured_at IS NULL""")
    for table in ("hostname_vyos_sources", "hostname_vyos_bindings"):
        for operation in ("UPDATE", "DELETE"):
            db.execute(f"""CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table}
                BEGIN SELECT RAISE(ABORT,'VyOS lease evidence is immutable'); END""")


def add_vyos_arp_schema(db: sqlite3.Connection) -> None:
    """Preserve all existing encounter and binding identities in the migration transaction."""
    for table in ("hostname_vyos_bindings", "hostname_vyos_sources"):
        for operation in ("update", "delete"):
            db.execute(f"DROP TRIGGER {table}_no_{operation}")
        db.execute(f"ALTER TABLE {table} RENAME TO {table}_v15")
    db.execute("DROP INDEX hostname_vyos_first_binding")
    db.execute("DROP INDEX hostname_vyos_binding_source")
    create_vyos_lease_schema(db, include_arp=True)
    db.execute("INSERT INTO hostname_vyos_sources SELECT *,? FROM hostname_vyos_sources_v15", (FORMAT,))
    db.execute("INSERT INTO hostname_vyos_bindings SELECT *,0 FROM hostname_vyos_bindings_v15")
    db.execute("DROP TABLE hostname_vyos_bindings_v15")
    db.execute("DROP TABLE hostname_vyos_sources_v15")


def _clock(utc_offset: str) -> timezone:
    match = _OFFSET.fullmatch(utc_offset)
    if not match or utc_offset == "-00:00":
        raise ValueError("Confirm the source clock as +00:00 for UTC or enter its explicit signed offset.")
    sign, hours, minutes = match.groups()
    delta = timedelta(hours=int(hours), minutes=int(minutes))
    if delta > timedelta(hours=14):
        raise ValueError("Enter a source clock offset within 14 hours of UTC.")
    return timezone(-delta if sign == "-" else delta)


def _capture_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is not None and "T" in value:
            result = parsed.astimezone(timezone.utc)
            if result <= datetime.now(timezone.utc):
                return result
    except (ValueError, OverflowError):
        pass
    raise ValueError("Enter when the table was captured, with a timezone offset and no future time.")


def _lease_time(value: str, clock: timezone) -> datetime | None:
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", value):
            return None
        return datetime.fromisoformat(value).replace(tzinfo=clock).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def preview_vyos_leases(content: bytes, *, utc_offset: str, captured_at: str) -> dict:
    if not content or len(content) > MAX_HOSTNAME_NETWORK_EXPORT_BYTES:
        raise ValueError("Choose a nonempty saved VyOS IPv4 lease table under 2 MB.")
    clock = _clock(utc_offset)
    captured = _capture_time(captured_at)
    try:
        lines = content.decode("utf-8-sig").split("\n")
    except UnicodeDecodeError as exc:
        raise ValueError("Save the VyOS lease table as UTF-8 text.") from exc
    for index, raw in enumerate(lines):
        header = _HEADER.fullmatch(raw.removesuffix("\r"))
        if header:
            break
    else:
        raise ValueError("Use the original nine-column VyOS IPv4 lease table.")
    starts = tuple(header.start(column) for column in range(1, 10))
    separator = lines[index + 1].removesuffix("\r") if index + 1 < len(lines) else ""
    if tuple(match.start() for match in re.finditer(r"-+", separator)) != starts:
        raise ValueError("The table separator does not match its columns. Save the unwrapped command output.")
    groups = {}
    rows = []
    for ordinal, raw in enumerate(lines[index + 2:], index + 3):
        line = raw.removesuffix("\r")
        if not line.strip():
            continue
        if len(rows) >= MAX_EXPORT_ROWS or len(line) > 1800 or any(ord(char) < 32 for char in line):
            raise ValueError("Use at most 5,000 unwrapped text rows from one lease table.")
        fields = [line[start:end].strip() for start, end in zip(starts, (*starts[1:], None), strict=True)]
        ip, mac, state, begin, expires, _, pool, hostname, origin = fields
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            ip = ""
        start, end = _lease_time(begin, clock), _lease_time(expires, clock)
        if ip and pool and len(pool) <= 200 and len(hostname) <= 253:
            row = _row({
                "source": "dhcp", "authority": FORMAT, "segment": pool, "ip": ip,
                "hostname": hostname, "mac": mac, "state": state,
                "valid_from": start.isoformat() if start else "",
                "valid_until": end.isoformat() if end else "",
                "clock_basis": "source-utc" if utc_offset == "+00:00" else "source-offset",
            }, ordinal)
            if state.casefold() in {"static", "reserved", "reservation"}:
                row["issue"] = "Configured reservation. Hostname support requires a timed active lease."
            elif not row["issue"] and (origin.casefold() != "local" or not start < captured < end):
                row["issue"] = "A local active lease must cover the verified capture time."
            if not row["issue"]:
                row["valid_until"] = captured.isoformat()
            groups[pool] = groups.get(pool, 0) + 1
        else:
            pool = ""
            row = {"ordinal": ordinal, "ip": ip, "hostname": "", "mac": "", "state": "",
                   "valid_from": None, "valid_until": None, "clock_basis": "",
                   "issue": "This line has no verified IPv4 address and pool."}
        rows.append(row | {"pool": pool, "reported_line": line, "reported_hostname": hostname[:253],
                           "reported_start": begin, "reported_end": expires, "origin": origin})
    if not rows:
        raise ValueError("The saved table has no lease rows.")
    return {"format": FORMAT, "sha256": sha256(content).hexdigest(), "captured_at": captured.isoformat(),
            "utc_offset": utc_offset, "groups": groups, "rows": rows}


def preview_vyos_arp(content: bytes, *, captured_at: str) -> dict:
    if not content or len(content) > MAX_HOSTNAME_NETWORK_EXPORT_BYTES:
        raise ValueError("Choose a saved VyOS IPv4 neighbor table under 2 MB.")
    captured = _capture_time(captured_at).isoformat() if captured_at.strip() else None
    try:
        lines = [line.removesuffix("\r") for line in content.decode("utf-8-sig").split("\n")]
    except UnicodeDecodeError as exc:
        raise ValueError("Save the VyOS neighbor table as UTF-8 text.") from exc
    index, header = next(((i, match) for i, line in enumerate(lines) if (match := _ARP_HEADER.fullmatch(line))),
                         (0, None))
    if not header:
        raise ValueError("Use the four-column output from VyOS show ip neighbors.")
    starts = tuple(header.start(column) for column in range(1, 5))
    if (index + 1 >= len(lines) or tuple(match.start() for match in re.finditer(r"-+", lines[index + 1])) != starts):
        raise ValueError("Save the original unwrapped neighbor table with its column separator.")
    rows = []
    groups = {}
    for ordinal, line in enumerate(lines[index + 2:], index + 3):
        if not line.strip():
            continue
        if len(rows) >= MAX_EXPORT_ROWS or len(line) > 1800 or any(ord(char) < 32 for char in line):
            raise ValueError("Use at most 5,000 unwrapped text rows from one neighbor table.")
        ip, interface, address, state = [line[start:end].strip()
            for start, end in zip(starts, (*starts[1:], None), strict=True)]
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            ip = ""
        mac = address.lower() if _NEIGHBOR_MAC.fullmatch(address) and is_unicast_mac(address) else ""
        issue = None
        if not ip or not _INTERFACE.fullmatch(interface):
            interface = ""
            issue = "This line has no verified IPv4 address and interface."
        elif not mac:
            issue = "This row needs a valid unicast MAC."
        elif state != "REACHABLE":
            issue = "The neighbor state needs review."
        elif not captured:
            issue = "The snapshot time is unknown."
        if interface:
            groups[interface] = groups.get(interface, 0) + 1
        rows.append({"ordinal": ordinal, "ip": ip, "pool": interface, "hostname": "", "mac": mac,
                     "valid_from": captured, "valid_until": None, "clock_basis": "snapshot" if captured else "",
                     "state": state, "issue": issue, "reported_line": line})
    if not groups:
        raise ValueError("The saved table has no IPv4 neighbor rows.")
    return {"format": ARP_FORMAT, "sha256": sha256(content).hexdigest(), "captured_at": captured,
            "utc_offset": "", "groups": groups, "rows": rows}


def preview_vyos_table(content: bytes, *, source_format: str, utc_offset: str, captured_at: str) -> dict:
    if source_format == ARP_FORMAT:
        return preview_vyos_arp(content, captured_at=captured_at)
    if source_format == FORMAT:
        return preview_vyos_leases(content, utc_offset=utc_offset, captured_at=captured_at)
    raise ValueError("Choose a supported VyOS source format.")


def verified_vyos_source(db: sqlite3.Connection, db_path: Path, evidence_id: str, digest: str,
                         manifest_digest: str, *, root: Path | None = None) -> Path | None:
    from app.scoped_hostnames import _matches_file

    folder = (root or db_path.parent / "hostname-evidence") / evidence_id
    if folder.is_symlink() or not _matches_file(folder / "manifest.json", manifest_digest):
        return None
    original = canonical_artifact_path(artifact_root_for(db_path), digest)
    if not _matches_file(original, digest):
        return None
    encounter = db.execute("""SELECT 1 FROM hostname_vyos_sources s
        JOIN artifact_observations o ON o.observation_id=s.observation_id
    WHERE s.evidence_id=? AND o.sha256=? AND o.source_kind=s.source_format AND o.source_ref=s.evidence_id""",
        (evidence_id, digest)).fetchone()
    return original if encounter else None


def _current_groups(db: sqlite3.Connection, evidence_id: str, pool: str | None = None) -> sqlite3.Cursor:
    return db.execute("""SELECT b.pool, b.binding_id, e.saved_network_id, e.association_id, e.scope_version, e.segment,
            e.scope_id, e.cidr, s.label AS scope_label, b.reviewed_by, b.reviewed_at, b.reason, b.direct,
            n.active=1 AND n.cidr=e.cidr AND s.active=1 AND s.version=e.scope_version
                AND NOT EXISTS(SELECT 1 FROM saved_network_scope_associations later
                               WHERE later.predecessor_id=e.association_id) AS current
        FROM hostname_vyos_bindings b JOIN hostname_network_exports e ON e.evidence_id=b.binding_id
        JOIN saved_networks n ON n.saved_network_id=e.saved_network_id
        JOIN network_scopes s ON s.scope_id=e.scope_id
        WHERE b.evidence_id=? AND (? IS NULL OR b.pool=?)
          AND NOT EXISTS(SELECT 1 FROM hostname_vyos_bindings n WHERE n.predecessor_id=b.binding_id)""",
        (evidence_id, pool, pool))


def _detail(db: sqlite3.Connection, source: sqlite3.Row) -> dict:
    evidence_id = source["evidence_id"]
    rows = json.loads(source["rows_json"])
    groups = dict.fromkeys(row["pool"] for row in rows if row["pool"])
    for binding in _current_groups(db, evidence_id):
        group = dict(binding)
        if source["source_format"] == FORMAT:
            group.pop("direct")
        groups[binding["pool"]] = group
    history = db.execute("""SELECT b.pool,b.binding_id,b.predecessor_id,b.reviewed_by,b.reviewed_at,
            b.reason,e.scope_id,e.scope_version,e.segment,s.label AS scope_label,n.name AS network_label
        FROM hostname_vyos_bindings b JOIN hostname_network_exports e ON e.evidence_id=b.binding_id
        JOIN saved_networks n ON n.saved_network_id=e.saved_network_id
        JOIN network_scopes s ON s.scope_id=e.scope_id
        WHERE b.evidence_id=? ORDER BY b.reviewed_at DESC,b.binding_id LIMIT 100""", (evidence_id,)).fetchall()
    return {
        "format": source["source_format"], "evidence_id": evidence_id, "captured_at": source["captured_at"],
        "utc_offset": source["utc_offset"], "authority": source["authority"], "sha256": source["source_sha256"],
        "groups": groups, "rows": rows, "history": [dict(item) for item in history],
        "evidence_url": f"/api/hostnames/evidence/{evidence_id}/file",
    }


def _load_source(db: sqlite3.Connection, db_path: Path, evidence_id: str) -> sqlite3.Row:
    source = db.execute("SELECT * FROM hostname_vyos_sources WHERE evidence_id=?", (evidence_id,)).fetchone()
    if (not source or not _ID.fullmatch(evidence_id) or not _active_hostname_upload(db, evidence_id)
            or not verified_vyos_source(db, db_path, evidence_id, source["source_sha256"], source["manifest_sha256"])):
        raise KeyError("The saved VyOS original is retired or unavailable.")
    return source


def retained_vyos_leases(db_path: Path, evidence_id: str) -> dict:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        return _detail(db, _load_source(db, db_path, evidence_id))


def short_vyos_lease(db: sqlite3.Connection, db_path: Path, evidence_id: str, ordinal: int) -> dict:
    source = _load_source(db, db_path, evidence_id)
    if source["source_format"] != FORMAT:
        raise KeyError("Choose an original DHCP lease row for DNS review.")
    original = next((row for row in json.loads(source["rows_json"]) if row["ordinal"] == ordinal), None)
    if not original or not original["hostname"] or "." in original["hostname"]:
        raise KeyError("The saved short-name lease is unavailable.")
    binding = _current_groups(db, evidence_id, original["pool"]).fetchone()
    lease = _row({
        **original, "source": "dhcp", "authority": FORMAT, "segment": original["pool"],
        "valid_from": original["valid_from"] or "", "valid_until": original["valid_until"] or "",
    }, ordinal, require_full_hostname=False)
    captured = datetime.fromisoformat(source["captured_at"])
    issue = lease["issue"]
    if not issue and (original["origin"].casefold() != "local" or not
                      datetime.fromisoformat(lease["valid_from"]) < captured < datetime.fromisoformat(lease["valid_until"])):
        issue = "A local active lease must cover the verified capture time."
    if not issue and (not binding or not binding["current"] or
                      ipaddress.IPv4Address(lease["ip"]) not in ipaddress.IPv4Network(binding["cidr"])):
        issue = "Confirm a current Saved Network and scope for this pool and address."
    lease_binding = {key: binding[key] for key in binding.keys() if key != "direct"} if binding else None
    return {
        **lease, "issue": issue, "reported_expiry": lease["valid_until"], "valid_until": source["captured_at"],
        "evidence_id": evidence_id, "pool": original["pool"], "binding": lease_binding,
        "source_sha256": source["source_sha256"], "manifest_sha256": source["manifest_sha256"],
        "source_line_url": f"/api/hostnames/vyos-leases/{evidence_id}/lines/{ordinal}",
    }


def retained_vyos_line(db_path: Path, evidence_id: str, ordinal: int) -> str:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        source = _load_source(db, db_path, evidence_id)
        if not any(row["ordinal"] == ordinal for row in json.loads(source["rows_json"])):
            raise KeyError("The saved line is unavailable.")
        original = canonical_artifact_path(artifact_root_for(db_path), source["source_sha256"])
        content = original.read_bytes()
        if sha256(content).hexdigest() != source["source_sha256"]:
            raise KeyError("The saved VyOS original could not be verified.")
        return content.decode("utf-8-sig").split("\n")[ordinal - 1].removesuffix("\r") + "\n"


def _plan_groups(db: sqlite3.Connection, evidence_id: str, rows: list[dict], groups: list[dict],
                 *, initial: bool, source_format: str) -> list[dict]:
    from app.scoped_hostnames import ScopedHostnameConflict

    pools = {}
    label = "interface" if source_format == ARP_FORMAT else "pool"
    for row in rows:
        if row["pool"]:
            pools.setdefault(row["pool"], []).append(row)
    if len(groups) != len({group["pool"] for group in groups}):
        raise ValueError(f"Give each reviewed {label} a single scope.")
    changed = []
    for group in groups:
        pool = group["pool"]
        if pool not in pools:
            raise ValueError(f"Choose a {label} from the saved table.")
        segment = group["segment"].strip().casefold()
        if not segment or any(ord(char) < 32 for char in segment):
            raise ValueError(f"Enter the reviewed local segment for each assigned {label}.")
        saved_id = group["saved_network_id"]
        network = get_saved_network_on_connection(db, saved_id)
        association = current_scope_association_in_transaction(db, saved_id)
        scope = db.execute("SELECT version FROM network_scopes WHERE scope_id=? AND active=1",
                           (association["scope_id"],)).fetchone() if association else None
        if (not network or not network["active"] or not scope or group["cidr"] != network["cidr"]
                or group["association_id"] != association["association_id"] or group["scope_version"] != scope[0]):
            raise ScopedHostnameConflict(f"The Saved Network or scope changed. Reload and review the {label} again.")
        if any(ipaddress.IPv4Address(row["ip"]) not in ipaddress.IPv4Network(network["cidr"]) for row in pools[pool]):
            raise ValueError(f"Every address in a reviewed {label} must be inside its selected Saved Network.")
        previous = _current_groups(db, evidence_id, pool).fetchone()
        direct = int(source_format == ARP_FORMAT and group.get("direct") is True)
        identity = (saved_id, association["association_id"], scope[0], segment, direct)
        if previous and tuple(previous[key] for key in (
            "saved_network_id", "association_id", "scope_version", "segment", "direct",
        )) == identity:
            continue
        if (previous and initial) or (previous["binding_id"] if previous else "") != group["expected_binding_id"]:
            raise ScopedHostnameConflict(f"The review for this {label} changed. Reload its saved binding before correcting it.")
        changed.append({
            "pool": pool, "rows": pools[pool], "predecessor_id": previous["binding_id"] if previous else None,
            "segment": segment, "saved_network_id": saved_id, "cidr": network["cidr"],
            "scope_id": association["scope_id"], "scope_version": scope[0], "association_id": association["association_id"],
            "direct": direct,
        })
    return changed


def _bind_groups(db: sqlite3.Connection, db_path: Path, source: sqlite3.Row, groups: list[dict],
                 actor: str, reason: str) -> None:
    changed = []
    reviewed_at = datetime.now(timezone.utc).isoformat()
    kind = "arp" if source["source_format"] == ARP_FORMAT else "dhcp"
    for group in groups:
        binding_id = uuid4().hex
        db.execute("INSERT INTO hostname_network_exports VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
            binding_id, kind, source["authority"], group["segment"], group["saved_network_id"], group["cidr"],
            group["scope_id"], group["scope_version"], group["association_id"], source["stored_name"], source["source_sha256"],
            source["manifest_sha256"],
        ))
        db.execute("INSERT INTO hostname_vyos_bindings VALUES (?,?,?,?,?,?,?,?)", (
            binding_id, source["evidence_id"], group["pool"], group["predecessor_id"], actor, reviewed_at, reason,
            group["direct"],
        ))
        db.executemany("""INSERT INTO hostname_network_rows VALUES (
            :evidence_id,:ordinal,:ip,:hostname,:mac,:valid_from,:valid_until,:clock_basis,:state,:issue
        )""", (row | {"evidence_id": binding_id, "issue": row["issue"] or (
            "Direct local visibility has not been confirmed." if kind == "arp" and not group["direct"] else None
        )} for row in group["rows"]))
        changed.append((binding_id, group["scope_id"]))
    for binding_id, scope_id in changed:
        _record_conflict_suspensions(db, db_path, binding_id, scope_id)


def save_vyos_leases(db_path: Path, content: bytes, *, filename: str, authority: str, utc_offset: str,
                     captured_at: str, preview_sha256: str, groups: list[dict], actor: str,
                     session_token: str | None = None, source_format: str = FORMAT) -> dict:
    from app.scoped_hostnames import ScopedHostnameConflict, _authorize_write

    authority = authority.strip().casefold()
    if not authority or any(ord(char) < 32 for char in authority):
        raise ValueError("Enter the reviewed router or DHCP authority.")
    preview = preview_vyos_table(content, source_format=source_format, utc_offset=utc_offset, captured_at=captured_at)
    if preview["sha256"] != preview_sha256:
        raise ScopedHostnameConflict("The original file changed. Preview it again before saving.")
    with evidence_mutation(db_path), ExitStack() as unpublished, connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        require_retirement_authority(db)
        _authorize_write(db, db_path, actor, session_token, {"admin"})
        source = db.execute("""SELECT * FROM hostname_vyos_sources
            WHERE authority=? AND captured_at IS ? AND source_format=?
              AND (captured_at IS NOT NULL OR source_sha256=?)""",
            (authority, preview["captured_at"], source_format, preview_sha256)).fetchone()
        if source:
            if source["source_sha256"] != preview_sha256 or source["utc_offset"] != preview["utc_offset"]:
                raise ScopedHostnameConflict("This capture time already identifies a different verified original.")
            source = _load_source(db, db_path, source["evidence_id"])
            changes = _plan_groups(db, source["evidence_id"], json.loads(source["rows_json"]), groups,
                                   initial=True, source_format=source_format)
        else:
            evidence_id = uuid4().hex
            changes = _plan_groups(db, evidence_id, preview["rows"], groups, initial=True, source_format=source_format)
            record = register_artifact_bytes(db_path=db_path, connection=db, content=content, source_kind=source_format,
                source_ref=evidence_id, original_filename=filename, media_type="text/plain", actor=actor,
                observed_at=preview["captured_at"])
            root = db_path.parent / "hostname-evidence"
            saved = store_hostname_evidence(root, content, filename=filename, imported_by=actor,
                evidence_id=evidence_id, network_evidence={"contract": source_format,
                    "observation_id": record["observation_id"]},
                canonical_source=True)
            unpublished.callback(shutil.rmtree, root / evidence_id, ignore_errors=True)
            manifest_hash = sha256((root / evidence_id / "manifest.json").read_bytes()).hexdigest()
            db.execute("INSERT INTO hostname_vyos_sources VALUES (?,?,?,?,?,?,?,?,?,?)", (
                evidence_id, record["observation_id"], authority, preview["captured_at"], preview["utc_offset"],
                saved["stored_name"], preview_sha256, manifest_hash, json.dumps([
                    {key: value for key, value in row.items() if key != "reported_line"} for row in preview["rows"]
                ]), source_format,
            ))
            source = db.execute("SELECT * FROM hostname_vyos_sources WHERE evidence_id=?", (evidence_id,)).fetchone()
        reason = ("Confirmed against the original VyOS lease table." if source_format == FORMAT
                  else "Confirmed against the original VyOS neighbor table.")
        _bind_groups(db, db_path, source, changes, actor, reason)
        detail = _detail(db, source)
        db.commit()
        unpublished.pop_all()
        return detail


def correct_vyos_groups(db_path: Path, evidence_id: str, groups: list[dict], *, actor: str, reason: str,
                        session_token: str | None = None) -> dict:
    from app.scoped_hostnames import _authorize_write

    with evidence_mutation(db_path), connect_database(db_path) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        require_retirement_authority(db)
        _authorize_write(db, db_path, actor, session_token, {"admin"})
        source = _load_source(db, db_path, evidence_id)
        changes = _plan_groups(db, evidence_id, json.loads(source["rows_json"]), groups,
                               initial=False, source_format=source["source_format"])
        reason = reason.strip()
        if changes and (not reason or len(reason) > 500 or any(ord(char) < 32 for char in reason)):
            raise ValueError("Enter a reason for changing the reviewed scope assignment.")
        _bind_groups(db, db_path, source, changes, actor, reason)
        return _detail(db, source)
