from __future__ import annotations

import csv
from functools import lru_cache
from hashlib import sha256
import io
import ipaddress
import json
import os
import re
import sqlite3
from tempfile import TemporaryDirectory
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from app.database import connect_database
from app.evidence_time import time_key
from app.evidence_retirement import (
    EvidenceRetirementError,
    RetiredEvidenceDependency,
    require_active_encounter,
    require_retirement_authority,
)
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, HOSTNAME_EVIDENCE_UPLOAD


DATA_DIR = Path(os.environ.get("ANALYZER_DATA_DIR", "/data"))
HOSTNAME_EVIDENCE_DIR = DATA_DIR / "hostname-evidence"
_SOURCES = {"dhcp", "dns"}
_IP_HEADERS = {"ip", "ip_address", "ipaddress", "address", "client_ip"}
_HOST_HEADERS = {
    "hostname", "host_name", "hostname_fqdn", "fqdn", "name", "client_name"
}
_EXPIRY_HEADERS = {
    "lease_expires_at", "lease_expiry", "lease_expiry_time", "leaseexpirytime",
    "expires", "expire", "ends",
}
_OBSERVED_HEADERS = {"observed_at", "collected_at", "timestamp"}
_HOSTNAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?$", re.I)
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
MAX_ARKIME_DNS_BYTES = 1024 * 1024
MAX_HOSTNAME_NETWORK_EXPORT_BYTES = 2_000_000


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _safe_name(value: str, fallback: str = "hostname-evidence.txt") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-._")
    return cleaned[:100] or fallback


def _normal_header(value: object) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().casefold()).strip("_")


def _clean_ip(value: object) -> str | None:
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    return str(address) if address.version == 4 else None


def _clean_hostname(value: object) -> str | None:
    hostname = str(value or "").strip().strip("'\"").rstrip(".")
    if not hostname or len(hostname) > 253 or not _HOSTNAME.fullmatch(hostname):
        return None
    if any(len(label) > 63 for label in hostname.split(".")):
        return None
    return hostname


def _normal_time(value: object) -> str | None:
    raw = str(value or "").strip()
    if re.fullmatch(r"[0-9]{9,10}", raw):
        try:
            return datetime.fromtimestamp(int(raw), timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return None
    # Preserve the original offset and precision. Never attach UTC to local wall time.
    return raw if time_key(raw) else None


def _csv_time(row, headers, aliases):
    keys = [key for key in headers if key in aliases]
    values = [_normal_time(row[key]) for key in keys if row.get(key)]
    if not values or len(keys) != len(set(keys)) or len(set(map(time_key, values))) != 1:
        return None
    return values[0]


def _first(row: dict[str, str], names: set[str]) -> str:
    return next((row[name] for name in names if row.get(name)), "")


def _csv_records(text: str, filename: str) -> tuple[list[dict], list[dict]] | None:
    meaningful = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not meaningful or "," not in meaningful[0]:
        return None
    reader = csv.DictReader(io.StringIO("\n".join(meaningful)))
    if not reader.fieldnames:
        return None
    columns = [_normal_header(item) for item in reader.fieldnames]
    headers = set(columns)
    if not (headers & _IP_HEADERS and headers & _HOST_HEADERS):
        return None
    normalized_filename = filename.casefold()
    default_source = ""
    if "dhcp" in normalized_filename or "kea" in normalized_filename or headers & _EXPIRY_HEADERS:
        default_source = "dhcp"
    elif "dns" in normalized_filename:
        default_source = "dns"
    records: list[dict] = []
    errors: list[dict] = []
    for line_number, raw_row in enumerate(reader, start=2):
        row = {_normal_header(key): str(value or "").strip() for key, value in raw_row.items()}
        source = _normal_header(row.get("source") or default_source)
        ip = _clean_ip(_first(row, _IP_HEADERS))
        hostname = _clean_hostname(_first(row, _HOST_HEADERS))
        if source not in _SOURCES or not ip or not hostname:
            if len(errors) < 100:
                errors.append({
                    "line": line_number,
                    "reason": "expected source (dhcp or dns), IPv4 address, and hostname",
                })
            continue
        records.append({
            "source": source,
            "ip": ip,
            "hostname": hostname,
            "lease_expires_at": _csv_time(row, columns, _EXPIRY_HEADERS),
            "observed_at": _csv_time(row, columns, _OBSERVED_HEADERS),
            "evidence": f"Uploaded CSV line {line_number}",
        })
    return records, errors


def _dns_text_records(text: str) -> list[dict]:
    """Read A records from BIND zone text and legacy dnscmd sections."""
    records: list[dict] = []
    origin: str | None = None
    in_dns_section = False
    for line in text.splitlines():
        heading = re.match(r"^=====\s*DNS(?:\s+zone)?\s+(.+?)\s*=====\s*$", line, re.I)
        if heading:
            candidate = heading.group(1).strip()
            candidate = re.sub(r"^(?:db\.)|(?:\.zone)$", "", candidate, flags=re.I)
            origin = _clean_hostname(candidate)
            in_dns_section = True
            continue
        if line.startswith("====="):
            in_dns_section = False
            origin = None
            continue
        origin_match = re.match(r"^\s*\$ORIGIN\s+(\S+)", line, re.I)
        if origin_match:
            origin = _clean_hostname(origin_match.group(1))
            in_dns_section = True
            continue
        if not in_dns_section:
            continue
        match = re.match(
            rf"^\s*(?P<owner>\S+)\s+.*?\bA\b.*?(?P<ip>{_IPV4})\s*(?:;.*)?$",
            line,
            re.I,
        )
        if not match:
            continue
        owner = match.group("owner").strip()
        if owner == "@":
            hostname = origin
        elif owner.endswith("."):
            hostname = _clean_hostname(owner)
        elif origin and not owner.casefold().endswith(origin.casefold()):
            hostname = _clean_hostname(f"{owner}.{origin}")
        else:
            hostname = _clean_hostname(owner)
        ip = _clean_ip(match.group("ip"))
        if ip and hostname:
            records.append({
                "source": "dns",
                "ip": ip,
                "hostname": hostname,
                "lease_expires_at": None,
                "observed_at": None,
                "evidence": line.strip()[:1000],
            })
    return records


def parse_hostname_evidence_file(content: bytes, filename: str) -> dict:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Hostname evidence files must use UTF-8 text") from exc
    if "\x00" in text:
        raise ValueError("The uploaded file does not appear to be text")
    csv_result = _csv_records(text, filename)
    if csv_result is None:
        from app.hostname_evidence import parse_retained_hostname_evidence

        records = [
            item for item in parse_retained_hostname_evidence(text)
            if item.get("source") in _SOURCES
        ]
        records.extend(_dns_text_records(text))
        errors: list[dict] = []
    else:
        records, errors = csv_result
    unique: dict[tuple[str, str, str], dict] = {}
    duplicate_count = 0
    for record in records:
        key = _server_key(record)
        if key in unique:
            duplicate_count += 1
            prior = unique[key]
            if time_key(prior.get("observed_at")) > time_key(record.get("observed_at")):
                prior, record = record, prior
            if (time_key(prior.get("observed_at")) == time_key(record.get("observed_at"))
                    and time_key(prior.get("lease_expires_at")) != time_key(record.get("lease_expires_at"))):
                record["lease_expires_at"] = None
            if not prior.get("observed_at") or prior.get("also_undated"):
                record["also_undated"] = True
        unique[key] = record
    if not unique:
        raise ValueError(
            "No valid DHCP or DNS hostname records were found. Use the NCT collection format shown on the Hostnames page."
        )
    ordered = sorted(unique.values(), key=lambda item: (item["ip"], item["source"], item["hostname"].casefold()))
    return {
        "records": ordered,
        "valid_count": len(ordered),
        "skipped_count": len(errors),
        "duplicate_count": duplicate_count,
        "errors": errors,
        "source_counts": {
            source: sum(record["source"] == source for record in ordered)
            for source in sorted(_SOURCES)
        },
    }


def store_hostname_evidence(
    evidence_dir: Path,
    content: bytes,
    *,
    filename: str,
    imported_by: str,
    accountability_pcap: bytes | None = None,
    accountability_filename: str | None = None,
    arkime_scope: dict | None = None,
    arkime_parent: dict | None = None,
    evidence_id: str | None = None,
    network_evidence: dict | None = None,
    canonical_source: bool = False,
) -> dict:
    if network_evidence is not None:
        parsed = {"records": []}
    elif arkime_scope is not None:
        parsed = _arkime_dns_evidence(content, parent=arkime_parent)
    else:
        parsed = parse_hostname_evidence_file(content, filename)
    evidence_id = evidence_id or uuid.uuid4().hex
    run_dir = evidence_dir / evidence_id
    safe_filename = _safe_name(filename)
    stored_name = f"uploaded-{safe_filename}"
    pcap_name = None
    if accountability_pcap:
        pcap_name = _safe_name(
            accountability_filename or "hostname-collection-accountability.pcap",
            "hostname-collection-accountability.pcap",
        )
    imported_at = _now()
    manifest = {
        "evidence_id": evidence_id,
        "filename": safe_filename,
        "stored_name": stored_name,
        "imported_by": str(imported_by or "local operator")[:100],
        "imported_at": imported_at,
        "accountability_filename": pcap_name,
        "records": parsed["records"],
    }
    if arkime_scope is None and network_evidence is None:
        manifest["server_time_version"] = 1
    if network_evidence is not None:
        manifest["network_evidence"] = network_evidence
    if arkime_scope is not None:
        manifest["arkime_dns"] = {
            "scope_id": arkime_scope["scope_id"], "scope_label": arkime_scope["label"],
            "scope_version": arkime_scope["version"], "session_id": parsed["session_id"],
            "sensor": parsed["sensor"],
        }
        if arkime_parent is not None:
            manifest["arkime_dns"]["parent"] = arkime_parent
            manifest["arkime_dns"]["source_sha256"] = sha256(content).hexdigest()
    evidence_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".hostname-", dir=evidence_dir) as temporary:
        staged = Path(temporary)
        if not canonical_source:
            (staged / stored_name).write_bytes(content)
        if pcap_name is not None:
            (staged / "accountability.pcap").write_bytes(accountability_pcap)
        (staged / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        if run_dir.exists():
            raise FileExistsError(run_dir)
        staged.rename(run_dir)
    return {
        **parsed,
        "evidence_id": evidence_id,
        "stored_name": stored_name,
        "source_filename": safe_filename,
        "imported_by": manifest["imported_by"],
        "imported_at": imported_at,
        "evidence_url": f"/api/hostnames/evidence/{evidence_id}/file",
        "accountability_url": (
            f"/api/hostnames/evidence/{evidence_id}/accountability"
            if pcap_name else None
        ),
    }


def _arkime_dns_evidence(content: bytes, *, parent: dict | None = None) -> dict:
    """Read one Arkime session detail and keep only same-answer IN/A pairs."""
    if len(content) > MAX_ARKIME_DNS_BYTES:
        raise ValueError("Arkime session detail exceeds the 1 MB limit")
    try:
        session = json.loads(content.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("Upload a valid Arkime session detail JSON file") from exc
    if not isinstance(session, dict):
        raise ValueError("Choose one Arkime session detail with structured DNS answers")
    session_id, sensor = session.get("id"), session.get("node")
    if any(not isinstance(value, str) or not value.strip() or len(value) > 240
           for value in (session_id, sensor)):
        raise ValueError("Arkime session detail must include a session ID and sensor node")
    packet_time = session.get("firstPacket")
    observed_at = None
    if type(packet_time) is int and packet_time > 0:
        try:
            observed_at = datetime.fromtimestamp(packet_time / 1000, timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            pass
    if parent is not None:
        first_packet = datetime.fromisoformat(parent["first_packet"])
        if (
            session_id != parent["session_id"] or sensor != parent["sensor"]
            or observed_at is None or datetime.fromisoformat(observed_at) != first_packet
        ):
            raise ValueError("Arkime returned a different session ID, sensor or start time")
    dns = session.get("dns", [] if parent is not None else None)
    if not isinstance(dns, list):
        raise ValueError("Choose one Arkime session detail with structured DNS answers")
    records = []
    for group in dns:
        answers = group.get("answers") if isinstance(group, dict) else None
        if not isinstance(answers, list):
            continue
        for answer in answers:
            if not isinstance(answer, dict) or answer.get("type") != "A" or answer.get("class") != "IN":
                continue
            address = _clean_ip(answer.get("ip"))
            name = _clean_hostname(answer.get("name"))
            ttl = answer.get("ttl")
            if not address or not name or type(ttl) is not int or not 0 <= ttl <= 2**32 - 1:
                continue
            records.append({"source": "dns", "ip": address, "hostname": name,
                            "observed_at": observed_at, "ttl_seconds": ttl})
            if len(records) > 500:
                raise ValueError("Use an Arkime session detail with at most 500 usable IPv4 answers")
    if not records:
        raise ValueError("The session contains no usable DNS IPv4 address answers")
    return {"records": records, "valid_count": len(records), "session_id": session_id, "sensor": sensor}


def _active_hostname_upload(db, evidence_id: str) -> bool:
    try:
        require_active_encounter(
            db,
            source_family=HOSTNAME_EVIDENCE_UPLOAD,
            encounter_id=evidence_id,
        )
    except RetiredEvidenceDependency:
        return False
    return True


def active_arkime_dns_parent(db, arkime: object) -> bool:
    if not isinstance(arkime, dict) or "parent" not in arkime:
        return True
    parent = arkime["parent"]
    if not isinstance(parent, dict) or not isinstance(parent.get("import_id"), str):
        return False
    try:
        require_active_encounter(
            db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=parent["import_id"],
        )
    except RetiredEvidenceDependency:
        return False
    return db.execute(
        "SELECT 1 FROM arkime_session_receipts WHERE import_id=? AND receipt_id=?",
        (parent["import_id"], parent.get("receipt_id")),
    ).fetchone() is not None


def arkime_parent_url(parent: dict) -> str:
    query = urlencode({"sessions": parent["import_id"], "receipt": parent["receipt_id"]})
    return f"/arkime?{query}#arkimeConnector"


def _file_stamp(path: Path) -> tuple[int, int, int, int, int]:
    if path.resolve(strict=True) != path.absolute() or not path.is_file():
        raise OSError('Evidence is not a regular canonical file')
    info = path.stat()
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _detail_end(session):
    value = session.get("lastPacket")
    end = None
    if type(value) is int and value > 0:
        try:
            end = datetime.fromtimestamp(value / 1000, timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            pass
    return end, "lastPacket" in session and end is None


@lru_cache(maxsize=1024)
def _saved_detail_end(path, stamp, digest):
    """Read old detail bounds once per unchanged original without rewriting the manifest."""
    if stamp[2] > MAX_ARKIME_DNS_BYTES:
        raise ValueError("Oversized DNS detail")
    raw = path.read_bytes()
    if (digest and sha256(raw).hexdigest() != digest) or _file_stamp(path) != stamp:
        raise ValueError("DNS detail changed")
    return _detail_end(json.loads(raw.decode("utf-8-sig")))


def saved_detail_end(folder, stored_name, digest):
    if not stored_name or Path(stored_name).name != stored_name:
        raise ValueError("Invalid DNS source")
    path = folder / stored_name
    return _saved_detail_end(path, _file_stamp(path), digest)


def _inventory_dns_end(db, folder, manifest, arkime):
    records = manifest.get("records")
    if not records or (arkime.get("parent") and db is None):
        return None
    try:
        end, invalid = saved_detail_end(folder, manifest["stored_name"], arkime.get("source_sha256"))
        window = dns_observation_window(db, {
            "parent": arkime.get("parent"), "sensor": arkime["sensor"],
            "observed_at": records[0].get("observed_at"), "observation_end": end,
            "invalid_observation_end": invalid,
        })
        return window[1].isoformat() if window else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def read_scoped_dns_source(db, evidence_dir: Path, evidence_id: str) -> tuple[list[dict], dict]:
    """Verify one original DNS source and return its exact answer records."""
    if not re.fullmatch(r'[a-f0-9]{32}', evidence_id):
        raise KeyError('Saved DNS answer not found')
    require_active_encounter(db, source_family=HOSTNAME_EVIDENCE_UPLOAD, encounter_id=evidence_id)
    folder = evidence_dir / evidence_id
    manifest_path = folder / 'manifest.json'
    try:
        if folder.is_symlink() or manifest_path.is_symlink() or manifest_path.stat().st_size > MAX_ARKIME_DNS_BYTES:
            raise ValueError('Unsafe saved DNS manifest')
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        arkime = manifest['arkime_dns']
        if manifest['evidence_id'] != evidence_id or not active_arkime_dns_parent(db, arkime):
            raise ValueError('Saved DNS parent evidence is unavailable')
        stored_name = manifest['stored_name']
        if Path(stored_name).name != stored_name:
            raise ValueError('Unsafe saved DNS filename')
        source_path = folder / stored_name
        if source_path.is_symlink() or source_path.stat().st_size > MAX_ARKIME_DNS_BYTES:
            raise ValueError('Unsafe saved DNS source')
        raw = source_path.read_bytes()
        digest = sha256(raw).hexdigest()
        if arkime.get('source_sha256', digest) != digest:
            raise ValueError('Saved DNS source changed')
        parent = arkime.get('parent')
        parsed = _arkime_dns_evidence(raw, parent=parent)
        if parsed['records'] != manifest['records'] or parsed['session_id'] != arkime['session_id'] or parsed['sensor'] != arkime['sensor']:
            raise ValueError('The source no longer matches the retained DNS answers')
        session = json.loads(raw.decode('utf-8-sig'))
        observation_end, invalid_end = _detail_end(session)
        participants = {}
        for direction in ('source', 'destination'):
            endpoint = session.get(direction)
            macs = endpoint.get('mac') if isinstance(endpoint, dict) else None
            values = macs if isinstance(macs, list) else [macs]
            participants[direction] = sorted({value.lower() for value in values if isinstance(value, str) and
                                              re.fullmatch(r'(?:[\da-f]{2}:){5}[\da-f]{2}', value, re.I)})[:16]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise KeyError('Saved DNS answer could not be verified') from exc
    return parsed['records'], {
        'evidence_id': evidence_id,
        'capture_scope': {'scope_id': arkime['scope_id'], 'label': arkime['scope_label'], 'version': arkime['scope_version']},
        'source_sha256': digest, 'manifest_sha256': sha256(manifest_bytes).hexdigest(), 'stored_name': stored_name,
        'evidence_url': f'/api/hostnames/evidence/{evidence_id}/file',
        'parent': parent,
        'parent_session_url': arkime_parent_url(parent) if parent else None,
        'sensor': parsed['sensor'], 'link_participant_macs': participants,
        'observation_end': observation_end,
        'invalid_observation_end': invalid_end,
    }


def dns_observation_window(db, answer: dict) -> tuple[datetime, datetime] | None:
    """A selected detail can extend the parent capture, but cannot shorten it."""
    from app.evidence_time import time_key

    first = answer.get("observed_at")
    last = answer.get("observation_end")
    if not time_key(first) or answer.get("invalid_observation_end"):
        return None
    start = datetime.fromisoformat(first)
    ends = []
    if last:
        if not time_key(last):
            return None
        ends.append(datetime.fromisoformat(last))
    parent = answer.get("parent")
    if parent:
        row = db.execute("""SELECT first_packet, last_packet, source_node, session_id
            FROM arkime_session_receipts WHERE import_id=? AND receipt_id=?""",
            (parent["import_id"], parent["receipt_id"])).fetchone()
        if (not row or row[2] != answer["sensor"] or row[3] != parent["session_id"]
                or not time_key(row[0]) or not time_key(row[1]) or datetime.fromisoformat(row[0]) != start):
            return None
        ends.append(datetime.fromisoformat(row[1]))
    if not ends or min(ends) < start:
        return None
    return start, max(ends)


def read_scoped_dns_answer(db, evidence_dir: Path, evidence_id: str, index: int) -> dict:
    """Verify the exact original DNS answer selected for one hostname review."""
    if not 0 <= index < 500:
        raise KeyError('Saved DNS answer not found')
    records, source = read_scoped_dns_source(db, evidence_dir, evidence_id)
    if index >= len(records):
        raise KeyError('Saved DNS answer not found')
    return records[index] | source | {"answer_index": index}


def _server_key(record):
    return record["source"], record["ip"], record["hostname"].casefold()


def _legacy_server_times(folder: Path, manifest: dict) -> dict:
    """Old manifests normalized unzoned dates to UTC. Recheck only their original file."""
    name = manifest.get("stored_name")
    if not isinstance(name, str) or not name.startswith("uploaded-") or Path(name).name != name:
        return {}
    path = folder / name
    try:
        stamp = _file_stamp(path)
        if stamp[2] > 50 * 1024 * 1024:
            return {}
        if stamp[2] <= 256 * 1024:
            return _cached_server_times(path, stamp)
        return _read_server_times(path, stamp)
    except (ValueError, OSError, csv.Error):
        return {}


def _read_server_times(path: Path, stamp: tuple) -> dict:
    raw = path.read_text(encoding="utf-8-sig")
    result = _csv_records(raw, path.name)
    if result is None:
        from app.hostname_evidence import parse_retained_hostname_evidence
        records = parse_retained_hostname_evidence(raw)
    else:
        records = result[0]
    if _file_stamp(path) != stamp:
        return {}
    times = {}
    for row in records:
        key = _server_key(row)
        pair = row.get("observed_at"), row.get("lease_expires_at")
        if key in times:
            pair = tuple(a if time_key(a) == time_key(b) else None for a, b in zip(times[key], pair))
        times[key] = pair
    return times


def _confirmed_time(saved, original):
    # Old summaries truncated to microseconds. Do not accept a different instant from a replaced file.
    if time_key(original) and time_key(saved) and datetime.fromisoformat(original) == datetime.fromisoformat(saved):
        return original
    return None


_cached_server_times = lru_cache(maxsize=16)(_read_server_times)


def list_hostname_evidence(
    evidence_dir: Path = HOSTNAME_EVIDENCE_DIR,
    *,
    db_path: Path | None = None,
    arkime_scope_id: str | None = None,
    evidence_id: str | None = None,
    connection: sqlite3.Connection | None = None,
) -> list[dict]:
    imported: list[dict] = []
    opened = connection is None and db_path is not None
    if opened:
        connection = connect_database(db_path, read_only=True)
    try:
        if connection is not None:
            # Validate the retirement authority even when no hostname uploads exist.
            require_retirement_authority(connection)
        if not evidence_dir.exists():
            return []
        paths = (evidence_dir.glob("*/manifest.json") if evidence_id is None
                 else (evidence_dir / evidence_id / "manifest.json",))
        for manifest_path in paths:
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            evidence_id = manifest_path.parent.name
            if (
                not re.fullmatch(r"[a-f0-9]{32}", evidence_id)
                or str(manifest.get("evidence_id") or "") != evidence_id
            ):
                continue
            arkime = manifest.get("arkime_dns")
            if arkime_scope_id is None:
                if "arkime_dns" in manifest:
                    continue
            elif not isinstance(arkime, dict) or arkime.get("scope_id") != arkime_scope_id:
                continue
            if connection is not None and not _active_hostname_upload(connection, evidence_id):
                continue
            if connection is not None and not active_arkime_dns_parent(connection, arkime):
                continue
            if arkime_scope_id is not None:
                end = _inventory_dns_end(connection, manifest_path.parent, manifest, arkime)
            records = manifest.get("records") or []
            legacy = None
            if arkime_scope_id is None and manifest.get("server_time_version") != 1 and any(
                r.get("observed_at") or r.get("lease_expires_at") for r in records
            ):
                legacy = _legacy_server_times(manifest_path.parent, manifest)
            for index, record in enumerate(records):
                if record.get("source") not in _SOURCES:
                    continue
                if arkime_scope_id is None:
                    if legacy is not None:
                        observed, expiry = legacy.get(_server_key(record), (None, None))
                        record = dict(record, observed_at=_confirmed_time(record.get("observed_at"), observed),
                                      lease_expires_at=_confirmed_time(record.get("lease_expires_at"), expiry))
                        if "lease_time_left_seconds" in record:
                            from app.hostname_evidence import _lease_remaining
                            record["lease_time_left_seconds"] = _lease_remaining(record["lease_expires_at"])
                    record = dict(record, imported_at=manifest.get("imported_at"), observed_at=record.get("observed_at"))
                imported.append({
                    **record,
                    "evidence_id": evidence_id,
                    "evidence_label": f"{record.get('source', '').upper()} server export · {manifest.get('filename', 'uploaded evidence')}",
                    "evidence_url": f"/api/hostnames/evidence/{evidence_id}/file",
                    "accountability_url": (
                        f"/api/hostnames/evidence/{evidence_id}/accountability"
                        if manifest.get("accountability_filename") else None
                    ),
                })
                if arkime_scope_id is not None:
                    imported[-1].update(
                        observed_at=record.get("observed_at"),
                        answer_index=index, verified_observation_end=end,
                        evidence_label="Arkime session detail",
                        scope_label=arkime.get("scope_label"),
                        scope_version=arkime.get("scope_version"),
                        session_id=arkime.get("session_id"), sensor=arkime.get("sensor"),
                    )
                    if isinstance(arkime.get("parent"), dict):
                        imported[-1]["parent_session_url"] = arkime_parent_url(arkime["parent"])
    finally:
        if opened:
            connection.close()
    return imported




def hostname_evidence_file(
    evidence_dir: Path, evidence_id: str, *, db_path: Path | None = None,
) -> tuple[Path, str] | None:
    if not re.fullmatch(r"[a-f0-9]{32}", evidence_id):
        return None
    retained_network = None
    if db_path is not None:
        with connect_database(db_path, read_only=True) as db:
            if not _active_hostname_upload(db, evidence_id):
                return None
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='hostname_vyos_sources'").fetchone():
                native = db.execute("""SELECT stored_name,source_sha256,manifest_sha256
                    FROM hostname_vyos_sources WHERE evidence_id=?""", (evidence_id,)).fetchone()
                if native:
                    from app.vyos_lease_evidence import verified_vyos_source

                    original = verified_vyos_source(db, db_path, evidence_id, native[1], native[2], root=evidence_dir)
                    if not original:
                        return None
                    return original, native[0].removeprefix("uploaded-")
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='hostname_network_exports'").fetchone():
                retained_network = db.execute(
                    "SELECT stored_name, source_sha256, manifest_sha256 FROM hostname_network_exports WHERE evidence_id=?",
                    (evidence_id,),
                ).fetchone()
    run_dir = evidence_dir / evidence_id
    manifest_path = run_dir / "manifest.json"
    try:
        if retained_network and (run_dir.is_symlink() or manifest_path.is_symlink()):
            return None
        manifest_bytes = manifest_path.read_bytes()
        if retained_network and sha256(manifest_bytes).hexdigest() != retained_network[2]:
            return None
        manifest = json.loads(manifest_bytes)
    except (OSError, ValueError):
        return None
    if not isinstance(manifest, dict):
        return None
    arkime = manifest.get("arkime_dns")
    network = manifest.get("network_evidence")
    if network is not None and retained_network is None:
        return None
    if db_path is not None:
        with connect_database(db_path, read_only=True) as db:
            if not active_arkime_dns_parent(db, arkime):
                return None
    stored_name = str(manifest.get("stored_name") or "")
    if (
        str(manifest.get("evidence_id") or "") != evidence_id
        or not stored_name
        or Path(stored_name).name != stored_name
    ):
        return None
    path = run_dir / stored_name
    if not path.is_file():
        return None
    expected_digest = (
        retained_network[1] if retained_network
        else arkime.get("source_sha256") if isinstance(arkime, dict) else None
    )
    if retained_network and stored_name != retained_network[0]:
        return None
    if expected_digest:
        if (
            run_dir.is_symlink() or path.is_symlink()
            or path.stat().st_size > (MAX_HOSTNAME_NETWORK_EXPORT_BYTES if retained_network else MAX_ARKIME_DNS_BYTES)
            or sha256(path.read_bytes()).hexdigest() != expected_digest
        ):
            return None
    return path, str(manifest.get("filename") or stored_name)


def hostname_accountability_file(
    evidence_dir: Path, evidence_id: str, *, db_path: Path | None = None,
) -> tuple[Path, str] | None:
    if not re.fullmatch(r"[a-f0-9]{32}", evidence_id):
        return None
    if db_path is not None:
        with connect_database(db_path, read_only=True) as db:
            if not _active_hostname_upload(db, evidence_id):
                return None
    run_dir = evidence_dir / evidence_id
    manifest_path = run_dir / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    path = run_dir / "accountability.pcap"
    if str(manifest.get("evidence_id") or "") != evidence_id or not path.is_file():
        return None
    return path, str(
        manifest.get("accountability_filename")
        or "hostname-collection-accountability.pcap"
    )
