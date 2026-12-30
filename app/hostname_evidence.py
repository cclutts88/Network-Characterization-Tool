from __future__ import annotations

from hashlib import sha256
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from app.database import connect_database
from app.device_configs import CONFIG_DIR
from app.evidence_retirement import retired_encounter_ids, retirement_authority_token
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.evidence_time import time_key
from app.host_identities import list_host_identities
from app.hostname_imports import HOSTNAME_EVIDENCE_DIR, _normal_time, list_hostname_evidence
from app.ip_sort import ip_sort_key
from app.topology_neighbors import parse_topology_neighbors


SOURCES = ("nmap", "dhcp", "dns", "lldp", "cdp", "config", "operator")
_HOSTNAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?$", re.I)
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_MAC = r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}"


def _ip(value: object) -> str | None:
    try:
        parsed = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    return str(parsed) if parsed.version == 4 else None


def _hostname(value: object) -> str | None:
    candidate = str(value or "").strip().strip("'\"").rstrip(".")
    if not candidate or len(candidate) > 253 or not _HOSTNAME.fullmatch(candidate):
        return None
    if any(len(label) > 63 for label in candidate.split(".")):
        return None
    return candidate


def _lease_remaining(expires_at: str | None) -> int | None:
    if not time_key(expires_at):
        return None
    try:
        expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, int((expires - datetime.now(timezone.utc)).total_seconds()))


def _command_sections(text: str) -> list[tuple[str, str]]:
    headings = list(re.finditer(r"(?m)^=====\s*(.+?)\s*=====\s*$", text))
    if not headings:
        return [("retained output", text)]
    sections: list[tuple[str, str]] = []
    for index, heading in enumerate(headings):
        start = heading.end()
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        sections.append((heading.group(1).strip(), text[start:end]))
    return sections


def parse_retained_hostname_evidence(
    text: str, *, device_ip: str | None = None
) -> list[dict]:
    """Extract attributable hostname candidates from already-retained device output."""
    records: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    def add(
        ip: object,
        name: object,
        source: str,
        evidence: str,
        lease_expires_at: str | None = None,
    ) -> None:
        address, hostname = _ip(ip), _hostname(name)
        if not address or not hostname:
            return
        key = (address, hostname.casefold(), source)
        if key in seen:
            return
        seen.add(key)
        records.append({
            "ip": address,
            "hostname": hostname,
            "source": source,
            "evidence": evidence.strip()[:1000],
            "lease_expires_at": lease_expires_at,
            "lease_time_left_seconds": _lease_remaining(lease_expires_at),
        })

    static_patterns = (
        re.compile(rf"(?im)^\s*ip\s+host\s+(\S+)(?:\s+\d+)?\s+({_IPV4})\s*$"),
        re.compile(rf"(?im)^\s*set\s+system\s+static-host-mapping(?:\s+host-name)?\s+(\S+)\s+inet\s+({_IPV4})\s*$"),
        re.compile(rf"(?im)^\s*host-record\s*=\s*([^,\s]+)\s*,\s*({_IPV4})\s*$"),
        re.compile(rf"(?im)^\s*address\s*=\s*/([^/\s]+)/({_IPV4})\s*$"),
    )
    for pattern in static_patterns:
        for match in pattern.finditer(text):
            add(match.group(2), match.group(1), "dns", match.group(0))

    for block in re.finditer(rf"(?is)\blease\s+({_IPV4})\s*\{{(.*?)\}}", text):
        body = block.group(2)
        name = re.search(r'(?im)^\s*(?:client-hostname|hostname)\s+"?([^";\s]+)', body)
        ends = re.search(r"(?im)^\s*ends\s+\d+\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})", body)
        expiry = _normal_time(ends.group(1)) if ends else None
        if name:
            add(block.group(1), name.group(1), "dhcp", block.group(0), expiry)

    for line in text.splitlines():
        dnsmasq = re.match(rf"^\s*(\d{{9,}})\s+{_MAC}\s+({_IPV4})\s+(\S+)\s+\S+\s*$", line, re.I)
        if dnsmasq:
            add(
                dnsmasq.group(2), dnsmasq.group(3), "dhcp", line,
                _normal_time(dnsmasq.group(1)),
            )

    ignored_tail = {
        "active", "inactive", "automatic", "manual", "static", "dynamic",
        "none", "n/a", "unknown", "expired", "offered", "reserved",
    }
    for command, body in _command_sections(text):
        lower_command = command.casefold()
        if "show hosts" in lower_command:
            for line in body.splitlines():
                address = re.search(rf"\b({_IPV4})\b", line)
                name = re.match(r"^\s*([A-Za-z0-9_][A-Za-z0-9_.-]*)\s+", line)
                if address and name and name.group(1).casefold() not in {"host", "default"}:
                    add(address.group(1), name.group(1), "dns", line)
        if "dhcp" in lower_command or "lease" in lower_command:
            for line in body.splitlines():
                address = re.search(rf"\b({_IPV4})\b", line)
                if not address:
                    continue
                tokens = line.split()
                tail = tokens[-1].strip("'\"") if tokens else ""
                if (
                    _hostname(tail)
                    and tail.casefold() not in ignored_tail
                    and not _ip(tail)
                    and not re.fullmatch(_MAC, tail, re.I)
                ):
                    dates = re.findall(r"\d{4}[-/]\d{2}[-/]\d{2}\s+\d{2}:\d{2}:\d{2}", line)
                    expiry = _normal_time(dates[-1]) if dates else None
                    add(address.group(1), tail, "dhcp", line, expiry)

    if device_ip:
        local_names = []
        for pattern in (
            r"(?im)^\s*hostname\s+([^\s#;]+)",
            r"(?im)^\s*set\s+system\s+host-name\s+([^\s#;]+)",
            r"(?is)<hostname>\s*([^<\s]+)\s*</hostname>",
        ):
            local_names.extend(match.group(1) for match in re.finditer(pattern, text))
        for name in local_names:
            add(device_ip, name, "config", f"Device configuration hostname: {name}")
    return records


def _latest_device_outputs(db_path: Path, config_dir: Path):
    """Use Map's publication, retirement, assignment and original-file checks."""
    from app.network_evidence_cache import map_configuration_inputs, NetworkEvidenceSourceChanged
    from app.network_map import config_result_text

    if not config_dir.exists():
        return
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        retired = retired_encounter_ids(db, source_family=DEVICE_COLLECTION)
        reports, _, _ = map_configuration_inputs(db, config_dir, retired)
    newest = {}
    for path, manifest, descriptor in reports:
        device_key = str(manifest.get("device_address") or "").casefold()
        stamp = time_key(manifest.get("completed_at") or manifest.get("created_at"))
        if not device_key or (stamp and stamp < newest.get(device_key, "")):
            continue
        if descriptor["assigned_scope"] or (manifest.get("collection_safety_setup") or {}).get("scope_id"):
            continue
        if manifest.get("status") == "failed":
            continue
        try:
            text, filename = config_result_text(path.parent, descriptor)
        except NetworkEvidenceSourceChanged:
            continue
        newest[device_key] = stamp or newest.get(device_key, "")
        yield manifest, text, filename


def _requires_choice(candidates):
    """Do not pick a winner by name or receipt order when observations cannot be ranked."""
    if len(candidates) < 2:
        return False
    times = [time_key(item["observed_at"]) for item in candidates]
    return not all(times) or times[0] == times[1] or any(item.get("also_undated") for item in candidates)


def hostname_input_state(db, data_dir: Path) -> tuple:
    """Check for publication, scope changes and retirement during a bulk save without parsing files under lock."""
    directories = []
    for name in ("hostname-evidence", "device-configs", "scan-runs"):
        try:
            info = (data_dir / name).stat()
            directories.append((info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns))
        except FileNotFoundError:
            directories.append(None)
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    tails = {
        name: db.execute(f"SELECT MAX(rowid) FROM {name}").fetchone()[0]
        for name in ("artifact_observations", "artifact_scope_assignments", "device_scope_assignments",
                     "imports", "assessment_scope_assignment_links") if name in tables
    }
    devices = [tuple(row) for row in db.execute(
        "SELECT run_id, state, revision FROM device_collection_authority ORDER BY run_id"
    )] if "device_collection_authority" in tables else []
    scans = [tuple(row) for row in db.execute(
        "SELECT run_id, status FROM scan_runs ORDER BY run_id"
    )] if "scan_runs" in tables else []
    return retirement_authority_token(db), directories, tails, devices, scans


def build_hostname_workspace(
    db_path: Path,
    *,
    topology: dict | None = None,
    config_dir: Path | None = None,
    evidence_dir: Path | None = None,
) -> dict:
    """Build an IP-centered hostname review table without contacting the network."""
    if topology is None:
        from app.network_map import build_topology

        topology = build_topology()
    retained = {item["ip"]: item for item in list_host_identities(db_path)}
    rows: dict[str, dict] = {}

    def row_for(ip: str) -> dict:
        return rows.setdefault(ip, {
            "ip": ip,
            "candidates": {source: [] for source in SOURCES},
            "selected_hostname": None,
            "selected_source": None,
            "selection_persisted": False,
        })

    def add_candidate(
        ip: object,
        hostname: object,
        source: str,
        *,
        observed_at: str | None = None,
        recorded_at: str | None = None,
        also_undated: bool = False,
        evidence_label: str | None = None,
        evidence_url: str | None = None,
        accountability_url: str | None = None,
        lease_expires_at: str | None = None,
        lease_time_left_seconds: int | None = None,
    ) -> None:
        address, name = _ip(ip), _hostname(hostname)
        if not address or not name or source not in SOURCES:
            return
        bucket = row_for(address)["candidates"][source]
        existing = next(
            (item for item in bucket if item["hostname"].casefold() == name.casefold()),
            None,
        )
        candidate = {
            "hostname": name,
            "also_undated": also_undated,
            "source": source,
            "observed_at": observed_at if time_key(observed_at) else None,
            "recorded_at": recorded_at if time_key(recorded_at) else None,
            "evidence_label": evidence_label,
            "evidence_url": evidence_url,
            "accountability_url": accountability_url,
            "lease_expires_at": lease_expires_at,
            "lease_time_left_seconds": lease_time_left_seconds,
        }
        if existing is None:
            bucket.append(candidate)
        else:
            undated = (existing["also_undated"] or also_undated
                       or not existing["observed_at"] or not candidate["observed_at"])
            if (time_key(observed_at) == time_key(existing["observed_at"])
                    and existing["evidence_url"] and evidence_url
                    and time_key(lease_expires_at) != time_key(existing["lease_expires_at"])):
                existing.update(lease_expires_at=None, lease_time_left_seconds=None)
            if (time_key(observed_at) > time_key(existing["observed_at"])
                    or (not existing["observed_at"] and not existing["evidence_url"] and evidence_url)):
                existing.update(candidate)
            existing["also_undated"] = undated

    for node in topology.get("nodes") or []:
        if node.get("scope_id"):
            continue
        addresses = []
        for value in [node.get("ip"), node.get("address"), *(node.get("addresses") or [])]:
            address = _ip(value)
            if address and address not in addresses:
                addresses.append(address)
        hostname = _hostname(node.get("hostname"))
        sources = node.get("sources") or []
        for address in addresses:
            row_for(address)
        scans = node.get("scan_observations") or []
        for scan in scans:
            if scan.get("scope_id") or scan.get("ip") not in addresses:
                continue
            add_candidate(
                scan["ip"], scan.get("hostname"), "nmap",
                observed_at=scan.get("timestamp"), recorded_at=scan.get("recorded_at"),
                evidence_label="Retained Nmap hostname", evidence_url=scan.get("source_url"),
            )
        # A merged node name has no reliable link to an arbitrary source or alias.
        if hostname and len(addresses) == 1 and len(sources) == 1 and not sources[0].get("scope_id"):
            source = sources[0]
            if not scans and source.get("kind") in {"nmap_import", "automated_nmap"}:
                add_candidate(
                    addresses[0], hostname, "nmap", observed_at=source.get("timestamp") if "recorded_at" in source else None,
                    recorded_at=source.get("recorded_at", source.get("timestamp")),
                    evidence_label="Retained Nmap hostname", evidence_url=source.get("url"),
                )
            if not scans and source.get("kind") in {"device_configuration", "configuration_output"}:
                add_candidate(
                    addresses[0], hostname, "config", recorded_at=source.get("timestamp"),
                    evidence_label="Retained device configuration", evidence_url=source.get("url"),
                )
        for observation in node.get("topology_observations") or []:
            protocol = str(observation.get("protocol") or "lldp").casefold()
            if protocol not in {"lldp", "cdp"}:
                protocol = "lldp"
            add_candidate(
                observation.get("management_ip") or node.get("ip"),
                observation.get("neighbor_name"),
                protocol,
                evidence_label=f"Retained {protocol.upper()} neighbor detail",
            )

    device_root = CONFIG_DIR if config_dir is None else config_dir
    for manifest, text, filename in _latest_device_outputs(db_path, device_root):
        device_ip = _ip(manifest.get("device_address"))
        run_id = manifest.get("run_id")
        evidence_url = (
            f"/api/device-configs/{run_id}/files/{filename}"
            if run_id and filename else None
        )
        recorded_at = manifest.get("completed_at") or manifest.get("created_at")
        for evidence in parse_retained_hostname_evidence(text, device_ip=device_ip):
            add_candidate(
                evidence["ip"], evidence["hostname"], evidence["source"],
                recorded_at=recorded_at,
                evidence_label=f"{manifest.get('vendor', 'device')} retained output",
                evidence_url=evidence_url,
                lease_expires_at=evidence.get("lease_expires_at"),
                lease_time_left_seconds=evidence.get("lease_time_left_seconds"),
            )
        for neighbor in parse_topology_neighbors(text):
            source = str(neighbor.get("protocol") or "lldp").casefold()
            add_candidate(
                neighbor.get("management_ip"), neighbor.get("neighbor_name"), source,
                recorded_at=recorded_at,
                evidence_label=f"{source.upper()} neighbor detail",
                evidence_url=evidence_url,
            )

    imported_root = HOSTNAME_EVIDENCE_DIR if evidence_dir is None else evidence_dir
    for evidence in list_hostname_evidence(imported_root, db_path=db_path):
        expiry = evidence.get("lease_expires_at")
        add_candidate(
            evidence.get("ip"), evidence.get("hostname"), evidence.get("source", ""),
            observed_at=evidence.get("observed_at"), recorded_at=evidence.get("imported_at"),
            also_undated=evidence.get("also_undated", False), evidence_label=evidence.get("evidence_label"),
            evidence_url=evidence.get("evidence_url"),
            accountability_url=evidence.get("accountability_url"),
            lease_expires_at=expiry,
            lease_time_left_seconds=_lease_remaining(expiry),
        )

    for ip, identity in retained.items():
        add_candidate(
            ip, identity.get("hostname"), "operator",
            recorded_at=identity.get("imported_at"),
            evidence_label=identity.get("source_filename"),
        )
        row = row_for(ip)
        row["selected_hostname"] = identity.get("hostname")
        row["selected_source"] = identity.get("selection_source") or "operator_import"
        row["selection_persisted"] = True
        row["selection_version"] = identity.get("version")

    default_priority = ("nmap", "config", "lldp", "cdp", "dns", "dhcp")
    for row in rows.values():
        for source in SOURCES:
            row["candidates"][source].sort(
                key=lambda item: (time_key(item["observed_at"]), item["hostname"].casefold()),
                reverse=True,
            )
        row["review_sources"] = [source for source in default_priority if _requires_choice(row["candidates"][source])]
        if not row["selected_hostname"]:
            for source in default_priority:
                if source in row["review_sources"]:
                    break
                if row["candidates"][source]:
                    row["selected_hostname"] = row["candidates"][source][0]["hostname"]
                    row["selected_source"] = source
                    break

    ordered = sorted(rows.values(), key=lambda item: ip_sort_key(item["ip"]))
    counts = {
        source: sum(bool(row["candidates"][source]) for row in ordered)
        for source in SOURCES
    }
    # Bind confirmation to the displayed choices, not the moving lease countdown or page generation time.
    revisions = {}
    for source in default_priority:
        choices = [
            (row["ip"], row.get("selection_version"), row["selected_hostname"], row["selected_source"],
             [(item["hostname"], item["observed_at"], item["recorded_at"], item["evidence_url"],
               item["accountability_url"], item["lease_expires_at"], item["also_undated"])
              for item in row["candidates"][source]])
            for row in ordered if row["candidates"][source]
        ]
        revisions[source] = sha256(json.dumps(choices).encode()).hexdigest()
    return {
        "source_revisions": revisions,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "network_contacted": False,
        "row_count": len(ordered),
        "selected_count": sum(bool(row["selection_persisted"]) for row in ordered),
        "source_counts": counts,
        "review_counts": {source: sum(source in row["review_sources"] for row in ordered) for source in default_priority},
        "methods": [
            {"source": "nmap", "label": "Nmap", "mode": "retained", "detail": "Reuses hostnames already stored in completed Nmap scans."},
            {"source": "dhcp", "label": "DHCP", "mode": "device_pull", "detail": "Reuses retained lease output and shows time remaining when the source provides it."},
            {"source": "dns", "label": "DNS", "mode": "device_pull", "detail": "Reuses retained host tables and static DNS mappings; it does not issue new lookups."},
            {"source": "lldp", "label": "LLDP / CDP", "mode": "device_pull", "detail": "Reuses neighbor details already collected with router, firewall, and switch pulls."},
            {"source": "operator", "label": "Operator", "mode": "local", "detail": "Uses reviewed entries or CSV/TXT imports without contacting the network."},
        ],
        "rows": ordered,
    }
