"""Reviewed capture placement and passive comparisons of retained Map evidence."""
from __future__ import annotations

from datetime import datetime
from hashlib import sha256
from ipaddress import IPv4Address, ip_address, ip_network
import json
from pathlib import Path
import re
import sqlite3
from typing import Callable, Literal
from urllib.parse import quote, urlencode

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from pydantic import BaseModel, ConfigDict, Field

from app.arkime_evidence import read_verified_arkime_source
from app.auth import auth_enabled, session_identity
from app.database import connect_database
from app.device_analysis import analyze_device_collection
from app.device_configs import CONFIG_DIR, _labeled_command_sections, download_artifact
from app.device_collection_authority import (
    COLLECTED_DEVICE_SELECTION_CONTRACT, MANUAL_UPLOAD_SELECTION_CONTRACT, PFSENSE_STATE_UPLOAD,
    _authority_input_rows, _authority_row, get_device_collection_authority,
)
from app.device_limits import MAX_PFSENSE_STATE_BYTES
from app.device_summary_result import (
    _authority_guard, _collected_authority_guard, capture_collected_device_snapshot, capture_manual_upload_snapshot,
)
from app.evidence_maintenance import evidence_mutation
from app.evidence_retirement import require_active_encounter
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, DEVICE_COLLECTION
from app.firewall_runtime_evidence import (
    PFSENSE_HOST, PFSENSE_STATE_ROW, STRUCTURED_TRANSLATION_CONTRACT, pfsense_state_parts,
)
from app.hostname_imports import arkime_parent_url
from app.saved_network_scope_associations import current_scope_association_in_transaction
from app.saved_networks import get_saved_network_on_connection


class Reference(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    import_id: str = Field(min_length=1, max_length=100)
    receipt_id: str = Field(min_length=1, max_length=100)


class Placement(Reference):
    location: str = Field(min_length=1, max_length=160)
    capture_point: str = Field(min_length=1, max_length=160)
    method: str = Field(pattern="^(span|tap|other|unknown)$")
    visibility: str = Field(pattern="^(local_and_gateway|gateway_only|unknown)$")
    direction: str = Field(pattern="^(both|ingress|egress|unknown)$")
    nat_side: str = Field(pattern="^(inside|translated|unknown)$")
    attachment: str = Field(min_length=1, max_length=160)
    saved_network_id: str | None = Field(default=None, max_length=100)
    device_run_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    device_interface: str | None = Field(default=None, min_length=1, max_length=120)
    limits: str = Field(default="", max_length=500)
    effective_from: datetime
    expected_revision: int = Field(default=0, ge=0)


class TranslationReference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    filename: str = Field(min_length=1, max_length=120)
    ordinal: int = Field(default=0, ge=0, lt=10_000)
    format: Literal["structured", "pfsense_state", "auto"] = "structured"


class SessionComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")
    before: Reference
    after: Reference
    translation: TranslationReference | None = None
    configured_only: bool = False


class TrafficPlacement(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["placement"]
    feed_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    scope_id: str = Field(min_length=1, max_length=100)
    revision: int = Field(ge=1, le=2**53 - 1)
    saved_network_id: str = Field(min_length=1, max_length=100)
    device_id: str = Field(min_length=1, max_length=256)


class TrafficComparison(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["comparison"]
    comparison: SessionComparison
    revision: str = Field(pattern=r"^[0-9a-f]{64}$")


TRAFFIC_COMPARISON_STATUSES = frozenset({"Observed translation", "Possible duplicate traffic"})


def create_map_capture_schema(db: sqlite3.Connection) -> None:
    db.execute("""
            CREATE TABLE IF NOT EXISTS map_capture_placements (
                feed_id TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK(revision > 0),
                import_id TEXT NOT NULL REFERENCES arkime_imports(import_id),
                receipt_id TEXT NOT NULL REFERENCES arkime_session_receipts(receipt_id),
                scope_id TEXT NOT NULL REFERENCES network_scopes(scope_id),
                effective_from TEXT NOT NULL,
                source_digest TEXT NOT NULL,
                details TEXT NOT NULL,
                actor TEXT NOT NULL,
                PRIMARY KEY(feed_id, revision)
            )
    """)
    db.execute("""
            CREATE TRIGGER IF NOT EXISTS map_capture_placements_no_update
            BEFORE UPDATE ON map_capture_placements
            BEGIN SELECT RAISE(ABORT, 'Capture placement records are immutable'); END
    """)
    db.execute("""
            CREATE TRIGGER IF NOT EXISTS map_capture_placements_no_delete
            BEFORE DELETE ON map_capture_placements
            BEGIN SELECT RAISE(ABORT, 'Capture placement records are immutable'); END
    """)
    db.execute("DROP INDEX IF EXISTS saved_networks_active_cidr_unique")
    db.execute("CREATE INDEX IF NOT EXISTS saved_networks_active_cidr ON saved_networks(cidr) WHERE active = 1")


def _time(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("Evidence timestamps require a timezone")
    return result


def _session(db: sqlite3.Connection, reference: Reference) -> dict:
    require_active_encounter(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=reference.import_id)
    row = db.execute(
        """SELECT s.*, i.scope_id, i.scope_label, i.scope_version, i.operator_sensor,
                  n.active AS scope_active, n.version AS current_scope_version,
                  o.sha256 AS artifact_sha256, o.metadata_json
           FROM arkime_session_receipts s JOIN arkime_imports i USING(import_id)
           JOIN network_scopes n ON n.scope_id = i.scope_id
           JOIN artifact_observations o ON o.observation_id = i.observation_id
           WHERE s.import_id = ? AND s.receipt_id = ?""",
        (reference.import_id, reference.receipt_id),
    ).fetchone()
    if row is None:
        raise KeyError("Saved Arkime session not found")
    item = dict(row)
    metadata = json.loads(item.pop("metadata_json"))
    connector = metadata.get("connector_id")
    dataset = metadata.get("dataset_identity")
    exact_api = bool(connector and dataset and dataset not in {"unverified", "legacy-unverified"})
    if exact_api:
        matches = db.execute(
            """SELECT run_id FROM arkime_pull_runs
               WHERE import_id = ? AND run_id = ? AND scope_id = ? AND scope_version = ?
                 AND connector_id = ? AND dataset_identity = ? AND state IN ('complete','partial')""",
            (reference.import_id, metadata.get("pull_run_id"), item["scope_id"], item["scope_version"],
             connector, dataset),
        ).fetchall()
        exact_api = len(matches) == 1
    vlans = json.loads(item["vlan_json"])
    # Include the exact retained tags. A shared node can report different VLANs.
    # Exports without verified connector provenance get encounter-local placement.
    feed_key = [connector, dataset] if exact_api else [reference.import_id]
    feed_key.extend([item["source_node"], vlans])
    item.update(
        feed_id=sha256(json.dumps(feed_key, separators=(",", ":")).encode()).hexdigest(),
        feed_identity="connector" if exact_api else "retained encounter",
        vlans=vlans, source_url=arkime_parent_url(item),
    )
    return item


def _source_link(session: dict) -> dict:
    return {
        key: session[key] for key in (
            "import_id", "receipt_id", "source_node", "first_packet", "last_packet",
            "scope_id", "scope_label", "vlans", "source_url",
            "packet_count", "byte_count", "transport", "source_ip", "source_port",
            "destination_ip", "destination_port",
        )
    }


def _saved_attachment(db: sqlite3.Connection, saved_network_id: str, scope_id: str) -> dict:
    network = get_saved_network_on_connection(db, saved_network_id)
    association = current_scope_association_in_transaction(db, saved_network_id)
    if not network or not network["active"] or not association or association["scope_id"] != scope_id:
        raise ValueError("Choose a Saved Network with a reviewed association to this session's scope")
    return network


def _verified_device_snapshot(db_path: Path, run_id: str, connection: sqlite3.Connection | None = None) -> dict:
    authority = get_device_collection_authority(db_path, run_id)
    if not authority or authority["selection_contract"] != COLLECTED_DEVICE_SELECTION_CONTRACT:
        raise ValueError("Runtime NAT review requires an original verified device collection")
    folder = CONFIG_DIR / run_id
    if folder.is_symlink():
        raise ValueError("The retained device collection path is unavailable")
    snapshot = capture_collected_device_snapshot(db_path, run_id, folder, connection=connection)
    guard = _collected_authority_guard(run_id, snapshot, authority)
    if connection is None:
        with connect_database(db_path, read_only=True) as db:
            guard(db)
    else:
        guard(connection)
    return snapshot


def _pfsense_configuration(snapshot: dict):
    if snapshot["manifest_presentation"].get("vendor") != "pfsense" or snapshot["configuration_truncated"]:
        return None
    xml = re.search(r"<pfsense(?:\s[^>]*)?>.*?</pfsense>", snapshot["configuration_text"], re.DOTALL)
    if xml:
        try:
            return ElementTree.fromstring(xml.group())
        except (ElementTree.ParseError, DefusedXmlException):
            return None
    return None


def save_capture_placement(db_path: Path, data: Placement, actor: str, *, session_token: str | None = None) -> dict:
    if data.effective_from.utcoffset() is None:
        raise ValueError("Effective time must include a timezone")
    if bool(data.device_run_id) != bool(data.device_interface):
        raise ValueError("Provide both the firewall collection and its interface")
    with evidence_mutation(db_path):
        source, _ = read_verified_arkime_source(db_path, data.import_id)
        with connect_database(db_path) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            if auth_enabled():
                identity = session_identity(db_path, session_token, connection=db)
                if not identity or identity["username"] != actor or identity["role"] != "admin":
                    raise PermissionError("Sign in with a current administrator account to save placement.")
            if data.device_run_id:
                from app.network_map import parse_config_text

                snapshot = _verified_device_snapshot(db_path, data.device_run_id, db)
                interfaces, _ = parse_config_text(snapshot["configuration_text"])
                names = {item.get("name") for item in interfaces}
                if data.device_interface not in names:
                    config = _pfsense_configuration(snapshot)
                    if config is not None:
                        names.update(item.text for item in config.findall("./interfaces/*/if"))
                if data.device_interface not in names:
                    raise ValueError("That interface is not in the retained firewall collection")
            session = _session(db, data)
            if not session["scope_active"] or not session["source_node"]:
                raise ValueError("Choose a saved session with a source node and an active Network Scope")
            if len(session["vlans"]) > 1:
                raise ValueError("This session reports multiple VLANs. Confirm a single capture segment before assigning placement.")
            values = data.model_dump(exclude={"import_id", "receipt_id", "expected_revision", "effective_from"})
            if data.saved_network_id:
                network = _saved_attachment(db, data.saved_network_id, session["scope_id"])
                values["network"] = network["cidr"]
                values["association_id"] = current_scope_association_in_transaction(
                    db, data.saved_network_id,
                )["association_id"]
            if data.effective_from > _time(session["first_packet"]):
                raise ValueError("Choose a saved session captured during the reviewed placement")
            current = db.execute(
                """SELECT revision, effective_from FROM map_capture_placements
                   WHERE feed_id = ? ORDER BY revision DESC LIMIT 1""",
                (session["feed_id"],),
            ).fetchone()
            revision = current["revision"] if current else 0
            if revision != data.expected_revision:
                raise ValueError("Capture placement changed. Reload and review the latest revision.")
            if current and data.effective_from <= _time(current["effective_from"]):
                raise ValueError("A revised placement needs a new effective time")
            db.execute(
                "INSERT INTO map_capture_placements VALUES (?,?,?,?,?,?,?,?,?)",
                (session["feed_id"], revision + 1, data.import_id, data.receipt_id,
                 session["scope_id"], data.effective_from.isoformat(), source["sha256"],
                 json.dumps(values), actor),
            )
    return {"feed_id": session["feed_id"], "revision": revision + 1, "scope_label": session["scope_label"]}


def _placement_for(db: sqlite3.Connection, session: dict) -> dict | None:
    observed = _time(session["first_packet"])
    end = _time(session["last_packet"])
    rows = db.execute(
        "SELECT * FROM map_capture_placements WHERE feed_id = ? ORDER BY revision DESC",
        (session["feed_id"],),
    ).fetchall()
    for row in rows:
        effective = _time(row["effective_from"])
        if effective <= observed:
            return dict(row) if session["scope_id"] == row["scope_id"] and session["scope_active"] else None
        if effective <= end:
            return None
    return None


def _verify_placement(db_path: Path, db: sqlite3.Connection, row: dict, digests: dict) -> dict:
    import_id = row["import_id"]
    if import_id not in digests:
        record, _ = read_verified_arkime_source(db_path, import_id)
        digests[import_id] = record["sha256"]
    if digests[import_id] != row["source_digest"]:
        raise ValueError("The placement's saved Arkime source changed")
    details = json.loads(row["details"])
    if details.get("saved_network_id"):
        network = _saved_attachment(db, details["saved_network_id"], row["scope_id"])
        association = current_scope_association_in_transaction(db, details["saved_network_id"])
        if network["cidr"] != details["network"] or association["association_id"] != details["association_id"]:
            raise ValueError("The Saved Network assignment changed since placement review")
    if details.get("device_run_id"):
        require_active_encounter(db, source_family=DEVICE_COLLECTION, encounter_id=details["device_run_id"])
    return details


def _local_endpoint(session: dict, details: dict) -> str | None:
    if details["nat_side"] != "inside" or not details.get("network"):
        return None
    network = ip_network(details["network"])
    addresses = {session["source_ip"], session["destination_ip"]}
    local = [address for address in addresses if ip_address(address) in network]
    return local[0] if len(local) == 1 else None


def capture_placements(db_path: Path, scope_id: str | None = None) -> tuple[list[dict], bool]:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        rows = db.execute(
            """SELECT p.* FROM map_capture_placements p WHERE (? IS NULL OR p.scope_id = ?)
               AND NOT EXISTS (
                   SELECT 1 FROM map_capture_placements newer
                   WHERE newer.feed_id = p.feed_id AND newer.revision > p.revision
               ) ORDER BY p.scope_id, p.feed_id LIMIT 101""",
            (scope_id, scope_id),
        ).fetchall()
        result = []
        digests: dict[str, str] = {}
        for row in rows[:100]:
            item = {**dict(row), **json.loads(row["details"])}
            item.pop("details")
            item.pop("source_digest")
            try:
                session = _session(db, Reference(import_id=row["import_id"], receipt_id=row["receipt_id"]))
                details = _verify_placement(db_path, db, dict(row), digests)
                if not session["scope_active"]:
                    raise ValueError("The Network Scope is archived")
            except (LookupError, ValueError, OSError) as exc:
                item.update(status="Needs review", reason=str(exc), session=None)
            else:
                item.update(status="Reviewed placement", session=_source_link(session),
                            feed_identity=session["feed_identity"], sensor=session["operator_sensor"],
                            local_endpoint=_local_endpoint(session, details))
            result.append(item)
    return result, len(rows) > 100


def read_placement_traffic(
    db_path: Path, selected: TrafficPlacement, *, topology: Callable[[], dict],
    revalidate: Callable[[sqlite3.Connection], None],
) -> dict:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        # data_version covers every table. Recheck the exact selection once
        # after a concurrent commit, without following a newer placement.
        version = db.execute("PRAGMA data_version").fetchone()[0]
        db.execute("BEGIN")
        context = _placement_context(db, selected)
        original = _placement_snapshot(db_path, db, selected, context, topology)
        db.commit()
        current = db.execute("PRAGMA data_version").fetchone()[0]
        if current != version:
            db.execute("BEGIN")
            revalidate(db)
            if _placement_context(db, selected) != context:
                raise ValueError("Saved evidence changed while opening this connection.")
            checked = _placement_snapshot(db_path, db, selected, context, topology)
            db.commit()
            if checked != original:
                raise ValueError("The verified Map connection changed.")
            # Startup work can commit during both slow file and topology
            # checks. Finish with a short, fresh read of the exact bindings.
            final = db.execute("PRAGMA data_version").fetchone()[0]
            if final != current:
                db.execute("BEGIN")
                revalidate(db)
                unchanged = _placement_context(db, selected) == context
                db.commit()
                if not unchanged or db.execute("PRAGMA data_version").fetchone()[0] != final:
                    raise ValueError("Saved evidence changed while opening this connection.")
        return original[1]


def _placement_context(db: sqlite3.Connection, selected: TrafficPlacement) -> tuple:
    row = db.execute(
        """SELECT * FROM map_capture_placements WHERE feed_id = ?
           ORDER BY revision DESC LIMIT 1""",
        (selected.feed_id,),
    ).fetchone()
    if row is None or (row["scope_id"], row["revision"]) != (selected.scope_id, selected.revision):
        raise ValueError("The reviewed capture placement changed.")
    session = _session(db, Reference(import_id=row["import_id"], receipt_id=row["receipt_id"]))
    if (
        not session["scope_active"] or session["feed_id"] != row["feed_id"]
        or session["scope_id"] != row["scope_id"]
        or _time(row["effective_from"]) > _time(session["first_packet"])
    ):
        raise ValueError("The saved session no longer matches this placement.")
    details = json.loads(row["details"])
    run_id, interface = details.get("device_run_id"), details.get("device_interface")
    if not run_id or not interface or details.get("saved_network_id") != selected.saved_network_id:
        raise ValueError("The device or Saved Network could not be verified.")
    require_active_encounter(db, source_family=DEVICE_COLLECTION, encounter_id=run_id)
    return (
        row, session, get_saved_network_on_connection(db, selected.saved_network_id),
        current_scope_association_in_transaction(db, selected.saved_network_id),
        _authority_row(db, run_id), _authority_input_rows(db, run_id),
    )


def _placement_snapshot(
    db_path: Path, db: sqlite3.Connection, selected: TrafficPlacement, context: tuple,
    topology: Callable[[], dict],
) -> tuple[tuple, dict]:
    row, session = context[:2]
    details = _verify_placement(db_path, db, dict(row), {})
    run_id = details["device_run_id"]
    snapshot = _verified_device_snapshot(db_path, run_id, db)
    nodes = topology()["nodes"]
    prefix = f"/api/device-configs/{run_id}/files/"
    devices = [
        node for node in nodes
        if node["kind"] in {"device", "gateway"}
        and run_id in node.get("device_configuration_run_ids", [])
    ]
    networks = [
        node for node in nodes
        if node["kind"] == "subnet" and node.get("scope_id") == selected.scope_id
        and node.get("saved_network_id") == selected.saved_network_id
        and node.get("network") == details["network"]
        and node["id"] == f"subnet:{selected.scope_id}:{details['network']}"
    ]
    if len(devices) != 1 or devices[0]["id"] != selected.device_id or len(networks) != 1:
        raise ValueError("The selected Map connection no longer resolves to one device and network.")
    return (snapshot["authority_inputs"], snapshot["manifest_sha256"]), {
        "status": "Reviewed capture placement",
        "connection": f"{devices[0]['label']} ↔ {networks[0]['label']}",
        "reason": "This saved example shows what the feed saw at the reviewed capture point during its observation window.",
        "observations": [_capture_observation(session, details)],
        "device_url": f"{prefix}manifest.json",
    }


def _capture_observation(session: dict, placement: dict) -> dict:
    return {
        **_source_link(session),
        "capture_point": placement["capture_point"],
        "device_interface": placement.get("device_interface"),
        "method": placement["method"],
    }


def _tuple(session: dict) -> tuple:
    return tuple(session[key] for key in ("source_ip", "source_port", "destination_ip", "destination_port"))


def _pfsense_endpoint(value: str) -> tuple[str, int]:
    address, port = value.rsplit(":", 1)
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) <= 65535:
        raise ValueError("Invalid TCP port in pfSense state")
    return str(IPv4Address(address)), int(port)


def _pfsense_state_matches(content: str, before: dict, after: dict, *, interface: str, hostname: str) -> bool:
    parts = pfsense_state_parts(content)
    if parts is None:
        return False
    source_hostname, observed_at, rows = parts
    if source_hostname != hostname or not all(
        _time(session["first_packet"]) <= observed_at <= _time(session["last_packet"])
        for session in (before, after)
    ):
        return False
    before_tuple, after_tuple = _tuple(before), _tuple(after)
    matched = False
    for line in rows:
        match = PFSENSE_STATE_ROW.fullmatch(line.lstrip())
        if not match:
            continue
        try:
            destination = _pfsense_endpoint(match["destination"])
            original = _pfsense_endpoint(match["original"]) + destination
            translated = _pfsense_endpoint(match["translated"]) + destination
        except ValueError:
            continue
        if original == before_tuple or translated == after_tuple:
            if (
                matched or original != before_tuple or translated != after_tuple
                or match["direction"] != "->" or match["interface"] not in {"all", interface}
                or match["state"] != "ESTABLISHED:ESTABLISHED"
            ):
                return False
            matched = True
    return matched and before["transport"] == after["transport"] == "tcp" and before_tuple != after_tuple


def _translation_file_url(reference: TranslationReference) -> str:
    artifact = download_artifact(reference.run_id, reference.filename)
    path = Path(artifact.path)
    if path.parent.is_symlink() or path.is_symlink() or path.stat().st_size > MAX_PFSENSE_STATE_BYTES:
        raise ValueError("Choose an original firewall runtime file under 2 MB")
    return f"/api/device-configs/{reference.run_id}/files/{quote(reference.filename, safe='')}"


def _pfsense_state_source(db_path: Path, db: sqlite3.Connection, reference: TranslationReference) -> tuple[dict, str]:
    url = _translation_file_url(reference)
    authority = get_device_collection_authority(db_path, reference.run_id)
    if not authority or authority["selection_contract"] != MANUAL_UPLOAD_SELECTION_CONTRACT:
        raise ValueError("Choose the original pfSense state file from a retained device upload")
    snapshot = capture_manual_upload_snapshot(db_path, reference.run_id, CONFIG_DIR / reference.run_id)
    _authority_guard(reference.run_id, snapshot, authority)(db)
    if (
        snapshot["source_filename"] != reference.filename or snapshot["raw_truncated"]
        or snapshot["manifest_presentation"].get("vendor") != "pfsense"
        or snapshot["manifest_presentation"].get("operation") != PFSENSE_STATE_UPLOAD
    ):
        raise ValueError("Choose the complete original file from a pfSense device upload")
    return snapshot, url


def _pfsense_state_review(db_path: Path, db: sqlite3.Connection, source: dict, before: dict, after: dict, details: list[dict]) -> tuple[str, str]:
    inside, translated = details
    run_id = inside.get("device_run_id")
    if (
        not run_id or run_id != translated.get("device_run_id")
        or not inside.get("device_interface") or not translated.get("device_interface")
        or inside["device_interface"] == translated["device_interface"]
        or inside["nat_side"] != "inside" or translated["nat_side"] != "translated"
        or before["scope_id"] == after["scope_id"]
        or not inside.get("saved_network_id") or not translated.get("saved_network_id")
    ):
        return "Needs review", "Review the Inside and Translated placements in separate Network Scopes on two interfaces of the same verified firewall."
    snapshot = _verified_device_snapshot(db_path, run_id, db)
    config = _pfsense_configuration(snapshot)
    if config is None:
        return "Needs review", "Choose a verified pfSense collection with the original firewall configuration."
    names = {item.text for item in config.findall("./interfaces/*/if")}
    if not {inside["device_interface"], translated["device_interface"]} <= names:
        return "Needs review", "The reviewed firewall interfaces are missing from the saved pfSense configuration."
    name = config.findtext("./system/hostname", "").strip().rstrip(".")
    domain = config.findtext("./system/domain", "").strip().strip(".")
    hostname = f"{name}.{domain}" if name and domain else name
    normalize = lambda value: str(value or "").strip().rstrip(".").casefold()
    if not PFSENSE_HOST.fullmatch(hostname) or normalize(
        source["manifest_presentation"]["device_address"]
    ) != normalize(snapshot["manifest_presentation"]["device_address"]):
        return "Needs review", "The retained state file and original configuration must identify the same pfSense firewall."
    if not _pfsense_state_matches(source["raw_output"], before, after, interface=translated["device_interface"], hostname=normalize(hostname)):
        return "Needs review", "The original pfSense state does not identify one supported translation matching both sessions and capture times."
    for session, placement, side in ((before, inside, "Inside"), (after, translated, "Translated")):
        if ip_address(session["source_ip"]) not in ip_network(placement["network"]):
            return "Needs review", f"The {side} source address is outside the Saved Network reviewed for that placement."
    return "Observed translation", (
        "The operator-uploaded pfSense state matches both scoped sessions and their reviewed firewall interfaces. "
        "Open the original state file to review this evidence."
    )


def _structured_translation_events(
    db_path: Path, reference: TranslationReference, *, connection: sqlite3.Connection | None = None,
    single_format: bool = False,
) -> tuple[list | None, str]:
    url = _translation_file_url(reference)
    snapshot = _verified_device_snapshot(db_path, reference.run_id, connection)
    if reference.filename == snapshot["raw_filename"] and not snapshot["raw_truncated"]:
        content = snapshot["raw_output"]
    elif reference.filename == snapshot["source_filename"] and not snapshot["configuration_truncated"]:
        content = snapshot["configuration_text"]
    else:
        return None, url
    if single_format and any(PFSENSE_STATE_ROW.fullmatch(line.lstrip()) for line in content.splitlines()):
        return None, url
    event_exports = []
    for section in [content, *_labeled_command_sections(content).values()]:
        try:
            parsed = json.loads(section)
        except (ValueError, RecursionError):
            continue
        if isinstance(parsed, dict) and parsed.get("contract") == STRUCTURED_TRANSLATION_CONTRACT:
            event_exports.append(parsed)
    if len(event_exports) != 1 or event_exports[0].get("device_address") != snapshot["manifest_presentation"]["device_address"]:
        return None, url
    events = event_exports[0].get("events")
    return events if isinstance(events, list) else None, url


def _translation_evidence(db_path: Path, reference: TranslationReference) -> tuple[dict | None, str]:
    events, url = _structured_translation_events(db_path, reference)
    if events is None:
        return None, url
    if reference.ordinal >= len(events) or not isinstance(events[reference.ordinal], dict):
        raise ValueError("Choose a translation event in the retained firewall file")
    return events[reference.ordinal], url


def _event_side_matches(values: dict, session: dict, placement: dict, run_id: str) -> bool:
    try:
        event_tuple = (
            str(ip_address(values["source_ip"])), values["source_port"],
            str(ip_address(values["destination_ip"])), values["destination_port"],
        )
        return (
            type(values["source_port"]) is int and type(values["destination_port"]) is int
            and event_tuple == _tuple(session) and values["scope_id"] == session["scope_id"]
            and values["attachment"] == placement["attachment"] and placement.get("device_run_id") == run_id
            and bool(placement.get("device_interface")) and values["interface"] == placement["device_interface"]
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def _matching_event_sides(event: dict, before: dict, after: dict, details: list[dict], run_id: str) -> tuple[bool, bool]:
    try:
        timestamp = _time(event["observed_at"])
        if event["transport"].lower() != before["transport"] or before["transport"] != after["transport"]:
            return False, False
        return (
            _time(before["first_packet"]) <= timestamp <= _time(before["last_packet"])
            and _event_side_matches(event.get("before"), before, details[0], run_id),
            _time(after["first_packet"]) <= timestamp <= _time(after["last_packet"])
            and _event_side_matches(event.get("after"), after, details[1], run_id),
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        return False, False


def _automatic_translation_event(events: list, before: dict, after: dict, details: list[dict], run_id: str) -> tuple[int | None, str]:
    if len(events) > 10_000:
        return None, "Choose a verified runtime export containing no more than 10,000 events."
    if before["scope_id"] == after["scope_id"] or _tuple(before) == _tuple(after):
        return None, "Choose sessions in different Network Scopes that show a change to the connection."
    # A second claim for either selected side makes the evidence ambiguous.
    match = None
    related_count = 0
    for number, event in enumerate(events, start=1):
        sides = _matching_event_sides(event, before, after, details, run_id)
        if any(sides):
            related_count += 1
            if related_count > 1:
                return None, "More than one runtime event claims a selected session. Review the original export."
            if all(sides):
                match = number
    if match is None:
        return None, "No single event matches both scoped sessions, capture times, and reviewed placements."
    return match, "One event in the original verified firewall export matches both scoped sessions."


def _comparison_context(db: sqlite3.Connection, comparison: SessionComparison) -> tuple:
    before = _session(db, comparison.before)
    after = _session(db, comparison.after)
    placements = [_placement_for(db, session) for session in (before, after)]
    dependencies = []
    device_runs = set()
    for placement in placements:
        if not placement:
            continue
        details = json.loads(placement["details"])
        require_active_encounter(db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=placement["import_id"])
        if network_id := details.get("saved_network_id"):
            dependencies.append(get_saved_network_on_connection(db, network_id))
            dependencies.append(current_scope_association_in_transaction(db, network_id))
        if run_id := details.get("device_run_id"):
            device_runs.add(run_id)
    if comparison.translation:
        device_runs.add(comparison.translation.run_id)
    for run_id in sorted(device_runs):
        require_active_encounter(db, source_family=DEVICE_COLLECTION, encounter_id=run_id)
        authority = db.execute(
            """SELECT state, revision, artifact_sha256, semantic_manifest_sha256
               FROM device_collection_authority WHERE run_id = ?""",
            (run_id,),
        ).fetchone()
        dependencies.append((run_id, tuple(authority) if authority else None))
    return before, after, placements, dependencies


def _compare_in_snapshot(db_path: Path, db: sqlite3.Connection, comparison: SessionComparison, context: tuple) -> dict:
    digests: dict[str, str] = {}
    before, after, placements, _ = context
    for import_id in {before["import_id"], after["import_id"]}:
        source, _ = read_verified_arkime_source(db_path, import_id)
        digests[import_id] = source["sha256"]
    if any(digests[item["import_id"]] != item["artifact_sha256"] for item in (before, after)):
        raise ValueError("The selected Arkime evidence changed while it was being read.")
    details = []
    placement_problem = None
    for placement in placements:
        if placement is not None:
            try:
                details.append(_verify_placement(db_path, db, placement, digests))
            except (ValueError, LookupError, OSError) as exc:
                placement_problem = str(exc)
    result = {"before": _source_link(before), "after": _source_link(after), "status": "Needs review",
              "reason": "Both sessions need applicable reviewed capture placements.", "translation_url": None}
    event = None
    automatic_events = None
    pfsense_source = None
    if comparison.translation is not None:
        if comparison.configured_only:
            reference = comparison.translation
            analysis = analyze_device_collection(reference.run_id, db_path=db_path, config_dir=CONFIG_DIR,
                                                 include_correlations=False, read_only_verified=True)
            original = next((item for item in analysis["evidence"] if item["label"] == "Configuration evidence"), {})
            if original.get("filename") == reference.filename and analysis["policy"]["nat"]:
                download_artifact(reference.run_id, reference.filename)
                url = original["url"]
                return {**result, "status": "Configured translation", "translation_url": url,
                        "reason": "The retained configuration contains NAT rules. A runtime match has not been established."}
            return {**result, "reason": "Choose the retained configuration file with parsed NAT statements."}
        reference = comparison.translation
        selected_format = reference.format
        if selected_format == "auto":
            authority = get_device_collection_authority(db_path, reference.run_id) or {}
            contract = authority.get("selection_contract")
            if contract == COLLECTED_DEVICE_SELECTION_CONTRACT:
                selected_format = "verified_export"
            elif contract == MANUAL_UPLOAD_SELECTION_CONTRACT:
                semantics = json.loads(authority.get("semantic_manifest_json") or "{}")
                if isinstance(semantics, dict) and semantics.get("operation") == PFSENSE_STATE_UPLOAD:
                    selected_format = "pfsense_state"
        if selected_format == "pfsense_state":
            pfsense_source, url = _pfsense_state_source(db_path, db, reference)
            result["translation_format"] = "pfsense_state"
        elif selected_format == "verified_export":
            automatic_events, url = _structured_translation_events(db_path, reference, connection=db, single_format=True)
            if automatic_events is None:
                result["reason"] = "Choose an original verified export containing one supported firewall runtime format."
        elif selected_format == "structured":
            event, url = _translation_evidence(db_path, reference)
            if event is None:
                result["reason"] = "This file does not contain a supported runtime translation record."
        else:
            url = _translation_file_url(reference)
            result["reason"] = "Choose a supported native runtime file or the common export from an original verified firewall collection."
        result["translation_url"] = url
    if placement_problem:
        return {**result, "reason": placement_problem}
    if len(details) != 2:
        return result
    before_attachment, after_attachment = (item["attachment"] for item in details)
    for name, session, placement in zip(("before", "after"), (before, after), details):
        result[name] = {
            **_capture_observation(session, placement),
            "network": placement.get("network"),
            "attachment": placement["attachment"],
        }
    if before["feed_id"] == after["feed_id"] or before_attachment == after_attachment:
        return {**result, "reason": "Choose sessions from two distinct reviewed capture points."}
    if pfsense_source is not None:
        status, reason = _pfsense_state_review(db_path, db, pfsense_source, before, after, details)
        return {**result, "status": status, "reason": reason}
    if automatic_events is not None:
        number, reason = _automatic_translation_event(automatic_events, before, after, details, comparison.translation.run_id)
        if number is not None:
            result.update(status="Observed translation", translation_format="structured", translation_event_number=number)
        return {**result, "reason": reason}
    if event is not None:
        if (
            before["scope_id"] != after["scope_id"]
            and _tuple(before) != _tuple(after)
            and all(_matching_event_sides(event, before, after, details, comparison.translation.run_id))
        ):
            return {**result, "status": "Observed translation", "reason": "The retained firewall event matches both scoped sessions."}
        return {**result, "reason": "The retained translation does not match both scoped sessions and capture times."}
    if comparison.translation is not None:
        return result
    if (
        before["scope_id"] == after["scope_id"]
        and before["transport"] in {"tcp", "udp"} and before["transport"] == after["transport"]
        and None not in _tuple(before) and _tuple(before) == _tuple(after)
        and max(_time(before["first_packet"]), _time(after["first_packet"]))
        <= min(_time(before["last_packet"]), _time(after["last_packet"]))
    ):
        return {**result, "status": "Possible duplicate traffic",
                "reason": "The scoped session addresses, ports, protocol and times match. Both originals and counts are retained."}
    if comparison.translation is None:
        result["reason"] = "No matching runtime translation or same-scope session overlap was found."
    return result


def compare_capture_sessions(
    db_path: Path, comparison: SessionComparison, *, expected_revision: str | None = None,
) -> dict:
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        revision = db.execute("PRAGMA data_version").fetchone()[0]
        db.execute("BEGIN")
        context = _comparison_context(db, comparison)
        selection = comparison.model_dump(mode="json")
        capture_revision = sha256(json.dumps(
            [selection, context], sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        if expected_revision is not None and capture_revision != expected_revision:
            raise ValueError("Saved evidence changed since this comparison was opened.")
        result = _compare_in_snapshot(db_path, db, comparison, context)
        db.commit()
        if db.execute("PRAGMA data_version").fetchone()[0] != revision:
            db.execute("BEGIN")
            try:
                unchanged = _comparison_context(db, comparison) == context
            except (ValueError, LookupError) as exc:
                raise ValueError("Saved evidence changed during comparison. Reload and review it again.") from exc
            if not unchanged:
                raise ValueError("Saved evidence changed during comparison. Reload and review it again.")
        if result["status"] in TRAFFIC_COMPARISON_STATUSES and expected_revision is None:
            # Reopening the view verifies these exact sources again. The URL carries
            # references and a revision, never source contents or counters.
            handoff = {"kind": "comparison", "comparison": selection, "revision": capture_revision}
            result["traffic_url"] = "/network-map/traffic?" + urlencode({
                "selection": json.dumps(handoff, separators=(",", ":")),
            })
        return result


def read_comparison_traffic(db_path: Path, selected: TrafficComparison) -> dict:
    result = compare_capture_sessions(
        db_path, selected.comparison, expected_revision=selected.revision,
    )
    if result["status"] not in TRAFFIC_COMPARISON_STATUSES:
        raise ValueError("The saved captures no longer support this traffic comparison.")
    return {**result, "observations": [result["before"], result["after"]]}
