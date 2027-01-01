from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import pty
import re
import select
import shlex
import shutil
import sqlite3
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Callable, Iterable, Literal

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse

from app.accountability import (
    capture_allows_verification, device_capture_receipt, stop_accountability_capture,
)
from app.build_info import APP_VERSION, BUILD_COMMIT, BUILD_ID
from app.auth import SESSION_COOKIE, auth_enabled
from app.active_collection import require_active_collection
from app import device_boundary, device_vault, device_review, device_publication
from app.database import connect_database
from app.evidence_maintenance import guarded_evidence_mutation
from app.evidence_retirement import (
    EvidenceRetirementError,
    RetiredEvidenceDependency,
    require_active_encounter,
    retired_encounter_ids,
)
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.firewall_runtime_evidence import STRUCTURED_TRANSLATION_CONTRACT, detect_native_firewall_vendor
from app.artifacts import (
    init_artifact_storage,
    link_artifact,
    register_artifact_file,
    register_finalized_files,
    sha256_file,
)
from app.device_collection_authority import (
    AUTHORITY_MARKER,
    COLLECTED_DEVICE_SELECTION_CONTRACT,
    MANUAL_UPLOAD_SELECTION_CONTRACT,
    PFSENSE_STATE_UPLOAD,
    DeviceCollectionDeleted,
    DeviceCollectionIncomplete,
    DeviceCollectionIntegrityError,
    activate_collected_device_authority,
    activate_manual_upload_authority,
    authority_manifest_marker,
    begin_collected_device_authority,
    begin_manual_upload_authority,
    collected_device_manifest_semantics,
    get_device_collection_authority,
    init_device_collection_authority_storage,
    require_active_snapshot,
    require_available_collection,
    tombstone_device_collection,
)
from app.device_limits import (
    MAX_PFSENSE_STATE_BYTES,
    MAX_RESPONSE_OUTPUT_CHARS,
    MAX_RETAINED_COLLECTION_BYTES,
    MAX_SUMMARY_ITEMS,
    MAX_SUMMARY_TEXT_BYTES,
    MAX_UPLOAD_BYTES,
)
from app.device_collection_profiles import (
    archive_device_collection_profile,
    create_device_collection_profile,
    create_device_collection_profile_version,
    get_device_collection_profile,
    list_device_collection_profiles,
)
from app.device_command_receipt_contract import (
    COMMAND_RECEIPT_ACKNOWLEDGEMENT,
    COMMAND_RECEIPT_EXECUTION_STATUS,
    command_receipt_id,
    command_receipt_source,
    normalize_command_for_attribution,
)
from app.request_identity import bind_signed_in_actor, signed_in_username
from app.network_scopes import get_network_scope
from app.collection_safety_setup import (
    CollectionSafetySetupIncomplete,
    get_collection_safety_status,
    require_collection_safety_ready,
)
from app.device_contact_work import (
    DeviceContactClaim,
    DeviceContactConflict,
    assert_device_contact_claim,
    assert_device_contact_claim_on_connection,
    claim_device_contact_run,
    close_device_contact_after_review,
    commit_device_contact_publication_on_connection,
    create_device_contact_run,
    device_contact_cancellation_requested,
    get_device_contact_run,
    get_device_contact_attempt_for_review,
    list_open_device_contact_runs,
    list_unsynced_device_contact_presentations,
    mark_device_contact_active,
    mark_device_contact_presentation_synced,
    mark_device_contact_starting,
    publish_device_contact_terminal,
    prepare_device_contact_publication,
    publish_device_contact_files_moved,
    recover_abandoned_device_contact,
    renew_device_contact_claim,
    request_device_contact_cancellation,
)
from app.work_coordination import (
    WorkLeaseLost,
)
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

DATA_DIR = Path(os.environ.get("ANALYZER_DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "analyzer.db"
CONFIG_DIR = DATA_DIR / "device-configs"
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}$")
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
KEY_RE = re.compile(r"^/keys/[A-Za-z0-9._/-]{1,180}$")
INTERFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
CUSTOM_COMMAND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/,=|?*+-]{0,199}$")
RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ARTIFACT_NAMES = (
    "manifest.json",
    "stdout.txt",
    "stderr.txt",
    "command-history.txt",
    "accountability.pcap",
    "capture-stderr.txt",
)
UPLOADED_ARTIFACT_RE = re.compile(r"^uploaded-[A-Za-z0-9_.-]{1,100}$")
COLLECTION_ARTIFACT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}-config\.txt$")
COLLECTION_COPY_CHUNK_BYTES = 1024 * 1024
PASSWORD_SESSION_TTL_SECONDS = 90
DEVICE_CONTACT_LEASE_SECONDS = 60
DEVICE_CONTACT_RENEW_SECONDS = 15
DEVICE_CONTACT_OWNER_ID = f"device-process:{os.getpid()}:{uuid.uuid4().hex}"
CISCO_COLLECTION_TIMEOUT_SECONDS = 600
MAX_ADDITIONAL_COMMANDS = 20
PROFILE_SETTING_FIELDS = (
    "vendor", "device_type", "device_types", "device_address", "device_name",
    "username", "ssh_port", "additional_commands", "preferred_scope_id",
)
READ_ONLY_COMMAND_PREFIXES = {
    "show", "display", "get", "ping", "traceroute", "mtr",
    "cat", "netstat", "sockstat", "uptime", "uname", "dmesg",
}
READ_ONLY_FILTER_PREFIXES = {
    "include", "exclude", "match", "display", "grep", "egrep",
    "head", "tail", "count", "no-more",
}


def _write_json_atomic(path: Path, value: dict) -> None:
    from app.evidence_library import device_metadata_publication
    with device_metadata_publication(DB_PATH, CONFIG_DIR, path):
        _write_json_atomic_source(path, value)


def _write_json_atomic_source(path: Path, value: dict) -> None:
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(value, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@dataclass
class DeviceContactFence:
    db_path: Path
    claim: DeviceContactClaim
    contact_certification: dict[str, object] | None = None
    _stop: threading.Event = field(default_factory=threading.Event)
    _lost: threading.Event = field(default_factory=threading.Event)
    _cancel_requested: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None
    _process_lock: threading.Lock = field(default_factory=threading.Lock)
    _processes: list[object] = field(default_factory=list)

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._renew_loop,
            name=(
                f"device-contact-{self.claim.run_id[:8]}-"
                f"{self.claim.attempt_number}"
            ),
            daemon=True,
        )
        self._thread.start()

    def _renew_loop(self) -> None:
        next_renewal = time.monotonic() + DEVICE_CONTACT_RENEW_SECONDS
        while not self._stop.wait(0.5):
            try:
                self._assert_certification_current()
                if device_contact_cancellation_requested(self.db_path, self.claim):
                    self._cancel_requested.set()
                    self._terminate_processes()
                    return
                if time.monotonic() >= next_renewal:
                    self.claim = renew_device_contact_claim(
                        self.db_path,
                        self.claim,
                        lease_seconds=DEVICE_CONTACT_LEASE_SECONDS,
                    )
                    next_renewal = time.monotonic() + DEVICE_CONTACT_RENEW_SECONDS
            except (DeviceContactConflict, WorkLeaseLost, sqlite3.Error):
                self._lost.set()
                self._terminate_processes()
                return

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)

    def assert_on_connection(self, connection: sqlite3.Connection) -> None:
        if self._lost.is_set():
            raise WorkLeaseLost("This process lost device-contact ownership")
        assert_device_contact_claim_on_connection(connection, self.claim)

    def assert_current(self) -> None:
        if self._lost.is_set():
            raise WorkLeaseLost("This process lost device-contact ownership")
        assert_device_contact_claim(self.db_path, self.claim)

    def claim_summary(self) -> dict[str, object]:
        return {
            "run_id": self.claim.run_id,
            "attempt_number": self.claim.attempt_number,
            "run_lease": self.claim.run_lease.as_claim(),
            "capacity_lease": self.claim.capacity_lease.as_claim(),
        }

    def cancellation_requested(self) -> bool:
        if self._cancel_requested.is_set():
            return True
        requested = device_contact_cancellation_requested(self.db_path, self.claim)
        if requested:
            self._cancel_requested.set()
            self._terminate_processes()
        return requested

    def assert_contact_allowed(self) -> None:
        self.assert_current()
        self._assert_certification_current()
        if self.cancellation_requested():
            raise DeviceContactConflict("Cancellation is pending for this device contact")

    def _assert_certification_current(self) -> None:
        if self.contact_certification is None:
            return
        try:
            require_device_contact_certification_ready(
                self.contact_certification, self.db_path
            )
        except CollectionSafetySetupIncomplete as exc:
            raise DeviceContactConflict(
                f"Mission Environment changed during device contact: {exc}"
            ) from exc

    def register_process(self, process: object | None) -> None:
        if process is None:
            return
        with self._process_lock:
            self._processes.append(process)
        if self._lost.is_set() or self._cancel_requested.is_set():
            self._terminate_processes()

    def unregister_process(self, process: object | None) -> None:
        if process is None:
            return
        with self._process_lock:
            self._processes = [item for item in self._processes if item is not process]

    def capture_interrupted(self) -> bool:
        return self._lost.is_set() or self._cancel_requested.is_set()

    def request_stop(self) -> None:
        self._cancel_requested.set()
        self._terminate_processes()

    def _terminate_processes(self) -> None:
        with self._process_lock:
            processes = list(self._processes)
        for process in processes:
            try:
                if process.poll() is None:
                    process.terminate()
            except (AttributeError, OSError):
                continue
        for process in processes:
            try:
                if process.poll() is None:
                    process.wait(timeout=2)
            except (AttributeError, OSError, subprocess.TimeoutExpired):
                try:
                    process.kill()
                    process.wait(timeout=2)
                except (AttributeError, OSError, subprocess.TimeoutExpired):
                    pass


def acquire_device_contact_fence(
    run_id: str,
    *,
    operation_kind: str,
    subject_key: str,
    request: dict[str, object],
    created_by: str,
    contact_certification: dict[str, object] | None = None,
    db_path: Path | None = None,
    mass_batch_id: str | None = None,
) -> DeviceContactFence:
    db_path = DB_PATH if db_path is None else db_path
    from app.scan_work_recovery import device_contact_paused
    if device_contact_paused(db_path.parent):
        raise DeviceContactConflict(
            "Device contact is paused until an administrator reviews unfinished work"
        )
    create_device_contact_run(
        db_path,
        operation_kind=operation_kind,
        subject_key=subject_key,
        request=request,
        created_by=created_by,
        run_id=run_id,
        mass_batch_id=mass_batch_id,
    )
    claim = claim_device_contact_run(
        db_path,
        run_id,
        owner_id=DEVICE_CONTACT_OWNER_ID,
        lease_seconds=DEVICE_CONTACT_LEASE_SECONDS,
    )
    fence = DeviceContactFence(db_path, claim, contact_certification)
    fence.start()
    return fence


def publish_device_contact_starting(
    run_dir: Path, manifest: dict, fence: DeviceContactFence
) -> None:
    certification = manifest.get("device_contact_certification")
    if isinstance(certification, dict):
        fence.contact_certification = certification
    try:
        setup = require_device_contact_manifest_ready(manifest, fence.db_path)
    except CollectionSafetySetupIncomplete as exc:
        raise DeviceContactConflict(f"Mission Environment: {exc}") from exc
    if not mark_device_contact_starting(fence.db_path, fence.claim):
        raise DeviceContactConflict("The device contact was cancelled before it started")
    manifest["collection_safety_setup"] = setup["review"]
    manifest["contact_phase"] = "contact_starting"
    manifest["contact_started_at"] = utc_now()
    manifest["work_claim"] = fence.claim_summary()
    _write_json_atomic(run_dir / "manifest.json", manifest)


def publish_device_contact_active(
    run_dir: Path, manifest: dict, fence: DeviceContactFence
) -> None:
    mark_device_contact_active(fence.db_path, fence.claim)
    manifest["contact_phase"] = "contact_active"
    manifest["work_claim"] = fence.claim_summary()
    _write_json_atomic(run_dir / "manifest.json", manifest)


def _device_contact_staging_dir(
    run_dir: Path, fence: DeviceContactFence,
) -> Path:
    staging_root = run_dir / ".attempts"
    staging_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if staging_root.is_symlink() or staging_root.resolve().parent != run_dir.resolve():
        raise DeviceContactConflict("Device-contact staging path is unsafe")
    staging = staging_root / str(fence.claim.attempt_number)
    staging.mkdir(mode=0o700, exist_ok=False)
    if staging.is_symlink() or staging.resolve().parent != staging_root.resolve():
        raise DeviceContactConflict("Device-contact attempt path is unsafe")
    return staging


def _promote_device_contact_files(
    staging: Path, run_dir: Path, fence: DeviceContactFence,
) -> str:
    """Promote only stable regular files after every contact process is reaped."""
    fence.assert_contact_allowed()
    if staging.is_symlink() or not staging.is_dir():
        raise DeviceContactConflict("Device-contact staging directory is unavailable")
    inventory: list[dict[str, object]] = []
    source_paths: list[tuple[Path, str, int]] = []
    allowed_names = set(ARTIFACT_NAMES) - {"manifest.json"}
    for path in sorted(staging.iterdir(), key=lambda item: item.name):
        if (
            path.is_symlink()
            or not path.is_file()
            or (
                not COLLECTION_ARTIFACT_RE.fullmatch(path.name)
                and path.name not in allowed_names
            )
        ):
            raise DeviceContactConflict("Device-contact staging contains an unsafe file")
        before = path.stat()
        digest, size = sha256_file(path)
        after = path.stat()
        if (
            before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns
        ) != (
            after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ) or size != after.st_size:
            raise DeviceContactConflict("A device-contact file changed during promotion")
        inventory.append({"filename": path.name, "sha256": digest, "size_bytes": size})
        source_paths.append((path, digest, size))
    publication_id = prepare_device_contact_publication(
        fence.db_path, fence.claim, inventory
    )

    def move_files() -> None:
        for path, digest, size in source_paths:
            destination = run_dir / path.name
            if destination.exists() or destination.is_symlink():
                raise DeviceContactConflict("A retained device-contact filename already exists")
            os.replace(path, destination)
            promoted_digest, promoted_size = sha256_file(destination)
            if (promoted_digest, promoted_size) != (digest, size):
                raise DeviceContactConflict("A promoted device-contact file failed verification")

    publish_device_contact_files_moved(
        fence.db_path, fence.claim, publication_id, move_files
    )
    return publication_id


def finalize_device_contact(
    run_dir: Path,
    manifest: dict,
    fence: DeviceContactFence,
    publication_id: str | None,
) -> bool:
    """Publish retained evidence only while this process owns the exact contact."""
    try:
        # Complete every schema initializer before taking the one terminal writer
        # transaction; nested setup connections cannot run under that lock.
        init_artifact_storage(fence.db_path)
        init_device_collection_authority_storage(fence.db_path)
        from app.pipeline_intake import init_pipeline_intake_storage
        from app.device_evidence_catalog import ensure_device_evidence_catalog_schema

        init_pipeline_intake_storage(fence.db_path)
        with connect_database(fence.db_path) as setup_connection:
            ensure_device_evidence_catalog_schema(setup_connection)
        verified = False

        def publish(connection: sqlite3.Connection) -> None:
            nonlocal verified
            # Freeze the final ownership receipt before authority activation records
            # the canonical manifest in the disposable current-device selector.
            # Updating it after activation makes the retained manifest differ from
            # the selector immediately and forces Hunt to refuse otherwise valid
            # evidence until a restart rebuilds the selector.
            manifest["work_claim"] = fence.claim_summary()
            held = device_publication.retain_mass_result(connection, manifest, fence.claim.run_id)
            if not held and publication_id is not None:
                verified = _finalize_device_collection(
                    run_dir,
                    manifest,
                    transaction_guard=fence.assert_on_connection,
                    publication_guard=None,
                    connection=connection,
                    strict=True,
                    start_worker=False,
                    write_manifest=False,
                )
            if publication_id is not None:
                commit_device_contact_publication_on_connection(
                    connection, fence.claim, publication_id
                )

        status = str(manifest.get("status") or "failed")
        outcome = (
            "complete" if status == "completed"
            else "cancelled" if status in {"cancelled", "expired"}
            else "failed"
        )
        manifest["contact_phase"] = (
            "complete" if outcome == "complete" else "contact_stopped"
        )
        publish_device_contact_terminal(
            fence.db_path,
            fence.claim,
            outcome=outcome,
            reason=f"Device contact ended {status}",
            transaction_callback=publish,
            terminal_manifest=manifest,
        )
        fence.stop()
        _write_json_atomic(run_dir / "manifest.json", manifest)
        mark_device_contact_presentation_synced(
            fence.db_path, fence.claim.run_id
        )
        if verified:
            from app.derived_jobs import start_derived_job_worker

            try:
                start_derived_job_worker(DB_PATH, DB_PATH.parent)
            except Exception:
                pass
        return verified
    except BaseException:
        fence.stop()
        raise


def _abandon_manual_upload(db_path: Path, run_id: str, run_dir: Path) -> None:
    try:
        tombstone_device_collection(db_path, run_id)
    except Exception:
        pass
    try:
        shutil.rmtree(run_dir)
    except OSError:
        pass

VENDORS = ("vyos", "cisco", "juniper", "pfsense", "unifi")
DEVICE_TYPES = ("router", "firewall", "switch")

COMMAND_HISTORY_COMMANDS = {
    "vyos": "show history",
    "cisco": "show history all",
    "juniper": "show cli history | no-more",
    "pfsense": "cat ~/.history",
    "unifi": "cat ~/.bash_history ~/.ash_history ~/.history 2>/dev/null",
}

TEMPLATES: dict[str, dict[str, tuple[str, ...]]] = {
    "vyos": {
        "router": (
            "show version",
            "show configuration commands",
            "show interfaces",
            "show ip route",
            "show arp",
            "show ipv6 neighbors",
            "show lldp neighbors detail",
            "show dhcp server leases",
            "show firewall",
        ),
        "firewall": (
            "show version",
            "show configuration commands",
            "show interfaces",
            "show ip route",
            "show arp",
            "show ipv6 neighbors",
            "show lldp neighbors detail",
            "show dhcp server leases",
            "show firewall",
        ),
    },
    "cisco": {
        "router": (
            "terminal length 0",
            "show version",
            "show running-config",
            "show startup-config",
            "show ip interface brief",
            "show interfaces",
            "show ip route",
            "show ip arp",
            "show ipv6 neighbors",
            "show cdp neighbors detail",
            "show lldp neighbors detail",
            "show hosts",
            "show ip dhcp binding",
            "show access-lists",
        ),
        "firewall": (
            "terminal pager 0",
            "show version",
            "show running-config",
            "show startup-config",
            "show interface ip brief",
            "show interface",
            "show route",
            "show arp",
            "show ipv6 neighbor",
            "show cdp neighbors detail",
            "show lldp neighbors detail",
            "show hosts",
            "show dhcpd binding",
            "show access-list",
        ),
        "switch": (
            "terminal length 0",
            "show version",
            "show running-config",
            "show startup-config",
            "show ip interface brief",
            "show interfaces status",
            "show interfaces description",
            "show interfaces switchport",
            "show interfaces trunk",
            "show vlan brief",
            "show mac address-table",
            "show spanning-tree summary",
            "show spanning-tree",
            "show etherchannel summary",
            "show port-channel summary",
            "show power inline",
            "show ip arp",
            "show ipv6 neighbors",
            "show cdp neighbors detail",
            "show lldp neighbors detail",
            "show hosts",
            "show ip dhcp snooping binding",
            "show ip route",
        ),
    },
    "juniper": {
        "router": (
            "show version",
            "show configuration | display set",
            "show interfaces terse",
            "show interfaces detail",
            "show route",
            "show arp no-resolve",
            "show ipv6 neighbors",
            "show lldp neighbors detail",
            "show firewall",
        ),
        "firewall": (
            "show version",
            "show configuration | display set",
            "show interfaces terse",
            "show interfaces detail",
            "show route",
            "show arp no-resolve",
            "show ipv6 neighbors",
            "show lldp neighbors detail",
            "show security policies",
            "show firewall",
        ),
        "switch": (
            "show version",
            "show configuration | display set",
            "show interfaces terse",
            "show interfaces descriptions",
            "show ethernet-switching interfaces detail",
            "show ethernet-switching table",
            "show vlans detail",
            "show spanning-tree bridge",
            "show spanning-tree interface",
            "show lacp interfaces",
            "show poe interface all",
            "show arp no-resolve",
            "show ipv6 neighbors",
            "show lldp neighbors detail",
            "show route",
        ),
    },
    "pfsense": {
        "router": (
            "cat /etc/version",
            "ifconfig",
            "netstat -rn",
            "arp -an",
            "ndp -an",
            "pfctl -sr",
            "pfctl -sn",
            "cat /var/dhcpd/var/db/dhcpd.leases",
            "cat /var/unbound/host_entries.conf",
            "for table in $(pfctl -s Tables | tr -d '<>'); do printf '__NCT_PF_TABLE__ %s\\n' \"$table\"; pfctl -t \"$table\" -T show; done",
            "cat /cf/conf/config.xml",
        ),
        "firewall": (
            "cat /etc/version",
            "ifconfig",
            "netstat -rn",
            "arp -an",
            "ndp -an",
            "pfctl -sr",
            "pfctl -sn",
            "cat /var/dhcpd/var/db/dhcpd.leases",
            "cat /var/unbound/host_entries.conf",
            "for table in $(pfctl -s Tables | tr -d '<>'); do printf '__NCT_PF_TABLE__ %s\\n' \"$table\"; pfctl -t \"$table\" -T show; done",
            "cat /cf/conf/config.xml",
        ),
    },
    "unifi": {
        "router": (
            "uname -a",
            "cat /etc/os-release",
            "ubnt-device-info summary",
            "ip -details address show",
            "ip -4 route show table all",
            "ip -6 route show table all",
            "ip -4 neigh show",
            "ip -6 neigh show",
            "bridge vlan show",
            "ss -lntup",
            "iptables-save",
            "nft list ruleset",
            "ipset save",
            "lldpcli show neighbors details",
            "cat /run/dnsmasq.leases",
            "cat /mnt/data/udapi-config/dnsmasq.lease",
        ),
        "firewall": (
            "uname -a",
            "cat /etc/os-release",
            "ubnt-device-info summary",
            "ip -details address show",
            "ip -4 route show table all",
            "ip -6 route show table all",
            "ip -4 neigh show",
            "ip -6 neigh show",
            "bridge vlan show",
            "ss -lntup",
            "iptables-save",
            "nft list ruleset",
            "ipset save",
            "lldpcli show neighbors details",
            "cat /run/dnsmasq.leases",
            "cat /mnt/data/udapi-config/dnsmasq.lease",
        ),
        "switch": (
            "uname -a",
            "cat /etc/os-release",
            "ubnt-device-info",
            "mca-cli-op info",
            "mca-cli-op show",
            "ip -details address show",
            "ip -details link show",
            "ip -4 route show table all",
            "ip -6 route show table all",
            "ip -4 neigh show",
            "ip -6 neigh show",
            "bridge link show",
            "bridge vlan show",
            "bridge fdb show",
            "swctrl port show",
            "swctrl mac show",
            "swctrl vlan show",
            "stp show",
            "lldpcli show neighbors details",
            "cat /run/dnsmasq.leases",
            "cat /mnt/data/udapi-config/dnsmasq.lease",
            "ss -lntup",
        ),
    },
}

DEVICE_TYPES_BY_VENDOR = {
    vendor: tuple(templates)
    for vendor, templates in TEMPLATES.items()
}

router = APIRouter(prefix="/api/device-configs", tags=["device-configs"])


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def safe_name(value: str, fallback: str = "device") -> str:
    value = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip()).strip(".-")
    return (value[:80] or fallback)


class DeviceConfigPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operator: str = Field(min_length=1, max_length=100)
    reason: str = Field(default="", max_length=500)
    originating_host: str = Field(min_length=1, max_length=255)
    vendor: Literal["vyos", "cisco", "juniper", "pfsense", "unifi"]
    device_type: Literal["router", "firewall", "switch"]
    device_types: list[Literal["router", "firewall", "switch"]] | None = Field(
        default=None, min_length=1, max_length=2
    )
    device_address: str = Field(min_length=1, max_length=255)
    device_name: str | None = Field(default=None, max_length=100)
    username: str = Field(min_length=1, max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    key_path: str | None = Field(default=None, max_length=200)
    authentication_mode: Literal["password_prompt", "key"] = "key"
    accountability_interface: str = Field(min_length=1, max_length=64)
    additional_commands: list[str] = Field(default_factory=list, max_length=MAX_ADDITIONAL_COMMANDS)
    preferred_scope_id: str | None = Field(default=None, max_length=200)
    collection_profile_id: str | None = Field(default=None, max_length=80)
    collection_profile_version: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def validate_vendor_device_type(self) -> "DeviceConfigPlan":
        if bool(self.collection_profile_id) != bool(self.collection_profile_version):
            raise ValueError("Collection profile ID and version must be supplied together")
        selected = list(dict.fromkeys(self.device_types or [self.device_type]))
        unsupported = [item for item in selected if item not in TEMPLATES.get(self.vendor, {})]
        if unsupported:
            supported = ", ".join(DEVICE_TYPES_BY_VENDOR.get(self.vendor, ()))
            raise ValueError(
                f"{self.vendor} does not provide a {unsupported[0]} collection profile; "
                f"choose one of: {supported}"
            )
        if "switch" in selected and len(selected) > 1:
            raise ValueError("Switch collection cannot be combined with Router or Firewall")
        self.device_types = selected
        self.device_type = (
            "firewall" if set(selected) == {"router", "firewall"} else selected[0]
        )
        return self

    @field_validator("operator", "originating_host", "device_address", "username")
    @classmethod
    def clean_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be blank")
        return value

    @field_validator("reason")
    @classmethod
    def clean_optional_reason(cls, value: str) -> str:
        return value.strip()

    @field_validator("preferred_scope_id")
    @classmethod
    def clean_preferred_scope_id(cls, value: str | None) -> str | None:
        value = (value or "").strip()
        if value and not re.fullmatch(r"[A-Za-z0-9._:-]+", value):
            raise ValueError("Choose a valid Network Scope")
        return value or None

    @field_validator("collection_profile_id")
    @classmethod
    def clean_collection_profile_id(cls, value: str | None) -> str | None:
        value = (value or "").strip()
        if value and not re.fullmatch(r"device_profile_[0-9a-f]{32}", value):
            raise ValueError("Choose a valid device collection profile")
        return value or None

    @field_validator("device_address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        if not HOST_RE.fullmatch(value):
            raise ValueError("Use a hostname or IP address without shell characters")
        return value

    @field_validator("device_name")
    @classmethod
    def clean_device_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        return value or None

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        if not USER_RE.fullmatch(value):
            raise ValueError("Use a simple SSH username")
        return value

    @field_validator("accountability_interface")
    @classmethod
    def validate_interface(cls, value: str) -> str:
        value = value.strip()
        if not INTERFACE_RE.fullmatch(value):
            raise ValueError("Choose a valid analyzer capture interface")
        return value

    @field_validator("key_path")
    @classmethod
    def validate_key_path(cls, value: str | None) -> str | None:
        if value is not None and (not KEY_RE.fullmatch(value.strip()) or ".." in Path(value.strip()).parts):
            raise ValueError("Key paths must be under /keys")
        return value.strip() if value else None

    @field_validator("additional_commands")
    @classmethod
    def validate_additional_commands(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw_command in values:
            command = raw_command.strip()
            if not command:
                continue
            if not CUSTOM_COMMAND_RE.fullmatch(command):
                raise ValueError(
                    "Additional commands may use letters, numbers, spaces, and safe read-only punctuation only"
                )
            pipeline = [segment.strip() for segment in command.split("|")]
            if any(not segment for segment in pipeline):
                raise ValueError("Additional command pipelines cannot contain an empty step")
            primary = pipeline[0].split(maxsplit=1)[0].lower()
            if primary not in READ_ONLY_COMMAND_PREFIXES:
                raise ValueError(
                    "Additional commands must start with a supported read-only command such as show, display, get, ping, traceroute, or cat"
                )
            for filter_step in pipeline[1:]:
                filter_name = filter_step.split(maxsplit=1)[0].lower()
                if filter_name not in READ_ONLY_FILTER_PREFIXES:
                    raise ValueError(
                        "Pipeline steps must use a supported output filter such as include, exclude, match, display, grep, head, tail, or count"
                    )
            if command not in cleaned:
                cleaned.append(command)
        return cleaned


def _check_device_exclusions(setup: dict, addresses: list[str]) -> None:
    exclusions = [
        ipaddress.ip_network(value, strict=False)
        for value in setup["no_strike"]["entries"]
    ]
    blocked = [
        address for address in addresses
        if any(ipaddress.ip_address(address) in network for network in exclusions)
    ]
    if blocked:
        raise CollectionSafetySetupIncomplete(
            "The device target resolves inside the Global No-Strike boundary: "
            + ", ".join(blocked)
        )


def certify_device_collection_plan(
    plan: DeviceConfigPlan, db_path: Path = DB_PATH
) -> tuple[DeviceConfigPlan, dict]:
    """Bind SSH to one reviewed, non-excluded IPv4 destination."""
    current = get_collection_safety_status(db_path)
    inherited_scope_id = (
        (current.get("scope") or {}).get("scope_id") if current.get("ready") else None
    )
    setup = require_collection_safety_ready(
        db_path, expected_scope_id=plan.preferred_scope_id or inherited_scope_id
    )
    requested = plan.device_address
    try:
        parsed = ipaddress.ip_address(requested)
        addresses = [str(parsed)] if parsed.version == 4 else []
    except ValueError:
        try:
            addresses = sorted({
                item[4][0]
                for item in socket.getaddrinfo(
                    requested, plan.ssh_port, family=socket.AF_INET,
                    type=socket.SOCK_STREAM,
                )
            }, key=lambda value: int(ipaddress.ip_address(value)))
        except socket.gaierror as exc:
            raise ValueError(
                "The device hostname could not be resolved to an IPv4 address"
            ) from exc
    if not addresses:
        raise ValueError("The device target has no usable IPv4 address")
    _check_device_exclusions(setup, addresses)
    selected = addresses[0]
    boundary = device_boundary.read_boundary(db_path)
    device_boundary.enforce(boundary, setup["scope"]["scope_id"], addresses)
    certified = plan.model_copy(update={
        "device_address": selected,
        "preferred_scope_id": setup["scope"]["scope_id"],
    })
    return certified, {
        "requested_device_address": requested,
        **({"device_boundary_revision": boundary["revision"]} if boundary else {}),
        "resolved_ipv4_addresses": addresses,
        "selected_device_address": selected,
        "scope_id": setup["scope"]["scope_id"],
        "scope_version": setup["scope"]["version"],
        "setup_review_revision": setup["review"]["revision"],
        "no_strike_revision": setup["no_strike"]["revision"],
    }


def require_device_contact_manifest_ready(
    manifest: dict, db_path: Path
) -> dict:
    setup = require_collection_safety_ready(
        db_path, expected_scope_id=manifest.get("preferred_scope_id")
    )
    try:
        destination = ipaddress.ip_address(str(manifest.get("device_address") or ""))
    except ValueError as exc:
        raise CollectionSafetySetupIncomplete(
            "The certified device destination is unavailable"
        ) from exc
    if destination.version != 4 or any(
        destination in ipaddress.ip_network(value, strict=False)
        for value in setup["no_strike"]["entries"]
    ):
        raise CollectionSafetySetupIncomplete(
            "The certified device destination is now excluded by Global No-Strike"
        )
    boundary = device_boundary.read_boundary(db_path)
    device_boundary.enforce(boundary, setup["scope"]["scope_id"], [destination])
    cert = manifest.get("device_contact_certification") or {}
    if cert.get("device_boundary_revision", 0) != (boundary or {}).get("revision", 0):
        raise CollectionSafetySetupIncomplete("Device boundary changed. Review a fresh plan.")
    return setup


def require_device_contact_certification_ready(
    certification: dict[str, object], db_path: Path
) -> dict:
    """Require the current setup to match the exact contact certification."""
    scope_id = str(certification.get("scope_id") or "")
    setup = require_collection_safety_ready(
        db_path, expected_scope_id=scope_id or None
    )
    expected_values = {
        "scope_version": int((setup.get("scope") or {}).get("version") or 0),
        "setup_review_revision": int((setup.get("review") or {}).get("revision") or 0),
        "no_strike_revision": int((setup.get("no_strike") or {}).get("revision") or 0),
    }
    for field, current in expected_values.items():
        if int(certification.get(field) or 0) != current:
            raise CollectionSafetySetupIncomplete(
                "The reviewed scope or Global No-Strike boundary changed after "
                "this device contact was certified"
            )
    try:
        destination = ipaddress.ip_address(
            str(certification.get("selected_device_address") or "")
        )
    except ValueError as exc:
        raise CollectionSafetySetupIncomplete(
            "The certified device destination is unavailable"
        ) from exc
    if destination.version != 4 or any(
        destination in ipaddress.ip_network(value, strict=False)
        for value in setup["no_strike"]["entries"]
    ):
        raise CollectionSafetySetupIncomplete(
            "The certified device destination is now excluded by Global No-Strike"
        )
    boundary = device_boundary.read_boundary(db_path)
    device_boundary.enforce(boundary, scope_id, [destination])
    if certification.get("device_boundary_revision", 0) != (boundary or {}).get("revision", 0):
        raise CollectionSafetySetupIncomplete("Device boundary changed. Review a fresh plan.")
    return setup


class DeviceCollectionProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    vendor: Literal["vyos", "cisco", "juniper", "pfsense", "unifi"]
    device_type: Literal["router", "firewall", "switch"]
    device_types: list[Literal["router", "firewall", "switch"]] | None = Field(
        default=None, min_length=1, max_length=2
    )
    device_address: str = Field(min_length=1, max_length=255)
    device_name: str | None = Field(default=None, max_length=100)
    username: str = Field(min_length=1, max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    additional_commands: list[str] = Field(default_factory=list, max_length=MAX_ADDITIONAL_COMMANDS)
    preferred_scope_id: str | None = Field(default=None, max_length=200)

    @field_validator("name")
    @classmethod
    def clean_profile_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Profile name cannot be blank")
        return cleaned

    @field_validator("description")
    @classmethod
    def clean_profile_description(cls, value: str) -> str:
        return value.strip()

    def validated_settings(self) -> dict:
        plan = DeviceConfigPlan(
            operator="profile-validator", originating_host="profile-validator",
            reason="", accountability_interface="profile-validation",
            authentication_mode="password_prompt", key_path=None,
            **self.model_dump(exclude={"name", "description", "expected_version"}),
        )
        return {
            key: getattr(plan, key)
            for key in (
                "vendor", "device_type", "device_types", "device_address",
                "device_name", "username", "ssh_port", "additional_commands",
                "preferred_scope_id",
            )
        }


class DeviceCollectionProfileVersionRequest(DeviceCollectionProfileRequest):
    expected_version: int = Field(ge=1)


class DeviceCollectionProfileArchiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)


def resolve_device_collection_profile_plan(
    plan: DeviceConfigPlan,
) -> tuple[DeviceConfigPlan, dict | None]:
    profile = None
    values = plan.model_dump()
    if plan.collection_profile_id:
        profile = get_device_collection_profile(
            DB_PATH, plan.collection_profile_id, plan.collection_profile_version,
        )
        if profile is None:
            raise ValueError("The selected device collection profile version does not exist")
        if not profile["active"] or profile["version"] != profile["current_version"]:
            raise ValueError("The device collection profile changed or was archived; review a fresh preview")
        values.update({key: profile["settings"].get(key) for key in PROFILE_SETTING_FIELDS})
        values["collection_profile_id"] = profile["profile_id"]
        values["collection_profile_version"] = profile["version"]
    scope_id = values.get("preferred_scope_id")
    if scope_id:
        scope = get_network_scope(DB_PATH, scope_id)
        if scope is None or not scope["active"]:
            if profile is None:
                raise ValueError("The suggested Network Scope does not exist or is archived")
            values["preferred_scope_id"] = None
    return DeviceConfigPlan.model_validate(values), profile


def _profile_preview_fields(profile: dict | None, plan: DeviceConfigPlan) -> dict:
    if profile is None:
        scope = get_network_scope(DB_PATH, plan.preferred_scope_id) if plan.preferred_scope_id else None
        return {
            "collection_profile": None,
            "preferred_scope_label": scope["label"] if scope else None,
            "preferred_scope_available": bool(scope and scope["active"]),
        }
    settings = profile["settings"]
    stored_scope_id = settings.get("preferred_scope_id")
    return {
        "collection_profile": {
            "profile_id": profile["profile_id"],
            "version": profile["version"],
            "name": profile["name"],
        },
        "profile_preferred_scope_id": stored_scope_id,
        "preferred_scope_label": settings.get("preferred_scope_label"),
        "preferred_scope_available": bool(stored_scope_id and plan.preferred_scope_id == stored_scope_id),
    }


def _ssh_endpoint_guard_args(plan: DeviceConfigPlan) -> list[str]:
    """Freeze OpenSSH onto the reviewed numeric endpoint without ambient routing."""
    return [
        "-F", "/dev/null",
        "-o", f"HostName={plan.device_address}",
        "-o", "CanonicalizeHostname=no",
        "-o", "ProxyCommand=none",
        "-o", "ProxyJump=none",
        "-o", "PermitLocalCommand=no",
        "-o", "ClearAllForwardings=yes",
    ]


def _control_ssh_args_for_plan(plan: DeviceConfigPlan, control_path: Path) -> list[str]:
    return [
        "ssh", *_ssh_endpoint_guard_args(plan),
        "-S", str(control_path), "-p", str(plan.ssh_port),
        f"{plan.username}@{plan.device_address}",
    ]


def _control_scp_args_for_plan(
    plan: DeviceConfigPlan,
    control_path: Path,
    remote_output: str,
    local_output: Path,
) -> list[str]:
    return [
        "scp", "-q", *_ssh_endpoint_guard_args(plan),
        "-P", str(plan.ssh_port), "-o", f"ControlPath={control_path}",
        f"{plan.username}@{plan.device_address}:{remote_output}", str(local_output),
    ]


def _interactive_master_args(plan: DeviceConfigPlan, control_path: Path) -> list[str]:
    """Build the internal SSH command with the PTY as its controlling terminal."""
    target = f"{plan.username}@{plan.device_address}"
    return [
        "setsid", "--ctty", "ssh", "-M", "-N", "-T",
        *_ssh_endpoint_guard_args(plan),
        "-o", "ControlMaster=yes", "-o", f"ControlPath={control_path}",
        "-o", "ControlPersist=no", "-o", "NumberOfPasswordPrompts=1",
        "-o", "PubkeyAuthentication=no", "-o", "GSSAPIAuthentication=no",
        "-o", "PreferredAuthentications=keyboard-interactive,password",
        "-o", "KbdInteractiveAuthentication=yes", "-o", "PasswordAuthentication=yes",
        "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10",
        "-p", str(plan.ssh_port), target,
    ]


def _managed_master_args(args: list[str]) -> list[str]:
    # OpenSSH takes the first setting, so put managed policy before manual defaults.
    if args[:3] != ["setsid", "--ctty", "ssh"]:
        raise DeviceContactConflict("Managed SSH command is unavailable")
    return [*args[:3], "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "GlobalKnownHostsFile=/etc/nct/managed_known_hosts",
            "-o", "PreferredAuthentications=password", "-o", "KbdInteractiveAuthentication=no",
            *args[3:]]


def _interactive_collection_command(
    plan: DeviceConfigPlan,
    commands: list[str],
    remote_output: str | None,
) -> tuple[str | None, str]:
    """Return the stdin and remote command used by the interactive collector."""
    if plan.vendor == "vyos":
        if not remote_output:
            raise ValueError("VyOS interactive collection requires a remote output path")
        remote_input = "\n".join(
            ["source /opt/vyatta/etc/functions/script-template"]
            + [f"run {command}" for command in commands]
            + ["exit"]
        ) + "\n"
        return remote_input, f"vbash -s > {shlex.quote(remote_output)}"
    if plan.vendor == "pfsense":
        if not remote_output:
            raise ValueError("pfSense interactive collection requires a remote output path")
        labeled_commands: list[str] = []
        for command in commands:
            labeled_commands.extend([f"printf '\\n===== {command} =====\\n'", command])
        remote_script = "{ " + "; ".join(labeled_commands) + f"; }} > {shlex.quote(remote_output)}"
        return None, f"sh -c {shlex.quote(remote_script)}"
    if plan.vendor == "unifi":
        labeled_commands = []
        for command in commands:
            labeled_commands.extend(
                [
                    f"printf '\\n===== {command} =====\\n'",
                    (
                        f"{command} 2>&1 || "
                        "printf '\\n[NCT] Command unavailable or returned a non-zero status.\\n'"
                    ),
                ]
            )
        remote_script = "{ " + "; ".join(labeled_commands) + "; }"
        return None, f"sh -c {shlex.quote(remote_script)}"
    return None, "; ".join(commands)


def _history_remote_command(plan: DeviceConfigPlan) -> tuple[str | None, str]:
    command = COMMAND_HISTORY_COMMANDS[plan.vendor]
    if plan.vendor == "vyos":
        return (
            "\n".join(
                [
                    "source /opt/vyatta/etc/functions/script-template",
                    f"run {command}",
                    "exit",
                ]
            )
            + "\n",
            "vbash -s",
        )
    if plan.vendor in {"pfsense", "unifi"}:
        return None, f"sh -c {shlex.quote(command)}"
    return None, command


def build_plan(plan: DeviceConfigPlan) -> dict:
    selected_device_types = plan.device_types or [plan.device_type]
    template_commands = list(dict.fromkeys(
        command
        for device_type in selected_device_types
        for command in TEMPLATES[plan.vendor][device_type]
    ))
    additional_commands = list(plan.additional_commands)
    history_command = COMMAND_HISTORY_COMMANDS[plan.vendor]
    collection_commands = template_commands + additional_commands
    commands = [history_command] + [
        command for command in collection_commands if command != history_command
    ]
    run_id = uuid.uuid4().hex
    name = safe_name(plan.device_name or plan.device_address)
    target = f"{plan.username}@{plan.device_address}"
    interactive = plan.authentication_mode == "password_prompt"
    ssh_args = ["ssh", *_ssh_endpoint_guard_args(plan)]
    if not interactive:
        ssh_args += ["-o", "BatchMode=yes"]
    ssh_args += [
        "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(plan.ssh_port),
    ]
    if plan.key_path:
        ssh_args += ["-o", "IdentitiesOnly=yes", "-i", plan.key_path]
    ssh_base_args = list(ssh_args)
    history_input, history_remote_command = _history_remote_command(plan)
    history_ssh_args = ssh_base_args + [target, history_remote_command]
    if interactive:
        remote_input = None
        ssh_args += [target]
        ssh_command = shlex.join(ssh_args)
    elif plan.vendor == "vyos":
        remote = "vbash -s"
        remote_input = "\n".join(
            ["source /opt/vyatta/etc/functions/script-template"]
            + [f"run {command}" for command in collection_commands]
            + ["exit"]
        ) + "\n"
        ssh_args += [target, remote]
        script_lines = remote_input.rstrip("\n").splitlines()
        ssh_command = f"printf '%s\\n' {shlex.join(script_lines)} | {shlex.join(ssh_args)}"
    elif plan.vendor == "unifi":
        remote_input, remote = _interactive_collection_command(plan, collection_commands, None)
        ssh_args += [target, remote]
        ssh_command = shlex.join(ssh_args)
    else:
        remote_input = None
        ssh_args += [target, "; ".join(collection_commands)]
        ssh_command = shlex.join(ssh_args)
    run_dir = CONFIG_DIR / run_id
    local_file = f"{name}-{run_id[:12]}-config.txt"
    local_output = run_dir / local_file
    retained_output = run_dir / "stdout.txt"
    remote_file_workflow = interactive and plan.vendor in {"vyos", "pfsense"}
    remote_output = f"/tmp/{local_file}" if remote_file_workflow else None
    transfer_method = (
        "scp_control_session"
        if remote_file_workflow
        else "ssh_command_sequence" if plan.vendor == "cisco" else "ssh_stdout"
    )
    scp_args: list[str] | None = None
    cleanup_args: list[str] | None = None
    execution_steps: list[dict[str, str]] = []

    def add_step(phase: str, location: str, kind: str, command: str, detail: str) -> None:
        execution_steps.append(
            {
                "phase": phase,
                "location": location,
                "kind": kind,
                "command": command,
                "detail": detail,
            }
        )

    if not interactive and plan.key_path:
        add_step(
            "Validate local SSH key",
            "NCT host",
            "system command",
            shlex.join(["ssh-keygen", "-y", "-f", plan.key_path]),
            "Confirms that the analyzer can read and parse the selected private key without exposing its contents.",
        )
    add_step(
        "Start accountability capture",
        "NCT host",
        "system command",
        shlex.join(
            capture_argv(
                plan.accountability_interface,
                run_dir / "accountability.pcap",
                plan.device_address,
                plan.ssh_port,
            )
        ),
        (
            "Starts before the SSH connection, records only traffic between NCT and "
            "this certified device SSH endpoint, and stops after the session closes."
        ),
    )
    if interactive:
        control_path = Path("<runtime-ssh-control-socket>")
        control_args = _control_ssh_args_for_plan(plan, control_path)
        add_step(
            "Open one-time SSH session",
            "NCT host",
            "system command",
            shlex.join(_interactive_master_args(plan, control_path)),
            "The runtime replaces the displayed control-socket placeholder with a private temporary path. The password is entered through the protected prompt and never added to this command.",
        )
        add_step(
            "Verify authenticated SSH session",
            "NCT host",
            "system command",
            shlex.join(control_args[:-1] + ["-O", "check", control_args[-1]]),
            "Checks the private control session after immediate authentication or again after SSH authentication succeeds.",
        )
        remote_input, remote_command = _interactive_collection_command(
            plan, collection_commands, remote_output
        )
        collection_args = control_args + [remote_command]
        collection_command = shlex.join(collection_args)
        if remote_input:
            script_lines = remote_input.rstrip("\n").splitlines()
            collection_command = f"printf '%s\\n' {shlex.join(script_lines)} | {collection_command}"
        add_step(
            "Capture command history",
            "Network device over SSH",
            "device command",
            history_command,
            "Runs before configuration and state collection. NCT retains the result separately and labels known NCT collection commands during analysis.",
        )
        add_step(
            "Run read-only device collection",
            "Network device over SSH",
            "device command",
            collection_command,
            (
                f"The device writes the command output to the temporary file {remote_output}."
                if remote_file_workflow
                else "The device returns the command output directly through the authenticated SSH stream; no remote file is created."
            ),
        )
        if remote_file_workflow:
            scp_args = _control_scp_args_for_plan(
                plan, control_path, remote_output, local_output
            )
            add_step(
                "Copy temporary output to NCT",
                "NCT host",
                "system command",
                shlex.join(scp_args),
                f"Creates the retained local collection file {local_output}.",
            )
        else:
            add_step(
                "Retain streamed output",
                "NCT evidence storage",
                "internal file write",
                str(local_output),
                "NCT writes the SSH standard output directly to this local file.",
            )
        add_step(
            "Normalize retained output",
            "NCT evidence storage",
            "internal file write",
            str(retained_output),
            "NCT keeps the complete collection file for analysis and stores a small normalized response preview alongside it.",
        )
        if remote_file_workflow:
            cleanup_args = control_args + [f"rm -f -- {shlex.quote(remote_output)}"]
            add_step(
                "Remove temporary device file",
                "Network device over SSH",
                "cleanup command",
                shlex.join(cleanup_args),
                "Runs even when collection or copy-back fails; the saved manifest records whether cleanup was confirmed.",
            )
        add_step(
            "Close one-time SSH session",
            "NCT host",
            "system command",
            shlex.join(control_args[:-1] + ["-O", "exit", control_args[-1]]),
            "Closes the in-memory authenticated connection and removes its temporary control socket.",
        )
    else:
        add_step(
            "Capture command history",
            "Network device over SSH",
            "device command",
            history_command,
            "Runs before configuration and state collection. NCT retains the result separately and labels known NCT collection commands during analysis.",
        )
        add_step(
            "Run read-only device collection",
            "Network device over SSH",
            "device command",
            ssh_command,
            "The device returns output through SSH; key-based collection does not create or copy a remote temporary file.",
        )
        add_step(
            "Retain streamed output",
            "NCT evidence storage",
            "internal file write",
            str(local_output),
            "NCT writes SSH standard output directly to this complete local evidence file and keeps a small API response preview separately.",
        )
    return {
        "run_id": run_id,
        "operator": plan.operator,
        "vendor": plan.vendor,
        "device_type": plan.device_type,
        "device_types": selected_device_types,
        "device_role_label": " + ".join(item.title() for item in selected_device_types),
        "device_address": plan.device_address,
        "device_name": plan.device_name,
        "username": plan.username,
        "accountability_interface": plan.accountability_interface,
        "preferred_scope_id": plan.preferred_scope_id,
        "collection_profile_id": plan.collection_profile_id,
        "collection_profile_version": plan.collection_profile_version,
        "capture_command": next(
            step["command"] for step in execution_steps
            if step["phase"] == "Start accountability capture"
        ),
        "template_commands": template_commands,
        "additional_commands": additional_commands,
        "commands": commands,
        "history_command": history_command,
        "collection_commands": collection_commands,
        "history_input": history_input,
        "history_ssh_args": history_ssh_args,
        "ssh_command": ssh_command,
        "ssh_args": ssh_args,
        "remote_input": remote_input,
        "scp_command": shlex.join(scp_args) if scp_args else None,
        "remote_output_path": remote_output,
        "local_output_name": local_file,
        "authentication_mode": plan.authentication_mode,
        "transfer_method": transfer_method,
        "execution_steps": execution_steps,
        "cleanup_plan": (
            "Create a temporary output file on the device, copy it back to the analyzer, delete the remote file, and close the SSH session."
            if remote_file_workflow
            else "Collect through the SSH output stream, create no remote file, and close the SSH session."
        ),
        "notes": "The template and validated operator additions are read-only except for session-only terminal pagination settings on Cisco devices.",
    }


def manifest_for(plan: DeviceConfigPlan, preview: dict, status: str, **extra: object) -> dict:
    value = {
        "application_version": APP_VERSION,
        "build_id": BUILD_ID,
        "build_commit": BUILD_COMMIT,
        "run_id": preview["run_id"],
        "created_at": utc_now(),
        "operator": plan.operator,
        "reason": plan.reason,
        "originating_host": plan.originating_host,
        "vendor": plan.vendor,
        "device_type": plan.device_type,
        "device_types": preview["device_types"],
        "device_role_label": preview["device_role_label"],
        "device_address": plan.device_address,
        "device_name": plan.device_name,
        "username": plan.username,
        "ssh_port": plan.ssh_port,
        "authentication_mode": plan.authentication_mode,
        "credentials_stored": False,
        "accountability_interface": plan.accountability_interface,
        "preferred_scope_id": plan.preferred_scope_id,
        "collection_profile_id": plan.collection_profile_id,
        "collection_profile_version": plan.collection_profile_version,
        "collection_profile": preview.get("collection_profile"),
        "profile_preferred_scope_id": preview.get("profile_preferred_scope_id"),
        "preferred_scope_label": preview.get("preferred_scope_label"),
        "preferred_scope_available": preview.get("preferred_scope_available", False),
        "capture_required": True,
        "capture_command": preview["capture_command"],
        "template_commands": preview["template_commands"],
        "additional_commands": preview["additional_commands"],
        "commands": preview["commands"],
        "history_command": preview["history_command"],
        "ssh_command": preview["ssh_command"],
        "scp_command": preview["scp_command"],
        "transfer_method": preview["transfer_method"],
        "remote_output_path": preview["remote_output_path"],
        "execution_steps": preview["execution_steps"],
        "cleanup_plan": preview["cleanup_plan"],
        "status": status,
    }
    value.update(extra)
    return value


def command_execution_receipts(manifest: dict, commands: Iterable[str]) -> list[dict]:
    """Describe commands sent by one completed authenticated collection session."""
    if manifest.get("status") != "completed":
        return []
    started_at = str(manifest.get("contact_started_at") or manifest.get("created_at") or "")
    completed_at = str(manifest.get("completed_at") or "")
    identity = {
        "scope_id": str(manifest.get("preferred_scope_id") or ""),
        "device_address": str(manifest.get("device_address") or ""),
        "ssh_port": int(manifest.get("ssh_port") or 22),
        "username": str(manifest.get("username") or ""),
        "vendor": str(manifest.get("vendor") or "").lower(),
    }
    receipts = []
    for sequence, command in enumerate(commands, start=1):
        command_text = str(command).strip()
        if not command_text:
            continue
        receipt_source = command_receipt_source(
            run_id=manifest.get("run_id"), sequence=sequence, command=command_text,
            device_identity=identity, contact_started_at=started_at,
            contact_completed_at=completed_at,
        )
        receipt_id = command_receipt_id(receipt_source)
        receipts.append({
            **receipt_source,
            "receipt_id": receipt_id,
            "normalized_command": normalize_command_for_attribution(command_text),
            "execution_status": COMMAND_RECEIPT_EXECUTION_STATUS,
            "acknowledgement": COMMAND_RECEIPT_ACKNOWLEDGEMENT,
        })
    return receipts


def key_preflight(key_path: str | None) -> dict:
    """Check only the analyzer-local key file; never return key material."""
    if not key_path:
        return {"status": "not_provided", "message": "No key path was supplied; the analyzer SSH agent will be used if available."}
    path = Path(key_path)
    if not path.is_file():
        return {"status": "missing", "message": f"Private key is not readable at {key_path} inside the analyzer."}
    if not os.access(path, os.R_OK):
        return {"status": "unreadable", "message": f"Private key exists but the analyzer process cannot read {key_path}."}
    try:
        checked = subprocess.run(
            ["ssh-keygen", "-y", "-f", str(path)],
            input="",
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"status": "unverified", "message": "ssh-keygen is unavailable or the key check timed out."}
    if checked.returncode != 0:
        return {"status": "invalid", "message": "The supplied private key could not be parsed without prompting."}
    return {"status": "valid", "message": f"Private key is readable and valid at {key_path} inside the analyzer."}


def available_interfaces() -> set[str]:
    return {name for _, name in socket.if_nameindex() if name != "lo"}


def validate_runtime_interface(interface: str) -> None:
    allowed = available_interfaces()
    if interface not in allowed:
        raise ValueError(
            f"Capture interface {interface!r} is not available; choose one of: "
            + ", ".join(sorted(allowed))
        )


def capture_argv(
    interface: str,
    output_path: Path,
    device_address: str,
    ssh_port: int,
) -> list[str]:
    """Capture only the certified SSH conversation, never unrelated NCT API traffic."""
    return [
        "tcpdump", "-i", interface, "-p", "-nn", "-U", "-s", "0",
        "-w", str(output_path),
        "host", device_address, "and", "tcp", "port", str(ssh_port),
    ]


class CaptureExited(RuntimeError):
    """tcpdump started but exited before the contact began."""


def _start_device_capture(manifest, *args):
    try:
        return start_accountability_capture(*args)
    except CaptureExited:
        manifest["capture_start_failure"] = "early_exit"
        raise


def start_accountability_capture(
    interface: str,
    run_dir: Path,
    device_address: str,
    ssh_port: int,
) -> tuple[object, object, list[str]]:
    validate_runtime_interface(interface)
    args = capture_argv(
        interface,
        run_dir / "accountability.pcap",
        device_address,
        ssh_port,
    )
    stderr_handle = (run_dir / "capture-stderr.txt").open("wb")
    try:
        process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=stderr_handle)
        time.sleep(0.35)
        if process.poll() is not None:
            stderr_handle.close()
            detail = (run_dir / "capture-stderr.txt").read_text(errors="replace")[:4000]
            raise CaptureExited(detail or f"tcpdump exited with status {process.returncode}")
        return process, stderr_handle, args
    except Exception:
        if not stderr_handle.closed:
            stderr_handle.close()
        raise


def _finish_device_capture(fence, process, handle, directory, manifest, failure) -> bool:
    shutdown = stop_accountability_capture(process, handle)
    try:
        stopped = process is None or process.poll() is not None
    except OSError:
        stopped = False
    if not stopped:
        # Leave the staging directory and the durable contact claim for recovery.
        fence.request_stop()
        fence.stop()
        raise WorkLeaseLost("Capture shutdown was not confirmed. Review the unfinished contact.")
    fence.unregister_process(process)
    if shutdown == "not_started" and manifest.get("capture_start_failure") == "early_exit":
        shutdown = "early_exit"
    if shutdown == "clean" and fence.capture_interrupted():
        shutdown = "interrupted"
    receipt = device_capture_receipt(directory, shutdown, failure)
    manifest["accountability_capture"] = receipt
    return receipt["status"] == "validated"


class InteractivePasswordSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: SecretStr = Field(min_length=1, max_length=1024)
    vault_use: device_vault.VaultChange | None = None


class DeviceDeleteConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmation: str = Field(min_length=1, max_length=100)


class DeviceContactReviewClosure(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=500)
    former_processes_stopped: bool
    files_stable: bool
    disposition: Literal["cancelled", "failed"] = "failed"


@dataclass
class InteractiveSshSession:
    session_id: str
    plan: DeviceConfigPlan
    preview: dict
    retained_run_dir: Path
    run_dir: Path
    control_dir: Path
    control_path: Path
    master_process: subprocess.Popen[bytes]
    pty_fd: int
    capture_process: object
    capture_stderr: object
    manifest: dict
    fence: DeviceContactFence
    session_owner: str
    created_monotonic: float = field(default_factory=time.monotonic)
    timer: threading.Timer | None = None
    action_lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    password_prompt: bool = False


def _unambiguous_password_prompt(output, plan):
    line = output.rstrip().splitlines()[-1].strip() if output.strip() else ""
    if re.search(r"(?i)verification code|one.time|passcode|\botp\b|\btoken\b", output):
        return False
    return line.lower() == "password:" or line == f"{plan.username}@{plan.device_address}'s password:"


_INTERACTIVE_SESSIONS: dict[str, InteractiveSshSession] = {}
_INTERACTIVE_SESSIONS_LOCK = threading.Lock()


def _transport_is_secure(request: Request) -> bool:
    forwarded = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
    if forwarded == "https" or request.url.scheme == "https":
        return True
    if request.url.hostname in {"localhost", "127.0.0.1", "::1"}:
        return True
    return os.environ.get("ALLOW_INSECURE_DEVICE_PASSWORDS", "").lower() in {"1", "true", "yes"}


def _require_secure_password_transport(request: Request) -> None:
    if not _transport_is_secure(request):
        raise HTTPException(
            status_code=400,
            detail=(
                "Interactive SSH passwords require HTTPS. Configure TLS for the analyzer before "
                "using password-based device collection."
            ),
        )


def _read_pty(session: InteractiveSshSession, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    output = bytearray()
    while time.monotonic() < deadline:
        session.fence.assert_contact_allowed()
        if session.control_path.exists():
            break
        if session.master_process.poll() is not None:
            break
        ready, _, _ = select.select([session.pty_fd], [], [], 0.15)
        if not ready:
            continue
        try:
            chunk = os.read(session.pty_fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        output.extend(chunk)
        text = output.decode(errors="replace")
        if re.search(r"(?i)(password|verification code)[^:\r\n]*:\s*$", text):
            break
    return output.decode(errors="replace")[-4000:]


def _control_check(session: InteractiveSshSession) -> bool:
    if not session.control_path.exists():
        return False
    checked = _run_fenced_process(
        _control_ssh_args(session)[:-1]
        + ["-O", "check", _control_ssh_args(session)[-1]],
        session.fence,
        timeout=5,
    )
    return checked.returncode == 0


def _close_interactive_resources(session: InteractiveSshSession, failure=None) -> bool:
    if session.timer is not None:
        session.timer.cancel()
    # Terminating the locally owned control master closes the transport without
    # starting a fresh remote command after cancellation or ownership loss.
    _stop_owned_process(session.master_process)
    session.fence.unregister_process(session.master_process)
    try:
        os.close(session.pty_fd)
    except OSError:
        pass
    shutil.rmtree(session.control_dir, ignore_errors=True)
    return _finish_device_capture(
        session.fence, session.capture_process, session.capture_stderr,
        session.run_dir, session.manifest, failure,
    )


@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def _finish_interactive_session(
    session: InteractiveSshSession,
    *,
    status: str,
    stderr: str,
    failure_class: str | None,
    exit_code: int | None = None,
    extra: dict | None = None,
) -> dict:
    if getattr(session, "closed", False):
        raise WorkLeaseLost("This interactive SSH session is already closed")
    session.closed = True
    with _INTERACTIVE_SESSIONS_LOCK:
        _INTERACTIVE_SESSIONS.pop(session.session_id, None)
    capture_ok = _close_interactive_resources(session, failure_class)
    if (
        status != "cancelled"
        and failure_class != "accountability_capture_problem"
        and not capture_ok
    ):
        status = "failed"
        failure_class = "accountability_capture_problem"
        stderr = (stderr + "\n" if stderr else "") + "Mandatory tcpdump accountability failed capture integrity or shutdown checks."
    stdout_path = session.run_dir / "stdout.txt"
    stderr_path = session.run_dir / "stderr.txt"
    if not stdout_path.exists():
        stdout_path.write_text("")
    stderr_path.write_text(stderr[:50_000])
    session.manifest.update(
        {
            "status": status,
            "completed_at": utc_now(),
            "exit_code": exit_code,
            "failure_class": failure_class,
            "credentials_stored": False,
        }
    )
    if extra:
        session.manifest.update(extra)
    session.manifest["output_complete"] = (
        status == "completed" and not bool(session.manifest.get("output_truncated"))
    )
    if status == "completed":
        session.manifest["command_receipt_schema_version"] = 1
        session.manifest["command_execution_receipts"] = command_execution_receipts(
            session.manifest, session.preview.get("commands") or []
        )
    stdout = stdout_path.read_text(errors="replace")[:200_000]
    publication_id = None
    if status != "cancelled":
        publication_id = _promote_device_contact_files(
            session.run_dir, session.retained_run_dir, session.fence
        )
    finalize_device_contact(
        session.retained_run_dir, session.manifest, session.fence, publication_id
    )
    return {
        **session.manifest,
        "stdout": stdout,
        "stderr": stderr[:50_000],
        "artifacts": artifact_records(session.preview["run_id"], session.retained_run_dir),
    }


def _expire_interactive_session(session_id: str) -> None:
    with _INTERACTIVE_SESSIONS_LOCK:
        session = _INTERACTIVE_SESSIONS.get(session_id)
    if session is None or time.monotonic() - session.created_monotonic < PASSWORD_SESSION_TTL_SECONDS:
        return
    with session.action_lock:
        if session.closed:
            return
        _finish_interactive_session(
            session,
            status="expired",
            stderr="The SSH prompt expired before the operator completed authentication.",
            failure_class="authentication_expired",
        )


def _control_ssh_args(session: InteractiveSshSession) -> list[str]:
    return _control_ssh_args_for_plan(session.plan, session.control_path)


def _read_text_prefix(path: Path, limit: int) -> str:
    if not path.is_file() or limit <= 0:
        return ""
    with path.open("rb") as handle:
        return handle.read(limit).decode("utf-8", errors="replace")


def _limit_retained_collection_file(path: Path) -> bool:
    """Apply the disk-safety boundary after a streamed collection."""
    if not path.is_file() or path.stat().st_size <= MAX_RETAINED_COLLECTION_BYTES:
        return False
    with path.open("r+b") as handle:
        handle.truncate(MAX_RETAINED_COLLECTION_BYTES)
    return True


def _stop_owned_process(process: object | None) -> None:
    if process is None:
        return
    try:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
    except (AttributeError, OSError, subprocess.TimeoutExpired):
        pass


def _run_fenced_process(
    args: list[str],
    fence: DeviceContactFence,
    *,
    input_text: str | None = None,
    output_path: Path | None = None,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    """Run one contact child with bounded cancellation and ownership checks."""
    fence.assert_contact_allowed()
    output_handle = None
    try:
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_handle = output_path.open("w", encoding="utf-8", errors="replace")
        process = subprocess.Popen(
            args,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=output_handle if output_handle is not None else subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        fence.register_process(process)
        deadline = time.monotonic() + timeout
        pending_input = input_text
        while True:
            fence.assert_contact_allowed()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop_owned_process(process)
                raise subprocess.TimeoutExpired(args, timeout)
            try:
                stdout, stderr = process.communicate(
                    input=pending_input, timeout=min(0.25, remaining)
                )
                break
            except subprocess.TimeoutExpired:
                pending_input = None
                continue
        fence.assert_contact_allowed()
        return subprocess.CompletedProcess(
            args=args,
            returncode=int(process.returncode or 0),
            stdout=stdout or "",
            stderr=stderr or "",
        )
    finally:
        if "process" in locals():
            _stop_owned_process(process)
            fence.unregister_process(process)
        if output_handle is not None:
            output_handle.close()


def _file_has_useful_device_output(path: Path) -> bool:
    if not path.is_file():
        return False
    meaningful_length = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.lstrip().startswith(("% Invalid", "% Ambiguous", "% Incomplete")):
                continue
            meaningful_length += len(line)
            if meaningful_length >= 20:
                return True
    return False


def _stream_command_to_file(
    args: list[str], *, input_text: str | None, output_path: Path, timeout: int,
    fence: DeviceContactFence | None = None,
) -> tuple[subprocess.CompletedProcess[str], bool]:
    """Send SSH stdout directly to retained storage instead of holding it in memory."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if fence is not None:
        completed = _run_fenced_process(
            args, fence, input_text=input_text, output_path=output_path, timeout=timeout
        )
    else:
        with output_path.open("w", encoding="utf-8", errors="replace") as output:
            completed = subprocess.run(
                args,
                input=input_text,
                stdout=output,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
            )
    return completed, _limit_retained_collection_file(output_path)


def _useful_device_output(value: str) -> bool:
    cleaned = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", value or "").strip()
    if not cleaned:
        return False
    meaningful = [
        line.strip()
        for line in cleaned.splitlines()
        if line.strip()
        and not line.lstrip().startswith(("% Invalid", "% Ambiguous", "% Incomplete"))
    ]
    return len("\n".join(meaningful)) >= 20


def _extract_command_section(path: Path, command: str) -> str:
    """Read one early labeled command section without loading a large collection."""
    if not path.is_file():
        return ""
    prefix = _read_text_prefix(path, min(MAX_RESPONSE_OUTPUT_CHARS, 512_000))
    marker = f"===== {command} ====="
    start = prefix.find(marker)
    if start < 0:
        return ""
    body = prefix[start + len(marker):].lstrip("\r\n")
    next_marker = body.find("\n===== ")
    return (body[:next_marker] if next_marker >= 0 else body).strip()


def _capture_history_to_file(
    ssh_args: list[str],
    history_input: str | None,
    output_path: Path,
    fence: DeviceContactFence | None = None,
) -> tuple[str, str, bool]:
    """Capture history first; preserve an explicit unavailable record on failure."""
    try:
        completed, truncated = _stream_command_to_file(
            ssh_args,
            input_text=history_input,
            output_path=output_path,
            timeout=45,
            fence=fence,
        )
        value = _read_text_prefix(output_path, MAX_RESPONSE_OUTPUT_CHARS).strip()
        if completed.returncode == 0 and value:
            return "captured", completed.stderr[:4000], truncated
        detail = completed.stderr.strip() or "The device returned no command-history entries."
        output_path.write_text(f"[NCT] Command history unavailable: {detail}\n")
        return "unavailable", detail[:4000], truncated
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        detail = "Command-history capture timed out." if isinstance(exc, subprocess.TimeoutExpired) else str(exc)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(f"[NCT] Command history unavailable: {detail}\n")
        return "unavailable", detail[:4000], False


def _normalized_cisco_shell_line(raw_line: str) -> str:
    """Remove terminal control sequences while retaining readable evidence."""
    value = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", raw_line or "")
    value = value.replace("\r", "").rstrip("\n")
    while "\b" in value:
        value = re.sub(r"[^\b]\b", "", value)
    return value.replace("\b", "")


def _cisco_echoed_command(line: str, sent_commands: list[str]) -> str | None:
    stripped = line.strip()
    for command in sent_commands:
        if stripped == command or re.fullmatch(
            rf".{{0,160}}[>#]\s*{re.escape(command)}\s*", stripped
        ):
            return command
    return None


def _cisco_transcript_lines(lines, sent_commands: list[str]):
    """Yield the command and cleaned evidence from one Cisco shell transcript."""
    current_command: str | None = None
    for raw_line in lines:
        raw_line = _normalized_cisco_shell_line(raw_line)
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("connection to ") and line.lower().endswith(" closed."):
            continue
        echoed_command = _cisco_echoed_command(line, sent_commands)
        if echoed_command:
            current_command = echoed_command
            continue
        if re.fullmatch(r".{0,160}[>#]\s*", line):
            continue
        if current_command:
            yield current_command, raw_line.rstrip()


def _clean_cisco_shell_lines(lines, sent_commands: list[str]):
    """Yield cleaned Cisco evidence one line at a time."""
    for _command, line in _cisco_transcript_lines(lines, sent_commands):
        yield line


def _clean_cisco_shell_output(value: str, sent_commands: list[str]) -> str:
    """Remove terminal echoes while preserving the device's evidence and errors."""
    return "\n".join(_clean_cisco_shell_lines((value or "").splitlines(), sent_commands)).strip()


def _read_cisco_pty_until_prompt(
    master_fd: int,
    process: subprocess.Popen[bytes],
    timeout: float,
    fence: DeviceContactFence | None = None,
) -> tuple[str, str | None, bool]:
    """Read one Cisco shell response through its PTY until the next device prompt."""
    deadline = time.monotonic() + max(0.1, timeout)
    output = bytearray()
    prompt: str | None = None
    while time.monotonic() < deadline:
        if fence is not None:
            fence.assert_contact_allowed()
        ready, _, _ = select.select(
            [master_fd], [], [], min(0.25, max(0.0, deadline - time.monotonic()))
        )
        if ready:
            try:
                chunk = os.read(master_fd, 65_536)
            except OSError:
                chunk = b""
            if not chunk:
                break
            output.extend(chunk)
            prompt_window = output[-8192:]
            normalized = "\n".join(
                _normalized_cisco_shell_line(line)
                for line in prompt_window.decode(errors="replace").splitlines()
            )
            match = re.search(r"(?:^|\n)([^\n]{1,160}[>#])\s*$", normalized)
            if match:
                prompt = match.group(1).strip()
                return output.decode(errors="replace"), prompt, True
        elif process.poll() is not None:
            break
    return output.decode(errors="replace"), prompt, False


def _collect_cisco_command_outputs(
    ssh_prefix: list[str], commands: list[str],
    fence: DeviceContactFence | None = None,
) -> tuple[dict[str, str], set[str], str, int, str | None]:
    """Run Cisco commands one at a time, waiting for the prompt after every command."""
    pager_commands = {"terminal length 0", "terminal pager 0"}
    pager_command = next((command for command in commands if command in pager_commands), None)
    requested_commands = [command for command in commands if command not in pager_commands]
    configured_history_command = COMMAND_HISTORY_COMMANDS["cisco"]
    history_command = next(
        (
            command
            for command in requested_commands
            if command == configured_history_command
        ),
        None,
    )
    send_commands = (
        ([history_command] if history_command else [])
        + ([pager_command] if pager_command else [])
        + [command for command in requested_commands if command != history_command]
    )
    shell_args = ssh_prefix[:-1] + ["-tt", ssh_prefix[-1]]
    master_fd, slave_fd = pty.openpty()
    process: subprocess.Popen[bytes] | None = None
    output_by_command: dict[str, str] = {}
    responded_commands: set[str] = set()
    transcript_tail = ""
    transport_error: str | None = None
    deadline = time.monotonic() + CISCO_COLLECTION_TIMEOUT_SECONDS
    try:
        process = subprocess.Popen(
            shell_args,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        if fence is not None:
            fence.register_process(process)
        os.close(slave_fd)
        slave_fd = -1
        initial, _prompt, ready = _read_cisco_pty_until_prompt(
            master_fd, process, min(30.0, max(0.1, deadline - time.monotonic())),
            fence,
        )
        transcript_tail = initial[-4000:]
        if not ready:
            transport_error = "The Cisco SSH session did not reach a device prompt."
        for command in send_commands:
            if transport_error:
                break
            os.write(master_fd, (command + "\n").encode())
            response, _prompt, complete = _read_cisco_pty_until_prompt(
                master_fd, process, max(0.1, deadline - time.monotonic()), fence
            )
            transcript_tail = (transcript_tail + response)[-4000:]
            if not complete:
                transport_error = (
                    "The Cisco SSH session ended before every requested command completed."
                )
                break
            responded_commands.add(command)
            if command in requested_commands:
                output_by_command[command] = _clean_cisco_shell_output(response, [command])
        if not transport_error:
            os.write(master_fd, b"exit\n")
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                transport_error = "The Cisco SSH session did not close cleanly after collection."
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        elif process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        exit_code = process.returncode if process.returncode is not None else 255
        return output_by_command, responded_commands, transcript_tail, exit_code, transport_error
    finally:
        if slave_fd >= 0:
            os.close(slave_fd)
        try:
            os.close(master_fd)
        except OSError:
            pass
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=3)
        if fence is not None:
            fence.unregister_process(process)


def _run_cisco_command_sequence(
    ssh_prefix: list[str], commands: list[str],
    fence: DeviceContactFence | None = None,
) -> tuple[str, str, int, list[str], str | None]:
    """Collect every Cisco command through one prompt-gated interactive shell."""
    pager_commands = {"terminal length 0", "terminal pager 0"}
    requested_commands = [command for command in commands if command not in pager_commands]
    outputs, responded, transcript_tail, exit_code, transport_error = (
        _collect_cisco_command_outputs(ssh_prefix, commands)
        if fence is None
        else _collect_cisco_command_outputs(ssh_prefix, commands, fence)
    )
    sections = [
        f"===== {command} =====\n{outputs.get(command, '').rstrip()}\n"
        for command in requested_commands if command in responded
    ]
    failed_commands = [
        command for command in requested_commands
        if exit_code != 0
        or command not in responded
        or not _useful_device_output(outputs.get(command, ""))
    ]
    running_config_collected = _useful_device_output(outputs.get("show running-config", ""))
    retained = "\n".join(sections)
    if not _useful_device_output(retained):
        fallback = _clean_cisco_shell_output(transcript_tail, commands)
        if fallback:
            retained = f"===== Cisco interactive session =====\n{fallback.rstrip()}\n"
    fatal_error = None
    if transport_error:
        fatal_error = transport_error
    elif not _useful_device_output(retained):
        fatal_error = "The Cisco device returned no usable collection output."
    elif "show running-config" in commands and not running_config_collected:
        fatal_error = (
            "The Cisco device did not return its running configuration; "
            "the collection was not marked complete."
        )
    elif exit_code != 0:
        fatal_error = "The Cisco SSH session ended before a clean collection completion."
    return retained, transport_error or "", exit_code, failed_commands, fatal_error


def _run_cisco_command_sequence_to_file(
    ssh_prefix: list[str], commands: list[str], output_path: Path,
    fence: DeviceContactFence | None = None,
) -> tuple[str, int, list[str], str | None, bool]:
    """Retain one prompt-gated Cisco shell response for each requested command."""
    pager_commands = {"terminal length 0", "terminal pager 0"}
    requested_commands = [command for command in commands if command not in pager_commands]
    outputs, responded, _transcript_tail, exit_code, transport_error = (
        _collect_cisco_command_outputs(ssh_prefix, commands)
        if fence is None
        else _collect_cisco_command_outputs(ssh_prefix, commands, fence)
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", errors="replace") as retained:
        first = True
        for command in requested_commands:
            if command not in responded:
                continue
            if not first:
                retained.write("\n")
            retained.write(f"===== {command} =====\n")
            value = outputs.get(command, "").rstrip()
            if value:
                retained.write(value + "\n")
            first = False
    useful_lengths = {
        command: len(outputs.get(command, "").strip())
        if _useful_device_output(outputs.get(command, "")) else 0
        for command in requested_commands
    }
    overall_useful_length = sum(useful_lengths.values())
    failed_commands = [
        command for command in requested_commands
        if exit_code != 0 or command not in responded or useful_lengths[command] < 20
    ]
    running_config_collected = useful_lengths.get("show running-config", 0) >= 20
    output_truncated = _limit_retained_collection_file(output_path)
    fatal_error = None
    if transport_error:
        fatal_error = transport_error
    elif overall_useful_length < 20:
        fatal_error = "The Cisco device returned no usable collection output."
    elif "show running-config" in commands and not running_config_collected:
        fatal_error = (
            "The Cisco device did not return its running configuration; "
            "the collection was not marked complete."
        )
    elif exit_code != 0:
        fatal_error = "The Cisco SSH session ended before a clean collection completion."
    return transport_error or "", exit_code, failed_commands, fatal_error, output_truncated


@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def _run_interactive_collection(session: InteractiveSshSession) -> dict:
    plan = session.plan
    preview = session.preview
    target = f"{plan.username}@{plan.device_address}"
    local_output = session.run_dir / preview["local_output_name"]
    remote_output = preview["remote_output_path"]
    stderr_parts: list[str] = []
    exit_code: int | None = None
    transfer_method = "ssh_stdout"
    cleanup_status = "not_required"
    remote_created = False
    output_truncated = False
    history_path = session.run_dir / "command-history.txt"
    history_status = "unavailable"
    history_truncated = False
    try:
        if plan.vendor != "cisco":
            history_input, history_remote = _history_remote_command(plan)
            history_status, history_error, history_truncated = _capture_history_to_file(
                _control_ssh_args(session) + [history_remote],
                history_input,
                history_path,
                session.fence,
            )
            if history_error:
                stderr_parts.append(f"Command history: {history_error}")
        if plan.vendor in {"vyos", "pfsense"}:
            transfer_method = "scp_control_session"
            remote_created = True
            remote_input, remote_command = _interactive_collection_command(
                plan, preview["collection_commands"], remote_output
            )
            collected = _run_fenced_process(
                _control_ssh_args(session) + [remote_command],
                session.fence,
                input_text=remote_input,
                timeout=120,
            )
            exit_code = collected.returncode
            if collected.stderr:
                stderr_parts.append(collected.stderr[:20_000])
            if collected.returncode != 0:
                raise RuntimeError("The remote collection command returned a non-zero result.")
            copied = _run_fenced_process(
                _control_scp_args_for_plan(
                    plan, session.control_path, remote_output, local_output
                ),
                session.fence,
                timeout=60,
            )
            if copied.stderr:
                stderr_parts.append(copied.stderr[:20_000])
            if copied.returncode != 0 or not local_output.is_file():
                raise RuntimeError("SCP could not copy the collected configuration back to the analyzer.")
        elif plan.vendor == "cisco":
            transfer_method = "ssh_command_sequence"
            command_stderr, exit_code, failed_commands, collection_error, output_truncated = (
                _run_cisco_command_sequence_to_file(
                    _control_ssh_args(session), preview["commands"], local_output,
                    session.fence,
                )
            )
            if command_stderr:
                stderr_parts.append(command_stderr[:20_000])
            if failed_commands:
                stderr_parts.append(
                    "Some Cisco commands returned no usable evidence: "
                    + ", ".join(failed_commands)
                )
            history_value = _extract_command_section(
                local_output, preview["history_command"]
            )
            if history_value:
                history_path.write_text(history_value.rstrip() + "\n")
                history_status = "captured"
            else:
                history_path.write_text(
                    "[NCT] Command history unavailable: the device returned no history section.\n"
                )
            if collection_error:
                raise RuntimeError(collection_error)
        else:
            remote_input, remote_command = _interactive_collection_command(
                plan, preview["collection_commands"], None
            )
            collected, output_truncated = _stream_command_to_file(
                _control_ssh_args(session) + [remote_command],
                input_text=remote_input,
                output_path=local_output,
                timeout=120,
                fence=session.fence,
            )
            exit_code = collected.returncode
            if collected.stderr:
                stderr_parts.append(collected.stderr[:20_000])
            if collected.returncode != 0:
                raise RuntimeError("The remote collection command returned a non-zero result.")
            if not _file_has_useful_device_output(local_output):
                raise RuntimeError("The device returned no usable collection output.")
        if plan.vendor in {"vyos", "pfsense"}:
            output_truncated = _limit_retained_collection_file(local_output)
        (session.run_dir / "stdout.txt").write_text(_read_text_prefix(local_output, MAX_RESPONSE_OUTPUT_CHARS))
        status = "completed"
        failure_class = None
    except subprocess.TimeoutExpired:
        status = "timed_out"
        failure_class = "network_connection_problem"
        stderr_parts.append("The device collection timed out.")
    except DeviceContactConflict as exc:
        if session.fence.cancellation_requested():
            status = "cancelled"
            failure_class = "operator_cancelled"
            stderr_parts.append("The operator cancelled the device collection.")
        else:
            raise
    except (FileNotFoundError, RuntimeError, OSError) as exc:
        status = "failed"
        failure_class = "remote_command_failed"
        stderr_parts.append(str(exc))
    finally:
        if local_output.is_file() and not (session.run_dir / "stdout.txt").is_file():
            (session.run_dir / "stdout.txt").write_text(
                _read_text_prefix(local_output, MAX_RESPONSE_OUTPUT_CHARS)
            )
        if remote_created:
            try:
                session.fence.assert_contact_allowed()
                cleaned = _run_fenced_process(
                    _control_ssh_args(session) + [f"rm -f -- {shlex.quote(remote_output)}"],
                    session.fence, timeout=20,
                )
                cleanup_status = "completed" if cleaned.returncode == 0 else "failed"
                if cleaned.stderr:
                    stderr_parts.append(cleaned.stderr[:4000])
            except (FileNotFoundError, subprocess.TimeoutExpired, DeviceContactConflict, WorkLeaseLost):
                cleanup_status = "failed"
                stderr_parts.append("Remote temporary-file cleanup could not be confirmed.")
    return _finish_interactive_session(
        session,
        status=status,
        stderr="\n".join(part.strip() for part in stderr_parts if part.strip()),
        failure_class=failure_class,
        exit_code=exit_code,
        extra={
            "transfer_method": transfer_method,
            "remote_temp_created": remote_created,
            "remote_cleanup_status": cleanup_status,
            "local_output_name": preview["local_output_name"],
            "output_truncated": output_truncated,
            "output_complete": status == "completed" and not output_truncated,
            "retained_output_bytes": local_output.stat().st_size if local_output.is_file() else 0,
            "output_limit_bytes": MAX_RETAINED_COLLECTION_BYTES,
            "command_history_status": history_status,
            "command_history_truncated": history_truncated,
            "command_history_artifact": "command-history.txt",
        },
    )


def artifact_records(run_id: str, run_dir: Path) -> list[dict]:
    names = list(ARTIFACT_NAMES)
    names.extend(
        path.name for path in sorted(run_dir.glob("uploaded-*"))
        if path.is_file() and UPLOADED_ARTIFACT_RE.fullmatch(path.name)
    )
    names.extend(
        path.name for path in sorted(run_dir.glob("*-config.txt"))
        if path.is_file() and COLLECTION_ARTIFACT_RE.fullmatch(path.name)
    )
    # An uploaded filename can also match the normal collection-result suffix.
    # Preserve display order while ensuring it appears only once in history.
    names = list(dict.fromkeys(names))
    return [
        {
            "name": name,
            "size": (run_dir / name).stat().st_size,
            "url": f"/api/device-configs/{run_id}/files/{name}",
        }
        for name in names
        if (run_dir / name).is_file()
    ]


def _verified_collection_eligible(manifest: dict) -> bool:
    return bool(
        manifest.get("operation") in {
            "configuration_pull", "interactive_configuration_pull",
        }
        and manifest.get("status") == "completed"
        and capture_allows_verification(manifest)
        and manifest.get("output_complete") is True
        and not manifest.get("output_truncated")
        and not manifest.get("command_history_truncated")
    )


def _collection_verification_contract(
    run_dir: Path, manifest: dict, filenames: list[str],
) -> dict:
    files = []
    for filename in filenames:
        # The manifest carries verification progress and registry links, so its bytes
        # legitimately change during activation. Freeze its analysis semantics and
        # provenance below; freeze every retained evidence file by exact content here.
        if filename == "manifest.json":
            continue
        path = run_dir / filename
        if not path.is_file() or path.is_symlink():
            raise DeviceCollectionIntegrityError(
                f"Expected retained file is unavailable: {filename}"
            )
        before = path.stat()
        digest, size_bytes = sha256_file(path)
        after = path.stat()
        if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns,
        ):
            raise DeviceCollectionIntegrityError(
                f"Expected retained file changed during verification: {filename}"
            )
        files.append({
            "filename": filename,
            "sha256": digest,
            "size_bytes": size_bytes,
        })
    configuration_candidates = [
        name for name in _configuration_source_names(run_dir)
        if (run_dir / name).is_file()
    ]
    raw_candidates = [
        name for name in dict.fromkeys(["stdout.txt", *configuration_candidates])
        if (run_dir / name).is_file()
    ]
    if not configuration_candidates or not raw_candidates:
        raise DeviceCollectionIntegrityError(
            "Device collection has no retained configuration evidence"
        )
    return {
        "schema_version": 1,
        "files": files,
        "selection": {
            "configuration": configuration_candidates[0],
            "configuration_candidates": configuration_candidates,
            "raw_output": raw_candidates[0],
            "raw_candidates": raw_candidates,
            "command_history": (
                "command-history.txt"
                if (run_dir / "command-history.txt").is_file()
                else None
            ),
        },
        "semantics": collected_device_manifest_semantics(manifest),
        "provenance": {
            key: manifest.get(key)
            for key in ("run_id", "created_at", "completed_at", "operator")
        },
    }


def _unavailable_summary_detail(manifest: dict) -> str:
    if manifest.get("summary_verification_status") == "not_available":
        return (
            "This collection is not eligible for verified analysis because it did not "
            "complete with untruncated evidence. Its retained files remain available "
            "for review and download in Device History."
        )
    return (
        "This historical collection has not been converted to verified analysis. "
        "There is no conversion action yet. Its retained files remain available "
        "for review and download in Device History."
    )


def _finalize_device_collection(
    run_dir: Path,
    manifest: dict,
    *,
    transaction_guard: Callable[[sqlite3.Connection], None] | None = None,
    publication_guard: Callable[[], None] | None = None,
    connection: sqlite3.Connection | None = None,
    strict: bool = False,
    start_worker: bool = True,
    write_manifest: bool = True,
    retained_files: list[dict] | None = None,
) -> bool:
    """Register and activate a completed collection without invalidating evidence on failure."""
    if connection is not None:
        device_publication.check_release(connection, run_dir.name, manifest)
    elif DB_PATH.is_file():
        with connect_database(DB_PATH, read_only=True) as check:
            device_publication.check_release(check, run_dir.name, manifest)
    elif manifest.get("operation") == "mass_result" or "mass_publication" in manifest:
        raise DeviceCollectionIntegrityError("Missing mass result authority")
    if publication_guard is not None:
        publication_guard()
    filenames = [item["name"] for item in artifact_records(manifest["run_id"], run_dir)]
    if not _verified_collection_eligible(manifest):
        register_finalized_files(
            DB_PATH, run_dir, manifest, "device_collection", filenames,
            transaction_guard=transaction_guard,
            connection=connection,
            strict=strict,
        )
        manifest["summary_verification_status"] = "not_available"
        manifest["summary_verification_detail"] = (
            "Verified analysis requires a completed, untruncated collection. "
            "The retained files remain available for review."
        )
        if publication_guard is not None:
            publication_guard()
        if write_manifest:
            _write_json_atomic(run_dir / "manifest.json", manifest)
        return False
    try:
        current_contract = _collection_verification_contract(
            run_dir, manifest, filenames
        )
        if retained_files is not None:
            ordered = lambda files: sorted(files, key=lambda item: item["filename"])
            if ordered(current_contract["files"]) != ordered(retained_files):
                raise DeviceCollectionIntegrityError("The mass result file journal changed")
        frozen_contract = manifest.get("summary_verification_contract")
        if frozen_contract is not None and frozen_contract != current_contract:
            raise DeviceCollectionIntegrityError(
                "Retained files or analysis inputs changed after verification began"
            )
        manifest["summary_verification_contract"] = current_contract
        manifest[AUTHORITY_MARKER] = authority_manifest_marker(
            COLLECTED_DEVICE_SELECTION_CONTRACT
        )
        manifest["summary_verification_status"] = "preparing"
        manifest["summary_verification_detail"] = (
            "NCT is verifying the exact retained files used for analysis."
        )
        if publication_guard is not None:
            publication_guard()
        if write_manifest:
            _write_json_atomic(run_dir / "manifest.json", manifest)
        begin_collected_device_authority(
            DB_PATH,
            manifest["run_id"],
            marked_by=str(manifest.get("operator") or "local-operator"),
            transaction_guard=transaction_guard,
            connection=connection,
        )
        expected_files = {
            item["filename"]: item for item in current_contract["files"]
        }
        register_finalized_files(
            DB_PATH, run_dir, manifest, "device_collection", filenames,
            expected_files=expected_files,
            transaction_guard=transaction_guard,
            connection=connection,
            strict=strict,
        )
        if publication_guard is not None:
            publication_guard()
        if write_manifest:
            _write_json_atomic(run_dir / "manifest.json", manifest)
        from app.device_summary_result import capture_collected_device_snapshot

        post_filenames = [
            item["name"] for item in artifact_records(manifest["run_id"], run_dir)
        ]
        if _collection_verification_contract(
            run_dir, manifest, post_filenames
        ) != current_contract:
            raise DeviceCollectionIntegrityError(
                "Registered evidence does not match the frozen verification contract"
            )
        snapshot = capture_collected_device_snapshot(
            DB_PATH, manifest["run_id"], run_dir, connection=connection,
            manifest_override=manifest if not write_manifest else None,
        )
        selection = current_contract["selection"]
        snapshot_selection = snapshot["selection_shape"]
        if (
            snapshot_selection["configuration"]["filename"]
            != selection["configuration"]
            or snapshot_selection["configuration"]["metadata"].get("candidates")
            != selection["configuration_candidates"]
            or snapshot_selection["raw_output"]["filename"]
            != selection["raw_output"]
            or snapshot_selection["raw_output"]["metadata"].get("candidates")
            != selection["raw_candidates"]
            or snapshot_selection["command_history"]["filename"]
            != selection["command_history"]
        ):
            raise DeviceCollectionIntegrityError(
                "Registered analysis inputs do not match the frozen selection"
            )
        for item in snapshot["authority_inputs"]:
            if item["source_kind"] != "artifact_file":
                continue
            expected = expected_files.get(item["filename"])
            if expected is None or (
                item["sha256"], item["size_bytes"]
            ) != (expected["sha256"], expected["size_bytes"]):
                raise DeviceCollectionIntegrityError(
                    "Registered analysis input does not match frozen evidence"
                )
        manifest["summary_verification_status"] = "verified"
        manifest["summary_verification_detail"] = (
            "The exact retained files are verified and queued for reusable analysis."
        )
        if publication_guard is not None:
            publication_guard()
        if write_manifest:
            _write_json_atomic(run_dir / "manifest.json", manifest)
        activate_collected_device_authority(
            DB_PATH,
            manifest["run_id"],
            manifest=manifest,
            inputs=snapshot["authority_inputs"],
            transaction_guard=transaction_guard,
            connection=connection,
        )
        if start_worker:
            from app.derived_jobs import start_derived_job_worker

            try:
                start_derived_job_worker(DB_PATH, DB_PATH.parent)
            except Exception:
                # The durable pending intent survives a local worker-start failure.
                # Startup or a later explicit retry can resume it without recollection.
                pass
        return True
    except (DeviceCollectionIntegrityError, OSError, ValueError, sqlite3.Error) as exc:
        if strict:
            raise
        authority = get_device_collection_authority(DB_PATH, manifest["run_id"])
        if authority is not None and authority.get("state") == "active" and "snapshot" in locals():
            try:
                with connect_database(DB_PATH, read_only=True) as db:
                    require_active_snapshot(
                        db,
                        run_id=manifest["run_id"],
                        revision=authority["revision"],
                        observation_id=snapshot["observation_id"],
                        artifact_sha256=snapshot["sha256"],
                        retained_filename=snapshot["source_filename"],
                        semantic_manifest_sha256=hashlib.sha256(
                            json.dumps(
                                snapshot["manifest_semantics"], sort_keys=True,
                                separators=(",", ":"), allow_nan=False,
                            ).encode()
                        ).hexdigest(),
                        selection_contract=COLLECTED_DEVICE_SELECTION_CONTRACT,
                        authority_inputs=snapshot["authority_inputs"],
                    )
                from app.derived_jobs import start_derived_job_worker

                try:
                    start_derived_job_worker(DB_PATH, DB_PATH.parent)
                except Exception:
                    pass
                return True
            except (DeviceCollectionIntegrityError, sqlite3.Error):
                pass
        manifest[AUTHORITY_MARKER] = authority_manifest_marker(
            COLLECTED_DEVICE_SELECTION_CONTRACT
        )
        manifest["summary_verification_status"] = "conflict"
        manifest["summary_verification_detail"] = (
            "The collection completed, but NCT could not verify the retained files for "
            "analysis. Retry verification locally; the device will not be contacted again."
        )
        manifest["summary_verification_error"] = str(exc)[:500]
        if publication_guard is not None:
            publication_guard()
        if write_manifest:
            _write_json_atomic(run_dir / "manifest.json", manifest)
        return False


def device_collection_directory(run_id: str, config_dir: Path | None = None) -> Path:
    """Resolve one collection directory without permitting path traversal."""
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid device collection identifier")
    root = (CONFIG_DIR if config_dir is None else config_dir).resolve()
    candidate = (root / run_id).resolve()
    if candidate.parent != root:
        raise ValueError("Invalid device collection path")
    return candidate


def recover_interrupted_device_collections(
    config_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Reconcile durable contact work first, then presentation-only legacy manifests."""
    root = (config_dir or CONFIG_DIR).resolve()
    recovered: list[str] = []
    unreadable: list[str] = []
    durable_ids: set[str] = set()

    def safe_run_directory(run_id: str) -> Path | None:
        candidate = root / run_id
        try:
            if (
                not RUN_ID_RE.fullmatch(run_id)
                or not candidate.is_dir()
                or candidate.is_symlink()
                or candidate.resolve() != candidate
            ):
                return None
        except OSError:
            return None
        return candidate

    def read_manifest(run_dir: Path, run_id: str) -> dict | None:
        path = run_dir / "manifest.json"
        if path.is_symlink() or not path.is_file():
            return None
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if value.get("run_id") != run_id:
            return None
        return value

    def mark_presentation_interrupted(
        run_dir: Path, manifest: dict, *, needs_review: bool,
    ) -> None:
        previous_status = str(manifest.get("status") or "running")
        manifest.update({
            "status": "interrupted",
            "success": False,
            "completed_at": utc_now(),
            "output_complete": False,
            "credentials_stored": False,
            "recovery_required": needs_review,
            "interruption_reason": (
                "NCT restarted during device-contact work. Device contact will not resume "
                "automatically from this presentation record. Work that stopped before contact is "
                "closed and must be started again with fresh settings and credentials. Work that may "
                "have contacted a device requires administrator review."
            ),
            "previous_runtime_status": previous_status,
            "summary_verification_status": "not_available",
            "summary_verification_detail": (
                "Interrupted device-contact files are not registered or trusted as "
                "completed evidence until durable recovery finishes."
            ),
        })
        manifest.pop("password", None)
        manifest.pop("key_path", None)
        _write_json_atomic(run_dir / "manifest.json", manifest)

    if DB_PATH.exists():
        try:
            pending_presentations = list_unsynced_device_contact_presentations(DB_PATH)
        except sqlite3.Error:
            pending_presentations = []
        for pending in pending_presentations:
            run_id = str(pending["run_id"])
            run_dir = safe_run_directory(run_id)
            manifest = pending.get("manifest")
            if (
                run_dir is None
                or not isinstance(manifest, dict)
                or manifest.get("run_id") != run_id
            ):
                unreadable.append(run_id)
                continue
            try:
                _write_json_atomic(run_dir / "manifest.json", manifest)
                mark_device_contact_presentation_synced(DB_PATH, run_id)
                recovered.append(run_id)
            except (OSError, sqlite3.Error, DeviceContactConflict):
                unreadable.append(run_id)
        try:
            durable_runs = list_open_device_contact_runs(DB_PATH)
        except sqlite3.Error:
            durable_runs = []
        for durable in durable_runs:
            run_id = str(durable["run_id"])
            durable_ids.add(run_id)
            run_dir = safe_run_directory(run_id)
            manifest = read_manifest(run_dir, run_id) if run_dir is not None else None
            unsafe_state = run_dir is None or manifest is None
            unfinished_publication = durable.get("publication_state") not in {None, "committed"}
            state = str(durable["state"])
            recovery_state = state
            if durable.get("active_attempt_number") is not None:
                try:
                    recovery_state = recover_abandoned_device_contact(
                        DB_PATH,
                        run_id,
                        former_process_ended=True,
                        force_review=unsafe_state or unfinished_publication,
                    )
                except (KeyError, ValueError, sqlite3.Error, DeviceContactConflict):
                    unreadable.append(run_id)
                    continue
            needs_review = recovery_state == "needs_attention"
            if unsafe_state:
                unreadable.append(run_id)
            elif manifest is not None:
                mark_presentation_interrupted(
                    run_dir, manifest, needs_review=needs_review
                )
            recovered.append(run_id)

    if not root.exists():
        return {"interrupted_run_ids": recovered, "unreadable_run_ids": unreadable}
    for manifest_path in sorted(root.glob("*/manifest.json")):
        run_dir = manifest_path.parent
        if run_dir.name in durable_ids:
            continue
        if (
            run_dir.is_symlink()
            or manifest_path.is_symlink()
            or not RUN_ID_RE.fullmatch(run_dir.name)
        ):
            unreadable.append(run_dir.name)
            continue
        try:
            if run_dir.resolve() != root / run_dir.name:
                unreadable.append(run_dir.name)
                continue
        except OSError:
            unreadable.append(run_dir.name)
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            unreadable.append(manifest_path.parent.name)
            continue
        if manifest.get("status") not in {
            "preparing", "running", "waiting_for_password"
        }:
            continue
        run_id = str(manifest.get("run_id") or "")
        if run_id != run_dir.name or not RUN_ID_RE.fullmatch(run_id):
            unreadable.append(run_dir.name)
            continue
        mark_presentation_interrupted(run_dir, manifest, needs_review=True)
        recovered.append(run_id)
    return {"interrupted_run_ids": recovered, "unreadable_run_ids": unreadable}


def _read_summary_text(run_dir: Path, filenames: list[str]) -> tuple[str, str | None, bool]:
    for filename in filenames:
        path = run_dir / filename
        if not path.is_file():
            continue
        with path.open("rb") as handle:
            raw = handle.read(MAX_SUMMARY_TEXT_BYTES + 1)
        truncated = len(raw) > MAX_SUMMARY_TEXT_BYTES
        return raw[:MAX_SUMMARY_TEXT_BYTES].decode("utf-8", errors="replace"), filename, truncated
    return "", None, False


def _configuration_source_names(run_dir: Path) -> list[str]:
    uploaded = [
        path.name for path in sorted(run_dir.glob("uploaded-*"))
        if path.is_file() and UPLOADED_ARTIFACT_RE.fullmatch(path.name)
    ]
    collected = [
        path.name for path in sorted(run_dir.glob("*-config.txt"))
        if path.is_file() and COLLECTION_ARTIFACT_RE.fullmatch(path.name)
    ]
    return list(dict.fromkeys(uploaded + collected + ["stdout.txt"]))


def _labeled_command_sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in text.splitlines():
        match = re.fullmatch(r"===== (.+?) =====", raw_line.strip())
        if match:
            current = match.group(1).strip()
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(raw_line)
    return {command: "\n".join(lines).strip() for command, lines in sections.items()}


def _known_nct_device_commands() -> set[str]:
    values = set(COMMAND_HISTORY_COMMANDS.values())
    for templates in TEMPLATES.values():
        for commands in templates.values():
            values.update(commands)
    return {" ".join(value.lower().split()) for value in values}


def _history_command_value(raw_line: str) -> str:
    value = raw_line.strip()
    if not value or value.startswith("[NCT]") or re.fullmatch(r"#\d{9,}", value):
        return ""
    value = re.sub(
        r"^\[?(?:\d{4}-\d{2}-\d{2})[T ](?:\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?\s+",
        "",
        value,
    )
    value = re.sub(r"^\s*\d+\s+", "", value)
    value = re.sub(r"^[^\s]{1,80}[>#]\s*", "", value)
    return value.strip()


def _history_timestamp(raw_line: str) -> tuple[str | None, str | None]:
    match = re.match(
        r"^\[?(?P<value>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+",
        raw_line.strip(),
    )
    if not match:
        return None, None
    raw_value = match.group("value")
    try:
        parsed = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
    except ValueError:
        return raw_value, "unparsed"
    if parsed.tzinfo is None:
        return parsed.isoformat(), "device_local_timezone_unknown"
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), "absolute"


def parse_command_history(
    raw_history: str,
    attempted: bool,
    nct_commands: Iterable[str] | None = None,
) -> dict:
    known = {
        normalize_command_for_attribution(value)
        for value in _known_nct_device_commands()
    }
    planned = {
        normalize_command_for_attribution(command)
        for command in (nct_commands or [])
        if str(command).strip()
    }
    known.update(planned)
    entries = []
    errors = []
    source_sha256 = hashlib.sha256(raw_history.encode("utf-8", errors="replace")).hexdigest()
    for line_number, raw_line in enumerate(raw_history.splitlines(), start=1):
        if re.search(
            r"(?i)^\s*(?:%|\[NCT\]|.*(?:permission denied|command not found|no such file|syntax error|unknown command))",
            raw_line,
        ):
            errors.append({"line_number": line_number, "raw_line": raw_line[:2000]})
            continue
        command = _history_command_value(raw_line)
        if not command:
            continue
        normalized = normalize_command_for_attribution(command)
        classification = "possible_nct" if normalized in known else "unmatched"
        observed_at, timestamp_assumption = _history_timestamp(raw_line)
        entries.append(
            {
                "position": len(entries) + 1,
                "line_number": line_number,
                "raw_line": raw_line[:2000],
                "command": command[:1000],
                "normalized_command": normalized[:1000],
                "observed_at": observed_at,
                "timestamp_assumption": timestamp_assumption,
                "classification": classification,
                "label": (
                    "Possible NCT · matches this collection plan; origin unverified"
                    if normalized in planned
                    else "Possible NCT · matches a known collection command; origin unverified"
                    if classification == "possible_nct"
                    else "Unmatched · no retained NCT command match"
                ),
                "attribution_basis": (
                    "current_plan_only" if normalized in planned
                    else "known_template_only" if normalized in known
                    else "none"
                ),
                "receipt_refs": [],
            }
        )
    status = "captured" if entries else "unavailable" if attempted else "not_collected"
    return {
        "status": status,
        "attempted": attempted,
        "source_sha256": source_sha256,
        "parse_errors": errors,
        "entries": entries,
        "nct_command_count": sum(
            item["classification"] in {"confirmed_nct", "possible_nct"} for item in entries
        ),
        "confirmed_nct_count": 0,
        "possible_nct_count": sum(item["classification"] == "possible_nct" for item in entries),
        "other_command_count": sum(item["classification"] == "unmatched" for item in entries),
        "unmatched_count": sum(item["classification"] == "unmatched" for item in entries),
        "scope_note": (
            "Possible NCT means the command text matches retained NCT activity but does not prove who ran that occurrence. Confirmed NCT requires an occurrence-level link to an authenticated NCT session. Unmatched means no defensible NCT link was found; it is not proof of unauthorized or malicious activity. Device history is not a replacement for centralized AAA command accounting."
        ),
    }


def _normalized_cisco_config_lines(value: str) -> list[str]:
    ignored = (
        "building configuration",
        "current configuration :",
        "using ",
        "last configuration change",
        "nvram config last updated",
    )
    result = []
    for raw_line in value.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped == "!" or stripped.lower().startswith(ignored):
            continue
        result.append(line)
    return result


def assess_volatile_configuration(configuration_text: str, vendor: str) -> dict:
    if vendor != "cisco":
        return {
            "status": "not_supported",
            "comparable": False,
            "detail": "This platform does not expose a directly comparable Cisco-style startup and running configuration through the current guarded profile.",
            "running_only": [],
            "startup_only": [],
            "line_changes": [],
            "line_change_count": 0,
            "line_changes_truncated": False,
        }
    sections = _labeled_command_sections(configuration_text)
    for command in ("show running-config", "show startup-config"):
        value = sections.get(command, "")
        if re.search(r"(?im)^\s*(?:%|\[NCT\]|.*(?:permission denied|not present|not found|invalid input))", value):
            sections[command] = ""
    running = _normalized_cisco_config_lines(sections.get("show running-config", ""))
    startup = _normalized_cisco_config_lines(sections.get("show startup-config", ""))
    if not running or not startup:
        return {
            "status": "unavailable",
            "comparable": False,
            "detail": "Both running and startup configuration evidence are required for the volatile-memory comparison.",
            "running_only": [],
            "startup_only": [],
            "line_changes": [],
            "line_change_count": 0,
            "line_changes_truncated": False,
        }
    # Compare commands in their parent section so moving an identical line
    # to another interface/ACL remains visible.
    def contextual(lines):
        parent = ""
        result = []
        for line in lines:
            if not line[:1].isspace():
                parent = line
                result.append(line)
            else:
                result.append(f"{parent} -> {line.strip()}")
        return result
    running_lines = list(running)
    startup_lines = list(startup)
    running = contextual(running_lines)
    startup = contextual(startup_lines)
    running_counts = Counter(running)
    startup_counts = Counter(startup)

    def ordered_difference(lines: list[str], counts: Counter) -> list[str]:
        remaining = counts.copy()
        values = []
        for line in lines:
            if remaining[line] <= 0:
                continue
            values.append(line)
            remaining[line] -= 1
            if len(values) >= MAX_SUMMARY_ITEMS:
                break
        return values

    running_counts_only = running_counts - startup_counts
    startup_counts_only = startup_counts - running_counts
    running_only = ordered_difference(running, running_counts_only)
    startup_only = ordered_difference(startup, startup_counts_only)
    order_changed = running != startup and running_counts == startup_counts
    different = bool(running_only or startup_only or order_changed)

    # Preserve an aligned, line-by-line view for operator review. Startup is
    # the saved baseline and running is the live configuration observed during
    # the collection. Equal blocks are omitted so the UI can stay focused on
    # actual differences while retaining source-line positions on both sides.
    line_changes = []
    total_line_changes = 0
    matcher = SequenceMatcher(a=startup_lines, b=running_lines, autojunk=True)
    for operation, startup_start, startup_end, running_start, running_end in matcher.get_opcodes():
        if operation == "equal":
            continue
        block_size = max(startup_end - startup_start, running_end - running_start)
        total_line_changes += block_size
        for offset in range(block_size):
            startup_index = startup_start + offset
            running_index = running_start + offset
            has_startup = startup_index < startup_end
            has_running = running_index < running_end
            line_changes.append(
                {
                    "change": (
                        "changed" if has_startup and has_running
                        else "startup_only" if has_startup
                        else "running_only"
                    ),
                    "startup_line": startup_index + 1 if has_startup else None,
                    "startup_text": startup_lines[startup_index] if has_startup else "",
                    "running_line": running_index + 1 if has_running else None,
                    "running_text": running_lines[running_index] if has_running else "",
                }
            )
    return {
        "status": "different" if different else "matching",
        "comparable": True,
        "detail": (
            "The live running configuration differs from the saved startup configuration. "
            + ("Command order differs; review the full configurations. " if order_changed else "")
            + "Validate authorized unsaved work before treating this as adversary activity. This comparison does not detect memory-only code."
            if different
            else "The retained running and startup configurations match after removing volatile headers."
        ),
        "running_only": running_only,
        "startup_only": startup_only,
        "running_only_count": sum(running_counts_only.values()),
        "startup_only_count": sum(startup_counts_only.values()),
        "line_changes": line_changes,
        "line_change_count": total_line_changes,
        "line_changes_truncated": False,
        "truncated": (
            sum(running_counts_only.values()) > len(running_only)
            or sum(startup_counts_only.values()) > len(startup_only)
        ),
    }


def _evidence_lines(text: str, patterns: tuple[re.Pattern[str], ...]) -> list[dict]:
    records: list[dict] = []
    seen: set[str] = set()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line in seen or not any(pattern.search(line) for pattern in patterns):
            continue
        seen.add(line)
        records.append({"line_number": line_number, "evidence": line[:1000]})
        if len(records) >= MAX_SUMMARY_ITEMS:
            break
    return records


def _merge_evidence(*groups: list[dict]) -> list[dict]:
    records: list[dict] = []
    seen: set[str] = set()
    for group in groups:
        for item in group:
            evidence = str(item.get("evidence") or "")
            if not evidence or evidence in seen:
                continue
            seen.add(evidence)
            records.append(item)
            if len(records) >= MAX_SUMMARY_ITEMS:
                return records
    return records


def _linux_policy_evidence(text: str) -> dict[str, list[dict]]:
    """Classify retained iptables-save and ipset-save output by table context."""
    firewall_acl: list[dict] = []
    nat: list[dict] = []
    network_objects: list[dict] = []
    table: str | None = None
    chain_orders: dict[tuple[str, str], int] = {}
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if line.startswith("*") and len(line) > 1:
            table = line[1:].strip().lower()
            continue
        if line == "COMMIT":
            table = None
            continue
        record = {
            "line_number": line_number,
            "evidence": line[:1000],
            "source_format": "linux_saved_rules",
        }
        rule = re.match(r"^-A\s+(?P<chain>\S+)(?P<body>.*)$", line, re.I)
        if rule and table:
            chain = rule.group("chain")
            order_key = (table, chain)
            chain_orders[order_key] = chain_orders.get(order_key, 0) + 1
            record.update({
                "table": table,
                "chain": chain,
                "rule_order": chain_orders[order_key],
            })
            action = re.search(r"(?:^|\s)-j\s+(\S+)", rule.group("body"), re.I)
            protocol = re.search(r"(?:^|\s)-p\s+(\S+)", rule.group("body"), re.I)
            source = re.search(r"(?:^|\s)-s\s+(\S+)", rule.group("body"), re.I)
            destination = re.search(r"(?:^|\s)-d\s+(\S+)", rule.group("body"), re.I)
            source_set = re.search(r"--match-set\s+(\S+)\s+src\b", rule.group("body"), re.I)
            destination_set = re.search(r"--match-set\s+(\S+)\s+dst\b", rule.group("body"), re.I)
            destination_port = re.search(r"(?:^|\s)--?dports?\s+(\S+)", rule.group("body"), re.I)
            for key, match in (
                ("action", action),
                ("protocol", protocol),
                ("source", source),
                ("destination", destination),
                ("source_set", source_set),
                ("destination_set", destination_set),
                ("destination_ports", destination_port),
            ):
                if match:
                    record[key] = match.group(1)
        elif table:
            record["table"] = table
        if table == "filter" and (line.startswith("-A ") or re.match(r"^:[A-Za-z0-9_.:-]+\s+(?:ACCEPT|DROP|REJECT|-)", line, re.I)):
            firewall_acl.append(record)
        elif table == "nat" and (line.startswith("-A ") or re.match(r"^:[A-Za-z0-9_.:-]+\s+(?:ACCEPT|DROP|REJECT|-)", line, re.I)):
            nat.append(record)
        elif re.match(r"^(?:create|add)\s+[A-Za-z0-9_.:-]+(?:\s|$)", line, re.I):
            network_objects.append(record)
    return {
        "firewall_acl": firewall_acl[:MAX_SUMMARY_ITEMS],
        "nat": nat[:MAX_SUMMARY_ITEMS],
        "network_objects": network_objects[:MAX_SUMMARY_ITEMS],
    }


VLAN_PATTERNS = (
    re.compile(r"^vlan\s+\d+\b", re.I),
    re.compile(r"\bswitchport\s+(?:access|trunk).*\bvlan\b", re.I),
    re.compile(r"\bset\s+vlans\s+\S+\s+vlan-id\s+\d+\b", re.I),
    re.compile(r"\bvif\s+\d+\b", re.I),
    re.compile(r"<(?:vlan|vlanif)>", re.I),
)
FIREWALL_ACL_PATTERNS = (
    re.compile(r"^(?:ip\s+)?access-list\b", re.I),
    re.compile(r"^(?:standard|extended)\s+ip\s+access\s+list\b", re.I),
    re.compile(r"\bset\s+(?:firewall|security\s+policies)\b", re.I),
    re.compile(r"^(?:pass|block)\s+(?:in|out)\b", re.I),
    re.compile(r"^(?:iptables\s+-A|nft\s+add\s+rule)\b", re.I),
    re.compile(r"<rule>", re.I),
)
NAT_PATTERNS = (
    re.compile(r"\bset\s+nat\b", re.I),
    re.compile(r"^ip\s+nat\b", re.I),
    re.compile(r"^nat\s*\(", re.I),
    re.compile(r"\b(?:source-nat|destination-nat)\b", re.I),
    re.compile(r"<(?:nat|outbound)>", re.I),
)
NETWORK_OBJECT_PATTERNS = (
    re.compile(r"^(?:object|object-group)\s+network\b", re.I),
    re.compile(r"^network-object\b", re.I),
    re.compile(r"\bset\s+(?:firewall\s+group|security\s+address-book)\b", re.I),
    re.compile(r"^(?:host|subnet)\s+(?:\d{1,3}\.){3}\d{1,3}\b", re.I),
    re.compile(r"<(?:alias|network)>\b", re.I),
)
SWITCHING_PATTERNS = (
    re.compile(r"\bswitchport\b", re.I),
    re.compile(r"\b(?:mac\s+address-table|ethernet-switching\s+table|bridge\s+fdb)\b", re.I),
    re.compile(r"\bspanning[- ]tree\b", re.I),
    re.compile(r"\b(?:channel-group|port-channel|etherchannel|lacp|802\.3ad)\b", re.I),
    re.compile(r"\b(?:power\s+inline|poe)\b", re.I),
    re.compile(r"\b(?:interface-mode|port-mode)\s+(?:access|trunk)\b", re.I),
    re.compile(r"\bvlan\s+members\b", re.I),
    re.compile(r"^[0-9A-Fa-f:.]{11,17}\s+dev\s+[A-Za-z0-9_.:/-]+", re.I),
)


def active_configuration_text(configuration_text: str) -> str:
    """Exclude saved startup state and command history from live-state parsers."""
    excluded_commands = {"show startup-config", *COMMAND_HISTORY_COMMANDS.values()}
    current_command = None
    active_lines = []
    for line in configuration_text.splitlines():
        marker = re.fullmatch(r"===== (.+?) =====", line.strip())
        if marker:
            current_command = marker.group(1).strip()
        if current_command not in excluded_commands:
            active_lines.append(line)
    return "\n".join(active_lines)


def device_collection_summary(run_id: str, config_dir: Path | None = None) -> dict:
    """Create a bounded, review-oriented summary from retained device evidence."""
    run_dir = device_collection_directory(run_id, config_dir)
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError("Device collection was not found")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
    configuration_text, source_filename, configuration_truncated = _read_summary_text(
        run_dir, _configuration_source_names(run_dir)
    )
    raw_output, raw_filename, raw_truncated = _read_summary_text(
        run_dir, ["stdout.txt"] + _configuration_source_names(run_dir)
    )
    history_path = run_dir / "command-history.txt"
    embedded_sections = _labeled_command_sections(configuration_text)
    configured_history_command = str(manifest.get("history_command") or "")
    embedded_history_text = (
        embedded_sections.get(configured_history_command, "")
        if configured_history_command
        else embedded_sections.get(
            "show history all", embedded_sections.get("show history", "")
        )
    )
    history_text = (
        _read_text_prefix(history_path, MAX_RESPONSE_OUTPUT_CHARS)
        if history_path.is_file()
        else embedded_history_text
    )
    return calculate_device_collection_summary(
        run_id=run_id,
        configuration_text=configuration_text,
        source_filename=source_filename,
        configuration_truncated=configuration_truncated,
        raw_output=raw_output,
        raw_filename=raw_filename,
        raw_truncated=raw_truncated,
        history_text=history_text,
        history_attempted=(
            history_path.is_file()
            or bool(manifest.get("command_history_status"))
            or bool(manifest.get("history_command"))
        ),
        vendor=str(manifest.get("vendor") or "").lower(),
        commands=manifest.get("commands") or [],
        output_complete=manifest.get("output_complete"),
    )


def calculate_device_collection_summary(
    *,
    run_id: str,
    configuration_text: str,
    source_filename: str | None,
    configuration_truncated: bool,
    raw_output: str,
    raw_filename: str | None,
    raw_truncated: bool,
    history_text: str,
    history_attempted: bool,
    vendor: str,
    commands: list,
    output_complete: object,
) -> dict:
    """Calculate one device summary from a single frozen source snapshot."""
    command_history = parse_command_history(
        history_text,
        attempted=history_attempted,
        nct_commands=commands,
    )
    volatile_configuration = assess_volatile_configuration(
        configuration_text, vendor
    )
    if configuration_truncated or output_complete is False:
        volatile_configuration = {
            "status": "unavailable", "comparable": False,
            "detail": "The retained configuration is incomplete; collect complete running and startup evidence before comparing them.",
            "running_only": [], "startup_only": [],
            "line_changes": [], "line_change_count": 0,
            "line_changes_truncated": False,
        }

    # History and saved startup state are evidence for separate review, never
    # input to the current forwarding/policy parsers.
    configuration_text = active_configuration_text(configuration_text)

    from app.mac_enrichment import parse_neighbor_text
    from app.iptables_policy import parse_iptables_policy
    from app.network_map import parse_config_text
    from app.switching import merge_switch_interfaces, parse_switch_evidence
    from app.topology_neighbors import parse_topology_neighbors
    from app.vendor_policy import parse_vendor_policy

    interfaces, routes = parse_config_text(configuration_text)
    switch_detail = parse_switch_evidence(configuration_text, commands)
    interfaces = merge_switch_interfaces(interfaces, switch_detail)
    neighbors = parse_neighbor_text(configuration_text)
    topology_neighbors = parse_topology_neighbors(configuration_text)
    vlans = _evidence_lines(configuration_text, VLAN_PATTERNS)
    linux_policy = _linux_policy_evidence(configuration_text)
    iptables_policy = parse_iptables_policy(
        configuration_text, source_truncated=configuration_truncated
    )
    vendor_policy = parse_vendor_policy(configuration_text)
    firewall_acl = _merge_evidence(
        _evidence_lines(configuration_text, FIREWALL_ACL_PATTERNS),
        linux_policy["firewall_acl"],
    )
    nat = _merge_evidence(
        _evidence_lines(configuration_text, NAT_PATTERNS),
        linux_policy["nat"],
    )
    network_objects = _merge_evidence(
        _evidence_lines(configuration_text, NETWORK_OBJECT_PATTERNS),
        linux_policy["network_objects"],
    )
    network_objects_total = max(
        len(network_objects),
        int(iptables_policy["counts"]["ipsets"])
        + int(iptables_policy["counts"]["ipset_members"]),
    )
    switching = _evidence_lines(configuration_text, SWITCHING_PATTERNS)
    commands = [str(value) for value in commands][:MAX_SUMMARY_ITEMS]
    routes = [
        {
            **route,
            "route_type": (
                "default" if route.get("network") in {"0.0.0.0/0", "::/0"}
                else "connected" if route.get("direct")
                else "routed"
            ),
        }
        for route in routes
    ]
    fact_counts = {
        "interfaces": len(interfaces),
        "routes": len(routes),
        "neighbors": len(neighbors),
        "topology_neighbors": len(topology_neighbors),
        "vlans": max(len(vlans), len(switch_detail.get("vlans") or [])),
        "firewall_acl": max(len(firewall_acl), int(iptables_policy["counts"]["rules"])),
        "nat": len(nat),
        "network_objects": network_objects_total,
        "applied_policy": int((vendor_policy.get("counts") or {}).get("rules", 0)),
        "learned_macs": len(switch_detail["mac_table"]),
        "switch_ports": len(switch_detail["ports"]),
        "port_channels": len(switch_detail["port_channels"]),
        "spanning_tree": len(switch_detail["spanning_tree"]),
    }
    supported_fact_count = sum(fact_counts.values())
    result = {
        "run_id": run_id,
        "source_filename": source_filename,
        "raw_filename": raw_filename,
        "configuration_truncated": configuration_truncated,
        "raw_truncated": raw_truncated,
        "evidence_quality": {
            "status": "supported" if supported_fact_count else "no_supported_facts",
            "supported_fact_count": supported_fact_count,
            "recognized_categories": [
                name for name, count in fact_counts.items() if count
            ],
            "detail": (
                "Supported network facts were recognized in the retained configuration."
                if supported_fact_count
                else "Processing completed and the original file was retained, but no supported network facts were recognized. Verify the selected vendor, device role, and file before using this result."
            ),
        },
        "counts": {
            "interfaces": len(interfaces),
            "routes": len(routes),
            "neighbors": len(neighbors),
            "topology_neighbors": len(topology_neighbors),
            "vlans": len(vlans),
            "switch_vlans": len(switch_detail.get("vlans") or []),
            "firewall_acl": len(firewall_acl),
            "nat": len(nat),
            "network_objects": len(network_objects),
            "network_objects_total": network_objects_total,
            "policy_chains": iptables_policy["counts"]["chains"],
            "policy_rules": iptables_policy["counts"]["rules"],
            "policy_sets": iptables_policy["counts"]["ipsets"],
            "policy_set_members": iptables_policy["counts"]["ipset_members"],
            "applied_policy_rules": (vendor_policy.get("counts") or {}).get("rules", 0),
            "policy_attachments": (vendor_policy.get("counts") or {}).get("attachments", 0),
            "applied_policy_objects": (vendor_policy.get("counts") or {}).get("objects", 0),
            "switching": len(switching),
            "learned_macs": len(switch_detail["mac_table"]),
            "switch_ports": len(switch_detail["ports"]),
            "port_channels": len(switch_detail["port_channels"]),
            "spanning_tree": len(switch_detail["spanning_tree"]),
            "command_results": len(switch_detail["command_results"]),
            "commands": len(commands),
            "command_history": len(command_history["entries"]),
            "non_nct_commands": command_history["other_command_count"],
            "running_only_config": volatile_configuration.get("running_only_count", 0),
            "startup_only_config": volatile_configuration.get("startup_only_count", 0),
            "lines": len(configuration_text.splitlines()),
        },
        "interfaces": interfaces[:MAX_SUMMARY_ITEMS],
        "routes": routes,
        "neighbors": neighbors[:MAX_SUMMARY_ITEMS],
        "topology_neighbors": topology_neighbors[:MAX_SUMMARY_ITEMS],
        "vlans": vlans,
        "firewall_acl": firewall_acl,
        "nat": nat,
        "network_objects": network_objects,
        "iptables_policy": iptables_policy,
        "vendor_policy": vendor_policy,
        "switching": switching,
        "switch_detail": switch_detail,
        "command_results": switch_detail["command_results"],
        "commands": commands,
        "command_history": command_history,
        "volatile_configuration": volatile_configuration,
        "configuration_text": configuration_text,
        "raw_output": raw_output,
    }
    return result


def _completed_summary_evidence_quality(job: dict | None) -> dict | None:
    """Return a small verified quality summary without recalculating evidence."""
    attempt = job.get("latest_attempt") if job else None
    if (
        not attempt
        or attempt.get("state") != "completed"
        or attempt.get("output_kind") != "derived_result"
        or not attempt.get("output_id")
    ):
        return None
    try:
        with connect_database(DB_PATH, read_only=True) as db:
            row = db.execute(
                "SELECT result_json, result_sha256 FROM derived_results WHERE result_id = ?",
                (attempt["output_id"],),
            ).fetchone()
        if row is None or hashlib.sha256(row[0].encode()).hexdigest() != row[1]:
            return None
        payload = json.loads(row[0])
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False,
        )
        if canonical != row[0]:
            return None
        quality = payload.get("evidence_quality")
        return quality if isinstance(quality, dict) else None
    except (OSError, sqlite3.Error, TypeError, ValueError, json.JSONDecodeError):
        return None


@guarded_evidence_mutation(
    lambda *args, **kwargs: kwargs.get("db_path")
    or (args[3] if len(args) > 3 and args[3] is not None else DB_PATH)
)
def delete_device_collection(
    run_id: str,
    confirmation: str,
    config_dir: Path | None = None,
    db_path: Path | None = None,
) -> dict:
    """Delete exactly one inactive collection after a valid short-lived challenge."""
    run_dir = device_collection_directory(run_id, config_dir)
    authority = get_device_collection_authority(
        DB_PATH if db_path is None else db_path, run_id
    )
    retrying_cleanup = bool(
        authority is not None
        and authority["state"] == "deleted"
        and run_dir.is_dir()
    )
    from app.device_observations import collection_has_device_scope_assignment

    if collection_has_device_scope_assignment(
        DB_PATH if db_path is None else db_path, run_id,
    ):
        raise RuntimeError(
            "This collection supports retained scoped address receipts and cannot be deleted"
        )
    if not retrying_cleanup and not (run_dir / "manifest.json").is_file():
        raise FileNotFoundError("Device collection was not found")
    with _INTERACTIVE_SESSIONS_LOCK:
        if any(session.preview.get("run_id") == run_id for session in _INTERACTIVE_SESSIONS.values()):
            raise RuntimeError("An active SSH collection cannot be deleted")
    from app.poc import consume_delete_challenge

    if not consume_delete_challenge("device-collection", run_id, confirmation):
        raise PermissionError("The confirmation code is invalid or expired")
    from app.device_analysis import delete_device_analysis_storage
    delete_device_analysis_storage(run_id, DB_PATH if db_path is None else db_path)
    try:
        shutil.rmtree(run_dir)
    except OSError as exc:
        raise RuntimeError(
            "The collection is marked deleted, but local file cleanup did not finish. Retry deletion."
        ) from exc
    return {"deleted": True, "run_id": run_id}


def classify_ssh_failure(stderr: str, key_status: str) -> str:
    text = (stderr or "").lower()
    if key_status in {"missing", "unreadable", "invalid"}:
        return "local_key_problem"
    if "host key verification failed" in text or "known_hosts" in text:
        return "host_key_problem"
    if "permission denied" in text or "publickey" in text:
        return "remote_key_rejected"
    if "timed out" in text or "connection refused" in text or "no route to host" in text:
        return "network_connection_problem"
    return "remote_command_failed"


def _device_profile_actor(request: Request) -> str:
    if auth_enabled():
        analyst = getattr(request.state, "analyst", None)
        if analyst is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        if analyst.get("role") == "individual" and getattr(request.state, "managed_plan", None):
            return analyst["username"]
        if analyst.get("role") not in {"analyst", "admin"}:
            raise HTTPException(status_code=403, detail="Analyst or administrator role required")
        return str(analyst["username"])
    return signed_in_username(request) or "local-operator"


def _device_profile_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc.args[0]))
    message = str(exc)
    status = 409 if any(word in message.lower() for word in (
        "changed", "archived", "already uses", "already archived",
    )) else 422
    return HTTPException(status_code=status, detail=message)


def _vault_actor(request: Request) -> str:
    if not auth_enabled() or request.url.scheme != "https":
        raise HTTPException(403, "Vault operations require an authenticated administrator over HTTPS.")
    return _device_contact_admin(request)


def _check_vault_prompt(session, *, connection=None):
    if not getattr(session, "password_prompt", False):
        raise HTTPException(409, "Only a confirmed password prompt can use a saved credential.")
    if connection is None:
        session.fence.assert_contact_allowed()
    else:
        # Use the writer already holding the credential decision. The normal
        # fence path takes a second writer, which would wait on itself.
        fence = session.fence
        fence.assert_on_connection(connection)
        fence._assert_certification_current()
        cancelled = connection.execute(
            "SELECT cancellation_requested FROM device_contact_runs WHERE run_id=?",
            (fence.claim.run_id,)).fetchone()
        if not cancelled or cancelled[0] or fence._cancel_requested.is_set():
            raise DeviceContactConflict("Device contact is cancelled.")
    if (session.closed or session.master_process.poll() is not None or
            time.monotonic() - session.created_monotonic >= PASSWORD_SESSION_TTL_SECONDS):
        raise HTTPException(409, "The original credential prompt is no longer available.")


@router.get("/vault")
def vault_inventory(request: Request):
    from fastapi.responses import JSONResponse
    _vault_actor(request)
    return JSONResponse(device_vault.inventory(DB_PATH), headers={"Cache-Control": "no-store"})


@router.post("/boundary/preview")
def preview_device_boundary(change: device_boundary.BoundaryRequest, request: Request):
    from fastapi.responses import JSONResponse
    _vault_actor(request)
    try:
        return JSONResponse(device_vault.preview_boundary(DB_PATH, change), headers={"Cache-Control": "no-store"})
    except CollectionSafetySetupIncomplete as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/boundary")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def update_device_boundary(change: device_boundary.BoundaryCommit, request: Request):
    actor = _vault_actor(request)
    try:
        return device_boundary.save_boundary(DB_PATH, change, actor)
    except CollectionSafetySetupIncomplete as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/vault")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def vault_change(change: device_vault.VaultChange, request: Request):
    from fastapi.responses import JSONResponse
    actor = _vault_actor(request)
    try:
        if change.action == "use":
            raise HTTPException(409, "Use requires an active prompt.")
        if change.action == "release":
            require_active_collection()
            with _INTERACTIVE_SESSIONS_LOCK:
                session = _INTERACTIVE_SESSIONS.get(change.session_id)
            if not session or session.session_owner != actor:
                raise HTTPException(409, "No matching administrator prompt.")
            with session.action_lock:
                if session.closed or time.monotonic() - session.created_monotonic >= PASSWORD_SESSION_TTL_SECONDS:
                    raise HTTPException(409, "Prompt closed or expired.")
                require_device_contact_manifest_ready(session.manifest, DB_PATH)
                _check_vault_prompt(session)
                result = device_vault.change(DB_PATH, change, actor, session.plan)
                _check_vault_prompt(session)
        else:
            result = device_vault.change(DB_PATH, change, actor)
        return JSONResponse(result, headers={"Cache-Control": "no-store"})
    except (CollectionSafetySetupIncomplete, DeviceContactConflict, WorkLeaseLost) as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/pending-account")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def pending_account(change: device_vault.PendingChange, request: Request):
    actor = _vault_actor(request)
    try:
        return device_vault.pending_change(DB_PATH, change, actor)
    except CollectionSafetySetupIncomplete as exc:
        raise HTTPException(409, str(exc)) from exc


def _mass_actor(request: Request):
    if not auth_enabled() or request.url.scheme != "https":
        raise HTTPException(403, "Sign in over HTTPS to review mass device results.")
    return _device_profile_actor(request)


@router.get("/mass-results/{run_id}")
def mass_review(run_id: str, request: Request):
    from fastapi.responses import JSONResponse

    result = device_publication.review(run_id, actor=_mass_actor(request))
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@router.get("/mass-results/{run_id}/files/{filename}")
def mass_file(run_id: str, filename: str, request: Request):
    return device_publication.review(run_id, actor=_mass_actor(request), filename=filename)


@router.post("/mass-results/{run_id}/publish")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def mass_publish(run_id: str, change: device_publication.PublishDecision, request: Request):
    return device_publication.review(run_id, actor=_mass_actor(request), change=change,
                                     session_token=request.cookies.get(SESSION_COOKIE))


@router.get("/review-queue")
def device_review_queue(request: Request):
    from fastapi.responses import JSONResponse
    _device_profile_actor(request)
    try:
        analyst = getattr(request.state, "analyst", None) or {}
        signed_in = auth_enabled()
        if signed_in and analyst.get("role") not in {"analyst", "admin"}:
            raise HTTPException(403, "Analyst or administrator role required")
        result = device_review.queue(DB_PATH, CONFIG_DIR, include_context=signed_in)
    except EvidenceRetirementError as exc:
        raise HTTPException(503, "Device evidence authority unavailable.") from exc
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@router.post("/review-queue")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def decide_device_review(change: device_review.ReviewDecision | device_review.Classification, request: Request):
    actor = _device_profile_actor(request)
    if not auth_enabled() or request.url.scheme != "https":
        raise HTTPException(403, "A signed-in analyst over HTTPS is required.")
    try:
        return device_review.queue(DB_PATH, CONFIG_DIR, change=change, actor=actor)
    except EvidenceRetirementError as exc:
        raise HTTPException(503, "Device evidence authority unavailable.") from exc


@router.get("/profiles")
def collection_profiles(include_archived: bool = False) -> list[dict]:
    return list_device_collection_profiles(DB_PATH, include_archived=include_archived)


@router.post("/profiles", status_code=201)
def save_collection_profile(payload: DeviceCollectionProfileRequest, request: Request) -> dict:
    actor = _device_profile_actor(request)
    try:
        return create_device_collection_profile(
            DB_PATH, name=payload.name, description=payload.description,
            created_by=actor, settings=payload.validated_settings(),
        )
    except (KeyError, ValueError) as exc:
        raise _device_profile_error(exc) from exc


@router.post("/profiles/{profile_id}/versions", status_code=201)
def save_collection_profile_version(
    profile_id: str, payload: DeviceCollectionProfileVersionRequest, request: Request,
) -> dict:
    actor = _device_profile_actor(request)
    try:
        return create_device_collection_profile_version(
            DB_PATH, profile_id=profile_id, expected_version=payload.expected_version,
            name=payload.name, description=payload.description, created_by=actor,
            settings=payload.validated_settings(),
        )
    except (KeyError, ValueError) as exc:
        raise _device_profile_error(exc) from exc


@router.post("/profiles/{profile_id}/archive")
def archive_collection_profile(
    profile_id: str, payload: DeviceCollectionProfileArchiveRequest, request: Request,
) -> dict:
    actor = _device_profile_actor(request)
    try:
        return archive_device_collection_profile(
            DB_PATH, profile_id=profile_id, expected_version=payload.expected_version,
            archived_by=actor,
        )
    except (KeyError, ValueError) as exc:
        raise _device_profile_error(exc) from exc


@router.get("/vendors")
def vendors() -> dict:
    return {
        "vendors": list(VENDORS),
        "device_types": list(DEVICE_TYPES),
        "device_types_by_vendor": {
            vendor: list(types) for vendor, types in DEVICE_TYPES_BY_VENDOR.items()
        },
        "templates": {
            vendor: {device_type: list(commands) for device_type, commands in templates.items()}
            for vendor, templates in TEMPLATES.items()
        },
    }


@router.post("/preview")
def preview(plan: DeviceConfigPlan, request: Request) -> dict:
    plan = bind_signed_in_actor(request, plan, "operator")
    try:
        plan, profile = resolve_device_collection_profile_plan(plan)
    except ValueError as exc:
        raise _device_profile_error(exc) from exc
    value = build_plan(plan)
    value.update(_profile_preview_fields(profile, plan))
    setup = get_collection_safety_status(DB_PATH)
    active_scope = setup.get("scope") if setup.get("ready") else None
    selected_scope_id = plan.preferred_scope_id
    compatible = bool(
        active_scope
        and (
            not selected_scope_id
            or selected_scope_id == active_scope.get("scope_id")
        )
    )
    value["collection_scope_preview"] = {
        "ready": bool(setup.get("ready")),
        "message": setup.get("message"),
        "missing_checks": list(setup.get("missing_checks") or []),
        "active_scope": active_scope,
        "selected_scope_id": selected_scope_id,
        "compatible": compatible,
        "source": "reviewed_mission_environment",
    }
    if compatible:
        # Keep preview offline. Only certification resolves a hostname and checks every result.
        boundary = device_boundary.read_boundary(DB_PATH)
        try:
            address = ipaddress.IPv4Address(plan.device_address)
        except ValueError:
            address = None
        try:
            if address is not None:
                _check_device_exclusions(setup, [str(address)])
            if boundary and boundary["enabled"]:
                if address is None:
                    raise CollectionSafetySetupIncomplete("Use a fixed IPv4 address inside the approved device boundary.")
                device_boundary.enforce(boundary, active_scope["scope_id"], [address])
        except CollectionSafetySetupIncomplete as exc:
            hint = str(exc)
            value["collection_scope_preview"].update(ready=False, compatible=False, message=hint, missing_checks=[hint])
    value.pop("ssh_args", None)
    value.pop("remote_input", None)
    return value


@router.post("/interactive/start")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def start_interactive_session(plan: DeviceConfigPlan, request: Request) -> dict:
    """Open a short-lived SSH control session and stop at the device password prompt."""
    require_active_collection()
    _require_secure_password_transport(request)
    plan = bind_signed_in_actor(request, plan, "operator")
    try:
        plan, profile = resolve_device_collection_profile_plan(plan)
    except ValueError as exc:
        raise _device_profile_error(exc) from exc
    try:
        plan, contact_certification = certify_device_collection_plan(plan, DB_PATH)
    except CollectionSafetySetupIncomplete as exc:
        raise HTTPException(
            status_code=409, detail=f"Mission Environment: {exc}"
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if plan.authentication_mode != "password_prompt":
        raise HTTPException(status_code=422, detail="Choose password-prompt authentication for this workflow")
    preview_data = build_plan(plan)
    preview_data.update(_profile_preview_fields(profile, plan))
    preview_data["device_contact_certification"] = contact_certification
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    run_dir = CONFIG_DIR / preview_data["run_id"]
    run_dir.mkdir(parents=True, exist_ok=False)
    fence = acquire_device_contact_fence(
        preview_data["run_id"],
        operation_kind="interactive_configuration_pull",
        subject_key=f"{plan.device_address}:{plan.ssh_port}",
        request={
            "device_address": plan.device_address,
            "ssh_port": plan.ssh_port,
            "username": plan.username,
            "vendor": plan.vendor,
            "device_types": list(plan.device_types),
            "authentication_mode": "password_prompt",
            **({"preferred_scope_id": plan.preferred_scope_id} if getattr(request.state, "batch_id", None) else {}),
        },
        mass_batch_id=getattr(request.state, "batch_id", None),
        created_by=plan.operator,
        contact_certification=contact_certification,
        db_path=DB_PATH,
    )
    manifest = manifest_for(
        plan,
        preview_data,
        "waiting_for_password",
        operation="interactive_configuration_pull",
        credential_transport="https",
        credential_retention="none",
        contact_phase="not_started",
        work_claim=fence.claim_summary(),
        device_contact_certification=contact_certification,
    )
    fence.assert_current()
    _write_json_atomic(run_dir / "manifest.json", manifest)
    work_dir = _device_contact_staging_dir(run_dir, fence)
    capture_process = None
    capture_stderr = None
    control_dir: Path | None = None
    master_fd: int | None = None
    slave_fd: int | None = None
    master_process: subprocess.Popen[bytes] | None = None
    try:
        publish_device_contact_starting(run_dir, manifest, fence)
        capture_process, capture_stderr, _ = _start_device_capture(
            manifest, plan.accountability_interface,
            work_dir,
            plan.device_address,
            plan.ssh_port,
        )
        fence.register_process(capture_process)
        control_dir = Path(tempfile.mkdtemp(prefix=f"nct-ssh-{preview_data['run_id'][:12]}-", dir="/tmp"))
        control_dir.chmod(0o700)
        control_path = control_dir / "control.sock"
        master_fd, slave_fd = pty.openpty()
        # OpenSSH reads interactive passwords from /dev/tty rather than stdin.
        # The API process has no controlling terminal, so attach the PTY we
        # created above as the child's controlling terminal before starting
        # SSH. Without this, OpenSSH immediately sends an empty password and
        # reports Permission denied before the operator dialog can appear.
        master_args = _interactive_master_args(plan, control_path)
        managed = getattr(request.state, "managed_plan", None)
        if managed:
            from app.session_vault import authorize_plan
            try:
                authorize_plan(request, plan)
            except (HTTPException, sqlite3.Error) as exc:
                raise DeviceContactConflict("Collection permission changed") from exc
            master_args = _managed_master_args(master_args)
        fence.assert_contact_allowed()
        master_process = subprocess.Popen(
            master_args,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        fence.register_process(master_process)
        publish_device_contact_active(run_dir, manifest, fence)
        os.close(slave_fd)
        slave_fd = None
        session_id = uuid.uuid4().hex
        session = InteractiveSshSession(
            session_id=session_id,
            plan=plan,
            preview=preview_data,
            retained_run_dir=run_dir,
            run_dir=work_dir,
            control_dir=control_dir,
            control_path=control_path,
            master_process=master_process,
            pty_fd=master_fd,
            capture_process=capture_process,
            capture_stderr=capture_stderr,
            manifest=manifest,
            fence=fence,
            session_owner=_device_profile_actor(request),
        )
        prompt_output = _read_pty(session, 12)
        session.password_prompt = _unambiguous_password_prompt(prompt_output, plan)
        if _control_check(session):
            if managed:
                return _finish_interactive_session(session, status="cancelled",
                    stderr="Expected a verified password prompt.", failure_class="authentication_prompt_failed")
            return _run_interactive_collection(session)
        if not re.search(r"(?i)(password|verification code)[^:\r\n]*:\s*$", prompt_output):
            message = "SSH did not present a supported SSH prompt. Check reachability, the username, and device SSH settings."
            if "permission denied" in prompt_output.lower():
                message = "The device rejected password authentication for this account."
            return _finish_interactive_session(
                session,
                status="failed",
                stderr=message,
                failure_class="authentication_prompt_failed",
                exit_code=master_process.poll(),
            )
        with _INTERACTIVE_SESSIONS_LOCK:
            _INTERACTIVE_SESSIONS[session_id] = session
        remaining = max(0, PASSWORD_SESSION_TTL_SECONDS - (time.monotonic() - session.created_monotonic))
        timer = threading.Timer(remaining + 1, _expire_interactive_session, args=(session_id,))
        timer.daemon = True
        session.timer = timer
        timer.start()
        return {
            "status": "waiting_for_password",
            "password_prompt": session.password_prompt,
            "session_id": session_id,
            "run_id": preview_data["run_id"],
            "device_address": plan.device_address,
            "username": plan.username,
            "ssh_port": plan.ssh_port,
            "expires_in_seconds": int(remaining),
            "message": (
                f"SSH is waiting for the password for {plan.username}@{plan.device_address}."
                if session.password_prompt else "Check the SSH request before responding. Cancel if unsure."
            ),
        }
    except (FileNotFoundError, OSError, RuntimeError, ValueError, DeviceContactConflict) as exc:
        if slave_fd is not None:
            os.close(slave_fd)
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        _stop_owned_process(master_process)
        fence.unregister_process(master_process)
        if control_dir is not None:
            shutil.rmtree(control_dir, ignore_errors=True)
        cancelled = (
            isinstance(exc, DeviceContactConflict)
            and fence.cancellation_requested()
        )
        startup_failure = "operator_cancelled" if cancelled else "session_start_failed"
        capture_ok = _finish_device_capture(
            fence, capture_process, capture_stderr, work_dir, manifest, startup_failure
        )
        manifest.update(
            {
                "status": "cancelled" if cancelled else "failed",
                "completed_at": utc_now(),
                "failure_class": startup_failure if cancelled or capture_ok else "accountability_capture_problem",
                "credentials_stored": False,
            }
        )
        (work_dir / "stderr.txt").write_text(str(exc)[:50_000])
        (work_dir / "stdout.txt").write_text("")
        publication_id = (
            None if cancelled else _promote_device_contact_files(work_dir, run_dir, fence)
        )
        finalize_device_contact(run_dir, manifest, fence, publication_id)
        detail = (
            "The interactive SSH session was cancelled"
            if cancelled else "The interactive SSH session could not be started"
        )
        raise HTTPException(status_code=409 if cancelled else 502, detail=detail) from exc


@router.post("/interactive/{session_id}/password")
def submit_interactive_password(
    session_id: str,
    submission: InteractivePasswordSubmission,
    request: Request,
) -> dict:
    """Send a one-time password to the waiting SSH PTY without persisting or logging it."""
    require_active_collection()
    _require_secure_password_transport(request)
    with _INTERACTIVE_SESSIONS_LOCK:
        session = _INTERACTIVE_SESSIONS.get(session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="The SSH prompt is no longer active")
    actor = _device_profile_actor(request)
    if actor != session.session_owner:
        raise HTTPException(
            status_code=403,
            detail="Only the analyst who started this SSH prompt can complete it",
        )
    with session.action_lock:
        try:
            if session.closed:
                raise HTTPException(status_code=409, detail="The SSH prompt is already closed")
            try:
                require_device_contact_manifest_ready(session.manifest, DB_PATH)
            except CollectionSafetySetupIncomplete as exc:
                _finish_interactive_session(
                    session,
                    status="cancelled",
                    stderr=f"Mission Environment changed before authentication: {exc}",
                    failure_class="safety_boundary_changed",
                )
                raise HTTPException(
                    status_code=409, detail=f"Mission Environment: {exc}"
                ) from exc
            session.fence.assert_contact_allowed()
            if time.monotonic() - session.created_monotonic >= PASSWORD_SESSION_TTL_SECONDS:
                _finish_interactive_session(
                    session,
                    status="expired",
                    stderr="The SSH prompt expired before the operator completed authentication.",
                    failure_class="authentication_expired",
                )
                raise HTTPException(status_code=410, detail="The SSH prompt expired; start a new session")
            managed = getattr(request.state, "managed_plan", None)
            use = None if managed else submission.vault_use
            if use:
                try:
                    if use.action != "use" or use.session_id != session_id:
                        raise HTTPException(409, "Vault reference does not match the current prompt.")
                    _check_vault_prompt(session)
                    device_vault.change(DB_PATH, use, _vault_actor(request), session.plan)
                    _check_vault_prompt(session)
                except (CollectionSafetySetupIncomplete, HTTPException, DeviceContactConflict,
                        sqlite3.Error, OSError) as exc:
                    _finish_interactive_session(session, status="cancelled",
                        stderr="Credential or destination approval changed before authentication.",
                        failure_class="safety_boundary_changed")
                    raise HTTPException(409, "Credential approval expired. Review a fresh plan.") from exc
            if managed:
                from app import session_vault
                try:
                    session_vault.authorize_plan(request, session.plan, session=session)
                except (HTTPException, OSError, sqlite3.Error, DeviceContactConflict) as exc:
                    _finish_interactive_session(session, status="cancelled",
                        stderr="Account approval or prompt changed.", failure_class="safety_boundary_changed")
                    raise HTTPException(409, "Review a fresh collection plan.") from exc
            else:
                password_bytes = bytearray(submission.password.get_secret_value().encode("utf-8"))
                try:
                    os.write(session.pty_fd, password_bytes + b"\n")
                finally:
                    for index in range(len(password_bytes)):
                        password_bytes[index] = 0
                    del password_bytes
                    del submission
            authentication_output = _read_pty(session, 15)
            session.fence.assert_contact_allowed()
            if not _control_check(session):
                message = "SSH authentication failed. Recheck the username and password, then start a new session."
                if session.master_process.poll() is None:
                    message = "SSH did not finish authentication before the prompt timed out."
                if managed:
                    session_vault.suspend(request)
                if use:
                    try:
                        device_vault.suspend(DB_PATH, use, session.session_owner)
                        message += " Saved credential suspended. Review and replace the entry."
                    except (OSError, sqlite3.Error, HTTPException):
                        message += " Could not suspend the entry. Have an administrator review the vault."
                return _finish_interactive_session(
                    session,
                    status="failed",
                    stderr=message,
                    failure_class="authentication_failed",
                    exit_code=session.master_process.poll(),
                    extra={"authentication_output_retained": False},
                )
            del authentication_output
            return _run_interactive_collection(session)
        except DeviceContactConflict:
            if session.fence.cancellation_requested() and not session.closed:
                return _finish_interactive_session(
                    session,
                    status="cancelled",
                    stderr="The operator cancelled the device collection.",
                    failure_class="operator_cancelled",
                )
            raise
        except WorkLeaseLost:
            if not session.closed:
                session.closed = True
                with _INTERACTIVE_SESSIONS_LOCK:
                    _INTERACTIVE_SESSIONS.pop(session.session_id, None)
                _close_interactive_resources(session)
            raise HTTPException(
                status_code=409,
                detail="Device-contact ownership was lost. The interrupted record requires review.",
            )


@router.post("/interactive/{session_id}/cancel")
def cancel_interactive_session(session_id: str, request: Request) -> dict:
    with _INTERACTIVE_SESSIONS_LOCK:
        session = _INTERACTIVE_SESSIONS.get(session_id)
    if session is None:
        return {"status": "closed", "message": "The SSH prompt is already closed."}
    actor = _device_profile_actor(request)
    if actor != session.session_owner:
        raise HTTPException(status_code=403, detail="Only the analyst who started this session can cancel it")
    request_device_contact_cancellation(
        DB_PATH,
        session.fence.claim.run_id,
        requested_by=actor,
        reason="The operator cancelled the interactive device collection.",
    )
    session.fence.request_stop()
    with session.action_lock:
        if session.closed:
            return {"status": "closed", "message": "The SSH prompt is already closed."}
        result = _finish_interactive_session(
            session,
            status="cancelled",
            stderr="The operator cancelled the SSH prompt.",
            failure_class="operator_cancelled",
        )
    return {"status": result["status"], "run_id": result["run_id"], "message": "The SSH session was closed."}


@router.post("/contact-runs/{run_id}/cancel")
def cancel_device_contact_run(run_id: str, request: Request) -> dict:
    """Save a stop request even when another application process owns contact."""
    actor = _device_profile_actor(request)
    try:
        request_device_contact_cancellation(
            DB_PATH,
            run_id,
            requested_by=actor,
            reason="The operator requested that this device collection stop.",
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Device collection contact record not found") from exc
    except DeviceContactConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    with _INTERACTIVE_SESSIONS_LOCK:
        session = next(
            (value for value in _INTERACTIVE_SESSIONS.values()
             if value.fence.claim.run_id == run_id),
            None,
        )
    if session is not None:
        session.fence.request_stop()
        with session.action_lock:
            if not session.closed:
                _finish_interactive_session(
                    session,
                    status="cancelled",
                    stderr="The operator cancelled the device collection.",
                    failure_class="operator_cancelled",
                )
    return {
        "status": "cancelling",
        "run_id": run_id,
        "message": "Cancellation is saved until the owning worker proves device contact stopped.",
    }


def _device_contact_admin(request: Request) -> str:
    if auth_enabled():
        analyst = getattr(request.state, "analyst", None)
        if analyst is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        if analyst.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Administrator role required")
        return str(analyst["username"])
    return signed_in_username(request) or "local-administrator"


def _review_stable_collection_files(
    run_dir: Path, attempt_number: int,
) -> dict[str, object]:
    """Hash retained and attempt-private files twice before a safety closure."""
    attempt_root = run_dir / ".attempts" / str(attempt_number)
    if (run_dir / ".attempts").is_symlink() or attempt_root.is_symlink():
        raise DeviceContactConflict("Attempt-private evidence path is unsafe")

    def snapshot() -> list[dict[str, object]]:
        candidates: list[tuple[str, Path]] = []
        for path in sorted(run_dir.iterdir(), key=lambda item: item.name):
            if path.name in {"manifest.json", ".attempts"}:
                continue
            if path.is_symlink() or not path.is_file():
                raise DeviceContactConflict("Retained review path is unsafe")
            candidates.append((f"retained/{path.name}", path))
        if attempt_root.exists():
            if not attempt_root.is_dir():
                raise DeviceContactConflict("Attempt-private evidence path is unsafe")
            for path in sorted(attempt_root.iterdir(), key=lambda item: item.name):
                if path.is_symlink() or not path.is_file():
                    raise DeviceContactConflict("Attempt-private evidence contains an unsafe path")
                candidates.append((f"attempt/{attempt_number}/{path.name}", path))
        if len(candidates) > 100:
            raise DeviceContactConflict("Too many partial files require administrator review")
        files: list[dict[str, object]] = []
        total_bytes = 0
        for label, path in candidates:
            before = path.stat()
            digest, size = sha256_file(path)
            after = path.stat()
            if (
                before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns
            ) != (
                after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
            ):
                raise DeviceContactConflict("A device-contact file changed during review")
            total_bytes += size
            if total_bytes > 1024 * 1024 * 1024:
                raise DeviceContactConflict("Partial device-contact evidence exceeds the review limit")
            files.append({
                "filename": label,
                "sha256": digest,
                "size_bytes": size,
                "mtime_ns": after.st_mtime_ns,
                "ctime_ns": after.st_ctime_ns,
            })
        return files

    first = snapshot()
    time.sleep(0.25)
    second = snapshot()
    if first != second:
        raise DeviceContactConflict(
            "Device-contact files changed between stability observations"
        )
    if not second:
        raise DeviceContactConflict("No retained or attempt-private files were available to review")
    return {
        "attempt_number": attempt_number,
        "files": second,
        "file_count": len(second),
        "stability_interval_ms": 250,
        "reviewed_at": utc_now(),
    }


def _review_unavailable_collection_tree(run_id: str) -> dict[str, object]:
    """Record two stable observations without following an absent or unsafe tree."""
    if not RUN_ID_RE.fullmatch(run_id):
        raise DeviceContactConflict("The device-contact run identifier is invalid")
    root = CONFIG_DIR.resolve()
    candidate = root / run_id

    def snapshot() -> dict[str, object]:
        try:
            stat = candidate.lstat()
        except FileNotFoundError:
            return {"state": "absent"}
        except OSError as exc:
            return {"state": "unreadable", "error": type(exc).__name__}
        state = "unsafe" if candidate.is_symlink() or not candidate.is_dir() else "available"
        if state == "available":
            try:
                if candidate.resolve() != candidate:
                    state = "unsafe"
            except OSError:
                state = "unreadable"
        return {
            "state": state,
            "mode": stat.st_mode,
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "ctime_ns": stat.st_ctime_ns,
        }

    first = snapshot()
    time.sleep(0.25)
    second = snapshot()
    if first != second:
        raise DeviceContactConflict(
            "The unavailable device-contact evidence path changed during review"
        )
    if second.get("state") == "available":
        raise DeviceContactConflict(
            "The retained collection directory became available; review its files instead"
        )
    return {
        "evidence_tree_status": second["state"],
        "evidence_tree_observation": second,
        "files": [],
        "file_count": 0,
        "stability_interval_ms": 250,
        "reviewed_at": utc_now(),
        "adoption_status": "not_adopted",
    }


@router.post("/contact-runs/{run_id}/review-close")
def review_close_device_contact_run(
    run_id: str,
    payload: DeviceContactReviewClosure,
    request: Request,
) -> dict:
    actor = _device_contact_admin(request)
    try:
        attempt = get_device_contact_attempt_for_review(DB_PATH, run_id)
        if attempt is None:
            raise DeviceContactConflict("The interrupted attempt is unavailable")
        try:
            run_dir = device_collection_directory(run_id)
        except ValueError:
            run_dir = CONFIG_DIR.resolve() / run_id
        if run_dir.is_dir() and not run_dir.is_symlink() and run_dir.resolve() == run_dir:
            file_review = _review_stable_collection_files(
                run_dir, int(attempt["attempt_number"])
            )
        else:
            file_review = _review_unavailable_collection_tree(run_id)
        review_id = close_device_contact_after_review(
            DB_PATH,
            run_id,
            reviewed_by=actor,
            reason=payload.reason,
            former_processes_stopped=payload.former_processes_stopped,
            files_stable=payload.files_stable,
            file_review=file_review,
            disposition=payload.disposition,
        )
    except (ValueError, DeviceContactConflict) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if run_dir.is_dir() and not run_dir.is_symlink():
        manifest_path = run_dir / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest.update({
                "status": "closed_after_admin_review",
                "review_id": review_id,
                "reviewed_at": utc_now(),
                "reviewed_by": actor,
                "review_reason": payload.reason,
                "review_disposition": payload.disposition,
                "recovery_required": False,
            })
            _write_json_atomic(manifest_path, manifest)
        except (OSError, json.JSONDecodeError):
            # The durable database review remains authoritative if the presentation
            # manifest is unavailable after the review transaction commits.
            pass
    return {
        "status": "closed_after_admin_review",
        "run_id": run_id,
        "review_id": review_id,
        "message": "Interrupted device contact was closed after administrator review.",
    }


@router.post("/preflight")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def preflight(plan: DeviceConfigPlan, request: Request) -> dict:
    """Validate the key and capture every non-interactive SSH access check."""
    require_active_collection()
    plan = bind_signed_in_actor(request, plan, "operator")
    try:
        plan, profile = resolve_device_collection_profile_plan(plan)
    except ValueError as exc:
        raise _device_profile_error(exc) from exc
    try:
        plan, contact_certification = certify_device_collection_plan(plan, DB_PATH)
    except CollectionSafetySetupIncomplete as exc:
        raise HTTPException(
            status_code=409, detail=f"Mission Environment: {exc}"
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if plan.authentication_mode != "key":
        raise HTTPException(status_code=409, detail="Use the interactive SSH endpoints for password-prompt authentication")
    key = key_preflight(plan.key_path)
    result = {"key": key, "device_address": plan.device_address, "username": plan.username, "ssh_port": plan.ssh_port}
    if key["status"] in {"missing", "unreadable", "invalid"}:
        result.update({"status": "blocked", "failure_class": "local_key_problem", "message": key["message"]})
        return result
    preview_data = build_plan(plan)
    preview_data.update(_profile_preview_fields(profile, plan))
    preview_data["device_contact_certification"] = contact_certification
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    run_dir = CONFIG_DIR / preview_data["run_id"]
    run_dir.mkdir(parents=True, exist_ok=False)
    fence = acquire_device_contact_fence(
        preview_data["run_id"],
        operation_kind="ssh_preflight",
        subject_key=f"{plan.device_address}:{plan.ssh_port}",
        request={
            "device_address": plan.device_address,
            "ssh_port": plan.ssh_port,
            "username": plan.username,
            "vendor": plan.vendor,
            "device_types": list(plan.device_types),
            "authentication_mode": "key",
        },
        created_by=plan.operator,
        contact_certification=contact_certification,
        db_path=DB_PATH,
    )
    manifest = manifest_for(
        plan, preview_data, "preparing", operation="ssh_preflight",
        key_status=key["status"], contact_phase="not_started",
        work_claim=fence.claim_summary(),
        device_contact_certification=contact_certification,
    )
    fence.assert_current()
    _write_json_atomic(run_dir / "manifest.json", manifest)
    work_dir = _device_contact_staging_dir(run_dir, fence)
    args = [
        "ssh", *_ssh_endpoint_guard_args(plan),
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=accept-new", "-p", str(plan.ssh_port),
    ]
    if plan.key_path:
        args += ["-o", "IdentitiesOnly=yes", "-i", plan.key_path]
    args += [f"{plan.username}@{plan.device_address}", "true"]
    process = None
    capture_stderr = None
    exit_code = None
    try:
        publish_device_contact_starting(run_dir, manifest, fence)
        manifest["status"] = "running"
        process, capture_stderr, _ = _start_device_capture(
            manifest, plan.accountability_interface,
            work_dir,
            plan.device_address,
            plan.ssh_port,
        )
        fence.register_process(process)
        publish_device_contact_active(run_dir, manifest, fence)
        try:
            checked = _run_fenced_process(args, fence, timeout=20)
            exit_code = checked.returncode
            stderr = checked.stderr[:4000]
            if checked.returncode == 0:
                result.update({"status": "ready", "failure_class": None, "message": "Non-interactive SSH authentication succeeded with packet-capture accountability."})
            else:
                result.update({"status": "blocked", "failure_class": classify_ssh_failure(stderr, key["status"]), "message": stderr or "SSH preflight returned a non-zero result."})
        except subprocess.TimeoutExpired:
            result.update({"status": "blocked", "failure_class": "network_connection_problem", "message": "SSH preflight timed out after 20 seconds."})
        except FileNotFoundError:
            result.update({"status": "blocked", "failure_class": "remote_command_failed", "message": "SSH client is not available in the analyzer."})
        except DeviceContactConflict:
            if fence.cancellation_requested():
                result.update({"status": "cancelled", "failure_class": "operator_cancelled", "message": "The operator cancelled SSH preflight."})
            else:
                raise
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        result.update({"status": "blocked", "failure_class": "accountability_capture_problem", "message": f"Mandatory tcpdump accountability could not start: {exc}"})
    finally:
        capture_ok = _finish_device_capture(
            fence, process, capture_stderr, work_dir, manifest, result.get("failure_class")
        )
    if (
        result.get("status") != "cancelled"
        and result.get("failure_class") != "accountability_capture_problem"
        and not capture_ok
    ):
        result.update({"status": "blocked", "failure_class": "accountability_capture_problem", "message": "Mandatory tcpdump accountability failed capture integrity or shutdown checks."})
    manifest_status = (
        "completed" if result.get("status") == "ready"
        else "cancelled" if result.get("status") == "cancelled"
        else "failed"
    )
    manifest.update({
        "status": manifest_status,
        "completed_at": utc_now(),
        "exit_code": exit_code,
        "failure_class": result.get("failure_class"),
    })
    publication_id = (
        None if manifest_status == "cancelled"
        else _promote_device_contact_files(work_dir, run_dir, fence)
    )
    finalize_device_contact(run_dir, manifest, fence, publication_id)
    result["accountability_run_id"] = preview_data["run_id"]
    result["accountability_artifacts"] = artifact_records(preview_data["run_id"], run_dir)
    return result


@router.post("/execute")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def execute(plan: DeviceConfigPlan, request: Request) -> dict:
    require_active_collection()
    plan = bind_signed_in_actor(request, plan, "operator")
    try:
        plan, profile = resolve_device_collection_profile_plan(plan)
    except ValueError as exc:
        raise _device_profile_error(exc) from exc
    try:
        plan, contact_certification = certify_device_collection_plan(plan, DB_PATH)
    except CollectionSafetySetupIncomplete as exc:
        raise HTTPException(
            status_code=409, detail=f"Mission Environment: {exc}"
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if plan.authentication_mode != "key":
        raise HTTPException(status_code=409, detail="Use the interactive SSH endpoints for password-prompt authentication")
    preview_data = build_plan(plan)
    preview_data.update(_profile_preview_fields(profile, plan))
    preview_data["device_contact_certification"] = contact_certification
    key = key_preflight(plan.key_path)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    run_dir = CONFIG_DIR / preview_data["run_id"]
    run_dir.mkdir(parents=True, exist_ok=False)
    fence = acquire_device_contact_fence(
        preview_data["run_id"],
        operation_kind="configuration_pull",
        subject_key=f"{plan.device_address}:{plan.ssh_port}",
        request={
            "device_address": plan.device_address,
            "ssh_port": plan.ssh_port,
            "username": plan.username,
            "vendor": plan.vendor,
            "device_types": list(plan.device_types),
            "authentication_mode": "key",
        },
        created_by=plan.operator,
        contact_certification=contact_certification,
        db_path=DB_PATH,
    )
    manifest = manifest_for(
        plan, preview_data, "preparing", operation="configuration_pull",
        key_status=key["status"], contact_phase="not_started",
        work_claim=fence.claim_summary(),
        device_contact_certification=contact_certification,
    )
    fence.assert_current()
    _write_json_atomic(run_dir / "manifest.json", manifest)
    work_dir = _device_contact_staging_dir(run_dir, fence)
    local_output = work_dir / preview_data["local_output_name"]
    stdout = ""
    stderr = ""
    exit_code = None
    status = "failed"
    failure_class = None
    output_truncated = False
    process = None
    capture_stderr = None
    history_path = work_dir / "command-history.txt"
    history_status = "not_collected"
    history_truncated = False
    if key["status"] in {"missing", "unreadable", "invalid"}:
        stderr = key["message"]
        failure_class = "local_key_problem"
        (work_dir / "stdout.txt").write_text("")
        (work_dir / "stderr.txt").write_text(stderr)
        manifest.update({"status": status, "completed_at": utc_now(), "exit_code": exit_code, "failure_class": failure_class})
        publication_id = _promote_device_contact_files(work_dir, run_dir, fence)
        finalize_device_contact(run_dir, manifest, fence, publication_id)
        return {**manifest, "stdout": stdout, "stderr": stderr, "scp_command": preview_data["scp_command"], "artifacts": artifact_records(preview_data["run_id"], run_dir)}
    try:
        publish_device_contact_starting(run_dir, manifest, fence)
        manifest["status"] = "running"
        process, capture_stderr, _ = _start_device_capture(
            manifest, plan.accountability_interface,
            work_dir,
            plan.device_address,
            plan.ssh_port,
        )
        fence.register_process(process)
        publish_device_contact_active(run_dir, manifest, fence)
        try:
            if plan.vendor == "cisco":
                stderr, exit_code, failed_commands, collection_error, output_truncated = _run_cisco_command_sequence_to_file(
                    preview_data["ssh_args"][:-1], preview_data["commands"], local_output,
                    fence,
                )
                status = "failed" if collection_error else "completed"
                failure_class = "empty_collection_output" if collection_error else None
                if failed_commands:
                    stderr = (stderr + "\n" if stderr else "") + (
                        "Some Cisco commands returned no usable evidence: "
                        + ", ".join(failed_commands)
                    )
                if collection_error:
                    stderr = (stderr + "\n" if stderr else "") + collection_error
                history_value = _extract_command_section(
                    local_output, preview_data["history_command"]
                )
                if history_value:
                    history_path.write_text(history_value.rstrip() + "\n")
                    history_status = "captured"
                else:
                    history_path.write_text(
                        "[NCT] Command history unavailable: the device returned no history section.\n"
                    )
            else:
                history_status, history_error, history_truncated = _capture_history_to_file(
                    preview_data["history_ssh_args"],
                    preview_data["history_input"],
                    history_path,
                    fence,
                )
                if history_error:
                    stderr = f"Command history: {history_error}"
                completed, output_truncated = _stream_command_to_file(
                    preview_data["ssh_args"],
                    input_text=preview_data["remote_input"],
                    output_path=local_output,
                    timeout=120,
                    fence=fence,
                )
                collection_stderr = completed.stderr[:50_000]
                stderr = (stderr + "\n" if stderr and collection_stderr else stderr) + collection_stderr
                exit_code = completed.returncode
                status = "completed" if completed.returncode == 0 else "failed"
                failure_class = None if completed.returncode == 0 else classify_ssh_failure(stderr, key["status"])
                if status == "completed" and not _file_has_useful_device_output(local_output):
                    status = "failed"
                    failure_class = "empty_collection_output"
                    stderr = (stderr + "\n" if stderr else "") + "The device returned no usable collection output."
        except subprocess.TimeoutExpired as exc:
            stderr = (exc.stderr or "Command timed out") if isinstance(exc.stderr, str) else "Command timed out"
            stderr = stderr[:50_000]
            status = "timed_out"
            failure_class = "network_connection_problem"
        except RuntimeError as exc:
            stderr = str(exc)
            status = "failed"
            failure_class = "empty_collection_output"
        except FileNotFoundError:
            stderr = "SSH client is not available in the analyzer."
            status = "failed"
            failure_class = "remote_command_failed"
        except DeviceContactConflict:
            if fence.cancellation_requested():
                stderr = "The operator cancelled the device collection."
                status = "cancelled"
                failure_class = "operator_cancelled"
            else:
                raise
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        stderr = f"Mandatory tcpdump accountability could not start: {exc}"
        status = "failed"
        failure_class = "accountability_capture_problem"
    finally:
        capture_ok = _finish_device_capture(
            fence, process, capture_stderr, work_dir, manifest, failure_class
        )
    if (
        status != "cancelled"
        and failure_class != "accountability_capture_problem"
        and not capture_ok
    ):
        status = "failed"
        failure_class = "accountability_capture_problem"
        stderr = (stderr + "\n" if stderr else "") + "Mandatory tcpdump accountability failed capture integrity or shutdown checks."
    stdout = _read_text_prefix(local_output, MAX_RESPONSE_OUTPUT_CHARS)
    (work_dir / "stdout.txt").write_text(stdout)
    (work_dir / "stderr.txt").write_text(stderr)
    manifest.update({
        "status": status,
        "completed_at": utc_now(),
        "exit_code": exit_code,
        "failure_class": failure_class,
        "output_truncated": output_truncated,
        "output_complete": status == "completed" and not output_truncated,
        "retained_output_bytes": local_output.stat().st_size if local_output.is_file() else 0,
        "output_limit_bytes": MAX_RETAINED_COLLECTION_BYTES,
        "local_output_name": preview_data["local_output_name"],
        "command_history_status": history_status,
        "command_history_truncated": history_truncated,
        "command_history_artifact": "command-history.txt",
    })
    if status == "completed":
        manifest["command_receipt_schema_version"] = 1
        manifest["command_execution_receipts"] = command_execution_receipts(
            manifest, preview_data.get("commands") or []
        )
    publication_id = (
        None if status == "cancelled"
        else _promote_device_contact_files(work_dir, run_dir, fence)
    )
    finalize_device_contact(run_dir, manifest, fence, publication_id)
    return {
        **manifest,
        "stdout": stdout[:MAX_RESPONSE_OUTPUT_CHARS],
        "stderr": stderr,
        "scp_command": preview_data["scp_command"],
        "artifacts": artifact_records(preview_data["run_id"], run_dir),
    }


@router.post("/upload")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
async def upload_result(
    request: Request,
    operator: str = Form(...),
    reason: str = Form(""),
    originating_host: str = Form(...),
    vendor: str = Form(""),
    device_type: str = Form(...),
    device_address: str = Form(...),
    device_name: str = Form(""),
    preferred_scope_id: str = Form(""),
    result_file: UploadFile = File(...),
    evidence_type: Literal["configuration", "pfsense_state", "firewall_runtime"] = Form("configuration"),
) -> dict:
    """Import an existing router, firewall, or switch result without contacting a device."""
    values = {
        "operator": signed_in_username(request) or operator.strip(),
        "reason": reason.strip(),
        "originating_host": originating_host.strip(),
        "device_address": device_address.strip(),
    }
    required_values = (
        values["operator"],
        values["originating_host"],
        values["device_address"],
    )
    if any(not value for value in required_values):
        raise HTTPException(status_code=422, detail="Operator, originating host, and device address are required")
    if len(values["operator"]) > 100 or len(values["reason"]) > 500 or len(values["originating_host"]) > 255:
        raise HTTPException(status_code=422, detail="One or more upload fields exceed the allowed length")
    clean_device_name = device_name.strip()
    if len(clean_device_name) > 100:
        raise HTTPException(status_code=422, detail="Device name is limited to 100 characters")
    clean_preferred_scope_id = preferred_scope_id.strip()
    if clean_preferred_scope_id and (
        len(clean_preferred_scope_id) > 200
        or not re.fullmatch(r"[A-Za-z0-9._:-]+", clean_preferred_scope_id)
    ):
        raise HTTPException(status_code=422, detail="Choose a valid Network Scope")
    preferred_scope_label = None
    if clean_preferred_scope_id:
        scope = get_network_scope(DB_PATH, clean_preferred_scope_id)
        if scope is None or not scope["active"]:
            raise HTTPException(
                status_code=422,
                detail="The suggested Network Scope does not exist or is archived",
            )
        preferred_scope_label = scope["label"]
    if evidence_type == "firewall_runtime":
        prefix = await result_file.read(MAX_PFSENSE_STATE_BYTES + 1)
        if len(prefix) > MAX_PFSENSE_STATE_BYTES:
            await result_file.close()
            raise HTTPException(status_code=413, detail="Firewall runtime files are limited to 2 MB")
        content = prefix.decode("utf-8", errors="replace")
        detected = detect_native_firewall_vendor(content)
        if detected is None:
            await result_file.close()
            if STRUCTURED_TRANSLATION_CONTRACT in content:
                raise HTTPException(status_code=422, detail="Needs review. Paste the common runtime export link from an original verified firewall collection.")
            raise HTTPException(status_code=422, detail="Needs review. This file does not match a supported native firewall runtime format.")
        vendor = detected
        await result_file.seek(0)
    if (
        vendor not in VENDORS
        or device_type not in DEVICE_TYPES
        or device_type not in TEMPLATES.get(vendor, {})
    ):
        raise HTTPException(status_code=422, detail="Choose a supported vendor and device type")
    if not HOST_RE.fullmatch(values["device_address"]):
        raise HTTPException(status_code=422, detail="Use a hostname or IP address without shell characters")
    state_upload = evidence_type in {"pfsense_state", "firewall_runtime"}
    if state_upload and (vendor, device_type) != ("pfsense", "firewall"):
        raise HTTPException(status_code=422, detail="Choose pfSense firewall for a state file")
    upload_limit = MAX_PFSENSE_STATE_BYTES if state_upload else MAX_UPLOAD_BYTES

    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex
    run_dir = CONFIG_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    original_name = (result_file.filename or "configuration-result.txt").strip()
    stored_name = f"uploaded-{safe_name(original_name, 'configuration-result.txt')}"
    stored_path = run_dir / stored_name
    uploaded_size = 0
    try:
        with stored_path.open("wb") as retained:
            while chunk := await result_file.read(COLLECTION_COPY_CHUNK_BYTES):
                uploaded_size += len(chunk)
                if uploaded_size > upload_limit:
                    raise HTTPException(
                        status_code=413,
                        detail="pfSense state files are limited to 2 MB" if state_upload else "Result files are limited to 100 MB",
                    )
                retained.write(chunk)
    except Exception:
        stored_path.unlink(missing_ok=True)
        run_dir.rmdir()
        raise
    finally:
        await result_file.close()
    if uploaded_size == 0:
        stored_path.unlink(missing_ok=True)
        run_dir.rmdir()
        raise HTTPException(status_code=422, detail="Choose a non-empty result file")
    try:
        begin_manual_upload_authority(
            DB_PATH, run_id, marked_by=values["operator"],
        )
        completed_at = utc_now()
        artifact = register_artifact_file(
            db_path=DB_PATH,
            source_path=stored_path,
            source_kind="device_config_upload",
            source_ref=run_id,
            original_filename=original_name[:255],
            media_type=result_file.content_type or "application/octet-stream",
            actor=values["operator"],
            metadata={
                "relative_path": str(stored_path.relative_to(DB_PATH.parent)),
                "vendor": vendor,
                "device_type": device_type,
                "device_address": values["device_address"],
                "device_name": clean_device_name or None,
            },
            observed_at=completed_at,
        )
        artifact_storage_mode = link_artifact(artifact, stored_path)
        manifest = {
            "application_version": APP_VERSION,
            "build_id": BUILD_ID,
            "build_commit": BUILD_COMMIT,
            "run_id": run_id,
            "created_at": completed_at,
            "completed_at": completed_at,
            "operator": values["operator"],
            "reason": values["reason"],
            "originating_host": values["originating_host"],
            "vendor": vendor,
            "device_type": device_type,
            "device_address": values["device_address"],
            "device_name": clean_device_name or None,
            "preferred_scope_id": clean_preferred_scope_id or None,
            "preferred_scope_label": preferred_scope_label,
            "preferred_scope_available": bool(clean_preferred_scope_id),
            "operation": PFSENSE_STATE_UPLOAD if state_upload else "manual_upload",
            "status": "retained" if state_upload else "uploaded",
            "capture_required": False,
            "network_contacted": False,
            "source_filename": original_name[:255],
            "retained_filename": stored_name,
            "source_content_type": result_file.content_type or "application/octet-stream",
            "uploaded_size": uploaded_size,
            "artifact_sha256": artifact["sha256"],
            "artifact_observation_id": artifact["observation_id"],
            "artifact_duplicate": artifact["duplicate"],
            "artifact_storage_mode": artifact_storage_mode,
            "output_complete": True,
            "retained_output_bytes": uploaded_size,
            "output_limit_bytes": upload_limit,
            "commands": [],
            AUTHORITY_MARKER: authority_manifest_marker(),
        }
        _write_json_atomic(run_dir / "manifest.json", manifest)
        activate_manual_upload_authority(
            DB_PATH,
            run_id,
            observation_id=artifact["observation_id"],
            artifact_sha256=artifact["sha256"],
            retained_filename=stored_name,
            manifest=manifest,
        )
        from app.derived_jobs import start_derived_job_worker

        if not state_upload:
            try:
                start_derived_job_worker(DB_PATH, DB_PATH.parent)
            except Exception:
                # Activation and the admission intent already committed atomically.
                # Keep the upload and let normal worker recovery resume the intent.
                pass
        return {**manifest, "artifacts": artifact_records(run_id, run_dir)}
    except DeviceCollectionIntegrityError as exc:
        _abandon_manual_upload(DB_PATH, run_id, run_dir)
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except Exception:
        _abandon_manual_upload(DB_PATH, run_id, run_dir)
        raise


@router.get("")
def history(limit: int = Query(default=25, ge=1, le=100), offset: int = 0) -> list[dict]:
    if offset < 0:
        raise HTTPException(status_code=422, detail="History offset must not be negative")
    if not CONFIG_DIR.exists():
        return []
    try:
        with connect_database(DB_PATH, read_only=True) as retirement_db:
            retired_collection_ids = retired_encounter_ids(
                retirement_db,
                source_family=DEVICE_COLLECTION,
            )
    except EvidenceRetirementError as exc:
        raise HTTPException(
            status_code=503,
            detail="Device evidence authority is unavailable.",
        ) from exc
    records: list[dict] = []
    skipped = 0
    for path in sorted(CONFIG_DIR.glob("*/manifest.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            value = json.loads(path.read_text())
            if value.get("operation") in {"ssh_preflight", "mass_result"}:
                continue
            if str(value.get("run_id") or "") in retired_collection_ids:
                continue
            authority = get_device_collection_authority(DB_PATH, str(value.get("run_id") or ""))
            if authority is not None and authority["state"] == "deleted":
                continue
            if authority is not None and authority["state"] == "preparing":
                value["status"] = "incomplete"
                value["summary_verification_status"] = "preparing"
                value["summary_verification_detail"] = (
                    "The database authority is still preparing. Retry local verification; "
                    "NCT will not trust a manifest-only Verified label."
                )
            else:
                try:
                    require_available_collection(
                        DB_PATH, str(value.get("run_id") or ""), manifest=value
                    )
                except DeviceCollectionDeleted:
                    continue
                except (DeviceCollectionIncomplete, DeviceCollectionIntegrityError):
                    value["status"] = "integrity_conflict"
            if skipped < offset:
                skipped += 1
                continue
            value.pop("key_path", None)
            record = {
                key: value.get(key)
                for key in (
                    "run_id", "created_at", "completed_at", "status", "operation",
                    "vendor", "device_type", "device_types", "device_role_label",
                    "device_address", "device_name", "username", "ssh_port",
                    "authentication_mode", "accountability_interface", "operator",
                    "originating_host", "reason", "exit_code", "failure_class",
                    "source_filename", "additional_commands", "remote_temp_created",
                    "preferred_scope_id", "profile_preferred_scope_id",
                    "preferred_scope_label", "preferred_scope_available", "collection_profile_id",
                    "collection_profile_version", "collection_profile",
                    "remote_cleanup_status", "command_history_status",
                    "summary_verification_status", "summary_verification_detail",
                    "recovery_required", "interruption_reason",
                    "previous_runtime_status",
                )
            }
            if record["operation"] == PFSENSE_STATE_UPLOAD and record["status"] == "retained":
                record["summary_processing_detail"] = "Original pfSense state file retained for Map comparison."
                records.append(record)
                if len(records) >= limit:
                    break
                continue
            contact_work = (
                get_device_contact_run(DB_PATH, record["run_id"])
                if value.get("operation") in {
                    "ssh_preflight", "configuration_pull",
                    "interactive_configuration_pull",
                }
                else None
            )
            if contact_work is not None:
                durable_state = str(contact_work["state"])
                if contact_work["cancellation_requested"] and durable_state not in {
                    "complete", "cancelled", "failed",
                }:
                    contact_label = "Cancelling"
                elif durable_state == "needs_attention":
                    contact_label = "Interrupted — Needs attention"
                elif value.get("status") == "waiting_for_password":
                    contact_label = "Waiting for SSH response"
                elif durable_state in {"preparing", "waiting"}:
                    contact_label = "Getting ready"
                elif durable_state in {"contact_starting", "contact_active"}:
                    contact_label = "Contact active"
                elif value.get("status") == "closed_after_admin_review":
                    contact_label = "Closed after administrator review"
                else:
                    contact_label = {
                        "complete": "Complete",
                        "cancelled": "Cancelled",
                        "failed": "Failed",
                    }.get(durable_state, "Status unavailable")
                record["contact_state"] = contact_label
                record["contact_detail"] = contact_work.get("status_reason") or (
                    "Device contact is protected by a saved cross-process ownership record."
                )
                record["contact_cancellation_requested"] = bool(
                    contact_work["cancellation_requested"]
                )
                record["contact_review_required"] = durable_state == "needs_attention"
            else:
                record["contact_state"] = None
                record["contact_detail"] = None
                record["contact_cancellation_requested"] = False
                record["contact_review_required"] = bool(record.get("recovery_required"))
            from app.derived_jobs import device_summary_job_for_run
            from app.pipeline_intake import (
                COLLECTED_DEVICE_INTENT,
                MANUAL_DEVICE_INTENT,
                get_admission_intent,
            )

            intent_kind = (
                MANUAL_DEVICE_INTENT
                if value.get("operation") == "manual_upload"
                else COLLECTED_DEVICE_INTENT
            )
            intent = get_admission_intent(
                DB_PATH, intent_kind=intent_kind, source_id=record["run_id"],
            )
            job = device_summary_job_for_run(DB_PATH, record["run_id"])
            if value.get("status") in {"incomplete", "integrity_conflict"}:
                processing_state = "incomplete"
                processing_detail = value.get("summary_verification_detail") or (
                    "Local evidence verification is incomplete."
                )
            elif intent is None:
                processing_state = "historical"
                processing_detail = (
                    "This earlier record keeps its established on-demand analysis behavior."
                )
            elif intent["state"] == "blocked":
                processing_state = "blocked"
                processing_detail = intent.get("last_error") or "Processing is blocked."
            elif intent["state"] == "pending":
                processing_state = intent.get("activity_state") or "waiting"
                processing_detail = intent.get("last_error") or (
                    "Waiting for the local processing worker."
                )
            elif job and job.get("latest_attempt"):
                processing_state = job["latest_attempt"]["state"]
                processing_detail = job["latest_attempt"].get("error") or {
                    "queued": "Reusable analysis is queued.",
                    "running": "Reusable analysis is running locally.",
                    "completed": "Reusable analysis is complete.",
                    "failed": "Reusable analysis failed and can be retried locally.",
                    "interrupted": "Processing was interrupted and can be retried locally.",
                }.get(processing_state, "Reusable analysis status is available.")
            else:
                processing_state = "waiting"
                processing_detail = "The durable processing job is being prepared."
            record["summary_processing_state"] = processing_state
            record["summary_processing_detail"] = processing_detail
            record["summary_job_id"] = job.get("job_id") if job else None
            record["summary_evidence_quality"] = _completed_summary_evidence_quality(job)
            from app.device_observations import get_device_observation_status

            observation_status = get_device_observation_status(DB_PATH, record["run_id"])
            record["device_observation_state"] = observation_status["state"]
            record["device_scope_assignment"] = observation_status.get("assignment")
            record["device_observation_assessment"] = observation_status.get("assessment")
            record["device_observation_job_id"] = observation_status.get("job_id")
            record["device_observation_error"] = observation_status.get("error")
            records.append(record)
        except (OSError, ValueError):
            continue
        if len(records) >= limit:
            break
    return records


@router.get("/network-candidates")
def network_candidates() -> dict:
    """List config-derived subnets that still need explicit operator review."""
    from app.network_map import configuration_network_candidates

    return {"candidates": configuration_network_candidates()}


@router.get("/{run_id}/summary")
def collection_summary(run_id: str) -> dict:
    try:
        run_dir = device_collection_directory(run_id)
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        authority = require_available_collection(DB_PATH, run_id, manifest=manifest)
        if authority is None:
            raise DeviceCollectionIncomplete(_unavailable_summary_detail(manifest))
        from app.device_summary_result import (
            analyze_collected_device_summary,
            analyze_manual_upload_summary,
        )
        from app.pipeline_intake import (
            COLLECTED_DEVICE_INTENT,
            MANUAL_DEVICE_INTENT,
            get_admission_intent,
        )
        intent_kind = (
            MANUAL_DEVICE_INTENT
            if authority.get("selection_contract") == MANUAL_UPLOAD_SELECTION_CONTRACT
            else COLLECTED_DEVICE_INTENT
        )
        marked = get_admission_intent(
            DB_PATH, intent_kind=intent_kind, source_id=run_id,
        ) is not None
        expected_result_id = None
        if marked:
            from app.derived_jobs import device_summary_job_for_run

            job = device_summary_job_for_run(DB_PATH, run_id)
            attempt = job.get("latest_attempt") if job else None
            if (
                attempt is None
                or attempt.get("state") != "completed"
                or attempt.get("output_kind") != "derived_result"
                or not attempt.get("output_id")
            ):
                state = attempt.get("state") if attempt else "waiting"
                raise DeviceCollectionIncomplete(
                    f"Reusable device analysis is {state}; wait for completion or use "
                    "the local retry shown in Device History"
                )
            expected_result_id = attempt["output_id"]
        try:
            if authority.get("selection_contract") == MANUAL_UPLOAD_SELECTION_CONTRACT:
                verified = analyze_manual_upload_summary(
                    DB_PATH, run_id, run_dir, allow_create=not marked,
                )
            elif authority.get("selection_contract") == COLLECTED_DEVICE_SELECTION_CONTRACT:
                verified = analyze_collected_device_summary(
                    DB_PATH, run_id, run_dir, allow_create=not marked,
                )
            else:
                raise DeviceCollectionIntegrityError(
                    "Verified device collection uses an unsupported analysis contract"
                )
            if expected_result_id and verified.get("result_id") != expected_result_id:
                raise DeviceCollectionIntegrityError(
                    "The completed device processing job points to a different result"
                )
        except (DeviceCollectionDeleted, DeviceCollectionIncomplete, DeviceCollectionIntegrityError):
            raise
        except (KeyError, ValueError, RuntimeError, OSError) as exc:
            raise DeviceCollectionIntegrityError(
                f"Verified device evidence could not be used: {exc}"
            ) from exc
        return {
            **verified["payload"],
            **verified["source_content"],
        }
    except DeviceCollectionDeleted:
        raise HTTPException(status_code=404, detail="Device collection was deleted") from None
    except DeviceCollectionIncomplete as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except DeviceCollectionIntegrityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except (ValueError, FileNotFoundError, json.JSONDecodeError, OSError):
        raise HTTPException(status_code=404, detail="Device collection was not found") from None


@router.post("/{run_id}/retry-summary-verification")
@guarded_evidence_mutation(lambda *args, **kwargs: DB_PATH)
def retry_summary_verification(run_id: str) -> dict:
    """Retry local exact-file verification without contacting the source device."""
    try:
        run_dir = device_collection_directory(run_id)
        manifest_path = run_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        authority = get_device_collection_authority(DB_PATH, run_id)
        if authority is not None and authority["state"] == "deleted":
            raise DeviceCollectionDeleted("Device collection was deleted")
        if not _verified_collection_eligible(manifest):
            raise DeviceCollectionIncomplete(
                "Only a completed, untruncated SSH collection can be verified"
            )
        verified = _finalize_device_collection(run_dir, manifest)
        if not verified:
            raise DeviceCollectionIntegrityError(
                str(manifest.get("summary_verification_detail") or "Verification did not complete")
            )
        return {
            "run_id": run_id,
            "status": "verified",
            "network_contacted": False,
            "detail": manifest["summary_verification_detail"],
        }
    except DeviceCollectionDeleted:
        raise HTTPException(status_code=404, detail="Device collection was deleted") from None
    except DeviceCollectionIncomplete as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except DeviceCollectionIntegrityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except (ValueError, FileNotFoundError, json.JSONDecodeError, OSError):
        raise HTTPException(status_code=404, detail="Device collection was not found") from None


@router.post("/{run_id}/delete-challenge")
def collection_delete_challenge(run_id: str) -> dict:
    try:
        run_dir = device_collection_directory(run_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Device collection was not found") from None
    authority = get_device_collection_authority(DB_PATH, run_id)
    retrying_cleanup = bool(
        authority is not None
        and authority["state"] == "deleted"
        and run_dir.is_dir()
    )
    from app.device_observations import collection_has_device_scope_assignment

    if collection_has_device_scope_assignment(DB_PATH, run_id):
        raise HTTPException(
            status_code=409,
            detail=(
                "This collection supports retained scoped address receipts and cannot be deleted"
            ),
        )
    if not retrying_cleanup and not (run_dir / "manifest.json").is_file():
        raise HTTPException(status_code=404, detail="Device collection was not found")
    from app.poc import issue_delete_challenge

    return issue_delete_challenge("device-collection", run_id)


@router.post("/{run_id}/delete")
def delete_collection(run_id: str, body: DeviceDeleteConfirmation) -> dict:
    try:
        return delete_device_collection(run_id, body.confirmation)
    except (ValueError, FileNotFoundError):
        raise HTTPException(status_code=404, detail="Device collection was not found") from None
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@router.get("/{run_id}/files/{filename}")
def download_artifact(run_id: str, filename: str) -> FileResponse:
    """Download one allowlisted artifact from a recorded device collection."""
    allowed_name = (
        filename in ARTIFACT_NAMES
        or bool(UPLOADED_ARTIFACT_RE.fullmatch(filename))
        or bool(COLLECTION_ARTIFACT_RE.fullmatch(filename))
    )
    if not RUN_ID_RE.fullmatch(run_id) or not allowed_name:
        raise HTTPException(status_code=404, detail="Collection artifact was not found")
    try:
        with connect_database(DB_PATH, read_only=True) as db:
            require_active_encounter(
                db, source_family=DEVICE_COLLECTION, encounter_id=run_id,
            )
    except RetiredEvidenceDependency:
        raise HTTPException(
            status_code=404, detail="Collection artifact was not found"
        ) from None
    except EvidenceRetirementError as exc:
        raise HTTPException(
            status_code=503,
            detail=(
                "Device evidence authority is unavailable; no artifact was returned."
            ),
        ) from exc
    manifest_path = CONFIG_DIR / run_id / "manifest.json"
    try:
        manifest = (
            json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest_path.is_file() else None
        )
        require_available_collection(DB_PATH, run_id, manifest=manifest)
    except DeviceCollectionDeleted:
        raise HTTPException(status_code=404, detail="Collection artifact was deleted") from None
    except (DeviceCollectionIncomplete, DeviceCollectionIntegrityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except (OSError, json.JSONDecodeError):
        raise HTTPException(status_code=422, detail="The retained collection manifest is unreadable") from None
    path = CONFIG_DIR / run_id / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Collection artifact was not found")
    if filename == "manifest.json":
        media_type = "application/json"
    elif filename == "accountability.pcap":
        media_type = "application/vnd.tcpdump.pcap"
    elif UPLOADED_ARTIFACT_RE.fullmatch(filename):
        media_type = "application/octet-stream"
    else:
        media_type = "text/plain"
    return FileResponse(path, media_type=media_type, filename=f"{run_id}-{filename}")


def _retained_collection_manifest(run_id: str) -> tuple[Path, dict]:
    """Resolve and validate one retained collection without enumerating its files."""
    try:
        run_dir = device_collection_directory(run_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Device collection was not found") from None
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.is_file():
        raise HTTPException(status_code=404, detail="Device collection was not found")
    try:
        value = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise HTTPException(status_code=422, detail="The retained collection manifest is unreadable") from None
    try:
        require_available_collection(DB_PATH, run_id, manifest=value)
    except DeviceCollectionDeleted:
        raise HTTPException(status_code=404, detail="Device collection was deleted") from None
    except (DeviceCollectionIncomplete, DeviceCollectionIntegrityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    try:
        with connect_database(DB_PATH, read_only=True) as retirement_db:
            require_active_encounter(
                retirement_db,
                source_family=DEVICE_COLLECTION,
                encounter_id=run_id,
            )
    except RetiredEvidenceDependency:
        raise HTTPException(
            status_code=404, detail="Device collection was not found"
        ) from None
    except EvidenceRetirementError as exc:
        raise HTTPException(
            status_code=503, detail="Device evidence authority is unavailable."
        ) from exc
    return run_dir, value


@router.get("/{run_id}/scope-review")
def collection_scope_review(run_id: str) -> dict:
    """Return just this encounter and its correction chain, even outside recent history."""
    from app.device_observations import device_assignment_history

    _, manifest = _retained_collection_manifest(run_id)
    if manifest.get("run_id") != run_id:
        raise HTTPException(status_code=409, detail="Collection identity changed. Refresh the Library.")
    try:
        with connect_database(DB_PATH, read_only=True) as db:
            db.execute("BEGIN")
            require_active_encounter(db, source_family=DEVICE_COLLECTION, encounter_id=run_id)
            history = device_assignment_history(db, run_id)
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=409, detail="Scope review is unavailable. Check collection history and saved analysis.",
        ) from exc
    return {
        **{key: manifest.get(key) for key in (
            "run_id", "device_name", "device_address", "source_filename", "created_at",
            "operator", "preferred_scope_id", "preferred_scope_label", "profile_preferred_scope_id",
        )},
        "assignments": history,
        "device_scope_assignment": history[0] if history else None,
    }


@router.get("/{run_id}")
def collection_detail(run_id: str) -> dict:
    """Load one full manifest and its evidence-file metadata on demand."""
    run_dir, value = _retained_collection_manifest(run_id)
    value.pop("key_path", None)
    value["artifacts"] = artifact_records(run_id, run_dir)
    return value
