from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
from threading import Event

import pytest

from app import arkime_connector, arkime_dns, arkime_transport
from app.arkime_evidence import get_arkime_import
from app.evidence_library import list_evidence
from app.evidence_retirement import RetiredEvidenceDependency, init_evidence_retirement_storage, retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, adapter_for_source
from app.hostname_imports import MAX_ARKIME_DNS_BYTES, hostname_evidence_file, list_hostname_evidence
from app.network_scopes import create_network_scope
from app.poc import init_poc_storage


SESSION = "sample@Arkime-1"
NODE = "sample-sensor"


@pytest.fixture
def selected(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    db = data / "analyzer.db"
    evidence = data / "hostname-evidence"
    password = tmp_path / "reader"
    password.write_text("fixture-only")
    monkeypatch.setenv("NCT_ARKIME_API_ENABLED", "1")
    monkeypatch.setenv("NCT_ARKIME_API_URL", "https://arkime.invalid")
    monkeypatch.setenv("NCT_ARKIME_API_USERNAME", "reader")
    monkeypatch.setenv("NCT_ARKIME_API_PASSWORD_FILE", str(password))
    monkeypatch.setenv("NCT_ARKIME_DATASET_ID", "fixture-generation-1")
    scope = create_network_scope(db, label="Fixture scope", created_by="fixture")
    init_evidence_retirement_storage(db)
    init_poc_storage(db)
    profile = arkime_connector.create_pull_profile(
        db, {"name": "Sample", "scope_id": scope["scope_id"], "operator_sensor": NODE,
             "cadence_minutes": 60, "lookback_minutes": 10, "overlap_minutes": 1,
             "collection_delay_seconds": 60, "enabled": False}, actor="fixture",
    )
    queued = arkime_connector.enqueue_pull_now(db, profile["profile_id"], actor="fixture")
    sample = {}

    def fetch(_config, params):
        first = (int(params["startTime"]) + 20) * 1000
        sample["first"] = first
        return json.dumps({"recordsFiltered": 1, "recordsTotal": 1, "data": [{
            "id": SESSION, "node": NODE, "firstPacket": first, "lastPacket": first + 500,
            "source.ip": "192.0.2.10", "source.port": 43000,
            "destination.ip": "198.51.100.1", "destination.port": 53, "ipProtocol": 17,
        }]}).encode()

    assert arkime_connector.execute_one_pull(db, fetcher=fetch)
    completed = arkime_connector.get_pull_run(db, queued["run_id"])
    assert completed["state"] == "complete", completed
    import_id = completed["import_id"]
    receipt = get_arkime_import(db, import_id)["sessions"][0]["receipt_id"]
    return db, evidence, data, import_id, receipt, scope, sample["first"]


def detail(first, **fields):
    return json.dumps({
        "id": SESSION, "node": NODE, "firstPacket": first,
        "dns": [{"answers": [
            {"class": "IN", "type": "CNAME", "name": "alias.example.test", "cname": "owner.example.test"},
            {"class": "IN", "type": "A", "name": "owner.example.test", "ip": "192.0.2.42", "ttl": 300},
        ]}], **fields,
    }, indent=2).encode()


def test_saved_detail_keeps_scope_source_links_and_exact_bytes(selected, monkeypatch):
    db, evidence, data, import_id, receipt, scope, first = selected
    calls = []
    original = detail(first)

    def fetch(config, parameters, *, session_id):
        calls.append((config.dataset_identity, parameters, session_id))
        return original

    monkeypatch.setattr(arkime_dns, "_fetch_sessions", fetch)
    assert arkime_dns.session_dns_status(*selected[:5])["state"] == "ready"
    assert not calls
    saved = arkime_dns.pull_session_dns(*selected[:5], actor="analyst")
    assert calls == [("fixture-generation-1", {}, SESSION)]
    assert saved["valid_count"] == 1
    assert f"sessions={import_id}&receipt={receipt}" in saved["parent_session_url"]
    assert get_arkime_import(db, import_id, receipt_id=receipt)["sessions"][0]["receipt_id"] == receipt
    records = list_hostname_evidence(evidence, db_path=db, arkime_scope_id=scope["scope_id"])
    assert [(item["hostname"], item["ip"], item["ttl_seconds"]) for item in records] == [
        ("owner.example.test", "192.0.2.42", 300)
    ]
    assert records[0]["parent_session_url"] == saved["parent_session_url"]
    assert list_hostname_evidence(evidence, db_path=db) == []
    raw, _name = hostname_evidence_file(evidence, saved["evidence_id"], db_path=db)
    assert raw.read_bytes() == original
    monkeypatch.setenv("NCT_ARKIME_API_ENABLED", "0")
    assert arkime_dns.pull_session_dns(*selected[:5], actor="different-user") == saved
    assert len(calls) == 1
    raw.write_bytes(b"changed")
    with pytest.raises(arkime_connector.ArkimeConnectorConflict, match="could not be verified"):
        arkime_dns.session_dns_status(*selected[:5])
    assert hostname_evidence_file(evidence, saved["evidence_id"], db_path=db) is None


@pytest.mark.parametrize("bad_fields", [
    {"id": "different"}, {"node": "different"}, {"firstPacket": 1000}, {"dns": {}}, {"dns": []},
])
def test_refuses_mismatched_or_unusable_detail(selected, monkeypatch, bad_fields):
    monkeypatch.setattr(
        arkime_dns, "_fetch_sessions", lambda *args, **kwargs: detail(selected[-1], **bad_fields),
    )
    with pytest.raises(ValueError):
        arkime_dns.pull_session_dns(*selected[:5], actor="analyst")
    assert not selected[1].exists()


def test_connector_replacement_before_and_during_contact(selected, monkeypatch):
    def fetch(*args, **kwargs):
        monkeypatch.setenv("NCT_ARKIME_DATASET_ID", "replacement")
        return detail(selected[-1])

    monkeypatch.setattr(arkime_dns, "_fetch_sessions", fetch)
    with pytest.raises(arkime_connector.ArkimeConnectorConflict, match="dataset"):
        arkime_dns.pull_session_dns(*selected[:5], actor="analyst")
    assert arkime_dns.session_dns_status(*selected[:5])["state"] == "unavailable"
    assert not selected[1].exists()


def retire_parent(db, import_id):
    retire_evidence(
        db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=import_id,
        actor="analyst", reason="fixture retirement", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT),
    )


def test_parent_retirement_blocks_publish(selected, monkeypatch):
    def fetch(*args, **kwargs):
        retire_parent(selected[0], selected[3])
        return detail(selected[-1])

    monkeypatch.setattr(arkime_dns, "_fetch_sessions", fetch)
    with pytest.raises(RetiredEvidenceDependency):
        arkime_dns.pull_session_dns(*selected[:5], actor="analyst")
    assert not selected[1].exists()


def test_retired_parent_suppresses_existing_child_in_all_reads(selected, monkeypatch):
    db, evidence, data, import_id, _receipt, scope, first = selected
    monkeypatch.setattr(arkime_dns, "_fetch_sessions", lambda *args, **kwargs: detail(first))
    saved = arkime_dns.pull_session_dns(*selected[:5], actor="analyst")
    device_root = data / "device-configs"
    assert list_evidence(db, device_root, hostname_root=evidence, kind="hostname")["total"] == 1
    retire_parent(db, import_id)
    assert list_hostname_evidence(evidence, db_path=db, arkime_scope_id=scope["scope_id"]) == []
    assert list_evidence(db, device_root, hostname_root=evidence, kind="hostname")["total"] == 0
    assert hostname_evidence_file(evidence, saved["evidence_id"], db_path=db) is None
    assert (evidence / saved["evidence_id"] / "manifest.json").exists()


def test_concurrent_pull_and_interrupted_publish(selected, monkeypatch):
    started, finish = Event(), Event()

    def fetch(*args, **kwargs):
        started.set()
        assert finish.wait(10)
        return detail(selected[-1])

    monkeypatch.setattr(arkime_dns, "_fetch_sessions", fetch)
    rename = Path.rename
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(arkime_dns.pull_session_dns, *selected[:5], actor="analyst")
        assert started.wait(10)
        try:
            with pytest.raises(arkime_connector.ArkimeConnectorConflict, match="in progress"):
                arkime_dns.pull_session_dns(*selected[:5], actor="analyst")
            monkeypatch.setattr(Path, "rename", lambda *args: (_ for _ in ()).throw(OSError("interrupted")))
        finally:
            finish.set()
        with pytest.raises(OSError, match="interrupted"):
            first.result()
    assert not list(selected[1].iterdir())
    monkeypatch.setattr(Path, "rename", rename)
    assert arkime_dns.pull_session_dns(*selected[:5], actor="analyst")["state"] == "saved"


def test_transport_uses_only_fixed_bounded_session_path(selected, monkeypatch):
    config = arkime_connector.ArkimeConnectorConfig.from_environment()
    urls = []

    class Response(io.BytesIO):
        headers = {}

    class Opener:
        def open(self, outbound, **kwargs):
            urls.append((outbound.get_method(), outbound.full_url))
            return Response(b"x" * (MAX_ARKIME_DNS_BYTES + 1))

    monkeypatch.setattr(arkime_transport.request, "build_opener", lambda *handlers: Opener())
    payload = {"base_url": config.base_url, "username": config.username,
               "password_file": str(config.password_file), "timeout_seconds": config.timeout_seconds}
    with pytest.raises(arkime_transport.ArkimeTransportError, match="1 MiB"):
        arkime_transport.fetch_sessions({**payload, "session_id": SESSION})
    assert urls == [("GET", "https://arkime.invalid/api/session/sample%40Arkime-1")]
    with pytest.raises(arkime_transport.ArkimeTransportError, match="unsupported"):
        arkime_transport.fetch_sessions({**payload, "session_id": "../sessions"})
    assert len(urls) == 1
