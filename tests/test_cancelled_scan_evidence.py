import hashlib
import json

import pytest
from fastapi import HTTPException

from app import poc
from app.artifacts import register_finalized_files
from app.database import connect_database
from app.evidence_retirement import init_evidence_retirement_storage
from app.network_scopes import create_network_scope


RUN = "b" * 32
FILES = ("targets", "discovery_targets", "no_strike", "xml", "stdout", "stderr",
         "pcap", "capture_stderr", "fping_alive", "fping_stderr", "tcp_xml",
         "tcp_stdout", "tcp_stderr", "udp_xml", "udp_stdout")


def seed(db_path, data, run_id=RUN, files=FILES, **overrides):
    poc.init_poc_storage(db_path)
    init_evidence_retirement_storage(db_path)
    stamp = "2026-10-01T12:00:00+00:00"
    scope = create_network_scope(db_path, label="Lab " + run_id[:4], created_by="admin")
    context = dict(scope_id=scope["scope_id"], scope_label=scope["label"],
                   scope_version=scope["version"], recorded_at=stamp)
    run = dict(run_id=run_id, status="cancelled", artifacts=[], created_at=stamp,
               completed_at=stamp, capture_status="pending_validation",
               coverage={"protocols": ["TCP", "UDP"]}, network_scope_context=context)
    run.update(overrides)
    saved = json.dumps(run)
    with connect_database(db_path) as db:
        db.execute("INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (run_id, stamp, run["status"], "analyst", "test", "host",
                    "eth0", "profile", saved))
        db.execute("INSERT INTO scan_run_scope_contexts VALUES (?, ?, ?, ?, ?)",
                   (run_id, *context.values()))
    directory = data / "scan-runs" / run_id
    if files:
        directory.mkdir(parents=True)
        (directory / "manifest.json").write_text(saved)
        names = [poc.ARTIFACT_FILES[key][0] for key in files]
        for name in names:
            content = b"" if name in ("no-strike.txt", "tcp-stderr.txt") else name.encode()
            (directory / name).write_bytes(content)
        register_finalized_files(db_path, directory, run, "nmap_scan", names, strict=True)
    return directory


def snapshot(db_path, data):
    with connect_database(db_path, read_only=True) as db:
        rows = [db.execute("SELECT * FROM " + name + " ORDER BY 1").fetchall()
                for name in ("scan_runs", "scan_run_scope_contexts", "artifact_observations",
                             "artifact_observation_scope_contexts", "artifact_registry")]
    return rows, {p: (hashlib.sha256(p.read_bytes()).digest(), p.stat().st_mtime_ns)
                  for folder in ("scan-runs", "artifacts")
                  for p in (data / folder).rglob("*") if p.is_file()}


def check_links(directory):
    detail = poc.scan_run_detail(RUN)
    assert detail["status"] == "cancelled" and detail["cancelled_capture_pending"]
    assert not detail["cancelled_files_unavailable"]
    assert detail["artifacts"] == poc.scan_run_artifacts(RUN)
    assert [a["name"] for a in detail["artifacts"]] == [n for n in FILES if n != "pcap"]
    for item in detail["artifacts"]:
        name = item["name"]
        assert item["download_url"] == f"/api/scan-runs/{RUN}/artifacts/{name}"
        response = poc.download_scan_artifact(RUN, name)
        assert response.body == (directory / item["filename"]).read_bytes()
        assert len(response.body) == item["size_bytes"]
        assert item["filename"] in response.headers["content-disposition"]


@pytest.fixture
def history(tmp_path, monkeypatch):
    db_path = tmp_path / "analyzer.db"
    monkeypatch.setattr(poc, "DB_PATH", db_path)
    monkeypatch.setattr(poc, "DATA_DIR", tmp_path)
    get_run = poc.get_scan_run_plan
    monkeypatch.setattr(poc, "get_scan_run_plan", lambda run_id: get_run(run_id, db_path))
    return db_path, tmp_path


def missing(key):
    with pytest.raises(HTTPException) as exc:
        poc.download_scan_artifact(RUN, key)
    assert exc.value.status_code == 404


def test_read_only_cancelled_details_and_downloads(history):
    directory = seed(*history)
    (directory / "udp-stderr.txt").write_text("unregistered")
    before = snapshot(*history)
    check_links(directory)
    for key in ("manifest", "pcap", "udp_stderr", "../targets.txt"):
        missing(key)
    assert snapshot(*history) == before
    assert poc.get_scan_run_plan(RUN)["artifacts"] == []


@pytest.mark.parametrize("problem", ["changed", "canonical", "missing", "symlink", "duplicate", "scope"])
def test_download_rechecks_each_original(history, problem, monkeypatch):
    directory = seed(*history, files=("xml", "stdout"))
    assert len(poc.scan_run_artifacts(RUN)) == 2
    path = directory / "scan.xml"
    if problem == "duplicate":
        path.unlink()
        path.write_bytes(b"second")
        register_finalized_files(history[0], directory, {"run_id": RUN},
                                 "nmap_scan", [path.name], strict=True)
    elif problem == "scope":
        get_run = poc.get_scan_run_plan
        monkeypatch.setattr(poc, "get_scan_run_plan", lambda key: dict(
            get_run(key), network_scope_context={"scope_id": "different", "scope_version": 1}))
    else:
        path.unlink()
        if problem == "changed":
            path.write_bytes(b"bad!.xml")
        elif problem == "canonical":
            path.write_bytes(b"scan.xml")
            digest = hashlib.sha256(b"scan.xml").hexdigest()
            (history[1] / "artifacts" / "sha256" / digest[:2] / digest).write_bytes(b"bad!.xml")
        elif problem == "symlink":
            target = directory / "other"
            target.write_bytes(b"scan.xml")
            path.symlink_to(target)
    missing("xml")
    detail = poc.scan_run_detail(RUN)
    assert detail["cancelled_files_unavailable"]
    assert [a["name"] for a in detail["artifacts"]] == ([] if problem == "scope" else ["stdout"])


@pytest.mark.parametrize("options", [
    {"files": ()}, {"artifact_registry": "bad"}, {"capture_shutdown_confirmed": False}, {"status": "failed"},
    {"artifact_registry": {"status": "blocked_capture_process_running"}},
    {"artifacts": [{"name": "targets"}]},
])
def test_no_fallback_for_unavailable_or_published_runs(history, options):
    seed(*history, **options)
    missing("xml")
    assert poc.scan_run_artifacts(RUN) == options.get("artifacts", [])
    assert poc.scan_run_detail(RUN)["status"] == options.get("status", "cancelled")


def test_scope_and_capture_are_per_run(history):
    seed(*history, files=("xml", "pcap", "discovery_pcap"))
    other = "a" * 32
    seed(*history, other, files=("pcap",), capture_status="captured_packets")
    assert [a["name"] for a in poc.scan_run_artifacts(RUN)] == ["xml"]
    missing("pcap")
    missing("discovery_pcap")
    assert poc.download_scan_artifact(other, "pcap").body == b"capture.pcap"


def test_retirement_after_opening_history(history):
    from app.evidence_retirement import EvidenceRetirementAdapter, retire_evidence
    from app.evidence_retirement_sources import NMAP_SCAN_RUN

    seed(*history, files=("xml",))
    assert poc.scan_run_artifacts(RUN)
    retire_evidence(history[0], source_family=NMAP_SCAN_RUN, encounter_id=RUN,
                    actor="operator", reason="withdrawn",
                    adapter=EvidenceRetirementAdapter(
                        resolve_identities=lambda db, key: {"encounter_id": key},
                        active_work_detail=lambda db, key: None))
    missing("xml")
    for endpoint in (poc.scan_run_detail, poc.scan_run_artifacts):
        with pytest.raises(HTTPException) as exc:
            endpoint(RUN)
        assert exc.value.status_code == 404


def test_limit_applies_even_on_bad_hash_and_direct_request(history, monkeypatch):
    from app import cancelled_scan_evidence

    directory = seed(*history, files=("xml", "stdout", "pcap", "discovery_pcap"),
                     discovery_accountability_capture="bad")
    monkeypatch.setattr(cancelled_scan_evidence, "MAX_REVIEW_BYTES", 10)
    assert [a["name"] for a in poc.scan_run_artifacts(RUN)] == ["xml"]
    missing("stdout")
    missing("discovery_pcap")
    (directory / "scan.xml").unlink()
    (directory / "scan.xml").write_bytes(b"bad!.xml")
    detail = poc.scan_run_detail(RUN)
    assert detail["cancelled_capture_pending"] and detail["cancelled_files_unavailable"]
    assert not detail["artifacts"]
    missing("stdout")
