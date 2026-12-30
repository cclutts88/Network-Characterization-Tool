"""Read-only verification of historical multi-phase NCT runs."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import poc
from app.artifacts import register_artifact_file
from app.comparison import coverage_warnings, representative_coverage
from app.database import connect_database
from app.main import app
from app.network_scopes import create_network_scope
from app.saved_network_scope_associations import (
    insert_artifact_observation_scope_context,
    insert_run_scope_context,
)
from app.nmap_phase_evidence import review_scan_group
from app.retained_scan_analysis import load_prepared_scan_group
from test_retained_scan_analysis import XML, make_run, prepare, queue_only


def historical(db, data, key, case, *, scope=None, completed_at=None, **group):
    run = key * 32
    udp = XML.replace(b'"tcp"', b'"udp"').replace(b'"syn"', b'"udp"')
    if case in ("timeout", "numeric"):
        flag = b"true" if case == "timeout" else b"1"
        udp = udp.replace(b"<host ", b'<host timedout="' + flag + b'" ').replace(b'"open"', b'"closed"')
    if case == "error":
        udp = udp.replace(b'exit="success"', b'exit="error"')
    files = {"TCP": XML, "UDP": udp}
    if case == "single":
        files.pop("TCP")
    source = data / ("input-" + key)
    source.mkdir(parents=True)
    paths = []
    phases = []
    for name, content in files.items():
        path = source / (name.lower() + "-scan.xml")
        status = "failed" if case == "failed" and name == "UDP" else "completed"
        phases.append(dict(protocol=name, status=status, xml_filename=path.name))
        if status == "completed":
            path.write_bytes(content)
            paths.append(path)
    poc.merge_nmap_xml(paths, source / "scan.xml")
    saved, path = make_run(db, data, run, (source / "scan.xml").read_bytes(), **group)
    if completed_at is not None:
        saved["completed_at"] = completed_at
    saved.update(execution_phases=phases, host_count=1, nmap_reported_host_count=1,
                 nmap_assumed_host_count=0, execution_note="Original note.")
    saved["coverage"].update(protocols=list(files), actual_protocols=list(files), partial_results=False)
    for original in paths:
        local = path.parent / original.name
        content = original.read_bytes()
        if original.name == "udp-scan.xml":
            if case == "missing":
                continue
            if case == "substitute":
                content = content.replace(b'"open"', b'"closed"')
            if case == "broken":
                content = b"<nmaprun>"
            if case == "wrong":
                content = XML
        local.write_bytes(content)
        artifact = register_artifact_file(
            db_path=db, source_path=local, source_kind="nmap_scan",
            source_ref=run, original_filename=local.name, actor="analyst",
            observation_key=f"nmap_scan:{run}:{local.name}",
        )
        saved["artifact_registry"]["files"].append({"filename": local.name, "sha256": artifact["sha256"]})
    if scope:
        saved["network_scope_context"] = {
            "scope_id": scope["scope_id"], "scope_label": scope["label"],
            "scope_version": scope["version"], "recorded_at": saved["created_at"],
            "sources": [],
        }
    text = json.dumps(saved)
    (path.parent / "manifest.json").write_text(text)
    with connect_database(db) as connection:
        connection.execute("UPDATE scan_runs SET manifest_json=? WHERE run_id=?", (text, run))
        if scope:
            context = saved["network_scope_context"]
            insert_run_scope_context(connection, run, context)
            for (observation,) in connection.execute(
                "SELECT observation_id FROM artifact_observations WHERE source_kind='nmap_scan' AND source_ref=?",
                (run,),
            ).fetchall():
                insert_artifact_observation_scope_context(
                    connection, observation_id=observation, run_id=run, context=context,
                )
    return saved, path


def originals(db, data):
    with connect_database(db, read_only=True) as connection:
        rows = [connection.execute("SELECT * FROM " + table).fetchall()
                for table in ("scan_runs", "artifact_observations", "artifact_registry", "derived_results")
                if connection.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone()]
        canonical = [row[0] for row in connection.execute("SELECT canonical_path FROM artifact_registry")]

    files = [p for p in (data / "scan-runs").rglob("*") if p.is_file()] + [Path(p) for p in canonical]
    return rows, {p: (hashlib.sha256(p.read_bytes()).digest(), p.stat().st_mtime_ns) for p in files}


@pytest.mark.parametrize("case", ["timeout", "numeric", "single", "clean", "missing", "broken",
                                  "substitute", "wrong", "error", "failed"])
def test_old_phase_proof(tmp_path, case, monkeypatch):
    db, data = tmp_path / "nct.db", tmp_path / "data"
    saved, path = historical(db, data, "a", case)
    before = copy.deepcopy(saved)
    monkeypatch.setattr(poc, "DB_PATH", db)
    monkeypatch.setattr(poc, "DATA_DIR", data)
    monkeypatch.setattr(poc, "get_scan_run_plan", lambda run: saved)
    original = originals(db, data)
    with connect_database(db, read_only=True) as connection:
        view = review_scan_group(connection, db, [saved])[0]
    assert view == poc.scan_run_detail(saved["run_id"])
    assert originals(db, data) == original and saved == before
    assert view["status"] == "completed" and view["completed_at"] == saved["completed_at"]
    coverage = view["coverage"]
    if case in ("timeout", "numeric"):
        assert b"timedout" not in path.read_bytes()
        assert coverage["host_timeouts"] == {"UDP": 1}
        assert "Original note. UDP timed out on 1 host." in view["execution_note"]
        assert coverage["protocols"] == ["TCP"]
    elif case in ("clean", "single"):
        assert not view.get("partial_results")
        assert coverage["protocols"] == saved["coverage"]["protocols"]
    elif case == "failed":
        assert coverage["failed_protocols"] == ["UDP"] and coverage["protocols"] == ["TCP"]
    else:
        assert coverage["unverified_protocols"] == ["TCP", "UDP"]
        assert not coverage["protocols"] and "timed out" not in view["execution_note"]
        assert "unverified" in coverage_warnings({}, representative_coverage([view]))[0]
    if case not in ("clean", "single"):
        assert view["partial_results"] and "Missing results are unknown" in view["execution_note"]


def test_identical_prepared_scans_recheck_only_their_own_phase_proof(tmp_path, monkeypatch):
    db, data = tmp_path / "nct.db", tmp_path / "data"
    monkeypatch.setattr("app.main.DB_PATH", db)
    monkeypatch.setattr("app.main.DATA_DIR", data)
    scopes, paths = {}, {}
    for key in ("a", "b"):
        scope = create_network_scope(db, label="Lab " + key, created_by="admin")
        saved, path = historical(db, data, key, "clean", scope=scope)
        run = saved["run_id"]
        prepare(db, run, path, "prepare-" + key)
        scopes[run] = scope["scope_id"]
        paths[run] = path
    first, second = paths
    assert paths[first].read_bytes() == paths[second].read_bytes()

    def no_parse(*args, **kwargs):
        pytest.fail("Prepared results must not rerun base analysis")

    monkeypatch.setattr("app.nmap_base_analysis._parse_nmap_xml", no_parse)

    def view(client, run):
        response = client.get(f"/api/scan-runs/{run}/analysis")
        assert response.status_code == 200, response.text[:200]
        result = response.json()
        assert result["current_network_scope"]["scope_id"] == scopes[run]
        child, = result["saved_result_provenance"]["children"]
        assert child["run_id"] == run
        return result

    with TestClient(app) as client:
        left, right = view(client, first), view(client, second)
        for run, result in ((first, left), (second, right)):
            proof = result["saved_result_provenance"]
            assert set(proof["phase_sources"]) == {run}
            phases = proof["phase_sources"][run]
            assert set(phases) == {"TCP", "UDP"}
            with connect_database(db, read_only=True) as connection:
                sources = dict(connection.execute(
                    """SELECT original_filename, observation_id FROM artifact_observations
                       JOIN artifact_observation_scope_contexts USING (observation_id)
                       WHERE run_id=? AND scope_id=? AND source_ref=?""",
                    (run, scopes[run], run),
                ))
            assert proof["children"][0]["observation_id"] == sources["scan.xml"]
            for protocol, source in phases.items():
                filename = protocol.lower() + "-scan.xml"
                assert source["original_filename"] == filename
                assert source["observation_id"] == sources[filename]
        a, b = [r["saved_result_provenance"]["children"][0] for r in (left, right)]
        assert a["result_id"] == b["result_id"]
        assert a["observation_id"] != b["observation_id"]

    # Replace only the disposable run-local file. Leave every canonical copy intact.
    local = paths[first].with_name("udp-scan.xml")
    old = local.read_bytes()
    stat = local.stat()
    changed = old.replace(b'addr="192.0.2.10"', b'addr="192.0.2.11"')
    assert old != changed and len(old) == len(changed)
    local.unlink()
    local.write_bytes(changed)
    os.utime(local, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    before = originals(db, data)
    with TestClient(app) as client:
        affected = view(client, first)
        coverage = affected["analysis"]["coverage"]
        assert coverage["protocols"] == []
        assert coverage["unverified_protocols"] == ["TCP", "UDP"]
        assert not affected["saved_result_provenance"]["phase_sources"]
        assert affected["saved_result_provenance"]["children"] == [a]
        assert view(client, second) == right
    assert originals(db, data) == before


def test_historical_reopen_and_compare(tmp_path, monkeypatch):
    db, data = tmp_path / "nct.db", tmp_path / "data"
    monkeypatch.setattr("app.main.DB_PATH", db)
    monkeypatch.setattr("app.main.DATA_DIR", data)
    for key, case in (("1", "clean"), ("2", "timeout")):
        # The timeout follows the clean scan. Equal times cannot establish an order.
        saved, path = historical(db, data, key, case, completed_at=f"2030-01-01T00:01:0{key}+00:00")
        prepare(db, saved["run_id"], path, "prepare-" + key)
    before = originals(db, data)
    item = load_prepared_scan_group(db, data, "2" * 32)
    assert item["analysis"]["coverage"]["incomplete_protocols"] == ["UDP"]
    assert item["analysis"]["hosts"]
    assert item["provenance"]["phase_sources"]["2" * 32]["UDP"]["sha256"]
    with TestClient(app) as client:
        result = client.get("/api/scan-comparisons/compare", params={"first": "1" * 32, "second": "2" * 32})
        assert result.status_code == 200, result.text[:200]
        report = result.json()
        assert report["summary"]["ports_removed"] == 0
        assert report["summary"]["ports_not_assessed"] == 1
        assert any("UDP" in note and "timeout" in note for note in report["coverage_warnings"])
    assert originals(db, data) == before




@pytest.mark.parametrize("change", [
    {"coverage": "invalid"}, {"execution_phases": True}, {"execution_note": 4},
    {"coverage": {"actual_protocols": ["TCP", "UDP"]}, "execution_phases": []},
    {"coverage": {"protocols": [{}], "host_timeouts": ["UDP"]}},
])
def test_malformed_summary_never_authorizes_missing_results(tmp_path, change):
    db, data = tmp_path / "nct.db", tmp_path / "data"
    saved, _ = historical(db, data, "a", "missing")
    saved.update(change)
    with connect_database(db, read_only=True) as connection:
        view = review_scan_group(connection, db, [saved], data_dir=data)[0]
    assert view["partial_results"]
    assert view["coverage"]["unverified_protocols"] == ["TCP", "UDP"]
    assert not view["coverage"]["protocols"]


def test_history_checks_only_on_demand_and_rechecks_local_copy(tmp_path, monkeypatch):
    db, data = tmp_path / "nct.db", tmp_path / "data"
    from app.automated_nmap_foundation import init_automated_nmap_foundation_storage
    saved, path = historical(db, data, "b", "clean")
    init_automated_nmap_foundation_storage(db)
    saved["coverage"]["unverified_protocols"] = ["UDP"]
    monkeypatch.setattr(poc, "DB_PATH", db)
    monkeypatch.setattr(poc, "DATA_DIR", data)
    monkeypatch.setattr(poc, "get_scan_run_plan", lambda run: saved)
    with monkeypatch.context() as patch:
        patch.setattr("app.nmap_phase_evidence.verified_xml_bytes", lambda *a: pytest.fail("catalog read XML"))
        row = poc._enrich_scan_history_runs([saved])[0]
        assert row["phase_review_needed"] and "execution_phases" not in row
    assert "unverified_protocols" not in poc.scan_run_detail(saved["run_id"])["coverage"]
    (path.parent / "udp-scan.xml").write_bytes(b"mismatch")
    view = poc.scan_run_detail(saved["run_id"])
    assert view["coverage"]["unverified_protocols"] == ["TCP", "UDP"]
    assert not view["coverage"]["phase_sources"]


def test_historical_guide_explains_the_on_demand_check():
    from app import how_nct_works_ui
    text = how_nct_works_ui.how_nct_works_page().body.decode()
    assert "Completed · coverage unchecked" in text
    assert "Analyze and Compare check them again" in text



def test_reject_mismatched_scan_before_reading_any_xml(tmp_path, monkeypatch):
    db, data = tmp_path / "nct.db", tmp_path / "data"
    saved, _ = historical(db, data, "a", "clean")
    wrong = dict(saved, run_id="b" * 32)
    with connect_database(db) as connection:
        connection.execute("UPDATE scan_runs SET manifest_json=?", (json.dumps(wrong),))
    monkeypatch.setattr(poc, "with_host_count", lambda *a: pytest.fail("unrelated aggregate read"))
    monkeypatch.setattr("app.nmap_phase_evidence.verified_xml_bytes", lambda *a: pytest.fail("wrong run"))
    assert poc.get_scan_run_plan(saved["run_id"], db) is None
    monkeypatch.setattr(poc, "get_scan_run_plan", lambda run: wrong)
    with pytest.raises(poc.HTTPException) as caught:
        poc.scan_run_detail(saved["run_id"])
    assert caught.value.status_code == 404


@pytest.mark.parametrize("missing", ["phase_list", "registry", "both"])
def test_incomplete_metadata_cannot_leave_cached_udp_assessed(tmp_path, missing):
    db, data = tmp_path / "nct.db", tmp_path / "data"
    saved, path = historical(db, data, "c", "timeout")
    if missing != "registry":
        saved.pop("execution_phases")
    else:
        saved["execution_phases"] = saved["execution_phases"][:1]
    if missing != "phase_list":
        saved["artifact_registry"]["files"] = saved["artifact_registry"]["files"][:1]
    saved["coverage"] = {"protocols": ["TCP"]}
    with connect_database(db) as connection:
        connection.execute("UPDATE scan_runs SET manifest_json=?", (json.dumps(saved),))
    prepare(db, saved["run_id"], path, "missing-phases")
    item = load_prepared_scan_group(db, data, saved["run_id"])
    assert item["analysis"]["coverage"]["protocols"] == []
    assert item["analysis"]["coverage"]["unverified_protocols"] == ["TCP", "UDP"]
