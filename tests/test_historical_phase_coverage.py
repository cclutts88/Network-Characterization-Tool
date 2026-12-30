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
    if case == "other_host":
        udp = udp.replace(b'192.0.2.10', b'192.0.2.11')
    if case == "down":
        udp = udp.replace(b'state="up"', b'state="down"').replace(b'"open"', b'"closed"')
    if case == "wrong_count":
        udp = udp.replace(b'numservices="2"', b'numservices="1"')
    if case == "wrong_prefix":
        udp = udp.replace(b'services="443-444"', b'services="T:443-444"')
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


@pytest.mark.parametrize("case", ["timeout", "missing", "failed", "clean", "other_host", "down", "wrong_count", "wrong_prefix", "orphan_merge"])
def test_reach_requires_verified_phase_for_absence(tmp_path, monkeypatch, case):
    from app import main, network_map
    from test_network_evidence_cache import _init_descriptor_database

    db = tmp_path / "analyzer.db"
    _init_descriptor_database(db)
    for module in (main, network_map, poc):
        monkeypatch.setattr(module, "DB_PATH", db)
        monkeypatch.setattr(module, "DATA_DIR", tmp_path)
    for module in (main, network_map):
        monkeypatch.setattr(module, "CONFIG_DIR", tmp_path / "device-configs")
    monkeypatch.setattr(main, "run_directory", lambda run: tmp_path / "scan-runs" / run)
    monkeypatch.setattr(main, "_latest_device_reachability_evidence", lambda: [])
    # Port 443 has direct evidence. The scan list alone mentions port 444.
    monkeypatch.setattr(f"{__name__}.XML", XML.replace(
        b'numservices="1" services="443"', b'numservices="2" services="443-444"'))
    if case == "orphan_merge":
        phase = tmp_path / "tcp.xml"
        phase.write_bytes(XML.replace(b"<host ", b'<host timedout="true" '))
        poc.merge_nmap_xml([phase], tmp_path / "aggregate.xml")
        _, path = make_run(db, tmp_path, "a" * 32, (tmp_path / "aggregate.xml").read_bytes())
    else:
        _, path = historical(db, tmp_path, "a", case)
    before = originals(db, tmp_path)
    client = TestClient(app, base_url="https://testserver")

    def assess(protocol, port):
        response = client.post("/api/reachability/evaluate", json={
            "source": "Internet", "destination": "192.0.2.10", "protocol": protocol, "port": port,
        })
        assert response.status_code == 200
        result = response.json()
        if result["service_observation"] == "not_observed":
            assert result["counts"]["coverage_proofs"] == 0 and result["outcome"] != "Not Exposed"
        return result["service_observation"]

    assert assess("tcp", 443) == "observed_exposed"
    assert assess("tcp", 444) == ("not_observed" if case in {"missing", "orphan_merge"} else "not_exposed")
    if case in {"clean", "missing", "wrong_count", "wrong_prefix"}:
        assert assess("udp", 443) == "observed_exposed"
    else:
        assert assess("udp", 443) == "not_observed"
    assert assess("udp", 444) == ("not_exposed" if case == "clean" else "not_observed")
    # First use may prepare derived results. Only the three original storage
    # tables and files must already be identical on that first read.
    rows, files = originals(db, tmp_path)
    assert rows[:3] == before[0][:3] and files == before[1]

    if case == "clean":
        # Replace a disposable run-local copy while keeping size and timestamp.
        phase = path.with_name("udp-scan.xml")
        saved = phase.stat()
        replacement = phase.with_suffix(".other")
        replacement.write_bytes(phase.read_bytes().replace(b"nginx", b"other"))
        os.utime(replacement, ns=(saved.st_atime_ns, saved.st_mtime_ns))
        replacement.replace(phase)
        changed = originals(db, tmp_path)
        assert changed != before
        assert assess("udp", 444) == "not_observed"
        assert any("unverified" in warning for warning in main._latest_network_evidence()["warnings"])
        assert originals(db, tmp_path) == changed


@pytest.mark.parametrize("old,new", [
    (b"<host ", b'<host timedout="true" '),
    (b"<host ", b'<host timedout="1" '),
    (b'exit="success"', b'exit="error"'),
    (b'<finished time="110" exit="success"/>', b''),
    (b'numservices="2"', b'numservices="1"'),
    (b'<host ', b'<scaninfo type="syn" protocol="tcp" numservices="1" services="443"/><host '),
])
def test_reach_cannot_prove_absence_from_incomplete_native_xml(old, new):
    from app.main import parse_xml
    from app.hunting import build_hunting_analysis
    from app.reachability import _service_observation, parse_endpoint

    xml = XML.replace(b'numservices="1" services="443"', b'numservices="2" services="443-444"')
    target = parse_endpoint("192.0.2.10")
    valid = build_hunting_analysis(parse_xml(xml))
    assert _service_observation(target, "tcp", 444, valid)["state"] == "not_exposed"
    partial = build_hunting_analysis(parse_xml(xml.replace(old, new)))
    assert _service_observation(target, "tcp", 443, partial)["state"] == "observed_exposed"
    assert _service_observation(target, "tcp", 444, partial)["state"] == "not_observed"


@pytest.mark.parametrize("state", [b"filtered", b"closed"])
@pytest.mark.parametrize("limit", ["timeout", "host_gap", "other_protocol"])
def test_compare_requires_host_coverage_for_a_negative_state(state, limit):
    from app.comparison import compare_analyses
    from app.main import parse_xml

    observed = parse_xml(XML)
    raw = XML.replace(b'"open"', b'"' + state + b'"')
    if limit == "timeout":
        raw = raw.replace(b"<host ", b'<host timedout="true" ')
    negative = parse_xml(raw)
    if limit != "timeout":
        negative["phase_host_gaps"] = {"192.0.2.10": ["TCP" if limit == "host_gap" else "UDP"]}
    valid = limit == "other_protocol"
    for first, second, change in ((observed, negative, "ports_removed"), (negative, observed, "ports_added")):
        result = compare_analyses(first, second)["summary"]
        assert result[change] == int(valid)
        assert result["ports_not_assessed"] == int(not valid)


def test_historical_guide_explains_the_on_demand_check():
    from app import how_nct_works_ui
    text = how_nct_works_ui.how_nct_works_page().body.decode()
    assert "Completed · coverage unchecked" in text
    assert "Analyze and Compare check them again" in text
    assert "cannot use an incomplete phase to conclude Not Exposed" in text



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
