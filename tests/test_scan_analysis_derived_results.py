import hashlib
import json
import os
from pathlib import Path

import pytest

import app.main as main
import app.nmap_base_analysis as nmap_base
from app.artifacts import register_artifact_file
from app.database import connect_database
from app.evidence_retirement import init_evidence_retirement_storage
from app.identity_overrides import set_os_override
from app.poc import init_poc_storage
from app.storage_health import backfill_storage
from scripts.generate_phase0_benchmark_corpus import generate_corpus, verify_corpus


XML_A = b'''<nmaprun scanner="nmap" version="7.95" args="nmap -n -sS 192.0.2.10" start="100">
<scaninfo type="syn" protocol="tcp" numservices="1" services="443"/>
<host starttime="101" endtime="109"><status state="up" reason="syn-ack"/>
<address addr="192.0.2.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port>
</ports></host><runstats><finished time="110" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'''

XML_B = XML_A.replace(b"443", b"444")


def configure_main(monkeypatch, db: Path, runs_root: Path) -> None:
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "run_directory", lambda run_id: runs_root / run_id)


def set_run_status(db: Path, manifest: dict, status: str) -> None:
    manifest["status"] = status
    with connect_database(db) as connection:
        connection.execute(
            "UPDATE scan_runs SET status = ?, manifest_json = ? WHERE run_id = ?",
            (status, json.dumps(manifest, sort_keys=True), manifest["run_id"]),
        )


def create_run(
    db: Path,
    runs_root: Path,
    run_id: str,
    content: bytes = XML_A,
    *,
    registered: bool = True,
    registration_marker: bool | None = None,
    partial: bool = False,
) -> tuple[dict, dict | None]:
    init_poc_storage(db)
    init_evidence_retirement_storage(db)
    run_dir = runs_root / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "scan.xml").write_bytes(content)
    manifest = {
        "run_id": run_id,
        "created_at": "2026-10-03T00:00:00+00:00",
        "status": "completed",
        "operator": "analyst",
        "partial_results": partial,
        "execution_note": "UDP phase did not complete." if partial else "",
    }
    with connect_database(db) as connection:
        connection.execute(
            "INSERT INTO scan_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id, manifest["created_at"], manifest["status"], "analyst", "test",
                "host", "eth0", "profile", json.dumps(manifest, sort_keys=True),
            ),
        )
    artifact = None
    if registered:
        artifact = register_artifact_file(
            db_path=db,
            source_path=run_dir / "scan.xml",
            source_kind="nmap_scan",
            source_ref=run_id,
            original_filename="scan.xml",
            actor="analyst",
            observation_key=f"nmap_scan:{run_id}:scan.xml",
        )
    marker = registered if registration_marker is None else registration_marker
    if marker:
        digest = artifact["sha256"] if artifact else "missing"
        manifest["artifact_registry"] = {
            "status": "complete",
            "files": [{"filename": "scan.xml", "sha256": digest}],
            "errors": [],
        }
    with connect_database(db) as connection:
        connection.execute(
            "UPDATE scan_runs SET manifest_json = ? WHERE run_id = ?",
            (json.dumps(manifest, sort_keys=True), run_id),
        )
    (run_dir / "manifest.json").write_text(json.dumps(manifest, sort_keys=True))
    return manifest, artifact


def test_new_evidence_and_retirement_isolate_scan_and_map_results(tmp_path):
    from app.evidence_retirement import RetiredEvidenceDependency, retire_evidence
    from app.evidence_retirement_sources import NMAP_SCAN_RUN, nmap_scan_run_adapter
    from app.nmap_topology_analysis import analyze_scan_run_nmap_topology

    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    first, sibling, control, update = (c * 32 for c in "abcd")
    readers = (nmap_base.analyze_scan_run_nmap_base, analyze_scan_run_nmap_topology)

    def read(run, *, reused):
        results = [reader(db, run, runs / run / "scan.xml") for reader in readers]
        assert all(item["reused"] is reused for item in results)
        return {item["result_id"] for item in results}

    def originals():
        return {path: (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).digest())
                for path in runs.rglob("*") if path.is_file()}

    def saved():
        with connect_database(db, read_only=True) as connection:
            return {row[0]: tuple(row) for row in connection.execute("SELECT * FROM derived_results")}

    create_run(db, runs, first)
    create_run(db, runs, sibling)
    create_run(db, runs, control, XML_A.replace(b"192.0.2.10", b"192.0.2.11"))
    before = originals()
    shared = read(first, reused=False)
    assert read(sibling, reused=True) == shared
    separate = read(control, reused=False)
    initial = saved()
    assert len(initial) == 4
    # A changed observation is a new encounter. Never rewrite a retained scan.
    create_run(db, runs, update, XML_B)
    assert before.items() <= originals().items()
    before = originals()
    changed = read(update, reused=False)
    assert changed.isdisjoint(shared | separate)
    assert read(first, reused=True) == shared
    assert read(control, reused=True) == separate
    after = saved()
    assert len(after) == 6 and all(after[key] == row for key, row in initial.items())

    for run in (first, sibling):
        retire_evidence(db, source_family=NMAP_SCAN_RUN, encounter_id=run,
                        actor="analyst", reason="Withdraw one scan", adapter=nmap_scan_run_adapter())
        for reader in readers:
            with pytest.raises(RetiredEvidenceDependency):
                reader(db, run, runs / run / "scan.xml")
        if run == first:
            assert read(sibling, reused=True) == shared
        assert read(control, reused=True) == separate
        assert read(update, reused=True) == changed
        assert saved() == after
        assert originals() == before


def test_registered_scan_cold_and_warm_reads_reuse_without_a_warm_write(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    first, _ = create_run(db, runs, "a" * 32)
    second, _ = create_run(db, runs, "b" * 32)
    first["network_scope_id"] = "scope_one"
    second["network_scope_id"] = "scope_two"
    configure_main(monkeypatch, db, runs)
    calls = []

    def parser(content):
        calls.append(content)
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parser)
    expected = main.parse_xml(XML_A)
    assert main._run_group_analysis([first]) == expected
    assert main._run_group_analysis([second]) == expected
    assert len(calls) == 1

    writer = connect_database(db)
    try:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute(
            "UPDATE scan_runs SET status = status WHERE run_id = ?",
            (first["run_id"],),
        )
        assert main._run_group_analysis([first]) == expected
    finally:
        writer.rollback()
        writer.close()
    assert len(calls) == 1

    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM derived_result_observation_links"
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_analysis_cache'"
        ).fetchone() is None


def test_registered_run_local_copy_must_match_even_with_same_size_and_time(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    manifest, _ = create_run(db, runs, "c" * 32)
    configure_main(monkeypatch, db, runs)
    path = runs / manifest["run_id"] / "scan.xml"
    original_time = path.stat().st_mtime_ns
    assert len(XML_A) == len(XML_B)
    path.write_bytes(XML_B)
    os.utime(path, ns=(original_time, original_time))

    with pytest.raises(ValueError, match="does not match its registered artifact"):
        main._run_group_analysis([manifest])
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 0


def test_ambiguous_or_expected_missing_scan_observation_fails_explicitly(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    ambiguous, _ = create_run(db, runs, "d" * 32)
    missing, _ = create_run(
        db, runs, "e" * 32, registered=False, registration_marker=True,
    )
    register_artifact_file(
        db_path=db,
        source_path=runs / ambiguous["run_id"] / "scan.xml",
        source_kind="nmap_scan",
        source_ref=ambiguous["run_id"],
        original_filename="scan.xml",
        actor="other",
        observation_key="second-authoritative-candidate",
    )
    configure_main(monkeypatch, db, runs)

    with pytest.raises(ValueError, match="ambiguous"):
        main._run_group_analysis([ambiguous])
    with pytest.raises(ValueError, match="registered scan.xml observation is missing"):
        main._run_group_analysis([missing])


def test_unregistered_legacy_scan_parses_each_time_and_never_creates_evidence(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    manifest, _ = create_run(db, runs, "f" * 32, registered=False)
    configure_main(monkeypatch, db, runs)
    calls = []

    def parser(content):
        calls.append(content)
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parser)
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert len(calls) == 2
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM artifact_observations").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 0

    backfill = backfill_storage(db)
    assert backfill["completed"] >= 1
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert len(calls) == 3
    with connect_database(db, read_only=True) as connection:
        assert connection.execute(
            """SELECT COUNT(*) FROM artifact_observations
               WHERE source_kind = 'nmap_scan' AND source_ref = ?
                 AND original_filename = 'scan.xml'""",
            (manifest["run_id"],),
        ).fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 1


def test_scoped_registration_survives_restart_and_prepares_once(tmp_path, monkeypatch):
    from app import derived_jobs as jobs
    from app.retained_scan_analysis import load_prepared_scan_group, RetainedScanAnalysisUnavailable
    from app.network_scopes import create_network_scope
    from app.saved_network_scope_associations import insert_run_scope_context

    db, runs = tmp_path / "nct.db", tmp_path / "scan-runs"
    run = "9" * 32
    manifest, _ = create_run(db, runs, run, registered=False)
    scope = create_network_scope(db, label="Original lab", created_by="admin")
    context = dict(scope_id=scope["scope_id"], scope_version=scope["version"],
                   scope_label=scope["label"], recorded_at=manifest["created_at"], sources=[],
                   context_source="collection_safety_setup")
    manifest["network_scope_context"] = context
    folder = runs / run
    (folder / "manifest.json").write_text(json.dumps(manifest))
    (folder / "tcp-scan.xml").write_bytes(XML_A)
    (folder / "udp-scan.xml").write_bytes(XML_A.replace(b'"tcp"', b'"udp"'))
    with connect_database(db) as connection:
        connection.execute("UPDATE scan_runs SET manifest_json=?", (json.dumps(manifest),))
        insert_run_scope_context(connection, run, context)
    monkeypatch.setattr(jobs, "start_derived_job_worker", lambda *args, **kwargs: None)
    jobs.init_derived_job_storage(db)
    with pytest.raises(RetainedScanAnalysisUnavailable) as error:
        load_prepared_scan_group(db, tmp_path, run)
    assert error.value.code == "conversion_required"
    assert "Backfill existing evidence" in jobs.scan_run_job_statuses(db, [run], tmp_path)[run]["eligibility_reason"]

    def originals():
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()}

    before = originals()
    waits = iter([None])
    with pytest.raises(StopIteration):
        backfill_storage(db, ownership_guard=lambda: next(waits))
    resumed = backfill_storage(db)
    assert resumed["completed"] == len(resumed["registered_files"]) == 2
    assert resumed["resumed_unchanged"] == 1
    assert backfill_storage(db)["resumed_unchanged"] == 3
    with connect_database(db, read_only=True) as connection:
        links = connection.execute(
            """SELECT original_filename, actor, observed_at, scope_id
               FROM artifact_observations JOIN artifact_observation_scope_contexts USING (observation_id)
               WHERE run_id=? AND source_ref=?""", (run, run)
        ).fetchall()
        assert sorted(links) == [(name, "analyst", manifest["created_at"], scope["scope_id"])
                                 for name in sorted(before) if name.endswith(".xml")]
        assert connection.execute("SELECT COUNT(*) FROM pipeline_jobs").fetchone()[0] == 0
    calls = []

    def parse(content):
        calls.append(content)
        return main.parse_xml(content)

    monkeypatch.setattr(jobs, "_parse_nmap_xml", parse)
    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parse)
    queued = jobs.enqueue_nmap_base_job(db, run, request_token="first-prepare", requested_by="analyst")
    assert jobs.run_next_derived_job(db, tmp_path)
    again = jobs.enqueue_nmap_base_job(db, run, request_token="second-prepare", requested_by="analyst")
    assert again["job_id"] == queued["job_id"] and again["latest_attempt"]["state"] == "completed"
    assert not jobs.run_next_derived_job(db, tmp_path)
    saved = load_prepared_scan_group(db, tmp_path, run)
    assert backfill_storage(db)["resumed_unchanged"] == 3
    assert load_prepared_scan_group(db, tmp_path, run) == saved
    assert calls == [XML_A] and originals() == before


@pytest.mark.parametrize("damage", [
    "run", "status", "hash", "scope", "duplicate", "missing", "malformed", "owner", "registry_size",
])
def test_backfill_rejects_conflicting_scan_authority(tmp_path, damage):
    db, runs = tmp_path / "nct.db", tmp_path / "scan-runs"
    run = "a" * 32
    manifest, _ = create_run(db, runs, run, registered=damage == "duplicate")
    with connect_database(db) as connection:
        if damage == "run":
            manifest["run_id"] = "b" * 32
        elif damage == "status":
            connection.execute("UPDATE scan_runs SET status='failed'")
        elif damage == "hash":
            manifest["artifact_registry"] = {"files": [{"filename": "scan.xml", "sha256": "0" * 64}]}
        elif damage == "scope":
            manifest["network_scope_context"] = {"scope_id": "another-scope"}
        elif damage == "missing":
            connection.execute("DELETE FROM scan_runs")
        elif damage == "owner":
            (runs / run / "manifest.json").write_text(json.dumps(dict(manifest, owner="other")))
        elif damage == "registry_size":
            register_artifact_file(db_path=db, source_path=runs / run / "scan.xml",
                                   source_kind="nmap_scan", source_ref=run,
                                   original_filename="scan.xml", actor="analyst")
            connection.execute("UPDATE artifact_registry SET size_bytes=size_bytes+1")
            connection.execute("DELETE FROM artifact_observations")
        elif damage == "malformed":
            manifest["artifact_registry"] = {"files": [None]}
        else:
            connection.execute("""INSERT INTO artifact_observations
                SELECT 'second',sha256,source_kind,source_ref,observed_at,original_filename,actor,metadata_json
                FROM artifact_observations""")
        connection.execute("UPDATE scan_runs SET manifest_json=?", (json.dumps(manifest),))
    files = {p: p.read_bytes() for p in (runs / run).iterdir()}
    result = backfill_storage(db)
    assert not result["completed"] and not result["resumed_unchanged"]
    assert result["issue_count"] and any(run in issue for issue in result["issues"])
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM artifact_backfill").fetchone()[0] == 0
        if damage == "duplicate":
            assert connection.execute("SELECT COUNT(*) FROM artifact_observations").fetchone()[0] == 2
    assert all(path.read_bytes() == content for path, content in files.items())


def test_backfill_preserves_owner_separately_from_operator(tmp_path):
    db, runs = tmp_path / "nct.db", tmp_path / "scan-runs"
    for key, operator, owner in (("a", "analyst", "owner"), ("b", "other", "analyst")):
        run = key * 32
        manifest, _ = create_run(db, runs, run, registered=False)
        manifest.update(operator=operator, owner=owner)
        text = json.dumps(manifest)
        (runs / run / "manifest.json").write_text(text)
        with connect_database(db) as connection:
            connection.execute("UPDATE scan_runs SET manifest_json=? WHERE run_id=?", (text, run))
    result = backfill_storage(db)
    assert result["completed"] == result["issue_count"] == 1
    assert "b" * 32 in result["issues"][0]
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT source_ref, actor FROM artifact_observations").fetchall() == [
            ("a" * 32, "owner")
        ]


def test_registration_rechecks_resume_and_does_not_stage_shared_content(tmp_path, monkeypatch):
    from app import storage_health, derived_jobs
    from app.retained_scan_analysis import load_prepared_scan_group, RetainedScanAnalysisUnavailable

    db, runs = tmp_path / "nct.db", tmp_path / "scan-runs"
    old, _ = create_run(db, runs, "a" * 32)
    run = "b" * 32
    create_run(db, runs, run, registered=False)

    def no_staging(*args, **kwargs):
        pytest.fail("Existing exact content must not be copied into another staging file")

    monkeypatch.setattr(storage_health.shutil, "copyfileobj", no_staging)
    first = backfill_storage(db)
    assert first["completed"] == 1 and first["resumed_unchanged"] == 1
    source = old["run_id"]
    old["artifact_registry"]["files"][0]["sha256"] = "0" * 64
    with connect_database(db) as connection:
        connection.execute("UPDATE scan_runs SET manifest_json=? WHERE run_id=?", (json.dumps(old), source))
    repeat = backfill_storage(db)
    assert repeat["resumed_unchanged"] == 1 and repeat["issue_count"] == 1
    assert source in repeat["issues"][0]
    status = derived_jobs.scan_run_job_statuses(db, [source], tmp_path)[source]
    assert not status["eligible"] and "Registration conflict" in status["eligibility_reason"]
    with pytest.raises(derived_jobs.DerivedJobConflict, match="Registration conflict"):
        derived_jobs.enqueue_nmap_base_job(db, source, request_token="invalid-file", requested_by="analyst")
    with pytest.raises(RetainedScanAnalysisUnavailable) as error:
        load_prepared_scan_group(db, tmp_path, source)
    assert error.value.code == "analysis_conflict"


def test_scan_registration_serializes_authority_and_checkpoint(tmp_path, monkeypatch):
    import sqlite3
    from app import storage_health

    db = tmp_path / "nct.db"
    create_run(db, tmp_path / "scan-runs", "c" * 32, registered=False)
    verify = storage_health._scan_backfill_authority
    checked = []

    def race(connection, *args):
        context = verify(connection, *args)
        with connect_database(db, busy_timeout_ms=0) as competitor:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                competitor.execute("UPDATE scan_runs SET status='running'")
        checked.append(connection.in_transaction)
        return context

    monkeypatch.setattr(storage_health, "_scan_backfill_authority", race)
    assert backfill_storage(db)["completed"] == 1
    assert backfill_storage(db)["resumed_unchanged"] == 1
    assert checked == [True, True]


@pytest.mark.parametrize("location", ["stored", "local", "status", "local_status"])
def test_existing_claim_must_match_before_reuse(tmp_path, monkeypatch, location):
    from app import derived_jobs as jobs
    from app.retained_scan_analysis import load_prepared_scan_group, RetainedScanAnalysisUnavailable

    db = tmp_path / "nct.db"
    run = "f" * 32
    manifest, _ = create_run(db, tmp_path / "scan-runs", run)
    monkeypatch.setattr(jobs, "start_derived_job_worker", lambda *args, **kwargs: None)
    jobs.enqueue_nmap_base_job(db, run, request_token="original", requested_by="analyst")
    assert jobs.run_next_derived_job(db, tmp_path)
    assert backfill_storage(db)["resumed_unchanged"] == 1
    if location in ("status", "local_status"):
        manifest["status"] = "running"
    else:
        manifest["artifact_registry"]["files"][0]["observation_id"] = "wrong-source"
    if location in ("local", "local_status"):
        (tmp_path / "scan-runs" / run / "manifest.json").write_text(json.dumps(manifest))
    else:
        with connect_database(db) as connection:
            connection.execute("UPDATE scan_runs SET manifest_json=?", (json.dumps(manifest),))
    status = jobs.scan_run_job_statuses(db, [run], tmp_path)[run]
    assert not status["eligible"] and status["current_job"] is None
    assert "Registration conflict" in status["eligibility_reason"]
    with pytest.raises(RetainedScanAnalysisUnavailable):
        load_prepared_scan_group(db, tmp_path, run)
    result = backfill_storage(db)
    assert not result["completed"] and not result["resumed_unchanged"]
    assert result["issue_count"] or result["active_collections_skipped"]


@pytest.mark.parametrize("bucket", [False, True])
def test_backfill_will_not_stage_through_symlink(tmp_path, monkeypatch, bucket):
    from app import storage_health
    db = tmp_path / "nct.db"
    create_run(db, tmp_path / "scan-runs", "a" * 32, registered=False)
    outside = tmp_path / "unrelated"
    outside.mkdir()
    root = tmp_path / "artifacts" / "sha256"
    link = root / hashlib.sha256(XML_A).hexdigest()[:2] if bucket else root
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.exists():
        link.rmdir()
    link.symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(storage_health.shutil, "copyfileobj",
                        lambda *args: pytest.fail("Unsafe destination used for staging"))
    result = backfill_storage(db)
    assert result["issue_count"] == 1 and not result["completed"]
    assert list(outside.iterdir()) == []


def test_historical_segments_reuse_only_matching_evidence(tmp_path, monkeypatch):
    """Measure parses, not wall time, across the four 1,000-host benchmark segments."""
    corpus = tmp_path / "corpus"
    generate_corpus(corpus)
    verify_corpus(corpus)
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    configure_main(monkeypatch, db, runs)
    monkeypatch.setattr(main, "DATA_DIR", tmp_path)
    segments = [p.read_bytes() for p in sorted((corpus / "nmap").glob("large_segment_*.xml"))]
    assert len(segments) == 4
    history = [
        create_run(db, runs, str(i) * 32, content, registered=False)[0]
        for i, content in enumerate(segments, 1)
    ]

    def originals():
        return {
            path: (path.read_bytes(), path.stat().st_mtime_ns)
            for row in history
            for path in (runs / row["run_id"] / "scan.xml", runs / row["run_id"] / "manifest.json")
        }

    before = originals()
    parsed = []

    def count_parse(content):
        parsed.append(hashlib.sha256(content).hexdigest())
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", count_parse)

    def read(rows, expected_parses):
        parsed.clear()
        results = [main._run_group_analysis([row]) for row in rows]
        assert parsed == [hashlib.sha256(content).hexdigest() for content in expected_parses]
        return results

    initial = read(history, segments)
    assert all(len(result["hosts"]) == 1000 for result in initial)
    assert read(history, segments) == initial
    backfill_storage(db)
    assert read(history, segments) == initial
    assert read(history, []) == initial

    # A new encounter can repeat a source or supply new bytes. Never edit a retained run.
    duplicate, _ = create_run(db, runs, "5" * 32, segments[0])
    changed = segments[0].replace(b"benchmark-10001.", b"updated-10001.", 1)
    assert changed != segments[0]
    revision, _ = create_run(db, runs, "6" * 32, changed)
    all_runs = [*history, duplicate, revision]
    combined = read(all_runs, [changed])
    assert combined[:-1] == [*initial, initial[0]]
    assert combined[-1]["hosts"] == main.parse_xml(changed)["hosts"]
    assert combined[-1]["hosts"] != initial[0]["hosts"]
    # The corpus supplies aggregate XML only. Reuse must not certify missing phases.
    for result in combined:
        assert result["coverage"]["protocols"] == []
        assert any("coverage unverified" in warning for warning in result["warnings"])
    assert read(all_runs, []) == combined
    assert originals() == before
    verify_corpus(corpus)

    with connect_database(db, read_only=True) as connection:
        links = connection.execute(
            """SELECT o.source_ref, l.result_id FROM derived_result_observation_links l
               JOIN artifact_observations o USING (observation_id)
               WHERE o.source_kind = 'nmap_scan' AND o.original_filename = 'scan.xml'"""
        ).fetchall()
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 5
    by_run = dict(links)
    assert len(links) == len(by_run) == 6
    assert set(by_run) == {row["run_id"] for row in all_runs}
    assert len(set(by_run.values())) == 5
    assert by_run[duplicate["run_id"]] == by_run[history[0]["run_id"]]


def test_protocol_phase_observation_is_never_borrowed_as_aggregate_scan(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    manifest, _ = create_run(db, runs, "0" * 32, registered=False)
    phase = runs / manifest["run_id"] / "tcp-scan.xml"
    phase.write_bytes(XML_A)
    register_artifact_file(
        db_path=db,
        source_path=phase,
        source_kind="nmap_scan",
        source_ref=manifest["run_id"],
        original_filename="tcp-scan.xml",
        actor="analyst",
        observation_key=f"nmap_scan:{manifest['run_id']}:tcp-scan.xml",
    )
    configure_main(monkeypatch, db, runs)

    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 0


def test_runtime_parser_version_change_creates_a_new_verified_result(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    manifest, _ = create_run(db, runs, "1" * 32)
    configure_main(monkeypatch, db, runs)
    calls = []

    def parser(content):
        calls.append(content)
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parser)
    main._run_group_analysis([manifest])
    monkeypatch.setattr(nmap_base, "NMAP_BASE_ANALYSIS_VERSION", "nmap-base-analysis:2")
    main._run_group_analysis([manifest])
    assert len(calls) == 2
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 2


def test_run_deleted_during_parse_cannot_publish_or_resurrect_result(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    manifest, _ = create_run(db, runs, "2" * 32)
    configure_main(monkeypatch, db, runs)

    def parser(content):
        with connect_database(db) as connection:
            connection.execute("DELETE FROM scan_runs WHERE run_id = ?", (manifest["run_id"],))
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parser)
    with pytest.raises(ValueError, match="no longer available"):
        main._run_group_analysis([manifest])
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM derived_result_observation_links"
        ).fetchone()[0] == 0


def test_registered_nonterminal_run_is_read_directly_without_reusable_result(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    manifest, _ = create_run(db, runs, "5" * 32)
    set_run_status(db, manifest, "running")
    configure_main(monkeypatch, db, runs)
    calls = []

    def parser(content):
        calls.append(content)
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parser)
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert len(calls) == 2
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 0


@pytest.mark.parametrize("status", ["failed", "cancelled", "timed_out"])
def test_registered_terminal_partial_run_can_use_verified_reuse(
    tmp_path, monkeypatch, status,
):
    db = tmp_path / f"{status}.db"
    runs = tmp_path / f"{status}-scan-runs"
    manifest, _ = create_run(db, runs, status[0] * 32)
    set_run_status(db, manifest, status)
    (runs / manifest["run_id"] / "manifest.json").write_text(json.dumps(manifest))
    configure_main(monkeypatch, db, runs)
    calls = []

    def parser(content):
        calls.append(content)
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parser)
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert main._run_group_analysis([manifest]) == main.parse_xml(XML_A)
    assert len(calls) == 1


def test_status_change_during_parse_prevents_reusable_publication(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    manifest, _ = create_run(db, runs, "6" * 32)
    configure_main(monkeypatch, db, runs)

    def parser(content):
        set_run_status(db, manifest, "running")
        return main.parse_xml(content)

    monkeypatch.setattr(nmap_base, "_parse_nmap_xml", parser)
    with pytest.raises(ValueError, match="not finalized"):
        main._run_group_analysis([manifest])
    with connect_database(db, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM derived_results").fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM derived_result_observation_links"
        ).fetchone()[0] == 0


def test_host_timeout_excludes_incomplete_protocol_from_assessment(tmp_path, monkeypatch):
    from app.comparison import _explicit_port_assessed

    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    first, _ = create_run(db, runs, "3" * 32, XML_A)
    second, _ = create_run(db, runs, "4" * 32, XML_B.replace(b"tcp", b"udp"), partial=True)
    second.update(coverage={"host_timeouts": {"UDP": 1}}, execution_note="UDP timed out on 1 host.")
    configure_main(monkeypatch, db, runs)
    group = main._run_group_analysis([first, second])
    assert group["coverage"]["protocols"] == ["TCP"]
    assert group["coverage"]["incomplete_protocols"] == ["UDP"]
    assert "Partial scan evidence: UDP timed out on 1 host." in group["warnings"]
    assert not _explicit_port_assessed(group, "udp", 444)[0]
    assert _explicit_port_assessed(group, "tcp", 443)[0]


def test_grouping_partial_warning_and_fresh_override_remain_outside_reuse(
    tmp_path, monkeypatch,
):
    db = tmp_path / "nct.db"
    runs = tmp_path / "scan-runs"
    first, _ = create_run(db, runs, "3" * 32, XML_A)
    second, _ = create_run(db, runs, "4" * 32, XML_B, registered=False, partial=True)
    configure_main(monkeypatch, db, runs)
    expected = main.merge_analyses([main.parse_xml(XML_A), main.parse_xml(XML_B)])
    expected["warnings"] = list(dict.fromkeys([
        *(expected.get("warnings") or []),
        "Partial scan evidence: UDP phase did not complete.",
    ]))
    expected.setdefault("coverage", {})["partial_results"] = True
    assert main._run_group_analysis([first, second]) == expected

    main._run_group_analysis([first])
    set_os_override(
        db,
        ip="192.0.2.10",
        os_name="Operator Confirmed OS",
        analyst="analyst",
        reason="Console confirmation",
    )
    refreshed = main._run_group_analysis_with_overrides([first])
    assert refreshed["hosts"][0]["effective_os"] == "Operator Confirmed OS"
