"""Passive comparisons use the registered protocol components of one scoped run."""

import json
from pathlib import Path

import pytest

from app.arkime_evidence import ArkimeEvidenceConflict, import_arkime_sessions_json
from app.artifacts import register_artifact_file
from app.automated_nmap_foundation import process_automated_scan_foundation
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import NMAP_SCAN_RUN, nmap_scan_run_adapter
from app.passive_inventory import passive_inventory
from app.poc import merge_nmap_xml
from app.saved_network_scope_associations import get_run_scope_context
from test_arkime_analytics import _nmap_xml, _process_nmap
from test_automated_nmap_foundation import scoped_run


ADDRESS = "192.0.2.10"
START = 1893450000


def _fixture(tmp_path, fault=None):
    tcp = _nmap_xml([53, 80], [("tcp", 53, "closed"), ("tcp", 80, "open")])
    udp = _nmap_xml([53], [("tcp", 53, "open")], start=START + 30).replace(
        b'"tcp"', b'"udp"').replace(b'"syn"', b'"udp"')
    if fault == "conflict":
        tcp = tcp.replace(b'</ports>', b'<port protocol="udp" portid="53"><state state="closed"/></port></ports>')
    if fault == "incomplete":
        tcp = tcp.replace(b'exit="success"', b'exit="error"')
    if fault == "zero":
        udp = udp.replace(str(START + 39).encode(), str(START + 31).encode())
    paths = [tmp_path / (protocol + "-scan.xml") for protocol in ("tcp", "udp")]
    paths[0].write_bytes(tcp)
    paths[1].write_bytes(udp)
    merged = tmp_path / "scan.xml"
    merge_nmap_xml(paths, merged)
    db, run, scope, _ = scoped_run(tmp_path, content=merged.read_bytes())
    if fault == "substitute":
        paths[1].write_bytes(udp.replace(b'"open"', b'"closed"'))
    for path in paths:
        if fault == "missing" and path == paths[1]:
            continue
        run_id = run["run_id"]
        component = register_artifact_file(
            db_path=db, source_path=path, source_kind="nmap_scan",
            source_ref=run_id, original_filename=path.name, actor="analyst",
            observed_at=run["completed_at"], observation_key=f"nmap_scan:{run_id}:{path.name}",
            run_id=run_id, scope_context=get_run_scope_context(db, run_id),
        )
    process_automated_scan_foundation(db, run_id, "analyst")
    rows = [{"id": str(n), "node": "fixture", "firstPacket": 1893456000,
             "lastPacket": 1893456005, "source.ip": "192.0.2.3", "destination.ip": ADDRESS,
             "destination.port": 53, "ipProtocol": n} for n in (6, 17)]
    import_arkime_sessions_json(
        db, content=json.dumps({"data": rows}).encode(), original_filename="fixture.json",
        media_type="application/json", scope_id=scope["scope_id"], operator_sensor="test",
        actor="analyst", query_start="2030-01-01T00:00:00Z", query_end="2030-01-01T01:00:00Z",
        capture_coverage="unknown", operator_export_assessment="partial",
        bounding_mode="both", query_expression="",
    )
    overview = passive_inventory(db, scope_id=scope["scope_id"])
    args = dict(scope_id=scope["scope_id"], address=ADDRESS, view="compare", revision=overview["revision"])
    return db, args, run_id, component


def test_protocol_timing_and_scan_only_links(tmp_path):
    db, args, run, component = _fixture(tmp_path)
    review = passive_inventory(db, **args)
    assert review["comparisons"] == dict(both=1, scan_only=1, review=1, unconfirmed=0)
    closed, extra, opened = review["items"]
    assert closed["scan"]["reported"] == "closed" and closed["transport"] == "tcp"
    assert extra["port"] == 80 and extra["records"] == 0
    assert opened["transport"] == "udp" and opened["scan"]["reported"] == "open"
    assert opened["scan"]["ended"] > closed["scan"]["ended"]
    ports = passive_inventory(db, scope_id=args["scope_id"], address=ADDRESS, view="ports")
    for row in ports["items"]:
        protocol = row["transport"]
        assert row["scan"]["sources"] == [f"/api/scan-runs/{run}/artifacts/{protocol}_xml"]
        assert row["scan"]["timing_note"] == f"Verified {protocol.upper()} phase"
        assert row["scan"]["reported"] == ("open" if protocol == "udp" else "closed")
    # The same data must be verified again on the next comparison page.
    path = Path(component["canonical_path"])
    path.write_bytes(path.read_bytes().replace(b'"open"', b'"xxxx"'))
    with pytest.raises(ArkimeEvidenceConflict):
        passive_inventory(db, **dict(args, revision=review["revision"], offset=1))
    assert passive_inventory(db, **args)["comparisons"]["unconfirmed"] == 2


@pytest.mark.parametrize("fault", ["missing", "incomplete", "substitute", "conflict", "zero"])
def test_bad_phase_never_implies_a_service_state(tmp_path, fault):
    db, args, _, _ = _fixture(tmp_path, fault)
    review = passive_inventory(db, **args)
    udp, = [r for r in review["items"] if r["transport"] == "udp"]
    assert udp["scan"]["status"] == "unresolved" and udp["scan"]["timing_note"]
    assert not udp["scan"]["reported"]
    if fault != "zero":
        assert review["comparisons"]["unconfirmed"] == 2


def test_overlapping_phase_and_retired_run(tmp_path):
    db, args, run, _ = _fixture(tmp_path)
    _process_nmap(db, {"scope_id": args["scope_id"]},
                  _nmap_xml([53], [("tcp", 53, "open")], start=START + 2), "overlap")
    review = passive_inventory(db, **args)
    tcp, = [r for r in review["items"] if r["transport"] == "tcp"]
    assert tcp["scan"]["status"] == "unresolved"
    assert review["comparisons"]["both"] == 1
    retire_evidence(db, source_family=NMAP_SCAN_RUN, encounter_id=run, actor="analyst",
                    reason="wrong source", adapter=nmap_scan_run_adapter())
    after = passive_inventory(db, **args)
    assert run not in json.dumps(after)
    assert after["revision"] != review["revision"]


def test_correction_hides_old_scope_and_requires_processed_assignment(tmp_path):
    from app.assigned_nmap_ingestion import ingest_assigned_nmap_observation
    from app.evidence_scope_assignments import correct_artifact_scope
    from app.network_scopes import create_network_scope
    from test_passive_inventory import _window

    db, args, run, _ = _fixture(tmp_path)
    new = create_network_scope(db, label="Second", created_by="admin")["scope_id"]
    _window(db, new, "test", [("192.0.2.3", ADDRESS)])
    other = dict(args, scope_id=new, revision=passive_inventory(db, scope_id=new)["revision"])
    _, assignment = _process_nmap(db, {"scope_id": args["scope_id"]},
                                  _nmap_xml([443], [("tcp", 443, "open")], start=START + 100),
                                  "later-manual-upload")
    assert passive_inventory(db, **args)["comparisons"]["scan_only"] == 1
    assert run not in json.dumps(passive_inventory(db, **other))
    corrected = correct_artifact_scope(
        db, expected_assignment_id=assignment["assignment_id"], destination_scope_id=new,
        actor="analyst", reason="Corrected context", whole_artifact_confirmed=True,
    )
    assert passive_inventory(db, **args)["comparisons"]["both"] == 1
    assert passive_inventory(db, **other)["comparisons"]["unconfirmed"] == 1
    ingest_assigned_nmap_observation(db, expected_assignment_id=corrected["assignment_id"],
                                     linked_by="analyst", parser_version="nmap-endpoints:2")
    result = passive_inventory(db, **other)
    assert result["comparisons"]["both"] == 1
    assert run not in json.dumps(result)
    assert passive_inventory(db, **args)["comparisons"]["review"] == 1
