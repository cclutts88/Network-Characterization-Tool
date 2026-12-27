"""Offline operator handoff. Never use a real Viewer."""

from pathlib import Path
from fastapi.testclient import TestClient

from app import arkime_connector as connector
from app.arkime_evidence import get_arkime_import, read_verified_arkime_source
from app.network_scopes import create_network_scope
from app.evidence_retirement import init_evidence_retirement_storage
from test_arkime_connector import configured, _profile, _response


def test_operator_handoff_and_packaged_instructions(monkeypatch):
    from app import main

    def unexpected_contact(*args, **kwargs):
        raise AssertionError("Reading the guide should never contact Arkime")

    monkeypatch.setattr(connector, "_fetch_sessions", unexpected_contact)
    root = Path(__file__).resolve().parents[1]
    guide = "docs/ARKIME_CONNECTOR_RANGE_SETUP.md"
    assert f"COPY {guide} ./{guide}" in (root / "Dockerfile").read_text()
    with TestClient(main.app, follow_redirects=False) as client:
        page = client.get("/help/how-nct-works")
        assert page.status_code == 200
        assert 'id="arkime-setup"' in page.text and 'href="/help/arkime-setup"' in page.text
        instructions = client.get("/help/arkime-setup")
        assert instructions.status_code == 200
        assert instructions.headers["content-type"].startswith("text/plain")
        assert instructions.text == (root / guide).read_text(encoding="utf-8")
        assert "Open saved result" in instructions.text
        assert "Refresh retained imports" in instructions.text


def test_manual_result_matches_saved_source_and_keeps_schedule_paused(configured, tmp_path):
    db = tmp_path / "handoff.db"
    init_evidence_retirement_storage(db)
    scope = create_network_scope(db, label="Training", created_by="admin")
    profile = _profile(db, scope["scope_id"], lookback_minutes=10, overlap_minutes=0)
    for rows in (0, 2):
        run = connector.enqueue_pull_now(db, profile["profile_id"], actor="admin")
        body = _response(run["request_parameters"], filtered=rows, rows=rows)
        assert connector.execute_one_pull(db, fetcher=lambda *_: body)
        done = connector.get_pull_run(db, run["run_id"])
        assert done["state"] == "complete" and done["request_kind"] == "manual"
        receipt = get_arkime_import(db, done["import_id"])
        assert receipt["scope"]["scope_id"] == scope["scope_id"]
        assert receipt["returned_count"] == rows and receipt["capture_coverage"] == "unknown"
        assert receipt["operator_sensor"] == done["operator_sensor"]
        assert receipt["calculated_export_completeness"] == "complete"
        assert read_verified_arkime_source(db, done["import_id"])[1] == body
        saved = connector.get_pull_profile(db, profile["profile_id"])
        assert not saved["enabled"] and saved["next_window_end"] == profile["next_window_end"]
