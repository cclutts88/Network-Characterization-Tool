"""The common header must not disclose or mutate the recovery plan."""
import json

from fastapi.testclient import TestClient

from app import main
from app.how_nct_works_ui import how_nct_works_page
from app.scan_work_recovery import (
    LEGACY_PAUSE_CONTRACT, clear_recovery_gate, collection_pause_summary,
    pause_for_diagnosis, pause_path, recovery_pause, write_recovery_pause,
)
from app.session_ui import session_script


def test_signed_in_pause_projection(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DATA_DIR", tmp_path)
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(main, "session_identity", lambda *args: None)
    monkeypatch.setattr(main, "cancellation_review_required", lambda: False)
    monkeypatch.setattr(main, "diagnose_scan_work", lambda *_: 1 / 0)
    client = TestClient(main.app, base_url="https://testserver")
    assert client.get("/api/auth/me").status_code == 401
    monkeypatch.setattr(main, "session_identity", lambda *args: {"role": "individual"})

    def status():
        return client.get("/api/auth/me").json()["collection_pause"]

    assert status() is None
    pause_for_diagnosis(tmp_path, {"plan_digest": "private", "blockers": ["private"]}, "private")
    path = pause_path(tmp_path)
    before = path.read_bytes(), path.stat().st_mtime_ns
    result = status()
    assert result["state"] == "diagnosis_required" and len(result["held"]) == 5
    assert result["recorded_at"] == recovery_pause(tmp_path)["recorded_at"]
    assert "private" not in json.dumps(result) and str(tmp_path) not in json.dumps(result)
    assert client.get("/api/system/scan-work-recovery").status_code == 403
    assert before == (path.read_bytes(), path.stat().st_mtime_ns)


def test_partial_review_update_precedence_and_cancellation(tmp_path):
    def read(block=False):
        return collection_pause_summary(tmp_path, cancellation_review=block)

    assert read(True)["state"] == "cancellation_review"
    pause = pause_for_diagnosis(tmp_path, {"plan_digest": "digest"}, "test")
    stamp = "2026-12-01T09:12:45.397-06:00"
    pause.update(state="review_required", recorded_at=stamp)
    write_recovery_pause(tmp_path, pause)
    clear_recovery_gate(tmp_path, "digest", "device_contact_paused")
    expected = read()
    assert expected == {"state": "review_required", "recorded_at": stamp,
                        "held": ["scan_contact", "passive_contact", "local_processing",
                                 "storage_maintenance"], "cancellation_review": False}
    marker = pause_path(tmp_path).with_name("update-maintenance.json")
    marker.write_text("unreadable")
    assert read()["state"] == "update_in_progress" and len(read()["held"]) == 5
    assert read()["recorded_at"] is None
    marker.unlink()
    assert read() == expected
    assert read(True)["cancellation_review"]


def test_legacy_or_invalid_pause_does_not_invent_a_date(tmp_path):
    def read():
        return collection_pause_summary(tmp_path, cancellation_review=False)

    for stamp in (None, "2026-12-02T02:04:12+01:75", "2026-01-99T00:30:00Z", "2026-03-02T04:00:00", "private", ["x"]):
        write_recovery_pause(tmp_path, {"contract": LEGACY_PAUSE_CONTRACT, "state": "review_required",
                                       "scan_contact_paused": False, "recorded_at": stamp})
        assert read()["held"] == ["passive_contact"]
        assert read()["recorded_at"] is None
    pause_path(tmp_path).write_text("{")
    assert read()["state"] == "invalid" and len(read()["held"]) == 5


def test_pause_guidance_and_shared_shell():
    script = session_script().body.decode()
    assert "Understand a collection pause" in how_nct_works_page().body.decode()
    assert "Understand a collection pause" in script
    assert "nct-pause-toggle" in script and "nct-pause-details" in script
    assert "nct:pause-refresh" in script and "nct:pause-status" in script
    assert "/api/system/scan-work-recovery" not in script
