from datetime import datetime, timezone
from pathlib import Path
import sqlite3

import pytest
from fastapi.testclient import TestClient

import app.arkime_evidence as arkime
import app.retention_preview as preview
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, adapter_for_source
from test_arkime_evidence import export_bytes, ingest, scope, session_row


class Clock(datetime):
    @classmethod
    def now(cls, tz):
        assert tz == timezone.utc
        return cls(2035, 1, 31, tzinfo=tz)


@pytest.fixture
def data(tmp_path, monkeypatch):
    db = tmp_path / "test.db"
    monkeypatch.setattr(preview, "datetime", Clock)
    monkeypatch.setattr(arkime, "utc_now", lambda: "2035-01-01T00:00:00+00:00")
    return db, scope(db)


def retire(db, entry):
    retire_evidence(
        db, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=entry["import_id"],
        actor="analyst", reason="wrong capture", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT),
    )


def test_received_cutoff_is_inclusive_and_distinct_from_observation(data, monkeypatch):
    db, blue = data
    a = ingest(db, blue)
    red = scope(db, "Other")
    b = ingest(db, red)
    monkeypatch.setattr(arkime, "utc_now", lambda: "2035-01-31T00:00:00+00:00")
    c = ingest(db, blue)
    original = Path(arkime.arkime_raw_source(db, a["import_id"])["canonical_path"])
    before = [(p.read_bytes(), p.stat().st_mtime_ns) for p in (db, original)]
    result = preview.preview_arkime_retention(db, 30)
    rows = {r["id"]: r for r in result["items"]}
    assert result["total"] == 3 and result["reached"] == 2
    assert rows[a["import_id"]]["scope_id"] != rows[b["import_id"]]["scope_id"]
    assert result["page_verified_bytes"] == original.stat().st_size
    assert result["guaranteed_savings"] == 0 and result["review"] == 0
    assert rows[c["import_id"]]["first"] == "2030-01-01T00:00:00+00:00"
    assert rows[c["import_id"]]["last"] == "2030-01-01T00:01:00+00:00"
    assert rows[c["import_id"]]["age"] == "recent"
    assert all(r["verified"] and r["coverage"] == "unknown" for r in rows.values())
    assert before == [(p.read_bytes(), p.stat().st_mtime_ns) for p in (db, original)]
    retire(db, a)
    result = preview.preview_arkime_retention(db, 30)
    assert result["reached"] == 1 and result["total"] == 2
    assert {r["id"] for r in result["items"]} == {b["import_id"], c["import_id"]}
    assert original.read_bytes() == before[1][0]


@pytest.mark.parametrize("date", ["2035-02-01T00:00:00Z", "2035-01-01T00:00:00+00:60",
                                  "2035-01-01", "", "bad", "0001-01-01T00:00:00+02:00"])
def test_unreliable_clock_requires_review(data, date, monkeypatch):
    db, blue = data
    monkeypatch.setattr(arkime, "utc_now", lambda: date)
    ingest(db, blue)
    result = preview.preview_arkime_retention(db, 30)
    assert result["review"] == 1 and result["items"][0]["age"] == "review"
    assert result["reached"] == result["page_verified_bytes"] == 0


@pytest.mark.parametrize("change", ["retire", "import", "disable"])
def test_changes_during_verification_withhold_results(data, monkeypatch, change):
    import app.main as main
    db, blue = data
    entry = ingest(db, blue)
    identity = {"username": "test", "role": "admin"}
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "auth_enabled", lambda: True)
    monkeypatch.setattr(main, "session_identity", lambda *args: identity)
    verify = preview.verified_arkime_bytes

    def while_reading(*args):
        nonlocal identity
        result = verify(*args)
        if change == "disable":
            identity = None
        elif change == "retire":
            retire(db, entry)
        else:
            ingest(db, blue)
        return result

    monkeypatch.setattr(preview, "verified_arkime_bytes", while_reading)
    response = TestClient(main.app).get("/api/system/storage/arkime-retention?days=30")
    assert response.status_code == (403 if change == "disable" else 409)
    assert entry["import_id"] not in response.text


@pytest.mark.parametrize("assessment", ["partial", "unknown"])
def test_matching_row_counts_cannot_override_operator_assessment(data, assessment):
    from test_arkime_evidence import QUERY_START, QUERY_END
    db, blue = data
    arkime.import_arkime_sessions_json(
        db, content=export_bytes(filtered=1, total=1), original_filename="sample.json",
        media_type="application/json", scope_id=blue["scope_id"], operator_sensor="test",
        query_start=QUERY_START, query_end=QUERY_END, bounding_mode="both",
        operator_export_assessment=assessment, capture_coverage="complete",
        query_expression="", actor="reviewer",
    )
    row, = preview.preview_arkime_retention(db, 30)["items"]
    assert row["coverage"] == row["export"] == "complete"
    assert row["operator"] == assessment


def test_partial_and_empty_do_not_imply_coverage(data):
    db, blue = data
    ingest(db, blue, content=export_bytes([], filtered=0, total=0), sensor="empty")
    ingest(db, blue, content=export_bytes([session_row()], filtered=3, total=3), sensor="partial",
           operator_assessment="partial")
    result = preview.preview_arkime_retention(db, 30)
    rows = {r["sensor"]: r for r in result["items"]}
    assert rows["empty"]["first"] is rows["empty"]["last"] is None
    assert rows["partial"]["export"] == "partial"


def test_recheck_integrity_and_paging(data, monkeypatch):
    db, blue = data
    monkeypatch.setattr(preview, "PAGE_SIZE", 1)
    a = ingest(db, blue)
    b = ingest(db, blue)
    path = Path(arkime.arkime_raw_source(db, a["import_id"])["canonical_path"])
    result = preview.preview_arkime_retention(db, 30)
    assert result["pages"] == 2
    def second():
        return preview.preview_arkime_retention(db, 30, page=2, revision=result["revision"])
    assert second()["items"][0]["id"] != result["items"][0]["id"]
    original = path.read_bytes()
    path.write_bytes(b"x" * len(original))
    assert not second()["items"][0]["verified"] and second()["page_verified_bytes"] == 0
    path.unlink()
    assert not second()["items"][0]["verified"]
    path.write_bytes(original)
    ingest(db, blue)
    with pytest.raises(preview.PreviewChanged):
        second()
    result = preview.preview_arkime_retention(db, 30)
    retire(db, b)
    with pytest.raises(preview.PreviewChanged):
        second()


@pytest.mark.parametrize("role,status", [(None, 401), ("disabled", 403), ("individual", 403),
                                         ("viewer", 403), ("analyst", 403), ("admin", 200)])
def test_signed_in_admin_only(data, monkeypatch, role, status):
    import app.main as main
    db, blue = data
    ingest(db, blue)
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "auth_enabled", lambda: role != "disabled")
    monkeypatch.setattr(main, "session_identity", lambda *a: {"username":"test", "role": role} if role else None)
    client = TestClient(main.app)
    url = "/api/system/storage/arkime-retention?days="
    response = client.get(url+"30")
    assert response.status_code == status
    if role == "admin":
        assert response.json()["total"] == 1 and "no-store" in response.headers["cache-control"]
        assert client.get(url+"0").status_code == 422
        assert client.get(url+"30&page=2").status_code == 409
        with sqlite3.connect(db) as conn:
            conn.execute("DROP TABLE evidence_retirement_events")
        assert client.get(url+"30").status_code == 503
    else:
        assert "range observation point" not in response.text
