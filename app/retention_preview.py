"""On-demand receipt review. This module cannot schedule or retire evidence."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import re
import sqlite3

from app.arkime_evidence import (
    ARKIME_SOURCE_KIND, ArkimeEvidenceError, verified_arkime_bytes,
)
from app.database import connect_database
from app.evidence_retirement import active_encounter_sql, retirement_authority_token
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT

PAGE_SIZE = 10


class PreviewChanged(ValueError):
    pass


def _instant(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", value, re.ASCII,
    ):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _packet_span(db, receipt):
    first = last = None
    count = 0
    incomplete = False
    for start, end in db.execute(
        "SELECT first_packet,last_packet FROM arkime_session_receipts WHERE import_id=?",
        (receipt["import_id"],),
    ):
        count += 1
        start, end = _instant(start), _instant(end)
        if start is None or end is None or start > end:
            incomplete = True
            continue
        first = min(first, start) if first else start
        last = max(last, end) if last else end
    return (first and first.isoformat(), last and last.isoformat(),
            incomplete or count != receipt["returned_count"])


def _source_ok(db_path, row, checks):
    digest = row["sha256"]
    if (row["source_kind"] != ARKIME_SOURCE_KIND or row["source_ref"] != row["import_id"]
            or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)
            or not isinstance(row["size_bytes"], int) or row["size_bytes"] <= 0
            or not isinstance(row["canonical_path"], str)):
        return False
    if digest not in checks:
        try:
            verified_arkime_bytes(db_path, row)
        except (ArkimeEvidenceError, OSError, ValueError):
            checks[digest] = False
        else:
            checks[digest] = True
    return checks[digest]


def preview_arkime_retention(db_path: Path, days: int, *, page=1, revision=None):
    """Read one snapshot. Verify files and inspect packet times only on the requested page."""
    if not 1 <= days <= 36500 or page < 1:
        raise ValueError("Choose a positive page and between 1 and 36500 days.")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cutoff = now - timedelta(days=days)
    active, parameters = active_encounter_sql(ARKIME_SESSIONS_IMPORT, "a.import_id")
    items, checks, matched, sources = [], {}, {}, []
    total = due = unknown = 0
    with connect_database(db_path, read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        authority = retirement_authority_token(db)
        last_import = db.execute("SELECT MAX(rowid) FROM arkime_imports").fetchone()[0]
        signature = hashlib.sha256(str((days, authority)).encode())
        # Ordered immutable receipts keep identical files in different scopes separate.
        for row in db.execute(f"""
            SELECT a.import_id, a.scope_label, a.scope_id, a.operator_sensor, a.imported_at,
                   a.returned_count, a.capture_coverage, a.calculated_export_completeness,
                   a.operator_export_assessment,
                   o.observed_at, o.source_kind, o.source_ref, r.sha256, r.size_bytes, r.canonical_path
            FROM arkime_imports a
            LEFT JOIN artifact_observations o ON o.observation_id=a.observation_id
            LEFT JOIN artifact_registry r ON r.sha256=o.sha256
            WHERE {active} ORDER BY a.imported_at, a.import_id
        """, parameters):
            received = _instant(row["imported_at"])
            if received is None or received > now or received != _instant(row["observed_at"]):
                age = "review"
                unknown += 1
            elif received <= cutoff:
                age = "reached"
                due += 1
            else:
                age = "recent"
            signature.update(str((row["import_id"], age)).encode())
            total += 1
            if (total - 1) // PAGE_SIZE != page - 1:
                continue
            first, last, incomplete = _packet_span(db, row)
            sources.append(row)
            items.append({
                "id": row["import_id"], "sensor": row["operator_sensor"],
                "scope": row["scope_label"], "scope_id": row["scope_id"],
                "received": received and received.isoformat(), "age": age,
                "first": first, "last": last, "incomplete": incomplete,
                "coverage": row["capture_coverage"], "export": row["calculated_export_completeness"],
                "operator": row["operator_export_assessment"],
            })
    current = signature.hexdigest()
    if (revision is not None and current != revision) or (page > 1 and (not revision or not items)):
        raise PreviewChanged("Receipts or age groups changed. Run the preview again.")
    # Release the database snapshot before reading up to ten originals.
    for item, source in zip(items, sources, strict=True):
        item["verified"] = _source_ok(db_path, source, checks)
        if item["verified"] and item["age"] == "reached":
            matched[source["sha256"]] = source["size_bytes"]
    with connect_database(db_path, read_only=True) as db:
        db.execute("BEGIN")
        if (retirement_authority_token(db) != authority
                or db.execute("SELECT MAX(rowid) FROM arkime_imports").fetchone()[0] != last_import):
            raise PreviewChanged("Receipt history changed. Run the preview again.")
    return {
        "as_of": now.isoformat(), "cutoff": cutoff.isoformat(), "revision": current,
        "page": page, "pages": (total + PAGE_SIZE - 1) // PAGE_SIZE,
        "total": total, "reached": due, "review": unknown, "items": items,
        "page_verified_bytes": sum(matched.values()), "guaranteed_savings": 0,
    }
