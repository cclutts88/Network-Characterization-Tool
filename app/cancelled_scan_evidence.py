"""Read-only links for a cancelled scan whose final file list was never published."""

from collections import defaultdict
import hashlib
from pathlib import Path
import re
import sqlite3

from app.artifacts import artifact_root_for, canonical_artifact_path, sha256_file


# Limit on-demand verification work. No archive enumeration or history-wide rehash.
MAX_REVIEW_BYTES = 100 * 1024 * 1024


def _verified_content(db_path, directory, row):
    filename, digest, size = row["original_filename"], row["sha256"], row["size_bytes"]
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        return None
    key = f"nmap_scan:{directory.name}:{filename}:{digest}"
    if row["observation_id"] != hashlib.sha256(key.encode()).hexdigest():
        return None
    canonical = canonical_artifact_path(artifact_root_for(db_path), digest)
    original = directory / filename
    try:
        if Path(row["canonical_path"]) != canonical:
            return None
        for path in (original, canonical):
            if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_size != size:
                return None
        if not original.samefile(canonical) and sha256_file(canonical) != (digest, size):
            return None
        # Serve exactly the bytes checked, even if the path changes after this read.
        with original.open("rb") as source:
            content = source.read(size + 1)
        if len(content) == size and hashlib.sha256(content).hexdigest() == digest:
            return content
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def needs_cancelled_links(run):
    return run.get("status") == "cancelled" and run.get("artifacts", []) == []


def cancelled_links(db, db_path, directory, run, allowed, *, requested=None):
    """Called only after authorizing the encounter. Never update the persisted plan."""
    run_id = run["run_id"]
    registry = run.get("artifact_registry", {})
    scope = run.get("network_scope_context")
    if scope is None:
        scope = {}
    if not isinstance(scope, dict) or not isinstance(registry, dict):
        return dict(run, cancelled_files_unavailable=True), None
    if (not needs_cancelled_links(run) or directory.name != run_id
            or not re.fullmatch("[0-9a-f]{32}", run_id)
            or run.get("capture_shutdown_confirmed") is False
            or registry.get("status") == "blocked_capture_process_running"):
        return run, None
    cursor = db.cursor()
    cursor.row_factory = sqlite3.Row
    rows = cursor.execute("""
        SELECT o.observation_id, o.original_filename, o.sha256, a.size_bytes, a.canonical_path,
               c.run_id, c.scope_id, c.scope_version, s.scope_id AS run_scope, s.scope_version AS version
        FROM artifact_observations o
        JOIN scan_runs r ON r.run_id=o.source_ref AND r.status='cancelled'
        LEFT JOIN artifact_registry a ON a.sha256=o.sha256
        LEFT JOIN artifact_observation_scope_contexts c ON c.observation_id=o.observation_id
        LEFT JOIN scan_run_scope_contexts s ON s.run_id=r.run_id
        WHERE o.source_kind='nmap_scan' AND o.source_ref=?
        LIMIT ?
    """, (run_id, len(allowed) + 1)).fetchall()
    if not rows:
        return run, None
    if len(rows) > len(allowed):
        return dict(run, cancelled_files_unavailable=True), None
    groups = defaultdict(list)
    for row in rows:
        groups[row["original_filename"]].append(row)
    pending = 0
    links = []
    remaining = MAX_REVIEW_BYTES
    for name, (filename, media_type) in allowed.items():
        if name == "manifest" or filename not in groups:
            continue
        if len(groups[filename]) != 1:
            continue
        row = groups[filename][0]
        if (row["scope_id"] != row["run_scope"] or row["scope_version"] != row["version"]
                or row["run_id"] != (run_id if row["run_scope"] else None)
                or row["run_scope"] != scope.get("scope_id") or row["version"] != scope.get("scope_version")):
            continue
        if name in ("pcap", "discovery_pcap"):
            capture = run.get("discovery_accountability_capture")
            status = run.get("capture_status")
            if name == "discovery_pcap":
                status = capture.get("status") if isinstance(capture, dict) else None
            if status != "captured_packets":
                pending += status == "pending_validation"
                continue
        # Reserve in display order, even on a direct request or a failed hash.
        size = row["size_bytes"]
        if type(size) is not int or not 0 <= size <= remaining:
            continue
        remaining -= size
        if requested is not None and requested != name:
            continue
        content = _verified_content(db_path, directory, row)
        if content is None:
            continue
        if requested is not None:
            return run, content
        links.append({"name": name, "filename": filename, "media_type": media_type,
                      "size_bytes": len(content), "download_url": f"/api/scan-runs/{run_id}/artifacts/{name}"})
    return dict(run, artifacts=links, cancelled_capture_pending=bool(pending),
                cancelled_files_unavailable=len(links) + pending < len(rows)), None
