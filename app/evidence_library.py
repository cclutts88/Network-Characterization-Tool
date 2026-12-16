"""Read-only source catalog; device metadata is a disposable navigation index."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
import sqlite3
import threading
import tempfile
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

from app.database import connect_database
from app.evidence_files import SCAN_FILES, device_files, format_keys, formats_for, hostname_files
from app.evidence_retirement import (
    EvidenceRetirementError,
    active_encounter_sql,
    require_active_encounter,
    require_retirement_authority,
)
from app.evidence_retirement_sources import (
    ARKIME_SESSIONS_IMPORT,
    ARKIME_SUMMARY_IMPORT,
    DEVICE_COLLECTION,
    HOSTNAME_EVIDENCE_UPLOAD,
    MAX_HOSTNAME_MANIFEST_BYTES,
    NMAP_IMPORT,
    NMAP_SCAN_RUN,
    _bounded_regular_json,
)
from app.hostname_imports import active_arkime_dns_parent

LOG = logging.getLogger(__name__)
LOCK = threading.RLock()
FAILED = set()
RUN = re.compile(r"[0-9a-f]{32}\Z")
MAX_MANIFEST = 2 * 1024 * 1024
SCAN_STATUS_LABELS = {
    "queued": "Waiting",
    "dispatching": "Getting ready",
    "running": "Running",
    "awaiting_fallback_approval": "Waiting for fallback approval",
    "completed": "Completed",
    "completed_without_nmap": "Finished without Nmap",
    "cancelled": "Cancelled",
    "failed": "Failed",
    "timed_out": "Timed out",
    "interrupted": "Interrupted — needs attention",
}


def read_manifest_bytes(path):
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd,'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError('Manifest is not a regular file')
        return handle.read(MAX_MANIFEST+1)


def index_path(db_path):
    owner = os.getuid() if hasattr(os,'getuid') else os.getpid()
    namespace=hashlib.sha256(str(Path(db_path).resolve()).encode()).hexdigest()
    return Path(tempfile.gettempdir()) / f'nct-library-{owner}' / (namespace+'.sqlite3')


def binding(db_path, root):
    p = Path(db_path).resolve()
    s = p.stat()
    return json.dumps([2, str(p), s.st_dev, s.st_ino, str(Path(root).resolve())])


def metadata(path, *, index_files=False):
    """Only copy display fields. Never index full manifests, commands or secrets."""
    run = path.parent.name
    result = dict(run_id=run, saved_at="", title=run, actor="", target="",
                  status="Unreadable metadata", observation_id="", operation="", digest="", file_keys="[]")
    if path.parent.is_symlink() or path.is_symlink():
        result["status"] = "Unsafe source path"
        return result
    try:
        raw = read_manifest_bytes(path)
        if len(raw) > MAX_MANIFEST:
            result["status"] = "Metadata exceeds navigation limit"
            return result
        value = json.loads(raw)
        if not isinstance(value, dict) or value.get("run_id") != run:
            result["status"] = "Conflicting source identity"
            return result
        def field(k):
            v = value.get(k)
            return v[:500] if isinstance(v, str) else ""
        title = field("source_filename") or field("device_name") or run
        if field("source_filename") and field("device_name"):
            title += ' — ' + field("device_name")
        result.update(saved_at=field("created_at"), title=title,
                      actor=field("operator"), target=field("device_address"),
                      status=field("status") or "Unknown", observation_id=field("artifact_observation_id"),
                      operation=field("operation"))
        if index_files:
            result["file_keys"] = json.dumps(device_files(path.parent, value))
        result["digest"] = hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError):
        pass
    return result


def _put(db, item):
    keys = list(item)
    db.execute(f"INSERT OR REPLACE INTO devices ({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})", list(item.values()))


def rebuild_device_index(db_path, root):
    """Startup only: bounded metadata reads, no evidence parsing or authority writes."""
    root = Path(root)
    with LOCK:
        p = index_path(db_path)
        try:
            data_root=Path(db_path).resolve().parent
            if p.parent.resolve().is_relative_to(data_root) or p.parent.is_symlink() or p.is_symlink():
                raise ValueError('Index must be outside retained evidence in a safe runtime directory')
            p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            if hasattr(os,'getuid') and p.parent.stat().st_uid!=os.getuid():
                raise ValueError('Runtime cache owner mismatch')
            p.parent.chmod(0o700)
            with connect_database(p) as db:
                db.executescript("""CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY, binding TEXT, ready INTEGER, baseline INTEGER);
                CREATE TABLE IF NOT EXISTS devices (run_id TEXT PRIMARY KEY, saved_at TEXT, title TEXT,
                actor TEXT, target TEXT, status TEXT, observation_id TEXT, operation TEXT, digest TEXT, file_keys TEXT);
                CREATE TABLE IF NOT EXISTS dirty (run_id TEXT PRIMARY KEY);
                CREATE INDEX IF NOT EXISTS device_saved ON devices(saved_at DESC,run_id);""")
                if "file_keys" not in {col[1] for col in db.execute("PRAGMA table_info(devices)")}:
                    db.execute("ALTER TABLE devices ADD COLUMN file_keys TEXT")
                db.execute("INSERT OR REPLACE INTO meta VALUES (1,?,0,0)", (binding(db_path, root),))
            with connect_database(p) as db:
                db.execute("DELETE FROM devices")
                db.execute("DELETE FROM dirty")
                if root.is_symlink():
                    raise ValueError("Device evidence directory is a symbolic link")
                if root.exists():
                    for child in root.iterdir():
                        if RUN.fullmatch(child.name) and child.is_dir():
                            _put(db, metadata(child / "manifest.json", index_files=True))
                db.execute("UPDATE meta SET ready=1,baseline=1 WHERE id=1")
            FAILED.discard(str(p.resolve()))
        except Exception as exc:
            FAILED.add(str(p.resolve()))
            # Navigation failure must not prevent collection or startup. GET reports it.
            LOG.warning("Evidence Library device index unavailable: %s", type(exc).__name__)


@contextmanager
def device_metadata_publication(db_path, root, path):
    """Dirty before source replacement; crash/failure leaves coverage incomplete."""
    path, root = Path(path), Path(root)
    eligible = (path.name == "manifest.json" and path.parent.parent == root
                and RUN.fullmatch(path.parent.name) and index_path(db_path).exists())
    if not eligible:
        yield
        return
    with LOCK:
        marked = False
        try:
            with connect_database(index_path(db_path)) as db:
                db.execute("UPDATE meta SET ready=0 WHERE id=1")
                db.execute("INSERT OR IGNORE INTO dirty VALUES (?)", (path.parent.name,))
            marked = True
        except Exception:
            FAILED.add(str(index_path(db_path).resolve()))
            LOG.warning("Could not mark Evidence Library metadata dirty")
        yield
        if marked:
            try:
                with connect_database(index_path(db_path)) as db:
                    _put(db, metadata(path, index_files=True))
                    db.execute("DELETE FROM dirty WHERE run_id=?", (path.parent.name,))
                    db.execute("UPDATE meta SET ready=1 WHERE baseline=1 AND NOT EXISTS (SELECT 1 FROM dirty)")
            except Exception:
                FAILED.add(str(index_path(db_path).resolve()))
                LOG.warning("Evidence Library metadata publication incomplete")


def _tables(db):
    return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


_CURRENT_VYOS_SCOPES = """SELECT DISTINCT e.scope_id FROM hostname_vyos_bindings b
    JOIN hostname_network_exports e ON e.evidence_id=b.binding_id
    JOIN saved_networks n ON n.saved_network_id=e.saved_network_id
    JOIN network_scopes s ON s.scope_id=e.scope_id
    WHERE b.evidence_id={encounter} AND n.active=1 AND n.cidr=e.cidr AND s.active=1
      AND s.version=e.scope_version
      AND NOT EXISTS(SELECT 1 FROM hostname_vyos_bindings later WHERE later.predecessor_id=b.binding_id)
      AND NOT EXISTS(SELECT 1 FROM saved_network_scope_associations later WHERE later.predecessor_id=e.association_id)
"""


def _hostname_catalog(root: Path | None, db) -> list[tuple[str, str, str, str, str, str, str]]:
    """Read bounded display identity for retained hostname uploads."""
    if root is None:
        return []
    root = Path(root)
    if not root.exists():
        return []
    if root.is_symlink() or not root.is_dir():
        raise OSError("Hostname evidence directory is unsafe")
    tables = _tables(db)
    items = []
    for child in root.iterdir():
        if not RUN.fullmatch(child.name) or child.is_symlink() or not child.is_dir():
            continue
        registered = db.execute(
            "SELECT scope_id, source, manifest_sha256 FROM hostname_network_exports WHERE evidence_id=?",
            (child.name,),
        ).fetchone() if "hostname_network_exports" in tables else None
        native = db.execute("SELECT manifest_sha256 FROM hostname_vyos_sources WHERE evidence_id=?",
                            (child.name,)).fetchone() if "hostname_vyos_sources" in tables else None
        manifest_path = child / "manifest.json"
        try:
            if registered or native:
                raw = read_manifest_bytes(manifest_path)
                if hashlib.sha256(raw).hexdigest() != (native[0] if native else registered[2]):
                    continue
                value = json.loads(raw)
            else:
                value = _bounded_regular_json(manifest_path, MAX_HOSTNAME_MANIFEST_BYTES)
        except (OSError, ValueError, EvidenceRetirementError):
            continue
        if not isinstance(value, dict) or value.get("evidence_id") != child.name:
            continue
        if native:
            from app.vyos_lease_evidence import ARP_FORMAT

            scopes = db.execute(_CURRENT_VYOS_SCOPES.format(encounter="?"), (child.name,)).fetchall()
            scope_id = scopes[0][0] if len(scopes) == 1 else ""
            status = ("Reviewed VyOS IPv4 neighbor table" if value.get("network_evidence", {}).get("contract") == ARP_FORMAT
                      else "Reviewed VyOS IPv4 lease table")
        elif registered:
            scope_id, source, _ = registered
            status = "Reviewed DHCP export" if source == "dhcp" else "Reviewed ARP export"
        elif "network_evidence" not in value:
            arkime = value.get("arkime_dns")
            if not active_arkime_dns_parent(db, arkime):
                continue
            scope_id = str(arkime.get("scope_id", ""))[:200] if isinstance(arkime, dict) else ""
            status = "Arkime DNS session detail" if scope_id else "DHCP / DNS server evidence"
        else:
            continue
        items.append((
            child.name,
            str(value.get("imported_at") or "")[:100],
            str(value.get("filename") or child.name)[:500],
            str(value.get("imported_by") or "")[:100],
            scope_id,
            status,
            # Native lease and neighbor originals live in the canonical store.
            # The verified manifest identifies them. Downloads verify the bytes.
            json.dumps(["other"] if native else hostname_files(child, value)),
        ))
    return items


def _scan_network(selection):
    """Combine recorded labels for one encounter without merging overlapping ranges."""
    saved, targets = json.loads(selection)
    names_by_cidr = {}
    labels = []
    for network in saved:
        if not isinstance(network, dict):
            continue
        name, cidr = network.get("name"), network.get("cidr")
        name = name.strip() if isinstance(name, str) else ""
        cidr = cidr.strip() if isinstance(cidr, str) else ""
        if cidr:
            names_by_cidr.setdefault(cidr, {})[name] = None
        elif name:
            labels.append(name)
    for cidr, names in names_by_cidr.items():
        prefix = " / ".join(name for name in names if name)
        labels.append(f"{prefix} {cidr}" if prefix else cidr)
    seen = set(names_by_cidr)
    for target in targets:
        if not isinstance(target, str) or not target.strip():
            continue
        target = target.strip()
        if target in seen:
            continue
        if "/" in target:
            seen.add(target)
        labels.append(target)
    return " · ".join(labels)


def list_evidence(db_path, root, *, hostname_root=None, q="", kind="", file_format="", scope="", analyst="", start="", end="", limit=25, offset=0, after=""):
    from datetime import date
    for value in (start,end):
        if value and (len(value)!=10 or date.fromisoformat(value).isoformat()!=value):
            raise ValueError('Use YYYY-MM-DD dates')
    if start and end and start>end:
        raise ValueError('Start date must not follow end date')
    if kind not in {
        "", "scan", "import", "device", "arkime_sessions", "arkime_summary",
        "hostname",
    }:
        raise ValueError("Choose a supported evidence type")
    if not 1 <= limit <= 100 or offset < 0:
        raise ValueError("Invalid page range")
    matching_keys = format_keys(file_format) if file_format else []
    parts = []
    coverage = "Device index unavailable. Restart NCT to rebuild navigation metadata."
    with connect_database(Path(db_path), read_only=True) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        require_retirement_authority(db)
        tables = _tables(db)
        db.execute("""CREATE TEMP TABLE hostname_catalog(
            evidence_id TEXT PRIMARY KEY, saved_at TEXT, title TEXT, actor TEXT,
            scope_id TEXT, source_label TEXT, file_keys TEXT
        )""")
        db.executemany(
            "INSERT INTO hostname_catalog VALUES (?,?,?,?,?,?,?)",
            _hostname_catalog(hostname_root, db),
        )
        if "scan_runs" in tables:
            scope_sql = "(SELECT scope_id FROM scan_run_scope_contexts c WHERE c.run_id=r.run_id)" if "scan_run_scope_contexts" in tables else "NULL"
            scan_active, scan_active_parameters = active_encounter_sql(
                NMAP_SCAN_RUN, "r.run_id",
            )
            # Derive keys only from allowlisted roles in the recorded artifact
            # list. Never use a manifest-supplied URL or expand one row per file.
            scan_keys = ",".join(f"'{key}'" for key in SCAN_FILES)
            parts.append(f"""SELECT 'scan:'||r.run_id id,'scan' kind,r.run_id source_id,r.created_at saved_at,
            COALESCE(json_extract(m,'$.display_name'),json_extract(m,'$.name'),r.run_id) title,r.operator_name actor,
            json_array(
                json(CASE WHEN json_type(m,'$.saved_networks')='array' THEN json_extract(m,'$.saved_networks')
                WHEN json_type(m,'$.target_selection.saved_networks')='array' THEN json_extract(m,'$.target_selection.saved_networks') ELSE '[]' END),
                json(CASE WHEN json_type(m,'$.targets')='array' THEN json_extract(m,'$.targets')
                WHEN json_type(m,'$.target_selection.manual_targets')='array' THEN json_extract(m,'$.target_selection.manual_targets') ELSE '[]' END)
            ) network,
            COALESCE({scope_sql},'') scope_id,CASE WHEN json_valid(manifest_json) AND json_type(m)='object' THEN r.status ELSE 'Unreadable scan metadata' END status,'' observation_id,
            (SELECT json_group_array(DISTINCT json_extract(f.value,'$.name'))
             FROM json_each(CASE WHEN json_type(m,'$.artifacts')='array'
                                 THEN json_extract(m,'$.artifacts') ELSE '[]' END) f
             WHERE CASE WHEN f.type='object' THEN
                 json_extract(f.value,'$.name') IN ({scan_keys})
                 AND (json_type(f.value,'$.size_bytes') IS NULL OR
                      (json_type(f.value,'$.size_bytes')='integer' AND json_extract(f.value,'$.size_bytes')>0))
                 AND (json_extract(f.value,'$.name')!='pcap'
                      OR COALESCE(json_extract(m,'$.capture_status'),'captured_packets')='captured_packets')
                 AND (json_extract(f.value,'$.name')!='discovery_pcap'
                      OR json_extract(m,'$.discovery_accountability_capture.status')='captured_packets')
             ELSE 0 END) file_keys
            FROM (SELECT *,CASE WHEN json_valid(manifest_json) THEN manifest_json ELSE '{{}}' END m FROM scan_runs) r
            WHERE {scan_active}""")
        else:
            scan_active_parameters = ()
        import_active_parameters = ()
        if "imports" in tables and "artifact_observations" in tables:
            import_active, import_active_parameters = active_encounter_sql(
                NMAP_IMPORT, "o.observation_id",
            )
            parts.append("""SELECT 'import:'||o.observation_id,'import',o.sha256,o.observed_at,
            COALESCE(o.original_filename,i.filename,o.observation_id),COALESCE(o.actor,''),'','',
            CASE WHEN i.sha256 IS NULL THEN 'Incomplete import record — source access unavailable' ELSE 'Retained import' END,o.observation_id,
            CASE WHEN i.sha256 IS NULL THEN '[]' ELSE json_array('xml') END
            FROM artifact_observations o LEFT JOIN imports i ON i.sha256=o.sha256 WHERE o.source_kind='nmap_import' AND """ + import_active)
            legacy = "WHERE NOT EXISTS (SELECT 1 FROM artifact_observations o WHERE o.sha256=i.sha256 AND o.source_kind='nmap_import')"
            parts.append(f"SELECT 'import-legacy:'||i.sha256,'import',i.sha256,i.imported_at,i.filename,'','','','Legacy import','',json_array('xml') FROM imports i {legacy}")
        arkime_active_parameters = ()
        if "arkime_imports" in tables:
            arkime_active, arkime_active_parameters = active_encounter_sql(
                ARKIME_SESSIONS_IMPORT, "a.import_id",
            )
            parts.append(f"""SELECT 'arkime-sessions:'||a.import_id,'arkime_sessions',a.import_id,a.imported_at,
            'Arkime Sessions · '||a.operator_sensor,a.actor,a.query_start||' through '||a.query_end,a.scope_id,
            'Retained traffic evidence · '||a.returned_count||' rows',a.observation_id,json_array('json')
            FROM arkime_imports a WHERE {arkime_active}""")
        arkime_summary_active_parameters = ()
        if "arkime_summary_imports" in tables:
            summary_active, arkime_summary_active_parameters = active_encounter_sql(
                ARKIME_SUMMARY_IMPORT, "a.import_id",
            )
            parts.append(f"""SELECT 'arkime-summary:'||a.import_id,'arkime_summary',a.import_id,a.imported_at,
            'Arkime Summary · '||a.operator_sensor,a.actor,a.query_start||' through '||a.query_end,a.scope_id,
            'Retained traffic summary · '||a.returned_count||' rows',a.observation_id,json_array('csv')
            FROM arkime_summary_imports a WHERE {summary_active}""")
        hostname_active, hostname_active_parameters = active_encounter_sql(
            HOSTNAME_EVIDENCE_UPLOAD, "h.evidence_id",
        )
        parts.append(f"""SELECT 'hostname:'||h.evidence_id,'hostname',h.evidence_id,h.saved_at,
        h.title,h.actor,h.source_label,h.scope_id,
        CASE WHEN h.source_label='Reviewed VyOS IPv4 lease table' THEN 'Retained VyOS lease table'
             WHEN h.source_label='Reviewed VyOS IPv4 neighbor table' THEN 'Retained VyOS neighbor table'
             WHEN h.scope_id='' THEN 'Retained hostname server evidence' ELSE 'Retained Arkime DNS answers' END,
        '',h.file_keys FROM hostname_catalog h
        WHERE {hostname_active}""")
        device_attached = False
        try:
            if index_path(db_path).is_symlink() or str(index_path(db_path).resolve()) in FAILED:
                raise ValueError("Unsafe index")
            db.execute("ATTACH DATABASE ? AS library", (index_path(db_path).resolve().as_uri()+"?mode=ro",))
            meta = db.execute("SELECT binding,ready FROM library.meta WHERE id=1").fetchone()
            if not meta or meta[0] != binding(db_path, root) or not meta[1]:
                raise ValueError("Incomplete index")
            device_attached = True
            coverage = "Device metadata indexed at startup and updated by NCT. External file changes require a restart."
        except Exception:
            pass
        if device_attached:
            authority_join = "LEFT JOIN device_collection_authority a ON a.run_id=d.run_id" if "device_collection_authority" in tables else ""
            status = "CASE WHEN a.state='preparing' THEN 'Preparing — not available' ELSE d.status END" if authority_join else "d.status"
            files = "CASE WHEN a.state='preparing' THEN '[]' ELSE d.file_keys END" if authority_join else "d.file_keys"
            where = "AND COALESCE(a.state,'')!='deleted'" if authority_join else ""
            device_active, device_active_parameters = active_encounter_sql(
                DEVICE_COLLECTION, "d.run_id",
            )
            device_scope = "(SELECT s.scope_id FROM device_scope_assignments s WHERE s.run_id=d.run_id AND s.authority_revision=a.revision ORDER BY s.revision DESC LIMIT 1)" if authority_join and 'device_scope_assignments' in tables else "''"
            parts.append(f"""SELECT 'device:'||d.run_id,'device',d.run_id,d.saved_at,d.title,d.actor,d.target,COALESCE({device_scope},''),
            {status},d.observation_id,{files} FROM library.devices d {authority_join}
            WHERE d.operation!='ssh_preflight' {where} AND {device_active}""")
        else:
            device_active_parameters = ()
        if not parts:
            return {"items": [], "total": 0, "unassigned_count": 0, "limit": limit, "offset": offset, "device_coverage": coverage}
        # Latest explicit observation assignment overrides unknown; preferences never assign scope.
        union = ' UNION ALL '.join(parts)
        assignment = "(SELECT s.scope_id FROM artifact_scope_assignments s WHERE e.kind='import' AND s.artifact_observation_id=e.observation_id ORDER BY s.revision DESC LIMIT 1)" if "artifact_scope_assignments" in tables else "NULL"
        clauses, args = [], []
        native_scopes = _CURRENT_VYOS_SCOPES.format(encounter="catalog.source_id") if "hostname_vyos_bindings" in tables else ""
        unassigned = "scope_id=''" + (
            f" AND (kind!='hostname' OR NOT EXISTS({native_scopes}))" if native_scopes else ""
        )
        if scope == '__unknown__':
            clauses.append(unassigned)
        elif scope:
            clauses.append(f"(scope_id=? OR (kind='hostname' AND ? IN ({native_scopes})))" if native_scopes else "scope_id=?")
            args.extend([scope, scope] if native_scopes else [scope])
        for clause, value in [("kind=?",kind),("actor LIKE ? ESCAPE '\\'", '%'+analyst.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%' if analyst else ''),("substr(saved_at,1,10)>=?",start),("substr(saved_at,1,10)<=?",end)]:
            if value:
                clauses.append(clause); args.append(value)
        if matching_keys:
            placeholders = ",".join("?" for _ in matching_keys)
            clauses.append(f"EXISTS (SELECT 1 FROM json_each(catalog.file_keys) WHERE value IN ({placeholders}))")
            args.extend(matching_keys)
        if q:
            # Keep literal searches on the original saved-name/CIDR and target
            # text. Only the returned page gets the condensed display labels.
            clauses.append("""instr(lower(title||' '||CASE WHEN kind='scan' THEN
                COALESCE((SELECT group_concat(COALESCE(json_extract(CASE WHEN j.type='object' THEN j.value ELSE '{}' END,'$.name'),'')
                    ||' '||COALESCE(json_extract(CASE WHEN j.type='object' THEN j.value ELSE '{}' END,'$.cidr'),''),' · ')
                    FROM json_each(catalog.network,'$[0]') j),'')
                ||' '||COALESCE((SELECT group_concat(j.value,' · ') FROM json_each(catalog.network,'$[1]') j
                    WHERE j.type='text'),'')
                ELSE network END||' '||source_id),lower(?))>0""")
            args.append(q)
        cte = f"WITH sources(id,kind,source_id,saved_at,title,actor,network,scope_id,status,observation_id,file_keys) AS ({union}), catalog AS (SELECT e.id,e.kind,e.source_id,e.saved_at,e.title,e.actor,e.network,COALESCE({assignment},e.scope_id) scope_id,e.status,e.observation_id,e.file_keys FROM sources e)"
        conditions = " WHERE "+' AND '.join(clauses) if clauses else ""
        retirement_args = [
            *scan_active_parameters,
            *import_active_parameters,
            *arkime_active_parameters,
            *arkime_summary_active_parameters,
            *hostname_active_parameters,
            *device_active_parameters,
        ]
        # Count retained encounters before paging, under the same filters and retirement rules.
        total, unassigned_count = db.execute(
            cte + f" SELECT count(*), count(*) FILTER (WHERE {unassigned}) FROM catalog" + conditions,
            [*retirement_args, *args],
        ).fetchone()
        page_conditions, page_args = conditions, list(args)
        if after:
            cursor = json.loads(after)
            if not isinstance(cursor,list) or len(cursor)!=2 or any(not isinstance(v,str) or len(v)>600 for v in cursor):
                raise ValueError('Invalid page cursor')
            page_conditions += (' AND ' if conditions else ' WHERE ')+"(saved_at<? OR (saved_at=? AND id>?))"
            page_args += [cursor[0],cursor[0],cursor[1]]
        rows = [dict(r) for r in db.execute(
            cte+" SELECT * FROM catalog"+page_conditions+
            " ORDER BY saved_at DESC,id ASC LIMIT ? OFFSET ?",
            [*retirement_args, *page_args, limit+1, offset],
        )]
        more=len(rows)>limit
        rows=rows[:limit]
        next_cursor = json.dumps([rows[-1]['saved_at'],rows[-1]['id']]) if more else ''
        scopes = {r[0]:r[1] for r in db.execute("SELECT scope_id,label FROM network_scopes")} if "network_scopes" in tables else {}
        cached = {r['source_id']:dict(db.execute('SELECT * FROM library.devices WHERE run_id=?',(r['source_id'],)).fetchone()) for r in rows if r['kind']=='device'}
        snapshots = {}
        for run in cached:
            authority = db.execute('SELECT * FROM device_collection_authority WHERE run_id=?',(run,)).fetchone() if 'device_collection_authority' in tables else None
            assignments = [tuple(r) for r in db.execute('SELECT * FROM device_scope_assignments WHERE run_id=? ORDER BY authority_revision,revision',(run,))] if 'device_scope_assignments' in tables else []
            snapshots[run] = (dict(authority) if authority else None,assignments)
    for row in rows:
        keys = json.loads(row.pop("file_keys") or "[]")
        row["formats"] = [] if row["kind"] == "device" else formats_for(keys)
        row["attachments"] = []
        row['source_family'] = {
            'scan': NMAP_SCAN_RUN,
            'import': NMAP_IMPORT,
            'device': DEVICE_COLLECTION,
            'arkime_sessions': ARKIME_SESSIONS_IMPORT,
            'arkime_summary': ARKIME_SUMMARY_IMPORT,
            'hostname': HOSTNAME_EVIDENCE_UPLOAD,
        }[row['kind']]
        row['encounter_id'] = (
            row['observation_id'] if row['kind'] == 'import' else row['source_id']
        )
        row['assignment_url'] = ''
        row['retire_eligible'] = bool(row['encounter_id'])
        row['scope_name'] = scopes.get(row['scope_id'],row['scope_id']) or 'Unknown / unassigned'
        row['actor'] = row['actor'] or 'Unknown'
        row['saved_at'] = row['saved_at'] or 'Unknown'
        if row['kind'] == 'scan':
            row['network'] = _scan_network(row['network'])
        row['network'] = row['network'][:2500] or 'Unknown / not recorded'
        sid = quote(row['source_id'], safe='')
        if row['kind']=='device':
            if not RUN.fullmatch(row['source_id']):
                row['status']='Unsafe source identity'
                row['detail_url']=row['analysis_url']=row['download_url']=''
                continue
            current = metadata(Path(root)/row['source_id']/'manifest.json')
            if current['digest'] != cached[row['source_id']]['digest'] or not current['digest']:
                row['status'] = 'Metadata changed / unavailable — restart to refresh catalog'
                row['detail_url'] = row['analysis_url'] = row['download_url'] = ''
                coverage = 'Device metadata changed outside the catalog. Results may be incomplete; restart NCT to rebuild.'
                continue
            from app.device_collection_authority import PFSENSE_STATE_UPLOAD, require_available_collection
            try:
                raw=read_manifest_bytes(Path(root)/row['source_id']/'manifest.json')
                if hashlib.sha256(raw).hexdigest()!=cached[row['source_id']]['digest']:
                    raise ValueError('Source metadata changed during catalog read')
                manifest=json.loads(raw)
                require_available_collection(Path(db_path),row['source_id'],manifest=manifest)
                with connect_database(Path(db_path),read_only=True) as fresh:
                    fresh.row_factory=sqlite3.Row
                    fresh.execute('BEGIN')
                    require_active_encounter(
                        fresh,
                        source_family=DEVICE_COLLECTION,
                        encounter_id=row['source_id'],
                    )
                    a=fresh.execute('SELECT * FROM device_collection_authority WHERE run_id=?',(row['source_id'],)).fetchone() if 'device_collection_authority' in tables else None
                    assignments=[tuple(r) for r in fresh.execute('SELECT * FROM device_scope_assignments WHERE run_id=? ORDER BY authority_revision,revision',(row['source_id'],))] if 'device_scope_assignments' in tables else []
                    if (dict(a) if a else None,assignments)!=snapshots[row['source_id']]:
                        raise ValueError('Source context changed; refresh catalog')
                    if a and 'device_scope_assignments' in tables and manifest.get('operation') != PFSENSE_STATE_UPLOAD:
                        from app.device_observations import reviewable_device_authority
                        try:
                            reviewable_device_authority(fresh, row['source_id'])
                        except (KeyError, ValueError):
                            pass  # The collection may still be waiting for reusable analysis.
                        else:
                            row['assignment_url'] = f'/device-config?assignmentRun={sid}#deviceHistory'
            except (ValueError, OSError):
                row['status'] = 'Unavailable / authority requires review'
                row['detail_url'] = row['analysis_url'] = row['download_url'] = ''
                continue
            row["formats"] = formats_for(keys)
            row['detail_url'] = f'/api/device-configs/{sid}'
            row['analysis_url'] = f'/device-analysis?run={sid}#deviceEvidencePicker'
            if manifest.get("operation") == PFSENSE_STATE_UPLOAD:
                row['analysis_url'] = ''
                row['status'] = 'Retained pfSense state file for Map NAT comparison'
            row['download_url'] = ''  # Detail lists protected, allowlisted original files.
        elif row['kind']=='scan':
            if row['status'] != 'Unreadable scan metadata':
                row['status'] = SCAN_STATUS_LABELS.get(
                    row['status'], row['status'].replace('_', ' ').strip().title()
                )
            row['detail_url'] = f'/api/scan-runs/{sid}'
            row['analysis_url'] = f'/analysis?run={sid}'
            row['download_url'] = f'/api/scan-runs/{sid}/artifacts/xml' if 'xml' in keys else ''
            row["attachments"] = [
                {"label": label, "url": f"/api/scan-runs/{sid}/artifacts/{key}"}
                for key, (_, label) in SCAN_FILES.items() if key != "xml" and key in keys
            ]
        elif row['kind']=='import':
            row['detail_url'] = f'/api/imports/{sid}'
            row['analysis_url'] = ''  # Shared bytes do not establish selected encounter context.
            if row['observation_id'] and 'xml' in keys:
                observation = quote(row['observation_id'], safe='')
                row['assignment_url'] = f'/analysis?assignmentObservation={observation}#xmlImport'
            row['download_url'] = '' if row['status'].startswith('Incomplete import record') else f'/api/imports/{sid}/raw'
        elif row['kind']=='arkime_sessions':
            row['detail_url'] = f'/api/arkime/imports/{sid}'
            row['analysis_url'] = f'/arkime?analyze={sid}#arkimeTrafficAnalysis'
            row['download_url'] = f'/api/arkime/imports/{sid}/raw'
        elif row['kind']=='arkime_summary':
            row['detail_url'] = f'/api/arkime/summary-imports/{sid}'
            row['analysis_url'] = f'/arkime?analyze={sid}#arkimeTrafficAnalysis'
            row['download_url'] = f'/api/arkime/summary-imports/{sid}/raw'
        else:
            row['detail_url'] = ''
            row['analysis_url'] = (f"/hostnames?scope={quote(row['scope_id'], safe='')}#arkimeDnsEvidence"
                                   if row['scope_id'] else '/hostnames#serverEvidence')
            if row['status'] in {'Reviewed DHCP export', 'Reviewed ARP export'}:
                row['analysis_url'] = '/hostnames#scopedHostnameReview'
            elif row['status'] in {'Retained VyOS lease table', 'Retained VyOS neighbor table'}:
                row['analysis_url'] = f'/hostnames?vyos={sid}#scopedHostnameReview'
            row['download_url'] = f'/api/hostnames/evidence/{sid}/file'
            if "pcap" in keys:
                row["attachments"].append({
                    "label": "Accountability capture (PCAP)",
                    "url": f"/api/hostnames/evidence/{sid}/accountability",
                })
    return {"items":rows,"total":total,"unassigned_count":unassigned_count,"limit":limit,"offset":offset,"next_cursor":next_cursor,"scopes":[{'id':k,'label':v} for k,v in scopes.items()],"device_coverage":coverage}
