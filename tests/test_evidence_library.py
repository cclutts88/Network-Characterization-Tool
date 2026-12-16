import json
from pathlib import Path
import sqlite3

import pytest

from app import evidence_library as lib
from app.evidence_retirement import (
    EvidenceRetirementAdapter,
    EvidenceRetirementError,
    init_evidence_retirement_storage,
    retire_evidence,
)
from app.evidence_retirement_sources import (
    ARKIME_SESSIONS_IMPORT,
    ARKIME_SUMMARY_IMPORT,
    DEVICE_COLLECTION,
    HOSTNAME_EVIDENCE_UPLOAD,
    NMAP_IMPORT,
    NMAP_SCAN_RUN,
)


@pytest.fixture
def store(tmp_path):
    p=tmp_path/'analyzer.db'; root=tmp_path/'device-configs'; root.mkdir()
    with sqlite3.connect(p) as db:
        db.executescript('''CREATE TABLE scan_runs(run_id TEXT PRIMARY KEY,created_at TEXT,status TEXT,operator_name TEXT,manifest_json TEXT);
        CREATE TABLE imports(sha256 TEXT PRIMARY KEY,filename TEXT,stored_path TEXT,imported_at TEXT,metadata_json TEXT);
        CREATE TABLE artifact_observations(observation_id TEXT,sha256 TEXT,source_kind TEXT,observed_at TEXT,original_filename TEXT,actor TEXT);
        CREATE TABLE network_scopes(scope_id TEXT,label TEXT);
        CREATE TABLE scan_run_scope_contexts(run_id TEXT,scope_id TEXT);
        CREATE TABLE artifact_scope_assignments(artifact_observation_id TEXT,scope_id TEXT,revision INTEGER);
        CREATE TABLE device_collection_authority(run_id TEXT,state TEXT,revision INTEGER,artifact_observation_id TEXT,
        artifact_sha256 TEXT,retained_filename TEXT,selection_contract TEXT,semantic_manifest_json TEXT,
        semantic_manifest_sha256 TEXT,created_at TEXT,activated_at TEXT,deleted_at TEXT);
        CREATE TABLE device_scope_assignments(run_id TEXT,authority_revision INTEGER,scope_id TEXT,revision INTEGER);
        INSERT INTO network_scopes VALUES ('scope','Office');''')
    init_evidence_retirement_storage(p)
    return p,root


def retire_for_catalog(path, source_family, encounter_id):
    adapter = EvidenceRetirementAdapter(
        lambda _db, value: {"encounter_id": value},
        lambda _db, _value: None,
    )
    return retire_evidence(
        path,
        source_family=source_family,
        encounter_id=encounter_id,
        actor="catalog-test",
        reason="incorrect retained encounter",
        adapter=adapter,
    )


def device(root, run='a'*32, **fields):
    path=root/run/'manifest.json'; path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(dict(run_id=run,created_at='2026-11-02T12:00:00+00:00',operation='manual_upload',status='uploaded',operator='Alice',device_name='Router',**fields)))
    return path


def scan(p, run, status='completed', **changes):
    manifest=dict(name='Office scan',saved_networks=[dict(name='Office Servers',cidr='10.2.0.0/24')],targets=['10.2.0.0/24'])
    manifest.update(changes)
    with sqlite3.connect(p) as db:
        db.execute('INSERT INTO scan_runs VALUES (?,?,?,?,?)',(run,'2026-11-02T12:00:00+00:00',status,'Bob',json.dumps(manifest)))


@pytest.mark.parametrize(
    ('stored', 'shown'),
    [
        ('completed', 'Completed'),
        ('completed_without_nmap', 'Finished without Nmap'),
        ('cancelled', 'Cancelled'),
        ('awaiting_fallback_approval', 'Waiting for fallback approval'),
    ],
)
def test_scan_statuses_use_operator_language(store, stored, shown):
    p, root = store
    scan(p, 's', status=stored)
    row = lib.list_evidence(p, root, kind='scan')['items'][0]
    assert row['status'] == shown
    assert stored not in row['status']


@pytest.mark.parametrize(("saved", "targets", "label"), [
    ([{"name": "Office", "cidr": "10.2.0.0/24"}], [], "Office 10.2.0.0/24"),
    ([], ["10.2.0.0/24", "10.2.0.0/24", "gateway"], "10.2.0.0/24 · gateway"),
    ([{"name": "Office", "cidr": "10.2.0.0/24"}], ["10.2.0.0/24"], "Office 10.2.0.0/24"),
    ([{"name": "Office", "cidr": "10.2.0.0/24"}, {"name": "Lab", "cidr": "10.2.0.0/24"},
      {"name": "Branch", "cidr": "10.2.0.0/25"}],
     ["10.2.0.0/25", "10.2.0.0/24", "10.2.0.1", "2001:db8::/64", "gateway"],
     "Office / Lab 10.2.0.0/24 · Branch 10.2.0.0/25 · 10.2.0.1 · 2001:db8::/64 · gateway"),
])
def test_scan_labels_preserve_sources_and_cursor(store, saved, targets, label):
    p, root = store
    scan(p, "a", saved_networks=saved, targets=targets)
    scan(p, "b", saved_networks=None, targets=None,
         target_selection={"saved_networks": saved, "manual_targets": targets})
    with sqlite3.connect(p) as db:
        db.executemany("INSERT INTO scan_run_scope_contexts VALUES (?, 'scope')", [("a",), ("b",)])
        original = db.execute("SELECT * FROM scan_runs").fetchall()
    cursor = ""
    for run in ("a", "b"):
        page = lib.list_evidence(p, root, kind="scan", analyst="bob", scope="scope",
                                 q="10.2.0.0/24", limit=1, after=cursor)
        assert page["total"] == 2
        row, = page["items"]
        assert row["network"] == label
        assert (row["encounter_id"], row["scope_name"], row["actor"]) == (run, "Office", "Bob")
        cursor = page["next_cursor"]
    assert not cursor
    for network in saved:
        phrase = f"{network['name']} {network['cidr']}"
        assert lib.list_evidence(p, root, q=phrase)["total"] == 2
    with sqlite3.connect(p) as db:
        assert db.execute("SELECT * FROM scan_runs").fetchall() == original


def test_state_upload_keeps_original_without_configuration_analysis(store):
    p, root = store
    path = device(root)
    manifest = json.loads(path.read_text())
    manifest.update(operation="pfsense_state_upload", status="retained")
    path.write_text(json.dumps(manifest))
    lib.rebuild_device_index(p, root)
    row, = lib.list_evidence(p, root, kind="device", q=manifest["run_id"])["items"]
    assert "pfSense state file" in row["status"]
    assert row["detail_url"] == "/api/device-configs/" + manifest["run_id"]
    assert not row["analysis_url"]


def test_uploaded_device_search_retains_filename_and_device_name(store):
    p,root=store
    device(root,source_filename='uploaded-config.txt')
    lib.rebuild_device_index(p,root)
    for term in ('uploaded-config.txt','Router'):
        result=lib.list_evidence(p,root,kind='device',q=term)
        assert result['total']==1
        assert result['items'][0]['source_id']=='a'*32
        assert result['items'][0]['title']=='uploaded-config.txt — Router'


def test_all_sources_encounters_filters_and_legacy(store):
    p,root=store; device(root); scan(p,'s')
    with sqlite3.connect(p) as db:
        db.execute("INSERT INTO scan_run_scope_contexts VALUES ('s','scope')")
        db.execute("INSERT INTO imports VALUES ('hash','file.xml','/data/imports/file.xml','2026-11-01','{}')")
        db.execute("INSERT INTO imports VALUES ('old','old.xml','/data/imports/old.xml','2026-10-01','{}')")
        for i in ['one','two']:
            db.execute('INSERT INTO artifact_observations VALUES (?,?,?,?,?,?)',(i,'hash','nmap_import','2026-11-01',i+'.xml','Carol'))
        db.execute("INSERT INTO artifact_scope_assignments VALUES ('one','scope',1)")
    lib.rebuild_device_index(p,root)
    result=lib.list_evidence(p,root)
    assert result['total']==5
    assert lib.list_evidence(p,root,file_format='xml')['total']==3
    assert lib.list_evidence(p,root,file_format='xml',scope='scope')['total']==1
    assert len({r['id'] for r in result['items']})==5
    assert lib.list_evidence(p,root,q='Office Servers')['total']==1
    assert lib.list_evidence(p,root,q='10.2.0.0/24')['total']==1
    assert lib.list_evidence(p,root,scope='scope')['total']==2
    assert lib.list_evidence(p,root,analyst='carol')['total']==2
    assert lib.list_evidence(p,root,start='2026-11-02',end='2026-11-02')['total']==2
    assert not [r for r in result['items'] if r['kind']=='import' and r['analysis_url']]


def test_get_read_only_and_no_directory_walk(store,monkeypatch):
    p,root=store; device(root); scan(p,'s'); lib.rebuild_device_index(p,root)
    before={x:x.read_bytes() for x in [p,lib.index_path(p)]}
    monkeypatch.setattr(Path,'iterdir',lambda *a:pytest.fail('GET walked directory'))
    lib.list_evidence(p,root)
    assert all(x.read_bytes()==b for x,b in before.items())


def test_cursor_ties_and_concurrent_new_record(store):
    p,root=store; [scan(p,x) for x in ['b','c','d']]; lib.rebuild_device_index(p,root)
    first=lib.list_evidence(p,root,limit=2)
    scan(p,'a')
    second=lib.list_evidence(p,root,limit=2,after=first['next_cursor'])
    assert [x['source_id'] for x in first['items']+second['items']]==['b','c','d']


def test_legacy_unreadable_missing_and_authority_preparing_deleted(store):
    p,root=store; device(root); b=device(root,'b'*32); b.write_text('{bad')
    (root/('c'*32)).mkdir()
    with sqlite3.connect(p) as db:
        db.execute('INSERT INTO device_collection_authority(run_id,state,revision) VALUES (?,?,?)',('a'*32,'preparing',1))
    lib.rebuild_device_index(p,root)
    rows=lib.list_evidence(p,root)['items']
    assert len(rows)==3
    assert next(r for r in rows if r['source_id']=='a'*32)['status']=='Unavailable / authority requires review'
    with sqlite3.connect(p) as db:
        db.execute("UPDATE device_collection_authority SET state='deleted'")
    assert lib.list_evidence(p,root)['total']==2


def test_publication_and_interrupted_publication(store):
    p,root=store; path=device(root); lib.rebuild_device_index(p,root)
    with lib.device_metadata_publication(p,root,path):
        v=json.loads(path.read_text()); v['device_name']='Updated'; path.write_text(json.dumps(v))
    assert lib.list_evidence(p,root,q='Updated')['total']==1
    with pytest.raises(RuntimeError):
        with lib.device_metadata_publication(p,root,path):
            raise RuntimeError('crash')
    assert 'unavailable' in lib.list_evidence(p,root)['device_coverage']
    lib.rebuild_device_index(p,root)
    assert lib.list_evidence(p,root)['total']==1


def test_failed_baseline_cannot_be_promoted_by_one_publication(store):
    p,root=store; path=device(root); lib.rebuild_device_index(p,root)
    with sqlite3.connect(lib.index_path(p)) as db:
        db.execute('UPDATE meta SET baseline=0,ready=0')
    with lib.device_metadata_publication(p,root,path): pass
    assert lib.list_evidence(p,root)['total']==0


def test_changed_visible_metadata_not_silently_trusted(store):
    p,root=store; path=device(root); lib.rebuild_device_index(p,root)
    path.write_text('{}')
    result=lib.list_evidence(p,root)
    assert 'changed' in result['items'][0]['status']
    assert not result['items'][0]['analysis_url']


def test_root_binding_and_bad_page(store):
    p,root=store; device(root); lib.rebuild_device_index(p,root)
    assert lib.list_evidence(p,root/'other')['total']==0
    for args in [dict(kind='bad'),dict(limit=101),dict(offset=-1),dict(after='[1,2]')]:
        with pytest.raises(ValueError): lib.list_evidence(p,root,**args)


def test_metadata_allowlist_size_identity_and_secrets(store):
    p,root=store; path=device(root,password='secret',commands=['secret'],key_path='/secret')
    lib.rebuild_device_index(p,root)
    assert b'secret' not in lib.index_path(p).read_bytes()
    path.write_bytes(b'x'*(lib.MAX_MANIFEST+1))
    assert 'limit' in lib.metadata(path)['status']


def test_index_failure_does_not_break_source_publication(store,monkeypatch):
    p,root=store; path=device(root); lib.rebuild_device_index(p,root)
    original=lib.connect_database
    def fail_index(db_path,**kwargs):
        if Path(db_path)==lib.index_path(p) and not kwargs.get('read_only'):
            raise OSError('disk full')
        return original(db_path,**kwargs)
    monkeypatch.setattr(lib,'connect_database',fail_index)
    with lib.device_metadata_publication(p,root,path):
        path.write_text('{}')
    assert path.read_text()=='{}'
    assert lib.list_evidence(p,root)['total']==0


def test_new_legacy_after_startup_and_scope_revision(store):
    p,root=store; lib.rebuild_device_index(p,root)
    path=root/('b'*32)/'manifest.json'; path.parent.mkdir()
    with lib.device_metadata_publication(p,root,path):
        path.write_text(json.dumps(dict(run_id='b'*32,operation='configuration_pull',status='failed')))
    assert lib.list_evidence(p,root,kind='device')['total']==1
    with sqlite3.connect(p) as db:
        db.execute('INSERT INTO device_collection_authority(run_id,state,revision) VALUES (?,?,?)',('b'*32,'preparing',2))
        db.execute('INSERT INTO device_scope_assignments VALUES (?,?,?,?)',('b'*32,1,'oldscope',1))
        db.execute('INSERT INTO device_scope_assignments VALUES (?,?,?,?)',('b'*32,2,'scope',1))
    assert lib.list_evidence(p,root,scope='oldscope')['total']==0
    assert lib.list_evidence(p,root,scope='scope')['total']==1


def test_failed_rebuild_no_later_false_complete(store,monkeypatch):
    p,root=store; path=device(root); lib.rebuild_device_index(p,root)
    original=lib.metadata
    monkeypatch.setattr(lib,'metadata',lambda *a:(_ for _ in ()).throw(OSError('failure')))
    lib.rebuild_device_index(p,root)
    monkeypatch.setattr(lib,'metadata',original)
    with lib.device_metadata_publication(p,root,path): pass
    assert lib.list_evidence(p,root)['total']==0


def test_malformed_scan_and_dates(store):
    p,root=store; scan(p,'s',saved_networks=['bad',None,7])
    assert lib.list_evidence(p,root)['total']==1
    with sqlite3.connect(p) as db: db.execute("UPDATE scan_runs SET manifest_json='broken'")
    assert lib.list_evidence(p,root)['items'][0]['status']=='Unreadable scan metadata'
    for args in [dict(start='no'),dict(start='2026-02-30'),dict(start='2026-02-03',end='2026-02-01')]:
        with pytest.raises(ValueError): lib.list_evidence(p,root,**args)


@pytest.mark.parametrize('bad',['invalid scalar',17,{},None])
@pytest.mark.parametrize('nested',[False,True])
def test_malformed_saved_network_types_do_not_break_catalog(store,bad,nested):
    p,root=store
    scan(p,'s',**({'saved_networks':None,'target_selection':{'saved_networks':bad,'manual_targets':bad}} if nested else {'saved_networks':bad,'targets':bad}))
    assert lib.list_evidence(p,root)['total']==1


def test_authority_change_between_page_and_action_suppresses_actions(store,monkeypatch):
    from app import device_collection_authority as authority
    p,root=store; device(root); lib.rebuild_device_index(p,root)
    def changed(*a,**k):
        with sqlite3.connect(p) as db:
            db.execute('INSERT INTO device_collection_authority(run_id,state,revision) VALUES (?,?,?)',('a'*32,'active',2))
    monkeypatch.setattr(authority,'require_available_collection',changed)
    row=lib.list_evidence(p,root)['items'][0]
    assert not row['analysis_url']


def test_repeated_startup_index_is_outside_retained_data(store):
    p,root=store; device(root); scan(p,'s')
    before={str(f.relative_to(p.parent)):f.read_bytes() for f in p.parent.rglob('*') if f.is_file()}
    lib.rebuild_device_index(p,root); lib.rebuild_device_index(p,root)
    after={str(f.relative_to(p.parent)):f.read_bytes() for f in p.parent.rglob('*') if f.is_file()}
    assert before==after
    assert not lib.index_path(p).resolve().is_relative_to(p.parent.resolve())
    assert lib.list_evidence(p,root)['total']==2


def test_special_manifest_does_not_block_index(store):
    import os
    if not hasattr(os,'mkfifo'): pytest.skip('FIFO test requires POSIX')
    p,root=store; path=device(root); path.unlink(); os.mkfifo(path)
    lib.rebuild_device_index(p,root)
    result=lib.list_evidence(p,root)
    assert result['total']==1
    assert not result['items'][0]['download_url']


def test_orphan_import_observation_is_visible_without_unsafe_source_link(store):
    p,root=store
    with sqlite3.connect(p) as db:
        db.execute("INSERT INTO artifact_observations VALUES ('orphan','missing','nmap_import','2026-11-02','Retained-incomplete.xml','Alice')")
    row=lib.list_evidence(p,root)['items'][0]
    assert row['id']=='import:orphan' and 'Incomplete' in row['status']
    assert not row['download_url']


def test_retired_sources_are_hidden_and_active_same_content_import_remains(store):
    p, root = store
    device(root, 'a' * 32)
    device(root, 'b' * 32)
    scan(p, 'retired-scan')
    scan(p, 'active-scan')
    with sqlite3.connect(p) as db:
        db.execute(
            "INSERT INTO imports VALUES ('same','same.xml','/data/imports/same.xml','2026-11-01','{}')"
        )
        db.executemany(
            'INSERT INTO artifact_observations VALUES (?,?,?,?,?,?)',
            [
                ('retired-import', 'same', 'nmap_import', '2026-11-01', 'one.xml', 'Alice'),
                ('active-import', 'same', 'nmap_import', '2026-11-02', 'two.xml', 'Alice'),
            ],
        )
    lib.rebuild_device_index(p, root)
    retire_for_catalog(p, NMAP_SCAN_RUN, 'retired-scan')
    retire_for_catalog(p, NMAP_IMPORT, 'retired-import')
    retire_for_catalog(p, DEVICE_COLLECTION, 'a' * 32)

    result = lib.list_evidence(p, root)

    assert {item['source_id'] for item in result['items']} == {
        'active-scan', 'same', 'b' * 32,
    }
    imports = [item for item in result['items'] if item['kind'] == 'import']
    assert [item['id'] for item in imports] == ['import:active-import']

    retire_for_catalog(p, NMAP_IMPORT, 'active-import')
    assert lib.list_evidence(p, root, kind='import')['total'] == 0


def test_common_catalog_lists_and_filters_arkime_and_hostname_encounters(store):
    p, root = store
    hostname_root = p.parent / 'hostname-evidence'
    evidence_id = 'e' * 32
    upload = hostname_root / evidence_id
    upload.mkdir(parents=True)
    (upload / 'manifest.json').write_text(json.dumps({
        'evidence_id': evidence_id,
        'filename': 'dns-export.csv',
        'stored_name': 'uploaded-dns-export.csv',
        'imported_by': 'Dana',
        'imported_at': '2026-11-03T10:00:00+00:00',
        'records': [],
    }))
    (upload / 'uploaded-dns-export.csv').write_text('ip,hostname\n')
    with sqlite3.connect(p) as db:
        db.executescript('''
        CREATE TABLE arkime_imports(import_id TEXT PRIMARY KEY,observation_id TEXT,
          scope_id TEXT,scope_label TEXT,scope_version INTEGER,operator_sensor TEXT,
          query_start TEXT,query_end TEXT,returned_count INTEGER,imported_at TEXT,actor TEXT);
        CREATE TABLE arkime_summary_imports(import_id TEXT PRIMARY KEY,observation_id TEXT,
          scope_id TEXT,scope_label TEXT,scope_version INTEGER,operator_sensor TEXT,
          query_start TEXT,query_end TEXT,returned_count INTEGER,imported_at TEXT,actor TEXT);
        INSERT INTO arkime_imports VALUES
          ('sessions','arkime-observation','scope','Office',1,'sensor-a','2026-11-03T08:00:00+00:00',
           '2026-11-03T09:00:00+00:00',4,'2026-11-03T09:05:00+00:00','Alice');
        INSERT INTO arkime_summary_imports VALUES
          ('summary','summary-observation','scope','Office',1,'sensor-b','2026-11-03T08:00:00+00:00',
           '2026-11-03T09:00:00+00:00',2,'2026-11-03T09:06:00+00:00','Bob');
        ''')

    result = lib.list_evidence(p, root, hostname_root=hostname_root)
    assert {item['kind'] for item in result['items']} == {
        'arkime_sessions', 'arkime_summary', 'hostname',
    }
    assert lib.list_evidence(
        p, root, hostname_root=hostname_root, kind='hostname', q='dns-export',
    )['total'] == 1
    assert lib.list_evidence(
        p, root, hostname_root=hostname_root, scope='scope',
    )['total'] == 2

    assert lib.list_evidence(p, root, hostname_root=hostname_root, file_format="csv")["total"] == 2
    assert lib.list_evidence(p, root, hostname_root=hostname_root, file_format="json")["total"] == 1
    assert lib.list_evidence(p, root, hostname_root=hostname_root, file_format="csv", kind="arkime_summary")["total"] == 1

    retire_for_catalog(p, ARKIME_SESSIONS_IMPORT, 'sessions')
    retire_for_catalog(p, ARKIME_SUMMARY_IMPORT, 'summary')
    retire_for_catalog(p, HOSTNAME_EVIDENCE_UPLOAD, evidence_id)
    assert lib.list_evidence(
        p, root, hostname_root=hostname_root,
    )['total'] == 0


def test_catalog_fails_closed_without_complete_retirement_authority(store):
    p, root = store
    scan(p, 'scan')
    with sqlite3.connect(p) as db:
        db.execute('DROP TABLE evidence_retirement_events')

    with pytest.raises(EvidenceRetirementError, match='authority is unavailable'):
        lib.list_evidence(p, root)


def test_imports_are_withheld_when_observation_storage_is_unavailable(store):
    p, root = store
    with sqlite3.connect(p) as db:
        db.execute(
            "INSERT INTO imports VALUES ('legacy','legacy.xml','/data/imports/legacy.xml','2026-11-01','{}')"
        )
        db.execute('DROP TABLE artifact_observations')

    assert lib.list_evidence(p, root, kind='import')['total'] == 0


def test_device_retirement_between_catalog_snapshot_and_actions_suppresses_links(
    store, monkeypatch,
):
    from app import device_collection_authority as authority

    p, root = store
    device(root, 'a' * 32)
    lib.rebuild_device_index(p, root)

    def retire_during_action_check(*_args, **_kwargs):
        retire_for_catalog(p, DEVICE_COLLECTION, 'a' * 32)

    monkeypatch.setattr(
        authority, 'require_available_collection', retire_during_action_check,
    )
    row = lib.list_evidence(p, root)['items'][0]

    assert row['status'] == 'Unavailable / authority requires review'
    assert not row['detail_url']
    assert not row['analysis_url']
    assert not row['download_url']


def test_unassigned_count_obeys_filters_and_retirement_before_paging(store):
    p, root = store
    for run in ("a", "b", "c"):
        scan(p, run)
    with sqlite3.connect(p) as db:
        db.execute("INSERT INTO scan_run_scope_contexts VALUES ('a','scope')")
    page = lib.list_evidence(p, root, limit=1)
    assert page["total"] == 3 and page["unassigned_count"] == 2
    assert lib.list_evidence(p, root, scope="scope")["unassigned_count"] == 0
    assert lib.list_evidence(p, root, scope="__unknown__")["total"] == 2
    retire_for_catalog(p, NMAP_SCAN_RUN, "b")
    assert lib.list_evidence(p, root)["unassigned_count"] == 1


def test_file_formats_select_encounters_before_paging_and_keep_safe_links(store):
    from app.poc import ARTIFACT_FILES
    p, root = store
    scan(p, "a", artifacts=[{"name": "manifest"}, {"name": "stdout"}])
    for run in ("b", "c"):
        scan(p, run, artifacts=[
            {"name": "pcap", "download_url": "https://invalid.example"},
            {"name": "xml"}, {"name": "tcp_xml"}, {"name": "pcap"},
            {"name": "discovery_pcap"}, {"name": "../file"}, "bad", None,
        ], discovery_accountability_capture={"status": "captured_packets"})
    options = dict(kind="scan", q="Office Servers", file_format="pcap", limit=1)
    first = lib.list_evidence(p, root, **options)
    second = lib.list_evidence(p, root, after=first["next_cursor"], **options)
    assert first["total"] == second["total"] == 2
    assert not second["next_cursor"]
    rows = first["items"] + second["items"]
    assert [r["source_id"] for r in rows] == ["b", "c"]
    assert set(rows[0]["formats"]) == {"pcap", "xml"}
    assert rows[0]["download_url"] == "/api/scan-runs/b/artifacts/xml"
    assert [x["url"] for x in rows[0]["attachments"]] == [
        "/api/scan-runs/b/artifacts/" + name
        for name in ("tcp_xml", "pcap", "discovery_pcap")
    ]
    assert {key for key, (_, mime) in ARTIFACT_FILES.items()
            if mime in ("application/xml", "application/vnd.tcpdump.pcap")} == set(lib.SCAN_FILES)
    assert lib.list_evidence(p, root, file_format="xml")["total"] == 2
    assert lib.list_evidence(p, root, file_format="json")["total"] == 0
    assert lib.list_evidence(p, root, file_format="other")["total"] == 0
    retire_for_catalog(p, NMAP_SCAN_RUN, "b")
    assert lib.list_evidence(p, root, **options)["total"] == 1


def test_capture_failures_and_missing_files_are_not_advertised(store):
    p, root = store
    scan(p, "a", capture_status="failed", artifacts=[
        {"name": "pcap"}, {"name": "discovery_pcap"}, {"name": "xml", "size_bytes": 0},
    ])
    scan(p, "b", artifacts={"pcap": {"name": "pcap"}})
    scan(p, "d", artifacts=[{"name": "pcap", "size_bytes": "0"}, {"name": "xml", "size_bytes": -1}])
    scan(p, "c", name="capture.pcap", artifacts=["pcap", {"name": "capture_stderr"}])
    assert lib.list_evidence(p, root, file_format="pcap")["total"] == 0
    assert lib.list_evidence(p, root, file_format="xml")["total"] == 0
    for row in lib.list_evidence(p, root)["items"]:
        assert row["formats"] == [] and not row["attachments"] and not row["download_url"]


def test_device_file_roles_and_publication_without_get_walk(store, monkeypatch):
    p, root = store
    state = device(root)
    state.write_text(json.dumps(dict(run_id="a"*32, operation="pfsense_state_upload", status="retained")))
    (state.parent / "uploaded-state.txt").write_text("state")
    configuration = device(root, "b"*32, source_filename="b"*75 + ".json.backup")
    (configuration.parent / ("uploaded-" + "b"*75 + ".json")).write_text("config")
    (configuration.parent / "accountability.pcap").write_bytes(b"x"*80)
    device(root, "c"*32)
    lib.rebuild_device_index(p, root)
    extra = root / ("d"*32) / "manifest.json"
    extra.parent.mkdir()
    (extra.parent / ("uploaded-" + "d"*80)).write_text("{}")
    with lib.device_metadata_publication(p, root, extra):
        device(root, "d"*32, source_filename="d"*90 + ".JsOn")
    monkeypatch.setattr(Path, "glob", lambda *a: pytest.fail("Catalog GET walked the device directory"))
    def matches(fmt):
        return [row["source_id"] for row in lib.list_evidence(p, root, file_format=fmt)["items"]]
    assert matches("state") == ["a"*32]
    assert matches("config") == ["b"*32, "d"*32]
    assert matches("pcap") == ["b"*32]
    assert matches("json") == ["d"*32]
    assert matches("xml") == []
    assert lib.list_evidence(p, root, kind="device")["total"] == 4


def test_hostname_formats_and_optional_capture(store):
    p, root = store
    base = p.parent / "hostname-evidence"
    for letter, suffix in (("a", "JSON"), ("b", "txt"), ("c", "csv")):
        folder = base / (letter * 32)
        folder.mkdir(parents=True)
        original = "source." + suffix
        (folder / "manifest.json").write_text(json.dumps({
            "filename": original, "stored_name": "uploaded-" + original,
            "evidence_id": folder.name, "accountability_filename": "optional.pcapng",
        }))
        if letter != "c":
            (folder / ("uploaded-" + original)).write_text("saved")
        if letter == "a":
            (folder / "accountability.pcap").write_bytes(b"capture")
    def matches(fmt):
        return lib.list_evidence(p, root, hostname_root=base, file_format=fmt)["items"]
    assert matches("csv") == []
    assert len(matches("other")) == 1
    assert matches("json") == matches("pcap")
    row, = matches("pcap")
    assert row["attachments"][0]["url"] == "/api/hostnames/evidence/" + "a"*32 + "/accountability"


def test_scan_capture_route_uses_only_recorded_allowlisted_file(store):
    from app.poc import artifact_path, run_directory
    p, root = store
    run_id = "a" * 32
    manifest = {"run_id": run_id, "artifacts": [None, "bad", {}, {"name": "pcap", "size_bytes": 80}]}
    directory = run_directory(run_id, p.parent)
    directory.mkdir(parents=True)
    capture = directory / "capture.pcap"
    capture.write_bytes(b"x" * 80)
    scan(p, run_id, **manifest)
    row, = lib.list_evidence(p, root, file_format="pcap")["items"]
    link, = row["attachments"]
    assert link["url"] == f"/api/scan-runs/{run_id}/artifacts/pcap"
    assert artifact_path(manifest, link["url"].split("/")[-1], p.parent)[0] == capture
    with pytest.raises(FileNotFoundError):
        artifact_path({**manifest, "artifacts": None}, "pcap", p.parent)
    with pytest.raises(FileNotFoundError):
        artifact_path(manifest, "xml", p.parent)
