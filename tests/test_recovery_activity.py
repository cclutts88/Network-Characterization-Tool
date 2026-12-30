import copy
from pathlib import Path
import sqlite3
import sys
import json
from types import SimpleNamespace

import pytest

from test_update_recovery_console import planned_host, host_module


def test_reviewed_restore_fences_two_tabs_and_retries(tmp_path, monkeypatch):
    host, _ = planned_host(tmp_path)
    state = host.read()
    host.phase(state, "interrupted", candidate_may_have_written=True, backup_at=12)
    handler = object.__new__(host_module.Handler)
    handler.server = SimpleNamespace(host=host, launch_only=False)
    handler.headers = {"Authorization": "Bearer " + host.token("analyst", "session", 60)}
    handler.path = "/rollback"
    handler.command = "POST"
    body = {"confirm": "RESTORE"}
    handler.json_body = lambda: body
    deferred, starts = [], []
    monkeypatch.setattr(host_module.threading, "Thread", lambda target, daemon: SimpleNamespace(start=lambda: deferred.append(target)))

    def restore(plan, actor):
        assert host.mutex.locked() and host.worker_guard.locked()
        starts.append(plan["id"])
        host.phase(plan, "awaiting_restore_sign_in")

    monkeypatch.setattr(host, "restore", restore)
    assert host.public()["recovery_action"] == "restore"
    with pytest.raises(ValueError, match="Recovery changed"):
        handler.handle_request()
    body["confirm"] = "RECOVER REVIEWED"
    with pytest.raises(ValueError, match="Recovery changed"):
        handler.handle_request()
    body["recovery_revision"] = host.public()["recovery_revision"]
    for action in (None, "resume"):
        body["recovery_action"] = action
        with pytest.raises(ValueError, match="Recovery changed"):
            handler.handle_request()
    body["recovery_action"] = "restore"
    for change in ({"backup_at": 15}, {"id": "replacement"}, {"phase": "failed"}):
        body["recovery_revision"] = host.public()["recovery_revision"]
        state.update(change)
        host_module.save(host.current, state)
        before = host.current.read_bytes()
        with pytest.raises(ValueError, match="Recovery changed"):
            handler.handle_request()
        assert before == host.current.read_bytes() and not deferred
    body["recovery_revision"] = host.public()["recovery_revision"]
    assert handler.handle_request() == {"accepted": True}
    with pytest.raises(ValueError, match=host_module.RECOVERY_BUSY):
        handler.handle_request()
    assert len(deferred) == 1
    deferred.pop()()
    assert not host.mutex.locked() and not host.worker_guard.locked()
    with pytest.raises(ValueError, match="Recovery changed"):
        handler.handle_request()
    assert starts == ["replacement"] and not deferred
    body["recovery_revision"] = host.public()["recovery_revision"]
    monkeypatch.setattr(host_module.threading, "Thread", lambda **kw: None)
    with pytest.raises(AttributeError):
        handler.handle_request()
    assert not host.mutex.locked() and not host.worker_guard.locked()


def test_accepted_apply_reports_preflight_refusal_without_changing_plan(tmp_path, monkeypatch):
    host, _ = planned_host(tmp_path)
    state = host.read()
    plan = host.current.read_bytes()
    image = host.root / state["id"] / "release" / "image.tar"
    image.write_bytes(b"changed since validation")
    deferred = []
    monkeypatch.setattr(host_module.threading, "Thread", lambda target, daemon: SimpleNamespace(start=lambda: deferred.append(target)))
    handler = object.__new__(host_module.Handler)
    handler.server = SimpleNamespace(host=host, launch_only=False)
    handler.headers = {"Authorization": "Bearer " + host.token("analyst", "session", 60)}
    handler.path = "/apply"
    handler.command = "POST"
    handler.json_body = lambda: {"plan_digest": state["plan_digest"]}

    accepted = handler.handle_request()
    assert accepted["accepted"] is True
    assert "apply_rejection" not in host.public()
    assert len(deferred) == 1
    with pytest.raises(ValueError, match="already handling a maintenance request"):
        handler.handle_request()
    assert len(deferred) == 1
    deferred[0]()

    handler.path = "/status"
    handler.command = "GET"
    result = handler.handle_request()["operation"]
    assert result["apply_rejection"] == {
        "attempt": accepted["attempt"],
        "detail": "Staged image changed after validation",
    }
    assert result["phase"] == "validated"
    assert host.current.read_bytes() == plan
    assert not host.worker_guard.locked()


def test_activity_throttles_durable_checkpoints_and_preserves_phase_events(tmp_path, monkeypatch):
    host, _ = planned_host(tmp_path)
    state = host.read()
    events = (host.root / (state['id'] + '.events.jsonl')).read_bytes()
    clock = [100.0]
    monkeypatch.setattr(host_module.time, 'time', lambda: clock[0])
    host.activity(state, 'copy', 'Copying', completed=0, total=100, unit='bytes')
    initial = host.current.read_bytes()
    clock[0] = 101
    for n in range(1, 100):
        host.activity(state, 'copy', 'Copying', completed=n, total=100, unit='bytes')
    assert host.current.read_bytes() == initial
    clock[0] = 102
    host.activity(state, 'copy', 'Copying', completed=99, total=100, unit='bytes')
    saved = host.read()
    assert saved['phase'] == 'validated' and saved['plan_digest'] == 'd' * 64
    assert saved['activity']['started_at'] == 100
    assert saved['activity']['updated_at'] == 102
    assert saved['activity']['completed'] == 99
    host.activity(state, 'copy', 'Copying', completed=100, total=100, unit='bytes', force=True)
    assert host.read()['activity']['completed'] == 100
    assert (host.root / (state['id'] + '.events.jsonl')).read_bytes() == events


def test_old_activity_cannot_overwrite_a_newer_phase_or_operation(tmp_path):
    host, _ = planned_host(tmp_path)
    stale = host.read()
    host.phase(host.read(), 'interrupted')
    before = host.current.read_bytes()
    with pytest.raises(ValueError, match='no longer belongs'):
        host.activity(stale, 'copy', 'Copying', force=True)
    assert host.current.read_bytes() == before


def test_interruption_keeps_last_measurement_but_ends_working_indicator(tmp_path):
    host, _ = planned_host(tmp_path)
    state = host.read()
    host.activity(state, 'copy', 'Copying', completed=10, total=20, unit='files')
    host.phase(state, 'interrupted')
    reloaded = host_module.Host(host.config, host.engine)
    assert reloaded.public()['activity']['completed'] == 10
    assert reloaded.public()['activity']['active'] is False


def test_backup_progress_measures_real_bytes_and_verifies_exact_contents(tmp_path):
    host, _ = planned_host(tmp_path)
    staged = host.read()
    assert 'checklist_completed_at' not in host.public()
    staged['checklist_completed_at'] = {'upload': 100, 'validate': 101}
    host_module.save(host.current, staged)
    (host.data / 'large.bin').write_bytes(b'abc' * 1024**2)
    before = {p.name:p.read_bytes() for p in host.data.iterdir() if p.is_file()}
    checkpoints = []
    original = host.activity
    def record(state, step, label, **kwargs):
        result = original(state, step, label, **kwargs)
        if kwargs.get('force'):
            checkpoints.append(copy.deepcopy(state['activity']))
        return result
    host.activity = record
    host.apply('d' * 64, 'fixture')
    state = host.read()
    assert state['backup_verified'] and state['evidence_verified']
    assert state['phase'] == 'awaiting_sign_in'
    saved = host.public()['checklist_completed_at']
    keys = ('upload', 'validate', 'apply', 'stop', 'backup', 'verify_backup', 'install', 'evidence')
    assert set(saved) == set(keys)
    assert [saved[key] for key in keys] == sorted(saved.values())
    assert saved['evidence'] == state['updated_at']
    measured = [x for x in checkpoints if x['step'] in {'backup_create','backup_extract','backup_hash'} and x.get('completed') == x.get('total')]
    assert {x['step'] for x in measured} == {'backup_create','backup_extract','backup_hash'}
    assert next(x for x in measured if x['step']=='backup_create')['total'] == sum(map(len,before.values()))
    assert (host.data/'large.bin').read_bytes() == before['large.bin']
    assert state['activity']['active'] is False


@pytest.mark.parametrize('marker,expected', [(False,'original_reconciliation'),(None,'original_restart_unknown_history')])
def test_recovery_reports_original_restart_without_claiming_backup_swap(tmp_path, marker, expected):
    host, _ = planned_host(tmp_path)
    state = host.read()
    if marker is not None:
        state['candidate_may_have_written'] = marker
    host.phase(state, 'interrupted')
    host.rollback('fixture')
    state = host.read()
    assert state['completion_kind'] == expected
    assert state['recovery_outcome'] == {'backup_swapped':False,'later_evidence_preserved':False}
    assert 'without a backup data swap' in state['detail']
    assert not state.get('backup_verified')


def test_actual_restore_reports_swap_and_preserved_later_evidence(tmp_path):
    host, _ = planned_host(tmp_path)
    host.fail_candidate = True
    host.apply('d'*64,'fixture')
    state = host.read()
    assert state['completion_kind'] == 'backup_restore'
    assert state['recovery_outcome'] == {'backup_swapped':True,'later_evidence_preserved':True}
    assert state['quarantine_path']


def test_status_projection_is_read_only_and_does_not_expose_runtime_configuration(tmp_path):
    host, engine = planned_host(tmp_path)
    before = host.current.read_bytes()
    value = host.public()
    assert value['recovery_guidance'] == 'unknown'
    assert 'original' not in value and 'manifest' not in value
    runtime = host.runtime_status()
    assert runtime['available'] and runtime['running'] is True
    assert set(runtime) == {'available','observed_at','running','status'}
    assert host.current.read_bytes() == before
    engine.items['old']['Id'] = 'unrelated'
    assert host.runtime_status()['available'] is False
    engine.items.clear()
    assert host.runtime_status()['available'] is False


def test_progress_failure_never_bypasses_apply_fencing(tmp_path, monkeypatch):
    host, engine = planned_host(tmp_path)
    def fail(*a, **k):
        raise OSError('fixture display checkpoint failed')
    monkeypatch.setattr(host, 'activity', fail)
    with pytest.raises(OSError):
        host.apply('d'*64,'fixture')
    assert engine.inspect('old')['State']['Running']
    assert not engine.exists('new')


def test_final_restart_keeps_active_progress_until_readiness_finishes(tmp_path, monkeypatch):
    host, _ = planned_host(tmp_path)
    host.apply('d'*64, 'fixture')
    state = host.read()
    host.phase(state, 'release_intent', verified_runtime_id='new',
               verified_result_phase='complete', controller_sign_in_verified=True)
    observed = []
    def readiness(*args, **kwargs):
        saved = host.public()
        observed.append(saved)
        assert saved['activity']['active'] is True
        assert saved['activity']['step'] == 'final_restart'
        assert saved['phase'] == 'release_intent'
    monkeypatch.setattr(host, 'verify_health', readiness)
    host.finalize(state)
    assert observed
    assert host.read()['phase'] == 'complete'
    assert host.read()['activity']['active'] is False


def test_check_messages_are_numeric_bounded_and_do_not_authorize_work(tmp_path, monkeypatch):
    host, _ = planned_host(tmp_path)
    state = host.read()
    send = host.check_progress(state, "backup_compare", "Checking restored backup", 48000)
    clock = [100]
    monkeypatch.setattr(host_module.time, "time", lambda: clock[0])
    send(b"NCT-CHECK files 12000 600000")
    saved = host.read()
    assert saved["activity"]["completed"] == 12000
    assert saved["activity"]["total"] == 48000
    assert "12,000 of 48,000" in saved["activity"]["label"]
    clock[0] += 40
    for invalid in (b"NCT-CHECK files 12000 600000", b"NCT-CHECK listing 1 0",
                    b"NCT-CHECK files 11999 800000", b"NCT-CHECK files 13000 1",
                    b"NCT-CHECK files -1 0", b"NCT-CHECK files 48000 900000 /secret",
                    b"NCT-CHECK files 48000 " + b"9"*1000, b"unknown\xff"):
        send(invalid)
    assert host.read() == saved
    send(b"NCT-CHECK files 12000 5000000")
    assert "5,000,000 bytes" in host.read()["activity"]["label"]
    clock[0] += 3
    send(b"NCT-CHECK files 48001 7000000")
    assert "total" not in host.read()["activity"]
    send(b"NCT-CHECK database 48001 7000000")
    assert "database" in host.read()["activity"]["label"]
    assert not host.read().get("backup_verified")
    assert host.read()["phase"] == saved["phase"]


def test_attached_checker_output_is_unchanged_and_progress_is_private(tmp_path):
    script = Path(__file__).parents[1] / "scripts/nct-range-data-check.py"
    (tmp_path / "sensitive-name").write_bytes(b"x" * (1024**2 + 11))
    with sqlite3.connect(tmp_path / "analyzer.db") as db:
        db.execute("CREATE TABLE sample (id INTEGER)")
    for mode in ("active", "snapshot"):
        args = [sys.executable, str(script), mode, "--root", str(tmp_path), "--immutable"]
        normal = host_module.run(["env", "-u", "NCT_CHECK_PROGRESS", *args])
        records = []
        observed = host_module.run(["env", "NCT_CHECK_PROGRESS=1", *args], progress=records.append)
        assert normal == observed
        assert records[-1].startswith(b"NCT-CHECK database ")
        assert b"sensitive-name" not in b"".join(records)
        if mode == "snapshot":
            assert len(json.loads(normal)["restore_files"]) == 2
            assert any(line.startswith(b"NCT-CHECK files ") for line in records)
        else:
            assert json.loads(normal) == []


def test_attached_progress_handles_split_records_and_respects_limits():
    records = []
    program = """import os,time
os.write(2,b'NCT-CHECK listing 2 0\\nNCT-CHECK fi')
time.sleep(.16)
os.write(2,b'les 1 42\\npartial')
print('inventory')
"""
    args = [sys.executable, "-c", program]
    assert host_module.run(args, progress=records.append).strip() == "inventory"
    assert records == [b"NCT-CHECK listing 2 0", b"NCT-CHECK files 1 42"]
    with pytest.raises(ValueError, match="output limit"):
        host_module.run(args, progress=records.append, max_output_bytes=10)
    with pytest.raises(ValueError, match="timed out"):
        host_module.run(args, progress=records.append, timeout=.03)
    with pytest.raises(host_module.HostCommandFailed) as failure:
        host_module.run([*args[:2], program + "raise SystemExit(42)"], progress=records.append)
    assert failure.value.returncode == 42


@pytest.mark.parametrize("fail", [False, True])
def test_large_verification_syncs_completed_batches_before_comparison(tmp_path, monkeypatch, fail):
    host, _ = planned_host(tmp_path)
    state = host.read()
    monkeypatch.setattr(host_module, "VERIFICATION_BATCH_ENTRIES", 4)
    for n in range(12):
        (host.data / str(n)).write_bytes(b"")
    count = len(list(host.data.rglob("*")))
    steps = []
    def sync(path):
        assert path.name == "nct-backup-verification-" + state["id"]
        entries = len(list(path.rglob("*")))
        activity = host.read()["activity"]
        assert activity["label"] == f"Writing verification copy to disk — {entries:,} entries extracted"
        assert activity["step"] == "backup_extract" and "completed" not in activity
        assert not host.read().get("backup_verified")
        steps.append(entries)
        if fail:
            raise OSError("injected batch failure")
    monkeypatch.setattr(host_module, "sync_restored_filesystem", sync)
    if fail:
        with pytest.raises(OSError, match="injected batch failure"):
            host.backup(state)
        assert steps == [4] and not state.get("backup_verified")
        assert (host.data / "evidence.xml").read_bytes() == b"original exact bytes"
        steps.clear()
        fail = False
    host.backup(state)
    assert steps == list(range(4, count, 4))
    assert state["backup_verified"]
    assert not list(host.data.parent.glob("nct-backup-verification-*"))


def test_candidate_start_reports_each_boundary_before_evidence(tmp_path, monkeypatch):
    host, engine = planned_host(tmp_path)
    command = engine.command
    messages = []

    def observe():
        saved = host.public()
        assert saved['phase'] == 'candidate_start_intent'
        assert host.read()['candidate_may_have_written'] is True
        activity = saved['activity']
        assert activity['active'] and activity['step'] == 'start'
        assert 'total' not in activity
        assert 'install' not in saved.get('checklist_completed_at', {})
        messages.append(activity['label'])

    def start(*args):
        if args == ('start', 'new') and not messages:
            observe()
        return command(*args)

    def wait(url, accept):
        if host.public()['activity']['step'] == 'start':
            observe()
        value = dict(status='ok', build_id='candidate', build_commit='b' * 40)
        assert accept(value)
        return value

    monkeypatch.setattr(engine, 'command', start)
    monkeypatch.setattr(host, 'wait_url', wait)
    monkeypatch.setattr(host, 'verify_health', host_module.Host.verify_health.__get__(host))
    host.apply('d' * 64, 'fixture')
    assert messages == [
        'Starting the installed release with collection paused',
        'Checking the installed build and health',
        'Build and health verified — checking readiness',
    ]
    assert host.public()['phase'] == 'awaiting_sign_in'
    assert not host.public()['activity']['active']


@pytest.mark.parametrize("fail_checkpoint", [False, True])
def test_stopped_work_progress_tracks_preparation(tmp_path, monkeypatch, fail_checkpoint):
    host, _ = planned_host(tmp_path)
    seen = []
    now = host_module.time.time()
    monkeypatch.setattr(host_module.time, "time", lambda: now)
    checkpoint, helper = host.checkpoint, host.helper

    def observe():
        item = host.public()["activity"]
        assert item["active"] and item["step"] == "saved_data" and "total" not in item
        seen.append((item["updated_at"] - item["started_at"], item["label"]))

    def prepare(image):
        nonlocal now
        if host.read()["phase"] == "fence_intent":
            observe()
            now += 22
            if fail_checkpoint:
                raise ValueError("database still busy")
        checkpoint(image)

    def check(image, mode, **kwargs):
        nonlocal now
        if mode == "active" and host.read()["phase"] == "fence_intent":
            observe()
            now += 22
            kwargs["progress"](b"NCT-CHECK folders 1 0")
            observe()
        return helper(image, mode, **kwargs)

    monkeypatch.setattr(host, "checkpoint", prepare)
    monkeypatch.setattr(host, "helper", check)
    host.apply("d" * 64, "fixture")
    expected = [(0, "NCT stopped — preparing the database for backup")]
    if fail_checkpoint:
        assert "database still busy" in host.read()["apply_failure"]["detail"]
    else:
        assert host.read()["phase"] == "awaiting_sign_in"
        expected.extend([
            (22, "Database ready — starting the unfinished-work check"),
            (44, "Checking unfinished work — folders visited · 1"),
        ])
    assert seen == expected


def test_installed_evidence_reports_real_boundaries_during_slow_preparation(tmp_path, monkeypatch):
    host, engine = planned_host(tmp_path)
    seen = []
    now = host_module.time.time()
    monkeypatch.setattr(host_module.time, 'time', lambda: now)
    stop, checkpoint, helper = host.stop_exact, host.checkpoint, host.helper

    def observe():
        saved = host.public()
        item = saved['activity']
        assert saved['phase'] == 'candidate_start_intent'
        assert item['step'] == 'evidence' and item['active'] and 'total' not in item
        seen.append((item['label'], item['updated_at'], item['started_at']))

    def slow_stop(target):
        nonlocal now
        if target['Id'] == 'new':
            observe()
            now += 6
        stop(target)

    def slow_checkpoint(image):
        nonlocal now
        if host.read()['phase'] == 'candidate_start_intent':
            assert not engine.inspect('new')['State']['Running']
            observe()
            now += 15
        checkpoint(image)

    def slow_helper(image, mode, **kwargs):
        nonlocal now
        if host.read()['phase'] == 'candidate_start_intent':
            assert mode == 'snapshot'
            observe()
            now += 10
            kwargs['progress'](b'NCT-CHECK listing 1 0')
            observe()
        return helper(image, mode, **kwargs)

    monkeypatch.setattr(host, 'stop_exact', slow_stop)
    monkeypatch.setattr(host, 'checkpoint', slow_checkpoint)
    monkeypatch.setattr(host, 'helper', slow_helper)
    host.apply('d' * 64, 'fixture')
    assert host.read()['phase'] == 'awaiting_sign_in'
    assert [t - start for _, t, start in seen] == [0, 6, 21, 31]
    assert [label for label, _, _ in seen] == [
        'Stopping the new NCT release for a read-only evidence check',
        'NCT stopped — preparing the database for verification',
        'Starting the installed evidence checker',
        'Checking installed evidence — items listed · 1',
    ]


@pytest.mark.parametrize('failure', ['stop_exact', 'checkpoint', 'verify_evidence', 'verify_health'])
def test_failed_installed_check_never_prompts_for_update_sign_in(tmp_path, monkeypatch, failure):
    host, _ = planned_host(tmp_path)
    method = getattr(host, failure)
    labels = []
    activity = host.activity

    def record(state, step, label, **kwargs):
        if step == 'evidence':
            labels.append(label)
        return activity(state, step, label, **kwargs)

    def fail(*args, **kwargs):
        if labels and host.read()['phase'] == 'candidate_start_intent':
            raise ValueError('installed check failure')
        return method(*args, **kwargs)

    monkeypatch.setattr(host, 'activity', record)
    monkeypatch.setattr(host, failure, fail)
    host.apply('d' * 64, 'fixture')
    saved = host.read()
    assert saved['phase'] == 'awaiting_restore_sign_in'
    assert saved['apply_failure']['detail'] == 'installed check failure'
    assert not saved['activity']['active']
    assert (host.data / 'evidence.xml').read_bytes() == b'original exact bytes'
    if failure != 'verify_health':
        assert not any('Evidence matched' in label for label in labels)
    else:
        assert labels[-1] == 'Checking that NCT is ready for sign-in'


def test_guide_distinguishes_checkpoints_from_success():
    guide = (Path(__file__).parents[1] / "app/how_nct_works_ui.py").read_text()
    assert "The Guide scrolls separately" in guide
    assert "watch the file count and bytes read" in guide
    assert "entries include files and folders" in guide
    assert "Database and registered evidence checks can follow" in guide
    assert "prepares the database and starts the evidence checker" in guide
    assert "restarts NCT with collection paused" in guide
