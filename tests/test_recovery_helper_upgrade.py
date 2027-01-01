import copy
import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import shlex
import subprocess
import tarfile

import pytest
pytest.importorskip('fcntl')

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import nct_update_host as host_module
from build_nct_range_package import write_manifest

spec = importlib.util.spec_from_file_location('helper_upgrade', Path(__file__).parents[1] / 'scripts/nct-upgrade-recovery.py')
upgrade_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upgrade_module)


class Engine:
    def __init__(self, items, image):
        self.items, self.image, self.commands = items, image, []
    def inspect(self, name):
        return copy.deepcopy(next(v for k,v in self.items.items() if k == name or v['Id'] == name))
    def exists(self, name):
        try:
            return self.inspect(name)
        except StopIteration:
            return None
    def command(self, verb, *args):
        self.commands.append((verb, *args))
        if verb == 'image':
            return json.dumps([self.image])
        key = next(k for k,v in self.items.items() if k == args[0] or v['Id'] == args[0])
        if verb == 'rename':
            self.items[args[1]] = self.items.pop(key)
        elif verb == 'rm':
            del self.items[key]
        elif verb in {'start','stop'}:
            self.items[key]['State']['Running'] = verb == 'start'
        else:
            raise AssertionError(verb)
    def create(self, name, config):
        runtime = copy.deepcopy(config)
        host = runtime.pop('HostConfig')
        if host.get('OomKillDisable') is None:host['OomKillDisable']=False
        self.items[name] = {'Id':'new-console','Image':runtime['Image'], 'Config':runtime, 'HostConfig':host,
                           'Mounts':copy.deepcopy(self.items[next(k for k in self.items if '-before-' in k)]['Mounts']),
                           'State':{'Running':False}}


def fixture(tmp_path, monkeypatch):
    installed, source, state = tmp_path/'installed', tmp_path/'package/scripts', tmp_path/'state'
    for p in (installed, source, state, tmp_path/'deployment'):
        p.mkdir(parents=True)
    (state/'operation.json').write_text(json.dumps({'phase':'complete','id':'retained-operation','controller_sign_in_verified':True}))
    (state/'retained-receipt.json').write_bytes(b'retained receipt')
    config = {'contract':'nct-update-v1','console_image_id':'old-console-image','console_container':'console',
              'container':'nct','state_dir':str(state),'data_dir':str(tmp_path/'data'),
              'launch_socket':str(state/'sockets/launch/launch.sock'),'control_socket':str(state/'sockets/control/control.sock'),
              'maintenance_lock':str(tmp_path/'deployment/maintenance.lock')}
    path = installed/'config.json'
    host_module.save(path, config)
    bindings = []
    for name in (*upgrade_module.FILES,'nct-upgrade-recovery.py','build_nct_range_package.py'):
        (source/name).write_bytes(('new '+name).encode())
        bindings.append({'package':'scripts/'+name,'sha256':host_module.digest_file(source/name)})
        if name in upgrade_module.FILES:
            (installed/name).write_bytes(('old '+name).encode())
    hashes={name:{host_module.digest_file(installed/name)} for name in upgrade_module.FILES}
    monkeypatch.setattr(upgrade_module,'BASE_HASHES',hashes)
    monkeypatch.setattr(upgrade_module,'protected',lambda path,directory=False:Path(path))
    unit = tmp_path/'unit'
    unit.write_text(host_module.recovery_unit('ExecStart=/usr/bin/python3 /opt/nct-recovery/nct_update_host.py --config /opt/nct-recovery/config.json', legacy=True))
    image = {'Id':'sha256:'+'b'*64,'Config':{'Env':['NCT_BUILD_COMMIT='+'c'*40,'NCT_BUILD_ID=new-release']}}
    old_key=(upgrade_module.FRESH_R2,upgrade_module.FRESH_R2_COMMIT)
    monkeypatch.setattr(upgrade_module,'BASELINES',{old_key:{
        'files':hashes,'app_config_digest':image['Id'],'console_config_digest':image['Id']}})
    release = {'contract':'nct-full-range-package-v1','commit':'c'*40,'build_id':'new-release','console_image':'new-console',
               'helper_upgrade_source':{'build_id':old_key[0],'build_commit':old_key[1],
                   'host_sha256':host_module.digest_file(installed/'nct_update_host.py'),
                   'app_image_id':image['Id'],'console_image_id':image['Id']},
               'images':{'new-console':{'archive_config_digest':image['Id']}},'source_bindings':bindings}
    (source.parent/'release.json').write_text(json.dumps(release));write_manifest(source.parent)
    app = {'Id':'app-id','Image':'app-image','State':{'Running':True},'Config':{'Env':['NCT_BUILD_ID='+old_key[0],'NCT_BUILD_COMMIT='+old_key[1]]},'HostConfig':{},
           'Mounts':[{'Type':'bind','Source':str(tmp_path/('server.'+ext)),'Destination':'/run/tls/nct-server.'+ext,'RW':False} for ext in ('crt','key')]}
    app['Mounts'].append({'Type':'bind','Source':config['data_dir'],'Destination':'/data','RW':True})
    mounts = [{'Type':'bind','Source':str(src),'Destination':dst,'RW':rw} for src,dst,rw in (
        (state/'sockets/control','/run/nct-recovery',False),(state/'spool','/staging',True),
        (tmp_path/'server.crt','/run/tls/server.crt',False),(tmp_path/'server.key','/run/tls/server.key',False))]
    console = {'Id':'old-console','Image':'old-console-image','Config':{'Image':'old-console-image','Env':['NCT_BUILD_ID=old-console','NCT_BUILD_COMMIT=old-source','KEEP=retained']},
               'State':{'Running':False},'Mounts':mounts,'HostConfig':{'ReadonlyRootfs':True,'CapDrop':['ALL'],'SecurityOpt':['no-new-privileges:true'],'OomKillDisable':None}}
    engine = Engine({'nct':app,'console':console},image)
    calls = []
    upgrade = upgrade_module.Upgrade(path,source,'new-console',engine=engine,service=calls.append,unit=unit)
    monkeypatch.setattr(upgrade,'check_service',lambda:None)
    monkeypatch.setattr(upgrade,'ready',lambda cfg:None)
    monkeypatch.setattr(upgrade,'image_config_digest',lambda image:engine.image['Id'])
    return upgrade,engine,calls


def test_helper_upgrade_preserves_app_evidence_receipts_and_runtime(tmp_path,monkeypatch):
    upgrade,engine,calls = fixture(tmp_path,monkeypatch)
    app = copy.deepcopy(engine.items['nct'])
    receipt = (upgrade.state/'operation.json').read_bytes()
    upgrade.apply()
    assert engine.items['nct'] == app
    assert (upgrade.state/'operation.json').read_bytes() == receipt
    assert (upgrade.state/'retained-receipt.json').read_bytes() == b'retained receipt'
    assert upgrade.config['console_image_id'] == 'old-console-image'
    assert json.loads(upgrade.path.read_text())['console_image_id'] == engine.image['Id']
    assert json.loads(upgrade.journal_path.read_text())['phase'] == 'complete'
    assert upgrade_module.host_configuration(engine.items['console']['HostConfig']) == upgrade_module.host_configuration(next(v['HostConfig'] for k,v in engine.items.items() if '-before-' in k))
    assert not engine.items['console']['State']['Running']
    assert set(engine.items['console']['Config']['Env']) == {'KEEP=retained','NCT_BUILD_ID=new-release','NCT_BUILD_COMMIT='+'c'*40}
    assert not any(command[1] == 'app-id' for command in engine.commands if len(command)>1)


class PowerLoss(BaseException):
    pass


@pytest.mark.parametrize('condition', ['complete', 'linked', 'unfinished', 'changed_backup', 'conflicting_archive'])
def test_prior_upgrade_journal_is_preserved_before_replacing_current(tmp_path, monkeypatch, condition):
    upgrade, engine, _ = fixture(tmp_path, monkeypatch)
    upgrade.apply()
    prior = upgrade.journal_path
    recorded = json.loads(prior.read_text())
    backup = Path(recorded['backup'])
    plan = {'console': engine.inspect('console'), 'config_sha256': host_module.digest_file(upgrade.path)}
    if condition == 'unfinished':
        recorded['phase'] = 'start_intent'
        host_module.save(prior, recorded)
    elif condition == 'changed_backup':
        (backup/'config.json').write_text('modified')
    payload = prior.read_bytes()
    archived = prior.with_name('helper-upgrade-' + hashlib.sha256(payload).hexdigest() + '.json')
    if condition == 'linked':
        os.link(prior, archived)
    elif condition == 'conflicting_archive':
        archived.write_bytes(payload)
    if condition in {'complete', 'linked'}:
        upgrade.archive_finished_upgrade(plan)
        assert not prior.exists()
        assert archived.read_bytes() == payload
        assert all(host_module.digest_file(backup/n) == h for n,h in recorded['backup_hashes'].items())
    else:
        with pytest.raises(ValueError):
            upgrade.archive_finished_upgrade(plan)
        assert prior.read_bytes() == payload


@pytest.mark.parametrize('phase',['prepared','stop_intent','unit_intent','files_intent','config_intent','console_intent','create_intent','rename_intent','start_intent'])
def test_crash_boundaries_restore_original_helper_console_without_app_changes(tmp_path,monkeypatch,phase):
    upgrade,engine,_ = fixture(tmp_path,monkeypatch)
    app = copy.deepcopy(engine.items['nct'])
    original_unit = upgrade.unit.read_bytes()
    original = {n:(upgrade.path.parent/n).read_bytes() for n in ('config.json',*upgrade_module.FILES)}
    real_phase = upgrade.phase
    def crash(journal,value):
        real_phase(journal,value)
        if value == phase:
            raise PowerLoss()
    monkeypatch.setattr(upgrade,'phase',crash)
    with pytest.raises(PowerLoss):
        upgrade.apply()
    monkeypatch.setattr(upgrade,'phase',real_phase)
    upgrade.rollback()
    assert engine.items['nct'] == app
    assert engine.items['console']['Id'] == 'old-console'
    assert not engine.items['console']['State']['Running']
    assert {n:(upgrade.path.parent/n).read_bytes() for n in original} == original
    assert upgrade.unit.read_bytes() == original_unit
    assert json.loads(upgrade.journal_path.read_text())['phase'] == 'rolled_back'


@pytest.mark.parametrize('change',['unknown_helper','mixed_source','mixed_image','pending_operation','writable_control','wrong_mount','duplicate_mount','capability','privileged','host_network'])
def test_preflight_refuses_unsupported_or_drifted_installation_before_stop(tmp_path,monkeypatch,change):
    upgrade,engine,calls = fixture(tmp_path,monkeypatch)
    console = engine.items['console']
    if change=='unknown_helper':(upgrade.path.parent/'nct_update_host.py').write_bytes(b'unknown')
    elif change=='mixed_source':(upgrade.source/'nct_update_host.py').write_bytes(b'changed')
    elif change=='mixed_image':engine.image['Config']['Env']=['NCT_BUILD_COMMIT=wrong']
    elif change=='pending_operation':(upgrade.state/'operation.json').write_text('{"phase":"awaiting_sign_in"}')
    elif change=='writable_control':console['Mounts'][0]['RW']=True
    elif change=='wrong_mount':console['Mounts'][0]['Source']='/somewhere/else'
    elif change=='duplicate_mount':console['Mounts'][1]=copy.deepcopy(console['Mounts'][0])
    elif change=='capability':console['HostConfig']['CapAdd']=['SYS_ADMIN']
    elif change=='privileged':console['HostConfig']['Privileged']=True
    elif change=='host_network':console['HostConfig']['NetworkMode']='host'
    with pytest.raises(ValueError):upgrade.apply()
    assert 'stop' not in calls and not upgrade.journal_path.exists()
    assert engine.items['nct']['State']['Running']


def test_candidate_drift_halts_rollback_before_removing_unknown_runtime(tmp_path,monkeypatch):
    upgrade,engine,_ = fixture(tmp_path,monkeypatch)
    phase = upgrade.phase
    def crash(journal,value):
        phase(journal,value)
        if value=='start_intent':raise PowerLoss()
    monkeypatch.setattr(upgrade,'phase',crash)
    with pytest.raises(PowerLoss):upgrade.apply()
    monkeypatch.setattr(upgrade,'phase',phase)
    engine.items['console']['Config']['Env']=['DRIFT=1']
    with pytest.raises(ValueError,match='Ambiguous console identity'):upgrade.rollback()
    assert engine.items['console']['Id']=='new-console'


def test_crash_after_create_before_id_receipt_recovers_owned_orphan(tmp_path,monkeypatch):
    upgrade,engine,_ = fixture(tmp_path,monkeypatch)
    create = engine.create
    def crash(name,runtime):
        create(name,runtime)
        raise PowerLoss()
    monkeypatch.setattr(engine,'create',crash)
    with pytest.raises(PowerLoss):upgrade.apply()
    assert 'new_console_id' not in json.loads(upgrade.journal_path.read_text())
    upgrade.rollback()
    assert engine.items['console']['Id'] == 'old-console'
    assert not any('-upgrade-' in name for name in engine.items)


def test_receipt_history_blocks_old_helper_before_stop(tmp_path, monkeypatch):
    upgrade, engine, calls = fixture(tmp_path, monkeypatch)
    phase = upgrade.phase
    def crash(journal, value):
        phase(journal, value)
        if value == "files_intent":
            raise PowerLoss()
    with monkeypatch.context() as changes:
        changes.setattr(upgrade, "phase", crash)
        with pytest.raises(PowerLoss):
            upgrade.apply()
    root = upgrade.state.parent / "retirement-guard"
    (root / "receipt-history").mkdir(parents=True)
    before = list(calls), list(engine.commands), upgrade.path.read_bytes(), upgrade.journal_path.read_bytes()
    with pytest.raises(ValueError, match="Receipt protection blocks"):
        upgrade.rollback()
    assert before == (calls, engine.commands, upgrade.path.read_bytes(), upgrade.journal_path.read_bytes())


def test_missing_backup_hash_refuses_rollback_without_replacing_files(tmp_path,monkeypatch):
    upgrade,engine,_=fixture(tmp_path,monkeypatch)
    phase=upgrade.phase
    def crash(journal,value):
        phase(journal,value)
        if value=='files_intent':raise PowerLoss()
    monkeypatch.setattr(upgrade,'phase',crash)
    with pytest.raises(PowerLoss):upgrade.apply()
    monkeypatch.setattr(upgrade,'phase',phase)
    journal=json.loads(upgrade.journal_path.read_text());del journal['backup_hashes']['nct_update_host.py']
    host_module.save(upgrade.journal_path,journal)
    before={n:(upgrade.path.parent/n).read_bytes() for n in ('config.json',*upgrade_module.FILES)}
    with pytest.raises(ValueError,match='hashes are incomplete'):upgrade.rollback()
    assert {n:(upgrade.path.parent/n).read_bytes() for n in before}==before


@pytest.mark.parametrize('damage',[None,'multiple','oversized'])
def test_new_image_store_runtime_id_is_bound_to_exported_config_bytes(tmp_path,monkeypatch,damage):
    upgrade,engine,_=fixture(tmp_path,monkeypatch)
    payload=b'{"config":{"Env":["NCT_BUILD_ID=bound"]}}'
    def export(verb,*args):
        assert verb=='save' and args[-1]=='sha256:runtime-manifest'
        with tarfile.open(args[1],'w') as archive:
            manifests=[{'Config':'config.json'}]*(2 if damage=='multiple' else 1)
            body=json.dumps(manifests).encode();info=tarfile.TarInfo('manifest.json');info.size=len(body)
            archive.addfile(info,io.BytesIO(body))
            info=tarfile.TarInfo('config.json');data=payload if damage!='oversized' else b'x'*(1024**2+1);info.size=len(data)
            archive.addfile(info,io.BytesIO(data))
    monkeypatch.setattr(engine,'command',export)
    method=upgrade_module.Upgrade.image_config_digest
    if damage:
        with pytest.raises(ValueError):method(upgrade,'sha256:runtime-manifest')
    else:
        assert method(upgrade,'sha256:runtime-manifest')=='sha256:'+hashlib.sha256(payload).hexdigest()


def test_only_equivalent_oom_default_is_normalized():
    normalize=upgrade_module.host_configuration
    assert normalize({'OomKillDisable':None})==normalize({'OomKillDisable':False})
    assert normalize({'OomKillDisable':True})!=normalize({'OomKillDisable':False})
    assert normalize({'ReadonlyRootfs':None})!=normalize({'ReadonlyRootfs':False})


def test_service_check_proves_actual_process_command_and_rejects_wrong_owner(tmp_path,monkeypatch):
    upgrade,_,_=fixture(tmp_path,monkeypatch)
    script=upgrade.path.parent/'nct_update_host.py'
    script.write_text('import time;time.sleep(30)')
    command=[sys.executable,str(script),'--config',str(upgrade.path)]
    upgrade.unit.write_text('ExecStart='+shlex.join(command)+'\n')
    process=subprocess.Popen(command)
    try:
        monkeypatch.setattr(upgrade_module.subprocess,'check_output',lambda *a,**k:str(process.pid).encode())
        upgrade_module.Upgrade.check_service(upgrade)
        upgrade.unit.write_text('ExecStart='+shlex.join([sys.executable,str(script)+'-other','--config',str(upgrade.path)])+'\n')
        with pytest.raises(ValueError,match='reviewed installation paths'):
            upgrade_module.Upgrade.check_service(upgrade)
        upgrade.unit.write_text('ExecStart='+shlex.join(command)+'\n')
        monkeypatch.setattr(upgrade_module.subprocess,'check_output',lambda *a,**k:b'0')
        with pytest.raises(ValueError,match='no running owner'):
            upgrade_module.Upgrade.check_service(upgrade)
    finally:
        process.terminate();process.wait(timeout=5)


@pytest.mark.parametrize("step", ["reload", "rollback_start", "external_change", "unit_backup"])
def test_service_migration_interruption(tmp_path, monkeypatch, step):
    upgrade, engine, calls = fixture(tmp_path, monkeypatch)
    old, new = upgrade.planned_unit()
    reload_unit = upgrade.reload_unit
    phase = upgrade.phase

    def cut_power():
        assert upgrade.unit.read_bytes() == new
        raise PowerLoss()

    def interrupt(journal, value):
        phase(journal, value)
        if value == "rollback_start_intent":
            raise PowerLoss()

    monkeypatch.setattr(upgrade, "reload_unit", cut_power)
    with pytest.raises(PowerLoss):
        upgrade.apply()
    monkeypatch.setattr(upgrade, "reload_unit", reload_unit)
    if step == "rollback_start":
        monkeypatch.setattr(upgrade, "phase", interrupt)
        with pytest.raises(PowerLoss):
            upgrade.rollback()
        monkeypatch.setattr(upgrade, "phase", phase)
    elif step in {"external_change", "unit_backup"}:
        journal = json.loads(upgrade.journal_path.read_text())
        path = upgrade.unit if step == "external_change" else Path(journal["backup"]) / upgrade_module.SERVICE
        path.write_bytes(b"operator change")
        before = calls.copy()
        with pytest.raises(ValueError):
            upgrade.rollback()
        assert path.read_bytes() == b"operator change" and calls == before
        return
    upgrade.rollback()
    assert upgrade.unit.read_bytes() == old
    assert engine.items["console"]["Id"] == "old-console"
    assert json.loads(upgrade.journal_path.read_text())["phase"] == "rolled_back"


def test_unchanged_unit_preserves_previous_journal_format(tmp_path, monkeypatch):
    upgrade, engine, _ = fixture(tmp_path, monkeypatch)
    _, new = upgrade.planned_unit()
    upgrade.unit.write_bytes(new)
    monkeypatch.setattr(upgrade, "reload_unit", lambda: pytest.fail("unexpected unit rewrite"))
    upgrade.apply()
    journal = json.loads(upgrade.journal_path.read_text())
    assert "original_unit_sha256" not in journal and "start_owner" not in journal
    assert upgrade_module.SERVICE not in journal["backup_hashes"]
    upgrade.archive_finished_upgrade({"console": engine.inspect("console"),
                                      "config_sha256": host_module.digest_file(upgrade.path)})
    assert not upgrade.journal_path.exists()


def test_custom_service_preserved_before_stop(tmp_path, monkeypatch):
    upgrade, _, calls = fixture(tmp_path, monkeypatch)
    custom = upgrade.unit.read_bytes() + b"# local override\n"
    upgrade.unit.write_bytes(custom)
    with pytest.raises(ValueError, match="Custom Recovery"):
        upgrade.apply()
    assert not calls and upgrade.unit.read_bytes() == custom and not upgrade.journal_path.exists()


@pytest.mark.parametrize("problem", ["hold", "drop_in", "wrong_path", "unknown_reload"])
@pytest.mark.parametrize("migrate", [True, False])
def test_rollback_admission_precedes_changes(tmp_path, monkeypatch, problem, migrate):
    upgrade, engine, calls = fixture(tmp_path, monkeypatch)
    if not migrate:
        upgrade.unit.write_bytes(upgrade.planned_unit()[1])
    phase = upgrade.phase

    def interrupt(journal, value):
        phase(journal, value)
        if value == "start_intent":
            raise PowerLoss()

    monkeypatch.setattr(upgrade, "phase", interrupt)
    with pytest.raises(PowerLoss):
        upgrade.apply()
    before = copy.deepcopy((engine.items, calls, upgrade.unit.read_bytes(), upgrade.journal_path.read_bytes(),
                            upgrade.path.read_bytes()))
    upgrade.native = True
    hold = tmp_path / "hold"
    monkeypatch.setattr(host_module, "BOOT_HOLD", hold)
    if problem == "hold":
        hold.touch()
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: None)
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: b"252")
    monkeypatch.setattr(upgrade_module, "_service_property", lambda unit, key: {
        "FragmentPath": "other" if problem == "wrong_path" else str(upgrade.unit),
        "DropInPaths": "custom.conf" if problem == "drop_in" else "",
        "NeedDaemonReload": "" if problem == "unknown_reload" else "no"}[key])
    with pytest.raises(ValueError):
        upgrade.rollback()
    assert (engine.items, calls, upgrade.unit.read_bytes(), upgrade.journal_path.read_bytes(),
            upgrade.path.read_bytes()) == before

@pytest.mark.parametrize("changed", [False, True])
def test_interrupted_candidate_bind_order_and_changed_access(tmp_path, monkeypatch, changed):
    upgrade, engine, _ = fixture(tmp_path, monkeypatch)
    binds = ["/z:/staging:rw", "/a:/run/nct-recovery:ro"]
    original = engine.items["console"]
    original["HostConfig"]["Binds"] = list(binds)
    legacy = upgrade_module.fingerprint(original, legacy=True)
    assert legacy != upgrade_module.fingerprint(original)
    assert upgrade_module.matches_fingerprint(original, legacy)
    create = engine.create

    def crash(name, runtime):
        create(name, runtime)
        new = engine.items[name]["HostConfig"]["Binds"]
        new.reverse()
        if changed:
            new[0] = "/a:/run/nct-recovery:rw"
        raise PowerLoss()

    monkeypatch.setattr(engine, "create", crash)
    with pytest.raises(PowerLoss):
        upgrade.apply()
    if changed:
        with pytest.raises(ValueError, match="candidate identity changed"):
            upgrade.rollback()
        assert any("-upgrade-" in name for name in engine.items)
    else:
        upgrade.rollback()
        assert engine.items["console"]["HostConfig"]["Binds"] == binds


def test_duplicate_mount_targets_preserve_order():
    binds = ["/z:/staging:rw", "/a:/staging:ro"]
    assert upgrade_module.host_configuration({"Binds": binds})["Binds"] == binds
