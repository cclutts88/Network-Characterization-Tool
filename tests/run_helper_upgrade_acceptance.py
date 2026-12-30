"""Isolated real Docker/TLS helper upgrade from the package-declared baseline.

systemd is represented by a controlled host process; no real host unit is changed.
Only this administrative fixture is excluded from peer-data mount checks.
"""
import argparse
import copy
import hashlib
import http.cookiejar
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--baseline-tools',type=Path,required=True)
    parser.add_argument('--exercise-crash-after-create',action='store_true')
    parser.add_argument('--with-arkime-mount',action='store_true')
    parser.add_argument('--expect-checklist-times',action='store_true')
    parser.add_argument('--exercise-recovered-duplicates',action='store_true')
    args = parser.parse_args()
    root = args.root
    if root.name != '_data' or not root.parent.name.startswith('nct-helper-upgrade-') or root.parent.parent != Path('/var/lib/docker/volumes') or any(root.iterdir()):
        raise ValueError('Use a new dedicated disposable helper-upgrade volume')
    os.umask(0o077)
    sys.path.insert(0,str(args.package/'scripts'))
    import nct_update_host as host_module
    from build_nct_range_package import LOCAL_R9_PRIOR_UPGRADE_SOURCES, LOCAL_R9_SOURCES, verify_manifest
    spec=importlib.util.spec_from_file_location('helper_upgrade',args.package/'scripts/nct-upgrade-recovery.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    manifest=verify_manifest(args.package)
    release=json.loads((args.package/'release.json').read_text())
    source=release['helper_upgrade_source']
    local_r9_source = source in LOCAL_R9_SOURCES
    old_app='network-characterization-tool:'+source['build_id']
    old_console=source['console_image']
    own=Path('/etc/hostname').read_text().strip()
    class Engine(host_module.Docker):
        def inventory(self):
            return [v for v in super().inventory() if not v['Id'].startswith(own)]
    engine=Engine()
    old_console_id=json.loads(engine.command('image','inspect',old_console))[0]['Id']
    name='nct-helper-acceptance-'+secrets.token_hex(6)
    installed,state,data,tls=(root/v for v in ('installed','state','data','tls'))
    for path in (installed,state,data,tls,state/'sockets',state/'sockets/launch',state/'sockets/control',state/'spool',root/'deployment'):
        path.mkdir(mode=0o700,exist_ok=True)
    cert,key=tls/'server.crt',tls/'server.key'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=host.docker.internal',
                    '-addext','subjectAltName=DNS:host.docker.internal,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    config={'contract':'nct-update-v1','state_dir':str(state),'data_dir':str(data),'container':name,'console_container':name+'-console',
            'console_image_id':old_console_id,'application_url':'https://host.docker.internal:18171','console_url':'https://host.docker.internal:18172',
            'ca_file':str(cert),'launch_socket':str(state/'sockets/launch/launch.sock'),'control_socket':str(state/'sockets/control/control.sock'),
            'maintenance_lock':str(root/'deployment/maintenance.lock'),'allowed_operators':'all'}
    host_module.save(installed/'config.json',config)
    for file in module.FILES:
        payload=(args.baseline_tools/file).read_bytes()
        assert hashlib.sha256(payload).hexdigest() in module.BASELINES[(source['build_id'],source['build_commit'])]['files'][file]
        (installed/file).write_bytes(payload)
    password=secrets.token_urlsafe(24)
    service=None
    wrapper=root/'service.py'
    wrapper.write_text("import sys\nfrom pathlib import Path\nsys.path.insert(0,"+repr(str(installed))+")\nimport nct_update_host as h\nclass D(h.Docker):\n def inventory(self):\n  own=Path('/etc/hostname').read_text().strip()\n  return [v for v in super().inventory() if not v['Id'].startswith(own)]\nh.Docker=D\nh.main()\n")
    command=[sys.executable,str(wrapper),'--config',str(installed/'config.json')]
    log=(root/'service.log').open('wb')
    def service_command(verb):
        nonlocal service
        if verb=='stop':
            if service and service.poll() is None:
                service.terminate();service.wait(timeout=15)
        elif verb=='start':
            service=subprocess.Popen(command,stdout=log,stderr=log)
        elif verb=='is-active':
            assert service and service.poll() is None
        else:raise AssertionError(verb)
    probe=host_module.Host(config,engine)
    source_arguments = []
    if local_r9_source:
        old_app_id = json.loads(engine.command('image','inspect',old_app))[0]['Id']
        probe.provision_retirement_guard(old_app_id)
        source_arguments = ['-v',str(probe.retirement_guard)+':/run/nct-retirement-guard',
            '-e','NCT_RETIREMENT_GUARD_MODE=required',
            '-e','NCT_RETIREMENT_GUARD_DIR=/run/nct-retirement-guard',
            '-e','NCT_RETIREMENT_DATA_IDENTITY='+probe.retirement_data_identity]
    arkime_arguments = []
    if args.with_arkime_mount:
        arkime = root/'arkime-secrets'
        arkime.mkdir(mode=0o700)
        (arkime/'password').write_text(secrets.token_urlsafe(32))
        shutil.copyfile(cert, arkime/'ca.pem')
        for path in arkime.iterdir():
            path.chmod(0o400)
        arkime_arguments = ['-v',str(arkime)+':/run/nct-arkime:ro',
            '-e','NCT_ARKIME_API_ENABLED=1',
            '-e','NCT_ARKIME_API_URL=https://127.0.0.1:19999',
            '-e','NCT_ARKIME_API_USERNAME=fixture-reader',
            '-e','NCT_ARKIME_DATASET_ID=fixture-arkime',
            '-e','NCT_ARKIME_API_CA_FILE=/run/nct-arkime/ca.pem',
            '-e','NCT_ARKIME_API_PASSWORD_FILE=/run/nct-arkime/password']
        expected_arkime_files = {
            path.name: (host_module.digest_file(path), path.stat().st_mode & 0o777)
            for path in arkime.iterdir()
        }
        expected_arkime_env = {value for value in arkime_arguments if value.startswith('NCT_ARKIME_')}
    engine.command('run','-d','--name',name,'--restart','unless-stopped','-p','127.0.0.1:18171:8080',
        '-v',str(data)+':/data','-v',str(state/'sockets/launch')+':/run/nct-update:ro',
        '-v',str(cert)+':/run/tls/server.crt:ro','-v',str(key)+':/run/tls/server.key:ro',
        '-e','NCT_AUTH_MODE=local','-e','NCT_COOKIE_SECURE=1','-e','NCT_BOOTSTRAP_ADMIN=fixture-operator','-e','NCT_BOOTSTRAP_PASSWORD='+password,
        *source_arguments,*arkime_arguments,old_app,'uvicorn','app.main:app','--host','0.0.0.0','--port','8080','--ssl-certfile','/run/tls/server.crt','--ssl-keyfile','/run/tls/server.key')
    console=engine.command('create','--name',config['console_container'],'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--tmpfs','/tmp:rw,noexec,nosuid,size=16m','-p','127.0.0.1:18172:8446',
        '-v',str(state/'sockets/control')+':/run/nct-recovery:ro','-v',str(state/'spool')+':/staging',
        '-v',str(cert)+':/run/tls/server.crt:ro','-v',str(key)+':/run/tls/server.key:ro',
        '-e','NCT_RECOVERY_SOCKET=/run/nct-recovery/control.sock','-e','NCT_RECOVERY_SPOOL=/staging',old_console,
        'uvicorn','app.recovery_console:app','--host','0.0.0.0','--port','8446','--ssl-certfile','/run/tls/server.crt','--ssl-keyfile','/run/tls/server.key').strip()
    context=ssl.create_default_context(cafile=str(cert))
    browser=urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.ProxyHandler({}))
    def request(path,body=None,console=False):
        with browser.open(urllib.request.Request(config['console_url' if console else 'application_url']+path,data=None if body is None else json.dumps(body).encode(),headers={'Content-Type':'application/json','X-NCT-Recovery':'1'}),timeout=180) as response:
            return json.load(response)
    try:
        probe.wait_url(config['application_url']+'/health/readiness',lambda v:v.get('healthy') is True)
        request('/api/auth/login',{'username':'fixture-operator','password':password})
        xml=b'<nmaprun scanner="nmap" start="100"><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host><runstats><finished time="101" exit="success"/></runstats></nmaprun>'
        body=b'--fixture\r\nContent-Disposition: form-data; name="file"; filename="retained.xml"\r\nContent-Type: application/xml\r\n\r\n'+xml+b'\r\n--fixture--\r\n'
        with browser.open(urllib.request.Request(config['application_url']+'/api/import',data=body,headers={'Content-Type':'multipart/form-data; boundary=fixture'}),timeout=30) as response:
            imported=json.load(response)
        host_module.save(state/'operation.json',{'phase':'complete','id':'retained-operation','controller_sign_in_verified':True})
        receipt=(state/'operation.json').read_bytes()
        before=module.fingerprint(engine.inspect(name))
        canonical_before={str(p.relative_to(data)):host_module.digest_file(p) for p in (data/'artifacts').rglob('*') if p.is_file()}
        assert canonical_before, 'The fixture must retain a real canonical XML artifact'
        def verify_xml():
            request('/api/auth/login',{'username':'fixture-operator','password':password})
            with browser.open(config['application_url']+'/api/imports/'+hashlib.sha256(xml).hexdigest()+'/raw',timeout=30) as response:
                assert response.read()==xml and 'xml' in response.headers['Content-Type']
            if args.with_arkime_mount:
                status = request('/api/arkime/connector')
                assert status['available'] and status['dataset_identity'] == 'fixture-arkime'
                running = engine.inspect(name)
                mounts = [m for m in running['Mounts'] if m['Destination']=='/run/nct-arkime']
                assert len(mounts)==1 and mounts[0]['Source']==str(arkime) and not mounts[0]['RW']
                assert {value for value in running['Config']['Env']
                        if value.startswith('NCT_ARKIME_')} == expected_arkime_env
                assert expected_arkime_files == {
                    path.name: (host_module.digest_file(path), path.stat().st_mode & 0o777)
                    for path in arkime.iterdir()
                }
        verify_xml()
        service_command('start')
        unit=root/'service.unit'
        unit.write_text(host_module.recovery_unit('ExecStart='+' '.join(command), legacy=True))
        upgrade=module.Upgrade(installed/'config.json',args.package/'scripts',release['console_image'],engine=engine,service=service_command,unit=unit)
        # The fixture owns a real helper process; only systemd's PID lookup is substituted.
        upgrade.check_service=lambda: service_command('is-active')
        engine.command('start',console)
        upgrade.ready(config)
        engine.command('stop',console)
        if source in LOCAL_R9_PRIOR_UPGRADE_SOURCES:
            prior_console = engine.command('create','--name',name+'-prior',old_console).strip()
            previous = engine.inspect(prior_console)
            backup = installed/'helper-before-prior'
            backup.mkdir()
            backup_hashes = {}
            for filename in ('config.json', *module.FILES):
                shutil.copyfile(installed/filename,backup/filename)
                backup_hashes[filename] = host_module.digest_file(backup/filename)
            host_module.save(upgrade.journal_path, {
                'contract':'nct-helper-upgrade-v1', 'phase':'complete',
                'config_path':str(upgrade.path), 'backup':str(backup), 'backup_hashes':backup_hashes,
                'unit_sha256':host_module.digest_file(unit), 'old_console':previous,
                'new_config_sha256':host_module.digest_file(upgrade.path), 'new_console_id':console,
                'new_console_fingerprint':module.fingerprint(engine.inspect(console)),
            })
            previous_journal = upgrade.journal_path.read_bytes()
            stored = {}
            archive_id, staged_id = 'a' * 32, 'b' * 32
            for path in (state/'archived-uploads'/archive_id/'upload.tar.gz',
                         state/staged_id/'upload.tar.gz', state/'backups'/'original.tar.gz'):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.parent.name.encode())
                stored[path] = host_module.digest_file(path)
            archived_receipt = state/(archive_id+'.json')
            host_module.save(archived_receipt, {'phase':'complete', 'id':archive_id,
                'package_sha256':stored[state/'archived-uploads'/archive_id/'upload.tar.gz']})
            stored[archived_receipt] = host_module.digest_file(archived_receipt)
        if args.exercise_crash_after_create:
            class InjectedPowerLoss(BaseException):pass
            create=engine.create
            def crash(name,runtime):
                result=create(name,runtime)
                engine.create=create
                raise InjectedPowerLoss()
            engine.create=crash
            try:
                upgrade.apply()
            except InjectedPowerLoss:
                assert 'new_console_id' not in json.loads(upgrade.journal_path.read_text())
            else:
                raise AssertionError('The injected interruption did not occur')
            upgrade.rollback()
            assert engine.inspect(config['console_container'])['Id']==console
            assert module.fingerprint(engine.inspect(name))==before
            assert (state/'operation.json').read_bytes()==receipt
            assert json.loads(upgrade.journal_path.read_text())['phase']=='rolled_back'
            verify_xml()
            # Preserve the finished private rehearsal journal before the fresh attempt.
            upgrade.journal_path.rename(root/'crash-after-create-rollback.json')
            print('PASS: immediate-after-create power loss recovered against real Docker defaults.',flush=True)
        upgrade.apply()
        assert module.fingerprint(engine.inspect(name))==before
        assert (state/'operation.json').read_bytes()==receipt
        assert all(host_module.digest_file(data/p)==v for p,v in canonical_before.items())
        assert engine.inspect(console)['State']['Running'] is False
        # Re-open through a real handoff, then install the new app via the updated console.
        config=json.loads((installed/'config.json').read_text())
        host=host_module.Host(config,engine)
        handoff=host.launch('fixture-operator')
        request('/api/exchange',{'code':handoff['url'].split('#handoff=')[1]},console=True)
        status=request('/api/status',console=True)
        assert 'runtime' in status and 'observed_at' in status
        if source in LOCAL_R9_PRIOR_UPGRADE_SOURCES:
            assert all(host_module.digest_file(p) == h for p,h in stored.items())
            assert host.staging_status()['used'] == 1
            assert host.review_archived_uploads()['count'] == 1
        package=next(args.package.glob('nct-update-*.tar.gz'))
        with package.open('rb') as stream:
            with browser.open(urllib.request.Request(config['console_url']+'/api/upload',data=stream,headers={'Content-Type':'application/octet-stream','Content-Length':str(package.stat().st_size),'X-NCT-Recovery':'1'}),timeout=180) as response:
                plan=json.load(response)
        def verify_account(phase):
            # The saved phase can change while the worker still holds the lock.
            # Follow the same readiness signal and operation binding as the GUI.
            expected = host.read()['id']
            for _ in range(60):
                status=request('/api/status',console=True)
                saved=status['operation']
                assert (saved['id'], saved['phase']) == (expected, phase)
                if status['sign_in_ready'] is True:
                    request('/api/verify-sign-in',{'username':'fixture-operator','password':password,
                        'operation_id':expected,'phase':phase},console=True)
                    return
                time.sleep(1)
            raise AssertionError(f'Account verification never became ready for {phase}')
        request('/api/apply',{'plan_digest':plan['plan_digest']},console=True)
        for _ in range(180):
            if host.read()['phase']=='awaiting_sign_in':break
            if host.read()['phase'] in {'interrupted','failed','awaiting_restore_sign_in'}:raise AssertionError(host.public())
            time.sleep(1)
        else:raise AssertionError(host.public())
        verify_account('awaiting_sign_in')
        if args.expect_checklist_times:
            receipt = request('/api/status',console=True)['operation']
            keys = ('upload','validate','apply','stop','backup','verify_backup','install','evidence','account','restart')
            times = receipt['checklist_completed_at']
            assert set(times) == set(keys) and [times[k] for k in keys] == sorted(times.values())
            assert times['restart'] == receipt['updated_at'] and times['upload'] > 0
            print('PASS: ten ordered completion times on the verified update receipt.')
        assert request('/health')['build_commit']==release['commit']
        verify_xml()
        if args.exercise_recovered_duplicates:
            current = host.read()
            original_receipt = (state/'operation.json').read_bytes()
            current_file = state/current['id']/'upload.tar.gz'
            copies = {}
            for identifier in ('c'*32, 'd'*32):
                upload = state/identifier/'upload.tar.gz'
                upload.parent.mkdir()
                shutil.copyfile(current_file, upload)
                saved = state/(identifier+'.json')
                host_module.save(saved, dict(id=identifier, phase='restored', completion_kind='original_reconciliation',
                    candidate_may_have_written=False, build_commit=current['build_commit'],
                    package_sha256=current['package_sha256'], controller_sign_in_verified=True, evidence_verified=True))
                copies[upload] = (saved, saved.read_bytes())
            staging = request('/api/status',console=True)['staging']
            assert staging['used'] == 4 and staging['recovered_candidates'] == 2 and not staging['can_archive']
            assert request('/api/archive-recovered-uploads',{'plan_digest':staging['recovered_plan']},
                           console=True) == {'archived_uploads':2}
            assert request('/api/status',console=True)['staging']['used'] == 2
            for upload, (saved, contents) in copies.items():
                assert saved.read_bytes() == contents and not upload.exists()
                assert host_module.digest_file(state/'archived-uploads'/upload.parent.name/upload.name) == current['package_sha256']
            assert (state/'operation.json').read_bytes() == original_receipt
            assert host_module.digest_file(current_file) == current['package_sha256']
            print('PASS: two recovered copies archived over TLS, current upload and receipts intact.', flush=True)
        assert all(host_module.digest_file(data/p)==v for p,v in canonical_before.items())
        later=data/'later-evidence.txt';later.write_bytes(b'preserve after helper upgrade')
        request('/api/rollback',{"confirm": "RECOVER REVIEWED", "recovery_action": "restore", "recovery_revision": request("/api/status", console=True)["operation"]["recovery_revision"]},console=True)
        for _ in range(180):
            phase=host.read()['phase']
            if phase=='awaiting_compatible_recovery':
                request('/api/resume-compatible',{'confirm':'START COMPATIBLE RECOVERY'},console=True)
            elif phase=='awaiting_restore_sign_in':break
            elif phase in {'interrupted','failed'}:raise AssertionError(host.public())
            time.sleep(1)
        else:raise AssertionError(host.public())
        verify_account('awaiting_restore_sign_in')
        restored_commit = source['build_commit'] if local_r9_source else release['commit']
        assert request('/health')['build_commit']==restored_commit
        verify_xml()
        assert (Path(host.read()['quarantine_path'])/'later-evidence.txt').read_bytes()==b'preserve after helper upgrade'
        result={'result':'pass','tested_manifest_sha256':manifest,'commit':release['commit'],'images':release['images'],
                'source_build':source['build_id'],'source_commit':source['build_commit'],'old_console':source['console_image_id'],
                'old_helper_sha256':source['host_sha256'],'ca_verified':True,'restored_build_commit':restored_commit,
                'systemd_substitution':'controlled exact helper process','app_unchanged_by_helper_upgrade':True,
                'existing_receipt_preserved':True,'existing_account_preserved':True,'app_update_and_backup_restore':True,'later_evidence_preserved':True}
        result['crash_after_create_recovered']=args.exercise_crash_after_create
        if source in LOCAL_R9_PRIOR_UPGRADE_SOURCES:
            archived = installed/('helper-upgrade-'+hashlib.sha256(previous_journal).hexdigest()+'.json')
            assert archived.read_bytes() == previous_journal
            assert all(host_module.digest_file(backup/n) == v for n,v in backup_hashes.items())
            assert module.fingerprint(engine.inspect(prior_console)) == module.fingerprint(previous)
            assert all(host_module.digest_file(p) == h for p,h in stored.items())
            result['prior_helper_journal_preserved']=True
        if args.with_arkime_mount:
            result['arkime_connector_configuration_preserved']=True
        host_module.save(root/'acceptance.json',result)
        print('PASS: package-declared helper/console upgrade, real TLS/account/evidence checks, GUI app update and backup restore.',flush=True)
    finally:
        service_command('stop')
        # Stop only this fixture's app and retained originals identified by its prefix.
        for item in engine.inventory():
            if any(n.lstrip('/').startswith(name) for n in item.get('Names',[])):
                engine.command('update','--restart=no',item['Id']);engine.command('stop',item['Id'])


if __name__=='__main__':main()
