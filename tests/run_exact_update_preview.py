"""Disposable exact-release GUI fixture. HTTP is loopback-only, never Range TLS.

The administrative runner substitutes for the host service. It excludes only
itself from peer checks; NCT and its pinned console never receive Docker access.
No real scan is launched. Receipts retain no account password or container env.
"""
from __future__ import annotations

import argparse
import hashlib
import http.cookiejar
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import urllib.parse


def wait_for_sign_in(host, operation_id, expected, attempts=180):
    """A published phase may still have a writer finishing its receipt."""
    ready = getattr(host, 'sign_in_ready', None)
    for _ in range(attempts):
        operation = host.read()
        if operation['id'] != operation_id:
            raise AssertionError('Recovery operation changed before verification')
        if operation['phase'] == expected:
            # Older sealed helpers predate the readiness and binding contract.
            if ready is None or ready(operation):
                return operation
        time.sleep(1)
    raise AssertionError(f'Recovery did not accept verification for {expected}')


def comparable_host_config(config):
    # Docker can reorder bind strings. Keep every path, flag and duplicate.
    result = config.copy()
    if result.get("Binds"):
        result["Binds"] = sorted(result["Binds"])
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--application-image', required=True)
    parser.add_argument('--console-image', required=True)
    parser.add_argument('--application-port', type=int, default=18163)
    parser.add_argument('--console-port', type=int, default=18164)
    parser.add_argument('--https', action='store_true', help='CA-verified HTTPS API acceptance; browser leg uses loopback HTTP')
    parser.add_argument('--exercise-package', type=Path)
    parser.add_argument('--failure-package', type=Path)
    parser.add_argument('--full-package', type=Path, help='Bind existing-R4 qualification to this staged full kit')
    parser.add_argument('--baseline-tools', type=Path)
    args = parser.parse_args()
    if args.exercise_package and not args.https:
        raise ValueError('Automated exact-package acceptance requires CA-verified HTTPS')
    root = args.root
    if root.name != '_data' or not root.parent.name.startswith('nct-update-acceptance-') or root.parent.parent != Path('/var/lib/docker/volumes'):
        raise ValueError('Use a new dedicated persistent acceptance volume')
    if any(root.iterdir()):
        raise ValueError('Refusing to overwrite an existing fixture')
    tools = root / 'tools'
    tools.mkdir()
    for name in ('nct_update_host.py', 'nct-range-data-check.py', 'nct_update_work.py'):
        shutil.copyfile((args.baseline_tools or Path('/workspace/scripts')) / name, tools / name)
    sys.path.insert(0, str(tools))
    import nct_update_host as module
    own_id = Path('/etc/hostname').read_text().strip()

    class FixtureDocker(module.Docker):
        def inventory(self):
            return [x for x in super().inventory() if not x['Id'].startswith(own_id)]

        def command(self, *values, **kwargs):
            result = super().command(*values, **kwargs)
            if values[:2] == ('ps', '-aq'):
                return '\n'.join(x for x in result.split() if not x.startswith(own_id))
            return result

    class LoopbackHandler(module.Handler):
        def handle_request(self):
            value = super().handle_request()
            if isinstance(value, dict):
                for key in ('url', 'application_url'):
                    if isinstance(value.get(key), str):
                        value[key] = value[key].replace('http://host.docker.internal:', 'http://127.0.0.1:')
            return value

    engine = FixtureDocker()
    app_id = json.loads(engine.command('image', 'inspect', args.application_image))[0]['Id']
    console_id = json.loads(engine.command('image', 'inspect', args.console_image))[0]['Id']
    full_release = None
    if args.full_package:
        sys.path.insert(0, '/workspace/scripts')
        from build_nct_range_package import verify_manifest
        tested_manifest = verify_manifest(args.full_package)
        full_release = json.loads((args.full_package / 'release.json').read_text())
        assert args.exercise_package == args.full_package / full_release['gui_update']['file']
        reuse = full_release['existing_helper_reuse']
        for filename, digest in reuse['files'].items():
            assert module.digest_file(tools / filename) == digest
        env = dict(x.split('=', 1) for x in json.loads(engine.command('image', 'inspect', app_id))[0]['Config']['Env'] if '=' in x)
        assert env['NCT_BUILD_ID'] == reuse['build_id'] and env['NCT_BUILD_COMMIT'] == reuse['build_commit']
        # Docker archive config digest is stable across classic and containerd engines.
        exported = root / 'console-identity.tar'
        engine.command('save', '-o', str(exported), console_id)
        with tarfile.open(exported) as archive:
            entry = json.load(archive.extractfile('manifest.json'))[0]
            assert 'sha256:' + hashlib.sha256(archive.extractfile(entry['Config']).read()).hexdigest() == reuse['console_config_digest']
        exported.unlink()
    name = 'nct-exact-update-' + secrets.token_hex(6)
    data, launch, control, spool = (root / p for p in ('data', 'launch', 'control', 'spool'))
    for path in (data, launch, control, spool):
        path.mkdir(mode=0o700)
    tls_options, app_command, console_tls = [], [], []
    scheme = 'https' if args.https else 'http'
    context = None
    if args.https:
        tls = root / 'tls'
        tls.mkdir()
        cert, key = tls / 'server.crt', tls / 'server.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                        '-subj', '/CN=host.docker.internal', '-addext', 'subjectAltName=DNS:host.docker.internal,DNS:localhost,IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
        context = ssl.create_default_context(cafile=str(cert))
        tls_options = ['-v', f'{tls}:/run/tls:ro']
        app_command = ['uvicorn', 'app.main:app', '--host', '0.0.0.0', '--port', '8080', '--ssl-certfile', '/run/tls/server.crt', '--ssl-keyfile', '/run/tls/server.key']
        console_tls = ['--ssl-certfile', '/run/tls/server.crt', '--ssl-keyfile', '/run/tls/server.key']
    config = {'state_dir': str(root / 'state'), 'data_dir': str(data), 'container': name,
              'console_container': name + '-console', 'console_image_id': console_id,
              'application_url': f'{scheme}://host.docker.internal:{args.application_port}',
              'console_url': f'{scheme}://host.docker.internal:{args.console_port}',
              'launch_socket': str(launch / 'launch.sock'), 'control_socket': str(control / 'control.sock'),
              'maintenance_lock': str(root / 'maintenance.lock')}
    if args.https:
        config['ca_file'] = str(cert)
    module.save(root / 'config.json', config)
    password = secrets.token_urlsafe(18)
    engine.command('run', '-d', '--name', name, '--restart', 'on-failure:3',
                   *(['--security-opt', 'seccomp=unconfined', '--cap-add', 'NET_RAW'] if args.https else []),
                   '--label', 'org.nct.acceptance=' + root.parent.name,
                   '-p', f'127.0.0.1:{args.application_port}:8080',
                   '-v', f'{data}:/data', '-v', f'{launch}:/run/nct-update:ro',
                   *tls_options, '-e', 'NCT_AUTH_MODE=local', '-e', 'NCT_COOKIE_SECURE=' + ('1' if args.https else '0'),
                   '-e', 'NCT_BOOTSTRAP_ADMIN=preview-operator', '-e', 'NCT_BOOTSTRAP_PASSWORD=' + password,
                   app_id, *app_command)
    host = module.Host(config, engine)
    for key, launch_only in (('launch_socket', True), ('control_socket', False)):
        server = module.Server(config[key], LoopbackHandler)
        server.host, server.launch_only = host, launch_only
        threading.Thread(target=server.serve_forever, daemon=True).start()
    engine.command('create', '--name', config['console_container'],
                   '--label', 'org.nct.acceptance=' + root.parent.name,
                   '-p', f'127.0.0.1:{args.console_port}:8446', '--read-only', '--cap-drop', 'ALL',
                   '--security-opt', 'no-new-privileges', '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m',
                   '-v', f'{control}:/run/nct-recovery:ro', '-v', f'{spool}:/staging',
                   *tls_options, '-e', 'NCT_RECOVERY_INSECURE_TEST=' + ('0' if args.https else '1'), '-e', 'NCT_RECOVERY_SPOOL=/staging',
                   console_id, 'uvicorn', 'app.recovery_console:app', '--host', '0.0.0.0', '--port', '8446', *console_tls)
    host.wait_url(config['application_url'] + '/health/readiness', lambda x: x.get('healthy') is True)
    browser = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))

    def request(path, body=None, *, console=False):
        # The console gives the synchronous verification and restart 90 seconds.
        timeout = 120 if console and path == '/api/verify-sign-in' else 60
        with browser.open(urllib.request.Request(config['console_url' if console else 'application_url'] + path,
                          data=None if body is None else json.dumps(body).encode(),
                          headers={'Content-Type': 'application/json', 'X-NCT-Recovery': '1'}), timeout=timeout) as response:
            return json.load(response)

    request('/api/auth/login', {'username': 'preview-operator', 'password': password})
    xml = b'<?xml version="1.0"?><nmaprun scanner="nmap" start="1780000000"><scaninfo type="syn" protocol="tcp" numservices="1" services="443"/><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host><runstats><finished time="1780000001" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'
    body = b'--fixture\r\nContent-Disposition: form-data; name="file"; filename="acceptance.xml"\r\nContent-Type: application/xml\r\n\r\n' + xml + b'\r\n--fixture--\r\n'
    with browser.open(urllib.request.Request(config['application_url'] + '/api/import', data=body,
                      headers={'Content-Type': 'multipart/form-data; boundary=fixture'}), timeout=60) as response:
        imported = json.load(response)
    upload_bytes = b'===== show running-config =====\nhostname uploaded-router\ninterface GigabitEthernet0/1\n ip address 192.0.2.2 255.255.255.0\n'
    fields = {'operator':'preview-operator','originating_host':'offline-fixture','vendor':'cisco',
        'device_type':'router','device_address':'192.0.2.2','device_name':'Uploaded acceptance router'}
    upload_body = b''.join(b'--device-fixture\r\nContent-Disposition: form-data; name="' + key.encode() + b'"\r\n\r\n' + value.encode() + b'\r\n' for key,value in fields.items())
    upload_body += b'--device-fixture\r\nContent-Disposition: form-data; name="result_file"; filename="retained-upload.txt"\r\nContent-Type: text/plain\r\n\r\n' + upload_bytes + b'\r\n--device-fixture--\r\n'
    with browser.open(urllib.request.Request(config['application_url'] + '/api/device-configs/upload', data=upload_body,
                      headers={'Content-Type':'multipart/form-data; boundary=device-fixture'}), timeout=60) as response:
        uploaded = json.load(response)
    uploaded_id = uploaded['run_id']
    host.stop_exact(engine.inspect(name))
    run_id = 'e7f6a1b2c3d44e5f8091029384756abc'
    folder = data / 'scan-runs' / run_id
    folder.mkdir(parents=True)
    (folder / 'scan.xml').write_bytes(xml)
    manifest = {'run_id': run_id, 'created_at': '2026-10-29T00:00:00Z', 'completed_at': '2026-10-29T00:01:00Z',
                'status': 'completed', 'operator': 'preview-operator', 'targets': ['192.0.2.0/24'],
                'reason': 'Offline synthetic acceptance', 'originating_host': 'fixture', 'interface': 'lo',
                'display_name': 'Exact release retained evidence', 'profile': 'Common ports', 'scheduled': False,
                'artifacts': [{'name': 'xml', 'filename': 'scan.xml', 'download_url': '/api/scan-runs/' + run_id + '/artifacts/xml'}]}
    (folder / 'manifest.json').write_text(json.dumps(manifest))
    device_id = 'a' * 32
    device_folder = data / 'device-configs' / device_id
    device_folder.mkdir(parents=True)
    device_bytes = b'hostname retained-router\ninterface eth0\n ip address 192.0.2.1/24\n'
    (device_folder / 'stdout.txt').write_bytes(device_bytes)
    (device_folder / 'manifest.json').write_text(json.dumps({'run_id':device_id,'operation':'configuration_pull','status':'completed',
        'device_name':'Retained acceptance router','device_address':'192.0.2.1','operator':'preview-operator',
        'created_at':'2026-10-29T00:00:00Z','vendor':'cisco','commands':[],'output_complete':True}))
    seed = "from app.poc import insert_scan_run_manifest; import json; insert_scan_run_manifest(json.loads(" + repr(json.dumps(manifest)) + "))"
    host.run_helper(app_id, ['--mount', f'type=bind,src={data},dst=/data'], ['-c', seed])
    engine.command('update', '--restart=on-failure:3', name)
    engine.command('start', name)
    health = host.wait_url(config['application_url'] + '/health/readiness', lambda x: x.get('healthy') is True)
    original = engine.inspect(name)

    def runtime(item):
        return {'host': comparable_host_config(item['HostConfig']), 'mounts': sorted(item['Mounts'], key=lambda x: x['Destination']),
                'env': sorted(x for x in item['Config']['Env'] if not x.startswith(('NCT_BUILD_ID=', 'NCT_BUILD_COMMIT=', 'NCT_APP_VERSION='))),
                'cmd': item['Config']['Cmd'], 'entrypoint': item['Config']['Entrypoint']}

    def private_row_digest():
        with sqlite3.connect('file:' + str(data / 'analyzer.db') + '?mode=ro', uri=True) as db:
            rows = {table: sorted(db.execute('SELECT * FROM ' + table).fetchall())
                    for table in ('analyst_users', 'scan_runs', 'artifact_registry', 'artifact_observations')}
        return hashlib.sha256(module.canonical(rows)).hexdigest()

    def counts():
        with sqlite3.connect('file:' + str(data / 'analyzer.db') + '?mode=ro', uri=True) as db:
            return {table: db.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0]
                    for table in ('analyst_users', 'scan_runs', 'artifact_registry', 'artifact_observations')}

    baseline = {str(p.relative_to(data)): module.digest_file(p) for p in data.rglob('*')
                if p.is_file() and (p.is_relative_to(folder) or 'device-configs' in p.parts or 'artifacts' in p.parts)}
    initial_counts = counts()
    initial_rows = private_row_digest()
    original_runtime = module.canonical(runtime(original))
    helper_hash = module.digest_file(tools / 'nct_update_host.py')
    module.save(root / 'baseline.json', {'image_id': app_id, 'console_image_id': console_id, 'helper_sha256': helper_hash,
                'counts': initial_counts, 'row_digest': initial_rows, 'runtime_digest': hashlib.sha256(original_runtime).hexdigest(),
                'evidence_sha256': baseline, 'xml_sha256': hashlib.sha256(xml).hexdigest(),
                'import': imported, 'restart_policy': original['HostConfig']['RestartPolicy'], 'health': health})
    module.save(root / 'preview-access.json', {'username': 'preview-operator', 'password': password,
                'application_url': f'{scheme}://127.0.0.1:{args.application_port}',
                'console_url': f'{scheme}://127.0.0.1:{args.console_port}'})
    print('READY: exact-source GUI fixture, retained canonical import and completed synthetic scan; no network scan.', flush=True)
    recorded = set()

    def record():
        current = host.read()
        if current.get('phase') in {'complete', 'restored'} and (current.get('id'), current['phase']) not in recorded:
            result = {'operation': host.public(), 'counts': counts(), 'helper_unchanged': helper_hash == module.digest_file(tools / 'nct_update_host.py'),
                      'rows_unchanged': private_row_digest() == initial_rows,
                      'runtime_preserved': module.canonical(runtime(engine.inspect(name))) == original_runtime,
                      'verification_complete': all(current.get(k) for k in ('backup_verified', 'evidence_verified', 'controller_sign_in_verified', 'release_restart_started')),
                      'exact_runtime_image': engine.inspect(name)['Image'] == (app_id if current['phase'] == 'restored' else current['candidate_image_id']),
                      'console_unchanged': engine.inspect(config['console_container'])['Image'] == console_id,
                      'restart_policy_preserved': engine.inspect(name)['HostConfig']['RestartPolicy'] == original['HostConfig']['RestartPolicy'],
                      'evidence_unchanged': all((data / p).is_file() and module.digest_file(data / p) == digest for p, digest in baseline.items()),
                      'update_pause_absent': not (data / 'recovery/update-maintenance.json').exists()}
            result['pass'] = result['counts'] == initial_counts and all(result[k] for k in ('helper_unchanged', 'console_unchanged', 'restart_policy_preserved', 'evidence_unchanged', 'update_pause_absent', 'rows_unchanged', 'runtime_preserved', 'verification_complete', 'exact_runtime_image'))
            module.save(root / ('receipt-' + current['id'] + '-' + current['phase'] + '.json'), result)
            recorded.add((current.get('id'), current['phase']))
            print('GUI operation checked: ' + current['phase'] + ' pass=' + str(result['pass']), flush=True)
            assert result['pass'], result

    if args.exercise_package:
        handoff = request('/api/updates/launch', {})
        request('/api/exchange', {'code': handoff['url'].split('#handoff=')[1]}, console=True)

        def verify_account(operation):
            body = {'username': 'preview-operator', 'password': password}
            if hasattr(host, 'sign_in_ready'):
                body.update(operation_id=operation['id'], phase=operation['phase'])
            request('/api/verify-sign-in', body, console=True)

        def verify_xml():
            # A restored backup cannot contain browser sessions created after
            # that backup. Verify the preserved account with a normal app login.
            request('/api/auth/login', {'username': 'preview-operator', 'password': password})
            with browser.open(config['application_url'] + '/api/scan-runs/' + run_id + '/artifacts/xml', timeout=30) as response:
                assert 'application/xml' in response.headers['Content-Type']
                assert 'scan.xml' in response.headers['Content-Disposition']
                assert hashlib.sha256(response.read()).hexdigest() == hashlib.sha256(xml).hexdigest()

        def install(package, expected):
            with tarfile.open(package, 'r:gz') as archive:
                assert set(archive.getnames()) == {'release.json', 'image.tar'}
                release = json.load(archive.extractfile('release.json'))
            with package.open('rb') as stream:
                with browser.open(urllib.request.Request(config['console_url'] + '/api/upload', data=stream, method='POST',
                                  headers={'Content-Type': 'application/octet-stream', 'Content-Length': str(package.stat().st_size), 'X-NCT-Recovery': '1'}), timeout=180) as response:
                    plan = json.load(response)
            assert plan['phase'] == 'validated'
            request('/api/apply', {'plan_digest': plan['plan_digest']}, console=True)
            operation = wait_for_sign_in(host, plan['id'], expected)
            assert operation['package_sha256'] == module.digest_file(package)
            candidate = engine.inspect(operation['candidate_id'])
            candidate_env = dict(x.split('=', 1) for x in candidate['Config']['Env'] if '=' in x)
            assert candidate['Image'] == operation['candidate_image_id']
            assert candidate_env['NCT_BUILD_ID'] == release['build_id'] and candidate_env['NCT_BUILD_COMMIT'] == release['build_commit']
            assert candidate['State']['StartedAt'] and not candidate['State']['StartedAt'].startswith('0001-')
            if expected == 'awaiting_restore_sign_in':
                assert candidate['State']['ExitCode'] != 0
                assert operation['backup_verified'] and Path(operation['quarantine_path']).is_dir()
                assert engine.inspect(name)['Image'] == app_id
            verify_account(operation)
            verify_xml()
            record()
            return release

        release = install(args.exercise_package, 'awaiting_sign_in')
        running = request('/health')
        assert running['build_id'] == release['build_id'] and running['build_commit'] == release['build_commit']
        if full_release:
            page = browser.open(config['application_url'] + '/evidence-library').read().decode()
            assert 'Evidence Library' in page
            catalog = request('/api/evidence-library?limit=1')
            assert catalog['total'] >= 3 and catalog['next_cursor']
            next_page = request('/api/evidence-library?limit=1&after=' + urllib.parse.quote(catalog['next_cursor']))
            assert next_page['items'][0]['id'] != catalog['items'][0]['id']
            devices = request('/api/evidence-library?kind=device&q=Retained%20acceptance')
            assert devices['total'] == 1 and devices['items'][0]['source_id'] == device_id
            device = devices['items'][0]
            assert device['analysis_url'] == '/device-analysis?run=' + device_id + '#deviceEvidencePicker'
            detail = request(device['detail_url'])
            link = next(x['url'] for x in detail['artifacts'] if x['name'] == 'stdout.txt')
            assert browser.open(config['application_url'] + link).read() == device_bytes
            scans = request('/api/evidence-library?kind=scan')
            assert any(x['source_id'] == run_id and x['analysis_url'] == '/analysis?run=' + run_id for x in scans['items'])
            assert request('/api/evidence-library?kind=import')['total'] >= 1
            uploaded_records = request('/api/evidence-library?kind=device&q=Uploaded%20acceptance')
            assert uploaded_records['total'] == 1 and uploaded_records['items'][0]['source_id'] == uploaded_id
            uploaded_detail = request(uploaded_records['items'][0]['detail_url'])
            uploaded_link = next(x['url'] for x in uploaded_detail['artifacts'] if x['name'].startswith('uploaded-'))
            assert browser.open(config['application_url'] + uploaded_link).read() == upload_bytes
            engine.command('stop', name)
            engine.command('start', name)
            host.wait_url(config['application_url'] + '/health/readiness', lambda x: x.get('healthy') is True)
            request('/api/auth/login', {'username':'preview-operator', 'password':password})
            assert request('/api/evidence-library?kind=device')['total'] == 2
            assert all(module.digest_file(data / p) == digest for p, digest in baseline.items())
            assert not list(data.rglob('*library*.sqlite3'))
        later = data / 'post-update-evidence.txt'
        later.write_bytes(b'Isolated evidence created after the verified update backup')
        later_sha = module.digest_file(later)
        update_id = host.read()['id']
        request('/api/rollback', {"confirm": "RECOVER REVIEWED", "recovery_action": "restore", "recovery_revision": request("/api/status", console=True)["operation"]["recovery_revision"]}, console=True)
        verify_account(wait_for_sign_in(host, update_id, 'awaiting_restore_sign_in'))
        assert not later.exists()
        assert module.digest_file(Path(host.read()['quarantine_path']) / later.name) == later_sha
        verify_xml()
        record()
        if args.failure_package:
            install(args.failure_package, 'awaiting_restore_sign_in')
        assert engine.inspect(name)['Image'] == app_id
        module.save(root / 'https-acceptance.json', {'pass': True, 'ca_verified': args.https, 'exact_console_image': console_id,
                    'helper_sha256': helper_hash, 'package_sha256': module.digest_file(args.exercise_package), 'controlled_failure': bool(args.failure_package),
                    'post_update_evidence_preserved_sha256': later_sha, 'legacy_security_runtime_exercised': args.https,
                    'authenticated_xml_download_after_update_and_restore': True, 'xml_sha256': hashlib.sha256(xml).hexdigest()})
        if full_release:
            assert args.failure_package
            proof = {'source':full_release['existing_helper_reuse'], 'tested_manifest_sha256':tested_manifest,
                'commit':full_release['commit'], 'images':full_release['images'], 'gui_update_sha256':module.digest_file(args.exercise_package),
                **{key:True for key in ('ca_verified','update_verified','restore_verified','controlled_failure','existing_account_preserved',
                    'evidence_unchanged','library_verified','helper_unchanged','console_unchanged','update_pause_absent')}}
            module.save(root / 'full-kit-acceptance.json', {'result':'pass','commit':full_release['commit'],
                'tested_manifest_sha256':tested_manifest,'existing_helper_reuse':proof,
                'source_results':[{'result':'pass','commit':full_release['commit'],'tested_manifest_sha256':tested_manifest,
                    'images':full_release['images'],'source_build':full_release['existing_helper_reuse']['build_id'],
                    'source_commit':full_release['existing_helper_reuse']['build_commit'],'source_schema_version':8}],
                'range_accepted':False,'systemd_substitution':'controlled exact baseline helper process',
                'terminal_install_qualified':False})
        for item in engine.command('ps', '-aq', '--filter', 'label=org.nct.acceptance=' + root.parent.name).split():
            engine.command('update', '--restart=no', item)
            engine.command('stop', item)
        print('PASS: exact-package HTTPS update, existing-account verification, explicit restore and controlled failure.', flush=True)
        return

    while True:
        record()
        time.sleep(1)


if __name__ == '__main__':
    main()
