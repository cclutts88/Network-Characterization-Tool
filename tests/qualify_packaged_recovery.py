"""Disposable packaged recovery drill. Runs only inside the isolated test guest."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inside(action):
    from app import auth, receipt_protection as policy, retirement_guard as guard
    from app.arkime_evidence import import_arkime_sessions_json
    from app.database import connect_database
    from app.evidence_retirement import preview_evidence_retirement, EvidenceRetirementBlocked
    from app.evidence_retirement_sources import adapter_for_source
    from app.network_scopes import create_network_scope
    from fastapi import HTTPException

    db = Path("/data/analyzer.db")
    root = Path(os.environ["NCT_RETIREMENT_GUARD_DIR"])
    identity = os.environ["NCT_RETIREMENT_DATA_IDENTITY"]
    assert os.environ.get("NCT_E5_DRILL") == "synthetic-only"
    installed = os.environ.get("NCT_E5_INSTALLED") == "1"
    admin = "admin" if installed else "lead"
    auth.PASSWORD_ROUNDS = 1000
    if action == "init":
        scopes = [create_network_scope(db, label=label, created_by=admin)["scope_id"]
                  for label in ("Alpha", "Beta")]
        for actor in ("holder", "reviewer", "viewer"):
            auth.create_user(db, username=actor, display_name=actor, role="individual",
                             password=os.urandom(30).hex(), created_by=admin)
        with connect_database(db) as conn:
            for actor, right in (("holder", "protect_receipt"), ("reviewer", "release_receipt"),
                                 ("viewer", None)):
                rights = ["arkime"] + ([right] if right else [])
                conn.execute("INSERT INTO individual_grants(username,scope_id,revision,rights,profiles,network_limits)"
                             " VALUES(?,?,1,?,'{}','[]')", (actor, scopes[0], json.dumps(rights)))
        for n, scope in enumerate([*scopes, scopes[0]]):
            sample = {"id": "observation-" + str(n // 2), "node": "sample",
                      "firstPacket": 1893456000000, "lastPacket": 1893456060000,
                      "source.ip": "192.0.2.10", "destination.ip": "198.51.100.20",
                      "source.port": 51000, "destination.port": 443, "network.transport": "tcp",
                      "network.packets": 14, "network.bytes": 4096, "protocol": ["tls"]}
            import_arkime_sessions_json(
                db, content=json.dumps(dict(data=[sample], recordsFiltered=1, recordsTotal=1)).encode(),
                original_filename="sessions.json", media_type="application/json", scope_id=scope,
                operator_sensor="sample", query_start="2029-12-31T23:00:00+00:00",
                query_end="2030-01-01T01:00:00+00:00", bounding_mode="both",
                operator_export_assessment="complete", capture_coverage="unknown",
                query_expression="", actor=admin)
    with connect_database(db, read_only=True) as conn:
        records = [policy._identity(conn, r[0]) for r in conn.execute("SELECT import_id FROM arkime_imports ORDER BY rowid")]
        accounts = list(map(list, conn.execute("SELECT username,role,disabled FROM analyst_users ORDER BY username")))
        rights = list(map(list, conn.execute("SELECT * FROM individual_grants ORDER BY username")))
        originals = []
        for sha, path in conn.execute("SELECT sha256,canonical_path FROM artifact_registry ORDER BY sha256"):
            f = Path(path)
            assert sha == digest(f)
            originals.append([sha, path, f.stat().st_mtime_ns, f.stat().st_size])
    assert len(accounts) == 4 and len(rights) == 3 and len(originals) == 2 and len(records) == 3
    assert records[0]["sha256"] == records[1]["sha256"] and records[0]["scope_id"] != records[1]["scope_id"]
    def drill_decision(path, token, receipt, *, action, reason, expected_revision, initial_checkpoint=None):
        if not hasattr(policy, "_commit"):
            extra = {"initial_checkpoint": initial_checkpoint} if initial_checkpoint is not None else {}
            return policy.decide(path, token, receipt, action=action, reason=reason,
                                 expected_revision=expected_revision, **extra)
        from app import receipt_checkpoint
        def check(root, p, head, events, retired, who, actual):
            policy._ensure(actual == receipt, "Receipt changed. Review again.")
            if not events:
                return receipt_checkpoint.require_match(initial_checkpoint, root, p, head, events)
        return policy._commit(path, token, receipt["import_id"], action=action, reason=reason,
                              expected_revision=expected_revision, authorize=check)

    def decide(i, actor, kind="protect", rev=0):
        from inspect import signature
        options = {}
        if action in ("early", "hold") and i == 0 and (hasattr(policy, "_commit") or "initial_checkpoint" in signature(policy.decide).parameters):
            options["initial_checkpoint"] = json.loads(os.environ["NCT_E5_INITIAL"])
        return drill_decision(db, auth.create_session(db, actor)[0], records[i], action=kind,
                             reason=f"drill {kind} {i}", expected_revision=rev, **options)

    if action == "qualify":
        info = guard._read_receipt(root / guard.PROVISIONING_FILE)
        binding = guard._read_binding(root, info)
        guard._atomic_receipt(root / policy.PROOF, {
            "contract": policy.CONTRACT, "installation_id": info["installation_id"],
            "data_identity": identity, "lineage_id": binding["lineage_id"],
            "artifact_sha256": digest(root / policy.ARTIFACT),
            "checks": ["hold", "release", "restore", "conflict", "rollback"]})
    if action == "hold" or (installed and action == "early"):
        decide(0, "holder")
    if action == "hold" or (installed and action == "late"):
        decide(2, admin)
    if action == "release":
        decide(0, "reviewer", "release", 1)
    if action == "finish":
        decide(2, admin, "release", 2)
    _, latest, events = policy.read(root, identity)
    if action == "qualify":
        with (root / policy.ARTIFACT).open("ab") as artifact:
            artifact.write(b"tampered")
    if action in {"init", "qualify"}:
        try:
            decide(0, "holder")
        except (OSError, policy.Error):
            pass
        else:
            raise AssertionError("Missing or modified fallback was admitted")
        assert policy.read(root, identity)[2] == []
        print(json.dumps(dict(fixed=[accounts, rights, originals, records], history=[])))
        return
    first = latest.get(records[0]["import_id"], {})
    for i, actor, kind, rev in [(1, "holder", "protect", 0), (1, "viewer", "protect", 0),
                               (1, "reviewer", "protect", 0),
                               (0, "viewer", "release" if first.get("action") == "protect" else "protect",
                                first.get("revision", 0))]:
        try:
            decide(i, actor, kind, rev)
        except HTTPException as exc:
            assert exc.status_code == 403
        else:
            raise AssertionError("Unassigned action accepted")
    for record in records:
        held = latest.get(record["import_id"], {}).get("action") == "protect"
        try:
            preview_evidence_retirement(db, source_family=policy.FAMILY, encounter_id=record["import_id"],
                                        actor=admin, adapter=adapter_for_source(policy.FAMILY))
        except EvidenceRetirementBlocked as exc:
            assert held and "protected" in str(exc)
        else:
            assert not held
    print(json.dumps(dict(fixed=[accounts, rights, originals, records], history=events)))

def run(*args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, stdout=subprocess.PIPE, check=True, timeout=240).stdout.strip()


def stamp(folder):
    return {str(p.relative_to(folder)): [digest(p), p.stat().st_mtime_ns, p.stat().st_mode]
            for p in sorted(folder.rglob("*")) if p.is_file()}


def drill():
    kit = Path("/opt/kit")
    base = Path("/opt/nct-drill")
    disk = Path("/mnt/drill")
    cmdline = Path("/proc/cmdline").read_text().split()
    assert os.geteuid() == 0 and disk.is_mount() and "nct.isolated=1" in cmdline and __debug__
    stage = next(a.split("=")[1] for a in cmdline if a.startswith("nct.stage="))
    assert stage in ("source", "replace", "restart")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    print("BOOT", stage, boot)
    sys.path.insert(0, str(kit / "primary/scripts"))
    import nct_update_host as h
    def put(path, data):
        h.save(path, data)

    import ast
    legacy = kit / "legacy-host.py"
    assert digest(legacy) == "c90701550e822790af40105f5b4c343b960ca317ca43a79b53e9ad92fc87b6aa"
    old_audit, = [ast.literal_eval(node.value) for node in ast.parse(legacy.read_text()).body
                  if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "RETIREMENT_AUDIT"
                                                          for t in node.targets)]
    pins = json.loads((kit / "checks.json").read_text())
    for name, checksum in pins.items():
        assert digest(kit / name) == checksum
    saved = disk / "recovery"
    if stage == "source":
        assert not base.exists() and not saved.exists()
        saved.mkdir(mode=0o700)
    else:
        # Anchor supplied independently of the replacement disk and the backup.
        anchor = next(a.split("=")[1] for a in cmdline if a.startswith("nct.anchor="))
        assert digest(disk / "manifest") == anchor
        assert stamp(saved) == json.loads((disk / "manifest").read_text())
        assert boot != (saved / "source.boot").read_text()
    if stage == "replace":
        assert not base.exists() and not run("docker", "ps", "-aq")
        print("PASS separate machine, no prior database, containers or history")
    if stage == "restart":
        assert (base / "previous.boot").read_text() != boot

    images = {}
    for name in ("fallback", "legacy", "primary"):
        output = kit / ("unpack-" + name)
        if stage != "restart":
            package = kit / (name + ".tgz")
            if name == "fallback" and stage == "replace":
                package = saved / "history/receipt-fallback.tar"
                assert digest(package) == pins["fallback.tgz"]
            meta = h.validate_package(package, output)
            run("docker", "load", "-i", str(output / "image.tar"))
        else:
            meta = json.loads((output / "release.json").read_text())
        ident = meta["image_config_id"]
        assert run("docker", "image", "inspect", "-f", "{{.Id}}", ident) == ident
        images[name] = ident
    assert len(set(images.values())) == 3
    print("PASS verified packages and independent Recovery helper")

    def session(trial=False):
        work = base / ("qualification" if trial else "installation")
        state_dir, data, authority = work / "state", work / "data", work / "retirement-guard"
        work.mkdir(parents=True, mode=0o700, exist_ok=stage == "restart")
        cfg = dict(state_dir=str(state_dir), data_dir=str(data), container="qualification" if trial else "installation",
                   retirement_guard_dir=str(authority), retirement_guard_required=True)
        host = h.Host(cfg)
        expected = work / "reference.json"
        if stage == "source":
            data.mkdir(mode=0o700)
            host.provision_retirement_guard(images["fallback" if trial else "primary"])
            (work / "bootstrap").write_text(os.urandom(24).hex())
            (work / "bootstrap").chmod(0o600)
        if stage == "replace":
            shutil.copy2(saved / expected.name, expected)
            shutil.copytree(saved / "history", authority)
            assert stamp(authority) == stamp(saved / "history")
            shutil.copytree(saved / "backup", state_dir / ("a" * 32))
        def create(name):
            target = ["docker", "create", "--network", "none", "--restart=no",
                      "-v", f"{authority}:/run/nct-retirement-guard:rw", "-v", f"{data}:/data:rw"]
            settings = dict(NCT_E5_DRILL="synthetic-only", NCT_ACTIVE_COLLECTION_MODE="disabled",
                            NCT_AUTH_MODE="local", NCT_RETIREMENT_GUARD_MODE="required",
                            NCT_RETIREMENT_GUARD_DIR="/run/nct-retirement-guard",
                            NCT_RETIREMENT_DATA_IDENTITY=host.retirement_data_identity)
            if (work / "bootstrap").exists():
                settings.update(NCT_BOOTSTRAP_ADMIN="lead", NCT_BOOTSTRAP_PASSWORD_FILE="/bootstrap")
                target += ["-v", str(work / "bootstrap") + ":/bootstrap:ro"]
            for key, value in settings.items():
                target += ["-e", key + "=" + value]
            return run(*target, images[name])

        def check(name, *actions):
            cid = create(name)
            host.start_writer(cid)
            for _ in range(100):
                if not host.engine.inspect(cid)["State"]["Running"]:
                    print(run("docker", "logs", cid)[-500:])
                    raise RuntimeError("packaged writer stopped")
                ready = subprocess.call(["docker", "exec", cid, "python", "-c",
                    "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/health/readiness')"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if ready == 0:
                    break
                time.sleep(.4)
            else:
                raise RuntimeError("writer not ready")
            for action in actions:
                if action == "qualify":
                    shutil.copy2(kit / "fallback.tgz", authority / "receipt-fallback.tar")
                    (authority / "receipt-fallback.tar").chmod(0o600)
                options = []
                if action == "hold":
                    options = ["-e", "NCT_E5_INITIAL=" + (work / "starting-record.json").read_text()]
                value = json.loads(run("docker", "exec", "-i", *options, cid, "python", "-", action,
                                       stdin=Path(__file__).read_text()))
                if action == "qualify":
                    shutil.copyfile(kit / "fallback.tgz", authority / "receipt-fallback.tar")
                if action == "init":
                    put(expected, value)
                    put(work / "starting-record.json", dict(
                        installation_id=cfg["container"], data_identity=host.retirement_data_identity,
                        lineage_id=json.loads((authority / "lineage-binding.json").read_bytes())["lineage_id"],
                        fallback_sha256=pins["fallback.tgz"], decisions=0, decision_head="uninitialized",
                        retirement_revision=0, retirement_head="root"))
                prior = json.loads(expected.read_text())
                assert value["fixed"] == prior["fixed"]
                events = value["history"]
                assert events[:len(prior["history"])] == prior["history"]
                count = {"hold":2, "release":3, "finish":4}.get(action, len(prior["history"]))
                assert len(events) == count
                for e, (actor, kind, i) in zip(events, [("holder","protect",0),("lead","protect",2),
                                                     ("reviewer","release",0),("lead","release",2)]):
                    assert e["actor"] == actor and e["action"] == kind and e["reason"] == f"drill {kind} {i}"
                    assert e["receipt"] == value["fixed"][3][i] and e["time"]
                put(expected, value)
                print("PASS", cfg["container"], name, action, "decisions", count, "accounts 4 grants 3 receipts 3 files 2")
            target = host.engine.inspect(cid)
            assert host.verify_guard_source(target)
            if events:
                assert digest(authority / "receipt-fallback.tar") == pins["fallback.tgz"]
                probe = subprocess.run(["docker", "exec", cid, "python", "-B", "-c", old_audit,
                                        "/run/nct-retirement-guard", "/data",
                                        host.retirement_data_identity, cfg["container"]],
                                       capture_output=True, text=True, timeout=30)
                assert probe.returncode and "A protection-aware Recovery helper is required" in probe.stderr
                print("PASS live writer binding, fallback bytes, old helper refused")
            host.stop_exact(target)
            run("docker", "rm", cid)
            (work / "bootstrap").unlink(missing_ok=True)

        def reject(name, reason):
            cid = create(name)
            before = stamp(data)
            try:
                host.start_writer(cid)
            except ValueError as exc:
                assert "Receipt protection requires" in str(exc), str(exc)
            else:
                raise AssertionError("Unverified writer admitted")
            assert not host.engine.inspect(cid)["State"]["Running"] and before == stamp(data)
            run("docker", "rm", cid)
            print("PASS blocked before start", reason)

        def restore():
            state = json.loads((work / "backup.json").read_text())
            h.save(host.current, state)
            fallback = images["fallback"]
            host.require_protection_runtime(fallback)
            extracted = host.extract_backup(state, "restored")
            assert host.helper(fallback, "snapshot", root=extracted) == json.loads(
                (state_dir / state["id"] / "before.json").read_text())
            host.mark_retirement_restore_hold(fallback, state["id"])
            if data.exists():
                data.rename(work / "pre-restore")
            extracted.rename(data)
            host.reconcile_retirement_restore(fallback, state["id"])
            print("PASS verified cold restore and reconciliation")

        if stage == "source":
            initial = "fallback" if trial else "primary"
            check(initial, "init", "qualify")
            state = dict(id="a"*32, phase="backup", original={"Image": images[initial]})
            (state_dir / state["id"]).mkdir(mode=0o700)
            h.save(host.current, state)
            host.backup(state)
            assert state["backup_verified"]
            put(work / "backup.json", state)
            check(initial, "hold")
            reject("legacy", "incompatible while held")
            if trial:
                restore()
                check("fallback", "read", "release", "finish")
                reject("legacy", "all released in trial")
                check("fallback", "read")
            else:
                check(initial, "release")
                shutil.copytree(authority, saved / "history")
                shutil.copytree(state_dir / state["id"], saved / "backup")
                shutil.copy2(work / "backup.json", saved / "backup.json")
                shutil.copy2(expected, saved / expected.name)
                (saved / "source.boot").write_text(boot)
                put(disk / "manifest", stamp(saved))
        elif stage == "replace":
            shutil.copy2(saved / "backup.json", work / "backup.json")
            restore()
            event = authority / "receipt-history" / "0000000000000003.json"
            event.rename(work / "retained")
            reject("fallback", "missing event")
            shutil.copyfile(event.with_name("0000000000000001.json"), event)
            event.chmod(0o600)
            reject("fallback", "conflicting event")
            (work / "retained").replace(event)
            check("fallback", "read")
            reject("legacy", "replacement with hold and release")
            check("primary", "read")
            (base / "previous.boot").write_text(boot)
        else:
            check("fallback", "read")
            reject("legacy", "after persistent reboot")
            check("primary", "read", "finish")
            reject("legacy", "after final release")
            check("fallback", "read")
            shutil.copytree(authority, disk / "latest-history")
            assert stamp(authority) == stamp(disk / "latest-history")
            put(disk / "latest-manifest", stamp(authority))
            print("NEWEST", digest(disk / "latest-manifest"))

    if stage == "source":
        session(True)
    session()
    assert stamp(saved) == json.loads((disk / "manifest").read_text())
    print("ANCHOR", digest(disk / "manifest"))
    print("PERSIST_PASS", stage)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Qualification requires assertions")
    if len(sys.argv) == 2:
        inside(sys.argv[1])
    else:
        drill()
