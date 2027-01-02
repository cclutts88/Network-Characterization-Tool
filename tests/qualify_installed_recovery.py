"""Disconnected, disposable fresh installation and rollback rehearsal. No live inputs."""
import hashlib
import http.cookiejar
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

from qualify_packaged_recovery import digest, run, stamp

KIT = Path("/opt/kit")
PACKAGE = Path("/opt/package")
SAFE = Path("/mnt/drill")
LOCAL = Path("/root/qa")
INSTALLED = Path("/opt/nct-recovery")
STAGES = ("fresh", "upgrade", "rollback", "restored", "released")


def install():
    import pty
    import select
    import termios

    assert not INSTALLED.exists() and not Path("/var/lib/nct").exists()
    assert not run("docker", "ps", "-aq") and not run("docker", "images", "-q")
    LOCAL.mkdir(mode=0o700)
    cmd = ["sh", str(PACKAGE / "scripts/nct-install-range.sh"), "127.0.0.1"]
    os.environ["NCT_PERSIST_ROOT"] = "/var/lib/nct"
    run(*cmd, "check-fresh")
    password = secrets.token_urlsafe(30)
    pid, terminal = pty.fork()
    if not pid:
        os.execvp("sh", cmd + ["fresh"])
    sent = 0
    output = bytearray()
    prompts = [b"New password (", b"Confirm password:"]
    while True:
        if select.select([terminal], [], [], .3)[0]:
            try:
                output.extend(os.read(terminal, 65536))
            except OSError:
                break
            if sent < 2 and prompts[sent] in output and not termios.tcgetattr(terminal)[3] & termios.ECHO:
                os.write(terminal, password.encode() + b"\n")
                sent += 1
        if time.monotonic() > 540:
            raise TimeoutError("fresh installation")
    os.close(terminal)
    (LOCAL / "install.log").write_bytes(output.replace(password.encode(), b"[redacted]"))
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0 and sent == 2
    (LOCAL / "pw").write_text(password)
    assert not Path("/var/lib/nct/deployment/bootstrap/initial-password.txt").exists()
    print("PASS fresh offline installer, two hidden prompts")


def scan_work(app, request, ref, *, initialize=False, active=False, before_limits=False, approve=False):
    """Use the installed app's admin session. Never clear the independent scan pause."""
    route = "/api/mission-environment/scan-limit-"

    def api(name, data=None):
        return request(route + name, data, False)

    if initialize:
        scope = request("/api/network-scopes", {"label": "Drill"}, False)
        request("/api/collection-safety-setup/reviews", dict(
            scope_id=scope["scope_id"], expected_scope_version=scope["version"],
            expected_no_strike_revision=0, empty_no_strike_reviewed=True,
            reason="Disconnected rehearsal"), False)
        ref["proposal"] = {"scopes": [dict(scope_id=scope["scope_id"],
                                           version=scope["version"], ranges="192.0.2.0/29")]}
    script = """
from datetime import datetime, timezone
from pathlib import Path
import hashlib, json, sqlite3, sys
from app import poc, scan_work_recovery as recovery
root = Path("/data")
db = root / "analyzer.db"
assert not (root / "recovery/update-maintenance.json").exists()
if sys.argv[1] == "init":
    assert not recovery.recovery_pause(root)
    recovery.write_recovery_pause(root, dict(
        contract=recovery.PAUSE_CONTRACT, state="review_required", reason="Disconnected rehearsal",
        plan_digest=recovery.diagnose_scan_work(db)["plan_digest"],
        scan_contact_paused=True, passive_contact_paused=False, device_contact_paused=False,
        local_processing_paused=False, storage_maintenance_paused=False))
    assert recovery.scan_contact_paused(root)
    when = datetime(2090, 1, 1, tzinfo=timezone.utc)
    for index, targets in enumerate((["192.0.2.0/28"], ["192.0.2.1/32"])):
        schedule = poc.create_scan_schedule(poc.ScanScheduleCreate(
            name="Drill " + str(index), enabled=True, created_by="admin", profile_id="builtin-standard",
            profile_version=2, targets=targets, manual_targets=targets, interface="eth0",
            first_run_at=when), db)
        poc.prepare_schedule_occurrence(schedule["schedule_id"], advance_schedule=False,
            trigger_key="drill", actor="admin", now=when, db_path=db)
        poc.prepare_scan_run(poc.ScanRunRequest(operator="admin", originating_host="nct-drill",
            interface="eth0", targets=targets, manual_targets=targets, capture=True), db, interfaces={"eth0"})
assert recovery.scan_contact_paused(root)
with sqlite3.connect("file:/data/analyzer.db?mode=ro", uri=True) as conn:
    conn.execute("BEGIN")
    rows = {table: list(conn.execute("SELECT * FROM " + table + " ORDER BY rowid")) for table in
            ("scan_runs", "scan_run_scope_contexts", "scan_schedule_occurrences", "scan_schedule_chunks",
             "scan_schedule_scope_contexts", "scan_schedule_definitions", "scan_schedules")}
    assert len(rows["scan_runs"]) == len(rows["scan_schedules"]) == len(rows["scan_schedule_occurrences"]) == 2
    assert conn.execute("SELECT count(*) FROM scan_runs WHERE status='queued'").fetchone()[0] == 2
    assert conn.execute("SELECT count(*) FROM scan_schedule_chunks WHERE state='waiting'").fetchone()[0] == 2
    assert not list((root / "scan-runs").glob("*/manifest.json"))
    rows["pause"] = recovery.pause_path(root).read_text()
    print(hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest())
"""
    def check(mode):
        result = run("docker", "exec", "-i", app, "python", "-B", "-", mode, stdin=script)
        assert len(result) == 64 and result == ref.setdefault("queue", result)

    check("init" if initialize else "read")
    if before_limits:
        print("PASS independent pause and original queue", ref["queue"])
        return
    if initialize or approve:
        preview = api("preview", ref["proposal"])
        assert len(preview["items"]) == 6
        ref["exceptions"] = sorted([[i["kind"], i["id"]] for i in preview["items"]
                                     if i["outcome"] == "Outside proposed limits"])
        assert [row[0] for row in ref["exceptions"]] == ["Prepared run", "Scan", "Schedule"]
        assert sum(i["outcome"] == "Inside proposed limits" for i in preview["items"]) == 3
        api("review", dict(proposal=ref["proposal"], comparison=preview["comparison"]))
        api("decision", dict(action="approve", token=api("decision")["token"], reason="Drill approval"))
        check("read")
    status = api("decision")
    assert status["current"] and status["review"] == 1
    assert status["saved"]["proposal"] == ref["proposal"]
    assert status["saved"]["actor"] == "admin"
    if active:
        assert not status["pending"] and status["active"] == dict(
            proposal=ref["proposal"], revision=1, actor="admin")
        assert sorted([[i["kind"], i["id"]] for i in status["holds"]]) == ref["exceptions"]
        assert not any(i["resumable"] for i in status["holds"])
    else:
        assert not status["active"] and not status["holds"]
        assert status["pending"] == ref.setdefault("pending", status["pending"])
        assert status["pending"]["actor"] == "admin" and status["pending"]["revision"] == 1
    print("PASS scan limits", "active" if active else "approved", "three matches, three exceptions, pause and queue", ref["queue"])


def main():
    if not __debug__ or os.getuid() != 0 or "nct.isolated=1" not in Path("/proc/cmdline").read_text().split():
        raise RuntimeError("Requires an isolated test guest with assertions enabled")
    os.umask(0o077)
    assert SAFE.is_mount() and run("findmnt", "-no", "SOURCE", str(SAFE)) == "/dev/vdb"
    for interface in Path("/sys/class/net").iterdir():
        if interface.name not in {"lo", "docker0"}:
            assert interface.name.startswith("veth") and (interface / "master").resolve().name == "docker0"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    previous = sorted(SAFE.glob("checkpoint-*.json"))
    step = len(previous)
    stage = STAGES[step]
    print("BOOT", stage, boot)
    assert all(json.loads(p.read_bytes())["boot"] != boot for p in previous)
    if previous:
        assert (LOCAL / "anchor").read_text() == digest(previous[-1])
    pins = json.loads((KIT / "pins.json").read_bytes())
    for name, sha in pins.items():
        assert digest(KIT / name) == sha
    if not step:
        install()

    sys.path.insert(0, str(INSTALLED))
    import nct_update_host as h
    assert Path(h.__file__) == INSTALLED / "nct_update_host.py"
    assert digest(Path(h.__file__)) == digest(PACKAGE / "scripts/nct_update_host.py")
    cfg = json.loads((INSTALLED / "config.json").read_bytes())
    engine = h.Docker()
    host = h.Host(cfg, engine)
    app, console = cfg["container"], cfg["console_container"]
    authority = Path(cfg["retirement_guard_dir"])
    assert authority == Path("/var/lib/nct/retirement-guard")
    data = Path(cfg["data_dir"])
    old, new = [json.loads((KIT / (n + ".json")).read_bytes()) for n in ("return", "new")]
    assert old["build_commit"] != new["build_commit"] and old["image_config_id"] != new["image_config_id"]
    assert old["build_commit"] == json.loads((PACKAGE / "release.json").read_bytes())["commit"]
    for meta, name in ((old, "return"), (new, "new")):
        assert pins[name + ".tgz"] == meta["sha256"]
        assert meta["source_builds"][0]["build_commit"] == (new if name == "return" else old)["build_commit"]
    for _ in range(120):
        if subprocess.call(["systemctl", "is-active", "--quiet", "nct-recovery-host"]) == 0:
            break
        time.sleep(1)
    assert run("systemctl", "is-active", "nct-recovery-host") == "active"
    assert run("systemctl", "is-enabled", "nct-recovery-host") == "enabled"
    credentials = dict(username="admin", password=(LOCAL / "pw").read_text())
    context = ssl.create_default_context(cafile=cfg["ca_file"])

    def ready():
        host.wait_url(cfg["application_url"] + "/health/readiness", lambda v: v.get("healthy") is True)

    def session(meta, phase):
        ready()
        target = engine.inspect(app)
        assert target["Image"] == meta["image_config_id"]
        if step == 0:
            assert target["HostConfig"]["RestartPolicy"]["Name"] == "no"
        if step:
            assert not engine.inspect(console)["State"]["Running"]
        assert engine.inspect(console)["Image"] == cfg["console_image_id"]
        for row in engine.inventory():
            if row["Id"] != target["Id"] and row["ImageID"] in (old["image_config_id"], new["image_config_id"]):
                other = engine.inspect(row["Id"])
                assert not other["State"]["Running"] and other["HostConfig"]["RestartPolicy"]["Name"] == "no"
        assert host.verify_guard_source(target)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))

        def request(path, body=None, recovery=True):
            url = cfg["console_url" if recovery else "application_url"] + path
            headers = {"Content-Type": "application/json", "X-NCT-Recovery": "1"}
            if isinstance(body, Path):
                headers["Content-Type"] = "application/octet-stream"
                body = body.read_bytes()
            elif body is not None:
                body = json.dumps(body).encode()
            with opener.open(urllib.request.Request(url, data=body, headers=headers), timeout=240) as res:
                return json.load(res)
        assert request("/health", recovery=False)["build_commit"] == meta["build_commit"]
        request("/api/auth/login", credentials, False)
        if not step:
            for _ in range(120):
                if host.read()["phase"] == "complete":
                    break
                time.sleep(.5)
            ready()
        assert engine.inspect(app)["HostConfig"]["RestartPolicy"]["Name"] == "unless-stopped"
        assert host.read()["phase"] == phase
        handoff = request("/api/updates/launch", {}, False)
        request("/api/exchange", {"code": handoff["url"].split("#handoff=")[1]})
        assert request("/api/status")["operation"]["phase"] == phase
        print("PASS signed in, running image, single writer, Recovery", phase, meta["build_commit"][:9])
        return request, target["Id"]

    def close(request):
        if engine.inspect(console)["State"]["Running"]:
            request("/api/close", {})
        for _ in range(100):
            if not engine.inspect(console)["State"]["Running"]:
                return
            time.sleep(.25)
        raise RuntimeError("console did not close")

    def finish(request, identifier, phase):
        last = None
        for _ in range(420):
            status = request("/api/status")
            op = status["operation"]
            assert op["id"] == identifier
            if op["phase"] != last:
                last = op["phase"]
                print("STEP", last)
            if last in ("failed", "interrupted", "repair_review", "awaiting_compatible_recovery"):
                raise RuntimeError(op.get("detail", "")[:210])
            if last == phase and status.get("sign_in_ready"):
                break
            time.sleep(.5)
        else:
            raise TimeoutError("verification")
        reply = request("/api/verify-sign-in", dict(credentials, operation_id=identifier, phase=phase))["operation"]
        assert reply["controller_sign_in_verified"] and reply["id"] == identifier
        assert reply["phase"] == ("complete" if phase == "awaiting_sign_in" else "restored")
        time.sleep(1)
        close(request)
        ready()
        assert not (data / "recovery/update-maintenance.json").exists()
        print("PASS verified final sign-in and restart", reply["phase"])

    ref = json.loads(previous[-1].read_bytes()) if previous else {}
    if previous:
        assert stamp(SAFE / ("history-" + str(step - 1))) == ref["stamp"]
        assert stamp(authority) == ref["stamp"]
    actor_plan = [("holder", "protect", 0), ("admin", "protect", 2),
                  ("reviewer", "release", 0), ("admin", "release", 2)]

    def build_checkpoint(events):
        # The installer supplies the host identity. Keep the initial DB lineage on
        # the second disk and recompute the head from the observed decision trail.
        check = dict(installation_id=app, data_identity="bind:" + str(data.resolve()),
                     lineage_id=ref["lineage"], fallback_sha256=old["sha256"],
                     retirement_revision=0, retirement_head="root", decisions=len(events),
                     decision_head="uninitialized")
        if events:
            canonical = json.dumps(events[-1], sort_keys=True, separators=(",", ":"))
            check["decision_head"] = hashlib.sha256(canonical.encode()).hexdigest()
        return check

    def verify_checkpoint(events, *, mismatch=False):
        check = build_checkpoint(events)
        script = (KIT / "receipt_checkpoint.py").read_text()
        def attempt(expected):
            return subprocess.run(["docker", "exec", "-i", app, "python", "-B", "-c", script],
                                  input=json.dumps(expected), capture_output=True, text=True, timeout=90)
        result = attempt(check)
        assert result.returncode == 0, result.stderr[-300:]
        assert json.loads(result.stdout) == dict(checkpoint_matches=True, decisions=len(events),
            holds=[0, 1, 2, 1, 0][len(events)], retirements=0, initialized=bool(events))
        if mismatch:
            for key, value in (("lineage_id", "foreign"), ("fallback_sha256", "0"*64),
                               ("decision_head", "a"*64), ("retirement_revision", 1)):
                refused = attempt(dict(check, **{key: value}))
                assert refused.returncode != 0 and refused.stderr.startswith("STOP.") and not refused.stdout
            print("PASS refused foreign lineage, changed fallback, wrong head and retirement mismatch")
        print("PASS independent installation checkpoint", len(events))

    def inspect(action, count):
        payload = (KIT / "qualify_packaged_recovery.py").read_text()
        line = run("docker", "exec", "-i", "-e", "NCT_E5_DRILL=synthetic-only", "-e",
                   "NCT_E5_INSTALLED=1", "-e", "NCT_E5_INITIAL=" + json.dumps(build_checkpoint([]) if action == "early" else None),
                   app, "python", "-B", "-", action, stdin=payload)
        result = json.loads(line)
        fixed, history = result["fixed"], result["history"]
        assert fixed == ref.setdefault("fixed", fixed)
        prior = ref.get("history", [])
        assert history[:len(prior)] == prior and len(history) == count
        for event, (actor, kind, index) in zip(history, actor_plan):
            assert (event["actor"], event["action"]) == (actor, kind)
            assert event["reason"] == f"drill {kind} {index}" and event["time"]
            assert event["receipt"] == fixed[3][index]
        ref["history"] = history
        if count:
            assert digest(authority / "receipt-fallback.tar") == old["sha256"]
        print("PASS", action, count, "decisions, accounts/grants/files/receipts", list(map(len, fixed)))

    intended = new if stage == "rollback" else old
    request, cid = session(intended, "restored" if step >= 3 else "complete")
    if step:
        assert cid == ref["runtime"]
        print("PASS automatic startup", stage, cid[:12])
        verify_checkpoint(ref["history"], mismatch=stage == "released")
        assert stamp(authority) == ref["stamp"]
    if step:
        scan_work(app, request, ref, active=step >= 2)
    if stage == "fresh":
        close(request)
        assert host.read()["verification_mode"] == "fresh_normal_sign_in"
        assert host.read()["controller_sign_in_verified"]
        ref["original"] = cid
        ref["lineage"] = json.loads((authority / "lineage-binding.json").read_bytes())["lineage_id"]
        inspect("init", 0)
        artifact = authority / "receipt-fallback.tar"
        assert not artifact.exists()
        unpack = LOCAL / "return"
        assert h.validate_package(KIT / "return.tgz", unpack)["image_config_id"] == old["image_config_id"]
        assert engine.inspect(app)["Image"] == old["image_config_id"]
        shutil.copyfile(KIT / "return.tgz", artifact)
        artifact.chmod(0o600)
        inspect("qualify", 0)
        shutil.copyfile(KIT / "return.tgz", artifact)
        before = stamp(authority)
        verify_checkpoint([], mismatch=True)
        assert before == stamp(authority)
        inspect("early", 1)
        scan_work(app, request, ref, initialize=True)
    elif stage == "upgrade":
        inspect("read", 1)
        plan = request("/api/upload", KIT / "new.tgz")
        assert plan["phase"] == "validated"
        ref["update"] = plan["id"]
        request("/api/apply", dict(plan_digest=plan["plan_digest"]))
        finish(request, plan["id"], "awaiting_sign_in")
        op = host.read()
        assert op["package_sha256"] == new["sha256"]
        assert all(op[k] for k in ("backup_verified", "evidence_verified", "controller_sign_in_verified"))
        request, cid = session(new, "complete")
        assert cid != ref["original"]
        scan_work(app, request, ref, active=True)
        close(request)
        inspect("read", 1)
        inspect("late", 2)
        inspect("release", 3)
    elif stage == "rollback":
        inspect("read", 3)
        marker = data / "later-synthetic.txt"
        with marker.open("xb") as f:
            f.write(b"Preserve work made after backup")
        ref["marker"] = [digest(marker), marker.stat().st_mtime_ns]
        op = request("/api/status")["operation"]
        assert op["id"] == ref["update"]
        request("/api/rollback", dict(confirm="RECOVER REVIEWED", recovery_action="restore",
                                     recovery_revision=op["recovery_revision"]))
        finish(request, ref["update"], "awaiting_restore_sign_in")
        assert host.read()["verified_runtime_uses_original"] and not marker.exists()
        request, cid = session(old, "restored")
        assert cid == ref["original"]
        scan_work(app, request, ref, active=True)
        close(request)
        inspect("read", 3)
    elif stage == "restored":
        close(request)
        inspect("read", 3)
        inspect("finish", 4)
    else:
        inspect("read", 4)
        close(request)
    if step >= 2:
        preserved = Path(host.read()["quarantine_path"]) / "later-synthetic.txt"
        assert ref["marker"] == [digest(preserved), preserved.stat().st_mtime_ns]
        print("PASS later work preserved separately")
    assert host.verify_guard_source(engine.inspect(app))
    if stage == "released":
        # Exercise the incompatible writer check without overwriting the retained rollback plan.
        before = engine.inspect(app)
        stale = h.validate_package(KIT / "legacy.tgz", LOCAL / "legacy")
        run("docker", "load", "-i", str(LOCAL / "legacy/image.tar"))
        try:
            host.require_protection_runtime(stale["image_config_id"], target=before)
        except ValueError as exc:
            assert "Receipt protection requires" in str(exc)
        else:
            raise AssertionError("Legacy application admitted")
        assert engine.inspect(app)["State"]["StartedAt"] == before["State"]["StartedAt"]
        inspect("read", 4)
        print("PASS incompatible image refused after final release")
    archive = SAFE / ("history-" + str(step))
    verify_checkpoint(ref["history"])
    shutil.copytree(authority, archive)
    ref.update(boot=boot, runtime=cid, stamp=stamp(authority))
    assert stamp(archive) == ref["stamp"]
    checkpoint = SAFE / f"checkpoint-{step}.json"
    with checkpoint.open("x") as f:
        json.dump(ref, f, sort_keys=True)
    (LOCAL / "anchor").write_text(digest(checkpoint))
    print("CHECKPOINT", len(ref["history"]), digest(checkpoint))
    print("FULL_PASS", stage)


if __name__ == "__main__":
    main()
