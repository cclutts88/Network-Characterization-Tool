import copy
import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("fcntl")
spec = importlib.util.spec_from_file_location("local_helper_host", Path(__file__).parents[1] / "scripts/nct_update_host.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
IMAGE = "sha256:" + "a" * 64


def test_slow_maintenance_creation_keeps_one_request_and_other_timeouts(monkeypatch):
    engine = module.Docker()
    calls = []

    def request(method, path, body=None, *, timeout=60):
        calls.append((method, path, timeout))
        if path.endswith("/json"):
            return {}
        if timeout < 75:
            raise TimeoutError()
        return {"Id": "created-once"}

    monkeypatch.setattr(engine, "api", request)
    name = "nct-maintenance-helper-" + "a" * 24
    assert engine.create(name, {}) == "created-once"
    assert calls == [("POST", "/containers/create?name=" + name, 180)]
    for other in ("nct", "nct-recovery-console", name + "-other"):
        with pytest.raises(TimeoutError):
            engine.create(other, {})
        assert calls[-1] == ("POST", "/containers/create?name=" + other, 60)
    engine.observe("nct")
    assert calls[-1] == ("GET", "/containers/nct/json", 3)


def test_maintenance_create_timeout_is_specific_and_does_not_replay(monkeypatch):
    engine = module.Docker()
    calls = []

    def unavailable(*args, **kwargs):
        calls.append(args)
        raise TimeoutError()

    monkeypatch.setattr(engine, "api", unavailable)
    with pytest.raises(ValueError, match="timed out creating the maintenance helper"):
        engine.create("nct-maintenance-helper-" + "b" * 24, {})
    assert len(calls) == 1


class Engine:
    def __init__(self, failure=None):
        self.failure, self.calls, self.item, self.created = failure, [], None, None

    def command(self, *args, **kwargs):
        self.calls.append(args)
        assert args[0] not in {"run", "pull"} and "--pull=never" not in args
        if args[:2] == ("image", "inspect"):
            if self.failure == "missing":
                raise ValueError("Image missing")
            return json.dumps([{"Id": IMAGE}])
        if args[0] == "start":
            assert kwargs == {"max_output_bytes": 64 * 1024**2}
            self.item["State"] = {"Running": True, "ExitCode": 0}
            if self.failure == "timeout":
                raise ValueError("Bounded timeout")
            self.item["State"] = {"Running": False, "ExitCode": 1 if self.failure == "nonzero" else 0}
            return "verified output"
        if args[0] == "stop":
            self.item["State"]["Running"] = self.failure == "stop"
        if args[0] == "update" and self.failure == "update":
            raise ValueError("Restart-policy update failed")
        if args[0] == "rm":
            self.item = None
        return ""

    def create(self, name, config):
        self.created = copy.deepcopy(config)
        self.item = {"Id": "helper-id", "Image": IMAGE, "State": {"Running": False}}
        if self.failure == "mismatch":
            self.item["Image"] = "sha256:" + "b" * 64
        return "helper-id"

    def inspect(self, identity):
        return copy.deepcopy(self.item)

    def exists(self, name):
        return self.inspect(name)


def host(tmp_path, engine):
    value = module.Host.__new__(module.Host)
    value.root, value.engine = tmp_path, engine
    return value


@pytest.mark.parametrize("mode,exit_code,change,expected", [
    ("active", 42, {}, True),
    ("active", 1, {}, False),
    ("active", 42, {"ExitCode": 1}, False),
    ("active", 42, {"Running": True}, False),
    ("active", 42, {"Status": "created"}, False),
    ("active", 42, {"Error": "container failed"}, False),
    ("active", 42, {"OOMKilled": True}, False),
    ("snapshot", 42, {}, False),
])
def test_only_verified_active_exit_identifies_unfinished_work(tmp_path, mode, exit_code, change, expected):
    engine = Engine()
    original = engine.command

    def command(*args, **kwargs):
        if args[0] != "start":
            return original(*args, **kwargs)
        engine.item["State"] = {"Status": "exited", "Running": False, "ExitCode": 42, **change}
        raise module.HostCommandFailed(["docker", "start", "--attach", "private-id"], exit_code)

    engine.command = command
    with pytest.raises(ValueError) as error:
        host(tmp_path, engine).helper(IMAGE, mode, root=tmp_path)
    assert isinstance(error.value, module.UnfinishedWork) is expected
    assert ("blocked by unfinished work" in str(error.value)) is expected
    assert "private-id" not in str(error.value)
    assert engine.item is None
    assert engine.calls[-1] == ("rm", "helper-id")


@pytest.mark.parametrize("raw", ["", "garbage", "{}", "null", "[1]", "false"])
def test_saved_work_check_needs_clean_inventory(tmp_path, raw, monkeypatch):
    worker = host(tmp_path, Engine())
    monkeypatch.setattr(worker, "run_helper", lambda *a, **kw: raw)
    with pytest.raises(ValueError, match="could not verify saved work"):
        worker.helper(IMAGE, "active", root=tmp_path)


def test_attached_check_preserves_code_without_output():
    with pytest.raises(module.HostCommandFailed) as error:
        module.run([sys.executable, "-c", "print('private data'); raise SystemExit(42)"])
    assert error.value.returncode == 42
    assert "private data" not in str(error.value)


def test_local_create_pins_image_and_preserves_mount_and_network_restrictions(tmp_path):
    engine = Engine()
    assert host(tmp_path, engine).run_helper("mutable-tag", ["--read-only", "--mount", "type=bind,src=/saved,dst=/data,readonly"], ["check.py"]) == "verified output"
    config = engine.created
    assert config["Image"] == IMAGE and config["Entrypoint"] == ["python"]
    assert config["Env"] == ["PYTHONPATH=/app"] and config["Cmd"] == ["check.py"]
    assert config["HostConfig"] == {
        "NetworkMode": "none",
        "ReadonlyRootfs": True,
        "Mounts": [{"Type": "bind", "Source": "/saved", "Target": "/data", "ReadOnly": True}],
        "RestartPolicy": {"Name": "no"},
        "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"},
    }
    assert engine.item is None


@pytest.mark.parametrize("failure", ["missing", "nonzero", "timeout", "stop", "update", "mismatch"])
def test_helper_failures_never_pull_and_cleanup_is_proved(tmp_path, failure):
    engine = Engine(failure)
    if failure == "stop":
        # Simulate an attach timeout followed by a helper that refuses to stop.
        original = engine.command
        def command(*args, **kwargs):
            if args[0] == "start":
                engine.item["State"]["Running"] = True
                raise ValueError("Bounded timeout")
            return original(*args, **kwargs)
        engine.command = command
    with pytest.raises(ValueError):
        host(tmp_path, engine).run_helper(IMAGE, [], ["check.py"])
    if failure == "missing":
        assert engine.created is None and not list(tmp_path.iterdir())
    elif failure == "stop":
        assert engine.item["State"]["Running"] and not any(c[0] == "rm" for c in engine.calls)
    elif failure == "update":
        assert any(c[0] == "stop" for c in engine.calls) and not engine.item["State"]["Running"]
        assert not any(c[0] == "rm" for c in engine.calls)
    elif failure == "mismatch":
        assert not any(c[0] in {"start", "stop", "rm"} for c in engine.calls)
    else:
        assert engine.item is None


@pytest.mark.parametrize("options", [["--privileged"], ["--mount"], ["--mount", "type=volume,src=/saved,dst=/data"], ["--mount", "type=bind,src=/saved,dst=/data,readonly=false"]])
def test_unreviewed_helper_options_refused_before_create(tmp_path, options):
    engine = Engine()
    with pytest.raises(ValueError):
        host(tmp_path, engine).run_helper(IMAGE, options, ["check.py"])
    assert engine.created is None


@pytest.mark.parametrize("mode,immutable,elapsed,error", [
    ("snapshot", True, 240, None),
    ("snapshot", True, 901, "snapshot.*timed out.*900"),
    ("snapshot", False, 240, "timed out.*180"),
    ("active", True, 240, "timed out.*180"),
])
def test_only_immutable_inventory_gets_extra_time(tmp_path, monkeypatch, mode, immutable, elapsed, error):
    engine = Engine()
    original = engine.command
    calls = []

    def command(*args, **kwargs):
        if args[0] != "start":
            return original(*args, **kwargs)
        calls.append(args)
        assert kwargs["max_output_bytes"] == 64 * 1024**2
        engine.item["State"] = {"Running": False, "ExitCode": 0}
        return module.Docker().command(*args, **kwargs)

    class Process:
        returncode = None

        def __init__(self, args, *, stdout, **kwargs):
            stdout.write(b'["complete"]')
            stdout.flush()
            self.started = clock[0]

        def poll(self):
            if clock[0] - self.started >= elapsed:
                self.returncode = 0
            return self.returncode

        def kill(self):
            self.returncode = -9

        def wait(self):
            assert self.returncode is not None

    clock = [0]

    def tick(seconds):
        clock[0] += 0.5  # Advance simulated time without a real maintenance wait.

    monkeypatch.setattr(engine, "command", command)
    monkeypatch.setattr(module.subprocess, "Popen", Process)
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(module.time, "sleep", tick)
    worker = host(tmp_path, engine)
    if error:
        with pytest.raises(ValueError, match=error):
            worker.helper(IMAGE, mode, root=tmp_path, immutable=immutable)
    else:
        assert worker.helper(IMAGE, mode, root=tmp_path, immutable=immutable) == ["complete"]
    assert calls == [("start", "--attach", "helper-id")]
    assert engine.item is None and engine.calls[-1] == ("rm", "helper-id")
    receipt, = tmp_path.glob("nct-maintenance-helper-*.json")
    assert json.loads(receipt.read_text())["phase"] == "stopped"


@pytest.mark.parametrize("change,error", [
    ({"files": {"capture": "modified"}}, "retained evidence file changed"),
    ({"artifact_registry": []}, "Registered evidence identities changed"),
    ({"database": {"tables": {"scan_runs": 1}}}, "record count decreased"),
])
def test_snapshot_differences_never_pass_verification(tmp_path, monkeypatch, change, error):
    worker = host(tmp_path, Engine())
    state = {"id": "operation", "candidate_image_id": IMAGE}
    folder = tmp_path / state["id"]
    folder.mkdir()
    before = {"files": {"capture": "original"}, "artifact_registry": ["id"],
              "database": {"tables": {"scan_runs": 2}}}
    (folder / "before.json").write_text(json.dumps(before))
    monkeypatch.setattr(worker, "helper", lambda image, mode, progress=None: {**before, **change})
    with pytest.raises(ValueError, match=error):
        worker.verify_evidence(state)
    assert not state.get("evidence_verified") and not (folder / "after.json").exists()


def test_large_inventory_is_complete_with_helper_bound_but_generic_limit_stays_small():
    command = [sys.executable, "-c", "import sys;sys.stdout.write('x'*(9*1024**2))"]
    with pytest.raises(ValueError, match="limit"):
        module.run(command, timeout=10)
    result = module.run(command, timeout=10, max_output_bytes=64 * 1024**2)
    assert len(result) == 9 * 1024**2


def test_inventory_output_remains_bounded_and_timeout_is_enforced():
    with pytest.raises(ValueError, match="output limit.*67108864"):
        module.run([sys.executable, "-c", "import sys;sys.stdout.write('x'*(65*1024**2))"], timeout=10, max_output_bytes=64 * 1024**2)
    with pytest.raises(ValueError, match="timed out.*0.1"):
        module.run([sys.executable, "-c", "import time;time.sleep(10)"], timeout=0.1, max_output_bytes=64 * 1024**2)
    with pytest.raises(ValueError, match="Invalid"):
        module.run([sys.executable, "-c", "pass"], max_output_bytes=65 * 1024**2)


def test_docker_inventory_accepts_complete_response_larger_than_one_megabyte(monkeypatch):
    inventory = [
        {"Id": str(index), "Names": ["/container-" + str(index)], "Labels": {"padding": "x" * 1024}}
        for index in range(1200)
    ]
    payload = json.dumps(inventory).encode()
    assert len(payload) > 1024**2

    class Response:
        status = 200

        def __init__(self):
            self.body = io.BytesIO(payload)

        def read(self, size=-1):
            return self.body.read(size)

    class Socket:
        def settimeout(self, _timeout):
            pass

        def connect(self, path):
            assert path == "/var/run/docker.sock"

    class Connection:
        def __init__(self, _host, timeout):
            assert timeout == 60
            self.sock = None

        def request(self, method, path, body, headers):
            assert (method, path, body) == ("GET", "/containers/json?all=true", None)
            assert headers == {"Content-Type": "application/json"}

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(module.http.client, "HTTPConnection", Connection)
    monkeypatch.setattr(module.socket, "socket", lambda *_args: Socket())

    assert module.Docker().inventory() == inventory


def test_docker_management_response_limit_fails_before_json_truncation(monkeypatch):
    payload = b"[" + b" " * (8 * 1024**2) + b"]"

    class Response:
        status = 200

        def __init__(self):
            self.body = io.BytesIO(payload)

        def read(self, size=-1):
            return self.body.read(size)

    class Socket:
        def settimeout(self, _timeout):
            pass

        def connect(self, _path):
            pass

    class Connection:
        def __init__(self, _host, timeout):
            self.sock = None

        def request(self, *_args):
            pass

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(module.http.client, "HTTPConnection", Connection)
    monkeypatch.setattr(module.socket, "socket", lambda *_args: Socket())

    with pytest.raises(ValueError, match="response exceeds"):
        module.Docker().inventory()
    with pytest.raises(ValueError, match="Invalid bounded"):
        module.Docker().api("GET", "/containers/json?all=true", max_response_bytes=65 * 1024**2)


def test_console_launch_protects_startup_idle_and_delayed_close(tmp_path):
    from unittest.mock import Mock

    engine = Mock()
    engine.inspect.return_value = {"State": {"Running": True}, "Image": IMAGE}
    config = dict(state_dir=str(tmp_path/"state"), data_dir=str(tmp_path/"data"),
                  console_container="console", console_image_id=IMAGE, console_url="https://console")
    service = module.Host(config, engine)
    cli = module.Host(config, engine)
    service.last_access -= 901
    with service.console_guard() as guard:
        previous = guard.read()

    def during_start(url, accept):
        assert url.endswith("/health") and accept({"contract": module.CONTRACT})
        service.stop_console()
        service.stop_console(close_generation=previous)

    cli.wait_url = during_start
    code = cli.launch("host-recovery")["url"].split("#handoff=")[1]
    service.stop_console()  # CLI handoff is still outstanding.
    service.stop_console(close_generation=previous)
    engine.command.assert_called_once_with("start", "console")
    identity = service.identity

    def cleanup_after_consume(*args, **kwargs):
        actor = identity(*args, **kwargs)
        service.stop_console()
        return actor

    service.identity = cleanup_after_consume
    session = service.exchange_handoff(code)
    service.identity = identity
    assert identity(session["token"]) == "host-recovery"
    with pytest.raises(PermissionError):
        service.exchange_handoff(code)
    service.stop_console()
    engine.command.assert_called_once_with("start", "console")
    service.last_access -= 901
    service.stop_console()
    engine.command.assert_called_with("stop", "console")
    engine.command.reset_mock()
    service.wait_url = during_start
    code = service.launch("operator")["url"].split("#handoff=")[1]
    service.identity(code, "handoff", consume=True)
    service.stop_console()
    service.stop_console(close_generation=previous)
    with service.console_guard() as guard:
        current = guard.read()
    with service.worker_guard:
        service.stop_console(close_generation=current)
    engine.command.assert_called_once_with("start", "console")
    service.stop_console(close_generation=current)
    engine.command.assert_called_with("stop", "console")
    engine.inspect.return_value["Image"] = "unexpected"
    with pytest.raises(ValueError, match="installed identity"):
        service.stop_console(close_generation=current)
    with pytest.raises(ValueError, match="installed identity"):
        service.launch("operator")


def test_console_guard_rejects_linked_files(tmp_path):
    service = host(tmp_path, Engine())
    target = tmp_path / "other"
    target.write_bytes(b"preserve")
    lock = tmp_path / "console.lock"
    lock.symlink_to(target)
    with pytest.raises(OSError), service.console_guard():
        pytest.fail("followed symbolic link")
    lock.unlink()
    lock.hardlink_to(target)
    with pytest.raises(ValueError, match="lock file"), service.console_guard():
        pytest.fail("accepted multiple hard links")
    assert target.read_bytes() == b"preserve"
