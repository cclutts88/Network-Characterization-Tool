"""Recovery may wait once on boot, never schedule an independent restart."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

fcntl = pytest.importorskip("fcntl")
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import nct_update_host as host


@pytest.fixture
def boot(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    ctx = SimpleNamespace(config=tmp_path / "config.json", state=state, lock=tmp_path / "lock",
                          journal=tmp_path / "helper-upgrade.json", hold=tmp_path / "hold",
                          status="failed", now=101, after_sleep=lambda: None)
    host.save(ctx.config, {"state_dir": str(state), "maintenance_lock": str(ctx.lock)})
    monkeypatch.setattr(host, "BOOT_MARKER", tmp_path / "once")
    monkeypatch.setattr(host, "BOOT_HOLD", ctx.hold)

    def sleep(seconds):
        ctx.now += seconds
        ctx.after_sleep()

    monkeypatch.setattr(host, "time", SimpleNamespace(monotonic=lambda: ctx.now, sleep=sleep))
    monkeypatch.setattr(host, "_service_property", lambda unit, key: {
        "ActiveState": ctx.status, "ActiveEnterTimestampMonotonic": "100000000",
        "SubState": "auto-restart", "Result": "exit-code"}[key])
    return ctx


def test_failed_boot_wait_bounded_and_not_repeated(boot):
    assert not host.check_start(boot.config)
    assert 1000 <= boot.now < 1003
    boot.now = 101
    assert not host.check_start(boot.config)
    assert boot.now == 101
    boot.status = "active"
    assert host.check_start(boot.config)


@pytest.mark.parametrize("reason", ["inactive", "deactivating", "late", "hold", "worker", "pending",
                                    "invalid", "symlink", "lock", "no_sign_in", "active_check"])
def test_no_automatic_return_with_unknown_or_unsafe_state(boot, reason):
    current = boot.state / "operation.json"
    with boot.lock.open("w") as lock:
        if reason in {"inactive", "deactivating"}:
            boot.status = reason
        elif reason == "late":
            boot.now += 31
        elif reason == "hold":
            boot.hold.touch()
        elif reason == "worker":
            host.save(boot.state / "nct-maintenance-helper-1.json", {"phase": "running"})
        elif reason == "invalid":
            current.write_text("{")
        elif reason == "symlink":
            current.symlink_to(boot.config)
        elif reason == "lock":
            fcntl.flock(lock, fcntl.LOCK_EX)
        else:
            host.save(current, {"phase": "applying" if reason == "pending" else "complete",
                                "controller_sign_in_verified": reason != "no_sign_in",
                                "activity": {"active": reason == "active_check"}})
        before = boot.now
        assert not host.check_start(boot.config)
        assert boot.now == before


@pytest.mark.parametrize("change", ["clean", "hold", "work", "interrupted", "deadline"])
def test_recheck_before_late_start(boot, change):
    def change_state():
        boot.status = "active"
        if change == "hold":
            boot.hold.touch()
        if change == "work":
            host.save(boot.state / "operation.json", {"phase": "applying"})
        if change == "interrupted":
            boot.journal.write_text("{}")
        if change == "deadline":
            boot.now = 1001

    boot.after_sleep = change_state
    assert host.check_start(boot.config) == (change == "clean")


def test_ordinary_boot_preserves_operation_reconciliation(boot):
    host.save(boot.state / "operation.json", {"phase": "applying"})
    boot.status = "active"
    assert host.check_start(boot.config)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="live Linux lock ownership")
@pytest.mark.parametrize("phase,key", [("start_intent", "new_config_sha256"),
                                      ("rollback_start_intent", "config_sha256")])
def test_only_current_upgrade_lock_owner_can_start(boot, phase, key):
    boot.status = "active"
    with boot.lock.open("w") as lock:
        owner = {"pid": os.getpid(), "fd": lock.fileno(), "boot": host.BOOT_ID.read_text().strip()}
        journal = {"contract": "nct-helper-upgrade-v1", "config_path": str(boot.config),
                   "phase": phase, "start_owner": owner, key: host.digest_file(boot.config)}
        host.save(boot.journal, journal)
        assert not host.check_start(boot.config)
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert host.check_start(boot.config)
        assert not host._startup_allowed(boot.config, True)
        for altered in ({"phase": "files_intent"}, {key: "bad"}, {"start_owner": {}},
                        {"start_owner": dict(owner, boot="old")}, {"start_owner": dict(owner, fd=-1)}):
            host.save(boot.journal, dict(journal, **altered))
            assert not host.check_start(boot.config)
        host.save(boot.journal, journal)
    assert not host.check_start(boot.config)


@pytest.mark.parametrize("version", [b"unknown", b"242", b"243", b"252.39-1"])
def test_supported_service_manager(monkeypatch, version):
    monkeypatch.setattr(host.subprocess, "run", lambda *a, **kw: None)
    monkeypatch.setattr(host.subprocess, "check_output", lambda cmd, **kw: b"enabled" if "is-enabled" in cmd else version)
    if version in (b"unknown", b"242"):
        with pytest.raises(ValueError):
            host.check_service_manager()
    else:
        host.check_service_manager()


def test_automatic_docker_retry_is_a_failed_start(boot):
    boot.status = "activating"
    boot.after_sleep = lambda: setattr(boot, "status", "active")
    assert host.check_start(boot.config)
    assert boot.now == 104


@pytest.mark.parametrize("state", [b"enabled-runtime", b"disabled", b"static"])
def test_temporary_docker_state_blocks_install_but_not_restoration(monkeypatch, state, boot):
    monkeypatch.setattr(host.subprocess, "run", lambda *a, **kw: None)
    monkeypatch.setattr(host.subprocess, "check_output", lambda cmd, **kw: state if "is-enabled" in cmd else b"252")
    with pytest.raises(ValueError, match="enabled persistently"):
        host.check_service_manager()
    host.check_service_manager(require_enabled=False)
