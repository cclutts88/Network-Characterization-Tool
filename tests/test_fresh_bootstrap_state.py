import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts" / "nct-fresh-bootstrap-state.py"
IMAGE_HELPER = ROOT / "scripts" / "nct-verify-loaded-images.py"


@pytest.fixture
def startup_estimate(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("nct_bootstrap", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    elapsed = [0]
    monkeypatch.setattr(module.time, "monotonic", lambda: elapsed[0])
    monkeypatch.setattr(module.time, "sleep", lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds))
    release = tmp_path / "release.json"
    release.write_text('{"commit":"expected"}')
    return module, elapsed, release


def test_startup_survives_cold_boot_and_requires_readiness(startup_estimate, monkeypatch):
    module, elapsed, release = startup_estimate
    paths = []

    def curl(args, **kwargs):
        assert kwargs["timeout"] <= module.STARTUP_TIMEOUT - elapsed[0]
        assert args[args.index("--cacert") + 1] == "trusted.crt"
        paths.append(args[-1])
        if elapsed[0] < 39:
            return subprocess.CompletedProcess(args, 7)
        if elapsed[0] == 39:
            return subprocess.CompletedProcess(args, 35, stderr="OpenSSL SSL_connect: SSL_ERROR_SYSCALL")
        if args[-1].endswith("/readiness"):
            body = '{"healthy":true}\n200' if elapsed[0] >= 42 else '{}\n503'
        else:
            body = '{"status":"ok","build_commit":"expected"}\n200'
        return subprocess.CompletedProcess(args, 0, stdout=body)

    monkeypatch.setattr(module.subprocess, "run", curl)
    module.wait_ready("https://nct.test:8445", Path("trusted.crt"), release)
    assert elapsed[0] == 42
    assert sum(path.endswith("/readiness") for path in paths) == 3


@pytest.mark.parametrize(("code", "body", "text"), [
    (7, "", "did not become ready"),
    (60, "", "trusted HTTPS startup check failed"),
    (35, "", "trusted HTTPS startup check failed"),
    (0, '{"status":"ok","build_commit":"wrong"}\n200', "startup identity"),
])
def test_startup_fails_closed(startup_estimate, monkeypatch, code, body, text):
    module, elapsed, release = startup_estimate
    monkeypatch.setattr(
        module.subprocess, "run",
        lambda args, **kwargs: subprocess.CompletedProcess(args, code, stdout=body, stderr=""),
    )
    with pytest.raises(ValueError, match=text):
        module.wait_ready("https://nct.test:8445", Path("trusted.crt"), release)
    assert elapsed[0] == (120 if code == 7 else 0)


def runtime(container: str, image: str, image_id: str, root: Path) -> dict:
    return {
        "Id": "container-owned-by-fresh-install",
        "Name": "/" + container,
        "Image": image_id,
        "Path": "uvicorn",
        "Args": [
            "app.main:app", "--host", "0.0.0.0", "--port", "8445",
            "--loop", "asyncio", "--http", "h11",
            "--ssl-certfile", "/run/tls/nct-server.crt",
            "--ssl-keyfile", "/run/tls/nct-server.key",
        ],
        "State": {"Running": True},
        "Config": {
            "Image": image,
            "Env": [
                "NCT_AUTH_MODE=local", "NCT_SESSION_HOURS=12", "NCT_COOKIE_SECURE=1",
                "NCT_BOOTSTRAP_ADMIN=admin",
                "NCT_BOOTSTRAP_PASSWORD_FILE=/run/secrets/nct_bootstrap_password",
                "NCT_RETIREMENT_GUARD_MODE=required",
                "NCT_RETIREMENT_GUARD_DIR=/run/nct-retirement-guard",
                "NCT_RETIREMENT_DATA_IDENTITY=bind:" + str(root / "data"),
                "NCT_BUILD_ID=fixture",
            ],
        },
        "HostConfig": {
            "Privileged": False,
            "CapAdd": ["CAP_NET_RAW"],
            "CapDrop": None,
            "SecurityOpt": None,
            "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
            "NetworkMode": "bridge",
            "PortBindings": {"8445/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18445"}]},
        },
        "Mounts": [
            {"Type": "bind", "Destination": "/data", "Source": str(root / "data"), "RW": True},
            {"Type": "bind", "Destination": "/run/nct-retirement-guard", "Source": str(root / "retirement-guard"), "RW": True},
            {"Type": "bind", "Destination": "/run/tls/nct-server.crt", "Source": str(root / "server.crt"), "RW": False},
            {"Type": "bind", "Destination": "/run/tls/nct-server.key", "Source": str(root / "server.key"), "RW": False},
            {"Type": "bind", "Destination": "/run/secrets/nct_bootstrap_password", "Source": str(root / "secret"), "RW": False},
        ],
    }


def helper_args(root: Path, action: str) -> list[str]:
    return [
        sys.executable, str(HELPER), action,
        "--receipt", str(root / "deployment" / "bootstrap" / "fresh-resume.json"),
        "--container", "nct-fresh-fixture",
        "--image-reference", "network-characterization-tool:fixture",
        "--image-id", "sha256:fixture-image",
        "--admin-user", "admin",
        "--range-ip", "127.0.0.1",
        "--bind-address", "127.0.0.1",
        "--host-port", "18445",
        "--container-port", "8445",
        "--data-dir", str(root / "data"),
        "--retirement-guard-dir", str(root / "retirement-guard"),
        "--cert-file", str(root / "server.crt"),
        "--key-file", str(root / "server.key"),
        "--secret-file", str(root / "secret"),
        "--archive", str(root / "images.tar"),
    ]


@pytest.mark.skipif(os.name != "posix", reason="fake Docker executable is POSIX-only")
def test_fresh_resume_receipt_binds_exact_container_runtime_and_password_phase(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    inspect_path = tmp_path / "inspect.json"
    docker = tools / "docker"
    docker.write_text('#!/bin/sh\n[ "$1" = inspect ] || exit 91\ncat "$FAKE_INSPECT"\n')
    docker.chmod(0o700)
    (tmp_path / "data").mkdir()
    (tmp_path / "retirement-guard").mkdir()
    (tmp_path / "deployment" / "bootstrap").mkdir(parents=True, mode=0o700)
    for name, value in (
        ("server.crt", b"certificate"), ("server.key", b"key"),
        ("secret", b"temporary bootstrap secret"), ("images.tar", b"archive"),
    ):
        (tmp_path / name).write_bytes(value)
    value = runtime(
        "nct-fresh-fixture", "network-characterization-tool:fixture",
        "sha256:fixture-image", tmp_path,
    )
    inspect_path.write_text(json.dumps([value]))
    env = {
        **os.environ,
        "PATH": str(tools) + os.pathsep + os.environ["PATH"],
        "FAKE_INSPECT": str(inspect_path),
    }

    subprocess.run(helper_args(tmp_path, "create"), env=env, check=True)
    receipt_path = tmp_path / "deployment" / "bootstrap" / "fresh-resume.json"
    receipt = json.loads(receipt_path.read_text())
    assert receipt["phase"] == "awaiting_password"
    assert receipt["runtime"]["container_id"] == "container-owned-by-fresh-install"
    assert receipt["runtime"]["network_mode"] == "bridge"
    assert receipt["runtime"]["mounts"]["/run/secrets/nct_bootstrap_password"]["writable"] is False
    subprocess.run(helper_args(tmp_path, "verify"), env=env, check=True)

    guard_mount = next(
        item for item in value["Mounts"]
        if item["Destination"] == "/run/nct-retirement-guard"
    )
    for field, changed in (
        ("Type", "volume"), ("Source", str(tmp_path / "other")), ("RW", False),
    ):
        original = guard_mount[field]
        guard_mount[field] = changed
        inspect_path.write_text(json.dumps([value]))
        rejected = subprocess.run(
            helper_args(tmp_path, "verify"), env=env, capture_output=True, text=True
        )
        assert rejected.returncode != 0
        assert "mount contract changed" in rejected.stderr
        guard_mount[field] = original
    guard_mount["Source"] = str(tmp_path / "data")
    inspect_path.write_text(json.dumps([value]))
    overlapping_args = helper_args(tmp_path, "verify")
    overlapping_args[overlapping_args.index("--retirement-guard-dir") + 1] = str(tmp_path / "data")
    rejected = subprocess.run(
        overlapping_args, env=env, capture_output=True, text=True
    )
    assert rejected.returncode != 0
    assert "not separate from evidence data" in rejected.stderr
    guard_mount["Source"] = str(tmp_path / "retirement-guard")
    retirement_env = value["Config"]["Env"]
    value["Config"]["Env"] = [
        item for item in retirement_env
        if not item.startswith("NCT_RETIREMENT_GUARD_MODE=")
    ]
    inspect_path.write_text(json.dumps([value]))
    rejected = subprocess.run(
        helper_args(tmp_path, "verify"), env=env, capture_output=True, text=True
    )
    assert rejected.returncode != 0
    assert "environment contract changed" in rejected.stderr
    value["Config"]["Env"] = retirement_env
    inspect_path.write_text(json.dumps([value]))

    subprocess.run(
        [
            sys.executable, str(HELPER), "mark-password-committed",
            "--receipt", str(receipt_path),
            "--container-id", "container-owned-by-fresh-install",
            "--admin-user", "admin",
        ],
        check=True,
    )
    assert json.loads(receipt_path.read_text())["phase"] == "password_committed"
    subprocess.run(helper_args(tmp_path, "verify"), env=env, check=True)

    value["Config"]["Env"] = [
        item for item in value["Config"]["Env"] if not item.startswith("NCT_BOOTSTRAP_")
    ]
    value["Mounts"] = [
        item for item in value["Mounts"]
        if item["Destination"] != "/run/secrets/nct_bootstrap_password"
    ]
    inspect_path.write_text(json.dumps([value]))
    release, manifest = tmp_path / "release.json", tmp_path / "PACKAGE-MANIFEST.sha256"
    release.write_text('{"release":"exact"}')
    manifest.write_text("manifest")
    ready_args = [
        sys.executable, str(HELPER), "mark-runtime-ready",
        "--receipt", str(receipt_path), "--admin-user", "admin",
        "--release", str(release), "--manifest", str(manifest),
        "--archive", str(tmp_path / "images.tar"),
    ]
    started_args = ready_args.copy()
    started_args[2] = "mark-runtime-started"
    subprocess.run(started_args, env=env, check=True)
    assert json.loads(receipt_path.read_text())["phase"] == "runtime_started"
    started_args[2] = "verify-runtime-started"
    subprocess.run(started_args, env=env, check=True)
    original_id = value["Id"]
    value["Id"] = "different-container"
    inspect_path.write_text(json.dumps([value]))
    rejected = subprocess.run(started_args, env=env, capture_output=True, text=True)
    assert rejected.returncode != 0
    assert json.loads(receipt_path.read_text())["phase"] == "runtime_started"
    value["Id"] = original_id
    inspect_path.write_text(json.dumps([value]))
    subprocess.run(ready_args, env=env, check=True)
    assert json.loads(receipt_path.read_text())["phase"] == "runtime_ready"
    ready_args[2] = "verify-runtime-ready"
    subprocess.run(ready_args, env=env, check=True)

    value["Mounts"].reverse()
    inspect_path.write_text(json.dumps([value]))
    subprocess.run(ready_args, env=env, check=True)

    value["Mounts"].append(
        {"Destination": "/unexpected", "Source": str(tmp_path / "other"), "RW": True}
    )
    inspect_path.write_text(json.dumps([value]))
    rejected = subprocess.run(ready_args, env=env, capture_output=True, text=True)
    assert rejected.returncode != 0
    assert "mount contract changed" in rejected.stderr
    assert json.loads(receipt_path.read_text())["phase"] == "runtime_ready"


@pytest.mark.skipif(os.name != "posix", reason="fake Docker executable is POSIX-only")
def test_loaded_image_verifier_accepts_modern_and_classic_package_identities(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    docker = tools / "docker"
    docker.write_text(
        '#!/bin/sh\ncase "$5" in modern) echo sha256:modern-export;; classic) echo sha256:classic-config;; *) echo sha256:foreign;; esac\n'
    )
    docker.chmod(0o700)
    release = tmp_path / "release.json"
    release.write_text(
        json.dumps(
            {
                "images": {
                    "modern": {
                        "export_runtime_id": "sha256:modern-export",
                        "archive_config_digest": "sha256:modern-config",
                    },
                    "classic": {
                        "export_runtime_id": "sha256:classic-export",
                        "archive_config_digest": "sha256:classic-config",
                    },
                }
            }
        )
    )
    env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
    subprocess.run([sys.executable, str(IMAGE_HELPER), str(release)], env=env, check=True)
    release.write_text(
        json.dumps(
            {"images": {"foreign": {"export_runtime_id": "sha256:expected", "archive_config_digest": "sha256:also-expected"}}}
        )
    )
    rejected = subprocess.run(
        [sys.executable, str(IMAGE_HELPER), str(release)], env=env, capture_output=True, text=True
    )
    assert rejected.returncode != 0
    assert "does not match the package" in rejected.stderr
