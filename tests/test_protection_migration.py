"""Regression checks for the narrow pre-protection Recovery upgrade."""
import hashlib
import json
from pathlib import Path
import sys

import pytest

pytest.importorskip("fcntl")
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import nct_protection_migration as m


# Separate the packaging tests from the historical c4cb1d8 field identity.
# No development payload can be staged under the real legacy declaration.
DEVELOPMENT_FILES = {
    "nct_update_host.py": "da36ee115b4a7c6c50f19bc89a576083e351bb495028f7ee6305df70ddafdcfa",
    "nct-range-data-check.py": "5ac769d15836bf179945c6de39b08fe3910633be776a7c38c056f92cb0ae44fb",
}


@pytest.mark.parametrize("legacy", [None, *DEVELOPMENT_FILES])
def test_legacy_stage_rejects_new_scripts(tmp_path, monkeypatch, legacy):
    if legacy:
        for name, digest in DEVELOPMENT_FILES.items():
            if name != legacy:
                monkeypatch.setitem(m.PAYLOAD, name, digest)
    with pytest.raises(ValueError, match="tested protection-aware helper"):
        m.stage(tmp_path / "rejected")


def test_separate_scan_release(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "protected", lambda p, directory=False: p)
    release = tmp_path / "new"
    manifest = m.stage(release, scan_transition=True)
    folder = release / "scripts"
    record = m.verify_package(folder, manifest, scan_transition=True)
    assert record["commit"] == m.ScanTransition.target != m.TARGET
    assert record["console_image"] == m.ScanTransition.tag != m.TAG
    with pytest.raises(ValueError, match="tested protection-aware"):
        m.verify_package(folder, manifest)
    for name in DEVELOPMENT_FILES:
        path = folder / name
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        with pytest.raises(ValueError):
            m.declaration(folder, scan_transition=True)
        path.write_bytes(original)


def test_no_general_or_older_admission():
    trial = m.Migration.__new__(m.Migration)
    assert m.SOURCE not in m.old.transaction["BASELINES"]
    assert trial.baseline(m.old.SOURCE) is None
    assert trial.baseline((m.SOURCE[0], "wrong")) is None
    assert trial.baseline(m.SOURCE)["app_config_digest"] == m.APP
    assert not trial.rehearsal and not trial.changes_unit
    assert m.FIELD != m.TRIAL


@pytest.mark.parametrize("damage", ["none", "extra", "change", "manifest", "target"])
def test_package(tmp_path, monkeypatch, damage):
    monkeypatch.setattr(m, "PAYLOAD", {**m.PAYLOAD, **DEVELOPMENT_FILES})
    monkeypatch.setattr(m, "protected", lambda p, directory=False: p)
    root = tmp_path / "release"
    manifest = m.stage(root)
    if damage == "extra":
        (root / "other").touch()
    if damage == "change":
        (root / "scripts/nct_protection_migration.py").write_text("altered")
    if damage == "target":
        (root / "release.json").write_text("{}")
        m.old.write_manifest(root)
        manifest = m.old.verify_manifest(root)
    if damage == "manifest":
        manifest = "0" * 64
    if damage == "none":
        assert m.verify_package(root / "scripts", manifest)["commit"] == m.TARGET
    else:
        with pytest.raises((ValueError, RuntimeError)):
            m.verify_package(root / "scripts", manifest)


@pytest.mark.parametrize("damage", ["none", "missing", "receipt-history", "receipt-fallback.tar",
                                    "receipt-fallback.json", "projection-hold.json", "foreign",
                                    "duplicate", "contract", "extra", "hardlink", "mode",
                                    "no-start", "no-completion", "no-audit", "initial-id", "revision"])
def test_pre_hold_only(tmp_path, monkeypatch, damage):
    monkeypatch.setattr(m, "protected", lambda p, directory=False: p)
    original = dict(contract="nct-retirement-guard-v1", installation_id="nct", data_identity="bind:/data",
                    admission="host-provisioned-fresh-or-pre-retirement", provisioned_at="now", receipt_sha256="x")
    if damage == "extra":
        original["decision_head"] = "released"
    if damage == "contract":
        original["contract"] = "nct-receipt-protection-v1"
    text = json.dumps(original)
    if damage == "duplicate":
        text = '{"contract":"other",' + text[1:]
    (tmp_path / "provisioning.json").write_text(text)
    binding = tmp_path / "lineage-binding.json"
    binding.write_text(json.dumps({"lineage_id": "first"}))
    if damage != "no-audit":
        (tmp_path / "audit").mkdir()
    if damage != "no-start":
        (tmp_path / "initial-binding.json").write_text(json.dumps({
            "lineage_id": "other" if damage == "initial-id" else "first", "revision": 0}))
    if damage != "no-completion":
        (tmp_path / "initial-binding-complete.json").write_text(json.dumps({
            "lineage_id": "first", "revision": False if damage == "revision" else 0}))
    expected = hashlib.sha256(binding.read_bytes()).hexdigest()
    (tmp_path / "events").mkdir()
    (tmp_path / ".retirement-guard.lock").touch()
    if damage != "missing":
        (tmp_path / "high-water.json").touch()
    for p in tmp_path.iterdir():
        if p.is_file():
            p.chmod(0o600)
    if damage == "foreign":
        binding.write_bytes(b"other")
    if damage == "hardlink":
        (tmp_path.parent / (tmp_path.name + "_alias")).hardlink_to(binding)
    if damage == "mode":
        binding.chmod(0o644)
    if damage.startswith(("receipt", "projection")):
        (tmp_path / damage).touch()
    if damage == "none":
        m.require_legacy(tmp_path, expected)
    else:
        with pytest.raises(ValueError):
            m.require_legacy(tmp_path, expected)
