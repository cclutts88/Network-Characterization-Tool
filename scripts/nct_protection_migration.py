#!/usr/bin/env python3
"""Move Recovery from 6f5a3f1 to the tested helper before any receipt protection.

Keep the prior four receipts and preserve the existing service definition.
This application-specific step does not enroll or approve a fallback.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import shutil

sys.dont_write_bytecode = True
import nct_phase1_migration as old
from nct_update_host import Host, digest_file

SOURCE = (old.BUILD, old.TARGET)
APP = "sha256:7b897fa1add6157ab7a432198817227ae9b07576ce29544961e9ebd10a518f77"
TARGET = "c4cb1d867cc6f764be04be2af9e3017c23517293"
BUILD = "0.16.0-e5-c4cb1d867"
TAG = "nct-recovery-console:" + BUILD
IMAGE = "sha256:94b9f867ecb81e42b5760c94bd5912174665f7c17c7722b96e70788989cfb7c5"
PAYLOAD = {**old.CANDIDATE,
           "nct_update_host.py": "a9d9913e22c575ce7bb7c541906cce73d49e2d7acf2e14bcc45aee295d0879de"}
FIELD = "3605065402cadaf5d496f199e89f346c3a3d97ee5c6dc32ac262fd37c8b566e1"
TRIAL = "2e74b8664ac661741f449677178ba9b12506d8c3936d408a813f0e487ce4cf5a"
NAMES = (*old.FILES, *old.TOOLS, "nct_protection_migration.py")
GUARD = Path("/var/lib/nct/deployment/retirement-guard")
protected = old.protected


def declaration(folder, *, scan_transition=False):
    hashes = {n: digest_file(folder / n) for n in NAMES}
    payload = ScanTransition.after if scan_transition else PAYLOAD
    if any(hashes[n] != v for n, v in payload.items()):
        raise ValueError("Use the tested protection-aware helper")
    target, build, tag, image = ((ScanTransition.target, ScanTransition.build, ScanTransition.tag, ScanTransition.image)
                                 if scan_transition else (TARGET, BUILD, TAG, IMAGE))
    return dict(contract="nct-pre-protection-recovery-v1", commit=target, build_id=build,
                console_image=tag, images={tag: dict(archive_config_digest=image)},
                helper_upgrade_source=dict(build_id=SOURCE[0], build_commit=SOURCE[1],
                                           host_sha256=old.CANDIDATE["nct_update_host.py"],
                                           app_image_id=APP, console_image_id=old.IMAGE),
                source_bindings=[dict(package="scripts/" + n, sha256=v) for n, v in hashes.items()])


def stage(root, *, scan_transition=False):
    """Seal an exact export. Compare the manifest to the reviewed build separately."""
    folder = root / "scripts"
    root.mkdir(mode=0o700)
    folder.mkdir()
    for n in NAMES:
        shutil.copyfile(old.HERE / n, folder / n)
    (root / "release.json").write_text(json.dumps(declaration(folder, scan_transition=scan_transition), sort_keys=True) + "\n")
    old.write_manifest(root)
    return old.verify_manifest(root)


def verify_package(folder, expected, *, scan_transition=False):
    root = folder.parent
    paths = {"scripts", "release.json", "PACKAGE-MANIFEST.sha256", *("scripts/" + n for n in NAMES)}
    if {p.relative_to(root).as_posix() for p in root.rglob("*")} != paths:
        raise ValueError("Unexpected migration package layout")
    for name in paths:
        protected(root / name, name == "scripts")
    if old.verify_manifest(root) != expected:
        raise ValueError("Migration manifest changed")
    release = declaration(folder, scan_transition=scan_transition)
    if json.loads((root / "release.json").read_bytes()) != release:
        raise ValueError("Unexpected migration release")
    return release


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate field in protected history")
    return dict(pairs)


def require_legacy(root, binding):
    # Missing, half-staged and released protection all forbid this transition.
    allowed = {"provisioning.json", "lineage-binding.json", "high-water.json",
               "initial-binding.json", "initial-binding-complete.json",
               ".retirement-guard.lock", "events", "audit", "restore-reconciliations"}
    required = allowed - {"restore-reconciliations"}
    names = {p.name for p in protected(root, True).iterdir()}
    if names - allowed or required - names:
        raise ValueError("Missing or unexpected retirement or protection state")
    for name in names:
        directory = name in {"events", "audit", "restore-reconciliations"}
        path = protected(root / name, directory)
        if not directory and (path.stat().st_nlink != 1 or path.stat().st_mode & 0o077):
            raise ValueError("Unsafe history file")

    def read(name):
        return json.loads((root / name).read_bytes(), object_pairs_hook=unique)

    record = read("provisioning.json")
    if (set(record) != {"contract", "installation_id", "data_identity", "admission",
                        "provisioned_at", "receipt_sha256"}
            or record["contract"] != "nct-retirement-guard-v1"
            or digest_file(root / "lineage-binding.json") != binding):
        raise ValueError("Installation differs from the original retirement history")
    lineage = read("lineage-binding.json").get("lineage_id")
    for name in ("initial-binding.json", "initial-binding-complete.json"):
        initial = read(name)
        if (not isinstance(lineage, str) or not lineage or initial.get("lineage_id") != lineage
                or type(initial.get("revision")) is not int or initial["revision"] != 0):
            raise ValueError("Initial retirement history differs from this installation")


class Migration(old.Migration):
    before, after = old.CANDIDATE, PAYLOAD
    changes_unit = False
    rehearsal = False

    def baseline(self, key):
        if key == SOURCE:
            return dict(files={n: {v} for n, v in self.before.items()},
                        app_config_digest=APP, console_config_digest=old.IMAGE)

    def release(self):
        return verify_package(self.source, self.manifest)

    def check_access(self, app):
        operation = json.loads(protected(self.state / "operation.json").read_bytes(), object_pairs_hook=unique)
        host = Host(self.config, self.engine, initialize_state=False)
        if (self.config.get("container") != "nct" or self.config.get("data_dir") != "/var/lib/nct/data"
                or self.state != GUARD.parent / "recovery-console"
                or host.retirement_guard != GUARD
                or (operation.get("build_id"), operation.get("build_commit")) != SOURCE
                or host.managed_bindings({"candidate_image_id": app["Image"]}) != operation.get("managed_bindings")
                or os.path.lexists("/var/lib/nct/retirement-guard")
                or operation.get("phase") != "complete"
                or operation.get("verified_runtime_id") != app["Id"]
                or operation.get("verified_runtime_image_id") != app["Image"]
                or operation.get("candidate_image_id") != app["Image"]
                or any(operation.get(k) is not True for k in (
                    "controller_sign_in_verified", "backup_verified", "evidence_verified", "release_restart_started"))):
            raise ValueError("Expected the completed 6f5a3f1 installation and its active history")
        require_legacy(GUARD, self.binding)
        super().check_access(app)

    def check_history(self, first, console, config_hash, unit_hash):
        # The previous migration bound the older app. Only its console, service
        # and recovery chain continue unchanged after the separate NCT update.
        payload = protected(self.path.parent / first).read_bytes()
        receipt = json.loads(payload, object_pairs_hook=unique)
        manifest, image = (TRIAL, old.CONSOLE) if self.rehearsal else (FIELD, old.FIELD_CONSOLE)
        if (receipt.get("contract") != "nct-helper-upgrade-v1" or receipt.get("phase") != "complete"
                or receipt.get("config_path") != str(self.path)
                or receipt.get("migration_manifest") != manifest
                or receipt.get("source_hashes") != self.before
                or receipt.get("new_config_sha256") != config_hash
                or receipt.get("unit_sha256") != unit_hash
                or receipt.get("new_image") != console["Image"]
                or receipt.get("new_console_id") != console["Id"]
                or not old.transaction["matches_fingerprint"](console, receipt["new_console_fingerprint"])
                or any(receipt["backup_hashes"].get(n) != v for n, v in old.ORIGINAL.items())
                or receipt["backup_hashes"].get(self.path.name) != receipt["config_sha256"]):
            raise ValueError("Expected the verified Phase 1 Recovery journal")
        self.verified_backup(receipt)
        previous = receipt["old_console"]
        if (old.fingerprint(self.engine.inspect(previous["Id"])) != old.fingerprint(previous)
                or self.image_config_digest(previous["Image"]) != image):
            raise ValueError("Phase 1 retained console changed")
        digest = receipt["prior_receipts"][0]
        if not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("Invalid previous receipt identity")
        history = super().check_history("helper-upgrade-" + digest + ".json", previous,
                                        receipt["config_sha256"], receipt["original_unit_sha256"])
        if history != receipt["prior_receipts"]:
            raise ValueError("Earlier receipts changed")
        return [hashlib.sha256(payload).hexdigest(), *history]

    def phase(self, journal, phase):
        if phase == "prepared":
            journal["original_binding_sha256"] = self.binding
        super().phase(journal, phase)

    def check_origin(self, journal):
        if (journal.get("original_binding_sha256") != self.binding
                or journal.get("unit_sha256") != digest_file(protected(self.unit))):
            raise ValueError("Original installation or service changed")
        super().check_origin(journal)

    def unchanged_app(self, journal):
        super().unchanged_app(journal)
        self.check_access(self.engine.inspect(self.config["container"]))

    def restore(self, journal, lock):
        # Automatic recovery on apply failure also passes this gate.
        self.check_origin(journal)
        super().restore(journal, lock)


class ScanTransition(Migration):
    """A different sealed release. Neither route accepts the other payload."""

    target = "d300ed543b773cdbb0743e304fadb71ece0c330b"
    build = "0.16.0-e3-d300ed543"
    tag = "nct-recovery-console:" + build
    image = "sha256:45c8e295e6abbf4dc2689dda2a2e84f3ec7f9e735ddbbc9345d56ca4e5abb03f"
    after = {**old.CANDIDATE,
             "nct_update_host.py": "da36ee115b4a7c6c50f19bc89a576083e351bb495028f7ee6305df70ddafdcfa",
             "nct-range-data-check.py": "5ac769d15836bf179945c6de39b08fe3910633be776a7c38c056f92cb0ae44fb"}

    def release(self):
        return verify_package(self.source, self.manifest, scan_transition=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest")
    parser.add_argument("--scan-transition", action="store_true",
                        help="Use the separately verified first scan-limit migration")
    parser.add_argument("--binding-sha256")
    parser.add_argument("--rehearse-older-console", action="store_true",
                        help="Disconnected guest with the older rehearsal console only")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--stage", type=Path)
    for action in ("apply", "rollback", "revert"):
        actions.add_argument("--" + action, action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    if args.stage:
        print(stage(args.stage, scan_transition=args.scan_transition))
        sys.exit()
    if not args.manifest or not args.binding_sha256:
        parser.error("Supply the package and independent lineage binding checksums")
    if os.geteuid() != 0:
        parser.error("Run the verified package as administrator")
    verify_package(old.HERE, args.manifest, scan_transition=args.scan_transition)
    migration = ScanTransition if args.scan_transition else Migration
    bridge = migration(protected("/opt/nct-recovery/config.json"), old.HERE,
                       ScanTransition.tag if args.scan_transition else TAG)
    bridge.manifest, bridge.binding, bridge.revert = args.manifest, args.binding_sha256, args.revert
    if args.rehearse_older_console:
        if "nct.isolated=1" not in Path("/proc/cmdline").read_text().split():
            parser.error("The rehearsal receipt is not a field upgrade")
        bridge.rehearsal = True
    if args.rollback or args.revert:
        bridge.rollback()
    elif args.apply:
        bridge.apply()
    else:
        bridge.preflight()
        print("Recovery prerequisites matched. No change applied.")
