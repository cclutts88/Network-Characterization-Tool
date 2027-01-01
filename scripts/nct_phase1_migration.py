#!/usr/bin/env python3
"""Update Recovery before the separate NCT update. Leave the running application and evidence in place.

Run the staged copy with --manifest alone to check without applying. Keep Recovery closed.
Use the same package for recovery. Check the saved phase before choosing an action.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
transaction = runpy.run_path(str(HERE / "nct-upgrade-recovery.py"))
from build_nct_range_package import write_manifest, verify_manifest
from nct_update_host import digest_file

protected = transaction["protected"]
fingerprint = transaction["fingerprint"]
FILES = transaction["FILES"]
TOOLS = ("nct-upgrade-recovery.py", "nct_phase1_migration.py", "build_nct_range_package.py")
SOURCE = ("0.16.0-local-r9-review-45ee6c6", "45ee6c61a05a4f3cbde6a35988087200f29f1b18")
APP = "sha256:8285383742d55bd139829cb2c988a7ac54e36a29b224eded48f9f1f347481a32"
CONSOLE = "sha256:ff5baea514c19f6d076387ca5c952e3a83a5394b3a77d4140987c267fae08f8e"
# Separate seals. The application release alone does not identify the installed console.
FIELD_CONSOLE = "sha256:4c8c86626cee313e856d58673690568dabda23c6df498b0aa21b7c2b00c29958"
SOURCE_CONSOLES = {"1ae2654": CONSOLE, "4530211": FIELD_CONSOLE}
TARGET = "6f5a3f1fdf0ae40f7a8934a78f845092c0fa4f0e"
BUILD = "0.16.0-local-r9-offline-6f5a3f1"
IMAGE = "sha256:dd38080173b8528ae7eda35701eb28a84c5ee87a2fd72285fad290baed2f1538"
TAG = "nct-recovery-console:" + BUILD
ORIGINAL = {
    "nct_update_host.py": "d38eb79b4ea782b3d490701e5447a510b21462684a2282a486c21750238d1f86",
    "nct_update_work.py": "c89c7b61d547d7a643d11af26bf4163ea55a014a9fc377ee3a1c85c113481135",
    "nct-range-data-check.py": "4af4c4d7e67c73e12ebd2eab3ae583d0a09adc3086e7895b0dbea746654b7bf7",
}
CANDIDATE = {**ORIGINAL, "nct_update_host.py": "c90701550e822790af40105f5b4c343b960ca317ca43a79b53e9ad92fc87b6aa"}
CONTRACT = "nct-phase1-recovery-only-v1"


def declaration(source, revision, installed="1ae2654"):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Missing migration tooling revision")
    hashes = {name: digest_file(source / name) for name in (*FILES, *TOOLS)}
    if any(hashes[n] != CANDIDATE[n] for n in FILES):
        raise ValueError("Recovery payload differs from the qualified version")
    return {
        "contract": CONTRACT, "tooling_commit": revision, "commit": TARGET, "build_id": BUILD,
        "console_image": TAG, "images": {TAG: {"archive_config_digest": IMAGE}},
        "helper_upgrade_source": {
            "build_id": SOURCE[0], "build_commit": SOURCE[1], "schema_version": 19,
            "app_image_id": APP, "console_image_id": SOURCE_CONSOLES[installed], "files": ORIGINAL,
            "host_sha256": ORIGINAL["nct_update_host.py"],
        },
        "source_bindings": [{"package": "scripts/" + n, "sha256": v} for n, v in hashes.items()],
    }


def stage(root, installed):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(HERE.parent), *args])
    revision = git("rev-parse", "HEAD").decode().strip()
    source = root / "scripts"
    root.mkdir(mode=0o700)
    source.mkdir()
    for name in (*FILES, *TOOLS):
        commit = TARGET if name in FILES else revision
        data = git("show", commit + ":scripts/" + name)
        if data != (HERE / name).read_bytes():
            raise ValueError("Use the exact committed migration sources")
        (source / name).write_bytes(data)
    (root / "release.json").write_text(json.dumps(declaration(source, revision, installed), sort_keys=True) + "\n")
    write_manifest(root)
    print("Migration manifest SHA-256", verify_manifest(root))


def verify_package(source, expected):
    root = source.parent
    paths = {"release.json", "PACKAGE-MANIFEST.sha256", "scripts"}
    paths.update("scripts/" + n for n in (*FILES, *TOOLS))
    if {p.relative_to(root).as_posix() for p in root.rglob("*")} != paths:
        raise ValueError("Unexpected migration package layout")
    for name in paths:
        protected(root / name, name == "scripts")
    if verify_manifest(root) != expected:
        raise ValueError("Use the independently verified migration manifest digest")
    release = json.loads((root / "release.json").read_bytes())
    digest = release["helper_upgrade_source"]["console_image_id"]
    installed = next((name for name, value in SOURCE_CONSOLES.items() if value == digest), None)
    if not installed or release != declaration(source, release["tooling_commit"], installed):
        raise ValueError("Unexpected migration release")
    return release


def historical_match(observed, expected, recorded=None):
    if transaction["matches_fingerprint"](observed, expected):
        return True
    # The oldest receipt explicitly saved all three unconfigured DNS fields
    # as null. Docker now returns three empty lists for that same container.
    # Reconstruct only that representation in memory and require the old digest.
    keys = ("Dns", "DnsSearch", "DnsOptions")
    settings = observed["HostConfig"]
    if not recorded or not all(k in recorded and recorded[k] is None and settings.get(k) == [] for k in keys):
        return False
    previous = {**observed, "HostConfig": {**settings, **dict.fromkeys(keys)}}
    return transaction["matches_fingerprint"](previous, expected)


class Migration(transaction["Upgrade"]):
    revert = False
    before, after = ORIGINAL, CANDIDATE
    changes_unit = True
    # The prepared journal atomically replaces the active path after archival.
    keep_until_prepared = True

    def baseline(self, key):
        if key == SOURCE:
            return {"files": {n: {v} for n, v in ORIGINAL.items()},
                    "app_config_digest": APP,
                    "console_config_digest": self.release()["helper_upgrade_source"]["console_image_id"]}

    def release(self):
        return verify_package(self.source, self.manifest)

    def operation(self):
        receipt = protected(self.state / "operation.json")
        if (receipt.stat().st_nlink != 1 or not receipt.stat().st_size
                or json.loads(receipt.read_bytes()).get("phase") not in {"complete", "restored"}
                or os.path.lexists(Path(self.config["data_dir"]) / "recovery/update-maintenance.json")):
            raise ValueError("Resolve the Recovery pause or unfinished operation first")
        return super().operation()

    def check_schema(self):
        db = Path(self.config["data_dir"]) / "analyzer.db"
        if not db.is_file() or db.resolve() != db:
            raise ValueError("Expected original application database")
        with contextlib.closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.execute("BEGIN")
            if (conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                    or conn.execute("PRAGMA foreign_key_check").fetchone()):
                raise ValueError("Database integrity needs review")
            schema = conn.execute(
                "SELECT schema_contract_version, schema_version, data_layout_contract, "
                "migration_plan_digest, schema_fingerprint FROM nct_schema_state WHERE singleton=1"
            ).fetchone()
            rows = conn.execute(
                "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name, tbl_name, sql"
            ).fetchall()
            actual = hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()
            ledger = conn.execute(
                "SELECT migration_id, target_schema_version, status, after_schema_fingerprint "
                "FROM nct_schema_migrations ORDER BY target_schema_version"
            ).fetchall()
        plan = json.dumps({"migration_ids": [r[0] for r in ledger]}, separators=(",", ":")).encode()
        digest = "cda408a0d9bc55443bcc65bebfc61af06fab195accadf6b9f20d117980184c30"
        if (not schema or schema[:4] != (19, 19, "nct-data-layout-v1", digest)
                or len(ledger) != 19 or hashlib.sha256(plan).hexdigest() != digest
                or any(r[1:3] != (i, "completed") or not r[3] for i, r in enumerate(ledger, 1))
                or ledger[-1][3] != schema[4] or schema[4] != actual):
            raise ValueError("Unsupported Phase 1 layout or inconsistent migration history")

    def check_access(self, app):
        if self.config.get("managed_vault_dir") != "/etc/nct-managed":
            raise ValueError("Missing managed vault boundary")
        host = transaction["Host"](self.config, self.engine, initialize_state=False)
        state = {"original": app, "candidate_image_id": app["Image"]}
        state["managed_bindings"] = host.managed_bindings(state)
        if not state["managed_bindings"]:
            raise ValueError("Vault access must already be configured")
        host.bind_managed_files(state, {**app["Config"], "HostConfig": dict(app["HostConfig"])})
        # Do not infer a new authority, create storage or rewrite the old receipt.
        if host.verify_guard_source(app) is None:
            raise ValueError("The existing application must have verified retirement history")
        folder = protected(Path(self.config["managed_vault_dir"]), True)
        escrow = protected(Path("/opt/nct-access-escrow"), True)
        key = folder / "vault.key"
        copy = escrow / "recovery.key"
        if escrow.stat().st_mode & 0o077 or digest_file(protected(copy)) != digest_file(key):
            raise ValueError("Check the protected vault recovery copy")
        for path in (key, copy, folder / "managed_known_hosts", folder / "approved-image"):
            if path.stat().st_nlink != 1 or path.stat().st_mode & 0o7777 != 0o400:
                raise ValueError("Protected vault access changed")
        mounts = {(m["Destination"], m["Source"]) for m in app["Mounts"] if not m["RW"]}
        if not {("/run/nct-vault.key", str(key)),
                ("/etc/nct/managed_known_hosts", str(folder / "managed_known_hosts"))} <= mounts:
            raise ValueError("Expected both read-only vault mounts")

    def check_history(self, first, console, config_hash, unit_hash):
        # Two older releases recorded separate receipts. Intervening host-only
        # changes retained the console but did not reissue those receipts.
        chain = [
            (first, "648709a9ea4f38fa68518a333cfa51f0b48f62d565bdbd5c00527e57007c79e3"),
            ("helper-25d3c77.json", "c713b527e76f3663972405c8b51ba55d3fa3c7584aedf8ef1ec566ecf2520e43"),
            ("helper-4530211.json", "50d4e3785dae97e8668f5bb8869540021a8a1bba400d095d17c9a217f4f6382f"),
        ]
        prior = None
        history = []
        for index, (name, version) in enumerate(chain):
            receipt = protected(self.path.parent / name)
            payload = receipt.read_bytes()
            entry = json.loads(payload)
            old = entry["old_console"]
            if (entry.get("contract") != "nct-helper-upgrade-v1" or entry.get("phase") != "complete"
                    or entry.get("config_path") != str(self.path) or entry.get("unit_sha256") != unit_hash
                    or entry["source_hashes"]["nct_update_host.py"] != version
                    or not historical_match(self.engine.inspect(old["Id"]), fingerprint(old),
                                            old["HostConfig"] if index == 0 else None)
                    or (prior and (prior["new_console_id"] != old["Id"]
                                   or not historical_match(old, prior["new_console_fingerprint"],
                                                           prior["candidate_runtime"]["HostConfig"] if index == 1 else None)
                                   or prior["updated_at"] >= entry["updated_at"]))):
                raise ValueError("Earlier Recovery journal chain needs review")
            self.verified_backup(entry)
            history.append(hashlib.sha256(payload).hexdigest())
            prior = entry
        if (prior["new_config_sha256"] != config_hash or prior["new_console_id"] != console["Id"]
                or not transaction["matches_fingerprint"](console, prior["new_console_fingerprint"])):
            raise ValueError("Previous Recovery history differs from the installed console")
        return history

    def preflight(self):
        plan = super().preflight()
        self.check_schema()
        self.check_access(plan["app"])
        if plan["unit_change"] != self.changes_unit or plan["console"]["State"]["Running"]:
            raise ValueError("Expected the supported service with Recovery console closed")
        self.finished_upgrade(plan)
        return plan

    def phase(self, journal, phase):
        if phase == "prepared":
            journal["migration_manifest"] = self.manifest
            journal["prior_receipts"] = self.history
        super().phase(journal, phase)

    def previous_unit(self, journal):
        return journal["original_unit_sha256"] if self.changes_unit else journal["unit_sha256"]

    def check_origin(self, journal):
        if (journal.get("migration_manifest") != self.manifest
                or journal.get("source_hashes") != self.after
                or any(journal["backup_hashes"].get(n) != v for n, v in self.before.items())
                or journal["backup_hashes"].get(self.path.name) != journal["config_sha256"]
                or ("original_unit_sha256" in journal) != self.changes_unit
                or (self.changes_unit and not journal["original_unit_sha256"])):
            raise ValueError("Unrelated migration history")
        self.verified_backup(journal)
        prior = journal["old_console"]
        if fingerprint(self.engine.inspect(prior["Id"])) != fingerprint(prior):
            raise ValueError("Previous console changed")
        self.unchanged_app(journal)
        first = journal["prior_receipts"][0]
        if not re.fullmatch("[a-f0-9]{64}", first):
            raise ValueError("Missing original receipt identity")
        self.history = self.check_history("helper-upgrade-" + first + ".json", prior,
                                          journal["config_sha256"], self.previous_unit(journal))
        if self.history != journal["prior_receipts"]:
            raise ValueError("Earlier Recovery receipts changed")

    def finished_upgrade(self, plan):
        current = protected(self.journal_path)
        payload = current.read_bytes()
        journal = json.loads(payload)
        if journal.get("phase") != "rolled_back":
            self.history = self.check_history(current.name, plan["console"],
                                               plan["config_sha256"], plan["unit_before"])
            return current, payload
        self.check_origin(journal)
        if (journal.get("contract") != "nct-helper-upgrade-v1"
                or journal.get("config_path") != str(self.path)
                or journal["config_sha256"] != plan["config_sha256"]
                or self.previous_unit(journal) != plan["unit_before"]
                or fingerprint(journal["old_console"]) != fingerprint(plan["console"])
                or self.engine.exists(journal["candidate_name"])
                or self.engine.exists(journal["retained_name"])):
            raise ValueError("Rolled-back installation changed")
        return current, payload

    def check_rollback(self, journal):
        self.release()
        self.check_origin(journal)
        for n in FILES:
            if digest_file(protected(self.path.parent / n)) not in {self.before[n], self.after[n]}:
                raise ValueError("Unrecognized installed helper")
        if not self.revert:
            return self.require_unfinished(journal)
        if journal["phase"] != "complete":
            raise ValueError("Only a finished migration can be reversed")
        self.check_schema()
        self.check_access(self.engine.inspect(self.config["container"]))
        self.check_manager(require_enabled=True)
        self.check_service()
        current = self.engine.inspect(self.config["console_container"])
        if (current["State"]["Running"] or fingerprint(current) != journal["new_console_fingerprint"]
                or current["Id"] != journal["new_console_id"] or current["Image"] != journal["new_image"]
                or self.config["console_image_id"] != current["Image"]
                or digest_file(self.path) != journal["new_config_sha256"]
                or digest_file(self.unit) != journal["unit_sha256"]
                or self.engine.exists(journal["candidate_name"])
                or any(digest_file(self.path.parent / n) != self.after[n] for n in FILES)):
            raise ValueError("Migration changed or console is open. Reversal refused")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", help="Independently verified manifest SHA-256")
    parser.add_argument("--installed-console", choices=sorted(SOURCE_CONSOLES),
                        help="Only for staging. Select the verified source console for this package.")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--stage", type=Path, help="Build a new transfer folder from committed sources. Supply the console image separately")
    actions.add_argument("--apply", action="store_true", help="Recheck, save, replace and verify Recovery only")
    actions.add_argument("--rollback", action="store_true", help="Recover an interrupted migration unless already rolled back")
    actions.add_argument("--revert", action="store_true", help="Reverse a completed migration before changing vault approval or updating NCT")
    args = parser.parse_args()
    os.umask(0o077)
    if bool(args.stage) != bool(args.installed_console):
        parser.error("Specify --installed-console with --stage only. Installation uses the sealed package.")
    if args.stage:
        stage(args.stage, args.installed_console)
    else:
        if os.geteuid() != 0 or not args.manifest:
            parser.error("Run as administrator with the verified manifest digest")
        verify_package(HERE, args.manifest)
        upgrade = Migration(protected("/opt/nct-recovery/config.json"), HERE, TAG)
        upgrade.manifest = args.manifest
        upgrade.revert = args.revert
        if args.rollback or args.revert:
            upgrade.rollback()
            print("Previous Recovery restored. Confirm sign-in and saved access before continuing.")
        elif args.apply:
            upgrade.apply()
        else:
            upgrade.preflight()
            print("Migration checks passed. No change applied.")
