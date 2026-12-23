"""Isolated NCT runtime acceptance. No sockets, operator data, or external services."""
import asyncio
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from app import device_configs as dc, device_review, main
from app.database import connect_database
from app.evidence_retirement import EvidenceRetirementAdapter, retire_evidence
from app.evidence_retirement_sources import DEVICE_COLLECTION
from defusedxml import ElementTree  # Required on the VM, no skipped XML checks.
from app.device_collection_profiles import init_device_collection_profile_storage
from app.device_collection_authority import get_device_collection_authority
from app.retirement_guard import provision_retirement_guard
from app.retirement_runtime import require_retirement_startup_ready
from inventory_review_asgi import request
from test_inventory_review import InventoryReview


def collection(fixture, root, damaged, letter=None, *, staged=False):
    folder = root / ((letter or ("b" if damaged else "a")) * 32)
    folder.mkdir(parents=True)
    name = "router-config.txt"
    text = ("Version: VyOS 1.4\n"
            "set interfaces ethernet eth0 address 192.0.2.1/24\n"
            "set protocols static route 192.0.2.0/24 next-hop 192.0.2.254\n")
    for filename, content in [(name, text), ("stdout.txt", text), ("stderr.txt", ""),
                              ("command-history.txt", "show version\n"), ("capture-stderr.txt", "")]:
        (folder / filename).write_text(content)
    capture = (struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
               + struct.pack("<IIII", 1, 0, 1, 1) + b"x")
    (folder / "accountability.pcap").write_bytes(capture + (b"bad" if damaged else b""))
    m = dict(run_id=folder.name, created_at="2026-10-03T20:00:00+00:00",
             contact_started_at="2026-10-03T20:00:01+00:00", completed_at="2026-10-03T20:01:00+00:00",
             operator="fixture", originating_host="fixture", vendor="vyos", device_type="router",
             device_address="192.0.2.1", device_name="Lab", username="fixture", ssh_port=22,
             collection_safety_setup={"scope_id":fixture.scope}, preferred_scope_id=fixture.scope,
             operation="configuration_pull", status="completed", output_complete=True,
             output_truncated=False, command_history_truncated=False, command_history_status="captured",
             command_history_artifact="command-history.txt", history_command="show history",
             commands=["show version", "show configuration commands"], local_output_name=name,
             command_receipt_schema_version=1)
    if letter:
        m["completed_at"] = "2026-10-03T20:02:00+00:00"
    m["command_execution_receipts"] = dc.command_execution_receipts(m, m["commands"])
    process, fence = Mock(), Mock()
    process.poll.side_effect = [None, None, 0]
    process.wait.return_value = 0
    fence.capture_interrupted.return_value = False
    assert dc._finish_device_capture(fence, process, None, folder, m, None) is not damaged
    assert dc._verified_collection_eligible(m) is not damaged
    if staged:
        return folder, m
    (folder / "manifest.json").write_text(json.dumps(m))
    assert dc._finalize_device_collection(folder, m, strict=True, start_worker=False) is not damaged
    authority = get_device_collection_authority(fixture.path, folder.name)
    if damaged:
        assert not authority and m["summary_verification_status"] == "not_available"
        assert (folder / "accountability.pcap").read_bytes().endswith(b"bad")
        print("PASS damaged capture retained, no authority or summary", flush=True)
        # A failed real pull also records its failure status before publication.
        m.update(status="failed", output_complete=False)
        (folder / "manifest.json").write_text(json.dumps(m))
    else:
        assert authority["state"] == "active"
        assert json.loads(authority["semantic_manifest_json"])["accountability_capture"] == m["accountability_capture"]
        print("PASS valid capture bound to active authority", flush=True)
    return folder


async def exercise(fixture):
    api = "/api/device-configs/review-queue"
    identity = {"role": "analyst", "username": "fixture"}
    root = fixture.path.parent / "device-configs"
    with (
        TemporaryDirectory() as temp,
        patch.dict(os.environ, NCT_RETIREMENT_GUARD_MODE="required",
                   NCT_RETIREMENT_GUARD_DIR=str(Path(temp) / "guard"),
                   NCT_RETIREMENT_DATA_IDENTITY="fixture:identity"),
        patch.object(main, "DATA_DIR", fixture.path.parent),
        patch.object(main, "DB_PATH", fixture.path),
        patch.object(dc, "DB_PATH", fixture.path),
        patch.object(dc, "CONFIG_DIR", root),
        patch.object(dc, "auth_enabled", return_value=True),
        patch.object(main, "auth_enabled", return_value=True),
        patch.object(main, "session_identity", return_value=identity),
    ):
        provision_retirement_guard(Path(temp)/"guard", installation_id="fixture",
                                   data_identity="fixture:identity")
        assert require_retirement_startup_ready(fixture.path, fixture.path.parent).ready
        init_device_collection_profile_storage(fixture.path)
        collection(fixture, root, True)
        folder = collection(fixture, root, False)
        manifest = folder / "manifest.json"
        original = manifest.read_bytes()
        async def read():
            data = await request(api)
            assert len(data["rows"]) == 1, data["warnings"]
            row, = data["rows"]
            assert row["assessment"] and row["assessment"].get("token"), (row["reason"], data["warnings"])
            return row["assessment"]
        a = await read()
        assert a["platform"] == "VyOS" and not a["model"] and list(a["indicators"]) == ["router"]
        change = dict(token=a["token"], revision=0, roles=["firewall","router"],
                      reason="Reviewed two roles on the training asset sheet", confirm_unknown=True)
        identity["role"] = "viewer"
        await request(api, change, 403)
        identity["role"] = "analyst"
        await request(api, dict(change, actor="forged"), 422)
        await request(api, dict(change, confirm_unknown=False), 422)
        await request(api, dict(change, roles=["switch"]), 422)
        build = device_review.build
        def competing_write(db, path, directory):
            data = build(db, path, directory)
            with connect_database(path, busy_timeout_ms=250) as other:
                other.execute("INSERT INTO app_settings VALUES ('competing', '{}', 'fixture', 'now')")
            return data
        with patch.object(device_review, "build", competing_write):
            await request(api, change, 409)
        assert not (await read())["decision"]
        print("PASS competing write completed, stale transaction rejected", flush=True)
        await request(api, change)
        await request(api, change, 409)
        saved = (await read())["decision"]
        assert saved["actor"] == "fixture" and saved["previous"] == ["router"]
        assert saved["roles"] == ["firewall", "router"] and manifest.read_bytes() == original
        print("PASS ASGI actor, Unknown, unsupported roles, correction, stale replay, evidence unchanged",flush=True)
        changed = json.loads(original)
        del changed["accountability_capture"]
        manifest.write_text(json.dumps(changed))
        assert not (await request(api))["rows"]
        await request(api, dict(change, revision=1), 409)
        manifest.write_bytes(original)
        newer = collection(fixture, root, False, "c")
        assert not (await read())["decision"]
        assert (await request(api))["rows"][0]["reports"][0]["source"]["run"] == newer.name
        retire_evidence(
            fixture.path, source_family=DEVICE_COLLECTION, encounter_id=newer.name, actor="fixture",
            reason="Retire the superseding synthetic report",
            adapter=EvidenceRetirementAdapter(
                resolve_identities=lambda db, key: {"encounter_id": key, "observation_id": "newer"},
                active_work_detail=lambda db, key: None,
            ),
        )
        assert require_retirement_startup_ready(fixture.path, fixture.path.parent).ready
        after = await read()
        assert not after["decision"] and after["token"] != change["token"]
        await request(api, dict(change, revision=1), 409)
        print("PASS superseding report retired, old decision did not return", flush=True)
        change.update(token=after["token"], revision=0)
        fixture.boundary(2, ["192.0.2.5/32"])
        await request(api, change, 409)
        assert "token" not in (await request(api))["rows"][0]["assessment"]
        print("PASS removed receipt and boundary change invalidate decision", flush=True)


if __name__ == "__main__":
    fixture = InventoryReview()
    fixture.setUp()
    try:
        asyncio.run(asyncio.wait_for(exercise(fixture), timeout=35))
    finally:
        fixture.doCleanups()
