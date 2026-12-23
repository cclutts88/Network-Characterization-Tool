"""Run from tests with the NCT runtime on PYTHONPATH, using disposable storage."""
import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from app import main
from app.evidence_retirement import EvidenceRetirementAdapter, retire_evidence
from app.retirement_guard import provision_retirement_guard
from app.retirement_runtime import require_retirement_startup_ready
from test_inventory_review import InventoryReview


async def request(path, body=None, status=200, *, session=None):
    sent = []
    delivered = False

    async def receive():
        nonlocal delivered
        if delivered:
            await asyncio.Event().wait()
        delivered = True
        return {"type": "http.request", "body": json.dumps(body).encode(), "more_body": False}

    async def send(event):
        sent.append(event)

    await main.app({
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1", "method": "POST" if body else "GET", "scheme": "https",
        "path": path, "query_string": b"reviews=true" if not body else b"",
        "headers": [(b"host", b"fixture.invalid"), (b"content-type", b"application/json")]
                   + ([(b"cookie", ("nct_session=" + session).encode())] if session else []),
        "server": ("fixture.invalid", 443), "client": ("127.0.0.1", 1),
    }, receive, send)
    result = b"".join(event.get("body", b"") for event in sent)
    assert sent[0]["status"] == status, (path, status, sent[0]["status"], result[:180])
    return json.loads(result) if path.startswith("/api/") else result


async def exercise(fixture):
    page = "/api/analysis/network/page"
    post = "/api/analysis/network/review"

    async def read():
        return (await request(page))["hosts"][0]["inventory_review"]

    identity = {"role": "analyst", "username": "fixture"}
    with (
        TemporaryDirectory() as temp,
        patch.dict(os.environ, NCT_RETIREMENT_GUARD_MODE="required",
                   NCT_RETIREMENT_GUARD_DIR=str(Path(temp) / "guard"),
                   NCT_RETIREMENT_DATA_IDENTITY="fixture:inventory"),
        patch.object(main, "DATA_DIR", fixture.path.parent),
        patch.object(main, "DB_PATH", fixture.path),
        patch.object(main, "auth_enabled", return_value=True),
        patch.object(main, "session_identity", return_value=identity),
        patch.object(main, "_latest_network_evidence", return_value=fixture.model),
        patch.object(main, "_capture_network_evidence_snapshot",
                     return_value=SimpleNamespace(key=fixture.model["source_revision"])),
    ):
        assert b'id="hostReview"' in await request("/analysis")
        await request(page, status=503)
        provision_retirement_guard(Path(temp) / "guard", installation_id="fixture",
                                   data_identity="fixture:inventory")
        assert require_retirement_startup_ready(fixture.path, fixture.path.parent).ready
        data = dict(scope_id=fixture.scope, ip=fixture.host["ip"],
                    token=(await read())["token"], action="approve")
        identity["role"] = "viewer"
        await request(post, data, 403)
        identity["role"] = "analyst"
        with patch.object(main, "auth_enabled", return_value=False):
            await request(post, data, 403)
        await request(post, dict(data, actor="forged"), 422)
        await request(post, data)
        await request(post, data, 409)
        assert (await read())["scannable"]
        await request(post, dict(data, token=(await read())["token"], action="verify", name="Edge"))
        fixture.host["services"] = []
        review = await read()
        assert review["state"] == "Changed" and not review["scannable"]
        assert review["good"]["name"] == "Edge" and "443" in review["good"]["summary"]["Services"]
        await request(post, dict(data, token=review["token"], action="hold"))
        identity["role"] = "admin"
        await request(post, dict(data, token=(await read())["token"], action="withdraw"))
        assert fixture.read()["state"] == "On hold" and not fixture.read()["scannable"]
        print("PASS rendered analysis, ASGI roles, stale write, review, change, hold, withdrawal")
        retire_evidence(
            fixture.path, source_family="nmap_scan_run", encounter_id="fixture", actor="fixture",
            reason="Retire the first synthetic source",
            adapter=EvidenceRetirementAdapter(
                resolve_identities=lambda db, key: {"encounter_id": key, "observation_id": "first"},
                active_work_detail=lambda db, key: None,
            ),
        )
        fixture.host.update(source_refs=[{"run_id": "replacement"}], hostname="new")
        assert require_retirement_startup_ready(fixture.path, fixture.path.parent).ready
        assert (await read())["good"] is None
        print("PASS required guard admission, retirement, hidden prior summary")


if __name__ == "__main__":
    fixture = InventoryReview()
    fixture.setUp()
    try:
        asyncio.run(asyncio.wait_for(exercise(fixture), timeout=30))
    finally:
        fixture.doCleanups()
