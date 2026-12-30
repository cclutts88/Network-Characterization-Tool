"""Disposable result publication test, with real work receipts and no device contact."""
import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from app import device_configs as dc, main
from app.database import connect_database
from app.evidence_retirement import EvidenceRetirementAdapter, retire_evidence
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.device_publication import PublishDecision, review
from fastapi import HTTPException
from app.device_collection_authority import get_device_collection_authority
from app.device_contact_work import mark_device_contact_starting, mark_device_contact_active
from app.device_collection_profiles import init_device_collection_profile_storage
from app.retirement_guard import provision_retirement_guard
from app.retirement_runtime import require_retirement_startup_ready
from device_identity_asgi import collection
from inventory_review_asgi import request as send
from app import auth
import secrets
from test_inventory_review import InventoryReview


def seed(fixture, root, letter="a", *, mass=True, damaged=False):
    # Stage synthetic output under a private folder before the normal promotion.
    with TemporaryDirectory(dir=root.parent) as temp:
        staged, m = collection(fixture, Path(temp), damaged, letter, staged=True)
        run = staged.name
        folder = root / run
        folder.mkdir(parents=True)
        m["device_types"] = ["router", "firewall"]
        if damaged:
            m.update(status="failed", output_complete=False)
        plan = {k:m[k] for k in ("device_address","preferred_scope_id","ssh_port","username","vendor","device_types")}
        fence = dc.acquire_device_contact_fence(run, operation_kind=m["operation"], subject_key=m["device_address"],
            request=plan, created_by="fixture", mass_batch_id="Lab" if mass else None, db_path=fixture.path)
        try:
            assert mark_device_contact_starting(fixture.path, fence.claim)
            mark_device_contact_active(fixture.path, fence.claim)
            (folder/"manifest.json").write_text(json.dumps(dict(run_id=run,status="running")))
            publication = dc._promote_device_contact_files(staged, folder, fence)
            assert dc.finalize_device_contact(folder,m,fence,publication) is (not mass and not damaged)
        finally:
            fence.stop()
        return run


async def exercise(fixture):
    api = "/api/device-configs"
    base = api + "/mass-results"

    async def request(path, body=None, status=200):
        return await send(path, body, status, session=sessions["fixture"])

    async def results():
        data = await request("/api/analysis/network/page")
        return data["hosts"][0]["inventory_review"].get("mass_results", [])

    identity = {"role":"analyst","username":"fixture"}
    root = fixture.path.parent / "device-configs"
    with (
        TemporaryDirectory() as temp,
        patch.dict(os.environ, NCT_RETIREMENT_GUARD_MODE="required",
                   NCT_RETIREMENT_GUARD_DIR=str(Path(temp) / "guard"),
                   NCT_RETIREMENT_DATA_IDENTITY="fixture:mass"),
        patch.object(main,"DATA_DIR",fixture.path.parent),
        patch.object(main,"DB_PATH",fixture.path),
        patch.object(main,"CONFIG_DIR",root),
        patch.object(dc,"DB_PATH",fixture.path),
        patch.object(dc,"CONFIG_DIR",root),
        patch.object(dc,"auth_enabled", return_value=True),
        patch.object(main,"auth_enabled", return_value=True),
        patch.object(main,"_latest_network_evidence", return_value=fixture.model),
        patch.object(main, "_capture_network_evidence_snapshot",
                     side_effect=lambda: SimpleNamespace(key=fixture.model["source_revision"])),
        patch.object(main,"session_identity", return_value=identity),
        patch("app.derived_jobs.start_derived_job_worker") as worker,
    ):
        provision_retirement_guard(Path(temp)/"guard",installation_id="fixture",data_identity="fixture:mass")
        assert require_retirement_startup_ready(fixture.path,fixture.path.parent).ready
        init_device_collection_profile_storage(fixture.path)
        with patch.object(auth, "auth_enabled", return_value=False):
            auth.init_auth_storage(fixture.path)
            from app.individual_access import initialize
            with connect_database(fixture.path) as db:
                initialize(db)
                from app.custom_roles import initialize_roles
                initialize_roles(db)
                from app.individual_access import initialize_network_limits
                initialize_network_limits(db)
        sessions = {}
        for actor in ("fixture", "one", "two"):
            auth.create_user(fixture.path, username=actor, display_name=actor, role="analyst",
                             password=secrets.token_urlsafe(32), created_by="test")
            sessions[actor] = auth.create_session(fixture.path, actor)[0]
        a = seed(fixture, root)
        b = seed(fixture, root,"b",damaged=True)
        failed = await request(base+"/"+b)
        assert not failed["eligible"]
        assert {i["run_id"] for i in await results()} == {a,b}
        assert not get_device_collection_authority(fixture.path,a)
        assert not worker.called
        row = (await request("/api/analysis/network/page"))["hosts"][0]
        hidden = await request("/api/analysis/network/identity", dict(
            scope_id=fixture.scope, ip=row["ip"], token=row["inventory_review"]["token"]))
        assert not hidden["reports"] and not hidden["neighbors"]
        assert not (await request(api+"/review-queue"))["rows"]
        assert not await request(api)
        await request(api+"/"+a+"/retry-summary-verification", {"retry":True},409)
        await request(api+"/"+a+"/files/stdout.txt",status=409)
        path = root / a / "manifest.json"
        stub = path.read_bytes()
        with connect_database(fixture.path) as db:
            raw = db.execute("SELECT value_json FROM app_settings WHERE key GLOB ?", ("mass_result:*:"+a,)).fetchone()[0]
        path.write_text(raw)
        await request(api+"/"+a+"/files/stdout.txt",status=409)
        await request(api+"/"+a+"/retry-summary-verification", {"retry":True},409)
        path.write_bytes(stub)
        print("PASS no early release or retry, failed result retained",flush=True)
        read = base+"/"+a
        post = read+"/publish"
        item = await request(read)
        assert item["eligible"], item
        change = dict(token=item["token"],roles=["router"],reason="Only routing observed",confirm_unknown=True)
        await request(base+"/"+b+"/publish",dict(change,token=failed["token"]),409)
        identity["role"]="viewer"
        assert not await results()
        await request(read,status=403)
        await request(post,change,403)
        identity["role"]="analyst"
        await request(post,dict(change,reason=""),422)
        await request(post,dict(change,roles=["switch"]),422)
        await request(post,dict(change,confirm_unknown=False),422)
        await request(post,dict(change,actor="other"),422)
        dc.recover_interrupted_device_collections(root)
        assert (await request(read))["token"]==change["token"]
        fixture.model["hosts"].append(dict(fixture.host, host_key="second"))
        assert not (await request(read))["eligible"]
        await request(post, change, 409)
        fixture.model["hosts"].pop()
        fixture.host["mac_conflict"] = True
        assert not (await request(read))["eligible"]
        await request(post, change, 409)
        fixture.host.pop("mac_conflict")
        fixture.model["source_revision"] = "b"*64
        await request(post, change, 409)
        change["token"] = (await request(read))["token"]
        def concurrent_edit():
            with connect_database(fixture.path) as db:
                db.execute("UPDATE app_settings SET updated_by='second' WHERE key LIKE '%boundary%'")
                db.execute("INSERT INTO app_settings VALUES ('another_writer','{}','now','other')")
            return SimpleNamespace(key=fixture.model["source_revision"])
        with patch.object(main, "_capture_network_evidence_snapshot", side_effect=concurrent_edit):
            await request(post, change, 409)
        def revoke():
            auth.end_session(fixture.path, sessions["fixture"])
            return SimpleNamespace(key=fixture.model["source_revision"])
        with patch.object(main, "_capture_network_evidence_snapshot", side_effect=revoke):
            await request(post, change, 403)
        sessions["fixture"] = auth.create_session(fixture.path, "fixture")[0]
        assert not get_device_collection_authority(fixture.path, a)
        print("PASS concurrent writer and session revocation before commit", flush=True)

        def publish(actor):
            try:
                return review(a, actor=actor, session_token=sessions[actor], change=PublishDecision(**change))
            except HTTPException as exc:
                assert exc.status_code == 409
                return None
        decisions = await asyncio.gather(*(asyncio.to_thread(publish, name) for name in ("one", "two")))
        assert decisions.count(None) == 1
        result = next(x for x in decisions if x)
        print("PASS competing approvals, changed inventory and ambiguous device",flush=True)
        assert result["published"] and not result["network_contacted"]
        assert result["decision"]["previous"]==["firewall","router"]
        assert (await request(read))["decision"]==result["decision"]
        assert get_device_collection_authority(fixture.path,a)["state"]=="active"
        await request(post,change,409)
        assert worker.call_count==1
        assert (await request(api+"/review-queue"))["rows"][0]["reports"][0]["roles"]==["router"]
        print("PASS manual decision, original roles, restart, single release and authority",flush=True)
        c=seed(fixture,root,"c",mass=False)
        assert get_device_collection_authority(fixture.path,c)["state"]=="active"
        assert [i["run_id"] for i in await results()] == [b]
        print("PASS individual pull immediate",flush=True)
        e = seed(fixture, root, "e")
        lost = base+"/"+e
        retry = dict(change, token=(await request(lost))["token"])
        with patch.object(dc, "_write_json_atomic", side_effect=OSError("simulated restart")):
            await request(lost+"/publish", retry, 409)
        dc.recover_interrupted_device_collections(root)
        assert (await request(lost))["decision"]["actor"] == "fixture"
        await request(lost+"/publish", retry, 409)
        print("PASS interrupted presentation recovered without repeated publication",flush=True)
        f = seed(fixture, root, "f")
        retired = base+"/"+f
        retry = dict(change, token=(await request(retired))["token"])
        retire_evidence(
            fixture.path, source_family=DEVICE_COLLECTION, encounter_id=f, actor="fixture",
            reason="Retire synthetic result before review",
            adapter=EvidenceRetirementAdapter(
                resolve_identities=lambda db, key: {"encounter_id": key, "observation_id": "retired"},
                active_work_detail=lambda db, key: None,
            ),
        )
        assert require_retirement_startup_ready(fixture.path, fixture.path.parent).ready
        assert all(i["run_id"] != f for i in await results())
        await request(retired+"/publish", retry, 409)
        assert not get_device_collection_authority(fixture.path,f)
        print("PASS retired result cannot publish",flush=True)
        d=seed(fixture,root,"d")
        url=base+"/"+d
        change["token"]=(await request(url))["token"]
        original=root/d/"router-config.txt"
        content=original.read_bytes()
        original.write_bytes(content+b"changed")
        await request(url+"/publish",change,409)
        original.write_bytes(content)
        fixture.boundary(2,["192.0.2.9/32"])
        await request(url+"/publish",change,409)
        assert not (await request(url))["eligible"]
        print("PASS tamper and boundary checks",flush=True)


if __name__=="__main__":
    fixture=InventoryReview()
    fixture.setUp()
    try:
        asyncio.run(asyncio.wait_for(exercise(fixture),timeout=45))
    finally:
        fixture.doCleanups()
