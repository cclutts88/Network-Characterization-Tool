"""Disposable interface scope acceptance with real configuration, database and API."""
import asyncio
import json
from types import SimpleNamespace
from app.device_collection_profiles import (
    create_device_collection_profile, create_device_collection_profile_version,
    archive_device_collection_profile, init_device_collection_profile_storage,
)
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app import main, network_map as nm, map_link_reviews, device_configs as dc
from app.database import connect_database
from app.evidence_retirement import EvidenceRetirementAdapter, retire_evidence
from app.evidence_retirement_sources import DEVICE_COLLECTION
from app.network_scopes import create_network_scope
from app.retirement_guard import provision_retirement_guard
from app.retirement_runtime import require_retirement_startup_ready
from app.saved_networks import init_saved_network_storage, insert_saved_network_record, SavedNetworkCreate
from app.saved_network_scope_associations import init_saved_network_scope_storage, insert_saved_network_scope_association
from app import map_interface_scopes as attachments
from app.map_interface_scopes import interface_history, _segments
from device_identity_asgi import collection
from inventory_review_asgi import request
from test_inventory_review import InventoryReview

URL = "/api/network-map"
REVIEW = URL + "/interface-scopes"
CONFIG = """Version: VyOS 1.4
set interfaces ethernet eth0 address 192.0.2.1/24
set interfaces ethernet eth1 address 10.0.0.1/24
set interfaces ethernet eth1 vrf DEV
set interfaces ethernet eth2 address 10.0.0.1/24
set interfaces ethernet eth2 vrf USERS
set interfaces ethernet eth3 address 198.51.100.1/30
set interfaces ethernet eth4 address 203.0.113.1/24
set protocols static route 198.51.100.0/24 next-hop 192.0.2.254
"""


def seed(f):
    from app.poc import init_poc_storage
    from app.host_identities import init_host_identity_storage
    init_poc_storage(f.path)
    init_host_identity_storage(f.path)
    with patch.object(main, "IMPORT_DIR", f.path.parent / "imports"), patch.object(main, "PACKAGE_DIR", f.path.parent / "packages"):
        main.init_storage()
    init_saved_network_storage(f.path)
    init_saved_network_scope_storage(f.path)
    from app.map_capture_evidence import create_map_capture_schema
    with connect_database(f.path) as db:
        create_map_capture_schema(db)
    records = {}
    for name, cidr in [("Management", "192.0.2.0/24"), ("Development", "10.0.0.0/24"), ("Users", "10.0.0.0/24")]:
        scope = f.scope if name == "Management" else create_network_scope(
            f.path, label=name, created_by="test")["scope_id"]
        with connect_database(f.path) as db:
            key, _ = insert_saved_network_record(db, SavedNetworkCreate(name=name, cidr=cidr, created_by="test"))
            insert_saved_network_scope_association(db, key, scope_id=scope, actor="test",
                expected_association_id=None, expected_revision=None, reason="Synthetic scoped network")
        records[name] = key, scope
    return records


def saved(path):
    with connect_database(path, read_only=True) as db:
        return [db.execute("SELECT * FROM " + table + " ORDER BY rowid").fetchall()
                for table in ("saved_networks", "network_scopes", "saved_network_scope_associations",
                              "device_collection_authority", "artifact_observations")]


def ports(graph):
    return {n["interface"]: n for n in graph["nodes"] if n["kind"] == "interface"}


def body(item, network=None, decision="network", reason="Training record"):
    return dict(key=item["key"], revision=item["revision"], fingerprint=item["fingerprint"],
                saved_network_id=network, decision=decision, reason=reason)


def sample_profile(f, name="Training router", **settings):
    fields = dict(device_address="192.0.2.1", preferred_scope_id=f.scope, device_name="Training",
                  username="private_profile_account", ssh_port=22, additional_commands=["show version"],
                  vendor="vyos", device_type="router", device_types=["router"])
    fields.update(settings)
    return create_device_collection_profile(f.path, name=name, settings=fields, description="", created_by="test")


async def exercise(f):
    root = f.path.parent / "device-configs"
    actor = {"role": "analyst", "username": "fixture"}
    with (TemporaryDirectory() as temp,
          patch.dict(os.environ, NCT_RETIREMENT_GUARD_MODE="required",
                     NCT_RETIREMENT_GUARD_DIR=str(Path(temp) / "guard"),
                     NCT_RETIREMENT_DATA_IDENTITY="fixture:ports"),
          patch.object(main, "DATA_DIR", f.path.parent), patch.object(main, "DB_PATH", f.path),
          patch.object(main, "CONFIG_DIR", root), patch.object(nm, "DB_PATH", f.path),
          patch.object(main, "_latest_network_evidence", return_value=f.model),
          patch.object(main, "_capture_network_evidence_snapshot", return_value=SimpleNamespace(key=f.model["source_revision"])),
          patch.object(nm, "CONFIG_DIR", root), patch.object(nm, "DATA_DIR", f.path.parent),
          patch.object(dc, "DB_PATH", f.path), patch.object(dc, "CONFIG_DIR", root),
          patch.object(main, "auth_enabled", return_value=True),
          patch.object(main, "session_identity", return_value=actor),
          patch.object(map_link_reviews, "auth_enabled", return_value=True),
          patch.object(map_link_reviews, "session_identity", return_value=actor)):
        provision_retirement_guard(Path(temp)/"guard", installation_id="fixture", data_identity="fixture:ports")
        assert require_retirement_startup_ready(f.path, f.path.parent).ready
        ids = seed(f)
        folder = collection(f, root, False, text=CONFIG)
        files = {p: p.read_bytes() for p in folder.iterdir() if p.is_file()}
        before = saved(f.path)
        init_device_collection_profile_storage(f.path)
        endpoint = "/api/analysis/network/identity"

        async def selection():
            host = (await request("/api/analysis/network/page"))["hosts"][0]
            params = dict(ip=f.host["ip"], scope_id=f.scope, token=host["inventory_review"]["token"])
            report, = (await request(endpoint, params))["reports"]
            return dict(params, compare=report["selection"])

        async def compare():
            data = await request(endpoint, await selection())
            assert not any(x in json.dumps(data) for x in ("private_profile_account", "show version", "Other profile"))
            return data["comparison"]

        sample_profile(f, "Other profile", preferred_scope_id=ids["Users"][1])
        sample_profile(f, "Other profile DNS", device_address="router.example")
        sample_profile(f, "Other profile IP", device_address="10.0.0.1")
        assert (await compare())["title"] == "No scoped profile"
        record = sample_profile(f)
        from app.hunting import correlate_hunting_identity
        alias = dict(f.host, ip="198.51.100.1", source_refs=[], evidence_origin="nmap")
        grouped = correlate_hunting_identity(dict(hosts=[alias], findings=[]), nm.build_topology(),
                                              include_configuration_devices=True)
        interface, = grouped["hosts"]
        assert interface["ip"] == alias["ip"] and interface["evidence_origin"] == "nmap_and_configuration"

        async def linked(host):
            with patch.dict(f.model, hosts=[host]):
                review = (await request("/api/analysis/network/page"))["hosts"][0]["inventory_review"]
                assert "approve" not in review["actions"]
                params = dict(ip=host["ip"], scope_id=f.scope, token=review["token"])
                return params, await request(endpoint, params)

        params, identity = await linked(interface)
        link = identity["management"]
        assert not identity["reports"] and not identity["profiles"] and link["run"] == folder.name
        assert link["reporter"] == f.host["ip"]
        alias_click = dict(params, compare=link["selection"])
        with patch.dict(f.model, hosts=[interface]):
            opened = await request(endpoint, alias_click)
            assert opened["address"] == f.host["ip"] and opened["interface_address"] == alias["ip"]
            assert opened["comparison"]["candidates"] == 1 and opened["reports"][0]["run"] == folder.name
            assert "private_profile_account" not in json.dumps(opened)
            assert (await linked(interface)) == (params, identity)
        for bad in (dict(interface, source_refs=[]), dict(interface, ip="203.0.113.92"),
                    dict(interface, mac_conflict=True), dict(interface, ip="10.0.0.1"),
                    dict(interface, source_refs=[dict(r, scope_id=ids["Users"][1]) for r in interface["source_refs"]])):
            assert "management" not in (await linked(bad))[1]
        assert saved(f.path) == before
        print("PASS grouped interface to original report, isolated approvals, scope, VRF and source checks", flush=True)
        selected = await selection()
        await request(endpoint, dict(selected, compare=link["selection"]), 409)
        actor["role"] = "viewer"
        await request(endpoint, selected, 403)
        actor["role"] = "analyst"
        await request(endpoint, dict(selected, compare="0"*64), 409)
        view = await compare()
        assert view["title"] == "Possible match · Hardware unknown", view["holds"]
        assert len(view["interfaces"]) == 5 and view["candidates"] == 1
        create_device_collection_profile_version(
            f.path, profile_id=record["profile_id"], expected_version=1, name="Training router",
            description="", created_by="test", settings={k: v for k, v in record["settings"].items() if k != "preferred_scope_label"})
        await request(endpoint, selected, 409)
        assert (await compare())["profiles"][0]["version"] == 2
        with patch.dict(f.model, hosts=[interface]):
            await request(endpoint, alias_click, 409)
        alt = sample_profile(f, "Alternate")
        assert (await compare())["candidates"] == 2
        selected = await selection()
        archive_device_collection_profile(f.path, profile_id=alt["profile_id"], expected_version=1, archived_by="test")
        await request(endpoint, selected, 409)
        sample_profile(f, "Another vendor", vendor="cisco")
        assert (await compare())["candidates"] == 1
        print("PASS exact scoped profile, privacy, unknown hardware, alternatives, version and archive", flush=True)
        graph = await request(URL)
        observed = ports(graph)
        assert len(observed) == 5, list(observed)
        assert all(p.get("scope_attachments") for p in observed.values()), [(k,v.get("attachment_issue")) for k,v in observed.items()]
        a,b,c,d,e = [observed["eth"+str(i)]["scope_attachments"][0] for i in range(5)]
        assert a["state"] == "suggested" and b["state"] == c["state"] == "needs_review"
        assert {b["context"], c["context"]} == {"DEV", "USERS"}
        assert d["state"] == e["state"] == "unknown"
        assert b["address"] == c["address"] and b["key"] != c["key"]
        print("PASS exact suggestion and separate overlapping VRFs", flush=True)
        actor["role"] = "viewer"
        await request(REVIEW, body(a, ids["Management"][0]), 403)
        actor["role"] = "analyst"
        await request(REVIEW, body(b, ids["Management"][0]), 409)
        await request(REVIEW, body(b, ids["Users"][0], reason=""), 409)
        await request(REVIEW, body(b, ids["Development"][0]) | {"actor":"other"}, 422)
        for item, name in [(a,"Management"), (b,"Development"), (c,"Users")]:
            result = await request(REVIEW, body(item, ids[name][0]))
            assert result["selected"]["scope_id"] == ids[name][1]
        await request(REVIEW, body(b, ids["Users"][0]), 409)
        assert (await request(REVIEW, body(d, decision="infrastructure")))["state"] == "infrastructure"
        with patch.object(nm, "_MAP_TOPOLOGY_CACHE", nm.NetworkEvidenceCache()):
            current = await request(URL)
        fresh = ports(current)
        checked = await compare()
        assert checked["candidates"] == 1 and view["snapshot"] != checked["snapshot"]
        contexts = {p["context"]: p["scope"] for p in checked["interfaces"]}
        assert contexts["DEV"] == "Development" and contexts["USERS"] == "Users"
        assert any(p["state"] == "infrastructure" for p in checked["interfaces"])
        print("PASS reviewed routing contexts, unresolved interface and infrastructure", flush=True)
        for i, name in enumerate(ids):
            port = fresh["eth"+str(i)]
            assert port["scope_id"] == f.scope
            assert port["scope_attachments"][0]["selected"]["scope_id"] == ids[name][1]
        assert len({n["id"] for n in current["nodes"] if n.get("network") == "10.0.0.0/24"}) >= 2
        assert saved(f.path) == before and all(p.read_bytes() == raw for p, raw in files.items())
        # Two independently scoped hosts must remain different even after projection.
        nodes = {n["id"]: n for n in current["nodes"]}
        edges = {}
        hosts = [nm.ensure_ip_node(nodes, "10.0.0.50", hostname=name, source={"scope_id": ids[name][1]})
                 for name in ("Development", "Users")]
        nm.add_membership_edges(nodes, edges)
        assert hosts[0]["id"] != hosts[1]["id"]
        for i, host in enumerate(hosts, 1):
            targets = [edge["target"] for edge in edges.values() if edge["source"] == host["id"]]
            assert targets == [fresh[f"eth{i}"]["scope_attachments"][0]["selected"]["node"]]
            assert nodes[targets[0]]["scope_id"] == host["scope_id"]
        print("PASS restart, distinct scoped hosts, access, stale and invalid decisions, original records and files intact", flush=True)
        original_build = nm.build_topology
        def intervening_write():
            result = original_build()
            with connect_database(f.path) as db:
                db.execute("UPDATE saved_networks SET name=name || ' changed' WHERE saved_network_id=?",
                           (ids["Management"][0],))
            return result
        with patch.object(nm, "build_topology", intervening_write):
            await request(REVIEW, body(fresh["eth2"]["scope_attachments"][0], decision="unresolved"), 409)
        assert len(interface_history(f.path, c["key"])) == 1
        print("PASS concurrent write rejected", flush=True)
        reviewed = fresh["eth1"]["scope_attachments"][0]
        assert (await request(REVIEW, body(reviewed, decision="unresolved")))["selected"] is None
        assert [r["revision"] for r in interface_history(f.path,b["key"])] == [2,1]
        file = folder / "router-config.txt"
        file.write_bytes(b"changed")
        assert not ports(await request(URL)).get("eth2", {}).get("scope_attachments")
        await request(REVIEW, body(fresh["eth2"]["scope_attachments"][0], decision="unresolved"), 409)
        file.write_bytes(files[file])

        async def change_during_read(action):
            read = attachments._safe_bytes
            calls = []
            def race(*args, **kwargs):
                raw = read(*args, **kwargs)
                if not calls:
                    calls.append(True)
                    action()
                return raw

            with patch.object(attachments, "_safe_bytes", race):
                response = await request(URL, status=503)
                assert calls and "Refresh the map" in response["detail"] and "nodes" not in response

        def reassign():
            network = ids["Users"][0]
            with connect_database(f.path) as db:
                previous = db.execute(
                    "SELECT association_id,revision FROM saved_network_scope_associations WHERE saved_network_id=?",
                    (network,)).fetchone()
                insert_saved_network_scope_association(
                    db, network, scope_id=f.scope, expected_association_id=previous[0],
                    expected_revision=previous[1], actor="fixture", reason="Review changed while reading")

        await change_during_read(reassign)
        stale = ports(await request(URL))["eth2"]["scope_attachments"][0]
        assert stale["state"] == "stale" and not stale["selected"]
        checked = await compare()
        assert checked["candidates"] == 1 and any(p["state"] == "stale" for p in checked["interfaces"])
        prior = await selection()
        await change_during_read(lambda: retire_evidence(
            f.path, source_family=DEVICE_COLLECTION, encounter_id=folder.name, actor="fixture",
            reason="Retire sample", adapter=EvidenceRetirementAdapter(
                resolve_identities=lambda db, key: {"encounter_id": key, "observation_id": "sample"},
                active_work_detail=lambda db, key: None)))
        print("PASS concurrent reassignment and retirement reject stale projections", flush=True)
        assert require_retirement_startup_ready(f.path, f.path.parent).ready
        await request(endpoint, prior, 409)
        assert "management" not in (await linked(interface))[1]
        print("PASS stale downstream remains advisory, retired report rejects comparison", flush=True)
        assert not ports(await request(URL))
        await request(REVIEW, body(stale, decision="unresolved"), 409)
        print("PASS history, tamper, changed assignment eligibility and retirement", flush=True)

        # A saved router-only profile must not silently drop the firewall
        # capabilities seen in the original report, even through the shortcut.
        vyos = CONFIG + "set firewall ipv4 name IN rule 5 action accept\n"
        router = collection(f, root, False, "c", text=vyos)
        firewall = collection(f, root, False, "d", address="192.0.2.2", vendor="pfsense", text=(
            "<pfsense><filter><rule><type>pass</type></rule></filter>"
            "<staticroutes><route><network>203.0.113.0/24</network></route></staticroutes></pfsense>"))
        sample_profile(f, "Firewall", device_address="192.0.2.2", vendor="pfsense",
                       device_type="firewall", device_types=["firewall", "router"])

        def ref(path):
            return dict(kind="device_configuration", scope_id=f.scope,
                        url=f"/api/device-configs/{path.name}/files/manifest.json")

        mixed = dict(interface, source_refs=[ref(firewall), ref(router)])
        params, identity = await linked(mixed)
        assert identity["management"]["run"] == router.name
        with patch.dict(f.model, hosts=[mixed]):
            click = dict(params, compare=identity["management"]["selection"])
            data = await request(endpoint, click)
            assert data["comparison"]["title"] == "No family and role match", data["comparison"]
            assert "Different roles" in data["comparison"]["profiles"][0]["differences"]
        direct = dict(interface, ip="192.0.2.2", source_refs=[ref(firewall)])
        params, identity = await linked(direct)
        assert "management" not in identity
        with patch.dict(f.model, hosts=[direct]):
            matched = await request(endpoint, dict(params, compare=identity["reports"][0]["selection"]))
            assert matched["comparison"]["candidates"] == 1 and matched["comparison"]["hardware_unknown"]
        second = collection(f, root, False, "e", address="192.0.2.3", text=vyos)
        ambiguous = dict(mixed, source_refs=[ref(router), ref(second)])
        _, identity = await linked(ambiguous)
        assert "management" not in identity and identity["management_issue"]
        with patch.dict(f.model, hosts=[ambiguous]):
            await request(endpoint, click, 409)
        print("PASS VyOS role difference, pfSense possible match, unrelated source and conflicting owners", flush=True)


def check_switch():
    trunk = {"interface": "Gi1", "switching": {"mode": "trunk", "allowed_vlans": ["10", "20", "10", "all", "42-80"]}}
    assert [s["vlan"] for s in _segments(trunk, {})] == ["10", "20"]
    access = {"interface": "Gi2", "switching": {"mode": "access", "access_vlan": "10"}}
    assert list(_segments(access, {}))[0]["network"] is None
    unknown = {"interface": "Gi3", "address": "10.0.0.1/24"}
    assert not list(_segments(unknown, {("Gi3", unknown["address"]): {("known", "A"), ("known", "B")}}))
    print("PASS tagged VLANs, access VLAN and ambiguous routing context", flush=True)


if __name__ == "__main__":
    check_switch()
    fixture = InventoryReview()
    fixture.setUp()
    try:
        asyncio.run(exercise(fixture))
    finally:
        fixture.doCleanups()
