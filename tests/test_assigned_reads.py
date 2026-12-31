"""Restricted, signed-in reads against retained evidence. No device or network access."""
from pathlib import Path

import pytest

from app.arkime_evidence import arkime_raw_source
from app.evidence_retirement import retire_evidence
from app.evidence_retirement_sources import ARKIME_SESSIONS_IMPORT, adapter_for_source
from app.scoped_hostnames import review_manual_hostname
from test_arkime_evidence import export_bytes, ingest, session_row
from test_individual_access import lab
from test_scoped_hostname_inventory import IP, add_name


def retained(lab, scope, name):
    raw = export_bytes([session_row(session_id=name, source=IP)], filtered=1)
    receipt = ingest(lab.path, {"scope_id": scope}, content=raw)["import_id"]
    return receipt, raw, Path(arkime_raw_source(lab.path, receipt)["canonical_path"])


def allow(lab, *rights, revision=0, scope=None):
    response = lab.admin.post(lab.edit.replace(lab.scope, scope or lab.scope),
                              json=dict(lab.body, rights=list(rights), revision=revision))
    assert response.status_code == 200, response.text
    return lab.client()


def test_retired_receipt(lab):
    receipt, raw, original = retained(lab, lab.scope, "training")
    c = allow(lab, "arkime", "originals")
    url = lab.url("original") + "&receipt=" + receipt
    sibling = retained(lab, lab.scope, "training")[0]
    assert c.get(url).content == raw
    retire_evidence(lab.path, source_family=ARKIME_SESSIONS_IMPORT, encounter_id=receipt,
                    actor="lead", reason="wrong capture", adapter=adapter_for_source(ARKIME_SESSIONS_IMPORT))
    response = c.get(url)
    assert response.status_code == 404 and "no longer available" in response.json()["detail"]
    assert "content-disposition" not in response.headers
    assert c.get(url.replace(receipt, sibling)).content == raw
    assert [item["import_id"] for item in c.get(lab.url("arkime")).json()["items"]] == [sibling]
    assert original.read_bytes() == raw


def populate(lab):
    from app import poc, auth
    from app.database import connect_database
    from app.device_observations import init_device_observation_storage
    from app.scoped_hostnames import create_scoped_hostname_schema
    from app.map_capture_evidence import create_map_capture_schema
    poc.init_poc_storage(lab.path)
    from app.evidence_scope_assignments import init_evidence_scope_assignment_storage
    init_evidence_scope_assignment_storage(lab.path)
    init_device_observation_storage(lab.path)
    with connect_database(lab.path) as db:
        create_scoped_hostname_schema(db)
        create_map_capture_schema(db)
    sources = {}
    for scope, name in [(lab.scope, "alpha"), (lab.other, "beta")]:
        sources[scope] = retained(lab, scope, name)
        review = review_manual_hostname(lab.path, scope, IP)
        add_name(lab.path, scope, review["review_token"], hostname=name + ".test", actor="lead",
                 session_token=lab.admin.cookies.get(auth.SESSION_COOKIE))
    return sources


def test_scoped_views_and_withdrawal(lab):
    sources = populate(lab)
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for _, _, path in sources.values()}
    c = allow(lab, "inventory", "map", "names", "export", "arkime", "library", "originals")
    hosts = lab.url("hosts")
    inventory = hosts + "&area=inventory"
    export = inventory + "&download=true"
    receipt, raw, _ = sources[lab.scope]
    source = lab.url("original") + "&receipt=" + receipt
    for url in [inventory, hosts + "&area=names", hosts + "&area=map", export, source,
                lab.url("arkime"), lab.url("library")]:
        assert c.get(url.replace(lab.scope, lab.other)).status_code == 403
        result = c.get(url)
        assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
        assert "beta" not in result.text
        if url.startswith(hosts):
            rows = result.json() if url == export else result.json()["items"]
            assert rows[0]["ip"] == IP and rows[0]["name"] == "alpha.test"
    assert c.get(export).json() == c.get(inventory).json()["items"]
    assert c.get(hosts + "&area=map&download=true").status_code == 403
    assert c.get(source).content == raw
    assert c.get(source.replace(receipt, sources[lab.other][0])).status_code == 403
    item, = c.get(lab.url("library")).json()["items"]
    assert set(item) == {"kind", "saved_at"} and item["kind"] == "arkime_sessions"
    item, = c.get(lab.url("arkime")).json()["items"]
    assert set(item) == {"import_id", "query_start", "query_end", "returned_count"}
    assert item["import_id"] == receipt

    # Different rights on the same IP. Withdrawing one grant invalidates old sessions.
    other = allow(lab, "names", scope=lab.other)
    assert other.get(hosts.replace(lab.scope, lab.other) + "&area=names").json()["items"][0] == {
        "ip": IP, "name": "beta.test"}
    restricted = allow(lab, "inventory", "arkime", revision=1)
    for url in [export, source]:
        assert other.get(url).status_code == 401
        assert restricted.get(url).status_code == 403
    assert "name" not in restricted.get(inventory).json()["items"][0]
    assert restricted.get(lab.url("arkime")).status_code == 200
    for path, expected in before.items():
        assert (path.read_bytes(), path.stat().st_mtime_ns) == expected


@pytest.mark.parametrize("change", ["missing", "changed"])
def test_unverifiable_source_is_not_downloaded(lab, change):
    receipt, raw, path = retained(lab, lab.scope, "training")
    c = allow(lab, "arkime", "originals")
    if change == "changed":
        path.write_bytes(raw.replace(b"training", b"modified"))
    else:
        path.rename(path.with_suffix(".missing"))
    response = c.get(lab.url("original") + "&receipt=" + receipt)
    assert response.status_code == 409 and "could not verify" in response.json()["detail"]
    assert "content-disposition" not in response.headers
    assert str(path) not in response.text and "training" not in response.text


@pytest.mark.parametrize("download", ["hosts", "original"])
def test_permission_removed_while_preparing_file(lab, monkeypatch, download):
    from app import arkime_evidence, scoped_hostname_inventory
    from app.database import connect_database
    sources = populate(lab)
    with connect_database(lab.path) as db:
        db.execute("PRAGMA journal_mode=WAL")
    c = allow(lab, "inventory", "export", "arkime", "originals")
    if download == "hosts":
        module, name = scoped_hostname_inventory, "page_scoped_hostnames"
        url = lab.url("hosts") + "&area=inventory&download=true"
    else:
        module, name = arkime_evidence, "read_verified_arkime_source"
        url = lab.url("original") + "&receipt=" + sources[lab.scope][0]
    read = getattr(module, name)

    def withdraw(*args, **kwargs):
        data = read(*args, **kwargs)
        allow(lab, "inventory", "arkime", revision=1)
        return data

    monkeypatch.setattr(module, name, withdraw)
    result = c.get(url)
    assert result.status_code == 409 and "content-disposition" not in result.headers
    assert IP not in result.text and "alpha" not in result.text
    assert lab.client().get(url).status_code == 403
