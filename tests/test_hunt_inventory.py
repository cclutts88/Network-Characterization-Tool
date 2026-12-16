from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app.hunt_inventory import (
    HuntFilters,
    HuntProjectionLimitExceeded,
    StaleHuntRevisionError,
    compatible_hunt_json,
    hunt_findings_csv,
    hunt_overview,
    page_hunt_inventory,
)
from app.main import app
from app.network_evidence_cache import NetworkEvidenceSnapshot


REVISION = "a" * 64


def _finding(
    host: str,
    ip: str,
    port: int,
    *,
    category: str = "service",
    protocol: str = "tcp",
    product: str = "demo",
    version: str = "1",
    scope_id: str = "scope-a",
) -> dict:
    return {
        "host_key": f"{scope_id}:{host}",
        "scope_id": scope_id,
        "ip": ip,
        "hostname": host,
        "subnet": "10.0.0.0/24",
        "device_type": "Server",
        "os_filter": "Linux",
        "category": category,
        "protocol": protocol,
        "port": port,
        "service": {22: "ssh", 80: "http", 443: "https", 8080: "http-alt"}.get(
            port, "unknown",
        ),
        "product": product,
        "version": version,
        "evidence_states": ["observed"],
        "match_basis": ["retained scan"],
        "nonstandard_port": port == 8080,
        "last_observed": "2030-01-01T00:00:00Z",
    }


def _match(item: dict, *, cve: str = "", exposure: str = "internal_only") -> dict:
    candidates = [{
        "edb_id": "1",
        "title": "Candidate",
        "url": "https://example.invalid/1",
        "cves": [cve] if cve else [],
    }]
    return {
        **{key: item.get(key) for key in (
            "scope_id", "host_key", "ip", "hostname", "protocol", "port", "service",
            "product", "version",
        )},
        "match_key": "|".join(str(item.get(key) or "").lower() for key in (
            "host_key", "protocol", "port", "product", "version",
        )),
        "candidate_count": 1,
        "candidates": candidates,
        "exposure": {"classification": exposure, "label": exposure},
    }


def _model() -> dict:
    one = _finding("one", "10.0.0.1", 80)
    one_ssh = _finding("one", "10.0.0.1", 22)
    two = _finding("two", "10.0.0.2", 8080, category="management")
    duplicate_ip_other_scope = _finding(
        "one", "10.0.0.1", 443, scope_id="scope-b",
    )
    return {
        "hunt_revision": REVISION,
        "source_revision": "b" * 64,
        "source": {"display_name": "Latest network-wide evidence"},
        "warnings": [],
        "finding_count": 4,
        "hosts_with_findings_count": 3,
        "hosts": [
            {"host_key": item["host_key"], "ip": item["ip"], "hostname": item["hostname"]}
            for item in (one, two, duplicate_ip_other_scope)
        ],
        "findings": [one, one_ssh, two, duplicate_ip_other_scope],
        "facets": {"subnets": [{"value": "10.0.0.0/24", "count": 4}]},
        "datasets": [{"name": "service", "finding_count": 3}],
        "searchsploit": {
            "status": "retained_candidates_complete",
            "query_count": 2,
            "match_count": 2,
            "matched_host_count": 2,
            "cve_facets": [{
                "cve": "CVE-2030-1234", "year": "2030",
                "candidate_count": 1, "matched_host_count": 1,
            }],
            "exposure_facets": [{
                "classification": "internal_only", "label": "Internal only",
                "match_count": 1,
            }],
            "matches": [
                _match(one, cve="CVE-2030-1234", exposure="internal_only"),
                _match(two, exposure="external_reachable"),
            ],
        },
    }


def test_empty_hunt_scope_uses_registered_name_without_adding_findings(tmp_path, monkeypatch):
    from app import main
    from app.network_scopes import create_network_scope

    db = tmp_path / "scopes.db"
    record = create_network_scope(db, label="WAN Transit", created_by="operator")
    monkeypatch.setattr(main, "DB_PATH", db)
    monkeypatch.setattr(main, "_latest_hunt_view", lambda view: _model())
    selected = record["scope_id"]
    baseline = main.analyze_hunting_network_overview()
    assert main.analyze_hunting_network_overview(scope="missing") == baseline
    for result in (main.analyze_hunting_network_overview(scope=selected),
                   main.analyze_hunting_scan_overview("saved", scope=selected)):
        assert result.pop("empty_scope") == {"scope_id": selected, "label": "WAN Transit", "active": True}
        assert result == baseline


def test_reach_is_scoped_to_service_and_unknown_is_distinct_from_absent():
    model = _model()
    one = model["findings"][0]
    model["findings"].extend([
        dict(one, protocol="udp"), dict(one, ip="10.0.0.9"),
        dict(one, host_key="scope-b:one", scope_id="scope-b"),
        dict(one, scope_id="scope-b"), dict(one, scope_id=None),
        dict(one, evidence_kind="device_configuration"), dict(one, host_key=""),
    ])
    page = page_hunt_inventory(model, limit=25)
    assessed = [item for item in page["findings"] if item["reach_assessment"]]
    assert [(i["port"], i["reach_assessment"]["classification"]) for i in assessed] == [
        (80, "internal_only"), (8080, "external_reachable"),
    ]
    assert "reach_assessment" not in one
    model["searchsploit"]["matches"].append(_match(one, exposure="external_blocked"))
    unknown = page_hunt_inventory(model, limit=25, filters=HuntFilters(exposure="unknown"))
    assert len(unknown["findings"]) == 1
    assert unknown["findings"][0]["reach_assessment"]["label"] == "Exposure unknown"
    assert not page_hunt_inventory(
        model, limit=25, filters=HuntFilters(exposure="internal_only"),
    )["findings"]


def test_quick_ip_and_saved_cve_shortcuts_are_exact_before_paging():
    model = _model()
    model["findings"].append(_finding("prefix", "10.0.0.10", 123))
    for scope, status, ports in [
        ("scope-a", "", [80, 22]), ("scope-b", "", [443]),
        ("scope-a", "with_cve", [80]), ("scope-b", "with_cve", []),
    ]:
        filters = HuntFilters(scope=scope, search="=10.0.0.1", cve_status=status)
        page = page_hunt_inventory(model, filters=filters, limit=1, offset=0, expected_revision=REVISION)
        assert [item["port"] for item in page["findings"]] == ports
        assert page["pagination"]["total_host_groups"] == int(bool(ports))


def test_overview_omits_complete_arrays_but_preserves_facets_and_revision():
    result = hunt_overview(_model())
    assert result["hosts"] == []
    assert result["findings"] == []
    assert "matches" not in result["searchsploit"]
    assert result["searchsploit"]["cve_facets"][0]["cve"] == "CVE-2030-1234"
    assert result["hunt_revision"] == REVISION


def test_page_boundaries_are_scope_aware_host_groups_and_never_split_services():
    first = page_hunt_inventory(_model(), limit=1, offset=0, expected_revision=REVISION)
    second = page_hunt_inventory(_model(), limit=1, offset=1, expected_revision=REVISION)
    third = page_hunt_inventory(_model(), limit=1, offset=2, expected_revision=REVISION)
    assert [item["port"] for item in first["findings"]] == [80, 22]
    assert [item["port"] for item in second["findings"]] == [8080]
    assert [item["port"] for item in third["findings"]] == [443]
    assert first["pagination"]["total_host_groups"] == 3
    assert first["pagination"]["total_findings"] == 4


@pytest.mark.parametrize(
    ("filters", "ports"),
    [
        (HuntFilters(search="ssh"), [22]),
        (HuntFilters(os="Linux"), [80, 22, 8080, 443]),
        (HuntFilters(dataset="management"), [8080]),
        (HuntFilters(protocol="tcp", capability="observed"), [80, 22, 8080, 443]),
        (HuntFilters(nonstandard=True), [8080]),
        (HuntFilters(matched_only=True), [80, 22, 8080]),
        (HuntFilters(cve="CVE-2030-1234"), [80]),
        (HuntFilters(cve_year="2030", cve_status="with_cve"), [80]),
        (HuntFilters(cve_status="without_cve"), [8080]),
        (HuntFilters(exposure="internal_only"), [80]),
    ],
)
def test_every_filter_preserves_existing_finding_match_semantics(filters, ports):
    result = page_hunt_inventory(_model(), limit=100, filters=filters)
    assert [item["port"] for item in result["findings"]] == ports


def test_page_contains_candidate_details_only_for_visible_host_groups():
    result = page_hunt_inventory(_model(), limit=1)
    assert [item["ip"] for item in result["searchsploit"]["matches"]] == ["10.0.0.1"]
    assert len(result["hosts"]) == 1


def test_filtered_page_omits_candidate_details_for_hidden_findings_on_visible_host():
    model = _model()
    model["searchsploit"]["matches"].append(_match(model["findings"][1]))
    result = page_hunt_inventory(model, limit=25, filters=HuntFilters(search="ssh"))
    assert [item["port"] for item in result["findings"]] == [22]
    assert [item["port"] for item in result["searchsploit"]["matches"]] == [22]


def test_stale_revision_is_rejected_for_pages_and_exports():
    with pytest.raises(StaleHuntRevisionError):
        page_hunt_inventory(_model(), limit=25, expected_revision="c" * 64)
    with pytest.raises(StaleHuntRevisionError):
        hunt_findings_csv(_model(), expected_revision="c" * 64)


def test_csv_quotes_values_and_neutralizes_spreadsheet_formulas():
    model = _model()
    model["findings"][0]["hostname"] = "=cmd|' /C calc'!A0"
    body, count = hunt_findings_csv(model, expected_revision=REVISION)
    text = body.decode("utf-8-sig")
    assert count == 4
    assert "'=cmd|'" in text
    assert text.count("\n") == 5

    model["findings"][0]["hostname"] = "\t=1+1"
    body, _count = hunt_findings_csv(model, expected_revision=REVISION)
    assert "'\t=1+1" in body.decode("utf-8-sig")


def test_combined_cve_filters_must_match_the_same_candidate():
    model = _model()
    match = model["searchsploit"]["matches"][0]
    match["candidates"] = [
        {"edb_id": "1", "title": "2024", "cves": ["CVE-2024-1234"]},
        {"edb_id": "2", "title": "No CVE", "cves": []},
        {"edb_id": "3", "title": "2025", "cves": ["CVE-2025-1234"]},
    ]
    without = page_hunt_inventory(
        model, limit=25, filters=HuntFilters(cve_status="without_cve"),
    )
    crossed = page_hunt_inventory(
        model,
        limit=25,
        filters=HuntFilters(cve="CVE-2024-1234", cve_year="2025"),
    )
    assert [item["port"] for item in without["findings"]] == [80, 8080]
    assert crossed["findings"] == []


def test_exports_reject_rows_or_bytes_instead_of_truncating(monkeypatch):
    import app.hunt_inventory as module

    monkeypatch.setattr(module, "HUNT_EXPORT_MAX_ROWS", 3)
    with pytest.raises(HuntProjectionLimitExceeded):
        hunt_findings_csv(_model())
    monkeypatch.setattr(module, "HUNT_EXPORT_MAX_BYTES", 100)
    with pytest.raises(HuntProjectionLimitExceeded):
        compatible_hunt_json(
            _model(), exported_at="2030-01-01T00:00:00Z", source_url="/hunting",
        )

    monkeypatch.setattr(module, "HUNT_EXPORT_MAX_BYTES", 100_000_000)
    model = _model()
    model["findings"] = [model["findings"][0]] * 20_001
    with pytest.raises(HuntProjectionLimitExceeded, match="20,000"):
        compatible_hunt_json(
            model, exported_at="2030-01-01T00:00:00Z", source_url="/hunting",
        )


def test_interactive_page_rejects_oversized_host_and_response(monkeypatch):
    import app.hunt_inventory as module

    model = _model()
    model["findings"] = [dict(model["findings"][0], port=index) for index in range(5_001)]
    with pytest.raises(HuntProjectionLimitExceeded, match="too many findings"):
        page_hunt_inventory(model, limit=1)

    monkeypatch.setattr(module, "HUNT_PAGE_MAX_BYTES", 200)
    with pytest.raises(HuntProjectionLimitExceeded, match="response limit"):
        page_hunt_inventory(_model(), limit=1)


def test_legacy_host_fallback_is_deterministic_and_scope_aware():
    model = _model()
    for item in model["findings"]:
        item.pop("host_key", None)
    for item in model["hosts"]:
        item.pop("host_key", None)
    first = page_hunt_inventory(model, limit=100)
    second = page_hunt_inventory(model, limit=100)
    assert first["findings"] == second["findings"]
    assert first["pagination"]["total_host_groups"] == 3


@pytest.mark.parametrize("host_count", [100, 1_000, 5_000])
def test_page_payload_stays_bounded_as_complete_inventory_grows(host_count):
    model = _model()
    model["hosts"] = []
    model["findings"] = []
    model["searchsploit"]["matches"] = []
    for index in range(host_count):
        finding = _finding(
            f"host-{index:05d}", f"10.{index // 65_536}.{(index // 256) % 256}.{index % 256}", 80,
        )
        model["findings"].append(finding)
        model["hosts"].append({
            "host_key": finding["host_key"],
            "ip": finding["ip"],
            "hostname": finding["hostname"],
        })
    page = page_hunt_inventory(model, limit=25)
    assert page["pagination"]["total_host_groups"] == host_count
    assert len(page["findings"]) == 25
    assert len(json.dumps(page).encode("utf-8")) < 250_000


def test_parallel_pages_do_not_mutate_the_complete_model():
    model = _model()
    original = json.dumps(model, sort_keys=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        pages = list(pool.map(
            lambda offset: page_hunt_inventory(model, limit=1, offset=offset),
            [0, 1, 2],
        ))
    assert [page["findings"][0]["port"] for page in pages] == [80, 8080, 443]
    assert json.dumps(model, sort_keys=True) == original


def test_network_page_and_export_routes_require_and_enforce_exact_revision(monkeypatch):
    monkeypatch.setattr("app.main._latest_hunt_view", lambda _view: _model())
    client = TestClient(app)
    assert client.get("/api/hunting/network/page").status_code == 422
    page = client.get(f"/api/hunting/network/page?revision={REVISION}&limit=1")
    assert page.status_code == 200
    assert len(page.json()["findings"]) == 2
    stale = client.get("/api/hunting/network/page?revision=" + ("c" * 64))
    assert stale.status_code == 409
    export = client.get(f"/api/hunting/network/export.csv?revision={REVISION}")
    assert export.status_code == 200
    assert export.headers["x-nct-export-rows"] == "4"

    focused = client.get(f"/api/hunting/run-demo/page?revision={REVISION}&limit=1")
    assert focused.status_code == 200
    assert len(focused.json()["findings"]) == 2
    focused_json = client.get(f"/api/hunting/run-demo/export.json?revision={REVISION}")
    assert focused_json.status_code == 200
    assert focused_json.json()["hunt"]["hunt_revision"] == REVISION


@pytest.mark.parametrize("source", ["network", "run-demo"])
def test_scope_is_exact_before_paging_and_csv_and_never_implies_scoped_full_json(monkeypatch, source):
    model = _model()
    for row in model["findings"]:
        row["scope_label"] = "Other" if row["scope_id"] == "scope-b" else "Lab"
    for row in model["hosts"]:
        row["scope_id"] = row["host_key"].split(":")[0]
    monkeypatch.setattr("app.main._latest_hunt_view", lambda _view: model)
    client = TestClient(app)
    base = f"/api/hunting/{source}"
    options = client.get(f"{base}/overview").json()["network_scopes"]
    assert [item["label"] for item in options] == ["Lab", "Other"]
    query = f"revision={REVISION}&scope=scope-b"
    page = client.get(f"{base}/page?{query}&limit=1").json()
    assert page["pagination"]["total_host_groups"] == 1
    assert [item["port"] for item in page["findings"]] == [443]
    assert [item["scope_id"] for item in page["hosts"]] == ["scope-b"]
    assert not client.get(f"{base}/page?{query}&search=ssh").json()["findings"]
    assert not client.get(f"{base}/page?revision={REVISION}&scope=missing").json()["findings"]
    csv = client.get(f"{base}/export.csv?{query}")
    assert csv.headers["x-nct-export-rows"] == "1"
    assert "scope-b" in csv.text and "scope-a" not in csv.text
    assert client.get(f"{base}/export.json?{query}").status_code == 422


def test_configuration_findings_preserve_scoped_identity_for_overlapping_devices():
    from app.hunting import correlate_hunting_identity

    model = _model()
    model["hosts"] = [{
        "ip": "192.0.2.1", "host_key": "primary", "scope_id": "a", "scope_label": "Office",
    }]
    model["findings"] = []
    devices = [
        {"id": f"{key}-router", "kind": "device", "scope_id": key, "scope_label": name,
         "role": "router", "ip": "192.0.2.1", "sources": [{"kind": "device_configuration"}]}
        for key, name in (("a", "Office"), ("b", "Partner"))
    ]
    result = correlate_hunting_identity(model, {"nodes": devices}, include_configuration_devices=True)
    result["hunt_revision"] = REVISION
    assert len(result["hosts"]) == 2
    assert {h["evidence_origin"] for h in result["hosts"]} == {"nmap_and_configuration", "configuration_only"}
    for key, label in (("a", "Office"), ("b", "Partner")):
        filters = HuntFilters(scope=key)
        page = page_hunt_inventory(result, filters=filters, limit=1)
        assert page["findings"] and {r["scope_label"] for r in page["findings"]} == {label}
        assert len(page["hosts"]) == 1 and page["hosts"][0]["scope_id"] == key
        body, count = hunt_findings_csv(result, filters=filters)
        assert count and f",{label},{key}," in body.decode()
    assert not page_hunt_inventory(result, filters=HuntFilters(scope="unresolved"), limit=1)["findings"]


def test_exact_hunt_revision_changes_with_each_authoritative_input(monkeypatch):
    import app.main as module

    state = {
        "base": "base-a",
        "device": "device-a",
        "retirement": "retirement-a",
        "searchsploit": {"matches": []},
        "saved": [{"network_id": "network-a"}],
    }

    def base_snapshot():
        return NetworkEvidenceSnapshot(
            state["base"], {"groups": [[{"run_id": "run-a"}]]},
        )

    def device_snapshot(**_kwargs):
        return NetworkEvidenceSnapshot(state["device"], {})

    monkeypatch.setattr(module, "_capture_network_evidence_snapshot", base_snapshot)
    monkeypatch.setattr(module, "capture_device_analysis_snapshot", device_snapshot)
    monkeypatch.setattr(module, "_hunting_retirement_token", lambda: state["retirement"])
    monkeypatch.setattr(module, "_require_active_hunting_run_ids", lambda _run_ids: None)
    monkeypatch.setattr(module, "_require_stable_hunting_retirement_token", lambda _token: None)
    monkeypatch.setattr(
        module, "load_retained_searchsploit_candidates",
        lambda _db, _run_ids: state["searchsploit"],
    )
    monkeypatch.setattr(module, "list_saved_networks", lambda _db: state["saved"])
    monkeypatch.setattr(
        module, "_latest_network_evidence",
        lambda: pytest.fail("the complete network model must not rebuild on a cache-key check"),
    )
    monkeypatch.setattr(
        module, "_latest_device_reachability_evidence",
        lambda: pytest.fail("device analysis must not rebuild on a cache-key check"),
    )

    baseline = module._hunt_view_inputs("network")["hunt_revision"]
    for key, changed in (
        ("base", "base-b"),
        ("device", "device-b"),
        ("retirement", "retirement-b"),
        ("searchsploit", {"matches": [{"host_key": "changed"}]}),
        ("saved", [{"network_id": "network-b"}]),
    ):
        original = state[key]
        state[key] = changed
        assert module._hunt_view_inputs("network")["hunt_revision"] != baseline
        state[key] = original


def test_uncacheable_network_input_never_reuses_an_empty_identity(monkeypatch):
    import app.main as module

    state = {"port": 80}
    monkeypatch.setattr(
        module,
        "_capture_network_evidence_snapshot",
        lambda: NetworkEvidenceSnapshot(None, {"groups": [[{"run_id": "run-a"}]]}),
    )
    monkeypatch.setattr(
        module,
        "capture_device_analysis_snapshot",
        lambda **_kwargs: NetworkEvidenceSnapshot("device", {}),
    )
    monkeypatch.setattr(module, "_hunting_retirement_token", lambda: "retirement")
    monkeypatch.setattr(module, "_require_active_hunting_run_ids", lambda _run_ids: None)
    monkeypatch.setattr(module, "_require_stable_hunting_retirement_token", lambda _token: None)
    monkeypatch.setattr(module, "load_retained_searchsploit_candidates", lambda *_args: {"matches": []})
    monkeypatch.setattr(module, "list_saved_networks", lambda _db: [])
    monkeypatch.setattr(module, "_latest_device_reachability_evidence", lambda: [])
    monkeypatch.setattr(
        module,
        "_latest_network_evidence",
        lambda: {
            "hosts": [],
            "findings": [{"host_key": "scope:host", "port": state["port"]}],
        },
    )

    first = module._capture_hunt_view_snapshot("network")
    state["port"] = 443
    second = module._capture_hunt_view_snapshot("network")
    assert first.key is None and second.key is None
    assert first.context["hunt_revision"] != second.context["hunt_revision"]
