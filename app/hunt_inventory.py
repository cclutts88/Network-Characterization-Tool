"""Bounded, exact-revision projections of the complete retained Hunt model."""
from __future__ import annotations

import csv
import io
import json
import re
from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass
from typing import Any


HUNT_PROJECTION_CONTRACT_VERSION = 1
HUNT_PAGE_MAX_BYTES = 5 * 1024 * 1024
HUNT_MAX_FINDINGS_PER_HOST = 5_000
HUNT_EXPORT_MAX_ROWS = 20_000
HUNT_EXPORT_MAX_BYTES = 10 * 1024 * 1024


class HuntProjectionError(ValueError):
    """A requested projection cannot be produced without changing its meaning."""


class StaleHuntRevisionError(HuntProjectionError):
    """The request belongs to an older exact Hunt view."""


class HuntProjectionLimitExceeded(HuntProjectionError):
    """A page or export exceeds an explicit safety bound."""


@dataclass(frozen=True)
class HuntFilters:
    search: str = ""
    os: str = ""
    subnet: str = ""
    device_type: str = ""
    dataset: str = ""
    protocol: str = ""
    capability: str = ""
    nonstandard: bool = False
    matched_only: bool = False
    cve: str = ""
    cve_year: str = ""
    cve_status: str = ""
    exposure: str = ""
    scope: str = ""

    def canonical(self) -> dict[str, Any]:
        return {
            "search": self.search.strip(),
            "scope": self.scope,
            "os": self.os.strip(),
            "subnet": self.subnet.strip(),
            "device_type": self.device_type.strip(),
            "dataset": self.dataset.strip(),
            "protocol": self.protocol.strip(),
            "capability": self.capability.strip(),
            "nonstandard": bool(self.nonstandard),
            "matched_only": bool(self.matched_only),
            "cve": self.cve.strip().upper(),
            "cve_year": self.cve_year.strip(),
            "cve_status": self.cve_status.strip(),
            "exposure": self.exposure.strip(),
        }


def _revision(model: dict, expected: str | None) -> str:
    revision = str(model.get("hunt_revision") or "")
    if not revision:
        raise HuntProjectionError(
            "The exact Hunt view revision is unavailable; refresh retained evidence"
        )
    if expected and expected != revision:
        raise StaleHuntRevisionError(
            "Hunt evidence changed while this view was open; refresh before continuing"
        )
    return revision


def _candidate_cves(candidate: dict) -> set[str]:
    values = list(candidate.get("cves") or [])
    values.extend(re.findall(
        r"CVE-\d{4}-\d{4,}", str(candidate.get("codes") or ""), re.IGNORECASE,
    ))
    return {str(value).upper() for value in values}


def finding_match_key(item: dict) -> str:
    return "|".join(
        str(item.get(key) if item.get(key) is not None else "").strip().casefold()
        for key in ("host_key", "protocol", "port", "product", "version")
    )


def _scope_id(item: dict) -> str:
    return str(item.get("scope_id") or (item.get("scope") or {}).get("scope_id") or "unresolved")


def _scope_options(findings: list[dict]) -> list[dict]:
    labels: dict[str, str] = {}
    for item in findings:
        key = _scope_id(item)
        label = item.get("scope_label") or (item.get("scope") or {}).get("label")
        if not labels.get(key):
            labels[key] = str(label or "")
    options = []
    for key, label in labels.items():
        if key == "unresolved":
            label = "Unresolved"
        options.append({"scope_id": key, "label": label or f"Unnamed scope {len(options) + 1}"})
    return sorted(options, key=lambda option: (option["label"].casefold(), option["scope_id"]))


def _host_identity(item: dict) -> tuple:
    """Use the scope-aware correlated identity, with a deterministic legacy fallback."""
    host_key = str(item.get("host_key") or "").strip()
    if host_key:
        return ("host_key", host_key)
    scope = item.get("scope") or {}
    return (
        "legacy",
        str(item.get("scope_id") or scope.get("scope_id") or ""),
        str(item.get("subnet") or ""),
        str(item.get("ip") or ""),
        str(item.get("mac") or ""),
        str(item.get("hostname") or ""),
        str(item.get("evidence_origin") or ""),
    )


def _search_text(item: dict) -> str:
    analyst_hostname = item.get("analyst_hostname") or {}
    analyst_os = item.get("analyst_os_override") or {}
    os_inference = item.get("os_inference") or {}
    services = [
        value
        for service in (item.get("services") or [])
        for value in (
            service.get("port"), service.get("protocol"), service.get("service"),
            service.get("product"), service.get("version"),
        )
    ]
    values = [
        item.get("ip"), item.get("hostname"), analyst_hostname.get("hostname"),
        *(item.get("hostname_aliases") or []), item.get("mac"), item.get("vendor"),
        item.get("os"), item.get("scanner_os"), item.get("effective_os"),
        analyst_os.get("os_name"), analyst_os.get("reason"), item.get("os_group"),
        item.get("os_display"), item.get("os_filter"),
        *(os_inference.get("evidence") or []), item.get("subnet"), item.get("scope_label"),
        item.get("device_type"), item.get("category"), item.get("protocol"),
        item.get("port"), item.get("service"), item.get("product"),
        item.get("version"), *services, *(item.get("categories") or []),
        *(item.get("match_basis") or []),
    ]
    return " ".join(str(value) for value in values if value is not None).casefold()


def _reach_endpoint(item: dict) -> tuple | None:
    """Retain the canonical scoped host identity as well as the service tuple."""
    host = str(item.get("host_key") or "").strip()
    address = str(item.get("ip") or "").strip()
    protocol = str(item.get("protocol") or "").lower()
    port = str(item.get("port") or "")
    if (
        not host or not address or item.get("evidence_kind") == "device_configuration"
        or protocol not in {"tcp", "udp"} or not re.fullmatch(r"[0-9]{1,5}", port)
        or not 1 <= int(port) <= 65535
    ):
        return None
    return str(item.get("scope_id") or "").strip(), host, address, protocol, int(port)


def _candidate_indexes(searchsploit: dict) -> dict:
    matched_hosts: set[str] = set()
    match_cves: dict[str, set[str]] = {}
    reach_by_endpoint: dict[tuple, dict] = {}
    matches_by_key: dict[str, dict] = {}
    for match in searchsploit.get("matches") or []:
        key = str(match.get("match_key") or finding_match_key(match))
        matches_by_key[key] = match
        host_key = str(match.get("host_key") or "")
        if host_key:
            matched_hosts.add(host_key)
        cves = {
            cve
            for candidate in (match.get("candidates") or [])
            for cve in _candidate_cves(candidate)
        }
        match_cves[key] = cves
        endpoint = _reach_endpoint(match)
        assessment = match.get("exposure") or {}
        if endpoint and assessment.get("classification"):
            # Keep per-source evidence in the existing matched-service detail.
            compact = {k: assessment.get(k) for k in ("classification", "label", "summary")}
            previous = reach_by_endpoint.setdefault(endpoint, compact)
            if previous["classification"] != compact["classification"]:
                reach_by_endpoint[endpoint] = {
                    "classification": "unknown", "label": "Exposure unknown",
                    "summary": "The retained assessments for this service disagree.",
                }
    return {
        "matched_hosts": matched_hosts,
        "match_cves": match_cves,
        "reach_by_endpoint": reach_by_endpoint,
        "matches_by_key": matches_by_key,
    }


def _candidate_matches_cve_filters(candidate: dict, selected: dict) -> bool:
    cves = _candidate_cves(candidate)
    years = {value.split("-")[1] for value in cves if value.count("-") >= 2}
    has_cve = bool(cves)
    return all((
        not selected["cve"] or selected["cve"] in cves,
        not selected["cve_year"] or selected["cve_year"] in years,
        not selected["cve_status"] or (
            has_cve if selected["cve_status"] == "with_cve" else not has_cve
        ),
    ))


def _finding_matches(item: dict, filters: HuntFilters, indexes: dict) -> bool:
    if filters.scope and _scope_id(item) != filters.scope:
        return False
    selected = filters.canonical()
    host_key = str(item.get("host_key") or "")
    states = item.get("evidence_states") or item.get("capability_states") or []
    match_key = finding_match_key(item)
    cve_filter_active = bool(
        selected["cve"] or selected["cve_year"] or selected["cve_status"]
    )
    if cve_filter_active:
        match = indexes["matches_by_key"].get(match_key)
        if not match or not any(
            _candidate_matches_cve_filters(candidate, selected)
            for candidate in (match.get("candidates") or [])
        ):
            return False
    term = selected["search"].strip().casefold()
    matches_search = (
        str(item.get("ip") or "").casefold() == term[1:] and len(term) > 1
        if term.startswith("=") else not term or term in _search_text(item)
    )
    return all((
        matches_search,
        not selected["os"] or str(item.get("os_filter") or "Unclassified") == selected["os"],
        not selected["subnet"] or str(item.get("subnet") or "Unmapped") == selected["subnet"],
        not selected["device_type"] or str(item.get("device_type") or "Unclassified") == selected["device_type"],
        not selected["dataset"] or str(item.get("category") or "") == selected["dataset"],
        not selected["protocol"] or str(item.get("protocol") or "") == selected["protocol"],
        not selected["capability"] or selected["capability"] in states,
        not selected["nonstandard"] or bool(item.get("nonstandard_port")),
        not selected["matched_only"] or host_key in indexes["matched_hosts"],
        not selected["exposure"] or selected["exposure"] == (
            indexes["reach_by_endpoint"].get(_reach_endpoint(item), {}).get("classification")
        ),
    ))


def _filtered_groups(model: dict, filters: HuntFilters) -> tuple[list[list[dict]], dict]:
    searchsploit = model.get("searchsploit") or {}
    indexes = _candidate_indexes(searchsploit)
    groups: OrderedDict[tuple, list[dict]] = OrderedDict()
    for item in model.get("findings") or []:
        if not _finding_matches(item, filters, indexes):
            continue
        groups.setdefault(_host_identity(item), []).append(item)
    for group in groups.values():
        if len(group) > HUNT_MAX_FINDINGS_PER_HOST:
            raise HuntProjectionLimitExceeded(
                "One Hunt host contains too many findings for a safe interactive page; narrow the filters"
            )
    return list(groups.values()), indexes


def hunt_overview(model: dict, *, expected_revision: str | None = None) -> dict:
    revision = _revision(model, expected_revision)
    result = {
        key: deepcopy(value)
        for key, value in model.items()
        if key not in {"hosts", "findings", "searchsploit"}
    }
    searchsploit = deepcopy(model.get("searchsploit") or {})
    searchsploit.pop("matches", None)
    result.update({
        "hosts": [],
        "findings": [],
        "searchsploit": searchsploit,
        "hunt_revision": revision,
        "projection_contract_version": HUNT_PROJECTION_CONTRACT_VERSION,
        "network_scopes": _scope_options(model.get("findings") or []),
        "status": "hunting_overview_complete",
    })
    _enforce_response_bytes(result, "Hunt overview")
    return result


def page_hunt_inventory(
    model: dict,
    *,
    limit: int,
    offset: int = 0,
    filters: HuntFilters | None = None,
    expected_revision: str | None = None,
) -> dict:
    revision = _revision(model, expected_revision)
    active_filters = filters or HuntFilters()
    groups, indexes = _filtered_groups(model, active_filters)
    visible_groups = groups[offset:offset + limit]
    visible_findings = [item for group in visible_groups for item in group]
    visible_identities = {_host_identity(item) for item in visible_findings}
    visible_host_keys = {
        str(item.get("host_key") or "") for item in visible_findings
        if str(item.get("host_key") or "")
    }
    visible_hosts = [
        host for host in (model.get("hosts") or [])
        if (not active_filters.scope or _scope_id(host) == active_filters.scope)
        and (_host_identity(host) in visible_identities
             or str(host.get("host_key") or "") in visible_host_keys)
    ]
    visible_match_keys = {finding_match_key(item) for item in visible_findings}
    visible_matches = [
        match for key, match in indexes["matches_by_key"].items()
        if key in visible_match_keys
    ]
    result = {
        "hosts": deepcopy(visible_hosts),
        "findings": [
            {**deepcopy(item), "reach_assessment": deepcopy(
                indexes["reach_by_endpoint"].get(_reach_endpoint(item))
            )}
            for item in visible_findings
        ],
        "searchsploit": {
            "matches": deepcopy(visible_matches),
            "visible_candidate_count": sum(
                int(item.get("candidate_count") or 0) for item in visible_matches
            ),
        },
        "hunt_revision": revision,
        "projection_contract_version": HUNT_PROJECTION_CONTRACT_VERSION,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total_host_groups": len(groups),
            "total_findings": sum(len(group) for group in groups),
            "has_more": offset + len(visible_groups) < len(groups),
            "revision": revision,
        },
        "filter": active_filters.canonical(),
        "status": "hunting_page_complete",
    }
    _enforce_response_bytes(result, "Hunt page")
    return result


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def hunt_findings_csv(
    model: dict,
    *,
    filters: HuntFilters | None = None,
    expected_revision: str | None = None,
) -> tuple[bytes, int]:
    _revision(model, expected_revision)
    groups, _indexes = _filtered_groups(model, filters or HuntFilters())
    findings = [item for group in groups for item in group]
    if len(findings) > HUNT_EXPORT_MAX_ROWS:
        raise HuntProjectionLimitExceeded(
            "This Hunt export exceeds 20,000 findings; narrow the filters and retry"
        )
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow([
        "IP", "Hostname", "Subnet", "Device type", "Dataset", "Protocol",
        "Port", "Service", "Product", "Version", "Evidence states",
        "Match basis", "Last observed", "Network Scope", "Scope ID", "Hostname review",
    ])
    for item in findings:
        writer.writerow([_csv_safe(value) for value in (
            item.get("ip"), item.get("hostname"), item.get("subnet"),
            item.get("device_type"), item.get("category"), item.get("protocol"),
            item.get("port"), item.get("service"), item.get("product"),
            item.get("version"), "; ".join(item.get("evidence_states") or []),
            "; ".join(item.get("match_basis") or []), item.get("last_observed"),
            item.get("scope_label") or (item.get("scope") or {}).get("label") or "Unresolved",
            item.get("scope_id") or (item.get("scope") or {}).get("scope_id"),
            (item.get("analyst_hostname") or {}).get("review_url"),
        )])
    body = output.getvalue().encode("utf-8-sig")
    if len(body) > HUNT_EXPORT_MAX_BYTES:
        raise HuntProjectionLimitExceeded(
            "This Hunt export exceeds 10 MiB; narrow the filters and retry"
        )
    return body, len(findings)


def compatible_hunt_json(
    model: dict,
    *,
    filters: HuntFilters | None = None,
    expected_revision: str | None = None,
    exported_at: str,
    source_url: str,
) -> bytes:
    _revision(model, expected_revision)
    if filters and filters.scope:
        raise HuntProjectionError("Full Hunt JSON covers all scopes. Use CSV for a single scope.")
    if len(model.get("findings") or []) > HUNT_EXPORT_MAX_ROWS:
        raise HuntProjectionLimitExceeded(
            "This Hunt export exceeds 20,000 findings; narrow the source view before exporting"
        )
    payload = {
        "exported_at": exported_at,
        "source_url": source_url,
        "filters": (filters or HuntFilters()).canonical(),
        "hunt": model,
        "searchsploit": model.get("searchsploit") or {},
    }
    body = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if len(body) > HUNT_EXPORT_MAX_BYTES:
        raise HuntProjectionLimitExceeded(
            "This complete Hunt JSON export exceeds 10 MiB; use the filtered findings CSV export"
        )
    return body


def _enforce_response_bytes(payload: dict, label: str) -> None:
    size = len(json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8"))
    if size > HUNT_PAGE_MAX_BYTES:
        raise HuntProjectionLimitExceeded(
            f"{label} exceeds the 5 MiB response limit; narrow the filters"
        )
