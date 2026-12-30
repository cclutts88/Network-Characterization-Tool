from __future__ import annotations

import math
import re
from copy import deepcopy
from collections import defaultdict
from typing import Any

from app.evidence_time import time_key


NETWORK_INVENTORY_SORTS = {
    "ip", "port", "service", "mac", "hostname", "os", "last",
}


class StaleNetworkEvidenceError(ValueError):
    """The requested page belongs to an older exact-source network model."""


class NetworkEvidenceUnavailableError(ValueError):
    """Exact-source paging is unavailable until retained inputs are verifiable."""


def _natural_key(value: Any) -> tuple:
    text = str(value or "")
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part.casefold())
        for part in re.split(r"(\d+)", text)
        if part
    )


def _port_number(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 65536


def network_inventory_services(host: dict) -> list[dict]:
    unique: dict[tuple, dict] = {}
    for item in host.get("services") or []:
        key = (
            item.get("port"), item.get("protocol"), item.get("service"),
            item.get("product"), item.get("version"),
        )
        unique.setdefault(key, item)
    return sorted(
        unique.values(),
        key=lambda item: (
            _port_number(item.get("port")),
            _natural_key(item.get("service")),
            _natural_key(item.get("protocol")),
        ),
    )


def network_inventory_search_text(host: dict) -> str:
    analyst_hostname = host.get("analyst_hostname") or {}
    values = [
        host.get("ip"), host.get("hostname"), analyst_hostname.get("hostname"),
        *(host.get("hostname_aliases") or []), host.get("mac"), host.get("vendor"),
        host.get("os"), host.get("os_display"), host.get("effective_os"),
        host.get("os_group"), host.get("device_type"), host.get("subnet"), host.get("scope_label"),
        *(host.get("categories") or []),
    ]
    for item in network_inventory_services(host):
        values.extend([
            item.get("port"), item.get("protocol"), item.get("service"),
            item.get("product"), item.get("version"),
        ])
    return " ".join(str(value) for value in values if value not in (None, "")).casefold()


def _host_sort_key(host: dict, sort: str) -> tuple:
    ip_key = _natural_key(host.get("ip") or host.get("hostname"))
    services = network_inventory_services(host)
    if sort == "port":
        primary = (0, _port_number(services[0].get("port"))) if services else (1, 65536)
    elif sort == "service":
        names = sorted(
            (item.get("service") for item in services if item.get("service")),
            key=_natural_key,
        )
        primary = (0, _natural_key(names[0])) if names else (1, ())
    elif sort == "mac":
        primary = (0, _natural_key(host.get("mac"))) if host.get("mac") else (1, ())
    elif sort == "hostname":
        primary = (
            (0, _natural_key(host.get("hostname")))
            if host.get("hostname") else (1, ())
        )
    elif sort == "os":
        value = (
            host.get("os_display") or host.get("effective_os") or host.get("os")
            or host.get("os_group")
        )
        primary = (0, _natural_key(value)) if value else (1, ())
    else:
        primary = (0, ip_key)
    return primary, ip_key, _natural_key(host.get("host_key"))


def _filtered_hosts(
    model: dict, *, search: str = "", subnet: str = "", sort: str = "ip", scope: str = "",
) -> list[dict]:
    if sort not in NETWORK_INVENTORY_SORTS:
        raise ValueError(f"Unsupported network inventory sort: {sort}")
    term = search.strip().casefold()
    selected_subnet = subnet.strip()

    def matches_search(host: dict) -> bool:
        if term.startswith("="):
            return len(term) > 1 and term[1:] == str(host.get("ip") or "").casefold()
        return not term or term in network_inventory_search_text(host)

    hosts = [
        host for host in (model.get("hosts") or [])
        if (
            not selected_subnet
            or str(host.get("subnet") or "Unmapped") == selected_subnet
        ) and (not scope or str(host.get("scope_id") or "unresolved") == scope)
        and matches_search(host)
    ]
    if sort == "last":
        hosts.sort(key=lambda host: (
            _natural_key(host.get("ip") or host.get("hostname")),
            _natural_key(host.get("host_key")),
        ))
        hosts.sort(
            key=lambda host: time_key(host.get("last_observed")), reverse=True
        )
    else:
        hosts.sort(key=lambda host: _host_sort_key(host, sort))
    return hosts


def _verify_revision(model: dict, expected_revision: str | None) -> str:
    revision = str(model.get("source_revision") or "")
    if not revision:
        raise NetworkEvidenceUnavailableError(
            "Current Network source revision is unavailable because retained evidence could not be verified"
        )
    if expected_revision and expected_revision != revision:
        raise StaleNetworkEvidenceError(
            "Current Network evidence changed while these pages were open"
        )
    return revision


def page_network_inventory(
    model: dict,
    *,
    limit: int,
    offset: int = 0,
    search: str = "",
    subnet: str = "",
    sort: str = "ip",
    scope: str = "",
    expected_revision: str | None = None,
) -> dict:
    revision = _verify_revision(model, expected_revision)
    hosts = _filtered_hosts(model, search=search, subnet=subnet, sort=sort, scope=scope)
    visible = hosts[offset:offset + limit]
    visible_keys = {str(host.get("host_key") or "") for host in visible}
    findings = [
        item for item in (model.get("findings") or [])
        if str(item.get("host_key") or "") in visible_keys
    ]
    result = {
        key: value for key, value in model.items()
        if key not in {"hosts", "findings"}
    }
    result.update({
        "hosts": visible,
        "findings": findings,
        "unassigned_host_count": sum(
            1 for host in model.get("hosts") or []
            if not host.get("scope_id") or host["scope_id"] == "unresolved"
        ),
        "network_scopes": [
            {"scope_id": scope_id, "label": label}
            for scope_id, label in sorted({
                (host.get("scope_id") or "unresolved", host.get("scope_label") or "Unresolved")
                for host in model.get("hosts") or []
            }, key=lambda item: (item[1].casefold(), item[0]))
        ],
        "source_revision": revision,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": len(hosts),
            "has_more": offset + len(visible) < len(hosts),
            "revision": revision,
        },
        "filter": {"search": search, "subnet": subnet, "sort": sort, "scope": scope},
    })
    return deepcopy(result)


def filtered_network_inventory_ips(
    model: dict,
    *,
    search: str = "",
    subnet: str = "",
    scope: str = "",
    expected_revision: str | None = None,
) -> dict:
    revision = _verify_revision(model, expected_revision)
    ips = sorted(
        {
            str(host.get("ip")).strip()
            for host in _filtered_hosts(
                model, search=search, subnet=subnet, sort="ip", scope=scope,
            )
            if str(host.get("ip") or "").strip()
        },
        key=_natural_key,
    )
    return {"ips": ips, "count": len(ips), "source_revision": revision}


def filtered_network_inventory_endpoints(
    model: dict, *, search: str = "", subnet: str = "", scope: str = "",
    expected_revision: str | None = None,
) -> list[dict]:
    _verify_revision(model, expected_revision)
    return [
        {
            "ip": host.get("ip"), "hostname": host.get("hostname"),
            "scope_id": host.get("scope_id"), "scope_label": host.get("scope_label") or "Unresolved",
            "hostname_review": (host.get("analyst_hostname") or {}).get("review_url"),
        }
        for host in _filtered_hosts(model, search=search, subnet=subnet, scope=scope)
    ]


def network_inventory_outliers(
    model: dict,
    *,
    threshold: int,
    subnet: str = "",
    scope: str = "",
    expected_revision: str | None = None,
) -> dict:
    revision = _verify_revision(model, expected_revision)
    selected_subnet = subnet.strip()
    members_by_os: dict[str, list[dict]] = defaultdict(list)
    for host in _filtered_hosts(model, subnet=selected_subnet, scope=scope):
        if host.get("evidence_origin") == "configuration_only":
            continue
        name = str(
            host.get("os_display") or host.get("effective_os") or host.get("os")
            or host.get("os_group") or "Unclassified"
        )
        name = re.sub(r"\s+\(inferred\)$", "", name, flags=re.IGNORECASE).strip()
        members_by_os[name or "Unclassified"].append(host)

    groups = []
    outlier_total = 0
    eligible_groups = 0
    for name in sorted(members_by_os, key=_natural_key):
        members = members_by_os[name]
        if len(members) < 2:
            continue
        eligible_groups += 1
        maximum = max(1, math.floor(len(members) * (threshold / 100)))
        affected: dict[tuple[str, Any], list[dict]] = defaultdict(list)
        samples: dict[tuple[str, Any], dict] = {}
        for host in members:
            seen = set()
            for service in network_inventory_services(host):
                key = (str(service.get("protocol") or "?"), service.get("port", "?"))
                if key in seen:
                    continue
                seen.add(key)
                affected[key].append(host)
                samples.setdefault(key, service)
        unusual = []
        for key, hosts in affected.items():
            if len(hosts) > maximum:
                continue
            protocol, port = key
            sample = samples[key]
            unusual.append({
                "protocol": protocol,
                "port": port,
                "service": sample.get("service"),
                "product": sample.get("product"),
                "affected_count": len(hosts),
                "affected_hosts": sorted(
                    [str(host.get("ip") or host.get("hostname") or "Unknown host") for host in hosts],
                    key=_natural_key,
                ),
            })
        unusual.sort(key=lambda item: (
            _port_number(item.get("port")), _natural_key(item.get("protocol")),
        ))
        outlier_total += len(unusual)
        groups.append({
            "name": name,
            "member_count": len(members),
            "unusual": unusual,
        })
    return {
        "status": "network_outliers_complete",
        "source_revision": revision,
        "threshold": threshold,
        "subnet": selected_subnet,
        "outlier_total": outlier_total,
        "eligible_group_count": eligible_groups,
        "groups": groups,
    }
