"""On-demand read-only comparison. This output is never a collection decision."""
from app.device_collection_profiles import DEVICE_TYPES_BY_VENDOR
from app.device_review import digest


def report_interfaces(path, root, report, scope_id):
    """Use the same current review projection as Map, restricted to this report."""
    from app.network_map import build_topology
    from app.map_interface_scopes import annotate_interfaces

    graph = build_topology()
    owners = {n["id"] for n in graph["nodes"]
              if (n.get("interface_report") or {}).get("run") == report["run"]}
    if not owners:
        return []
    graph["nodes"] = [n for n in graph["nodes"] if n["id"] in owners
                      or n.get("device_id") in owners or n["kind"] == "subnet"]
    annotate_interfaces(path, root, graph)
    ports = []
    for node in graph["nodes"]:
        if node["kind"] != "interface":
            continue
        for item in node.get("scope_attachments", []):
            if item["run"] != report["run"] or item["evidence_scope"] != scope_id:
                continue
            reviewed = item["selected"] or {}
            ports.append(dict(interface=node["interface"], address=item["address"],
                              context=item["context"], vlan=item["vlan"], state=item["state"],
                              scope=reviewed.get("label"), network=reviewed.get("name"),
                              scope_id=reviewed.get("scope_id"), revision=item["revision"],
                              fingerprint=item["fingerprint"]))
    return ports


def preview(data, report, profiles, ports):
    roles = set(report["indicators"])
    families = report["families"]
    family = families[0].lower() if len(families) == 1 else None
    holds = []
    if data["incomplete"]:
        holds.append("Some saved reports could not be verified. Check the Evidence Library.")
    if report["reporter"] != data["address"] or report["kind"] != "Collection":
        holds.append("An interface address alone cannot confirm the management address.")
    # An interface merely containing the management IP in a separate VRF is
    # not proof that the management session used that routing context.
    management = [p for p in ports if (p["address"] or "").partition("/")[0] == data["address"]]
    default = [p for p in management if p["context"] == "default"]
    for port in default or management:
        if port["state"] == "confirmed" and port["scope_id"] != data["scope_id"]:
            holds.append(f"Management scope conflict. Check {port['interface']} in {port['scope']} "
                         f"against the original collection in {data['scope']}.")
    if data["conflicts"]:
        holds.append("Sources disagree on " + ", ".join(data["conflicts"]) + ". Compare the original reports.")
    if len(report["platform"]) != 1 or not family:
        holds.append("Platform unknown or disputed. Check the software in this report.")
    if not roles:
        holds.append("Role unknown. Check the saved configuration for this device.")
    elif family and (not roles <= DEVICE_TYPES_BY_VENDOR.get(family, set())
                     or len(roles) > 1 and "switch" in roles):
        holds.append("This combination of roles is unsupported. Keep all observed roles.")
    rows = []
    for profile in profiles:
        reasons = []
        if family and family != profile["family"].lower():
            reasons.append("Different platform family")
        if roles and roles != set(profile["roles"]):
            reasons.append("Different roles")
        rows.append(dict(name=profile["name"], version=profile["version"], family=profile["family"],
                         roles=profile["roles"], differences=reasons, candidate=not holds and not reasons))
    count = sum(p["candidate"] for p in rows)
    hardware_unknown = not report["make"] or not report["model"]
    if holds:
        title = "Hold · Needs review"
    elif not rows:
        title = "No scoped profile"
    elif not count:
        title = "No family and role match"
    elif count > 1:
        title = f"{count} family and role matches · No preference"
    elif hardware_unknown:
        title = "Possible match · Hardware unknown"
    else:
        title = "Family and role match"
    # Current profiles specify a family only, never a particular operating system.
    return dict(title=title, holds=holds, candidates=count, hardware_unknown=hardware_unknown,
                software_check="Software and command compatibility unverified. Profiles specify a family only.",
                profiles=rows, interfaces=ports, selection=report["selection"],
                snapshot=digest([report["selection"], ports]))
