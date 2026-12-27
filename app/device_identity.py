"""Conservative single-report suggestions and scoped evidence comparisons. No device I/O."""
import re


_SOFTWARE = (
    ("Cisco", "IOS XE", r"^Cisco IOS XE\b"),
    ("Cisco", "IOS", r"^Cisco IOS(?! XE)\b"),
    ("Cisco", "NX-OS", r"^Cisco Nexus\b.*\bNX-OS\b"),
    ("Juniper", "Junos", r"^Junos:"),
    ("VyOS", "VyOS", r"^(?:Version:\s*VyOS\b|VyOS \d)"),
)
_FIELDS = re.compile(r"^(Manufacturer|Hardware vendor|Model|Hardware model):\s*"
                     r"([a-z0-9][a-z0-9 ._+/-]{0,62})$", re.I)
_ROLE_LINES = (
    ("VyOS", "router", r"^set protocols (?:static route|bgp|ospf) ", "Routing configuration"),
    ("VyOS", "firewall", r"^set firewall .*?\brule \d+ action ", "Firewall rules"),
    ("Cisco", "router", r"^ip routing$", "IP routing enabled"),
    ("Cisco", "switch", r"^switchport mode (?:access|trunk)$", "Switch port mode"),
)


def assess(sections, facts, *, observations=None):
    """Never classify from peer advertisements, saved labels or history."""
    if len(facts) != 1:
        return None
    family, systems, makes, models, hints = facts[0], set(), set(), set(), {}
    for title, body in sections.items():
        title = " ".join(title.lower().split()).removesuffix(" | no-more")
        if not title and re.search(
            r"(?im)^\s*(?:device id|local intf|local interface|chassis id|interface)\s*:", body
        ):
            continue
        if family == "pfSense" and title in ("", "cat /cf/conf/config.xml") and re.match(
            r"\s*(?:<\?xml[^>]*>\s*)?<pfsense(?:\s|>)", body, re.I
        ):
            systems.add("pfSense")
            # Only direct config children count. Never echo XML content.
            from defusedxml import ElementTree
            from defusedxml.common import DefusedXmlException
            try:
                root = ElementTree.fromstring(body)
            except (DefusedXmlException, ElementTree.ParseError, ValueError, LookupError):
                return None
            if any(rule.find("disabled") is None and rule.find("type") is not None
                   for rule in root.findall("./filter/rule")):
                hints["firewall"] = "Enabled filter rule"
            if any(route.find("disabled") is None and route.find("network") is not None
                   for route in root.findall("./staticroutes/route")):
                hints["router"] = "Static route configuration"
            continue
        if title not in ("", "show version", "show running-config", "show configuration commands"):
            continue
        # Existing VyOS pulls concatenate version and configuration. Accept only
        # a leading local version and a distinct configuration line. Mixed
        # neighbor dumps, history and stray version banners remain ambiguous.
        joined = not title and family == "VyOS" and re.match(
            r"\s*Version:[ \t]+VyOS[ \t]+\d", body, re.I
        ) and re.search(r"(?m)^set interfaces ethernet eth\d+ (?:vif \d+ )?address ", body)
        if not title and not joined:
            continue
        for raw in body.splitlines():
            line = raw.strip()
            if len(line) > 512:
                continue
            if title in ("", "show version"):
                for vendor, system, pattern in _SOFTWARE:
                    if family == vendor and re.match(pattern, line, re.I):
                        systems.add(system)
                field = _FIELDS.fullmatch(line)
                if field and field[2].lower() not in {"unknown", "none", "n/a", "unspecified"}:
                    key = "model" if "model" in field[1].lower() else "make"
                    if title == "show version":
                        (models if key == "model" else makes).add(field[2])
                    elif observations is not None:
                        observations.setdefault(key, set()).add(field[2])
                if observations is not None and family == "Cisco":
                    chassis = re.fullmatch(r"cisco ([A-Z0-9-]+) (?:\(.+?\) )?processor .+", line, re.I)
                    if chassis:
                        observations.setdefault("make", set()).add("Cisco")
                        observations.setdefault("model", set()).add(chassis[1])
            if joined or title in ("show running-config", "show configuration commands"):
                for vendor, role, pattern, label in _ROLE_LINES:
                    if family == vendor and re.match(pattern, line, re.I):
                        hints[role] = label
    if observations is not None:
        # Read-only inventory detail. Never feed these additional hints into
        # the existing classification token or collection approval.
        for field, values in (("platform", systems), ("make", makes), ("model", models)):
            observations.setdefault(field, set()).update(values)
        observations["roles"] = hints
    if len(systems) != 1 or len(makes) > 1 or len(models) > 1:
        return None
    return dict(family=family, platform=next(iter(systems)), make=next(iter(makes), None),
                model=next(iter(models), None), indicators=hints)


class EvidenceComparison:
    """Keep reports separate. An address match alone never establishes a chassis."""
    def __init__(self, address, sources=(), scope=None):
        self.address = address
        self.direct = []
        self.peers = []
        self.constraints = []
        self.incomplete = False
        # Inventory can group a device under a scanned interface. Its source
        # list only nominates reports. The verified local configuration must
        # independently establish the interface, scope and management address.
        self.linked_runs = {
            match[1] for ref in sources
            if ref.get("kind") == "device_configuration" and scope and ref.get("scope_id") == scope
            and (match := re.fullmatch(r"/api/device-configs/([a-f0-9]{32})/files/manifest\.json",
                                       ref.get("url") or ""))
        }
        self.management = []
        self.ambiguous = False

    def observe(self, run, authority, stored, assignment, families, fields, neighbors):
        identity = stored.get("device_identity") or {}
        upload = assignment is not None and fields.get("interface")
        reporter = identity.get("device_address")
        source = dict(run=run, digest=authority["artifact_sha256"],
                      time=stored.get("contact_completed_at") or authority["activated_at"],
                      assignment=assignment["assignment_id"] if assignment else None,
                      reporter=reporter, revision=authority["revision"])
        if fields.get("local_interfaces"):
            if fields["local_interfaces"] != ["default"]:
                self.ambiguous = True
            else:
                self.management.append(dict(**source, kind="Management report"))
        if upload or reporter == self.address:
            data = {}
            for key in ("make", "model", "platform"):
                values = sorted(fields.get(key, ()))
                if len(values) > 8:
                    self.incomplete = True
                data[key] = values[:8]
            decision = stored.get("mass_publication")
            self.direct.append(dict(
                **source, **data, kind="Assigned upload" if upload else "Collection",
                section="System configuration" if families == ["pfSense"] else "Version information",
                indicators=fields.get("roles", {}), families=families, declared=stored.get("vendor"),
                analyst_roles=decision["roles"] if decision else [], assessed_at=decision["at"] if decision else None,
            ))
        for peer in neighbors:
            if peer["address"] != self.address:
                continue
            if len(self.peers) >= 50:
                self.incomplete = True
                break
            self.peers.append(dict(**source, kind=peer["kind"], families=peer["platform"], roles=peer["roles"]))

    def result(self, review):
        row = next((r for r in review["rows"] if r["address"] == self.address), {})
        profiles = [dict(name=p["name"], version=p["version"], family=p["vendor"])
                    for p in row.get("profiles", [])]
        classified = (row.get("assessment") or {}).get("decision")
        for report in self.direct:
            if (classified and classified["address"] == self.address
                    and classified["scope_id"] == review["scope_id"]
                    and classified["source"]["run"] == report["run"]
                    and classified["source"]["digest"] == report["digest"]):
                report.update(analyst_roles=classified["roles"], assessed_at=classified["time"])
        self.direct.sort(key=lambda r: (r["time"] or "", r["run"]), reverse=True)
        # No borrowing missing fields or combining roles across dates or reports.
        conflicts = []
        for field in ("make", "model", "platform"):
            values = {v.casefold() for r in self.direct for v in r[field]}
            if len(values) > 1:
                conflicts.append(field)
        if len({tuple(sorted(r["indicators"])) for r in self.direct if r["indicators"]}) > 1:
            conflicts.append("configured roles")
        families = {v.casefold() for r in self.direct + self.peers for v in r["families"]}
        # Profile labels are alternatives to compare, never observations of this host.
        families.update(r["declared"].casefold() for r in self.direct if r["declared"])
        if len(families) > 1:
            conflicts.append("platform family")
        if any(r["analyst_roles"] and set(r["analyst_roles"]) != set(r["indicators"]) for r in self.direct):
            conflicts.append("analyst roles")
        return dict(address=self.address, scope=review["scope"], scope_id=review["scope_id"],
                    reports=self.direct, neighbors=self.peers, profiles=profiles,
                    conflicts=conflicts, incomplete=self.incomplete)
