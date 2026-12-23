"""Conservative suggestions from a single retained local report. No device I/O."""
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


def assess(sections, facts):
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
                field = _FIELDS.fullmatch(line) if title == "show version" else None
                if field and field[2].lower() not in {"unknown", "none", "n/a", "unspecified"}:
                    (models if "model" in field[1].lower() else makes).add(field[2])
            if joined or title in ("show running-config", "show configuration commands"):
                for vendor, role, pattern, label in _ROLE_LINES:
                    if family == vendor and re.match(pattern, line, re.I):
                        hints[role] = label
    if len(systems) != 1 or len(makes) > 1 or len(models) > 1:
        return None
    return dict(family=family, platform=next(iter(systems)), make=next(iter(makes), None),
                model=next(iter(models), None), indicators=hints)
