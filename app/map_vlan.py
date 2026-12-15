"""Bounded, read-only VLAN facts for the ports of one retained Map device."""

from __future__ import annotations

import re

from app.device_vlan_observations import MAX_VLAN_SOURCE_LINES, _expand_vlan_spec
from app.switching import interface_key


def map_vlan_ports(text: str) -> dict:
    """Keep configuration, observed forwarding and negative evidence distinct.

    Use the active device's own command boundaries. Do not assign a VLAN from
    the address, an interface suffix, an uplink flag or a neighboring device.
    """
    if not re.search(r"vlan|dot1q|switchport|ethernet-switching|trunking", text, re.I):
        return {}
    if text.count("\n") > MAX_VLAN_SOURCE_LINES:
        return {}
    ports = {}
    remaining = 32768
    section = ""
    current = tree = table = None

    def port(name):
        key = interface_key(name)
        if not key or len(key) > 96 or (key not in ports and len(ports) >= 2048):
            raise OverflowError
        return ports.setdefault(key, {"name": name})

    def record(p, field, value):
        if field in p and p[field] != value:
            p["uncertain"] = True
        p[field] = value

    def numbers(p, field, spec, *, extend=False):
        nonlocal remaining
        if len(spec) > 512 or len(spec.split(",")) > 128:
            p["uncertain"] = True
            return
        values, valid = _expand_vlan_spec(spec)
        if not valid or not values or values[0] < 1 or values[-1] > 4094:
            p["uncertain"] = True
            return
        remaining -= len(values)
        if remaining < 0:
            raise OverflowError
        if extend:
            p.setdefault(field, set()).update(values)
        else:
            record(p, field, set(values))

    try:
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("====="):
                section = line.strip("= ").lower()
                current = tree = table = None
                continue
            if not line:
                continue
            if len(line) > 4096:
                return {}
            if section and not re.fullmatch(
                r"show (?:running-config|configuration \| display set|interfaces trunk|"
                r"interfaces switchport|spanning-tree(?: vlan [0-9, -]+)?)", section
            ):
                continue
            if match := re.fullmatch(r"interface\s+([A-Za-z][\w./:-]*)", line, re.I):
                current = match[1]
                tree = table = None
                if svi := re.fullmatch(r"vlan(\d{1,4})", current, re.I):
                    numbers(port(current), "routed", svi[1])
                continue
            if line in {"!", "exit", "end"}:
                current = tree = table = None
                continue
            if current:
                if line == "shutdown":
                    port(current)["down"] = True
                    continue
                if match := re.fullmatch(r"switchport mode (trunk|access|hybrid)", line, re.I):
                    record(port(current), "mode", match[1].lower())
                    continue
                if match := re.fullmatch(r"switchport (access|trunk native) vlan (\d{1,4})", line, re.I):
                    numbers(port(current), "access" if match[1].lower() == "access" else "native", match[2])
                    continue
                if match := re.fullmatch(r"switchport trunk allowed vlan (add )?(.+)", line, re.I):
                    p = port(current)
                    if match[1] and "allowed" not in p:
                        p["uncertain"] = True
                    numbers(p, "allowed", match[2], extend=bool(match[1]))
                    continue
                if match := re.fullmatch(r"encapsulation dot1q (\d{1,4})(?: native)?", line, re.I):
                    numbers(port(current), "routed", match[1])
                    continue
                if re.match(r"(?:no |default )?switchport\b", line, re.I):
                    if re.match(r"(?:no |default )switchport|switchport trunk allowed", line, re.I):
                        port(current)["uncertain"] = True
                    continue
                if not raw[0].isspace():
                    current = None
            if match := re.fullmatch(r"set interfaces (\S+)(?: unit 0)? family ethernet-switching (.+)", line, re.I):
                p = port(match[1])
                if mode := re.fullmatch(r"(?:interface-mode|port-mode) (trunk|access)", match[2], re.I):
                    record(p, "mode", mode[1].lower())
                elif members := re.fullmatch(r"vlan members (.+)", match[2], re.I):
                    numbers(p, "members", members[1], extend=True)
                continue
            if match := re.fullmatch(r"VLAN0*(\d{1,4})", line, re.I):
                tree = match[1]
                current = table = None
                continue
            if re.match(r"(?:MST|VLAN|Spanning tree for |Instance |Multiple Spanning)", line, re.I):
                tree = None
            if tree and (match := re.match(r"^(\S+) +(Root|Desg|Altn|Back|Mstr) +(FWD|BLK|LRN|LIS|DIS|BKN)\b", line, re.I)):
                numbers(port(match[1]), "forward" if match[3].upper() == "FWD" else "blocked", tree, extend=True)
                continue
            if re.match(r"Port\s+", line, re.I):
                tree = current = table = None
                if re.search(r"Vlans allowed on trunk$", line, re.I):
                    table = "allowed"
                elif re.search(r"Vlans in spanning tree forwarding state and not pruned$", line, re.I):
                    table = "unpruned"
                elif re.search(r"Status\s+Native vlan$", line, re.I):
                    table = "native"
                continue
            if table == "native" and (match := re.fullmatch(r"(\S+)\s+\S+\s+\S+\s+trunking\s+(\d{1,4})", line, re.I)):
                p = port(match[1])
                record(p, "mode", "trunk")
                numbers(p, "native", match[2])
            elif table == "native" and (match := re.match(r"(\S+)\s+\S+\s+\S+\s+not-trunking\b", line, re.I)):
                port(match[1])["uncertain"] = True
            elif table in {"allowed", "unpruned"} and (match := re.fullmatch(r"(\S+)\s+([\d,-]+|none)", line, re.I)):
                if match[2].lower() == "none":
                    record(port(match[1]), table, set())
                else:
                    numbers(port(match[1]), table, match[2])
    except OverflowError:
        return {}
    result = {}
    for key, p in ports.items():
        if "unpruned" in p:
            # The narrower operational table takes precedence over raw STP.
            # A forwarding STP port can still be pruned for this VLAN.
            active = p["unpruned"]
            excluded = (p.get("allowed", set()) | p.get("forward", set())) - active
            if excluded:
                p.setdefault("blocked", set()).update(excluded)
            p["forward"] = active - p.get("blocked", set())
        if "members" in p and p.get("mode") in ("access", "trunk"):
            record(p, "access" if p["mode"] == "access" else "allowed", p.pop("members"))
        if len(p.get("access", ())) > 1:
            p["uncertain"] = True
        result[key] = {k: sorted(v) if isinstance(v, set) else v for k, v in p.items()}
    return result
