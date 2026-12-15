"""Shared allowlist for reusable Map display preferences, independent of layouts."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Mode = Literal["hierarchy", "web", "grid"]
Shape = Literal["direct", "orthogonal"]

# The browser uses these same relationship keys and fallbacks for previews and drawing.
RELATIONS = {
    "subnet_membership": ("Host to subnet", "direct"),
    "directly_connected": ("Configured subnet", "orthogonal"),
    "owns_interface": ("Device interface", "orthogonal"),
    "reviewed_scope_attachment": ("Reviewed interface attachment", "orthogonal"),
    "topology_neighbor": ("LLDP or CDP neighbor", "orthogonal"),
    "transit_segment": ("Shared transit segment", "orthogonal"),
    "next_hop": ("Reported next hop", "orthogonal"),
    "arp_neighbor": ("ARP neighbor", "direct"),
    "switchport_learning": ("Learned switchport MAC", "direct"),
    "trace_hop": ("Traceroute hop", "direct"),
    "trace_destination": ("Traceroute destination", "direct"),
    "observed_translation": ("Observed translation", "direct"),
    "manual_subnet": ("Manual device to subnet", "orthogonal"),
    "other": ("Other relationships", "orthogonal"),
}


class LineDisplay(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    paths: Literal["separate", "combine"] = "separate"
    width: Literal["normal", "thin", "bold"] = "normal"
    color: Literal["auto", "accent", "device", "interface"] = "auto"
    opacity: Literal["auto", "soft", "solid"] = "auto"
    labels: Literal["auto", "selected", "off"] = "auto"
    highlight: Literal["selected", "neighbors"] = "selected"
    dim: bool = False
    jumps: bool = False


class MapPreset(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=60)
    mode: Mode
    style: Literal["direct", "orthogonal", "hybrid", "curved"]
    rules: dict[str, Shape] = Field(default_factory=dict)
    grid: Literal[0, 20, 40] = 0
    magnet: bool = True
    minimap: Literal["off", "small", "medium", "large"] = "medium"
    transit: bool = False
    expansion: Literal["fit", "nudge"] = "fit"
    lines: LineDisplay = Field(default_factory=LineDisplay)

    @model_validator(mode="after")
    def validate_rules(self):
        if self.rules.keys() - RELATIONS.keys():
            raise ValueError("Unknown connection type")
        return self


class MapPreferences(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: int = Field(ge=0, le=2**53 - 1)
    startup: Mode = "hierarchy"
    presets: list[MapPreset] = Field(default_factory=list, max_length=64)
    preferred: dict[Mode, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_choices(self):
        if len({p.name.casefold() for p in self.presets}) != len(self.presets):
            raise ValueError("Choose a distinct name for each preset")
        modes = {p.name: p.mode for p in self.presets}
        if any(modes.get(name) != mode for mode, name in self.preferred.items()):
            raise ValueError("The default preset must match its layout")
        return self
