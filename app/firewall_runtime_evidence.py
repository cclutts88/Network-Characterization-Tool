"""Read the format of passive firewall evidence without assigning provenance."""

from datetime import datetime
import re


STRUCTURED_TRANSLATION_CONTRACT = "nct-firewall-translation-v1"
PFSENSE_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
PFSENSE_STATE_ROW = re.compile(
    r"(?P<interface>[a-zA-Z0-9_.:-]+)[ \t]+tcp[ \t]+"
    r"(?P<translated>\S+)[ \t]+\((?P<original>[^()\s]+)\)[ \t]+(?P<direction>->|<-)[ \t]+"
    r"(?P<destination>\S+)[ \t]+(?P<state>[A-Z_]+:[A-Z_]+)[ \t]*"
)


def pfsense_state_parts(content: str) -> tuple[str, datetime, list[str]] | None:
    if "\ufffd" in content or "\0" in content or STRUCTURED_TRANSLATION_CONTRACT in content:
        return None
    lines = content.splitlines()
    if len(lines) < 3 or "T" not in lines[1]:
        return None
    hostname = lines[0].strip().rstrip(".")
    if not PFSENSE_HOST.fullmatch(hostname):
        return None
    try:
        observed_at = datetime.fromisoformat(lines[1].strip())
    except ValueError:
        return None
    if observed_at.utcoffset() is None:
        return None
    return hostname.casefold(), observed_at, lines[2:]


def detect_native_firewall_vendor(content: str) -> str | None:
    parts = pfsense_state_parts(content)
    if parts and any(PFSENSE_STATE_ROW.fullmatch(line.lstrip()) for line in parts[2]):
        return "pfsense"
    return None
