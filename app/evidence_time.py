"""Chronological comparisons only. Keep source timestamps verbatim in evidence."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
import re

# Require an explicit zone. Preserve sub-microsecond digits when ordering captures.
_STAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:[.,]([0-9]+))?)?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])"
)


def time_key(value: object) -> str:
    """Return a UTC ordering key or an empty key for unplaced observations."""
    if not isinstance(value, str) or not (17 <= len(value) <= 64):
        return ""
    return _order_key(value)


@lru_cache(maxsize=4096)
def _order_key(value: str) -> str:
    match = _STAMP.fullmatch(value)
    if not match:
        return ""
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return ""
    return moment.isoformat(timespec="seconds")[:19] + (match[1] or "").rstrip("0")


def scan_time(group: dict) -> str:
    return time_key(group.get("completed_at") or group.get("created_at"))


def observation_bounds(values):
    """An unplaced encounter prevents a definite range for the whole set."""
    first = last = None
    for value in values:
        key = time_key(value)
        if not key:
            return None, None
        pair = key, value
        first = min(first, pair) if first else pair
        last = max(last, pair) if last else pair
    return (first[1], last[1]) if first else (None, None)
