"""Local receipt times come from the host even under a different local zone."""
from datetime import datetime, timezone
import time

from app import arkime_evidence, artifacts, device_configs, main


def test_local_receipt_times_follow_host_clock(monkeypatch):
    try:
        with monkeypatch.context() as patch:
            if hasattr(time, "tzset"):
                patch.setenv("TZ", "Pacific/Honolulu")
                time.tzset()
            for module in (main, artifacts, arkime_evidence, device_configs):
                before = int(time.time())
                stamp = datetime.fromisoformat(module.utc_now())
                assert stamp.tzinfo == timezone.utc
                assert before <= stamp.timestamp() <= time.time()
    finally:
        if hasattr(time, "tzset"):
            time.tzset()
