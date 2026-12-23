"""Classic PCAP integrity checks shared by scans and device evidence."""
from __future__ import annotations

import os
from pathlib import Path
import re
import struct
import subprocess
import threading
import time
from typing import Callable


def inspect_scan_accountability_capture(
    path: Path,
    *,
    cancel_event: threading.Event | None = None,
    max_seconds: float | None = None,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> tuple[int, str | None]:
    """Return the number of complete classic-PCAP packet records, or an error."""
    if not path.is_file():
        return 0, "The accountability capture file was not created."
    byte_orders = {
        b"\xd4\xc3\xb2\xa1": "<",
        b"\xa1\xb2\xc3\xd4": ">",
        b"\x4d\x3c\xb2\xa1": "<",
        b"\xa1\xb2\x3c\x4d": ">",
    }
    try:
        validation_deadline = (
            monotonic_fn() + max_seconds if max_seconds is not None else None
        )
        file_size = path.stat().st_size
        with path.open("rb") as handle:
            header = handle.read(24)
            if len(header) < 24:
                return 0, "The accountability capture is missing its complete PCAP header."
            byte_order = byte_orders.get(header[:4])
            if byte_order is None:
                return 0, "The accountability capture is not a supported classic PCAP file."
            major, minor, _zone, _accuracy, snaplen, _linktype = struct.unpack(
                f"{byte_order}HHiIII", header[4:]
            )
            if (major, minor) != (2, 4) or snaplen == 0:
                return 0, "The accountability capture has an invalid PCAP version or snapshot length."
            packet_count = 0
            while True:
                if packet_count % 1024 == 0:
                    if cancel_event is not None and cancel_event.is_set():
                        return packet_count, "Accountability capture validation was cancelled."
                    if (
                        validation_deadline is not None
                        and monotonic_fn() > validation_deadline
                    ):
                        return packet_count, "Accountability capture validation exceeded its time limit."
                record_header = handle.read(16)
                if not record_header:
                    break
                if len(record_header) != 16:
                    return packet_count, "The accountability capture has a truncated packet header."
                _seconds, _fraction, captured_length, _wire_length = struct.unpack(
                    f"{byte_order}IIII", record_header
                )
                if captured_length < 1:
                    return packet_count, "The accountability capture contains an empty packet record."
                remaining = file_size - handle.tell()
                if captured_length > remaining:
                    return packet_count, "The accountability capture has a truncated packet payload."
                if captured_length > snaplen or captured_length > _wire_length:
                    return packet_count, "The accountability capture has an invalid packet length."
                handle.seek(captured_length, os.SEEK_CUR)
                packet_count += 1
    except OSError as exc:
        return 0, f"The accountability capture could not be read: {exc}"
    if packet_count == 0:
        return 0, "The accountability capture contains no packet records."
    return packet_count, None


def stop_accountability_capture(process, stderr_handle) -> str:
    """A clean exit counts only after an intentional stop and a bounded wait."""
    try:
        if process is None:
            return "not_started"
        if process.poll() is not None:
            return "early_exit"
        # Allow libpcap to drain its kernel buffer for short contacts.
        time.sleep(1.0)
        if process.poll() is not None:
            return "early_exit"
        process.terminate()
        try:
            code = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            return "forced"
        return "clean" if code == 0 else "abnormal"
    except (OSError, subprocess.SubprocessError):
        return "unconfirmed"
    finally:
        if stderr_handle is not None and not stderr_handle.closed:
            stderr_handle.close()


def device_capture_receipt(directory: Path, shutdown: str, original_failure: str | None) -> dict:
    """Structural validity is not a claim of end-to-end traffic coverage."""
    count, problem = inspect_scan_accountability_capture(
        directory / "accountability.pcap", max_seconds=30
    )
    dropped = None
    try:
        with (directory / "capture-stderr.txt").open("rb") as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - 4096))
            counts = re.findall(rb"(?m)^\s*(\d{1,20}) packets? dropped by kernel\b", stream.read())
            dropped = max(map(int, counts), default=None)
    except OSError:
        pass
    valid = shutdown == "clean" and count > 0 and problem is None and not dropped
    return {
        "status": "validated" if valid else "failed",
        "shutdown": shutdown,
        "packet_count": count,
        "kernel_drops": dropped,
        "structure_valid": count > 0 and problem is None,
        "original_failure_class": original_failure,
    }

def capture_allows_verification(manifest: dict) -> bool:
    """Preserve older contracts. Any explicit receipt must be internally valid."""
    if "accountability_capture" not in manifest:
        return True
    result = manifest["accountability_capture"]
    return (
        isinstance(result, dict)
        and set(result) == {"shutdown", "structure_valid", "packet_count", "kernel_drops",
                            "original_failure_class", "status"}
        and result["status"] == "validated" and result["shutdown"] == "clean"
        and result["structure_valid"] is True
        and type(result["packet_count"]) is int and result["packet_count"] > 0
        and (result["kernel_drops"] is None or
             (type(result["kernel_drops"]) is int and result["kernel_drops"] == 0))
        and result["original_failure_class"] is None
    )
