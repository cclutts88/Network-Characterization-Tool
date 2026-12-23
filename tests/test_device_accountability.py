"""Synthetic captures and fake processes only."""
import io
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from app.accountability import (
    capture_allows_verification, device_capture_receipt, inspect_scan_accountability_capture, stop_accountability_capture,
)


class CaptureChecks(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "accountability.pcap"
        self.header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 64, 1)
        self.record = struct.pack("<IIII", 1, 0, 2, 2) + b"ab"
        self.file.write_bytes(self.header + self.record)

    def test_malformed_or_incomplete(self):
        for data in (b"X"*96, self.header, self.header+self.record[:-1],
                     self.header+self.record+b"x", self.header+self.record+self.record[:-1],
                     self.header+struct.pack("<IIII", 1, 0, 2, 1)+b"xx"):
            with self.subTest(size=len(data)):
                self.file.write_bytes(data)
                result = device_capture_receipt(self.root, "clean", "original_failure")
                self.assertEqual(result["status"], "failed")
                self.assertFalse(result["structure_valid"])
                self.assertEqual(result["original_failure_class"], "original_failure")
        self.file.unlink()
        self.assertFalse(device_capture_receipt(self.root, "clean", None)["structure_valid"])

    def test_valid_file_requires_clean_exit(self):
        self.assertEqual(inspect_scan_accountability_capture(self.file), (1, None))
        for shutdown in ("early_exit", "forced", "not_started", "abnormal", "unconfirmed", "interrupted"):
            self.assertEqual(device_capture_receipt(self.root, shutdown, None)["status"], "failed")
        self.assertEqual(device_capture_receipt(self.root, "clean", None)["status"], "validated")

    def test_reported_loss(self):
        for number in (0, 1, 53):
            (self.root / "capture-stderr.txt").write_text(f"{number} packets dropped by kernel\n")
            receipt = device_capture_receipt(self.root, "clean", None)
            self.assertEqual(receipt["kernel_drops"], number)
            self.assertEqual(receipt["status"], "failed" if number else "validated")

    @patch("app.accountability.time.sleep")
    def test_stop(self, sleep):
        timeout = subprocess.TimeoutExpired("capture", 5)
        for polls, waits, expected in (
            ([0], [], "early_exit"), ([None, 0], [], "early_exit"),
            ([None, None], [0], "clean"), ([None, None], [1], "abnormal"),
            ([None, None], [timeout, 0], "forced"),
            ([None, None], [timeout, timeout], "unconfirmed"),
            ([OSError()], [], "unconfirmed"),
        ):
            process = Mock()
            process.poll.side_effect = polls
            process.wait.side_effect = waits
            handle = io.BytesIO()
            self.assertEqual(stop_accountability_capture(process, handle), expected)
            self.assertTrue(handle.closed)
            if expected == "early_exit":
                process.terminate.assert_not_called()
        self.assertEqual(stop_accountability_capture(None, None), "not_started")

    def test_conflicting_drop_counters(self):
        (self.root / "capture-stderr.txt").write_text(
            "0 packets dropped by kernel\n2 packets dropped by kernel\n0 packets dropped by kernel\n"
        )
        self.assertEqual(device_capture_receipt(self.root, "clean", None)["status"], "failed")

    def test_receipt_tampering_and_legacy(self):
        good = device_capture_receipt(self.root, "clean", None)
        self.assertTrue(capture_allows_verification({}))
        self.assertTrue(capture_allows_verification({"accountability_capture": good}))
        for value in (None, {}, dict(good, shutdown="forced"), dict(good, kernel_drops=1),
                      dict(good, packet_count=True), dict(good, structure_valid=False),
                      dict(good, status="failed"), dict(good, original_failure_class="cancelled")):
            self.assertFalse(capture_allows_verification({"accountability_capture": value}))
