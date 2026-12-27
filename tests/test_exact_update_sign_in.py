"""Exercise the disposable Recovery client without a guest or credentials."""

import unittest
from unittest.mock import Mock, patch

import run_exact_update_preview as preview


class RuntimeComparisonTests(unittest.TestCase):
    def test_bind_order_is_not_a_storage_change(self):
        binds = ["/source:/tls:ro", "/data:/data:rw"]
        config = {"Binds": binds.copy(), "NetworkMode": "none"}
        self.assertEqual(preview.comparable_host_config(config),
                         preview.comparable_host_config(dict(config, Binds=binds[::-1])))
        self.assertEqual(config["Binds"], binds)

    def test_storage_and_other_runtime_changes_are_still_rejected(self):
        binds = ["/source:/tls:ro", "/data:/data:rw"]
        config = {"Binds": binds, "NetworkMode": "none"}
        expected = preview.comparable_host_config(config)
        for replacement in (binds[:1], binds + binds, ["/source:/tls:rw", binds[1]],
                            ["/other:/tls:ro", binds[1]], ["/source:/other:ro", binds[1]]):
            with self.subTest(binds=replacement):
                self.assertNotEqual(expected, preview.comparable_host_config(dict(config, Binds=replacement)))
        self.assertNotEqual(expected, preview.comparable_host_config(dict(config, NetworkMode="bridge")))


class SignInReadinessTests(unittest.TestCase):
    @patch.object(preview.time, 'sleep')
    def test_waits_for_saved_phase_and_writer_release(self, sleep):
        for phase in ('awaiting_sign_in', 'awaiting_restore_sign_in'):
            with self.subTest(phase=phase):
                sleep.reset_mock()
                host = Mock()
                pending = {'id': 'one', 'phase': phase}
                host.read.side_effect = [{'id': 'one', 'phase': 'validated'}, pending, pending]
                host.sign_in_ready.side_effect = [False, True]
                result = preview.wait_for_sign_in(host, 'one', phase, attempts=3)
                self.assertEqual(result, pending)
                self.assertEqual(sleep.call_count, 2)
                self.assertEqual(host.sign_in_ready.call_count, 2)
                host.sign_in_ready.assert_called_with(pending)

    @patch.object(preview.time, 'sleep')
    def test_busy_timeout_does_not_authorize_verification(self, sleep):
        host = Mock()
        host.read.return_value = {'id': 'one', 'phase': 'awaiting_sign_in'}
        host.sign_in_ready.return_value = False
        with self.assertRaisesRegex(AssertionError, 'did not accept'):
            preview.wait_for_sign_in(host, 'one', 'awaiting_sign_in', attempts=2)
        self.assertEqual(sleep.call_count, 2)

    def test_different_operation_is_rejected_even_in_expected_phase(self):
        host = Mock()
        host.read.return_value = {'id': 'other', 'phase': 'awaiting_sign_in'}
        with self.assertRaisesRegex(AssertionError, 'operation changed'):
            preview.wait_for_sign_in(host, 'one', 'awaiting_sign_in', attempts=1)
        host.sign_in_ready.assert_not_called()

    def test_sealed_legacy_helper_without_readiness_method(self):
        host = Mock(spec=['read'])
        host.read.return_value = {'id': 'one', 'phase': 'awaiting_restore_sign_in'}
        self.assertEqual(preview.wait_for_sign_in(host, 'one', 'awaiting_restore_sign_in'),
                         host.read.return_value)
