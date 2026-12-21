"""An unrelated listening server must never authorize harness writes."""
import importlib.util
from pathlib import Path
import socket
import subprocess
import os
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from beta_acceptance import owns_listener

spec = importlib.util.spec_from_file_location('harness', Path(__file__).with_name('test-local.py'))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)

class InstanceChecks(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux', 'Linux process/socket proof')
    def test_gateway_listener_must_belong_to_child(self):
        with socket.socket() as unrelated:
            unrelated.bind(('127.0.0.1', 0))
            unrelated.listen()
            port = unrelated.getsockname()[1]
            owner = Mock(pid=os.getpid())
            owner.poll.return_value = None
            self.assertTrue(owns_listener(owner, port))
            child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'])
            try:
                self.assertFalse(owns_listener(child, port))
            finally:
                child.terminate()
                child.wait(timeout=5)

    def test_failed_child_cannot_borrow_unrelated_listener(self):
        with socket.socket() as unrelated:
            unrelated.bind(('127.0.0.1', 0))
            unrelated.listen()
            child = Mock()
            child.poll.return_value = 1
            with self.assertRaises(RuntimeError):
                harness.ready(child, unrelated.getsockname()[1])

    @patch.object(harness.time, 'sleep')
    def test_startup_retries_only_the_read_only_probe(self, sleep):
        child = Mock(pid=123)
        child.poll.return_value = None
        with tempfile.TemporaryDirectory() as expected:
            Path(expected, 'postmaster.pid').write_text('123\n')
            starting = subprocess.CalledProcessError(2, ['psql'])
            ready = subprocess.CompletedProcess([], 0, stdout=expected+'\n')
            with patch.object(harness.subprocess, 'run', side_effect=[starting, ready]) as run:
                harness.wait_for_postgres(child, ['psql'], Path(expected))
                self.assertEqual(run.call_count, 2)
                for probe in run.call_args_list:
                    self.assertEqual(probe.args[0], ['psql', '-At', '-c', 'SHOW data_directory'])
                    self.assertGreater(probe.kwargs['timeout'], 0)
            sleep.assert_called_once()

    @patch.object(harness.time, 'sleep')
    def test_startup_stops_when_postgres_exits(self, sleep):
        child = Mock()
        child.poll.side_effect = [None, 1]
        with patch.object(harness.subprocess, 'run', side_effect=subprocess.CalledProcessError(2, ['psql'])) as run:
            with self.assertRaisesRegex(RuntimeError, 'not running'):
                harness.wait_for_postgres(child, ['psql'], Path('unused'))
            run.assert_called_once()

    def test_startup_does_not_retry_sql_errors(self):
        child = Mock()
        child.poll.return_value = None
        with patch.object(harness.subprocess, 'run', side_effect=subprocess.CalledProcessError(3, ['psql'])) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                harness.wait_for_postgres(child, ['psql'], Path('unused'))
            run.assert_called_once()

    @patch.object(harness.time, 'monotonic', side_effect=[0, 0, 10])
    @patch.object(harness.time, 'sleep')
    def test_startup_bounds_connection_retries(self, sleep, monotonic):
        child = Mock()
        child.poll.return_value = None
        with patch.object(harness.subprocess, 'run', side_effect=subprocess.CalledProcessError(2, ['psql'])) as run:
            with self.assertRaisesRegex(RuntimeError, 'within 10 seconds'):
                harness.wait_for_postgres(child, ['psql'], Path('unused'))
            run.assert_called_once()

    def test_identity_check_rejects_other_data_directory(self):
        child = Mock(pid=123)
        child.poll.return_value = None
        with tempfile.TemporaryDirectory() as expected:
            response = subprocess.CompletedProcess([], 0, stdout='/unrelated/fixture\n')
            with patch.object(harness.subprocess, 'run', return_value=response) as run:
                with self.assertRaises(RuntimeError):
                    harness.wait_for_postgres(child, ['psql'], Path(expected))
                run.assert_called_once()
                self.assertEqual(run.call_args.args[0], ['psql', '-At', '-c', 'SHOW data_directory'])

    def test_identity_check_requires_child_postmaster_pid(self):
        child = Mock(pid=123)
        child.poll.return_value = None
        with tempfile.TemporaryDirectory() as expected:
            Path(expected, 'postmaster.pid').write_text('456\n')
            response = subprocess.CompletedProcess([], 0, stdout=expected+'\n')
            with patch.object(harness.subprocess, 'run', return_value=response):
                with self.assertRaises(RuntimeError):
                    harness.wait_for_postgres(child, ['psql'], Path(expected))

if __name__ == '__main__':
    unittest.main()
