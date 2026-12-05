#!/usr/bin/env python3
"""Focused safety tests for failure during the staging listener handoff."""
import importlib.util
import pathlib
import tempfile
import unittest
from unittest.mock import MagicMock, patch

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('handoff', HERE / 'r31-candidate-handoff.py')
handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handoff)


class HandoffRecoveryTest(unittest.TestCase):
    def test_finds_service_url_without_capturing_private_enrollment(self):
        log = ('MCP route ready\nhttps://candidate.example.com/r/route123/mcp\n'
               'https://candidate.example.com/r/route123/mcp/e/secret\n')
        self.assertEqual(handoff.published_url(log), 'https://candidate.example.com/r/route123/mcp')

    def test_relay_start_failure_restores_old_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            old = root / 'old'
            (old / 'data').mkdir(parents=True)
            (old / 'data/visitor-hmac.key').write_text('fixture')
            candidate = root / 'candidate'
            new = root / 'new'
            relay_args = ['old', 'relay', 'serve', '--listen=127.0.0.1:28080', str(old / 'data')]
            pub_args = ['old', 'mcp', 'publish', 'fixture-publication']
            candidate_proc = MagicMock()
            candidate_proc.poll.return_value = 1
            restored_relay = MagicMock()
            restored_pub = MagicMock()
            restored_pub.poll.return_value = None
            connections = [MagicMock(), MagicMock()]

            def copy_profile(_src, dest, **_kwargs):
                dest.mkdir()
                (dest / 'leases').mkdir()
                (dest / 'leases/old-lease.json').write_text('{}')

            def launch(*_args):
                self.assertFalse((new / 'home/.config/ocliv/profiles/fixture/leases/old-lease.json').exists())
                return launch.results.pop(0)

            launch.results = [candidate_proc, restored_relay, restored_pub]

            with patch.multiple(handoff, create=True, BASE=root, OLD=old, NEW=new, BIN=candidate, NEW_SHA='f' * 64), \
                 patch.object(handoff, 'configure'), \
                 patch.object(handoff.os, 'geteuid', return_value=1000), \
                 patch.object(handoff.sys, 'argv', ['handoff']), \
                 patch.object(handoff, 'sha', return_value=handoff.NEW_SHA), \
                 patch.object(handoff, 'find_old', side_effect=[(101, relay_args, {}), (102, pub_args, {})]), \
                 patch.object(handoff.shutil, 'copytree', side_effect=copy_profile), \
                 patch.object(handoff, 'stop') as stop, \
                 patch.object(handoff.sqlite3, 'connect', side_effect=connections), \
                 patch.object(handoff.os, 'chmod'), \
                 patch.object(handoff, 'start', side_effect=launch) as start, \
                 patch.object(handoff, 'ready', side_effect=[RuntimeError('candidate failed'), None]), \
                 patch.object(handoff.time, 'sleep'):
                with self.assertRaisesRegex(RuntimeError, 'candidate failed'):
                    handoff.main()
            self.assertEqual([call.args[0] for call in stop.call_args_list], [102, 101])
            self.assertEqual(start.call_args_list[1].args[0], relay_args)
            self.assertEqual(start.call_args_list[2].args[0], pub_args)
            self.assertFalse(new.exists())


if __name__ == '__main__':
    unittest.main()
