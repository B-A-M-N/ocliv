"""Negative identity checks for the release-independent revocation harness."""
import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('revocation_boundary', HERE / 'r31-revocation-boundary.py')
HARNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class RevocationCompletionTest(unittest.TestCase):
    def test_requires_client_observed_abnormal_termination(self):
        start = 20_000_000_000
        release = 28_000_000_000
        observed = dict(status=200, initial_event_received_at="2026-12-03T20:11:58+00:00",
                        abnormal_termination=True, error="IncompleteRead", finished_marker=False,
                        completed_monotonic_ns=start + 5_000_000)
        self.assertTrue(HARNESS.revoked_stream_outcome_ok(observed, start, release))
        for changes in ({"abnormal_termination": False}, {"finished_marker": True},
                        {"error": "TimeoutError"}, {"initial_event_received_at": None},
                        {"completed_monotonic_ns": start - 1},
                        {"completed_monotonic_ns": start + 6_000_000_000},
                        {"completed_monotonic_ns": release}):
            with self.subTest(changes=changes):
                self.assertFalse(HARNESS.revoked_stream_outcome_ok(
                    dict(observed, **changes), start, release))


class ArtifactIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.bundle = self.root / 'bundle'
        self.bundle.mkdir()
        binary = self.bundle / 'ocliv-linux-amd64'
        binary.write_bytes(b'candidate publisher executable')
        sbom = self.bundle / 'sbom.cdx.json'
        sbom.write_text('{}\n')
        manifest = {
            'commit': 'a' * 40, 'release_sequence': 1234, 'dirty': False,
            'non_production': False, 'signing_key_id': 'test-key',
            'artifacts': {binary.name: {'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()}},
            'sbom': {'name': sbom.name, 'sha256': hashlib.sha256(sbom.read_bytes()).hexdigest()},
        }
        (self.bundle / 'release-manifest.json').write_text(json.dumps(manifest))
        (self.bundle / 'release-manifest.json.sig').write_text('00')
        self.trust = self.root / 'trust.json'
        self.trust.write_text(json.dumps({'keys': [{'status': 'active', 'ed25519': '11' * 32}]}))

    def validate(self, **kwargs):
        args = dict(bundle=self.bundle, expected_commit='a' * 40, arch='amd64',
                    expected_sequence=1234, trust_file=self.trust)
        args.update(kwargs)
        return HARNESS.validate_bundle(**args)

    def test_accepts_manifest_bound_bundle_when_signature_verifies(self):
        with patch.object(HARNESS.subprocess, 'run', return_value=type('P', (), {'returncode': 0})()):
            binary, manifest, identity = self.validate()
        self.assertEqual(binary.name, 'ocliv-linux-amd64')
        self.assertEqual(identity['candidate_commit'], 'a' * 40)
        self.assertEqual(identity['release_sequence'], 1234)

    def test_rejects_wrong_commit_even_when_other_artifacts_match(self):
        with self.assertRaisesRegex(RuntimeError, 'manifest identity'):
            self.validate(expected_commit='b' * 40)

    def test_rejects_wrong_release_sequence(self):
        with self.assertRaisesRegex(RuntimeError, 'manifest identity'):
            self.validate(expected_sequence=1235)

    def test_rejects_unbound_database_or_outside_staging_paths(self):
        stage = self.root / 'stage'
        data = stage / 'candidate/data'
        profile = stage / 'publisher/profile'
        data.mkdir(parents=True)
        profile.mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, 'exactly'):
            HARNESS.validate_staging_paths(stage, data, profile, data / 'other.db', stage / 'receipt.json')
        with self.assertRaisesRegex(RuntimeError, 'under staging root'):
            HARNESS.validate_staging_paths(stage, data, self.root, data / 'ocliv.db', stage / 'receipt.json')

    def test_rejects_production_data_path(self):
        stage = self.root / 'stage'
        stage.mkdir()
        with self.assertRaisesRegex(RuntimeError, 'production'):
            HARNESS.validate_staging_paths(stage, '/var/lib/ocliv', stage,
                '/var/lib/ocliv/ocliv.db', stage / 'receipt.json')

    def test_rejects_changed_executable_digest(self):
        (self.bundle / 'ocliv-linux-amd64').write_bytes(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'executable digest'):
            self.validate()

    def test_rejects_changed_sbom(self):
        (self.bundle / 'sbom.cdx.json').write_text('tampered')
        with self.assertRaisesRegex(RuntimeError, 'SBOM digest'):
            self.validate()

    def test_rejects_untrusted_signature(self):
        with patch.object(HARNESS.subprocess, 'run', return_value=type('P', (), {'returncode': 1})()):
            with self.assertRaisesRegex(RuntimeError, 'signature is not trusted'):
                self.validate()

    def test_rejects_missing_signature(self):
        (self.bundle / 'release-manifest.json.sig').unlink()
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            self.validate()


class RuntimeIdentityTest(unittest.TestCase):
    def test_rejects_inactive_or_unavailable_systemd_service(self):
        proc = type('P', (), {'returncode': 0, 'stdout':
            'LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nInvocationID=\n'})()
        with patch.object(HARNESS.subprocess, 'run', return_value=proc):
            with self.assertRaisesRegex(RuntimeError, 'not active'):
                HARNESS.relay_identity('systemd', '0' * 64, '--listen=x',
                    '/state', '127.0.0.1:28080', unit='ocliv-relay-qual-test.service')

    def test_process_mode_requires_exact_start_time_and_argv_hash(self):
        observed = {'pid': 2284574, 'start_time': '98765', 'exe_sha256': 'a' * 64,
                    'cmdline': ['/candidate/ocliv', 'relay', 'serve', '--domain=example.test',
                        '--relay-host=cand.example.test', '--mcp-host=cand.example.test',
                        '--listen=127.0.0.1:28080', '--data', '/state'],
                    'argv_sha256': 'b' * 64}
        with patch.object(HARNESS, 'read_process', return_value=observed), \
             patch.object(HARNESS, 'owns_listener', return_value=['12345']):
            result = HARNESS.relay_identity('process', 'a' * 64,
                '--listen=127.0.0.1:28080', '/state', '127.0.0.1:28080',
                pid=2284574, expected_start_time='98765', expected_argv_sha256='b' * 64,
                expected_domain='example.test', expected_relay_host='cand.example.test',
                expected_mcp_host='cand.example.test')
        self.assertEqual(result['identity_mode'], 'pinned-process')
        self.assertEqual(result['listener_socket_inodes'], ['12345'])

    def test_process_mode_rejects_reused_pid_or_changed_argv(self):
        observed = {'pid': 2284574, 'start_time': '98765', 'exe_sha256': 'a' * 64,
                    'cmdline': ['/candidate/ocliv', 'relay', 'serve', '--domain=example.test',
                        '--relay-host=cand.example.test', '--mcp-host=cand.example.test',
                        '--listen=127.0.0.1:28080', '--data', '/state'],
                    'argv_sha256': 'b' * 64}
        with patch.object(HARNESS, 'read_process', return_value=observed):
            with self.assertRaisesRegex(RuntimeError, 'start time or argv'):
                HARNESS.relay_identity('process', 'a' * 64,
                    '--listen=127.0.0.1:28080', '/state', '127.0.0.1:28080',
                    pid=2284574, expected_start_time='other', expected_argv_sha256='b' * 64,
                    expected_domain='example.test', expected_relay_host='cand.example.test',
                    expected_mcp_host='cand.example.test')


class FollowOnOutcomeTest(unittest.TestCase):
    def test_rotation_requires_old_denial_and_replacement_acceptance(self):
        self.assertTrue(HARNESS.rotation_outcome_ok('credential-1', 'credential-1', 401, 200))
        self.assertFalse(HARNESS.rotation_outcome_ok('credential-1', 'credential-1', 200, 200))
        self.assertFalse(HARNESS.rotation_outcome_ok('credential-1', 'credential-1', 401, 401))
        self.assertFalse(HARNESS.rotation_outcome_ok('different-id', 'credential-1', 401, 200))

    def test_concurrent_unaffected_stream_must_survive_and_complete(self):
        good = {'status': 200, 'finished_marker': True}
        self.assertTrue(HARNESS.concurrent_stream_outcome_ok(401, 200, True, True, good))
        self.assertFalse(HARNESS.concurrent_stream_outcome_ok(401, 200, False, True, good))
        self.assertFalse(HARNESS.concurrent_stream_outcome_ok(401, 200, True, False, good))
        self.assertFalse(HARNESS.concurrent_stream_outcome_ok(200, 200, True, True, good))
        self.assertFalse(HARNESS.concurrent_stream_outcome_ok(401, 200, True, True,
            {'status': 200, 'finished_marker': False}))

    def test_agent_credential_expiry_requires_denial_no_upstream_and_abnormal_abort(self):
        self.assertTrue(HARNESS.agent_expiry_outcome_ok(401, 0, True, False))
        self.assertFalse(HARNESS.agent_expiry_outcome_ok(200, 0, True, False))
        self.assertFalse(HARNESS.agent_expiry_outcome_ok(401, 1, True, False))
        self.assertFalse(HARNESS.agent_expiry_outcome_ok(401, 0, False, False))
        self.assertFalse(HARNESS.agent_expiry_outcome_ok(401, 0, True, True))

    def test_disablement_requires_confirmation_route_denial_and_abnormal_close(self):
        stream = {'status': 200, 'abnormal_termination': True, 'finished_marker': False}
        self.assertTrue(HARNESS.publication_disable_outcome_ok(True, 404, stream, True))
        self.assertFalse(HARNESS.publication_disable_outcome_ok(False, 404, stream, True))
        self.assertFalse(HARNESS.publication_disable_outcome_ok(True, 503, stream, True))
        self.assertFalse(HARNESS.publication_disable_outcome_ok(True, 404, stream, False))
        self.assertFalse(HARNESS.publication_disable_outcome_ok(
            True, 404, dict(stream, abnormal_termination=False), True))
        self.assertFalse(HARNESS.publication_disable_outcome_ok(
            True, 404, dict(stream, finished_marker=True), True))

    def test_agent_expiry_timestamp_must_be_timezone_bound(self):
        parsed = HARNESS.parse_expiry_timestamp('2026-12-03T12:00:00Z')
        self.assertEqual(parsed.utcoffset().total_seconds(), 0)
        with self.assertRaises(ValueError):
            HARNESS.parse_expiry_timestamp('2026-12-03T12:00:00')


if __name__ == '__main__':
    unittest.main()
