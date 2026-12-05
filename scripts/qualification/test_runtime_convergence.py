import copy
import datetime
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from runtime_convergence import GATE, verify_convergence


class RuntimeConvergenceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.origin = "deployment.example.test"
        self.now = datetime.datetime(2030, 1, 1, 12, tzinfo=datetime.timezone.utc)
        self.identity = {"candidate_commit": "a" * 40, "binary_sha256": "1" * 64,
                         "manifest_sha256": "2" * 64, "release_sequence": 1017,
                         "signing_key_id": "fixture", "sbom_actual_sha256": "3" * 64}
        self.manifest = {"artifacts": {"ocliv-linux-arm64": {"sha256": "1" * 64},
                                       "ocliv-linux-amd64": {"sha256": "4" * 64}}}
        self.inventory = {"inventory_version": 1, "deployment_id": "run-evidence", "deployment_origin": self.origin,
                          "components": []}
        self.receipt = dict(self.identity, receipt_type=GATE, receipt_version=2, deployment_id="run-evidence",
                            deployment_origin=self.origin, version_disposition="converged", ok=True, components=[])
        for serial, component in enumerate(("relay", "publisher-sample-a", "publisher-sample-b", "backend-sample-a"), 1):
            role, _, name = component.partition("-")
            spec = {"component_id": component, "role": role, "unit": component + ".service",
                    "host": "test-relay" if role == "relay" else "test-clients",
                    "architecture": "arm64" if role == "relay" else "amd64",
                    "manager": "system" if role == "relay" else "user"}
            if role != "relay":
                spec.update(publication_id="route-" + name, public_url=f"https://{self.origin}/r/route-{name}/mcp",
                            service_name=name, profile="default", service_id="uid-" + name, desired_generation=2)
            self.inventory["components"].append(spec)
            row = dict(spec, build_commit=self.identity["candidate_commit"], manifest_sha256=self.identity["manifest_sha256"],
                       release_sequence=1017, exe_sha256="1" * 64 if role == "relay" else "4" * 64,
                       systemd_invocation_id=format(serial, "032x"), ready=True, observed_at=self.now.isoformat(),
                       pid=111 + serial, process_start_ticks=411 + serial)
            if role != "relay":
                row["applied_generation"] = 2
                raw = {"schema_version": 2, "service_id": spec["service_id"], "service_name": name,
                       "profile": spec["profile"], "role": role, "publication_id": spec["publication_id"],
                       "config_generation": 2, "pid": row["pid"], "process_start_id": str(row["process_start_ticks"]),
                       "invocation_id": row["systemd_invocation_id"], "config_digest": "5" * 64,
                       "runtime_instance": "live-proof-id", "observed_at": self.now.isoformat()}
                if role == "backend":
                    row["child"] = {"pid": 555, "process_start_ticks": 622, "exec_path": "/opt/test-backend",
                                    "exe_sha256": "6" * 64}
                    raw.update(child_pid=555, child_start_id="622", exec_path="/opt/test-backend")
                else:
                    raw.update(session_id="session", session_generation=2, loaded_key_id="key-test",
                               authenticated_session_key_id="key-test", attachment_confirmed_at=self.now.isoformat())
                self.save_proof(row, raw)
            self.receipt["components"].append(row)

    def save_proof(self, row, document):
        raw = json.dumps(document, sort_keys=True).encode()
        (self.directory / (row["component_id"] + ".json")).write_bytes(raw)
        row["generation_proof_sha256"] = hashlib.sha256(raw).hexdigest()

    def verify(self, receipt=None):
        raw = json.dumps(self.inventory, sort_keys=True).encode()
        doc = copy.deepcopy(self.receipt if receipt is None else receipt)
        doc.setdefault("inventory_sha256", hashlib.sha256(raw).hexdigest())
        return verify_convergence(doc, self.identity, self.origin, self.manifest, raw, self.directory, now=self.now)

    def test_complete_inventory_and_original_proofs(self):
        self.assertEqual(self.verify(), [])

    def test_missing_or_duplicated_components(self):
        for mutate in (lambda rows: rows.pop(2), lambda rows: rows.append(rows[2])):
            with self.subTest(mutate=mutate):
                receipt = copy.deepcopy(self.receipt)
                mutate(receipt["components"])
                self.assertIn("missing, unexpected or duplicated", self.verify(receipt)[0])

    def test_stale_wrong_release_wrong_instance(self):
        for key, value in (("observed_at", (self.now - datetime.timedelta(hours=2)).isoformat()),
                           ("build_commit", "bad"), ("manifest_sha256", "c" * 64), ("release_sequence", True)):
            with self.subTest(field=key):
                receipt = copy.deepcopy(self.receipt)
                receipt["components"][1][key] = value
                self.assertTrue(self.verify(receipt))
        self.assertTrue(self.verify(dict(self.receipt, deployment_id="another-run")))
        self.assertTrue(self.verify(dict(self.receipt, version_disposition="mixed_versions")))

    def test_digest_only_and_rehashed_wrong_process_refused(self):
        path = self.directory / "backend-sample-a.json"
        raw = json.loads(path.read_bytes())
        path.unlink()
        self.assertTrue(self.verify())
        raw["child_start_id"] = "621"
        self.save_proof(self.receipt["components"][3], raw)
        self.assertIn("backend child", self.verify()[0])

    def test_publisher_proof_and_backend_configuration_must_agree(self):
        row = self.receipt["components"][1]
        proof = json.loads((self.directory / "publisher-sample-a.json").read_bytes())
        proof["config_digest"] = "7" * 64
        self.save_proof(row, proof)
        self.assertIn("different service configurations", self.verify()[0])

    def test_independent_inventory_checks_generation_and_publication(self):
        row = self.receipt["components"][2]
        row["applied_generation"] = 1
        self.assertIn("applied generation", self.verify()[0])
        row["applied_generation"] = 2
        row["publication_id"] = "substitute"
        self.assertIn("publication", self.verify()[0])

    def test_symlink_is_not_an_original_proof(self):
        path = self.directory / "backend-sample-a.json"
        copy_path = self.directory / "copy"
        path.rename(copy_path)
        path.symlink_to(copy_path)
        self.assertTrue(self.verify())

    def test_distinct_inventory_is_required(self):
        self.inventory["components"].pop(2)
        self.assertIn("inventory lacks", self.verify()[0])


if __name__ == "__main__":
    unittest.main()
