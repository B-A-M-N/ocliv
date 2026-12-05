import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from release_sbom import MODULE, bind_bom, source_url


class DetachedReleaseSBOMTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cyclonedx-gomod") and shutil.which("go"), "requires release tools")
    def test_generator_binds_version_and_source_from_detached_worktree(self):
        repo = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory(prefix="ocliv-sbom-test-") as tmp:
            clone, worktree = Path(tmp) / "repo", Path(tmp) / "detached"
            git = ["git", "-c", "core.hooksPath=/dev/null"]
            subprocess.run([*git, "clone", "--quiet", "--shared", "--no-checkout", repo, clone], check=True)
            commit = subprocess.check_output([*git, "-C", clone, "rev-parse", "HEAD"], text=True).strip()
            subprocess.run([*git, "-C", clone, "worktree", "add", "--quiet", "--detach", worktree, commit], check=True)
            with open(worktree / ".git", encoding="utf-8") as git_file:
                self.assertTrue(git_file.readline().startswith("gitdir: "))
            env = dict(os.environ, GOFLAGS="-buildvcs=false")
            raw = subprocess.check_output(["cyclonedx-gomod", "mod", "-json", "-output-version", "1.6",
                                           "-notimestamp", "-noserial", "."], cwd=worktree, env=env)
            bom = json.loads(raw)
            root = bom["metadata"]["component"]
            root.pop("version", None)  # Reproduce the raw detached output even if the tool improves.
            modules = bind_bom(bom, "v0.1.2", commit)
            self.assertEqual(root["name"], MODULE)
            self.assertEqual(root["version"], "v0.1.2")
            self.assertEqual({"type": "vcs", "url": source_url(commit)}, root["externalReferences"][-1])
            wanted = subprocess.check_output(["go", "list", "-m", "github.com/hashicorp/yamux"],
                                             cwd=worktree, env=env, text=True).split()
            self.assertIn(tuple(wanted), modules)


if __name__ == "__main__":
    unittest.main()
