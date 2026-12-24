import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = "quorum/foundry.direct-lean-xmss.toml"
EXAMPLE = "quorum/examples/direct-lean-xmss"
FIXTURE_PATH = f"./{EXAMPLE}/fixtures"
FIXTURE_GRANT = f'    {{ access = "read", path = "{FIXTURE_PATH}" }},\n'.encode()


class DirectLeanXmssConfigTests(unittest.TestCase):
    def test_config_adds_only_the_fixture_grant(self):
        baseline = (ROOT / "quorum/foundry.toml").read_bytes()
        example = (ROOT / CONFIG).read_bytes()
        self.assertEqual(example.count(FIXTURE_GRANT), 1)
        self.assertEqual(example.replace(FIXTURE_GRANT, b"", 1), baseline)

    @unittest.skipUnless(shutil.which("forge"), "Foundry is required for config resolution")
    def test_forge_resolves_fixture_grant_on_both_forks(self):
        env = os.environ.copy()
        env.pop("FOUNDRY_FS_PERMISSIONS", None)
        env.update(FOUNDRY_CONFIG=CONFIG, FOUNDRY_TEST=EXAMPLE)
        for profile, fork in (("default", "prague"), ("osaka", "osaka")):
            with self.subTest(profile=profile):
                result = subprocess.run(
                    ["forge", "config", "--json"],
                    cwd=ROOT,
                    env={**env, "FOUNDRY_PROFILE": profile},
                    check=True,
                    capture_output=True,
                    text=True,
                )
                config = json.loads(result.stdout)
                self.assertEqual(config["evm_version"], fork)
                self.assertEqual(config["test"], EXAMPLE)
                self.assertIn({"access": "read", "path": FIXTURE_PATH}, config["fs_permissions"])
