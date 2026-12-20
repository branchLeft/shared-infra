"""The ops1 pin of the provisioning controller bundle names one release, consistently.

The URL's tag and the bundle's file name must carry the same version, and that version is the one
reviewed for ops1 (v0.1.3). The digest is the one GitHub reports for that release asset.
"""

import re
import unittest
from pathlib import Path

import yaml

OWNER_VARS = Path(__file__).resolve().parents[4] / "owner_vars" / "ops1.yml"
PINNED_VERSION = "0.1.3"
PINNED_DIGEST = "15c90ee1dd59a5b50707ac9401de93786598ae633acfbe6122324ec3f0c83716"
URL = re.compile(
    r"https://github\.com/branchLeft/ghost-platform/releases/download/"
    r"provisioning-controller-v(\d+\.\d+\.\d+)/provisioning-controller-bundle-(\d+\.\d+\.\d+)\.tgz"
)


class BundlePinTests(unittest.TestCase):
    def setUp(self) -> None:
        values = yaml.safe_load(OWNER_VARS.read_text(encoding="utf-8"))
        self.digest = values["provisioning_controller_host_bundle_sha256"]
        self.url = values["provisioning_controller_host_bundle_url"]

    def test_the_url_tag_and_the_file_name_name_the_same_version(self) -> None:
        match = URL.fullmatch(self.url)
        self.assertIsNotNone(match, "bundle URL is not the release asset shape")
        assert match is not None
        self.assertEqual(match.group(1), match.group(2))

    def test_the_pin_is_the_reviewed_release_and_its_digest(self) -> None:
        match = URL.fullmatch(self.url)
        assert match is not None
        self.assertEqual(match.group(1), PINNED_VERSION)
        self.assertEqual(self.digest, PINNED_DIGEST)


if __name__ == "__main__":
    unittest.main()
