"""The ops1 pin of the provisioning controller bundle names one release, consistently.

The URL's tag and the bundle's file name must carry the same version, and that version is the one
reviewed for ops1 (PINNED_VERSION). The digest is the one GitHub reports for that release asset.
"""

import re
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

OWNER_VARS = Path(__file__).resolve().parents[4] / "owner_vars" / "ops1.yml"
PINNED_VERSION = "0.2.0"
PINNED_DIGEST = "2808ced0456c8cc3d8bdb07f165d41a93806c4511fe6826c0f0e8fa14b7e9afb"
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
        if match is None:
            self.fail("bundle URL is not the release asset shape")
        self.assertEqual(match.group(1), match.group(2))

    def test_the_pin_is_the_reviewed_release_and_its_digest(self) -> None:
        match = URL.fullmatch(self.url)
        if match is None:
            self.fail("bundle URL is not the release asset shape")
        self.assertEqual(match.group(1), PINNED_VERSION)
        self.assertEqual(self.digest, PINNED_DIGEST)


if __name__ == "__main__":
    unittest.main()
