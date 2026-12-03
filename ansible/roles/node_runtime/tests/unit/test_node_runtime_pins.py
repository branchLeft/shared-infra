"""Unit tests for the node_runtime role's pins: the version and digests it holds.

broker_deploy and tenant_entry each carry a copy of the same Node pin, because no role imports
another (ANS-12). These tests hold the three copies equal, so a Node bump that reaches one role and
not the others fails here, and hold the role's own pin to a published-digest shape.
"""

import re
import unittest
from pathlib import Path

import yaml

ROLES = Path(__file__).resolve().parents[3]
ROLE = ROLES / "node_runtime"
DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
VERSION = re.compile(r"\Av[0-9]+[.][0-9]+[.][0-9]+\Z")
ARCHES = ("arm64", "x64")


class NotAMappingError(TypeError):
    """A parsed value that must be a mapping is not one."""


def load_mapping(path: Path) -> dict[str, object]:
    """Parse one YAML file that must be a mapping.

    Raises:
        NotAMappingError: the file holds something else.
    """
    parsed: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise NotAMappingError(path.name)
    return {str(key): value for key, value in parsed.items()}


def as_digests(value: object) -> dict[str, str]:
    """Narrow a parsed value to a mapping of build name to digest text.

    Raises:
        NotAMappingError: the value is something else.
    """
    if not isinstance(value, dict):
        raise NotAMappingError(type(value).__name__)
    return {str(key): str(item) for key, item in value.items()}


def own() -> dict[str, object]:
    """The constants of this role."""
    return load_mapping(ROLE / "vars" / "main.yml")


class OwnPin(unittest.TestCase):
    """The role's pin is a version and one published digest per build."""

    def test_version_is_a_release_name(self) -> None:
        self.assertRegex(str(own()["node_runtime_version"]), VERSION)

    def test_every_build_has_a_published_digest(self) -> None:
        digests = as_digests(own()["node_runtime_checksums"])
        self.assertEqual(sorted(digests), list(ARCHES))
        for arch, digest in digests.items():
            self.assertRegex(digest, DIGEST, arch)

    def test_every_machine_maps_to_a_pinned_build(self) -> None:
        digests = as_digests(own()["node_runtime_checksums"])
        machines = as_digests(own()["node_runtime_arch_by_machine"])
        self.assertTrue(machines)
        for machine, arch in machines.items():
            self.assertIn(arch, digests, machine)

    def test_download_is_https_on_the_default_port_of_nodejs_org(self) -> None:
        self.assertEqual(own()["node_runtime_base_url"], "https://nodejs.org/dist")


class CopiesAgree(unittest.TestCase):
    """The two roles that carry the same pin carry this one."""

    def test_broker_deploy_carries_the_same_version_and_digests(self) -> None:
        theirs = load_mapping(ROLES / "broker_deploy" / "defaults" / "main.yml")
        self.assertEqual(theirs["broker_deploy_node_version"], own()["node_runtime_version"])
        self.assertEqual(
            as_digests(theirs["broker_deploy_node_checksums"]),
            as_digests(own()["node_runtime_checksums"]),
        )

    def test_tenant_entry_carries_the_same_version_and_digests(self) -> None:
        theirs = load_mapping(ROLES / "tenant_entry" / "vars" / "main.yml")
        self.assertEqual(theirs["tenant_entry_node_version"], own()["node_runtime_version"])
        self.assertEqual(
            as_digests(theirs["tenant_entry_node_checksums"]),
            as_digests(own()["node_runtime_checksums"]),
        )


if __name__ == "__main__":
    unittest.main()
