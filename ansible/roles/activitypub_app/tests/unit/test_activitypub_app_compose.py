"""Checks on the ActivityPub stack's compose file (files/compose.yml).

The file is read, never run: these tests hold its shape. Image digests, the
private bind and the start order are what the rest of the design relies on.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

COMPOSE: Path = Path(__file__).resolve().parents[2] / "files" / "compose.yml"

SERVICE_IMAGE: str = "ghcr.io/branchleft/activitypub:92a8d3af6fc7abeb071cc87a61d9eb529daa0f79@sha256:3065c4abefab786748eaefb0f69b4fbf05be33a218b55fd395157a185a32a1d1"
MIGRATE_IMAGE: str = "ghcr.io/branchleft/activitypub-migrate:92a8d3af6fc7abeb071cc87a61d9eb529daa0f79@sha256:d2a5f9301897fc49464daeddd8a5eec64dd12c6a04d030570716362d1d58d25a"

DIGEST_PINNED: re.Pattern[str] = re.compile(r"^ghcr\.io/branchleft/[a-z-]+:[0-9a-f]{40}@sha256:[0-9a-f]{64}$")
IPV4: re.Pattern[str] = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")


def load() -> dict[str, Any]:
    loaded: Any = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


class ActivityPubComposeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.doc: dict[str, Any] = load()
        self.services: dict[str, dict[str, Any]] = self.doc["services"]

    def test_two_services_exist(self) -> None:
        self.assertEqual(set(self.services), {"activitypub", "activitypub-migrate"})

    def test_both_images_are_the_pinned_digests(self) -> None:
        self.assertEqual(self.services["activitypub"]["image"], SERVICE_IMAGE)
        self.assertEqual(self.services["activitypub-migrate"]["image"], MIGRATE_IMAGE)

    def test_every_image_is_pinned_by_digest(self) -> None:
        for name, service in self.services.items():
            with self.subTest(service=name):
                self.assertRegex(service["image"], DIGEST_PINNED)

    def test_migrate_job_runs_once_and_publishes_nothing(self) -> None:
        migrate: dict[str, Any] = self.services["activitypub-migrate"]
        self.assertEqual(migrate["restart"], "no")
        self.assertNotIn("ports", migrate)

    def test_service_waits_for_migration_to_complete(self) -> None:
        depends: dict[str, Any] = self.services["activitypub"]["depends_on"]
        self.assertEqual(
            depends["activitypub-migrate"]["condition"], "service_completed_successfully"
        )

    def test_only_one_port_is_published_and_only_on_the_private_bind(self) -> None:
        ports: list[str] = self.services["activitypub"]["ports"]
        self.assertEqual(len(ports), 1)
        self.assertTrue(ports[0].startswith("${ACTIVITYPUB_PRIVATE_ADDRESS:?"))
        self.assertNotIn("network_mode", self.services["activitypub"])

    def test_no_service_runs_privileged_or_on_the_host_network(self) -> None:
        for name, service in self.services.items():
            with self.subTest(service=name):
                self.assertFalse(service.get("privileged", False))
                self.assertNotEqual(service.get("network_mode"), "host")

    def test_the_file_holds_no_literal_address_but_loopback(self) -> None:
        found: list[str] = IPV4.findall(COMPOSE.read_text(encoding="utf-8"))
        self.assertEqual([a for a in found if a != "127.0.0.1"], [])

    def test_every_setting_is_a_required_variable(self) -> None:
        # Each value comes from the host's environment, and an unset one fails the stack.
        for var in (
            "ACTIVITYPUB_PORT",
            "ACTIVITYPUB_PRIVATE_ADDRESS",
            "ACTIVITYPUB_IPV4_ADDRESS",
            "ACTIVITYPUB_SUBNET",
            "ACTIVITYPUB_SERVICE_DATABASE_URL",
            "ACTIVITYPUB_MIGRATE_DATABASE_URL",
            "ACTIVITYPUB_STORAGE_PUBLIC_URL",
            "ACTIVITYPUB_MEM_LIMIT",
            "ACTIVITYPUB_PIDS_LIMIT",
            "ACTIVITYPUB_CPUS",
        ):
            with self.subTest(var=var):
                self.assertIn(f"${{{var}:?", COMPOSE.read_text(encoding="utf-8"))

    def test_service_runs_in_production_mode(self) -> None:
        self.assertEqual(self.services["activitypub"]["environment"]["NODE_ENV"], "production")

    def test_no_queue_and_the_key_value_store_is_mysql(self) -> None:
        env: dict[str, Any] = self.services["activitypub"]["environment"]
        self.assertEqual(env["QUEUE_DRIVER"], "none")
        self.assertEqual(env["KV_STORE"], "mysql")

    def test_storage_is_local_on_a_named_volume(self) -> None:
        env: dict[str, Any] = self.services["activitypub"]["environment"]
        self.assertEqual(env["STORAGE_DRIVER"], "local")
        self.assertEqual(
            self.services["activitypub"]["volumes"], ["activitypub-storage:/var/lib/activitypub"]
        )
        self.assertIn("activitypub-storage", self.doc["volumes"])

    def test_the_container_is_hardened(self) -> None:
        service: dict[str, Any] = self.services["activitypub"]
        self.assertIs(service["read_only"], True)
        self.assertEqual(service["cap_drop"], ["ALL"])
        self.assertEqual(service["security_opt"], ["no-new-privileges:true"])

    def test_no_container_runtime_socket_is_mounted(self) -> None:
        for name, service in self.services.items():
            with self.subTest(service=name):
                for volume in service.get("volumes", []):
                    self.assertNotIn("docker.sock", volume)
                    self.assertNotIn("containerd", volume)

    def test_memory_and_process_caps_are_host_variables(self) -> None:
        service: dict[str, Any] = self.services["activitypub"]
        self.assertTrue(service["mem_limit"].startswith("${ACTIVITYPUB_MEM_LIMIT:?"))
        self.assertTrue(service["pids_limit"].startswith("${ACTIVITYPUB_PIDS_LIMIT:?"))
        self.assertTrue(service["cpus"].startswith("${ACTIVITYPUB_CPUS:?"))

    def test_service_has_a_pinned_address_from_a_required_variable(self) -> None:
        nets: dict[str, Any] = self.services["activitypub"]["networks"]
        self.assertEqual(list(nets), ["activitypub-net"])
        self.assertTrue(
            nets["activitypub-net"]["ipv4_address"].startswith("${ACTIVITYPUB_IPV4_ADDRESS:?")
        )

    def test_named_network_has_an_explicit_subnet_from_a_required_variable(self) -> None:
        network: dict[str, Any] = self.doc["networks"]["activitypub-net"]
        self.assertEqual(network["driver"], "bridge")
        subnet: str = network["ipam"]["config"][0]["subnet"]
        self.assertTrue(subnet.startswith("${ACTIVITYPUB_SUBNET:?"))

    def test_no_secret_value_is_committed(self) -> None:
        text: str = COMPOSE.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"(mysql|postgres)://[^$\s]", text))


if __name__ == "__main__":
    unittest.main()
