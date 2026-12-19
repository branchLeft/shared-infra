"""Unit tests for the scenario's `docker compose config` stand-in.

The scenario runs the real deploy wrapper against this stand-in, so what it prints decides what
the wrapper's Nextcloud guard can see there. These tests drive that guard through the stand-in,
and hold the stand-in's names to those of the real Compose. They need no daemon; the comparison
needs the Compose plugin, and is skipped without it except in CI, where it fails.
"""

import functools
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock

ROLE = Path(__file__).resolve().parents[2]
STANDIN = ROLE / "molecule" / "default" / "files" / "standin-docker.py"
WRAPPER = ROLE.parents[2] / "hetzner" / "provision" / "branchleft_deploy.py"
IMAGE = "ghcr.io/branchleft/ghost-tenant@sha256:" + "a" * 64
RENDER = ["compose", "--profile", "*", "config", "--format", "json"]

TENANT = """
name: 'tenant-a'
services:
  app:
    image: '${IMAGE}'
    environment:
      password: '${PASSWORD:?set it}'
      literal: '$$HOME'
    networks: ['default', 'mail']
    volumes: ['content:/var/lib/ghost/content']
networks:
  mail: {name: 'branchleft-mail-1', external: true}
volumes:
  content: {external: true}
  unmounted: {}
"""
DEFAULTED = """
services:
  app:
    image: '${IMAGE}'
    volumes:
      - 'own:/a'
      - {type: volume, source: other, target: /b}
      - '/srv/x:/c'
volumes:
  own:
  other: {name: '${UNSET:-fallback-${ALSO_UNSET-nested}}'}
"""
NEXTCLOUD_BY_VARIABLE = """
name: 'tenant-a'
services:
  app:
    image: '${IMAGE}'
    volumes: ['content:/data']
volumes:
  content: {external: true, name: '${CONTENT_VOLUME:?}'}
"""


def load_wrapper() -> ModuleType:
    """Return the deploy wrapper as a module.

    Raises:
        ImportError: the wrapper cannot be loaded.
    """
    spec = importlib.util.spec_from_file_location("branchleft_deploy_standin", WRAPPER)
    if spec is None or spec.loader is None:
        message = f"cannot load {WRAPPER}"
        raise ImportError(message)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_standin(
    argv: list[str], *, cwd: str, env: dict[str, str], **_: object
) -> subprocess.CompletedProcess[str]:
    """Run the stand-in where the wrapper would run docker."""
    return subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(STANDIN), *argv[1:]],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def names(model: dict[str, object]) -> dict[str, object]:
    """Return the project, volume and network names of a rendered model.

    Raises:
        TypeError: the model's volumes or networks are not a mapping.
    """
    found: dict[str, object] = {"project": model["name"]}
    for kind in ("volumes", "networks"):
        entries = model.get(kind) or {}
        if not isinstance(entries, dict):
            message = f"{kind} is not a mapping"
            raise TypeError(message)
        found[kind] = {key: entry["name"] for key, entry in entries.items()}
    return found


class StandinCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def stack(self, compose: str, directory: str = "tenant-a") -> Path:
        path = self.root / directory
        path.mkdir(exist_ok=True)
        (path / "compose.yml").write_text(compose, encoding="utf-8")
        return path


class GuardThroughStandinTests(StandinCase):
    def refuse(self, volume: str) -> None:
        self.stack(NEXTCLOUD_BY_VARIABLE)
        (self.root / "tenant-a.env").write_text(f"CONTENT_VOLUME={volume}\n", encoding="utf-8")
        wrapper = load_wrapper()
        render = functools.partial(wrapper.render_compose, run=run_standin)
        with mock.patch.object(wrapper, "render_compose", render):
            wrapper.refuse_nextcloud_target(
                "tenant-a", IMAGE, config_dir=str(self.root), stack_dir=str(self.root)
            )

    def test_a_nextcloud_volume_only_the_resolved_render_shows_is_refused(self) -> None:
        with self.assertRaisesRegex(Exception, "names 'nextcloud-app'"):
            self.refuse("nextcloud-app")

    def test_another_volume_passes(self) -> None:
        self.refuse("ghost-tenant-a-content")


class RealComposeTests(StandinCase):
    def setUp(self) -> None:
        super().setUp()
        docker = shutil.which("docker")
        version = [str(docker), "compose", "version"]
        if docker is None or subprocess.run(version, capture_output=True, check=False).returncode:  # noqa: S603
            if os.environ.get("CI"):
                self.fail("CI has no Compose, so the stand-in is held to nothing")
            self.skipTest("the Compose plugin is not installed")
        self.docker = docker

    def assert_same_names(self, compose: str, directory: str, extra: dict[str, str]) -> None:
        path = self.stack(compose, directory)
        env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "IMAGE": IMAGE, **extra}
        real = subprocess.run(  # noqa: S603
            [self.docker, *RENDER], cwd=path, env=env, capture_output=True, text=True, check=True
        )
        standin = run_standin(["docker", *RENDER], cwd=str(path), env=env)
        self.assertEqual(standin.returncode, 0, standin.stderr)
        self.assertEqual(names(json.loads(standin.stdout)), names(json.loads(real.stdout)))

    def test_a_declared_project_with_external_names(self) -> None:
        self.assert_same_names(TENANT, "tenant-a", {"PASSWORD": "x"})

    def test_a_project_from_the_directory_and_defaulted_names(self) -> None:
        self.assert_same_names(DEFAULTED, "_My.Stack", {})

    def test_a_project_from_the_environment(self) -> None:
        self.assert_same_names(DEFAULTED, "tenant-a", {"COMPOSE_PROJECT_NAME": "other"})

    def test_a_missing_required_variable_fails_both(self) -> None:
        path = self.stack(TENANT)
        env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "IMAGE": IMAGE}
        real = subprocess.run(  # noqa: S603
            [self.docker, *RENDER], cwd=path, env=env, capture_output=True, check=False
        )
        self.assertNotEqual(real.returncode, 0)
        self.assertEqual(run_standin(["docker", *RENDER], cwd=str(path), env=env).returncode, 1)


if __name__ == "__main__":
    unittest.main()
