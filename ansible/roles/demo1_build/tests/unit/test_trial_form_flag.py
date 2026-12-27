"""Every render the role runs is given the trial form's address.

The pinned renderer refuses to render without --trial-form. The role's render flags
are rendered here from vars/main.yml with the role's default, then the renderer is run
with them, so a change that drops the flag from the role fails these tests.
"""

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
FILES = ROLE / "files"
RENDERER = FILES / "ghost-platform" / "demo-host" / "provision" / "render_demo_site.py"
VARS = ROLE / "vars" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
EXPECTED_URL = "https://start.publicpress.co.uk/"
BASE = "site-fixture.invalid"
DNS = "dns hetzner {file./etc/branchleft/secrets/demo-zone-caddy-demo1-wildcard}"
EDGE = {
    "admittedHostname": None,
    "gate": {"kind": "passphrase"},
    "requestBodyMaxSize": "10MiB",
    "contentSecurityPolicy": "default-src 'self'",
    "contentSecurityPolicyMode": "enforcing",
}


def default_url() -> str:
    return str(yaml.safe_load(DEFAULTS.read_text())["demo1_build_trial_form_url"])


def rendered_render_flags(tmp: str) -> list[str]:
    """The role's demo1_build_site_render_flags, rendered as the role renders it."""
    role_vars = yaml.safe_load(VARS.read_text())
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False)  # noqa: S701
    template = env.from_string(role_vars["demo1_build_site_render_flags"])
    text = template.render(
        demo1_build_site_occupied=["0", "1"],
        demo1_build_site_edge_input=str(Path(tmp) / "demo-{slot}.edge.json"),
        demo1_build_trial_form_url=default_url(),
    )
    # The template renders a Python list literal of plain strings.
    flags = ast.literal_eval(text)
    assert isinstance(flags, list)  # noqa: S101 - the test's own check that the render is a list
    return [str(f) for f in flags]


class TrialFormFlagTests(unittest.TestCase):
    def test_the_role_default_is_the_front_door_address(self) -> None:
        self.assertEqual(default_url(), EXPECTED_URL)

    def test_the_role_render_flags_carry_the_trial_form_after_the_sites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            flags = rendered_render_flags(tmp)
        at = flags.index("--trial-form")
        self.assertEqual(flags[at + 1], EXPECTED_URL)
        self.assertEqual(flags.count("--trial-form"), 1)
        self.assertEqual(flags.count("--site"), 2)

    def test_the_renderer_renders_with_the_role_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for slot in ("0", "1"):
                path = Path(tmp) / f"demo-{slot}.edge.json"
                path.write_text(json.dumps({"displayHostname": f"demo-{slot}.{BASE}", **EDGE}))
            flags = rendered_render_flags(tmp)
            done = subprocess.run(  # noqa: S603 - argv is built here from constants
                [
                    sys.executable,
                    "-E",
                    "-s",
                    "-B",
                    str(RENDERER),
                    "--base",
                    BASE,
                    *flags,
                    "--dns-directive",
                    DNS,
                ],
                capture_output=True,
                text=True,
            )
        self.assertEqual(done.returncode, 0, done.stderr[-500:])
        self.assertTrue(done.stdout)

    def test_the_renderer_refuses_the_same_render_without_the_trial_form(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for slot in ("0", "1"):
                path = Path(tmp) / f"demo-{slot}.edge.json"
                path.write_text(json.dumps({"displayHostname": f"demo-{slot}.{BASE}", **EDGE}))
            flags = rendered_render_flags(tmp)
            without = flags[: flags.index("--trial-form")]
            done = subprocess.run(  # noqa: S603 - argv is built here from constants
                [
                    sys.executable,
                    "-E",
                    "-s",
                    "-B",
                    str(RENDERER),
                    "--base",
                    BASE,
                    *without,
                    "--dns-directive",
                    DNS,
                ],
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(done.returncode, 0)


if __name__ == "__main__":
    unittest.main()
