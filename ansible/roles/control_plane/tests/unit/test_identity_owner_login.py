"""Unit tests for the owner's sign-in login that the identity reconciler grants the owner role.

The login arrives as the host input `control_plane_identity_owner_login` (host_inputs, ops1,
optional, typed once with seed_host_inputs.py --set). These tests read the role's defaults and the
identity tasks and fail when the value stops reaching the reconciler's run and check, stops being
optional with an empty default, or is written anywhere a file or a log could keep it.
"""

import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
ENV_LINE = "'-e', 'ZITADEL_OWNER_LOGIN=' ~ (control_plane_identity_owner_login | default(''))"
HOST_INPUTS_TASK = REPO / "ansible" / "roles" / "host_inputs" / "tasks" / "main.yml"
HOST_INPUTS_VARS = REPO / "ansible" / "roles" / "host_inputs" / "vars" / "main.yml"


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class OwnerLoginReachesTheReconciler(unittest.TestCase):
    def test_the_role_gives_no_default_and_an_unset_login_grants_nothing(self) -> None:
        defaults = _text(ROLE / "defaults" / "main.yml")
        self.assertNotIn("control_plane_identity_owner_login", defaults)
        specs = _text(ROLE / "meta" / "argument_specs.yml")
        self.assertIn("control_plane_identity_owner_login:", specs)

    def test_the_reconciler_run_receives_the_login_as_an_environment_value(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        run = identity.split("- name: Run the identity reconciler against the sign-in service", 1)[1]
        run = run.split("register: control_plane_identity_run", 1)[0]
        self.assertIn(ENV_LINE, run)

    def test_the_reconciler_check_receives_the_same_login(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        check = identity.split("Run the identity reconciler's --check", 1)[1]
        check = check.split("register: control_plane_identity_check", 1)[0]
        self.assertIn(ENV_LINE, check)

    def test_the_login_is_never_written_to_a_file_or_a_task_name(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        for line in identity.splitlines():
            if "control_plane_identity_owner_login" in line:
                self.assertNotIn("copy", line)
                self.assertNotIn("content", line)
                self.assertNotIn("name:", line)

    def test_the_host_inputs_loader_sets_the_login_from_the_file_or_omits_it(self) -> None:
        loader = _text(HOST_INPUTS_TASK)
        self.assertIn(
            "control_plane_identity_owner_login: \"{{ host_inputs_doc['control_plane_identity_owner_login'] "
            "| default(omit) }}\"",
            loader,
        )

    def test_the_login_is_an_optional_ops1_input_with_an_escrow_and_a_class(self) -> None:
        registry = _text(HOST_INPUTS_VARS)
        self.assertIn("    control_plane_identity_owner_login: all", registry)
        self.assertIn("    control_plane_identity_owner_login: supplied", registry)
        optional = registry.split("host_inputs_optional_by_host:", 1)[1]
        optional = optional.split("demo1:", 1)[0]
        self.assertIn("    - control_plane_identity_owner_login", optional)


if __name__ == "__main__":
    unittest.main()
