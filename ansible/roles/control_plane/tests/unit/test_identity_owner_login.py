"""Unit tests for the owner's sign-in login that the identity reconciler grants the owner role.

The login arrives as the host input `control_plane_identity_owner_login` (host_inputs, ops1,
optional, typed once with seed_host_inputs.py --set). It reaches the reconciler's check and run
through one root-only environment file, which one no_log task writes. These tests read the role's
defaults and the identity tasks and fail when the login stops reaching both runs, stops being
optional with an empty default, or is named anywhere a log or a command line could show it.
"""

import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
ENV_FILE_FLAG = "'--env-file', control_plane_identity_owner_env_file"
WRITE_TASK = "- name: Write the owner login for the reconciler's runs, root-only"
HOST_INPUTS_TASK = REPO / "ansible" / "roles" / "host_inputs" / "tasks" / "main.yml"
HOST_INPUTS_VARS = REPO / "ansible" / "roles" / "host_inputs" / "vars" / "main.yml"


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _task(identity: str, start: str) -> str:
    """The text of the task that starts at `start`, up to the next task at the same indent.

    Raises:
        LookupError: when the task is not in the file.
    """
    head, _, rest = identity.partition(start)
    if not rest:
        message = f"task not found: {start}"
        raise LookupError(message)
    indent = start[: len(start) - len(start.lstrip())]
    body = rest.split("\n" + indent + "- name:", 1)[0]
    return start + body


class OwnerLoginReachesTheReconciler(unittest.TestCase):
    def test_the_role_gives_no_default_and_an_unset_login_grants_nothing(self) -> None:
        defaults = _text(ROLE / "defaults" / "main.yml")
        self.assertNotIn("control_plane_identity_owner_login", defaults)
        specs = _text(ROLE / "meta" / "argument_specs.yml")
        self.assertIn("control_plane_identity_owner_login:", specs)

    def test_the_login_is_written_only_by_one_no_log_root_only_task(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        write = _task(identity, WRITE_TASK)
        self.assertIn(
            "ZITADEL_OWNER_LOGIN={{ control_plane_identity_owner_login | default('') }}", write
        )
        self.assertIn("no_log: true", write)
        self.assertIn("diff: false", write)
        self.assertIn("check_mode: false", write)
        self.assertIn("mode: '0600'", write)
        self.assertEqual(identity.count("control_plane_identity_owner_login"), 2)

    def test_the_write_is_skipped_in_a_plan_unless_the_check_runs(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        write = _task(identity, WRITE_TASK)
        self.assertIn(
            "when: not ansible_check_mode or "
            "control_plane_identity_check_supported | ansible.builtin.bool",
            write,
        )

    def test_the_login_file_is_removed_in_an_always_block_on_every_run(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        self.assertIn("\n  always:\n", identity)
        always = identity.split("\n  always:\n", 1)[1]
        removal = _task(always, "    - name: Remove the owner login file once the runs are over")
        self.assertIn("state: absent", removal)
        self.assertIn("path: '{{ control_plane_identity_owner_env_file }}'", removal)
        self.assertEqual(identity.count("Remove the owner login file"), 1)

    def test_the_reconciler_run_and_check_read_the_env_file_and_never_the_login(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        start = "- name: Run the identity reconciler against the sign-in service"
        run = identity.split(start, 1)[1]
        run = run.split("register: control_plane_identity_run", 1)[0]
        check_start = "Run the identity reconciler's --check"
        check = identity.split(check_start, 1)[1]
        check = check.split("register: control_plane_identity_check", 1)[0]
        for part in (run, check):
            self.assertIn(ENV_FILE_FLAG, part)
            self.assertNotIn("ZITADEL_OWNER_LOGIN", part)
            self.assertNotIn("control_plane_identity_owner_login", part)

    def test_the_login_is_named_in_no_task_name_and_no_status_output(self) -> None:
        identity = _text(ROLE / "tasks" / "_identity.yml")
        for line in identity.splitlines():
            if "control_plane_identity_owner_login" in line:
                self.assertNotIn("name:", line)
                self.assertNotIn("msg:", line)
                self.assertNotIn("fail_msg", line)

    def test_the_host_inputs_loader_sets_the_login_from_the_file_or_omits_it(self) -> None:
        loader = _text(HOST_INPUTS_TASK)
        self.assertIn(
            'control_plane_identity_owner_login: "{{ host_inputs_doc'
            "['control_plane_identity_owner_login'] | default(omit) }}\"",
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
