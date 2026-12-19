"""Unit tests for the first delivery to a host with no image pin (README, "The first delivery").

The role gives a host with no pin, and an image to make one from, its stack and its pin. These tests
hold the shape that makes that safe, in the task files themselves, so a change that loosens it
fails here before the molecule shard runs:

- the only image a first pin can be made from is the edge image, by full digest;
- the input defaults to empty, so a host nobody gave one is refused as before;
- the role never writes the pin: the deploy program is the only writer, the role runs it with the
  stack name and the image as separate arguments, and only outside check mode;
- every task that reads the pin, and every refusal of a missing pin, is skipped only for a first
  delivery, and the rest of the role is not planned in check mode when the pin does not exist yet.

Sabotage, the red and then green for the change that made them: widen
`edge_stack_first_image_pattern` to any registry, make the deploy task write the file with `copy`
or `lineinfile`, drop `when: not ansible_check_mode` from it, or drop the first-delivery
condition from the pin assertion in `_assert.yml`, and a test here fails; put it back and they
pass.
"""

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
DIGEST = "a" * 64
EDGE_IMAGE = f"ghcr.io/branchleft/edge-caddy@sha256:{DIGEST}"
FIRST = "edge_stack_first_due | bool"


def load(path: Path) -> object:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def mapping(path: Path) -> dict[str, object]:
    document = load(path)
    if not isinstance(document, dict):
        message = f"{path} is not a mapping"
        raise TypeError(message)
    return {str(key): value for key, value in document.items()}


def tasks(name: str) -> list[dict[str, object]]:
    document = load(ROLE / "tasks" / name)
    if not isinstance(document, list):
        message = f"{name} is not a task list"
        raise TypeError(message)
    return [task for task in document if isinstance(task, dict)]


def by_name(name: str, prefix: str) -> dict[str, object]:
    found = [task for task in tasks(name) if str(task.get("name", "")).startswith(prefix)]
    if len(found) != 1:
        message = f"{name} has {len(found)} tasks starting {prefix!r}, not one"
        raise AssertionError(message)
    return found[0]


VARS = mapping(ROLE / "vars" / "main.yml")
DEFAULTS = mapping(ROLE / "defaults" / "main.yml")
PATTERN = re.compile(str(VARS["edge_stack_first_image_pattern"]))
# The modules that can put bytes at a path or run a program that might. A task of one of these that
# names the pin file would be a second writer. The locked module takes the file's path to read it
# and is held to that by its own unit test.
WRITER_MODULES = frozenset(
    {
        "ansible.builtin.copy",
        "ansible.builtin.template",
        "ansible.builtin.lineinfile",
        "ansible.builtin.blockinfile",
        "ansible.builtin.replace",
        "ansible.builtin.file",
        "ansible.builtin.command",
        "ansible.builtin.shell",
        "ansible.builtin.raw",
        "ansible.builtin.script",
    }
)
META_KEYS = frozenset(
    {
        "name",
        "when",
        "register",
        "failed_when",
        "changed_when",
        "no_log",
        "diff",
        "check_mode",
        "vars",
        "tags",
        "loop",
        "loop_control",
        "delegate_to",
        "become",
        "environment",
        "block",
        "rescue",
        "always",
    }
)


def flat(items: list[dict[str, object]]) -> list[dict[str, object]]:
    """Every task of a list, the tasks inside its blocks too."""
    out: list[dict[str, object]] = []
    for task in items:
        out.append(task)
        for section in ("block", "rescue", "always"):
            inner = task.get(section)
            if isinstance(inner, list):
                out.extend(flat([t for t in inner if isinstance(t, dict)]))
    return out


def module_of(task: dict[str, object]) -> str:
    keys = [key for key in task if key not in META_KEYS]
    if len(keys) != 1:
        message = f"task {task.get('name')!r} has no single module key: {keys}"
        raise AssertionError(message)
    return keys[0]


class FirstImageTests(unittest.TestCase):
    def test_the_edge_image_by_full_digest_is_accepted(self) -> None:
        self.assertTrue(PATTERN.match(EDGE_IMAGE))

    def test_nothing_else_is_accepted(self) -> None:
        for refused in (
            f"ghcr.io/branchleft/edge-caddy:caddy-2.11.9-1@sha256:{DIGEST}",
            "ghcr.io/branchleft/edge-caddy:latest",
            f"ghcr.io/branchleft/ghost-tenant@sha256:{DIGEST}",
            f"docker.io/branchleft/edge-caddy@sha256:{DIGEST}",
            f"ghcr.io/branchleft/edge-caddy@sha256:{DIGEST[:-1]}",
            f"ghcr.io/branchleft/edge-caddy@sha256:{'A' * 64}",
            f"IMAGE={EDGE_IMAGE}",
            f"{EDGE_IMAGE}\nIMAGE=x",
            f"{EDGE_IMAGE}\n",
            f" {EDGE_IMAGE}",
        ):
            with self.subTest(refused=refused):
                self.assertIsNone(PATTERN.match(refused))

    def test_the_input_is_empty_by_default_so_a_host_given_none_is_refused_as_before(self) -> None:
        self.assertEqual(DEFAULTS["edge_stack_first_image"], "")
        spec = mapping(ROLE / "meta" / "argument_specs.yml")
        options = spec["argument_specs"]["main"]["options"]  # type: ignore[index]
        self.assertEqual(options["edge_stack_first_image"]["default"], "")
        self.assertEqual(options["edge_stack_first_image"]["type"], "str")

    def test_the_image_is_checked_before_it_is_used(self) -> None:
        refusal = by_name("_first_look.yml", "Refuse a first image")
        text = str(refusal)
        self.assertIn("edge_stack_first_image_pattern", text)
        self.assertEqual(tasks("_run.yml")[0]["ansible.builtin.include_tasks"], "_first_look.yml")


class TheRoleNeverWritesThePinTests(unittest.TestCase):
    def test_no_task_writes_the_pin_file(self) -> None:
        for path in sorted((ROLE / "tasks").glob("*.yml")):
            for task in flat(tasks(path.name)):
                if "block" in task:
                    continue
                module = module_of(task)
                if module not in WRITER_MODULES:
                    continue
                with self.subTest(file=path.name, task=task.get("name")):
                    self.assertNotIn("edge_stack_image_env_file", str(task[module]))
                    self.assertNotIn("/etc/branchleft/edge.image.env", str(task[module]))

    def test_the_deploy_program_is_the_one_call_that_makes_the_pin(self) -> None:
        deploy = by_name("_first.yml", "Pin the image")
        self.assertEqual(
            deploy["ansible.builtin.command"],
            {
                "argv": [
                    "{{ edge_stack_deploy_program }}",
                    "{{ edge_stack_deploy_stack }}",
                    "{{ edge_stack_first_image }}",
                ]
            },
        )
        self.assertEqual(deploy["when"], "not ansible_check_mode")
        self.assertTrue(deploy["changed_when"])
        self.assertEqual(VARS["edge_stack_deploy_program"], "/usr/local/sbin/branchleft-deploy")
        self.assertEqual(VARS["edge_stack_deploy_stack"], "edge")

    def test_the_program_runs_after_the_files_and_before_the_unit_is_enabled(
        self,
    ) -> None:
        order = [str(task.get("name")) for task in tasks("_first.yml")]
        position = {
            prefix: next(i for i, name in enumerate(order) if name.startswith(prefix))
            for prefix in (
                "Create the project directory",
                "Place the Caddyfile and the Compose file",
                "Place CrowdSec's files",
                "Place the drop-in",
                "Make systemd read the drop-in",
                "Pin the image",
                "Enable the edge unit",
            )
        }
        self.assertEqual(list(position.values()), sorted(position.values()))

    def test_nothing_runs_in_check_mode_but_the_report(self) -> None:
        for task in tasks("_first.yml"):
            name = str(task["name"])
            with self.subTest(task=name):
                if name.startswith("Report in check mode"):
                    self.assertEqual(task["when"], "ansible_check_mode")
                    self.assertIs(task["check_mode"], False)
                    self.assertEqual(task["ansible.builtin.command"], {"argv": ["/bin/true"]})
                else:
                    self.assertEqual(task["when"], "not ansible_check_mode")


class WhenTheFirstDeliveryAppliesTests(unittest.TestCase):
    def test_it_is_due_only_for_a_given_image_and_a_host_with_no_pin(self) -> None:
        fact = by_name("_first_look.yml", "Say whether")
        expression = str(fact["ansible.builtin.set_fact"]["edge_stack_first_due"])  # type: ignore[index]
        self.assertIn("edge_stack_first_image | length > 0", expression)
        self.assertIn("not edge_stack_first_pin_stat.stat.exists", expression)
        look = by_name("_first_look.yml", "Look at the image pin file")["ansible.builtin.stat"]
        self.assertIs(look["follow"], False)  # type: ignore[index]

    def test_the_run_delivers_first_and_does_not_plan_the_rest_without_a_pin(self) -> None:
        run = {str(task["name"]): task for task in tasks("_run.yml")}
        first = run["Deliver the stack and pin the image on a host that has no pin"]
        self.assertEqual(first["when"], FIRST)
        for prefix in ("Work out what is due", "Validate, deliver, apply and record"):
            with self.subTest(task=prefix):
                self.assertEqual(
                    run[prefix]["when"],
                    "not ((edge_stack_first_due | bool or edge_stack_env_generate_due"
                    " | default(false) | bool) and ansible_check_mode)",
                )
        order = list(run)
        self.assertLess(
            order.index("Classify every file of the stack and refuse one that is in no class"),
            order.index(next(n for n in order if n.startswith("Deliver the stack"))),
        )
        self.assertLess(
            order.index(next(n for n in order if n.startswith("Deliver the stack"))),
            order.index("Work out what is due"),
        )

    def test_only_a_first_delivery_skips_the_pin_assertions(self) -> None:
        for prefix in ("Read the image pin", "Refuse a pin that is not exactly one IMAGE line"):
            with self.subTest(task=prefix):
                self.assertEqual(by_name("_assert.yml", prefix)["when"], f"not {FIRST}")


if __name__ == "__main__":
    unittest.main()
