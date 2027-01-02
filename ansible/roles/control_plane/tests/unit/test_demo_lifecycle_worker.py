"""Unit tests for the demo lifecycle worker, this host's side.

The role puts one account, two directories, two files written from public inputs, a second copy of
the two secrets the worker reads, two static unit files and a timer on the control-plane host. The
controls in it are safety controls: what the container may read, mount and publish, which files are
made readable to which uid, and when the timer may run. Each one is proven here by sabotage, in the
same run: the check is shown to pass on the files as shipped, then shown to fail, naming its
mechanism, on a copy of the files with that one mechanism broken.

A check that only passes proves nothing, so every sabotage below first asserts that the change it
makes landed in the text (a replacement that finds nothing would pass for the wrong reason).
"""

import ast
import json
import re
import unittest
from collections.abc import Iterable, Mapping
from pathlib import Path

from jinja2 import Environment, meta
from jinja2.exceptions import UndefinedError
from sink_support import (
    DEFAULTS,
    HANDLERS,
    MAIN_TASKS,
    ROLE,
    SPECS,
    VARS,
    Mount,
    _args,
    _changed,
    _common_findings,
    _environment,
    _flat,
    _items,
    _mapping,
    _named,
    _tasks,
    _text,
    _truth,
    _Unit,
    _when,
    _written,
    _yaml,
    handler_findings,
    mounts_of,
    parse_run,
)

WORKER_TASKS = ROLE / "tasks" / "_demo_lifecycle_worker.yml"
WORKER = ROLE / "files" / "branchleft-demo-lifecycle.service"
TIMER = ROLE / "files" / "branchleft-demo-lifecycle.timer"

HOLD_TIMER_TASK = (
    "Hold the demo lifecycle timer stopped and disabled until its inputs and files are all there"
)
KEY_TASK = "Make the demo lifecycle worker's request-signing key once, on the host, and keep it"
PUBLISH_KEY_TASK = "Publish the request-signing key's public half at the fixed path host-look reads"
COPY_TASK = "Copy each secret the worker reads for its own uid, from an original that holds a value"
REFUSE_ACCOUNT = (
    "Refuse a worker account that exists at another id, in another group or with a shell"
)
ESTATE_TASK = "Write the demo lifecycle worker's estate file from where the repository holds it"
REFUSE_ESTATE = "Refuse an estate that its sources did not give in full"
REFUSE_DIGEST = "Refuse an image digest that is set and is not sha256 and 64 lower-case hex digits"
REFUSE_BROKER = (
    "Refuse a broker address that is set and is not an http address of a private IPv4 address"
)

INPUTS = ("demo_lifecycle_broker_url", "demo_lifecycle_owner_email", "demo_lifecycle_image_digest")
DIGEST = "sha256:" + "a" * 64
DEMO_HOST = {"slug": "demo-example", "kind": "demo", "app_host_ip": "10.20.9.9"}
BROKER_URL = "http://10.20.1.50:18091"
OWNER_EMAIL = "owner@example.invalid"

# The unit files restate these on purpose: a unit is a static file, never templated. The test reads
# the constants from vars/main.yml, so a change on either side fails here.
REQUIRED_PATH_NAMES = (
    "control_plane_lifecycle_signing_key_file",
    "control_plane_lifecycle_database_url_file",
    "control_plane_lifecycle_smtp_password_file",
    "control_plane_lifecycle_estate_file",
    "control_plane_lifecycle_arrival_list_file",
    "control_plane_sink_dir",
)


BROKER_ENV_TEMPLATE = ROLE.parent / "broker_deploy" / "templates" / "broker.env.j2"
BROKER_DEFAULTS = ROLE.parent / "broker_deploy" / "defaults" / "main.yml"
BROKER_RELEASES = ROLE.parent / "broker_deploy" / "files" / "releases"
SLOT_PROGRAMS = ROLE.parent / "demo1_build" / "files" / "ghost-platform" / "demo-host" / "provision"
SLOT_PROGRAM = SLOT_PROGRAMS / "branchleft_slot.py"
ROUTER_PROGRAM = SLOT_PROGRAMS / "health_router.py"

# The three files of the repository the estate is read from, as vars/main.yml names the texts, and
# the fields of the estate read from them or from the drain list. Each is read, never typed.
SOURCE_PATHS = (
    "control_plane_lifecycle_broker_env_path",
    "control_plane_lifecycle_slot_program_path",
    "control_plane_lifecycle_router_program_path",
)
SOURCE_TEXTS = (
    "control_plane_lifecycle_broker_env_text",
    "control_plane_lifecycle_slot_program_text",
    "control_plane_lifecycle_router_program_text",
)
READ_FIELDS = ("zones", "image", "appHostIp", "uidBase", "appPortBase", "healthPortBase")


def _native(rendered: str) -> object:
    """Ansible turns a rendered variable that spells a number or a list back into one."""
    try:
        return ast.literal_eval(rendered)
    except (ValueError, SyntaxError):
        return rendered


def _fill(value: object, environment: Environment, known: Mapping[str, object]) -> object:
    """Return a value with every string inside it rendered."""
    if isinstance(value, str):
        return environment.from_string(value).render(**known) if "{{" in value else value
    if isinstance(value, list):
        return [_fill(item, environment, known) for item in value]
    if isinstance(value, Mapping):
        return {key: _fill(item, environment, known) for key, item in value.items()}
    return value


def _names(value: object, environment: Environment) -> set[str]:
    """Return the names the strings inside a value use."""
    if isinstance(value, str):
        return meta.find_undeclared_variables(environment.parse(value)) if "{{" in value else set()
    parts = value.values() if isinstance(value, Mapping) else value
    if isinstance(parts, str) or not isinstance(parts, Iterable):
        return set()
    return {name for part in parts for name in _names(part, environment)}


def _resolved_vars(text: str | None = None) -> dict[str, object]:
    """Return vars/main.yml filled in from the same file, lists and mappings included.

    A value is rendered once, after every value of the file it uses. Rendered a second time, a value
    that keeps braces of its own (a raw block's output) would be read as a template. A value that
    needs a registered result stays as written, and so does one that uses it.
    """
    environment = _environment()
    merged = dict(_mapping(_yaml(text if text is not None else _text(VARS))))
    waiting = {key: _names(value, environment) & set(merged) for key, value in merged.items()}
    while ready := [key for key, needs in waiting.items() if not needs & set(waiting)]:
        for key in ready:
            try:
                merged[key] = _fill(merged[key], environment, merged)
                del waiting[key]
            except UndefinedError:
                waiting[key] = {key}
    return merged


def _render_native(value: object, merged: Mapping[str, object], environment: Environment) -> object:
    """Return a value with every template inside it rendered, as Ansible renders a variable."""
    if isinstance(value, str):
        if "{{" not in value:
            return value
        return _native(environment.from_string(value).render(**merged).strip())
    if isinstance(value, Mapping):
        return {key: _render_native(item, merged, environment) for key, item in value.items()}
    if isinstance(value, list):
        return [_render_native(item, merged, environment) for item in value]
    return value


def _derived_estate(
    *,
    vars_text: str | None = None,
    files: Mapping[Path, str] | None = None,
    hosts: list[Mapping[str, str]] | None = None,
    break_glass: bool = False,
) -> dict[str, object]:
    """Return the estate the role builds, with `files` read in place of the named repository files.

    Raises jinja2.UndefinedError when a field's source holds nothing for it, as the run would stop.
    """
    written = _mapping(_yaml(vars_text if vars_text is not None else _text(VARS)))
    replaced = {path.resolve(): text for path, text in (files or {}).items()}

    def lookup(_plugin: str, path: str) -> str:
        where = Path(path).resolve()
        return replaced.get(where, where.read_text(encoding="utf-8")).rstrip()

    environment = _environment()
    environment.globals["lookup"] = lookup
    merged: dict[str, object] = {
        "role_path": str(ROLE),
        "demo_lifecycle_image_digest": DIGEST,
        "control_plane_lifecycle_demo_hosts": [DEMO_HOST] if hosts is None else hosts,
        "control_plane_break_glass_enabled": break_glass,
    }
    for key in (*SOURCE_PATHS, *SOURCE_TEXTS):
        merged[key] = environment.from_string(str(written[key])).render(**merged).strip()
    # The estate's own intermediates, in the order they depend on each other.
    for key in (
        "control_plane_lifecycle_zones",
        "control_plane_lifecycle_image",
        "control_plane_lifecycle_break_glass_zones",
    ):
        merged[key] = _render_native(written[key], merged, environment)
    estate = _render_native(written["control_plane_lifecycle_estate"], merged, environment)
    return dict(_mapping(estate))


def _ready(vars_text: str, *, inputs_set: bool, exists: Mapping[str, bool]) -> bool:
    """Whether the worker's timer is meant to run, by the role's own expressions.

    `exists` maps a required path's variable name to whether the file is there. The role looks at
    the paths its own list names, so a path the list leaves out is not looked at, whatever is there.
    """
    environment = _environment()
    values = _resolved_vars(vars_text)
    written = _mapping(_yaml(vars_text))
    name_of = {str(values[name]): name for name in REQUIRED_PATH_NAMES}
    paths = [
        environment.from_string(str(item)).render(**values)
        for item in _items(written["control_plane_lifecycle_required_paths"])
    ]
    context: dict[str, object] = {
        **values,
        "demo_lifecycle_broker_url": BROKER_URL if inputs_set else "",
        "control_plane_lifecycle_owner_email": OWNER_EMAIL if inputs_set else "",
        "demo_lifecycle_image_digest": DIGEST if inputs_set else "",
        "control_plane_lifecycle_demo_hosts": [DEMO_HOST] if inputs_set else [],
        "control_plane_lifecycle_required_paths": paths,
        "control_plane_lifecycle_required_stats": {
            "results": [
                {"item": path, "stat": {"exists": exists.get(name_of[path], True)}}
                for path in paths
            ]
        },
    }
    # The two expressions as written: the resolved copy above has already filled in the inputs as
    # they were then (unset), which is not what is being asked here.
    inputs = environment.from_string(str(written["control_plane_lifecycle_inputs_set"])).render(
        **context
    )
    context["control_plane_lifecycle_inputs_set"] = inputs
    rendered = environment.from_string(str(written["control_plane_lifecycle_ready"])).render(
        **context
    )
    return rendered.strip() == "True"


def worker_findings(unit: str, values: Mapping[str, object]) -> list[str]:
    """Return every way the worker's unit breaks the contract; empty is a pass."""
    parsed = _Unit(unit)
    run = parse_run(parsed.exec_start())
    account = _mapping(values["control_plane_lifecycle_account"])
    user = f"{account['uid']}:{values['control_plane_sink_gid']}"
    findings = _common_findings(
        run, name="branchleft-demo-lifecycle", user=user, pids="128", memory="192m"
    )
    for flag in ("-P", "--publish-all"):
        if flag in run.flags:
            findings.append("publishes every exposed port")
    if run.values("--publish"):
        findings.append(f"publishes {run.values('--publish')}")
    if run.values("--network") != ["control-plane_default", "branchleft-trial-broker"]:
        findings.append(
            f"network is {run.values('--network')}, not control-plane_default "
            "and branchleft-trial-broker"
        )
    if run.values("--env"):
        findings.append("sets an environment value on the command line")
    if run.values("--env-file") != [str(values["control_plane_lifecycle_env_file"])]:
        findings.append(f"environment file is {run.values('--env-file')}")
    wanted = [
        Mount(str(values["control_plane_sink_dir"]), "/var/lib/mail-sink", read_only=False),
        Mount(
            str(values["control_plane_lifecycle_state_dir"]),
            "/var/lib/demo-lifecycle",
            read_only=False,
        ),
        Mount(
            str(values["control_plane_lifecycle_database_url_file"]),
            "/run/lifecycle/database-url",
            read_only=True,
        ),
        Mount(
            str(values["control_plane_lifecycle_signing_key_file"]),
            "/run/lifecycle/broker-signing-key",
            read_only=True,
        ),
        Mount(
            str(values["control_plane_lifecycle_estate_file"]),
            "/run/lifecycle/estate.json",
            read_only=True,
        ),
        Mount(
            str(values["control_plane_lifecycle_smtp_password_file"]),
            "/run/lifecycle/smtp-password",
            read_only=True,
        ),
        Mount(
            str(values["control_plane_lifecycle_arrival_list_file"]),
            "/run/lifecycle/arrival-accounts",
            read_only=True,
        ),
        Mount(
            str(values["control_plane_lifecycle_break_glass_dir"]),
            "/run/lifecycle/break-glass",
            read_only=True,
        ),
    ]
    given = mounts_of(run)
    for mount in given:
        if mount not in wanted:
            findings.append(f"mounts {mount.source} to {mount.target}, which the worker may not")
    for mount in wanted:
        if mount not in given:
            findings.append(f"does not mount {mount.source} as {mount.target}")
    if len(given) != len(wanted):
        findings.append(f"mounts {len(given)} paths, not {len(wanted)}")
    if run.image != "${IMAGE}":
        findings.append(f"image is {run.image}")
    if run.command != ["node", "dist/lifecycle/main.js"]:
        findings.append(f"command is {run.command}")
    required = [
        str(values["control_plane_lifecycle_signing_key_file"]),
        str(values["control_plane_lifecycle_estate_file"]),
        str(values["control_plane_lifecycle_database_url_file"]),
    ]
    required = [
        *required,
        str(values["control_plane_lifecycle_smtp_password_file"]),
        str(values["control_plane_lifecycle_arrival_list_file"]),
    ]
    # The originals stay root-only and are never mounted: the worker is given its own copies.
    for copy in _items(values["control_plane_lifecycle_secret_copies"]):
        source = str(_mapping(copy)["source"])
        if any(mount.source == source for mount in given) or source in unit:
            findings.append(f"the original {source} is named in the unit")
    if parsed.lines("ConditionPathExists") != required:
        findings.append(f"conditions are {parsed.lines('ConditionPathExists')}, not {required}")
    return findings


def _conditions(task: Mapping[str, object]) -> list[str]:
    """Return the conditions of an assert task, as the role writes them."""
    return [str(item) for item in _items(_args(task, "assert")["that"])]


class TimerHoldTests(unittest.TestCase):
    """The worker's timer runs only when every input is set and every file it reads is there."""

    def setUp(self) -> None:
        self.vars_text = _text(VARS)
        self.sink_text = _text(WORKER_TASKS)

    def holds(self, *, vars_text: str | None = None, sink_text: str | None = None) -> list[str]:
        """Return every case where the timer would run though it must be held off."""
        vars_text = vars_text or self.vars_text
        found: list[str] = []
        if not _ready(vars_text, inputs_set=True, exists={}):
            found.append("the timer is held off though everything is there")
        if _ready(vars_text, inputs_set=False, exists={}):
            found.append("the timer runs with the inputs not set")
        for name in REQUIRED_PATH_NAMES:
            if _ready(vars_text, inputs_set=True, exists={name: False}):
                found.append(f"the timer runs with {name} missing")
        found += self._task_findings(sink_text or self.sink_text, vars_text)
        return found

    @staticmethod
    def _task_findings(sink_text: str, vars_text: str) -> list[str]:
        """Return what is wrong with the two tasks that start and hold the timer."""
        tasks = _named(_tasks(sink_text))
        start = tasks[
            "Enable and start the demo lifecycle timer when its inputs and files are all there"
        ]
        hold = tasks[HOLD_TIMER_TASK]
        environment = _environment()
        found: list[str] = []
        for ready in (True, False):
            context: dict[str, object] = {
                "control_plane_start_units": True,
                "control_plane_lifecycle_timer_stat": {"stat": {"exists": True}},
                "control_plane_lifecycle_ready": ready,
            }
            runs_start = all(_truth(environment, c, context) for c in _when(start))
            runs_hold = all(_truth(environment, c, context) for c in _when(hold))
            if runs_start != ready:
                found.append(f"the start task runs {runs_start} while ready is {ready}")
            if runs_hold == ready:
                found.append(f"the hold task runs {runs_hold} while ready is {ready}")
        if _args(start, "systemd_service") != {
            "name": "{{ control_plane_lifecycle_timer_name }}",
            "enabled": True,
            "state": "started",
        }:
            found.append("the start task does not enable and start the timer")
        if _args(hold, "systemd_service") != {
            "name": "{{ control_plane_lifecycle_timer_name }}",
            "enabled": False,
            "state": "stopped",
        }:
            found.append("the hold task does not stop and disable the timer")
        if not vars_text:
            found.append("no vars")
        return found

    def test_the_shipped_role_passes(self) -> None:
        self.assertEqual(self.holds(), [])

    def test_a_missing_file_holds_the_timer_off_and_each_one_alone_does(self) -> None:
        self.assertTrue(_ready(self.vars_text, inputs_set=True, exists={}))
        for name in REQUIRED_PATH_NAMES:
            with self.subTest(missing=name):
                self.assertFalse(_ready(self.vars_text, inputs_set=True, exists={name: False}))

    def test_each_input_unset_holds_the_timer_off(self) -> None:
        environment = _environment()
        expression = str(_written("control_plane_lifecycle_inputs_set"))
        full: dict[str, object] = {
            "demo_lifecycle_broker_url": BROKER_URL,
            "control_plane_lifecycle_owner_email": OWNER_EMAIL,
            "demo_lifecycle_image_digest": DIGEST,
            "control_plane_lifecycle_demo_hosts": [DEMO_HOST],
        }
        self.assertEqual(environment.from_string(expression).render(**full).strip(), "True")
        for name, empty in (
            ("demo_lifecycle_broker_url", ""),
            ("control_plane_lifecycle_owner_email", ""),
            ("demo_lifecycle_image_digest", ""),
            ("control_plane_lifecycle_demo_hosts", []),
            ("control_plane_lifecycle_demo_hosts", [DEMO_HOST, DEMO_HOST]),
        ):
            with self.subTest(unset=name):
                partial = {**full, name: empty}
                self.assertEqual(
                    environment.from_string(expression).render(**partial).strip(), "False"
                )

    def test_sabotage_a_required_file_is_left_out_of_the_list(self) -> None:
        for name, path in (
            ("the signing key", "  - '{{ control_plane_lifecycle_signing_key_file }}'\n"),
            ("the database address", "  - '{{ control_plane_lifecycle_database_url_file }}'\n"),
            ("the mail login", "  - '{{ control_plane_lifecycle_smtp_password_file }}'\n"),
            ("the estate file", "  - '{{ control_plane_lifecycle_estate_file }}'\n"),
            ("the sink directory", "  - '{{ control_plane_sink_dir }}'\n"),
        ):
            with self.subTest(left_out=name):
                red = self.holds(vars_text=_changed(self.vars_text, path, ""))
                self.assertTrue(any("runs with" in finding for finding in red), red)

    def test_sabotage_one_file_is_enough_to_run(self) -> None:
        red = self.holds(
            vars_text=_changed(
                self.vars_text,
                "     == (control_plane_lifecycle_required_paths | length) }}",
                "     > 0 }}",
            )
        )
        self.assertTrue(any("runs with" in finding for finding in red), red)

    def test_sabotage_the_inputs_no_longer_count(self) -> None:
        red = self.holds(
            vars_text=_changed(
                self.vars_text,
                "  {{ (control_plane_lifecycle_inputs_set | ansible.builtin.bool)\n"
                "     and (control_plane_lifecycle_required_stats",
                "  {{ (true)\n     and (control_plane_lifecycle_required_stats",
            )
        )
        self.assertIn("the timer runs with the inputs not set", red)

    def test_sabotage_the_hold_task_loses_its_condition(self) -> None:
        old = (
            "    - control_plane_lifecycle_timer_stat.stat.exists\n"
            "    - not (control_plane_lifecycle_ready | ansible.builtin.bool)\n"
        )
        red = self.holds(sink_text=_changed(self.sink_text, old, old.replace("not (", "(")))
        self.assertTrue(any("the hold task runs" in finding for finding in red), red)

    def test_sabotage_the_start_task_ignores_the_condition(self) -> None:
        old = (
            "    - control_plane_lifecycle_timer_stat.stat.exists\n"
            "    - control_plane_lifecycle_ready | ansible.builtin.bool\n"
        )
        red = self.holds(
            sink_text=_changed(
                self.sink_text, old, "    - control_plane_lifecycle_timer_stat.stat.exists\n"
            )
        )
        self.assertTrue(any("the start task runs" in finding for finding in red), red)

    def test_the_handler_restarts_the_timer_only_while_it_is_meant_to_run(self) -> None:
        handler = _named(_tasks(_text(HANDLERS)))["Restart the demo lifecycle timer"]
        environment = _environment()
        for start_units, ready, runs in (
            (True, True, True),
            (True, False, False),
            (False, True, False),
        ):
            context: dict[str, object] = {
                "ansible_check_mode": False,
                "control_plane_start_units": start_units,
                "control_plane_lifecycle_ready": ready,
            }
            self.assertEqual(
                all(_truth(environment, c, context) for c in _when(handler)),
                runs,
                (start_units, ready),
            )
        # In check mode it never runs, whatever else is true.
        context = {
            "ansible_check_mode": True,
            "control_plane_start_units": True,
            "control_plane_lifecycle_ready": True,
        }
        self.assertFalse(all(_truth(environment, c, context) for c in _when(handler)))

    def test_the_timer_is_the_contracts(self) -> None:
        unit = _Unit(_text(TIMER))
        self.assertEqual(unit.lines("OnBootSec"), ["2min"])
        self.assertEqual(unit.lines("OnUnitInactiveSec"), ["60s"])
        self.assertEqual(
            unit.lines("Unit"), [str(_resolved_vars()["control_plane_lifecycle_service_name"])]
        )
        self.assertEqual(unit.lines("TimeoutStartSec"), [])
        self.assertEqual(_Unit(_text(WORKER)).lines("TimeoutStartSec"), ["1800"])


class WorkerMountTests(unittest.TestCase):
    """The worker mounts exactly its eight paths, publishes nothing, joins the stack's network."""

    def setUp(self) -> None:
        self.text = _text(WORKER)
        self.values = _resolved_vars()

    def test_the_shipped_unit_passes_every_check_of_the_contract(self) -> None:
        self.assertEqual(worker_findings(self.text, self.values), [])

    def test_the_eight_mounts_and_their_modes(self) -> None:
        mounts = mounts_of(parse_run(_Unit(self.text).exec_start()))
        self.assertEqual(
            sorted((m.target, m.read_only) for m in mounts),
            [
                ("/run/lifecycle/arrival-accounts", True),
                ("/run/lifecycle/break-glass", True),
                ("/run/lifecycle/broker-signing-key", True),
                ("/run/lifecycle/database-url", True),
                ("/run/lifecycle/estate.json", True),
                ("/run/lifecycle/smtp-password", True),
                ("/var/lib/demo-lifecycle", False),
                ("/var/lib/mail-sink", False),
            ],
        )

    def test_the_unit_is_one_pass_with_the_contracts_timeout(self) -> None:
        unit = _Unit(self.text)
        self.assertEqual(unit.lines("Type"), ["oneshot"])
        self.assertEqual(unit.lines("TimeoutStartSec"), ["1800"])
        self.assertEqual(unit.lines("Restart"), [])

    def test_sabotage_the_worker_publishes_a_port(self) -> None:
        anchor = "    --network control-plane_default \\\n"
        for name, replacement in (
            ("a port", anchor + "    -p 127.0.0.1:9000:9000 \\\n"),
            ("every port", anchor + "    -P \\\n"),
            ("the host network", "    --network host \\\n"),
        ):
            with self.subTest(sabotage=name):
                red = worker_findings(_changed(self.text, anchor, replacement), self.values)
                self.assertTrue(red, name)
        red = worker_findings(
            _changed(self.text, anchor, anchor + "    -p 127.0.0.1:9000:9000 \\\n"), self.values
        )
        self.assertTrue(any(finding.startswith("publishes") for finding in red), red)

    def test_sabotage_a_mount_is_added_taken_away_or_made_writable(self) -> None:
        key = (
            "    --mount type=bind,source=/etc/branchleft/demo-lifecycle/broker-signing-key,"
            "target=/run/lifecycle/broker-signing-key,readonly \\\n"
        )
        database = "/run/lifecycle/database-url,readonly \\\n"
        mail_sink_file = (
            "    --mount type=bind,"
            "source=/var/lib/branchleft/control-plane/journey/mail-sink-token,"
            "target=/run/t,readonly \\\n"
        )
        for name, text in (
            ("the signing key is taken away", _changed(self.text, key, "")),
            (
                "the database address is writable",
                _changed(self.text, database, "/run/lifecycle/database-url \\\n"),
            ),
            ("the read token is mounted", _changed(self.text, key, key + mail_sink_file)),
        ):
            with self.subTest(sabotage=name):
                self.assertTrue(worker_findings(text, self.values), name)
        red = worker_findings(_changed(self.text, key, key + mail_sink_file), self.values)
        self.assertTrue(any("which the worker may not" in finding for finding in red), red)

    def test_sabotage_a_condition_is_dropped(self) -> None:
        line = "ConditionPathExists=/etc/branchleft/demo-lifecycle/estate.json\n"
        red = worker_findings(_changed(self.text, line, ""), self.values)
        self.assertTrue(any("conditions are" in finding for finding in red), red)

    def test_sabotage_the_wrong_account_or_network_is_caught(self) -> None:
        red = worker_findings(
            _changed(self.text, "--user 10102:10100", "--user 10101:10100"), self.values
        )
        self.assertTrue(any("--user" in finding for finding in red), red)
        red = worker_findings(
            _changed(self.text, "--network control-plane_default", "--network bridge"), self.values
        )
        self.assertTrue(any("network is" in finding for finding in red), red)


class InputTests(unittest.TestCase):
    """The three public inputs: shapes, refusals, defaults and what is written from them."""

    def setUp(self) -> None:
        self.values = _resolved_vars()
        self.main = _named(_tasks(_text(MAIN_TASKS)))

    def accepts(self, name: str, value: object) -> bool:
        """Whether the role's refusal for one input lets the value through."""
        task = {
            "demo_lifecycle_broker_url": self.main[REFUSE_BROKER],
            "demo_lifecycle_owner_email": self.main[
                "Refuse an owner address that is set and is not one plain address"
            ],
            "demo_lifecycle_image_digest": self.main[REFUSE_DIGEST],
        }[name]
        context: dict[str, object] = {
            name: value,
            "control_plane_lifecycle_broker_url_pattern": self.values[
                "control_plane_lifecycle_broker_url_pattern"
            ],
            "control_plane_lifecycle_owner_email_pattern": self.values[
                "control_plane_lifecycle_owner_email_pattern"
            ],
            "control_plane_lifecycle_image_digest_pattern": self.values[
                "control_plane_lifecycle_image_digest_pattern"
            ],
        }
        environment = _environment()
        return all(_truth(environment, c, context) for c in _conditions(task))

    def test_good_addresses_and_empty_pass(self) -> None:
        for good in (
            "",
            BROKER_URL,
            "http://10.0.0.5:8443/api/v1",
            "http://172.16.0.9",
            "http://172.31.255.254:80",
            "http://192.168.1.20:18091/",
        ):
            with self.subTest(good=good):
                self.assertTrue(self.accepts("demo_lifecycle_broker_url", good))
        for good in ("", OWNER_EMAIL, "first.last+tag@mail.example.invalid"):
            with self.subTest(good=good):
                self.assertTrue(self.accepts("demo_lifecycle_owner_email", good))

    def test_a_value_an_environment_file_could_not_carry_is_refused_wherever_the_character_is(
        self,
    ) -> None:
        bad_characters = {
            "space": " ",
            "quote": '"',
            "apostrophe": "'",
            "backslash": "\\",
            "dollar": "$",
            "hash": "#",
            "newline": "\n",
        }
        urls = (
            "http://{}10.20.1.50:18091",
            "http://10.20.1.50:18091{}",
            "http://10.20.1.50:18091/a{}b",
            "http://10.20.1.50:18091/?{}",
        )
        emails = (
            "{}owner@example.invalid",
            "owner{}@example.invalid",
            "owner@example{}.invalid",
            "owner@example.invalid{}",
        )
        for template in (*urls, *emails):
            # With nothing in the place, the value is one the role accepts or refuses on its other
            # parts alone; only then is a refusal with the character in it the character's doing.
            name = (
                "demo_lifecycle_broker_url" if "http" in template else "demo_lifecycle_owner_email"
            )
            plain = template.format("")
            if "?" not in template and "{}10" not in template and "{}owner" not in template:
                self.assertTrue(self.accepts(name, plain), plain)
        for label, character in bad_characters.items():
            for template in urls:
                with self.subTest(input="url", character=label, template=template):
                    self.assertFalse(
                        self.accepts("demo_lifecycle_broker_url", template.format(character))
                    )
            for template in emails:
                with self.subTest(input="email", character=label, template=template):
                    self.assertFalse(
                        self.accepts("demo_lifecycle_owner_email", template.format(character))
                    )

    def test_a_credential_a_query_a_fragment_or_another_scheme_is_refused(self) -> None:
        for bad in (
            "ftp://10.20.1.50",
            "10.20.1.50:18091",
            "https://10.20.1.50:18091",
            "http://user@10.20.1.50",
            "http://10.20.1.50/?a=b",
            "http://10.20.1.50/#frag",
            "http://10.20.1.50:99999999",
            "http://",
            123,
            ["http://10.20.1.50"],
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.accepts("demo_lifecycle_broker_url", bad))
        for bad in (
            "owner",
            "@example.invalid",
            "owner@example",
            "a b@example.invalid",
            "o@e.invalid, p@e.invalid",
            7,
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.accepts("demo_lifecycle_owner_email", bad))

    def test_the_image_digest_is_sha256_and_64_lower_case_hex_digits(self) -> None:
        self.assertTrue(self.accepts("demo_lifecycle_image_digest", ""))
        self.assertTrue(self.accepts("demo_lifecycle_image_digest", DIGEST))
        for bad in (
            "a" * 64,
            "sha256:" + "a" * 63,
            "sha256:" + "a" * 65,
            "sha256:" + "A" * 64,
            "sha256:" + "g" * 64,
            DIGEST + "\n",
            f"ghcr.io/example/x@{DIGEST}",
            3,
            None,
            {"a": "b"},
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.accepts("demo_lifecycle_image_digest", bad))

    def test_sabotage_a_pattern_that_admits_a_dollar_is_caught(self) -> None:
        loose = str(self.values["control_plane_lifecycle_broker_url_pattern"]).replace(
            "[A-Za-z0-9._~/-]*", "[^ ]*"
        )
        self.assertNotEqual(loose, self.values["control_plane_lifecycle_broker_url_pattern"])
        self.assertTrue(re.match(loose, "http://10.20.1.50/$HOME"))
        self.assertFalse(
            re.match(
                str(self.values["control_plane_lifecycle_broker_url_pattern"]),
                "http://10.20.1.50/$HOME",
            )
        )

    def test_the_address_must_be_a_private_ipv4_address_never_a_loopback_or_a_name(self) -> None:
        for bad in (
            "http://127.0.0.1:18090",
            "http://127.1.2.3",
            "http://localhost:18090",
            "http://broker.example.invalid",
            "http://[::1]:18090",
            "http://0.0.0.0:18090",
            "http://8.8.8.8",
            "http://172.15.0.1",
            "http://172.32.0.1",
            "http://192.169.0.1",
            "http://11.0.0.1",
            "http://10.20.1.256",
            "http://10.20.1",
            "http://10.20.1.50.5",
            "http://169.254.1.1",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.accepts("demo_lifecycle_broker_url", bad))
        self.assertTrue(self.accepts("demo_lifecycle_broker_url", BROKER_URL))

    def test_sabotage_a_pattern_that_admits_a_loopback_is_caught(self) -> None:
        pattern = str(self.values["control_plane_lifecycle_broker_url_pattern"])
        self.assertIn("(10\\.", pattern)
        loose = pattern.replace("(10\\.", "(127\\.0\\.0\\.1|10\\.", 1)
        self.assertNotEqual(loose, pattern)
        self.assertTrue(re.match(loose, "http://127.0.0.1:18090"))
        self.assertFalse(re.match(pattern, "http://127.0.0.1:18090"))

    def test_the_refusals_come_before_the_first_write_and_name_the_input_never_a_value(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(MAIN_TASKS))]
        first_write = names.index("Create the host configuration directories of the control plane")
        for name, code, variable in (
            (REFUSE_BROKER, "demo-lifecycle-broker-url", "demo_lifecycle_broker_url"),
            (
                "Refuse an owner address that is set and is not one plain address",
                "demo-lifecycle-owner-email",
                "demo_lifecycle_owner_email",
            ),
            (REFUSE_DIGEST, "demo-lifecycle-image-digest", "demo_lifecycle_image_digest"),
        ):
            with self.subTest(refusal=name):
                self.assertLess(names.index(name), first_write)
                message = str(_mapping(self.main[name]["ansible.builtin.assert"])["fail_msg"])
                self.assertIn(f"control_plane[{code}]", message)
                self.assertIn(variable, message)
                self.assertNotIn("{{", message)
                self.assertIn("Nothing was written", message)

    def test_defaults_mirror_the_spec_and_every_default_is_empty(self) -> None:
        defaults = _mapping(_yaml(_text(DEFAULTS)))
        spec = _mapping(_mapping(_mapping(_yaml(_text(SPECS)))["argument_specs"])["main"])
        options = _mapping(spec["options"])
        for name in ("demo_lifecycle_broker_url", "demo_lifecycle_image_digest"):
            self.assertEqual(defaults[name], "", name)
            option = _mapping(options[name])
            self.assertEqual(option["default"], "", name)
            self.assertNotIn("no_log", option, f"{name} is public")
            self.assertNotIn("required", option)
        # The owner's address is a host input (ANS-16): no default anywhere, private, not required.
        owner = _mapping(options["demo_lifecycle_owner_email"])
        self.assertNotIn("demo_lifecycle_owner_email", defaults)
        self.assertNotIn("default", owner)
        self.assertNotIn("required", owner)
        self.assertIs(owner["no_log"], True)
        self.assertNotIn("demo_lifecycle_estate", options)
        self.assertNotIn("demo_lifecycle_estate", defaults)

    def test_the_environment_file_is_the_contracts_and_holds_no_secret_value(self) -> None:
        text = _text(VARS)
        rendered = (
            _environment()
            .from_string(str(self.values["control_plane_lifecycle_env_text"]))
            .render(
                demo_lifecycle_broker_url=BROKER_URL,
                control_plane_lifecycle_owner_email=OWNER_EMAIL,
            )
        )
        lines = [line for line in rendered.splitlines() if line and not line.startswith("#")]
        self.assertEqual(
            lines,
            [
                "LIFECYCLE_DATABASE_URL_FILE=/run/lifecycle/database-url",
                f"LIFECYCLE_BROKER_URL={BROKER_URL}",
                "LIFECYCLE_BROKER_KEY_FILE=/run/lifecycle/broker-signing-key",
                "LIFECYCLE_ESTATE_FILE=/run/lifecycle/estate.json",
                "LIFECYCLE_SINK_DIR=/var/lib/mail-sink",
                "LIFECYCLE_STATE_DIR=/var/lib/demo-lifecycle",
                "LIFECYCLE_SLOTS=1,2,3,4,5",
                f"OWNER_DUE_DILIGENCE_EMAIL={OWNER_EMAIL}",
                "LIFECYCLE_SMTP_HOST=mx1.branchleft.co.uk",
                "LIFECYCLE_SMTP_PORT=587",
                "LIFECYCLE_SMTP_USER=collector@trypublicpress.co.uk",
                "LIFECYCLE_SMTP_PASSWORD_FILE=/run/lifecycle/smtp-password",
                "LIFECYCLE_SMTP_SENDER=hello@trypublicpress.co.uk",
            ],
        )
        self.assertIn("{{ demo_lifecycle_broker_url }}", text)
        # The portal admits as many demos as the worker has places (#6128).
        # ghost-platform portal/data/src/demoStates.ts pins ADMITTED_DEMOS to the same number.
        portal_admitted_demos = 5
        slot_lines = [line for line in lines if line.startswith("LIFECYCLE_SLOTS=")]
        self.assertEqual(len(slot_lines), 1)
        self.assertEqual(len(slot_lines[0].split("=", 1)[1].split(",")), portal_admitted_demos)

    def test_the_two_files_are_written_only_when_all_three_inputs_are_set(self) -> None:
        tasks = _named(_tasks(_text(WORKER_TASKS)))
        environment = _environment()
        for name, mode in (
            ("Write the demo lifecycle worker's environment file from its three inputs", "0600"),
            (ESTATE_TASK, "0644"),
        ):
            task = tasks[name]
            conditions = _when(task)
            for inputs_set in (True, False):
                context = {"control_plane_lifecycle_inputs_set": inputs_set}
                self.assertEqual(
                    all(_truth(environment, c, context) for c in conditions), inputs_set
                )
            copy = _args(task, "copy")
            self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "root", mode))
        env_task = tasks["Write the demo lifecycle worker's environment file from its three inputs"]
        self.assertIs(env_task["diff"], False)
        # It holds the owner's private address, so the result of the task is not logged either.
        self.assertIs(env_task["no_log"], True)

    def test_the_estate_is_written_as_sorted_json_that_reads_back_equal(self) -> None:
        task = _named(_tasks(_text(WORKER_TASKS)))[ESTATE_TASK]
        estate = _derived_estate()
        content = (
            _environment()
            .from_string(str(_args(task, "copy")["content"]))
            .render(control_plane_lifecycle_estate=estate)
        )
        self.assertTrue(content.endswith("}\n"))
        self.assertEqual(json.loads(content), estate)
        shuffled = dict(reversed(list(estate.items())))
        again = (
            _environment()
            .from_string(str(_args(task, "copy")["content"]))
            .render(control_plane_lifecycle_estate=shuffled)
        )
        self.assertEqual(content, again)


class EstateDerivationTests(unittest.TestCase):
    """The estate is read from where the repository holds each field, never typed for the host.

    Each control is shown to hold on the files as shipped and to fail, naming what broke, on a copy
    with one change. A change that finds nothing to replace would pass for the wrong reason, so each
    first asserts that it landed.
    """

    def setUp(self) -> None:
        self.vars_text = _text(VARS)
        self.env_text = BROKER_ENV_TEMPLATE.read_text(encoding="utf-8")
        self.slot_text = SLOT_PROGRAM.read_text(encoding="utf-8")
        self.router_text = ROUTER_PROGRAM.read_text(encoding="utf-8")
        self.main = _named(_tasks(_text(WORKER_TASKS)))

    @staticmethod
    def _assignments(text: str) -> dict[str, str]:
        """Return the NAME=value lines or NAME = value lines of a file, read apart from the role."""
        found: dict[str, str] = {}
        for line in text.splitlines():
            match = re.match(r"^([A-Z_]+) ?= ?(.+)$", line)
            if match:
                found[match.group(1)] = match.group(2).strip().strip('"')
        return found

    def _sources_give_in_full(self, estate: Mapping[str, object]) -> bool:
        """Whether the role's own refusal lets this estate through."""
        context: dict[str, object] = {
            "control_plane_lifecycle_estate": estate,
            "control_plane_lifecycle_estate_image_pattern": _resolved_vars(self.vars_text)[
                "control_plane_lifecycle_estate_image_pattern"
            ],
        }
        environment = _environment()
        return all(_truth(environment, c, context) for c in _conditions(self.main[REFUSE_ESTATE]))

    def test_the_estate_is_what_the_sources_say(self) -> None:
        env = self._assignments(self.env_text)
        slot = self._assignments(self.slot_text)
        router = self._assignments(self.router_text)
        estate = _derived_estate()
        self.assertEqual(
            estate["zones"],
            {
                "demoZone": env["BROKER_DEMO_ZONE"],
                "platformZone": env["BROKER_PLATFORM_ZONE"],
                "ownedDomains": env["BROKER_OWNED_DOMAINS"].split(","),
                "demoMailDomain": env["BROKER_DEMO_MAIL_DOMAIN"],
            },
        )
        self.assertEqual(estate["image"], f"{slot['SLOT_IMAGE_NAME']}@{DIGEST}")
        self.assertEqual(estate["appHostIp"], DEMO_HOST["app_host_ip"])
        self.assertEqual(estate["uidBase"], int(slot["UID_BASE"]))
        self.assertEqual(estate["appPortBase"], int(router["APP_PORT_BASE"]))
        self.assertEqual(estate["healthPortBase"], int(router["HEALTH_PORT_BASE"]))
        self.assertTrue(self._sources_give_in_full(estate))

    def test_each_field_with_a_source_follows_it(self) -> None:
        base = _derived_estate()
        for name, source, old, new, field in (
            (
                "the demo zone",
                BROKER_ENV_TEMPLATE,
                "\nBROKER_DEMO_ZONE=",
                "\nBROKER_DEMO_ZONE=x.",
                "zones",
            ),
            (
                "the platform zone",
                BROKER_ENV_TEMPLATE,
                "\nBROKER_PLATFORM_ZONE=",
                "\nBROKER_PLATFORM_ZONE=y.",
                "zones",
            ),
            (
                "the owned domains",
                BROKER_ENV_TEMPLATE,
                "\nBROKER_OWNED_DOMAINS=",
                "\nBROKER_OWNED_DOMAINS=z.",
                "zones",
            ),
            (
                "the mail domain",
                BROKER_ENV_TEMPLATE,
                "\nBROKER_DEMO_MAIL_DOMAIN=",
                "\nBROKER_DEMO_MAIL_DOMAIN=w.",
                "zones",
            ),
            ("the user id base", SLOT_PROGRAM, "UID_BASE = 30001", "UID_BASE = 41001", "uidBase"),
            (
                "the app port base",
                ROUTER_PROGRAM,
                "APP_PORT_BASE = 9300",
                "APP_PORT_BASE = 9500",
                "appPortBase",
            ),
            (
                "the health port base",
                ROUTER_PROGRAM,
                "HEALTH_PORT_BASE = 10100",
                "HEALTH_PORT_BASE = 10300",
                "healthPortBase",
            ),
            (
                "the image name",
                SLOT_PROGRAM,
                'SLOT_IMAGE_NAME = "ghcr.io/',
                'SLOT_IMAGE_NAME = "reg.example/',
                "image",
            ),
        ):
            with self.subTest(source=name):
                text = source.read_text(encoding="utf-8")
                changed = _changed(text, old, new)
                moved = _derived_estate(files={source: changed})
                self.assertNotEqual(moved[field], base[field])
                self.assertEqual(
                    {k: v for k, v in moved.items() if k != field},
                    {k: v for k, v in base.items() if k != field},
                )
        moved = _derived_estate(hosts=[{**DEMO_HOST, "app_host_ip": "10.20.7.7"}])
        self.assertEqual(moved["appHostIp"], "10.20.7.7")

    def test_the_demo_host_is_the_one_of_kind_demo(self) -> None:
        tenant = {"slug": "app1", "kind": "tenant", "app_host_ip": "10.20.1.100"}
        environment = _environment()
        expression = str(_written("control_plane_lifecycle_demo_hosts", self.vars_text))
        for listed, wanted in (
            ([tenant, DEMO_HOST], [DEMO_HOST]),
            ([tenant], []),
            ([], []),
            ([DEMO_HOST, DEMO_HOST], [DEMO_HOST, DEMO_HOST]),
        ):
            with self.subTest(listed=listed):
                text = environment.from_string(expression).render(mail_collector_hosts=listed)
                self.assertEqual(_native(text), wanted)
        # The play may not define the list at all.
        self.assertEqual(
            _native(environment.from_string(expression).render(mail_collector_hosts=None)), []
        )

    def test_a_source_that_gives_nothing_stops_the_run(self) -> None:
        # Ansible gives None when a regex has no match. The run stops either when the render raises
        # on that None, or when the role's own refusal is not met.
        def run_stops(files: Mapping[Path, str]) -> bool:
            try:
                return not self._sources_give_in_full(_derived_estate(files=files))
            except (UndefinedError, TypeError):
                return True

        for name, source, line in (
            ("the demo zone", BROKER_ENV_TEMPLATE, "BROKER_DEMO_ZONE="),
            ("the owned domains", BROKER_ENV_TEMPLATE, "BROKER_OWNED_DOMAINS="),
            ("the user id base", SLOT_PROGRAM, "UID_BASE = "),
            ("the app port base", ROUTER_PROGRAM, "APP_PORT_BASE = "),
            ("the health port base", ROUTER_PROGRAM, "HEALTH_PORT_BASE = "),
            ("the image name", SLOT_PROGRAM, "SLOT_IMAGE_NAME = "),
        ):
            with self.subTest(source=name):
                text = source.read_text(encoding="utf-8")
                cut = _changed(text, line, "# gone ")
                self.assertTrue(run_stops({source: cut}), name)
        self.assertTrue(self._sources_give_in_full(_derived_estate()))
        self.assertFalse(
            self._sources_give_in_full(_derived_estate(hosts=[{**DEMO_HOST, "app_host_ip": ""}]))
        )

    def test_sabotage_a_typed_value_where_a_source_exists_is_caught(self) -> None:
        written = _mapping(_written("control_plane_lifecycle_estate", self.vars_text))
        for field in READ_FIELDS:
            with self.subTest(field=field):
                self.assertIn("lookup", self.vars_text)
                self.assertTrue(self._reads(written[field]), field)
        typed = _changed(
            self.vars_text,
            "  appHostIp: '{{ (control_plane_lifecycle_demo_hosts | first).app_host_ip }}'\n",
            "  appHostIp: 10.20.1.60\n",
        )
        red = _mapping(_written("control_plane_lifecycle_estate", typed))
        self.assertFalse(self._reads(red["appHostIp"]))

    @staticmethod
    def _reads(value: object) -> bool:
        """Whether a field's expression is a read of another value, with no literal of its own."""
        if isinstance(value, Mapping):
            return all(EstateDerivationTests._reads(item) for item in value.values())
        return isinstance(value, str) and "{{" in value and "control_plane_lifecycle_" in value

    def test_the_bases_equal_the_pinned_brokers_own_defaults(self) -> None:
        """The demo host's programs and the broker release it runs allocate slots the same way."""
        version = str(
            _mapping(_yaml(BROKER_DEFAULTS.read_text(encoding="utf-8")))[
                "broker_deploy_release_version"
            ]
        )
        release = (BROKER_RELEASES / version / "broker.mjs").read_text(encoding="utf-8")
        defaults = {
            name: int(match.group(1))
            for name in ("UID_BASE", "APP_PORT_BASE", "HEALTH_PORT_BASE")
            if (match := re.search(rf"^var DEFAULT_{name} = ([0-9]+);$", release, re.MULTILINE))
        }
        self.assertEqual(len(defaults), 3, defaults)
        estate = _derived_estate()
        self.assertEqual(defaults["UID_BASE"], estate["uidBase"])
        self.assertEqual(defaults["APP_PORT_BASE"], estate["appPortBase"])
        self.assertEqual(defaults["HEALTH_PORT_BASE"], estate["healthPortBase"])
        # The broker's own environment file does not set a base, so the release default is the one.
        self.assertNotIn("BROKER_UID_BASE", self.env_text)
        self.assertNotIn("BROKER_APP_PORT_BASE", self.env_text)
        self.assertNotIn("BROKER_HEALTH_PORT_BASE", self.env_text)

    def test_the_constants_are_the_posture_the_first_demo_was_started_with(self) -> None:
        estate = _derived_estate()
        self.assertEqual(
            {key: estate[key] for key in ("dataRoot", "spoolRoot", "mail", "limits", "caps")},
            {
                "dataRoot": "/data",
                "spoolRoot": "/var/spool",
                "mail": {"ceiling": 20, "estateCeiling": 100},
                "limits": {"membersCap": None, "staffCap": None},
                "caps": {"cpus": "1.0", "cpuShares": 512, "pidsLimit": 256, "nofile": 4096},
            },
        )
        # A mail ceiling of a slot may not pass the estate's: the descriptor's own rule.
        mail = _mapping(estate["mail"])
        self.assertLessEqual(int(str(mail["ceiling"])), int(str(mail["estateCeiling"])))

    def test_the_owners_address_is_never_a_value_in_the_repository(self) -> None:
        """It is a host input, as the demo host's broker address is: private, and typed once."""
        owner_vars = (ROLE.parents[1] / "owner_vars" / "ops1.yml").read_text(encoding="utf-8")
        self.assertNotIn("demo_lifecycle_owner_email", owner_vars)
        defaults = _mapping(_yaml(_text(DEFAULTS)))
        self.assertNotIn("demo_lifecycle_owner_email", defaults)


def _render(value: object, values: Mapping[str, object]) -> str:
    """Return a string of the role with its variables filled in from vars/main.yml."""
    return _environment().from_string(str(value)).render(**values)


def _worker_task(name: str) -> Mapping[str, object]:
    """Return one task of the worker's task file by name."""
    return _named(_tasks(_text(WORKER_TASKS)))[name]


class SecretCopyTests(unittest.TestCase):
    """The worker reads two secrets by its own uid, from copies; the originals are never touched."""

    ACCOUNT = "demo-lifecycle"

    @staticmethod
    def findings(
        *, tasks_text: str | None = None, vars_text: str | None = None, unit: str | None = None
    ) -> list[str]:
        """Return every way a copy is readable by more than the worker, or an original is hit."""
        values = _resolved_vars(vars_text)
        found: list[str] = []
        task = _named(_tasks(tasks_text or _text(WORKER_TASKS)))[COPY_TASK]
        copy = _args(task, "copy")
        if copy.get("remote_src") is not True:
            found.append("the copy is not made on the host")
        owner = values["control_plane_lifecycle_secret_copy_owner"]
        group = values["control_plane_lifecycle_secret_copy_group"]
        mode = values["control_plane_lifecycle_secret_copy_mode"]
        if (copy.get("owner"), copy.get("group"), copy.get("mode")) != (
            "{{ control_plane_lifecycle_secret_copy_owner }}",
            "{{ control_plane_lifecycle_secret_copy_group }}",
            "{{ control_plane_lifecycle_secret_copy_mode }}",
        ):
            found.append("the copy does not take its owner, group and mode from the constants")
        if owner != SecretCopyTests.ACCOUNT:
            found.append(f"the copy's owner is {owner}, not the worker's account")
        if group != "root":
            found.append(f"the copy's group is {group}: only root may be the group")
        if mode != "0400":
            found.append(f"the copy's mode is {mode}, not 0400")
        if task.get("no_log") is not True:
            found.append("the copy prints its task")
        if task.get("diff") is not False:
            found.append("the copy shows its diff")
        sources = {
            str(_mapping(c)["source"])
            for c in _items(values["control_plane_lifecycle_secret_copies"])
        }
        destinations = {
            str(_mapping(c)["dest"])
            for c in _items(values["control_plane_lifecycle_secret_copies"])
        }
        if sources & destinations:
            found.append("a copy's destination is an original")
        text = tasks_text or _text(WORKER_TASKS)
        for flat in _flat(_tasks(text)):
            for module in ("file", "copy", "lineinfile", "replace", "template"):
                args = flat.get(f"ansible.builtin.{module}")
                if not isinstance(args, Mapping):
                    continue
                target = str(args.get("path", args.get("dest", "")))
                if "item." in target:
                    continue
                target = _render(target, values)
                if target in sources or target == str(
                    values["control_plane_lifecycle_signing_key_file"]
                ):
                    found.append(f"{flat.get('name')} writes {target}, which is not this role's")
        if unit is not None:
            for source in sources:
                if source in unit:
                    found.append(f"the unit names the original {source}")
        return found

    def test_the_shipped_files_pass(self) -> None:
        self.assertEqual(self.findings(unit=_text(WORKER)), [])

    def test_the_two_secrets_are_the_ones_the_worker_reads(self) -> None:
        copies = _items(_resolved_vars()["control_plane_lifecycle_secret_copies"])
        pairs = {str(_mapping(c)["source"]): str(_mapping(c)["dest"]) for c in copies}
        self.assertEqual(
            pairs,
            {
                "/etc/branchleft/control-plane/provisioner-database-url": (
                    "/etc/branchleft/demo-lifecycle/database-url"
                ),
                "/etc/branchleft/sealed/collector-smtp-password": (
                    "/etc/branchleft/demo-lifecycle/smtp-password"
                ),
            },
        )

    def test_the_worker_takes_nothing_from_the_portals_mail_password_file(self) -> None:
        values = _resolved_vars()
        portal = str(values["control_plane_portal_support_password_file"])
        copies = _items(values["control_plane_lifecycle_secret_copies"])
        for copy in copies:
            self.assertNotIn(portal, [str(v) for v in _mapping(copy).values()])
        self.assertNotIn(portal, _text(WORKER))

    def test_a_copy_is_made_only_from_an_original_that_exists_and_holds_a_value(self) -> None:
        task = _worker_task(COPY_TASK)
        environment = _environment()
        conditions = _when(task)
        for present, exists, size, expected in (
            (True, True, 40, True),
            (True, True, 0, False),
            (True, False, 0, False),
            (False, True, 40, False),
        ):
            context: dict[str, object] = {
                "control_plane_lifecycle_account_present": present,
                "item": {"stat": {"exists": exists, "size": size}},
            }
            with self.subTest(present=present, exists=exists, size=size):
                self.assertEqual(all(_truth(environment, c, context) for c in conditions), expected)

    def test_sabotage_the_copy_is_readable_by_the_sink_group_or_by_everyone(self) -> None:
        text = _text(VARS)
        for name, old, new in (
            (
                "the sink group",
                "control_plane_lifecycle_secret_copy_group: root",
                "control_plane_lifecycle_secret_copy_group: mailsink",
            ),
            (
                "group read",
                "control_plane_lifecycle_secret_copy_mode: '0400'",
                "control_plane_lifecycle_secret_copy_mode: '0440'",
            ),
            (
                "world read",
                "control_plane_lifecycle_secret_copy_mode: '0400'",
                "control_plane_lifecycle_secret_copy_mode: '0444'",
            ),
            (
                "the reader's account",
                "control_plane_lifecycle_secret_copy_owner: demo-lifecycle",
                "control_plane_lifecycle_secret_copy_owner: sink-reader",
            ),
        ):
            with self.subTest(sabotage=name):
                red = self.findings(vars_text=_changed(text, old, new))
                self.assertTrue(red, name)

    def test_sabotage_the_copy_prints_or_shows_its_content(self) -> None:
        text = _text(WORKER_TASKS)
        loop = "  loop: '{{ control_plane_lifecycle_secret_sources.results }}'"
        anchor = "  diff: false\n  no_log: true\n" + loop
        for name, new in (
            (
                "no_log removed",
                "  diff: false\n  loop: '{{ control_plane_lifecycle_secret_sources.results }}'",
            ),
            (
                "diff shown",
                "  no_log: true\n  loop: '{{ control_plane_lifecycle_secret_sources.results }}'",
            ),
        ):
            with self.subTest(sabotage=name):
                self.assertTrue(self.findings(tasks_text=_changed(text, anchor, new)), name)

    def test_sabotage_the_unit_mounts_an_original(self) -> None:
        unit = _text(WORKER)
        original = "/etc/branchleft/control-plane/provisioner-database-url"
        mutated = _changed(
            unit, "source=/etc/branchleft/demo-lifecycle/database-url,", f"source={original},"
        )
        self.assertTrue(self.findings(unit=mutated))
        red = worker_findings(mutated, _resolved_vars())
        self.assertTrue(any(original in finding for finding in red), red)

    def test_sabotage_the_role_makes_or_changes_the_signing_key(self) -> None:
        text = _text(WORKER_TASKS)
        key = (
            "- name: Make the demo lifecycle worker's configuration directory\n"
            "  ansible.builtin.file:\n"
            "    path: '{{ control_plane_lifecycle_config_dir }}'\n"
        )
        added = _changed(
            text,
            key,
            "- name: Hand the signing key to the worker\n"
            "  ansible.builtin.file:\n"
            "    path: '{{ control_plane_lifecycle_signing_key_file }}'\n"
            "    owner: demo-lifecycle\n\n" + key,
        )
        red = self.findings(tasks_text=added)
        self.assertTrue(any("not this role's" in finding for finding in red), red)

    def test_the_signing_key_is_only_a_condition_of_the_unit_and_of_the_timer(self) -> None:
        values = _resolved_vars()
        key = str(values["control_plane_lifecycle_signing_key_file"])
        self.assertEqual(key, "/etc/branchleft/demo-lifecycle/broker-signing-key")
        self.assertIn(f"ConditionPathExists={key}", _text(WORKER))
        self.assertIn(
            key, [str(p) for p in _items(values["control_plane_lifecycle_required_paths"])]
        )

    def test_the_configuration_directory_is_root_owned_and_not_group_writable(self) -> None:
        task = _worker_task("Make the demo lifecycle worker's configuration directory")
        file = _args(task, "file")
        self.assertEqual((file["owner"], file["group"], file["mode"]), ("root", "root", "0700"))

    def test_the_configuration_directory_mode_is_exactly_0700(self) -> None:
        # A copy of a secret is written into this directory. Any other mode lets another account
        # reach a new copy before its own mode is set, so only 0700 passes.
        task = _worker_task("Make the demo lifecycle worker's configuration directory")
        self.assertEqual(str(_args(task, "file")["mode"]), "0700")


class WorkerUnitFileTests(unittest.TestCase):
    """The worker's service and timer are static files that agree with the constants."""

    def test_no_unit_is_a_template_and_the_tasks_copy_each_from_files(self) -> None:
        for path in (WORKER, TIMER):
            text = _text(path)
            self.assertNotIn("{{", text, path.name)
            self.assertNotIn("{%", text, path.name)
        tasks = _tasks(_text(WORKER_TASKS))
        sources = sorted(
            str(_args(task, "copy")["src"])
            for task in tasks
            if "ansible.builtin.copy" in task
            and "src" in _args(task, "copy")
            and "remote_src" not in _args(task, "copy")
        )
        # The lifecycle pair, and the reaper's and stop worker's pairs copied from it
        # (test_demo_reaper_units), and the trial reminder's and trial ended notice's pairs
        # (test_trial_mail_units).
        self.assertEqual(
            sources,
            sorted(
                [
                    "branchleft-demo-lifecycle.service",
                    "branchleft-demo-lifecycle.timer",
                    "branchleft-demo-reaper.service",
                    "branchleft-demo-reaper.timer",
                    "branchleft-demo-stop.service",
                    "branchleft-demo-stop.timer",
                    "branchleft-trial-ended.service",
                    "branchleft-trial-ended.timer",
                    "branchleft-trial-reminder.service",
                    "branchleft-trial-reminder.timer",
                ]
            ),
        )
        self.assertFalse(any("ansible.builtin.template" in task for task in tasks))
        for task in tasks:
            copy = _mapping(task.get("ansible.builtin.copy", {}))
            if "src" in copy and "remote_src" not in copy:
                self.assertEqual(
                    (copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0644")
                )
                self.assertNotIn("diff", task, "the worker's units show their diff")

    def test_the_ids_in_the_unit_are_the_roles_constants(self) -> None:
        values = _resolved_vars()
        account = _mapping(values["control_plane_lifecycle_account"])
        self.assertEqual((account["name"], account["uid"]), ("demo-lifecycle", 10102))
        self.assertIn(f"--user {account['uid']}:{values['control_plane_sink_gid']}", _text(WORKER))

    def test_the_paths_in_the_unit_are_the_roles_constants(self) -> None:
        values = _resolved_vars()
        worker = _text(WORKER)
        for name in (
            *REQUIRED_PATH_NAMES,
            "control_plane_lifecycle_state_dir",
            "control_plane_lifecycle_env_file",
        ):
            self.assertIn(str(values[name]), worker, name)
        self.assertEqual(values["control_plane_sink_unit_dir"], "/etc/systemd/system")
        self.assertIn(str(values["control_plane_lifecycle_service_name"]), _text(TIMER))

    def test_the_unit_takes_the_image_the_deploy_wrapper_pinned(self) -> None:
        record = str(_resolved_vars()["control_plane_image_record"])
        self.assertEqual(_Unit(_text(WORKER)).lines("EnvironmentFile"), [record])
        self.assertEqual(parse_run(_Unit(_text(WORKER)).exec_start()).image, "${IMAGE}")

    def test_neither_unit_has_a_line_the_plan_scan_would_withhold(self) -> None:
        pattern = re.compile(
            r"(passw(or)?d|passphrase|secret|token|api[_-]?key|private[_-]?key|credential)"
            r'[A-Za-z0-9_.-]*"?\s*[:=]\s*"?[^\s"]{4,}',
            re.IGNORECASE | re.ASCII,
        )
        for path in (WORKER, TIMER):
            self.assertFalse(
                any(pattern.search(line) for line in _text(path).splitlines()), path.name
            )

    def test_the_unit_refuses_to_pull_and_a_unit_without_it_is_red(self) -> None:
        values = _resolved_vars()
        text = _text(WORKER)
        self.assertEqual(worker_findings(text, values), [])
        for name, replacement in (("it is dropped", ""), ("it says always", "--pull always ")):
            with self.subTest(sabotage=name):
                red = worker_findings(_changed(text, "--pull never ", replacement), values)
                self.assertTrue(any("--pull" in finding for finding in red), red)

    def test_the_unit_switches_the_health_check_off_and_a_unit_without_it_is_red(self) -> None:
        values = _resolved_vars()
        text = _text(WORKER)
        self.assertEqual(worker_findings(text, values), [])
        red = worker_findings(_changed(text, "--no-healthcheck ", ""), values)
        self.assertTrue(any("--no-healthcheck" in finding for finding in red), red)

    def test_the_timer_handler_leaves_check_mode_alone_and_red_without_the_guard(self) -> None:
        text = _text(HANDLERS)
        self.assertEqual(handler_findings(text), [])
        anchor = "{{ control_plane_lifecycle_timer_name }}'\n    state: restarted\n  when:\n"
        red = handler_findings(_changed(text, anchor + "    - not ansible_check_mode\n", anchor))
        self.assertEqual(red, ["Restart the demo lifecycle timer may run in check mode"])


class WorkerAccountTests(unittest.TestCase):
    """The account is made at a fixed id, system, with no login and no home, in the sink group."""

    def test_the_account(self) -> None:
        user = _args(_worker_task("Create the worker's account at its fixed id"), "user")
        self.assertEqual(user["name"], "{{ control_plane_lifecycle_account.name }}")
        self.assertEqual(user["uid"], "{{ control_plane_lifecycle_account.uid }}")
        self.assertEqual(user["group"], "{{ control_plane_sink_group }}")
        self.assertIs(user["system"], True)
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["shell"], "{{ control_plane_sink_shell }}")
        self.assertEqual(user["home"], "/nonexistent")
        self.assertNotIn("groups", user)
        self.assertNotIn("password", user)

    def test_a_held_name_or_id_is_refused_and_the_right_one_is_not(self) -> None:
        refusal = _worker_task(REFUSE_ACCOUNT)
        environment = _environment()
        right = ["demo-lifecycle", "10102", "10100", "", "/nonexistent", "/usr/sbin/nologin"]

        def passes(entry: object) -> bool:
            context: dict[str, object] = {
                "item": {"item": {"name": "demo-lifecycle", "id": 10102}},
                "control_plane_lifecycle_entry": entry,
                "control_plane_sink_gid": 10100,
                "control_plane_sink_shell": "/usr/sbin/nologin",
            }
            return all(_truth(environment, c, context) for c in _conditions(refusal))

        self.assertTrue(passes(None))
        self.assertTrue(passes(right))
        for name, entry in (
            ("another uid", [right[0], "999", *right[2:]]),
            ("another primary group", [*right[:2], "999", *right[3:]]),
            ("a login shell", [*right[:5], "/bin/bash"]),
        ):
            with self.subTest(held=name):
                self.assertFalse(passes(entry))

    def test_the_lookup_and_the_refusal_come_before_the_account_is_created(self) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(WORKER_TASKS))]
        self.assertLess(
            names.index("Look up the worker's account by name before it is made"),
            names.index(REFUSE_ACCOUNT),
        )
        self.assertLess(
            names.index(REFUSE_ACCOUNT),
            names.index("Create the worker's account at its fixed id"),
        )

    def test_the_refusal_names_the_account_and_nothing_secret(self) -> None:
        message = str(_mapping(_worker_task(REFUSE_ACCOUNT)["ansible.builtin.assert"])["fail_msg"])
        self.assertIn("control_plane[lifecycle-id-held]", message)
        self.assertNotIn("password", message.lower())


class WorkerOrderTests(unittest.TestCase):
    """Where the worker's tasks sit, and what restarts what."""

    IMPORT = "Put the demo lifecycle worker on the host"

    def test_the_worker_comes_after_the_reader_and_before_the_nextcloud_comparison(self) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(MAIN_TASKS))]
        imported = names.index(self.IMPORT)
        self.assertLess(names.index("Put the mail sink reader on the host"), imported)
        self.assertLess(
            imported, names.index("Record Nextcloud after the deploy and fail if it changed")
        )
        task = _tasks(_text(MAIN_TASKS))[imported]
        self.assertEqual(task["ansible.builtin.import_tasks"], "_demo_lifecycle_worker.yml")

    def test_the_order_inside_the_file(self) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(WORKER_TASKS))]
        order = [
            "Create the worker's account at its fixed id",
            "Make the demo lifecycle worker's configuration directory",
            REFUSE_ESTATE,
            ESTATE_TASK,
            COPY_TASK,
            "Look at each file and directory the demo lifecycle worker's pass reads",
            "Install the demo lifecycle worker's timer",
            "Load the worker's units before they are handled",
            "Enable and start the demo lifecycle timer when its inputs and files are all there",
        ]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_every_systemd_task_waits_for_the_switch_that_leaves_systemd_alone(self) -> None:
        for task in [*_tasks(_text(WORKER_TASKS)), *_tasks(_text(HANDLERS))]:
            if "ansible.builtin.systemd_service" in task and "daemon_reload" not in _args(
                task, "systemd_service"
            ):
                self.assertIn(
                    "control_plane_start_units | ansible.builtin.bool", _when(task), task["name"]
                )

    def test_the_unit_changes_notify_a_reload_and_the_matching_restart(self) -> None:
        self.assertEqual(
            _worker_task("Install the demo lifecycle worker's unit")["notify"],
            "Reload systemd manager",
        )
        self.assertEqual(
            _worker_task("Install the demo lifecycle worker's timer")["notify"],
            ["Reload systemd manager", "Restart the demo lifecycle timer"],
        )
        self.assertIn("Restart the demo lifecycle timer", _named(_tasks(_text(HANDLERS))))

    def test_no_task_runs_a_program_removes_a_file_or_prints_a_secret(self) -> None:
        forbidden = {"command", "shell", "script", "raw", "slurp", "lineinfile", "fetch"}
        for task in _tasks(_text(WORKER_TASKS)):
            modules = {key.rsplit(".", 1)[-1] for key in task if key.startswith("ansible.builtin.")}
            self.assertEqual(modules & forbidden, set(), task["name"])
            file = task.get("ansible.builtin.file")
            if isinstance(file, Mapping):
                self.assertNotEqual(file.get("state"), "absent", task["name"])
        # The task that handles a secret says so, and so does the one that writes the owner's
        # private address; no other task does.
        no_log = [
            str(task["name"]) for task in _tasks(_text(WORKER_TASKS)) if task.get("no_log") is True
        ]
        self.assertEqual(
            no_log,
            [
                KEY_TASK,
                PUBLISH_KEY_TASK,
                "Write the demo lifecycle worker's environment file from its three inputs",
                COPY_TASK,
                "Write the trial mail list the worker reads, empty unless the switch is listed",
            ],
        )


class OwnKeyTaskTests(unittest.TestCase):
    """The worker's own request-signing key: on by default, made and kept by the module, and its
    public half alone published. Neither task may show or log a value."""

    def test_the_switch_is_on_by_default_in_the_defaults_and_the_argument_spec(self) -> None:
        self.assertIn("control_plane_lifecycle_own_key_enabled: true\n", _text(DEFAULTS))
        spec = _text(SPECS).split("control_plane_lifecycle_own_key_enabled:", 1)
        self.assertEqual(2, len(spec), "the switch must be in meta/argument_specs.yml")
        block = re.split(r"\n {6}\S", spec[1], maxsplit=1)[0]
        self.assertIn("type: bool", block)
        self.assertIn("default: true", block)

    def test_the_key_task_is_made_by_the_module_for_the_worker_and_only_when_on(self) -> None:
        task = _worker_task(KEY_TASK)
        self.assertIn("control_plane_lifecycle_own_key_enabled | ansible.builtin.bool", _when(task))
        args = _mapping(task["control_plane_lifecycle_key"])
        self.assertEqual(args["path"], "{{ control_plane_lifecycle_signing_key_file }}")
        self.assertEqual(args["uid"], "{{ control_plane_lifecycle_account.uid }}")
        self.assertEqual(args["gid"], 0)

    def test_the_publish_task_is_on_only_with_a_value_and_publishes_the_public_half_alone(
        self,
    ) -> None:
        task = _worker_task(PUBLISH_KEY_TASK)
        self.assertIn("control_plane_lifecycle_own_key_enabled | ansible.builtin.bool", _when(task))
        self.assertIn(
            "control_plane_lifecycle_own_key.public_hex | default('') | length > 0", _when(task)
        )
        args = _args(task, "copy")
        self.assertEqual(args["content"], "{{ control_plane_lifecycle_own_key.public_hex }}\n")
        self.assertEqual(args["dest"], "{{ control_plane_lifecycle_request_public_file }}")
        self.assertEqual(
            (args["owner"], args["group"], str(args["mode"])), ("root", "root", "0644")
        )

    def test_both_key_tasks_are_no_log_and_show_no_diff(self) -> None:
        for name in (KEY_TASK, PUBLISH_KEY_TASK):
            with self.subTest(name):
                task = _worker_task(name)
                self.assertIs(task.get("no_log"), True)
                self.assertIs(task.get("diff"), False)

    def test_the_public_path_is_the_one_host_look_reads(self) -> None:
        self.assertIn(
            "control_plane_lifecycle_request_public_file: /etc/branchleft/broker-request-key.pub\n",
            _text(VARS),
        )


if __name__ == "__main__":
    unittest.main()
