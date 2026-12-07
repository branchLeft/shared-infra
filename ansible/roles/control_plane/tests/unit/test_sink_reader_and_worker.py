"""Unit tests for the mail sink reader and the demo lifecycle worker, this host's side.

The role puts three accounts' worth of ids, a shared directory, a token's group and three static
unit files on the control-plane host. The controls in it are safety controls: who may read the
sink's read token, what each container may reach and publish, and when the worker's timer may run.
Each one is proven here by sabotage, in the same run: the check is shown to pass on the files as
shipped, then shown to fail, naming its mechanism, on a copy of the files with that one mechanism
broken.

A check that only passes proves nothing, so every sabotage below first asserts that the change it
makes landed in the text (a replacement that finds nothing would pass for the wrong reason).
"""

import json
import re
import shlex
import unittest
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from jinja2 import Environment, StrictUndefined, UndefinedError
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
MAIN_TASKS = ROLE / "tasks" / "main.yml"
SINK_TASKS = ROLE / "tasks" / "_sink_reader_and_lifecycle_worker.yml"
VARS = ROLE / "vars" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
HANDLERS = ROLE / "handlers" / "main.yml"
SPECS = ROLE / "meta" / "argument_specs.yml"
READER = ROLE / "files" / "branchleft-sink-reader.service"
WORKER = ROLE / "files" / "branchleft-demo-lifecycle.service"
TIMER = ROLE / "files" / "branchleft-demo-lifecycle.timer"

TOKEN_PATH = "{{ control_plane_journey_sink_token_file }}"  # noqa: S105 - a path, not a secret
JOURNEY_DIR = "{{ control_plane_journey_dir }}"
SINK_GROUP = "{{ control_plane_sink_group }}"
REFUSE_TASK = (
    "Refuse a sink group or account that exists at another id, in another group or with a shell"
)
SINK_DIR_TASK = (
    "Make the sink directory, shared by the reader and the worker, "
    "when a journey test user is declared"
)
HOLD_TIMER_TASK = (
    "Hold the demo lifecycle timer stopped and disabled until its inputs and files are all there"
)

INPUTS = ("demo_lifecycle_broker_url", "demo_lifecycle_owner_email", "demo_lifecycle_estate")
ESTATE = {"zones": {"a": "b"}, "image": "example.invalid/x@sha256:" + "a" * 64, "uidBase": 31000}
BROKER_URL = "http://127.0.0.1:8090"
OWNER_EMAIL = "owner@example.invalid"

# The unit files restate these on purpose: a unit is a static file, never templated. The test reads
# the constants from vars/main.yml, so a change on either side fails here.
REQUIRED_PATH_NAMES = (
    "control_plane_lifecycle_signing_key_file",
    "control_plane_lifecycle_database_url_file",
    "control_plane_lifecycle_smtp_password_file",
    "control_plane_lifecycle_estate_file",
    "control_plane_sink_dir",
)


def _yaml(text: str) -> object:
    """Parse YAML text with the safe loader."""
    loaded: object = YAML(typ="safe").load(text)
    return loaded


def _mapping(value: object) -> Mapping[str, object]:
    """Return a value that the file's own shape says is a mapping.

    Raises:
        TypeError: the value is not a mapping.
    """
    if not isinstance(value, Mapping):
        message = f"not a mapping: {value!r}"
        raise TypeError(message)
    return value


def _items(value: object) -> list[object]:
    """Return a value that the file's own shape says is a list.

    Raises:
        TypeError: the value is not a list.
    """
    if not isinstance(value, list):
        message = f"not a list: {value!r}"
        raise TypeError(message)
    return value


def _tasks(text: str) -> list[Mapping[str, object]]:
    """Return the tasks of a task file's text."""
    return [_mapping(item) for item in _items(_yaml(text))]


def _flat(tasks: list[Mapping[str, object]]) -> list[Mapping[str, object]]:
    """Return the tasks with every block, rescue and always section opened out."""
    flat: list[Mapping[str, object]] = []
    for task in tasks:
        flat.append(task)
        for section in ("block", "rescue", "always"):
            if section in task:
                flat.extend(_flat([_mapping(inner) for inner in _items(task[section])]))
    return flat


def _named(tasks: list[Mapping[str, object]]) -> dict[str, Mapping[str, object]]:
    """Return the tasks by name."""
    return {str(task.get("name")): task for task in tasks}


def _args(task: Mapping[str, object], module: str) -> Mapping[str, object]:
    """Return the arguments of the task's module."""
    return _mapping(task[f"ansible.builtin.{module}"])


def _when(task: Mapping[str, object]) -> list[str]:
    """Return a task's conditions as a list of expressions."""
    when = task.get("when", [])
    return [str(item) for item in (when if isinstance(when, list) else [when])]


def _text(path: Path) -> str:
    """Return a file's text."""
    return path.read_text(encoding="utf-8")


def _environment() -> Environment:
    """Return a Jinja environment with the Ansible names the role's expressions use."""
    # Ansible keeps the final newline of a template, so this does too.
    environment = Environment(  # noqa: S701 (conditions, not HTML)
        undefined=StrictUndefined, keep_trailing_newline=True
    )
    # Ansible's builtin filters carry a collection prefix; Jinja's own carry none. The ones the
    # role's variables use that are not Jinja's are given here, and every Jinja one is given the
    # prefix too.
    for name, function in list(environment.filters.items()):
        environment.filters[f"ansible.builtin.{name}"] = function
    environment.filters["ansible.builtin.basename"] = lambda value: Path(str(value)).name
    environment.filters["ansible.builtin.from_yaml"] = lambda value: _yaml(str(value))
    environment.filters["ansible.builtin.regex_replace"] = lambda value, pattern, replace: re.sub(
        pattern, replace, str(value)
    )
    environment.filters["ansible.builtin.bool"] = lambda value: str(value).lower() in {"true", "1"}
    environment.filters["ansible.builtin.to_nice_json"] = lambda value: json.dumps(
        value, indent=4, sort_keys=True
    )
    environment.tests["match"] = lambda value, pattern: bool(re.match(pattern, str(value)))
    return environment


def _truth(environment: Environment, expression: str, context: Mapping[str, object]) -> bool:
    """Evaluate one condition against a context."""
    return bool(environment.compile_expression(expression)(**context))


def _written(name: str, text: str | None = None) -> object:
    """Return one value of vars/main.yml exactly as written, expressions not yet rendered."""
    return _mapping(_yaml(text if text is not None else _text(VARS)))[name]


def _resolved_vars(text: str | None = None) -> dict[str, object]:
    """Return vars/main.yml with each plain `{{ name }}` filled in from the same file.

    A variable that needs a registered result stays as written.
    """
    environment = _environment()
    merged = dict(_mapping(_yaml(text if text is not None else _text(VARS))))
    for _ in range(6):
        for key, value in list(merged.items()):
            if isinstance(value, str) and "{{" in value:
                try:
                    merged[key] = environment.from_string(value).render(**merged)
                except UndefinedError:
                    continue
    return merged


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
        "demo_lifecycle_owner_email": OWNER_EMAIL if inputs_set else "",
        "demo_lifecycle_estate": ESTATE if inputs_set else {},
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


class _Unit:
    """A unit file read for the lines the controls care about."""

    def __init__(self, text: str) -> None:
        self.text = text

    def lines(self, key: str) -> list[str]:
        """Return the values of every `key=` line."""
        return [
            line.split("=", 1)[1].strip()
            for line in self.text.splitlines()
            if line.startswith(f"{key}=")
        ]

    def exec_start(self) -> list[str]:
        """Return the words of ExecStart, continuation lines joined."""
        collected: list[str] = []
        joining = False
        for line in self.text.splitlines():
            if line.startswith("ExecStart="):
                joining = True
                line = line.split("=", 1)[1]  # noqa: PLW2901
            elif not joining:
                continue
            collected.append(line.rstrip().removesuffix("\\"))
            if not line.rstrip().endswith("\\"):
                break
        return shlex.split(" ".join(collected))


VALUE_OPTIONS = {
    "--name",
    "--pull",
    "--user",
    "--publish",
    "--network",
    "--mount",
    "--volume",
    "--env",
    "--env-file",
    "--cap-drop",
    "--cap-add",
    "--security-opt",
    "--pids-limit",
    "--memory",
    "--tmpfs",
    "--device",
    "--pid",
    "--ipc",
    "--uts",
    "--workdir",
    "--entrypoint",
    "--add-host",
    "--group-add",
    "--hostname",
    "--restart",
    "--label",
    "--sysctl",
    "--ulimit",
    "--userns",
}
ALIASES = {"-p": "--publish", "-e": "--env", "-v": "--volume", "--net": "--network", "-u": "--user"}
FLAG_OPTIONS = {"--rm", "--read-only", "--privileged", "--init", "-P", "--publish-all"}


@dataclass
class DockerRun:
    """What a `docker run` line asks for."""

    flags: set[str] = field(default_factory=set)
    options: dict[str, list[str]] = field(default_factory=dict)
    unknown: list[str] = field(default_factory=list)
    image: str = ""
    command: list[str] = field(default_factory=list)

    def values(self, option: str) -> list[str]:
        """Return every value given to an option."""
        return self.options.get(option, [])


def parse_run(words: list[str]) -> DockerRun:
    """Read the words after `docker run` into flags, options, the image and the command."""
    run = DockerRun()
    rest = words[2:] if words[:2] == ["/usr/bin/docker", "run"] else []
    index = 0
    while index < len(rest):
        word = rest[index]
        if not word.startswith("-"):
            run.image = word
            run.command = rest[index + 1 :]
            break
        name, equals, inline = word.partition("=")
        name = ALIASES.get(name, name)
        if name in FLAG_OPTIONS and not equals:
            run.flags.add(name)
        elif name in VALUE_OPTIONS:
            if equals:
                value = inline
            else:
                index += 1
                value = rest[index]
            run.options.setdefault(name, []).append(value)
        else:
            run.unknown.append(word)
        index += 1
    return run


@dataclass(frozen=True)
class Mount:
    """One bind mount of a container."""

    source: str
    target: str
    read_only: bool


def mounts_of(run: DockerRun) -> list[Mount]:
    """Return the bind mounts of a run, from `--mount`."""
    found: list[Mount] = []
    for spec in run.values("--mount"):
        parts = spec.split(",")
        pairs = dict(part.split("=", 1) for part in parts if "=" in part)
        bare = {part for part in parts if "=" not in part}
        found.append(
            Mount(
                pairs.get("source", ""),
                pairs.get("target", ""),
                bool(bare & {"readonly", "ro"}) or pairs.get("readonly") == "true",
            )
        )
    return found


def _common_findings(run: DockerRun, *, name: str, user: str, pids: str, memory: str) -> list[str]:
    """Return what is wrong with the flags a container of the role must have."""
    findings: list[str] = []
    if run.unknown:
        findings.append(f"flags this check does not know: {run.unknown}")
    for flag in ("--rm", "--read-only"):
        if flag not in run.flags:
            findings.append(f"{flag} is missing")
    for flag in ("--privileged", "--init"):
        if flag in run.flags:
            findings.append(f"{flag} is set")
    expected = {
        "--name": [name],
        "--pull": ["never"],
        "--user": [user],
        "--cap-drop": ["ALL"],
        "--security-opt": ["no-new-privileges:true"],
        "--pids-limit": [pids],
        "--memory": [memory],
    }
    for option, wanted in expected.items():
        if run.values(option) != wanted:
            findings.append(f"{option} is {run.values(option)}, not {wanted}")
    for option in ("--cap-add", "--device", "--pid", "--ipc", "--uts", "--volume", "--tmpfs"):
        if run.values(option):
            findings.append(f"{option} is given")
    return findings


def _publish_findings(run: DockerRun, *, address: str, port: str) -> list[str]:
    """Return what is wrong with the reader's publish: one port on one private address."""
    findings: list[str] = []
    if "-P" in run.flags or "--publish-all" in run.flags:
        findings.append("publishes every exposed port")
    published = run.values("--publish")
    if published != [f"{address}:{port}:{port}"]:
        findings.append(f"publish is {published}, not [{address}:{port}:{port}]")
    for spec in published:
        if not spec.startswith(f"{address}:"):
            findings.append(f"publish {spec} is not bound to {address}")
    if run.values("--network"):
        findings.append(f"network is {run.values('--network')}, and the reader joins none")
    return findings


def reader_findings(unit: str, values: Mapping[str, object]) -> list[str]:
    """Return every way the reader's unit breaks the contract; empty is a pass."""
    run = parse_run(_Unit(unit).exec_start())
    accounts = {
        str(_mapping(a)["name"]): _mapping(a) for a in _items(values["control_plane_sink_accounts"])
    }
    user = f"{accounts['sink-reader']['uid']}:{values['control_plane_sink_gid']}"
    findings = _common_findings(
        run, name="branchleft-sink-reader", user=user, pids="64", memory="96m"
    )
    findings += _publish_findings(
        run,
        address=str(values["control_plane_sink_reader_address"]),
        port=str(values["control_plane_sink_reader_port"]),
    )
    findings += _reader_mount_findings(run, values)
    if run.image != "${IMAGE}":
        findings.append(f"image is {run.image}")
    if run.command != ["node", "/app/services/broker/dist/testMailSinkMain.js"]:
        findings.append(f"command is {run.command}")
    return findings


def _reader_mount_findings(run: DockerRun, values: Mapping[str, object]) -> list[str]:
    """Return what is wrong with what the reader mounts and is told: the token and the sink only."""
    findings: list[str] = []
    wanted = [
        Mount(str(values["control_plane_sink_dir"]), "/var/lib/mail-sink", read_only=False),
        Mount(
            str(values["control_plane_journey_sink_token_file"]),
            "/run/journey/mail-sink-token",
            read_only=True,
        ),
    ]
    given = mounts_of(run)
    for mount in given:
        if mount not in wanted:
            findings.append(f"mounts {mount.source} to {mount.target}, which the reader may not")
    for mount in wanted:
        if mount not in given:
            findings.append(f"does not mount {mount.source} as {mount.target}")
    if len(given) != len(wanted):
        findings.append(f"mounts {len(given)} paths, not {len(wanted)}")
    if run.values("--env-file"):
        findings.append("reads an environment file")
    names = sorted(value.split("=", 1)[0] for value in run.values("--env"))
    allowed = [
        "SINK_DIR",
        "SINK_LISTEN_HOST",
        "SINK_PORT",
        "SINK_TOKEN_FILE",
        "SINK_WILDCARD_IN_CONTAINER",
    ]
    if names != allowed:
        findings.append(f"environment names are {names}, not {allowed}")
    for value in run.values("--env"):
        if re.search(r"DATABASE|SIGNING|SMTP|PASSWORD|LIFECYCLE", value):
            findings.append(f"environment {value.split('=', 1)[0]} names a worker secret")
    return findings


def worker_findings(unit: str, values: Mapping[str, object]) -> list[str]:
    """Return every way the worker's unit breaks the contract; empty is a pass."""
    parsed = _Unit(unit)
    run = parse_run(parsed.exec_start())
    accounts = {
        str(_mapping(a)["name"]): _mapping(a) for a in _items(values["control_plane_sink_accounts"])
    }
    user = f"{accounts['demo-lifecycle']['uid']}:{values['control_plane_sink_gid']}"
    findings = _common_findings(
        run, name="branchleft-demo-lifecycle", user=user, pids="128", memory="192m"
    )
    for flag in ("-P", "--publish-all"):
        if flag in run.flags:
            findings.append("publishes every exposed port")
    if run.values("--publish"):
        findings.append(f"publishes {run.values('--publish')}")
    if run.values("--network") != ["control-plane_default"]:
        findings.append(f"network is {run.values('--network')}, not control-plane_default")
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
    if parsed.lines("ConditionPathExists") != required:
        findings.append(f"conditions are {parsed.lines('ConditionPathExists')}, not {required}")
    return findings


def _changed(text: str, old: str, new: str) -> str:
    """Return the text with one change, which must have landed exactly once."""
    assert text.count(old) == 1, f"the sabotage needs one place to change: {old!r}"  # noqa: S101
    return text.replace(old, new)


class TokenGuardTests(unittest.TestCase):
    """The read token is group-readable by the sink group alone, and its directory stays closed."""

    @staticmethod
    def findings(
        *, vars_text: str | None = None, main_text: str | None = None, sink_text: str | None = None
    ) -> list[str]:
        """Return every way the token or its directory is more open than the contract allows."""
        values = _resolved_vars(vars_text)
        found: list[str] = []
        tasks = _flat(_tasks(main_text or _text(MAIN_TASKS))) + _flat(
            _tasks(sink_text or _text(SINK_TASKS))
        )
        sink_group = str(values["control_plane_sink_group"])
        if sink_group != "mailsink" or values["control_plane_sink_gid"] != 10100:
            found.append(f"the sink group is {sink_group}:{values['control_plane_sink_gid']}")
        touched = 0
        for task in tasks:
            for module in ("file", "copy"):
                args = task.get(f"ansible.builtin.{module}")
                if not isinstance(args, Mapping):
                    continue
                path = args.get("path", args.get("dest"))
                if path == JOURNEY_DIR and (
                    args.get("owner"),
                    args.get("group"),
                    args.get("mode"),
                ) != ("root", "root", "0700"):
                    found.append(
                        "the journey directory is "
                        f"{args.get('owner')}:{args.get('group')} {args.get('mode')}, "
                        "not root:root 0700"
                    )
                if path != TOKEN_PATH:
                    continue
                touched += 1
                group = str(args.get("group"))
                mode = str(args.get("mode"))
                mode = str(values.get(mode.removeprefix("{{ ").removesuffix(" }}"), mode))
                group = str(values.get(group.removeprefix("{{ ").removesuffix(" }}"), group))
                if group not in {"root", sink_group}:
                    found.append(f"the token's group is {group}, not root or {sink_group}")
                if group == sink_group and mode != "0440":
                    found.append(f"the token's group may read it with mode {mode}, not 0440")
                if group == "root" and mode != "0400":
                    found.append(f"the token is root's with mode {mode}, not 0400")
                if args.get("owner") not in {"root", "{{ control_plane_sink_token_owner }}"}:
                    found.append(f"the token's owner is {args.get('owner')}, not root")
        if touched != 2:
            found.append(f"{touched} tasks set the token's attributes, not 2")
        return found

    def test_the_shipped_role_passes(self) -> None:
        self.assertEqual(self.findings(), [])

    def test_the_token_task_gives_the_sink_group_read_only_and_never_content(self) -> None:
        task = _named(_tasks(_text(SINK_TASKS)))[
            "Give the journey mail sink token to the sink group, read only"
        ]
        file = _args(task, "file")
        self.assertEqual(file["state"], "file")
        self.assertEqual(file["owner"], "{{ control_plane_sink_token_owner }}")
        self.assertEqual(file["group"], SINK_GROUP)
        self.assertEqual(file["mode"], "{{ control_plane_sink_token_mode }}")
        self.assertNotIn("content", file)
        self.assertEqual(_resolved_vars()["control_plane_sink_token_mode"], "0440")

    def test_the_directory_task_of_the_sink_is_root_and_the_group_and_setgid(self) -> None:
        task = _named(_tasks(_text(SINK_TASKS)))[SINK_DIR_TASK]
        file = _args(task, "file")
        self.assertEqual((file["owner"], file["group"]), ("root", SINK_GROUP))
        self.assertEqual(_resolved_vars()["control_plane_sink_dir_mode"], "2770")

    def test_sabotage_the_token_group_is_another_group(self) -> None:
        red = self.findings(
            sink_text=_changed(
                _text(SINK_TASKS),
                "    owner: '{{ control_plane_sink_token_owner }}'\n"
                "    group: '{{ control_plane_sink_group }}'\n",
                "    owner: '{{ control_plane_sink_token_owner }}'\n    group: '1000'\n",
            )
        )
        self.assertTrue(any("the token's group is 1000" in finding for finding in red), red)

    def test_sabotage_the_token_mode_lets_others_read(self) -> None:
        for mode in ("0444", "0640", "0660", "0664"):
            with self.subTest(mode=mode):
                red = self.findings(
                    vars_text=_changed(
                        _text(VARS),
                        "control_plane_sink_token_mode: '0440'",
                        f"control_plane_sink_token_mode: '{mode}'",
                    )
                )
                self.assertTrue(any("not 0440" in finding for finding in red), red)

    def test_sabotage_the_sink_group_is_renamed(self) -> None:
        red = self.findings(
            vars_text=_changed(
                _text(VARS), "control_plane_sink_group: mailsink", "control_plane_sink_group: adm"
            )
        )
        self.assertTrue(any("the sink group is adm" in finding for finding in red), red)

    def test_sabotage_the_journey_directory_is_opened(self) -> None:
        text = _text(MAIN_TASKS)
        old = (
            "    path: '{{ control_plane_journey_dir }}'\n    state: directory\n    owner: root\n"
            "    group: root\n    mode: '0700'\n"
        )
        for mode in ("0750", "0755", "0710"):
            with self.subTest(mode=mode):
                red = self.findings(main_text=_changed(text, old, old.replace("0700", mode)))
                self.assertTrue(any("not root:root 0700" in finding for finding in red), red)

    def test_sabotage_a_task_loosens_the_token_a_second_time(self) -> None:
        text = _text(SINK_TASKS) + (
            "\n- name: Open the token\n  ansible.builtin.file:\n"
            "    path: '{{ control_plane_journey_sink_token_file }}'\n    state: file\n"
            "    owner: root\n    group: root\n    mode: '0444'\n"
        )
        red = self.findings(sink_text=text)
        self.assertTrue(any("tasks set the token's attributes" in finding for finding in red), red)
        self.assertTrue(any("root's with mode 0444" in finding for finding in red), red)


class TimerHoldTests(unittest.TestCase):
    """The worker's timer runs only when every input is set and every file it reads is there."""

    def setUp(self) -> None:
        self.vars_text = _text(VARS)
        self.sink_text = _text(SINK_TASKS)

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
            "demo_lifecycle_owner_email": OWNER_EMAIL,
            "demo_lifecycle_estate": ESTATE,
        }
        self.assertEqual(environment.from_string(expression).render(**full).strip(), "True")
        for name, empty in (
            ("demo_lifecycle_broker_url", ""),
            ("demo_lifecycle_owner_email", ""),
            ("demo_lifecycle_estate", {}),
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
                "control_plane_start_units": start_units,
                "control_plane_lifecycle_ready": ready,
            }
            self.assertEqual(
                all(_truth(environment, c, context) for c in _when(handler)),
                runs,
                (start_units, ready),
            )

    def test_the_timer_is_the_contracts(self) -> None:
        unit = _Unit(_text(TIMER))
        self.assertEqual(unit.lines("OnBootSec"), ["2min"])
        self.assertEqual(unit.lines("OnUnitInactiveSec"), ["60s"])
        self.assertEqual(
            unit.lines("Unit"), [str(_resolved_vars()["control_plane_lifecycle_service_name"])]
        )
        self.assertEqual(unit.lines("TimeoutStartSec"), [])
        self.assertEqual(_Unit(_text(WORKER)).lines("TimeoutStartSec"), ["1800"])


class ReaderPublishTests(unittest.TestCase):
    """The reader publishes one port on one private address, and never on every address."""

    def setUp(self) -> None:
        self.text = _text(READER)
        self.values = _resolved_vars()

    def publish(self, text: str) -> list[str]:
        """Return what is wrong with the reader's publish."""
        run = parse_run(_Unit(text).exec_start())
        return _publish_findings(
            run,
            address=str(self.values["control_plane_sink_reader_address"]),
            port=str(self.values["control_plane_sink_reader_port"]),
        )

    def test_the_shipped_unit_publishes_only_the_private_address(self) -> None:
        self.assertEqual(self.publish(self.text), [])
        run = parse_run(_Unit(self.text).exec_start())
        self.assertEqual(run.values("--publish"), ["10.20.1.50:8305:8305"])
        # The wildcard inside the container is the image's opt-in and is not a publish.
        self.assertIn("SINK_LISTEN_HOST=0.0.0.0", run.values("--env"))

    def test_the_address_and_port_are_the_ones_the_role_and_the_firewall_name(self) -> None:
        self.assertEqual(self.values["control_plane_sink_reader_address"], "10.20.1.50")
        self.assertEqual(self.values["control_plane_sink_reader_port"], 8305)
        policy = _text(
            ROLE.parent / "deploy_tooling" / "files" / "branchleft_docker_user_policy.py"
        )
        # The port itself is the firewall's own change, delivered first and held by its own tests
        # (the deploy_tooling role's); the address is the one thing this role must agree with.
        address = re.search(r'DEFAULT_PROTECTED_ADDRESS = "([^"]*)"', policy)
        self.assertIsNotNone(address)
        if address is not None:
            self.assertEqual(address.group(1), self.values["control_plane_sink_reader_address"])

    def test_sabotage_a_publish_on_every_address_is_caught(self) -> None:
        line = "    -p 10.20.1.50:8305:8305 \\\n"
        for name, spec in (
            ("no address", "8305:8305"),
            ("the wildcard", "0.0.0.0:8305:8305"),
            ("a short form", "8305"),
            ("loopback and not the private address", "127.0.0.1:8305:8305"),
        ):
            with self.subTest(sabotage=name):
                red = self.publish(_changed(self.text, line, f"    -p {spec} \\\n"))
                self.assertTrue(any("publish" in finding for finding in red), red)

    def test_sabotage_a_second_publish_is_caught(self) -> None:
        line = "    -p 10.20.1.50:8305:8305 \\\n"
        red = self.publish(_changed(self.text, line, line + "    -p 8306:8306 \\\n"))
        self.assertTrue(any("publish is" in finding for finding in red), red)

    def test_sabotage_publish_all_and_the_host_network_are_caught(self) -> None:
        line = "    -p 10.20.1.50:8305:8305 \\\n"
        red = self.publish(_changed(self.text, line, line + "    -P \\\n"))
        self.assertIn("publishes every exposed port", red)
        red = self.publish(_changed(self.text, line, line + "    --network host \\\n"))
        self.assertTrue(any("joins none" in finding for finding in red), red)


class ReaderMountTests(unittest.TestCase):
    """The reader mounts the token file and the sink directory and nothing else."""

    def setUp(self) -> None:
        self.text = _text(READER)
        self.values = _resolved_vars()

    def test_the_shipped_unit_passes_every_check_of_the_contract(self) -> None:
        self.assertEqual(reader_findings(self.text, self.values), [])

    def test_the_two_mounts_and_their_modes(self) -> None:
        mounts = mounts_of(parse_run(_Unit(self.text).exec_start()))
        self.assertEqual(
            sorted((m.source, m.target, m.read_only) for m in mounts),
            [
                (
                    "/var/lib/branchleft/control-plane/journey/mail-sink-token",
                    "/run/journey/mail-sink-token",
                    True,
                ),
                ("/var/lib/branchleft/mail-sink", "/var/lib/mail-sink", False),
            ],
        )

    def test_the_unit_is_gated_on_the_token_and_restarts_on_failure(self) -> None:
        unit = _Unit(self.text)
        self.assertEqual(
            unit.lines("ConditionPathExists"),
            [str(self.values["control_plane_journey_sink_token_file"])],
        )
        self.assertEqual(unit.lines("Restart"), ["on-failure"])
        self.assertEqual(unit.lines("Type"), ["simple"])

    def test_sabotage_a_worker_file_is_mounted_into_the_reader(self) -> None:
        anchor = "    --env SINK_LISTEN_HOST=0.0.0.0 \\\n"
        for name, mount in (
            (
                "the database address",
                "/etc/branchleft/control-plane/provisioner-database-url,target=/run/x/database-url,readonly",
            ),
            (
                "the signing key",
                "/etc/branchleft/demo-lifecycle/broker-signing-key,target=/run/x/key,readonly",
            ),
            (
                "the mail login",
                "/etc/branchleft/control-plane/portal-support/smtp-password,target=/run/x/pw,readonly",
            ),
            (
                "the whole journey directory",
                "/var/lib/branchleft/control-plane/journey,target=/run/j",
            ),
            ("the state directory", "/var/lib/branchleft/demo-lifecycle,target=/run/s"),
        ):
            with self.subTest(mounted=name):
                text = _changed(
                    self.text, anchor, f"    --mount type=bind,source={mount} \\\n" + anchor
                )
                red = reader_findings(text, self.values)
                self.assertTrue(any("which the reader may not" in finding for finding in red), red)

    def test_sabotage_the_token_is_mounted_writable(self) -> None:
        text = (
            _changed(self.text, "mail-sink-token,readonly", "mail-sink-token")
            if ("mail-sink-token,readonly" in self.text)
            else _changed(
                self.text,
                "/run/journey/mail-sink-token,readonly \\\n",
                "/run/journey/mail-sink-token \\\n",
            )
        )
        red = reader_findings(text, self.values)
        self.assertTrue(any("does not mount" in finding for finding in red), red)

    def test_sabotage_a_worker_setting_reaches_the_reader(self) -> None:
        anchor = "    --env SINK_LISTEN_HOST=0.0.0.0 \\\n"
        for setting in (
            "LIFECYCLE_DATABASE_URL_FILE=/run/x",
            "LIFECYCLE_BROKER_KEY_FILE=/run/x",
            "LIFECYCLE_SMTP_PASSWORD_FILE=/run/x",
        ):
            with self.subTest(setting=setting):
                red = reader_findings(
                    _changed(self.text, anchor, f"    --env {setting} \\\n" + anchor), self.values
                )
                self.assertTrue(any("worker secret" in finding for finding in red), red)

    def test_sabotage_an_environment_file_is_read(self) -> None:
        anchor = "    --env SINK_LISTEN_HOST=0.0.0.0 \\\n"
        red = reader_findings(
            _changed(
                self.text,
                anchor,
                "    --env-file /etc/branchleft/demo-lifecycle/lifecycle.env \\\n" + anchor,
            ),
            self.values,
        )
        self.assertIn("reads an environment file", red)

    def test_sabotage_the_container_gets_more_than_it_needs(self) -> None:
        anchor = "    --read-only --cap-drop ALL --security-opt no-new-privileges:true \\\n"
        for name, replacement in (
            ("read-write root", "    --cap-drop ALL --security-opt no-new-privileges:true \\\n"),
            ("every capability", "    --read-only --security-opt no-new-privileges:true \\\n"),
            ("new privileges", "    --read-only --cap-drop ALL \\\n"),
            ("a capability added", anchor + "    --cap-add NET_ADMIN \\\n"),
            ("the privileged flag", anchor + "    --privileged \\\n"),
        ):
            with self.subTest(sabotage=name):
                red = reader_findings(_changed(self.text, anchor, replacement), self.values)
                self.assertTrue(red, name)


class WorkerMountTests(unittest.TestCase):
    """The worker mounts exactly its six paths, publishes nothing and joins the stack's network."""

    def setUp(self) -> None:
        self.text = _text(WORKER)
        self.values = _resolved_vars()

    def test_the_shipped_unit_passes_every_check_of_the_contract(self) -> None:
        self.assertEqual(worker_findings(self.text, self.values), [])

    def test_the_six_mounts_and_their_modes(self) -> None:
        mounts = mounts_of(parse_run(_Unit(self.text).exec_start()))
        self.assertEqual(
            sorted((m.target, m.read_only) for m in mounts),
            [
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


class PullNeverTests(unittest.TestCase):
    """Neither unit may fetch an image: the one it runs arrived with the deploy that pinned it."""

    def test_both_units_refuse_to_pull_and_a_unit_without_it_is_red(self) -> None:
        values = _resolved_vars()
        for path, check in ((READER, reader_findings), (WORKER, worker_findings)):
            text = _text(path)
            self.assertEqual(check(text, values), [], path.name)
            for name, replacement in (("it is dropped", ""), ("it says always", "--pull always ")):
                with self.subTest(unit=path.name, sabotage=name):
                    red = check(_changed(text, "--pull never ", replacement), values)
                    self.assertTrue(any("--pull" in finding for finding in red), red)


class UnitFileTests(unittest.TestCase):
    """The units are static files that agree with the constants the role holds."""

    def test_no_unit_is_a_template_and_the_tasks_copy_each_from_files(self) -> None:
        for path in (READER, WORKER, TIMER):
            text = _text(path)
            self.assertNotIn("{{", text, path.name)
            self.assertNotIn("{%", text, path.name)
        tasks = _tasks(_text(SINK_TASKS))
        sources = sorted(
            str(_args(task, "copy")["src"])
            for task in tasks
            if "ansible.builtin.copy" in task and "src" in _args(task, "copy")
        )
        self.assertEqual(
            sources,
            [
                "branchleft-demo-lifecycle.service",
                "branchleft-demo-lifecycle.timer",
                "branchleft-sink-reader.service",
            ],
        )
        self.assertFalse(any("ansible.builtin.template" in task for task in tasks))
        for task in tasks:
            if "src" in _mapping(task.get("ansible.builtin.copy", {})):
                copy = _args(task, "copy")
                self.assertEqual(
                    (copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0644")
                )

    def test_the_reader_unit_alone_has_its_diff_hidden_and_the_others_have_a_shown_diff(
        self,
    ) -> None:
        tasks = _tasks(_text(SINK_TASKS))
        hidden = {
            str(_args(task, "copy")["src"])
            for task in tasks
            if task.get("diff") is False and "src" in _mapping(task.get("ansible.builtin.copy", {}))
        }
        self.assertEqual(hidden, {"branchleft-sink-reader.service"})

    def test_the_ids_in_the_units_are_the_roles_constants(self) -> None:
        values = _resolved_vars()
        accounts = {
            str(_mapping(a)["name"]): _mapping(a)["uid"]
            for a in _items(values["control_plane_sink_accounts"])
        }
        self.assertEqual(accounts, {"sink-reader": 10101, "demo-lifecycle": 10102})
        self.assertEqual(values["control_plane_sink_gid"], 10100)
        self.assertIn(
            f"--user {accounts['sink-reader']}:{values['control_plane_sink_gid']}", _text(READER)
        )
        self.assertIn(
            f"--user {accounts['demo-lifecycle']}:{values['control_plane_sink_gid']}", _text(WORKER)
        )

    def test_the_paths_in_the_units_are_the_roles_constants(self) -> None:
        values = _resolved_vars()
        reader, worker = _text(READER), _text(WORKER)
        for name in ("control_plane_journey_sink_token_file", "control_plane_sink_dir"):
            self.assertIn(str(values[name]), reader, name)
        for name in (
            *REQUIRED_PATH_NAMES,
            "control_plane_lifecycle_state_dir",
            "control_plane_lifecycle_env_file",
        ):
            self.assertIn(str(values[name]), worker, name)
        self.assertEqual(values["control_plane_sink_unit_dir"], "/etc/systemd/system")
        self.assertIn(str(values["control_plane_lifecycle_service_name"]), _text(TIMER))

    def test_both_units_take_the_image_the_deploy_wrapper_pinned(self) -> None:
        record = str(_resolved_vars()["control_plane_image_record"])
        for path in (READER, WORKER):
            self.assertEqual(_Unit(_text(path)).lines("EnvironmentFile"), [record], path.name)
            self.assertEqual(parse_run(_Unit(_text(path)).exec_start()).image, "${IMAGE}")

    def test_the_reader_unit_names_a_line_the_plan_scan_would_withhold_and_the_others_none(
        self,
    ) -> None:
        pattern = re.compile(
            r"(passw(or)?d|passphrase|secret|token|api[_-]?key|private[_-]?key|credential)"
            r'[A-Za-z0-9_.-]*"?\s*[:=]\s*"?[^\s"]{4,}',
            re.IGNORECASE | re.ASCII,
        )
        self.assertTrue(any(pattern.search(line) for line in _text(READER).splitlines()))
        for path in (WORKER, TIMER):
            self.assertFalse(
                any(pattern.search(line) for line in _text(path).splitlines()), path.name
            )

    def test_the_reader_has_no_wildcard_publish_in_a_comment_the_check_could_mistake(self) -> None:
        # The check reads the command only; a comment may talk about the wildcard.
        run = parse_run(_Unit(_text(READER)).exec_start())
        self.assertEqual(run.unknown, [])
        self.assertEqual(run.image, "${IMAGE}")


class AccountTests(unittest.TestCase):
    """The group and the two accounts are made at fixed ids, system, with no login and no home."""

    def setUp(self) -> None:
        self.tasks = _named(_tasks(_text(SINK_TASKS)))
        self.values = _resolved_vars()

    def test_the_group_and_the_accounts(self) -> None:
        group = _args(self.tasks["Create the sink group at its fixed id"], "group")
        self.assertEqual(group["name"], "{{ control_plane_sink_group }}")
        self.assertEqual(group["gid"], "{{ control_plane_sink_gid }}")
        self.assertIs(group["system"], True)
        user = _args(
            self.tasks["Create the reader's and the worker's accounts at their fixed ids"], "user"
        )
        self.assertEqual(user["uid"], "{{ item.uid }}")
        self.assertEqual(user["group"], "{{ control_plane_sink_group }}")
        self.assertIs(user["system"], True)
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["shell"], "{{ control_plane_sink_shell }}")
        self.assertEqual(user["home"], "/nonexistent")
        self.assertNotIn("groups", user)
        self.assertNotIn("password", user)
        self.assertEqual(self.values["control_plane_sink_shell"], "/usr/sbin/nologin")

    def test_a_held_name_or_id_is_refused_and_the_right_one_is_not(self) -> None:
        refusal = self.tasks[REFUSE_TASK]
        environment = _environment()

        def passes(
            item: Mapping[str, object], entry: object, conditions: list[str] | None = None
        ) -> bool:
            context: dict[str, object] = {
                "item": item,
                "control_plane_sink_entry": entry,
                "control_plane_sink_gid": 10100,
                "control_plane_sink_shell": "/usr/sbin/nologin",
            }
            return all(_truth(environment, c, context) for c in conditions or _conditions(refusal))

        account = {"database": "passwd", "name": "sink-reader", "id": 10101}
        right = ["sink-reader", "10101", "10100", "", "/nonexistent", "/usr/sbin/nologin"]
        self.assertTrue(passes({"item": account}, None))
        self.assertTrue(passes({"item": account}, right))
        for name, entry in (
            ("another uid", [right[0], "999", *right[2:]]),
            ("another primary group", [*right[:2], "999", *right[3:]]),
            ("a login shell", [*right[:5], "/bin/bash"]),
        ):
            with self.subTest(held=name):
                self.assertFalse(passes({"item": account}, entry))
        group = {"database": "group", "name": "mailsink", "id": 10100}
        self.assertTrue(passes({"item": group}, ["mailsink", "10100", ""]))
        self.assertFalse(passes({"item": group}, ["mailsink", "999", ""]))

    def test_sabotage_the_id_check_is_taken_out(self) -> None:
        refusal = self.tasks[REFUSE_TASK]
        environment = _environment()
        weakened = [c for c in _conditions(refusal) if "item.item.id" not in c]
        self.assertEqual(len(weakened), len(_conditions(refusal)) - 1)
        context: dict[str, object] = {
            "item": {"item": {"database": "passwd", "name": "sink-reader", "id": 10101}},
            "control_plane_sink_entry": [
                "sink-reader",
                "999",
                "10100",
                "",
                "/nonexistent",
                "/usr/sbin/nologin",
            ],
            "control_plane_sink_gid": 10100,
            "control_plane_sink_shell": "/usr/sbin/nologin",
        }
        self.assertTrue(all(_truth(environment, c, context) for c in weakened))
        self.assertFalse(all(_truth(environment, c, context) for c in _conditions(refusal)))

    def test_the_lookup_and_the_refusal_come_before_anything_is_created(self) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(SINK_TASKS))]
        refusal = names.index(REFUSE_TASK)
        self.assertLess(
            names.index(
                "Look up the sink group and both accounts by name before any of them is made"
            ),
            refusal,
        )
        self.assertLess(refusal, names.index("Create the sink group at its fixed id"))
        self.assertLess(
            names.index("Create the sink group at its fixed id"),
            names.index("Create the reader's and the worker's accounts at their fixed ids"),
        )

    def test_the_refusal_names_the_account_and_the_ids_and_nothing_secret(self) -> None:
        refusal = self.tasks[REFUSE_TASK]
        message = _mapping(refusal["ansible.builtin.assert"])["fail_msg"]
        self.assertIn("control_plane[sink-id-held]", str(message))
        self.assertNotIn("password", str(message).lower())


def _conditions(task: Mapping[str, object]) -> list[str]:
    """Return the conditions of an assert task, as the role writes them."""
    return [str(item) for item in _items(_args(task, "assert")["that"])]


class InputTests(unittest.TestCase):
    """The three public inputs: shapes, refusals, defaults and what is written from them."""

    def setUp(self) -> None:
        self.values = _resolved_vars()
        self.main = _named(_tasks(_text(MAIN_TASKS)))

    def accepts(self, name: str, value: object) -> bool:
        """Whether the role's refusal for one input lets the value through."""
        task = {
            "demo_lifecycle_broker_url": self.main[
                "Refuse a broker address that is set and is not a plain http or https address"
            ],
            "demo_lifecycle_owner_email": self.main[
                "Refuse an owner address that is set and is not one plain address"
            ],
            "demo_lifecycle_estate": self.main["Refuse an estate that is not a mapping"],
        }[name]
        context: dict[str, object] = {
            name: value,
            "control_plane_lifecycle_broker_url_pattern": self.values[
                "control_plane_lifecycle_broker_url_pattern"
            ],
            "control_plane_lifecycle_owner_email_pattern": self.values[
                "control_plane_lifecycle_owner_email_pattern"
            ],
        }
        environment = _environment()
        return all(_truth(environment, c, context) for c in _conditions(task))

    def test_good_addresses_and_empty_pass(self) -> None:
        for good in (
            "",
            BROKER_URL,
            "https://broker.example.invalid",
            "http://10.0.0.5:8443/api/v1",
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
            "http://{}127.0.0.1:8090",
            "http://127.0.0.1:8090{}",
            "http://127.0.0.1:8090/a{}b",
            "http://127.0.0.1:8090/?{}",
        )
        emails = (
            "{}owner@example.invalid",
            "owner{}@example.invalid",
            "owner@example{}.invalid",
            "owner@example.invalid{}",
        )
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
            "ftp://127.0.0.1",
            "127.0.0.1:8090",
            "http://user@127.0.0.1",
            "http://127.0.0.1/?a=b",
            "http://127.0.0.1/#frag",
            "http://127.0.0.1:99999999",
            "http://",
            123,
            ["http://127.0.0.1"],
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

    def test_the_estate_must_be_a_mapping(self) -> None:
        self.assertTrue(self.accepts("demo_lifecycle_estate", {}))
        self.assertTrue(self.accepts("demo_lifecycle_estate", ESTATE))
        for bad in ("zones", ["zones"], 3, None):
            with self.subTest(bad=bad):
                self.assertFalse(self.accepts("demo_lifecycle_estate", bad))

    def test_sabotage_a_pattern_that_admits_a_dollar_is_caught(self) -> None:
        loose = str(self.values["control_plane_lifecycle_broker_url_pattern"]).replace(
            "[A-Za-z0-9._~/-]*", "[^ ]*"
        )
        self.assertNotEqual(loose, self.values["control_plane_lifecycle_broker_url_pattern"])
        self.assertTrue(re.match(loose, "http://127.0.0.1/$HOME"))
        self.assertFalse(
            re.match(
                str(self.values["control_plane_lifecycle_broker_url_pattern"]),
                "http://127.0.0.1/$HOME",
            )
        )

    def test_the_refusals_come_before_the_first_write_and_name_the_input_never_a_value(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(MAIN_TASKS))]
        first_write = names.index("Create the host configuration directories of the control plane")
        for name, code, variable in (
            (
                "Refuse a broker address that is set and is not a plain http or https address",
                "demo-lifecycle-broker-url",
                "demo_lifecycle_broker_url",
            ),
            (
                "Refuse an owner address that is set and is not one plain address",
                "demo-lifecycle-owner-email",
                "demo_lifecycle_owner_email",
            ),
            (
                "Refuse an estate that is not a mapping",
                "demo-lifecycle-estate",
                "demo_lifecycle_estate",
            ),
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
        for name, empty in (
            ("demo_lifecycle_broker_url", ""),
            ("demo_lifecycle_owner_email", ""),
            ("demo_lifecycle_estate", {}),
        ):
            self.assertEqual(defaults[name], empty, name)
            option = _mapping(options[name])
            self.assertEqual(option["default"], empty, name)
            self.assertNotIn("no_log", option, f"{name} is public")
            self.assertNotIn("required", option)
        self.assertEqual(_mapping(options["demo_lifecycle_estate"])["type"], "dict")

    def test_the_environment_file_is_the_contracts_and_holds_no_secret_value(self) -> None:
        text = _text(VARS)
        rendered = (
            _environment()
            .from_string(str(self.values["control_plane_lifecycle_env_text"]))
            .render(demo_lifecycle_broker_url=BROKER_URL, demo_lifecycle_owner_email=OWNER_EMAIL)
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
                "LIFECYCLE_SLOTS=0,1,2,3,4,5",
                f"OWNER_DUE_DILIGENCE_EMAIL={OWNER_EMAIL}",
                "LIFECYCLE_SMTP_HOST=mx1.branchleft.co.uk",
                "LIFECYCLE_SMTP_PORT=587",
                "LIFECYCLE_SMTP_USER=sales@branchleft.co.uk",
                "LIFECYCLE_SMTP_PASSWORD_FILE=/run/lifecycle/smtp-password",
                "LIFECYCLE_SMTP_SENDER=sales@branchleft.co.uk",
            ],
        )
        self.assertIn("{{ demo_lifecycle_broker_url }}", text)

    def test_the_two_files_are_written_only_when_all_three_inputs_are_set(self) -> None:
        tasks = _named(_tasks(_text(SINK_TASKS)))
        environment = _environment()
        for name in (
            "Write the demo lifecycle worker's environment file from its three inputs",
            "Write the demo lifecycle worker's estate file from its input",
        ):
            task = tasks[name]
            conditions = _when(task)
            for inputs_set in (True, False):
                context = {"control_plane_lifecycle_inputs_set": inputs_set}
                self.assertEqual(
                    all(_truth(environment, c, context) for c in conditions), inputs_set
                )
            copy = _args(task, "copy")
            self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0644"))
        self.assertIs(
            tasks["Write the demo lifecycle worker's environment file from its three inputs"][
                "diff"
            ],
            False,
        )

    def test_the_estate_is_written_as_sorted_json_that_reads_back_equal(self) -> None:
        task = _named(_tasks(_text(SINK_TASKS)))[
            "Write the demo lifecycle worker's estate file from its input"
        ]
        content = (
            _environment()
            .from_string(str(_args(task, "copy")["content"]))
            .render(demo_lifecycle_estate=ESTATE)
        )
        self.assertTrue(content.endswith("}\n"))
        self.assertEqual(json.loads(content), ESTATE)
        shuffled = dict(reversed(list(ESTATE.items())))
        again = (
            _environment()
            .from_string(str(_args(task, "copy")["content"]))
            .render(demo_lifecycle_estate=shuffled)
        )
        self.assertEqual(content, again)


class OrderTests(unittest.TestCase):
    """Where the new tasks sit, and what restarts what."""

    def test_the_tasks_come_after_the_isolation_policy_and_before_the_nextcloud_comparison(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(MAIN_TASKS))]
        imported = names.index("Put the mail sink reader and the demo lifecycle worker on the host")
        self.assertLess(
            names.index("Apply the isolation policy when its reconciler or its unit changed"),
            imported,
        )
        self.assertLess(
            imported, names.index("Record Nextcloud after the deploy and fail if it changed")
        )
        task = _tasks(_text(MAIN_TASKS))[imported]
        self.assertEqual(
            task["ansible.builtin.import_tasks"], "_sink_reader_and_lifecycle_worker.yml"
        )

    def test_sabotage_the_tasks_before_the_policy_are_caught(self) -> None:
        text = _text(MAIN_TASKS)
        block = (
            "- name: Put the mail sink reader and the demo lifecycle worker on the host\n"
            "  ansible.builtin.import_tasks: _sink_reader_and_lifecycle_worker.yml\n\n"
        )
        moved = _changed(text, block, "").replace(
            "- name: Install the DOCKER-USER isolation reconciler\n",
            block + "- name: Install the DOCKER-USER isolation reconciler\n",
        )
        names = [str(task.get("name")) for task in _tasks(moved)]
        self.assertLess(
            names.index("Put the mail sink reader and the demo lifecycle worker on the host"),
            names.index("Apply the isolation policy when its reconciler or its unit changed"),
        )

    def test_the_order_inside_the_file(self) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(SINK_TASKS))]
        order = [
            "Create the reader's and the worker's accounts at their fixed ids",
            SINK_DIR_TASK,
            "Give the journey mail sink token to the sink group, read only",
            "Look at the journey mail sink token after its group is set",
            "Write the demo lifecycle worker's estate file from its input",
            "Look at each file and directory the demo lifecycle worker's pass reads",
            "Install the sink reader's unit, whose diff is not shown",
            "Load the units before they are handled",
            "Enable and start the sink reader when its token file is there",
            "Enable and start the demo lifecycle timer when its inputs and files are all there",
        ]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_the_reader_runs_where_the_token_is_and_not_elsewhere(self) -> None:
        tasks = _named(_tasks(_text(SINK_TASKS)))
        environment = _environment()
        start = tasks["Enable and start the sink reader when its token file is there"]
        hold = tasks["Hold the sink reader stopped and disabled when its token file is not there"]
        for ready in (True, False):
            context: dict[str, object] = {
                "control_plane_start_units": True,
                "control_plane_sink_reader_unit_stat": {"stat": {"exists": True}},
                "control_plane_sink_reader_ready": ready,
            }
            self.assertEqual(all(_truth(environment, c, context) for c in _when(start)), ready)
            self.assertEqual(all(_truth(environment, c, context) for c in _when(hold)), not ready)
        expression = str(_written("control_plane_sink_reader_ready"))
        for wanted, token, expected in (
            (True, True, "True"),
            (True, False, "False"),
            (False, True, "False"),
            (False, False, "False"),
        ):
            rendered = environment.from_string(expression).render(
                control_plane_journey_sink_token_wanted=wanted,
                control_plane_sink_token_final={"stat": {"exists": token}},
            )
            self.assertEqual(rendered.strip(), expected, (wanted, token))

    def test_every_systemd_task_waits_for_the_switch_that_leaves_systemd_alone(self) -> None:
        for task in [*_tasks(_text(SINK_TASKS)), *_tasks(_text(HANDLERS))]:
            if "ansible.builtin.systemd_service" in task and "daemon_reload" not in _args(
                task, "systemd_service"
            ):
                self.assertIn(
                    "control_plane_start_units | ansible.builtin.bool", _when(task), task["name"]
                )

    def test_the_unit_changes_notify_a_reload_and_the_matching_restart(self) -> None:
        tasks = _named(_tasks(_text(SINK_TASKS)))
        self.assertEqual(
            tasks["Install the sink reader's unit, whose diff is not shown"]["notify"],
            ["Reload systemd manager", "Restart the sink reader"],
        )
        self.assertEqual(
            tasks["Install the demo lifecycle worker's unit"]["notify"], "Reload systemd manager"
        )
        self.assertEqual(
            tasks["Install the demo lifecycle worker's timer"]["notify"],
            ["Reload systemd manager", "Restart the demo lifecycle timer"],
        )
        handlers = _named(_tasks(_text(HANDLERS)))
        for name in ("Restart the sink reader", "Restart the demo lifecycle timer"):
            self.assertIn(name, handlers)

    def test_no_new_task_runs_a_program_removes_a_file_or_reads_a_secret(self) -> None:
        forbidden = {"command", "shell", "script", "raw", "slurp", "lineinfile", "fetch"}
        for task in _tasks(_text(SINK_TASKS)):
            modules = {key.rsplit(".", 1)[-1] for key in task if key.startswith("ansible.builtin.")}
            self.assertEqual(modules & forbidden, set(), task["name"])
            file = task.get("ansible.builtin.file")
            if isinstance(file, Mapping):
                self.assertNotEqual(file.get("state"), "absent", task["name"])
        self.assertNotIn(
            "no_log",
            _text(SINK_TASKS).replace(
                "Nothing here runs a container, makes a secret or reads one", ""
            ),
        )


if __name__ == "__main__":
    unittest.main()
