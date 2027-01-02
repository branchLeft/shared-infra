"""Helpers the unit tests of the mail sink reader and the demo lifecycle worker share.

They read the role's own files (tasks, vars, units) and hold no expectation of their own: each test
module states what it expects. Names with a leading underscore are this package's, imported by the
test modules next to it.
"""

import hashlib
import json
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from jinja2 import Environment, StrictUndefined, UndefinedError
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
MAIN_TASKS = ROLE / "tasks" / "main.yml"
SINK_TASKS = ROLE / "tasks" / "_sink_reader.yml"
VARS = ROLE / "vars" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
HANDLERS = ROLE / "handlers" / "main.yml"
SPECS = ROLE / "meta" / "argument_specs.yml"
READER = ROLE / "files" / "branchleft-sink-reader.service"

TOKEN_PATH = "{{ control_plane_journey_sink_token_file }}"  # noqa: S105 - a path, not a secret
JOURNEY_DIR = "{{ control_plane_journey_dir }}"
SINK_GROUP = "{{ control_plane_sink_group }}"
REFUSE_TASK = (
    "Refuse a sink group or account that exists at another id, in another group or with a shell"
)
SINK_DIR_TASK = "Make the sink directory"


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


def _regex_search(value: object, pattern: str) -> str | None:
    """Return what ansible.builtin.regex_search returns: the match, its first group, or None."""
    match = re.search(pattern, str(value))
    if match is None:
        return None
    return match.group(1) if match.re.groups else match.group()


def _file_lookup(_name: str, path: str, rstrip: bool = True) -> str:
    """Read a file of the role's files/.

    Raises:
        UndefinedError: the path is not filled in yet, so the caller tries again later.
    """
    if "{{" in path:
        message = f"the path {path} is not filled in yet"
        raise UndefinedError(message)
    text = (ROLE / "files" / path).read_text(encoding="utf-8")
    return text.rstrip("\n") if rstrip else text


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
    environment.filters["ansible.builtin.dict2items"] = lambda mapping: [
        {"key": key, "value": value} for key, value in mapping.items()
    ]
    environment.filters["ansible.builtin.regex_replace"] = lambda value, pattern, replace: re.sub(
        pattern, replace, str(value)
    )
    environment.filters["ansible.builtin.regex_search"] = _regex_search
    environment.filters["ansible.builtin.bool"] = lambda value: str(value).lower() in {"true", "1"}
    environment.filters["ansible.builtin.combine"] = lambda base, extra: {**base, **extra}
    # The access rules and the override checksums are read from the role's files (vars/main.yml).
    environment.filters["hash"] = lambda value, algorithm="sha1": hashlib.new(
        algorithm, str(value).encode("utf-8")
    ).hexdigest()
    environment.globals["lookup"] = _file_lookup
    environment.filters["ansible.builtin.to_nice_json"] = lambda value: json.dumps(
        value, indent=4, sort_keys=True
    )
    # Ansible's `is changed` reads the registered result's `changed` key, false when absent.
    environment.tests["changed"] = lambda value: bool(value.get("changed", False))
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
    # A value is rendered once, when its names resolve: a rendered value may keep braces of its own
    # (a raw block's output), and rendering it again would read them as a template.
    rendered: set[str] = set()
    for _ in range(6):
        for key, value in list(merged.items()):
            if key in rendered or not (isinstance(value, str) and "{{" in value):
                continue
            try:
                merged[key] = environment.from_string(value).render(**merged)
            except UndefinedError:
                continue
            rendered.add(key)
    return merged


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

    def exec_line(self, key: str) -> list[str]:
        """Return the words of the first `key=` command, continuation lines joined."""
        collected: list[str] = []
        joining = False
        for line in self.text.splitlines():
            if line.startswith(f"{key}="):
                joining = True
                line = line.split("=", 1)[1]  # noqa: PLW2901
            elif not joining:
                continue
            collected.append(line.rstrip().removesuffix("\\"))
            if not line.rstrip().endswith("\\"):
                break
        return shlex.split(" ".join(collected))

    def exec_start(self) -> list[str]:
        """Return the words of ExecStart, continuation lines joined."""
        return self.exec_line("ExecStart")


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
FLAG_OPTIONS = {
    "--rm",
    "--read-only",
    "--privileged",
    "--init",
    "-P",
    "--publish-all",
    "--no-healthcheck",
}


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
    # The image bakes a health check on a port this process does not serve, so Docker would mark the
    # container unhealthy for as long as it ran.
    for flag in ("--rm", "--read-only", "--no-healthcheck"):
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


def handler_findings(text: str) -> list[str]:
    """Return each handler that changes a unit and may run in check mode."""
    found: list[str] = []
    for task in _tasks(text):
        module = task.get("ansible.builtin.systemd_service")
        if isinstance(module, Mapping) and "daemon_reload" not in module:
            if "not ansible_check_mode" not in _when(task):
                found.append(f"{task['name']} may run in check mode")
    return found


def _changed(text: str, old: str, new: str) -> str:
    """Return the text with one change, which must have landed exactly once."""
    assert text.count(old) == 1, f"the sabotage needs one place to change: {old!r}"  # noqa: S101
    return text.replace(old, new)
