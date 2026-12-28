#!/usr/bin/env python3
"""Structural check of the control-plane stack files, on their parsed YAML.
Refuses the Zitadel master key in any spelling, and the exit codes are 0 clean, 1 violation, 2 unreadable.
See stack_keys_check.comments.md, block 1.
"""

import pathlib
import shlex
import sys

import yaml

# A key that pulls another file's contents in whole. Its values would reach a
# service without being named, so the named-variable checks cannot see them.
FORBIDDEN = frozenset({"env_file", "include", "extends"})

# The one `extends` allowed: the front door takes its replica count from the file the control_plane role
# copies beside compose.yml. That file is read here and must hold nothing but `scale` (0 or 1) on the
# front door, so the file it pulls in is checked as strictly as this one. Any other `extends` stays refused.
FRONT_DOOR_SWITCH_FILE = "frontdoor.switch.yml"
FRONT_DOOR_SWITCH_EXTENDS = {"file": FRONT_DOOR_SWITCH_FILE, "service": "frontdoor"}
FRONT_DOOR_SWITCH_SOURCES = ("frontdoor.held.yml", "frontdoor.on.yml")

MASTER_KEY_MARKER = "MASTERKEY"
MASTER_KEY_FLAG_PREFIX = "--masterkey"
MASTER_KEY_FILE_FLAG = "--masterkeyFile"
MASTER_KEY_FILE_PATH = "/run/secrets/zitadel-masterkey"

# Every service key the stack files carry today. A new key is added here on
# purpose, with the reason it cannot bring in another file's values.
ALLOWED_SERVICE_KEYS = {
    "cap_add": "capabilities given back after cap_drop; names no file, and the tests pin which service holds which",
    "cap_drop": "capabilities removed; carries no value",
    "command": "the phase the runtime runs; names no file",
    "cpu_shares": "scheduler weight; carries no value",
    "cpus": "a CPU ceiling; a number",
    "depends_on": "start order between the stack's own services",
    "environment": "named variables only; the checker refuses a master-key variable by name and the tests pin the named variables",
    "healthcheck": "the probe command; carries no value",
    "image": "the image reference, pinned by digest and checked by the tests",
    "mem_limit": "memory cap, checked against the measured budget",
    "oom_score_adj": "kill priority, checked by the tests",
    "pids_limit": "a process-count ceiling; a number",
    "ports": "published addresses, checked by the tests",
    "profiles": "gates the application services behind the apps profile",
    "read_only": "a read-only root file system; carries no value",
    "restart": "restart policy; carries no value",
    "scale": "how many instances; a number from a variable the project's .env sets, and 0 keeps an unenabled service off",
    "secrets": "secrets mounted as files from the top-level secrets block",
    "security_opt": "no-new-privileges only, pinned by the tests; carries no value",
    "tmpfs": "an in-memory scratch mount; names no file",
    "volumes": "bind mounts and named volumes, checked by the tests",
}


def is_list_of_strings(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def environment_is_readable(environment: object) -> bool:
    """An unset environment, a mapping, or a list of strings. Anything else is refused."""
    return environment is None or isinstance(environment, dict) or is_list_of_strings(environment)


def command_is_readable(command: object) -> bool:
    """An unset command, a string, or a list of strings. Anything else is refused."""
    return command is None or isinstance(command, str) or is_list_of_strings(command)


def environment_names(environment: object) -> list[str]:
    """The variable names an environment value sets: mapping keys, or list entries before '='."""
    if isinstance(environment, dict):
        return [str(key) for key in environment]
    if isinstance(environment, list):
        return [entry.split("=", 1)[0] for entry in environment]
    return []


def command_tokens(command: object) -> list[str]:
    """The arguments of a command; a string is split the way a shell would split it."""
    if isinstance(command, str):
        return shlex.split(command)
    if isinstance(command, list):
        return list(command)
    return []


def unsupported_shape_problem(name: str, field: str, label: str) -> str:
    """Refusal for a field whose value is neither unset nor a shape the checker reads."""
    return (
        f"{label}: service '{name}' {field} has an unsupported shape; "
        "the master key cannot be checked"
    )


def is_allowed_master_key_flag(tokens: list[str], index: int) -> bool:
    """True only for the exact pair --masterkeyFile /run/secrets/zitadel-masterkey."""
    following = tokens[index + 1] if index + 1 < len(tokens) else None
    return tokens[index] == MASTER_KEY_FILE_FLAG and following == MASTER_KEY_FILE_PATH


def environment_problems(name: str, service: dict[str, object], label: str) -> list[str]:
    """Master-key variables named in the environment. The value is never echoed."""
    if not environment_is_readable(service.get("environment")):
        return [unsupported_shape_problem(name, "environment", label)]
    return [
        (
            f"{label}: service '{name}' environment names '{variable}'; "
            "the master key is read from a secret file only"
        )
        for variable in environment_names(service.get("environment"))
        if MASTER_KEY_MARKER in variable.upper()
    ]


def command_problems(name: str, service: dict[str, object], label: str) -> list[str]:
    """Master-key flags in the command, failing closed when a string cannot be split."""
    if not command_is_readable(service.get("command")):
        return [unsupported_shape_problem(name, "command", label)]
    try:
        tokens = command_tokens(service.get("command"))
    except ValueError:
        return [
            (
                f"{label}: service '{name}' command cannot be split into arguments; "
                "the master key flags cannot be checked"
            )
        ]
    return [
        f"{label}: service '{name}' command has '{token}'; "
        f"only '{MASTER_KEY_FILE_FLAG} {MASTER_KEY_FILE_PATH}' is accepted"
        for index, token in enumerate(tokens)
        if token.lower().startswith(MASTER_KEY_FLAG_PREFIX.lower())
        and not is_allowed_master_key_flag(tokens, index)
    ]


def service_problems(name, service, label):
    """Problems in one service: a file-pulling key, a key not on the allowlist, or a master key."""
    if not isinstance(service, dict):
        return [f"{label}: service '{name}' is not a mapping"]
    problems = []
    for key in service:
        if key == "extends" and name == "frontdoor" and service[key] == FRONT_DOOR_SWITCH_EXTENDS:
            continue  # checked against its source files in switch_source_problems
        if key in FORBIDDEN:
            problems.append(
                f"{label}: service '{name}' key '{key}' pulls another file in; "
                "env_file would reach the administrator credential past the "
                "named-variable check"
            )
        elif key not in ALLOWED_SERVICE_KEYS:
            problems.append(
                f"{label}: service '{name}' key '{key}' is not in "
                "ALLOWED_SERVICE_KEYS; add it there deliberately, with a reason"
            )
    problems.extend(environment_problems(name, service, label))
    problems.extend(command_problems(name, service, label))
    return problems


def violations(document, label):
    """Every problem in one parsed stack file, each naming its key."""
    if not isinstance(document, dict):
        return [f"{label}: the file is not a mapping"]
    problems = [
        f"{label}: top-level '{key}' pulls another file in" for key in document if key in FORBIDDEN
    ]
    for name, service in (document.get("services") or {}).items():
        if name in FORBIDDEN:
            problems.append(f"{label}: service named '{name}' pulls another file in")
        problems.extend(service_problems(name, service, label))
    return problems


def uses_front_door_switch(document):
    """True when the document's front door takes the switch file through its one allowed `extends`."""
    services = document.get("services") if isinstance(document, dict) else None
    front_door = services.get("frontdoor") if isinstance(services, dict) else None
    return isinstance(front_door, dict) and front_door.get("extends") == FRONT_DOOR_SWITCH_EXTENDS


def switch_source_problems(directory):
    """Each source the switch file can be copied from must hold exactly one key: the front door's scale, 0 or 1."""
    problems = []
    for source in FRONT_DOOR_SWITCH_SOURCES:
        with open(pathlib.Path(directory) / source, encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
        label = source
        if document != {"services": {"frontdoor": {"scale": 0}}} and document != {
            "services": {"frontdoor": {"scale": 1}}
        }:
            problems.append(
                f"{label}: must hold only services.frontdoor.scale, set to 0 or 1, because "
                "compose.yml's front door extends it"
            )
    return problems


def check_file(path):
    """Parse one stack file and return its problems. Raises if it cannot be read."""
    with open(path, encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    problems = violations(document, pathlib.Path(path).name)
    if uses_front_door_switch(document):
        problems.extend(switch_source_problems(pathlib.Path(path).parent))
    return problems


def main(argv):
    if not argv:
        print("usage: stack_keys_check.py FILE...", file=sys.stderr)
        return 2
    problems = []
    for name in argv:
        try:
            problems.extend(check_file(name))
        except (OSError, yaml.YAMLError) as error:
            print(f"{name}: cannot read or parse: {error}", file=sys.stderr)
            return 2
    for line in problems:
        print(line)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
