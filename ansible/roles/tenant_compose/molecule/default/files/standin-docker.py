#!/usr/bin/python3 -I
"""Test stand-in for the `docker compose config` calls the deploy wrapper makes before it pins.

The test host has no Docker, so this prints the model of the stack's `compose.yml` in the current
directory. With `--no-interpolate` it prints the file as written, as JSON, which is what the
wrapper's image check reads. Without it, which the wrapper's Nextcloud guard also asks for, it
resolves `${...}` from the environment it was given and names the project, volumes and networks
as Compose does. tests/unit/test_standin_docker.py holds those names to the real Compose.

It fails rather than guess: on a file Compose would also read (`.env`, an override, another
compose file) and on a top-level key it does not model. Every other `docker` call fails, as it
would with no daemon, so nothing here pretends a container exists.
"""

import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path

RENDER = ["compose", "--profile", "*", "config", "--format", "json"]
UNREAD = (
    ".env",
    "compose.yaml",
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
    "docker-compose.override.yaml",
    "docker-compose.override.yml",
)
MODELLED = {"name", "services", "volumes", "networks"}
NAME = re.compile(r"[_A-Za-z][_A-Za-z0-9]*")


class UnsupportedError(Exception):
    """The stack asks for something Compose would refuse, or this does not model."""


def closing_brace(text: str, start: int) -> int:
    """The index of the brace that closes a `${` whose body starts at `start`.

    Raises:
        UnsupportedError: for what Compose refuses or this does not model.
    """
    depth = 1
    for index in range(start, len(text)):
        if text.startswith("${", index):
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    message = "an unclosed `${`"
    raise UnsupportedError(message)


def expand(body: str, env: Mapping[str, str]) -> str:
    """The value of the inside of one `${...}`.

    Raises:
        UnsupportedError: for what Compose refuses or this does not model.
    """
    found = NAME.match(body)
    if not found:
        message = "an invalid variable name"
        raise UnsupportedError(message)
    name, rest = found.group(0), body[found.end() :]
    if not rest:
        return env.get(name, "")
    colon = rest.startswith(":")
    operator, word = rest[colon : colon + 1], rest[colon + 1 :]
    present = bool(env.get(name)) if colon else name in env
    if operator == "-":
        return env[name] if present else interpolate(word, env)
    if operator == "+":
        return interpolate(word, env) if present else ""
    if operator == "?":
        if not present:
            message = f"required variable {name} is missing a value"
            raise UnsupportedError(message)
        return env[name]
    message = "an invalid interpolation"
    raise UnsupportedError(message)


def interpolate(text: str, env: Mapping[str, str]) -> str:
    """`text` with its variables resolved and `$$` read as one `$`.

    Raises:
        UnsupportedError: for what Compose refuses or this does not model.
    """
    out: list[str] = []
    index = 0
    while index < len(text):
        if text[index] != "$":
            out.append(text[index])
            index += 1
        elif text.startswith("$$", index):
            out.append("$")
            index += 2
        elif text.startswith("${", index):
            end = closing_brace(text, index + 2)
            out.append(expand(text[index + 2 : end], env))
            index = end + 1
        else:
            found = NAME.match(text, index + 1)
            if not found:
                message = "a lone `$`"
                raise UnsupportedError(message)
            out.append(env.get(found.group(0), ""))
            index = found.end()
    return "".join(out)


def resolve(node: object, env: Mapping[str, str]) -> object:
    """Every string value resolved. Compose does not interpolate mapping keys."""
    if isinstance(node, str):
        return interpolate(node, env)
    if isinstance(node, dict):
        return {key: resolve(value, env) for key, value in node.items()}
    if isinstance(node, list):
        return [resolve(item, env) for item in node]
    return node


def volume_source(mount: object) -> str | None:
    """The named volume one service mount uses, if it uses one."""
    if isinstance(mount, dict):
        source = mount.get("source")
        return str(source) if mount.get("type") == "volume" and source else None
    source, separator, _ = str(mount).partition(":")
    return source if separator and not source.startswith(("/", ".", "~")) else None


def named(declared: object, used: set[str], project: str) -> dict[str, object]:
    """The used volumes or networks, each with the name Compose would give it.

    Raises:
        UnsupportedError: for what Compose refuses or this does not model.
    """
    declared = declared if isinstance(declared, dict) else {}
    result: dict[str, object] = {}
    for key in sorted(used):
        if key != "default" and key not in declared:
            message = f"service refers to undefined volume or network {key}"
            raise UnsupportedError(message)
        entry = dict(declared.get(key) or {})
        if not entry.get("name"):
            entry["name"] = key if entry.get("external") else f"{project}_{key}"
        result[key] = entry
    return result


def resolved_model(raw: dict[str, object], directory: str, env: Mapping[str, str]) -> object:
    """The model as `docker compose config` prints it, as far as its names go.

    Raises:
        UnsupportedError: for what Compose refuses or this does not model.
    """
    unknown = sorted(key for key in raw if key not in MODELLED and not key.startswith("x-"))
    if unknown:
        message = f"top-level {unknown[0]} is not modelled"
        raise UnsupportedError(message)
    model = resolve(raw, env)
    if not isinstance(model, dict):
        message = "the compose file is not a mapping"
        raise UnsupportedError(message)
    fallback = re.sub(r"[^a-z0-9_-]", "", directory.lower()).lstrip("_-")
    project = env.get("COMPOSE_PROJECT_NAME") or model.get("name") or fallback
    volumes: set[str] = set()
    networks: set[str] = set()
    for service in model["services"].values():
        if "extends" in service:
            message = "`extends` is not modelled"
            raise UnsupportedError(message)
        volumes.update(filter(None, map(volume_source, service.get("volumes") or [])))
        if "network_mode" not in service:
            networks.update(service.get("networks") or ["default"])
    model["name"] = project
    for key, used in (("volumes", volumes), ("networks", networks)):
        entries = named(model.pop(key, None), used, str(project))
        if entries:
            model[key] = entries
    return model


def main(argv: list[str]) -> int:
    arguments = argv[1:]
    if arguments not in (RENDER, [*RENDER, "--no-interpolate"]):
        print("stand-in docker: only `compose config --format json` is supported", file=sys.stderr)
        return 1
    unread = [name for name in UNREAD if Path(name).exists()]
    if unread:
        print(f"stand-in docker: {unread[0]} is not modelled", file=sys.stderr)
        return 1
    try:
        import yaml
    except ImportError:
        print("stand-in docker: PyYAML is not installed on the test host", file=sys.stderr)
        return 3
    model = yaml.safe_load(Path("compose.yml").read_text(encoding="utf-8"))
    if "--no-interpolate" not in arguments:
        try:
            model = resolved_model(model, Path.cwd().name, os.environ)
        except UnsupportedError as error:
            print(f"stand-in docker: {error}", file=sys.stderr)
            return 1
    json.dump(model, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
