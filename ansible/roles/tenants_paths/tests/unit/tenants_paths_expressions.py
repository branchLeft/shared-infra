"""Evaluates the role's own Ansible expressions with jinja2, for the unit tests.

The assert tasks, loops and variables are read from the role's task files and run as written.
Only the filters and tests the role's rules use are supplied, with the meaning Ansible gives them.
Anything else is an error, so a rule that starts to rely on another filter fails loudly
instead of passing.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import cast

import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks"

Value = object
Context = dict[str, Value]


def _match(value: Value, pattern: str) -> bool:
    return re.match(pattern, str(value)) is not None


def _search(value: Value, pattern: str) -> bool:
    return re.search(pattern, str(value)) is not None


def _zip(value: Iterable[Value], other: Iterable[Value]) -> list[tuple[Value, Value]]:
    return list(zip(value, other, strict=False))


def _difference(value: Iterable[Value], other: Iterable[Value]) -> list[Value]:
    excluded = list(other)
    return [item for item in value if item not in excluded]


def _dict2items(value: dict[str, Value]) -> list[dict[str, Value]]:
    return [{"key": key, "value": item} for key, item in value.items()]


def _b64decode(value: str) -> str:
    return base64.b64decode(value).decode("utf-8")


def _hash(value: str, algorithm: str) -> str:
    return hashlib.new(algorithm, value.encode("utf-8")).hexdigest()


def _regex_replace(value: Value, pattern: str, replacement: str) -> str:
    return re.sub(pattern, replacement, str(value))


def _regex_escape(value: Value) -> str:
    return re.escape(str(value))


def _basename(value: str) -> str:
    return os.path.basename(value)


def environment() -> jinja2.Environment:
    """A strict jinja2 environment with the Ansible filters and tests the role uses."""
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - an expression, not HTML
    env.tests["match"] = _match
    env.tests["search"] = _search
    env.filters.update(
        {
            "zip": _zip,
            "difference": _difference,
            "dict2items": _dict2items,
            "b64decode": _b64decode,
            "hash": _hash,
            "regex_replace": _regex_replace,
            "regex_escape": _regex_escape,
            "basename": _basename,
        }
    )
    return env


def load_yaml_mapping(path: Path) -> dict[str, Value]:
    document = cast(object, yaml.safe_load(path.read_text(encoding="utf-8")))
    if not isinstance(document, dict):
        raise TypeError(f"not-mapping:{path}")
    return cast(dict[str, Value], document)


def load_yaml_list(path: Path) -> list[dict[str, Value]]:
    document = cast(object, yaml.safe_load(path.read_text(encoding="utf-8")))
    if not isinstance(document, list):
        raise TypeError(f"not-list:{path}")
    return [cast(dict[str, Value], task) for task in document if isinstance(task, dict)]


def flatten(tasks: list[dict[str, Value]]) -> list[dict[str, Value]]:
    """Each task, then the tasks inside its block, rescue and always sections, at any depth."""
    found: list[dict[str, Value]] = []
    for task in tasks:
        found.append(task)
        for section in ("block", "rescue", "always"):
            nested = task.get(section)
            if isinstance(nested, list):
                found.extend(flatten(cast(list[dict[str, Value]], nested)))
    return found


def load_tasks(path: Path) -> list[dict[str, Value]]:
    return flatten(load_yaml_list(path))


def _render_tree(value: Value, env: jinja2.Environment, context: Context) -> Value:
    if isinstance(value, str) and "{{" in value:
        return env.from_string(value).render(context)
    if isinstance(value, dict):
        mapping = cast(dict[str, Value], value)
        return {key: _render_tree(item, env, context) for key, item in mapping.items()}
    return value


def role_variables(overrides: Context | None = None) -> Context:
    """The role's defaults and constants, with the templated values rendered as Ansible would."""
    env = jinja2.Environment(undefined=jinja2.Undefined)  # noqa: S701 - plain text, not HTML
    raw: Context = {}
    raw.update(load_yaml_mapping(ROLE / "defaults" / "main.yml"))
    raw.update(load_yaml_mapping(ROLE / "vars" / "main.yml"))
    resolved: Context = dict(raw)
    for _ in range(3):
        resolved = {key: _render_tree(value, env, resolved) for key, value in raw.items()}
    resolved["enrolled_host"] = "ops1"
    resolved.update(overrides or {})
    return resolved


def find_task(tasks: list[dict[str, Value]], fragment: str) -> dict[str, Value]:
    """The first task, at any depth of block, whose name holds the fragment.

    Raises:
        LookupError: no task at any depth holds the fragment.
    """
    for task in tasks:
        if fragment in str(task.get("name", "")):
            return task
        nested = task.get("block")
        if isinstance(nested, list):
            try:
                return find_task(cast(list[dict[str, Value]], nested), fragment)
            except LookupError:
                pass
    raise LookupError(fragment)


def _expression(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("{{") and stripped.endswith("}}") and stripped.count("{{") == 1:
        return stripped[2:-2].strip()
    return stripped


def value_of(env: jinja2.Environment, text: Value, context: Context) -> Value:
    """A task's templated value: one expression gives its value, text with braces is rendered."""
    if not isinstance(text, str):
        return text
    stripped = text.strip()
    if stripped.startswith("{{") and stripped.endswith("}}") and stripped.count("{{") == 1:
        return env.compile_expression(_expression(stripped), undefined_to_none=False)(**context)
    if "{{" in stripped:
        return env.from_string(stripped).render(context)
    return stripped


def task_vars(env: jinja2.Environment, task: dict[str, Value], context: Context) -> Context:
    declared = task.get("vars")
    if not isinstance(declared, dict):
        return {}
    return {
        key: value_of(env, value, context)
        for key, value in cast(dict[str, Value], declared).items()
    }


def loop_items(env: jinja2.Environment, task: dict[str, Value], context: Context) -> list[Value]:
    loop = task.get("loop")
    if loop is None:
        return [None]
    values = value_of(env, loop, context)
    if not isinstance(values, Iterable) or isinstance(values, str):
        raise TypeError("loop-not-list")
    return list(values)


def evaluate(env: jinja2.Environment, expression: str, context: Context) -> Value:
    return env.compile_expression(_expression(expression), undefined_to_none=False)(**context)


def assertion_results(task: dict[str, Value], context: Context) -> Iterator[Value]:
    """Each `that` expression of an assert task, for each loop item, in order, one at a time.

    Ansible stops at the first condition that does not hold, so a later one may rely on it.

    Raises:
        TypeError: the task is not an assert.
    """
    env = environment()
    assertion = task.get("ansible.builtin.assert")
    if not isinstance(assertion, dict):
        raise TypeError("not-an-assert")
    expressions = cast(list[str], cast(dict[str, Value], assertion)["that"])
    for item in loop_items(env, task, context):
        local: Context = {**context, "item": item}
        local.update(task_vars(env, task, local))
        for expression in expressions:
            yield evaluate(env, expression, local)


def set_fact_value(task: dict[str, Value], name: str, context: Context) -> Value:
    """The value a set_fact task gives one of its facts.

    Raises:
        TypeError: the task is not a set_fact.
    """
    facts = task.get("ansible.builtin.set_fact")
    if not isinstance(facts, dict):
        raise TypeError("not-a-set-fact")
    return value_of(environment(), cast(dict[str, Value], facts)[name], context)


def passes(task: dict[str, Value], context: Context) -> bool:
    """True when every assertion of the task holds."""
    return all(bool(result) for result in assertion_results(task, context))


def made_up_key(label: str) -> str:
    """A public key made up for a test: the key type and 32 digest bytes, with no private half."""
    blob = b"".join(
        len(part).to_bytes(4, "big") + part
        for part in (b"ssh-ed25519", hashlib.sha256(label.encode("ascii")).digest())
    )
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


def render_template(name: str, context: Context) -> str:
    """A template of the role, rendered with the settings Ansible uses for templates."""
    env = jinja2.Environment(  # noqa: S701 - plain text, not HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )
    source = (ROLE / "templates" / name).read_text(encoding="utf-8")
    return env.from_string(source).render(context)
