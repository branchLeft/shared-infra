"""Render, offline, what the control_plane role delivers for the two database socket switches.

The role builds the access rules as text (vars/main.yml: `control_plane_hba_rendered`) and picks
one of three compose override files (tasks/main.yml). The role tests and the real-server test read
the result from here, so they judge the very template the apply renders, not a copy of its output.
Only what those variables use is implemented: the `bool` and `hash` filters and the `file` lookup.
"""

import hashlib
from pathlib import Path

import jinja2
from ruamel.yaml import YAML

ROOT = Path(__file__).resolve().parents[3]
ROLES = ROOT / "ansible" / "roles"
CONTROL_PLANE = ROLES / "control_plane"


def _bool(value: object) -> bool:
    return str(value).lower() in {"true", "yes", "1"} if not isinstance(value, bool) else value


def _hash(value: str, algorithm: str = "sha1") -> str:
    return hashlib.new(algorithm, value.encode("utf-8")).hexdigest()


def _lookup(name: str, path: str, **options: object) -> str:
    if name != "ansible.builtin.file":
        message = f"the lookup {name} is not rendered here"
        raise ValueError(message)
    if "{{" in path:
        message = f"the path {path} is not filled in yet"
        raise jinja2.UndefinedError(message)
    text = (CONTROL_PLANE / "files" / path).read_text(encoding="utf-8")
    return text.rstrip("\n") if options.get("rstrip", True) else text


def role_variables(switches: dict[str, bool]) -> dict[str, object]:
    """The control_plane role's variables, templates rendered, with the switches as given."""
    loaded = YAML(typ="safe").load(
        (CONTROL_PLANE / "vars" / "main.yml").read_text(encoding="utf-8")
    )
    values: dict[str, object] = {**loaded, **switches}
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)  # noqa: S701
    env.filters["ansible.builtin.bool"] = _bool
    env.filters["hash"] = _hash
    env.globals["lookup"] = _lookup
    # A variable may name another that is itself a template: render until nothing changes.
    for _ in range(8):
        changed = False
        for name, value in list(values.items()):
            if isinstance(value, str) and ("{{" in value or "{%" in value):
                try:
                    rendered = env.from_string(value).render(values)
                except jinja2.TemplateError:
                    continue
                if rendered != value:
                    values[name] = rendered
                    changed = True
        if not changed:
            break
    return values


def hba(*, controller: bool, api: bool) -> str:
    """The access rules the role delivers with the given switches."""
    values = role_variables(
        {"control_plane_db_controller_enabled": controller, "control_plane_db_api_enabled": api}
    )
    return str(values["control_plane_hba_rendered"])
