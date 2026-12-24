"""Pins on the ci_jump role: its copies stay equal to their homes and its output stays clean.

See test_ci_jump_pins.comments.md, block 1.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

import jinja2
import jinja2.meta
import yaml  # type: ignore[import-untyped]
from check_enrolment import read_host_roles_raw

ROOT = Path(__file__).resolve().parents[2]
ROLE = "ansible/roles/ci_jump"
MODULE = f"{ROLE}/library/ci_jump_authorized_keys.py"
HOMES = (
    "ansible/roles/ci_login/vars/main.yml",
    "ansible/roles/tunnel_account/vars/main.yml",
    "ansible/checks/host_roles",
    "ansible/roles/host_inputs/vars/main.yml",
)
OWNER_VARS = "ansible/owner_vars"
SCAN_CITATION = ("ssh-check-hosts/action.yml", "v1.0.19", "line 434")
ROLE_PREFIX = "ci_jump_"
# The variables whose default is empty: the role ships with no address, destination or key.
INERT_EMPTY = ("ci_jump_own_address", "ci_jump_destinations", "ci_jump_keys")
# The jump account's name is the owner's secret. It is the one role variable that is not in an
# owner_vars file: it reaches the role through the host's private inputs file, set by host_inputs.
SECRET_VARIABLE = "ci_jump_user"  # noqa: S105
# The second account's name, likewise: a host input, in no file of the repository.
SPOOL_SECRET_VARIABLE = "ci_jump_spool_user"  # noqa: S105
SPOOL_PREFIX = "ci_jump_spool_"
# The second account's name is the role's constant, public by design (vars/main.yml): one port on
# one private host, used by no pipeline. The pins hold the constant to this literal, apart from
# every name the owned accounts hold, so it can be neither the pipeline's nor the first account's.
SPOOL_ACCOUNT_LITERAL = "spool-jump"
# The one host the second account's list may hold on edget, when the owner turns the account on:
# app-t1, the spool host (its private address in the tenants address plan).
SPOOL_EDGET_HOST = "10.20.1.201"
# The second account's variables whose default is empty or off, and the one with a default of 22.
SPOOL_INERT_EMPTY = ("ci_jump_spool_destinations", "ci_jump_spool_keys")
# The hosts whose owner_vars file may carry the second account's variables, and whose private
# inputs row holds its name (check_enrolment.py holds the same list; this pin reads the real files).
SPOOL_HOSTS = ("edget",)
# A realistic name for the pins to render paths with: the lowercase-hyphen shape of a real one. It
# is made up here and is not the owner's.
SAMPLE_NAME = "gate-hopper"
KEY_TYPE = "ssh-ed25519"
# A well-formed ed25519 key made for the test: the blob is the type and 32 bytes.
SAMPLE_BODY = "AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"


def _variables(path: Path) -> dict[str, object]:
    document: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    return (
        {str(key): value for key, value in document.items()} if isinstance(document, dict) else {}
    )


def _load_module(root: Path) -> types.ModuleType:
    """Import the role's module from the tree under root, as a new module each time.

    See test_ci_jump_pins.comments.md, block 2.

    Raises:
        ImportError: when the file cannot be loaded as a module.
    """
    name = f"ci_jump_pins_{len(sys.modules)}"
    spec = importlib.util.spec_from_file_location(name, root / MODULE)
    if spec is None or spec.loader is None:
        message = f"cannot load {MODULE}"
        raise ImportError(message)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    # No bytecode is written: a sabotage that keeps the file's size, put back within the same
    # second, would otherwise leave a cache the next load trusts (it checks only mtime and size).
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def _strings(node: object, keys: tuple[str, ...]) -> list[str]:
    """Every text under one of the named keys, anywhere in a loaded YAML document."""
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in keys and isinstance(value, str):
                found.append(value)
            found.extend(_strings(value, keys))
    elif isinstance(node, list):
        for item in node:
            found.extend(_strings(item, keys))
    return found


def _tasks(role: Path, name: str) -> list[dict[str, object]]:
    document: object = yaml.safe_load((role / "tasks" / name).read_text(encoding="utf-8"))
    return [
        task for task in (document if isinstance(document, list) else []) if isinstance(task, dict)
    ]


def _environment() -> jinja2.Environment:
    """The Jinja settings Ansible renders a template with."""
    return jinja2.Environment(trim_blocks=True, keep_trailing_newline=True)  # noqa: S701


def _source(root: Path, name: str) -> str:
    return (root / ROLE / "templates" / name).read_text(encoding="utf-8")


def _render(
    root: Path,
    name: str,
    destinations: list[str],
    user: str = SAMPLE_NAME,
    keys: list[dict[str, object]] | None = None,
    port: int = 22,
) -> str:
    """Render one of the role's templates the way Ansible does, with its role variables. The same
    values are given to both accounts' variables, so each template reads only its own."""
    mine = _variables(root / ROLE / "vars" / "main.yml")
    entries = keys if keys is not None else [{"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment"}]
    return (
        _environment()
        .from_string(_source(root, name))
        .render(
            ci_jump_keys=entries,
            ci_jump_user=user,
            ci_jump_destinations=destinations,
            ci_jump_spool_keys=entries,
            ci_jump_spool_user=user,
            ci_jump_spool_destinations=destinations,
            ci_jump_spool_port=port,
            **{key: value for key, value in mine.items() if isinstance(value, str | int)},
        )
    )


def _template_lines(
    root: Path, destinations: list[str], keys: list[dict[str, object]] | None = None
) -> list[str]:
    """The key template's lines."""
    text = _render(root, "authorized_keys.j2", destinations, keys=keys)
    return [line for line in text.splitlines() if line.strip()]


def _template_variables(root: Path, name: str) -> set[str]:
    """Every variable a template reads."""
    return jinja2.meta.find_undeclared_variables(_environment().parse(_source(root, name)))


class _Host:
    """A host that holds one jump account whose values are hostile, for the output pin."""

    def __init__(self, module: types.ModuleType) -> None:
        self.module = module

    def accounts(self) -> list[object]:
        """An account named like a credential, and its shell."""
        return [
            self.module.Account(
                "hostilename", 1001, "/home/hostilename", "/usr/sbin/nologin=EXAMPLE_VALUE"
            )
        ]

    def read(self, path: str) -> str | None:
        """Key lines whose option values read like credentials."""
        if not path.endswith("/authorized_keys"):
            return None
        return (
            'restrict,permitopen="secret:2222",permitopen="token=abcdefgh:22",'
            'command="password=EXAMPLE_VALUE",from="api_key:EXAMPLE_VALUE" '
            f"{KEY_TYPE} {SAMPLE_BODY} secret=EXAMPLE_COMMENT\n"
            f'permitlisten="credential:12345" {KEY_TYPE} {SAMPLE_BODY}\n'
        )

    def info(self, path: str) -> object:
        """A file that is not root's."""
        del path
        return self.module.FileInfo(1001, 1001, 0o666, True, False)

    def sshd_test(self, user: str | None, address: str) -> dict[str, list[str]]:
        """Settings whose values read like credentials."""
        del user, address
        return {
            "authorizedkeyscommand": ["/usr/local/bin/x --secret=EXAMPLE_VALUE"],
            "authorizedkeysfile": [".ssh/authorized_keys token:abcdefgh"],
            "permitopen": ["password=abcdefgh:22"],
        }


def _owner_files(root: Path) -> dict[str, dict[str, object]]:
    """Every owner_vars file, by host."""
    return {path.stem: _variables(path) for path in sorted((root / OWNER_VARS).glob("*.yml"))}


def problems(root: Path) -> list[str]:
    """Return one finding per broken pin in the tree under ``root``."""
    found: list[str] = []
    role = root / ROLE
    module = _load_module(root)
    mine = _variables(role / "vars" / "main.yml")
    login = _variables(root / HOMES[0])
    tunnel = _variables(root / HOMES[1])

    # The module pins the constants for itself, as the oracle of its read-back.
    if mine.get("ci_jump_port") != module.PINNED_PORT:
        found.append("ci_jump_port differs from the module's PINNED_PORT")
    if str(mine.get("ci_jump_fixed_options", "")).split(",") != list(module.PINNED_FIXED_OPTIONS):
        found.append("ci_jump_fixed_options differs from the module's PINNED_FIXED_OPTIONS")
    if mine.get("ci_jump_forced_command") != module.PINNED_COMMAND:
        found.append("ci_jump_forced_command differs from the module's PINNED_COMMAND")
    for variable, constant in (
        ("ci_jump_key_dir", "KEY_DIR"),
        ("ci_jump_key_file", "KEY_FILE"),
        ("ci_jump_sshd_dropin", "DROPIN_FILE"),
    ):
        if mine.get(variable) != getattr(module, constant):
            found.append(f"{variable} differs from the module's {constant}")
    if (
        mine.get("ci_jump_sshd_dropin")
        != f"{mine.get('ci_jump_sshd_config_dir')}/40-branchleft-jump.conf"
    ):
        found.append("ci_jump_sshd_dropin is not the 40- file of ci_jump_sshd_config_dir")
    # The second account's two paths are copies of the module's, are not the first account's, and
    # sit in the first account's directories.
    for variable, constant in (
        ("ci_jump_spool_key_file", "SPOOL_KEY_FILE"),
        ("ci_jump_spool_sshd_dropin", "SPOOL_DROPIN_FILE"),
    ):
        if mine.get(variable) != getattr(module, constant):
            found.append(f"{variable} differs from the module's {constant}")
    if mine.get("ci_jump_spool_key_file") in (mine.get("ci_jump_key_file"), module.KEY_FILE):
        found.append("the second account's key file is the first account's")
    if mine.get("ci_jump_spool_sshd_dropin") in (
        mine.get("ci_jump_sshd_dropin"),
        module.DROPIN_FILE,
    ):
        found.append("the second account's drop-in is the first account's")
    if (
        mine.get("ci_jump_spool_sshd_dropin")
        != f"{mine.get('ci_jump_sshd_config_dir')}/41-branchleft-jump-spool.conf"
    ):
        found.append("ci_jump_spool_sshd_dropin is not the 41- file of ci_jump_sshd_config_dir")
    if mine.get("ci_jump_spool_key_file") != f"{mine.get('ci_jump_key_dir')}/branchleft-jump-spool":
        found.append("ci_jump_spool_key_file is not in ci_jump_key_dir")
    if mine.get("ci_jump_spool_reload_marker") == mine.get("ci_jump_reload_marker"):
        found.append("the second account shares the first account's reload marker")
    # The second account's name is a constant of the role and is public: held to its literal, and
    # apart from every name another role owns and from the first account's (a secret, so no pin
    # can compare it; the owned-accounts copy below is the one that can be checked here).
    if mine.get("ci_jump_spool_account") != SPOOL_ACCOUNT_LITERAL:
        found.append("ci_jump_spool_account is not the second account's constant name")
    owned_names = mine.get("ci_jump_owned_accounts")
    if isinstance(owned_names, dict) and SPOOL_ACCOUNT_LITERAL in owned_names.values():
        found.append("the second account's name is one of the names another role owns")
    found.extend(_path_findings(mine, module))

    # Remote forwarding: the module must require sshd to say local for the account, and the
    # drop-in must say it. A key line with port-forwarding opens a port on the jump host (ssh -R)
    # under any other value.
    if module.EXPECTED_EFFECTIVE.get("allowtcpforwarding") != "local":
        found.append("the module does not require AllowTcpForwarding local for the jump account")
    if module.EFFECTIVE_CODES.get("allowtcpforwarding") != "E-SSHD-FORWARDING":
        found.append("the module does not refuse a forwarding setting that is not local")

    # One account has one owning role: the accounts other roles own are copies of their homes.
    expected_owned = {
        "root": "root",
        "ci_login": login.get("ci_login_user"),
        "tunnel_account": tunnel.get("tunnel_account_user"),
    }
    if mine.get("ci_jump_owned_accounts") != expected_owned:
        found.append("ci_jump_owned_accounts differs from ci_login_user and tunnel_account_user")

    found.extend(_template_findings(root, module))
    found.extend(_interface_findings(root, role))
    found.extend(_scan_findings(role, module))
    found.extend(_task_findings(role))
    return found


def _render_text(text: str, user: str) -> str:
    """Render one role variable's text with the account's name, as Ansible would."""
    return _environment().from_string(text).render(ci_jump_user=user)


def _path_findings(mine: dict[str, object], module: types.ModuleType) -> list[str]:
    """No path the role writes or the module pins is made from the account's name, and the paths

    See test_ci_jump_pins.comments.md, block 3.
    """
    found: list[str] = []
    managed = (
        "ci_jump_key_dir",
        "ci_jump_key_file",
        "ci_jump_sshd_dropin",
        "ci_jump_sshd_config_dir",
        "ci_jump_reload_marker",
        "ci_jump_spool_key_file",
        "ci_jump_spool_sshd_dropin",
        "ci_jump_spool_reload_marker",
    )
    for variable in managed:
        text = mine.get(variable)
        if not isinstance(text, str) or SAMPLE_NAME in _render_text(text, SAMPLE_NAME):
            found.append(f"{variable} is made from the account's name")
        elif "{{" in text:
            found.append(f"{variable} is templated; a managed path is a literal")
    for constant in ("KEY_DIR", "KEY_FILE", "DROPIN_FILE", "SPOOL_KEY_FILE", "SPOOL_DROPIN_FILE"):
        if SAMPLE_NAME in getattr(module, constant) or "{" in getattr(module, constant):
            found.append(f"the module's {constant} is made from the account's name")
    legacy = (
        "ci_jump_legacy_dir",
        "ci_jump_legacy_key_file",
        "ci_jump_legacy_dropin",
    )
    for variable in legacy:
        text = mine.get(variable)
        if not isinstance(text, str) or SAMPLE_NAME not in _render_text(text, SAMPLE_NAME):
            found.append(f"{variable} is not made from the account's name (the earlier layout is)")
    if mine.get("ci_jump_legacy_files") != [
        "{{ ci_jump_legacy_dropin }}",
        "{{ ci_jump_legacy_key_file }}",
    ]:
        found.append("ci_jump_legacy_files is not the earlier drop-in and key file")
    return found


def _template_findings(root: Path, module: types.ModuleType) -> list[str]:
    """The templates that write the files and the module that judges them agree, and both are
    made from the one destination list."""
    found: list[str] = []
    destinations = ["db-t1", "10.0.0.5", "app-t1"]
    # Three keys: one that takes the shared list, one with a list of its own that shares a host
    # with it (in another letter case) and adds one, and one with a list of its own and nothing in
    # common. The Match block must then hold the union, each host once.
    other_body = SAMPLE_BODY.replace("AQEB", "AgIC", 1)
    third_body = SAMPLE_BODY.replace("AQEB", "AwMD", 1)
    own_one = ["APP-T1", "10.0.0.9"]
    own_two = ["10.0.0.11"]
    keys: list[dict[str, object]] = [
        {"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment"},
        {"key": f"{KEY_TYPE} {other_body} b comment", "destinations": own_one},
        {"key": f"{KEY_TYPE} {third_body} c comment", "destinations": own_two},
    ]
    parsed = [(KEY_TYPE, SAMPLE_BODY), (KEY_TYPE, other_body), (KEY_TYPE, third_body)]
    own_lists = [None, own_one, own_two]
    wanted = module.wanted_lines(destinations, parsed, own_lists)
    permitted = module.permitted_destinations(destinations, own_lists, len(parsed))
    try:
        written = _template_lines(root, destinations, keys)
        dropin = _render(root, "sshd-drop-in.conf.j2", destinations, keys=keys)
    except jinja2.TemplateError:
        written, dropin = [], ""
    if [line.strip() for line in written] != wanted:
        found.append("templates/authorized_keys.j2 writes other lines than the module expects")
    if dropin != module.wanted_dropin(SAMPLE_NAME, permitted):
        found.append("templates/sshd-drop-in.conf.j2 writes other text than the module expects")

    # One source: the destinations of the key lines and of the Match block come from the shared
    # list and the keys' own lists, and no other variable, so the two cannot be edited apart.
    try:
        key_vars = _template_variables(root, "authorized_keys.j2")
        dropin_vars = _template_variables(root, "sshd-drop-in.conf.j2")
    except jinja2.TemplateError:
        key_vars, dropin_vars = set(), set()
    for label, names in (("authorized_keys.j2", key_vars), ("sshd-drop-in.conf.j2", dropin_vars)):
        listed = {name for name in names if "destination" in name}
        if listed != {"ci_jump_destinations"}:
            found.append(
                f"templates/{label} must read its destinations from ci_jump_destinations only"
            )
    if dropin_vars - {
        "ci_jump_user",
        "ci_jump_keys",
        "ci_jump_destinations",
        "ci_jump_port",
        "ci_jump_key_file",
        "ci_jump_forced_command",
    }:
        found.append("templates/sshd-drop-in.conf.j2 reads a variable the pins do not know")
    if key_vars - {
        "ci_jump_keys",
        "ci_jump_destinations",
        "ci_jump_port",
        "ci_jump_fixed_options",
        "ci_jump_forced_command",
    }:
        found.append("templates/authorized_keys.j2 reads a variable the pins do not know")
    try:
        in_keys = [re.findall(r'permitopen="([^"]+)"', line) for line in written]
        permit = next(
            (
                line.split()[1:]
                for line in dropin.splitlines()
                if line.strip().startswith("PermitOpen")
            ),
            [],
        )
    except IndexError:
        in_keys, permit = [], []
    each = [destinations, own_one, own_two]
    if in_keys != [[f"{item}:22" for item in listed] for listed in each]:
        found.append("a key line does not carry its own destinations, or the shared list")
    if permit != [f"{item}:22" for item in permitted] or sorted(
        {item.lower() for line in in_keys for item in line}
    ) != sorted(item.lower() for item in permit):
        found.append("the Match block does not carry the union of the key lines' destinations")
    found.extend(_spool_template_findings(root, module))
    return found


def _spool_account(root: Path) -> str:
    """The second account's name as the role holds it (its constant in vars/main.yml)."""
    return str(_variables(root / ROLE / "vars" / "main.yml").get("ci_jump_spool_account", ""))


def _spool_template_findings(root: Path, module: types.ModuleType) -> list[str]:
    """The second account's templates and the module's spool profile agree, are made from the
    second account's own variables alone, and carry its port in both files."""
    found: list[str] = []
    destinations = ["10.20.1.201", "10.20.1.202"]
    for port in (22, 2200):
        profile = module.make_profile("spool", port)
        wanted = module.wanted_lines(destinations, [(KEY_TYPE, SAMPLE_BODY)], profile=profile)
        try:
            written = [
                line.strip()
                for line in _render(
                    root, "authorized_keys_spool.j2", destinations, port=port
                ).splitlines()
                if line.strip()
            ]
            dropin = _render(root, "sshd-drop-in-spool.conf.j2", destinations, port=port)
        except jinja2.TemplateError:
            written, dropin = [], ""
        if written != wanted:
            found.append(
                "templates/authorized_keys_spool.j2 writes other lines than the module expects"
            )
        if dropin != module.wanted_dropin(_spool_account(root), destinations, profile):
            found.append(
                "templates/sshd-drop-in-spool.conf.j2 writes other text than the module expects"
            )
    try:
        key_vars = _template_variables(root, "authorized_keys_spool.j2")
        dropin_vars = _template_variables(root, "sshd-drop-in-spool.conf.j2")
    except jinja2.TemplateError:
        key_vars, dropin_vars = set(), set()
    for label, names in (
        ("authorized_keys_spool.j2", key_vars),
        ("sshd-drop-in-spool.conf.j2", dropin_vars),
    ):
        listed = {name for name in names if "destination" in name}
        if listed != {"ci_jump_spool_destinations"}:
            found.append(
                f"templates/{label} must read its destinations from ci_jump_spool_destinations only"
            )
        if "ci_jump_port" in names or "ci_jump_keys" in names or "ci_jump_user" in names:
            found.append(f"templates/{label} reads a variable of the first account")
        if "ci_jump_spool_port" not in names:
            found.append(f"templates/{label} must read its port from ci_jump_spool_port")
    if dropin_vars - {
        "ci_jump_spool_account",
        "ci_jump_spool_keys",
        "ci_jump_spool_destinations",
        "ci_jump_spool_port",
        "ci_jump_spool_key_file",
        "ci_jump_forced_command",
    }:
        found.append("templates/sshd-drop-in-spool.conf.j2 reads a variable the pins do not know")
    if key_vars - {
        "ci_jump_spool_keys",
        "ci_jump_spool_destinations",
        "ci_jump_spool_port",
        "ci_jump_fixed_options",
        "ci_jump_forced_command",
    }:
        found.append("templates/authorized_keys_spool.j2 reads a variable the pins do not know")
    # The second account's drop-in names the second account's key file, never the first's.
    text = _source(root, "sshd-drop-in-spool.conf.j2")
    if "ci_jump_key_file" in text or "ci_jump_user" in text:
        found.append("templates/sshd-drop-in-spool.conf.j2 names the first account's file or name")
    return found


def _key_entry_ok(entry: dict[str, object]) -> bool:
    """A key entry is the key, and may hold the non-empty list that key alone has."""
    if set(entry) not in ({"key"}, {"key", "destinations"}):
        return False
    listed = entry.get("destinations", ["x"])
    return isinstance(listed, list) and bool(listed) and all(isinstance(i, str) for i in listed)


def _enabled_findings(host: str, values: dict[str, object]) -> list[str]:
    """The findings for a host whose file turns the role on: an address, destinations and keys.

    See test_ci_jump_pins.comments.md, block 4.
    """
    found: list[str] = []
    address = values.get("ci_jump_own_address")
    if not isinstance(address, str) or not address:
        found.append(f"owner_vars/{host}.yml enables ci_jump without ci_jump_own_address")
    destinations = values.get("ci_jump_destinations")
    if (
        not isinstance(destinations, list)
        or not destinations
        or not all(isinstance(item, str) and item for item in destinations)
    ):
        found.append(
            f"owner_vars/{host}.yml enables ci_jump without a list of ci_jump_destinations"
        )
    keys = values.get("ci_jump_keys")
    if (
        not isinstance(keys, list)
        or not keys
        or not all(isinstance(item, dict) and _key_entry_ok(item) for item in keys)
    ):
        found.append(f"owner_vars/{host}.yml enables ci_jump without a list of ci_jump_keys")
    return found


def _interface_findings(root: Path, role: Path) -> list[str]:
    """The spec, the defaults and every owner's file name the same variables.

    See test_ci_jump_pins.comments.md, block 5.
    """
    found: list[str] = []
    spec = yaml.safe_load((role / "meta" / "argument_specs.yml").read_text(encoding="utf-8"))
    options = set(spec["argument_specs"]["main"]["options"])
    secrets = {SECRET_VARIABLE, SPOOL_SECRET_VARIABLE}
    defaults = _variables(role / "defaults" / "main.yml")
    if options - secrets != set(defaults):
        found.append("the argument spec and the defaults name different variables")
    # Each account's name: hidden, no default, optional input (host_inputs_optional_by_host).
    for variable in sorted(secrets):
        secret = spec["argument_specs"]["main"]["options"].get(variable, {})
        if secret.get("no_log") is not True:
            found.append(f"the argument spec must hide {variable} with no_log: true")
        if "default" in secret or variable in defaults:
            found.append(f"{variable} must have no default (a private input)")
        if secret.get("required") is True:
            # The file may leave the name out until the owner seeds it, so a required argument
            # would stop the plan that delivers the seeding tool. The role refuses by itself when
            # the flag is on and the name is absent (_guards.yml, _guards_spool.yml).
            found.append(f"{variable} must not be a required argument (it is optional input)")
    if defaults.get("ci_jump_manage_keys") is not False:
        found.append("ci_jump_manage_keys must default to false")
    if defaults.get("ci_jump_spool_manage_keys") is not False:
        found.append("ci_jump_spool_manage_keys must default to false")
    if defaults.get("ci_jump_spool_port") != 22:
        found.append("ci_jump_spool_port must default to 22")
    # The role ships inert: no default carries an address, a destination or a key. This is the
    # pin on the role itself; a host that enables the role is judged by its own file below.
    found.extend(
        f"{name} must default to empty (the role must ship inert)"
        for name in (*INERT_EMPTY, *SPOOL_INERT_EMPTY)
        if defaults.get(name) not in ("", [])
    )
    carrying = {
        host: values
        for host, values in _owner_files(root).items()
        if any(name.startswith(ROLE_PREFIX) for name in values)
    }
    spool_names = {name for name in options if name.startswith(SPOOL_PREFIX)} - secrets
    first_names = options - secrets - spool_names
    for host, values in carrying.items():
        in_file = {name for name in values if name.startswith(ROLE_PREFIX)}
        for variable in sorted(secrets & in_file):
            found.append(
                f"owner_vars/{host}.yml carries {variable}: the account's name stays out of"
                " the repository and comes from the host's private inputs file"
            )
        if in_file - spool_names - secrets != first_names:
            found.append(f"owner_vars/{host}.yml names other ci_jump variables than the spec")
        found.extend(_spool_owner_findings(host, values, in_file & spool_names, spool_names))
        if values.get("ci_jump_manage_keys") is True:
            # The owner has turned the role on for this host: the values it brings must be
            # complete, because the role refuses a missing address, destination or key.
            found.extend(_enabled_findings(host, values))
        elif any(values.get(name) != defaults[name] for name in first_names):
            found.append(
                f"owner_vars/{host}.yml does not ship the role's defaults"
                " (a host that does not enable the role must ship it inert)"
            )
    # Every host that lists the role has its own owner's file with the variables, and the account's
    # name in the host's private inputs row, so the loader sets it before the role runs.
    host_roles = read_host_roles_raw(root / "ansible")
    loader_vars = _variables(root / HOMES[3])
    rows = loader_vars.get("host_inputs_required_by_host")
    optional = loader_vars.get("host_inputs_optional_by_host")
    for host, roles in host_roles.items():
        if isinstance(roles, list) and "ci_jump" in roles:
            if host not in carrying:
                found.append(
                    f"{host} lists ci_jump but owner_vars/{host}.yml carries no ci_jump variable"
                )
            row = rows.get(host) if isinstance(rows, dict) else None
            options_of_host = optional.get(host) if isinstance(optional, dict) else None
            # The second account's name is a host input of the hosts that carry that account, and
            # of no other host's row.
            for variable in (SECRET_VARIABLE, SPOOL_SECRET_VARIABLE):
                wanted_here = variable == SECRET_VARIABLE or host in SPOOL_HOSTS
                listed = isinstance(row, list) and variable in row
                if wanted_here and not listed:
                    found.append(f"{host} lists ci_jump but its host_inputs row lacks {variable}")
                if not wanted_here and listed:
                    found.append(
                        f"{host} has {variable} in its host_inputs row but no second account"
                    )
                if wanted_here and not (
                    isinstance(options_of_host, list) and variable in options_of_host
                ):
                    found.append(
                        f"{host} lists ci_jump but {variable} is not optional in its"
                        " host_inputs row: the plan that delivers the seeding tool would stop"
                    )
    return found


def _spool_owner_findings(
    host: str, values: dict[str, object], in_file: set[str], spool_names: set[str]
) -> list[str]:
    """The second account's variables in a host's owner file: only a host that carries the account
    may hold them, all of them or none, inert unless the file turns the account on, and complete
    when it does."""
    found: list[str] = []
    if not in_file:
        return found
    if host not in SPOOL_HOSTS:
        return [
            f"owner_vars/{host}.yml carries the second account's variables but has no such account"
        ]
    if in_file != spool_names:
        found.append(f"owner_vars/{host}.yml names other second-account variables than the spec")
    if values.get("ci_jump_spool_manage_keys") is True:
        found.extend(_spool_enabled_findings(host, values))
    elif (
        values.get("ci_jump_spool_manage_keys") is not False
        or values.get("ci_jump_spool_destinations") != []
        or values.get("ci_jump_spool_keys") != []
        or values.get("ci_jump_spool_port") != 22
    ):
        found.append(
            f"owner_vars/{host}.yml does not ship the second account's defaults"
            " (a host that does not enable it must ship it inert)"
        )
    return found


def _spool_enabled_findings(host: str, values: dict[str, object]) -> list[str]:
    """A file that turns the second account on brings an address of the jump host (the first
    account's variable), destinations, a port and keys, none missing or of the wrong shape."""
    found: list[str] = []
    address = values.get("ci_jump_own_address")
    if not isinstance(address, str) or not address:
        found.append(
            f"owner_vars/{host}.yml enables the second account without ci_jump_own_address"
        )
    destinations = values.get("ci_jump_spool_destinations")
    if (
        not isinstance(destinations, list)
        or not destinations
        or not all(isinstance(item, str) and item for item in destinations)
    ):
        found.append(
            f"owner_vars/{host}.yml enables the second account without a list of"
            " ci_jump_spool_destinations"
        )
    elif isinstance(address, str) and address in destinations:
        found.append(f"owner_vars/{host}.yml puts the jump host's own address on the spool list")
    port = values.get("ci_jump_spool_port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        found.append(
            f"owner_vars/{host}.yml enables the second account without a ci_jump_spool_port"
        )
    keys = values.get("ci_jump_spool_keys")
    if (
        not isinstance(keys, list)
        or not keys
        or not all(isinstance(item, dict) and set(item) == {"key"} for item in keys)
    ):
        found.append(
            f"owner_vars/{host}.yml enables the second account without a list of ci_jump_spool_keys"
        )
    # On edget the second account opens the spool host and nothing else: exactly app-t1. The list
    # is judged here, when the owner turns the account on, and not while it is off.
    if host == "edget" and destinations != [SPOOL_EDGET_HOST]:
        found.append(
            f"owner_vars/{host}.yml: ci_jump_spool_destinations must be exactly app-t1"
            f" ({SPOOL_EDGET_HOST}) and no other host"
        )
    return found


def _scan_findings(role: Path, module: types.ModuleType) -> list[str]:
    """The role's own text and the module's output stay out of the plan scan."""
    found: list[str] = []
    pattern: re.Pattern[str] = module.SCAN_PATTERN
    source = (role / "library" / "ci_jump_authorized_keys.py").read_text(encoding="utf-8")
    if not all(part in source for part in SCAN_CITATION):
        found.append("the module's SCAN_PATTERN no longer cites its source file, tag and line")
    if not pattern.search("password=abcdefgh"):
        found.append("SCAN_PATTERN does not match a plain credential assignment (the copy is dead)")

    # Variable names, task names and messages are all printed, and a name is shown with a value.
    names: list[str] = []
    for filename in ("defaults/main.yml", "vars/main.yml"):
        names.extend(_variables(role / filename))
    spec = yaml.safe_load((role / "meta" / "argument_specs.yml").read_text(encoding="utf-8"))
    names.extend(spec["argument_specs"]["main"]["options"])
    found.extend(
        f"the variable name {name} reads like a credential in a plan line"
        for name in names
        if pattern.search(f"{name}: EXAMPLE_VALUE") or pattern.search(f"{name}=EXAMPLE_VALUE")
    )
    for path in sorted((role / "tasks").glob("*.yml")):
        document: object = yaml.safe_load(path.read_text(encoding="utf-8"))
        found.extend(
            f"tasks/{path.name}: a printed text reads like a credential assignment: {text[:40]}"
            for text in _strings(document, ("name", "fail_msg", "msg"))
            if pattern.search(text)
        )

    # The module's report and plan over hostile values: no line is withheld, none matches, and
    # the account is named in none.
    host = _Host(module)
    lines, accounts = module.do_report(
        host, {"root": "root", "ci_login": "hostilename"}, ["password"], "10.0.0.2"
    )
    try:
        lines += module.do_plan(
            host, "hostilename", "10.0.0.2", ["10.0.0.2"], [f"{KEY_TYPE} {SAMPLE_BODY}"], {}
        )
    except module.RefusalError as error:
        lines.append(str(error))
    if any(pattern.search(line) for line in lines):
        found.append("the module printed a line that reads like a credential assignment")
    if module.WITHHELD_LINE in lines:
        found.append("the module printed from values that only its last guard kept out of the scan")
    if "hostilename" in " ".join(lines) + json.dumps(accounts):
        found.append("the module printed the name of the jump account")
    return found


def _walk(tasks: object) -> list[dict[str, object]]:
    """Every task of a task list, with the tasks of its blocks, rescues and always sections."""
    found: list[dict[str, object]] = []
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict):
            continue
        found.append(task)
        for section in ("block", "rescue", "always"):
            found.extend(_walk(task.get(section)))
    return found


def _asks_only_whether_set(task: dict[str, object]) -> bool:
    """Is this a task that asks whether an account's name is set and handles nothing of it?

    See test_ci_jump_pins.comments.md, block 6.
    """
    module = next(
        (key for key in ("ansible.builtin.assert", "ansible.builtin.debug") if key in task), ""
    )
    if not module:
        return False
    rest = {
        key: value
        for key, value in task.items()
        if key not in ("name", "when", module) and key not in ("tags",)
    }
    arguments = task.get(module)
    if not isinstance(arguments, dict):
        return False
    messages = [arguments.get(key) for key in ("msg", "fail_msg")]
    if any(isinstance(m, str) and ("{{" in m or "{%" in m) for m in messages):
        return False
    tests = arguments.get("that", [])
    tests = tests if isinstance(tests, list) else [tests]
    variable = next(
        (name for name in (SECRET_VARIABLE, SPOOL_SECRET_VARIABLE) if name in json.dumps(task)), ""
    )
    if module == "ansible.builtin.assert" and tests != [f"{variable} is defined"]:
        return False
    if module == "ansible.builtin.debug" and task.get("when") != f"{variable} is not defined":
        return False
    others = {
        key: value
        for key, value in arguments.items()
        if key not in ("msg", "fail_msg", "that", "quiet")
    }
    return variable not in json.dumps(others) and variable not in json.dumps(rest)


def _task_findings(role: Path) -> list[str]:
    """The order, the guards and the hiding of the role's tasks."""
    found: list[str] = []
    main_tasks = _tasks(role, "main.yml")
    imports = [
        (str(task.get("ansible.builtin.import_tasks")), str(task.get("when", "")))
        for task in main_tasks
        if "ansible.builtin.import_tasks" in task
    ]
    names = [name for name, _ in imports]
    # The second account is judged ahead of both writes, so a refusal of it leaves both accounts
    # as they were, and written after the first, so the first account's steps run as they did.
    # What an earlier release delivered is removed after every guard and before the writes, and
    # the record of what this one delivered is the last step: both run whatever the flags are.
    if names != [
        "_report.yml",
        "_guards.yml",
        "_guards_spool.yml",
        "_retire.yml",
        "_account_spool.yml",
        "_write.yml",
        "_write_spool.yml",
        "_record.yml",
    ]:
        found.append(
            "tasks/main.yml must import _report, _guards, _guards_spool, _retire, _account_spool,"
            " _write, _write_spool and _record, in that order"
        )
    else:
        for name, condition in imports:
            if name in ("_retire.yml", "_record.yml"):
                if condition:
                    found.append(f"tasks/main.yml: {name} must run whatever the flags are")
        for name, condition in imports[1:]:
            if name in ("_retire.yml", "_record.yml"):
                continue
            flag = "ci_jump_spool_manage_keys" if "spool" in name else "ci_jump_manage_keys"
            if f"{flag} | bool" not in condition:
                found.append(f"tasks/main.yml: {name} is not behind {flag}")
            if "spool" in name and "(ci_jump_manage_keys" in condition:
                found.append(f"tasks/main.yml: {name} must not wait on the first account's flag")
        if "manage_keys" in imports[0][1]:
            found.append("tasks/main.yml: the report must run whatever the flag is")

    # The name is optional input (host_inputs_optional_by_host), so the role must refuse by itself
    # when the flag is on and the name is absent, before any task that handles it, and must not
    # refuse when the flag is off: the notice is a debug behind the name being undefined only.
    guard_tasks = _tasks(role, "_guards.yml")
    first = guard_tasks[0] if guard_tasks else {}
    if not (
        _args(first, "ansible.builtin.assert").get("that") == ["ci_jump_user is defined"]
        and "ci_jump[user-missing]" in str(_args(first, "ansible.builtin.assert").get("fail_msg"))
    ):
        found.append("tasks/_guards.yml: must open by refusing a flag that is on with no name set")
    # The second account has no name to seed: its guard opens with the module's plan, which passes
    # an absent account (account_made_by_role) and judges every input, and it never asks for a name.
    spool_guard_tasks = _tasks(role, "_guards_spool.yml")
    spool_first = spool_guard_tasks[0] if spool_guard_tasks else {}
    spool_plan = _args(spool_first, "ci_jump_authorized_keys")
    if not (
        spool_plan.get("action") == "plan"
        and spool_plan.get("user") == "{{ ci_jump_spool_account }}"
        and spool_plan.get("account_made_by_role") is True
        and "ci_jump_spool_user" not in (role / "tasks" / "_guards_spool.yml").read_text()
        and "spool-user-missing" not in (role / "tasks" / "_guards_spool.yml").read_text()
    ):
        found.append(
            "tasks/_guards_spool.yml: must open with the module's plan for the constant account,"
            " passing account_made_by_role, and never ask for a name"
        )
    found.extend(_account_findings(role))
    notices = [
        task
        for task in main_tasks
        if "ansible.builtin.debug" in task and task.get("when") == "ci_jump_user is not defined"
    ]
    if len(notices) != 1 or "WARNING" not in str(notices[0]):
        found.append("tasks/main.yml: must warn, and only warn, when the account's name is unset")

    def hidden(task: dict[str, object]) -> bool:
        return task.get("no_log") is True and task.get("diff") is False

    # See test_ci_jump_pins.comments.md, block 7.
    for path in sorted((role / "tasks").glob("*.yml")):
        carriers = [
            task
            for task in _walk(_tasks_all(path))
            if "block" not in task
            and not _asks_only_whether_set(task)
            and any(
                name in json.dumps(task)
                for name in ("ci_jump_user", "ci_jump_spool_user", "ci_jump_legacy")
            )
        ]
        found.extend(
            f"tasks/{path.name}: a task that handles the account's name must set no_log: true"
            for task in carriers
            if task.get("no_log") is not True
        )
        found.extend(
            f"tasks/{path.name}: a task that writes or removes a file of the account's name"
            " must set diff: false"
            for task in carriers
            if any(
                key in task
                for key in (
                    "ansible.builtin.file",
                    "ansible.builtin.copy",
                    "ansible.builtin.template",
                )
            )
            and task.get("diff") is not False
        )

    found.extend(
        _write_findings(
            role, "_write.yml", ["authorized_keys.j2", "sshd-drop-in.conf.j2"], "_readback.yml"
        )
    )
    found.extend(
        _write_findings(
            role,
            "_write_spool.yml",
            ["authorized_keys_spool.j2", "sshd-drop-in-spool.conf.j2"],
            "_readback_spool.yml",
        )
    )

    for filename in ("_guards.yml", "_readback.yml", "_guards_spool.yml", "_readback_spool.yml"):
        calls = [t for t in _tasks(role, filename) if "ci_jump_authorized_keys" in t]
        if len(calls) != 1 or not hidden(calls[0]):
            found.append(f"tasks/{filename}: the module call must set no_log: true and diff: false")
    # Only the second account's plan may say the role makes its account: a first-account call that
    # said so would let the first account's absence pass as the second's.
    for filename in ("_guards.yml", "_readback.yml", "_report.yml"):
        for task in _tasks(role, filename):
            if "ci_jump_authorized_keys" in task and "account_made_by_role" in _args(
                task, "ci_jump_authorized_keys"
            ):
                found.append(
                    f"tasks/{filename}: the first account's module calls must not pass"
                    " account_made_by_role"
                )
    reports = [t for t in _tasks(role, "_report.yml") if "ci_jump_authorized_keys" in t]
    if len(reports) != 1 or reports[0].get("changed_when") is not False:
        found.append("tasks/_report.yml: the report must set changed_when: false")
    return found


def _account_findings(role: Path) -> list[str]:
    """The step that makes the second account: one user task, behind the second account's own flag
    and placed by main.yml after the guards; the account is a system account with no home, nologin,
    and '*' as its password field (not a locked '!' field)."""
    found: list[str] = []
    users = [
        t
        for t in _walk(_tasks_all(role / "tasks" / "_account_spool.yml"))
        if "ansible.builtin.user" in t
    ]
    if len(users) != 1:
        return ["tasks/_account_spool.yml: must make the second account with one user task"]
    arguments = _args(users[0], "ansible.builtin.user")
    expected = {
        "name": "{{ ci_jump_spool_account }}",
        "system": True,
        "shell": "/usr/sbin/nologin",
        "create_home": False,
        "home": "/nonexistent",
        "password": "*",
    }
    for key, value in expected.items():
        if arguments.get(key) != value:
            found.append(f"tasks/_account_spool.yml: the account's {key} must be {value!r}")
    if "password_lock" in arguments or "ansible.builtin.user" not in users[0]:
        found.append("tasks/_account_spool.yml: the password field must be '*', not locked")
    if users[0].get("no_log") is not True:
        found.append("tasks/_account_spool.yml: the account task must set no_log: true")
    main = (role / "tasks" / "main.yml").read_text(encoding="utf-8")
    if "import_tasks: _account_spool.yml\n  when: ci_jump_spool_manage_keys | bool" not in main:
        found.append("tasks/main.yml: the account step must be behind ci_jump_spool_manage_keys")
    return found


def _write_findings(role: Path, filename: str, sources: list[str], readback: str) -> list[str]:
    """The pins on one write step: its two templates, their owner and mode, hiding, the whole
    sshd check, the reload, the rescue and the read-back inside the rolled-back block, skipped in
    check mode. The first account's step and the second account's step are held to the same."""
    found: list[str] = []

    def hidden(task: dict[str, object]) -> bool:
        return task.get("no_log") is True and task.get("diff") is False

    write = _walk(_tasks_all(role / "tasks" / filename))
    templates = [t for t in write if "ansible.builtin.template" in t]
    if sorted(str(_args(t, "ansible.builtin.template").get("src")) for t in templates) != sources:
        found.append(
            f"tasks/{filename}: expected the key file and the drop-in, each from its template"
        )
    for task in templates:
        arguments = _args(task, "ansible.builtin.template")
        if not hidden(task):
            found.append(
                f"tasks/{filename}: a template write must set no_log: true and diff: false"
            )
        if not (
            arguments.get("owner") == "root"
            and arguments.get("group") == "root"
            and arguments.get("mode") == "0644"
        ):
            found.append(f"tasks/{filename}: the managed files must be root:root at 0644")
    if any("ansible.posix.authorized_key" in t for t in write):
        found.append(
            f"tasks/{filename}: the key file must be written as root, never with authorized_key"
        )
    commands = [
        str(_args(t, "ansible.builtin.command").get("argv"))
        for t in write
        if "ansible.builtin.command" in t
    ]
    if not any("sshd" in command and "-t" in command for command in commands):
        found.append(f"tasks/{filename}: the whole sshd configuration must be checked with sshd -t")
    if not any("ansible.builtin.systemd_service" in t for t in write):
        found.append(f"tasks/{filename}: sshd must be reloaded after the write")
    block = next((t for t in write if "block" in t), None)
    if block is None or "rescue" not in block:
        found.append(
            f"tasks/{filename}: the write must have a rescue that puts the previous files back"
        )
    elif not any(readback in str(t) for t in _walk(block["block"])):
        found.append(
            f"tasks/{filename}: the read-back must be inside the block that is rolled back"
        )
    elif not all(
        "ansible_check_mode" in str(t.get("when", ""))
        for t in _walk(block["block"])
        if readback in str(t)
    ):
        found.append(f"tasks/{filename}: the read-back must be skipped in check mode")
    return found


def _args(task: dict[str, object], module: str) -> dict[str, object]:
    """The arguments of a task's module, or an empty mapping."""
    value = task.get(module)
    return value if isinstance(value, dict) else {}


def _tasks_all(path: Path) -> list[object]:
    """A task file as loaded."""
    document: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    return document if isinstance(document, list) else []


class RealTree(unittest.TestCase):
    def test_the_pins_hold_on_the_real_tree(self) -> None:
        self.assertEqual(problems(ROOT), [])

    def test_the_hostile_fixture_does_trigger_the_scan_when_it_is_printed_raw(self) -> None:
        """The control for the output pin: the same values, printed raw, would be withheld."""
        module = _load_module(ROOT)
        raw = 'token=abcdefgh command="password=EXAMPLE_VALUE" permitopen="secret:2222"'
        self.assertTrue(module.SCAN_PATTERN.search(raw))
        self.assertEqual(module.safe_line(raw), module.WITHHELD_LINE)


class _SabotageBase(unittest.TestCase):
    """Break one file of a copy of the tree, require the named finding, put the file back and
    require none, so a pin that is always red cannot pass for one that is switched on."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copytree(ROOT / ROLE, self.root / ROLE, ignore=shutil.ignore_patterns("molecule"))
        for home in HOMES:
            (self.root / home).parent.mkdir(parents=True, exist_ok=True)
            if (ROOT / home).is_dir():
                shutil.copytree(ROOT / home, self.root / home)
            else:
                shutil.copy(ROOT / home, self.root / home)
        shutil.copytree(ROOT / OWNER_VARS, self.root / OWNER_VARS)

    def _red_then_green(
        self, relative: str, old: str, new: str, expected: str, every: bool = False
    ) -> None:
        path = self.root / relative
        original = path.read_text(encoding="utf-8")
        self.assertIn(old, original, f"the sabotage matched nothing in {relative}")
        path.write_text(original.replace(old, new, -1 if every else 1), encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any(expected in finding for finding in red), f"{expected!r} not in {red}")
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])

    def _findings_with_owner_file(self, host: str, values: dict[str, object]) -> list[str]:
        """The findings with one host's owner file replaced, then the file put back and green."""
        path = self.root / OWNER_VARS / f"{host}.yml"
        original = path.read_text(encoding="utf-8")
        path.write_text(yaml.safe_dump(values), encoding="utf-8")
        red = problems(self.root)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])
        return red


class Sabotage(_SabotageBase):
    """Break one file of a copy of the tree, require the named finding, put the file back and
    require none, so a pin that is always red cannot pass for one that is switched on."""

    def test_a_drifted_port_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "ci_jump_port: 22",
            "ci_jump_port: 2222",
            "ci_jump_port differs",
        )

    def test_a_moved_port_in_the_module_is_red(self) -> None:
        self._red_then_green(
            MODULE, "PINNED_PORT = 22", "PINNED_PORT = 2222", "ci_jump_port differs"
        )

    def test_a_wider_fixed_option_set_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "ci_jump_fixed_options: restrict,port-forwarding",
            "ci_jump_fixed_options: restrict,port-forwarding,agent-forwarding",
            "ci_jump_fixed_options differs",
        )

    def test_a_drifted_ci_login_account_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "  ci_login: ansible-ci\n",
            "  ci_login: ansible-ci2\n",
            "ci_jump_owned_accounts differs",
        )

    def test_a_renamed_tunnel_account_in_its_home_is_red(self) -> None:
        self._red_then_green(
            HOMES[1],
            "tunnel_account_user: dbtunnel",
            "tunnel_account_user: dbtunnel2",
            "ci_jump_owned_accounts differs",
        )

    def test_a_dropped_owned_account_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "  tunnel_account: dbtunnel\n",
            "",
            "ci_jump_owned_accounts differs",
        )

    def test_an_extra_option_in_the_template_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/authorized_keys.j2",
            "{{ ci_jump_fixed_options }}",
            "{{ ci_jump_fixed_options }},no-pty",
            "templates/authorized_keys.j2 writes other lines",
        )

    def test_a_template_that_drops_the_port_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/authorized_keys.j2",
            ':{{ ci_jump_port }}"',
            '"',
            "templates/authorized_keys.j2 writes other lines",
        )

    def test_a_template_that_keeps_the_comment_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/authorized_keys.j2",
            "{{ entry.key.split(' ')[0] }} {{ entry.key.split(' ')[1] }}",
            "{{ entry.key }}",
            "templates/authorized_keys.j2 writes other lines",
        )

    def test_a_default_that_switches_the_role_on_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_manage_keys: false",
            "ci_jump_manage_keys: true",
            "ci_jump_manage_keys must default to false",
        )

    def _enabled(self) -> dict[str, object]:
        """The values of a host the owner has turned the role on for, complete."""
        return {
            "ci_jump_manage_keys": True,
            "ci_jump_own_address": "10.0.0.7",
            "ci_jump_destinations": ["10.0.0.7", "db-t1"],
            "ci_jump_keys": [{"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment"}],
        }

    def test_a_host_the_owner_has_enabled_is_accepted(self) -> None:
        """The positive case: a complete enabled file passes every other pin of this file."""
        self.assertEqual(self._findings_with_owner_file("edget", self._enabled()), [])

    def test_an_enabled_host_that_carries_the_account_name_is_red(self) -> None:
        values = self._enabled() | {SECRET_VARIABLE: SAMPLE_NAME}
        red = self._findings_with_owner_file("edget", values)
        self.assertTrue(any("carries ci_jump_user" in finding for finding in red), red)

    def test_an_enabled_host_with_partial_values_is_red(self) -> None:
        for name, value, expected in (
            ("ci_jump_own_address", "", "without ci_jump_own_address"),
            ("ci_jump_destinations", [], "without a list of ci_jump_destinations"),
            ("ci_jump_destinations", "10.0.0.7", "without a list of ci_jump_destinations"),
            ("ci_jump_destinations", ["10.0.0.7", 22], "without a list of ci_jump_destinations"),
            ("ci_jump_keys", [], "without a list of ci_jump_keys"),
            ("ci_jump_keys", [{"key": "k", "to": ["x"]}], "without a list of ci_jump_keys"),
        ):
            with self.subTest(name=name, value=value):
                red = self._findings_with_owner_file("edget", self._enabled() | {name: value})
                self.assertTrue(any(expected in finding for finding in red), red)

    def test_an_enabled_host_that_leaves_a_variable_out_is_red(self) -> None:
        values = {k: v for k, v in self._enabled().items() if k != "ci_jump_keys"}
        red = self._findings_with_owner_file("edget", values)
        self.assertTrue(any("names other ci_jump variables than the spec" in f for f in red), red)

    def test_a_host_that_is_not_enabled_but_holds_values_is_red(self) -> None:
        """Destinations or keys under a flag that is off are not inert: only the flag set to true
        (the bool) turns a host's file into an enabled one."""
        for flag in (False, "true", 1):
            with self.subTest(flag=flag):
                red = self._findings_with_owner_file(
                    "edget", self._enabled() | {"ci_jump_manage_keys": flag}
                )
                self.assertTrue(any("does not ship the role's defaults" in f for f in red), red)

    def test_a_default_that_carries_a_destination_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_destinations: []",
            "ci_jump_destinations: ['10.0.0.7']",
            "ci_jump_destinations must default to empty",
        )

    def test_a_default_that_carries_an_address_or_a_key_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_own_address: ''",
            "ci_jump_own_address: '10.0.0.7'",
            "ci_jump_own_address must default to empty",
        )
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_keys: []",
            "ci_jump_keys: [{key: a}]",
            "ci_jump_keys must default to empty",
        )

    def test_an_owner_file_that_publishes_the_account_name_is_red(self) -> None:
        self._red_then_green(
            f"{OWNER_VARS}/edge1.yml",
            "ci_jump_manage_keys: true",
            "ci_jump_manage_keys: true\nci_jump_user: gate-hopper",
            "carries ci_jump_user",
        )

    def test_an_option_missing_from_the_spec_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/meta/argument_specs.yml",
            "      ci_jump_user:\n",
            "      ci_jump_user_renamed:\n",
            "name different variables",
        )

    def test_a_variable_name_that_reads_like_a_credential_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_manage_keys: false",
            "ci_jump_manage_keys: false\nci_jump_token_file: ''",
            "reads like a credential in a plan line",
        )

    def test_a_task_name_that_reads_like_a_credential_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_report.yml",
            "- name: Show what the host holds today",
            "- name: Show what the host holds, password=EXAMPLE_VALUE",
            "a printed text reads like a credential assignment",
        )

    def test_a_failure_message_that_reads_like_a_credential_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_guards.yml",
            "- name: Stop if the module refused",
            "- name: Stop if the module refused, secret=EXAMPLE_VALUE",
            "a printed text reads like a credential assignment",
        )

    def test_a_print_that_lets_a_colon_through_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            'UNSAFE_PRINT = re.compile(r"[^A-Za-z0-9_./%@+-]")',
            'UNSAFE_PRINT = re.compile(r"[^A-Za-z0-9_./%@+:=-]")',
            "the module printed",
        )

    def test_a_scan_copy_that_lost_its_citation_is_red(self) -> None:
        self._red_then_green(MODULE, "(line 434 at tag v1.0.19)", "(somewhere)", "no longer cites")

    def test_a_dead_scan_copy_is_red(self) -> None:
        self._red_then_green(MODULE, "passw(or)?d|", "passwordx|", "the copy is dead")

    def test_no_log_off_the_key_write_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "      register: ci_jump_keys_written\n      no_log: true\n",
            "      register: ci_jump_keys_written\n",
            "a template write must set no_log",
        )

    def test_diff_shown_on_the_drop_in_write_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "      register: ci_jump_dropin_written\n      no_log: true\n      diff: false\n",
            "      register: ci_jump_dropin_written\n      no_log: true\n",
            "a template write must set no_log",
        )

    def test_a_key_file_owned_by_the_account_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "        owner: root\n        group: root\n        mode: '0644'\n"
            "      register: ci_jump_keys_written",
            "        owner: '{{ ci_jump_user }}'\n        group: root\n        mode: '0644'\n"
            "      register: ci_jump_keys_written",
            "the managed files must be root:root at 0644",
        )

    def test_a_key_file_that_is_group_writable_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "        mode: '0644'\n      register: ci_jump_dropin_written",
            "        mode: '0664'\n      register: ci_jump_dropin_written",
            "the managed files must be root:root at 0644",
        )

    def test_no_whole_configuration_check_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "argv: [sshd, -t]",
            "argv: [true]",
            "must be checked with sshd -t",
            every=True,
        )

    def test_no_rollback_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "\n  rescue:\n",
            "\n  rescue_removed:\n",
            "a rescue that puts the previous files back",
        )

    def test_a_drop_in_that_allows_remote_forwarding_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/sshd-drop-in.conf.j2",
            "AllowTcpForwarding local",
            "AllowTcpForwarding yes",
            "sshd-drop-in.conf.j2 writes other text",
        )

    def test_a_second_destination_list_in_the_drop_in_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/sshd-drop-in.conf.j2",
            "else ci_jump_destinations) %}",
            "else ci_jump_other_destinations) %}",
            "must read its destinations from ci_jump_destinations only",
        )

    def test_a_key_template_that_ignores_a_keys_own_list_is_red(self) -> None:
        """The key line of a key that has its own list must carry that list and not the shared
        one: the controller's key reaches what it names and nothing the shared list holds."""
        self._red_then_green(
            f"{ROLE}/templates/authorized_keys.j2",
            "{% set listed = entry.destinations if entry.destinations is defined else"
            " ci_jump_destinations %}",
            "{% set listed = ci_jump_destinations %}",
            "writes other lines than the module expects",
        )

    def test_a_drop_in_that_leaves_out_a_keys_own_list_is_red(self) -> None:
        """The Match block is the union of the key lines' lists: a key line naming a host the
        block does not permit would be refused by sshd, and a block permitting more would widen."""
        self._red_then_green(
            f"{ROLE}/templates/sshd-drop-in.conf.j2",
            "(entry.destinations if entry.destinations is defined else ci_jump_destinations)",
            "ci_jump_destinations",
            "sshd-drop-in.conf.j2 writes other text",
        )

    def test_a_module_that_widens_a_key_to_the_shared_list_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            "return [list(item) if item is not None else list(destinations) for item in own]",
            "return [list(destinations) for item in own]",
            "writes other lines than the module expects",
        )

    def test_a_key_entry_with_its_own_destinations_is_accepted_and_an_empty_one_is_red(
        self,
    ) -> None:
        own = {"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment", "destinations": ["db-t1"]}
        self.assertEqual(
            self._findings_with_owner_file("edget", self._enabled() | {"ci_jump_keys": [own]}), []
        )
        for bad in ([], None, "db-t1", ["db-t1", 5]):
            with self.subTest(destinations=bad):
                values = self._enabled() | {"ci_jump_keys": [own | {"destinations": bad}]}
                red = self._findings_with_owner_file("edget", values)
                self.assertTrue(any("without a list of ci_jump_keys" in f for f in red), red)

    def test_a_module_that_stops_requiring_local_forwarding_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            '"allowtcpforwarding": "local",',
            '"allowtcpforwarding": "yes",',
            "does not require AllowTcpForwarding local",
        )

    def test_a_module_that_stops_refusing_other_forwarding_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            '"allowtcpforwarding": "E-SSHD-FORWARDING",',
            "",
            "does not refuse a forwarding setting that is not local",
        )

    def test_a_moved_key_file_in_the_module_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            'KEY_FILE = "/etc/ssh/authorized_keys.d/branchleft-jump"',
            'KEY_FILE = "/etc/ssh/authorized_keys.d/keys"',
            "ci_jump_key_file differs",
        )

    def test_a_report_that_prints_the_account_name_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            'f"account {index} shell class {shell_class(account.shell)} owned by role"',
            'f"account {account.name} shell class {shell_class(account.shell)} owned by role"',
            "printed the name of the jump account",
        )

    def test_a_host_that_lists_the_role_without_its_variables_is_red(self) -> None:
        self._red_then_green(
            f"{HOMES[2]}/dbt1.yml",
            "- host_baseline\n",
            "- host_baseline\n- ci_jump\n",
            "dbt1 lists ci_jump but owner_vars/dbt1.yml carries no ci_jump variable",
        )

    def test_a_module_call_that_shows_its_result_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_guards.yml", "  no_log: true\n", "", "the module call must set no_log"
        )

    def test_a_guard_that_is_not_behind_the_flag_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            "  ansible.builtin.import_tasks: _write.yml\n  when: ci_jump_manage_keys | bool\n",
            "  ansible.builtin.import_tasks: _write.yml\n",
            "_write.yml is not behind ci_jump_manage_keys",
        )

    def test_a_write_before_the_guards_is_red(self) -> None:
        path = self.root / ROLE / "tasks" / "main.yml"
        original = path.read_text(encoding="utf-8")
        guards = "ansible.builtin.import_tasks: _guards.yml"
        keys = "ansible.builtin.import_tasks: _write.yml"
        swapped = original.replace(guards, "@@").replace(keys, guards).replace("@@", keys)
        path.write_text(swapped, encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any("in that order" in finding for finding in red), red)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])

    def test_a_report_behind_the_flag_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            "  ansible.builtin.import_tasks: _report.yml\n",
            "  ansible.builtin.import_tasks: _report.yml\n  when: ci_jump_manage_keys | bool\n",
            "the report must run whatever the flag is",
        )

    def test_a_read_back_in_check_mode_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "      ansible.builtin.import_tasks: _readback.yml\n"
            "      when: not ansible_check_mode\n",
            "      ansible.builtin.import_tasks: _readback.yml\n",
            "the read-back must be skipped in check mode",
        )

    # The account's name is the owner's secret (the owner ruled keep-secret on publishing it): no
    # path the role writes or pins may be made from it, whatever hides the task that prints it.
    def test_a_managed_path_made_from_the_account_name_is_red(self) -> None:
        for variable, old in (
            ("ci_jump_key_file", "/etc/ssh/authorized_keys.d/branchleft-jump"),
            ("ci_jump_key_dir", "/etc/ssh/authorized_keys.d\n"),
            ("ci_jump_sshd_dropin", "/etc/ssh/sshd_config.d/40-branchleft-jump.conf"),
            ("ci_jump_reload_marker", "/run/branchleft-jump-reload-owed"),
        ):
            with self.subTest(variable=variable):
                path = self.root / ROLE / "vars" / "main.yml"
                original = path.read_text(encoding="utf-8")
                lines = original.splitlines(keepends=True)
                index = next(i for i, line in enumerate(lines) if line.startswith(f"{variable}:"))
                self.assertIn(old.strip(), lines[index])
                lines[index] = f"{variable}: '{old.strip()}-{{{{ ci_jump_user }}}}'\n"
                path.write_text("".join(lines), encoding="utf-8")
                red = problems(self.root)
                self.assertTrue(
                    any(f"{variable} is made from the account's name" in f for f in red), red
                )
                path.write_text(original, encoding="utf-8")
                self.assertEqual(problems(self.root), [])

    def test_a_path_in_the_module_made_from_the_account_name_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            'DROPIN_FILE = "/etc/ssh/sshd_config.d/40-branchleft-jump.conf"',
            'DROPIN_FILE = "/etc/ssh/sshd_config.d/40-gate-hopper.conf"',
            "DROPIN_FILE is made from the account's name",
        )

    def test_a_removal_of_the_earlier_layout_that_shows_its_path_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "      register: ci_jump_retired_dropin\n      no_log: true\n      diff: false\n",
            "      register: ci_jump_retired_dropin\n      diff: false\n",
            "must set no_log: true",
        )
        self._red_then_green(
            f"{ROLE}/tasks/_write.yml",
            "      register: ci_jump_retired_key\n      no_log: true\n      diff: false\n",
            "      register: ci_jump_retired_key\n      no_log: true\n",
            "must set diff: false",
        )

    def test_a_jump_host_whose_private_inputs_lack_the_account_is_red(self) -> None:
        self._red_then_green(
            HOMES[3],
            "    - ci_jump_user\n    - ci_jump_spool_user\n  ops1:",
            "  ops1:",
            "its host_inputs row lacks ci_jump_user",
        )

    def test_a_default_given_to_the_account_name_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/meta/argument_specs.yml",
            "      ci_jump_user:\n        type: str\n        no_log: true\n",
            "      ci_jump_user:\n        type: str\n        default: ''\n        no_log: true\n",
            "must have no default",
        )

    def test_the_account_name_made_a_required_argument_again_is_red(self) -> None:
        # The plan that has to deliver the seeding tool stops at the door of the role.
        self._red_then_green(
            f"{ROLE}/meta/argument_specs.yml",
            "      ci_jump_user:\n        type: str\n        no_log: true\n",
            "      ci_jump_user:\n        type: str\n"
            "        required: true\n        no_log: true\n",
            "must not be a required argument",
        )

    def test_a_jump_host_whose_name_is_required_by_the_loader_is_red(self) -> None:
        self._red_then_green(
            HOMES[3],
            "  edge1:\n    - monitoring_stack_mail_heartbeat_address\n"
            "    - ntfy_pager_mx1_token\n    - ci_jump_user\n  edget:",
            "  edge1:\n    - monitoring_stack_mail_heartbeat_address\n"
            "    - ntfy_pager_mx1_token\n  edget:",
            "ci_jump_user is not optional in its host_inputs row",
        )

    def test_a_guard_that_no_longer_refuses_a_flag_on_with_no_name_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_guards.yml",
            "      - ci_jump_user is defined\n",
            "      - true\n",
            "must open by refusing a flag that is on with no name set",
        )

    def test_a_silent_inert_role_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            "  when: ci_jump_user is not defined\n",
            "  when: false\n",
            "must warn, and only warn",
        )

    def test_a_notice_that_prints_the_account_name_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            "      ci_jump_user; until then ci_jump_manage_keys must stay false.\n",
            "      ci_jump_user; until then ci_jump_manage_keys must stay false.\n"
            "      {{ ci_jump_user }}\n",
            "a task that handles the account's name must set no_log: true",
        )

    def test_the_account_name_in_the_argument_spec_left_visible_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/meta/argument_specs.yml",
            "        no_log: true\n        description: >-\n          The jump account,",
            "        description: >-\n          The jump account,",
            "must hide ci_jump_user",
        )


class SpoolSabotage(_SabotageBase):
    """The second account's pins, each shown red on a sabotaged copy and green again."""

    def test_a_spool_template_that_drops_the_port_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/authorized_keys_spool.j2",
            ':{{ ci_jump_spool_port }}"',
            '"',
            "templates/authorized_keys_spool.j2 writes other lines",
        )

    def test_a_spool_drop_in_that_reads_the_first_accounts_list_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/sshd-drop-in-spool.conf.j2",
            "ci_jump_spool_destinations",
            "ci_jump_destinations",
            "must read its destinations from ci_jump_spool_destinations only",
            every=True,
        )

    def test_a_spool_key_template_that_reads_the_first_accounts_list_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/authorized_keys_spool.j2",
            "ci_jump_spool_destinations",
            "ci_jump_destinations",
            "must read its destinations from ci_jump_spool_destinations only",
            every=True,
        )

    def test_a_spool_drop_in_that_names_the_first_accounts_key_file_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/sshd-drop-in-spool.conf.j2",
            "AuthorizedKeysFile {{ ci_jump_spool_key_file }}",
            "AuthorizedKeysFile {{ ci_jump_key_file }}",
            "names the first account's file or name",
        )

    def test_a_spool_drop_in_that_allows_remote_forwarding_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/templates/sshd-drop-in-spool.conf.j2",
            "AllowTcpForwarding local",
            "AllowTcpForwarding yes",
            "templates/sshd-drop-in-spool.conf.j2 writes other text",
        )

    def test_a_spool_key_file_that_is_the_first_accounts_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "ci_jump_spool_key_file: /etc/ssh/authorized_keys.d/branchleft-jump-spool",
            "ci_jump_spool_key_file: /etc/ssh/authorized_keys.d/branchleft-jump",
            "the second account's key file is the first account's",
        )

    def test_a_spool_drop_in_that_is_the_first_accounts_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "/etc/ssh/sshd_config.d/41-branchleft-jump-spool.conf",
            "/etc/ssh/sshd_config.d/40-branchleft-jump.conf",
            "the second account's drop-in is the first account's",
        )

    def test_a_shared_reload_marker_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "ci_jump_spool_reload_marker: /run/branchleft-jump-spool-reload-owed",
            "ci_jump_spool_reload_marker: /run/branchleft-jump-reload-owed",
            "shares the first account's reload marker",
        )

    def test_a_moved_spool_key_file_in_the_module_is_red(self) -> None:
        self._red_then_green(
            MODULE,
            'SPOOL_KEY_FILE = "/etc/ssh/authorized_keys.d/branchleft-jump-spool"',
            'SPOOL_KEY_FILE = "/etc/ssh/authorized_keys.d/branchleft-jump-other"',
            "ci_jump_spool_key_file differs from the module's SPOOL_KEY_FILE",
        )

    def test_a_spool_path_made_from_the_account_name_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "ci_jump_spool_reload_marker: /run/branchleft-jump-spool-reload-owed",
            "ci_jump_spool_reload_marker: /run/{{ ci_jump_user }}-reload-owed",
            "ci_jump_spool_reload_marker is made from the account's name",
        )

    def test_a_default_that_switches_the_second_account_on_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_spool_manage_keys: false",
            "ci_jump_spool_manage_keys: true",
            "ci_jump_spool_manage_keys must default to false",
        )

    def test_a_spool_default_that_carries_a_destination_or_a_key_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_spool_destinations: []",
            "ci_jump_spool_destinations: ['10.20.1.201']",
            "ci_jump_spool_destinations must default to empty",
        )
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_spool_keys: []",
            "ci_jump_spool_keys: [{key: a}]",
            "ci_jump_spool_keys must default to empty",
        )

    def test_a_moved_spool_port_default_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_spool_port: 22",
            "ci_jump_spool_port: 2222",
            "ci_jump_spool_port must default to 22",
        )

    def test_a_default_given_to_the_second_accounts_name_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/defaults/main.yml",
            "ci_jump_spool_port: 22",
            "ci_jump_spool_port: 22\nci_jump_spool_user: spool-hopper",
            "ci_jump_spool_user must have no default",
        )

    def test_the_second_accounts_name_left_visible_in_the_spec_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/meta/argument_specs.yml",
            "      ci_jump_spool_user:\n        type: str\n        no_log: true\n",
            "      ci_jump_spool_user:\n        type: str\n",
            "must hide ci_jump_spool_user",
        )

    def test_the_second_accounts_name_made_a_required_argument_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/meta/argument_specs.yml",
            "      ci_jump_spool_user:\n        type: str\n        no_log: true\n",
            (
                "      ci_jump_spool_user:\n"
                "        type: str\n"
                "        no_log: true\n"
                "        required: true\n"
            ),
            "ci_jump_spool_user must not be a required argument",
        )

    def test_a_host_whose_private_inputs_lack_the_second_account_is_red(self) -> None:
        self._red_then_green(
            HOMES[3],
            "    - ci_jump_user\n    - ci_jump_spool_user\n  ops1:",
            "    - ci_jump_user\n  ops1:",
            "its host_inputs row lacks ci_jump_spool_user",
        )

    def test_a_host_whose_second_account_name_is_required_by_the_loader_is_red(self) -> None:
        self._red_then_green(
            HOMES[3],
            "  edget:\n    - ci_jump_user\n    - ci_jump_spool_user\n"
            "  mx1:\n    - mx1_abuse_page_token\n\n# A value",
            "  edget:\n    - ci_jump_user\n  mx1:\n    - mx1_abuse_page_token\n\n# A value",
            "ci_jump_spool_user is not optional in its host_inputs row",
        )

    def test_the_second_accounts_name_in_another_hosts_row_is_red(self) -> None:
        self._red_then_green(
            HOMES[3],
            "    - ntfy_pager_machine_password_hash\n    - ntfy_pager_mx1_token\n"
            "    - ci_jump_user\n  edget:",
            (
                "    - ntfy_pager_machine_password_hash\n"
                "    - ntfy_pager_mx1_token\n"
                "    - ci_jump_user\n"
                "    - ci_jump_spool_user\n"
                "  edget:"
            ),
            "edge1 has ci_jump_spool_user in its host_inputs row but no second account",
        )

    def _spool_enabled(self) -> dict[str, object]:
        """The values of edget as the owner runs it, both accounts on, complete."""
        return {
            "ci_jump_manage_keys": True,
            "ci_jump_own_address": "10.20.1.210",
            "ci_jump_destinations": ["10.20.1.210", "10.20.1.200"],
            "ci_jump_keys": [{"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment"}],
            "ci_jump_spool_manage_keys": True,
            "ci_jump_spool_destinations": ["10.20.1.201"],
            "ci_jump_spool_port": 22,
            "ci_jump_spool_keys": [{"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment"}],
        }

    def test_a_host_that_turns_the_second_account_on_is_accepted(self) -> None:
        self.assertEqual(self._findings_with_owner_file("edget", self._spool_enabled()), [])

    def test_a_host_that_ships_the_second_account_inert_is_accepted(self) -> None:
        values = self._spool_enabled() | {
            "ci_jump_spool_manage_keys": False,
            "ci_jump_spool_destinations": [],
            "ci_jump_spool_keys": [],
        }
        self.assertEqual(self._findings_with_owner_file("edget", values), [])

    def test_a_host_that_enables_the_second_account_with_partial_values_is_red(self) -> None:
        for name, value, expected in (
            ("ci_jump_own_address", "", "without ci_jump_own_address"),
            ("ci_jump_spool_destinations", [], "without a list of ci_jump_spool_destinations"),
            ("ci_jump_spool_destinations", ["10.20.1.201", 22], "ci_jump_spool_destinations"),
            ("ci_jump_spool_destinations", ["10.20.1.210"], "own address on the spool list"),
            ("ci_jump_spool_port", True, "without a ci_jump_spool_port"),
            ("ci_jump_spool_port", 0, "without a ci_jump_spool_port"),
            ("ci_jump_spool_port", "22", "without a ci_jump_spool_port"),
            ("ci_jump_spool_keys", [], "without a list of ci_jump_spool_keys"),
            ("ci_jump_spool_keys", [{"key": "k", "to": ["x"]}], "ci_jump_spool_keys"),
        ):
            with self.subTest(name=name, value=value):
                red = self._findings_with_owner_file("edget", self._spool_enabled() | {name: value})
                self.assertTrue(any(expected in finding for finding in red), red)

    def test_a_host_that_holds_spool_values_under_a_flag_that_is_off_is_red(self) -> None:
        for flag in (False, "true", 1):
            with self.subTest(flag=flag):
                red = self._findings_with_owner_file(
                    "edget", self._spool_enabled() | {"ci_jump_spool_manage_keys": flag}
                )
                self.assertTrue(
                    any("does not ship the second account's defaults" in f for f in red), red
                )

    def test_a_host_that_leaves_a_second_account_variable_out_is_red(self) -> None:
        values = {k: v for k, v in self._spool_enabled().items() if k != "ci_jump_spool_port"}
        red = self._findings_with_owner_file("edget", values)
        self.assertTrue(
            any("names other second-account variables than the spec" in f for f in red), red
        )

    def test_a_host_without_the_second_account_that_carries_its_variables_is_red(self) -> None:
        path = self.root / OWNER_VARS / "edge1.yml"
        original = path.read_text(encoding="utf-8")
        path.write_text(original + "ci_jump_spool_manage_keys: false\n", encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any("but has no such account" in finding for finding in red), red)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])

    def test_an_owner_file_that_publishes_the_second_accounts_name_is_red(self) -> None:
        values = self._spool_enabled() | {SPOOL_SECRET_VARIABLE: SAMPLE_NAME}
        red = self._findings_with_owner_file("edget", values)
        self.assertTrue(any("carries ci_jump_spool_user" in finding for finding in red), red)

    def test_no_log_off_the_second_accounts_key_write_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write_spool.yml",
            "      register: ci_jump_spool_keys_written\n      no_log: true\n      diff: false\n",
            "      register: ci_jump_spool_keys_written\n",
            "tasks/_write_spool.yml: a template write must set no_log: true and diff: false",
        )

    def test_a_second_account_key_file_that_is_group_writable_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write_spool.yml",
            (
                "        src: authorized_keys_spool.j2\n"
                "        dest: '{{ ci_jump_spool_key_file }}'\n"
                "        owner: root\n"
                "        group: root\n"
                "        mode: '0644'"
            ),
            (
                "        src: authorized_keys_spool.j2\n"
                "        dest: '{{ ci_jump_spool_key_file }}'\n"
                "        owner: root\n"
                "        group: root\n"
                "        mode: '0664'"
            ),
            "tasks/_write_spool.yml: the managed files must be root:root at 0644",
        )

    def test_no_whole_configuration_check_for_the_second_account_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write_spool.yml",
            "        argv: [sshd, -t]",
            "        argv: [true]",
            "tasks/_write_spool.yml: the whole sshd configuration must be checked",
            every=True,
        )

    def test_no_rollback_for_the_second_account_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write_spool.yml",
            "  rescue:\n",
            "  always:\n",
            "tasks/_write_spool.yml: the write must have a rescue",
        )

    def test_a_read_back_of_the_second_account_in_check_mode_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_write_spool.yml",
            (
                "      ansible.builtin.import_tasks: _readback_spool.yml\n"
                "      when: not ansible_check_mode\n"
            ),
            "      ansible.builtin.import_tasks: _readback_spool.yml\n",
            "tasks/_write_spool.yml: the read-back must be skipped in check mode",
        )

    def test_a_second_account_module_call_that_shows_its_result_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_guards_spool.yml",
            "  no_log: true\n",
            "",
            "tasks/_guards_spool.yml: the module call must set no_log",
        )
        self._red_then_green(
            f"{ROLE}/tasks/_readback_spool.yml",
            "  no_log: true\n",
            "",
            "tasks/_readback_spool.yml: the module call must set no_log",
        )

    def test_a_second_account_guard_that_does_not_pass_an_absent_account_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_guards_spool.yml",
            "    account_made_by_role: true\n",
            "",
            "tasks/_guards_spool.yml: must open with the module's plan for the constant account",
        )

    def test_a_second_account_guard_that_asks_for_a_name_again_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_guards_spool.yml",
            "    user: '{{ ci_jump_spool_account }}'\n",
            "    user: '{{ ci_jump_spool_user }}'\n",
            "tasks/_guards_spool.yml: must open with the module's plan for the constant account",
        )

    def test_the_first_account_plan_passing_account_made_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_guards.yml",
            "    user: '{{ ci_jump_user }}'\n",
            "    user: '{{ ci_jump_user }}'\n    account_made_by_role: true\n",
            "tasks/_guards.yml: the first account's module calls must not pass"
            " account_made_by_role",
        )

    def test_the_account_step_with_a_locked_password_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/_account_spool.yml",
            "    password: '*'\n",
            "    password: '!'\n",
            "tasks/_account_spool.yml: the account's password must be '*'",
        )

    def test_the_account_step_moved_before_its_guard_is_red(self) -> None:
        path = self.root / ROLE / "tasks" / "main.yml"
        original = path.read_text(encoding="utf-8")
        guards = "ansible.builtin.import_tasks: _guards_spool.yml"
        account = "ansible.builtin.import_tasks: _account_spool.yml"
        swapped = original.replace(guards, "@@").replace(account, guards).replace("@@", account)
        path.write_text(swapped, encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any("in that order" in finding for finding in red), red)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])

    def test_the_second_account_constant_set_to_the_pipelines_name_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "ci_jump_spool_account: spool-jump\n",
            "ci_jump_spool_account: ansible-ci\n",
            "ci_jump_spool_account is not the second account's constant name",
        )

    def test_the_second_account_constant_that_another_role_owns_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/vars/main.yml",
            "ci_jump_spool_account: spool-jump\n",
            "ci_jump_spool_account: dbtunnel\n",
            "ci_jump_spool_account is not the second account's constant name",
        )

    def test_a_second_account_guard_that_is_not_behind_its_flag_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            (
                "  ansible.builtin.import_tasks: _guards_spool.yml\n"
                "  when: ci_jump_spool_manage_keys | bool\n"
            ),
            "  ansible.builtin.import_tasks: _guards_spool.yml\n",
            "_guards_spool.yml is not behind ci_jump_spool_manage_keys",
        )

    def test_a_second_account_write_that_waits_on_the_first_accounts_flag_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            (
                "  ansible.builtin.import_tasks: _write_spool.yml\n"
                "  when: ci_jump_spool_manage_keys | bool\n"
            ),
            (
                "  ansible.builtin.import_tasks: _write_spool.yml\n"
                "  when: ci_jump_spool_manage_keys | bool and (ci_jump_manage_keys | bool)\n"
            ),
            "_write_spool.yml must not wait on the first account's flag",
        )

    def test_the_second_account_written_before_it_is_judged_is_red(self) -> None:
        path = self.root / ROLE / "tasks" / "main.yml"
        original = path.read_text(encoding="utf-8")
        guards = "ansible.builtin.import_tasks: _guards_spool.yml"
        write = "ansible.builtin.import_tasks: _write_spool.yml"
        swapped = original.replace(guards, "@@").replace(write, guards).replace("@@", write)
        path.write_text(swapped, encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any("in that order" in finding for finding in red), red)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])

    def test_a_second_account_judged_after_the_first_is_written_is_red(self) -> None:
        path = self.root / ROLE / "tasks" / "main.yml"
        original = path.read_text(encoding="utf-8")
        spool = "ansible.builtin.import_tasks: _guards_spool.yml"
        first = "ansible.builtin.import_tasks: _write.yml"
        swapped = original.replace(spool, "@@").replace(first, spool).replace("@@", first)
        path.write_text(swapped, encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any("in that order" in finding for finding in red), red)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])

    def test_a_removal_that_waits_on_a_flag_is_red(self) -> None:
        # A flag turned off is the case the removal is for, so it may not wait on one.
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            "  ansible.builtin.import_tasks: _retire.yml\n",
            "  ansible.builtin.import_tasks: _retire.yml\n  when: ci_jump_manage_keys | bool\n",
            "_retire.yml must run whatever the flags are",
        )

    def test_a_record_that_waits_on_a_flag_is_red(self) -> None:
        self._red_then_green(
            f"{ROLE}/tasks/main.yml",
            "  ansible.builtin.import_tasks: _record.yml\n",
            "  ansible.builtin.import_tasks: _record.yml\n  when: ci_jump_manage_keys | bool\n",
            "_record.yml must run whatever the flags are",
        )

    def test_a_removal_after_the_writes_is_red(self) -> None:
        path = self.root / ROLE / "tasks" / "main.yml"
        original = path.read_text(encoding="utf-8")
        retire = "ansible.builtin.import_tasks: _retire.yml"
        write = "ansible.builtin.import_tasks: _write.yml"
        swapped = original.replace(retire, "@@").replace(write, retire).replace("@@", write)
        path.write_text(swapped, encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any("in that order" in finding for finding in red), red)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])

    def test_a_record_before_the_writes_is_red(self) -> None:
        path = self.root / ROLE / "tasks" / "main.yml"
        original = path.read_text(encoding="utf-8")
        record = "ansible.builtin.import_tasks: _record.yml"
        write = "ansible.builtin.import_tasks: _write_spool.yml"
        swapped = original.replace(record, "@@").replace(write, record).replace("@@", write)
        path.write_text(swapped, encoding="utf-8")
        red = problems(self.root)
        self.assertTrue(any("in that order" in finding for finding in red), red)
        path.write_text(original, encoding="utf-8")
        self.assertEqual(problems(self.root), [])


class SpoolEdgetList(_SabotageBase):
    """edget's second-account list, judged when the owner turns the account on: app-t1 and nothing
    else. Off, the list is not judged here; the inert shape is held by the defaults and the file."""

    def _enabled(self, destinations: list[str]) -> dict[str, object]:
        return {
            "ci_jump_manage_keys": True,
            "ci_jump_own_address": "10.20.1.210",
            "ci_jump_destinations": ["10.20.1.210", "10.20.1.200"],
            "ci_jump_keys": [{"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment"}],
            "ci_jump_spool_manage_keys": True,
            "ci_jump_spool_destinations": destinations,
            "ci_jump_spool_port": 22,
            "ci_jump_spool_keys": [{"key": f"{KEY_TYPE} {SAMPLE_BODY} a comment"}],
        }

    def test_app_t1_alone_is_accepted(self) -> None:
        self.assertEqual(
            self._findings_with_owner_file("edget", self._enabled(["10.20.1.201"])), []
        )

    def test_db_t1_added_to_the_spool_list_is_red(self) -> None:
        red = self._findings_with_owner_file("edget", self._enabled(["10.20.1.201", "10.20.1.200"]))
        self.assertTrue(any("must be exactly app-t1" in finding for finding in red), red)

    def test_an_empty_spool_list_is_red(self) -> None:
        red = self._findings_with_owner_file("edget", self._enabled([]))
        self.assertTrue(any("must be exactly app-t1" in finding for finding in red), red)


if __name__ == "__main__":
    unittest.main()
