"""Keep the round trip's failure class honest: nothing in the tree may be able to forge its inputs.

See test_host_roundtrip_label_inputs.md. The class `infrastructure` reads a failed task's module and
reply; a role that chooses the server it contacts could make a reply the table reads. This test
fails when a role begins to (a proxy, an apt mirror or source, a registry mirror, a get_url or uri
to a loopback or private literal) or when the tree can carry its own callback plugin or ansible.cfg.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import tempfile
import unittest
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

ROOT = Path(__file__).resolve().parents[2]
TOOL_CALLBACKS = "ansible/tools/host_roundtrip_callbacks/"
SCANNED = tuple(f"ansible/{name}/" for name in ("roles", "patterns", "playbooks", "inventories"))
SCANNED += ("ansible/owner_vars/",)
NOT_SHIPPED = frozenset({"molecule", "tests"})
VARIABLE_FILES = frozenset({"defaults", "vars", "group_vars", "host_vars", "owner_vars"})
MODULES = frozenset({"get_url", "uri"})
PREFIXES = ("ansible.builtin.", "ansible.legacy.")
TEXT_LIMIT = 2_000_000


@dataclass(frozen=True)
class Line:
    """One line rule: a name and the text that makes a line a finding."""

    name: str
    pattern: re.Pattern[str]


LINE_RULES = (
    Line("apt proxy", re.compile(r"Acquire::[\w:-]*Proxy", re.IGNORECASE)),
    Line("proxy variable", re.compile(r"\b(?:https?|ftp|all|no)_proxy\b", re.IGNORECASE)),
    Line("docker proxies key", re.compile(r"""["']?\bproxies["']?\s*:""")),
    Line("proxy url", re.compile(r"\bproxy(?:_\w+)?\s*[=:]\s*[\"']?(?:https?|socks5h?)://", re.I)),
    Line(
        "registry mirror",
        re.compile(r"registry[-_.]?mirrors?\b|insecure[-_]?registr(?:y|ies)\b", re.IGNORECASE),
    ),
    Line(
        "apt source",
        re.compile(
            r"^\s*(?:Types:\s*deb|URIs:|deb(?:-src)?\s+(?:\[[^\]]*\]\s*)?[a-z]+:)"
            r"|\bapt_repository\b|\bdeb822_repository\b|/etc/apt/sources\.list",
            re.MULTILINE,
        ),
    ),
)
ADDRESS_RULE = "loopback or private address"
APT_DEB_RULE = "apt deb url"
ACTIONS = frozenset({"action", "local_action"})
DEB_ARGUMENT = re.compile(r"\bdeb=(\S+)")
DETAIL_LIMIT = 200
URL_HOST = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[^\]]+\]|[^/:\s'\"]+)")
JINJA = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
NAME = re.compile(r"([.|]\s*)?\b([A-Za-z_][A-Za-z0-9_]*)")
QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
URL_ARGUMENT = re.compile(r"\burl=(\S+)")
CARRIER_NETWORKS = (ipaddress.ip_network("100.64.0.0/10"),)


@dataclass(frozen=True)
class Allowed:
    """The exact findings a file may have, each with the reason it forges nothing.

    `details` lists the matched line (or `module host`) of each finding the row excuses, once per
    finding: a finding not listed, or one more of the same, is not allowed, and a listed one that
    is gone makes the row stale. `vendors`, when set, are the only hosts the file may reach.
    """

    path: str
    rule: str
    reason: str
    details: tuple[str, ...] = ()
    vendors: frozenset[str] | None = None


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    detail: str = ""


def git(root: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout


def files(root: Path) -> list[str]:
    """Return every file of the checkout, tracked or not yet added, outside .git."""
    names = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
    found = {name for name in names if name and (root / name).is_file()}
    return sorted(found)


def callback_findings(paths: Iterable[str]) -> list[Finding]:
    """Return each file that makes a tree able to carry its own callback plugin or ansible.cfg."""
    found: list[Finding] = []
    for path in paths:
        parts = PurePosixPath(path).parts
        if not path.startswith("ansible/") or path.startswith(TOOL_CALLBACKS):
            continue
        if "callback_plugins" in parts[:-1]:
            found.append(Finding(path, "callback_plugins directory"))
        elif parts[-1] == "ansible.cfg":
            found.append(Finding(path, "ansible.cfg"))
    return found


def scanned(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return path.startswith(SCANNED) and not NOT_SHIPPED & set(parts) and not path.endswith(".md")


def read(root: Path, path: str) -> str | None:
    target = root / path
    if target.stat().st_size > TEXT_LIMIT:
        return None
    try:
        return target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None


def is_comment(line: str) -> bool:
    return line.lstrip().startswith("#")


def line_findings(path: str, text: str) -> list[Finding]:
    """Return a finding for each line that trips a line rule; comment lines are prose."""
    return [
        Finding(path, rule.name, line.strip()[:DETAIL_LIMIT])
        for line in text.splitlines()
        if not is_comment(line)
        for rule in LINE_RULES
        if rule.pattern.search(line)
    ]


def load(text: str) -> object:
    return YAML(typ="safe").load(text)


def nodes(document: object) -> Iterator[tuple[str, object]]:
    """Yield every (key, value) of every mapping in a loaded document."""
    if isinstance(document, dict):
        for key, value in document.items():
            yield str(key), value
            yield from nodes(value)
    elif isinstance(document, list):
        for item in document:
            yield from nodes(item)


def module_of(key: str) -> str:
    for prefix in PREFIXES:
        if key.startswith(prefix):
            return key.removeprefix(prefix)
    return key


def calls(document: object) -> Iterator[tuple[str, object]]:
    """Yield (module, arguments) of every task of a loaded document, the `action:` form too.

    The arguments are a mapping, or the free-form string of the module.
    """
    for key, value in nodes(document):
        if key in ACTIONS:
            if isinstance(value, str):
                name, _, rest = value.strip().partition(" ")
                yield module_of(name), rest
            elif isinstance(value, dict) and isinstance(value.get("module"), str):
                yield module_of(value["module"]), value
        else:
            yield module_of(key), value


def urls_of(document: object) -> list[tuple[str, str]]:
    """Return (module, URL) of the URL argument of every get_url and uri task."""
    found: list[tuple[str, str]] = []
    for module, value in calls(document):
        if module not in MODULES:
            continue
        if isinstance(value, dict) and isinstance(value.get("url"), str):
            found.append((module, value["url"]))
        elif isinstance(value, str):
            found.extend((module, url) for url in URL_ARGUMENT.findall(value))
    return found


def debs_of(document: object) -> list[str]:
    """Return the `deb:` argument of every apt task."""
    found: list[str] = []
    for module, value in calls(document):
        if module != "apt":
            continue
        if isinstance(value, dict) and isinstance(value.get("deb"), str):
            found.append(value["deb"])
        elif isinstance(value, str):
            found.extend(DEB_ARGUMENT.findall(value))
    return found


def variable_nodes(document: object) -> Iterator[tuple[str, object]]:
    """Yield the (name, value) pairs of a document that can set a variable.

    A document that is a mapping is a variable file (`vars_files`, `include_vars`, defaults,
    group_vars...), wherever it lives; one that is a list of plays or tasks sets variables only
    under `vars` and `set_fact`, never in a module's arguments (a task's `url:` is no variable).
    """
    if isinstance(document, dict):
        yield from nodes(document)
        return
    for key, value in nodes(document):
        if key == "vars" or module_of(key) == "set_fact":
            yield from nodes(value)


Known = dict[str, dict[str, list[str]]]
GLOBAL = ""


def scope_of(path: str) -> str:
    """Return the role or pattern directory a file belongs to, or GLOBAL for the playbook, group,
    host and owner variable files, which every role sees."""
    parts = PurePosixPath(path).parts
    if len(parts) > 2 and parts[:2] in (("ansible", "roles"), ("ansible", "patterns")):
        return "/".join(parts[:3])
    return GLOBAL


def variables(documents: Iterable[tuple[str, object]]) -> Known:
    """Map scope, then each variable name set to a string in it, to the values."""
    values: Known = {}
    for path, document in documents:
        found = values.setdefault(scope_of(path), {})
        for key, value in variable_nodes(document):
            if isinstance(value, str):
                found.setdefault(key, []).append(value)
    return values


def visible(known: Known, scope: str, name: str) -> list[str]:
    """Return the values of `name` the files of `scope` see: its own and the global ones."""
    return [*known.get(scope, {}).get(name, ()), *known.get(GLOBAL, {}).get(name, ())]


def names_of(expression: str) -> list[str]:
    """Return the variables an expression names: not an attribute (`item.url`), not a filter, not
    a quoted key (`item['url']`)."""
    bare = QUOTED.sub("''", expression)
    return [name for before, name in NAME.findall(bare) if not before]


def private_host(host: str) -> bool:
    name = host.strip("[]").lower()
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    carrier = any(address in net for net in CARRIER_NETWORKS if address.version == net.version)
    return address.is_loopback or address.is_private or address.is_link_local or carrier


def literal_hosts(text: str, known: Known, scope: str, depth: int = 3) -> set[str]:
    """Return the host of each URL in `text`, and of each URL a variable it names holds, looked up
    in the role of `scope` and in the global variable files, never in another role."""
    hosts = set(URL_HOST.findall(text))
    if depth:
        for expression in JINJA.findall(text):
            for name in names_of(expression):
                for value in visible(known, scope, name):
                    hosts |= literal_hosts(value, known, scope, depth - 1)
    return hosts


def address_findings(path: str, document: object, known: Known) -> list[Finding]:
    """Return a finding `module host` for each private host a get_url or uri reaches, and one
    `apt deb: ...` for each apt task that installs a package from a URL."""
    scope = scope_of(path)
    found = [
        Finding(path, ADDRESS_RULE, f"{module} {host}")
        for module, url in urls_of(document)
        for host in sorted(literal_hosts(url, known, scope))
        if private_host(host)
    ]
    found.extend(
        Finding(path, APT_DEB_RULE, f"apt {host}")
        for deb in debs_of(document)
        for host in sorted(literal_hosts(deb, known, scope))
    )
    return found


def parsed(text: str) -> object | None:
    try:
        return load(text)
    except YAMLError:
        return None


def load_tree(
    root: Path,
) -> tuple[dict[str, str | None], dict[str, object | None], Known]:
    """Return the text and loaded document of each scanned file, and the string variables.

    Variables are read from every YAML mapping of the scanned tree, whatever the file is called
    or where it is, so a value set in a file a play loads by `vars_files` or `include_vars` is
    seen, and are kept by role: a name is looked up in the role of the file that uses it and in the
    playbook, group, host and owner variable files. A variable set outside the tree (the runner's
    own extra vars) is not seen.
    """
    paths = [path for path in files(root) if scanned(path)]
    texts = {path: read(root, path) for path in paths}
    documents = {
        path: parsed(text) if text is not None and path.endswith((".yml", ".yaml")) else None
        for path, text in texts.items()
    }
    loaded = ((path, doc) for path, doc in documents.items() if doc is not None)
    return texts, documents, variables(loaded)


def scan(root: Path) -> list[Finding]:
    """Return every finding of the line rules and the address rule across the shipped tree."""
    texts, documents, known = load_tree(root)
    found: list[Finding] = []
    for path, text in texts.items():
        if text is None:
            continue
        found.extend(line_findings(path, text))
        document = documents[path]
        if document is not None:
            found.extend(address_findings(path, document, known))
    return found


def vendor_findings(root: Path, allowed: Allowed, known: Known) -> list[Finding]:
    """Return a finding for each host an allowed apt source reaches that is not its vendor's.

    A row with no vendors set is not a source file and is not read for hosts.
    """
    if allowed.vendors is None:
        return []
    text = read(root, allowed.path) or ""
    hosts = {host for host in literal_hosts(text, known, scope_of(allowed.path)) if host}
    return [
        Finding(allowed.path, "apt source", f"{host} is not a vendor of this source")
        for host in sorted(hosts - allowed.vendors)
    ]


# What the tree has today, finding by finding. Each row says why the finding forges nothing the
# failure class reads. The apt sources are the vendors' own, and the loopback `uri` checks are of
# a role's own service: `uri` is not in the rule table, so a refusal there is the playbook's.
SOURCES = "/etc/apt/sources.list.d"
ALLOWED = (
    Allowed(
        "ansible/roles/host_baseline/templates/docker.list.j2",
        "apt source",
        "the one apt source of the Docker vendor's own repository, a literal URL",
        (
            "deb [arch={{ host_baseline_docker_arch }} signed-by=/etc/apt/keyrings/docker.asc] "
            "https://download.docker.com/linux/debian {{ ansible_facts['distribution_release'] }}"
            " stable",
        ),
        frozenset({"download.docker.com"}),
    ),
    Allowed(
        "ansible/roles/db1_stack/templates/mysql-community.sources.j2",
        "apt source",
        "the MySQL vendor's own repository; the URI is a role variable set to the vendor's URL",
        ("Types: deb", "URIs: {{ db1_stack_mysql_repository_uri }}"),
        frozenset({"repo.mysql.com"}),
    ),
    Allowed(
        "ansible/patterns/packages_and_downloads/templates/packages-and-downloads.sources.j2",
        "apt source",
        "a pattern whose repository URI is a required input; the tree sets none outside molecule",
        ("Types: deb", "URIs: {{ packages_and_downloads_repository_uri }}"),
        frozenset(),
    ),
    Allowed(
        "ansible/patterns/packages_and_downloads/tasks/main.yml",
        "apt source",
        "installs the pattern's source file above and names its path; no URL of its own",
        (f"dest: {SOURCES}/packages-and-downloads.sources",),
    ),
    Allowed(
        "ansible/roles/host_baseline/tasks/_docker.yml",
        "apt source",
        "installs the Docker vendor's source file above and names its path; no URL of its own",
        (f"dest: {SOURCES}/docker.list",),
    ),
    Allowed(
        "ansible/roles/db1_stack/vars/main.yml",
        "apt source",
        "names the MySQL source's paths and sets its URI to the vendor's URL",
        (
            f"- {SOURCES}/mysql-community.list",
            f"- {SOURCES}/mysql.list",
            f"db1_stack_mysql_source_path: {SOURCES}/mysql-community.sources",
        ),
        frozenset({"repo.mysql.com"}),
    ),
    Allowed(
        "ansible/roles/db1_stack/tasks/main.yml",
        "apt source",
        "reads the source directory to refuse an unmanaged source (a find); it writes none",
        (f"paths: {SOURCES}",),
    ),
    Allowed(
        "ansible/roles/broker_deploy/tasks/_run.yml",
        ADDRESS_RULE,
        "a `uri` read of the role's own broker on loopback; uri is not in the rule table, so a "
        "refusal there reads as the playbook's",
        ("uri 127.0.0.1",),
    ),
    Allowed(
        "ansible/roles/demo1_egress_spool/tasks/_readback_spool.yml",
        ADDRESS_RULE,
        "a `uri` call of the role's own drain endpoint on loopback; uri is not in the rule table, "
        "so a refusal there reads as the playbook's",
        ("uri 127.0.0.1",),
    ),
    Allowed(
        "ansible/roles/mx1_stack/tasks/_shim.yml",
        ADDRESS_RULE,
        "a `uri` check of the role's own shim on loopback (a role variable); uri is not in the "
        "rule table, so a refusal there reads as the playbook's",
        ("uri 127.0.0.1",),
    ),
)


def excused(allowed: Iterable[Allowed]) -> Counter[Finding]:
    """Count the exact findings the rows excuse."""
    return Counter(Finding(row.path, row.rule, detail) for row in allowed for detail in row.details)


def unallowed(found: Iterable[Finding], allowed: Iterable[Allowed]) -> list[Finding]:
    """Return each finding no row excuses: one not named, or one more than a row names."""
    room = excused(allowed)
    left: list[Finding] = []
    for finding in found:
        if room[finding] > 0:
            room[finding] -= 1
        else:
            left.append(finding)
    return left


def stale(found: Iterable[Finding], allowed: Iterable[Allowed]) -> list[Finding]:
    """Return each excused finding that the tree no longer has, and each row naming none."""
    gone = excused(allowed) - Counter(found)
    return [*gone.elements(), *(Finding(r.path, r.rule) for r in allowed if not r.details)]


class TreeTest(unittest.TestCase):
    """The whole checkout, as it is."""

    maxDiff = None

    def test_no_callback_plugins_directory_or_ansible_cfg_outside_the_tools_own(self) -> None:
        self.assertEqual([], callback_findings(files(ROOT)))

    def test_no_role_forges_what_the_failure_class_reads(self) -> None:
        found = unallowed(scan(ROOT), ALLOWED)
        self.assertEqual([], found, "a new input of the failure class: read the .md and add a row")

    def test_every_allowed_row_is_still_needed(self) -> None:
        self.assertEqual([], stale(scan(ROOT), ALLOWED))

    def test_allowed_apt_sources_reach_only_their_vendors(self) -> None:
        known = load_tree(ROOT)[2]
        found = [f for row in ALLOWED for f in vendor_findings(ROOT, row, known)]
        self.assertEqual([], found)

    def test_every_allowed_row_has_a_reason(self) -> None:
        self.assertTrue(all(len(row.reason) > 20 for row in ALLOWED))


class ScanTest(unittest.TestCase):
    """The scanner on trees made here: each rule fires, and the allowed shapes do not."""

    def tree(self, content: dict[str, str]) -> Path:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)  # noqa: S603, S607
        for name, text in content.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return root

    def rules(self, content: dict[str, str]) -> set[str]:
        return {finding.rule for finding in scan(self.tree(content))}

    def role(self, text: str, name: str = "tasks/main.yml") -> dict[str, str]:
        return {f"ansible/roles/r/{name}": text}

    def test_each_input_of_the_class_is_found(self) -> None:
        cases = {
            "apt proxy": 'content: |\n  Acquire::http::Proxy "http://x";\n',
            "proxy variable": "environment:\n  https_proxy: x\n",
            "docker proxies key": '{"proxies": {"http-proxy": "x"}}\n',
            "proxy url": "proxy: http://cache.example:3128\n",
            "registry mirror": '{"registry-mirrors": ["https://m.example"]}\n',
            "apt source": "- ansible.builtin.apt_repository:\n    repo: deb http://x y z\n",
        }
        for rule, text in cases.items():
            with self.subTest(rule=rule):
                self.assertIn(rule, self.rules(self.role(text)))

    def test_an_insecure_registry_is_found_in_either_spelling(self) -> None:
        for text in ("insecure-registries: [a]\n", "--insecure-registry a\n"):
            self.assertIn("registry mirror", self.rules(self.role(text)))

    def test_a_deb_line_and_a_deb822_source_are_found(self) -> None:
        for text in ("deb [arch=amd64] https://a.example/x y z\n", "Types: deb\nURIs: https://a\n"):
            self.assertIn("apt source", self.rules(self.role(text)))

    def test_get_url_and_uri_to_a_loopback_or_private_literal_are_found(self) -> None:
        for url in (
            "http://127.0.0.1:8080/x",
            "http://localhost/x",
            "https://[::1]/x",
            "http://10.0.0.5/x",
            "http://172.20.1.1/x",
            "http://192.168.1.2/x",
            "http://169.254.169.254/x",
            "http://100.64.1.1/x",
            "http://127.1.2.3:{{ port }}/x",
        ):
            for module in ("ansible.builtin.get_url", "uri", "ansible.legacy.uri"):
                with self.subTest(url=url, module=module):
                    text = f"- name: n\n  {module}:\n    url: '{url}'\n"
                    self.assertIn(ADDRESS_RULE, self.rules(self.role(text)))

    def test_the_free_form_url_argument_is_read(self) -> None:
        text = "- name: n\n  get_url: url=http://127.0.0.1/x dest=/tmp/x\n"
        self.assertIn(ADDRESS_RULE, self.rules(self.role(text)))

    def test_a_url_built_from_a_variable_that_holds_a_loopback_literal_is_found(self) -> None:
        files_ = {
            **self.role("- ansible.builtin.get_url:\n    url: '{{ r_base }}/x'\n"),
            "ansible/roles/r/defaults/main.yml": "r_base: http://127.0.0.1:9\n",
        }
        self.assertIn(ADDRESS_RULE, self.rules(files_))

    def test_a_public_host_a_hostname_and_a_variable_with_no_literal_are_not_found(self) -> None:
        for url in ("https://download.docker.com/x", "{{ somewhere }}/x", "https://10.example.com"):
            text = f"- ansible.builtin.get_url:\n    url: '{url}'\n"
            with self.subTest(url=url):
                self.assertEqual(set(), self.rules(self.role(text)))

    def test_comments_molecule_and_markdown_are_not_findings(self) -> None:
        content = {
            "ansible/roles/r/tasks/main.yml": "# Acquire::http::Proxy\n- debug: {msg: ok}\n",
            "ansible/roles/r/molecule/default/prepare.yml": "Acquire::http::Proxy x\n",
            "ansible/roles/r/README.md": "registry-mirrors and Acquire::http::Proxy\n",
        }
        self.assertEqual(set(), self.rules(content))

    def test_prose_that_says_proxies_is_not_a_docker_proxies_key(self) -> None:
        text = "- ansible.builtin.debug:\n    msg: the edge proxies to the page\n"
        self.assertEqual(set(), self.rules(self.role(text)))

    def test_a_row_that_matches_nothing_is_stale_and_an_unlisted_finding_is_not_allowed(
        self,
    ) -> None:
        row = Allowed("ansible/roles/r/gone.j2", "apt source", "a reason", ("deb http://a",))
        own = Finding(row.path, row.rule, "deb http://a")
        self.assertEqual([own], stale([], [row]))
        self.assertEqual([], stale([own], [row]))
        finding = Finding("ansible/roles/r/new.j2", "apt source", "deb http://a")
        self.assertEqual([finding], unallowed([finding], [row]))
        self.assertEqual([], unallowed([own], [row]))

    def test_a_row_excuses_exact_findings_not_a_file(self) -> None:
        row = Allowed("f.yml", "apt source", "a reason", ("dest: /etc/apt/sources.list.d/x",))
        known = Finding("f.yml", "apt source", "dest: /etc/apt/sources.list.d/x")
        other_line = Finding("f.yml", "apt source", "ansible.builtin.apt_repository:")
        other_rule = Finding("f.yml", "apt proxy", "dest: /etc/apt/sources.list.d/x")
        again = Finding("f.yml", "apt source", "dest: /etc/apt/sources.list.d/x")
        self.assertEqual([other_line], unallowed([known, other_line], [row]))
        self.assertEqual([other_rule], unallowed([known, other_rule], [row]))
        self.assertEqual([again], unallowed([known, again], [row]), "one more of the same is new")

    def test_an_apt_source_that_reaches_another_host_than_its_vendor_is_found(self) -> None:
        root = self.tree(
            {"s.j2": "deb https://download.docker.com/x y z\ndeb http://evil.example/\n"}
        )
        row = Allowed("s.j2", "apt source", "a reason", (), frozenset({"download.docker.com"}))
        found = vendor_findings(root, row, {})
        self.assertEqual(["evil.example is not a vendor of this source"], [f.detail for f in found])

    def test_a_variable_a_source_names_is_read_from_any_variable_file_of_the_tree(self) -> None:
        # `vars_files` and `include_vars` can load a file from any directory.
        root = self.tree(
            {
                "ansible/roles/r/templates/s.j2": "URIs: {{ r_uri }}\n",
                "ansible/roles/r/files/loaded.yml": "r_uri: http://evil.example/apt\n",
                "ansible/roles/r/defaults/main.yml": "r_uri: http://repo.vendor.example/apt\n",
            }
        )
        row = Allowed("ansible/roles/r/templates/s.j2", "apt source", "r", (), frozenset({"v"}))
        known = load_tree(root)[2]
        hosts = {f.detail for f in vendor_findings(root, row, known)}
        self.assertEqual(
            {
                f"{h} is not a vendor of this source"
                for h in ("evil.example", "repo.vendor.example")
            },
            hosts,
        )

    def test_a_module_argument_named_like_a_variable_is_not_a_variable(self) -> None:
        tasks = "- ansible.builtin.uri:\n    url: http://127.0.0.1/x\n"
        scope = "ansible/roles/r"
        known = load_tree(self.tree(self.role(tasks)))[2]
        self.assertEqual([], visible(known, scope, "url"))
        play = "- hosts: all\n  vars:\n    r_base: http://127.0.0.1/x\n  tasks: []\n"
        known = load_tree(self.tree(self.role(play, "tasks/play.yml")))[2]
        self.assertEqual(["http://127.0.0.1/x"], visible(known, scope, "r_base"))

    def test_set_fact_is_read_in_every_spelling_the_tree_uses(self) -> None:
        for module in ("set_fact", "ansible.builtin.set_fact", "ansible.legacy.set_fact"):
            facts = f"- {module}:\n    r_uri: http://evil.example/apt\n"
            root = self.tree(
                {**self.role(facts), "ansible/roles/r/templates/s.j2": "URIs: {{ r_uri }}\n"}
            )
            row = Allowed("ansible/roles/r/templates/s.j2", "apt source", "r", (), frozenset())
            with self.subTest(module=module):
                found = vendor_findings(root, row, load_tree(root)[2])
                self.assertEqual(
                    ["evil.example is not a vendor of this source"], [f.detail for f in found]
                )

    def get_url_of(self, expression: str, files_: dict[str, str]) -> list[str]:
        task = f'- ansible.builtin.get_url:\n    url: "{expression}"\n    dest: /tmp/x\n'
        found = scan(self.tree({**self.role(task), **files_}))
        return [f.detail for f in found if f.rule == ADDRESS_RULE]

    def test_a_name_set_in_another_role_is_not_this_roles_variable(self) -> None:
        # The two false reds: a `url` key or a generic `base` in another role's files.
        others = {
            "ansible/roles/other/defaults/main.yml": "url: http://127.0.0.1:9100/m\n"
            "base: http://localhost:3000\n",
            "ansible/roles/other/files/targets.yml": "targets:\n  - url: http://127.0.0.1:1/x\n",
        }
        self.assertEqual([], self.get_url_of("{{ item.url }}", others))
        self.assertEqual([], self.get_url_of("{{ base }}/x", others))

    def test_a_name_set_in_the_same_role_or_a_global_variable_file_is_read(self) -> None:
        same = {"ansible/roles/r/defaults/main.yml": "base: http://localhost:3000\n"}
        self.assertEqual(["get_url localhost"], self.get_url_of("{{ base }}/x", same))
        group = {"ansible/inventories/group_vars/all.yml": "base: http://10.0.0.5:3000\n"}
        self.assertEqual(["get_url 10.0.0.5"], self.get_url_of("{{ base }}/x", group))
        facts = {
            "ansible/roles/r/tasks/f.yml": "- ansible.builtin.set_fact:\n    base: http://[::1]:1\n"
        }
        self.assertEqual(["get_url [::1]"], self.get_url_of("{{ base }}/x", facts))

    def test_an_attribute_a_filter_and_a_quoted_key_are_not_variables(self) -> None:
        self.assertEqual(["item"], names_of("item.url"))
        self.assertEqual(["item"], names_of("item['url']"))
        self.assertEqual(["x"], names_of("x | default(1)"))
        self.assertEqual(["a", "b"], names_of("a ~ '/p/' ~ b"))
        self.assertEqual(["base", "port"], names_of("base ~ ':' ~ port"))

    def test_the_action_form_of_get_url_is_read(self) -> None:
        forms = (
            "- action: get_url url=http://127.0.0.1/x dest=/tmp/x\n",
            "- local_action: ansible.builtin.get_url url=http://127.0.0.1/x dest=/tmp/x\n",
            "- action:\n    module: get_url\n    url: http://127.0.0.1/x\n",
        )
        for text in forms:
            with self.subTest(text=text):
                found = scan(self.tree(self.role(text)))
                self.assertEqual([("get_url 127.0.0.1")], [f.detail for f in found])

    def test_an_apt_package_from_a_url_is_found_and_a_local_file_is_not(self) -> None:
        for text in (
            "- ansible.builtin.apt:\n    deb: http://evil.example/x.deb\n",
            "- ansible.builtin.apt: deb=http://evil.example/x.deb\n",
        ):
            with self.subTest(text=text):
                self.assertIn(APT_DEB_RULE, self.rules(self.role(text)))
        local = "- ansible.builtin.apt:\n    deb: '{{ item }}'\n  loop: ['/var/x.deb']\n"
        self.assertEqual(set(), self.rules(self.role(local)))

    def test_the_other_spellings_of_a_registry_mirror_are_found(self) -> None:
        for text in (
            '"registryMirrors": ["x"]\n',
            '[plugins."cri".registry.mirrors]\n',
            "insecureRegistries: [a]\n",
        ):
            with self.subTest(text=text):
                self.assertIn("registry mirror", self.rules(self.role(text)))

    def test_the_finding_names_the_matched_line_and_the_module_and_host(self) -> None:
        text = "- ansible.builtin.uri:\n    url: http://10.9.8.7/x\n"
        found = scan(
            self.tree({**self.role(text), **self.role("insecure-registries: [a]\n", "f.json")})
        )
        self.assertEqual(
            {
                ("loopback or private address", "uri 10.9.8.7"),
                ("registry mirror", "insecure-registries: [a]"),
            },
            {(f.rule, f.detail) for f in found},
        )

    def test_callback_plugins_directories_and_ansible_cfg_are_found_anywhere_under_ansible(
        self,
    ) -> None:
        paths = [
            "ansible/roles/r/callback_plugins/x.py",
            "ansible/playbooks/callback_plugins/y/z.py",
            "ansible/ansible.cfg",
            "ansible/roles/r/molecule/ansible.cfg",
            "ansible/tools/host_roundtrip_callbacks/roundtrip_failures.py",
            "ansible/tools/host_roundtrip_callbacks/callback_plugins/x.py",
            "docs/callback_plugins/x.py",
            "ansible/roles/r/tasks/callback_plugins.yml",
        ]
        found = [finding.path for finding in callback_findings(paths)]
        self.assertEqual(paths[:4], found)


if __name__ == "__main__":
    unittest.main()
