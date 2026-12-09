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
        re.compile(r"registry[-_]mirrors?\b|insecure[-_]registr(?:y|ies)\b", re.IGNORECASE),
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
URL_HOST = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[^\]]+\]|[^/:\s'\"]+)")
JINJA = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
URL_ARGUMENT = re.compile(r"\burl=(\S+)")
CARRIER_NETWORKS = (ipaddress.ip_network("100.64.0.0/10"),)


@dataclass(frozen=True)
class Allowed:
    """One thing the tree has today, with why it does not forge the class. A stale row fails."""

    path: str
    rule: str
    reason: str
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
    """Return each line rule a file's text trips; comment lines are prose and do not count."""
    code = "\n".join("" if is_comment(line) else line for line in text.splitlines())
    return [Finding(path, rule.name) for rule in LINE_RULES if rule.pattern.search(code)]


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


def urls_of(document: object) -> list[str]:
    """Return the URL argument of every get_url and uri task of a loaded document."""
    found: list[str] = []
    for key, value in nodes(document):
        if module_of(key) not in MODULES:
            continue
        if isinstance(value, dict) and isinstance(value.get("url"), str):
            found.append(value["url"])
        elif isinstance(value, str):
            found.extend(URL_ARGUMENT.findall(value))
    return found


def variables(documents: Iterable[object]) -> dict[str, list[str]]:
    """Map each variable name set to a string anywhere in the variable files to its values."""
    values: dict[str, list[str]] = {}
    for document in documents:
        for key, value in nodes(document):
            if isinstance(value, str):
                values.setdefault(key, []).append(value)
    return values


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


def literal_hosts(text: str, known: dict[str, list[str]], depth: int = 3) -> set[str]:
    """Return the host of each URL in `text`, and of each URL a variable it names holds."""
    hosts = set(URL_HOST.findall(text))
    if depth:
        for expression in JINJA.findall(text):
            for name in NAME.findall(expression):
                for value in known.get(name, ()):
                    hosts |= literal_hosts(value, known, depth - 1)
    return hosts


def address_findings(path: str, document: object, known: dict[str, list[str]]) -> list[Finding]:
    return [
        Finding(path, ADDRESS_RULE, host)
        for url in urls_of(document)
        for host in sorted(literal_hosts(url, known))
        if private_host(host)
    ]


def parsed(text: str) -> object | None:
    try:
        return load(text)
    except YAMLError:
        return None


def scan(root: Path) -> list[Finding]:
    """Return every finding of the line rules and the address rule across the shipped tree."""
    paths = [path for path in files(root) if scanned(path)]
    texts = {path: read(root, path) for path in paths}
    documents = {
        path: parsed(text) if text is not None and path.endswith((".yml", ".yaml")) else None
        for path, text in texts.items()
    }
    known = variables(
        document
        for path, document in documents.items()
        if document is not None and VARIABLE_FILES & set(PurePosixPath(path).parts)
    )
    found: list[Finding] = []
    for path, text in texts.items():
        if text is None:
            continue
        found.extend(line_findings(path, text))
        document = documents[path]
        if document is not None:
            found.extend(address_findings(path, document, known))
    return found


def vendor_findings(root: Path, allowed: Allowed, known: dict[str, list[str]]) -> list[Finding]:
    """Return a finding for each host an allowed apt source reaches that is not its vendor's.

    A row with no vendors set is not a source file and is not read for hosts.
    """
    if allowed.vendors is None:
        return []
    text = read(root, allowed.path) or ""
    hosts = {host for host in literal_hosts(text, known) if host}
    return [
        Finding(allowed.path, "apt source", f"{host} is not a vendor of this source")
        for host in sorted(hosts - allowed.vendors)
    ]


# What the tree has today. Each row says why it cannot make a failure read as the runner's. The
# apt sources are the vendors' own; the loopback `uri` checks are not in the table at all.
ALLOWED = (
    Allowed(
        "ansible/roles/host_baseline/templates/docker.list.j2",
        "apt source",
        "the one apt source of the Docker vendor's own repository, a literal URL",
        frozenset({"download.docker.com"}),
    ),
    Allowed(
        "ansible/roles/db1_stack/templates/mysql-community.sources.j2",
        "apt source",
        "the MySQL vendor's own repository; the URI is a role variable set to the vendor's URL",
        frozenset({"repo.mysql.com"}),
    ),
    Allowed(
        "ansible/patterns/packages_and_downloads/templates/packages-and-downloads.sources.j2",
        "apt source",
        "a pattern whose repository URI is a required input; the tree sets none outside molecule",
        frozenset(),
    ),
    Allowed(
        "ansible/patterns/packages_and_downloads/tasks/main.yml",
        "apt source",
        "installs the pattern's source file above and names its path; no URL of its own",
    ),
    Allowed(
        "ansible/roles/host_baseline/tasks/_docker.yml",
        "apt source",
        "installs the Docker vendor's source file above and names its path; no URL of its own",
    ),
    Allowed(
        "ansible/roles/db1_stack/vars/main.yml",
        "apt source",
        "names the MySQL source's paths and sets its URI to the vendor's URL",
        frozenset({"repo.mysql.com"}),
    ),
    Allowed(
        "ansible/roles/db1_stack/tasks/main.yml",
        "apt source",
        "reads the source directory to refuse an unmanaged source (a find); it writes none",
    ),
    Allowed(
        "ansible/roles/broker_deploy/tasks/_run.yml",
        ADDRESS_RULE,
        "a `uri` read of the role's own broker on loopback; uri is not in the rule table, so a "
        "refusal there reads as the playbook's",
    ),
    Allowed(
        "ansible/roles/demo1_egress_spool/tasks/_readback_spool.yml",
        ADDRESS_RULE,
        "a `uri` call of the role's own drain endpoint on loopback; uri is not in the rule table, "
        "so a refusal there reads as the playbook's",
    ),
    Allowed(
        "ansible/roles/mx1_stack/tasks/_shim.yml",
        ADDRESS_RULE,
        "a `uri` check of the role's own shim on loopback (a role variable); uri is not in the "
        "rule table, so a refusal there reads as the playbook's",
    ),
)


def unallowed(found: Iterable[Finding], allowed: Iterable[Allowed]) -> list[Finding]:
    rows = {(row.path, row.rule) for row in allowed}
    return [finding for finding in found if (finding.path, finding.rule) not in rows]


def stale(found: Iterable[Finding], allowed: Iterable[Allowed]) -> list[Allowed]:
    seen = {(finding.path, finding.rule) for finding in found}
    return [row for row in allowed if (row.path, row.rule) not in seen]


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
        paths = [path for path in files(ROOT) if scanned(path)]
        known = variables(
            parsed(read(ROOT, path) or "")
            for path in paths
            if path.endswith(".yml") and VARIABLE_FILES & set(PurePosixPath(path).parts)
        )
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
        row = Allowed("ansible/roles/r/gone.j2", "apt source", "a reason long enough")
        self.assertEqual([row], stale([], [row]))
        finding = Finding("ansible/roles/r/new.j2", "apt source")
        self.assertEqual([finding], unallowed([finding], [row]))
        self.assertEqual([], unallowed([Finding(row.path, row.rule)], [row]))

    def test_an_apt_source_that_reaches_another_host_than_its_vendor_is_found(self) -> None:
        root = self.tree(
            {"s.j2": "deb https://download.docker.com/x y z\ndeb http://evil.example/\n"}
        )
        row = Allowed(
            "s.j2", "apt source", "a reason long enough", frozenset({"download.docker.com"})
        )
        found = vendor_findings(root, row, {})
        self.assertEqual(["evil.example is not a vendor of this source"], [f.detail for f in found])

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
