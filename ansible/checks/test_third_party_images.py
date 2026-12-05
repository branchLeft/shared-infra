"""Hold every third-party image a host runs to a register: delivered by push, checked by digest.

The owner's decision of 4 December 2026: a host gets third-party images by the same control-plane
push that delivers our own, holds no registry credential for them and has no Docker Hub account.
This test makes the decision a control in three parts.

1. Every digest-pinned reference to a third-party image that a host runs is listed in
   `third_party_images.yml`, with the hosts that run it. An image added without an entry is red.
2. Each entry says `route: push` and `check: digest`. Any other route, an exemption among them, is
   red, so no image is left out of the push or run unchecked on arrival.
3. Every place a host pulls an image itself is listed under `pull_sites` with what ends it. A new
   one is red, and the list may not grow past `PULL_SITE_CEILING`, so the count only falls.

A reference is third-party unless it is fully qualified under ghcr.io/branchleft/. A bare name, a
Docker Hub name and a host-local label are all third-party, so none passes by having no registry. A
third-party image named by tag alone, in an image position, is red: it has no digest to check on
arrival. The scan skips tests, fixtures, Molecule, docs, workflows, `scripts/` proofs and `mail/`,
which is the owner's and is not touched here.

A host pulls by every one of these, and each counts as a pull site unless it says it never pulls:
`docker pull`, `docker image pull`, `docker compose pull`, `docker run` and `docker create` (which
pull a missing image), `docker compose up`, `run` and `create` (the same, by the file's pull
policy), `--pull always` or `missing`, `pull_policy: always` or `missing`, and the Ansible modules
`docker_compose_v2`, `docker_compose`, `docker_container`, `docker_image` (unless `source` is
build, load or local), `docker_image_pull`, `docker_compose_v2_pull`, `docker_swarm_service` and
`docker_stack`. `--pull never` on the command, or `pull: never` on the module, is not a pull.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

ROOT = Path(__file__).resolve().parents[2]
REGISTER = Path("ansible/checks/third_party_images.yml")
OWN_PREFIX = "ghcr.io/branchleft/"
ROUTE = "push"
ARRIVAL_CHECK = "digest"

# The count of host-side pull sites only falls. Lower it in the change that removes a site.
PULL_SITE_CEILING = 23

PRUNED = frozenset(
    {
        ".git",
        "node_modules",
        "worktrees",
        "molecule",
        "tests",
        "test",
        "fixtures",
        "mail",
        "docs",
        ".github",
        "scripts",
        "ovh",
    }
)
SKIPPED_SUFFIXES = (".md", ".lock", ".png", ".sig")
PULL_SUFFIXES = (".yml", ".yaml", ".j2", ".service", ".conf", ".timer", ".sh", ".py", ".js")

REFERENCE = re.compile(
    r"(?<![A-Za-z0-9._/:@$-])"
    r"((?:[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/)?(?:[a-z0-9][a-z0-9._-]*/)*[a-z0-9][a-z0-9._-]*"
    r"(?::[A-Za-z0-9][A-Za-z0-9._-]*)?@sha256:[0-9a-f]{64})(?![0-9a-f])"
)
# `docker`, or a path to it, or a variable that holds it, then any global options, then the verb.
_TOOL = (
    r"(?<![\w-])\S*docker\S*(?:\s+\}\})?"
    r"(?:\s+(?:--(?:config|host|context|log-level)|-[HcDl])(?:=\S+|\s+\S+)|\s+--?[\w-]+(?:=\S+)?)*\s+"
)
# Compose's global options sit between `compose` and its verb: `-f`, `-p`, `--project-directory`.
_COMPOSE_OPTIONS = (
    r"(?:\s+(?:--?(?:f|p|file|project-directory|project-name|env-file|profile)(?:=\S+|\s+\S+)"
    r"|--?[\w-]+(?:=\S+)?))*"
)
_COMPOSE = r"compose" + _COMPOSE_OPTIONS + r"\s+"
_COMPOSE_BIN = r"(?<![\w-])\S*docker-compose\S*" + _COMPOSE_OPTIONS + r"\s+"
PULL_VERB = re.compile(
    r"(?:" + _TOOL + r"(?:image\s+|" + _COMPOSE + r")?|" + _COMPOSE_BIN + r")pull\b"
)
IMPLICIT_VERB = re.compile(
    r"(?:" + _TOOL + r"(?:container\s+)?(?:" + _COMPOSE + r")?|" + _COMPOSE_BIN + r")"
    r"(?:run|create|up)\b"
)
# A run or create takes its options before the image; these take a value as the next word.
VALUE_FLAGS = frozenset(
    {
        "--pull",
        "-e",
        "--env",
        "-v",
        "--volume",
        "-p",
        "--publish",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--name",
        "--network",
        "--net",
        "-l",
        "--label",
        "--env-file",
        "--entrypoint",
        "--mount",
        "--restart",
        "-m",
        "--memory",
        "--cpus",
        "--log-driver",
        "--log-opt",
        "--add-host",
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--pids-limit",
        "--tmpfs",
        "--ulimit",
        "-h",
        "--hostname",
        "--dns",
        "--platform",
        "-f",
        "--file",
        "--project-directory",
        "--project-name",
        "--profile",
        "--stop-timeout",
        "--shm-size",
    }
)
# A vendored JavaScript argv array: `['run', ...]`, `['image', 'pull', ...]`, `['compose', ...]`.
JS_ARGV = re.compile(r"\[\s*['\"](?:run|create|pull|image|container|compose)['\"]")
JS_COMMENT = re.compile(r"^\s*(?://|/?\*)")
IMAGE_WORD = re.compile(r"^[a-z0-9][a-z0-9._/:@-]*$")
TRAILING_COMMENT = re.compile(r"\s+#.*$")
PULL_FLAG = re.compile(r"--pull[ =]+(?:always|missing)\b|pull_policy:\s*(?:always|missing)\b")
PULL_NEVER = re.compile(r"--pull[ =]+never\b")
PULL_MODULES = (
    "docker_compose_v2",
    "docker_compose_v2_pull",
    "docker_compose",
    "docker_container",
    "docker_image",
    "docker_image_pull",
    "docker_swarm_service",
    "docker_stack",
)
MODULE = re.compile(
    r"^(\s*(?:-\s+)?)(?:[A-Za-z0-9_]+\.[A-Za-z0-9_]+\.)?(" + "|".join(PULL_MODULES) + r")\s*:(.*)$"
)
MODULE_NEVER = re.compile(
    r"^\s*pull:\s*['\"]?never['\"]?\s*$"
    r"|^\s*state:\s*['\"]?absent['\"]?\s*$"
    r"|^\s*source:\s*['\"]?(?:build|load|local)['\"]?\s*$"
)
PY_ARGV = re.compile(
    r"""docker\w*['"]?\s*,\s*['"](?:pull|run|create|up|compose|image|container)['"]"""
)
UNIT_LINE = re.compile(r"Exec\w+=\S*docker")
LIST_ITEM = re.compile(r"^(\s*)-\s+(?![A-Za-z0-9_.]+:\s)(?!name:)(.+?)\s*$")
TAG_ONLY = re.compile(
    r"(?:^|[\s=-])(?:image|[a-z0-9_]+_image|[A-Z0-9_]*IMAGE)\s*[:=]\s*['\"]?"
    r"([a-z0-9][a-z0-9._-]*(?::[0-9]+)?(?:/[a-z0-9._-]+)*(?::[A-Za-z0-9][A-Za-z0-9._-]*)?)"
    r"['\"]?\s*$"
)
TAG_SUFFIXES = (".yml", ".yaml", ".j2", ".service", ".conf", ".env")
PLAYBOOK_ROLE = re.compile(r"role:\s*\.\./roles/([A-Za-z0-9_]+)")
ENTRY_KEYS = ("image", "hosts", "route", "check")
PULL_KEYS = ("path", "ends_when")


def _scanned_files(root: Path) -> list[Path]:
    """Every plain text file under `root` in scope, as a repo-relative path."""
    found: list[Path] = []
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = [name for name in subdirectories if name not in PRUNED]
        for name in files:
            full = Path(directory, name)
            if full.is_symlink() or name.endswith(SKIPPED_SUFFIXES):
                continue
            if name.startswith(("test_", "Dockerfile")) or ".test." in name:
                continue
            relative = full.relative_to(root)
            if relative != REGISTER:
                found.append(relative)
    return sorted(found)


def _lines(root: Path, relative: Path) -> list[str]:
    try:
        text = (root / relative).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    if relative.suffix == ".js":
        lines = [line for line in lines if not JS_COMMENT.match(line)]
    return [TRAILING_COMMENT.sub("", line) for line in lines]


def is_third_party(reference: str) -> bool:
    """True unless the image is fully qualified under ghcr.io/branchleft/.

    Our images are always written with their registry and organisation. A bare name (`nginx`), a
    Docker Hub name and a host-local label all name something we did not publish.
    """
    return not reference.split("@", 1)[0].startswith(OWN_PREFIX)


def found_images(root: Path) -> dict[str, set[str]]:
    """Each third-party reference in scope, with the repo-relative files that name it."""
    found: dict[str, set[str]] = {}
    for relative in _scanned_files(root):
        for line in _lines(root, relative):
            for match in REFERENCE.finditer(line):
                if is_third_party(match.group(1)):
                    found.setdefault(match.group(1), set()).add(relative.as_posix())
    return found


def _on_host(parts: tuple[str, ...]) -> bool:
    """True for a path whose file runs on a host: units, role and pattern content, not metadata."""
    if parts[:2] == ("hetzner", "provision") or (parts[0] == "hetzner" and "systemd" in parts):
        return True
    if parts[:2] in (("ansible", "roles"), ("ansible", "patterns")):
        return len(parts) > 4 and parts[3] != "meta"
    return False


def _statements(lines: list[str]) -> list[str]:
    """Each command as one string, whatever way the file spreads it over lines.

    A line continued by a backslash, a list or call left open across lines, and an argv written as
    a block list of `- docker` then `- pull` each become one statement. A task's `name:` is prose
    and is dropped.
    """
    statements: list[str] = []
    index = 0
    while index < len(lines):
        text = lines[index]
        index += 1
        while index < len(lines) and (
            text.rstrip().endswith("\\")
            or text.count("[") + text.count("(") > text.count("]") + text.count(")")
        ):
            text = text.rstrip().removesuffix("\\") + " " + lines[index]
            index += 1
        if not text.lstrip().startswith(("- name:", "name:")):
            statements.append(text)
    run: list[str] = []
    indent: str | None = None
    for line in [*lines, ""]:
        item = LIST_ITEM.match(line)
        if item and item.group(1) == indent:
            run.append(item.group(2))
            continue
        if len(run) > 1:
            statements.append(" ".join(run))
        run, indent = ([item.group(2)], item.group(1)) if item else ([], None)
    return statements


def _module_pulls(lines: list[str]) -> int:
    """How many pulling Ansible module calls the lines hold, each unless its block says never."""
    count = 0
    for index, line in enumerate(lines):
        match = MODULE.match(line)
        if not match:
            continue
        indent = len(match.group(1))
        block = [match.group(3)]
        for following in lines[index + 1 :]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            block.append(following)
        if not any(MODULE_NEVER.match(row) for row in block):
            count += 1
    return count


def pull_count(lines: list[str], python: bool = False, javascript: bool = False) -> int:
    """How many commands or module calls in the lines make a host pull an image.

    In Python only an argv list (`[docker, "run"]`) or unit text (`ExecStart=docker ...`) is a
    command; a docstring, a comment or a message that says "docker run" is not.
    """
    count = 0 if javascript else _module_pulls(lines)
    for statement in _statements(lines):
        if python and not (PY_ARGV.search(statement) or UNIT_LINE.search(statement)):
            continue
        if javascript:
            argv = JS_ARGV.search(statement)
            if not argv:
                continue
            statement = "docker " + statement[argv.start() + 1 :]
        text = re.sub(r"[\[\],'\"]", " ", statement)
        if PULL_VERB.search(text) or PULL_FLAG.search(text):
            count += 1
            continue
        implicit = IMPLICIT_VERB.search(text)
        if implicit and not _never_before_image(implicit, text):
            count += 1
    return count


def _never_before_image(verb: re.Match[str], text: str) -> bool:
    """True when the command says `--pull never` among its options, before the image.

    A run or create ends its options at the first word that is not a flag or a flag's value, which
    is the image; `--pull never` after the image is an argument to the container, not to docker.
    """
    rest = text[verb.end() :]
    if verb.group(0).split()[-1] == "up":
        return bool(PULL_NEVER.search(rest))
    kept: list[str] = []
    words = rest.split()
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word.startswith("-"):
            kept.append(word)
            if word in VALUE_FLAGS and index < len(words):
                kept.append(words[index])
                index += 1
        elif IMAGE_WORD.match(word):
            break
    return bool(PULL_NEVER.search(" ".join(kept)))


def found_pull_sites(root: Path) -> dict[str, int]:
    """Each file in scope that makes a host pull an image, with how many places in it do."""
    found: dict[str, int] = {}
    for relative in _scanned_files(root):
        if not relative.name.endswith(PULL_SUFFIXES) or not _on_host(relative.parts):
            continue
        count = pull_count(
            _lines(root, relative),
            python=relative.suffix == ".py",
            javascript=relative.suffix == ".js",
        )
        if count:
            found[relative.as_posix()] = count
    return found


def found_tag_only(root: Path) -> dict[str, set[str]]:
    """Each third-party image named without a digest in an image position, with its files."""
    found: dict[str, set[str]] = {}
    for relative in _scanned_files(root):
        if not relative.name.endswith(TAG_SUFFIXES):
            continue
        for line in _lines(root, relative):
            match = TAG_ONLY.search(line)
            if not match or match.group(1) in ("true", "false", "yes", "no", "null"):
                continue
            if is_third_party(match.group(1)):
                found.setdefault(match.group(1), set()).add(relative.as_posix())
    return found


def playbook_hosts(root: Path) -> dict[str, set[str]]:
    """Each host's playbook name, with the roles that playbook applies."""
    hosts: dict[str, set[str]] = {}
    for playbook in sorted((root / "ansible" / "playbooks").glob("*.yml")):
        text = playbook.read_text(encoding="utf-8")
        hosts[playbook.stem] = set(PLAYBOOK_ROLE.findall(text))
    return hosts


def _stack_roles(root: Path) -> dict[str, set[str]]:
    """The roles whose `files/stack` links a stack directory under hetzner/ into the role."""
    linked: dict[str, set[str]] = {}
    roles = root / "ansible" / "roles"
    for directory, subdirectories, files in os.walk(roles):
        subdirectories[:] = [name for name in subdirectories if name not in PRUNED]
        for name in (*subdirectories, *files):
            path = Path(directory, name)
            if not path.is_symlink() or path.name != "stack":
                continue
            try:
                target = Path(os.path.realpath(path)).relative_to(os.path.realpath(root))
            except ValueError:
                continue
            if target.parts[:1] == ("hetzner",) and len(target.parts) > 1:
                role = path.relative_to(roles).parts[0]
                linked.setdefault("/".join(target.parts[:2]), set()).add(role)
    return linked


def derived_hosts(root: Path, files: set[str]) -> set[str]:
    """The hosts whose playbooks apply a role that holds or links one of `files`."""
    applied = playbook_hosts(root)
    stacks = _stack_roles(root)
    roles: set[str] = set()
    hosts: set[str] = set()
    for name in files:
        parts = Path(name).parts
        if parts[:2] == ("ansible", "roles"):
            roles.add(parts[2])
        elif parts[:1] == ("hetzner",) and len(parts) > 1:
            roles |= stacks.get("/".join(parts[:2]), set())
        elif parts[:2] == ("ansible", "owner_vars"):
            hosts.add(Path(parts[2]).stem)
    for host, host_roles in applied.items():
        if host_roles & roles:
            hosts.add(host)
    return hosts


def _load(root: Path) -> tuple[dict[object, object] | None, str | None]:
    try:
        document = YAML(typ="safe").load((root / REGISTER).read_text(encoding="utf-8"))
    except (OSError, YAMLError) as error:
        return None, f"{REGISTER} cannot be read as YAML: {type(error).__name__}"
    if not isinstance(document, dict):
        return None, f"{REGISTER} must map `images` and `pull_sites` to lists"
    return document, None


def _image_entry_findings(entry: object, known_hosts: set[str]) -> list[str]:
    if not isinstance(entry, dict):
        return ["an image entry must be a mapping with image, hosts, route and check"]
    name = str(entry.get("image", "an entry with no image"))
    findings = [f"{name}: unknown key {key}" for key in entry if key not in ENTRY_KEYS]
    if not isinstance(entry.get("image"), str):
        findings.append(f"{name}: image must be the reference as the tree writes it")
    if entry.get("route") != ROUTE:
        findings.append(
            f"{name}: route must be {ROUTE}: a host gets every third-party image by the "
            "control-plane push, never by a pull and never exempt"
        )
    if entry.get("check") != ARRIVAL_CHECK:
        findings.append(f"{name}: check must be {ARRIVAL_CHECK}: the host checks it on arrival")
    hosts = entry.get("hosts")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) for h in hosts):
        findings.append(f"{name}: hosts must be a non-empty list of host names")
    else:
        findings.extend(
            f"{name}: {h} is not a host with a playbook" for h in hosts if h not in known_hosts
        )
        if hosts != sorted(set(hosts)):
            findings.append(f"{name}: hosts must be sorted and listed once")
    return findings


def check_images(root: Path, document: dict[object, object]) -> list[str]:
    """One finding per unlisted image, stale or malformed entry, and host the role plan names."""
    known_hosts = set(playbook_hosts(root))
    entries = document.get("images")
    if not isinstance(entries, list):
        return [f"{REGISTER}: images must be a list"]
    findings: list[str] = []
    listed: dict[str, list[str]] = {}
    for entry in entries:
        findings.extend(_image_entry_findings(entry, known_hosts))
        if isinstance(entry, dict) and isinstance(entry.get("image"), str):
            hosts = entry.get("hosts")
            listed[entry["image"]] = (
                [h for h in hosts if isinstance(h, str)] if isinstance(hosts, list) else []
            )
    found = found_images(root)
    for image in sorted(set(found) - set(listed)):
        findings.append(
            f"{image} is a third-party image a host runs, named in {sorted(found[image])[0]}, "
            f"and is not in {REGISTER}: list it with route push and check digest"
        )
    for image, files in sorted(found_tag_only(root).items()):
        findings.append(
            f"{image} is a third-party image named without a digest in {sorted(files)[0]}: "
            "pin it by digest, so the host can check it on arrival, and list it in "
            f"{REGISTER}"
        )
    for image in sorted(set(listed) - set(found)):
        findings.append(f"{image} is in {REGISTER} but no file in scope names it: remove it")
    for image in sorted(set(listed) & set(found)):
        missing = derived_hosts(root, found[image]) - set(listed[image])
        if missing:
            findings.append(
                f"{image}: a role applied on {', '.join(sorted(missing))} runs it, "
                f"and {REGISTER} does not list that host"
            )
    return findings


def check_pull_sites(root: Path, document: dict[object, object]) -> list[str]:
    """One finding per unlisted pull site, stale or endless entry, and growth past the ceiling."""
    entries = document.get("pull_sites")
    if not isinstance(entries, list):
        return [f"{REGISTER}: pull_sites must be a list"]
    findings: list[str] = []
    listed: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            findings.append("a pull_sites entry must be a mapping with path and ends_when")
            continue
        path = entry["path"]
        findings.extend(f"{path}: unknown key {key}" for key in entry if key not in PULL_KEYS)
        ends = entry.get("ends_when")
        if not isinstance(ends, str) or not ends.strip():
            findings.append(f"{path}: ends_when must say what removes this pull")
        listed.add(path)
    found = found_pull_sites(root)
    for path in sorted(set(found) - listed):
        findings.append(f"{path} makes a host pull an image and is not in {REGISTER} pull_sites")
    for path in sorted(listed - set(found)):
        findings.append(f"{path} is in {REGISTER} pull_sites but pulls nothing: remove it")
    if len(entries) > PULL_SITE_CEILING:
        findings.append(
            f"pull_sites holds {len(entries)} entries; the ceiling is {PULL_SITE_CEILING}"
        )
    return findings


def check(root: Path) -> list[str]:
    """Every finding for the tree under `root`."""
    document, problem = _load(root)
    if document is None:
        return [problem or f"{REGISTER} is empty"]
    return check_images(root, document) + check_pull_sites(root, document)


class RealTree(unittest.TestCase):
    def test_the_register_matches_the_tree(self) -> None:
        self.assertEqual(check(ROOT), [])

    def test_the_scan_finds_the_images_it_is_meant_to_find(self) -> None:
        found = found_images(ROOT)
        self.assertGreaterEqual(len(found), 18)
        for fragment in ("library/postgres", "zitadel/zitadel", "node:26", "nginx-unprivileged"):
            self.assertTrue(any(fragment in image for image in found), fragment)

    def test_the_scan_finds_the_pull_sites_it_is_meant_to_find(self) -> None:
        found = found_pull_sites(ROOT)
        self.assertIn("hetzner/provision/branchleft-compose@.service", found)
        self.assertGreaterEqual(len(found), 3)
        for path in (
            "ansible/roles/status_page/tasks/main.yml",
            "ansible/patterns/compose_stack/tasks/main.yml",
            "ansible/roles/edge_stack/library/edge_stack_apply.py",
            "ansible/roles/storage_gateway/files/storage-gateway.service",
        ):
            self.assertIn(path, found)

    def test_the_hosts_are_derived_from_the_playbooks(self) -> None:
        found = found_images(ROOT)
        postgres = next(image for image in found if "postgres:17" in image)
        self.assertEqual(derived_hosts(ROOT, found[postgres]), {"ops1"})
        crowdsec = next(image for image in found if "crowdsec" in image)
        self.assertIn("edge1", derived_hosts(ROOT, found[crowdsec]))


DIGEST = "a" * 64
POSTGRES = f"docker.io/library/postgres:17-alpine@sha256:{DIGEST}"
NGINX = f"docker.io/nginxinc/nginx-unprivileged:1.31@sha256:{DIGEST}"
PLAYBOOK = "- hosts: all\n  roles:\n    - role: ../roles/stack # noqa\n"


class Tree(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self._write("ansible/playbooks/ops1.yml", PLAYBOOK)
        self._write("ansible/playbooks/edge1.yml", PLAYBOOK)
        self._write("ansible/roles/stack/tasks/main.yml", f"- image: {POSTGRES}\n")

    def _write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _register(self, images: str, pulls: str = "[]\n") -> None:
        self._write(str(REGISTER), f"images:\n{images}pull_sites: {pulls}")

    @staticmethod
    def _entry(
        image: str, hosts: str = "[edge1, ops1]", route: str = "push", arrival: str = "digest"
    ) -> str:
        return f"  - image: {image}\n    hosts: {hosts}\n    route: {route}\n    check: {arrival}\n"

    def test_a_listed_image_passes(self) -> None:
        self._register(self._entry(POSTGRES))
        self.assertEqual(check(self.root), [])

    def test_an_unlisted_third_party_image_is_red_naming_it(self) -> None:
        self._register(self._entry(POSTGRES))
        self._write("ansible/roles/stack/vars/main.yml", f"stack_image: {NGINX}\n")
        findings = check(self.root)
        self.assertEqual(len(findings), 1)
        self.assertIn(NGINX, findings[0])
        self.assertIn("is not in", findings[0])

    def test_only_a_fully_qualified_branchleft_image_is_ours(self) -> None:
        self._register(self._entry(POSTGRES))
        own = f"ghcr.io/branchleft/portal-apps@sha256:{DIGEST}"
        self._write("ansible/roles/stack/vars/main.yml", f"a: {own}\n")
        self.assertEqual(check(self.root), [])
        self.assertFalse(is_third_party(own))
        self.assertFalse(is_third_party(f"ghcr.io/branchleft/priv/x:1@sha256:{DIGEST}"))
        for reference in (
            f"ghcr.io/zitadel/zitadel:v4@sha256:{DIGEST}",
            f"node:26-alpine@sha256:{DIGEST}",
            f"ghcr.io/branchleftx/y@sha256:{DIGEST}",
            f"ghcr.io/branchleft@sha256:{DIGEST}",
            f"nginx@sha256:{DIGEST}",
            f"demo-edge@sha256:{DIGEST}",
            f"localhost/x@sha256:{DIGEST}",
        ):
            with self.subTest(reference=reference):
                self.assertTrue(is_third_party(reference))

    def test_a_bare_name_pinned_by_digest_is_red_until_listed(self) -> None:
        self._register(self._entry(POSTGRES))
        for bare in (f"nginx@sha256:{DIGEST}", f"demo-edge@sha256:{DIGEST}"):
            with self.subTest(bare=bare):
                self._write("ansible/roles/stack/vars/main.yml", f"stack_image: {bare}\n")
                findings = check(self.root)
                self.assertEqual(len(findings), 1)
                self.assertIn(bare, findings[0])
                self.assertIn("is not in", findings[0])
                self._register(self._entry(POSTGRES) + self._entry(bare, hosts="[edge1, ops1]"))
                self.assertEqual(check(self.root), [])
                self._register(self._entry(POSTGRES))

    def test_a_third_party_image_named_by_tag_alone_is_red(self) -> None:
        self._register(self._entry(POSTGRES))
        for line in (
            "    image: nginx:1.27\n",
            "    image: nginx\n",
            "    image: 'docker.io/library/nginx:1.27'\n",
            "  stack_image: grafana/grafana:12\n",
            "IMAGE=quay.io/org/tool:3\n",
            "SAFETY_IMAGE=redis:7\n",
        ):
            with self.subTest(line=line):
                self._write("ansible/roles/stack/templates/compose.yml.j2", line)
                findings = check(self.root)
                self.assertEqual(len(findings), 1)
                self.assertIn("without a digest in ansible/roles/stack/templates/", findings[0])
                self.assertIn("pin it by digest", findings[0])

    def test_images_that_need_no_digest_are_not_tag_only(self) -> None:
        self._register(self._entry(POSTGRES))
        for line in (
            "    image: ghcr.io/branchleft/x:latest\n",
            "    image: ${IMAGE}\n",
            "    image: '{{ stack_image }}'\n",
            "  stack_image: ''\n",
            "    image: true\n",
            "  stack_image_env_path: /etc/branchleft/stack.image.env\n",
            f"    image: {POSTGRES}\n",
            "# image: nginx:1.27\n",
        ):
            with self.subTest(line=line):
                self._write("ansible/roles/stack/templates/compose.yml.j2", line)
                self.assertEqual(check(self.root), [])

    def test_an_exemption_is_red(self) -> None:
        for route in ("exempt", "pull", "none"):
            with self.subTest(route=route):
                self._register(self._entry(POSTGRES, route=route))
                findings = check(self.root)
                self.assertEqual(len(findings), 1)
                self.assertIn("route must be push", findings[0])

    def test_an_image_run_without_a_check_on_arrival_is_red(self) -> None:
        self._register(self._entry(POSTGRES, arrival="none"))
        self.assertIn("check must be digest", check(self.root)[0])

    def test_a_stale_entry_is_red(self) -> None:
        self._register(self._entry(POSTGRES) + self._entry(NGINX))
        self.assertEqual(
            check(self.root),
            [f"{NGINX} is in {REGISTER} but no file in scope names it: remove it"],
        )

    def test_a_host_that_runs_it_but_is_not_listed_is_red(self) -> None:
        self._register(self._entry(POSTGRES, hosts="[edge1]"))
        self.assertEqual(
            check(self.root),
            [f"{POSTGRES}: a role applied on ops1 runs it, and {REGISTER} does not list that host"],
        )

    def test_a_host_with_no_playbook_or_an_unsorted_list_is_red(self) -> None:
        self._register(self._entry(POSTGRES, hosts="[ops1, nowhere]"))
        self.assertIn("nowhere is not a host with a playbook", check(self.root)[0])
        self._register(self._entry(POSTGRES, hosts="[ops1, edge1]"))
        self.assertIn("sorted and listed once", check(self.root)[0])

    def test_tests_molecule_fixtures_and_mail_are_not_scanned(self) -> None:
        self._register(self._entry(POSTGRES))
        for relative in (
            "ansible/roles/stack/molecule/default/verify.yml",
            "ansible/roles/stack/tests/unit/test_x.py",
            "ansible/roles/stack/tests/fixtures/a.json",
            "mail/provision/compose.yml",
            "ansible/roles/stack/files/test_inside.py",
        ):
            self._write(relative, f"image: {NGINX}\n")
        self.assertEqual(check(self.root), [])

    def test_a_commented_reference_is_not_a_reference(self) -> None:
        self._register(self._entry(POSTGRES))
        self._write("ansible/roles/stack/vars/main.yml", f"# was {NGINX}\n")
        self.assertEqual(check(self.root), [])

    def test_a_stack_linked_into_a_role_reaches_the_roles_hosts(self) -> None:
        self._write("hetzner/data/stack/compose.yml", f"    image: {NGINX}\n")
        link = self.root / "ansible/roles/stack/files/stack"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(self.root / "hetzner/data/stack", target_is_directory=True)
        self._register(self._entry(POSTGRES) + self._entry(NGINX, hosts="[edge1]"))
        self.assertEqual(
            check(self.root),
            [f"{NGINX}: a role applied on ops1 runs it, and {REGISTER} does not list that host"],
        )

    def test_a_malformed_register_fails(self) -> None:
        self.assertEqual(
            check(self.root), [f"{REGISTER} cannot be read as YAML: FileNotFoundError"]
        )
        self._write(str(REGISTER), "- not a mapping\n")
        self.assertIn("must map", check(self.root)[0])
        self._register(self._entry(POSTGRES).replace("hosts", "where"))
        self.assertTrue(any("unknown key where" in finding for finding in check(self.root)))


class PullSites(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self._write("ansible/playbooks/ops1.yml", PLAYBOOK)
        self._write(
            "hetzner/provision/unit.service", "ExecStartPre=-/usr/bin/docker compose pull\n"
        )

    def _write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _register(self, sites: str) -> None:
        self._write(str(REGISTER), f"images: []\npull_sites:\n{sites}")

    LISTED = (
        "  - path: hetzner/provision/unit.service\n"
        "    ends_when: the image is pushed and the pull is removed\n"
    )

    def test_a_listed_site_passes(self) -> None:
        self._register(self.LISTED)
        self.assertEqual(check(self.root), [])

    def test_a_new_pull_in_a_role_is_red_until_listed(self) -> None:
        self._register(self.LISTED)
        self._write(
            "ansible/roles/stack/tasks/main.yml",
            "- ansible.builtin.command:\n    argv: [/usr/bin/docker, pull, -q, x]\n",
        )
        findings = check(self.root)
        self.assertEqual(
            findings,
            [
                "ansible/roles/stack/tasks/main.yml makes a host pull an image "
                f"and is not in {REGISTER} pull_sites"
            ],
        )

    PULLING = (
        ("tasks/main.yml", "ansible.builtin.shell: docker pull x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker compose pull\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker image pull x\n"),
        ("tasks/main.yml", "ansible.builtin.command: /usr/bin/docker --config /c pull x\n"),
        ("tasks/main.yml", "argv: [docker, compose, pull]\n"),
        ("tasks/main.yml", "argv: [docker, image, pull, x]\n"),
        ("tasks/main.yml", "argv:\n  - /usr/bin/docker\n  - pull\n  - x\n"),
        ("tasks/main.yml", "argv:\n  - '{{ stack_docker }}'\n  - image\n  - pull\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker run --rm x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker create x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker container run x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker compose up -d\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker compose run app\n"),
        ("tasks/main.yml", "argv: [docker, run, --rm, x]\n"),
        ("tasks/main.yml", "argv: \"{{ ['docker', 'run',\n  '--rm'] }}\"\n"),
        ("tasks/main.yml", "argv:\n  - docker\n  - run\n  - --pull\n  - always\n"),
        ("tasks/main.yml", "argv: [docker, run, --pull, missing, x]\n"),
        ("tasks/main.yml", "pull_policy: always\n"),
        ("tasks/main.yml", "pull_policy: missing\n"),
        ("files/unit.service", "ExecStart=docker run --pull always x\n"),
        ("files/unit.service", "ExecStart=/usr/bin/docker run --rm \\\n  --name x x\n"),
        ("files/unit.service", "ExecStart=/usr/bin/docker compose up -d --wait\n"),
        ("templates/unit.service.j2", "ExecStartPre=-/usr/bin/docker compose pull\n"),
        ("tasks/main.yml", "community.docker.docker_compose_v2:\n  project_src: /x\n"),
        ("tasks/main.yml", "- community.docker.docker_compose_v2:\n    state: present\n"),
        ("tasks/main.yml", "community.docker.docker_compose:\n  project_src: /x\n"),
        ("tasks/main.yml", "community.docker.docker_compose_v2_pull:\n  project_src: /x\n"),
        ("tasks/main.yml", "community.docker.docker_container:\n  image: '{{ img }}'\n"),
        ("tasks/main.yml", "community.docker.docker_image:\n  name: x\n  source: pull\n"),
        ("tasks/main.yml", "community.docker.docker_image:\n  name: x\n"),
        ("tasks/main.yml", "community.docker.docker_image_pull:\n  name: x\n"),
        ("tasks/main.yml", "community.docker.docker_swarm_service:\n  image: '{{ img }}'\n"),
        ("tasks/main.yml", "community.docker.docker_stack:\n  name: x\n"),
        ("tasks/main.yml", "docker_image:\n  name: x\n  source: pull\n"),
        ("library/probe.py", 'run(["docker", "run", "--rm", image])\n'),
        (
            "library/probe.py",
            'run(\n    [\n        "docker",\n        "pull",\n        image,\n    ]\n)\n',
        ),
        ("files/units.py", 'TEXT = "ExecStart=/usr/bin/docker compose up -d --wait"\n'),
        ("vars/main.yml", "argv: [docker, image, pull, x]\n"),
        ("defaults/main.yml", "argv: [docker, image, pull, x]\n"),
    )

    def test_every_way_a_role_can_pull_is_found(self) -> None:
        for name, text in self.PULLING:
            with self.subTest(name=name, text=text):
                self._register(self.LISTED)
                shutil.rmtree(self.root / "ansible/roles/stack", ignore_errors=True)
                self._write(f"ansible/roles/stack/{name}", text)
                self.assertEqual(
                    check(self.root),
                    [
                        f"ansible/roles/stack/{name} makes a host pull an image "
                        f"and is not in {REGISTER} pull_sites"
                    ],
                )

    def test_a_pattern_that_pulls_is_a_pull_site(self) -> None:
        self._register(self.LISTED)
        self._write(
            "ansible/patterns/stack/tasks/main.yml",
            "- name: Up\n  community.docker.docker_compose_v2:\n    state: present\n",
        )
        self.assertEqual(
            check(self.root),
            [
                "ansible/patterns/stack/tasks/main.yml makes a host pull an image "
                f"and is not in {REGISTER} pull_sites"
            ],
        )

    def test_the_other_ways_to_pull_are_found(self) -> None:
        for text in (
            "ansible.builtin.shell: docker pull x\n",
            "ansible.builtin.command: docker compose pull\n",
            "argv: [docker, compose, pull]\n",
            "pull_policy: always\n",
            "ExecStart=docker run --pull always x\n",
        ):
            with self.subTest(text=text):
                self._register(self.LISTED)
                self._write("hetzner/provision/other.service", text)
                self.assertEqual(len(check(self.root)), 1)

    NOT_PULLING = (
        ("tasks/main.yml", "ansible.builtin.command: docker run --pull never x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker run --pull=never x\n"),
        ("tasks/main.yml", "argv: [docker, run, --pull, never, x]\n"),
        ("tasks/main.yml", "argv: \"{{ ['docker', 'run',\n  '--pull', 'never', 'x'] }}\"\n"),
        ("tasks/main.yml", "argv:\n  - docker\n  - run\n  - --pull\n  - never\n  - x\n"),
        ("files/unit.service", "ExecStart=/usr/bin/docker run --rm \\\n  --pull never x\n"),
        ("files/unit.service", "ExecStart=/usr/bin/docker compose up -d --pull never\n"),
        (
            "tasks/main.yml",
            "community.docker.docker_compose_v2:\n  state: present\n  pull: never\n",
        ),
        (
            "tasks/main.yml",
            "community.docker.docker_container:\n  image: '{{ img }}'\n  pull: never\n",
        ),
        ("tasks/main.yml", "community.docker.docker_image:\n  name: x\n  source: local\n"),
        ("tasks/main.yml", "community.docker.docker_image:\n  name: x\n  source: load\n"),
        ("tasks/main.yml", "community.docker.docker_image:\n  name: x\n  state: absent\n"),
        ("tasks/main.yml", "community.docker.docker_image_info:\n  name: x\n"),
        ("tasks/main.yml", "community.docker.docker_image_load:\n  path: x\n"),
        ("tasks/main.yml", "community.docker.docker_prune:\n  images: true\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker volume create x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker network create x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker image inspect x\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker compose config -q\n"),
        ("tasks/main.yml", "- name: Run docker pull by hand\n  ansible.builtin.debug: {}\n"),
        ("tasks/main.yml", "# docker pull x\n"),
        ("library/probe.py", 'note = "the unit runs docker run"\n'),
        ("library/probe.py", 'run([docker, "inspect", name])\n'),
        ("library/probe.py", 'run(["docker", "run", "--pull", "never", image])\n'),
        ("meta/argument_specs.yml", "description: docker pull x\n"),
    )

    def test_a_command_that_says_it_never_pulls_is_not_a_pull(self) -> None:
        for name, text in self.NOT_PULLING:
            with self.subTest(name=name, text=text):
                self._register(self.LISTED)
                shutil.rmtree(self.root / "ansible/roles/stack", ignore_errors=True)
                self._write(f"ansible/roles/stack/{name}", text)
                self.assertEqual(check(self.root), [])

    def test_pull_never_and_comments_are_not_pulls(self) -> None:
        self._register(self.LISTED)
        self._write(
            "hetzner/provision/other.service",
            "# docker pull x\nExecStart=docker run --pull never x\n",
        )
        self._write("ansible/roles/stack/tasks/main.yml", "pull_policy: never\n")
        self.assertEqual(check(self.root), [])

    def test_a_site_that_no_longer_pulls_is_red(self) -> None:
        self._register(self.LISTED)
        self._write(
            "hetzner/provision/unit.service", "ExecStartPre=-/usr/bin/docker compose config\n"
        )
        self.assertEqual(
            check(self.root),
            [
                f"hetzner/provision/unit.service is in {REGISTER} pull_sites "
                "but pulls nothing: remove it"
            ],
        )

    def test_a_site_with_no_end_named_is_red(self) -> None:
        self._register("  - path: hetzner/provision/unit.service\n    ends_when: ''\n")
        self.assertEqual(
            check(self.root),
            ["hetzner/provision/unit.service: ends_when must say what removes this pull"],
        )

    def test_the_list_may_not_grow_past_the_ceiling(self) -> None:
        sites = ""
        for index in range(PULL_SITE_CEILING + 1):
            name = f"hetzner/provision/u{index}.service"
            self._write(name, "ExecStartPre=docker pull x\n")
            sites += f"  - path: {name}\n    ends_when: later\n"
        self._write("hetzner/provision/unit.service", "ExecStart=true\n")
        self._register(sites)
        self.assertEqual(
            check(self.root),
            [
                f"pull_sites holds {PULL_SITE_CEILING + 1} entries; "
                f"the ceiling is {PULL_SITE_CEILING}"
            ],
        )


class ScanForms(unittest.TestCase):
    """Each form the scan must see, one at a time: a sabotage of its rule turns its row red."""

    PULL_FORMS = (
        (
            "files/argv.js",
            "export function args(image) {\n  return [\n    'run',\n    image,\n  ];\n}\n",
        ),
        ("files/argv.js", "const a = ['pull', image];\n"),
        ("files/argv.js", "const a = ['image', 'pull', image];\n"),
        ("files/argv.js", "const a = ['create', '--name', n, image];\n"),
        ("files/argv.js", "const a = ['compose', '-f', file, 'up', '-d'];\n"),
        ("files/argv.js", "const a = ['compose', '--project-directory', dir, 'pull'];\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker compose -f x up -d\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker compose --project-directory x pull\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker compose -p n up -d\n"),
        ("tasks/main.yml", "ansible.builtin.command: docker-compose -f x up -d\n"),
        (
            "files/unit.service",
            "ExecStart=/usr/bin/docker compose -f /x/c.yml --project-name p up -d\n",
        ),
        ("files/unit.service", "ExecStart=/usr/bin/docker run --rm x --pull never\n"),
        ("tasks/main.yml", "argv: [docker, run, --rm, x, --pull, never]\n"),
    )

    NOT_PULL_FORMS = (
        ("files/argv.js", "// ['run', '--rm', image]\n"),
        ("files/argv.js", "const a = ['run', '--pull', 'never', '--rm', image];\n"),
        ("files/argv.js", "const a = ['compose', '-f', file, 'run', '--pull', 'never', 's'];\n"),
        ("files/argv.js", "const a = ['compose', '-f', file, 'up', '-d', '--pull', 'never'];\n"),
        ("files/argv.js", "const a = ['compose', '-f', file, 'config'];\n"),
        ("files/argv.js", "const label = 'run the image';\n"),
        (
            "tasks/main.yml",
            "ansible.builtin.command: docker compose -f x up -d --pull never\n",
        ),
        (
            "tasks/main.yml",
            "ansible.builtin.command: docker compose --project-directory x config\n",
        ),
        ("tasks/main.yml", "ansible.builtin.command: docker-compose -f x config\n"),
        (
            "files/unit.service",
            "ExecStart=/usr/bin/docker run --name x --pull never --rm x\n",
        ),
        ("tasks/main.yml", "argv: [docker, run, --pull, never, x, --rm]\n"),
    )

    TAG_FORMS = (
        ("tasks/main.yml", "image: redis:7 # pinned by tag\n", "redis:7"),
        ("files/unit.service", "Environment=X_IMAGE=redis:7\n", "redis:7"),
        (
            "tasks/main.yml",
            "image: registry.local:5000/app:1.2\n",
            "registry.local:5000/app:1.2",
        ),
        ("tasks/main.yml", "image: nginx\n", "nginx"),
    )

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def _write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_each_form_that_pulls_is_one_pull_site(self) -> None:
        for name, text in self.PULL_FORMS:
            with self.subTest(text=text):
                shutil.rmtree(self.root / "ansible", ignore_errors=True)
                self._write(f"ansible/roles/stack/{name}", text)
                self.assertEqual(found_pull_sites(self.root), {f"ansible/roles/stack/{name}": 1})

    def test_each_form_that_says_never_is_not_a_pull_site(self) -> None:
        for name, text in self.NOT_PULL_FORMS:
            with self.subTest(text=text):
                shutil.rmtree(self.root / "ansible", ignore_errors=True)
                self._write(f"ansible/roles/stack/{name}", text)
                self.assertEqual(found_pull_sites(self.root), {})

    def test_each_tag_only_form_is_named(self) -> None:
        for name, text, image in self.TAG_FORMS:
            with self.subTest(text=text):
                shutil.rmtree(self.root / "ansible", ignore_errors=True)
                self._write(f"ansible/roles/stack/{name}", text)
                self.assertIn(image, found_tag_only(self.root))

    def test_a_digest_on_a_registry_with_a_port_is_an_image(self) -> None:
        image = f"registry.local:5000/app@sha256:{DIGEST}"
        self._write("ansible/roles/stack/tasks/main.yml", f"image: {image}  # pinned\n")
        self.assertIn(image, found_images(self.root))
        self.assertNotIn(image, found_tag_only(self.root))

    def test_a_digest_with_a_trailing_comment_is_pinned(self) -> None:
        self._write("ansible/roles/stack/tasks/main.yml", f"image: {POSTGRES}  # pinned\n")
        self.assertEqual(found_tag_only(self.root), {})


if __name__ == "__main__":
    unittest.main()
