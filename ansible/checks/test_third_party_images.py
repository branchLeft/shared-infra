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

A reference is third-party unless it is under ghcr.io/branchleft/ or is a bare local label with no
tag (a name the host gave to an image of ours). The scan skips tests, fixtures, Molecule, docs,
workflows, `scripts/` proofs and `mail/`, which is the owner's and is not touched here.
"""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

ROOT = Path(__file__).resolve().parents[2]
REGISTER = Path("ansible/checks/third_party_images.yml")
ROUTE = "push"
ARRIVAL_CHECK = "digest"

# The count of host-side pull sites only falls. Lower it in the change that removes a site.
PULL_SITE_CEILING = 3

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
PULL_SUFFIXES = (".yml", ".yaml", ".j2", ".service", ".conf", ".timer", ".sh", ".py")

REFERENCE = re.compile(
    r"(?<![A-Za-z0-9._/:@$-])"
    r"((?:[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/)?(?:[a-z0-9][a-z0-9._-]*/)*[a-z0-9][a-z0-9._-]*"
    r"(?::[A-Za-z0-9][A-Za-z0-9._-]*)?@sha256:[0-9a-f]{64})(?![0-9a-f])"
)
PULL = re.compile(
    r"docker\S*\s+(?:compose\s+)?pull\b"
    r"|docker\S*,\s*(?:compose,\s*)?pull\b"
    r"|--pull[ =]+(?:always|missing)\b"
    r"|pull_policy:\s*(?:always|missing)\b"
)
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
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def is_third_party(reference: str) -> bool:
    """True for an image that is not ours: not under ghcr.io/branchleft/, not a bare local label."""
    name = reference.split("@", 1)[0]
    first, _, rest = name.partition("/")
    has_registry = bool(rest) and ("." in first or ":" in first or first == "localhost")
    if has_registry and first == "ghcr.io" and rest.startswith("branchleft/"):
        return False
    if not rest and ":" not in name:
        return False
    return True


def found_images(root: Path) -> dict[str, set[str]]:
    """Each third-party reference in scope, with the repo-relative files that name it."""
    found: dict[str, set[str]] = {}
    for relative in _scanned_files(root):
        for line in _lines(root, relative):
            for match in REFERENCE.finditer(line):
                if is_third_party(match.group(1)):
                    found.setdefault(match.group(1), set()).add(relative.as_posix())
    return found


def found_pull_sites(root: Path) -> dict[str, int]:
    """Each file in scope that makes a host pull an image, with how many lines do."""
    found: dict[str, int] = {}
    for relative in _scanned_files(root):
        if not relative.name.endswith(PULL_SUFFIXES):
            continue
        parts = relative.parts
        on_host = (
            parts[:2] == ("hetzner", "provision")
            or (parts[0] == "hetzner" and "systemd" in parts)
            or (parts[:2] == ("ansible", "roles") and parts[3] in ("tasks", "handlers", "files"))
        )
        if not on_host:
            continue
        count = sum(1 for line in _lines(root, relative) if PULL.search(line))
        if count:
            found[relative.as_posix()] = count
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

    def test_our_own_images_and_local_labels_are_not_third_party(self) -> None:
        self._register(self._entry(POSTGRES))
        own = f"ghcr.io/branchleft/portal-apps@sha256:{DIGEST}"
        self._write(
            "ansible/roles/stack/vars/main.yml", f"a: {own}\nb: demo-edge@sha256:{DIGEST}\n"
        )
        self.assertEqual(check(self.root), [])
        self.assertTrue(is_third_party("ghcr.io/zitadel/zitadel:v4@sha256:" + DIGEST))
        self.assertTrue(is_third_party(f"node:26-alpine@sha256:{DIGEST}"))
        self.assertTrue(is_third_party(f"ghcr.io/branchleftx/y@sha256:{DIGEST}"))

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


if __name__ == "__main__":
    unittest.main()
