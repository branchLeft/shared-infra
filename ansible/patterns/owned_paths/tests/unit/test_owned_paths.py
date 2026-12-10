"""Unit tests for owned_paths: the manifest, the guards, the sweep and the order of the steps.

Run from the pattern's directory with library/ on PYTHONPATH, or through the test
``ansible/checks/test_owned_paths_pattern.py``, which also breaks the module on purpose and
requires the test named for each guard to go red. Every path here is in a throwaway directory
and every file holds a word made for the test.
"""

import contextlib
import errno
import hashlib
import io
import json
import os
import stat
import tempfile
import time
import unittest
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from unittest import mock

import owned_paths as module
from ansible.module_utils.testing import patch_module_args

OWNER = "demo_role"
OTHER = "other_role"
SHA = hashlib.sha256(b"x").hexdigest()
GOLDEN = "\n".join(
    [
        "{",
        '  "entries": [',
        "    {",
        '      "kind": "directory",',
        '      "path": "/opt/a/b/d"',
        "    },",
        "    {",
        '      "kind": "file",',
        '      "path": "/opt/a/b/f",',
        f'      "sha256": "{SHA}"',
        "    },",
        "    {",
        '      "kind": "link",',
        '      "path": "/opt/a/b/l",',
        '      "target": "f"',
        "    },",
        "    {",
        '      "kind": "file",',
        '      "path": "/opt/a/b/s",',
        '      "protect": "secret"',
        "    }",
        "  ],",
        '  "format": 1,',
        '  "owner": "demo_role"',
        "}",
        "",
    ]
).encode()


class Host(unittest.TestCase):
    """A throwaway host: a manifest directory, two roots and the steps a role runs."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name).resolve()
        self.settings = module.Settings(self.tmp / "m", os.getuid(), os.getgid())
        self.files = self.tmp / "app" / "files"
        self.units = self.tmp / "units"
        self.files.mkdir(parents=True)
        self.units.mkdir()
        self.roots: tuple[module.Root, ...] = (
            module.Root(str(self.files)),
            module.Root(str(self.units), ("demo",)),
        )

    def file(self, name: str, kind: module.Kind = "file") -> module.Declared:
        return module.Declared(str(self.files / name), kind)

    def unit(self, name: str) -> module.Declared:
        return module.Declared(str(self.units / name), "unit")

    def secret(self, name: str, protect: module.Protect = "secret") -> module.Declared:
        return module.Declared(str(self.files / name), "file", protect)

    def place(self, declared: Sequence[module.Declared]) -> None:
        """Deliver what a release declares: a file holds its own name, unless already there."""
        for item in sorted(declared, key=lambda item: item.path):
            path = Path(item.path)
            if item.kind == "directory":
                path.mkdir(exist_ok=True)
            elif item.kind == "link":
                if not path.is_symlink():
                    path.symlink_to("target")
            elif not path.exists():
                path.write_text(f"{path.name}\n", encoding="utf-8")

    def plan(self, declared: Sequence[module.Declared]) -> dict[str, object]:
        run = module.make_run(self.settings, OWNER, act=False, stopped=None)
        manifest = module.read_manifest(self.settings, OWNER)
        return module.report(module.sweep(manifest, declared, self.roots, run))

    def apply(
        self, declared: Sequence[module.Declared], *, check_mode: bool = False
    ) -> dict[str, object]:
        units = frozenset(str(name) for name in list_of(self.plan(declared), "units_to_stop"))
        return module.apply_step(
            self.settings, OWNER, declared, self.roots, units, check_mode=check_mode
        )

    def record(
        self, declared: Sequence[module.Declared], *, check_mode: bool = False
    ) -> dict[str, object]:
        return module.record_step(self.settings, OWNER, declared, self.roots, check_mode=check_mode)

    def converge(self, *declared: module.Declared) -> dict[str, object]:
        """Run a release the way a role does: plan, apply, deliver, record."""
        answer = self.apply(declared)
        self.place(declared)
        self.record(declared)
        return answer

    def crash_in_record(self, declared: Sequence[module.Declared]) -> None:
        """Run a release whose record step dies, as a crash after the removals would."""
        self.apply(declared)
        self.place(declared)
        with breaks_at("owned_paths.write_manifest", OSError(errno.EIO, "gone")):
            with self.assertRaises(OSError):
                self.record(declared)

    def manifest_bytes(self) -> bytes:
        return module.manifest_path(self.settings, OWNER).read_bytes()

    def entries(self) -> dict[str, module.Entry]:
        """The manifest's entries by path."""
        manifest = module.read_manifest(self.settings, OWNER)
        assert manifest is not None  # noqa: S101 - narrows the type for the checker
        return {entry.path: entry for entry in manifest.entries}

    def add_entry(self, entry: module.Entry) -> None:
        """List one more path in the manifest, as an older release's run would have left it."""
        listed = {**self.entries(), entry.path: entry}
        module.write_manifest(self.settings, OWNER, list(listed.values()))

    def tree(self) -> list[tuple[str, str]]:
        """Every path under the two roots with its content, to compare before and after."""
        found: list[tuple[str, str]] = []
        for top in (self.files, self.units):
            for path in sorted(top.rglob("*")):
                text = "" if path.is_dir() or path.is_symlink() else path.read_text("utf-8")
                found.append((str(path), text))
        return found


def list_of(answer: dict[str, object], key: str) -> list[object]:
    value = answer[key]
    assert isinstance(value, list)  # noqa: S101 - narrows the type for the checker
    return value


def run_main(settings: module.Settings, args: dict[str, object]) -> dict[str, object]:
    """Run main as Ansible would, with the manifest directory moved; return the JSON printed."""
    buffer = io.StringIO()
    with (
        mock.patch.object(module, "DEFAULT", settings),
        patch_module_args(args),
        contextlib.redirect_stdout(buffer),
        contextlib.suppress(SystemExit),
    ):
        module.main()
    document: dict[str, object] = json.loads(buffer.getvalue())
    return document


@contextlib.contextmanager
def breaks_at(target: str, error: OSError) -> Iterator[None]:
    """Make one call fail the way a crash or a full disk would."""
    with mock.patch(target, side_effect=error):
        yield


class Format(Host):
    def test_format_one_bytes_are_frozen(self) -> None:
        entries = (
            module.Entry("/opt/a/b/s", "file", protect="secret"),
            module.Entry("/opt/a/b/l", "link", target="f"),
            module.Entry("/opt/a/b/f", "file", sha256=SHA),
            module.Entry("/opt/a/b/d", "directory"),
        )
        self.assertEqual(module.encode(OWNER, entries), GOLDEN)
        read = module.decode(OWNER, GOLDEN, Path("golden"))
        self.assertEqual(len(read.entries), 4)
        self.assertEqual(read.entries[1], module.Entry("/opt/a/b/f", "file", sha256=SHA))
        self.assertEqual(module.encode(OWNER, read.entries), GOLDEN)

    def test_a_round_trip_is_byte_identical_and_holds_no_timestamp(self) -> None:
        self.converge(self.file("a"), self.unit("demo_a.service"))
        first = self.manifest_bytes()
        self.converge(self.file("a"), self.unit("demo_a.service"))
        self.assertEqual(first, self.manifest_bytes())

    def test_the_manifest_is_private_and_owned_by_the_trusted_user(self) -> None:
        self.converge(self.file("a"))
        info = module.manifest_path(self.settings, OWNER).stat()
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.settings.manifest_dir.stat().st_mode), 0o700)
        self.assertEqual(info.st_uid, self.settings.uid)

    def test_the_manifest_holds_no_secret_content_and_no_hash_of_a_secret(self) -> None:
        (self.files / "key").write_text("TOP-SECRET-WORD\n", encoding="utf-8")
        digest = hashlib.sha256(b"TOP-SECRET-WORD\n").hexdigest()
        self.converge(self.secret("key"), self.file("a"))
        recorded = self.manifest_bytes().decode()
        self.assertNotIn("TOP-SECRET-WORD", recorded)
        self.assertNotIn(digest, recorded)
        self.assertIn('"protect": "secret"', recorded)


class Refusals(Host):
    """Each damaged manifest stops the run and leaves every file as it was."""

    def start(self) -> bytes:
        self.converge(self.file("a"), self.file("b"))
        return self.manifest_bytes()

    def assert_refuses(self, error: type[Exception], before: bytes) -> None:
        with self.assertRaises(error):
            self.apply([self.file("a")])
        self.assertTrue((self.files / "b").exists())
        self.assertEqual(module.manifest_path(self.settings, OWNER).read_bytes(), before)

    def test_a_malformed_manifest_is_refused_not_read_as_empty(self) -> None:
        self.start()
        bad = b"{not json"
        module.manifest_path(self.settings, OWNER).write_bytes(bad)
        self.assert_refuses(module.ManifestMalformedError, bad)

    def test_a_manifest_naming_another_owner_is_refused(self) -> None:
        self.start()
        bad = module.encode(OTHER, ())
        module.manifest_path(self.settings, OWNER).write_bytes(bad)
        self.assert_refuses(module.ManifestMalformedError, bad)

    def test_a_manifest_with_an_unknown_key_is_refused(self) -> None:
        self.start()
        document = json.loads(self.manifest_bytes())
        document["entries"][0]["note"] = "x"
        bad = json.dumps(document).encode()
        module.manifest_path(self.settings, OWNER).write_bytes(bad)
        self.assert_refuses(module.ManifestMalformedError, bad)

    def test_a_manifest_of_another_format_is_refused(self) -> None:
        self.start()
        bad = self.manifest_bytes().replace(b'"format": 1', b'"format": 2')
        module.manifest_path(self.settings, OWNER).write_bytes(bad)
        self.assert_refuses(module.ManifestFormatError, bad)

    def test_a_manifest_whose_format_only_equals_one_is_refused(self) -> None:
        self.start()
        for spelling in (b"true", b"1.0", b'"1"'):
            bad = self.manifest_bytes().replace(b'"format": 1', b'"format": ' + spelling)
            module.manifest_path(self.settings, OWNER).write_bytes(bad)
            with self.assertRaises(module.ManifestFormatError, msg=spelling.decode()):
                self.apply([self.file("a")])
            self.assertTrue((self.files / "b").exists())

    def test_a_protected_entry_that_carries_a_hash_is_refused(self) -> None:
        self.start()
        bad = module.encode(OWNER, ()).replace(
            b'"entries": []',
            f'"entries": [{{"kind": "file", "path": "/a/b/c", "protect": "secret",'
            f' "sha256": "{SHA}"}}]'.encode(),
        )
        module.manifest_path(self.settings, OWNER).write_bytes(bad)
        self.assert_refuses(module.ManifestMalformedError, bad)

    def test_a_relative_path_in_the_manifest_is_refused(self) -> None:
        self.start()
        bad = self.manifest_bytes().replace(str(self.files).encode(), b"../x")
        module.manifest_path(self.settings, OWNER).write_bytes(bad)
        self.assert_refuses(module.ManifestMalformedError, bad)

    def test_a_symlinked_manifest_is_refused(self) -> None:
        before = self.start()
        path = module.manifest_path(self.settings, OWNER)
        real = self.settings.manifest_dir / "real.txt"
        path.rename(real)
        path.symlink_to(real)
        with self.assertRaises(module.ManifestSymlinkError):
            self.apply([self.file("a")])
        self.assertEqual(real.read_bytes(), before)
        self.assertTrue((self.files / "b").exists())

    def test_a_manifest_owned_by_someone_else_is_refused(self) -> None:
        before = self.start()
        stranger = module.Settings(self.settings.manifest_dir, os.getuid() + 1, 0)
        with self.assertRaises(module.ManifestDirectoryError):
            module.read_manifest(stranger, OWNER)
        with (
            mock.patch.object(module, "check_directory", return_value=True),
            self.assertRaises(module.ManifestOwnerError),
        ):
            module.read_manifest(stranger, OWNER)
        self.assertEqual(self.manifest_bytes(), before)

    def test_a_manifest_that_others_can_write_is_refused(self) -> None:
        before = self.start()
        module.manifest_path(self.settings, OWNER).chmod(0o666)
        with self.assertRaises(module.ManifestOwnerError):
            self.apply([self.file("a")])
        self.assertEqual(self.manifest_bytes(), before)

    def test_a_manifest_that_is_a_directory_is_refused(self) -> None:
        self.start()
        path = module.manifest_path(self.settings, OWNER)
        path.unlink()
        path.mkdir()
        with self.assertRaises(module.ManifestNotRegularError):
            self.apply([self.file("a")])
        self.assertTrue((self.files / "b").exists())

    def test_a_double_slash_or_dot_part_in_the_manifest_is_refused(self) -> None:
        self.start()
        for spelling in (b"//", b"/./", b"/../"):
            bad = self.manifest_bytes().replace(b"/app/", b"/app" + spelling)
            module.manifest_path(self.settings, OWNER).write_bytes(bad)
            self.assert_refuses(module.ManifestMalformedError, bad)

    def test_a_manifest_directory_that_is_a_link_is_refused(self) -> None:
        self.start()
        moved = self.tmp / "moved"
        self.settings.manifest_dir.rename(moved)
        self.settings.manifest_dir.symlink_to(moved)
        with self.assertRaises(module.ManifestDirectoryError):
            self.apply([self.file("a")])

    def test_a_manifest_directory_others_can_enter_is_refused(self) -> None:
        self.start()
        self.settings.manifest_dir.chmod(0o755)
        with self.assertRaises(module.ManifestDirectoryError):
            self.apply([self.file("a")])


class FirstRun(Host):
    def test_the_first_run_adopts_and_removes_nothing(self) -> None:
        (self.files / "stray").write_text("not listed\n", encoding="utf-8")
        answer = self.apply([self.file("a")])
        self.assertTrue(answer["first_run"])
        self.assertEqual(answer["to_remove"], [])
        self.assertTrue((self.files / "stray").exists())
        self.assertTrue(module.manifest_path(self.settings, OWNER).exists())

    def test_a_deleted_manifest_is_not_a_first_run(self) -> None:
        self.converge(self.file("a"))
        module.manifest_path(self.settings, OWNER).unlink()
        for step in (self.plan, self.apply, self.record):
            with self.assertRaises(module.ManifestDeletedError):
                step([self.file("a")])
        self.assertFalse(module.manifest_path(self.settings, OWNER).exists())

    def test_removing_the_manifest_and_its_marker_is_a_first_run_again(self) -> None:
        self.converge(self.file("a"))
        module.manifest_path(self.settings, OWNER).unlink()
        module.marker_path(self.settings, OWNER).unlink()
        self.assertTrue(self.plan([self.file("a")])["first_run"])

    def test_a_host_with_no_manifest_directory_is_a_first_run(self) -> None:
        self.assertFalse(self.settings.manifest_dir.exists())
        self.assertTrue(self.plan([self.file("a")])["first_run"])
        self.assertFalse(self.settings.manifest_dir.exists())

    def test_a_crash_between_the_manifest_and_the_marker_reads_as_a_normal_run(self) -> None:
        self.converge(self.file("a"))
        module.marker_path(self.settings, OWNER).unlink()
        self.assertFalse(self.plan([self.file("a")])["first_run"])
        self.converge(self.file("a"))
        self.assertTrue(module.marker_path(self.settings, OWNER).exists())


class Sweeping(Host):
    def release_b(self) -> list[module.Declared]:
        return [
            self.file("base"),
            self.file("extra"),
            self.file("extra.d", "directory"),
            self.file("extra.d/inner"),
            self.unit("demo_extra.service"),
            self.unit("demo_extra.timer"),
        ]

    def test_an_older_release_removes_what_the_newer_one_added(self) -> None:
        self.converge(self.file("base"))
        fresh_a = self.tree()
        self.converge(*self.release_b())
        self.assertNotEqual(self.tree(), fresh_a)
        answer = self.converge(self.file("base"))
        self.assertEqual(self.tree(), fresh_a)
        self.assertEqual(len(list_of(answer, "to_remove")), 5)
        self.assertEqual(self.manifest_bytes(), self.fresh_manifest())

    def fresh_manifest(self) -> bytes:
        return module.encode(
            OWNER,
            (
                module.Entry(
                    str(self.files / "base"), "file", sha256=hashlib.sha256(b"base\n").hexdigest()
                ),
            ),
        )

    def test_a_second_run_changes_nothing(self) -> None:
        self.converge(*self.release_b())
        answer = self.apply(self.release_b())
        self.assertFalse(answer["changed"])
        self.place(self.release_b())
        self.assertFalse(self.record(self.release_b())["changed"])

    def test_children_go_before_the_directory_that_holds_them(self) -> None:
        self.converge(*self.release_b())
        answer = self.plan([self.file("base")])
        removed = list_of(answer, "to_remove")
        self.assertLess(
            removed.index(str(self.files / "extra.d/inner")),
            removed.index(str(self.files / "extra.d")),
        )

    def test_a_file_that_still_matches_is_deleted_not_quarantined(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_quarantine"], [])
        self.assertFalse((self.files / "extra").exists())
        self.assertFalse((self.settings.manifest_dir / "quarantine").exists())

    def test_a_changed_file_is_quarantined_never_deleted(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        (self.files / "extra").write_text("edited by hand\n", encoding="utf-8")
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_remove"], [])
        self.assertEqual(answer["to_quarantine"], [str(self.files / "extra")])
        self.assertFalse((self.files / "extra").exists())
        kept = Path(str(answer["quarantine_dir"])) / str(self.files / "extra").lstrip("/").replace(
            "/", "__"
        )
        self.assertEqual(kept.read_text(encoding="utf-8"), "edited by hand\n")
        self.assertEqual(stat.S_IMODE(kept.parent.stat().st_mode), 0o700)

    def test_a_file_with_no_recorded_hash_is_quarantined_not_deleted(self) -> None:
        self.converge(self.file("base"))
        (self.files / "extra").write_text("extra\n", encoding="utf-8")
        self.add_entry(module.Entry(str(self.files / "extra"), "file"))
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_quarantine"], [str(self.files / "extra")])
        self.assertFalse((self.files / "extra").exists())

    def test_a_changed_link_is_quarantined_and_a_matching_one_removed(self) -> None:
        self.converge(self.file("base"), self.file("l1", "link"), self.file("l2", "link"))
        (self.files / "l2").unlink()
        (self.files / "l2").symlink_to("elsewhere")
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_remove"], [str(self.files / "l1")])
        self.assertEqual(answer["to_quarantine"], [str(self.files / "l2")])
        self.assertFalse((self.files / "l1").is_symlink())

    def test_a_path_that_is_already_gone_is_not_an_error(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        (self.files / "extra").unlink()
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["gone"], [str(self.files / "extra")])

    def test_a_directory_with_content_is_refused_and_never_emptied(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        (self.files / "d" / "foreign").write_text("someone else's\n", encoding="utf-8")
        answer = self.converge(self.file("base"))
        self.assertEqual(
            answer["refused"], [{"path": str(self.files / "d"), "reason": "not_empty"}]
        )
        self.assertTrue((self.files / "d" / "foreign").exists())

    def test_a_directory_that_is_a_mount_point_is_refused(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        with mock.patch.object(module, "same_device", return_value=False):
            answer = self.converge(self.file("base"))
        self.assertEqual(
            answer["refused"], [{"path": str(self.files / "d"), "reason": "mount_point"}]
        )
        self.assertTrue((self.files / "d").is_dir())

    def test_a_root_is_never_removed(self) -> None:
        module.write_manifest(self.settings, OWNER, [module.Entry(str(self.files), "directory")])
        answer = self.plan([self.file("base")])
        self.assertEqual(answer["refused"], [{"path": str(self.files), "reason": "is_a_root"}])
        self.assertTrue(self.files.is_dir())

    def test_a_path_that_changes_type_is_refused(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        (self.files / "extra").unlink()
        (self.files / "extra").mkdir()
        answer = self.converge(self.file("base"))
        self.assertEqual(
            answer["refused"], [{"path": str(self.files / "extra"), "reason": "not_a_regular_file"}]
        )
        self.assertTrue((self.files / "extra").is_dir())

    def test_a_file_across_filesystems_is_copied_out_then_unlinked(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        (self.files / "extra").write_text("edited\n", encoding="utf-8")
        real = os.rename
        with mock.patch.object(
            os,
            "rename",
            side_effect=lambda *a, **k: (
                (_ for _ in ()).throw(OSError(errno.EXDEV, "x"))
                if k.get("dst_dir_fd") is not None
                else real(*a, **k)
            ),
        ):
            answer = self.converge(self.file("base"))
        kept = next(Path(str(answer["quarantine_dir"])).iterdir())
        self.assertEqual(kept.read_text(encoding="utf-8"), "edited\n")
        self.assertFalse((self.files / "extra").exists())


class Exempt(Host):
    def test_secret_and_state_paths_are_never_touched(self) -> None:
        for mark in ("secret", "state"):
            (self.files / f"{mark}.db").write_text("kept\n", encoding="utf-8")
        both = [self.secret("secret.db"), self.secret("state.db", "state"), self.file("base")]
        self.converge(*both)
        with mock.patch.object(os, "open", wraps=os.open) as opened:
            answer = self.converge(self.file("base"))
        self.assertEqual(
            answer["exempt"], [str(self.files / "secret.db"), str(self.files / "state.db")]
        )
        self.assertEqual(answer["to_remove"], [])
        self.assertEqual((self.files / "secret.db").read_text(encoding="utf-8"), "kept\n")
        self.assertTrue((self.files / "state.db").exists())
        touched = [str(call.args[0]) for call in opened.call_args_list]
        self.assertFalse([name for name in touched if name.endswith(".db")])

    def test_a_protected_path_is_not_read_when_it_is_recorded(self) -> None:
        with mock.patch.object(os, "open", wraps=os.open) as opened:
            self.converge(self.secret("absent-secret"), self.file("base"))
        self.assertFalse([c for c in opened.call_args_list if "absent-secret" in str(c)])

    def test_a_protected_path_may_lie_outside_every_root(self) -> None:
        outside = module.Declared(str(self.tmp / "etc" / "x.env"), "file", "secret")
        module.check_declared([outside], self.roots)
        with self.assertRaises(module.DeclaredRefusedError):
            module.check_declared([module.Declared(outside.path, "file")], self.roots)


class Bounds(Host):
    """The module acts only below the directories the role declared, and on no link."""

    def test_a_listed_path_outside_every_root_is_refused(self) -> None:
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "precious").write_text("keep\n", encoding="utf-8")
        entry = module.Entry(str(elsewhere / "precious"), "file", sha256=SHA)
        module.write_manifest(self.settings, OWNER, [entry])
        answer = self.apply([self.file("base")])
        self.assertEqual(answer["refused"], [{"path": entry.path, "reason": "outside_roots"}])
        self.assertEqual((elsewhere / "precious").read_text(encoding="utf-8"), "keep\n")

    def test_a_name_without_the_prefix_under_a_shared_root_is_refused(self) -> None:
        (self.units / "other.service").write_text("not ours\n", encoding="utf-8")
        entry = module.Entry(str(self.units / "other.service"), "unit", sha256=SHA)
        module.write_manifest(self.settings, OWNER, [entry])
        answer = self.apply([self.file("base")])
        self.assertEqual(answer["refused"], [{"path": entry.path, "reason": "name_not_allowed"}])
        self.assertTrue((self.units / "other.service").exists())

    def test_a_path_another_owner_lists_is_refused(self) -> None:
        self.converge(self.file("base"), self.file("shared"))
        module.write_manifest(
            self.settings, OTHER, [module.Entry(str(self.files / "shared"), "file", sha256=SHA)]
        )
        answer = self.converge(self.file("base"))
        self.assertEqual(
            answer["refused"],
            [{"path": str(self.files / "shared"), "reason": "claimed_by_another_owner"}],
        )
        self.assertTrue((self.files / "shared").exists())

    def test_another_owners_broken_manifest_stops_a_removal(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        module.manifest_path(self.settings, OTHER).write_bytes(b"{")
        module.manifest_path(self.settings, OTHER).chmod(0o600)
        with self.assertRaises(module.ManifestMalformedError):
            self.apply([self.file("base")])
        self.assertTrue((self.files / "extra").exists())

    def test_a_link_in_the_path_is_never_followed(self) -> None:
        real = self.files / "real"
        real.mkdir()
        (real / "f").write_text("f\n", encoding="utf-8")
        (self.files / "link").symlink_to(real)
        digest = hashlib.sha256(b"f\n").hexdigest()
        module.write_manifest(
            self.settings,
            OWNER,
            [module.Entry(str(self.files / "link" / "f"), "file", sha256=digest)],
        )
        answer = self.apply([self.file("base")])
        self.assertEqual(
            answer["refused"], [{"path": str(self.files / "link" / "f"), "reason": "link_in_path"}]
        )
        self.assertTrue((real / "f").exists())

    def test_a_link_where_a_file_was_is_refused_and_its_target_kept(self) -> None:
        (self.files / "target").write_text("t\n", encoding="utf-8")
        (self.files / "extra").symlink_to(self.files / "target")
        entry = module.Entry(str(self.files / "extra"), "file", sha256=SHA)
        module.write_manifest(self.settings, OWNER, [entry])
        answer = self.apply([self.file("base")])
        self.assertEqual(answer["refused"], [{"path": entry.path, "reason": "not_a_regular_file"}])
        self.assertTrue((self.files / "extra").is_symlink())
        self.assertTrue((self.files / "target").exists())

    def test_a_shallow_root_is_refused(self) -> None:
        for path in ("/", "/etc", "/var/lib", "/opt", "/usr/local", "/etc/ssh", "/var/lib/docker"):
            with self.assertRaises(module.RootRefusedError, msg=path):
                module.check_roots([module.Root(path)], self.settings)
        with self.assertRaises(module.RootRefusedError):
            module.check_roots([module.Root("/etc/foo")], self.settings)

    def test_a_root_inside_a_system_tree_is_refused(self) -> None:
        for path in ("/proc/self/x", "/var/lib/docker/volumes", "/run/user/1000"):
            with self.assertRaises(module.RootRefusedError, msg=path):
                module.check_roots([module.Root(path)], self.settings)

    def test_a_shared_root_without_name_prefixes_is_refused(self) -> None:
        with self.assertRaises(module.RootRefusedError):
            module.check_roots([module.Root("/etc/systemd/system")], self.settings)
        module.check_roots([module.Root("/etc/systemd/system", ("demo",))], self.settings)

    def test_a_root_that_is_not_clean_is_refused(self) -> None:
        for path in (f"{self.files}/", f"{self.files}//x", "app/files", f"{self.files}/../files"):
            with self.assertRaises(module.RootRefusedError, msg=path):
                module.check_roots([module.Root(path)], self.settings)

    def test_a_root_that_is_a_link_or_a_mount_point_is_refused(self) -> None:
        link = self.tmp / "link" / "x"
        link.parent.mkdir()
        link.symlink_to(self.files)
        with self.assertRaises(module.RootRefusedError):
            module.check_roots([module.Root(str(link))], self.settings)
        with (
            mock.patch.object(os.path, "ismount", return_value=True),
            self.assertRaises(module.RootRefusedError),
        ):
            module.check_roots(list(self.roots), self.settings)

    def test_roots_that_overlap_each_other_or_the_manifests_are_refused(self) -> None:
        inner = module.Root(str(self.files / "inner"))
        with self.assertRaises(module.RootRefusedError):
            module.check_roots([self.roots[0], inner], self.settings)
        for path in (str(self.settings.manifest_dir), str(self.settings.manifest_dir / "q" / "x")):
            with self.assertRaises(module.RootRefusedError, msg=path):
                module.check_roots([module.Root(path)], self.settings)
        with self.assertRaises(module.RootRefusedError):
            module.check_roots([module.Root(str(self.tmp))], self.settings)

    def test_a_declared_path_must_be_clean_unique_and_inside_a_root(self) -> None:
        for bad in ("rel/x", f"{self.files}/../x", f"{self.files}//x", f"{self.files}/x/"):
            with self.assertRaises(module.DeclaredRefusedError, msg=bad):
                module.check_declared([module.Declared(bad, "file")], self.roots)
        with self.assertRaises(module.DeclaredRefusedError):
            module.check_declared([self.file("a"), self.file("a")], self.roots)
        with self.assertRaises(module.DeclaredRefusedError):
            module.check_declared(
                [module.Declared(str(self.units / "demo_x.txt"), "unit")], self.roots
            )
        with self.assertRaises(module.DeclaredRefusedError):
            module.check_declared(
                [module.Declared(str(self.units / "other.service"), "unit")], self.roots
            )


class Units(Host):
    def test_units_are_named_for_stopping_and_templates_are_left_out(self) -> None:
        self.converge(
            self.file("base"),
            self.unit("demo_a.service"),
            self.unit("demo_b.timer"),
            self.unit("demo@.service"),
        )
        answer = self.plan([self.file("base")])
        self.assertEqual(answer["units_to_stop"], ["demo_a.service", "demo_b.timer"])
        self.assertTrue(answer["reload_needed"])
        self.assertEqual(len(list_of(answer, "to_remove")), 3)

    def test_a_unit_that_was_not_stopped_is_not_removed(self) -> None:
        self.converge(self.file("base"), self.unit("demo_a.service"), self.unit("demo_b.timer"))
        answer = module.apply_step(
            self.settings,
            OWNER,
            [self.file("base")],
            self.roots,
            frozenset({"demo_a.service"}),
            check_mode=False,
        )
        self.assertEqual(answer["to_remove"], [str(self.units / "demo_a.service")])
        self.assertEqual(
            answer["refused"],
            [{"path": str(self.units / "demo_b.timer"), "reason": "unit_not_stopped"}],
        )
        self.assertTrue((self.units / "demo_b.timer").exists())

    def test_plan_names_units_before_apply_removes_them(self) -> None:
        self.converge(self.file("base"), self.unit("demo_a.service"))
        plan = self.plan([self.file("base")])
        self.assertEqual(plan["units_to_stop"], ["demo_a.service"])
        self.assertTrue((self.units / "demo_a.service").exists())

    def test_a_listed_unit_still_asks_for_a_reload_when_the_same_run_adds_a_path(self) -> None:
        self.converge(self.file("base"), self.unit("demo_a.service"))
        newer = [self.file("base"), self.file("new")]
        self.crash_in_record(newer)
        self.assertFalse((self.units / "demo_a.service").exists())
        self.assertTrue(self.plan(newer)["reload_needed"])

    def test_systemd_must_reload_after_a_crash_that_followed_the_removal(self) -> None:
        self.converge(self.file("base"), self.unit("demo_a.service"))
        self.crash_in_record([self.file("base")])
        self.assertFalse((self.units / "demo_a.service").exists())
        again = self.plan([self.file("base")])
        self.assertTrue(again["reload_needed"])
        self.assertEqual(again["to_remove"], [])
        self.converge(self.file("base"))
        self.assertFalse(self.plan([self.file("base")])["reload_needed"])


class CheckMode(Host):
    def test_apply_in_check_mode_reports_exactly_what_it_would_remove_and_removes_nothing(
        self,
    ) -> None:
        self.converge(
            self.file("base"), self.file("extra"), self.file("edited"), self.unit("demo_a.service")
        )
        (self.files / "edited").write_text("by hand\n", encoding="utf-8")
        before, manifest = self.tree(), self.manifest_bytes()
        checked = self.apply([self.file("base")], check_mode=True)
        self.assertTrue(checked["changed"])
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.manifest_bytes(), manifest)
        self.assertFalse((self.settings.manifest_dir / "quarantine").exists())
        real = self.apply([self.file("base")])
        for key in ("to_remove", "to_quarantine", "units_to_stop"):
            self.assertEqual(checked[key], real[key], key)

    def test_apply_in_check_mode_writes_no_manifest_on_a_first_run(self) -> None:
        answer = self.apply([self.file("base")], check_mode=True)
        self.assertTrue(answer["changed"])
        self.assertFalse(self.settings.manifest_dir.exists())

    def test_record_in_check_mode_writes_nothing(self) -> None:
        self.converge(self.file("base"))
        before = self.manifest_bytes()
        self.place([self.file("base"), self.file("new")])
        answer = self.record([self.file("base"), self.file("new")], check_mode=True)
        self.assertFalse(answer["changed"])
        self.assertEqual(self.manifest_bytes(), before)

    def test_plan_changes_nothing(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        before, manifest = self.tree(), self.manifest_bytes()
        self.plan([self.file("base")])
        self.assertEqual((self.tree(), self.manifest_bytes()), (before, manifest))

    def test_record_refuses_a_declared_path_the_release_did_not_deliver(self) -> None:
        self.converge(self.file("base"))
        before = self.manifest_bytes()
        with self.assertRaises(module.DeclaredMissingError):
            self.record([self.file("base"), self.file("never-placed")])
        self.assertEqual(self.manifest_bytes(), before)


class Crashes(Host):
    """Whichever step a run stops after, the next run recovers."""

    def test_a_crash_after_the_removals_and_before_the_manifest_is_retried(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        self.crash_in_record([self.file("base")])
        self.assertFalse((self.files / "extra").exists())
        self.assertIn(b"extra", self.manifest_bytes())
        self.converge(self.file("base"))
        self.assertNotIn(b"extra", self.manifest_bytes())

    def test_a_failed_removal_leaves_the_old_manifest_whole(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        before = self.manifest_bytes()
        newer = [self.file("base"), self.file("new")]
        with breaks_at("owned_paths.os.unlink", OSError(errno.EBUSY, "busy")):
            with self.assertRaises(OSError):
                self.apply(newer)
        self.assertEqual(self.manifest_bytes(), before)
        self.assertTrue((self.files / "extra").exists())
        self.converge(*newer)
        self.assertFalse((self.files / "extra").exists())

    def test_a_crash_before_the_rename_leaves_the_old_manifest_and_the_next_write_cleans_up(
        self,
    ) -> None:
        self.converge(self.file("base"))
        before = self.manifest_bytes()
        with breaks_at("owned_paths.os.replace", OSError(errno.EIO, "gone")):
            with self.assertRaises(OSError):
                self.apply([self.file("base"), self.file("new")])
        self.assertEqual(self.manifest_bytes(), before)
        self.assertEqual(list(self.settings.manifest_dir.glob(f".{OWNER}.json.*")), [])
        stray = self.settings.manifest_dir / f".{OWNER}.json.left"
        stray.write_bytes(b"half")
        self.converge(self.file("base"), self.file("new"))
        self.assertFalse(stray.exists())

    def test_a_crash_while_the_release_delivers_leaves_the_older_release_able_to_return(
        self,
    ) -> None:
        self.converge(self.file("base"))
        newer = [self.file("base"), self.file("extra"), self.unit("demo_x.service")]
        self.apply(newer)
        self.place([self.file("extra")])
        listed = self.entries()
        self.assertEqual(listed[str(self.files / "extra")].status, "pending")
        self.assertEqual(listed[str(self.units / "demo_x.service")].status, "pending")
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_remove"], [])
        self.assertEqual(answer["to_quarantine"], [])
        self.assertEqual(
            answer["undelivered"],
            [str(self.files / "extra"), str(self.units / "demo_x.service")],
        )
        self.assertTrue((self.files / "extra").exists())
        self.assertEqual(list(self.entries()), [str(self.files / "base")])


class Retention(Host):
    """A path the sweep refused, that still exists, stays in the manifest until it is cleared."""

    def kept(self, answer: dict[str, object], path: Path, reason: str) -> None:
        self.assertIn({"path": str(path), "reason": reason}, list_of(answer, "retained"))
        entry = self.entries()[str(path)]
        self.assertEqual((entry.status, entry.reason), ("retained", reason))
        self.assertTrue(path.exists() or path.is_symlink())

    def assert_second_run_is_a_no_op(self, declared: Sequence[module.Declared]) -> None:
        before = self.manifest_bytes()
        answer = self.apply(declared)
        self.assertFalse(answer["changed"])
        self.assertEqual(answer["to_remove"], [])
        self.assertEqual(answer["to_quarantine"], [])
        self.assertFalse(self.record(declared)["changed"])
        self.assertEqual(self.manifest_bytes(), before)

    def assert_cleared(self, path: Path) -> None:
        answer = self.converge(self.file("base"))
        self.assertIn(str(path), list_of(answer, "to_remove"))
        self.assertEqual(answer["retained"], [])
        self.assertNotIn(str(path), self.entries())
        self.assertFalse(path.exists() or path.is_symlink())

    def test_a_directory_that_is_not_empty_is_retained_until_it_empties(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        (self.files / "d" / "foreign").write_text("someone else's\n", encoding="utf-8")
        answer = self.converge(self.file("base"))
        self.kept(answer, self.files / "d", "not_empty")
        self.assert_second_run_is_a_no_op([self.file("base")])
        (self.files / "d" / "foreign").unlink()
        self.assert_cleared(self.files / "d")

    def test_a_path_behind_a_link_is_retained_until_the_link_is_gone(self) -> None:
        self.converge(self.file("base"))
        real = self.files / "real"
        real.mkdir()
        (real / "f").write_text("f\n", encoding="utf-8")
        (self.files / "via").symlink_to(real)
        digest = hashlib.sha256(b"f\n").hexdigest()
        listed = module.Entry(str(self.files / "via" / "f"), "file", sha256=digest)
        self.add_entry(listed)
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["retained"], [{"path": listed.path, "reason": "link_in_path"}])
        self.assertEqual(self.entries()[listed.path].reason, "link_in_path")
        self.assertTrue((real / "f").exists())
        self.assert_second_run_is_a_no_op([self.file("base")])
        (self.files / "via").unlink()
        (self.files / "via").mkdir()
        (real / "f").rename(self.files / "via" / "f")
        self.assert_cleared(self.files / "via" / "f")

    def test_a_path_swapped_while_the_run_acts_is_retained_and_removed_next_run(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        extra = self.files / "extra"
        real_judge = module._judge  # noqa: SLF001 - wrapped to swap the file after it is judged

        def swap_after_judging(
            entry: module.Entry, parent: int, name: str, info: os.stat_result, run: module.Run
        ) -> tuple[module.Action, str]:
            verdict = real_judge(entry, parent, name, info, run)
            replacement = self.files / "swap.new"
            replacement.write_text("extra\n", encoding="utf-8")
            os.replace(replacement, extra)
            return verdict

        with mock.patch.object(module, "_judge", side_effect=swap_after_judging):
            answer = self.converge(self.file("base"))
            self.kept(answer, extra, "changed_during_run")
            self.assert_second_run_is_a_no_op([self.file("base")])
        self.assertEqual(extra.read_text(encoding="utf-8"), "extra\n")
        self.assert_cleared(extra)

    def test_a_path_outside_the_roots_is_retained_until_a_root_covers_it(self) -> None:
        self.converge(self.file("base"))
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "precious").write_text("keep\n", encoding="utf-8")
        digest = hashlib.sha256(b"keep\n").hexdigest()
        self.add_entry(module.Entry(str(elsewhere / "precious"), "file", sha256=digest))
        answer = self.converge(self.file("base"))
        self.kept(answer, elsewhere / "precious", "outside_roots")
        self.assert_second_run_is_a_no_op([self.file("base")])
        self.roots = (*self.roots, module.Root(str(elsewhere)))
        self.assert_cleared(elsewhere / "precious")

    def test_a_refused_path_that_is_not_there_is_not_retained(self) -> None:
        self.converge(self.file("base"))
        gone = self.tmp / "elsewhere" / "deep" / "never"
        self.add_entry(module.Entry(str(gone), "file", sha256=SHA))
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["retained"], [])
        self.assertEqual(answer["refused"], [{"path": str(gone), "reason": "outside_roots"}])
        self.assertEqual(list(self.entries()), [str(self.files / "base")])

    def test_a_name_without_the_prefix_is_retained_until_the_prefix_allows_it(self) -> None:
        self.converge(self.file("base"))
        (self.units / "other.service").write_text("not ours yet\n", encoding="utf-8")
        digest = hashlib.sha256(b"not ours yet\n").hexdigest()
        self.add_entry(module.Entry(str(self.units / "other.service"), "unit", sha256=digest))
        answer = self.converge(self.file("base"))
        self.kept(answer, self.units / "other.service", "name_not_allowed")
        self.assert_second_run_is_a_no_op([self.file("base")])
        self.roots = (self.roots[0], module.Root(str(self.units), ("demo", "other")))
        self.assert_cleared(self.units / "other.service")

    def test_a_mount_point_is_retained_until_it_is_not_one(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        with mock.patch.object(module, "same_device", return_value=False):
            answer = self.converge(self.file("base"))
            self.kept(answer, self.files / "d", "mount_point")
            self.assert_second_run_is_a_no_op([self.file("base")])
        self.assert_cleared(self.files / "d")

    def test_a_unit_that_was_not_stopped_is_retained_until_it_is(self) -> None:
        self.converge(self.file("base"), self.unit("demo_a.service"))
        unit = self.units / "demo_a.service"
        declared = [self.file("base")]
        answer = module.apply_step(
            self.settings, OWNER, declared, self.roots, frozenset(), check_mode=False
        )
        self.record(declared)
        self.kept(answer, unit, "unit_not_stopped")
        self.assertIsNotNone(self.entries()[str(unit)].sha256)
        self.assert_cleared(unit)

    def test_a_path_whose_type_changed_is_retained_until_it_is_what_was_recorded(self) -> None:
        self.converge(
            self.file("base"),
            self.file("f"),
            self.file("l", "link"),
            self.file("d", "directory"),
        )
        (self.files / "f").unlink()
        (self.files / "f").mkdir()
        (self.files / "l").unlink()
        (self.files / "l").write_text("a file now\n", encoding="utf-8")
        (self.files / "d").rmdir()
        (self.files / "d").write_text("a file now\n", encoding="utf-8")
        answer = self.converge(self.file("base"))
        self.kept(answer, self.files / "f", "not_a_regular_file")
        self.kept(answer, self.files / "l", "not_a_link")
        self.kept(answer, self.files / "d", "not_a_directory")
        self.assert_second_run_is_a_no_op([self.file("base")])
        (self.files / "f").rmdir()
        (self.files / "f").write_text("f\n", encoding="utf-8")
        (self.files / "l").unlink()
        (self.files / "l").symlink_to("target")
        (self.files / "d").unlink()
        (self.files / "d").mkdir()
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["retained"], [])
        self.assertEqual(list(self.entries()), [str(self.files / "base")])
        self.assertEqual(list(self.files.iterdir()), [self.files / "base"])

    def test_a_retained_path_that_is_gone_leaves_the_manifest(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        (self.files / "d" / "foreign").write_text("x\n", encoding="utf-8")
        self.kept(self.converge(self.file("base")), self.files / "d", "not_empty")
        (self.files / "d" / "foreign").unlink()
        (self.files / "d").rmdir()
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["gone"], [str(self.files / "d")])
        self.assertEqual(answer["retained"], [])
        self.assertEqual(list(self.entries()), [str(self.files / "base")])

    def test_a_retained_path_a_release_declares_again_is_an_ordinary_entry(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        (self.files / "d" / "foreign").write_text("x\n", encoding="utf-8")
        self.kept(self.converge(self.file("base")), self.files / "d", "not_empty")
        self.converge(self.file("base"), self.file("d", "directory"))
        entry = self.entries()[str(self.files / "d")]
        self.assertEqual((entry.status, entry.reason), (None, None))
        self.assertTrue((self.files / "d" / "foreign").exists())

    def test_a_root_and_a_path_another_owner_lists_are_not_retained(self) -> None:
        self.converge(self.file("base"), self.file("shared"))
        module.write_manifest(
            self.settings, OTHER, [module.Entry(str(self.files / "shared"), "file", sha256=SHA)]
        )
        self.add_entry(module.Entry(str(self.files), "directory"))
        answer = self.converge(self.file("base"))
        self.assertEqual(
            answer["refused"],
            [
                {"path": str(self.files / "shared"), "reason": "claimed_by_another_owner"},
                {"path": str(self.files), "reason": "is_a_root"},
            ],
        )
        self.assertEqual(answer["retained"], [])
        self.assertEqual(list(self.entries()), [str(self.files / "base")])

    def test_plan_and_record_name_what_is_retained(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        (self.files / "d" / "foreign").write_text("x\n", encoding="utf-8")
        self.converge(self.file("base"))
        wanted = [{"path": str(self.files / "d"), "reason": "not_empty"}]
        self.assertEqual(self.plan([self.file("base")])["retained"], wanted)
        self.assertEqual(self.record([self.file("base")])["retained"], wanted)
        self.assertEqual(self.record([self.file("base")], check_mode=True)["retained"], wanted)


class Pending(Host):
    """A declared path nobody recorded as delivered is never swept."""

    def test_a_declared_path_not_yet_delivered_is_pending_in_the_first_manifest(self) -> None:
        self.converge(self.file("base"))
        self.apply([self.file("base"), self.file("new")])
        listed = self.entries()
        self.assertEqual(listed[str(self.files / "new")].status, "pending")
        self.assertIsNone(listed[str(self.files / "new")].sha256)
        self.assertIsNone(listed[str(self.files / "base")].status)

    def test_a_pending_path_is_never_swept_and_is_named(self) -> None:
        self.converge(self.file("base"))
        self.apply([self.file("base"), self.file("new")])
        (self.files / "new").write_text("someone else's\n", encoding="utf-8")
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_remove"], [])
        self.assertEqual(answer["to_quarantine"], [])
        self.assertEqual(answer["undelivered"], [str(self.files / "new")])
        self.assertEqual((self.files / "new").read_text(encoding="utf-8"), "someone else's\n")
        self.assertFalse((self.settings.manifest_dir / "quarantine").exists())
        self.assertEqual(list(self.entries()), [str(self.files / "base")])

    def test_a_pending_path_is_recorded_as_delivered_once_the_release_places_it(self) -> None:
        self.converge(self.file("base"))
        newer = [self.file("base"), self.file("new")]
        self.apply(newer)
        self.apply(newer)
        self.assertEqual(self.entries()[str(self.files / "new")].status, "pending")
        self.place(newer)
        self.record(newer)
        entry = self.entries()[str(self.files / "new")]
        self.assertIsNone(entry.status)
        self.assertEqual(entry.sha256, hashlib.sha256(b"new\n").hexdigest())
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_remove"], [str(self.files / "new")])
        self.assertEqual(answer["undelivered"], [])

    def test_the_marks_round_trip_through_the_manifest(self) -> None:
        entries = (
            module.Entry("/opt/a/b/p", "file", status="pending"),
            module.Entry("/opt/a/b/r", "file", sha256=SHA, status="retained", reason="not_empty"),
            module.Entry("/opt/a/b/s", "link", target="f", status="retained", reason="mount_point"),
        )
        raw = module.encode(OWNER, entries)
        self.assertEqual(module.decode(OWNER, raw, Path("x")).entries, entries)
        self.assertEqual(module.encode(OWNER, module.decode(OWNER, raw, Path("x")).entries), raw)

    def test_marks_that_do_not_fit_each_other_are_refused(self) -> None:
        base = {"kind": "file", "path": "/opt/a/b/f"}
        for marks in (
            {"status": "retained"},
            {"status": "retained", "reason": "nonsense"},
            {"reason": "not_empty"},
            {"status": "pending", "reason": "not_empty"},
            {"status": "pending", "sha256": SHA},
            {"status": "pending", "protect": "secret"},
            {"status": "odd"},
        ):
            document = {"format": 1, "owner": OWNER, "entries": [{**base, **marks}]}
            with self.assertRaises(module.ManifestMalformedError, msg=str(marks)):
                module.decode(OWNER, json.dumps(document).encode(), Path("x"))


class Quarantine(Host):
    def test_a_regular_file_at_a_recorded_link_path_is_refused_and_kept(self) -> None:
        self.converge(self.file("base"), self.file("l", "link"))
        (self.files / "l").unlink()
        (self.files / "l").write_text("precious\n", encoding="utf-8")
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_quarantine"], [])
        self.assertEqual(
            answer["refused"], [{"path": str(self.files / "l"), "reason": "not_a_link"}]
        )
        self.assertEqual((self.files / "l").read_text(encoding="utf-8"), "precious\n")
        self.assertFalse((self.settings.manifest_dir / "quarantine").exists())

    def test_a_file_at_a_recorded_directory_path_is_refused_and_kept(self) -> None:
        self.converge(self.file("base"), self.file("d", "directory"))
        (self.files / "d").rmdir()
        (self.files / "d").write_text("precious\n", encoding="utf-8")
        answer = self.converge(self.file("base"))
        self.assertEqual(
            answer["refused"], [{"path": str(self.files / "d"), "reason": "not_a_directory"}]
        )
        self.assertEqual((self.files / "d").read_text(encoding="utf-8"), "precious\n")

    def test_a_directory_at_a_recorded_file_path_is_refused_and_kept(self) -> None:
        self.converge(self.file("base"), self.file("extra"))
        (self.files / "extra").unlink()
        (self.files / "extra").mkdir()
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_quarantine"], [])
        self.assertEqual(
            answer["refused"], [{"path": str(self.files / "extra"), "reason": "not_a_regular_file"}]
        )
        self.assertTrue((self.files / "extra").is_dir())

    def swapped(self) -> tuple[int, str, os.stat_result]:
        """Return a directory descriptor, a name and the stat of a file replaced since."""
        victim = self.files / "victim"
        victim.write_text("victim\n", encoding="utf-8")
        parent = os.open(self.files, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        examined = os.stat("victim", dir_fd=parent, follow_symlinks=False)
        stranger = self.files / "stranger"
        stranger.write_text("stranger\n", encoding="utf-8")
        os.replace(stranger, victim)
        return parent, "victim", examined

    def test_the_hash_is_taken_of_the_file_that_was_examined(self) -> None:
        parent, name, examined = self.swapped()
        with self.assertRaises(module.ChangedDuringRunError):
            module._digest(parent, name, examined)  # noqa: SLF001 - the guard under test

    def test_the_act_re_checks_the_path_it_examined(self) -> None:
        parent, name, examined = self.swapped()
        run = module.make_run(self.settings, OWNER, act=True, stopped=None)
        entry = module.Entry(str(self.files / name), "file", sha256=SHA)
        with self.assertRaises(module.ChangedDuringRunError):
            module._act(run, entry, "remove", parent, name, examined)  # noqa: SLF001 - ditto
        self.assertEqual((self.files / name).read_text(encoding="utf-8"), "stranger\n")

    def test_free_name_skips_a_name_that_is_taken(self) -> None:
        taken = self.tmp / "q"
        taken.mkdir()
        directory = os.open(taken, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        self.assertEqual(module._free_name(directory, "a"), "a")  # noqa: SLF001 - under test
        (taken / "a").write_text("1\n", encoding="utf-8")
        self.assertEqual(module._free_name(directory, "a"), "a.1")  # noqa: SLF001
        (taken / "a.1").write_text("2\n", encoding="utf-8")
        self.assertEqual(module._free_name(directory, "a"), "a.2")  # noqa: SLF001

    def test_two_quarantines_of_one_path_in_one_second_keep_both(self) -> None:
        extra = self.files / "extra"
        with mock.patch.object(time, "strftime", return_value="T0"):
            for edit in ("first edit\n", "second edit\n"):
                self.converge(self.file("base"), self.file("extra"))
                extra.write_text(edit, encoding="utf-8")
                self.converge(self.file("base"))
        kept = sorted(
            path.read_text(encoding="utf-8")
            for path in (self.settings.manifest_dir / "quarantine" / OWNER / "T0").iterdir()
        )
        self.assertEqual(kept, ["first edit\n", "second edit\n"])

    def test_a_very_long_path_is_quarantined_under_a_short_name_that_is_always_the_same(
        self,
    ) -> None:
        self.converge(self.file("base"))
        deep = self.files
        for number in range(8):
            deep = deep / f"{'d' * 40}{number}"
        deep.mkdir(parents=True)
        (deep / "f").write_text("edited\n", encoding="utf-8")
        listed = module.Entry(str(deep / "f"), "file", sha256=SHA)
        self.add_entry(listed)
        answer = self.converge(self.file("base"))
        self.assertEqual(answer["to_quarantine"], [listed.path])
        kept = list(Path(str(answer["quarantine_dir"])).iterdir())
        self.assertEqual([item.name for item in kept], [module.quarantine_name(listed.path)])
        self.assertLessEqual(len(os.fsencode(kept[0].name)), 255)
        self.assertEqual(kept[0].read_text(encoding="utf-8"), "edited\n")
        sibling = listed.path[:-1] + "g"
        self.assertNotEqual(module.quarantine_name(sibling), module.quarantine_name(listed.path))
        self.assertEqual(len({module.quarantine_name(listed.path) for _ in range(3)}), 1)


class Main(Host):
    def args(
        self, state: str, declared: Sequence[Mapping[str, object]], **more: object
    ) -> dict[str, object]:
        roots: list[dict[str, object]] = [
            {"path": str(self.files)},
            {"path": str(self.units), "name_prefixes": ["demo"]},
        ]
        return {"state": state, "owner": OWNER, "roots": roots, "declared": declared, **more}

    def test_main_runs_the_three_steps_and_returns_lists_not_content(self) -> None:
        keep = [{"path": str(self.files / "base"), "kind": "file"}]
        newer = [*keep, {"path": str(self.units / "demo_x.service"), "kind": "unit"}]
        for declared in (newer, keep):
            planned = run_main(self.settings, self.args("plan", declared))
            self.assertFalse(planned.get("failed"))
            self.assertFalse(planned["changed"])
            run_main(
                self.settings, self.args("apply", declared, stopped_units=planned["units_to_stop"])
            )
            self.place(module.declared_from(declared))
            recorded = run_main(self.settings, self.args("record", declared))
            self.assertFalse(recorded.get("failed"))
        self.assertFalse((self.units / "demo_x.service").exists())

    def test_main_names_each_retained_path_in_its_output_and_warnings(self) -> None:
        keep = [{"path": str(self.files / "base"), "kind": "file"}]
        both = [*keep, {"path": str(self.files / "d"), "kind": "directory"}]
        for declared in (both, keep):
            self.place(module.declared_from(declared))
            run_main(self.settings, self.args("apply", declared))
            run_main(self.settings, self.args("record", declared))
            if declared is both:
                (self.files / "d" / "foreign").write_text("x\n", encoding="utf-8")
        document = run_main(self.settings, self.args("plan", keep))
        wanted = [{"path": str(self.files / "d"), "reason": "not_empty"}]
        self.assertEqual(document["retained"], wanted)
        warnings = " ".join(str(item) for item in list_of(document, "warnings"))
        self.assertIn("keeps in the manifest", warnings)
        self.assertIn(str(self.files / "d"), warnings)

    def test_main_stops_before_anything_for_a_refused_root(self) -> None:
        args = self.args("plan", [])
        args["roots"] = [{"path": "/etc"}]
        document = run_main(self.settings, args)
        self.assertTrue(document["failed"])
        self.assertIn("refused", str(document["msg"]))

    def test_main_stops_for_a_deleted_manifest(self) -> None:
        keep = [{"path": str(self.files / "base"), "kind": "file"}]
        run_main(self.settings, self.args("apply", keep))
        module.manifest_path(self.settings, OWNER).unlink()
        document = run_main(self.settings, self.args("plan", keep))
        self.assertTrue(document["failed"])
        self.assertIn("deleted", str(document["msg"]))

    def test_main_refuses_an_owner_that_is_not_a_plain_name(self) -> None:
        args = self.args("plan", [])
        args["owner"] = "../x"
        self.assertTrue(run_main(self.settings, args)["failed"])


if __name__ == "__main__":
    unittest.main()
