"""Unit tests for provisioning_controller_host_gateway_key, the module that makes the storage-gateway admin key.

The key is a throwaway made by each test in a temporary directory; the real key is never read. The
module is a copy of the ring controller's key module (same PKCS8 Ed25519 PEM, same safety rules) with
the owner changed: the key belongs to the controller's account, the directory to root. The pins at
the end hold the copy's shared code equal to the ring copy's, and the role's constants equal the
module's. The sabotage control, red when the key mode is loosened, is recorded in the pull request:
test_a_new_key_is_the_accounts_0400_in_a_root_directory is run against a copy with KEY_MODE 0o444.
The README gives the command, with the library directory on PYTHONPATH.
"""

import ast
import base64
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import cast

import provisioning_controller_host_gateway_key as module
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
RING_MODULE = ROLE.parent / "ring_controller_host" / "library" / "ring_controller_host_record_key.py"
PREFIX = "provisioning_controller_host_"
ACCOUNT = "provisioning-controller"

# Throwaway seeds, made by the test. Placeholders: nothing here was ever a real key.
SEED = bytes(range(32))
OTHER_SEED = bytes(range(100, 132))


def private_bytes_of(seed: bytes) -> bytes:
    """Return the PKCS8 PEM text of a seed, as the cryptography package writes it."""
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def raw_public_of(seed: bytes) -> bytes:
    """Return the 32 raw public bytes of a seed, from the pinned cryptography package."""
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


class HostCase(unittest.TestCase):
    """A temporary parent that stands for the config directory, and settings for it."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.parent = self.root / "provisioning-controller"
        self.parent.mkdir()
        self.parent.chmod(0o755)
        self.directory = self.parent / "storage-gateway"
        self.key = self.directory / module.KEY_NAME
        self.public = self.parent / "storage-gateway.pub"
        self.settings = module.Settings(str(self.directory), str(self.public), ACCOUNT)
        # The test cannot be root, so root and the account are whoever the test runs as.
        self.seams = self.make_seams()

    @staticmethod
    def make_seams(**changes: object) -> module.Seams:
        """Return seams that stand for a run as root for the account the test runs as."""
        defaults: dict[str, object] = {
            "root_uid": os.getuid(),
            "effective_uid": os.getuid,
            "account_ids": lambda name: (os.getuid(), os.getgid()),
            "random_bytes": lambda count: SEED[:count],
            **changes,
        }
        return module.Seams(**defaults)  # type: ignore[arg-type]

    def run_module(
        self, *, check_mode: bool = False, seams: module.Seams | None = None
    ) -> module.Result:
        """Converge with the test's settings."""
        return module.converge(
            self.settings, check_mode=check_mode, seams=seams if seams is not None else self.seams
        )

    def make_directory(self, mode: int = 0o755) -> None:
        """Make the key directory as it would be after a first run."""
        self.directory.mkdir()
        self.directory.chmod(mode)

    def plant_key(self, seed: bytes = SEED, mode: int = 0o400) -> None:
        """Put a valid key there, as an earlier run would have."""
        if not self.directory.exists():
            self.make_directory()
        self.key.write_bytes(private_bytes_of(seed))
        self.key.chmod(mode)

    def snapshot(self) -> dict[str, tuple[int, int, bytes | None]]:
        """Return every entry of the directory with its mode, inode and (for files) bytes."""
        shot: dict[str, tuple[int, int, bytes | None]] = {}
        for entry in sorted(self.directory.iterdir()):
            info = entry.lstat()
            body = entry.read_bytes() if stat.S_ISREG(info.st_mode) else None
            shot[entry.name] = (stat.S_IMODE(info.st_mode), info.st_ino, body)
        return shot


class CreateTests(HostCase):
    """A fresh host gets the key, the account's, and the public half."""

    def test_a_new_key_is_the_accounts_0400_in_a_root_directory(self) -> None:
        result = self.run_module()
        self.assertTrue(result.created)
        info = self.key.lstat()
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o400)
        self.assertEqual(info.st_uid, self.seams.account_ids(ACCOUNT)[0])
        self.assertEqual(stat.S_IMODE(self.directory.lstat().st_mode), 0o755)

    def test_the_key_is_the_pkcs8_ed25519_the_controller_reads(self) -> None:
        self.run_module()
        loaded = load_pem_private_key(self.key.read_bytes(), password=None)
        self.assertIsInstance(loaded, Ed25519PrivateKey)
        self.assertEqual(
            loaded.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            raw_public_of(SEED),
        )

    def test_the_public_half_is_the_base64_of_the_32_raw_bytes_and_one_newline(self) -> None:
        result = self.run_module()
        expected = base64.b64encode(raw_public_of(SEED)).decode("ascii")
        self.assertEqual(len(expected), 44)
        self.assertEqual(result.public_key, expected)

    def test_the_public_file_is_written_by_the_role_not_the_module(self) -> None:
        self.run_module()
        self.assertFalse(self.public.exists())

    def test_the_second_run_changes_nothing(self) -> None:
        self.run_module()
        before = self.snapshot()
        result = self.run_module()
        self.assertFalse(result.changed)
        self.assertEqual(self.snapshot(), before)

    def test_an_existing_key_is_kept_and_never_rewritten(self) -> None:
        self.plant_key(OTHER_SEED)
        before = self.snapshot()
        result = self.run_module()
        self.assertFalse(result.created)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(result.public_key, base64.b64encode(raw_public_of(OTHER_SEED)).decode())

    def test_a_narrower_mode_is_adopted_to_0400(self) -> None:
        self.plant_key(SEED, mode=0o600)
        result = self.run_module()
        self.assertTrue(result.adopted)
        self.assertEqual(stat.S_IMODE(self.key.lstat().st_mode), 0o400)

    def test_a_key_that_has_gone_is_not_made_again_while_its_public_half_is_there(self) -> None:
        self.make_directory()
        self.public.write_text("x\n", encoding="ascii")
        with self.assertRaises(module.RefusalError) as caught:
            self.run_module()
        self.assertEqual(caught.exception.code, module.E_KEY_LOST)
        self.assertFalse(self.key.exists())


class RefusalTests(HostCase):
    """Each refusal is a fixed code and a path, and changes nothing."""

    def test_a_key_another_account_owns_is_refused_before_it_is_read(self) -> None:
        self.plant_key()
        seams = self.make_seams(account_ids=lambda name: (os.getuid() + 1, os.getgid()))
        before = self.snapshot()
        with self.assertRaises(module.RefusalError) as caught:
            self.run_module(seams=seams)
        self.assertEqual(str(caught.exception), f"{module.E_KEY_OWNER}: {self.key}")
        self.assertEqual(self.snapshot(), before)

    def test_a_key_that_is_group_or_other_readable_is_refused(self) -> None:
        self.plant_key(mode=0o440)
        with self.assertRaises(module.RefusalError) as caught:
            self.run_module()
        self.assertEqual(caught.exception.code, module.E_KEY_MODE)

    def test_a_parent_another_account_owns_is_refused(self) -> None:
        # The test cannot give a directory to another account; a run whose root is another uid sees
        # the parent, which this account owns, as not root's, and refuses it.
        self.make_directory()
        seams = self.make_seams(root_uid=os.getuid() + 1, effective_uid=lambda: os.getuid() + 1)
        with self.assertRaises(module.RefusalError) as caught:
            self.run_module(seams=seams)
        self.assertEqual(caught.exception.code, module.E_PARENT)

    def test_the_module_refuses_to_run_as_anyone_but_root(self) -> None:
        seams = self.make_seams(effective_uid=lambda: os.getuid() + 1)
        with self.assertRaises(module.RefusalError) as caught:
            self.run_module(seams=seams)
        self.assertEqual(caught.exception.code, module.E_NOT_ROOT)
        self.assertFalse(self.directory.exists())

    def test_an_account_that_does_not_exist_is_refused_with_its_name_only(self) -> None:
        with self.assertRaises(module.RefusalError) as caught:
            module._account_ids("no-such-account-4f2a9c71")
        self.assertEqual(caught.exception.code, module.E_OWNER)
        self.assertEqual(caught.exception.path, "no-such-account-4f2a9c71")

    def test_a_key_that_is_a_symlink_is_refused(self) -> None:
        self.make_directory()
        target = self.root / "elsewhere"
        target.write_bytes(private_bytes_of(SEED))
        self.key.symlink_to(target)
        with self.assertRaises(module.RefusalError) as caught:
            self.run_module()
        self.assertEqual(caught.exception.code, module.E_KEY_OPEN)

    def test_a_key_that_is_not_pkcs8_ed25519_is_refused(self) -> None:
        self.make_directory()
        self.key.write_bytes(b"not a key\n")
        self.key.chmod(0o400)
        with self.assertRaises(module.RefusalError) as caught:
            self.run_module()
        self.assertEqual(caught.exception.code, module.E_KEY_FORM)

    def test_settings_refuse_a_bad_owner_name_and_accept_the_account(self) -> None:
        directory = "/etc/branchleft/provisioning-controller/storage-gateway"
        public = "/etc/branchleft/provisioning-controller/storage-gateway.pub"
        settings = module.settings_from_params(directory, public, ACCOUNT)
        self.assertEqual(settings.owner, ACCOUNT)
        for owner in ("", "Root", "a b", "x" * 33, "name\n"):
            with self.subTest(owner=owner), self.assertRaises(module.RefusalError) as caught:
                module.settings_from_params(directory, public, owner)
            self.assertEqual(caught.exception.code, module.E_ARGS)


class CheckModeTests(HostCase):
    """Check mode makes nothing and says what it would make."""

    def test_a_fresh_host_would_create_and_makes_nothing(self) -> None:
        result = self.run_module(check_mode=True)
        self.assertTrue(result.created)
        self.assertIsNone(result.public_key)
        self.assertFalse(self.directory.exists())

    def test_an_existing_directory_without_a_key_would_create_and_writes_nothing(self) -> None:
        self.make_directory()
        result = self.run_module(check_mode=True)
        self.assertTrue(result.created)
        self.assertFalse(self.key.exists())
        self.assertEqual(list(self.directory.iterdir()), [])


class ShareTests(unittest.TestCase):
    """The copy's shared code and the ring copy's stay equal; the copy is pinned, not imported."""

    @staticmethod
    def pieces(path: Path) -> dict[str, str]:
        """Return the source of each top-level definition and constant the two copies share."""
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {
            "P", "D", "SQRT_M1", "PKCS8_PREFIX", "PRIVATE_HEADER", "PRIVATE_FOOTER",
            "SEED_BYTES", "_recover_x", "_base_point", "_point_add", "_point_mul", "_compress",
            "derive_public", "private_pem", "decode_seed",
        }  # fmt: skip
        found: dict[str, str] = {}
        source = path.read_text(encoding="utf-8")
        for node in tree.body:
            name = getattr(node, "name", None)
            if name is None and isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                name = target.id if isinstance(target, ast.Name) else None
            if name in names:
                found[name] = ast.get_source_segment(source, node) or ""
        return found

    def test_the_shared_code_is_the_ring_copys_byte_for_byte(self) -> None:
        mine = self.pieces(Path(module.__file__))
        ring = self.pieces(RING_MODULE)
        self.assertEqual(sorted(mine), sorted(ring))
        for name in mine:
            with self.subTest(name):
                self.assertEqual(mine[name], ring[name])


class RoleAgreementTests(unittest.TestCase):
    """The role's constants are the module's."""

    @staticmethod
    def load_vars() -> dict[str, object]:
        """Read the role's variables file."""
        return cast(
            dict[str, object],
            YAML(typ="safe").load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8")),
        )

    def test_the_key_file_and_directory_are_the_modules_names(self) -> None:
        values = self.load_vars()
        directory = str(values[PREFIX + "storage_gateway_key_directory"])
        self.assertEqual(directory, "/etc/branchleft/provisioning-controller/storage-gateway")
        key_file = "{{ " + PREFIX + "storage_gateway_key_directory }}/" + module.KEY_NAME
        self.assertEqual(values[PREFIX + "storage_gateway_key_file"], key_file)

    def test_the_modes_are_the_modules(self) -> None:
        self.assertEqual(module.KEY_MODE, 0o400)
        self.assertEqual(module.DIR_MODE, 0o755)

    def test_the_public_file_is_outside_the_key_directory(self) -> None:
        values = self.load_vars()
        public = str(values[PREFIX + "storage_gateway_public_file"])
        self.assertFalse(
            public.startswith(str(values[PREFIX + "storage_gateway_key_directory"]) + "/")
        )


if __name__ == "__main__":
    unittest.main()
