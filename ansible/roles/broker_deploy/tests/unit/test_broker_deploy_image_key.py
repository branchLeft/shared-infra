"""demo1's broker trusts ops1's listed-image push key, for the image route only.

The public half is carried as 64 hex digits and held to a sha256 of its 32 bytes, like the
request-signing key. These checks read the role's files: the pin, the order (pin before install,
install before the restart decision) and the environment line that hands the file to the broker.
"""

from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path
from typing import Final

ROLE: Final = Path(__file__).resolve().parents[2]
DEST: Final = "/etc/branchleft/broker-image-verify-key.bin"
# ops1's push.pub.hex, read off the host by the host look (approval-signing-key check).
OPS1_PUSH_PUBLIC: Final = "4370e8652e9890abd7b31711e55d02a118d2c8f501a4575df89b9ece862fc22f"


def _text(*parts: str) -> str:
    return ROLE.joinpath(*parts).read_text(encoding="utf-8")


def _default(name: str) -> str:
    found = re.search(rf"^{name}: '?([^'\n]*)'?$", _text("defaults", "main.yml"), re.MULTILINE)
    if found is None:
        message = f"no default {name}"
        raise AssertionError(message)
    return found.group(1)


class ImageKey(unittest.TestCase):
    def test_the_carried_key_is_ops1s_and_pinned(self) -> None:
        carried = _text("files", "ops1-image-push-key.hex")
        self.assertEqual(carried, OPS1_PUSH_PUBLIC + "\n")
        digest = hashlib.sha256(bytes.fromhex(carried.strip())).hexdigest()
        self.assertEqual(_default("broker_deploy_image_verify_key_sha256"), digest)

    def test_the_broker_is_told_where_the_key_is(self) -> None:
        self.assertEqual(_default("broker_deploy_image_verify_key"), DEST)
        self.assertIn(
            "\nBROKER_IMAGE_VERIFY_KEY_FILE={{ broker_deploy_image_verify_key }}\n",
            _text("templates", "broker.env.j2"),
        )

    def test_the_pin_is_checked_first_and_a_change_restarts_the_broker(self) -> None:
        main = _text("tasks", "main.yml")
        pin = main.index("_image_verify_key_pin.yml")
        install = main.index("include_tasks: _image_verify_key.yml")
        self.assertLess(pin, main.index("Refuse a Node digest"))
        self.assertLess(pin, install)
        self.assertIn("broker_deploy_image_key_result", main[install:])


if __name__ == "__main__":
    unittest.main()
